package client

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/Efrizal-m/bitwizard/internal/api"
	"github.com/Efrizal-m/bitwizard/internal/vaultcrypto"
)

var (
	ErrLocked        = errors.New("vault is locked")
	ErrWrongPassword = errors.New("wrong master password")
	ErrNotFound      = errors.New("item not found")
	// ErrConflict means the server holds a newer version than the one that was edited.
	// The local copy has been replaced with the server's version; nothing was overwritten.
	ErrConflict = errors.New("item was changed on another device; the local copy now shows that version, review it and apply your change again")
)

// newKDF supplies the parameters for new credentials. Tests replace it to keep
// key derivation fast.
var newKDF = vaultcrypto.NewKDFParams

const (
	TypeLogin = "login"
	TypeNote  = "note"

	dataVersion = 1
	maxDocSize  = 256 * 1024
)

// Field is a custom name/value pair on an item.
type Field struct {
	Name   string `json:"name"`
	Value  string `json:"value"`
	Hidden bool   `json:"hidden,omitempty"`
}

// ItemData is the plaintext of an item. The whole structure is encrypted as one
// JSON document, so the server learns none of it, not even the name or the tags.
type ItemData struct {
	V        int      `json:"v"`
	Type     string   `json:"type"`
	Name     string   `json:"name"`
	Username string   `json:"username,omitempty"`
	Password string   `json:"password,omitempty"`
	URIs     []string `json:"uris,omitempty"`
	Notes    string   `json:"notes,omitempty"`
	TOTP     string   `json:"totp,omitempty"`
	Fields   []Field  `json:"fields,omitempty"`
	Tags     []string `json:"tags,omitempty"`
	Favorite bool     `json:"favorite,omitempty"`
}

// Entry is a decrypted item together with the metadata the server keeps for it.
type Entry struct {
	ID        string `json:"id"`
	Rev       int64  `json:"rev"`
	CreatedAt int64  `json:"created_at"`
	UpdatedAt int64  `json:"updated_at"`
	DeletedAt *int64 `json:"deleted_at,omitempty"`
	ItemData
}

// Setup creates the server's account. The vault key is generated here and reaches
// the server only wrapped under a key derived from the master password.
func Setup(ctx context.Context, a *API, email, password, setupToken string) error {
	kdf := newKDF()
	keys, err := vaultcrypto.DeriveMasterKeys([]byte(password), kdf)
	if err != nil {
		return err
	}
	defer keys.Zero()
	userID, vaultKey := vaultcrypto.NewID(), vaultcrypto.NewVaultKey()
	defer vaultcrypto.Zero(vaultKey)
	wrapped, err := vaultcrypto.WrapVaultKey(keys.KEK, vaultKey, userID)
	if err != nil {
		return err
	}
	return a.do(ctx, http.MethodPost, api.Prefix+"/setup", api.SetupRequest{
		SetupToken: strings.TrimSpace(setupToken), UserID: userID, Email: email,
		KDF: kdf, AuthKey: keys.Auth, WrappedVaultKey: wrapped,
	}, nil)
}

// Vault is a logged-in client: a server connection, the local state, and, while
// unlocked, the vault key.
type Vault struct {
	API   *API
	State *State
	key   []byte
}

// Login authenticates and returns an unlocked vault with an empty local cache.
func Login(ctx context.Context, a *API, email, password, device string) (*Vault, error) {
	var pre api.PreloginResponse
	if err := a.do(ctx, http.MethodPost, api.Prefix+"/auth/prelogin", api.PreloginRequest{Email: email}, &pre); err != nil {
		return nil, err
	}
	// DeriveMasterKeys enforces the lower bounds, so a hostile server cannot make
	// this client produce an authentication key that is cheap to brute-force.
	keys, err := vaultcrypto.DeriveMasterKeys([]byte(password), pre.KDF)
	if err != nil {
		return nil, fmt.Errorf("refusing the key-derivation parameters sent by the server: %w", err)
	}
	defer keys.Zero()
	var res api.LoginResponse
	err = a.do(ctx, http.MethodPost, api.Prefix+"/auth/login", api.LoginRequest{Email: email, AuthKey: keys.Auth, DeviceName: device}, &res)
	if err != nil {
		return nil, err
	}
	vaultKey, err := vaultcrypto.UnwrapVaultKey(keys.KEK, res.WrappedVaultKey, res.UserID)
	if err != nil {
		return nil, fmt.Errorf("the server accepted the login but returned a vault key this password cannot open: %w", err)
	}
	a.Token = res.SessionToken
	return &Vault{API: a, key: vaultKey, State: &State{
		Server: a.BaseURL, Email: strings.ToLower(strings.TrimSpace(email)), UserID: res.UserID,
		SessionToken: res.SessionToken, SessionID: res.SessionID, KDF: pre.KDF,
		WrappedVaultKey: res.WrappedVaultKey, Items: map[string]api.Item{},
	}}, nil
}

// Open returns a locked vault for a saved state. a may be nil to work offline.
func Open(a *API, st *State) *Vault {
	if a != nil {
		a.Token = st.SessionToken
	}
	return &Vault{API: a, State: st}
}

// Unlock derives the keys from the master password and opens the vault key. It needs
// no network, so a cached vault can be read while the server is down.
func (v *Vault) Unlock(password string) error {
	keys, err := vaultcrypto.DeriveMasterKeys([]byte(password), v.State.KDF)
	if err != nil {
		return err
	}
	defer keys.Zero()
	key, err := vaultcrypto.UnwrapVaultKey(keys.KEK, v.State.WrappedVaultKey, v.State.UserID)
	if errors.Is(err, vaultcrypto.ErrDecrypt) {
		return ErrWrongPassword
	}
	if err != nil {
		return err
	}
	v.key = key
	return nil
}

// Lock forgets the vault key.
func (v *Vault) Lock() {
	vaultcrypto.Zero(v.key)
	v.key = nil
}

// Sync pulls every change since the last sync into the local cache and reports how
// many items changed.
func (v *Vault) Sync(ctx context.Context) (int, error) {
	res, err := v.fetch(ctx, v.State.LastRev)
	if err != nil {
		return 0, err
	}
	if res.LatestRev < v.State.LastRev {
		// The server's history is behind ours, as after a restore from backup.
		// Its copy is the truth now, so rebuild the cache from scratch.
		if res, err = v.fetch(ctx, 0); err != nil {
			return 0, err
		}
		v.State.Items = map[string]api.Item{}
	}
	for _, it := range res.Items {
		v.merge(it)
	}
	v.State.LastRev = res.LatestRev
	return len(res.Items), nil
}

func (v *Vault) fetch(ctx context.Context, since int64) (*api.SyncResponse, error) {
	var res api.SyncResponse
	err := v.API.do(ctx, http.MethodGet, fmt.Sprintf("%s/sync?since=%d", api.Prefix, since), nil, &res)
	return &res, err
}

func (v *Vault) merge(it api.Item) {
	if it.Purged {
		delete(v.State.Items, it.ID)
		return
	}
	if cur, ok := v.State.Items[it.ID]; ok && cur.Rev > it.Rev {
		return
	}
	v.State.Items[it.ID] = it
}

func (v *Vault) decrypt(it api.Item) (*Entry, error) {
	if v.key == nil {
		return nil, ErrLocked
	}
	doc, err := vaultcrypto.Open(v.key, it.Blob, vaultcrypto.ItemAAD(v.State.UserID, it.ID))
	if err != nil {
		return nil, fmt.Errorf("item %s cannot be decrypted (its ciphertext does not belong to this item or was modified): %w", it.ID, err)
	}
	defer vaultcrypto.Zero(doc)
	var d ItemData
	if err := json.Unmarshal(doc, &d); err != nil {
		return nil, fmt.Errorf("item %s holds a malformed document", it.ID)
	}
	if d.V != dataVersion {
		return nil, fmt.Errorf("item %s uses document version %d, which this client does not understand", it.ID, d.V)
	}
	return &Entry{ID: it.ID, Rev: it.Rev, CreatedAt: it.CreatedAt, UpdatedAt: it.UpdatedAt, DeletedAt: it.DeletedAt, ItemData: d}, nil
}

func (v *Vault) encrypt(id string, d ItemData) ([]byte, error) {
	if v.key == nil {
		return nil, ErrLocked
	}
	d.V = dataVersion
	if d.Type == "" {
		d.Type = TypeLogin
	}
	switch {
	case d.Type != TypeLogin && d.Type != TypeNote:
		return nil, fmt.Errorf("unknown item type %q", d.Type)
	case strings.TrimSpace(d.Name) == "":
		return nil, errors.New("an item needs a name")
	}
	doc, err := json.Marshal(d)
	if err != nil {
		return nil, err
	}
	defer vaultcrypto.Zero(doc)
	if len(doc) > maxDocSize {
		return nil, fmt.Errorf("item is too large (%d bytes, limit %d)", len(doc), maxDocSize)
	}
	return vaultcrypto.Seal(v.key, vaultcrypto.PadJSON(doc), vaultcrypto.ItemAAD(v.State.UserID, id))
}

// Entries decrypts the cached vault, sorted by name. Items in the trash are included
// only on request. Items that fail to decrypt are reported in the error; the others
// are still returned.
func (v *Vault) Entries(includeTrash bool) ([]Entry, error) {
	if v.key == nil {
		return nil, ErrLocked
	}
	var out []Entry
	var failures []error
	for _, it := range v.State.Items {
		if it.DeletedAt != nil && !includeTrash {
			continue
		}
		e, err := v.decrypt(it)
		if err != nil {
			failures = append(failures, err)
			continue
		}
		out = append(out, *e)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := strings.ToLower(out[i].Name), strings.ToLower(out[j].Name)
		if a != b {
			return a < b
		}
		return out[i].ID < out[j].ID
	})
	return out, errors.Join(failures...)
}

// Find resolves a reference to one item: its full ID, a unique ID prefix of at least
// six characters, or its name (case-insensitive).
func (v *Vault) Find(ref string, includeTrash bool) (*Entry, error) {
	entries, err := v.Entries(includeTrash)
	if len(entries) == 0 && err != nil {
		return nil, err
	}
	var matches []Entry
	for _, e := range entries {
		if e.ID == ref || strings.EqualFold(e.Name, ref) || (len(ref) >= 6 && strings.HasPrefix(e.ID, ref)) {
			matches = append(matches, e)
		}
	}
	switch len(matches) {
	case 0:
		return nil, ErrNotFound
	case 1:
		return &matches[0], nil
	}
	ids := make([]string, len(matches))
	for i, m := range matches {
		ids[i] = m.ID[:8]
	}
	return nil, fmt.Errorf("%q matches %d items (%s); use an ID instead", ref, len(matches), strings.Join(ids, ", "))
}

// Add encrypts a new item and stores it on the server.
func (v *Vault) Add(ctx context.Context, d ItemData) (*Entry, error) {
	id := vaultcrypto.NewID()
	blob, err := v.encrypt(id, d)
	if err != nil {
		return nil, err
	}
	var it api.Item
	if err := v.API.do(ctx, http.MethodPost, api.Prefix+"/items", api.CreateItemRequest{ID: id, Blob: blob}, &it); err != nil {
		return nil, err
	}
	return v.stored(it, id, blob)
}

// Update replaces an item's contents. If another device changed the item first, the
// server refuses, the local copy is refreshed, and ErrConflict is returned.
func (v *Vault) Update(ctx context.Context, id string, d ItemData) (*Entry, error) {
	cur, ok := v.State.Items[id]
	if !ok {
		return nil, ErrNotFound
	}
	blob, err := v.encrypt(id, d)
	if err != nil {
		return nil, err
	}
	var it api.Item
	err = v.API.do(ctx, http.MethodPut, api.Prefix+"/items/"+id, api.UpdateItemRequest{Blob: blob, BaseRev: cur.Rev}, &it)
	if err = v.absorbConflict(err); err != nil {
		return nil, err
	}
	return v.stored(it, id, blob)
}

// stored records the server's metadata for a blob this client just wrote. The
// ciphertext kept is our own, not whatever the server echoed back.
func (v *Vault) stored(it api.Item, id string, blob []byte) (*Entry, error) {
	it.ID, it.Blob = id, blob
	v.merge(it)
	return v.decrypt(it)
}

// Trash moves an item to the trash, from which it can be restored for 30 days.
func (v *Vault) Trash(ctx context.Context, id string) error {
	return v.changeState(ctx, http.MethodDelete, id, "?base_rev=%d", nil)
}

// Purge erases an item for good.
func (v *Vault) Purge(ctx context.Context, id string) error {
	return v.changeState(ctx, http.MethodDelete, id, "?purge=1&base_rev=%d", nil)
}

// Restore takes an item out of the trash.
func (v *Vault) Restore(ctx context.Context, id string) error {
	return v.changeState(ctx, http.MethodPost, id, "/restore", func(rev int64) any { return api.RevRequest{BaseRev: rev} })
}

func (v *Vault) changeState(ctx context.Context, method, id, suffix string, body func(rev int64) any) error {
	cur, ok := v.State.Items[id]
	if !ok {
		return ErrNotFound
	}
	path := api.Prefix + "/items/" + id + suffix
	var in any
	if body != nil {
		in = body(cur.Rev)
	} else {
		path = fmt.Sprintf(path, cur.Rev)
	}
	var it api.Item
	if err := v.absorbConflict(v.API.do(ctx, method, path, in, &it)); err != nil {
		return err
	}
	if !it.Purged {
		it.Blob = cur.Blob
	}
	it.ID = id
	v.merge(it)
	return nil
}

func (v *Vault) absorbConflict(err error) error {
	var ae *APIError
	if errors.As(err, &ae) && ae.Code == api.CodeConflict {
		if ae.Item != nil {
			v.merge(*ae.Item)
		}
		return ErrConflict
	}
	return err
}

// ChangePassword re-wraps the vault key under a key derived from the new password.
// Items are not re-encrypted. The server revokes every other session.
func (v *Vault) ChangePassword(ctx context.Context, current, next string) error {
	if v.key == nil {
		return ErrLocked
	}
	old, err := vaultcrypto.DeriveMasterKeys([]byte(current), v.State.KDF)
	if err != nil {
		return err
	}
	defer old.Zero()
	if _, err := vaultcrypto.UnwrapVaultKey(old.KEK, v.State.WrappedVaultKey, v.State.UserID); err != nil {
		return ErrWrongPassword
	}
	kdf := newKDF()
	fresh, err := vaultcrypto.DeriveMasterKeys([]byte(next), kdf)
	if err != nil {
		return err
	}
	defer fresh.Zero()
	wrapped, err := vaultcrypto.WrapVaultKey(fresh.KEK, v.key, v.State.UserID)
	if err != nil {
		return err
	}
	err = v.API.do(ctx, http.MethodPost, api.Prefix+"/account/password", api.ChangePasswordRequest{
		CurrentAuthKey: old.Auth, KDF: kdf, AuthKey: fresh.Auth, WrappedVaultKey: wrapped,
	}, nil)
	if err != nil {
		return err
	}
	v.State.KDF, v.State.WrappedVaultKey = kdf, wrapped
	return nil
}

// Logout revokes this device's session on the server.
func (v *Vault) Logout(ctx context.Context) error {
	err := v.API.do(ctx, http.MethodPost, api.Prefix+"/auth/logout", nil, nil)
	if IsCode(err, api.CodeUnauthorized) {
		return nil // already revoked or expired
	}
	return err
}

// CheckMasterPassword applies a minimum bar to a new master password. It is a floor,
// not a strength meter: the vault is only as strong as this password, so a long
// passphrase of several random words is the right choice.
func CheckMasterPassword(password string) error {
	distinct := map[rune]bool{}
	for _, r := range password {
		distinct[r] = true
	}
	switch {
	case utf8.RuneCountInString(password) < 12:
		return errors.New("master password must be at least 12 characters; a passphrase of four or more random words is better")
	case len(distinct) < 6:
		return errors.New("master password repeats too few distinct characters")
	}
	return nil
}

// GenOptions selects the character classes of a generated password.
type GenOptions struct {
	Length    int
	NoUpper   bool
	NoLower   bool
	NoDigits  bool
	NoSymbols bool
}

// Look-alike characters (l, I, O, 0, 1) are left out so passwords survive being read aloud or retyped.
const (
	genLower   = "abcdefghijkmnopqrstuvwxyz"
	genUpper   = "ABCDEFGHJKLMNPQRSTUVWXYZ"
	genDigits  = "23456789"
	genSymbols = "!@#$%^&*-_=+?"
)

// GeneratePassword returns a random password drawn uniformly from all strings of the
// requested length that contain at least one character of every selected class.
func GeneratePassword(o GenOptions) (string, error) {
	var classes []string
	for _, c := range []struct {
		off bool
		set string
	}{{o.NoLower, genLower}, {o.NoUpper, genUpper}, {o.NoDigits, genDigits}, {o.NoSymbols, genSymbols}} {
		if !c.off {
			classes = append(classes, c.set)
		}
	}
	if len(classes) == 0 {
		return "", errors.New("at least one character class must be enabled")
	}
	if o.Length < 8 || o.Length > 128 {
		return "", errors.New("password length must be between 8 and 128")
	}
	alphabet := strings.Join(classes, "")
	size := big.NewInt(int64(len(alphabet)))
	for {
		out := make([]byte, o.Length)
		for i := range out {
			n, err := rand.Int(rand.Reader, size)
			if err != nil {
				return "", err
			}
			out[i] = alphabet[n.Int64()]
		}
		complete := true
		for _, set := range classes {
			complete = complete && strings.ContainsAny(string(out), set)
		}
		if complete { // rejection keeps the distribution uniform over the valid strings
			return string(out), nil
		}
	}
}
