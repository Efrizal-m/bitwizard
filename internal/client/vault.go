package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"
	"time"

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
	// Details holds what only a card or an identity has, by the keys in Parts.
	Details map[string]string `json:"details,omitempty"`
	// History holds the former passwords, the latest first. Change keeps it.
	History []OldPassword `json:"history,omitempty"`
	// Attachments are the files of the item. Only Attach and Detach change them.
	Attachments []Attachment `json:"attachments,omitempty"`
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
	return a.do(ctx, methodPost, api.Prefix+"/setup", api.SetupRequest{
		SetupToken: trimToken(setupToken), UserID: userID, Email: email,
		KDF: kdf, AuthKey: keys.Auth, WrappedVaultKey: wrapped,
	}, nil)
}

// trimToken removes the line end that comes along when a token is copied from its file.
func trimToken(token string) string { return strings.TrimSpace(token) }

// Vault is a logged-in client: a server connection, the local state, and, while
// unlocked, the vault key.
type Vault struct {
	API   *API
	State *State
	key   []byte
	// fresh holds the keys derived when the vault was opened, until the next sync has
	// told whether the server needs the one for backups.
	fresh *vaultcrypto.MasterKeys
	// report is what health has found, until something changes. leaks holds the answers of
	// the leak service since the vault was opened.
	report *Health
	leaks  map[digest]int
	// changed is for Changed, and erased for Missing: the items that this vault has heard
	// were erased.
	changed bool
	erased  map[string]bool
}

// Login authenticates and returns an unlocked vault with an empty local cache. If the server
// answers api.CodeTOTPRequired, try again with one of the second factors that the error names.
func Login(ctx context.Context, a *API, email, password string, second api.SecondFactor, device string) (*Vault, error) {
	second.Code = strings.TrimSpace(second.Code)
	var pre api.PreloginResponse
	if err := a.do(ctx, methodPost, api.Prefix+"/auth/prelogin", api.PreloginRequest{Email: email}, &pre); err != nil {
		return nil, err
	}
	// DeriveMasterKeys enforces the lower bounds, so a hostile server cannot make
	// this client produce an authentication key that is cheap to brute-force.
	keys, err := vaultcrypto.DeriveMasterKeys([]byte(password), pre.KDF)
	if err != nil {
		return nil, fmt.Errorf("refusing the key-derivation parameters sent by the server: %w", err)
	}
	var res api.LoginResponse
	err = a.do(ctx, methodPost, api.Prefix+"/auth/login", api.LoginRequest{
		Email: email, AuthKey: keys.Auth, DeviceName: device, Web: a.cookieSession(), SecondFactor: second,
	}, &res)
	if err != nil {
		keys.Zero()
		return nil, err
	}
	vaultKey, err := vaultcrypto.UnwrapVaultKey(keys.KEK, res.WrappedVaultKey, res.UserID)
	if err != nil {
		keys.Zero()
		return nil, fmt.Errorf("the server accepted the login but returned a vault key this password cannot open: %w", err)
	}
	a.Token = res.SessionToken
	return &Vault{API: a, key: vaultKey, fresh: keys, State: &State{
		Server: a.BaseURL, Email: strings.ToLower(strings.TrimSpace(email)), UserID: res.UserID,
		SessionToken: res.SessionToken, SessionID: res.SessionID, KDF: pre.KDF,
		WrappedVaultKey: res.WrappedVaultKey, Items: map[string]api.Item{},
	}}, nil
}

// Resume returns a locked, empty vault for the session the caller is already signed in
// with. A browser uses it after a reload, when only its session cookie has survived.
func Resume(a *API, info api.SessionInfo) *Vault {
	v := &Vault{API: a, State: &State{Server: a.BaseURL, UserID: info.UserID, SessionToken: a.Token, Items: map[string]api.Item{}}}
	v.Renew(info)
	return v
}

// Renew brings what is known about the account up to date, without touching its items.
func (v *Vault) Renew(info api.SessionInfo) {
	st := v.State
	v.changed = v.changed || st.Email != info.Email || !bytes.Equal(st.WrappedVaultKey, info.WrappedVaultKey)
	st.Email, st.SessionID, st.KDF, st.WrappedVaultKey = info.Email, info.SessionID, info.KDF, info.WrappedVaultKey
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
	keys, vaultKey, err := v.derive(password)
	if err != nil {
		return err
	}
	v.key, v.fresh = vaultKey, keys
	return nil
}

// derive turns the master password into its keys and proves with the vault key that it is
// the right one, without asking the server.
func (v *Vault) derive(password string) (*vaultcrypto.MasterKeys, []byte, error) {
	keys, err := vaultcrypto.DeriveMasterKeys([]byte(password), v.State.KDF)
	if err != nil {
		return nil, nil, err
	}
	vaultKey, err := vaultcrypto.UnwrapVaultKey(keys.KEK, v.State.WrappedVaultKey, v.State.UserID)
	if errors.Is(err, vaultcrypto.ErrDecrypt) {
		err = ErrWrongPassword
	}
	if err != nil {
		keys.Zero()
		return nil, nil, err
	}
	return keys, vaultKey, nil
}

// confirm returns the authentication key for a request that needs the master password
// again, or ErrWrongPassword.
func (v *Vault) confirm(password string) ([]byte, error) {
	keys, vaultKey, err := v.derive(password)
	if err != nil {
		return nil, err
	}
	vaultcrypto.Zero(vaultKey)
	return keys.Auth, nil
}

// Unlocked reports whether items can be read.
func (v *Vault) Unlocked() bool { return v.key != nil }

// Lock forgets the keys.
func (v *Vault) Lock() {
	vaultcrypto.Zero(v.key)
	v.key, v.report, v.leaks = nil, nil, nil
	v.forgetFresh()
}

func (v *Vault) forgetFresh() {
	if v.fresh != nil {
		v.fresh.Zero()
		v.fresh = nil
	}
}

// Sync pulls every change since the last sync into the local cache and reports how
// many items changed.
func (v *Vault) Sync(ctx context.Context) (int, error) {
	changes, err := v.StartSync().Fetch(ctx)
	if err != nil {
		return 0, err
	}
	return v.Apply(changes), nil
}

// A Pull is a sync that has not reached the server yet. A caller with an impatient user
// can go on using the vault while Fetch waits for the network.
type Pull struct {
	api         *API
	database    string
	since, seen int64
	auth        []byte // proof for handing over the backup key; both nil if there is none
	backup      []byte
}

// Changes is what a Pull brought back, for Apply.
type Changes struct {
	res      *api.SyncResponse
	rebuild  bool // the local copy is not a base for res
	keysUsed bool
}

// Rebuilt reports that the server's history is not the one that the local copy followed.
// Applying the changes replaces the copy, and what only the copy had is lost.
func (c *Changes) Rebuilt() bool { return c.rebuild }

// StartSync notes what the local copy already has.
func (v *Vault) StartSync() *Pull {
	p := &Pull{api: v.API, database: v.State.Database, since: v.State.LastRev, seen: v.State.Seen()}
	if v.fresh != nil {
		p.auth, p.backup = bytes.Clone(v.fresh.Auth), bytes.Clone(v.fresh.Backup)
	}
	return p
}

// Fetch asks the server for the changes. If the server has no key for backups with the
// current master password and the vault has just been opened with it, the server also
// gets that.
func (p *Pull) Fetch(ctx context.Context) (*Changes, error) {
	defer vaultcrypto.Zero(p.auth)
	defer vaultcrypto.Zero(p.backup)
	res, err := p.fetch(ctx, p.since)
	if err != nil {
		return nil, err
	}
	out := &Changes{res: res, keysUsed: true}
	if res.LatestRev < p.seen || p.database != "" && res.Database != "" && res.Database != p.database {
		// The server's history is behind ours, as after its database was put back, or it is
		// another one. Its copy is the truth now, so rebuild the cache from scratch.
		if out.res, err = p.fetch(ctx, 0); err != nil {
			return nil, err
		}
		out.rebuild = true
	}
	if res.BackupKeyNeeded && p.auth != nil {
		// A failure is not worth failing a sync for: the server goes on asking, and says
		// in its backup status that it is waiting.
		err := p.api.do(ctx, methodPut, api.Prefix+"/backup/key", api.BackupKeyRequest{AuthKey: p.auth, BackupKey: p.backup}, nil)
		out.keysUsed = !IsUnreachable(err) // otherwise the next sync tries again
	}
	return out, nil
}

func (p *Pull) fetch(ctx context.Context, since int64) (*api.SyncResponse, error) {
	var res api.SyncResponse
	err := p.api.do(ctx, methodGet, fmt.Sprintf("%s/sync?since=%d", api.Prefix, since), nil, &res)
	return &res, err
}

// Apply takes the changes over and reports how many items changed.
func (v *Vault) Apply(c *Changes) int {
	if c.rebuild {
		v.State.Items, v.report = map[string]api.Item{}, nil
	}
	for _, it := range c.res.Items {
		v.merge(it)
	}
	v.changed = v.changed || c.rebuild || v.State.LastRev != c.res.LatestRev || v.State.Database != c.res.Database
	v.State.LastRev, v.State.Database = c.res.LatestRev, c.res.Database
	if c.keysUsed {
		v.forgetFresh()
	}
	return len(c.res.Items)
}

func (v *Vault) merge(it api.Item) {
	v.report, v.changed = nil, true
	if it.Purged {
		delete(v.State.Items, it.ID)
		if v.erased == nil {
			v.erased = map[string]bool{}
		}
		v.erased[it.ID] = true
		return
	}
	if cur, ok := v.State.Items[it.ID]; ok && cur.Rev > it.Rev {
		return
	}
	v.State.Items[it.ID] = it
}

// Changed reports whether State has changed since the last time that this was asked.
func (v *Vault) Changed() bool {
	changed := v.changed
	v.changed = false
	return changed
}

// Missing counts the items of an earlier state that would be lost with it: those that
// this vault does not have, or only as an older version. Items that were erased on
// purpose do not count.
func (v *Vault) Missing(old *State) int {
	n := 0
	for id, it := range old.Items {
		if cur, ok := v.State.Items[id]; !v.erased[id] && (!ok || cur.Rev < it.Rev) {
			n++
		}
	}
	return n
}

func (v *Vault) decrypt(it api.Item) (*Entry, error) {
	e, doc, err := v.open(it)
	vaultcrypto.Zero(doc)
	return e, err
}

// open decrypts an item and also returns the document that it was read from.
func (v *Vault) open(it api.Item) (*Entry, []byte, error) {
	if v.key == nil {
		return nil, nil, ErrLocked
	}
	doc, err := vaultcrypto.Open(v.key, it.Blob, vaultcrypto.ItemAAD(v.State.UserID, it.ID))
	if err != nil {
		return nil, nil, fmt.Errorf("item %s cannot be decrypted (its ciphertext does not belong to this item or was modified): %w", it.ID, err)
	}
	var d ItemData
	if err := json.Unmarshal(doc, &d); err != nil {
		return nil, doc, fmt.Errorf("item %s holds a malformed document", it.ID)
	}
	if d.V != dataVersion {
		return nil, doc, fmt.Errorf("item %s uses document version %d, which this client does not understand", it.ID, d.V)
	}
	return &Entry{ID: it.ID, Rev: it.Rev, CreatedAt: it.CreatedAt, UpdatedAt: it.UpdatedAt, DeletedAt: it.DeletedAt, ItemData: d}, doc, nil
}

var errTooLarge = fmt.Errorf("item is too large (the limit is %d bytes)", maxDocSize)

// encrypt seals an item. unknown is what unknownParts found in it before.
func (v *Vault) encrypt(id string, d ItemData, unknown map[string]json.RawMessage) ([]byte, error) {
	if v.key == nil {
		return nil, ErrLocked
	}
	d.V = dataVersion
	if d.Type == "" {
		d.Type = TypeLogin
	}
	switch {
	case !validType(d.Type):
		return nil, fmt.Errorf("unknown item type %q", d.Type)
	case strings.TrimSpace(d.Name) == "":
		return nil, errors.New("an item needs a name")
	}
	var err error
	if d.Details, err = cleanDetails(d.Type, d.Details); err != nil {
		return nil, err
	}
	doc, err := json.Marshal(d)
	if err != nil {
		return nil, err
	}
	defer vaultcrypto.Zero(doc)
	if len(unknown) > 0 {
		parts := maps.Clone(unknown)
		json.Unmarshal(doc, &parts)
		if doc, err = json.Marshal(parts); err != nil {
			return nil, err
		}
		defer vaultcrypto.Zero(doc)
	}
	if len(doc) > maxDocSize {
		return nil, errTooLarge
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

// Add encrypts a new item and stores it on the server. Files can be attached afterwards.
func (v *Vault) Add(ctx context.Context, d ItemData) (*Entry, error) {
	d.Attachments = nil
	id := vaultcrypto.NewID()
	blob, err := v.encrypt(id, d, nil)
	if err != nil {
		return nil, err
	}
	var it api.Item
	if err := v.API.do(ctx, methodPost, api.Prefix+"/items", api.CreateItemRequest{ID: id, Blob: blob}, &it); err != nil {
		return nil, err
	}
	return v.stored(it, id, blob)
}

// Update replaces an item's contents, except for its history and its files: see Change.
func (v *Vault) Update(ctx context.Context, id string, d ItemData) (*Entry, error) {
	return v.Change(ctx, id, func(stored *ItemData) { *stored = d })
}

// Change updates an item starting from what is stored. A password that is replaced goes
// into the item's history, whatever change does to that. Its attachments stay as they are.
//
// If another device changed the item first, the server refuses, the local copy is
// refreshed, and ErrConflict is returned.
func (v *Vault) Change(ctx context.Context, id string, change func(*ItemData)) (*Entry, error) {
	return v.rewrite(ctx, id, func(d *ItemData) error {
		past := append([]OldPassword{{Password: d.Password, ReplacedAt: time.Now().UnixMilli()}}, d.History...)
		files := d.Attachments
		change(d)
		d.History, d.Attachments = trimHistory(past, d.Password), files
		return nil
	})
}

// ForgetHistory removes an item's former passwords.
func (v *Vault) ForgetHistory(ctx context.Context, id string) (*Entry, error) {
	return v.rewrite(ctx, id, func(d *ItemData) error {
		d.History = nil
		return nil
	})
}

func (v *Vault) rewrite(ctx context.Context, id string, change func(*ItemData) error) (*Entry, error) {
	cur, ok := v.State.Items[id]
	if !ok {
		return nil, ErrNotFound
	}
	e, doc, err := v.open(cur)
	defer vaultcrypto.Zero(doc)
	if err != nil {
		return nil, err
	}
	unknown := unknownParts(doc)
	d := e.ItemData
	if err := change(&d); err != nil {
		return nil, err
	}
	blob, err := v.encrypt(id, d, unknown)
	for errors.Is(err, errTooLarge) && len(d.History) > 0 {
		// What an item used to contain must not keep it from being changed.
		d.History = d.History[:len(d.History)-1]
		blob, err = v.encrypt(id, d, unknown)
	}
	if err != nil {
		return nil, err
	}
	req := api.UpdateItemRequest{Blob: blob, BaseRev: cur.Rev}
	if ids := attachmentIDs(d.Attachments); !slices.Equal(ids, attachmentIDs(e.Attachments)) {
		req.Attachments = ids // which makes the server delete the others
	}
	var it api.Item
	err = v.API.do(ctx, methodPut, api.Prefix+"/items/"+id, req, &it)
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
	return v.changeState(ctx, methodDelete, id, "?base_rev=%d", nil)
}

// Purge erases an item for good.
func (v *Vault) Purge(ctx context.Context, id string) error {
	return v.changeState(ctx, methodDelete, id, "?purge=1&base_rev=%d", nil)
}

// Restore takes an item out of the trash.
func (v *Vault) Restore(ctx context.Context, id string) error {
	return v.changeState(ctx, methodPost, id, "/restore", func(rev int64) any { return api.RevRequest{BaseRev: rev} })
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
	proof, err := v.confirm(current)
	if err != nil {
		return err
	}
	defer vaultcrypto.Zero(proof)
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
	err = v.API.do(ctx, methodPost, api.Prefix+"/account/password", api.ChangePasswordRequest{
		CurrentAuthKey: proof, KDF: kdf, AuthKey: fresh.Auth, WrappedVaultKey: wrapped, BackupKey: fresh.Backup,
	}, nil)
	if err != nil {
		return err
	}
	v.State.KDF, v.State.WrappedVaultKey, v.changed = kdf, wrapped, true
	v.forgetFresh() // those keys belong to the old password
	return nil
}

// Logout revokes this device's session on the server.
func (v *Vault) Logout(ctx context.Context) error {
	err := v.API.do(ctx, methodPost, api.Prefix+"/auth/logout", nil, nil)
	if IsCode(err, api.CodeUnauthorized) {
		return nil // already revoked or expired
	}
	return err
}

const labelSession = "bitwizard/v1/cli-session"

// Handover returns the vault key encrypted with a key that the caller keeps elsewhere, so
// that a later process can open the vault without the master password.
func (v *Vault) Handover(sessionKey []byte) ([]byte, error) {
	if v.key == nil {
		return nil, ErrLocked
	}
	return vaultcrypto.Seal(sessionKey, v.key, []byte(labelSession+"\x00"+v.State.UserID))
}

// Takeover opens the vault with what Handover returned.
func (v *Vault) Takeover(sessionKey, sealed []byte) error {
	key, err := vaultcrypto.Open(sessionKey, sealed, []byte(labelSession+"\x00"+v.State.UserID))
	if err != nil {
		return err
	}
	v.key = key
	return nil
}
