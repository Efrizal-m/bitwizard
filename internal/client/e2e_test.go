//go:build !js

package client

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Efrizal-m/bitwizard/internal/api"
	"github.com/Efrizal-m/bitwizard/internal/backup"
	"github.com/Efrizal-m/bitwizard/internal/keyring"
	"github.com/Efrizal-m/bitwizard/internal/notify"
	"github.com/Efrizal-m/bitwizard/internal/server"
	"github.com/Efrizal-m/bitwizard/internal/store"
	"github.com/Efrizal-m/bitwizard/internal/totp"
	"github.com/Efrizal-m/bitwizard/internal/vaultcrypto"
)

// These tests run the real server, store and client against each other over HTTP.

const (
	testEmail    = "budi@example.com"
	testPassword = "kuda benar baterai staples"
)

func init() {
	// The weakest parameters the client accepts keep the suite fast.
	newKDF = func() vaultcrypto.KDFParams {
		p := vaultcrypto.NewKDFParams()
		p.MemKiB, p.Time, p.Threads = vaultcrypto.MinMemKiB, vaultcrypto.MinTime, 1
		return p
	}
}

var ctx = context.Background()

var noFactor api.SecondFactor

func typed(code string) api.SecondFactor { return api.SecondFactor{Code: code} }

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) Bytes() []byte {
	l.mu.Lock()
	defer l.mu.Unlock()
	return bytes.Clone(l.b.Bytes())
}

type env struct {
	t       *testing.T
	ts      *httptest.Server
	srv     *server.Server
	st      *store.Store
	backups *backup.Runner
	notices *notify.Notifier
	dir     string // the server's data directory
	dbPath  string
	logs    *lockedBuffer
	clock   *clock
	token   string
}

func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{t: t, logs: &lockedBuffer{}, clock: &clock{t: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)}}
	e.dir = t.TempDir()
	e.dbPath = filepath.Join(e.dir, "vault.db")
	var err error
	if e.st, err = store.Open(e.dbPath); err != nil {
		t.Fatal(err)
	}
	ring, err := keyring.Load(filepath.Join(e.dir, "server.key"))
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewJSONHandler(e.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	e.backups = backup.New(t.Context(), backup.Config{
		Store: e.st, Ring: ring, Dir: filepath.Join(e.dir, "backups"), Logger: logger, Version: "test", Now: e.clock.Now,
	})
	e.notices = notify.New(t.Context(), notify.Config{Store: e.st, Ring: ring, Backups: e.backups.Status, Logger: logger, Now: e.clock.Now})
	e.srv, err = server.New(ctx, server.Config{
		Store: e.st, Ring: ring, Backup: e.backups, Notify: e.notices, Version: "test", Now: e.clock.Now, Logger: logger,
	})
	if err != nil {
		t.Fatal(err)
	}
	if e.token, err = e.srv.NewSetupToken(ctx); err != nil || e.token == "" {
		t.Fatalf("setup token: %q, %v", e.token, err)
	}
	e.ts = httptest.NewServer(e.srv.Handler())
	t.Cleanup(func() { e.ts.Close(); e.st.Close() })
	return e
}

func (e *env) api() *API {
	e.t.Helper()
	a, err := NewAPI(e.ts.URL, false)
	if err != nil {
		e.t.Fatal(err)
	}
	return a
}

func (e *env) setup() {
	e.t.Helper()
	if err := Setup(ctx, e.api(), testEmail, testPassword, e.token); err != nil {
		e.t.Fatalf("setup: %v", err)
	}
}

func (e *env) login(device string) *Vault {
	e.t.Helper()
	v, err := Login(ctx, e.api(), testEmail, testPassword, noFactor, device)
	if err != nil {
		e.t.Fatalf("login %s: %v", device, err)
	}
	return v
}

func mustSync(t *testing.T, v *Vault) {
	t.Helper()
	if _, err := v.Sync(ctx); err != nil {
		t.Fatalf("sync: %v", err)
	}
}

func names(t *testing.T, v *Vault, trash bool) string {
	t.Helper()
	entries, err := v.Entries(trash)
	if err != nil {
		t.Fatalf("entries: %v", err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name)
	}
	return strings.Join(out, ",")
}

func TestSetupHappensOnceAndNeedsTheToken(t *testing.T) {
	e := newEnv(t)
	if st, err := e.api().Status(ctx); err != nil || st.Initialized {
		t.Fatalf("fresh server status = %+v, %v", st, err)
	}
	if err := Setup(ctx, e.api(), testEmail, testPassword, "wrong-token"); !IsCode(err, api.CodeUnauthorized) {
		t.Fatalf("setup with a wrong token: %v", err)
	}
	e.setup()
	if st, _ := e.api().Status(ctx); !st.Initialized {
		t.Fatal("server not initialised after setup")
	}
	if err := Setup(ctx, e.api(), "lain@example.com", testPassword, e.token); !IsCode(err, api.CodeInitialized) {
		t.Fatalf("second setup: %v", err)
	}
	if tok, err := e.srv.NewSetupToken(ctx); err != nil || tok != "" {
		t.Fatalf("setup token issued after setup: %q, %v", tok, err)
	}
}

func TestTwoDevicesSyncEditAndConflict(t *testing.T) {
	e := newEnv(t)
	e.setup()
	laptop, phone := e.login("laptop"), e.login("phone")

	mail, err := laptop.Add(ctx, ItemData{Name: "Email", Username: "budi", Password: "pw-1", URIs: []string{"https://mail.example"}, Tags: []string{"pribadi"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := laptop.Add(ctx, ItemData{Type: TypeNote, Name: "Catatan", Notes: "isi rahasia"}); err != nil {
		t.Fatal(err)
	}

	// The phone sees and decrypts what the laptop stored.
	mustSync(t, phone)
	if got := names(t, phone, false); got != "Catatan,Email" {
		t.Fatalf("phone sees %q", got)
	}
	onPhone, err := phone.Find("email", false)
	if err != nil || onPhone.Password != "pw-1" || onPhone.Username != "budi" || onPhone.Tags[0] != "pribadi" {
		t.Fatalf("phone copy = %+v, %v", onPhone, err)
	}

	// The phone edits; the laptop, which has not synced, then edits the old version.
	d := onPhone.ItemData
	d.Password = "pw-from-phone"
	if _, err := phone.Update(ctx, mail.ID, d); err != nil {
		t.Fatal(err)
	}
	stale := mail.ItemData
	stale.Password = "pw-from-laptop"
	if _, err := laptop.Update(ctx, mail.ID, stale); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale update: err = %v, want ErrConflict", err)
	}
	// Nothing was overwritten, and the laptop now holds the phone's version.
	cur, err := laptop.Find(mail.ID, false)
	if err != nil || cur.Password != "pw-from-phone" {
		t.Fatalf("laptop after conflict = %+v, %v", cur, err)
	}
	merged := cur.ItemData
	merged.Password = "pw-from-laptop"
	if _, err := laptop.Update(ctx, mail.ID, merged); err != nil {
		t.Fatalf("retry after conflict: %v", err)
	}
	mustSync(t, phone)
	if got, _ := phone.Find(mail.ID, false); got.Password != "pw-from-laptop" {
		t.Fatalf("phone after laptop's retry: %+v", got)
	}

	// Trash, restore and purge travel between devices too.
	if err := phone.Trash(ctx, mail.ID); err != nil {
		t.Fatal(err)
	}
	mustSync(t, laptop)
	if got := names(t, laptop, false); got != "Catatan" {
		t.Fatalf("laptop after trash sees %q", got)
	}
	if got := names(t, laptop, true); got != "Catatan,Email" {
		t.Fatalf("laptop trash view sees %q", got)
	}
	if _, err := laptop.Update(ctx, mail.ID, merged); !IsCode(err, api.CodeTrashed) {
		t.Fatalf("edit of a trashed item: %v", err)
	}
	if err := laptop.Restore(ctx, mail.ID); err != nil {
		t.Fatal(err)
	}
	if err := laptop.Purge(ctx, mail.ID); err != nil {
		t.Fatal(err)
	}
	mustSync(t, phone)
	if got := names(t, phone, true); got != "Catatan" {
		t.Fatalf("phone after purge sees %q", got)
	}
	if n, err := phone.Sync(ctx); err != nil || n != 0 {
		t.Fatalf("idle sync returned %d changes, %v", n, err)
	}
}

func TestWrongPasswordIsRejectedThenThrottled(t *testing.T) {
	e := newEnv(t)
	e.setup()
	for i := 0; i < 5; i++ {
		if _, err := Login(ctx, e.api(), testEmail, "salah salah salah", noFactor, "x"); !IsCode(err, api.CodeUnauthorized) {
			t.Fatalf("attempt %d: %v", i+1, err)
		}
	}
	// Locked out now, even with the right password.
	_, err := Login(ctx, e.api(), testEmail, testPassword, noFactor, "x")
	var ae *APIError
	if !errors.As(err, &ae) || ae.Code != api.CodeRateLimited || ae.RetryAfter < 1 {
		t.Fatalf("after five failures: %v", err)
	}
	e.clock.Advance(61 * time.Second)
	if _, err := Login(ctx, e.api(), testEmail, testPassword, noFactor, "x"); err != nil {
		t.Fatalf("login after the lockout expired: %v", err)
	}
	// Unknown accounts fail the same way as wrong passwords.
	if _, err := Login(ctx, e.api(), "siapa@example.com", testPassword, noFactor, "x"); !IsCode(err, api.CodeUnauthorized) {
		t.Fatalf("unknown account: %v", err)
	}
}

func TestPreloginDoesNotRevealAccounts(t *testing.T) {
	e := newEnv(t)
	e.setup()
	ask := func(email string) api.PreloginResponse {
		var out api.PreloginResponse
		if err := e.api().do(ctx, http.MethodPost, api.Prefix+"/auth/prelogin", api.PreloginRequest{Email: email}, &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	a, b, other := ask("hantu@example.com"), ask("hantu@example.com"), ask("lain@example.com")
	if a.KDF.Validate() != nil || !bytes.Equal(a.KDF.Salt, b.KDF.Salt) || bytes.Equal(a.KDF.Salt, other.KDF.Salt) {
		t.Fatalf("fake parameters must be valid, stable per email and distinct across emails: %+v %+v %+v", a, b, other)
	}
}

func TestClientRefusesWeakKDFFromServer(t *testing.T) {
	loginReached := false
	hostile := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/auth/prelogin") {
			json.NewEncoder(w).Encode(api.PreloginResponse{KDF: vaultcrypto.KDFParams{
				Alg: vaultcrypto.AlgArgon2id, MemKiB: 8, Time: 1, Threads: 1, Salt: make([]byte, 16),
			}})
			return
		}
		loginReached = true
	}))
	defer hostile.Close()
	a, _ := NewAPI(hostile.URL, false)
	if _, err := Login(ctx, a, testEmail, testPassword, noFactor, "x"); err == nil || !strings.Contains(err.Error(), "refusing") {
		t.Fatalf("login against a server asking for a weak KDF: %v", err)
	}
	if loginReached {
		t.Fatal("client sent an authentication key derived with weak parameters")
	}
}

func TestChangePasswordKeepsItemsAndRevokesOtherSessions(t *testing.T) {
	e := newEnv(t)
	e.setup()
	laptop, phone := e.login("laptop"), e.login("phone")
	if _, err := laptop.Add(ctx, ItemData{Name: "Bank", Password: "pin-123456"}); err != nil {
		t.Fatal(err)
	}
	const next = "kata sandi baru yang panjang"
	if err := laptop.ChangePassword(ctx, "bukan password lama", next); !errors.Is(err, ErrWrongPassword) {
		t.Fatalf("change with a wrong current password: %v", err)
	}
	if err := laptop.ChangePassword(ctx, testPassword, next); err != nil {
		t.Fatal(err)
	}
	if _, err := phone.Sync(ctx); !IsCode(err, api.CodeUnauthorized) {
		t.Fatalf("other session after a password change: %v", err)
	}
	mustSync(t, laptop) // the session that made the change stays valid
	if _, err := Login(ctx, e.api(), testEmail, testPassword, noFactor, "x"); !IsCode(err, api.CodeUnauthorized) {
		t.Fatalf("login with the old password: %v", err)
	}
	fresh, err := Login(ctx, e.api(), testEmail, next, noFactor, "tablet")
	if err != nil {
		t.Fatal(err)
	}
	mustSync(t, fresh)
	if got, err := fresh.Find("Bank", false); err != nil || got.Password != "pin-123456" {
		t.Fatalf("item after password change = %+v, %v", got, err)
	}
	// The laptop's saved state unlocks with the new password only.
	offline := Open(nil, laptop.State)
	if err := offline.Unlock(testPassword); !errors.Is(err, ErrWrongPassword) {
		t.Fatalf("unlock with the old password: %v", err)
	}
	if err := offline.Unlock(next); err != nil {
		t.Fatal(err)
	}
}

func TestSessionsCanBeListedAndRevoked(t *testing.T) {
	e := newEnv(t)
	e.setup()
	laptop, phone := e.login("laptop"), e.login("phone")
	list, err := laptop.API.Sessions(ctx)
	if err != nil || len(list) != 2 {
		t.Fatalf("sessions = %+v, %v", list, err)
	}
	for _, s := range list {
		if s.Current != (s.DeviceName == "laptop") {
			t.Errorf("session %q current = %v", s.DeviceName, s.Current)
		}
	}
	if err := laptop.API.RevokeSession(ctx, phone.State.SessionID); err != nil {
		t.Fatal(err)
	}
	if _, err := phone.Sync(ctx); !IsCode(err, api.CodeUnauthorized) {
		t.Fatalf("revoked session still works: %v", err)
	}
	if err := laptop.Logout(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := laptop.Sync(ctx); !IsCode(err, api.CodeUnauthorized) {
		t.Fatalf("session works after logout: %v", err)
	}

	// Sessions expire after 30 idle days.
	idle := e.login("idle")
	e.clock.Advance(31 * 24 * time.Hour)
	if _, err := idle.Sync(ctx); !IsCode(err, api.CodeUnauthorized) {
		t.Fatalf("session still valid after 31 idle days: %v", err)
	}
	events, err := e.login("audit").API.Audit(ctx, 50)
	if err != nil || len(events) < 5 {
		t.Fatalf("audit log = %d events, %v", len(events), err)
	}
}

func TestSavedStateWorksOfflineAndIsPrivate(t *testing.T) {
	e := newEnv(t)
	e.setup()
	v := e.login("laptop")
	if _, err := v.Add(ctx, ItemData{Name: "Wifi", Password: "rumah-12345"}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "sub", "state.json")
	if err := v.State.Save(path); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Errorf("state file mode = %v, want 0600", fi.Mode().Perm())
	}
	raw, _ := os.ReadFile(path)
	if bytes.Contains(raw, []byte("rumah-12345")) || bytes.Contains(raw, []byte("Wifi")) {
		t.Fatal("state file contains plaintext")
	}

	e.ts.Close() // the server is gone
	st, err := LoadState(path)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := NewAPI(st.Server, false)
	offline := Open(a, st)
	if _, err := offline.Entries(false); !errors.Is(err, ErrLocked) {
		t.Fatalf("locked vault returned entries: %v", err)
	}
	if err := offline.Unlock("password yang salah"); !errors.Is(err, ErrWrongPassword) {
		t.Fatalf("unlock with a wrong password: %v", err)
	}
	if err := offline.Unlock(testPassword); err != nil {
		t.Fatal(err)
	}
	if got, err := offline.Find("wifi", false); err != nil || got.Password != "rumah-12345" {
		t.Fatalf("offline read = %+v, %v", got, err)
	}
	if _, err := offline.Sync(ctx); !IsUnreachable(err) {
		t.Fatalf("sync against a stopped server: %v", err)
	}
	if _, err := LoadState(filepath.Join(t.TempDir(), "none.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing state: %v", err)
	}
}

func TestSwappedCiphertextIsDetected(t *testing.T) {
	e := newEnv(t)
	e.setup()
	v := e.login("laptop")
	a, _ := v.Add(ctx, ItemData{Name: "A", Password: "secret-a"})
	b, _ := v.Add(ctx, ItemData{Name: "B", Password: "secret-b"})

	// A server that swaps the ciphertext of two items must not go unnoticed.
	ia, ib := v.State.Items[a.ID], v.State.Items[b.ID]
	ia.Blob, ib.Blob = ib.Blob, ia.Blob
	v.State.Items[a.ID], v.State.Items[b.ID] = ia, ib
	entries, err := v.Entries(false)
	if err == nil || len(entries) != 0 {
		t.Fatalf("swapped ciphertexts decrypted: %+v, %v", entries, err)
	}
}

func TestServerRollbackTriggersFullResync(t *testing.T) {
	e := newEnv(t)
	e.setup()
	v := e.login("laptop")
	v.Add(ctx, ItemData{Name: "Satu"})
	mustSync(t, v)
	// Pretend this device had seen more history than the server now has, as happens
	// when the server is restored from an older backup.
	v.State.LastRev += 10
	v.State.Items["feedfacefeedfacefeedfacefeedface"] = api.Item{ID: "feedfacefeedfacefeedfacefeedface", Rev: 9}
	mustSync(t, v)
	if got := names(t, v, true); got != "Satu" || v.State.LastRev != 1 {
		t.Fatalf("after rollback: items %q, last rev %d", got, v.State.LastRev)
	}
	// An item that this device added after its last sync can be lost as well.
	if _, err := v.Add(ctx, ItemData{Name: "Dua"}); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite3", "file:"+e.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`DELETE FROM items WHERE rev = 2; UPDATE users SET rev = 1`); err != nil {
		t.Fatal(err)
	}
	mustSync(t, v)
	if got := names(t, v, true); got != "Satu" || v.State.LastRev != 1 {
		t.Fatalf("after losing the newest item: items %q, last rev %d", got, v.State.LastRev)
	}
}

func TestPlaintextNeverReachesTheServer(t *testing.T) {
	e := newEnv(t)
	canaries := map[string]string{
		"master password": "canary-master-PASSWORD-7731",
		"new password":    "canary-new-MASTER-pass-4409",
		"item name":       "canary-name-5520",
		"username":        "canary-user-9917",
		"item password":   "canary-secret-3146",
		"notes":           "canary-notes-8802",
		"uri":             "canary-uri-6675.example",
		"tag":             "canary-tag-1203",
		"field":           "canary-field-2290",
		"totp":            "CANARYTOTPJBSWY3DP",
		"imported":        "canary-import-5501",
		"file name":       "canary-file-6038.txt",
		"file content":    "canary-content-1187",
	}
	if err := Setup(ctx, e.api(), testEmail, canaries["master password"], e.token); err != nil {
		t.Fatal(err)
	}
	v, err := Login(ctx, e.api(), testEmail, canaries["master password"], noFactor, "laptop")
	if err != nil {
		t.Fatal(err)
	}
	item := ItemData{
		Name: canaries["item name"], Username: canaries["username"], Password: canaries["item password"],
		Notes: canaries["notes"], URIs: []string{"https://" + canaries["uri"]}, Tags: []string{canaries["tag"]},
		TOTP: canaries["totp"], Fields: []Field{{Name: "pin", Value: canaries["field"], Hidden: true}},
	}
	added, err := v.Add(ctx, item)
	if err != nil {
		t.Fatal(err)
	}
	item.Favorite = true
	if _, err := v.Update(ctx, added.ID, item); err != nil {
		t.Fatal(err)
	}
	attach(t, v, added.ID, canaries["file name"], []byte(canaries["file content"]))
	keys, _ := vaultcrypto.DeriveMasterKeys([]byte(canaries["master password"]), v.State.KDF)
	mustSync(t, v) // supplies the key for backups
	im, err := v.ReadImport([]byte("name,url,username,password,note\nSitus,https://example.com,budi,"+canaries["imported"]+",\n"), "")
	if err != nil {
		t.Fatal(err)
	}
	if n, err := v.Import(ctx, im, sender(v)); err != nil || n != 1 {
		t.Fatalf("import: %d, %v", n, err)
	}
	secret, _ := v.NewTwoFactorSecret()
	recovery, err := v.EnableTwoFactor(ctx, canaries["master password"], secret, totp.Code(secret, totp.Step(e.clock.Now())), noFactor)
	if err != nil {
		t.Fatal(err)
	}
	if s, err := v.API.BackupNow(ctx); err != nil || s.Problem != "" {
		t.Fatalf("backup: %+v, %v", s, err)
	}
	if err := v.ChangePassword(ctx, canaries["master password"], canaries["new password"]); err != nil {
		t.Fatal(err)
	}
	mustSync(t, v)
	if err := v.Trash(ctx, added.ID); err != nil {
		t.Fatal(err)
	}

	// Collect everything the server has persisted or logged.
	var disk []byte
	for _, suffix := range []string{"", "-wal", "-shm"} {
		raw, err := os.ReadFile(e.dbPath + suffix)
		if err != nil && suffix == "" {
			t.Fatal(err)
		}
		disk = append(disk, raw...)
	}
	name, _, err := e.backups.Latest()
	if err != nil {
		t.Fatal(err)
	}
	file, err := os.ReadFile(filepath.Join(e.dir, "backups", name))
	if err != nil {
		t.Fatal(err)
	}
	// Unlike the database, a backup does not even show whose it is.
	if bytes.Contains(file, []byte(testEmail)) || !bytes.Contains(file, []byte(`"format":"bitwizard-backup"`)) {
		t.Error("the backup is not encrypted as a whole")
	}
	disk = append(disk, file...)
	logs := e.logs.Bytes()
	if !bytes.Contains(disk, []byte(testEmail)) || !bytes.Contains(logs, []byte(`"path":"/api/v1/items"`)) {
		t.Fatal("control check failed: the scan is not looking at the server's database and log")
	}
	forbidden := map[string][]byte{
		"auth key (raw)":         keys.Auth,
		"auth key (base64)":      []byte(base64.StdEncoding.EncodeToString(keys.Auth)),
		"key-encryption key":     keys.KEK,
		"backup key":             keys.Backup,
		"two-factor secret":      secret,
		"two-factor secret text": []byte(totp.Encode(secret)),
		"recovery code":          []byte(recovery[0]),
		"recovery code, bare":    []byte(strings.ReplaceAll(recovery[0], "-", "")),
		"session token":          []byte(v.State.SessionToken),
		"setup token":            []byte(e.token),
		"item ciphertext in log": []byte(base64.StdEncoding.EncodeToString(v.State.Items[added.ID].Blob)[:40]),
	}
	for name, c := range canaries {
		forbidden[name] = []byte(c)
	}
	for name, needle := range forbidden {
		if name != "item ciphertext in log" && bytes.Contains(disk, needle) {
			t.Errorf("%s found in the server's database files", name)
		}
		if bytes.Contains(logs, needle) {
			t.Errorf("%s found in the server's log", name)
		}
	}
}
