package backup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Efrizal-m/bitwizard/internal/api"
	"github.com/Efrizal-m/bitwizard/internal/keyring"
	"github.com/Efrizal-m/bitwizard/internal/store"
	"github.com/Efrizal-m/bitwizard/internal/vaultcrypto"
)

var ctx = context.Background()

const password = "kuda benar baterai staples"

type bench struct {
	*Runner
	t      *testing.T
	google *fakeGoogle
	now    time.Time
	user   store.User
	log    *bytes.Buffer
}

// newBench returns a runner on an empty database, with a clock that stands still.
func newBench(t *testing.T, google *fakeGoogle) *bench {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "bitwizard.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	b := &bench{t: t, google: google, now: time.Date(2027, 1, 31, 3, 0, 0, 0, time.UTC), log: &bytes.Buffer{}}
	base, cancel := context.WithCancel(ctx)
	t.Cleanup(cancel)
	cfg := Config{
		Store: st, Ring: keyring.New(vaultcrypto.NewVaultKey()), Dir: filepath.Join(dir, "backups"), Version: "test",
		Now: func() time.Time { return b.now }, Logger: slog.New(slog.NewTextHandler(b.log, nil)),
	}
	if google != nil {
		cfg.GoogleURL = google.URL
	}
	b.Runner = New(base, cfg)
	b.drive.sleep = func(ctx context.Context, _ time.Duration) error { return ctx.Err() }
	return b
}

// withAccount adds an account whose client has supplied the backup key.
func (b *bench) withAccount() *bench {
	b.t.Helper()
	kdf := vaultcrypto.NewKDFParams()
	kdf.MemKiB, kdf.Time, kdf.Threads = vaultcrypto.MinMemKiB, vaultcrypto.MinTime, 1
	keys, err := vaultcrypto.DeriveMasterKeys([]byte(password), kdf)
	if err != nil {
		b.t.Fatal(err)
	}
	b.user = store.User{ID: vaultcrypto.NewID(), Email: "budi@example.com", KDF: kdf,
		AuthHash: vaultcrypto.AuthHash(keys.Auth), WrappedVaultKey: bytes.Repeat([]byte{7}, vaultcrypto.WrappedKeySize), CreatedAt: 1}
	sealed, _ := b.Ring.Seal(keyring.BackupKey(b.user.ID), keys.Backup)
	b.must(b.Store.CreateFirstUser(ctx, b.user))
	b.must(b.Store.SetBackupKey(ctx, b.user.ID, sealed))
	return b
}

func (b *bench) must(err error) {
	b.t.Helper()
	if err != nil {
		b.t.Fatal(err)
	}
}

func (b *bench) addItem(blob string) {
	b.t.Helper()
	_, err := b.Store.CreateItem(ctx, b.user.ID, vaultcrypto.NewID(), []byte(blob), b.now.UnixMilli())
	b.must(err)
}

func (b *bench) status() *api.BackupStatus {
	b.t.Helper()
	s, err := b.Status(ctx)
	b.must(err)
	return s
}

// connect goes through the whole conversation with Google.
func (b *bench) connect() {
	b.t.Helper()
	b.google.set(func() { b.google.approval = "approved" })
	if _, err := b.ConnectDrive(ctx, clientID, clientSecret); err != nil {
		b.t.Fatal(err)
	}
	b.settle()
	if s := b.status().Drive; !s.Connected || s.Account != "budi@gmail.com" || s.Problem != "" {
		b.t.Fatalf("after connecting: %+v", s)
	}
}

// settle waits until Google has given its answer.
func (b *bench) settle() {
	b.t.Helper()
	for range 500 {
		if b.status().Drive.Pending == nil {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	b.t.Fatal("still waiting for Google")
}

func openFile(t *testing.T, data []byte) *api.Snapshot {
	t.Helper()
	f, err := vaultcrypto.ParseFile(data)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := f.Open([]byte(password))
	if err != nil {
		t.Fatal(err)
	}
	var snap api.Snapshot
	if err := json.Unmarshal(doc, &snap); err != nil {
		t.Fatal(err)
	}
	return &snap
}

func TestBackupOpensWithTheMasterPasswordAndRevealsNothingElse(t *testing.T) {
	b := newBench(t, nil).withAccount()
	b.addItem("ciphertext-of-an-item")
	b.must(b.Run(ctx))

	file, err := b.Latest()
	b.must(err)
	if file.Name != "bitwizard-2027-01-31.bitwizard" {
		t.Errorf("name = %q", file.Name)
	}
	if info, _ := os.Stat(filepath.Join(b.Dir, file.Name)); info.Mode().Perm() != 0o600 {
		t.Errorf("backup file mode = %v", info.Mode())
	}
	if strings.Contains(file.Content, "budi@example.com") {
		t.Error("the e-mail address is readable in the backup")
	}
	snap := openFile(t, []byte(file.Content))
	if snap.Account.Email != "budi@example.com" || len(snap.Items) != 1 || string(snap.Items[0].Blob) != "ciphertext-of-an-item" {
		t.Errorf("snapshot = %+v", snap)
	}
	if s := b.status(); s.LastAt != b.now.UnixMilli() || s.Size != int64(len(file.Content)) || s.Problem != "" || s.Drive.Connected {
		t.Errorf("status = %+v", s)
	}
}

func TestSchedule(t *testing.T) {
	b := newBench(t, nil)
	due := func(want bool, when string) {
		t.Helper()
		if got, err := b.due(ctx); err != nil || got != want {
			t.Errorf("%s: due = %v, %v; want %v", when, got, err, want)
		}
	}
	due(false, "without an account")
	b.withAccount()
	due(true, "with a new account")
	b.must(b.Run(ctx))
	due(false, "right after a backup")
	b.now = b.now.Add(23 * time.Hour)
	due(false, "after 23 quiet hours")
	b.now = b.now.Add(time.Hour)
	due(true, "after 24 hours")
	b.must(b.Run(ctx))
	b.addItem("new")
	due(false, "right after a change")
	b.now = b.now.Add(time.Hour)
	due(true, "an hour after a change")
	b.must(b.Run(ctx))
	b.now = b.now.Add(-48 * time.Hour)
	due(true, "after the clock was set back")
	b.now = b.now.Add(48 * time.Hour)

	// After a failure it tries again every hour, not every minute.
	b.must(os.RemoveAll(b.Dir))
	b.must(os.WriteFile(b.Dir, nil, 0o600))
	if b.Run(ctx) == nil {
		t.Fatal("a backup into a file instead of a directory succeeded")
	}
	first := b.status()
	if first.Problem != api.CodeBackupFailed || first.ProblemSince != b.now.UnixMilli() {
		t.Errorf("status after a failure: %+v", first)
	}
	due(false, "right after a failure")
	b.now = b.now.Add(time.Hour)
	due(true, "an hour after a failure")
	b.Run(ctx)
	if s := b.status(); s.ProblemSince != first.ProblemSince {
		t.Errorf("failing since %d, want the first failure at %d", s.ProblemSince, first.ProblemSince)
	}
	b.must(os.Remove(b.Dir))
	b.must(b.Run(ctx))
	if s := b.status(); s.Problem != "" || s.ProblemSince != 0 || s.ProblemMessage != "" {
		t.Errorf("a success did not clear the problem: %+v", s)
	}
}

func TestLoopRunsOnRequest(t *testing.T) {
	b := newBench(t, nil).withAccount()
	loop, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { b.Loop(loop); close(done) }()
	wait := func(rev int64) {
		t.Helper()
		for range 500 {
			if rec, _ := b.load(ctx); rec.DoneAt != 0 && rec.Rev == rev {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatalf("no backup of revision %d", rev)
	}
	wait(0)
	b.addItem("x")
	b.Soon()
	b.Soon() // must not block
	wait(1)
	stop()
	<-done
}

func TestOldFilesAreCleanedUp(t *testing.T) {
	b := newBench(t, nil).withAccount()
	b.must(os.MkdirAll(filepath.Join(b.Dir, "20270101-000000"), 0o700)) // made by the installer
	for range 10 {
		b.must(b.Run(ctx))
		b.now = b.now.Add(24 * time.Hour)
	}
	names, _ := b.localFiles()
	if len(names) != keepLocal || names[0] != "bitwizard-2027-02-09.bitwizard" || names[6] != "bitwizard-2027-02-03.bitwizard" {
		t.Errorf("kept %v", names)
	}
	if entries, _ := os.ReadDir(b.Dir); len(entries) != keepLocal+1 {
		t.Errorf("directory holds %v", entries)
	}

	day := func(s string) driveFile { return driveFile{ID: s, Name: "bitwizard-" + s + ".bitwizard"} }
	now := time.Date(2027, 3, 31, 12, 0, 0, 0, time.UTC)
	var recent []driveFile
	for i := range 40 {
		recent = append(recent, day(now.AddDate(0, 0, -i).Format("2006-01-02")))
	}
	old := outdated(recent, now)
	if len(old) != 9 || old[0].ID != "2027-02-28" {
		t.Errorf("of 40 daily files, %d are outdated: %v", len(old), old)
	}
	// Backups that stopped long ago keep their last week, and foreign files are left alone.
	stale := []driveFile{{Name: "catatan.txt"}}
	for i := range 9 {
		stale = append(stale, day(fmt.Sprintf("2026-05-%02d", i+1)))
	}
	if old := outdated(stale, now); len(old) != 2 || old[0].ID != "2026-05-02" || old[1].ID != "2026-05-01" {
		t.Errorf("of 9 stale files, outdated: %v", old)
	}
}

func TestConnectGoogleDriveAndUpload(t *testing.T) {
	g := newFakeGoogle(t)
	b := newBench(t, g).withAccount()
	b.drive.sleep = func(ctx context.Context, d time.Duration) error { return sleep(ctx, 2*time.Millisecond) }

	code, err := b.ConnectDrive(ctx, clientID, clientSecret)
	b.must(err)
	if code.UserCode != "GQVQ-JKEC" || code.URL != "https://www.google.com/device" || code.ExpiresAt != b.now.Add(30*time.Minute).UnixMilli() {
		t.Fatalf("code = %+v", code)
	}
	if s := b.status().Drive; s.Connected || s.Pending == nil {
		t.Fatalf("while waiting: %+v", s)
	}
	for { // Google first says that nobody has confirmed yet
		g.mu.Lock()
		polls := g.polls
		g.mu.Unlock()
		if polls >= 3 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	g.set(func() { g.approval = "approved" })
	b.settle()
	if s := b.status().Drive; !s.Connected || s.Account != "budi@gmail.com" {
		t.Fatalf("after approval: %+v", s)
	}

	b.must(b.Run(ctx))
	latest, _ := b.Latest()
	if got := g.inFolder(); len(got) != 1 || string(got[latest.Name]) != latest.Content {
		t.Fatalf("Drive holds %d files", len(got))
	}
	// Another backup on the same day replaces the file; the next day adds one.
	b.addItem("more")
	b.must(b.Run(ctx))
	if got := g.inFolder(); len(got) != 1 || len(openFile(t, got[latest.Name]).Items) != 1 {
		t.Fatalf("after a second backup: %d files", len(got))
	}
	b.now = b.now.Add(24 * time.Hour)
	b.must(b.Run(ctx))
	if got := g.inFolder(); len(got) != 2 {
		t.Fatalf("on the next day: %d files", len(got))
	}
	if s := b.status(); s.Drive.LastAt != b.now.UnixMilli() {
		t.Errorf("status = %+v", s)
	}

	// The user deletes the folder, first into the trash and then for good.
	var folder *gfile
	g.set(func() {
		for _, f := range g.files {
			if f.name == driveFolder {
				folder = f
			}
		}
		folder.trashed = true
	})
	b.must(b.Run(ctx))
	if len(g.inFolder()) != 1 {
		t.Error("nothing arrived after the folder was put in the trash")
	}
	g.set(func() { clear(g.files) })
	b.must(b.Run(ctx))
	if len(g.inFolder()) != 1 {
		t.Error("nothing arrived after the folder was deleted")
	}

	// Forty more days: old files go, newer ones stay. The list spans several pages.
	for range 40 {
		b.now = b.now.Add(24 * time.Hour)
		b.must(b.Run(ctx))
	}
	if got := g.inFolder(); len(got) != 31 {
		t.Errorf("after 40 days Drive holds %d files, want 31", len(got))
	}

	// A new connection finds the folder again instead of making a second one.
	b.must(b.DisconnectDrive(ctx))
	if s := b.status().Drive; s.Connected || !g.revoked {
		t.Errorf("after disconnecting: %+v, revoked %v", s, g.revoked)
	}
	b.connect()
	b.must(b.Run(ctx))
	if got := g.inFolder(); len(got) != 31 {
		t.Errorf("after connecting again Drive holds %d files, want 31", len(got))
	}

	// Neither the log nor the database shows the credentials.
	db, _ := os.ReadFile(filepath.Join(filepath.Dir(b.Dir), "bitwizard.db"))
	wal, _ := os.ReadFile(filepath.Join(filepath.Dir(b.Dir), "bitwizard.db-wal"))
	for _, secret := range []string{clientSecret, "1//refresh-token", "ya29.access", "upload_id"} {
		if strings.Contains(b.log.String(), secret) || bytes.Contains(append(db, wal...), []byte(secret)) {
			t.Errorf("%q is readable in the log or the database", secret)
		}
	}
}

func TestRefusedConnections(t *testing.T) {
	for approval, want := range map[string]string{
		"access_denied": api.CodeDriveDenied, "invalid_grant": api.CodeDriveExpired, "org_internal": api.CodeDriveFailed,
		"slow_down": api.CodeDriveExpired, // and never an answer
	} {
		t.Run(approval, func(t *testing.T) {
			g := newFakeGoogle(t)
			g.approval = approval
			b := newBench(t, g).withAccount()
			_, err := b.ConnectDrive(ctx, clientID, clientSecret)
			b.must(err)
			b.settle()
			if s := b.status().Drive; s.Connected || s.Problem != want {
				t.Errorf("status = %+v, want problem %s", s, want)
			}
			b.connect() // trying again works and clears the problem
		})
	}

	g := newFakeGoogle(t)
	b := newBench(t, g).withAccount()
	var p *Problem
	if _, err := b.ConnectDrive(ctx, "salah", clientSecret); !errors.As(err, &p) || p.Code != api.CodeDriveClient {
		t.Errorf("wrong client ID: %v", err)
	}
	_, err := b.ConnectDrive(ctx, clientID, "salah")
	b.must(err)
	b.settle()
	if s := b.status().Drive; s.Problem != api.CodeDriveClient {
		t.Errorf("wrong client secret: %+v", s)
	}
}

func TestANewAttemptReplacesThePreviousOne(t *testing.T) {
	g := newFakeGoogle(t)
	b := newBench(t, g).withAccount()
	b.drive.sleep = func(ctx context.Context, d time.Duration) error { return sleep(ctx, time.Millisecond) }
	_, err := b.ConnectDrive(ctx, clientID, "salah-ketik")
	b.must(err)
	_, err = b.ConnectDrive(ctx, clientID, clientSecret)
	b.must(err)
	g.set(func() { g.approval = "approved" })
	b.settle()
	if s := b.status().Drive; !s.Connected || s.Problem != "" {
		t.Errorf("status = %+v", s)
	}
}

func TestTroubleWithGoogleDrive(t *testing.T) {
	on := func(method, path string, times int, answer func(http.ResponseWriter)) func(http.ResponseWriter, *http.Request) bool {
		return func(w http.ResponseWriter, r *http.Request) bool {
			if times == 0 || r.Method != method || !strings.HasPrefix(r.URL.Path, path) {
				return false
			}
			times--
			answer(w)
			return true
		}
	}
	say := func(status int, reason string) func(http.ResponseWriter) {
		return func(w http.ResponseWriter) { refuse(w, status, reason, reason) }
	}
	const always = -1
	for _, tc := range []struct {
		name    string
		trouble func(http.ResponseWriter, *http.Request) bool
		want    string // "" means that the backup succeeds in the end
	}{
		{"brief server error", on("PUT", "/upload/", 2, say(503, "backendError")), ""},
		{"brief rate limit", on("GET", "/drive/v3/files", 1, say(403, "userRateLimitExceeded")), ""},
		{"lasting server error", on("POST", "/upload/", always, say(500, "internalError")), api.CodeDriveFailed},
		{"API not enabled", on("GET", "/drive/", always, say(403, "accessNotConfigured")), api.CodeDriveDisabled},
		{"storage full", on("PUT", "/upload/", always, say(403, "storageQuotaExceeded")), api.CodeDriveFull},
		{"permission left out", on("GET", "/drive/", always, say(403, "insufficientPermissions")), api.CodeDriveDenied},
		{"access withdrawn", on("POST", "/token", always, func(w http.ResponseWriter) {
			reply(w, 400, map[string]string{"error": "invalid_grant", "error_description": "Token has been expired or revoked."})
		}), api.CodeDriveRevoked},
		{"client deleted", on("POST", "/token", always, func(w http.ResponseWriter) {
			reply(w, 401, map[string]string{"error": "deleted_client"})
		}), api.CodeDriveFailed},
		{"damaged on the way", on("PUT", "/upload/", always, func(w http.ResponseWriter) {
			reply(w, 200, map[string]string{"id": "x", "size": "3", "sha256Checksum": "00"})
		}), api.CodeDriveFailed},
		{"connection cut", on("GET", "/drive/", always, func(w http.ResponseWriter) {
			c, _, _ := w.(http.Hijacker).Hijack()
			c.Close()
		}), api.CodeDriveUnreachable},
		{"upload sent elsewhere", on("POST", "/upload/", always, func(w http.ResponseWriter) {
			w.Header().Set("Location", "https://evil.example/upload")
		}), api.CodeDriveFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newFakeGoogle(t)
			b := newBench(t, g).withAccount()
			b.connect()
			g.set(func() { g.trouble = tc.trouble })
			err := b.Run(ctx)
			s := b.status()
			if (err == nil) != (tc.want == "") || s.Problem != tc.want {
				t.Fatalf("error %v, status %+v; want problem %q", err, s, tc.want)
			}
			// Whatever Google does, there is a backup on the server.
			if _, err := b.Latest(); err != nil || s.LastAt != b.now.UnixMilli() {
				t.Errorf("no local backup: %v, %+v", err, s)
			}
			g.set(func() { g.trouble = nil })
			if err := b.Run(ctx); err != nil || b.status().Problem != "" || len(g.inFolder()) != 1 {
				t.Errorf("after the trouble: %v, %+v", err, b.status())
			}
		})
	}
}

func TestRecoverOnAnotherServer(t *testing.T) {
	g := newFakeGoogle(t)
	old := newBench(t, g).withAccount()
	old.connect()
	old.addItem("one")
	secret := []byte("12345678901234567890")
	sealed, _ := old.Ring.Seal(keyring.TOTP(old.user.ID), secret)
	old.must(old.Store.EnableTOTP(ctx, old.user.ID, sealed, 9, [][]byte{[]byte("code-hash")}, 5))
	old.must(old.Store.AddAudit(ctx, store.AuditEvent{UserID: old.user.ID, Type: "account_created", At: 4}))
	old.must(old.Run(ctx))
	var file []byte
	for _, data := range g.inFolder() {
		file = data
	}

	fresh := newBench(t, g) // has a server key of its own
	fresh.must(fresh.Recover(ctx, openFile(t, file)))
	if err := fresh.Recover(ctx, openFile(t, file)); !errors.Is(err, store.ErrInitialized) {
		t.Fatalf("recovering twice: %v", err)
	}
	u, err := fresh.Store.FirstUser(ctx)
	fresh.must(err)
	if u.Email != old.user.Email || !bytes.Equal(u.AuthHash, old.user.AuthHash) || !bytes.Equal(u.WrappedVaultKey, old.user.WrappedVaultKey) || u.Rev != 1 || u.TOTPLastStep != 9 {
		t.Errorf("account = %+v", u)
	}
	if got, err := fresh.Ring.Open(keyring.TOTP(u.ID), u.TOTPSecret); err != nil || !bytes.Equal(got, secret) {
		t.Errorf("two-factor secret on the new server: %q, %v", got, err)
	}
	if n, _ := fresh.Store.CountRecoveryCodes(ctx, u.ID); n != 1 {
		t.Errorf("%d recovery codes", n)
	}
	if ev, _ := fresh.Store.ListAudit(ctx, u.ID, 10); len(ev) != 1 {
		t.Errorf("audit log = %+v", ev)
	}
	if items, _, _ := fresh.Store.ItemsSince(ctx, u.ID, 0); len(items) != 1 || string(items[0].Blob) != "one" {
		t.Errorf("items = %+v", items)
	}
	// Google Drive stays connected. Backups go on once a client has supplied the key.
	if s := fresh.status(); !s.Drive.Connected || s.Drive.Account != "budi@gmail.com" {
		t.Errorf("status = %+v", s)
	}
	var p *Problem
	if err := fresh.Run(ctx); !errors.As(err, &p) || p.Code != api.CodeBackupNoKey {
		t.Errorf("backup without a key: %v", err)
	}
	if due, _ := fresh.due(ctx); due {
		t.Error("a backup is due although it cannot be made")
	}
	if !slices.Contains(g.requests, "POST /device/code") {
		t.Error("control check failed: the fake was not used")
	}
}
