package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/Efrizal-m/bitwizard/internal/vaultcrypto"
)

var ctx = context.Background()

func open(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "vault.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func addUser(t *testing.T, s *Store) User {
	t.Helper()
	u := User{ID: vaultcrypto.NewID(), Email: "budi@example.com", KDF: vaultcrypto.NewKDFParams(),
		AuthHash: []byte("auth-hash"), WrappedVaultKey: []byte("wrapped"), CreatedAt: 1000}
	if err := s.CreateFirstUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	return u
}

func TestOpenIsIdempotentAndRejectsNewerSchema(t *testing.T) {
	path := filepath.Join(t.TempDir(), "odd name ?#%.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetMeta(ctx, "k", []byte("v")); err != nil {
		t.Fatal(err)
	}
	s.Close()

	s, err = Open(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if v, err := s.GetMeta(ctx, "k"); err != nil || string(v) != "v" {
		t.Fatalf("meta after reopen = %q, %v", v, err)
	}
	if _, err := s.db.Exec(`PRAGMA user_version = 999`); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if _, err := Open(path); err == nil {
		t.Fatal("opened a database with a newer schema version")
	}
}

func TestMeta(t *testing.T) {
	s := open(t)
	if _, err := s.GetMeta(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
	s.SetMeta(ctx, "a", []byte{1})
	s.SetMeta(ctx, "a", []byte{2})
	if v, _ := s.GetMeta(ctx, "a"); !bytes.Equal(v, []byte{2}) {
		t.Fatalf("value = %v", v)
	}
	s.DeleteMeta(ctx, "a")
	if _, err := s.GetMeta(ctx, "a"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("after delete: %v", err)
	}
}

func TestUpdateMetaLosesNoChange(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.db")
	var stores [2]*Store // as when a command runs next to the server
	for i := range stores {
		s, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		stores[i] = s
	}
	var wg sync.WaitGroup
	for i := range 40 {
		wg.Go(func() {
			err := stores[i%2].UpdateMeta(ctx, "count", func(old []byte) ([]byte, error) { return append(old, 'x'), nil })
			if err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if v, _ := stores[0].GetMeta(ctx, "count"); len(v) != 40 {
		t.Errorf("%d of 40 changes are left", len(v))
	}
	refuse := errors.New("no")
	if err := stores[0].UpdateMeta(ctx, "count", func([]byte) ([]byte, error) { return nil, refuse }); !errors.Is(err, refuse) {
		t.Errorf("err = %v", err)
	}
	if v, _ := stores[1].GetMeta(ctx, "count"); len(v) != 40 {
		t.Errorf("a refused change left %q", v)
	}
}

func TestOnlyOneAccount(t *testing.T) {
	s := open(t)
	u := addUser(t, s)
	other := u
	other.ID, other.Email = vaultcrypto.NewID(), "lain@example.com"
	if err := s.CreateFirstUser(ctx, other); !errors.Is(err, ErrInitialized) {
		t.Fatalf("second account: err = %v, want ErrInitialized", err)
	}
	got, err := s.UserByEmail(ctx, u.Email)
	if err != nil || got.ID != u.ID || got.KDF.MemKiB != u.KDF.MemKiB || !bytes.Equal(got.KDF.Salt, u.KDF.Salt) {
		t.Fatalf("UserByEmail = %+v, %v", got, err)
	}
	if _, err := s.UserByEmail(ctx, "lain@example.com"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown email: %v", err)
	}
}

func TestItemRevisions(t *testing.T) {
	s := open(t)
	u := addUser(t, s)
	a, b := vaultcrypto.NewID(), vaultcrypto.NewID()

	ia, err := s.CreateItem(ctx, u.ID, NewItem{ID: a, Blob: []byte("a1")}, 10)
	if err != nil || ia.Rev != 1 {
		t.Fatalf("create a: %+v, %v", ia, err)
	}
	ib, _ := s.CreateItem(ctx, u.ID, NewItem{ID: b, Blob: []byte("b1")}, 11)
	if ib.Rev != 2 {
		t.Fatalf("second item rev = %d, want 2", ib.Rev)
	}
	if _, err := s.CreateItem(ctx, u.ID, NewItem{ID: a, Blob: []byte("dup")}, 12); !errors.Is(err, ErrExists) {
		t.Fatalf("duplicate ID: %v", err)
	}

	// A stale revision is refused and the current item comes back for the caller to merge.
	ia2, err := s.UpdateItem(ctx, u.ID, a, []byte("a2"), nil, ia.Rev, 20)
	if err != nil || ia2.Rev != 3 || ia2.UpdatedAt != 20 || ia2.CreatedAt != 10 {
		t.Fatalf("update: %+v, %v", ia2, err)
	}
	cur, err := s.UpdateItem(ctx, u.ID, a, []byte("stale"), nil, ia.Rev, 21)
	if !errors.Is(err, ErrConflict) || cur == nil || cur.Rev != 3 || string(cur.Blob) != "a2" {
		t.Fatalf("stale update: %+v, %v", cur, err)
	}
	if _, err := s.UpdateItem(ctx, u.ID, vaultcrypto.NewID(), []byte("x"), nil, 1, 22); !errors.Is(err, ErrNotFound) {
		t.Fatalf("update of unknown item: %v", err)
	}

	// Trash, then edits are refused until restored. Repeating a trash is a no-op.
	tr, err := s.TrashItem(ctx, u.ID, a, 3, 30)
	if err != nil || tr.Rev != 4 || tr.DeletedAt == nil || *tr.DeletedAt != 30 {
		t.Fatalf("trash: %+v, %v", tr, err)
	}
	if again, err := s.TrashItem(ctx, u.ID, a, 4, 31); err != nil || again.Rev != 4 {
		t.Fatalf("second trash: %+v, %v", again, err)
	}
	if _, err := s.UpdateItem(ctx, u.ID, a, []byte("x"), nil, 4, 32); !errors.Is(err, ErrTrashed) {
		t.Fatalf("update in trash: %v", err)
	}
	re, err := s.RestoreItem(ctx, u.ID, a, 4, 33)
	if err != nil || re.Rev != 5 || re.DeletedAt != nil {
		t.Fatalf("restore: %+v, %v", re, err)
	}

	// Purge leaves a tombstone without ciphertext.
	pu, err := s.PurgeItem(ctx, u.ID, b, 2, 40)
	if err != nil || pu.Rev != 6 || pu.Blob != nil || pu.PurgedAt == nil {
		t.Fatalf("purge: %+v, %v", pu, err)
	}
	if _, err := s.UpdateItem(ctx, u.ID, b, []byte("x"), nil, 6, 41); !errors.Is(err, ErrNotFound) {
		t.Fatalf("update of purged item: %v", err)
	}

	all, latest, err := s.ItemsSince(ctx, u.ID, 0)
	if err != nil || latest != 6 || len(all) != 2 || all[0].ID != a || all[1].ID != b || all[1].PurgedAt == nil {
		t.Fatalf("ItemsSince(0) = %+v, latest %d, %v", all, latest, err)
	}
	if delta, _, _ := s.ItemsSince(ctx, u.ID, 5); len(delta) != 1 || delta[0].ID != b {
		t.Fatalf("ItemsSince(5) = %+v", delta)
	}
	if none, latest, _ := s.ItemsSince(ctx, u.ID, 6); len(none) != 0 || latest != 6 {
		t.Fatalf("ItemsSince(latest) = %+v, %d", none, latest)
	}
}

func TestPurgeTrashedBefore(t *testing.T) {
	s := open(t)
	u := addUser(t, s)
	old, recent, kept := vaultcrypto.NewID(), vaultcrypto.NewID(), vaultcrypto.NewID()
	s.CreateItem(ctx, u.ID, NewItem{ID: old, Blob: []byte("old")}, 1)
	s.CreateItem(ctx, u.ID, NewItem{ID: recent, Blob: []byte("recent")}, 2)
	s.CreateItem(ctx, u.ID, NewItem{ID: kept, Blob: []byte("kept")}, 3)
	s.TrashItem(ctx, u.ID, old, 1, 100)
	s.TrashItem(ctx, u.ID, recent, 2, 900)

	n, err := s.PurgeTrashedBefore(ctx, 500, 1000)
	if err != nil || n != 1 {
		t.Fatalf("purged %d, %v; want 1", n, err)
	}
	items, _, _ := s.ItemsSince(ctx, u.ID, 0)
	state := map[string]Item{}
	for _, it := range items {
		state[it.ID] = it
	}
	if state[old].PurgedAt == nil || state[old].Blob != nil {
		t.Errorf("old trashed item not purged: %+v", state[old])
	}
	if state[recent].PurgedAt != nil || string(state[recent].Blob) != "recent" {
		t.Errorf("recently trashed item purged: %+v", state[recent])
	}
	if state[kept].DeletedAt != nil || string(state[kept].Blob) != "kept" {
		t.Errorf("live item touched: %+v", state[kept])
	}
	if n, _ := s.PurgeTrashedBefore(ctx, 500, 1001); n != 0 {
		t.Errorf("second run purged %d", n)
	}
}

func TestSessionsAndCredentialChange(t *testing.T) {
	s := open(t)
	u := addUser(t, s)
	mk := func(id string, expires int64) Session {
		x := Session{ID: id, UserID: u.ID, TokenHash: []byte("hash-" + id), DeviceName: id,
			CreatedAt: 1, LastSeenAt: 1, ExpiresAt: expires, IP: "127.0.0.1", UserAgent: "test"}
		if err := s.CreateSession(ctx, x); err != nil {
			t.Fatal(err)
		}
		return x
	}
	a, b, expired := mk("a", 1000), mk("b", 1000), mk("old", 50)

	if got, err := s.SessionByTokenHash(ctx, a.TokenHash, 100); err != nil || got.ID != "a" {
		t.Fatalf("lookup: %+v, %v", got, err)
	}
	if _, err := s.SessionByTokenHash(ctx, expired.TokenHash, 100); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired session returned: %v", err)
	}
	if list, _ := s.ListSessions(ctx, u.ID, 100); len(list) != 2 {
		t.Fatalf("listed %d sessions, want 2", len(list))
	}
	s.TouchSession(ctx, "a", 200, 2000)
	if got, _ := s.SessionByTokenHash(ctx, a.TokenHash, 1500); got == nil || got.LastSeenAt != 200 {
		t.Fatalf("touch did not extend session: %+v", got)
	}

	// Changing credentials keeps the caller's session and drops the rest.
	kdf := vaultcrypto.NewKDFParams()
	if err := s.UpdateCredentials(ctx, u.ID, kdf, []byte("new-hash"), []byte("new-wrapped"), []byte("new-backup"), 300, "a"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SessionByTokenHash(ctx, b.TokenHash, 100); !errors.Is(err, ErrNotFound) {
		t.Fatalf("other session survived a credential change: %v", err)
	}
	got, _ := s.UserByID(ctx, u.ID)
	if string(got.AuthHash) != "new-hash" || string(got.WrappedVaultKey) != "new-wrapped" || string(got.BackupKey) != "new-backup" ||
		!bytes.Equal(got.KDF.Salt, kdf.Salt) || got.UpdatedAt != 300 {
		t.Fatalf("credentials not replaced: %+v", got)
	}

	if ok, _ := s.DeleteSession(ctx, u.ID, "a"); !ok {
		t.Fatal("DeleteSession reported nothing deleted")
	}
	if ok, _ := s.DeleteSession(ctx, u.ID, "a"); ok {
		t.Fatal("DeleteSession deleted twice")
	}
}

func TestAudit(t *testing.T) {
	s := open(t)
	u := addUser(t, s)
	for i, typ := range []string{"login_failed", "login_success", "password_changed"} {
		if err := s.AddAudit(ctx, AuditEvent{UserID: u.ID, Type: typ, At: int64(i), IP: "::1", UserAgent: "t"}); err != nil {
			t.Fatal(err)
		}
	}
	s.AddAudit(ctx, AuditEvent{UserID: "", Type: "login_failed", At: 9, IP: "::1", UserAgent: "t", Detail: "unknown account"})
	ev, err := s.ListAudit(ctx, u.ID, 2)
	if err != nil || len(ev) != 2 || ev[0].Type != "password_changed" || ev[1].Type != "login_success" {
		t.Fatalf("ListAudit = %+v, %v", ev, err)
	}
	// Pruning keeps the newest events only: of the four rows, the last two survive.
	if err := s.PruneAudit(ctx, 2); err != nil {
		t.Fatal(err)
	}
	if left, _ := s.ListAudit(ctx, u.ID, 10); len(left) != 1 || left[0].Type != "password_changed" {
		t.Fatalf("after pruning: %+v", left)
	}
}

func TestCreateItemsIsAllOrNothing(t *testing.T) {
	s := open(t)
	u := addUser(t, s)
	if _, err := s.CreateItem(ctx, u.ID, NewItem{ID: "taken", Blob: []byte("x")}, 5); err != nil {
		t.Fatal(err)
	}
	batch := []NewItem{{ID: "one", Blob: []byte("1")}, {ID: "two", Blob: []byte("2")}, {ID: "taken", Blob: []byte("3")}}
	if _, err := s.CreateItems(ctx, u.ID, batch, 6); !errors.Is(err, ErrExists) {
		t.Fatalf("batch with a taken ID: %v", err)
	}
	if items, latest, _ := s.ItemsSince(ctx, u.ID, 0); len(items) != 1 || latest != 1 {
		t.Fatalf("a failed batch left %d items at revision %d", len(items), latest)
	}
	made, err := s.CreateItems(ctx, u.ID, batch[:2], 7)
	if err != nil || len(made) != 2 || made[0].Rev != 2 || made[1].Rev != 3 {
		t.Fatalf("batch = %+v, %v", made, err)
	}
	if items, latest, _ := s.ItemsSince(ctx, u.ID, 1); len(items) != 2 || latest != 3 || string(items[1].Blob) != "2" {
		t.Fatalf("after the batch: %+v at revision %d", items, latest)
	}
}

func TestTwoFactorState(t *testing.T) {
	s := open(t)
	u := addUser(t, s)
	codes := func(names ...string) (out [][]byte) {
		for _, n := range names {
			out = append(out, []byte(n))
		}
		return
	}
	left := func() int {
		n, err := s.CountRecoveryCodes(ctx, u.ID)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	if first, err := s.EnableTOTP(ctx, u.ID, []byte("sealed"), 100, codes("a", "b", "c"), 7); err != nil || !first {
		t.Fatal(first, err)
	}
	if got, _ := s.UserByID(ctx, u.ID); string(got.TOTPSecret) != "sealed" || got.TOTPLastStep != 100 || got.UpdatedAt != 7 || left() != 3 {
		t.Fatalf("after enabling: %+v, %d codes", got, left())
	}

	// The code used for enabling is spent, and so is everything before a used code.
	for _, tc := range []struct {
		step int64
		want bool
	}{{100, false}, {99, false}, {102, true}, {102, false}, {101, false}, {103, true}} {
		if ok, err := s.UseTOTPStep(ctx, u.ID, tc.step); err != nil || ok != tc.want {
			t.Errorf("step %d accepted = %v, %v; want %v", tc.step, ok, err, tc.want)
		}
	}

	for _, want := range []bool{true, false} {
		if ok, err := s.UseRecoveryCode(ctx, u.ID, []byte("b"), 8); err != nil || ok != want {
			t.Errorf("recovery code accepted = %v, %v; want %v", ok, err, want)
		}
	}
	if ok, _ := s.UseRecoveryCode(ctx, u.ID, []byte("unknown"), 8); ok || left() != 2 {
		t.Errorf("unknown code accepted = %v, %d left", ok, left())
	}
	if err := s.ReplaceRecoveryCodes(ctx, u.ID, codes("d", "e"), 9); err != nil || left() != 2 {
		t.Fatalf("replace: %v, %d left", err, left())
	}
	if ok, _ := s.UseRecoveryCode(ctx, u.ID, []byte("a"), 9); ok {
		t.Error("a code from the old set still works")
	}
	if on, err := s.RemoveTOTP(ctx, u.ID, 10); err != nil || on {
		t.Fatal(on, err)
	}
	if got, _ := s.UserByID(ctx, u.ID); got.TOTPSecret != nil || got.TOTPLastStep != 0 || left() != 0 {
		t.Fatalf("after disabling: %+v, %d codes", got, left())
	}
}

func TestPasskeys(t *testing.T) {
	s := open(t)
	u := addUser(t, s)
	key := func(name string) Passkey {
		return Passkey{ID: "id-" + name, CredentialID: []byte("credential-" + name), PublicKey: []byte("key"), Origin: "https://a.example",
			Transports: []string{"hybrid", "internal"}, Name: name, CreatedAt: 5}
	}
	left := func() int {
		n, err := s.CountRecoveryCodes(ctx, u.ID)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	names := func() (out []string) {
		list, err := s.Passkeys(ctx, u.ID)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range list {
			out = append(out, p.Name)
		}
		return out
	}

	// The recovery codes come with the first factor, whichever it is.
	if first, err := s.AddPasskey(ctx, u.ID, key("a"), [][]byte{[]byte("1"), []byte("2")}, 7); err != nil || !first || left() != 2 {
		t.Fatalf("first passkey: %t, %v, %d codes", first, err, left())
	}
	if list, _ := s.Passkeys(ctx, u.ID); !reflect.DeepEqual(list, []Passkey{key("a")}) {
		t.Fatalf("passkeys = %+v", list)
	}
	if got, _ := s.UserByID(ctx, u.ID); got.UpdatedAt != 7 {
		t.Errorf("updated at %d", got.UpdatedAt)
	}
	if first, err := s.AddPasskey(ctx, u.ID, key("b"), [][]byte{[]byte("3")}, 8); err != nil || first || left() != 2 {
		t.Fatalf("second passkey: %t, %v, %d codes", first, err, left())
	}
	if first, err := s.EnableTOTP(ctx, u.ID, []byte("sealed"), 100, [][]byte{[]byte("4")}, 9); err != nil || first || left() != 2 {
		t.Fatalf("an app next to the passkeys: %t, %v, %d codes", first, err, left())
	}
	twice := key("c")
	twice.CredentialID = key("a").CredentialID
	if _, err := s.AddPasskey(ctx, u.ID, twice, nil, 10); !errors.Is(err, ErrExists) {
		t.Errorf("the same passkey again: %v", err)
	}
	if _, err := s.AddPasskey(ctx, "somebody else", key("d"), nil, 10); !errors.Is(err, ErrNotFound) {
		t.Errorf("a passkey for nobody: %v", err)
	}

	// They go with the last one.
	if _, err := s.RemovePasskey(ctx, u.ID, "id-x", 11); !errors.Is(err, ErrNotFound) {
		t.Errorf("removing a passkey that is not there: %v", err)
	}
	if on, err := s.RemovePasskey(ctx, u.ID, "id-a", 11); err != nil || !on || left() != 2 || !reflect.DeepEqual(names(), []string{"b"}) {
		t.Fatalf("after removing one passkey: %t, %v, %d codes, %v", on, err, left(), names())
	}
	if on, err := s.RemoveTOTP(ctx, u.ID, 12); err != nil || !on || left() != 2 {
		t.Fatalf("after removing the app: %t, %v, %d codes", on, err, left())
	}
	if on, err := s.RemovePasskey(ctx, u.ID, "id-b", 13); err != nil || on || left() != 0 {
		t.Fatalf("after removing the last factor: %t, %v, %d codes", on, err, left())
	}

	s.AddPasskey(ctx, u.ID, key("a"), [][]byte{[]byte("5")}, 14)
	s.EnableTOTP(ctx, u.ID, []byte("sealed"), 100, nil, 14)
	if err := s.DisableTwoFactor(ctx, u.ID, 15); err != nil || names() != nil || left() != 0 {
		t.Fatalf("after switching it all off: %v, %v, %d codes", err, names(), left())
	}
	if got, _ := s.UserByID(ctx, u.ID); got.TOTPSecret != nil || got.TOTPLastStep != 0 {
		t.Errorf("the app is still there: %+v", got)
	}
}

// A passkey that counts has to be ahead each time. One that lives on several devices says 0.
func TestPasskeysThatCount(t *testing.T) {
	s := open(t)
	u := addUser(t, s)
	add := func(id string, count int64) {
		if _, err := s.AddPasskey(ctx, u.ID, Passkey{ID: id, CredentialID: []byte(id), PublicKey: []byte("key"), SignCount: count}, nil, 1); err != nil {
			t.Fatal(err)
		}
	}
	add("counts", 7)
	add("does not", 0)
	add("starts late", 0)
	for i, x := range []struct {
		id    string
		count int64
		want  bool
	}{
		{"counts", 7, false}, {"counts", 6, false}, {"counts", 0, false}, {"counts", 8, true}, {"counts", 8, false}, {"counts", 100, true},
		{"does not", 0, true}, {"does not", 0, true}, {"starts late", 1, true}, {"starts late", 0, false}, {"unknown", 1, false},
	} {
		if ok, err := s.UsePasskey(ctx, u.ID, x.id, x.count, int64(20+i)); err != nil || ok != x.want {
			t.Errorf("%s says %d: %t, %v", x.id, x.count, ok, err)
		}
	}
	if ok, _ := s.UsePasskey(ctx, "somebody else", "does not", 0, 50); ok {
		t.Error("a passkey works for another account")
	}
	list, _ := s.Passkeys(ctx, u.ID)
	for _, p := range list {
		if want := map[string][2]int64{"counts": {100, 25}, "does not": {0, 27}, "starts late": {1, 28}}[p.ID]; p.SignCount != want[0] || p.UsedAt == nil || *p.UsedAt != want[1] {
			t.Errorf("%s = %+v", p.ID, p)
		}
	}
}

// dump returns every row of a table as column/value maps, and the column names.
func dump(t *testing.T, s *Store, table string) (out []map[string]any, columns []string) {
	t.Helper()
	rows, err := s.db.Query(`SELECT * FROM ` + table)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	columns, _ = rows.Columns()
	for rows.Next() {
		values := make([]any, len(columns))
		ptrs := make([]any, len(columns))
		for i := range values {
			ptrs[i] = &values[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			t.Fatal(err)
		}
		row := map[string]any{}
		for i, c := range columns {
			row[c] = values[i]
		}
		out = append(out, row)
	}
	return out, columns
}

func must(_ bool, err error) error { return err }

// A column that a backup forgets would only be noticed on the day the backup is needed.
// This test fills every column of every table that a snapshot covers, and fails when a
// table or column is added without deciding what a snapshot does with it.
func TestSnapshotCarriesEveryColumn(t *testing.T) {
	leftOut := map[string]string{
		"meta":            "belongs to one installation",
		"sessions":        "every device signs in again",
		"sqlite_sequence": "internal",
		"items.purged_at": "erased items are not kept",
		"audit_events.id": "numbered anew",
	}
	blobs := []string{"content of an item", "content in the trash", "erased", "waiting for an item"}
	old := open(t)
	deleted := int64(44)
	u := User{ID: vaultcrypto.NewID(), Email: "budi@example.com", KDF: vaultcrypto.NewKDFParams(), AuthHash: []byte("auth"),
		WrappedVaultKey: []byte("wrapped"), CreatedAt: 11}
	for _, err := range []error{
		old.CreateFirstUser(ctx, u),
		old.SetBackupKey(ctx, u.ID, []byte("backup")),
		must(old.EnableTOTP(ctx, u.ID, []byte("totp"), 33, [][]byte{[]byte("spent"), []byte("unused")}, 22)),
		must(old.AddPasskey(ctx, u.ID, Passkey{ID: "passkey", CredentialID: []byte("credential"), PublicKey: []byte("key"), Origin: "https://a.example",
			Transports: []string{"internal", "hybrid"}, Name: "Laptop", SignCount: 3, CreatedAt: 23}, nil, 23)),
		must(old.UsePasskey(ctx, u.ID, "passkey", 4, 24)),
		old.AddAudit(ctx, AuditEvent{UserID: u.ID, Type: "login", At: 55, IP: "::1", UserAgent: "test", Detail: "laptop"}),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	if ok, err := old.UseRecoveryCode(ctx, u.ID, []byte("spent"), 66); !ok || err != nil {
		t.Fatal(ok, err)
	}
	for i, blob := range blobs {
		if err := old.AddAttachment(ctx, u.ID, fmt.Sprint("file-", i+1), []byte(blob), 77, 1000); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := old.CreateItems(ctx, u.ID, []NewItem{
		{ID: "kept", Blob: []byte("blob"), Attachments: []string{"file-1"}},
		{ID: "trashed", Blob: []byte("old"), Attachments: []string{"file-2"}},
		{ID: "erased", Blob: []byte("gone"), Attachments: []string{"file-3"}},
	}, 40); err != nil {
		t.Fatal(err)
	}
	if _, err := old.TrashItem(ctx, u.ID, "trashed", 2, deleted); err != nil {
		t.Fatal(err)
	}
	if _, err := old.PurgeItem(ctx, u.ID, "erased", 3, deleted); err != nil {
		t.Fatal(err)
	}

	snap, err := old.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	fresh := open(t)
	if _, err := fresh.Snapshot(ctx); !errors.Is(err, ErrNotFound) {
		t.Fatalf("snapshot of an empty database: %v", err)
	}
	if len(snap.Attachments) != 2 {
		t.Fatalf("attachments in the snapshot: %+v", snap.Attachments)
	}
	content := func(a Attachment) ([]byte, error) { return old.AttachmentBlob(ctx, u.ID, a.ID) }
	lost := errors.New("lost")
	if err := fresh.Restore(ctx, snap, func(a Attachment) ([]byte, error) {
		if a.ID == snap.Attachments[1].ID {
			return nil, lost
		}
		return content(a)
	}); !errors.Is(err, lost) {
		t.Fatalf("restore without one of the attachments: %v", err)
	}
	if n, _ := fresh.CountUsers(ctx); n != 0 {
		t.Fatal("a restore that failed has left something behind")
	}
	if err := fresh.Restore(ctx, snap, content); err != nil {
		t.Fatal(err)
	}
	if err := fresh.Restore(ctx, snap, content); !errors.Is(err, ErrInitialized) {
		t.Fatalf("restore over an existing account: %v", err)
	}
	if _, err := old.DeleteLooseAttachments(ctx, 100); err != nil { // no backup has those
		t.Fatal(err)
	}

	tables, _ := dump(t, old, "sqlite_master")
	for _, row := range tables {
		name := row["name"].(string)
		if row["type"] != "table" || leftOut[name] != "" {
			continue
		}
		before, columns := dump(t, old, name)
		after, _ := dump(t, fresh, name)
		for _, column := range columns {
			if leftOut[name+"."+column] != "" {
				continue
			}
			filled := false
			for _, r := range before {
				filled = filled || (r[column] != nil && r[column] != int64(0))
			}
			if !filled {
				t.Errorf("%s.%s is empty in this test; give it a value so that its way through a snapshot is checked", name, column)
			}
		}
		kept := before[:0:0]
		for _, r := range before {
			if r["purged_at"] == nil {
				kept = append(kept, r)
			}
		}
		if !reflect.DeepEqual(kept, after) {
			t.Errorf("%s changed on its way through a snapshot:\nbefore %v\nafter  %v", name, kept, after)
		}
	}
}

func TestAttachmentsBelongToItems(t *testing.T) {
	s := open(t)
	u := addUser(t, s)
	add := func(id string, size int, now int64) error {
		return s.AddAttachment(ctx, u.ID, id, make([]byte, size), now, 100)
	}
	there := func(want string) {
		t.Helper()
		var got []string
		for _, id := range []string{"a", "b", "c", "d"} {
			blob, err := s.AttachmentBlob(ctx, u.ID, id)
			if err != nil && !errors.Is(err, ErrNotFound) {
				t.Fatal(err)
			}
			if err == nil {
				got = append(got, fmt.Sprintf("%s:%d", id, len(blob)))
			}
		}
		if strings.Join(got, " ") != want {
			t.Errorf("there are %v, want %s", got, want)
		}
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(add("a", 30, 1))
	must(add("b", 30, 2))
	if err := add("b", 1, 3); !errors.Is(err, ErrExists) {
		t.Errorf("an ID that is taken: %v", err)
	}
	it, err := s.CreateItem(ctx, u.ID, NewItem{ID: "item", Blob: []byte("1"), Attachments: []string{"a"}}, 4)
	must(err)

	// The oldest that no item has taken makes room. Those of items never do.
	must(add("c", 30, 5))
	must(add("d", 40, 6))
	there("a:30 c:30 d:40")
	if err := add("b", 71, 7); !errors.Is(err, ErrFull) {
		t.Errorf("more than fits: %v", err)
	}
	there("a:30 c:30 d:40") // and nothing was deleted for it
	must(add("b", 70, 8))
	there("a:30 b:70")

	// A change names what an item has from now on, or nothing if that stays the same.
	if _, err := s.UpdateItem(ctx, u.ID, "item", []byte("2"), []string{"a", "c"}, it.Rev, 9); !errors.Is(err, ErrNoAttachment) {
		t.Errorf("an attachment that is not there: %v", err)
	}
	it, err = s.UpdateItem(ctx, u.ID, "item", []byte("2"), nil, it.Rev, 9)
	must(err)
	there("a:30 b:70")
	it, err = s.UpdateItem(ctx, u.ID, "item", []byte("3"), []string{"b"}, it.Rev, 10)
	must(err)
	there("b:70")
	if _, err := s.CreateItem(ctx, u.ID, NewItem{ID: "thief", Blob: []byte("x"), Attachments: []string{"b"}}, 11); !errors.Is(err, ErrNoAttachment) {
		t.Errorf("the attachment of another item: %v", err)
	}
	if _, err := s.UpdateItem(ctx, u.ID, "item", []byte("4"), []string{}, it.Rev-1, 12); !errors.Is(err, ErrConflict) {
		t.Errorf("an outdated change: %v", err)
	}
	there("b:70")

	// Being forgotten takes a while, and the trash longer.
	must(add("a", 5, 20))
	if n, err := s.DeleteLooseAttachments(ctx, 20); n != 0 || err != nil {
		t.Errorf("%d deleted too early, %v", n, err)
	}
	if n, err := s.DeleteLooseAttachments(ctx, 21); n != 1 || err != nil {
		t.Errorf("%d deleted, %v", n, err)
	}
	it, err = s.TrashItem(ctx, u.ID, "item", it.Rev, 30)
	must(err)
	there("b:70")
	it, err = s.RestoreItem(ctx, u.ID, "item", it.Rev, 31)
	must(err)
	it, err = s.UpdateItem(ctx, u.ID, "item", []byte("5"), []string{}, it.Rev, 32)
	must(err)
	there("")

	must(add("c", 5, 40))
	must(add("d", 6, 40))
	it, err = s.UpdateItem(ctx, u.ID, "item", []byte("6"), []string{"c"}, it.Rev, 41)
	must(err)
	other, err := s.CreateItem(ctx, u.ID, NewItem{ID: "other", Blob: []byte("x"), Attachments: []string{"d"}}, 42)
	must(err)
	_, err = s.PurgeItem(ctx, u.ID, "item", it.Rev, 43)
	must(err)
	there("d:6")
	_, err = s.TrashItem(ctx, u.ID, "other", other.Rev, 44)
	must(err)
	if n, err := s.PurgeTrashedBefore(ctx, 45, 46); n != 1 || err != nil {
		t.Errorf("%d purged, %v", n, err)
	}
	there("")
}

// Databases made by the first release have to open unchanged with this one.
func TestUpgradeFromTheFirstSchema(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.db")
	all := migrations
	migrations = all[:1]
	s, err := Open(path)
	migrations = all
	if err != nil {
		t.Fatal(err)
	}
	id := vaultcrypto.NewID()
	for _, stmt := range []string{
		`INSERT INTO users VALUES ('` + id + `', 'budi@example.com', 'argon2id', 65536, 3, 4, x'0102', x'03', x'04', 7, 1, 2)`,
		`INSERT INTO items VALUES ('` + id + `', 'item', 7, x'05', 1, 2, NULL, NULL)`,
	} {
		if _, err := s.db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	s.Close()

	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	u, err := s.UserByEmail(ctx, "budi@example.com")
	if err != nil || u.Rev != 7 || u.TOTPSecret != nil || u.TOTPLastStep != 0 || u.BackupKey != nil {
		t.Fatalf("user after the upgrade: %+v, %v", u, err)
	}
	if first, err := s.AddPasskey(ctx, id, Passkey{ID: "p", CredentialID: []byte("p"), PublicKey: []byte("key")}, nil, 3); err != nil || !first {
		t.Fatalf("a passkey after the upgrade: %t, %v", first, err)
	}
	if items, latest, err := s.ItemsSince(ctx, id, 0); err != nil || len(items) != 1 || latest != 7 {
		t.Fatalf("items after the upgrade: %+v at %d, %v", items, latest, err)
	}
}
