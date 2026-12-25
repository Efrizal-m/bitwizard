//go:build !js

package client

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Efrizal-m/bitwizard/internal/api"
	"github.com/Efrizal-m/bitwizard/internal/keyring"
	"github.com/Efrizal-m/bitwizard/internal/server"
)

// copyOf returns the vault's state as it would be stored somewhere, and read again later.
func copyOf(t *testing.T, v *Vault) *State {
	t.Helper()
	raw, err := json.Marshal(v.State)
	if err != nil {
		t.Fatal(err)
	}
	st := &State{}
	if err := json.Unmarshal(raw, st); err != nil {
		t.Fatal(err)
	}
	return st
}

func mustAdd(t *testing.T, v *Vault, name string) *Entry {
	t.Helper()
	e, err := v.Add(ctx, ItemData{Name: name})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestTheServerKnowsWhetherItHoldsACopy(t *testing.T) {
	e := newEnv(t)
	e.setup()
	v := e.login("laptop")
	mustAdd(t, v, "Satu")
	mustSync(t, v)
	mustAdd(t, v, "Dua") // not synced: Seen is ahead of LastRev
	if v.State.Database == "" || v.State.LastRev != 1 || v.State.Seen() != 2 {
		t.Fatalf("state after a sync and a change: database %q, last %d, seen %d", v.State.Database, v.State.LastRev, v.State.Seen())
	}
	holds := func(e *env, database string, rev int64) bool {
		t.Helper()
		st, err := e.api().StatusFor(ctx, database, rev) // nobody has to be signed in
		if err != nil || !st.Initialized {
			t.Fatalf("status = %+v, %v", st, err)
		}
		return st.Holds
	}
	name := v.State.Database
	if !holds(e, name, 0) || !holds(e, name, v.State.Seen()) {
		t.Error("the server denies what it has")
	}
	for _, c := range []struct {
		database string
		rev      int64
	}{{name, 3}, {name, -1}, {"", 0}, {name[:31], 0}, {strings.Repeat("0", 32), 0}} {
		if holds(e, c.database, c.rev) {
			t.Errorf("the server claims to hold revision %d of database %q", c.rev, c.database)
		}
	}

	// Another server has another database, also when it has the same vault.
	if s, err := v.API.BackupNow(ctx); err != nil || s.Problem != "" {
		t.Fatalf("backup: %+v, %v", s, err)
	}
	file, err := v.API.LatestBackup(ctx)
	if err != nil {
		t.Fatal(err)
	}
	b, err := OpenBackup([]byte(file.Content), testPassword)
	if err != nil {
		t.Fatal(err)
	}
	next := newEnv(t)
	if st, err := next.api().StatusFor(ctx, name, 0); err != nil || st.Holds || st.Initialized {
		t.Errorf("a server without an account: %+v, %v", st, err)
	}
	if err := Recover(ctx, next.api(), b, next.token, false); err != nil {
		t.Fatal(err)
	}
	if holds(next, name, 0) {
		t.Error("a recovered server passes for the old one")
	}
	w := next.login("laptop")
	mustSync(t, w)
	if w.State.Database == name || w.State.Database == "" {
		t.Errorf("database of the recovered server: %q", w.State.Database)
	}
	// The name is as lasting as the database.
	ring, err := keyring.Load(filepath.Join(e.dir, "server.key"))
	if err != nil {
		t.Fatal(err)
	}
	again, err := server.New(ctx, server.Config{Store: e.st, Ring: ring, Backup: e.backups, Notify: e.notices})
	if err != nil {
		t.Fatal(err)
	}
	e.ts.Config.Handler = again.Handler()
	if !holds(e, name, 2) {
		t.Error("the database has another name after a restart")
	}
}

func TestMissingCountsOnlyWhatWouldBeLost(t *testing.T) {
	e := newEnv(t)
	e.setup()
	v := e.login("laptop")
	mustSync(t, v)
	kept, edited, trashed := mustAdd(t, v, "Tetap"), mustAdd(t, v, "Diubah"), mustAdd(t, v, "Dibuang")
	erased := mustAdd(t, v, "Dihapus")
	old := copyOf(t, v)

	other := e.login("hp")
	mustSync(t, other)
	other.Update(ctx, edited.ID, ItemData{Name: "Diubah lagi"})
	other.Trash(ctx, trashed.ID)
	if err := other.Purge(ctx, erased.ID); err != nil {
		t.Fatal(err)
	}
	mustAdd(t, other, "Baru")

	// A device that signs in again gets everything, and hears of what was erased.
	fresh := e.login("laptop")
	if n := fresh.Missing(old); n != 4 {
		t.Errorf("before its first sync the vault misses %d items", n)
	}
	mustSync(t, fresh)
	if n := fresh.Missing(old); n != 0 {
		t.Errorf("%d items count as missing after ordinary changes", n)
	}
	if n := fresh.Missing(copyOf(t, other)); n != 0 {
		t.Errorf("%d items of the same state are missing", n)
	}
	// The other way round, the older vault lacks the newer versions and the new item.
	if n := v.Missing(copyOf(t, other)); n != 3 {
		t.Errorf("the older vault misses %d items, want 3", n)
	}

	// An item that the server has only as an older version is lost as well.
	it := old.Items[kept.ID]
	it.Rev = 100
	old.Items[kept.ID] = it
	old.Items["feedfacefeedfacefeedfacefeedface"] = api.Item{ID: "feedfacefeedfacefeedfacefeedface", Rev: 1}
	if n := fresh.Missing(old); n != 2 {
		t.Errorf("missing = %d, want the newer version and the unknown item", n)
	}
}

func TestAnotherDatabaseIsAnotherHistory(t *testing.T) {
	e := newEnv(t)
	e.setup()
	v := e.login("laptop")
	mustAdd(t, v, "Satu")
	mustSync(t, v)
	changes, err := v.StartSync().Fetch(ctx)
	if err != nil || changes.Rebuilt() {
		t.Fatalf("an ordinary sync: rebuilt %v, %v", changes.Rebuilt(), err)
	}
	// The revisions would fit, but they count the changes of something else.
	v.State.Database = strings.Repeat("0", 32)
	v.State.Items["feedfacefeedfacefeedfacefeedface"] = api.Item{ID: "feedfacefeedfacefeedfacefeedface", Rev: 1}
	if changes, err = v.StartSync().Fetch(ctx); err != nil || !changes.Rebuilt() {
		t.Fatalf("a sync with another database: rebuilt %v, %v", changes.Rebuilt(), err)
	}
	v.Apply(changes)
	if got := names(t, v, true); got != "Satu" || v.State.Database == strings.Repeat("0", 32) {
		t.Errorf("after the sync: items %q, database %q", got, v.State.Database)
	}
	// A server from before databases had names says nothing about it.
	v.State.Database = ""
	if changes, err = v.StartSync().Fetch(ctx); err != nil || changes.Rebuilt() {
		t.Errorf("without a name: rebuilt %v, %v", changes.Rebuilt(), err)
	}
}

func TestChangedNoticesWhatHasToBeStored(t *testing.T) {
	e := newEnv(t)
	e.setup()
	v := e.login("laptop")
	mustSync(t, v)
	v.Changed()
	quiet := func(what string) {
		t.Helper()
		if v.Changed() {
			t.Errorf("%s counts as a change", what)
		}
	}
	noticed := func(what string) {
		t.Helper()
		if !v.Changed() {
			t.Errorf("%s goes unnoticed", what)
		}
		quiet("asking")
	}
	mustSync(t, v)
	quiet("a sync without news")
	satu := mustAdd(t, v, "Satu")
	noticed("a new item")
	mustSync(t, v)
	noticed("a new revision")
	names(t, v, true)
	quiet("reading")
	v.Update(ctx, satu.ID, ItemData{Name: "Dua"})
	noticed("an update")
	v.Trash(ctx, satu.ID)
	noticed("the trash")
	v.Purge(ctx, satu.ID)
	noticed("an erased item")
	mustSync(t, v)
	v.Changed()
	other := e.login("hp")
	mustSync(t, other)
	mustAdd(t, other, "Dari HP")
	mustSync(t, v)
	noticed("another device's item")

	info, err := v.API.Session(ctx)
	if err != nil {
		t.Fatal(err)
	}
	v.Renew(info)
	quiet("the same account")
	if err := v.ChangePassword(ctx, testPassword, "sepeda ungu melompat pagar"); err != nil {
		t.Fatal(err)
	}
	noticed("another master password")
	mustSync(t, v)
	v.Changed()
	v.Renew(info) // as if it had been changed elsewhere
	noticed("other credentials")
}

func TestAProxyWithoutAServerIsNoAnswer(t *testing.T) {
	answer := func(status int, body string) error {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
			w.Write([]byte(body))
		}))
		defer ts.Close()
		a, err := NewAPI(ts.URL, false)
		if err != nil {
			t.Fatal(err)
		}
		_, err = a.Status(ctx)
		return err
	}
	for _, status := range []int{502, 503, 504} {
		if err := answer(status, "<h1>Bad Gateway</h1>"); !IsUnreachable(err) {
			t.Errorf("status %d from a proxy: %v", status, err)
		}
	}
	if err := answer(503, `{"code":"internal","message":"database unavailable"}`); IsUnreachable(err) || !IsCode(err, api.CodeInternal) {
		t.Errorf("status 503 from the server itself: %v", err)
	}
	if err := answer(500, "oops"); IsUnreachable(err) || !IsCode(err, api.CodeInternal) {
		t.Errorf("status 500: %v", err)
	}
}
