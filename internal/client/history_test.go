//go:build !js

package client

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

func formerPasswords(e *Entry) (out []string) {
	for _, old := range e.History {
		out = append(out, old.Password)
	}
	return out
}

func TestHistoryKeepsTheLastFivePasswords(t *testing.T) {
	e, v := signedIn(t)
	it, err := v.Add(ctx, ItemData{Name: "Email", Password: "p0", Notes: "satu"})
	if err != nil || it.History != nil {
		t.Fatalf("a new item: %+v, %v", it, err)
	}
	// setPassword is what the extension does. The web vault and the command line send the
	// whole item.
	setPassword := func(password string) *Entry {
		t.Helper()
		got, err := v.Change(ctx, it.ID, func(d *ItemData) { d.Password = password })
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	expect := func(got *Entry, current string, former ...string) {
		t.Helper()
		if got.Password != current || !reflect.DeepEqual(formerPasswords(got), former) {
			t.Fatalf("password %q with history %q, want %q with %q", got.Password, formerPasswords(got), current, former)
		}
	}

	start := time.Now().UnixMilli()
	got := setPassword("p1")
	expect(got, "p1", "p0")
	if at := got.History[0].ReplacedAt; at < start || at > time.Now().UnixMilli() {
		t.Errorf("replaced at %d, now is %d", at, start)
	}
	for _, next := range []string{"p2", "p3", "p4", "p5", "p6"} {
		got = setPassword(next)
	}
	expect(got, "p6", "p5", "p4", "p3", "p2", "p1")
	expect(setPassword("p6"), "p6", "p5", "p4", "p3", "p2", "p1")

	// Going back to an old password: it is the current one now, not a former one.
	expect(setPassword("p3"), "p3", "p6", "p5", "p4", "p2", "p1")
	// Emptying the field by accident is no loss either.
	expect(setPassword(""), "", "p3", "p6", "p5", "p4", "p2")
	got = setPassword("p7")
	expect(got, "p7", "p3", "p6", "p5", "p4", "p2")

	// Changing something else leaves the history alone, whatever the caller says about it.
	d := got.ItemData
	d.Notes, d.History = "dua", nil
	if got, err = v.Update(ctx, it.ID, d); err != nil || got.Notes != "dua" {
		t.Fatalf("update: %+v, %v", got, err)
	}
	expect(got, "p7", "p3", "p6", "p5", "p4", "p2")
	d.History = []OldPassword{{Password: "karangan"}}
	if got, err = v.Update(ctx, it.ID, d); err != nil {
		t.Fatal(err)
	}
	expect(got, "p7", "p3", "p6", "p5", "p4", "p2")

	// Every device sees it, and it goes when it is told to.
	phone := e.login("phone")
	mustSync(t, phone)
	onPhone, err := phone.Find("Email", false)
	if err != nil {
		t.Fatal(err)
	}
	expect(onPhone, "p7", "p3", "p6", "p5", "p4", "p2")
	if got, err = phone.ForgetHistory(ctx, it.ID); err != nil || got.Notes != "dua" {
		t.Fatalf("forget: %+v, %v", got, err)
	}
	expect(got, "p7")
	if _, err := v.Change(ctx, it.ID, func(d *ItemData) { d.Password = "p8" }); !errors.Is(err, ErrConflict) {
		t.Fatalf("the laptop changed an item it had an old copy of: %v", err)
	}
	expect(setPassword("p8"), "p8", "p7")
}

func TestOverwritingAnotherDeviceKeepsItsPassword(t *testing.T) {
	e, laptop := signedIn(t)
	it, err := laptop.Add(ctx, ItemData{Name: "Email", Password: "awal"})
	if err != nil {
		t.Fatal(err)
	}
	phone := e.login("phone")
	mustSync(t, phone)
	if _, err := phone.Update(ctx, it.ID, ItemData{Name: "Email", Password: "dari HP"}); err != nil {
		t.Fatal(err)
	}
	mine := ItemData{Name: "Email", Password: "dari laptop"}
	if _, err := laptop.Update(ctx, it.ID, mine); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale update: %v", err)
	}
	got, err := laptop.Update(ctx, it.ID, mine)
	if err != nil || got.Password != "dari laptop" || !reflect.DeepEqual(formerPasswords(got), []string{"dari HP", "awal"}) {
		t.Errorf("after overwriting: %+v, %v", got, err)
	}
}

func TestALongHistoryDoesNotBlockChanges(t *testing.T) {
	_, v := signedIn(t)
	key := func(c string) string { return strings.Repeat(c, 90_000) }
	it, err := v.Add(ctx, ItemData{Name: "Kunci", Password: key("a")})
	if err != nil {
		t.Fatal(err)
	}
	var got *Entry
	for _, c := range []string{"b", "c", "d"} {
		if got, err = v.Change(ctx, it.ID, func(d *ItemData) { d.Password = key(c) }); err != nil {
			t.Fatal(err)
		}
	}
	if !reflect.DeepEqual(formerPasswords(got), []string{key("c")}) {
		t.Errorf("kept %d former passwords, want the latest that fits", len(got.History))
	}
	// An item that is too large without any history is still refused.
	if _, err := v.Change(ctx, it.ID, func(d *ItemData) { d.Notes = key("n") + key("n") + key("n") }); !errors.Is(err, errTooLarge) {
		t.Errorf("too large: %v", err)
	}
}

func TestChangesKeepWhatANewerClientStored(t *testing.T) {
	_, v := signedIn(t)
	it, err := v.Add(ctx, ItemData{Name: "Email", Password: "satu"})
	if err != nil {
		t.Fatal(err)
	}
	stored := v.State.Items[it.ID]
	d := it.ItemData
	d.Notes = "catatan"
	news := map[string]json.RawMessage{"passkeys": json.RawMessage(`[{"id":"x","n":12345678901234567890}]`)}
	if stored.Blob, err = v.encrypt(it.ID, d, news); err != nil {
		t.Fatal(err)
	}
	v.State.Items[it.ID] = stored

	// The web vault knows all fields of its version, so it sends an item without notes.
	if _, err := v.Update(ctx, it.ID, ItemData{Name: "Email baru", Password: "dua"}); err != nil {
		t.Fatal(err)
	}
	got, doc, err := v.open(v.State.Items[it.ID])
	if err != nil || got.Name != "Email baru" || got.Notes != "" || got.Password != "dua" || len(got.History) != 1 {
		t.Fatalf("after the change: %+v, %v", got, err)
	}
	if kept := unknownParts(doc); !reflect.DeepEqual(kept, news) {
		t.Errorf("kept %s", kept)
	}
}
