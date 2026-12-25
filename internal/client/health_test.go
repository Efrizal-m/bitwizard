//go:build !js

package client

import (
	"cmp"
	"crypto/sha1"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Efrizal-m/bitwizard/internal/api"
	"github.com/Efrizal-m/bitwizard/internal/strength"
	"github.com/Efrizal-m/bitwizard/internal/vaultcrypto"
)

// offlineVault is an unlocked vault without a server.
func offlineVault(t testing.TB, items ...ItemData) *Vault {
	t.Helper()
	v := &Vault{key: vaultcrypto.NewVaultKey(), State: &State{Email: testEmail, UserID: vaultcrypto.NewID(), Items: map[string]api.Item{}}}
	for i, d := range items {
		id := fmt.Sprintf("%032x", i+1)
		blob, err := v.encrypt(id, d, nil)
		if err != nil {
			t.Fatal(err)
		}
		v.State.Items[id] = api.Item{ID: id, Rev: int64(i + 1), Blob: blob}
	}
	return v
}

func examine(t testing.TB, v *Vault) *Health {
	t.Helper()
	h, err := v.Health()
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// named replaces the IDs in a report by the names of the items.
func named(t testing.TB, v *Vault, ids ...string) (out []string) {
	t.Helper()
	for _, id := range ids {
		e, err := v.Find(id, true)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, e.Name)
	}
	return out
}

const good = "vT7q-Lm2xRb!9"

func TestHealthFindsWeakPasswords(t *testing.T) {
	v := offlineVault(t,
		ItemData{Name: "Umum", Password: "password1"},
		ItemData{Name: "Kompas", URIs: []string{"https://www.kompas.id/masuk"}, Password: "kompas2024"},
		ItemData{Name: "Koran", URIs: []string{"https://account.wanatirta.co.id"}, Password: "Wanatirta#1"},
		ItemData{Name: "Forum", Username: "zorbalux", Password: "Kata-Sandi-9f3kQ"},
		ItemData{Name: "Username dari tempat lain", Password: "Zorbalux88"},
		ItemData{Name: "Bagus", Username: "budi", Password: good},
		ItemData{Name: "Kosong"},
		ItemData{Type: TypeNote, Name: "Catatan", Notes: "password1"},
	)
	v.State.Email = "wuragil.kencana@example.com"
	more := offlineVault(t, ItemData{Name: "Email akun", Password: "wuragil1990"})
	more.State.Email = v.State.Email

	h := examine(t, v)
	if h.Checked != 6 {
		t.Errorf("checked %d passwords", h.Checked)
	}
	got := map[string]strength.Reason{}
	for _, w := range h.Weak {
		got[named(t, v, w.ID)[0]] = w.Reason
	}
	want := map[string]strength.Reason{"Umum": strength.Common, "Kompas": strength.Personal, "Koran": strength.Personal, "Username dari tempat lain": strength.Personal}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("weak: %v, want %v", got, want)
	}
	if h := examine(t, more); len(h.Weak) != 1 || h.Weak[0].Reason != strength.Personal {
		t.Errorf("made from the account's address: %+v", h.Weak)
	}
}

func TestHealthFindsReusedPasswords(t *testing.T) {
	login := func(name, password string, uris ...string) ItemData {
		return ItemData{Name: name, Password: password, URIs: uris}
	}
	v := offlineVault(t,
		login("Toko", "a", "https://www.toko.co.id"), login("Bank", "a", "bank.example"), login("Tanpa alamat", "a"),
		login("Wifi", "b"), login("Router", "b", "http://192.168.1.1"),
		// One site under several addresses, or one item for several sites.
		login("Email", "c", "https://mail.contoh.co.id/masuk"), login("Kantor", "c", "https://contoh.co.id"),
		login("Google", "d", "https://accounts.google.com"), login("YouTube", "d", "youtube.com"), login("Keduanya", "d", "google.com", "https://youtube.com"),
		login("Rantai 1", "h", "a.example", "b.example"), login("Rantai 2", "h", "b.example", "c.example"), login("Rantai 3", "h", "a.example"),
		login("Aplikasi", "e", "androidapp://com.tokopedia.tkpd"), login("Webnya", "e", "tokopedia.com"),
		login("Port 1", "f", "http://10.0.0.5:8080"), login("Port 2", "f", "http://10.0.0.5:9090"),
		// Nothing in common.
		login("Kosong 1", ""), login("Kosong 2", ""), login("Beda", "A", "https://lain.example"), login("Dibuang", "g", "x.example"), login("Tersisa", "g", "y.example"),
	)
	at := int64(1)
	trashed, _ := v.Find("Dibuang", false)
	it := v.State.Items[trashed.ID]
	it.DeletedAt = &at
	v.State.Items[trashed.ID] = it

	var got [][]string
	for _, ids := range examine(t, v).Reused {
		got = append(got, named(t, v, ids...))
	}
	if want := [][]string{{"Bank", "Tanpa alamat", "Toko"}, {"Router", "Wifi"}}; !reflect.DeepEqual(got, want) {
		t.Errorf("reused: %v, want %v", got, want)
	}
}

func TestHealthFollowsEveryChange(t *testing.T) {
	e, v := signedIn(t)
	count := func() [2]int {
		t.Helper()
		h := examine(t, v)
		return [2]int{h.Checked, len(h.Weak)}
	}
	expect := func(what string, checked, weak int) {
		t.Helper()
		if got := count(); got != [2]int{checked, weak} {
			t.Errorf("%s: checked %d, weak %d; want %d and %d", what, got[0], got[1], checked, weak)
		}
	}
	expect("empty", 0, 0)
	it, err := v.Add(ctx, ItemData{Name: "Satu", Password: "password1"})
	if err != nil {
		t.Fatal(err)
	}
	expect("added", 1, 1)
	if _, err := v.Change(ctx, it.ID, func(d *ItemData) { d.Password = good }); err != nil {
		t.Fatal(err)
	}
	expect("changed", 1, 0)
	phone := e.login("phone")
	mustSync(t, phone)
	if _, err := phone.Change(ctx, it.ID, func(d *ItemData) { d.Password = "qwerty12" }); err != nil {
		t.Fatal(err)
	}
	mustSync(t, v)
	expect("changed elsewhere", 1, 1)
	if err := v.Trash(ctx, it.ID); err != nil {
		t.Fatal(err)
	}
	expect("in the trash", 0, 0)
	v.Lock()
	if _, err := v.Health(); !errors.Is(err, ErrLocked) {
		t.Errorf("a locked vault: %v", err)
	}
}

// A leakyService answers like Have I Been Pwned, for the passwords in leaked.
func leakyService(t *testing.T, leaked map[string]int) (asked func() []string, broken *string) {
	t.Helper()
	var mu sync.Mutex
	var paths []string
	broken = new(string) // a prefix that gets no proper answer
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		prefix := strings.TrimPrefix(r.URL.Path, "/range/")
		paths = append(paths, prefix)
		if r.Header.Get("Add-Padding") != "true" || r.Method != http.MethodGet || r.URL.RawQuery != "" || r.Header.Get("Cookie") != "" {
			t.Errorf("unexpected request %s %s with %v", r.Method, r.URL, r.Header)
		}
		if prefix == *broken {
			fmt.Fprint(w, "<html>Selamat datang di wifi hotel</html>")
			return
		}
		fmt.Fprintf(w, "%035X:3\r\n", 7)
		for password, count := range leaked {
			if hash := fmt.Sprintf("%X", sha1.Sum([]byte(password))); hash[:5] == prefix {
				fmt.Fprintf(w, "%s:%d\r\n", hash[5:], count)
			}
		}
		fmt.Fprintf(w, "%035X:0", 9)
	}))
	t.Cleanup(ts.Close)
	before := leakService
	leakService = ts.URL + "/range/"
	t.Cleanup(func() { leakService = before })
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		out := paths
		paths = nil
		slices.Sort(out)
		return out
	}, broken
}

func TestLeakCheckSendsNothingButPrefixes(t *testing.T) {
	// "lama" is padding: a made-up entry that has never been leaked.
	asked, broken := leakyService(t, map[string]int{"password1": 2413945, "sayang": 3861, "lama": 0})
	v := offlineVault(t, ItemData{Name: "Satu", Password: "password1"}, ItemData{Name: "Dua", Password: "password1"},
		ItemData{Name: "Tiga", Password: "sayang"}, ItemData{Name: "Empat", Password: "lama"}, ItemData{Name: "Lima", Password: good}, ItemData{Name: "Kosong"})
	if h := examine(t, v); h.Unasked != 4 || len(h.Leaked) != 0 {
		t.Fatalf("before: %+v", h)
	}
	prefix := func(password string) string { return fmt.Sprintf("%X", sha1.Sum([]byte(password)))[:5] }
	check := func(n int) error {
		t.Helper()
		c, err := v.StartLeakCheck(n)
		if err != nil {
			t.Fatal(err)
		}
		err = c.Fetch(ctx)
		v.Learn(c)
		return err
	}

	// One question gets no proper answer. The others count, and only that one is open.
	*broken = prefix(good)
	if err := check(10); !errors.Is(err, ErrLeakService) {
		t.Errorf("an answer from somebody else: %v", err)
	}
	all := []string{prefix("password1"), prefix("sayang"), prefix("lama"), prefix(good)}
	slices.Sort(all)
	if got := asked(); !reflect.DeepEqual(got, all) {
		t.Errorf("asked %v, want %v", got, all)
	}
	h := examine(t, v)
	var got []string
	for _, l := range h.Leaked {
		got = append(got, fmt.Sprintf("%s %d", named(t, v, l.ID)[0], l.Count))
	}
	if want := []string{"Dua 2413945", "Satu 2413945", "Tiga 3861"}; h.Unasked != 1 || !reflect.DeepEqual(got, want) {
		t.Errorf("found %v with %d open, want %v with 1", got, h.Unasked, want)
	}
	*broken = ""
	if err := check(10); err != nil {
		t.Error(err)
	}
	if got := asked(); !reflect.DeepEqual(got, []string{prefix(good)}) || examine(t, v).Unasked != 0 {
		t.Errorf("then asked %v", got)
	}
	if err := check(10); err != nil || asked() != nil {
		t.Errorf("asked although everything is known: %v", err)
	}

	// The answers go when the vault is locked, and questions can be asked in portions.
	key := slices.Clone(v.key)
	v.Lock()
	v.key = key
	for left := 4; left >= 0; left -= 2 {
		if h := examine(t, v); h.Unasked != left {
			t.Fatalf("%d open, want %d", h.Unasked, left)
		}
		if err := check(2); err != nil {
			t.Fatal(err)
		}
	}
}

func TestLeakServiceOutOfReach(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }))
	before := leakService
	defer func() { leakService = before }()
	leakService = ts.URL + "/range/"
	v := offlineVault(t, ItemData{Name: "Satu", Password: "password1"})
	for _, closed := range []bool{false, true} {
		if closed {
			ts.Close()
		}
		c, err := v.StartLeakCheck(1)
		if err != nil {
			t.Fatal(err)
		}
		if err := c.Fetch(ctx); !errors.Is(err, ErrLeakService) {
			t.Errorf("closed %v: %v", closed, err)
		}
		v.Learn(c)
		if h := examine(t, v); h.Unasked != 1 || len(h.Leaked) != 0 {
			t.Errorf("closed %v: %+v", closed, h)
		}
	}
	for _, body := range []string{"", "\r\n", "x:1", strings.Repeat("A", 35), strings.Repeat("A", 35) + ":x", strings.Repeat("A", 35) + ":1\r\n<html>"} {
		if counts, err := parseRange(body); err == nil {
			t.Errorf("%q was read as %v", body, counts)
		}
	}
}

// What the generator makes must never be called weak.
func TestGeneratedPasswordsAreGood(t *testing.T) {
	for range 300 {
		short, err := GeneratePassword(GenOptions{Length: 12})
		long, err2 := GeneratePassword(GenOptions{Length: 20, NoSymbols: true})
		phrase, err3 := GeneratePassphrase(MinWords)
		if err := cmp.Or(err, err2, err3); err != nil {
			t.Fatal(err)
		}
		for _, password := range []string{short, long, phrase} {
			if reason := strength.Weakness(password); reason != "" {
				t.Errorf("%q is called weak: %s", password, reason)
			}
		}
	}
}

func BenchmarkHealth(b *testing.B) {
	for _, n := range []int{300, 3000} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			var items []ItemData
			for i := range n {
				d := ItemData{Name: fmt.Sprintf("Situs %d", i), Username: fmt.Sprintf("budi%d@example.com", i%40), URIs: []string{fmt.Sprintf("https://www.situs%d.co.id/masuk", i)}}
				if d.Password = fmt.Sprintf("Kucing%d!", i); i%3 != 0 {
					d.Password, _ = GeneratePassword(GenOptions{Length: 16})
				}
				items = append(items, d)
			}
			v := offlineVault(b, items...)
			for b.Loop() {
				v.report = nil
				examine(b, v)
			}
		})
	}
}
