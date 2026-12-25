package fill

import (
	"reflect"
	"testing"

	"github.com/Efrizal-m/bitwizard/internal/client"
	"github.com/Efrizal-m/bitwizard/internal/site"
)

func login(id, name, username, password string, uris ...string) client.Entry {
	return client.Entry{ID: id, ItemData: client.ItemData{Type: client.TypeLogin, Name: name, Username: username, Password: password, URIs: uris}}
}

func vault() []client.Entry {
	trashed := login("t", "Lama", "budi", "x", "https://tokopedia.com")
	gone := int64(1)
	trashed.DeletedAt = &gone
	note := client.Entry{ID: "n", ItemData: client.ItemData{Type: client.TypeNote, Name: "Catatan", URIs: []string{"https://tokopedia.com"}}}
	fav := login("g2", "Google kerja", "budi@kantor.id", "g-2", "https://accounts.google.com")
	fav.Favorite = true
	code := login("gh", "GitHub", "budi", "h-1", "github.com", "https://www.github.com/login", "androidapp://com.github.android")
	code.TOTP = "JBSWY3DP"
	return []client.Entry{
		login("b", "Bank", "budi", "b-1", "https://ibank.bankmandiri.co.id"), code,
		login("g1", "Google", "budi@gmail.com", "g-1", "https://accounts.google.com"), fav, trashed, note,
		login("s", "Seller", "toko", "s-1", "https://seller.tokopedia.com"), login("tp", "Tokopedia", "budi@gmail.com", "t-1", "https://www.tokopedia.com"),
	}
}

func ids(list []Summary) (out []string) {
	for _, s := range list {
		out = append(out, s.ID)
	}
	return out
}

func TestLook(t *testing.T) {
	for page, want := range map[string][]string{
		"https://www.tokopedia.com/login":  {"tp", "s"}, // this very host first; nothing from the trash, no notes
		"https://seller.tokopedia.com/":    {"s", "tp"},
		"https://accounts.google.com/":     {"g2", "g1"}, // favourites first
		"https://github.com/login":         {"gh"},
		"https://github.com.evil.example/": nil,
		"http://github.com/login":          nil,
		"chrome://extensions":              nil,
		"":                                 nil,
	} {
		if got := ids(Look(vault(), page).Matches); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %v, want %v", page, got, want)
		}
	}
	p := Look(vault(), "https://github.com/login")
	want := Summary{ID: "gh", Type: "login", Name: "GitHub", Username: "budi", Hosts: []string{"github.com"}, SameHost: true, HasPassword: true, HasCode: true}
	if p.Host != "github.com" || p.Insecure || !reflect.DeepEqual(p.Matches[0], want) {
		t.Errorf("page = %+v", p)
	}
	for page, insecure := range map[string]bool{"http://github.com/": true, "http://192.168.1.1/": false, "http://localhost:3000/": false, "about:blank": false} {
		if got := Look(nil, page); got.Insecure != insecure || got.Matches == nil {
			t.Errorf("%s: %+v", page, got)
		}
	}
	if got := ids(List(vault())); len(got) != len(vault()) {
		t.Errorf("list = %v", got)
	}
}

func TestFitsTakesTheBestAddress(t *testing.T) {
	e := login("x", "X", "", "", "https://other.example", "https://login.contoh.id", "https://contoh.id")
	if got := Fits(&e, "https://contoh.id/"); got != site.SameHost {
		t.Errorf("fit = %d", got)
	}
}

func TestJudge(t *testing.T) {
	for _, c := range []struct {
		page, username, password string
		want                     Verdict
	}{
		{"https://www.tokopedia.com/", "budi@gmail.com", "t-1", Verdict{Known, "tp", "Tokopedia"}},
		{"https://www.tokopedia.com/", " BUDI@gmail.com ", "t-1", Verdict{Known, "tp", "Tokopedia"}},
		{"https://www.tokopedia.com/", "budi@gmail.com", "baru", Verdict{Changed, "tp", "Tokopedia"}},
		{"https://www.tokopedia.com/", "orang-lain", "t-1", Verdict{State: New}},
		{"https://shopee.co.id/", "budi@gmail.com", "t-1", Verdict{State: New}},
		// The user name was asked for on an earlier page.
		{"https://ibank.bankmandiri.co.id/", "", "b-1", Verdict{Known, "b", "Bank"}},
		{"https://ibank.bankmandiri.co.id/", "", "baru", Verdict{Changed, "b", "Bank"}},
		{"https://accounts.google.com/", "", "g-1", Verdict{Known, "g1", "Google"}},
		{"https://accounts.google.com/", "", "baru", Verdict{State: New}}, // whose is it?
		// A login in the trash or a look-alike page does not count.
		{"https://tokopedla.com/", "budi@gmail.com", "t-1", Verdict{State: New}},
	} {
		if got := Judge(vault(), c.page, c.username, c.password); got != c.want {
			t.Errorf("%s %q %q: %+v, want %+v", c.page, c.username, c.password, got, c.want)
		}
	}
}

func TestDraft(t *testing.T) {
	got := Draft("https://www.shopee.co.id/buyer/login?next=x#y", " budi ", "p w")
	want := client.ItemData{Type: "login", Name: "shopee.co.id", Username: "budi", Password: "p w", URIs: []string{"https://www.shopee.co.id"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("draft = %+v", got)
	}
}
