package site

import (
	_ "embed"
	"regexp"
	"strings"
	"testing"
)

//go:embed testdata/test_psl.txt
var officialTests string

// The test cases that the Public Suffix List itself comes with.
func TestRegistrableMatchesTheOfficialCases(t *testing.T) {
	cases := regexp.MustCompile(`(?m)^checkPublicSuffix\((null|'[^']*'), (null|'[^']*')\);`).FindAllStringSubmatch(officialTests, -1)
	if len(cases) < 70 {
		t.Fatalf("found only %d cases", len(cases))
	}
	ran := 0
	for _, c := range cases {
		in, want := strings.Trim(c[1], "'"), strings.Trim(strings.TrimPrefix(c[2], "null"), "'")
		if c[1] == "null" || !isASCII(in) {
			continue // names in other scripts are converted by the browser
		}
		ran++
		if got := registrable(strings.ToLower(in)); got != want {
			t.Errorf("registrable(%q) = %q, want %q", in, got, want)
		}
	}
	if ran < 60 {
		t.Errorf("ran only %d cases", ran)
	}
}

func TestCompare(t *testing.T) {
	for _, c := range []struct {
		stored, page string
		want         Fit
	}{
		{"https://github.com/login", "https://github.com/settings?x=1#y", SameHost},
		{"github.com", "https://github.com/", SameHost},
		{"GitHub.com", "https://www.github.com/", SameHost},
		{"https://www.tokopedia.com", "https://tokopedia.com/", SameHost},
		{" https://github.com. ", "https://github.com/", SameHost},
		{"https://github.com:443/", "https://github.com/", SameHost},
		{"https://accounts.google.com/signin", "https://mail.google.com/", SameSite},
		{"https://bankmandiri.co.id", "https://ibank.bankmandiri.co.id/login", SameSite},
		{"https://example.com:8443", "https://example.com/", SameSite},

		// Look-alikes and neighbours.
		{"https://paypal.com", "https://paypa1.com/", None},
		{"https://paypal.com", "https://paypal.com.evil.example/", None},
		{"https://paypal.com", "https://notpaypal.com/", None},
		{"https://paypal.com", "https://paypal.com@evil.example/", None},
		{"https://paypal.com", "https://evil.example/paypal.com", None},
		{"https://paypal.com", "https://paypal.co/", None},
		{"https://klikbca.co.id", "https://bankmandiri.co.id/", None},
		{"https://co.id", "https://bankmandiri.co.id/", None},
		{"https://budi.github.io", "https://siti.github.io/", None},
		{"https://github.io", "https://siti.github.io/", None},
		{"https://com", "https://example.com/", None},
		{"https://www.com", "https://example.com/", None},

		// Pages without HTTPS.
		{"https://example.com", "http://example.com/", None},
		{"example.com", "http://example.com/", None},
		{"http://example.com", "http://example.com/", SameHost},
		{"http://example.com", "https://example.com/", SameHost},
		{"http://www.example.com", "http://login.example.com/", SameSite},

		// Machines without a name of their own: only the very same address will do.
		{"192.168.1.1", "http://192.168.1.1/login", SameHost},
		{"https://192.168.1.1", "http://192.168.1.1/login", None},
		{"http://192.168.1.1", "http://192.168.1.2/", None},
		{"http://localhost:3000", "http://localhost:3000/x", SameHost},
		{"http://localhost:3000", "http://localhost:8080/", None},
		{"http://localhost", "http://localhost:3000/", None},
		{"http://[::1]:8222", "http://[::1]:8222/", SameHost},
		{"router", "http://router/", SameHost},
		{"http://router", "http://printer/", None},

		// Not web addresses at all.
		{"androidapp://com.github.android", "https://github.com/", None},
		{"", "https://github.com/", None},
		{"catatan di kertas", "https://github.com/", None},
		{"https://", "https://github.com/", None},
		{"https://github.com", "chrome://settings/", None},
		{"https://github.com", "file:///github.com/x.html", None},
		{"https://github.com", "about:blank", None},
		{"https://github.com", "", None},
		{"github.com", "github.com", None}, // a page always has a scheme
	} {
		if got := Compare(c.page, c.stored); got != c.want {
			t.Errorf("stored %q on page %q: %d, want %d", c.stored, c.page, got, c.want)
		}
	}
}

func TestHostAndOrigin(t *testing.T) {
	for raw, want := range map[string]string{
		"https://www.Tokopedia.com/masuk": "tokopedia.com", "http://localhost:3000/x": "localhost:3000", "www.com": "www.com",
		"192.168.1.1": "192.168.1.1", "androidapp://com.x": "", "": "",
	} {
		if got := Host(raw); got != want {
			t.Errorf("Host(%q) = %q, want %q", raw, got, want)
		}
	}
	for raw, want := range map[string]string{
		"https://www.tokopedia.com/masuk?x#y": "https://www.tokopedia.com", "http://localhost:3000/x": "http://localhost:3000",
		"https://budi:rahasia@example.com/": "https://example.com", "about:blank": "", "chrome://settings": "", "": "",
	} {
		if got := Origin(raw); got != want {
			t.Errorf("Origin(%q) = %q, want %q", raw, got, want)
		}
	}
}

func BenchmarkCompare(b *testing.B) {
	for b.Loop() {
		Compare("https://ibank.bankmandiri.co.id/login", "https://www.bankmandiri.co.id")
	}
}
