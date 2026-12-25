// Package fill finds the logins that belong to a web page, and works out what to do with
// a login that was typed into one. It only looks at decrypted entries and changes nothing.
package fill

import (
	"slices"
	"strings"

	"github.com/Efrizal-m/bitwizard/internal/client"
	"github.com/Efrizal-m/bitwizard/internal/site"
)

// Summary is an item without its secrets, for a list.
type Summary struct {
	ID       string   `json:"id"`
	Type     string   `json:"type"`
	Name     string   `json:"name"`
	Detail   string   `json:"detail"` // see client.ItemData.Hint
	Hosts    []string `json:"hosts"`
	Tags     []string `json:"tags"`
	Favorite bool     `json:"favorite"`
	// SameHost is false for a login from another address of the same site.
	SameHost    bool `json:"same_host"`
	HasPassword bool `json:"has_password"`
	HasCode     bool `json:"has_code"`
}

// Page is what a user can do on a web page.
type Page struct {
	// Host is empty for pages that no login can belong to, such as the browser's own.
	Host string `json:"host"`
	// Insecure means that anyone on the same network can read what is filled in.
	Insecure bool `json:"insecure"`
	// Matches holds the logins for this page, those for this very host first.
	Matches []Summary `json:"matches"`
}

func summarize(e *client.Entry) Summary {
	s := Summary{
		ID: e.ID, Type: e.Type, Name: e.Name, Detail: e.Hint(), Tags: e.Tags, Favorite: e.Favorite,
		HasPassword: e.Password != "", HasCode: e.TOTP != "",
	}
	for _, u := range e.URIs {
		if h := site.Host(u); h != "" && !slices.Contains(s.Hosts, h) {
			s.Hosts = append(s.Hosts, h)
		}
	}
	return s
}

// List returns every item, in the order of entries.
func List(entries []client.Entry) []Summary {
	out := make([]Summary, len(entries))
	for i := range entries {
		out[i] = summarize(&entries[i])
	}
	return out
}

// Fits tells how well an item belongs to a page: by the best of its addresses.
func Fits(e *client.Entry, pageURL string) site.Fit {
	best := site.None
	if e.Type != client.TypeLogin || e.DeletedAt != nil {
		return best
	}
	for _, u := range e.URIs {
		best = max(best, site.Compare(pageURL, u))
	}
	return best
}

// Look finds the logins for a page.
func Look(entries []client.Entry, pageURL string) *Page {
	origin := site.Origin(pageURL)
	if origin == "" {
		return &Page{Matches: []Summary{}}
	}
	p := &Page{Host: site.Host(pageURL), Insecure: strings.HasPrefix(origin, "http:") && !site.Private(pageURL), Matches: []Summary{}}
	for i := range entries {
		if fit := Fits(&entries[i], pageURL); fit != site.None {
			s := summarize(&entries[i])
			s.SameHost = fit == site.SameHost
			p.Matches = append(p.Matches, s)
		}
	}
	slices.SortStableFunc(p.Matches, func(a, b Summary) int { return rank(b) - rank(a) })
	return p
}

func rank(s Summary) int {
	r := 0
	if s.SameHost {
		r += 2
	}
	if s.Favorite {
		r++
	}
	return r
}

// What the vault knows about a login that was typed into a page.
const (
	Known   = "known"   // it is stored just like that
	Changed = "changed" // the same account is stored with another password
	New     = "new"
)

// Verdict is the answer of Judge. ID and Name belong to the stored item, unless it is New.
type Verdict struct {
	State string `json:"state"`
	ID    string `json:"id,omitempty"`
	Name  string `json:"name,omitempty"`
}

// Judge compares a login that was typed into a page with those stored for it. username
// may be empty, because many pages ask for it separately.
func Judge(entries []client.Entry, pageURL, username, password string) Verdict {
	var sameUser, all []*client.Entry
	for i := range entries {
		e := &entries[i]
		if Fits(e, pageURL) == site.None {
			continue
		}
		all = append(all, e)
		if username == "" || strings.EqualFold(strings.TrimSpace(e.Username), strings.TrimSpace(username)) {
			sameUser = append(sameUser, e)
		}
	}
	for _, e := range sameUser {
		if e.Password == password {
			return Verdict{State: Known, ID: e.ID, Name: e.Name}
		}
	}
	// Without a user name it is only clear which login is meant if there is just one.
	if len(sameUser) > 0 && (username != "" || len(all) == 1) {
		return Verdict{State: Changed, ID: sameUser[0].ID, Name: sameUser[0].Name}
	}
	return Verdict{State: New}
}

// Draft prepares a new item for a login on a page.
func Draft(pageURL, username, password string) client.ItemData {
	return client.ItemData{
		Type: client.TypeLogin, Name: site.Host(pageURL), Username: strings.TrimSpace(username), Password: password,
		URIs: []string{site.Origin(pageURL)},
	}
}
