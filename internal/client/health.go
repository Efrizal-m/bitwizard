package client

import (
	"cmp"
	"crypto/sha1"
	"slices"

	"github.com/Efrizal-m/bitwizard/internal/site"
	"github.com/Efrizal-m/bitwizard/internal/strength"
)

// Health tells which passwords should be changed. What others get to see of it names items
// by their IDs and is not secret.
type Health struct {
	// Checked is how many items have a password. Those in the trash are left out.
	Checked int `json:"checked"`
	// Weak are the items whose password is easy to guess.
	Weak []WeakPassword `json:"weak"`
	// Reused has a list of items for every password that more than one site knows.
	Reused [][]string `json:"reused"`
	// Leaked are the items whose password was found by a LeakCheck, and Unasked is how many
	// different passwords have not been through one.
	Leaked  []LeakedPassword `json:"leaked"`
	Unasked int              `json:"unasked"`

	order []digest            // the hashes of the passwords, by the names of their items
	items map[digest][]string // the IDs of the items with that password
}

// WeakPassword is an item with a password that is easy to guess, and what makes it so.
type WeakPassword struct {
	ID     string          `json:"id"`
	Reason strength.Reason `json:"reason"`
}

// Health looks at every password in the vault. Items that cannot be decrypted are left
// out, as they are everywhere else.
func (v *Vault) Health() (*Health, error) {
	h, err := v.health()
	if err != nil {
		return nil, err
	}
	out := *h
	out.Leaked = []LeakedPassword{}
	for _, d := range h.order {
		count, known := v.leaks[d]
		if !known {
			out.Unasked++
		} else if count > 0 {
			for _, id := range h.items[d] {
				out.Leaked = append(out.Leaked, LeakedPassword{ID: id, Count: count})
			}
		}
	}
	slices.SortStableFunc(out.Leaked, func(a, b LeakedPassword) int { return cmp.Compare(b.Count, a.Count) })
	return &out, nil
}

// health does the part of the work that only has to be done again after a change.
func (v *Vault) health() (*Health, error) {
	if v.report != nil {
		return v.report, nil
	}
	entries, err := v.Entries(false)
	if v.key == nil {
		return nil, err
	}
	// Somebody who has the password list of a site also has the usernames in it, and
	// people make passwords from those, for other sites as well.
	mine := []string{v.State.Email}
	for _, e := range entries {
		mine = append(mine, e.Username)
	}
	owner := strength.Personals(mine...)

	h := &Health{Weak: []WeakPassword{}, Reused: [][]string{}, items: map[digest][]string{}}
	groups := map[digest][]*Entry{}
	for i := range entries {
		e := &entries[i]
		if e.Password == "" {
			continue
		}
		h.Checked++
		if reason := strength.Weakness(e.Password, owner, strength.Personals(append([]string{e.Name}, e.URIs...)...)); reason != "" {
			h.Weak = append(h.Weak, WeakPassword{ID: e.ID, Reason: reason})
		}
		d := sha1.Sum([]byte(e.Password))
		if groups[d] == nil {
			h.order = append(h.order, d)
		}
		groups[d] = append(groups[d], e)
		h.items[d] = append(h.items[d], e.ID)
	}
	for _, d := range h.order {
		if severalSites(groups[d]) {
			h.Reused = append(h.Reused, h.items[d])
		}
	}
	slices.SortStableFunc(h.Reused, func(a, b []string) int { return cmp.Compare(len(b), len(a)) })
	v.report = h
	return h, nil
}

// severalSites tells whether items belong to more than one site. An item with several
// addresses holds them together, and one without any is a site of its own.
func severalSites(group []*Entry) bool {
	var sites [][]string // each with all the owners that belong together
	for _, e := range group {
		var owners []string
		for _, uri := range e.URIs {
			if owner := site.Owner(uri); owner != "" {
				owners = append(owners, owner)
			}
		}
		sites = slices.DeleteFunc(sites, func(other []string) bool {
			shared := slices.ContainsFunc(other, func(o string) bool { return slices.Contains(owners, o) })
			if shared {
				owners = append(owners, other...)
			}
			return shared
		})
		sites = append(sites, owners)
	}
	return len(sites) > 1
}
