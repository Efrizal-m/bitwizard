// Package site decides whether a stored login belongs to the web page that asks for it.
//
// This is what stands between a password and a look-alike page, so it errs on the side
// of saying no: the user can still copy a login by hand, or add the address to it.
package site

import (
	_ "embed"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
)

// Fit says how well an address stored with a login fits a page.
type Fit int

const (
	// None: a different site, or one that cannot be trusted to be the same.
	None Fit = iota
	// SameSite: another host of the same owner, such as accounts.example.com and
	// www.example.com. Who owns what follows the Public Suffix List.
	SameSite
	// SameHost: the very same host. A leading "www." makes no difference.
	SameHost
)

type address struct {
	scheme string // empty if the address did not say
	host   string // lower case, ASCII, without "www."
	port   string // empty if it is the usual one
	domain string // the part that has one owner; empty for IP addresses, localhost and the like
}

// Compare tells how well a stored address fits the page at pageURL.
//
// A page without HTTPS only fits an address that says http itself, because anyone on the
// same network can pose as such a page. Addresses inside a private network, which often
// have no HTTPS, need not say so.
func Compare(pageURL, stored string) Fit {
	page, ok := parse(pageURL)
	if !ok || page.scheme == "" {
		return None
	}
	want, ok := parse(stored)
	if !ok {
		return None
	}
	if page.scheme == "http" && want.scheme != "http" && (want.scheme == "https" || page.domain != "") {
		return None
	}
	switch {
	case page.host == want.host && page.port == want.port:
		return SameHost
	case page.domain != "" && page.domain == want.domain:
		return SameSite
	}
	return None
}

// Host returns the host of an address the way people know it, or "" if it has none.
func Host(raw string) string {
	a, ok := parse(raw)
	if !ok {
		return ""
	}
	if a.port != "" {
		return a.host + ":" + a.port
	}
	return a.host
}

// Origin returns the scheme, host and port of a page exactly as the browser compares
// them, or "" if it is not a web page.
func Origin(pageURL string) string {
	u, err := url.Parse(pageURL)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

// Private reports whether an address is an IP address or a name without a domain, such as
// localhost. Machines like that seldom have a certificate.
func Private(raw string) bool {
	a, ok := parse(raw)
	return ok && a.domain == ""
}

// Owner names the site that an address belongs to: the part of the host that has one
// owner, or all of it for an IP address and the like. It is "" if there is no host.
//
// This is for grouping what is stored, and too generous for deciding where a password may
// go: it also takes the name of an Android app, which starts with its maker's domain
// backwards, at its word.
func Owner(raw string) string {
	if name, ok := strings.CutPrefix(strings.TrimSpace(raw), "androidapp://"); ok {
		labels := strings.Split(strings.TrimRight(name, "/"), ".")
		slices.Reverse(labels)
		raw = strings.Join(labels, ".")
	}
	a, ok := parse(raw)
	if ok && a.domain != "" {
		return a.domain
	}
	return a.host
}

func parse(raw string) (address, bool) {
	raw = strings.TrimSpace(raw)
	var a address
	if !strings.Contains(raw, "://") {
		raw = "//" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return a, false
	}
	a.scheme = u.Scheme // already in lower case
	if a.scheme != "" && a.scheme != "https" && a.scheme != "http" {
		return a, false // an app or a file, for example androidapp://
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host = asciiHost(host); host == "" {
		return a, false
	}
	a.port = u.Port()
	if a.port == "443" && a.scheme != "http" || a.port == "80" && a.scheme == "http" {
		a.port = ""
	}
	if _, err := netip.ParseAddr(host); err != nil {
		a.domain = registrable(host)
	}
	// Only where there is something left that can stand on its own.
	if bare, ok := strings.CutPrefix(host, "www."); ok && a.domain != "" && host != a.domain {
		host = bare
	}
	a.host = host
	return a, true
}

//go:embed suffixes.txt
var suffixList string

var suffixes = sync.OnceValue(func() map[string]bool {
	rules := make(map[string]bool, 11_000)
	for line := range strings.Lines(suffixList) {
		if !strings.HasPrefix(line, "//") {
			rules[strings.TrimSuffix(line, "\n")] = true
		}
	}
	return rules
})

// registrable returns the part of a host name that somebody can register: one label more
// than the public suffix. It is "" for a public suffix itself and for single labels.
func registrable(host string) string {
	labels := strings.Split(host, ".")
	for _, l := range labels {
		if l == "" {
			return ""
		}
	}
	rules := suffixes()
	size := 1 // an unknown top-level domain counts as a public suffix
	for i := range labels {
		name := strings.Join(labels[i:], ".")
		if rules["!"+name] { // an exception: the suffix is one label shorter
			size = len(labels) - i - 1
			break
		}
		if rules[name] {
			size = max(size, len(labels)-i)
		}
		if i > 0 && rules["*."+name] {
			size = max(size, len(labels)-i+1)
		}
	}
	if len(labels) <= size {
		return ""
	}
	return strings.Join(labels[len(labels)-size-1:], ".")
}

func isASCII(s string) bool {
	for i := range len(s) {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}
