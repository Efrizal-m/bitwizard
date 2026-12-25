// Package words holds the word list for passphrases.
package words

import (
	_ "embed"
	"strings"
	"sync"
)

// eff_large_wordlist.txt is the EFF's large word list for passphrases, sorted. See
// THIRD_PARTY_NOTICES.md for its licence.
//
//go:embed eff_large_wordlist.txt
var effLargeWordlist string

// EFF returns the list to draw from. The four entries that contain a hyphen are left out
// so that a hyphen can separate the words without ambiguity.
var EFF = sync.OnceValue(func() []string {
	var out []string
	for _, w := range strings.Fields(effLargeWordlist) {
		if !strings.Contains(w, "-") {
			out = append(out, w)
		}
	}
	return out
})
