package strength

import (
	_ "embed"
	"math"
	"slices"
	"strings"
	"sync"
	"unicode"

	"github.com/Efrizal-m/bitwizard/internal/words"
)

// The first two lists start with what is used most. See THIRD_PARTY_NOTICES.md for their
// sources. The third has names, places and other words that Indonesians make passwords
// from. It was written for this package, in the order of the alphabet.
var (
	//go:embed common.txt
	commonList string
	//go:embed vocabulary.txt
	vocabularyList string
	//go:embed indonesia.txt
	indonesiaList string
)

// longest is the length of the longest entry worth looking for.
const longest = 24

// ranked returns the position of every entry, counted from 1.
func ranked(list string) map[string]int {
	out := make(map[string]int, strings.Count(list, "\n"))
	for word := range strings.Lines(list) {
		out[strings.TrimSuffix(word, "\n")] = len(out) + 1
	}
	return out
}

// known is what the lists say. It is only put together when it is needed. A program that
// never needs it, such as the browser extension, does not even contain the lists.
var known struct {
	once       sync.Once
	common     map[string]int // passwords by their rank
	vocabulary map[string]int // words that are no passwords by themselves
	layouts    []*layout
}

func load() {
	known.common, known.vocabulary = ranked(commonList), ranked(vocabularyList)
	for _, list := range [][]string{strings.Fields(indonesiaList), words.EFF()} {
		for _, word := range list { // these are in no order, so each is worth as much as the list is long
			if rank, ok := known.vocabulary[word]; !ok || rank > len(list) {
				known.vocabulary[word] = len(list)
			}
		}
	}
	known.layouts = newLayouts()
}

// Words are words that do not have to be guessed, or hardly.
type Words map[string]bool

// Personals collects the words in texts that belong to a password's owner or to its site,
// such as a username, an address or a name.
func Personals(texts ...string) Words {
	out := Words{}
	for _, text := range texts {
		text = strings.ToLower(text)
		parts := strings.FieldsFunc(text, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
		parts = append(parts, strings.FieldsFunc(text, func(r rune) bool { return !unicode.IsLetter(r) })...)
		for _, word := range append(parts, text, strings.Join(strings.Fields(text), "")) {
			if len(word) >= 3 {
				out[word] = true
			}
		}
	}
	return out
}

// Characters that stand for a letter. The ones with two meanings are tried both ways.
var (
	leet      = strings.NewReplacer("4", "a", "@", "a", "8", "b", "(", "c", "3", "e", "6", "g", "9", "g", "1", "i", "!", "i", "0", "o", "$", "s", "5", "s", "7", "t", "+", "t", "2", "z")
	otherLeet = strings.NewReplacer("4", "a", "@", "a", "8", "b", "(", "c", "3", "e", "6", "g", "9", "g", "1", "l", "!", "l", "0", "o", "$", "s", "5", "s", "7", "j", "+", "t", "2", "z")
)

// listed finds everything that is in a list: as it is, backwards, and with digits or
// symbols in place of letters.
func listed(runes []rune, personal []Words) (out []piece) {
	n := len(runes)
	plain := make([]rune, n)
	for i, r := range runes {
		plain[i] = unicode.ToLower(r)
	}
	backwards := slices.Clone(plain)
	slices.Reverse(backwards)
	forms := []struct {
		text []rune
		back bool
	}{{plain, false}, {backwards, true}}
	for _, r := range []*strings.Replacer{leet, otherLeet} {
		if decoded := []rune(r.Replace(string(plain))); !slices.Equal(decoded, plain) {
			forms = append(forms, struct {
				text []rune
				back bool
			}{decoded, false})
		}
	}
	for at, form := range forms {
		for i := range n {
			for j := i + 3; j <= min(n, i+longest); j++ {
				word := string(form.text[i:j])
				rank, why := 0, Reason("")
				if r, ok := known.vocabulary[word]; ok {
					rank, why = r, Word
				}
				if r, ok := known.common[word]; ok {
					if why == "" || r < rank {
						rank = r
					}
					why = Common
				}
				if slices.ContainsFunc(personal, func(w Words) bool { return w[word] }) {
					rank, why = 1, Personal
				}
				if why == "" {
					continue
				}
				p := piece{i, j, math.Log10(float64(rank)), why}
				if form.back {
					p.i, p.j, p.guesses = n-j, n-i, p.guesses+math.Log10(2)
				}
				p.guesses += capitals(runes[p.i:p.j])
				if at > 1 {
					p.guesses += substitutions(plain[i:j], form.text[i:j])
				}
				out = append(out, p)
			}
		}
	}
	return out
}

// substitutions is how many ways there are to replace letters like in a word that was
// decoded, as a power of ten.
func substitutions(word, decoded []rune) (sum float64) {
	seen := map[rune]bool{}
	for i, r := range word {
		if r == decoded[i] || seen[r] {
			continue
		}
		seen[r] = true
		swapped, kept := 0, 0
		for k := range word {
			if word[k] == r {
				swapped++
			} else if word[k] == decoded[i] {
				kept++
			}
		}
		if kept == 0 {
			sum += math.Log10(2)
		} else {
			sum += subsets(swapped+kept, min(swapped, kept))
		}
	}
	return sum
}
