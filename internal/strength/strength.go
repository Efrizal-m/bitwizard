// Package strength tells whether a password is easy to guess, and why.
//
// Whoever steals the password list of a site does not try all combinations of characters.
// They try what people use: common passwords, words, names, dates and patterns on the
// keyboard, with a capital letter in front and a few digits at the end. This package does
// the same with a password that it already has. It takes the password apart into pieces of
// that kind and adds up how many guesses the cheapest way of putting it together takes.
//
// The method is that of zxcvbn (Daniel Wheeler, USENIX Security 2016), with words, names
// and phone numbers from Indonesia. Nothing here is a secret, so nothing is constant-time.
package strength

import (
	"math"
	"unicode"
)

// Reason says what makes a password easy to guess.
type Reason string

const (
	Common   Reason = "common"   // it is one of the passwords that people use most
	Personal Reason = "personal" // it is made from the site's name or a username
	Word     Reason = "word"     // it is mostly a word, or something else that is common
	Pattern  Reason = "pattern"  // it is like 12345, qwerty or aaaa
	Date     Reason = "date"     // it is mostly a date
	Phone    Reason = "phone"    // it is mostly a phone number
	Short    Reason = "short"    // there is too little of it
)

const (
	// enough is the number of guesses that a good password withstands, as a power of ten.
	// A single graphics card makes that many in less than a second against a site that
	// stored its passwords carelessly, and needs weeks against one that did it well.
	enough = 10
	// minLength is what sites and standards ask for at least.
	minLength = 8
	// maxPIN is the length up to which digits are taken for a PIN. A PIN cannot be made
	// stronger, so only the ones that everybody tries first count as weak.
	maxPIN = 6
	// maxLength is how much of a long password is looked at.
	maxLength = 64
	// perPiece is how many times more there is to try with every further piece, as a power
	// of ten. An attacker goes through what is simpler first.
	perPiece = 3
)

// Weakness returns what makes a password easy to guess, or "" if it is good enough.
// personal are words that somebody who attacks its owner would try, see Personals.
func Weakness(password string, personal ...Words) Reason {
	known.once.Do(load)
	runes := []rune(password)
	n := len(runes)
	guesses, why := search(runes[:min(n, maxLength)], personal)
	switch {
	case n == 0:
		return ""
	case n <= maxPIN && class(runes) == digit:
		if guesses < float64(n+1)/2 {
			return why
		}
		return ""
	case guesses >= enough && n >= minLength:
		return ""
	}
	return why
}

// piece is a part of a password that is guessed as a whole: the characters from i up to,
// but not including, j.
type piece struct {
	i, j    int
	guesses float64 // as a power of ten
	why     Reason
}

// search finds the cheapest way to put a password together from pieces. It returns how
// many guesses that takes, as a power of ten, and why its longest piece is no better.
func search(runes []rune, personal []Words) (float64, Reason) {
	n := len(runes)
	if n == 0 {
		return 0, Short
	}
	var pieces []piece
	for _, find := range []func([]rune, []Words) []piece{listed, sequences, keyboard, dates, phones, repeats, leftovers} {
		pieces = append(pieces, find(runes, personal)...)
	}
	ending := make([][]piece, n+1)
	for _, p := range pieces {
		if p.j-p.i < n { // the attacker has to find out what the other pieces are
			p.guesses = max(p.guesses, math.Log10(floor(p.j-p.i)))
		}
		ending[p.j] = append(ending[p.j], p)
	}

	// best[j][k] is the cheapest way to make the first j characters from k pieces, and
	// last[j][k] is the last of these pieces.
	best, last := make([][]float64, n+1), make([][]piece, n+1)
	for j := range best {
		best[j], last[j] = make([]float64, n+1), make([]piece, n+1)
		for k := range best[j] {
			best[j][k] = math.Inf(1)
		}
	}
	best[0][0] = 0
	for j := 1; j <= n; j++ {
		for _, p := range ending[j] {
			for k := 1; k <= p.i+1; k++ {
				if sum := best[p.i][k-1] + p.guesses; sum < best[j][k] {
					best[j][k], last[j][k] = sum, p
				}
			}
		}
	}

	// k pieces can stand in k! orders.
	total, count, orders := math.Inf(1), 0, 0.0
	for k := 1; k <= n; k++ {
		orders += math.Log10(float64(k))
		if sum := addLogs(best[n][k]+orders, perPiece*float64(k-1)); sum < total {
			total, count = sum, k
		}
	}
	var main piece
	for j, k := n, count; j > 0; k-- {
		p := last[j][k]
		if p.j-p.i >= main.j-main.i {
			main = p
		}
		j = p.i
	}
	if part := runes[main.i:main.j]; main.why == Common && len(part) < n {
		main.why = Word
		if class(part) == digit {
			main.why = Pattern
		}
	}
	return total, main.why
}

// floor is the least that a piece costs if there is more to the password.
func floor(length int) float64 {
	if length == 1 {
		return 10
	}
	return 50
}

// addLogs returns log10(10^a + 10^b).
func addLogs(a, b float64) float64 {
	if a < b {
		a, b = b, a
	}
	return a + math.Log10(1+math.Pow(10, b-a))
}

// Kinds of characters. A set of them is the sum.
const (
	lower = 1 << iota
	upper
	digit
	symbol
	other // not ASCII
)

func classOf(r rune) int {
	switch {
	case 'a' <= r && r <= 'z':
		return lower
	case 'A' <= r && r <= 'Z':
		return upper
	case '0' <= r && r <= '9':
		return digit
	case r <= unicode.MaxASCII:
		return symbol
	}
	return other
}

func class(runes []rune) (set int) {
	for _, r := range runes {
		set |= classOf(r)
	}
	return set
}

// size is how many characters there are in a set of kinds.
func size(set int) (n float64) {
	for i, count := range []float64{26, 26, 10, 33, 100} {
		if set&(1<<i) != 0 {
			n += count
		}
	}
	return n
}

// leftovers makes a piece of every part of the password, for what is nothing in
// particular. People prefer what they can pronounce and remember, so after the first two
// letters of a word there are fewer that can follow than the alphabet has. The same goes
// for digits and symbols. Only what mixes them looks like a machine has made it.
func leftovers(runes []rune, _ []Words) (out []piece) {
	const next = 10
	for i := range runes {
		set := 0
		for j := i + 1; j <= len(runes); j++ {
			set |= classOf(runes[j-1])
			length := float64(j - i)
			guesses := length * math.Log10(size(set))
			switch caps := capitals(runes[i:j]); {
			case set == digit || set == symbol:
				guesses = length * math.Log10(next)
			case set&^(lower|upper) == 0 && caps <= math.Log10(2):
				first := min(length, 2)
				guesses = first*math.Log10(26) + (length-first)*math.Log10(next) + caps
			}
			out = append(out, piece{i, j, guesses, Short})
		}
	}
	return out
}

// capitals is how many ways of capitalizing a word there are that are as likely as the
// one it has, as a power of ten.
func capitals(word []rune) float64 {
	up, low := 0, 0
	for _, r := range word {
		if unicode.IsUpper(r) {
			up++
		} else if unicode.IsLower(r) {
			low++
		}
	}
	switch {
	case up == 0:
		return 0
	case low == 0 || up == 1 && (unicode.IsUpper(word[0]) || unicode.IsUpper(word[len(word)-1])):
		return math.Log10(2)
	}
	return subsets(up+low, min(up, low))
}

// subsets is the number of ways to choose at least one and at most k of n things, as a
// power of ten.
func subsets(n, k int) float64 {
	sum, ways := 0.0, 1.0
	for i := 1; i <= k; i++ {
		ways *= float64(n-i+1) / float64(i)
		sum += ways
	}
	return math.Log10(sum)
}
