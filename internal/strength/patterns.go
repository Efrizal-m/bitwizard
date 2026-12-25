package strength

import (
	"math"
	"slices"
	"strconv"
	"strings"
)

// sequences finds runs like abcd, 4321 or 13579.
func sequences(runes []rune, _ []Words) (out []piece) {
	for i := 0; i+2 < len(runes); {
		step := runes[i+1] - runes[i]
		j := i + 1
		for j < len(runes) && runes[j]-runes[j-1] == step && classOf(runes[j]) == classOf(runes[i]) {
			j++
		}
		steady := step == 1 || step == -1 || classOf(runes[i]) == digit && (step == 2 || step == -2)
		if j-i < 3 || !steady {
			i = max(i+1, j-1)
			continue
		}
		starts := 26.0
		if strings.ContainsRune("aAzZ019", runes[i]) {
			starts = 4
		} else if classOf(runes[i]) == digit {
			starts = 10
		}
		if step != 1 {
			starts *= 2
		}
		out = append(out, piece{i, j, math.Log10(starts * float64(j-i)), Pattern})
		i = j - 1
	}
	return out
}

// A key is where a character is on a keyboard. Rows lie shifted by half a key on a
// computer and exactly below each other on the number pad of a phone.
type key struct{ row, col int }

type layout struct {
	keys    map[rune]key
	shifted map[rune]bool
	near    []key   // from a key to its neighbours
	starts  float64 // how many keys there are
	degree  float64 // how many neighbours a key has on average
}

func newLayout(near []key, plain, shifted []string) *layout {
	l := &layout{keys: map[rune]key{}, shifted: map[rune]bool{}, near: near}
	for row, chars := range plain {
		for col, r := range []rune(chars) {
			if r != ' ' {
				l.keys[r] = key{row, col}
			}
		}
	}
	l.starts = float64(len(l.keys))
	places := map[key]bool{}
	for _, at := range l.keys {
		places[at] = true
	}
	for at := range places {
		for _, d := range near {
			if places[key{at.row + d.row, at.col + d.col}] {
				l.degree += 1 / l.starts
			}
		}
	}
	for row, chars := range shifted {
		for col, r := range []rune(chars) {
			l.keys[r], l.shifted[r] = key{row, col}, true
		}
	}
	return l
}

func newLayouts() []*layout {
	return []*layout{
		newLayout([]key{{0, -1}, {0, 1}, {-1, 0}, {-1, 1}, {1, -1}, {1, 0}},
			[]string{"`1234567890-=", " qwertyuiop[]\\", " asdfghjkl;'", " zxcvbnm,./"},
			[]string{"~!@#$%^&*()_+", " QWERTYUIOP{}|", " ASDFGHJKL:\"", " ZXCVBNM<>?"}),
		newLayout([]key{{0, -1}, {0, 1}, {-1, -1}, {-1, 0}, {-1, 1}, {1, -1}, {1, 0}, {1, 1}},
			[]string{"123", "456", "789", " 0 "}, nil),
	}
}

// keyboard finds what is typed by moving from one key to the next, like qwerty or 1qaz.
func keyboard(runes []rune, _ []Words) (out []piece) {
	for _, l := range known.layouts {
		for i := 0; i+2 < len(runes); {
			j, turns, last, shifted := i+1, 0, -1, 0
			if l.shifted[runes[i]] {
				shifted++
			}
			for ; j < len(runes); j++ {
				way := l.way(runes[j-1], runes[j])
				if way < 0 {
					break
				}
				if way != last {
					turns++
				}
				last = way
				if l.shifted[runes[j]] {
					shifted++
				}
			}
			if j-i >= 3 {
				out = append(out, piece{i, j, l.guesses(j-i, turns, shifted), Pattern})
			}
			i = j
		}
	}
	return out
}

// way tells in which direction the key of b is from that of a, or -1 if it is not next to it.
func (l *layout) way(a, b rune) int {
	from, ok := l.keys[a]
	to, ok2 := l.keys[b]
	if !ok || !ok2 {
		return -1
	}
	return slices.Index(l.near, key{to.row - from.row, to.col - from.col})
}

// guesses counts the ways over the keyboard of up to this length with up to this many
// turns, as a power of ten.
func (l *layout) guesses(length, turns, shifted int) float64 {
	sum := 0.0
	for i := 2; i <= length; i++ {
		ways := 1.0 // to choose j-1 of i-1 places for a turn
		for j := 1; j <= min(turns, i-1); j++ {
			sum += ways * l.starts * math.Pow(l.degree, float64(j))
			ways *= float64(i-j) / float64(j)
		}
	}
	out := math.Log10(sum)
	if shifted == length {
		out += math.Log10(2)
	} else if shifted > 0 {
		out += subsets(length, min(shifted, length-shifted))
	}
	return out
}

// cuts are the places where a day without separators can be taken apart, by its length.
var cuts = map[int][][2]int{6: {{2, 4}, {1, 2}}, 7: {{1, 3}, {2, 3}}, 8: {{2, 4}, {4, 6}}}

// dates finds years and days, with the parts of a day in any usual order.
func dates(runes []rune, _ []Words) (out []piece) {
	const days, years, separators = 365, 100, 4
	text := func(i, j int) string { return string(runes[i:j]) }
	for i := range runes {
		for j := i + 4; j <= min(len(runes), i+10); j++ {
			found := func(guesses float64) { out = append(out, piece{i, j, math.Log10(guesses), Date}) }
			if gap := slices.IndexFunc(runes[i:j], func(r rune) bool { return classOf(r) != digit }); gap >= 0 {
				if parts := strings.Split(text(i, j), string(runes[i+gap])); len(parts) == 3 && isDay(parts[0], parts[1], parts[2]) {
					found(days * years * separators)
				}
				continue
			}
			if j-i == 4 && isYear(text(i, j)) {
				found(years)
			}
			for _, cut := range cuts[j-i] {
				if isDay(text(i, i+cut[0]), text(i+cut[0], i+cut[1]), text(i+cut[1], j)) {
					found(days * years)
					break
				}
			}
		}
	}
	return out
}

func isDay(a, b, c string) bool {
	return isYear(c) && isDayOfMonth(a, b) || isYear(a) && isDayOfMonth(b, c)
}

func isDayOfMonth(a, b string) bool {
	x, y := number(a), number(b)
	return len(a) <= 2 && len(b) <= 2 && min(x, y) >= 1 && min(x, y) <= 12 && max(x, y) <= 31
}

func isYear(s string) bool {
	n := number(s)
	return len(s) == 2 && n >= 0 || len(s) == 4 && n >= 1900 && n < 2040
}

// number returns -1 for what is not one.
func number(s string) int {
	n, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		return -1
	}
	return int(n)
}

// phones finds Indonesian mobile numbers. They have been leaked together with the names
// of their owners often enough that one is found sooner than its length suggests.
func phones(runes []rune, _ []Words) (out []piece) {
	for i := 0; i < len(runes); {
		j := i
		for j < len(runes) && classOf(runes[j]) == digit {
			j++
		}
		local, ok := strings.CutPrefix(string(runes[i:j]), "62")
		if !ok {
			local, ok = strings.CutPrefix(local, "0")
		}
		if ok && strings.HasPrefix(local, "8") && len(local) >= 9 && len(local) <= 12 {
			out = append(out, piece{i, j, 8, Phone})
		}
		i = j + 1
	}
	return out
}

// repeats finds what follows itself, like aaaa or pikapika.
func repeats(runes []rune, personal []Words) (out []piece) {
	for i := range runes {
		end := 0
		for size := 1; i+2*size <= len(runes); size++ {
			if i > 0 && runes[i-1] == runes[i-1+size] {
				continue // this repetition began earlier
			}
			j := i + size
			for j < len(runes) && runes[j] == runes[j-size] {
				j++
			}
			j -= (j - i) % size
			if j-i < 3 || j == i+size || j <= end {
				continue
			}
			end = j
			guesses, why := search(runes[i:i+size], personal)
			if why == Common {
				why = Word
			} else if why == Short {
				why = Pattern
			}
			out = append(out, piece{i, j, guesses + math.Log10(float64((j-i)/size)), why})
		}
	}
	return out
}
