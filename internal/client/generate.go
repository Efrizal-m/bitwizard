package client

import (
	"crypto/rand"
	"errors"
	"math/big"
	"strings"
	"unicode/utf8"

	"github.com/Efrizal-m/bitwizard/internal/strength"
	"github.com/Efrizal-m/bitwizard/internal/words"
)

// CheckMasterPassword applies a minimum bar to a new master password, or to the password
// of an export. about are words that somebody who attacks it would try, such as the
// account's email address. It is a floor, not a strength meter: the vault is only as
// strong as this password, so a passphrase of several random words is the right choice.
func CheckMasterPassword(password string, about ...string) error {
	distinct := map[rune]bool{}
	for _, r := range password {
		distinct[r] = true
	}
	switch {
	case utf8.RuneCountInString(password) < 12:
		return errors.New("master password must be at least 12 characters; a passphrase of four or more random words is better")
	case len(distinct) < 6:
		return errors.New("master password repeats too few distinct characters")
	case strength.Weakness(password, strength.Personals(about...)) != "":
		return errors.New("master password is easy to guess; use a passphrase of four or more random words")
	}
	return nil
}

// GenOptions selects the character classes of a generated password.
type GenOptions struct {
	Length    int  `json:"length"`
	NoUpper   bool `json:"no_upper"`
	NoLower   bool `json:"no_lower"`
	NoDigits  bool `json:"no_digits"`
	NoSymbols bool `json:"no_symbols"`
}

// Look-alike characters (l, I, O, 0, 1) are left out so passwords survive being read aloud or retyped.
const (
	genLower   = "abcdefghijkmnopqrstuvwxyz"
	genUpper   = "ABCDEFGHJKLMNPQRSTUVWXYZ"
	genDigits  = "23456789"
	genSymbols = "!@#$%^&*-_=+?"
)

// GeneratePassword returns a random password drawn uniformly from all strings of the
// requested length that contain at least one character of every selected class.
func GeneratePassword(o GenOptions) (string, error) {
	var classes []string
	for _, c := range []struct {
		off bool
		set string
	}{{o.NoLower, genLower}, {o.NoUpper, genUpper}, {o.NoDigits, genDigits}, {o.NoSymbols, genSymbols}} {
		if !c.off {
			classes = append(classes, c.set)
		}
	}
	if len(classes) == 0 {
		return "", errors.New("at least one character class must be enabled")
	}
	if o.Length < 8 || o.Length > 128 {
		return "", errors.New("password length must be between 8 and 128")
	}
	alphabet := strings.Join(classes, "")
	size := big.NewInt(int64(len(alphabet)))
	for {
		out := make([]byte, o.Length)
		for i := range out {
			n, err := rand.Int(rand.Reader, size)
			if err != nil {
				return "", err
			}
			out[i] = alphabet[n.Int64()]
		}
		complete := true
		for _, set := range classes {
			complete = complete && strings.ContainsAny(string(out), set)
		}
		if complete { // rejection keeps the distribution uniform over the valid strings
			return string(out), nil
		}
	}
}

// Bounds and default for the number of words in a passphrase. Each word adds about
// 12.9 bits, so five random words are worth roughly 64 bits.
const (
	MinWords     = 4
	MaxWords     = 12
	DefaultWords = 5
)

// GeneratePassphrase returns n words drawn uniformly and independently at random,
// separated by hyphens.
func GeneratePassphrase(n int) (string, error) {
	if n < MinWords || n > MaxWords {
		return "", errors.New("a passphrase has between 4 and 12 words")
	}
	list := words.EFF()
	size := big.NewInt(int64(len(list)))
	out := make([]string, n)
	for i := range out {
		k, err := rand.Int(rand.Reader, size)
		if err != nil {
			return "", err
		}
		out[i] = list[k.Int64()]
	}
	return strings.Join(out, "-"), nil
}
