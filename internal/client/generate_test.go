package client

import (
	"strings"
	"testing"

	"github.com/Efrizal-m/bitwizard/internal/words"
)

func TestGeneratePassword(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		pw, err := GeneratePassword(GenOptions{Length: 12})
		if err != nil {
			t.Fatal(err)
		}
		for _, set := range []string{genLower, genUpper, genDigits, genSymbols} {
			if !strings.ContainsAny(pw, set) {
				t.Fatalf("%q lacks a character from %q", pw, set)
			}
		}
		if len(pw) != 12 || seen[pw] {
			t.Fatalf("%q has the wrong length or repeats", pw)
		}
		seen[pw] = true
	}
	pw, err := GeneratePassword(GenOptions{Length: 30, NoSymbols: true, NoUpper: true})
	if err != nil || strings.ContainsAny(pw, genSymbols+genUpper) {
		t.Fatalf("disabled classes appear in %q, %v", pw, err)
	}
	for _, bad := range []GenOptions{{Length: 7}, {Length: 129}, {Length: 20, NoLower: true, NoUpper: true, NoDigits: true, NoSymbols: true}} {
		if pw, err := GeneratePassword(bad); err == nil {
			t.Errorf("GeneratePassword(%+v) = %q, want an error", bad, pw)
		}
	}
}

func TestGeneratePassphrase(t *testing.T) {
	list := words.EFF()
	if len(list) != 7772 {
		t.Fatalf("word list has %d usable entries, want 7772", len(list))
	}
	known := map[string]bool{}
	for _, w := range list {
		if known[w] || len(w) < 3 || strings.ToLower(w) != w {
			t.Fatalf("bad entry %q", w)
		}
		known[w] = true
	}
	first := map[string]bool{}
	for i := 0; i < 100; i++ {
		p, err := GeneratePassphrase(DefaultWords)
		if err != nil {
			t.Fatal(err)
		}
		parts := strings.Split(p, "-")
		if len(parts) != DefaultWords {
			t.Fatalf("%q does not have %d words", p, DefaultWords)
		}
		for _, w := range parts {
			if !known[w] {
				t.Fatalf("%q is not in the list", w)
			}
		}
		if err := CheckMasterPassword(p); err != nil {
			t.Errorf("generated passphrase %q fails the master password check: %v", p, err)
		}
		first[parts[0]] = true
	}
	// 100 draws from 7772 words repeat now and then, but never collapse to a few values.
	if len(first) < 90 {
		t.Errorf("only %d distinct first words in 100 passphrases", len(first))
	}
	for _, n := range []int{MinWords - 1, MaxWords + 1} {
		if _, err := GeneratePassphrase(n); err == nil {
			t.Errorf("GeneratePassphrase(%d) succeeded", n)
		}
	}
}

func TestCheckMasterPassword(t *testing.T) {
	for _, weak := range []string{"", "pendek", "sebelas-ch", "aaaaaaaaaaaaaaaa", "abababababababab", "aabcbacbbaac",
		"password1234", "Bismillah123!", "Jakarta@2024", "wuragil.kencana90"} {
		if CheckMasterPassword(weak, "wuragil.kencana@example.com") == nil {
			t.Errorf("accepted %q", weak)
		}
	}
	if err := CheckMasterPassword("kuda benar baterai staples"); err != nil {
		t.Errorf("rejected a passphrase: %v", err)
	}
}
