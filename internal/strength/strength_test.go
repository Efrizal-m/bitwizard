package strength

import (
	"math"
	"strings"
	"testing"
	"unicode/utf8"
)

func init() { known.once.Do(load) }

func TestWeakness(t *testing.T) {
	owner := Personals("efrizal.m@gmail.com", "zorbalux_77")
	its := Personals("Toko Wanatirta", "https://www.wanatirta.co.id/masuk")
	for password, want := range map[string]Reason{
		// What everybody tries first, also with the usual changes.
		"password": Common, "Password1": Common, "P@ssw0rd": Common, "drowssap": Common, "qwerty123": Common, "1q2w3e4r5t": Common, "bismillah": Common,

		// Words, names and places, and what people add to please a password rule.
		"kucing99": Word, "Sayang123!": Word, "s4y4ngku": Common, "Jakarta@2024!": Word, "budisantoso90": Word, "nasigoreng123": Word,
		"Persib1933": Word, "SitiAminah88": Word, "Bismillah2020!": Word, "correct1": Word, "!QAZ2wsx#EDC": Word, "lupapassword": Word, "17agustus1945": Word,

		// The owner and the site.
		"Efrizal1990!": Personal, "zorbalux123": Personal, "Wanatirta#2024": Personal, "tokowanatirta": Personal, "atritanaw": Personal,

		// Patterns.
		"zxcvbnm,./": Pattern, "aaaaaaaaaaaaaaaa": Pattern, "xkxkxkxkxkxk": Pattern, "abcdefgh1234": Pattern, "97531864": Pattern, "6281234567890": Pattern,
		"kucingkucingkucing": Word,

		// Dates and phone numbers.
		"17081945": Date, "17-08-1945": Date, "1945/8/17": Date, "25des1988": Date, "5121998": Date, "081387264519": Phone, "+6281387264519": Phone,

		// Not enough of it, however random.
		"xK9#q": Short, "xK9#qT2": Short, "qxzvkwpj": Short, "82746195": Short, "k": Short,

		// Good ones.
		"": "", "zP4#vNq8!sLw": "", "kJ8#mP2$": "", "x7k2m9qf": "", "merah-7-kuda": "", "gelas-langit-sepeda-kopi": "", "kuda benar baterai staples": "", "correcthorsebatterystaple": "",
		"qzxjkwvbmfpd": "", "kata sandi yang ini panjang sekali": "", "пароль-длинный-очень": "", strings.Repeat("xK9#q-mT2", 400): "",

		// A PIN is as long as it is allowed to be. Only the ones that are tried first are weak.
		"1234": Common, "2580": Pattern, "111111": Common, "121212": Common, "8274": "", "847261": "", "250890": "",
	} {
		if got := Weakness(password, owner, its); got != want {
			guesses, _ := search([]rune(password)[:min(utf8.RuneCountInString(password), maxLength)], []Words{owner, its})
			t.Errorf("%.40q: %q with 10^%.1f guesses, want %q", password, got, guesses, want)
		}
	}
	// Without its owner and its site, one of them is not so easy to find.
	if got := Weakness("Wanatirta#2024"); got != "" {
		t.Errorf("a made-up name is %q for somebody who does not know the site", got)
	}
}

func TestPersonals(t *testing.T) {
	got := Personals("Budi.Santoso90@Mail.example", "Kantor Pusat")
	for _, want := range []string{"budi", "santoso", "santoso90", "mail", "budi.santoso90@mail.example", "kantor", "pusat", "kantorpusat"} {
		if !got[want] {
			t.Errorf("%q is missing in %v", want, got)
		}
	}
	if got["90"] || got[""] {
		t.Errorf("too short to mean anything: %v", got)
	}
}

func TestLists(t *testing.T) {
	for name, list := range map[string]string{"common.txt": commonList, "vocabulary.txt": vocabularyList, "indonesia.txt": indonesiaList} {
		seen := map[string]bool{}
		for line := range strings.Lines(list) {
			word, ok := strings.CutSuffix(line, "\n")
			if !ok || seen[word] || word != strings.ToLower(word) || word != strings.TrimSpace(word) || len(word) < 3 || len(word) > longest {
				t.Errorf("%s: unexpected line %q", name, line)
			}
			seen[word] = true
		}
	}
	if rank := known.common["123456"]; rank != 1 {
		t.Errorf("the most common password has rank %d", rank)
	}
}

func FuzzWeakness(f *testing.F) {
	for _, seed := range []string{"", "aaa", "17-08-1945", "P@ssw0rd!", "0812345678901", "ab\x00\xff", "ñandú", "kupu2", strings.Repeat("ab", 90)} {
		f.Add(seed, "budi")
	}
	f.Fuzz(func(t *testing.T, password, personal string) {
		runes := []rune(password)
		runes = runes[:min(len(runes), maxLength)]
		guesses, why := search(runes, []Words{Personals(personal)})
		if math.IsNaN(guesses) || guesses < 0 || why == "" {
			t.Errorf("%q: 10^%v guesses, %q", password, guesses, why)
		}
		// Nothing takes longer than trying everything.
		if most := float64(len(runes))*math.Log10(size(class(runes))) + 0.31; len(runes) > 0 && guesses > most {
			t.Errorf("%q: 10^%v guesses, but there are only 10^%v like it", password, guesses, most)
		}
	})
}
