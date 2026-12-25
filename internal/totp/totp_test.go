package totp

import (
	"errors"
	"net/url"
	"testing"
	"time"
)

// The vectors of RFC 6238, appendix B, for SHA-1. The RFC lists eight digits; six-digit
// codes are their last six.
func TestCodeMatchesTheRFC(t *testing.T) {
	secret := []byte("12345678901234567890")
	for at, want := range map[int64]string{
		59: "287082", 1111111109: "081804", 1111111111: "050471",
		1234567890: "005924", 2000000000: "279037", 20000000000: "353130",
	} {
		if got := Code(secret, Step(time.Unix(at, 0))); got != want {
			t.Errorf("code at %d = %s, want %s", at, got, want)
		}
	}
}

func TestCheckAllowsForClockDifferences(t *testing.T) {
	secret, now := NewSecret(), time.Unix(1_800_000_015, 0)
	for offset, want := range map[int64]bool{-2: false, -1: true, 0: true, 1: true, 2: false} {
		step, ok := Check(secret, Code(secret, Step(now)+offset), now)
		if ok != want || (ok && step != Step(now)+offset) {
			t.Errorf("code from step %+d: accepted %v as step %d", offset, ok, step-Step(now))
		}
	}
	for _, code := range []string{"", "12345", "1234567", "abcdef"} {
		if _, ok := Check(secret, code, now); ok {
			t.Errorf("accepted %q", code)
		}
	}
}

func TestURL(t *testing.T) {
	u, err := url.Parse(URL("BitWizard", "budi+x@example.com", []byte("12345678901234567890")))
	if err != nil || u.Scheme != "otpauth" || u.Host != "totp" || u.Path != "/BitWizard:budi+x@example.com" ||
		u.Query().Get("secret") != "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" || u.Query().Get("issuer") != "BitWizard" {
		t.Errorf("URL = %v, %v", u, err)
	}
}

// The rest of appendix B: each algorithm has a secret of its own length, and eight digits.
func TestKeysWithOtherSettingsMatchTheRFC(t *testing.T) {
	const ascii = "1234567890123456789012345678901234567890123456789012345678901234"
	for _, c := range []struct {
		algorithm string
		size      int
		want      map[int64]string
	}{
		{"SHA1", 20, map[int64]string{59: "94287082", 1111111109: "07081804", 20000000000: "65353130"}},
		{"SHA256", 32, map[int64]string{59: "46119246", 1111111109: "68084774", 20000000000: "77737706"}},
		{"sha512", 64, map[int64]string{59: "90693936", 1111111109: "25091201", 20000000000: "47863826"}},
	} {
		k, err := ParseKey("otpauth://totp/Bank:budi?secret=" + Encode([]byte(ascii[:c.size])) + "&digits=8&period=30&algorithm=" + c.algorithm)
		if err != nil {
			t.Fatal(err)
		}
		for at, want := range c.want {
			if got, until := k.Code(time.Unix(at, 0)); got != want || until.Unix() != (at/30+1)*30 {
				t.Errorf("%s at %d = %s until %d, want %s", c.algorithm, at, got, until.Unix(), want)
			}
		}
	}
}

func TestParseKey(t *testing.T) {
	now := time.Unix(59, 0)
	for _, text := range []string{
		"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", " gezd gnbv gy3t qojq gezd gnbv gy3t qojq\n", "GEZD-GNBV-GY3T-QOJQ-GEZD-GNBV-GY3T-QOJQ",
		"otpauth://totp/x?secret=gezdgnbvgy3tqojqgezdgnbvgy3tqojq", "OTPAUTH://TOTP/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Y&algorithm=SHA1",
	} {
		k, err := ParseKey(text)
		if err != nil {
			t.Errorf("%q: %v", text, err)
			continue
		}
		if code, _ := k.Code(now); code != "287082" {
			t.Errorf("%q gives %s", text, code)
		}
	}
	// Padding, and secrets shorter than the RFC allows, which some sites hand out.
	if k, err := ParseKey("JBSWY3DP======"); err != nil || len(k.secret) != 5 {
		t.Errorf("padded secret: %v", err)
	}
	if k, err := ParseKey("otpauth://totp/x?secret=JBSWY3DP&period=60"); err != nil {
		t.Error(err)
	} else if _, until := k.Code(time.Unix(61, 0)); until.Unix() != 120 {
		t.Errorf("a code with a period of 60 lasts until %d", until.Unix())
	}
	if c, err := Now("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", now); err != nil || *c != (Current{Code: "287082", Until: 60_000, Period: 30_000}) {
		t.Errorf("Now = %+v, %v", c, err)
	}
	if _, err := Now("bukan base32!", now); !errors.Is(err, ErrKey) {
		t.Errorf("Now with a bad secret: %v", err)
	}
	for _, text := range []string{
		"", "   ", "bukan base32!", "12345678", "steam://JBSWY3DP", "otpauth://hotp/x?secret=JBSWY3DP&counter=1", "otpauth://totp/x",
		"otpauth://totp/x?secret=JBSWY3DP&digits=99", "otpauth://totp/x?secret=JBSWY3DP&digits=x", "otpauth://totp/x?secret=JBSWY3DP&period=0",
		"otpauth://totp/x?secret=JBSWY3DP&algorithm=MD5", "https://example.com/?secret=JBSWY3DP",
	} {
		if _, err := ParseKey(text); !errors.Is(err, ErrKey) {
			t.Errorf("ParseKey(%q) = %v, want ErrKey", text, err)
		}
	}
}
