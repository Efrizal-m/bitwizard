package totp

import (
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
