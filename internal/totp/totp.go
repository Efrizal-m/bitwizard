// Package totp implements time-based one-time passwords (RFC 6238) the way authenticator
// apps use them: HMAC-SHA-1, six digits, a new code every 30 seconds.
package totp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"time"
)

const (
	// SecretSize is the size of new secrets, the one RFC 4226 recommends.
	SecretSize = 20
	// MinSecretSize is the smallest secret RFC 4226 allows.
	MinSecretSize = 16

	period = 30
	digits = 6
)

// NewSecret returns a random secret.
func NewSecret() []byte {
	b := make([]byte, SecretSize)
	rand.Read(b)
	return b
}

var encoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// Encode writes a secret the way users type it into an authenticator app.
func Encode(secret []byte) string { return encoding.EncodeToString(secret) }

// URL describes an account to an authenticator app, usually as a QR code.
func URL(issuer, account string, secret []byte) string {
	q := url.Values{"secret": {Encode(secret)}, "issuer": {issuer}}
	return "otpauth://totp/" + url.PathEscape(issuer) + ":" + url.PathEscape(account) + "?" + q.Encode()
}

// Step numbers the 30-second interval that t falls into.
func Step(t time.Time) int64 { return t.Unix() / period }

// Code returns the code for a time step.
func Code(secret []byte, step int64) string {
	mac := hmac.New(sha1.New, secret)
	binary.Write(mac, binary.BigEndian, step)
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0xf
	n := binary.BigEndian.Uint32(sum[offset:]) & 0x7fffffff
	return fmt.Sprintf("%0*d", digits, n%1_000_000)
}

// Check compares a code with those for now and for the steps right before and after, as
// clocks differ and typing takes time. It returns the step the code belongs to.
func Check(secret []byte, code string, now time.Time) (step int64, ok bool) {
	current := Step(now)
	for s := current - 1; s <= current+1; s++ {
		if subtle.ConstantTimeCompare([]byte(Code(secret, s)), []byte(code)) == 1 {
			step, ok = s, true
		}
	}
	return step, ok
}
