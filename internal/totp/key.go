package totp

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Key makes the codes for an account somewhere else. Unlike this server's own two-factor
// sign-in, those may use other settings than the usual ones.
type Key struct {
	secret []byte
	hash   func() hash.Hash
	digits int
	period int64 // seconds
}

// ErrKey is returned for a secret that no codes can be made from.
var ErrKey = errors.New("not a usable two-factor secret")

// ParseKey reads a secret the way it was given to the user: as base32 text, however it is
// grouped, or as the otpauth address behind a QR code.
func ParseKey(text string) (*Key, error) {
	k := &Key{hash: sha1.New, digits: digits, period: period}
	secret := strings.TrimSpace(text)
	if strings.Contains(secret, "://") {
		u, err := url.Parse(secret)
		if err != nil || !strings.EqualFold(u.Scheme, "otpauth") || !strings.EqualFold(u.Host, "totp") {
			return nil, fmt.Errorf("%w: only otpauth://totp addresses are supported", ErrKey)
		}
		q := u.Query()
		secret = q.Get("secret")
		switch strings.ToUpper(q.Get("algorithm")) {
		case "", "SHA1":
		case "SHA256":
			k.hash = sha256.New
		case "SHA512":
			k.hash = sha512.New
		default:
			return nil, fmt.Errorf("%w: unknown algorithm %q", ErrKey, q.Get("algorithm"))
		}
		if k.digits, err = number(q.Get("digits"), digits, 6, 8); err != nil {
			return nil, err
		}
		p, err := number(q.Get("period"), period, 10, 300)
		if err != nil {
			return nil, err
		}
		k.period = int64(p)
	}
	secret = strings.ToUpper(strings.NewReplacer(" ", "", "-", "", "\t", "", "=", "").Replace(secret))
	var err error
	if k.secret, err = base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret); err != nil || len(k.secret) == 0 {
		return nil, fmt.Errorf("%w: it is not base32 text", ErrKey)
	}
	return k, nil
}

func number(text string, fallback, low, high int) (int, error) {
	if text == "" {
		return fallback, nil
	}
	n, err := strconv.Atoi(text)
	if err != nil || n < low || n > high {
		return 0, fmt.Errorf("%w: %q is out of range", ErrKey, text)
	}
	return n, nil
}

// Code returns the code for a moment, and when the next one takes over.
func (k *Key) Code(now time.Time) (code string, until time.Time) {
	step := now.Unix() / k.period
	return k.at(step), time.Unix((step+1)*k.period, 0)
}

// Current is the code of the moment, for a user interface.
type Current struct {
	Code   string `json:"code"`
	Until  int64  `json:"until"`  // in Unix milliseconds
	Period int64  `json:"period"` // how long a code lasts, in milliseconds
}

// Now returns the current code for a secret as ParseKey takes it.
func Now(secret string, now time.Time) (*Current, error) {
	k, err := ParseKey(secret)
	if err != nil {
		return nil, err
	}
	code, until := k.Code(now)
	return &Current{Code: code, Until: until.UnixMilli(), Period: k.period * 1000}, nil
}

func (k *Key) at(step int64) string {
	mac := hmac.New(k.hash, k.secret)
	binary.Write(mac, binary.BigEndian, step)
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0xf
	n := binary.BigEndian.Uint32(sum[offset:]) & 0x7fffffff
	mod := uint32(1)
	for range k.digits {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", k.digits, n%mod)
}
