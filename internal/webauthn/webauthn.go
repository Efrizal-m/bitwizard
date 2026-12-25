// Package webauthn checks what a browser returns when the owner registers a passkey, and
// when a passkey is used (Web Authentication Level 3, sections 7.1 and 7.2).
//
// It keeps no state. The caller makes up a challenge for every request, and has to see to it
// that each one is answered once. What an authenticator says about its own make is ignored,
// because any make will do.
package webauthn

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"net/url"
	"slices"
)

// The kinds of signature that passkeys may make, as COSE numbers them. Every authenticator
// knows the first one, except for some computers with an old security chip.
const (
	es256 = -7
	rs256 = -257
)

// Algorithms lists them, the preferred one first.
var Algorithms = []int{es256, rs256}

// Flags in the authenticator data.
const (
	userPresent    = 1 << 0
	backupEligible = 1 << 3
	backedUp       = 1 << 4
	hasCredential  = 1 << 6
	hasExtensions  = 1 << 7
)

const maxCredentialID = 1023

// RPID returns the name under which browsers file the passkeys for an origin: its host. ok
// is false where passkeys do not work. They need HTTPS and a host with a name, or localhost.
func RPID(origin string) (id string, ok bool) {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme+"://"+u.Host != origin || u.Hostname() == "" {
		return "", false
	}
	id = u.Hostname()
	if _, err := netip.ParseAddr(id); err == nil {
		return "", false
	}
	return id, u.Scheme == "https" || (u.Scheme == "http" && id == "localhost")
}

// Challenge returns the challenge that a browser says it was given, so that the caller can
// look up what that was for. It is "" if there is none.
func Challenge(clientData []byte) string {
	var c struct {
		Challenge string `json:"challenge"`
	}
	json.Unmarshal(clientData, &c)
	return c.Challenge
}

// Credential is what the server keeps of a passkey.
type Credential struct {
	ID        []byte
	PublicKey []byte // see ParseKey
	SignCount uint32
}

// Registration is what navigator.credentials.create returns.
type Registration struct {
	ClientData  []byte
	Attestation []byte
}

// Verify checks a new passkey, made on a page of this origin for this challenge.
func (r Registration) Verify(challenge, origin string) (*Credential, error) {
	if err := checkClientData(r.ClientData, "webauthn.create", challenge, origin); err != nil {
		return nil, err
	}
	object, rest, err := decode(r.Attestation, 0)
	if err != nil || len(rest) > 0 {
		return nil, errCBOR
	}
	fields, _ := object.(map[any]any)
	raw, _ := fields["authData"].([]byte)
	flags, count, rest, err := checkAuthenticatorData(raw, origin)
	if err != nil {
		return nil, err
	}
	const fixed = 16 + 2 // the make of the authenticator, and the length of the ID
	if flags&hasCredential == 0 || len(rest) < fixed {
		return nil, errors.New("webauthn: there is no passkey in the answer")
	}
	size := int(binary.BigEndian.Uint16(rest[fixed-2:]))
	if rest = rest[fixed:]; size == 0 || size > maxCredentialID || size > len(rest) {
		return nil, errors.New("webauthn: the passkey has an ID of the wrong size")
	}
	out := &Credential{ID: rest[:size], SignCount: count}
	key, rest, err := decode(rest[size:], 0)
	if err != nil {
		return nil, err
	}
	if flags&hasExtensions != 0 {
		if _, rest, err = decode(rest, 0); err != nil {
			return nil, err
		}
	}
	if len(rest) > 0 {
		return nil, errors.New("webauthn: there is more in the answer than there should be")
	}
	out.PublicKey, err = encodeKey(key)
	return out, err
}

// Assertion is what navigator.credentials.get returns.
type Assertion struct {
	ClientData        []byte
	AuthenticatorData []byte
	Signature         []byte
}

// Verify checks that the passkey with this public key has answered the challenge on a page of
// this origin, with somebody there to approve it. It returns how many signatures the passkey
// says it has made. Those that live on several devices do not count, and always say 0.
func (a Assertion) Verify(challenge, origin string, publicKey []byte) (signCount uint32, err error) {
	if err := checkClientData(a.ClientData, "webauthn.get", challenge, origin); err != nil {
		return 0, err
	}
	_, signCount, _, err = checkAuthenticatorData(a.AuthenticatorData, origin)
	if err != nil {
		return 0, err
	}
	key, err := ParseKey(publicKey)
	if err != nil {
		return 0, err
	}
	about := sha256.Sum256(a.ClientData)
	signed := sha256.Sum256(slices.Concat(a.AuthenticatorData, about[:]))
	var valid bool
	switch key := key.(type) {
	case *ecdsa.PublicKey:
		valid = ecdsa.VerifyASN1(key, signed[:], a.Signature)
	case *rsa.PublicKey:
		valid = rsa.VerifyPKCS1v15(key, crypto.SHA256, signed[:], a.Signature) == nil
	}
	if !valid {
		return 0, errors.New("webauthn: the signature is wrong")
	}
	return signCount, nil
}

// checkClientData checks what the browser says about a request. It does so truthfully, and a
// passkey signs it, so a page at another address cannot pass on an answer that it got.
func checkClientData(raw []byte, kind, challenge, origin string) error {
	var c struct {
		Type        string `json:"type"`
		Challenge   string `json:"challenge"`
		Origin      string `json:"origin"`
		CrossOrigin bool   `json:"crossOrigin"`
		TopOrigin   string `json:"topOrigin"`
	}
	if err := json.Unmarshal(raw, &c); err != nil {
		return fmt.Errorf("webauthn: malformed client data: %w", err)
	}
	switch {
	case c.Type != kind:
		return fmt.Errorf("webauthn: the answer is of type %.50q", c.Type)
	case challenge == "" || c.Challenge != challenge:
		return errors.New("webauthn: the answer is for another challenge")
	case c.Origin != origin:
		return fmt.Errorf("webauthn: the answer is from a page at %.200q, not %.200q", c.Origin, origin)
	case c.CrossOrigin || c.TopOrigin != "":
		return errors.New("webauthn: the page was inside another one")
	}
	return nil
}

// checkAuthenticatorData checks what comes from the authenticator itself, and returns its
// flags, its count of signatures, and what follows them.
func checkAuthenticatorData(raw []byte, origin string) (flags byte, signCount uint32, rest []byte, err error) {
	id, ok := RPID(origin)
	if !ok {
		return 0, 0, nil, fmt.Errorf("webauthn: passkeys do not work at %.200q", origin)
	}
	host := sha256.Sum256([]byte(id))
	const fixed = sha256.Size + 1 + 4
	if len(raw) < fixed || !bytes.Equal(raw[:sha256.Size], host[:]) {
		return 0, 0, nil, errors.New("webauthn: the passkey belongs to another host")
	}
	flags = raw[sha256.Size]
	if flags&userPresent == 0 {
		return 0, 0, nil, errors.New("webauthn: nobody was there to approve it")
	}
	if flags&backedUp != 0 && flags&backupEligible == 0 {
		return 0, 0, nil, errors.New("webauthn: the flags contradict each other")
	}
	return flags, binary.BigEndian.Uint32(raw[sha256.Size+1:]), raw[fixed:], nil
}

// encodeKey turns a public key in COSE's form into one that ParseKey reads.
func encodeKey(cose any) ([]byte, error) {
	fields, _ := cose.(map[any]any)
	number := func(label int64) int64 { n, _ := fields[label].(int64); return n }
	bytes := func(label int64) []byte { b, _ := fields[label].([]byte); return b }
	var key crypto.PublicKey
	const (
		kindEC, kindRSA = 2, 3
		curveP256       = 1
	)
	switch kind, algorithm := number(1), number(3); {
	case kind == kindEC && algorithm == es256 && number(-1) == curveP256:
		point, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), slices.Concat([]byte{4}, bytes(-2), bytes(-3)))
		if err != nil {
			return nil, fmt.Errorf("webauthn: malformed public key: %w", err)
		}
		key = point
	case kind == kindRSA && algorithm == rs256:
		exponent := new(big.Int).SetBytes(bytes(-2))
		if exponent.BitLen() > 31 {
			return nil, errors.New("webauthn: malformed public key")
		}
		key = &rsa.PublicKey{N: new(big.Int).SetBytes(bytes(-1)), E: int(exponent.Int64())}
	default:
		return nil, fmt.Errorf("webauthn: public keys of kind %d with algorithm %d are not supported", kind, algorithm)
	}
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return nil, err
	}
	_, err = ParseKey(der)
	return der, err
}

// ParseKey reads a public key in the usual form, SubjectPublicKeyInfo as DER. It accepts only
// what Algorithms can work with.
func ParseKey(der []byte) (crypto.PublicKey, error) {
	key, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, err
	}
	switch k := key.(type) {
	case *ecdsa.PublicKey:
		if k.Curve == elliptic.P256() {
			return k, nil
		}
	case *rsa.PublicKey:
		if bits := k.N.BitLen(); bits >= 2048 && bits <= 4096 {
			return k, nil
		}
	}
	return nil, errors.New("webauthn: this kind of public key is not supported")
}
