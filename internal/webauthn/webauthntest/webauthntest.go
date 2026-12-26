// Package webauthntest plays the part of a browser and its authenticator in tests. It is
// written from the specification, and shares nothing with the code that checks its answers.
package webauthntest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/url"
)

// Passkey is a passkey with its private key.
type Passkey struct {
	ID []byte
	// Count is how many signatures it has made. If Counts is not set, it always says 0.
	Count  uint32
	Counts bool
	// Host is the one that the browser has filed it under.
	Host string
	key  *ecdsa.PrivateKey
}

// New does what navigator.credentials.create does on a page of this origin.
func New(challenge []byte, origin string) (p *Passkey, clientData, attestation []byte) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	u, err := url.Parse(origin)
	if err != nil {
		panic(err)
	}
	p = &Passkey{ID: make([]byte, 16), Host: u.Hostname(), key: key}
	rand.Read(p.ID)
	point, err := key.PublicKey.Bytes() // 4, x, y
	if err != nil {
		panic(err)
	}
	data := p.authenticatorData(0x41)
	data = append(data, make([]byte, 16)...)
	data = append(data, 0, byte(len(p.ID)))
	data = append(data, p.ID...)
	data = append(data, "\xa5\x01\x02\x03\x26\x20\x01\x21\x58\x20"...)
	data = append(data, point[1:33]...)
	data = append(data, "\x22\x58\x20"...)
	data = append(data, point[33:]...)
	attestation = append([]byte("\xa3\x63fmt\x64none\x67attStmt\xa0\x68authData\x58"), byte(len(data)))
	return p, ClientData("webauthn.create", challenge, origin), append(attestation, data...)
}

// Get does what navigator.credentials.get does on a page of this origin. A browser would refuse
// if the page is not on the passkey's host.
func (p *Passkey) Get(challenge []byte, origin string) (clientData, authenticatorData, signature []byte) {
	if p.Counts {
		p.Count++
	}
	clientData = ClientData("webauthn.get", challenge, origin)
	authenticatorData = p.authenticatorData(0x01)
	about := sha256.Sum256(clientData)
	digest := sha256.Sum256(append(append([]byte{}, authenticatorData...), about[:]...))
	signature, err := ecdsa.SignASN1(rand.Reader, p.key, digest[:])
	if err != nil {
		panic(err)
	}
	return clientData, authenticatorData, signature
}

// PublicKey returns the public key as SubjectPublicKeyInfo in DER.
func (p *Passkey) PublicKey() []byte {
	der, err := x509.MarshalPKIXPublicKey(&p.key.PublicKey)
	if err != nil {
		panic(err)
	}
	return der
}

func (p *Passkey) authenticatorData(flags byte) []byte {
	host := sha256.Sum256([]byte(p.Host))
	return binary.BigEndian.AppendUint32(append(host[:], flags), p.Count)
}

// ClientData is what the browser itself says about a request.
func ClientData(kind string, challenge []byte, origin string) []byte {
	raw, err := json.Marshal(map[string]any{
		"type": kind, "challenge": base64.RawURLEncoding.EncodeToString(challenge), "origin": origin, "crossOrigin": false,
	})
	if err != nil {
		panic(err)
	}
	return raw
}
