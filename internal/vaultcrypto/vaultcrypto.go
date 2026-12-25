// Package vaultcrypto implements BitWizard's client-side cryptography, format version 1.
//
// Everything here runs on the client. The server only ever sees the outputs that are
// safe to share: the authentication key (which it stores hashed) and ciphertext
// envelopes. See docs/crypto-spec.md for the full description and test vectors.
//
// The package has no I/O and no platform-specific code, so the same source builds
// for the CLI and for WebAssembly.
package vaultcrypto

import (
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math/bits"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	// AlgArgon2id is the only key-derivation algorithm of format version 1.
	AlgArgon2id = "argon2id"

	KeySize   = 32
	SaltSize  = 16
	NonceSize = chacha20poly1305.NonceSizeX
	// Overhead is the number of bytes an envelope adds to its plaintext.
	Overhead = 1 + NonceSize + chacha20poly1305.Overhead

	formatV1 byte = 0x01

	// Bounds on the KDF parameters a client accepts. The lower bounds matter for
	// security: the parameters come from the server at login, and a compromised
	// server must not be able to ask for a derivation that is cheap to brute-force.
	MinMemKiB  = 19 * 1024
	MaxMemKiB  = 1024 * 1024
	MinTime    = 2
	MaxTime    = 16
	MaxThreads = 16

	// Defaults for new accounts: the memory-constrained profile of RFC 9106.
	DefaultMemKiB  = 64 * 1024
	DefaultTime    = 3
	DefaultThreads = 4

	padBlock = 256

	labelAuth       = "bitwizard/v1/auth"
	labelKEK        = "bitwizard/v1/kek"
	labelBackup     = "bitwizard/v1/backup"
	labelExport     = "bitwizard/v1/export"
	labelAuthHash   = "bitwizard/v1/auth-hash"
	labelVaultKey   = "bitwizard/v1/vault-key"
	labelItem       = "bitwizard/v1/item"
	labelAttachment = "bitwizard/v1/attachment"
	labelFile       = "bitwizard/v1/file"
	labelFilePart   = "bitwizard/v1/file-part"
)

var (
	// ErrDecrypt is returned when an envelope fails authentication: wrong key,
	// wrong associated data, or modified ciphertext. The cases are deliberately
	// not distinguished.
	ErrDecrypt = errors.New("vaultcrypto: decryption failed")
	// ErrFormat is returned for envelopes this version cannot parse.
	ErrFormat = errors.New("vaultcrypto: unsupported or malformed envelope")
)

// KDFParams describes how a master password is stretched. It is stored per account
// so the cost can be raised later without changing the format.
type KDFParams struct {
	Alg     string `json:"alg"`
	MemKiB  uint32 `json:"mem_kib"`
	Time    uint32 `json:"time"`
	Threads uint8  `json:"threads"`
	Salt    []byte `json:"salt"`
}

// NewKDFParams returns the default parameters with a fresh random salt.
func NewKDFParams() KDFParams {
	return KDFParams{
		Alg:     AlgArgon2id,
		MemKiB:  DefaultMemKiB,
		Time:    DefaultTime,
		Threads: DefaultThreads,
		Salt:    randomBytes(SaltSize),
	}
}

// Validate rejects parameters outside the accepted bounds.
func (p KDFParams) Validate() error {
	switch {
	case p.Alg != AlgArgon2id:
		return fmt.Errorf("vaultcrypto: unsupported KDF %q", p.Alg)
	case p.MemKiB < MinMemKiB || p.MemKiB > MaxMemKiB:
		return fmt.Errorf("vaultcrypto: KDF memory %d KiB outside [%d, %d]", p.MemKiB, MinMemKiB, MaxMemKiB)
	case p.Time < MinTime || p.Time > MaxTime:
		return fmt.Errorf("vaultcrypto: KDF time %d outside [%d, %d]", p.Time, MinTime, MaxTime)
	case p.Threads < 1 || p.Threads > MaxThreads:
		return fmt.Errorf("vaultcrypto: KDF threads %d outside [1, %d]", p.Threads, MaxThreads)
	case len(p.Salt) < SaltSize || len(p.Salt) > 64:
		return fmt.Errorf("vaultcrypto: KDF salt length %d outside [%d, 64]", len(p.Salt), SaltSize)
	}
	return nil
}

// MasterKeys are the independent keys derived from a master password. Knowing one of
// them reveals nothing about the others.
type MasterKeys struct {
	// Auth is sent to the server to authenticate.
	Auth []byte
	// KEK wraps the vault key. It never leaves the client.
	KEK []byte
	// Backup is given to the server so that it can encrypt its backups in a way that
	// the master password alone can open again.
	Backup []byte
}

// Zero overwrites the keys. Go's garbage collector may already have copied the
// memory, so this is best effort.
func (k *MasterKeys) Zero() {
	Zero(k.Auth)
	Zero(k.KEK)
	Zero(k.Backup)
}

// DeriveMasterKeys stretches the password with Argon2id and splits the result into
// independent keys with HKDF-SHA256.
//
// The password is used as the exact bytes given. Callers must pass UTF-8 and should
// not trim or otherwise alter what the user typed.
func DeriveMasterKeys(password []byte, p KDFParams) (*MasterKeys, error) {
	keys, err := deriveKeys(password, p, labelAuth, labelKEK, labelBackup)
	if err != nil {
		return nil, err
	}
	return &MasterKeys{Auth: keys[0], KEK: keys[1], Backup: keys[2]}, nil
}

// deriveKeys stretches the password once and derives one key for each label.
func deriveKeys(password []byte, p KDFParams, labels ...string) ([][]byte, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	if len(password) == 0 {
		return nil, errors.New("vaultcrypto: empty password")
	}
	master := argon2.IDKey(password, p.Salt, p.Time, p.MemKiB, p.Threads, KeySize)
	defer Zero(master)
	keys := make([][]byte, len(labels))
	for i, label := range labels {
		key, err := hkdf.Key(sha256.New, master, nil, label, KeySize)
		if err != nil {
			return nil, err
		}
		keys[i] = key
	}
	return keys, nil
}

// AuthHash is what the server stores instead of the authentication key, so that a
// leaked database cannot be replayed as a login. The key is already uniformly
// random, so a single hash is enough; the password itself stays protected by Argon2id.
func AuthHash(authKey []byte) []byte {
	h := sha256.New()
	h.Write([]byte(labelAuthHash))
	h.Write([]byte{0})
	h.Write(authKey)
	return h.Sum(nil)
}

// NewVaultKey returns a fresh random vault key.
func NewVaultKey() []byte { return randomBytes(KeySize) }

// Seal encrypts plaintext under key with XChaCha20-Poly1305 and a random nonce,
// binding it to aad. The result is version || nonce || ciphertext.
func Seal(key, plaintext, aad []byte) ([]byte, error) {
	return sealWithNonce(key, randomBytes(NonceSize), plaintext, aad)
}

func sealWithNonce(key, nonce, plaintext, aad []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	if len(nonce) != NonceSize {
		return nil, errors.New("vaultcrypto: bad nonce size")
	}
	out := make([]byte, 0, Overhead+len(plaintext))
	out = append(out, formatV1)
	out = append(out, nonce...)
	return aead.Seal(out, nonce, plaintext, versionedAAD(formatV1, aad)), nil
}

// Open authenticates and decrypts an envelope produced by Seal with the same key and aad.
func Open(key, envelope, aad []byte) ([]byte, error) {
	if len(envelope) < Overhead || envelope[0] != formatV1 {
		return nil, ErrFormat
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	nonce, ct := envelope[1:1+NonceSize], envelope[1+NonceSize:]
	pt, err := aead.Open(nil, nonce, ct, versionedAAD(envelope[0], aad))
	if err != nil {
		return nil, ErrDecrypt
	}
	return pt, nil
}

// The format version is authenticated together with the caller's associated data.
func versionedAAD(version byte, aad []byte) []byte {
	out := make([]byte, 0, 1+len(aad))
	out = append(out, version)
	return append(out, aad...)
}

// VaultKeyAAD binds a wrapped vault key to its account.
func VaultKeyAAD(userID string) []byte {
	return []byte(labelVaultKey + "\x00" + userID)
}

// ItemAAD binds an item's ciphertext to its account and its ID, so a server cannot
// swap the ciphertexts of two items without the client noticing.
func ItemAAD(userID, itemID string) []byte {
	return []byte(labelItem + "\x00" + userID + "\x00" + itemID)
}

// AttachmentAAD does the same for the content of an attachment.
func AttachmentAAD(userID, attachmentID string) []byte {
	return []byte(labelAttachment + "\x00" + userID + "\x00" + attachmentID)
}

// WrapVaultKey encrypts the vault key under the key-encryption key.
func WrapVaultKey(kek, vaultKey []byte, userID string) ([]byte, error) {
	if len(vaultKey) != KeySize {
		return nil, errors.New("vaultcrypto: bad vault key size")
	}
	return Seal(kek, vaultKey, VaultKeyAAD(userID))
}

// UnwrapVaultKey reverses WrapVaultKey. A wrong master password shows up here as ErrDecrypt.
func UnwrapVaultKey(kek, wrapped []byte, userID string) ([]byte, error) {
	vk, err := Open(kek, wrapped, VaultKeyAAD(userID))
	if err != nil {
		return nil, err
	}
	if len(vk) != KeySize {
		return nil, ErrFormat
	}
	return vk, nil
}

// WrappedKeySize is the length of a wrapped vault key.
const WrappedKeySize = Overhead + KeySize

// PadJSON pads an encoded JSON document with trailing spaces to a multiple of 256
// bytes. JSON parsers ignore the padding, and the server learns only a coarse size.
func PadJSON(doc []byte) []byte {
	n := (len(doc) + padBlock - 1) / padBlock * padBlock
	if n == 0 {
		n = padBlock
	}
	out := make([]byte, n)
	copy(out, doc)
	for i := len(doc); i < n; i++ {
		out[i] = ' '
	}
	return out
}

// PadContent pads the content of an attachment with zeros, so that the server learns only
// roughly how large it is. This is the PADMÉ scheme: it adds at most an eighth, and less
// the larger the content is. How much of it is content has to be written down elsewhere.
func PadContent(content []byte) []byte {
	out := make([]byte, paddedSize(len(content)))
	copy(out, content)
	return out
}

// SealedContentSize is how large content of n bytes is after PadContent and Seal.
func SealedContentSize(n int) int { return paddedSize(n) + Overhead }

// paddedSize rounds up so far that only the leading binary digits say anything.
func paddedSize(n int) int {
	if n <= padBlock {
		return padBlock
	}
	exponent := bits.Len(uint(n)) - 1
	mask := 1<<(exponent-bits.Len(uint(exponent))) - 1
	return (n + mask) &^ mask
}

// NewID returns a random 128-bit identifier as 32 lowercase hex characters.
// Clients choose the IDs of accounts, items and attachments, so that they can bind
// ciphertext to them.
func NewID() string { return hex.EncodeToString(randomBytes(16)) }

// ValidID reports whether s has the shape NewID produces.
func ValidID(s string) bool {
	if len(s) != 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// Zero overwrites b with zeros.
func Zero(b []byte) {
	clear(b)
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	rand.Read(b) // never fails; the runtime aborts if the OS source is unavailable
	return b
}
