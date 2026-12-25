// Package keyring protects the few secrets the server has to read back itself: the one
// behind two-factor codes, the key for backups, the connection to Google Drive, and what it
// takes to send notifications.
//
// They are stored in the database encrypted with a key from a separate file. A copy of
// the database alone therefore does not reveal them. Whoever controls the server can
// read both; nothing the server holds can open a vault.
package keyring

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"os"

	"github.com/Efrizal-m/bitwizard/internal/vaultcrypto"
)

const label = "bitwizard/v1/server-secret"

// The names of the secrets.
const (
	Drive  = "drive"
	Notify = "notify"
)

func TOTP(userID string) string      { return "totp:" + userID }
func BackupKey(userID string) string { return "backup-key:" + userID }

// Ring encrypts secrets with the server's key.
type Ring struct{ key []byte }

// New returns a ring for a 32-byte key.
func New(key []byte) *Ring { return &Ring{key: key} }

// Load reads the key from path and creates it on the first start.
func Load(path string) (*Ring, error) {
	key, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return create(path)
	}
	if err != nil {
		return nil, err
	}
	if len(key) != vaultcrypto.KeySize {
		return nil, fmt.Errorf("%s holds %d bytes, not a server key of %d", path, len(key), vaultcrypto.KeySize)
	}
	return New(key), nil
}

func create(path string) (*Ring, error) {
	key := make([]byte, vaultcrypto.KeySize)
	rand.Read(key)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	if _, err := f.Write(key); err != nil {
		f.Close()
		return nil, err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return nil, err
	}
	return New(key), f.Close()
}

// Seal encrypts a secret. The name says what it is; Open needs the same one, so stored
// secrets cannot be swapped for each other.
func (r *Ring) Seal(name string, secret []byte) ([]byte, error) {
	return vaultcrypto.Seal(r.key, secret, aad(name))
}

// Open decrypts a secret. It fails if the database and the key file do not belong together.
func (r *Ring) Open(name string, sealed []byte) ([]byte, error) {
	secret, err := vaultcrypto.Open(r.key, sealed, aad(name))
	if err != nil {
		return nil, fmt.Errorf("the server's key file does not fit its database (reading %q): %w", name, err)
	}
	return secret, nil
}

func aad(name string) []byte { return []byte(label + "\x00" + name) }
