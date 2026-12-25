package vaultcrypto

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
)

// Sealed files are how vault data leaves BitWizard as one password-protected file:
// the server's backups and the exports a user makes. A file is two lines of text. The
// first is a JSON header that says how to derive the key; the second is the base64 of
// one envelope. The header line is authenticated together with the content, byte for byte.
//
// A file of version 2 has parts as well, which are the attachments of the items in it.
// Each is one more line with the base64 of an envelope of its own, so that nobody needs
// room for all of them at once. The content tells which they are, in the same order.
const (
	// FileBackup is a server backup, opened with the master password of the account.
	FileBackup = "bitwizard-backup"
	// FileExport is an export, opened with a password chosen when it was made.
	FileExport = "bitwizard-export"

	fileVersion      = 1
	fileVersionParts = 2 // programs that know nothing of parts must not take it for complete
	maxFileHeader    = 4096
)

// Each format derives its key under its own label, so a key for one is useless for the other.
var fileLabels = map[string]string{FileBackup: labelBackup, FileExport: labelExport}

// ErrNotSealedFile is returned for data that is not a BitWizard file at all.
var ErrNotSealedFile = errors.New("vaultcrypto: not a BitWizard file")

// FileHeader is the readable first line of a sealed file.
type FileHeader struct {
	Format  string `json:"format"`
	Version int    `json:"version"`
	// CreatedAt is in Unix milliseconds.
	CreatedAt int64     `json:"created_at"`
	KDF       KDFParams `json:"kdf"`
}

// DeriveKey stretches the password into the key of a file with this header.
func (h FileHeader) DeriveKey(password []byte) ([]byte, error) {
	label, ok := fileLabels[h.Format]
	if !ok {
		return nil, fmt.Errorf("vaultcrypto: unknown file format %q", h.Format)
	}
	keys, err := deriveKeys(password, h.KDF, label)
	if err != nil {
		return nil, err
	}
	return keys[0], nil
}

// SealFile encrypts a JSON document into a file. The caller has derived key for the
// header's format, password and KDF parameters. With parts, the caller goes on writing
// what AppendPart makes of them.
func SealFile(key []byte, h FileHeader, doc []byte, parts bool) ([]byte, error) {
	return sealFileWithNonce(key, randomBytes(NonceSize), h, doc, parts)
}

func sealFileWithNonce(key, nonce []byte, h FileHeader, doc []byte, parts bool) ([]byte, error) {
	h.Version = fileVersion
	if parts {
		h.Version = fileVersionParts
	}
	line, err := json.Marshal(h)
	if err != nil {
		return nil, err
	}
	envelope, err := sealWithNonce(key, nonce, PadJSON(doc), fileAAD(line))
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(line)+base64.StdEncoding.EncodedLen(len(envelope))+2)
	out = append(append(out, line...), '\n')
	return AppendPart(out, envelope), nil
}

// AppendPart appends the line of a part to the file in out.
func AppendPart(out, envelope []byte) []byte {
	return append(base64.StdEncoding.AppendEncode(out, envelope), '\n')
}

// PartSize is how large the line of a part is that has n bytes of content.
func PartSize(n int) int { return base64.StdEncoding.EncodedLen(SealedContentSize(n)) + 1 }

// DecodePart returns the envelope that is in the line of a part.
func DecodePart(line []byte) ([]byte, error) {
	envelope, err := base64.StdEncoding.AppendDecode(nil, line)
	if err != nil {
		return nil, ErrFormat
	}
	return envelope, nil
}

// FilePartAAD binds a part of an export to the ID that the content has for it. The parts of
// a backup are sealed already, the way the server keeps them.
func FilePartAAD(id string) []byte { return []byte(labelFilePart + "\x00" + id) }

func fileAAD(header []byte) []byte {
	return append([]byte(labelFile+"\x00"), header...)
}

// SealedFile is a file whose header has been read but whose content is still encrypted.
type SealedFile struct {
	FileHeader
	// Parts are the lines of the attachments, for DecodePart.
	Parts    [][]byte
	line     []byte
	envelope []byte
}

// ParseFile reads the header of a sealed file. Nothing in it is authentic until Open
// has succeeded.
func ParseFile(data []byte) (*SealedFile, error) {
	line, rest, ok := bytes.Cut(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")), []byte("\n"))
	line = bytes.TrimRight(line, "\r")
	f := &SealedFile{line: line}
	if !ok || len(line) > maxFileHeader || json.Unmarshal(line, &f.FileHeader) != nil || fileLabels[f.Format] == "" {
		return nil, ErrNotSealedFile
	}
	switch f.Version {
	case fileVersion:
	case fileVersionParts:
		var parts []byte
		rest, parts, _ = bytes.Cut(rest, []byte("\n"))
		for line := range bytes.SplitSeq(parts, []byte("\n")) {
			if line = bytes.TrimSpace(line); len(line) > 0 {
				f.Parts = append(f.Parts, line)
			}
		}
	default:
		return nil, fmt.Errorf("vaultcrypto: file version %d is not supported by this program", f.Version)
	}
	envelope, err := DecodePart(bytes.TrimSpace(rest))
	if err != nil {
		return nil, err
	}
	f.envelope = envelope
	return f, nil
}

// Open decrypts the content. A wrong password shows up here as ErrDecrypt.
func (f *SealedFile) Open(password []byte) ([]byte, error) {
	key, err := f.DeriveKey(password)
	if err != nil {
		return nil, err
	}
	defer Zero(key)
	return f.OpenWithKey(key)
}

// OpenWithKey is Open for a caller that has derived the key already.
func (f *SealedFile) OpenWithKey(key []byte) ([]byte, error) {
	return Open(key, f.envelope, fileAAD(f.line))
}
