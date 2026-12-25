package client

import (
	"context"
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Efrizal-m/bitwizard/internal/api"
	"github.com/Efrizal-m/bitwizard/internal/vaultcrypto"
)

// MaxFileSize is the size of the largest file that an item can have as an attachment.
const MaxFileSize = 10_000_000

const (
	// maxFileName is the length of a file name in bytes. Most file systems allow 255, and
	// saving a file may add to its name.
	maxFileName = 200
	unnamedFile = "lampiran"
)

// Attachment is a file that belongs to an item. The server has its content, encrypted, and
// knows nothing else about it: this description is part of the item.
type Attachment struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// Size is that of the file. What the server has is a little larger.
	Size    int64 `json:"size"`
	AddedAt int64 `json:"added_at"`
}

// attachmentIDs returns the IDs of the attachments. It is not nil even if there are none,
// because api.UpdateItemRequest makes a difference.
func attachmentIDs(files []Attachment) []string {
	ids := make([]string, len(files))
	for i, a := range files {
		ids[i] = a.ID
	}
	return ids
}

// An Upload is an encrypted file on its way to an item.
type Upload struct {
	Attachment
	sealed []byte
}

// NewUpload encrypts a file. Only the part of name after the last slash counts.
func (v *Vault) NewUpload(name string, content []byte) (*Upload, error) {
	if v.key == nil {
		return nil, ErrLocked
	}
	switch {
	case len(content) == 0:
		return nil, fileError(FileNoContent, "the file is empty")
	case len(content) > MaxFileSize:
		return nil, fileError(api.CodeAttachmentSize, "the file is too large (the limit is %d MB)", MaxFileSize/1_000_000)
	}
	a := Attachment{ID: vaultcrypto.NewID(), Name: cleanFileName(name), Size: int64(len(content)), AddedAt: time.Now().UnixMilli()}
	sealed, err := sealContent(v.key, content, vaultcrypto.AttachmentAAD(v.State.UserID, a.ID))
	return &Upload{Attachment: a, sealed: sealed}, err
}

func sealContent(key, content, aad []byte) ([]byte, error) {
	padded := vaultcrypto.PadContent(content)
	defer vaultcrypto.Zero(padded)
	return vaultcrypto.Seal(key, padded, aad)
}

// Send stores the file on the server, which deletes it after a while if no item gets it.
func (u *Upload) Send(ctx context.Context, a *API) error {
	_, err := a.exchange(ctx, slowLimit, methodPut, api.Prefix+"/attachments/"+u.ID, typeBinary, u.sealed)
	return err
}

// Attach gives an item a file that has been sent. If the item has one of the same name, the
// new one gets a number.
func (v *Vault) Attach(ctx context.Context, itemID string, u *Upload) (*Entry, error) {
	return v.refile(ctx, itemID, func(files []Attachment) ([]Attachment, error) {
		if len(files) >= api.MaxItemAttachments {
			return nil, fileError(FileOneTooMany, "an item can have at most %d files", api.MaxItemAttachments)
		}
		a := u.Attachment
		a.Name = freeName(files, a.Name)
		return append(files, a), nil
	})
}

// Detach deletes an attachment of an item.
func (v *Vault) Detach(ctx context.Context, itemID, attachmentID string) (*Entry, error) {
	return v.refile(ctx, itemID, func(files []Attachment) ([]Attachment, error) {
		return slices.DeleteFunc(files, func(a Attachment) bool { return a.ID == attachmentID }), nil
	})
}

// refile changes the attachments of an item. If another device has changed the item in the
// meantime, that is no obstacle: the two changes do not touch each other.
func (v *Vault) refile(ctx context.Context, itemID string, change func([]Attachment) ([]Attachment, error)) (*Entry, error) {
	const maxTries = 3
	for tries := 1; ; tries++ {
		e, err := v.rewrite(ctx, itemID, func(d *ItemData) (err error) {
			d.Attachments, err = change(slices.Clone(d.Attachments))
			return err
		})
		if !errors.Is(err, ErrConflict) || tries == maxTries {
			return e, err
		}
	}
}

// Attachment fetches the content of an attachment, for Vault.OpenAttachment.
func (a *API) Attachment(ctx context.Context, id string) ([]byte, error) {
	if !vaultcrypto.ValidID(id) {
		return nil, ErrNotFound
	}
	return a.exchange(ctx, slowLimit, methodGet, api.Prefix+"/attachments/"+id, "")
}

// OpenAttachment decrypts the content of an attachment.
func (v *Vault) OpenAttachment(a Attachment, sealed []byte) ([]byte, error) {
	if v.key == nil {
		return nil, ErrLocked
	}
	return a.open(v.key, sealed, vaultcrypto.AttachmentAAD(v.State.UserID, a.ID))
}

// open decrypts the content and removes the padding.
func (a Attachment) open(key, sealed, aad []byte) ([]byte, error) {
	content, err := vaultcrypto.Open(key, sealed, aad)
	if err != nil {
		return nil, fileError(FileDamaged, "%q cannot be decrypted (its content does not belong to it or was modified): %w", a.Name, err)
	}
	if a.Size < 0 || a.Size > int64(len(content)) {
		return nil, fileError(FileDamaged, "%q is not complete", a.Name)
	}
	return content[:a.Size], nil
}

// spaceUsed is how much of api.MaxAttachmentTotal the attachments take up, including those
// of items in the trash.
func (v *Vault) spaceUsed() (int64, error) {
	entries, err := v.Entries(true)
	if errors.Is(err, ErrLocked) {
		return 0, err
	}
	var used int64
	for _, e := range entries {
		used += spaceFor(e.Attachments)
	}
	return used, nil
}

func spaceFor(files []Attachment) int64 {
	var n int64
	for _, a := range files {
		n += int64(vaultcrypto.SealedContentSize(int(a.Size)))
	}
	return n
}

// cleanFileName turns whatever a file is called into a name that is safe to save it under
// and to show: no path, no characters that cannot be seen or that turn the writing round,
// and not too long.
func cleanFileName(name string) string {
	name = path.Base(strings.ReplaceAll(strings.ToValidUTF8(name, ""), `\`, "/"))
	name = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r) {
			return -1
		}
		return r
	}, name)
	name = strings.TrimSpace(name)
	if strings.Trim(name, "./ ") == "" {
		return unnamedFile
	}
	if len(name) > maxFileName {
		ext := path.Ext(name)
		if len(ext) > 20 {
			ext = ""
		}
		stem := name[:maxFileName-len(ext)]
		for !utf8.ValidString(stem) {
			stem = stem[:len(stem)-1]
		}
		name = strings.TrimSpace(stem) + ext
	}
	return name
}

// freeName adds a number to a name that another attachment of the item has already.
func freeName(files []Attachment, name string) string {
	ext := path.Ext(name)
	stem := strings.TrimSuffix(name, ext)
	out := name
	for n := 2; slices.ContainsFunc(files, func(a Attachment) bool { return strings.EqualFold(a.Name, out) }); n++ {
		out = fmt.Sprintf("%s (%d)%s", stem, n, ext)
	}
	return out
}
