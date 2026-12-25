package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/Efrizal-m/bitwizard/internal/api"
	"github.com/Efrizal-m/bitwizard/internal/vaultcrypto"
)

// FileError says why a file cannot be used. Code is one of the constants below.
type FileError struct {
	Code string
	Err  error
}

func (e *FileError) Error() string { return e.Err.Error() }
func (e *FileError) Unwrap() error { return e.Err }

const (
	FileUnknown            = "file_unknown"             // no format this program knows
	FileDamaged            = "file_damaged"             // a known format, but unreadable
	FileEmpty              = "file_empty"               // no items in it
	FileNoContent          = "file_no_content"          // an empty file, which is no use as an attachment
	FileOneTooMany         = "file_one_too_many"        // the item has too many attachments already
	FileIsBackup           = "file_is_backup"           // a server backup where an export was expected
	FileIsExport           = "file_is_export"           // the other way round
	FileNeedsPassword      = "file_needs_password"      // an encrypted export, and no password was given
	FileBitwardenEncrypted = "file_bitwarden_encrypted" // an encrypted export from Bitwarden
	FileBitwardenCSV       = "file_bitwarden_csv"       // Bitwarden's CSV, which leaves too much out
	FileZip                = "file_zip"                 // Bitwarden's export with attachments, or any other archive
)

func fileError(code, format string, args ...any) error {
	return &FileError{Code: code, Err: fmt.Errorf(format, args...)}
}

// Backup is a backup that has been decrypted and checked.
type Backup struct {
	Snapshot *api.Snapshot
	// Items and Trashed count what is in it; Broken counts the items among them that
	// cannot be decrypted.
	Items, Trashed, Broken int
	// Files counts the attachments, and FilesBroken those that are missing or damaged.
	// Snapshot does not list these.
	Files, FilesBroken int
	parts              [][]byte // lines of the file with the contents of the attachments
}

// OpenBackup decrypts a backup with the master password that was valid when it was made,
// and then every item in it, so that a backup that opens here is known to be usable.
func OpenBackup(data []byte, password string) (*Backup, error) {
	f, err := vaultcrypto.ParseFile(data)
	switch {
	case errors.Is(err, vaultcrypto.ErrNotSealedFile):
		return nil, fileError(FileUnknown, "this is not a BitWizard backup")
	case err != nil:
		return nil, &FileError{Code: FileDamaged, Err: err}
	case f.Format != vaultcrypto.FileBackup:
		return nil, fileError(FileIsExport, "this is an export, not a server backup")
	}
	keys, err := vaultcrypto.DeriveMasterKeys([]byte(password), f.KDF)
	if err != nil {
		return nil, err
	}
	defer keys.Zero()
	doc, err := f.OpenWithKey(keys.Backup)
	if errors.Is(err, vaultcrypto.ErrDecrypt) {
		return nil, ErrWrongPassword
	}
	if err != nil {
		return nil, &FileError{Code: FileDamaged, Err: err}
	}
	var snap api.Snapshot
	if err := json.Unmarshal(doc, &snap); err != nil {
		return nil, &FileError{Code: FileDamaged, Err: err}
	}
	if snap.Version != api.SnapshotVersion {
		return nil, fileError(FileDamaged, "the backup has version %d, and this program reads version %d", snap.Version, api.SnapshotVersion)
	}
	vaultKey, err := vaultcrypto.UnwrapVaultKey(keys.KEK, snap.Account.WrappedVaultKey, snap.Account.UserID)
	if err != nil {
		return nil, fileError(FileDamaged, "the vault key in the backup does not belong to this password: %w", err)
	}
	v := &Vault{key: vaultKey, State: &State{UserID: snap.Account.UserID}}
	defer v.Lock()
	out := &Backup{Snapshot: &snap}
	for _, it := range snap.Items {
		if _, err := v.decrypt(it); err != nil {
			out.Broken++
		}
		if it.DeletedAt != nil {
			out.Trashed++
		} else {
			out.Items++
		}
	}
	files := snap.Attachments
	snap.Attachments = nil
	for i, a := range files {
		if i >= len(f.Parts) || !v.opens(a, f.Parts[i]) {
			out.FilesBroken++
			continue
		}
		out.Files++
		snap.Attachments, out.parts = append(snap.Attachments, a), append(out.parts, f.Parts[i])
	}
	return out, nil
}

// opens reports whether the line of an attachment in a backup is what it should be.
func (v *Vault) opens(a api.SnapshotAttachment, line []byte) bool {
	sealed, err := vaultcrypto.DecodePart(line)
	if err != nil || int64(len(sealed)) != a.Size {
		return false
	}
	content, err := vaultcrypto.Open(v.key, sealed, vaultcrypto.AttachmentAAD(v.State.UserID, a.ID))
	vaultcrypto.Zero(content)
	return err == nil
}

// Recover puts a backup into a server that has no account yet. Sign in afterwards as
// before, with the same master password and two-factor codes.
//
// With takeOver the server also takes over the connection to Google Drive, where it carries
// on with the backups, and the channels for notifications. Leave it out for a rehearsal: two
// servers on one connection overwrite each other's backup of the day, disconnecting one
// disconnects both, and the owner could not tell whose messages arrive.
func Recover(ctx context.Context, a *API, b *Backup, setupToken string, takeOver bool) error {
	snap := *b.Snapshot
	if !takeOver {
		snap.Drive, snap.Notify = nil, nil
	}
	raw, err := json.Marshal(api.RecoverRequest{SetupToken: trimToken(setupToken), Snapshot: snap})
	if err != nil {
		return err
	}
	body := [][]byte{raw}
	for _, part := range b.parts {
		body = append(body, []byte("\n"), part)
	}
	_, err = a.exchange(ctx, bulkLimit, methodPost, api.Prefix+"/recover", typeJSON, body...)
	return err
}
