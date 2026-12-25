package client

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/Efrizal-m/bitwizard/internal/api"
	"github.com/Efrizal-m/bitwizard/internal/vaultcrypto"
)

// Export is a file with everything in the vault except the trash.
type Export struct {
	Data []byte
	// Items is how many are in it, Broken how many could not be decrypted and are not.
	Items, Broken int
	// Files and FilesMissing say the same about the attachments.
	Files, FilesMissing int
}

// Export writes the vault to a file that password opens. fetch asks the server for the
// content of an attachment, like API.Attachment. A server that is down does not keep the
// rest from being saved.
func (v *Vault) Export(password string, fetch func(id string) ([]byte, error)) (*Export, error) {
	if err := CheckMasterPassword(password, v.State.Email); err != nil {
		return nil, err
	}
	entries, out, err := v.toExport()
	if err != nil {
		return nil, err
	}
	header := vaultcrypto.FileHeader{Format: vaultcrypto.FileExport, CreatedAt: time.Now().UnixMilli(), KDF: newKDF()}
	key, err := header.DeriveKey([]byte(password))
	if err != nil {
		return nil, err
	}
	defer vaultcrypto.Zero(key)

	doc := exportDoc{Version: exportVersion, Email: v.State.Email, Items: []exportItem{}}
	size := 0
	for _, e := range entries {
		for _, a := range e.Attachments {
			size += vaultcrypto.PartSize(int(min(a.Size, MaxFileSize)))
		}
	}
	parts := make([]byte, 0, size) // all at once, because this can be most of the memory there is
	unreachable := false
	for _, e := range entries {
		var files []Attachment
		for _, a := range e.Attachments {
			part, err := v.exportPart(key, a, fetch, &unreachable)
			if err != nil {
				return nil, err
			}
			if part == nil {
				out.FilesMissing++
				continue
			}
			files, parts = append(files, a), vaultcrypto.AppendPart(parts, part)
		}
		e.Attachments = files
		out.Files += len(files)
		doc.Items = append(doc.Items, exportItem{ItemData: e.ItemData, CreatedAt: e.CreatedAt, UpdatedAt: e.UpdatedAt})
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return nil, err
	}
	defer vaultcrypto.Zero(raw)
	if out.Data, err = vaultcrypto.SealFile(key, header, raw, out.Files > 0); err != nil {
		return nil, err
	}
	out.Data = append(out.Data, parts...)
	return out, nil
}

// exportPart encrypts an attachment for an export. It returns nil if the content cannot be
// had, and then does not try to reach a server again that did not answer.
func (v *Vault) exportPart(key []byte, a Attachment, fetch func(string) ([]byte, error), unreachable *bool) ([]byte, error) {
	if *unreachable {
		return nil, nil
	}
	sealed, err := fetch(a.ID)
	if IsUnreachable(err) || IsCode(err, api.CodeAttachmentMissing) {
		*unreachable = IsUnreachable(err)
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	content, err := v.OpenAttachment(a, sealed)
	if errors.Is(err, ErrLocked) {
		return nil, err
	}
	if err != nil {
		return nil, nil // damaged
	}
	defer vaultcrypto.Zero(content)
	return sealContent(key, content, vaultcrypto.FilePartAAD(a.ID))
}

// ExportPlain writes the vault to a readable file in the format of Bitwarden's JSON
// export, which most password managers can import. It has no place for attachments.
func (v *Vault) ExportPlain() (*Export, error) {
	entries, out, err := v.toExport()
	if err != nil {
		return nil, err
	}
	doc := struct {
		Encrypted bool             `json:"encrypted"`
		Folders   []bitwardenGroup `json:"folders"`
		Items     []bitwardenItem  `json:"items"`
	}{Folders: []bitwardenGroup{}, Items: []bitwardenItem{}}
	folders := map[string]string{}
	for _, e := range entries {
		out.FilesMissing += len(e.Attachments)
		x := bitwardenItem{
			ID: uuid(e.ID), Type: bitwardenLoginType, Name: e.Name, Favorite: e.Favorite, Tags: e.Tags,
			CreationDate: isoTime(e.CreatedAt), RevisionDate: isoTime(e.UpdatedAt),
		}
		if e.Notes != "" {
			x.Notes = &e.Notes
		}
		if len(e.Tags) > 0 {
			id, ok := folders[e.Tags[0]]
			if !ok {
				id = uuid(vaultcrypto.NewID())
				folders[e.Tags[0]] = id
				doc.Folders = append(doc.Folders, bitwardenGroup{ID: id, Name: e.Tags[0]})
			}
			x.FolderID = &id
		}
		var spare []Field // before the others, so that coming back they are taken first
		for _, l := range bitwardenLacks {
			if value := e.Details[l.key]; l.itemType == e.Type && value != "" {
				spare = append(spare, Field{Name: l.name, Value: value, Hidden: l.hidden})
			}
		}
		for _, f := range slices.Concat(spare, e.Fields) {
			kind := bitwardenText
			if f.Hidden {
				kind = bitwardenHidden
			}
			x.Fields = append(x.Fields, bitwardenField{Name: f.Name, Value: f.Value, Type: kind})
		}
		for _, old := range e.History {
			x.PasswordHistory = append(x.PasswordHistory, bitwardenOldPassword{LastUsedDate: isoTime(old.ReplacedAt), Password: old.Password})
		}
		switch e.Type {
		case TypeNote:
			x.Type, x.SecureNote = bitwardenNoteType, &bitwardenNote{}
		case TypeCard:
			x.Type, x.Card = bitwardenCardType, cardFor(e.Details)
		case TypeIdentity:
			x.Type, x.Identity = bitwardenIdentityType, identityFor(e.Details)
		default:
			x.Login = &bitwardenLogin{Username: e.Username, Password: e.Password, URIs: []bitwardenURI{}}
			for _, u := range e.URIs {
				x.Login.URIs = append(x.Login.URIs, bitwardenURI{URI: u})
			}
			if e.TOTP != "" {
				x.Login.TOTP = &e.TOTP
			}
		}
		doc.Items = append(doc.Items, x)
	}
	slices.SortFunc(doc.Folders, func(a, b bitwardenGroup) int { return strings.Compare(a.Name, b.Name) })
	out.Data, err = json.MarshalIndent(doc, "", "  ")
	return out, err
}

// cardFor writes a card the way Bitwarden does. Empty parts are left out.
func cardFor(details map[string]string) json.RawMessage {
	year, month, _ := strings.Cut(details[partExpires], "-")
	return object(map[string]string{
		"cardholderName": details[partHolder], "brand": CardBrand(details[partNumber]), "number": details[partNumber],
		"expMonth": strings.TrimPrefix(month, "0"), "expYear": year, "code": details[partCode],
	})
}

// identityFor writes an identity the way Bitwarden does.
func identityFor(details map[string]string) json.RawMessage {
	first, last := details[partFullName], ""
	if i := strings.LastIndexByte(first, ' '); i > 0 {
		first, last = first[:i], first[i+1:]
	}
	lines := append(strings.SplitN(details[partAddress], "\n", 3), "", "") // the third has the rest
	return object(map[string]string{
		"firstName": first, "lastName": last, "address1": lines[0], "address2": lines[1], "address3": lines[2],
		"ssn": details[partID], "phone": details[partPhone], "email": details[partEmail],
		"passportNumber": details[partPassport], "licenseNumber": details[partLicense],
	})
}

func object(values map[string]string) json.RawMessage {
	maps.DeleteFunc(values, func(_, value string) bool { return value == "" })
	raw, _ := json.Marshal(values)
	return raw
}

func (v *Vault) toExport() ([]Entry, *Export, error) {
	entries, err := v.Entries(false)
	if v.key == nil {
		return nil, nil, err
	}
	live := 0
	for _, it := range v.State.Items {
		if it.DeletedAt == nil {
			live++
		}
	}
	return entries, &Export{Items: len(entries), Broken: live - len(entries)}, nil
}

// CheckPassword tells whether this is the master password. Exports ask for it, so that a
// vault left open cannot be carried away by someone passing by.
func (v *Vault) CheckPassword(password string) error {
	proof, err := v.confirm(password)
	vaultcrypto.Zero(proof)
	return err
}

// ReportExport leaves a note about an export in the server's audit log.
func (v *Vault) ReportExport(ctx context.Context, encrypted bool) error {
	return v.API.do(ctx, methodPost, api.Prefix+"/audit/exported", api.ExportedRequest{Encrypted: encrypted}, nil)
}

// uuid writes one of our 32-digit IDs the way Bitwarden writes its own.
func uuid(id string) string {
	return id[:8] + "-" + id[8:12] + "-" + id[12:16] + "-" + id[16:20] + "-" + id[20:]
}

func isoTime(ms int64) string { return time.UnixMilli(ms).UTC().Format("2006-01-02T15:04:05.000Z") }
