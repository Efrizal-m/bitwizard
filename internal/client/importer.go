package client

import (
	"bytes"
	"cmp"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Efrizal-m/bitwizard/internal/api"
	"github.com/Efrizal-m/bitwizard/internal/vaultcrypto"
)

// Import is a file from another password manager, read and compared with the vault. It is
// plaintext and stays on this device; Vault.Import encrypts it before anything is sent.
type Import struct {
	// Source is where the file comes from: SourceBitwarden and so on.
	Source string `json:"source"`
	// Items are the ones that will be added.
	Items []ItemData `json:"-"`
	// Logins and the others count them.
	Logins     int `json:"logins"`
	Notes      int `json:"notes"`
	Cards      int `json:"cards"`
	Identities int `json:"identities"`
	// Converted counts the notes among them that were a key, a bank account or something
	// else BitWizard has no form for. Their contents became fields.
	Converted int `json:"converted"`
	// Duplicates counts the items left out because the same one is in the vault, or
	// earlier in the file.
	Duplicates int `json:"duplicates"`
	// TooLarge names the items left out because they exceed the size limit.
	TooLarge []string `json:"too_large"`
	// Passkeys names the logins whose passkeys stay behind. BitWizard cannot use them.
	Passkeys []string `json:"passkeys"`
	// Files counts the attachments, and FilesBroken those that are damaged and left out.
	Files       int `json:"files"`
	FilesBroken int `json:"files_broken"`

	// parts are the encrypted attachments by their ID in the file, and key opens them.
	parts map[string][]byte
	key   []byte
}

const (
	SourceBitwizard = "bitwizard"
	SourceBitwarden = "bitwarden"
	SourceChrome    = "chrome" // and the browsers built on it
	SourceFirefox   = "firefox"
	SourceSafari    = "safari"
)

const (
	unnamed = "Tanpa nama"
	// maxBatchBytes keeps the ciphertext of a batch well below api.MaxBulkSize, base64
	// and all.
	maxBatchBytes = 40 << 20
)

// ReadImport reads a file and works out what importing it would add. password is only
// needed for BitWizard's own encrypted exports.
func (v *Vault) ReadImport(data []byte, password string) (*Import, error) {
	if v.key == nil {
		return nil, ErrLocked
	}
	im, err := parseImport(data, password)
	if err != nil {
		return nil, err
	}
	if len(im.Items) == 0 {
		return nil, fileError(FileEmpty, "there are no items in this file")
	}
	// Items in the trash do not count: whoever imports an item again wants it back.
	existing, _ := v.Entries(false)
	seen := map[string]bool{}
	note := func(d ItemData) {
		seen[fingerprint(d)] = true
		d.Attachments = nil // the same without its files, as exports can have it, is nothing new
		seen[fingerprint(d)] = true
	}
	for _, e := range existing {
		note(e.ItemData)
	}
	var space int64
	items := im.Items
	im.Items = nil
	for _, d := range items {
		tidy(&d)
		fp := fingerprint(d)
		doc, _ := json.Marshal(d)
		switch {
		case seen[fp]:
			im.Duplicates++
			continue
		case len(doc) > maxDocSize-64: // the version number is still to come
			im.TooLarge = append(im.TooLarge, d.Name)
			continue
		case d.Type == TypeNote:
			im.Notes++
		case d.Type == TypeCard:
			im.Cards++
		case d.Type == TypeIdentity:
			im.Identities++
		default:
			im.Logins++
		}
		note(d)
		d.Attachments = im.intact(d.Attachments)
		im.Files += len(d.Attachments)
		space += spaceFor(d.Attachments)
		im.Items = append(im.Items, d)
	}
	if im.Files > 0 {
		used, err := v.spaceUsed()
		if err != nil {
			return nil, err
		}
		if used+space > api.MaxAttachmentTotal {
			return nil, fileError(api.CodeAttachmentsFull, "the attachments in this file do not fit into the vault any more")
		}
	}
	return im, nil
}

// intact returns the attachments that can be read, and counts the others.
func (im *Import) intact(files []Attachment) []Attachment {
	var out []Attachment
	for _, a := range files {
		content, err := im.open(a)
		vaultcrypto.Zero(content)
		if err != nil {
			im.FilesBroken++
			continue
		}
		out = append(out, a)
	}
	return out
}

// open decrypts an attachment that is in the file.
func (im *Import) open(a Attachment) ([]byte, error) {
	sealed, err := vaultcrypto.DecodePart(im.parts[a.ID])
	if err != nil {
		return nil, err
	}
	return a.open(im.key, sealed, vaultcrypto.FilePartAAD(a.ID))
}

// Import encrypts the items and stores them on the server. A batch is stored completely
// or not at all, and all but huge imports fit into one. It returns how many items were
// stored. After a failure, sync and read the file again: that leaves out what has arrived,
// even if the server's answer did not. send brings an attachment to the server, like
// Upload.Send.
func (v *Vault) Import(ctx context.Context, im *Import, send func(*Upload) error) (int, error) {
	done := 0
	var next *api.CreateItemRequest // ready to be sent, perhaps with the batch after this one
	for done < len(im.Items) {
		var req api.CreateItemsRequest
		for size := 0; done+len(req.Items) < len(im.Items) && len(req.Items) < api.MaxBatchItems; {
			if next == nil {
				var err error
				if next, err = v.importItem(im, im.Items[done+len(req.Items)], send); err != nil {
					return done, err
				}
			}
			if size += len(next.Blob); size > maxBatchBytes && len(req.Items) > 0 {
				break
			}
			req.Items, next = append(req.Items, *next), nil
		}
		var res api.CreateItemsResponse
		if err := v.API.doSlow(ctx, methodPost, api.Prefix+"/items/batch", req, &res); err != nil {
			return done, err
		}
		if len(res.Items) != len(req.Items) {
			return done, errors.New("the server confirmed a different number of items than were sent")
		}
		for i, it := range res.Items {
			it.ID, it.Blob = req.Items[i].ID, req.Items[i].Blob
			v.merge(it)
		}
		done += len(req.Items)
	}
	return done, nil
}

// importItem encrypts an item. Its attachments, which get new IDs, are sent right away.
func (v *Vault) importItem(im *Import, d ItemData, send func(*Upload) error) (*api.CreateItemRequest, error) {
	files := d.Attachments
	d.Attachments = nil
	for _, a := range files {
		content, err := im.open(a)
		if err != nil {
			return nil, err
		}
		up, err := v.NewUpload(a.Name, content)
		vaultcrypto.Zero(content)
		if err != nil {
			return nil, err
		}
		if err := send(up); err != nil {
			return nil, err
		}
		up.Name, up.AddedAt = freeName(d.Attachments, up.Name), cmp.Or(a.AddedAt, up.AddedAt)
		d.Attachments = append(d.Attachments, up.Attachment)
	}
	id := vaultcrypto.NewID()
	blob, err := v.encrypt(id, d, nil)
	return &api.CreateItemRequest{ID: id, Blob: blob, Attachments: attachmentIDs(d.Attachments)}, err
}

// fingerprint identifies an item by what it says. Tags and the favourite mark are left
// out, because people change those after an import, and so is what the item used to say.
// Its files count by name and size.
func fingerprint(d ItemData) string {
	d.V, d.Tags, d.Favorite, d.History = 0, nil, false, nil
	files := d.Attachments
	d.Attachments = nil
	for _, a := range files {
		d.Attachments = append(d.Attachments, Attachment{Name: a.Name, Size: a.Size})
	}
	doc, _ := json.Marshal(d)
	return string(doc)
}

// tidy brings an item into the shape that the item form produces.
func tidy(d *ItemData) {
	if details, err := cleanDetails(d.Type, d.Details); err == nil {
		d.Details = details
	}
	d.Name = strings.TrimSpace(d.Name)
	if d.Name == "" {
		d.Name = nameFor(*d)
	}
	if d.Type == "" {
		d.Type = TypeLogin
	}
	d.URIs = slices.DeleteFunc(slices.Clone(d.URIs), func(u string) bool { return strings.TrimSpace(u) == "" })
	var tags []string
	for _, t := range d.Tags {
		// The form separates tags with commas and shows them with a # in front.
		t = strings.TrimLeft(strings.Join(strings.Fields(strings.ReplaceAll(t, ",", " ")), " "), "# ")
		if t != "" && !slices.Contains(tags, t) {
			tags = append(tags, t)
		}
	}
	d.Tags = tags
	if len(d.URIs) == 0 {
		d.URIs = nil
	}
	if len(d.Fields) == 0 {
		d.Fields = nil
	}
	d.History = trimHistory(d.History, d.Password)
}

func nameFor(d ItemData) string {
	for _, u := range d.URIs {
		if host := hostOf(u); host != "" {
			return host
		}
	}
	return cmp.Or(d.Hint(), unnamed)
}

func hostOf(uri string) string {
	u, err := url.Parse(uri)
	if err != nil {
		return ""
	}
	return strings.TrimPrefix(u.Hostname(), "www.")
}

// ---- formats ----

func parseImport(data []byte, password string) (*Import, error) {
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	f, err := vaultcrypto.ParseFile(data)
	switch {
	case err == nil:
		return parseExport(f, password)
	case !errors.Is(err, vaultcrypto.ErrNotSealedFile):
		return nil, &FileError{Code: FileDamaged, Err: err}
	case bytes.HasPrefix(data, []byte("PK\x03\x04")):
		return nil, fileError(FileZip, "this is a zip file; unpack it, and import the .json file that is in it")
	case !utf8.Valid(data):
		return nil, fileError(FileUnknown, "this is not a text file")
	case bytes.HasPrefix(bytes.TrimSpace(data), []byte("{")):
		return parseBitwarden(data)
	}
	return parseCSV(data)
}

// exportDoc is the content of BitWizard's encrypted export.
type exportDoc struct {
	Version int          `json:"version"`
	Email   string       `json:"email"`
	Items   []exportItem `json:"items"`
}

type exportItem struct {
	ItemData
	CreatedAt int64 `json:"created_at"`
	UpdatedAt int64 `json:"updated_at"`
}

const exportVersion = 1

func parseExport(f *vaultcrypto.SealedFile, password string) (*Import, error) {
	if f.Format != vaultcrypto.FileExport {
		return nil, fileError(FileIsBackup, "this is a server backup; it is for setting up a new server")
	}
	if password == "" {
		return nil, fileError(FileNeedsPassword, "this export is encrypted; give the password it was made with")
	}
	key, err := f.DeriveKey([]byte(password))
	if err != nil {
		return nil, &FileError{Code: FileDamaged, Err: err}
	}
	doc, err := f.OpenWithKey(key)
	if errors.Is(err, vaultcrypto.ErrDecrypt) {
		return nil, ErrWrongPassword
	}
	if err != nil {
		return nil, &FileError{Code: FileDamaged, Err: err}
	}
	var in exportDoc
	if err := json.Unmarshal(doc, &in); err != nil {
		return nil, &FileError{Code: FileDamaged, Err: err}
	}
	if in.Version != exportVersion {
		return nil, fileError(FileDamaged, "the export has version %d, and this program reads version %d", in.Version, exportVersion)
	}
	im := &Import{Source: SourceBitwizard, key: key, parts: map[string][]byte{}}
	parts := f.Parts
	for _, x := range in.Items {
		im.Items = append(im.Items, x.ItemData)
		for _, a := range x.Attachments {
			if len(parts) > 0 {
				im.parts[a.ID], parts = parts[0], parts[1:]
			}
		}
	}
	return im, nil
}

// ---- Bitwarden ----

type bitwardenGroup struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type bitwardenItem struct {
	ID            string           `json:"id"`
	FolderID      *string          `json:"folderId"`
	CollectionIDs []string         `json:"collectionIds,omitempty"`
	Type          int              `json:"type"`
	Name          string           `json:"name"`
	Notes         *string          `json:"notes"`
	Favorite      bool             `json:"favorite"`
	Fields        []bitwardenField `json:"fields,omitempty"`
	Login         *bitwardenLogin  `json:"login,omitempty"`
	SecureNote    *bitwardenNote   `json:"secureNote,omitempty"`
	Card          json.RawMessage  `json:"card,omitempty"`
	Identity      json.RawMessage  `json:"identity,omitempty"`
	CreationDate  string           `json:"creationDate,omitempty"`
	RevisionDate  string           `json:"revisionDate,omitempty"`
	ArchivedDate  string           `json:"archivedDate,omitempty"`

	PasswordHistory []bitwardenOldPassword `json:"passwordHistory,omitempty"`

	// Tags is BitWizard's addition. Bitwarden ignores it; it has one folder per item.
	Tags []string `json:"tags,omitempty"`
}

type bitwardenField struct {
	Name  string `json:"name"`
	Value string `json:"value"`
	Type  int    `json:"type"`
}

type bitwardenLogin struct {
	URIs     []bitwardenURI    `json:"uris"`
	Username string            `json:"username"`
	Password string            `json:"password"`
	TOTP     *string           `json:"totp"`
	Passkeys []json.RawMessage `json:"fido2Credentials,omitempty"`
}

type bitwardenURI struct {
	Match *int   `json:"match"`
	URI   string `json:"uri"`
}

type bitwardenNote struct {
	Type int `json:"type"`
}

type bitwardenOldPassword struct {
	LastUsedDate string `json:"lastUsedDate"`
	Password     string `json:"password"`
}

// Bitwarden's item and field types.
const (
	bitwardenLoginType    = 1
	bitwardenNoteType     = 2
	bitwardenCardType     = 3
	bitwardenIdentityType = 4

	bitwardenText   = 0
	bitwardenHidden = 1
	bitwardenLinked = 3 // shows the username or password again; it has no value of its own
)

// Kinds of items without a form in BitWizard: where their contents are, and how they are
// tagged after an import.
var bitwardenKinds = map[int]struct{ key, tag string }{
	5: {"sshKey", "kunci-ssh"},
	6: {"bankAccount", "rekening"},
	7: {"driversLicense", "sim"},
	8: {"passport", "paspor"},
}

func parseBitwarden(data []byte) (*Import, error) {
	var in struct {
		Encrypted   *bool             `json:"encrypted"`
		Folders     []bitwardenGroup  `json:"folders"`
		Collections []bitwardenGroup  `json:"collections"`
		Items       []json.RawMessage `json:"items"`
	}
	if err := json.Unmarshal(data, &in); err != nil {
		return nil, &FileError{Code: FileDamaged, Err: fmt.Errorf("unreadable JSON: %w", err)}
	}
	if in.Encrypted != nil && *in.Encrypted {
		return nil, fileError(FileBitwardenEncrypted, "this Bitwarden export is encrypted; export again in the format .json")
	}
	if in.Items == nil {
		return nil, fileError(FileUnknown, "this JSON file is not a Bitwarden export")
	}
	groups := map[string]string{}
	for _, g := range slices.Concat(in.Folders, in.Collections) {
		groups[g.ID] = g.Name
	}
	im := &Import{Source: SourceBitwarden}
	for i, raw := range in.Items {
		var x bitwardenItem
		if err := json.Unmarshal(raw, &x); err != nil {
			return nil, &FileError{Code: FileDamaged, Err: fmt.Errorf("item %d: %w", i+1, err)}
		}
		d := ItemData{Type: TypeLogin, Name: x.Name, Favorite: x.Favorite, Tags: x.Tags}
		if x.Notes != nil {
			d.Notes = *x.Notes
		}
		if x.FolderID != nil && len(x.Tags) == 0 {
			d.Tags = append(d.Tags, groups[*x.FolderID])
		}
		for _, id := range x.CollectionIDs {
			d.Tags = append(d.Tags, groups[id])
		}
		if x.ArchivedDate != "" {
			d.Tags = append(d.Tags, "arsip")
		}
		switch x.Type {
		case bitwardenLoginType:
			if l := x.Login; l != nil {
				d.Username, d.Password = l.Username, l.Password
				if l.TOTP != nil {
					d.TOTP = strings.TrimSpace(*l.TOTP)
				}
				for _, u := range l.URIs {
					d.URIs = append(d.URIs, u.URI)
				}
				if len(l.Passkeys) > 0 {
					im.Passkeys = append(im.Passkeys, x.Name)
				}
			}
		case bitwardenNoteType:
			d.Type = TypeNote
		case bitwardenCardType, bitwardenIdentityType:
			read, raw := readCard, x.Card
			if x.Type == bitwardenIdentityType {
				read, raw = readIdentity, x.Identity
			}
			if err := read(raw, &d); err != nil {
				return nil, &FileError{Code: FileDamaged, Err: fmt.Errorf("item %d: %w", i+1, err)}
			}
		default:
			d.Type = TypeNote
			tag, fields, err := convertKind(x.Type, raw)
			if err != nil {
				return nil, &FileError{Code: FileDamaged, Err: fmt.Errorf("item %d: %w", i+1, err)}
			}
			d.Tags, d.Fields = append(d.Tags, tag), fields
			im.Converted++
		}
		for _, f := range x.Fields {
			if f.Type == bitwardenLinked || (f.Name == "" && f.Value == "") {
				continue
			}
			if f.Name == "" {
				f.Name = "Field"
			}
			d.Fields = append(d.Fields, Field{Name: f.Name, Value: f.Value, Hidden: f.Type == bitwardenHidden})
		}
		for _, old := range x.PasswordHistory {
			d.History = append(d.History, OldPassword{Password: old.Password, ReplacedAt: parseTime(old.LastUsedDate)})
		}
		slices.SortStableFunc(d.History, func(a, b OldPassword) int { return cmp.Compare(b.ReplacedAt, a.ReplacedAt) })
		adoptFields(&d)
		im.Items = append(im.Items, d)
	}
	return im, nil
}

// parseTime reads the way in which isoTime writes a time. It returns 0 for anything else.
func parseTime(iso string) int64 {
	t, err := time.Parse(time.RFC3339, iso)
	if err != nil {
		return 0
	}
	return t.UnixMilli()
}

// convertKind turns the contents of a card, an identity and so on into fields. It also
// takes along kinds that did not exist when this was written.
func convertKind(kind int, item json.RawMessage) (tag string, fields []Field, err error) {
	var parts map[string]json.RawMessage
	if err := json.Unmarshal(item, &parts); err != nil {
		return "", nil, err
	}
	if k, ok := bitwardenKinds[kind]; ok {
		fields, err = flatten(parts[k.key])
		return k.tag, fields, err
	}
	keys := []string{}
	for key, raw := range parts {
		if bytes.HasPrefix(bytes.TrimSpace(raw), []byte("{")) {
			keys = append(keys, key)
		}
	}
	slices.Sort(keys)
	for _, key := range keys {
		more, err := flatten(parts[key])
		if err != nil {
			return "", nil, err
		}
		fields = append(fields, more...)
	}
	return "lain", fields, nil
}

// flatten lists the values in a JSON object as fields, in the order of the file.
func flatten(raw json.RawMessage) ([]Field, error) {
	var out []Field
	err := eachValue(raw, func(key, text string) { out = append(out, spareField(key, text)) })
	return out, err
}

// eachValue goes through the values in a JSON object that are not empty, in the order of
// the file.
func eachValue(raw json.RawMessage, each func(key, text string)) error {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return errors.New("its contents are not an object")
	}
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return err
		}
		var value any
		if err := dec.Decode(&value); err != nil {
			return err
		}
		text, isText := value.(string)
		if !isText && value != nil {
			encoded, _ := json.Marshal(value)
			text = string(encoded)
		}
		if strings.TrimSpace(text) != "" {
			each(key.(string), text)
		}
	}
	return nil
}

// spareField is a custom field for something that BitWizard has no place for.
func spareField(key, text string) Field {
	name, hidden := describeKey(key)
	return Field{Name: name, Value: text, Hidden: hidden}
}

// readCard makes an item a card with the contents of one from Bitwarden.
func readCard(raw json.RawMessage, d *ItemData) error {
	d.Type, d.Details = TypeCard, map[string]string{}
	known := map[string]string{"cardholderName": partHolder, "number": partNumber, "code": partCode}
	other := map[string]string{} // what has to be looked at first
	err := eachValue(raw, func(key, text string) {
		switch key {
		case "brand", "expMonth", "expYear":
			other[key] = text
		default:
			if part := known[key]; part != "" {
				d.Details[part] = text
			} else {
				d.Fields = append(d.Fields, spareField(key, text))
			}
		}
	})
	if when, ok := parseExpiry(other["expMonth"] + "/" + other["expYear"]); ok {
		d.Details[partExpires] = when
		delete(other, "expMonth")
		delete(other, "expYear")
	}
	if clean, _ := cleanDetails(d.Type, d.Details); other["brand"] == CardBrand(clean[partNumber]) {
		delete(other, "brand") // the number says the same
	}
	for _, key := range []string{"brand", "expMonth", "expYear"} {
		if other[key] != "" {
			d.Fields = append(d.Fields, spareField(key, other[key]))
		}
	}
	return err
}

// readIdentity makes an item an identity with the contents of one from Bitwarden.
func readIdentity(raw json.RawMessage, d *ItemData) error {
	d.Type, d.Details = TypeIdentity, map[string]string{}
	known := map[string]string{"ssn": partID, "phone": partPhone, "email": partEmail, "passportNumber": partPassport, "licenseNumber": partLicense}
	split := map[string]string{
		"firstName": "", "middleName": "", "lastName": "",
		"address1": "", "address2": "", "address3": "", "city": "", "state": "", "postalCode": "", "country": "",
	}
	err := eachValue(raw, func(key, text string) {
		if _, ok := split[key]; ok {
			split[key] = text
		} else if part := known[key]; part != "" {
			d.Details[part] = text
		} else {
			d.Fields = append(d.Fields, spareField(key, text))
		}
	})
	d.Details[partFullName] = split["firstName"] + " " + split["middleName"] + " " + split["lastName"]
	d.Details[partAddress] = joinLines(split["address1"], split["address2"], split["address3"], split["city"],
		split["state"]+" "+split["postalCode"], split["country"])
	return err
}

// Bitwarden has no place for these parts, so they become custom fields there, under the
// names that they have in the web vault. Coming back, they return to where they were.
var bitwardenLacks = []struct {
	itemType, key, name string
	hidden              bool
}{
	{TypeCard, partPIN, "PIN", true},
	{TypeIdentity, partBirth, "Tanggal lahir", false},
	{TypeIdentity, partTaxID, "NPWP", true},
}

// adoptFields turns custom fields that are named like a part into that part.
func adoptFields(d *ItemData) {
	for _, l := range bitwardenLacks {
		i := slices.IndexFunc(d.Fields, func(f Field) bool { return strings.EqualFold(strings.TrimSpace(f.Name), l.name) })
		if l.itemType != d.Type || i < 0 {
			continue
		}
		if clean, err := cleanDetails(d.Type, map[string]string{l.key: d.Fields[i].Value}); err == nil && clean != nil {
			d.Details[l.key] = clean[l.key]
			d.Fields = slices.Delete(d.Fields, i, i+1)
		}
	}
}

// The contents of Bitwarden's kinds of items, in the language of the web vault. An
// asterisk marks what is hidden until asked for.
var keyNames = map[string]string{
	"cardholderName": "Nama di kartu", "brand": "Jenis kartu", "number": "*Nomor kartu",
	"expMonth": "Berlaku sampai bulan", "expYear": "Berlaku sampai tahun", "code": "*Kode keamanan",

	"title": "Sapaan", "firstName": "Nama depan", "middleName": "Nama tengah", "lastName": "Nama belakang",
	"address1": "Alamat 1", "address2": "Alamat 2", "address3": "Alamat 3", "city": "Kota", "state": "Provinsi",
	"postalCode": "Kode pos", "country": "Negara", "company": "Perusahaan", "email": "Email", "phone": "Telepon",
	"ssn": "*Nomor identitas", "username": "Username", "passportNumber": "*Nomor paspor", "licenseNumber": "*Nomor SIM",

	"privateKey": "*Kunci privat", "publicKey": "Kunci publik", "keyFingerprint": "Sidik jari kunci",

	"bankName": "Bank", "nameOnAccount": "Atas nama", "accountType": "Jenis rekening", "accountNumber": "*Nomor rekening",
	"routingNumber": "Kode bank", "branchNumber": "Kode cabang", "pin": "*PIN", "swiftCode": "SWIFT", "iban": "*IBAN",
	"bankContactPhone": "Telepon bank",

	"dateOfBirth": "Tanggal lahir", "issuingCountry": "Negara penerbit", "issuingState": "Provinsi penerbit",
	"issueDate": "Tanggal terbit", "expirationDate": "Berlaku sampai", "issuingAuthority": "Penerbit", "licenseClass": "Golongan",
	"surname": "Nama keluarga", "givenName": "Nama depan", "sex": "Jenis kelamin", "birthPlace": "Tempat lahir",
	"nationality": "Kewarganegaraan", "passportType": "Jenis paspor", "nationalIdentificationNumber": "*Nomor identitas",
}

// describeKey names a field. What is not known is taken for a secret.
func describeKey(key string) (name string, hidden bool) {
	if known, ok := keyNames[key]; ok {
		return strings.CutPrefix(known, "*")
	}
	var b strings.Builder
	for i, c := range key {
		if i > 0 && unicode.IsUpper(c) {
			b.WriteByte(' ')
		}
		b.WriteRune(c)
	}
	return b.String(), true
}

// ---- browsers ----

// The columns of the CSV files that browsers write, under all the names they use.
var csvColumns = map[string]string{
	"name": "name", "title": "name",
	"url": "url", "username": "username", "password": "password",
	"note": "notes", "notes": "notes",
	"otpauth": "totp",
}

func parseCSV(data []byte) (*Import, error) {
	r := csv.NewReader(bytes.NewReader(data))
	r.FieldsPerRecord = -1
	// A file that went through a spreadsheet may have semicolons between the columns.
	if first, _, _ := bytes.Cut(data, []byte("\n")); !bytes.Contains(first, []byte(",")) && bytes.Contains(first, []byte(";")) {
		r.Comma = ';'
	}
	header, err := r.Read()
	if errors.Is(err, io.EOF) {
		return nil, fileError(FileEmpty, "the file is empty")
	}
	column := map[string]int{}
	source := SourceChrome
	for i, name := range header {
		name = strings.ToLower(strings.TrimSpace(name))
		switch name {
		case "login_uri", "login_password":
			return nil, fileError(FileBitwardenCSV, "Bitwarden's CSV leaves things out; export again in the format .json")
		case "httprealm", "formactionorigin":
			source = SourceFirefox
		case "otpauth":
			source = SourceSafari
		}
		if key, ok := csvColumns[name]; ok {
			column[key] = i
		}
	}
	for _, needed := range []string{"url", "username", "password"} {
		if _, ok := column[needed]; err != nil || !ok {
			return nil, fileError(FileUnknown, "neither a Bitwarden export nor a password list from a browser")
		}
	}
	im := &Import{Source: source}
	for {
		row, err := r.Read()
		if errors.Is(err, io.EOF) {
			return im, nil
		}
		if err != nil {
			return nil, &FileError{Code: FileDamaged, Err: err}
		}
		cell := func(key string) string {
			if i, ok := column[key]; ok && i < len(row) {
				return row[i]
			}
			return ""
		}
		d := ItemData{Type: TypeLogin, Name: cell("name"), Username: cell("username"), Password: cell("password"),
			Notes: cell("notes"), TOTP: strings.TrimSpace(cell("totp"))}
		if u := cell("url"); u != "" {
			d.URIs = []string{appAddress(u)}
		}
		if d.Name == "" && d.Username == "" && d.Password == "" && len(d.URIs) == 0 {
			continue
		}
		im.Items = append(im.Items, d)
	}
}

// appAddress shortens the way Chrome writes the address of an Android app, which contains
// a hash of the app's signature: android://hash@com.example/ becomes androidapp://com.example.
func appAddress(uri string) string {
	u, err := url.Parse(uri)
	if err != nil || u.Scheme != "android" || u.Host == "" {
		return uri
	}
	return "androidapp://" + u.Host
}
