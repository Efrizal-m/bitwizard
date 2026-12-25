//go:build !js

package client

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/Efrizal-m/bitwizard/internal/api"
)

func signedIn(t *testing.T) (*env, *Vault) {
	t.Helper()
	e := newEnv(t)
	e.setup()
	return e, e.login("laptop")
}

func readImport(t *testing.T, v *Vault, data, password string) *Import {
	t.Helper()
	im, err := v.ReadImport([]byte(data), password)
	if err != nil {
		t.Fatal(err)
	}
	return im
}

func TestImportFromBitwarden(t *testing.T) {
	e, v := signedIn(t)
	raw, err := os.ReadFile("testdata/bitwarden.json")
	if err != nil {
		t.Fatal(err)
	}
	im := readImport(t, v, string(raw), "")
	if im.Source != SourceBitwarden || im.Logins != 2 || im.Notes != 4 || im.Cards != 1 || im.Identities != 1 || im.Converted != 3 || im.Duplicates != 1 ||
		!reflect.DeepEqual(im.Passkeys, []string{"GitHub"}) || len(im.TooLarge) != 0 {
		t.Errorf("import = %+v", im)
	}
	if n, err := v.Import(ctx, im, sender(v)); err != nil || n != 8 {
		t.Fatalf("imported %d, %v", n, err)
	}

	// Another device sees everything after one sync.
	phone := e.login("phone")
	mustSync(t, phone)
	find := func(name string) ItemData {
		t.Helper()
		got, err := phone.Find(name, false)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return got.ItemData
	}
	want := ItemData{V: 1, Type: TypeLogin, Name: "GitHub", Username: "budi-dev", Password: "rahasia \"kutip\" ✓",
		URIs: []string{"https://github.com/login", "androidapp://com.github.android"}, Notes: "baris satu\nbaris dua",
		TOTP: "otpauth://totp/GitHub:budi?secret=JBSWY3DP", Tags: []string{"Kerja Rumah"}, Favorite: true,
		Fields:  []Field{{"PIN", "2468", true}, {"Kantor", "true", false}, {"Field", "tanpa nama", false}},
		History: []OldPassword{{"lebih baru", 1748736000000}, {"lama", 1735689600000}, {"tanpa tanggal", 0}}}
	if got := find("GitHub"); !reflect.DeepEqual(got, want) {
		t.Errorf("login:\n got %+v\nwant %+v", got, want)
	}
	for name, want := range map[string]ItemData{
		"Kode wifi": {Notes: "tamu: 12345"},
		"Visa": {Type: TypeCard, Tags: []string{"Keluarga/Anak"}, Details: map[string]string{
			"holder": "Budi", "number": "4242424242424242", "expires": "2030-04", "code": "123"}},
		"KTP": {Type: TypeIdentity, Fields: []Field{{"Sapaan", "Mr", false}}, Details: map[string]string{
			"full_name": "Budi", "national_id": "3174000000000001", "phone": "0812"}},
		"Laptop SSH": {Tags: []string{"kunci-ssh"}, Fields: []Field{{"Kunci privat", "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----\n", true},
			{"Kunci publik", "ssh-ed25519 AAAA", false}, {"Sidik jari kunci", "SHA256:xyz", false}}},
		"Rekening": {Tags: []string{"rekening"}, Fields: []Field{{"Bank", "BCA", false}, {"Nomor rekening", "0001234567", true}, {"PIN", "9876", true}}},
		// A kind that is not known yet loses nothing, and all of it is treated as secret.
		"Jenis masa depan": {Tags: []string{"lain"}, Fields: []Field{{"secret Thing", "x-1", true}, {"count", "3", true}, {"nested", `{"a":1}`, true}}},
	} {
		want.V, want.Type, want.Name = 1, cmp.Or(want.Type, TypeNote), name
		if got := find(name); !reflect.DeepEqual(got, want) {
			t.Errorf("%s:\n got %+v\nwant %+v", name, got, want)
		}
	}
	if got := find("tokopedia.com"); got.Password != "tk" || !reflect.DeepEqual(got.Tags, []string{"arsip"}) {
		t.Errorf("nameless login: %+v", got)
	}

	// The same file again adds nothing, even after tags and favourites were changed.
	d := find("GitHub")
	d.Tags, d.Favorite, d.Password = []string{"lain"}, false, "sementara"
	gh, _ := v.Find("GitHub", false)
	if _, err := v.Update(ctx, gh.ID, d); err != nil {
		t.Fatal(err)
	}
	d.Password = want.Password // now with another history than in the file
	if _, err := v.Update(ctx, gh.ID, d); err != nil {
		t.Fatal(err)
	}
	if again := readImport(t, v, string(raw), ""); len(again.Items) != 0 || again.Duplicates != 9 {
		t.Errorf("second import: %+v", again)
	}
	// What is in the trash does not count as being in the vault.
	if err := v.Trash(ctx, gh.ID); err != nil {
		t.Fatal(err)
	}
	if again := readImport(t, v, string(raw), ""); len(again.Items) != 1 || again.Items[0].Name != "GitHub" {
		t.Errorf("import after trashing an item: %+v", again)
	}
}

func TestImportFromBrowsers(t *testing.T) {
	_, v := signedIn(t)
	chrome := "name,url,username,password,note\r\n" +
		"accounts.google.com,https://accounts.google.com/signin,budi@gmail.com,\"a,b\"\"c\",\"dua\nbaris\"\r\n" +
		",https://www.shopee.co.id/,budi_belanja,x1,\r\n" +
		"com.tokopedia.tkpd,android://Qk3xYz==@com.tokopedia.tkpd/,budi,x2,\r\n" +
		",,,,\r\n"
	im := readImport(t, v, "\xef\xbb\xbf"+chrome, "")
	want := []ItemData{
		{Type: TypeLogin, Name: "accounts.google.com", URIs: []string{"https://accounts.google.com/signin"}, Username: "budi@gmail.com", Password: `a,b"c`, Notes: "dua\nbaris"},
		{Type: TypeLogin, Name: "shopee.co.id", URIs: []string{"https://www.shopee.co.id/"}, Username: "budi_belanja", Password: "x1"},
		{Type: TypeLogin, Name: "com.tokopedia.tkpd", URIs: []string{"androidapp://com.tokopedia.tkpd"}, Username: "budi", Password: "x2"},
	}
	if im.Source != SourceChrome || !reflect.DeepEqual(im.Items, want) {
		t.Errorf("Chrome: %s\n got %+v\nwant %+v", im.Source, im.Items, want)
	}

	firefox := `"url","username","password","httpRealm","formActionOrigin","guid","timeCreated","timeLastUsed","timePasswordChanged"` + "\n" +
		`"https://www.kompas.com","budi","p""1",,"https://www.kompas.com","{e1}","1","2","3"` + "\n"
	im = readImport(t, v, firefox, "")
	if im.Source != SourceFirefox || len(im.Items) != 1 || im.Items[0].Name != "kompas.com" || im.Items[0].Password != `p"1` {
		t.Errorf("Firefox: %+v", im)
	}

	safari := "Title,URL,Username,Password,Notes,OTPAuth\nTiket (budi),https://tiket.com/,budi,p2,catatan,otpauth://totp/x?secret=ABC\n"
	im = readImport(t, v, safari, "")
	if im.Source != SourceSafari || im.Items[0].Name != "Tiket (budi)" || im.Items[0].TOTP != "otpauth://totp/x?secret=ABC" || im.Items[0].Notes != "catatan" {
		t.Errorf("Safari: %+v", im)
	}

	// Saved again from a spreadsheet with Indonesian settings.
	if im = readImport(t, v, "name;url;username;password;note\nA;https://a.example;u;p,1;\n", ""); im.Items[0].Password != "p,1" {
		t.Errorf("semicolons: %+v", im)
	}
}

func TestFilesThatCannotBeImported(t *testing.T) {
	_, v := signedIn(t)
	for data, code := range map[string]string{
		"": FileEmpty, "halo dunia": FileUnknown, "a,b,c\n1,2,3\n": FileUnknown, "\x89PNG\x00\xff": FileUnknown, "PK\x03\x04\x14\x00": FileZip,
		"name,url,username,password,note\n":       FileEmpty,
		"name,url,username,password\n\"a,b,c,d\n": FileDamaged,
		"{": FileDamaged, `{"a":1}`: FileUnknown,
		`{"encrypted":false,"folders":[],"items":[]}`:                                                          FileEmpty,
		`{"encrypted":false,"items":[{"type":"satu"}]}`:                                                        FileDamaged,
		`{"encrypted":true,"passwordProtected":true,"salt":"x","data":"2.x"}`:                                  FileBitwardenEncrypted,
		"folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n": FileBitwardenCSV,
	} {
		_, err := v.ReadImport([]byte(data), "")
		t.Logf("%.40q", data)
		wantFileError(t, err, code)
	}
	v.Lock()
	if _, err := v.ReadImport([]byte("x"), ""); !errors.Is(err, ErrLocked) {
		t.Errorf("import into a locked vault: %v", err)
	}
}

func TestLargeImports(t *testing.T) {
	e, v := signedIn(t)
	var b strings.Builder
	b.WriteString("name,url,username,password,note\n")
	for i := range api.MaxBatchItems + 200 { // takes two batches
		fmt.Fprintf(&b, "Situs %d,https://%d.example,budi,p%d,\n", i, i, i)
	}
	b.WriteString("Terlalu besar,,,x," + strings.Repeat("a", maxDocSize) + "\n")
	b.WriteString("Hampir,,,x," + strings.Repeat("a", maxDocSize-300) + "\n")
	im := readImport(t, v, b.String(), "")
	if !reflect.DeepEqual(im.TooLarge, []string{"Terlalu besar"}) || len(im.Items) != api.MaxBatchItems+201 {
		t.Fatalf("too large: %v, %d items", im.TooLarge, len(im.Items))
	}
	if n, err := v.Import(ctx, im, sender(v)); err != nil || n != len(im.Items) {
		t.Fatalf("imported %d, %v", n, err)
	}
	other := e.login("phone")
	mustSync(t, other)
	if entries, err := other.Entries(false); err != nil || len(entries) != len(im.Items) {
		t.Errorf("another device sees %d items, %v", len(entries), err)
	}
}

func TestEncryptedExportRoundTrip(t *testing.T) {
	_, v := signedIn(t)
	raw, _ := os.ReadFile("testdata/bitwarden.json")
	im := readImport(t, v, string(raw), "")
	if _, err := v.Import(ctx, im, sender(v)); err != nil {
		t.Fatal(err)
	}
	gone, _ := v.Add(ctx, ItemData{Name: "Di sampah"})
	v.Trash(ctx, gone.ID)

	if _, err := v.Export("pendek", nil); err == nil {
		t.Error("a weak export password was accepted")
	}
	const password = "sepeda ungu melompati awan"
	out, err := v.Export(password, nil)
	if err != nil || out.Items != 8 || out.Broken != 0 {
		t.Fatalf("export: %+v, %v", out, err)
	}
	for _, secret := range []string{testEmail, "GitHub", "2468", "Di sampah"} {
		if strings.Contains(string(out.Data), secret) {
			t.Errorf("%q is readable in the encrypted export", secret)
		}
	}

	_, other := signedIn(t) // another account on another server
	_, err = other.ReadImport(out.Data, "")
	wantFileError(t, err, FileNeedsPassword)
	if _, err := other.ReadImport(out.Data, "salah salah salah"); !errors.Is(err, ErrWrongPassword) {
		t.Errorf("wrong export password: %v", err)
	}
	back := readImport(t, other, string(out.Data), password)
	if back.Source != SourceBitwizard || len(back.Items) != 8 {
		t.Fatalf("read back: %+v", back)
	}
	if _, err := other.Import(ctx, back, sender(other)); err != nil {
		t.Fatal(err)
	}
	if a, b := contents(t, v), contents(t, other); !reflect.DeepEqual(a, b) {
		t.Errorf("the vaults differ after a round trip:\n%v\n%v", a, b)
	}
}

func contents(t *testing.T, v *Vault) (out []ItemData) {
	t.Helper()
	entries, err := v.Entries(false)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		out = append(out, e.ItemData)
	}
	return out
}

func TestPlainExportIsABitwardenFile(t *testing.T) {
	_, v := signedIn(t)
	for _, d := range []ItemData{
		{Name: "GitHub", Username: "budi", Password: "p", URIs: []string{"https://github.com"}, TOTP: "JBSWY3DP", Notes: "n", Favorite: true,
			Tags: []string{"kerja", "penting"}, Fields: []Field{{"PIN", "1", true}, {"Peran", "admin", false}},
			History: []OldPassword{{"p2", 1748736000000}, {"p1", 1735689600123}}},
		{Name: "Tanpa apa-apa"},
		{Type: TypeNote, Name: "Catatan", Notes: "isi", Tags: []string{"kerja"}},
		{Type: TypeCard, Name: "Debit", Fields: []Field{{"PIN", "yang lain", true}}, Details: map[string]string{
			"holder": "BUDI SANTOSO", "number": "5264 2200 0000 0009", "expires": "7/28", "code": "123", "pin": "654321"}},
		{Type: TypeCard, Name: "Kartu kosong"},
		{Type: TypeIdentity, Name: "Data diri", Details: map[string]string{
			"full_name": " Budi  Agung Santoso ", "national_id": "3174000000000001", "birth_date": "1990-07-21", "phone": "0812", "email": "budi@example.com",
			"address": "Jl. Mawar No. 5\n\n RT 01/02 \nKebayoran Baru\nJakarta Selatan 12110\n", "tax_id": "09.254.294.3-407.000", "passport": "C1234567", "license": "1234-5678"}},
	} {
		if _, err := v.Add(ctx, d); err != nil {
			t.Fatal(err)
		}
	}
	out, err := v.ExportPlain()
	if err != nil || out.Items != 6 {
		t.Fatalf("export: %+v, %v", out, err)
	}
	// Read it the way Bitwarden does: only the names it knows, with its types.
	var doc struct {
		Encrypted *bool `json:"encrypted"`
		Folders   []struct{ ID, Name string }
		Items     []map[string]any
	}
	if err := json.Unmarshal(out.Data, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Encrypted == nil || *doc.Encrypted || len(doc.Folders) != 1 || doc.Folders[0].Name != "kerja" || len(doc.Items) != 6 {
		t.Fatalf("document: %s", out.Data)
	}
	byName := map[string]map[string]any{}
	for _, it := range doc.Items {
		byName[it["name"].(string)] = it
	}
	gh := byName["GitHub"]
	login := gh["login"].(map[string]any)
	if gh["type"] != 1.0 || gh["folderId"] != doc.Folders[0].ID || gh["favorite"] != true || gh["notes"] != "n" || login["username"] != "budi" ||
		login["totp"] != "JBSWY3DP" || login["uris"].([]any)[0].(map[string]any)["uri"] != "https://github.com" || gh["fields"].([]any)[0].(map[string]any)["type"] != 1.0 {
		t.Errorf("login: %v", gh)
	}
	if past := gh["passwordHistory"].([]any); len(past) != 2 || !reflect.DeepEqual(past[1], map[string]any{"lastUsedDate": "2025-01-01T00:00:00.123Z", "password": "p1"}) {
		t.Errorf("history: %v", past)
	}
	if id := gh["id"].(string); len(id) != 36 || strings.Count(id, "-") != 4 {
		t.Errorf("id = %s", id)
	}
	if bare := byName["Tanpa apa-apa"]; bare["notes"] != nil || bare["folderId"] != nil || bare["login"].(map[string]any)["totp"] != nil {
		t.Errorf("bare login: %v", bare)
	}
	if note := byName["Catatan"]; note["type"] != 2.0 || note["secureNote"] == nil || note["login"] != nil {
		t.Errorf("note: %v", note)
	}
	if card := byName["Debit"]; card["type"] != 3.0 || card["login"] != nil || !reflect.DeepEqual(card["card"], map[string]any{
		"cardholderName": "BUDI SANTOSO", "brand": "Mastercard", "number": "5264220000000009", "expMonth": "7", "expYear": "2028", "code": "123"}) ||
		!reflect.DeepEqual(card["fields"].([]any)[0], map[string]any{"name": "PIN", "value": "654321", "type": 1.0}) {
		t.Errorf("card: %v", card)
	}
	if bare := byName["Kartu kosong"]; bare["type"] != 3.0 || !reflect.DeepEqual(bare["card"], map[string]any{}) {
		t.Errorf("empty card: %v", bare)
	}
	if id := byName["Data diri"]; id["type"] != 4.0 || !reflect.DeepEqual(id["identity"], map[string]any{
		"firstName": "Budi Agung", "lastName": "Santoso", "ssn": "3174000000000001", "phone": "0812", "email": "budi@example.com",
		"address1": "Jl. Mawar No. 5", "address2": "RT 01/02", "address3": "Kebayoran Baru\nJakarta Selatan 12110", "passportNumber": "C1234567", "licenseNumber": "1234-5678"}) ||
		len(id["fields"].([]any)) != 2 {
		t.Errorf("identity: %v", id)
	}

	// And our own import gets all of it back, including the second tag.
	_, other := signedIn(t)
	back := readImport(t, other, string(out.Data), "")
	if _, err := other.Import(ctx, back, sender(other)); err != nil {
		t.Fatal(err)
	}
	if a, b := contents(t, v), contents(t, other); !reflect.DeepEqual(a, b) {
		t.Errorf("the vaults differ after a round trip:\n%+v\n%+v", a, b)
	}
}
