//go:build !js

package client

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Efrizal-m/bitwizard/internal/api"
	"github.com/Efrizal-m/bitwizard/internal/vaultcrypto"
)

// sender brings the attachments of an import to the server.
func sender(v *Vault) func(*Upload) error {
	return func(up *Upload) error { return up.Send(ctx, v.API) }
}

// attach goes all the way from a file to an item that has it.
func attach(t *testing.T, v *Vault, itemID, name string, content []byte) *Entry {
	t.Helper()
	up, err := v.NewUpload(name, content)
	if err != nil {
		t.Fatal(err)
	}
	if err := up.Send(ctx, v.API); err != nil {
		t.Fatal(err)
	}
	e, err := v.Attach(ctx, itemID, up)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// read returns the content of an item's attachments, by name. It also sees to it that the
// server does not learn their exact size.
func read(t *testing.T, v *Vault, e *Entry) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, a := range e.Attachments {
		sealed, err := v.API.Attachment(ctx, a.ID)
		if err != nil {
			t.Fatalf("%s: %v", a.Name, err)
		}
		if len(sealed) != vaultcrypto.SealedContentSize(int(a.Size)) || len(sealed) < 256 {
			t.Errorf("%s has %d bytes, and the server %d", a.Name, a.Size, len(sealed))
		}
		content, err := v.OpenAttachment(a, sealed)
		if err != nil {
			t.Fatalf("%s: %v", a.Name, err)
		}
		out[a.Name] = string(content)
	}
	return out
}

func TestAttachments(t *testing.T) {
	e, v := signedIn(t)
	ktp, err := v.Add(ctx, ItemData{Type: TypeIdentity, Name: "KTP", Attachments: []Attachment{{ID: vaultcrypto.NewID(), Name: "x"}}})
	if err != nil || len(ktp.Attachments) != 0 {
		t.Fatalf("a new item with files that were never sent: %+v, %v", ktp, err)
	}
	photo := bytes.Repeat([]byte("foto"), 100_000)
	attach(t, v, ktp.ID, "/home/budi/KTP.jpg", photo)
	attach(t, v, ktp.ID, `C:\Users\Budi\ktp.JPG`, []byte("yang lain"))
	got := attach(t, v, ktp.ID, "KTP.jpg", []byte("sekali lagi"))
	want := map[string]string{"KTP.jpg": string(photo), "ktp (2).JPG": "yang lain", "KTP (3).jpg": "sekali lagi"}
	if have := read(t, v, got); !reflect.DeepEqual(have, want) {
		t.Errorf("attachments: %v", got.Attachments)
	}
	if a := got.Attachments[0]; a.Size != int64(len(photo)) || time.Since(time.UnixMilli(a.AddedAt)) > time.Minute {
		t.Errorf("description: %+v", a)
	}

	// Editing the item does not touch its files, whoever does it.
	phone := e.login("phone")
	mustSync(t, phone)
	if _, err := phone.Update(ctx, ktp.ID, ItemData{Type: TypeIdentity, Name: "KTP saya"}); err != nil {
		t.Fatal(err)
	}
	if _, err := phone.Change(ctx, ktp.ID, func(d *ItemData) { d.Notes, d.Attachments = "asli di lemari", nil }); err != nil {
		t.Fatal(err)
	}
	// v has not heard of that, and goes on working with the files nevertheless.
	got, err = v.Detach(ctx, ktp.ID, got.Attachments[1].ID)
	if err != nil {
		t.Fatal(err)
	}
	delete(want, "ktp (2).JPG")
	if have := read(t, v, got); !reflect.DeepEqual(have, want) || got.Name != "KTP saya" || got.Notes != "asli di lemari" {
		t.Errorf("after changes on two devices: %+v", got.ItemData)
	}
	got = attach(t, phone, ktp.ID, "KK.pdf", []byte("keluarga"))
	if want["KK.pdf"] = "keluarga"; !reflect.DeepEqual(read(t, phone, got), want) {
		t.Errorf("after an addition on the other device: %+v", got.Attachments)
	}

	// What has been deleted is gone from the server.
	mustSync(t, v)
	last := got.Attachments
	if _, err := v.Detach(ctx, ktp.ID, last[2].ID); err != nil {
		t.Fatal(err)
	}
	if _, err := v.API.Attachment(ctx, last[2].ID); !IsCode(err, api.CodeAttachmentMissing) {
		t.Errorf("a deleted attachment: %v", err)
	}
	// In the trash an item keeps its files. They go when it does.
	if err := v.Trash(ctx, ktp.ID); err != nil {
		t.Fatal(err)
	}
	if up, err := v.NewUpload("x", []byte("x")); err != nil {
		t.Fatal(err)
	} else if up.Send(ctx, v.API); true {
		if _, err := v.Attach(ctx, ktp.ID, up); !IsCode(err, api.CodeTrashed) {
			t.Errorf("a file for an item in the trash: %v", err)
		}
	}
	if err := v.Restore(ctx, ktp.ID); err != nil {
		t.Fatal(err)
	}
	restored, _ := v.Find(ktp.ID, false)
	if delete(want, "KK.pdf"); !reflect.DeepEqual(read(t, v, restored), want) {
		t.Errorf("out of the trash: %+v", restored.Attachments)
	}
	if err := v.Purge(ctx, ktp.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := v.API.Attachment(ctx, last[0].ID); !IsCode(err, api.CodeAttachmentMissing) {
		t.Errorf("an attachment of an erased item: %v", err)
	}
}

func TestFilesThatCannotBeAttached(t *testing.T) {
	_, v := signedIn(t)
	item, _ := v.Add(ctx, ItemData{Name: "Berkas"})
	_, err := v.NewUpload("kosong.txt", nil)
	wantFileError(t, err, FileNoContent)
	_, err = v.NewUpload("besar.zip", make([]byte, MaxFileSize+1))
	wantFileError(t, err, api.CodeAttachmentSize)

	// Five of the largest files fit, as promised.
	for i := range 5 {
		attach(t, v, item.ID, fmt.Sprintf("%d.zip", i), make([]byte, MaxFileSize))
	}
	if used, err := v.spaceUsed(); err != nil || used != 5*int64(vaultcrypto.SealedContentSize(MaxFileSize)) || used > api.MaxAttachmentTotal {
		t.Errorf("space used: %d, %v", used, err)
	}
	up, _ := v.NewUpload("satu lagi.zip", make([]byte, MaxFileSize))
	if err := up.Send(ctx, v.API); !IsCode(err, api.CodeAttachmentsFull) {
		t.Errorf("a file for which there is no room: %v", err)
	}
	small, _ := v.NewUpload("kecil.txt", []byte("muat"))
	if err := small.Send(ctx, v.API); err != nil {
		t.Errorf("a small file: %v", err)
	}

	d := mustFind(t, v, item.ID).ItemData
	for range api.MaxItemAttachments {
		d.Attachments = append(d.Attachments, small.Attachment)
	}
	crowded := v.State.Items[item.ID]
	crowded.Blob, _ = v.encrypt(item.ID, d, nil)
	v.State.Items[item.ID] = crowded
	_, err = v.Attach(ctx, item.ID, small)
	wantFileError(t, err, FileOneTooMany)

	v.Lock()
	if _, err := v.NewUpload("a", []byte("a")); !errors.Is(err, ErrLocked) {
		t.Errorf("a file for a locked vault: %v", err)
	}
	if _, err := v.spaceUsed(); !errors.Is(err, ErrLocked) {
		t.Errorf("space in a locked vault: %v", err)
	}
}

func TestAttachmentsThatWereTamperedWith(t *testing.T) {
	_, v := signedIn(t)
	item, _ := v.Add(ctx, ItemData{Name: "Berkas"})
	attach(t, v, item.ID, "a.txt", []byte("isi a"))
	files := attach(t, v, item.ID, "b.txt", []byte("isi b")).Attachments
	a, _ := v.API.Attachment(ctx, files[0].ID)
	b, _ := v.API.Attachment(ctx, files[1].ID)
	_, err := v.OpenAttachment(files[0], b) // the server has swapped them
	wantFileError(t, err, FileDamaged)
	_, err = v.OpenAttachment(files[0], a[:len(a)-1])
	wantFileError(t, err, FileDamaged)
	longer := files[0]
	longer.Size = 1 << 20
	_, err = v.OpenAttachment(longer, a)
	wantFileError(t, err, FileDamaged)
	if content, err := v.OpenAttachment(files[0], a); err != nil || string(content) != "isi a" {
		t.Errorf("untouched: %q, %v", content, err)
	}
}

func TestFileNames(t *testing.T) {
	for in, want := range map[string]string{
		"KTP.jpg": "KTP.jpg", " spasi .txt ": "spasi .txt", "a/b\\c.pdf": "c.pdf", "": unnamedFile, "..": unnamedFile, "/": unnamedFile, "a/": "a",
		"baris\nbaru\t.txt": "barisbaru.txt", "gpj.\u202eexe": "gpj.exe", "a\x00b\xff.txt": "ab.txt", ".profile": ".profile", "Kartu Keluarga – 2027.pdf": "Kartu Keluarga – 2027.pdf",
	} {
		if got := cleanFileName(in); got != want {
			t.Errorf("%q became %q, want %q", in, got, want)
		}
	}
	long := cleanFileName(strings.Repeat("é", 300) + ".pdf")
	if len(long) > maxFileName || !strings.HasSuffix(long, "é.pdf") {
		t.Errorf("a long name became %q", long)
	}
	if got := cleanFileName("a." + strings.Repeat("b", 300)); len(got) != maxFileName {
		t.Errorf("a long ending became %q", got)
	}
}

func TestBackupsBringAttachmentsBack(t *testing.T) {
	old, v := signedIn(t)
	ktp, _ := v.Add(ctx, ItemData{Name: "KTP"})
	attach(t, v, ktp.ID, "depan.jpg", bytes.Repeat([]byte{1}, 3_000_000))
	attach(t, v, ktp.ID, "belakang.jpg", []byte("belakang"))
	trashed, _ := v.Add(ctx, ItemData{Name: "Di sampah"})
	attach(t, v, trashed.ID, "lama.txt", []byte("lama"))
	v.Trash(ctx, trashed.ID)
	loose, _ := v.NewUpload("tanpa item", []byte("x"))
	loose.Send(ctx, v.API)
	mustSync(t, v)
	if s, err := v.API.BackupNow(ctx); err != nil || s.Problem != "" {
		t.Fatalf("backup: %+v, %v", s, err)
	}
	name, file, err := v.API.LatestBackup(ctx)
	if err != nil || name != "bitwizard-2027-01-01.bitwizard" {
		t.Fatalf("latest backup: %q, %v", name, err)
	}
	old.ts.Close()

	b, err := OpenBackup(file, testPassword)
	if err != nil || b.Items != 1 || b.Trashed != 1 || b.Files != 3 || b.FilesBroken != 0 {
		t.Fatalf("backup = %+v, %v", b, err)
	}
	next := newEnv(t)
	if err := Recover(ctx, next.api(), b, "wrong", true); !IsCode(err, api.CodeUnauthorized) {
		t.Fatalf("recover with a wrong setup token: %v", err)
	}
	if err := Recover(ctx, next.api(), b, next.token, true); err != nil {
		t.Fatal(err)
	}
	w := next.login("laptop")
	mustSync(t, w)
	entries, _ := w.Entries(true)
	for i, want := range []map[string]string{{"lama.txt": "lama"}, {"depan.jpg": strings.Repeat("\x01", 3_000_000), "belakang.jpg": "belakang"}} {
		if got := read(t, w, &entries[i]); !reflect.DeepEqual(got, want) {
			t.Errorf("%s after the recovery: %d files", entries[i].Name, len(got))
		}
	}
	if s, err := w.API.BackupNow(ctx); err != nil || s.Problem != "" {
		t.Fatalf("backup on the new server: %+v, %v", s, err)
	}
	if _, again, err := w.API.LatestBackup(ctx); err != nil || !bytes.Equal(again[bytes.LastIndexByte(again[:len(again)-1], '\n'):], file[bytes.LastIndexByte(file[:len(file)-1], '\n'):]) {
		t.Errorf("the last attachment in the new server's backup is another one: %v", err)
	}

	// A file that has lost its end still brings back everything before that.
	lines := bytes.SplitAfter(file, []byte("\n"))
	short := bytes.Join(lines[:3], nil)
	if b, err := OpenBackup(short, testPassword); err != nil || b.Items != 1 || b.Files != 1 || b.FilesBroken != 2 {
		t.Fatalf("a file without its end: %+v, %v", b, err)
	}
	swapped := bytes.Join([][]byte{lines[0], lines[1], lines[3], lines[2], lines[4]}, nil)
	b, err = OpenBackup(swapped, testPassword)
	if err != nil || b.Files != 1 || b.FilesBroken != 2 {
		t.Fatalf("a file with swapped lines: %+v, %v", b, err)
	}
	third := newEnv(t)
	if err := Recover(ctx, third.api(), b, third.token, true); err != nil {
		t.Fatal(err)
	}
	x := third.login("laptop")
	mustSync(t, x)
	entries, _ = x.Entries(true)
	there, lost := 0, 0
	for _, a := range append(entries[0].Attachments, entries[1].Attachments...) {
		switch _, err := x.API.Attachment(ctx, a.ID); {
		case err == nil:
			there++
		case IsCode(err, api.CodeAttachmentMissing):
			lost++
		}
	}
	if there != 1 || lost != 2 {
		t.Errorf("of three attachments %d are there and %d are said to be lost", there, lost)
	}
}

func TestServerWantsAllAttachmentsOfABackup(t *testing.T) {
	_, v := signedIn(t)
	item, _ := v.Add(ctx, ItemData{Name: "Berkas"})
	attach(t, v, item.ID, "a.txt", []byte("a"))
	attach(t, v, item.ID, "b.txt", []byte("b"))
	mustSync(t, v)
	v.API.BackupNow(ctx)
	_, file, _ := v.API.LatestBackup(ctx)
	good, err := OpenBackup(file, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	for name, spoil := range map[string]func(b *Backup){
		"one is missing":     func(b *Backup) { b.parts = b.parts[:1] },
		"one is no base64":   func(b *Backup) { b.parts = [][]byte{b.parts[0], []byte("???")} },
		"one is shorter":     func(b *Backup) { b.parts = [][]byte{b.parts[0], b.parts[1][:100]} },
		"one ID is twice":    func(b *Backup) { b.Snapshot.Attachments[1].ID = b.Snapshot.Attachments[0].ID },
		"one has no item":    func(b *Backup) { b.Snapshot.Attachments[1].ItemID = vaultcrypto.NewID() },
		"one says too much":  func(b *Backup) { b.Snapshot.Attachments[1].Size = api.MaxAttachmentSize + 1 },
		"they are too large": func(b *Backup) { b.Snapshot.Attachments = tooMany(b.Snapshot.Attachments[0]) },
	} {
		next := newEnv(t)
		b, _ := OpenBackup(file, testPassword)
		spoil(b)
		if err := Recover(ctx, next.api(), b, next.token, true); !IsCode(err, api.CodeBadRequest) {
			t.Errorf("%s: %v", name, err)
		}
		// Nothing of it has stayed, so the next attempt can succeed.
		if err := Recover(ctx, next.api(), good, next.token, true); err != nil {
			t.Errorf("%s: a proper backup afterwards: %v", name, err)
		}
	}
}

func tooMany(a api.SnapshotAttachment) (out []api.SnapshotAttachment) {
	for range 6 {
		a.ID, a.Size = vaultcrypto.NewID(), 10_000_000
		out = append(out, a)
	}
	return out
}

func TestExportsCarryAttachments(t *testing.T) {
	e, v := signedIn(t)
	ktp, _ := v.Add(ctx, ItemData{Name: "KTP", Tags: []string{"penting"}})
	attach(t, v, ktp.ID, "depan.jpg", bytes.Repeat([]byte{1}, 1_000_000))
	attach(t, v, ktp.ID, "belakang.jpg", []byte("belakang"))
	v.Add(ctx, ItemData{Name: "Tanpa berkas"})
	const password = "sepeda ungu melompati awan"
	fetch := func(id string) ([]byte, error) { return v.API.Attachment(ctx, id) }
	out, err := v.Export(password, fetch)
	if err != nil || out.Items != 2 || out.Files != 2 || out.FilesMissing != 0 {
		t.Fatalf("export: %d items, %d files, %d missing, %v", out.Items, out.Files, out.FilesMissing, err)
	}
	if again := readImport(t, v, string(out.Data), password); len(again.Items) != 0 || again.Duplicates != 2 {
		t.Errorf("the vault does not recognise its own export: %+v", again)
	}

	_, other := signedIn(t)
	im := readImport(t, other, string(out.Data), password)
	if im.Files != 2 || im.FilesBroken != 0 || len(im.Items) != 2 {
		t.Fatalf("read back: %+v", im)
	}
	if n, err := other.Import(ctx, im, sender(other)); err != nil || n != 2 {
		t.Fatalf("import: %d, %v", n, err)
	}
	got, _ := other.Find("KTP", false)
	if have := read(t, other, got); len(have) != 2 || have["belakang.jpg"] != "belakang" || len(have["depan.jpg"]) != 1_000_000 {
		t.Errorf("after the import: %+v", got.Attachments)
	}
	original, _ := v.Find("KTP", false)
	for i, a := range got.Attachments {
		if was := original.Attachments[i]; a.ID == was.ID || a.AddedAt != was.AddedAt || a.Name != was.Name {
			t.Errorf("attachment %+v became %+v", was, a)
		}
	}
	if again := readImport(t, other, string(out.Data), password); len(again.Items) != 0 {
		t.Errorf("the second time there is something new: %+v", again.Items)
	}

	// One that the server has lost is left out, and the others stay what they are.
	partly, err := v.Export(password, func(id string) ([]byte, error) {
		if id == original.Attachments[0].ID {
			return fetch(vaultcrypto.NewID())
		}
		return fetch(id)
	})
	if err != nil || partly.Files != 1 || partly.FilesMissing != 1 {
		t.Fatalf("export with one file missing: %d files, %d missing, %v", partly.Files, partly.FilesMissing, err)
	}
	_, another := signedIn(t)
	rest := readImport(t, another, string(partly.Data), password)
	if rest.Files != 1 || rest.FilesBroken != 0 {
		t.Fatalf("an export with one file missing: %+v", rest)
	}
	if _, err := another.Import(ctx, rest, sender(another)); err != nil {
		t.Fatal(err)
	}
	if have := read(t, another, mustFind(t, another, "KTP")); !reflect.DeepEqual(have, map[string]string{"belakang.jpg": "belakang"}) {
		t.Errorf("after importing it there are %d files", len(have))
	}

	// Without the server the items can be saved nevertheless, and are recognised as well.
	e.ts.Close()
	asked := 0
	bare, err := v.Export(password, func(id string) ([]byte, error) { asked++; return fetch(id) })
	if err != nil || bare.Items != 2 || bare.Files != 0 || bare.FilesMissing != 2 || asked != 1 {
		t.Fatalf("export without the server: %+v, %v, asked %d times", bare, err, asked)
	}
	if again := readImport(t, other, string(bare.Data), password); len(again.Items) != 0 || again.Files != 0 {
		t.Errorf("an export without the files is taken for something new: %+v", again.Items)
	}
	plain, err := v.ExportPlain()
	if err != nil || plain.FilesMissing != 2 || bytes.Contains(plain.Data, []byte("depan.jpg")) {
		t.Errorf("readable export: %+v, %v", plain, err)
	}

	// A damaged file gives what is left of it.
	lines := bytes.SplitAfter(out.Data, []byte("\n"))
	_, third := signedIn(t)
	broken := readImport(t, third, string(bytes.Join(lines[:3], nil)), password)
	if broken.Files != 1 || broken.FilesBroken != 1 || len(broken.Items) != 2 {
		t.Fatalf("an export without its end: %+v", broken)
	}
	if _, err := third.Import(ctx, broken, sender(third)); err != nil {
		t.Fatal(err)
	}
	if got, _ := third.Find("KTP", false); len(got.Attachments) != 1 || len(read(t, third, got)["depan.jpg"]) != 1_000_000 {
		t.Errorf("after importing it: %+v", got.Attachments)
	}
}

func TestExportRefusesWhatTheServerRefuses(t *testing.T) {
	_, v := signedIn(t)
	item, _ := v.Add(ctx, ItemData{Name: "KTP"})
	attach(t, v, item.ID, "a.txt", []byte("a"))
	if err := v.API.RevokeAllSessions(ctx); err != nil {
		t.Fatal(err)
	}
	_, err := v.Export("sepeda ungu melompati awan", func(id string) ([]byte, error) { return v.API.Attachment(ctx, id) })
	if !IsCode(err, api.CodeUnauthorized) {
		t.Errorf("export with a session that was revoked: %v", err)
	}
}

func TestImportsKnowHowMuchFits(t *testing.T) {
	_, v := signedIn(t)
	item, _ := v.Add(ctx, ItemData{Name: "Berkas"})
	for i := range 3 {
		attach(t, v, item.ID, fmt.Sprint(i), make([]byte, MaxFileSize))
	}
	const password = "sepeda ungu melompati awan"
	out, err := v.Export(password, func(id string) ([]byte, error) { return v.API.Attachment(ctx, id) })
	if err != nil {
		t.Fatal(err)
	}
	_, other := signedIn(t)
	mine, _ := other.Add(ctx, ItemData{Name: "Punyaku"})
	for i := range 3 {
		attach(t, other, mine.ID, fmt.Sprint(i), make([]byte, MaxFileSize))
	}
	_, err = other.ReadImport(out.Data, password)
	wantFileError(t, err, api.CodeAttachmentsFull)
	// What a failed attempt has left on the server does not stand in the way of the next.
	if _, err := other.Detach(ctx, mine.ID, mustFind(t, other, mine.ID).Attachments[0].ID); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		up, _ := other.NewUpload("tertinggal", make([]byte, MaxFileSize))
		if err := up.Send(ctx, other.API); err != nil {
			t.Fatal(err)
		}
	}
	im := readImport(t, other, string(out.Data), password)
	if n, err := other.Import(ctx, im, sender(other)); err != nil || n != 1 {
		t.Fatalf("import: %d, %v", n, err)
	}
	if got := mustFind(t, other, "Berkas"); len(read(t, other, got)) != 3 {
		t.Errorf("after the import: %+v", got.Attachments)
	}
}

func mustFind(t *testing.T, v *Vault, ref string) *Entry {
	t.Helper()
	e, err := v.Find(ref, true)
	if err != nil {
		t.Fatal(err)
	}
	return e
}
