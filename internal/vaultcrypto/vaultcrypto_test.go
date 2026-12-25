package vaultcrypto

import (
	"bytes"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// vectors.json is produced by testdata/gen_vectors.py, an independent reference
// implementation in Python. The tests below check the Go code against it.
//
//go:embed testdata/vectors.json
var vectorsJSON []byte

type hexBytes []byte

func (h *hexBytes) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	v, err := hex.DecodeString(s)
	*h = v
	return err
}

type vectors struct {
	KDF []struct {
		Name     string   `json:"name"`
		Password string   `json:"password"`
		Salt     hexBytes `json:"salt"`
		MemKiB   uint32   `json:"mem_kib"`
		Time     uint32   `json:"time"`
		Threads  uint8    `json:"threads"`
		Auth     hexBytes `json:"auth"`
		KEK      hexBytes `json:"kek"`
		Backup   hexBytes `json:"backup"`
		AuthHash hexBytes `json:"auth_hash"`
	} `json:"kdf"`
	AEAD []struct {
		Name      string   `json:"name"`
		Key       hexBytes `json:"key"`
		Nonce     hexBytes `json:"nonce"`
		AAD       hexBytes `json:"aad"`
		Plaintext hexBytes `json:"plaintext"`
		Envelope  hexBytes `json:"envelope"`
	} `json:"aead"`
	Wrap struct {
		UserID   string   `json:"user_id"`
		KEK      hexBytes `json:"kek"`
		VaultKey hexBytes `json:"vault_key"`
		Nonce    hexBytes `json:"nonce"`
		Wrapped  hexBytes `json:"wrapped"`
	} `json:"wrap"`
	Item struct {
		UserID    string   `json:"user_id"`
		ItemID    string   `json:"item_id"`
		VaultKey  hexBytes `json:"vault_key"`
		Nonce     hexBytes `json:"nonce"`
		Document  string   `json:"document"`
		PaddedLen int      `json:"padded_len"`
		Envelope  hexBytes `json:"envelope"`
	} `json:"item"`
	Files []struct {
		Password string   `json:"password"`
		Nonce    hexBytes `json:"nonce"`
		Content  string   `json:"content"`
		File     string   `json:"file"`
	} `json:"files"`
}

func loadVectors(t *testing.T) vectors {
	t.Helper()
	var v vectors
	if err := json.Unmarshal(vectorsJSON, &v); err != nil {
		t.Fatalf("vectors.json: %v", err)
	}
	if len(v.KDF) == 0 || len(v.AEAD) == 0 || len(v.Files) != len(fileLabels) {
		t.Fatal("vectors.json is empty")
	}
	return v
}

func TestDeriveMasterKeysMatchesReference(t *testing.T) {
	for _, tc := range loadVectors(t).KDF {
		t.Run(tc.Name, func(t *testing.T) {
			p := KDFParams{Alg: AlgArgon2id, MemKiB: tc.MemKiB, Time: tc.Time, Threads: tc.Threads, Salt: tc.Salt}
			keys, err := DeriveMasterKeys([]byte(tc.Password), p)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(keys.Auth, tc.Auth) {
				t.Errorf("auth key = %x, reference %x", keys.Auth, tc.Auth)
			}
			if !bytes.Equal(keys.KEK, tc.KEK) {
				t.Errorf("kek = %x, reference %x", keys.KEK, tc.KEK)
			}
			if got := AuthHash(keys.Auth); !bytes.Equal(got, tc.AuthHash) {
				t.Errorf("auth hash = %x, reference %x", got, tc.AuthHash)
			}
			if !bytes.Equal(keys.Backup, tc.Backup) {
				t.Errorf("backup key = %x, reference %x", keys.Backup, tc.Backup)
			}
			if bytes.Equal(keys.Auth, keys.KEK) || bytes.Equal(keys.Backup, keys.KEK) || bytes.Equal(keys.Auth, keys.Backup) {
				t.Error("the derived keys must differ")
			}
		})
	}
}

func TestSealMatchesReference(t *testing.T) {
	for _, tc := range loadVectors(t).AEAD {
		t.Run(tc.Name, func(t *testing.T) {
			env, err := sealWithNonce(tc.Key, tc.Nonce, tc.Plaintext, tc.AAD)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(env, tc.Envelope) {
				t.Errorf("envelope = %x, reference %x", env, tc.Envelope)
			}
			pt, err := Open(tc.Key, tc.Envelope, tc.AAD)
			if err != nil {
				t.Fatalf("open reference envelope: %v", err)
			}
			if !bytes.Equal(pt, tc.Plaintext) {
				t.Errorf("plaintext = %x, want %x", pt, tc.Plaintext)
			}
		})
	}
}

func TestWrapAndItemMatchReference(t *testing.T) {
	v := loadVectors(t)

	wrapped, err := sealWithNonce(v.Wrap.KEK, v.Wrap.Nonce, v.Wrap.VaultKey, VaultKeyAAD(v.Wrap.UserID))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(wrapped, v.Wrap.Wrapped) {
		t.Errorf("wrapped key = %x, reference %x", wrapped, v.Wrap.Wrapped)
	}
	if len(wrapped) != WrappedKeySize {
		t.Errorf("wrapped key length = %d, want %d", len(wrapped), WrappedKeySize)
	}
	vk, err := UnwrapVaultKey(v.Wrap.KEK, v.Wrap.Wrapped, v.Wrap.UserID)
	if err != nil || !bytes.Equal(vk, v.Wrap.VaultKey) {
		t.Fatalf("unwrap reference key: %x, %v", vk, err)
	}
	if _, err := UnwrapVaultKey(v.Wrap.KEK, v.Wrap.Wrapped, NewID()); !errors.Is(err, ErrDecrypt) {
		t.Errorf("unwrap for another account: err = %v, want ErrDecrypt", err)
	}

	padded := PadJSON([]byte(v.Item.Document))
	if len(padded) != v.Item.PaddedLen {
		t.Fatalf("padded length = %d, reference %d", len(padded), v.Item.PaddedLen)
	}
	env, err := sealWithNonce(v.Item.VaultKey, v.Item.Nonce, padded, ItemAAD(v.Item.UserID, v.Item.ItemID))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(env, v.Item.Envelope) {
		t.Errorf("item envelope = %x, reference %x", env, v.Item.Envelope)
	}
	// The same ciphertext must not open under another item's ID.
	if _, err := Open(v.Item.VaultKey, v.Item.Envelope, ItemAAD(v.Item.UserID, NewID())); !errors.Is(err, ErrDecrypt) {
		t.Errorf("open under another item ID: err = %v, want ErrDecrypt", err)
	}
}

func TestSealedFilesMatchReference(t *testing.T) {
	for _, tc := range loadVectors(t).Files {
		f, err := ParseFile([]byte(tc.File))
		if err != nil {
			t.Fatal(err)
		}
		t.Run(f.Format, func(t *testing.T) {
			got, err := f.Open([]byte(tc.Password))
			if err != nil || string(got) != tc.Content {
				t.Fatalf("open the reference file: %q, %v", got, err)
			}
			key, err := f.DeriveKey([]byte(tc.Password))
			if err != nil {
				t.Fatal(err)
			}
			made, err := sealFileWithNonce(key, tc.Nonce, f.FileHeader, []byte(strings.TrimRight(tc.Content, " ")))
			if err != nil || string(made) != tc.File {
				t.Errorf("sealed file differs from the reference: %v\n got %s\nwant %s", err, made, tc.File)
			}
		})
	}
}

func TestSealedFileIsBoundToItsHeaderAndPassword(t *testing.T) {
	const password = "sepeda ungu melompati awan"
	kdf := NewKDFParams()
	kdf.MemKiB, kdf.Time, kdf.Threads = MinMemKiB, MinTime, 1
	keys, err := DeriveMasterKeys([]byte(password), kdf)
	if err != nil {
		t.Fatal(err)
	}
	// A backup sealed with the key given to the server opens with the master password.
	file, err := SealFile(keys.Backup, FileHeader{Format: FileBackup, CreatedAt: 1766631600000, KDF: kdf}, []byte(`{"a":1}`))
	if err != nil {
		t.Fatal(err)
	}
	open := func(data []byte, password string) error {
		f, err := ParseFile(data)
		if err != nil {
			return err
		}
		doc, err := f.Open([]byte(password))
		if err == nil && strings.TrimSpace(string(doc)) != `{"a":1}` {
			t.Errorf("content = %q", doc)
		}
		return err
	}
	// Mail programs and editors may change line endings or add a byte order mark.
	crlf := bytes.ReplaceAll(file, []byte("\n"), []byte("\r\n"))
	for name, data := range map[string][]byte{"as written": file, "CRLF": crlf, "BOM": append([]byte("\xef\xbb\xbf"), file...)} {
		if err := open(data, password); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}

	if err := open(file, password+"!"); !errors.Is(err, ErrDecrypt) {
		t.Errorf("wrong password: %v", err)
	}
	if err := open(bytes.Replace(file, []byte("1766631600000"), []byte("1766631600001"), 1), password); !errors.Is(err, ErrDecrypt) {
		t.Errorf("changed date: %v", err)
	}
	if err := open(bytes.Replace(file, []byte(FileBackup), []byte(FileExport), 1), password); !errors.Is(err, ErrDecrypt) {
		t.Errorf("changed format: %v", err)
	}
	if err := open(bytes.Replace(file, []byte(`"version":1`), []byte(`"version":2`), 1), password); err == nil || errors.Is(err, ErrDecrypt) {
		t.Errorf("newer version: %v, want an explanation", err)
	}
	weak := bytes.Replace(file, []byte(`"time":2`), []byte(`"time":1`), 1)
	if err := open(weak, password); err == nil || errors.Is(err, ErrDecrypt) {
		t.Errorf("weak KDF parameters were accepted: %v", err)
	}
	for _, junk := range []string{"", "\n", "{}\n", `{"format":"lain","version":1}` + "\nAAAA", strings.Repeat("x", 5000), string(file[:40])} {
		if _, err := ParseFile([]byte(junk)); !errors.Is(err, ErrNotSealedFile) {
			t.Errorf("ParseFile(%.30q) = %v, want ErrNotSealedFile", junk, err)
		}
	}
	if err := open(file[:len(file)-9], password); err == nil {
		t.Error("a truncated file was accepted")
	}
}

func TestOpenRejectsTampering(t *testing.T) {
	key, aad, msg := NewVaultKey(), []byte("aad"), []byte("the quick brown fox")
	env, err := Seal(key, msg, aad)
	if err != nil {
		t.Fatal(err)
	}
	if pt, err := Open(key, env, aad); err != nil || !bytes.Equal(pt, msg) {
		t.Fatalf("round trip: %q, %v", pt, err)
	}
	if len(env) != len(msg)+Overhead {
		t.Errorf("envelope length = %d, want %d", len(env), len(msg)+Overhead)
	}

	for i := 1; i < len(env); i++ { // every byte after the version is authenticated
		bad := bytes.Clone(env)
		bad[i] ^= 0x01
		if _, err := Open(key, bad, aad); !errors.Is(err, ErrDecrypt) {
			t.Fatalf("flipped byte %d: err = %v, want ErrDecrypt", i, err)
		}
	}
	cases := map[string]struct {
		key, env, aad []byte
		want          error
	}{
		"wrong key":       {NewVaultKey(), env, aad, ErrDecrypt},
		"wrong aad":       {key, env, []byte("other"), ErrDecrypt},
		"missing aad":     {key, env, nil, ErrDecrypt},
		"unknown version": {key, append([]byte{0x02}, env[1:]...), aad, ErrFormat},
		"truncated":       {key, env[:Overhead-1], aad, ErrFormat},
		"empty":           {key, nil, aad, ErrFormat},
	}
	for name, tc := range cases {
		if _, err := Open(tc.key, tc.env, tc.aad); !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v, want %v", name, err, tc.want)
		}
	}
}

func TestSealUsesFreshNonces(t *testing.T) {
	key := NewVaultKey()
	a, _ := Seal(key, []byte("same"), nil)
	b, _ := Seal(key, []byte("same"), nil)
	if bytes.Equal(a, b) {
		t.Fatal("two seals of the same plaintext produced identical envelopes")
	}
}

func TestKDFParamsValidate(t *testing.T) {
	ok := NewKDFParams()
	if err := ok.Validate(); err != nil {
		t.Fatalf("default params rejected: %v", err)
	}
	if len(ok.Salt) != SaltSize || bytes.Equal(ok.Salt, NewKDFParams().Salt) {
		t.Error("salt must be random and SaltSize long")
	}
	mutate := map[string]func(*KDFParams){
		"algorithm":        func(p *KDFParams) { p.Alg = "pbkdf2" },
		"memory too low":   func(p *KDFParams) { p.MemKiB = MinMemKiB - 1 },
		"memory too high":  func(p *KDFParams) { p.MemKiB = MaxMemKiB + 1 },
		"time too low":     func(p *KDFParams) { p.Time = MinTime - 1 },
		"time too high":    func(p *KDFParams) { p.Time = MaxTime + 1 },
		"no threads":       func(p *KDFParams) { p.Threads = 0 },
		"too many threads": func(p *KDFParams) { p.Threads = MaxThreads + 1 },
		"short salt":       func(p *KDFParams) { p.Salt = p.Salt[:SaltSize-1] },
	}
	for name, fn := range mutate {
		p := NewKDFParams()
		fn(&p)
		if err := p.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if _, err := DeriveMasterKeys([]byte("password"), p); err == nil {
			t.Errorf("%s: DeriveMasterKeys accepted weak or invalid parameters", name)
		}
	}
	if _, err := DeriveMasterKeys(nil, ok); err == nil {
		t.Error("empty password accepted")
	}
}

func TestPadJSON(t *testing.T) {
	for _, n := range []int{0, 1, 255, 256, 257, 1000} {
		doc := bytes.Repeat([]byte("x"), n)
		p := PadJSON(doc)
		if len(p)%256 != 0 || len(p) < n || len(p) == 0 || len(p)-n >= 256+255 {
			t.Errorf("PadJSON(%d bytes) has length %d", n, len(p))
		}
		if !bytes.HasPrefix(p, doc) || len(bytes.TrimRight(p[n:], " ")) != 0 {
			t.Errorf("PadJSON(%d bytes) altered the document or padded with something other than spaces", n)
		}
	}
	var out struct{ A int }
	if err := json.Unmarshal(PadJSON([]byte(`{"A":7}`)), &out); err != nil || out.A != 7 {
		t.Errorf("padded JSON does not parse: %v", err)
	}
}

func TestIDs(t *testing.T) {
	id := NewID()
	if !ValidID(id) || id == NewID() {
		t.Fatalf("NewID() = %q", id)
	}
	for _, bad := range []string{"", "abc", id[:31], id + "0", "G" + id[1:], "A" + id[1:], id[:31] + "/"} {
		if ValidID(bad) {
			t.Errorf("ValidID(%q) = true", bad)
		}
	}
}

func TestZero(t *testing.T) {
	k := &MasterKeys{Auth: []byte{1, 2}, KEK: []byte{3, 4}}
	k.Zero()
	if !bytes.Equal(k.Auth, []byte{0, 0}) || !bytes.Equal(k.KEK, []byte{0, 0}) {
		t.Error("keys not zeroed")
	}
}

// BenchmarkDeriveDefault measures the default Argon2id cost on this machine. Run it on
// the weakest device you intend to use when deciding whether to raise the parameters.
func BenchmarkDeriveDefault(b *testing.B) {
	p := NewKDFParams()
	for b.Loop() {
		if _, err := DeriveMasterKeys([]byte("correct horse battery staple"), p); err != nil {
			b.Fatal(err)
		}
	}
}
