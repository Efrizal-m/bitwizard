package webauthn

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
)

type hexBytes []byte

func (h *hexBytes) UnmarshalText(text []byte) (err error) {
	*h, err = hex.DecodeString(string(text))
	return err
}

// vectors are those of the specification; see testdata/gen_vectors.py.
type vector struct {
	Name         string
	Refused      string
	ID           hexBytes
	PublicKey    hexBytes `json:"public_key"`
	Registration struct {
		Challenge   hexBytes
		ClientData  hexBytes `json:"client_data"`
		Attestation hexBytes
	}
	Assertion struct {
		Challenge         hexBytes
		ClientData        hexBytes `json:"client_data"`
		AuthenticatorData hexBytes `json:"authenticator_data"`
		Signature         hexBytes
	}
}

func (v vector) registration() (Registration, string) {
	r := v.Registration
	return Registration{ClientData: r.ClientData, Attestation: r.Attestation}, base64.RawURLEncoding.EncodeToString(r.Challenge)
}

func (v vector) assertion() (Assertion, string) {
	a := v.Assertion
	return Assertion{ClientData: a.ClientData, AuthenticatorData: a.AuthenticatorData, Signature: a.Signature}, base64.RawURLEncoding.EncodeToString(a.Challenge)
}

func load(t testing.TB) (origin string, vectors []vector) {
	t.Helper()
	raw, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Origin  string
		Vectors []vector
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	return file.Origin, file.Vectors
}

// named returns the vector whose name starts like this.
func named(t testing.TB, start string) (origin string, v vector) {
	t.Helper()
	origin, vectors := load(t)
	for _, v := range vectors {
		if strings.HasPrefix(v.Name, start) {
			return origin, v
		}
	}
	t.Fatalf("no vector %q", start)
	return "", v
}

func TestVectorsOfTheSpecification(t *testing.T) {
	origin, vectors := load(t)
	accepted := 0
	for _, v := range vectors {
		t.Run(v.Name, func(t *testing.T) {
			r, challenge := v.registration()
			if got := Challenge(r.ClientData); got != challenge {
				t.Errorf("challenge = %q, want %q", got, challenge)
			}
			made, err := r.Verify(challenge, origin)
			if (err != nil) != (v.Refused != "") {
				t.Fatalf("registration: %v", err)
			}
			if err == nil {
				accepted++
				if !bytes.Equal(made.ID, v.ID) || !bytes.Equal(made.PublicKey, v.PublicKey) || made.SignCount != 0 {
					t.Errorf("credential = %x\nwant %x", *made, v)
				}
			}
			if v.PublicKey == nil {
				return
			}
			a, challenge := v.assertion()
			if n, err := a.Verify(challenge, origin, v.PublicKey); (err != nil) != (v.Refused != "") || n != 0 {
				t.Errorf("assertion: %d, %v", n, err)
			}
		})
	}
	if accepted != 9 {
		t.Errorf("%d vectors were accepted", accepted)
	}
}

func TestAnswersFromElsewhereAreRefused(t *testing.T) {
	origin, v := named(t, "ES256 Credential with No Attestation")
	r, created := v.registration()
	a, asked := v.assertion()
	_, other := named(t, "ES256 Credential with Self Attestation")
	for name, check := range map[string]func() error{
		"registration for another challenge": func() error { _, err := r.Verify(asked, origin); return err },
		"registration without a challenge":   func() error { _, err := r.Verify("", origin); return err },
		"registration at another address":    func() error { _, err := r.Verify(created, "https://example.com"); return err },
		"registration at another port":       func() error { _, err := r.Verify(created, "https://example.org:8443"); return err },
		"registration without HTTPS":         func() error { _, err := r.Verify(created, "http://example.org"); return err },
		"assertion for another challenge":    func() error { _, err := a.Verify(created, origin, v.PublicKey); return err },
		"assertion without a challenge":      func() error { _, err := a.Verify("", origin, v.PublicKey); return err },
		"assertion at another address":       func() error { _, err := a.Verify(asked, "https://example.com", v.PublicKey); return err },
		"assertion of another passkey":       func() error { _, err := a.Verify(asked, origin, other.PublicKey); return err },
		"assertion without a public key":     func() error { _, err := a.Verify(asked, origin, nil); return err },
		"registration taken for an assertion": func() error {
			_, err := Assertion{ClientData: r.ClientData, AuthenticatorData: a.AuthenticatorData, Signature: a.Signature}.Verify(created, origin, v.PublicKey)
			return err
		},
		"assertion taken for a registration": func() error {
			_, err := Registration{ClientData: a.ClientData, Attestation: r.Attestation}.Verify(asked, origin)
			return err
		},
		"changed client data": func() error {
			c := a
			c.ClientData = append(bytes.Clone(a.ClientData), ' ')
			_, err := c.Verify(asked, origin, v.PublicKey)
			return err
		},
		"changed count": func() error {
			c := a
			c.AuthenticatorData = bytes.Clone(a.AuthenticatorData)
			c.AuthenticatorData[36]++
			_, err := c.Verify(asked, origin, v.PublicKey)
			return err
		},
		"client data that is no JSON": func() error {
			c := a
			c.ClientData = []byte("{")
			_, err := c.Verify(asked, origin, v.PublicKey)
			return err
		},
	} {
		if check() == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if got := Challenge([]byte("no JSON")); got != "" {
		t.Errorf("challenge = %q", got)
	}
}

// What a browser says about a new passkey is not signed, so a test can say anything.
func TestWhatTheBrowserSays(t *testing.T) {
	_, v := named(t, "ES256 Credential with No Attestation")
	r, _ := v.registration()
	for clientData, ok := range map[string]bool{
		`{"type":"webauthn.create","challenge":"abc","origin":"https://example.org"}`:                                                       true,
		`{"type":"webauthn.create","challenge":"abc","origin":"https://example.org","crossOrigin":false,"other":[1]}`:                       true,
		`{"type":"webauthn.create","challenge":"abc","origin":"https://example.org","crossOrigin":true}`:                                    false,
		`{"type":"webauthn.create","challenge":"abc","origin":"https://example.org","crossOrigin":false,"topOrigin":"https://example.org"}`: false,
		`{"type":"webauthn.create","challenge":"abd","origin":"https://example.org"}`:                                                       false,
		`{"type":"webauthn.create","challenge":"abc","origin":"https://example.org."}`:                                                      false,
		`{"type":"webauthn.create","challenge":"abc"}`:                                                                                      false,
		`{"type":"webauthn.create","origin":"https://example.org"}`:                                                                         false,
		`{"type":"payment.get","challenge":"abc","origin":"https://example.org"}`:                                                           false,
		`{"challenge":"abc","origin":"https://example.org"}`:                                                                                false,
		`["webauthn.create","abc","https://example.org"]`:                                                                                   false,
	} {
		r.ClientData = []byte(clientData)
		if _, err := r.Verify("abc", at); (err == nil) != ok {
			t.Errorf("%s: %v", clientData, err)
		}
	}
	// The caller knows of no challenge, and neither does the browser. That is no match.
	r.ClientData = []byte(`{"type":"webauthn.create","origin":"https://example.org"}`)
	if _, err := r.Verify(Challenge(r.ClientData), at); err == nil {
		t.Error("a passkey without a challenge was accepted")
	}
}

// answer puts an answer together from parts, the way a browser does.
type answer struct {
	flags byte
	host  string // the one that the passkey says it belongs to, if not the right one
	// credential is what comes after the fixed part: the make, the ID and the public key.
	credential []byte
	after      []byte
	short      int // how much is left of all that, if not everything
}

const at = "https://example.org"

func (x answer) registration(t testing.TB) Registration {
	t.Helper()
	_, v := named(t, "ES256 Credential with No Attestation")
	r, _ := v.registration()
	object, _, err := decode(r.Attestation, 0)
	if err != nil {
		t.Fatal(err)
	}
	data := bytes.Clone(object.(map[any]any)["authData"].([]byte))
	head, credential := data[:37], data[37:]
	if x.flags != 0 {
		head[32] = x.flags
	}
	if x.host != "" {
		host := sha256.Sum256([]byte(x.host))
		copy(head, host[:])
	}
	if x.credential != nil {
		credential = x.credential
	}
	data = append(append(bytes.Clone(head), credential...), x.after...)
	if x.short > 0 {
		data = data[:x.short]
	}
	// a map with only what matters: {"authData": data}
	attestation := append([]byte("\xa1\x68authData\x59"), byte(len(data)>>8), byte(len(data)))
	return Registration{ClientData: r.ClientData, Attestation: append(attestation, data...)}
}

func TestOnlyWellFormedPasskeysAreRegistered(t *testing.T) {
	_, v := named(t, "ES256 Credential with No Attestation")
	_, challenge := v.registration()
	plain := answer{}.registration(t)
	if _, err := plain.Verify(challenge, at); err != nil {
		t.Fatalf("the parts do not add up: %v", err)
	}
	const good = userPresent | hasCredential
	make16 := make([]byte, 16)
	object, _, _ := decode(plain.Attestation, 0)
	key := object.(map[any]any)["authData"].([]byte)[37+16+2+32:]
	with := func(idSize int, id, key []byte) []byte {
		return append(append(append(bytes.Clone(make16), byte(idSize>>8), byte(idSize)), id...), key...)
	}
	changed := func(old, new string) []byte {
		if !bytes.Contains(key, []byte(old)) {
			t.Fatalf("the key has no %q", old)
		}
		return bytes.Replace(key, []byte(old), []byte(new), 1)
	}
	for name, x := range map[string]struct {
		answer
		ok bool
	}{
		"nothing unusual":                     {answer{flags: good}, true},
		"on several devices":                  {answer{flags: good | backupEligible | backedUp}, true},
		"with an extension":                   {answer{flags: good | hasExtensions, after: []byte("\xa1\x6bcredProtect\x02")}, true},
		"made for this host":                  {answer{flags: good, host: "example.org"}, true},
		"made for the domain above":           {answer{flags: good, host: "org"}, false},
		"made for another host":               {answer{flags: good, host: "example.com"}, false},
		"cut off after the flags":             {answer{flags: good, short: 33}, false},
		"cut off before the end of the count": {answer{flags: good, short: 36}, false},
		"nobody there":                        {answer{flags: hasCredential}, false},
		"no passkey in it":                    {answer{flags: userPresent}, false},
		"backed up but not made for it":       {answer{flags: good | backedUp}, false},
		"an extension that is not there":      {answer{flags: good | hasExtensions}, false},
		"an extension that is not declared":   {answer{flags: good, after: []byte("\xa0")}, false},
		"something after the extension":       {answer{flags: good | hasExtensions, after: []byte("\xa0\xa0")}, false},
		"cut off before the ID":               {answer{flags: good, credential: make16}, false},
		"cut off in the ID":                   {answer{flags: good, credential: with(32, make([]byte, 31), nil)}, false},
		"cut off in the key":                  {answer{flags: good, credential: with(32, make([]byte, 32), key[:len(key)-1])}, false},
		"no ID":                               {answer{flags: good, credential: with(0, nil, key)}, false},
		"a short ID":                          {answer{flags: good, credential: with(1, []byte{1}, key)}, true},
		"the longest ID":                      {answer{flags: good, credential: with(1023, make([]byte, 1023), key)}, true},
		"an ID that is too long":              {answer{flags: good, credential: with(1024, make([]byte, 1024), key)}, false},
		"another algorithm":                   {answer{flags: good, credential: with(1, []byte{1}, changed("\x03\x26", "\x03\x27"))}, false},
		"another curve":                       {answer{flags: good, credential: with(1, []byte{1}, changed("\x20\x01", "\x20\x02"))}, false},
		"a key off the curve":                 {answer{flags: good, credential: with(1, []byte{1}, changed("\xaf\xef", "\xaf\xee"))}, false},
		"a number in place of the key":        {answer{flags: good, credential: with(1, []byte{1}, []byte{1})}, false},
	} {
		if _, err := x.registration(t).Verify(challenge, at); (err == nil) != x.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, attestation := range map[string][]byte{
		"empty": nil, "not CBOR": []byte("\xff"), "a list": []byte("\x80"), "without data": []byte("\xa0"),
		"data of another kind": []byte("\xa1\x68authData\x61x"), "something after it": append(bytes.Clone(plain.Attestation), 0),
	} {
		if _, err := (Registration{ClientData: plain.ClientData, Attestation: attestation}).Verify(challenge, at); err == nil {
			t.Errorf("an attestation that is %s was accepted", name)
		}
	}
}

func TestOnlySomeKindsOfKeysAreUsed(t *testing.T) {
	_, v := named(t, "Packed Attestation with RS256 Credential")
	if _, err := ParseKey(v.PublicKey); err != nil {
		t.Fatal(err)
	}
	other, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edwards, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []any{&other.PublicKey, edwards} {
		der, err := x509.MarshalPKIXPublicKey(key)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseKey(der); err == nil {
			t.Errorf("a key of type %T was accepted", key)
		}
	}
	good := []byte{1, 0, 1}
	if _, err := encodeKey(map[any]any{int64(1): int64(3), int64(3): int64(-37), int64(-1): bytes.Repeat([]byte{0xff}, 256), int64(-2): good}); err == nil {
		t.Error("RSA with another algorithm was accepted")
	}
	rsaKey := func(bits int, exponent []byte) any {
		n := bytes.Repeat([]byte{0xff}, bits/8)
		return map[any]any{int64(1): int64(3), int64(3): int64(rs256), int64(-1): n, int64(-2): exponent}
	}
	for _, x := range []struct {
		bits     int
		exponent []byte
		ok       bool
	}{
		{2048, good, true}, {4096, good, true}, {1024, good, false}, {8192, good, false}, {0, good, false},
		{2048, nil, false}, {2048, []byte{1, 0, 0, 0, 1}, false},
	} {
		if der, err := encodeKey(rsaKey(x.bits, x.exponent)); (err == nil) != x.ok {
			t.Errorf("%d bits, exponent %x: %x, %v", x.bits, x.exponent, der, err)
		}
	}
}

func TestWherePasskeysWork(t *testing.T) {
	for origin, want := range map[string]string{
		"https://bitwizard.tail1234.ts.net":      "bitwizard.tail1234.ts.net",
		"https://bitwizard.tail1234.ts.net:8443": "bitwizard.tail1234.ts.net",
		"http://localhost:8222":                  "localhost",
		"https://localhost":                      "localhost",
		"http://127.0.0.1:8222":                  "",
		"https://100.64.1.2":                     "",
		"https://[::1]:8222":                     "",
		"http://vault.example.com":               "",
		"http://localhost.example.com":           "",
		"https://":                               "",
		"https://a/b":                            "",
		"https://user@example.com":               "",
		"ftp://example.com":                      "",
		"example.com":                            "",
		"":                                       "",
	} {
		if got, ok := RPID(origin); ok != (want != "") || (ok && got != want) {
			t.Errorf("RPID(%q) = %q, %t", origin, got, ok)
		}
	}
}

func TestDecode(t *testing.T) {
	// From appendix A of RFC 8949, as far as it matters here.
	for in, want := range map[string]any{
		"00": int64(0), "17": int64(23), "1818": int64(24), "1903e8": int64(1000), "1a000f4240": int64(1000000), "1b000000e8d4a51000": int64(1000000000000),
		"20": int64(-1), "3863": int64(-100), "3903e7": int64(-1000),
		"40": []byte{}, "4401020304": []byte{1, 2, 3, 4}, "60": "", "6449455446": "IETF", "62c3bc": "ü",
		"f4": false, "f5": true, "f6": nil,
		"8301820203820405": []any{int64(1), []any{int64(2), int64(3)}, []any{int64(4), int64(5)}},
		"a201020304":       map[any]any{int64(1): int64(2), int64(3): int64(4)},
		"a26161016162820203": map[any]any{
			"a": int64(1), "b": []any{int64(2), int64(3)},
		},
	} {
		raw, _ := hex.DecodeString(in + "ff")
		got, rest, err := decode(raw, 0)
		if err != nil || !reflect.DeepEqual(got, want) || len(rest) != 1 {
			t.Errorf("decode(%s) = %#v, %x, %v", in, got, rest, err)
		}
	}
	for name, in := range map[string]string{
		"nothing": "", "a number cut off": "19", "a large number": "1bffffffffffffffff", "a text cut off": "6449", "a string without end": "5f41ff", "a tag": "c100",
		"a fraction": "f93c00", "a list cut off": "8201", "a map cut off": "a101", "a map without a value": "a1", "a list as a key": "a18000", "a key twice": "a201010102",
		"a length that is not one": "1c" + strings.Repeat("00", 16), "an unknown simple value": "f7", "more than there is": "9bffffffffffffffff00", "deeper than anything real": strings.Repeat("81", 20) + "00",
	} {
		raw, _ := hex.DecodeString(in)
		if got, _, err := decode(raw, 0); err == nil {
			t.Errorf("%s: decode = %#v", name, got)
		}
	}
}

func FuzzRegistration(f *testing.F) {
	origin, vectors := load(f)
	for _, v := range vectors {
		f.Add([]byte(v.Registration.Attestation))
	}
	_, v := named(f, "ES256 Credential with No Attestation")
	r, challenge := v.registration()
	f.Fuzz(func(t *testing.T, attestation []byte) {
		made, err := Registration{ClientData: r.ClientData, Attestation: attestation}.Verify(challenge, origin)
		if err != nil {
			return
		}
		if _, err := ParseKey(made.PublicKey); err != nil || len(made.ID) == 0 {
			t.Errorf("accepted %+v, which is of no use: %v", made, err)
		}
	})
}
