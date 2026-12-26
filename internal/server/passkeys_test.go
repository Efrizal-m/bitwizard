package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Efrizal-m/bitwizard/internal/api"
	"github.com/Efrizal-m/bitwizard/internal/store"
	"github.com/Efrizal-m/bitwizard/internal/totp"
	"github.com/Efrizal-m/bitwizard/internal/webauthn/webauthntest"
)

const home = "https://bitwizard.example.ts.net"

// browser is a signed-in web vault on a page of origin, with the passkeys of its owner.
type browser struct {
	*device
	origin   string
	passkeys map[string]*webauthntest.Passkey // by ID
}

func newBrowser(d *device, origin string) *browser {
	d.auth["Origin"], d.auth["Sec-Fetch-Site"] = origin, "same-origin"
	return &browser{device: d, origin: origin, passkeys: map[string]*webauthntest.Passkey{}}
}

// answer has one of the browser's passkeys answer a request.
func (b *browser) answer(ask *api.PasskeyRequest) *api.PasskeyAnswer {
	b.t.Helper()
	for _, ref := range ask.Passkeys {
		if p := b.passkeys[string(ref.ID)]; p != nil {
			return b.sign(p, ask.Challenge)
		}
	}
	b.t.Fatal("the browser has none of these passkeys")
	return nil
}

func (b *browser) sign(p *webauthntest.Passkey, challenge []byte) *api.PasskeyAnswer {
	client, data, signature := p.Get(challenge, b.origin)
	return &api.PasskeyAnswer{ID: p.ID, ClientData: client, AuthenticatorData: data, Signature: signature}
}

// touch gets the second factor for a change from one of the passkeys.
func (b *browser) touch() api.SecondFactor {
	b.t.Helper()
	var ask api.PasskeyRequest
	b.expect(200, "", b.send("POST", "/two-factor/passkeys/ask", nil, &ask))
	return api.SecondFactor{Passkey: b.answer(&ask)}
}

func (b *browser) change(second api.SecondFactor) api.TwoFactorRequest {
	return api.TwoFactorRequest{AuthKey: b.key, SecondFactor: second}
}

// add registers a new passkey, and returns it with the recovery codes.
func (b *browser) add(name string, second api.SecondFactor) (*webauthntest.Passkey, []string) {
	b.t.Helper()
	var ask api.NewPasskeyRequest
	b.expect(200, "", b.send("POST", "/two-factor/passkeys/new", b.change(second), &ask))
	p, req := b.made(ask.Challenge, name)
	var codes api.RecoveryCodes
	b.expect(200, "", b.send("POST", "/two-factor/passkeys", req, &codes))
	b.passkeys[string(p.ID)] = p
	return p, codes.Codes
}

func (b *browser) made(challenge []byte, name string) (*webauthntest.Passkey, api.AddPasskeyRequest) {
	p, client, attestation := webauthntest.New(challenge, b.origin)
	return p, api.AddPasskeyRequest{Name: name, ClientData: client, Attestation: attestation, Transports: []string{"internal", "hybrid"}}
}

func (b *browser) status() api.TwoFactorStatus {
	b.t.Helper()
	var out api.TwoFactorStatus
	b.expect(200, "", b.send("GET", "/two-factor", nil, &out))
	return out
}

// signIn tries to sign in from the web vault with this second factor.
func (b *browser) signIn(second api.SecondFactor) *httptest.ResponseRecorder {
	b.t.Helper()
	return b.send("POST", "/auth/login", api.LoginRequest{Email: "budi@example.com", AuthKey: b.key, DeviceName: "browser", Web: true, SecondFactor: second}, nil)
}

// asked signs in without a second factor, and returns what the server wants.
func (b *browser) asked() *api.Factors {
	b.t.Helper()
	rec := b.signIn(api.SecondFactor{})
	b.expect(401, api.CodeTOTPRequired, rec)
	var e api.Error
	if err := json.Unmarshal(rec.Body.Bytes(), &e); err != nil || e.Factors == nil {
		b.t.Fatalf("%v: %s", err, rec.Body)
	}
	return e.Factors
}

func events(t *testing.T, st *store.Store) (out []string) {
	t.Helper()
	u, err := st.FirstUser(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	list, err := st.ListAudit(context.Background(), u.ID, 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range slices.Backward(list) {
		out = append(out, strings.TrimSuffix(e.Type+" "+e.Detail, " "))
	}
	return out
}

func TestSigningInWithAPasskey(t *testing.T) {
	s, st, now := newServer(t, false)
	b := newBrowser(signIn(t, s, st), home)

	// The first passkey turns two-factor sign-in on, and brings the recovery codes.
	laptop, codes := b.add("Laptop", api.SecondFactor{})
	if len(codes) != recoveryCodes {
		t.Fatalf("recovery codes: %v", codes)
	}
	got := b.status()
	if !got.Enabled || got.App || got.RecoveryCodesLeft != recoveryCodes || len(got.Passkeys) != 1 {
		t.Fatalf("status = %+v", got)
	}
	if p := got.Passkeys[0]; p.Name != "Laptop" || p.Origin != home || p.CreatedAt != now.UnixMilli() || p.UsedAt != 0 {
		t.Errorf("passkey = %+v", p)
	}

	// The master password alone gets as far as the request for the passkey.
	f := b.asked()
	if f.App || !f.Passkeys || f.Request == nil || len(f.Request.Challenge) != 32 || len(f.Request.Passkeys) != 1 ||
		string(f.Request.Passkeys[0].ID) != string(laptop.ID) || !slices.Equal(f.Request.Passkeys[0].Transports, []string{"internal", "hybrid"}) {
		t.Fatalf("factors = %+v", f)
	}
	*now = now.Add(time.Minute)
	b.expect(200, "", b.signIn(api.SecondFactor{Passkey: b.answer(f.Request)}))
	if p := b.status().Passkeys[0]; p.UsedAt != now.UnixMilli() {
		t.Errorf("used at %d", p.UsedAt)
	}

	// A wrong password says nothing about passkeys.
	real := b.key
	b.key = make([]byte, len(real))
	rec := b.signIn(api.SecondFactor{})
	if b.expect(401, api.CodeUnauthorized, rec); strings.Contains(rec.Body.String(), "factors") {
		t.Errorf("answer to a wrong password: %s", rec.Body)
	}
	b.key = real

	// Clients that are no web vault hear that there are passkeys, and that is all.
	for name, change := range map[string]func(*api.LoginRequest){
		"command line": func(r *api.LoginRequest) { r.Web = false }, "another address": func(*api.LoginRequest) { b.auth["Origin"] = "https://other.example" },
	} {
		req := api.LoginRequest{Email: "budi@example.com", AuthKey: b.key, DeviceName: "x", Web: true}
		change(&req)
		rec := b.send("POST", "/auth/login", req, nil)
		b.expect(401, api.CodeTOTPRequired, rec)
		if body := rec.Body.String(); !strings.Contains(body, `"factors":{"app":false,"passkeys":true}`) {
			t.Errorf("%s: %s", name, body)
		}
		b.auth["Origin"] = home
	}
	// A recovery code gets everybody in. Six digits do not, as there is no app.
	b.expect(401, api.CodeTOTPInvalid, b.login("123456"))
	b.expect(200, "", b.login(codes[0]))

	want := []string{"login_success test", "two_factor_enabled Laptop", "login_success browser", "login_failed", "two_factor_failed", "recovery_code_used", "login_success test"}
	if got := events(t, st); !slices.Equal(got, want) {
		t.Errorf("audit log:\n%q\nwant\n%q", got, want)
	}
}

func TestAnAnswerCountsOnceAndForOneThing(t *testing.T) {
	s, st, now := newServer(t, false)
	b := newBrowser(signIn(t, s, st), home)
	laptop, _ := b.add("Laptop", api.SecondFactor{})
	passkey := func(a *api.PasskeyAnswer) api.SecondFactor { return api.SecondFactor{Passkey: a} }

	// Not twice, and not much later.
	answer := passkey(b.answer(b.asked().Request))
	b.expect(200, "", b.signIn(answer))
	b.expect(401, api.CodePasskeyExpired, b.signIn(answer))
	late := passkey(b.answer(b.asked().Request))
	*now = now.Add(passkeyPatience)
	b.expect(401, api.CodePasskeyExpired, b.signIn(late))
	just := passkey(b.answer(b.asked().Request))
	*now = now.Add(passkeyPatience - time.Second)
	b.expect(200, "", b.signIn(just))
	b.expect(401, api.CodePasskeyExpired, b.signIn(passkey(b.sign(laptop, make([]byte, 32))))) // nobody has asked for this

	// An answer for signing in is no good for a change, and the other way round.
	b.expect(401, api.CodePasskeyExpired, b.send("POST", "/two-factor/disable", b.change(passkey(b.answer(b.asked().Request))), nil))
	b.expect(401, api.CodePasskeyExpired, b.signIn(b.touch()))
	// Nor is one that another device was asked for.
	other := newBrowser(&device{t: t, h: b.h, key: b.key, auth: map[string]string{}}, home)
	var res api.LoginResponse
	json.Unmarshal(b.send("POST", "/auth/login", api.LoginRequest{Email: "budi@example.com", AuthKey: b.key, DeviceName: "other",
		SecondFactor: passkey(b.answer(b.asked().Request))}, nil).Body.Bytes(), &res)
	other.auth["Authorization"], other.passkeys = "Bearer "+res.SessionToken, b.passkeys
	b.expect(401, api.CodePasskeyExpired, b.send("POST", "/two-factor/disable", b.change(other.touch()), nil))
	var ask api.NewPasskeyRequest
	other.expect(200, "", other.send("POST", "/two-factor/passkeys/new", other.change(other.touch()), &ask))
	_, req := other.made(ask.Challenge, "stolen")
	b.expect(409, api.CodePasskeyExpired, b.send("POST", "/two-factor/passkeys", req, nil))

	// None of that counts as an attempt to break in.
	if got := events(t, st); slices.Contains(got, "two_factor_failed") {
		t.Errorf("audit log: %q", got)
	}
	// It would have worked.
	b.expect(204, "", b.send("POST", "/two-factor/disable", b.change(b.touch()), nil))
	b.expect(200, "", b.signIn(api.SecondFactor{}))
}

func TestWrongAnswersAreRefusedAndCounted(t *testing.T) {
	s, st, now := newServer(t, false)
	b := newBrowser(signIn(t, s, st), home)
	laptop, _ := b.add("Laptop", api.SecondFactor{})
	*now = now.Add(time.Minute) // the laptop comes first on the list
	key, _ := b.add("Security key", b.touch())
	key.Counts = true
	stranger, _, _ := webauthntest.New([]byte("x"), home)
	attempt := func(p *webauthntest.Passkey, origin string, spoil func(*api.PasskeyAnswer)) *httptest.ResponseRecorder {
		t.Helper()
		client, data, signature := p.Get(b.asked().Request.Challenge, origin)
		a := &api.PasskeyAnswer{ID: p.ID, ClientData: client, AuthenticatorData: data, Signature: signature}
		spoil(a)
		return b.signIn(api.SecondFactor{Passkey: a})
	}
	plain := func(*api.PasskeyAnswer) {}
	b.expect(200, "", attempt(laptop, home, plain))
	b.expect(200, "", attempt(key, home, plain))

	for name, try := range map[string]func() *httptest.ResponseRecorder{
		"a passkey that is not registered": func() *httptest.ResponseRecorder { return attempt(stranger, home, plain) },
		"another passkey under this name": func() *httptest.ResponseRecorder {
			return attempt(stranger, home, func(a *api.PasskeyAnswer) { a.ID = laptop.ID })
		},
		"a passkey under another name": func() *httptest.ResponseRecorder {
			return attempt(laptop, home, func(a *api.PasskeyAnswer) { a.ID = stranger.ID })
		},
		"a passkey under the name of the other": func() *httptest.ResponseRecorder {
			return attempt(laptop, home, func(a *api.PasskeyAnswer) { a.ID = key.ID })
		},
		"a page at another address":        func() *httptest.ResponseRecorder { return attempt(laptop, "https://bitwizard.example.com", plain) },
		"another service on the same host": func() *httptest.ResponseRecorder { return attempt(laptop, home+":8443", plain) },
		"a changed answer": func() *httptest.ResponseRecorder {
			return attempt(laptop, home, func(a *api.PasskeyAnswer) { a.AuthenticatorData[36]++ })
		},
		"a copy that is behind": func() *httptest.ResponseRecorder {
			count := key.Count
			key.Count = 0
			defer func() { key.Count = count }()
			return attempt(key, home, plain)
		},
	} {
		t.Run(name, func(t *testing.T) {
			b.t = t
			before := len(events(t, st))
			b.expect(401, api.CodePasskeyInvalid, try())
			if got := events(t, st)[before:]; !slices.Equal(got, []string{"two_factor_failed"}) {
				t.Errorf("audit log: %q", got)
			}
			b.expect(200, "", attempt(laptop, home, plain)) // which also clears the count of failures
		})
	}

	b.t = t
	for range maxFailures {
		b.expect(401, api.CodePasskeyInvalid, attempt(stranger, home, plain))
	}
	b.expect(429, api.CodeRateLimited, b.signIn(api.SecondFactor{}))
	*now = now.Add(baseLockout)
	b.expect(200, "", attempt(laptop, home, plain))

	// It is the same with changes.
	for range maxFailures {
		var ask api.PasskeyRequest
		b.expect(200, "", b.send("POST", "/two-factor/passkeys/ask", nil, &ask))
		b.expect(401, api.CodePasskeyInvalid, b.send("POST", "/two-factor/disable", b.change(api.SecondFactor{Passkey: b.sign(stranger, ask.Challenge)}), nil))
	}
	b.expect(429, api.CodeRateLimited, b.send("POST", "/two-factor/disable", b.change(b.touch()), nil))
}

func TestChangingTheFactorsTakesOneOfThem(t *testing.T) {
	s, st, now := newServer(t, false)
	b := newBrowser(signIn(t, s, st), home)
	_, codes := b.add("Laptop", api.SecondFactor{})
	none := api.SecondFactor{}
	typed := func(code string) api.SecondFactor { return api.SecondFactor{Code: code} }
	left := func(want int) {
		t.Helper()
		if n := b.status().RecoveryCodesLeft; n != want {
			t.Errorf("%d recovery codes left, want %d", n, want)
		}
	}
	id := func(name string) string {
		t.Helper()
		for _, p := range b.status().Passkeys {
			if p.Name == name {
				return p.ID
			}
		}
		t.Fatalf("no passkey %q", name)
		return ""
	}
	remove := func(name string, second api.SecondFactor) *httptest.ResponseRecorder {
		t.Helper()
		return b.send("POST", "/two-factor/passkeys/remove", api.RemovePasskeyRequest{TwoFactorRequest: b.change(second), ID: id(name)}, nil)
	}

	// Another passkey. The browser is told not to make a second one on the same device.
	b.expect(409, api.CodeTOTPState, b.send("POST", "/two-factor/passkeys/new", b.change(none), nil))
	b.expect(401, api.CodeTOTPInvalid, b.send("POST", "/two-factor/passkeys/new", b.change(typed("not-a-code")), nil))
	var ask api.NewPasskeyRequest
	b.expect(200, "", b.send("POST", "/two-factor/passkeys/new", b.change(b.touch()), &ask))
	u, _ := st.FirstUser(context.Background())
	if len(ask.Exclude) != 1 || b.passkeys[string(ask.Exclude[0].ID)] == nil || string(ask.UserID) != u.ID || ask.UserName != u.Email || !slices.Equal(ask.Algorithms, []int{-7, -257}) {
		t.Errorf("request for a new passkey: %+v", ask)
	}
	phone, more := b.add("Phone", b.touch())
	if len(more) != 0 || len(b.status().Passkeys) != 2 {
		t.Fatalf("after another passkey: codes %v, %+v", more, b.status())
	}
	left(recoveryCodes)
	again := b.asked().Request
	if len(again.Passkeys) != 2 {
		t.Errorf("request with two passkeys: %+v", again)
	}
	b.expect(200, "", b.signIn(api.SecondFactor{Passkey: b.sign(phone, again.Challenge)}))

	// An app next to them. A wrong code from it must not cost a recovery code.
	secret := totp.NewSecret()
	app := func(code string, second api.SecondFactor) api.EnableTwoFactorRequest {
		return api.EnableTwoFactorRequest{AuthKey: b.key, Secret: secret, Code: code, Proof: second}
	}
	current := func() string { return totp.Code(secret, totp.Step(*now)) }
	b.expect(401, api.CodeTOTPInvalid, b.send("POST", "/two-factor", app("wrong", typed(codes[0])), nil))
	left(recoveryCodes)
	b.expect(409, api.CodeTOTPState, b.send("POST", "/two-factor", app(current(), none), nil))
	var set api.RecoveryCodes
	b.expect(200, "", b.send("POST", "/two-factor", app(current(), typed(codes[0])), &set))
	if len(set.Codes) != 0 || !b.status().App {
		t.Errorf("after adding an app: codes %v, %+v", set.Codes, b.status())
	}
	left(recoveryCodes - 1)
	b.expect(409, api.CodeTOTPState, b.send("POST", "/two-factor", app(current(), typed(codes[1])), nil))
	if f := b.asked(); !f.App || !f.Passkeys || f.Request == nil {
		t.Errorf("factors = %+v", f)
	}

	// One goes after the other. The recovery codes go with the last one.
	b.expect(409, api.CodeTOTPState, remove("Phone", none))
	b.expect(401, api.CodeTOTPInvalid, remove("Phone", typed("not-a-code")))
	b.expect(409, api.CodeTOTPState, b.send("POST", "/two-factor/passkeys/remove", api.RemovePasskeyRequest{TwoFactorRequest: b.change(typed(codes[1])), ID: "x"}, nil))
	left(recoveryCodes - 1)
	b.expect(204, "", remove("Phone", b.touch()))
	challenge := b.asked().Request.Challenge
	b.expect(401, api.CodePasskeyInvalid, b.signIn(api.SecondFactor{Passkey: b.sign(phone, challenge)}))
	*now = now.Add(time.Minute)
	b.expect(204, "", b.send("POST", "/two-factor/app/remove", b.change(typed(current())), nil))
	b.expect(409, api.CodeTOTPState, b.send("POST", "/two-factor/app/remove", b.change(typed(codes[1])), nil))
	left(recoveryCodes - 1)
	b.expect(204, "", remove("Laptop", typed(codes[1])))
	if got := b.status(); got.Enabled || len(got.Passkeys) != 0 || got.RecoveryCodesLeft != 0 {
		t.Errorf("after removing the last factor: %+v", got)
	}
	b.expect(200, "", b.signIn(none))
	b.expect(409, api.CodeTOTPState, b.send("POST", "/two-factor/disable", b.change(none), nil))
	b.expect(409, api.CodeTOTPState, b.send("POST", "/two-factor/passkeys/ask", nil, nil))

	var changes []string
	for _, e := range events(t, st) {
		if !strings.HasPrefix(e, "login") && e != "two_factor_failed" {
			changes = append(changes, e)
		}
	}
	want := []string{"two_factor_enabled Laptop", "passkey_added Phone", "recovery_code_used", "authenticator_added", "passkey_removed Phone",
		"authenticator_removed", "recovery_code_used", "two_factor_disabled Laptop"}
	if !slices.Equal(changes, want) {
		t.Errorf("audit log:\n%q\nwant\n%q", changes, want)
	}
}

func TestSignInCodes(t *testing.T) {
	s, st, now := newServer(t, false)
	b := newBrowser(signIn(t, s, st), home)
	_, codes := b.add("Laptop", api.SecondFactor{})
	made := func() string {
		t.Helper()
		var out api.SignInCode
		b.expect(200, "", b.send("POST", "/two-factor/sign-in-code", b.change(b.touch()), &out))
		if !regexp.MustCompile(`^\d{4} \d{4}$`).MatchString(out.Code) || out.ExpiresAt != now.Add(signInCodeFor).UnixMilli() {
			t.Fatalf("code = %+v", out)
		}
		return out.Code
	}

	// It works once, from anywhere, and with the master password only.
	code := made()
	real := b.key
	b.key = make([]byte, len(real))
	b.expect(401, api.CodeUnauthorized, b.login(code))
	b.key = real
	b.expect(200, "", b.login(code))
	b.expect(401, api.CodeTOTPInvalid, b.login(code))
	b.expect(200, "", b.login(strings.ReplaceAll(made(), " ", "")))

	// It ends with the next one, and by itself.
	first, second := made(), made()
	if first == second {
		second = made()
	}
	b.expect(401, api.CodeTOTPInvalid, b.login(first))
	b.expect(200, "", b.login(second))
	code = made()
	*now = now.Add(signInCodeFor)
	b.expect(401, api.CodeTOTPInvalid, b.login(code))

	// It takes a passkey to make one, and the right answer. A code will not do.
	b.expect(401, api.CodePasskeyExpired, b.send("POST", "/two-factor/sign-in-code", b.change(api.SecondFactor{Passkey: &api.PasskeyAnswer{}}), nil))
	var ask api.PasskeyRequest
	b.expect(200, "", b.send("POST", "/two-factor/passkeys/ask", nil, &ask))
	stranger, _, _ := webauthntest.New([]byte("x"), home)
	b.expect(401, api.CodePasskeyInvalid, b.send("POST", "/two-factor/sign-in-code", b.change(api.SecondFactor{Passkey: b.sign(stranger, ask.Challenge)}), nil))
	for _, other := range []api.SecondFactor{{}, {Code: codes[0]}, {Code: made()}} {
		b.expect(409, api.CodeTOTPState, b.send("POST", "/two-factor/sign-in-code", b.change(other), nil))
	}
	if n := b.status().RecoveryCodesLeft; n != recoveryCodes {
		t.Errorf("%d recovery codes left", n)
	}
	// It is a second factor for everything else.
	b.expect(204, "", b.send("POST", "/two-factor/disable", b.change(api.SecondFactor{Code: made()}), nil))
	b.expect(409, api.CodeTOTPState, b.send("POST", "/two-factor/sign-in-code", b.change(api.SecondFactor{Passkey: &api.PasskeyAnswer{}}), nil))

	if got := events(t, st); !slices.Contains(got, "sign_in_code_created") || !slices.Contains(got, "sign_in_code_used") {
		t.Errorf("audit log: %q", got)
	}
}

func TestAChangePutsAnEndToWhatWasBegun(t *testing.T) {
	s, st, _ := newServer(t, false)
	b := newBrowser(signIn(t, s, st), home)
	begin := func(second api.SecondFactor) api.AddPasskeyRequest {
		t.Helper()
		var ask api.NewPasskeyRequest
		b.expect(200, "", b.send("POST", "/two-factor/passkeys/new", b.change(second), &ask))
		_, req := b.made(ask.Challenge, "late")
		return req
	}

	// Asked for while there was no second factor, and answered once there is one.
	late := begin(api.SecondFactor{})
	b.add("Laptop", api.SecondFactor{})
	b.expect(409, api.CodePasskeyExpired, b.send("POST", "/two-factor/passkeys", late, nil))

	// What a passkey has led to does not outlive it.
	thief, _ := b.add("Stolen", b.touch())
	request := b.asked().Request
	var made api.SignInCode
	b.expect(200, "", b.send("POST", "/two-factor/sign-in-code", b.change(b.touch()), &made))
	late = begin(b.touch())
	id := b.status().Passkeys[1].ID
	b.expect(204, "", b.send("POST", "/two-factor/passkeys/remove", api.RemovePasskeyRequest{TwoFactorRequest: b.change(b.touch()), ID: id}, nil))
	b.expect(401, api.CodeTOTPInvalid, b.login(made.Code))
	b.expect(401, api.CodePasskeyExpired, b.signIn(api.SecondFactor{Passkey: b.sign(thief, request.Challenge)}))
	b.expect(409, api.CodePasskeyExpired, b.send("POST", "/two-factor/passkeys", late, nil))
	b.expect(200, "", b.signIn(api.SecondFactor{Passkey: b.answer(b.asked().Request)}))
}

func TestWhereAndHowManyPasskeysCanBeAdded(t *testing.T) {
	s, st, _ := newServer(t, false)
	b := newBrowser(signIn(t, s, st), home)
	for _, origin := range []string{"", "http://127.0.0.1:8222", "http://bitwizard.example.ts.net", "https://100.64.1.2"} {
		b.auth["Origin"] = origin
		b.expect(400, api.CodePasskeyAddress, b.send("POST", "/two-factor/passkeys/new", b.change(api.SecondFactor{}), nil))
	}
	b.auth["Origin"] = home

	// What the browser returns has to be a passkey for this page.
	begin := func() []byte {
		t.Helper()
		var ask api.NewPasskeyRequest
		b.expect(200, "", b.send("POST", "/two-factor/passkeys/new", b.change(api.SecondFactor{}), &ask))
		return ask.Challenge
	}
	elsewhere := *b
	elsewhere.origin = "https://other.example"
	_, req := elsewhere.made(begin(), "x")
	b.expect(400, api.CodePasskeyInvalid, b.send("POST", "/two-factor/passkeys", req, nil))
	b.expect(409, api.CodePasskeyExpired, b.send("POST", "/two-factor/passkeys", req, nil))
	b.expect(409, api.CodePasskeyExpired, b.send("POST", "/two-factor/passkeys", api.AddPasskeyRequest{}, nil))

	// A name is only for looking at, and what browsers say about the way to a passkey is not trusted either.
	_, req = b.made(begin(), "  \x00 ")
	req.Transports = []string{"usb", "", "Not One", strings.Repeat("x", 21), "nfc", "a", "b", "c", "d", "e", "f", "g", "h"}
	b.expect(200, "", b.send("POST", "/two-factor/passkeys", req, nil))
	list, _ := st.Passkeys(context.Background(), mustUser(t, st).ID)
	if list[0].Name != "Passkey" || strings.Join(list[0].Transports, " ") != "usb nfc a b c d e f" {
		t.Errorf("stored as %+v", list[0])
	}
	b.expect(409, api.CodeTOTPState, b.send("POST", "/two-factor/passkeys/new", b.change(api.SecondFactor{}), nil))
	b.expect(204, "", b.send("POST", "/two-factor/disable", b.change(b.codeFor(t, s)), nil))

	second := api.SecondFactor{}
	for i := range api.MaxPasskeys {
		if i > 0 {
			second = b.touch()
		}
		b.add(fmt.Sprint(i), second)
	}
	b.expect(409, api.CodePasskeyLimit, b.send("POST", "/two-factor/passkeys/new", b.change(b.touch()), nil))
}

// codeFor makes a sign-in code without a passkey, which only a test can do.
func (b *browser) codeFor(t *testing.T, s *Server) api.SecondFactor {
	t.Helper()
	digits, _ := s.code.renew(mustUser(t, s.st).ID)
	return api.SecondFactor{Code: digits}
}

func TestOpenRequestsAreLimited(t *testing.T) {
	now := time.Unix(0, 0)
	q := &requests{now: func() time.Time { return now }, open: map[string]request{}}
	for range 3 * maxOpenRequests {
		q.add("x")
	}
	if n := len(q.open); n > maxOpenRequests {
		t.Errorf("%d open requests", n)
	}
	clear(q.open)
	for range 10 {
		q.add("x")
	}
	now = now.Add(passkeyPatience)
	q.add("x")
	if n := len(q.open); n != 1 {
		t.Errorf("%d open requests after the others have expired", n)
	}
}

func TestASignInCodeIsForOneAccount(t *testing.T) {
	c := &signInCode{now: time.Now}
	if c.take("budi", "") {
		t.Error("no code was made, and none was accepted")
	}
	digits, _ := c.renew("budi")
	if c.take("siti", digits) {
		t.Error("the code works for another account")
	}
	if !c.take("budi", digits) {
		t.Error("the code does not work")
	}
}

func TestPasskeysOfABackup(t *testing.T) {
	s, _, _ := newServer(t, false)
	d := &device{t: t, h: s.Handler(), auth: map[string]string{}}
	token, err := s.NewSetupToken(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	laptop, _, _ := webauthntest.New([]byte("x"), home)
	key := func() api.SnapshotPasskey {
		return api.SnapshotPasskey{ID: strings.Repeat("1", 32), CredentialID: laptop.ID, PublicKey: laptop.PublicKey(), Origin: home, Name: "Laptop", Transports: []string{"usb"}}
	}
	try := func(change func(*api.SnapshotTwoFactor)) *httptest.ResponseRecorder {
		snap := snapshot()
		tf := snap.Account.TwoFactor
		tf.Secret, tf.Passkeys = nil, []api.SnapshotPasskey{key()}
		change(tf)
		snap.Finish()
		return d.send("POST", "/recover", api.RecoverRequest{SetupToken: token, Snapshot: snap}, nil)
	}
	for name, change := range map[string]func(*api.SnapshotTwoFactor){
		"no factor at all": func(tf *api.SnapshotTwoFactor) { tf.Passkeys = nil },
		"a short secret":   func(tf *api.SnapshotTwoFactor) { tf.Secret = []byte("x") },
		"ID":               func(tf *api.SnapshotTwoFactor) { tf.Passkeys[0].ID = "x" },
		"credential ID":    func(tf *api.SnapshotTwoFactor) { tf.Passkeys[0].CredentialID = nil },
		"public key":       func(tf *api.SnapshotTwoFactor) { tf.Passkeys[0].PublicKey = []byte("x") },
		"origin":           func(tf *api.SnapshotTwoFactor) { tf.Passkeys[0].Origin = "http://127.0.0.1" },
		"name":             func(tf *api.SnapshotTwoFactor) { tf.Passkeys[0].Name = "a\nb" },
		"transport":        func(tf *api.SnapshotTwoFactor) { tf.Passkeys[0].Transports = []string{"a b"} },
		"count":            func(tf *api.SnapshotTwoFactor) { tf.Passkeys[0].SignCount = -1 },
		"the same ID twice": func(tf *api.SnapshotTwoFactor) {
			tf.Passkeys = append(tf.Passkeys, key())
			tf.Passkeys[1].CredentialID = []byte{2}
		},
		"one passkey twice": func(tf *api.SnapshotTwoFactor) {
			tf.Passkeys = append(tf.Passkeys, key())
			tf.Passkeys[1].ID = strings.Repeat("a", 32)
		},
	} {
		if rec := try(change); rec.Code != http.StatusBadRequest {
			t.Errorf("bad %s: status %d %s", name, rec.Code, rec.Body)
		}
	}
	d.expect(201, "", try(func(*api.SnapshotTwoFactor) {}))
	d.key = []byte("key")
	if u := mustUser(t, s.st); u.TOTPSecret != nil {
		t.Error("there is an authenticator app now")
	}
	if list, _ := s.st.Passkeys(context.Background(), mustUser(t, s.st).ID); len(list) != 1 || list[0].Name != "Laptop" {
		t.Errorf("passkeys = %+v", list)
	}
}
