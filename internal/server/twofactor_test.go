package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Efrizal-m/bitwizard/internal/api"
	"github.com/Efrizal-m/bitwizard/internal/store"
	"github.com/Efrizal-m/bitwizard/internal/totp"
)

// device is a signed-in client that speaks plain API messages.
type device struct {
	t    *testing.T
	h    http.Handler
	key  []byte
	auth map[string]string
}

func (d *device) send(method, path string, in, out any) *httptest.ResponseRecorder {
	d.t.Helper()
	raw, err := json.Marshal(in)
	if err != nil {
		d.t.Fatal(err)
	}
	rec := call(d.h, method, api.Prefix+path, string(raw), d.auth)
	if out != nil && rec.Code/100 == 2 {
		if err := json.Unmarshal(rec.Body.Bytes(), out); err != nil {
			d.t.Fatal(err)
		}
	}
	return rec
}

func (d *device) expect(status int, wantCode string, rec *httptest.ResponseRecorder) {
	d.t.Helper()
	got := ""
	if rec.Code >= 400 {
		got = code(d.t, rec)
	}
	if rec.Code != status || got != wantCode {
		d.t.Fatalf("status %d %s, want %d %s", rec.Code, rec.Body, status, wantCode)
	}
}

func (d *device) login(code string) *httptest.ResponseRecorder {
	d.t.Helper()
	return d.send(http.MethodPost, "/auth/login", api.LoginRequest{Email: "budi@example.com", AuthKey: d.key, DeviceName: "test", SecondFactor: api.SecondFactor{Code: code}}, nil)
}

func signIn(t *testing.T, s *Server, st *store.Store) *device {
	t.Helper()
	_, key := account(t, st)
	d := &device{t: t, h: s.Handler(), key: key}
	rec := d.login("")
	d.expect(http.StatusOK, "", rec)
	var res api.LoginResponse
	json.Unmarshal(rec.Body.Bytes(), &res)
	d.auth = map[string]string{"Authorization": "Bearer " + res.SessionToken}
	return d
}

func TestTwoFactorSignIn(t *testing.T) {
	s, st, now := newServer(t, false)
	d := signIn(t, s, st)
	secret := totp.NewSecret()
	current := func() string { return totp.Code(secret, totp.Step(*now)) }
	wrong := func() string { // never one of the three codes that are valid now
		for i := 0; ; i++ {
			c := strings.Repeat(string(rune('0'+i)), 6)
			if _, ok := totp.Check(secret, c, *now); !ok {
				return c
			}
		}
	}

	// Switching it on takes the master password and a code that proves the app works.
	d.expect(401, api.CodeTOTPInvalid, d.send("POST", "/two-factor", api.EnableTwoFactorRequest{AuthKey: d.key, Secret: secret, Code: wrong()}, nil))
	d.expect(400, api.CodeBadRequest, d.send("POST", "/two-factor", api.EnableTwoFactorRequest{AuthKey: d.key, Secret: secret[:8], Code: current()}, nil))
	d.expect(200, "", d.login("")) // still off
	var set api.RecoveryCodes
	d.expect(200, "", d.send("POST", "/two-factor", api.EnableTwoFactorRequest{AuthKey: d.key, Secret: secret, Code: current()}, &set))
	if len(set.Codes) != recoveryCodes || !regexp.MustCompile(`^([0-9a-hj-km-np-tv-z]{4}-){3}[0-9a-hj-km-np-tv-z]{4}$`).MatchString(set.Codes[0]) || set.Codes[0] == set.Codes[1] {
		t.Fatalf("recovery codes: %v", set.Codes)
	}
	d.expect(409, api.CodeTOTPState, d.send("POST", "/two-factor", api.EnableTwoFactorRequest{AuthKey: d.key, Secret: secret, Code: current()}, nil))

	// The secret is not readable in the database.
	u, _ := st.FirstUser(context.Background())
	if strings.Contains(string(u.TOTPSecret), string(secret)) {
		t.Error("the secret is stored in the clear")
	}

	d.expect(401, api.CodeTOTPRequired, d.login(""))
	d.expect(401, api.CodeTOTPInvalid, d.login(current())) // the code from switching it on is spent
	*now = now.Add(30 * time.Second)
	code := current()
	d.expect(200, "", d.login(code[:3]+" "+code[3:])) // as authenticator apps show it
	d.expect(401, api.CodeTOTPInvalid, d.login(code))
	// A wrong password says nothing about the second factor.
	real := d.key
	d.key = make([]byte, len(real))
	d.expect(401, api.CodeUnauthorized, d.login(""))
	d.key = real

	// Recovery codes work once, however they are typed.
	typed := strings.ToUpper(strings.ReplaceAll(set.Codes[0], "-", " "))
	d.expect(200, "", d.login(typed))
	d.expect(401, api.CodeTOTPInvalid, d.login(set.Codes[0]))
	var status api.TwoFactorStatus
	d.send("GET", "/two-factor", nil, &status)
	if !status.Enabled || status.RecoveryCodesLeft != recoveryCodes-1 {
		t.Errorf("status = %+v", status)
	}

	// A new set replaces the old one.
	var fresh api.RecoveryCodes
	*now = now.Add(2 * time.Minute)
	d.expect(200, "", d.send("POST", "/two-factor/recovery-codes", api.TwoFactorRequest{AuthKey: d.key, SecondFactor: api.SecondFactor{Code: current()}}, &fresh))
	d.expect(401, api.CodeTOTPInvalid, d.login(set.Codes[1]))
	d.expect(200, "", d.login(fresh.Codes[1]))

	// Switching it off takes both factors; a recovery code counts as the second.
	d.expect(401, api.CodeTOTPInvalid, d.send("POST", "/two-factor/disable", api.TwoFactorRequest{AuthKey: d.key, SecondFactor: api.SecondFactor{Code: wrong()}}, nil))
	d.expect(204, "", d.send("POST", "/two-factor/disable", api.TwoFactorRequest{AuthKey: d.key, SecondFactor: api.SecondFactor{Code: fresh.Codes[2]}}, nil))
	d.expect(200, "", d.login(""))
	d.expect(409, api.CodeTOTPState, d.send("POST", "/two-factor/disable", api.TwoFactorRequest{AuthKey: d.key, SecondFactor: api.SecondFactor{Code: fresh.Codes[3]}}, nil))
}

func TestWrongCodesLockTheAccount(t *testing.T) {
	s, st, now := newServer(t, false)
	d := signIn(t, s, st)
	secret := totp.NewSecret()
	d.expect(200, "", d.send("POST", "/two-factor", api.EnableTwoFactorRequest{AuthKey: d.key, Secret: secret, Code: totp.Code(secret, totp.Step(*now))}, nil))
	for range maxFailures {
		// Showing that the password is right must not clear the count of wrong codes.
		d.expect(401, api.CodeTOTPRequired, d.login(""))
		d.expect(401, api.CodeTOTPInvalid, d.login("not-a-recovery-code"))
	}
	*now = now.Add(30 * time.Second)
	d.expect(429, api.CodeRateLimited, d.login(totp.Code(secret, totp.Step(*now))))
	*now = now.Add(baseLockout)
	d.expect(200, "", d.login(totp.Code(secret, totp.Step(*now))))
}

func TestALostServerKeyLeavesTheRecoveryCodes(t *testing.T) {
	s, st, now := newServer(t, false)
	d := signIn(t, s, st)
	secret := totp.NewSecret()
	var set api.RecoveryCodes
	d.expect(200, "", d.send("POST", "/two-factor", api.EnableTwoFactorRequest{AuthKey: d.key, Secret: secret, Code: totp.Code(secret, totp.Step(*now))}, &set))

	// The same database with another key file.
	cfg := config(t, st)
	cfg.Now = func() time.Time { return *now }
	other, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	d.h = other.Handler()
	*now = now.Add(time.Minute)
	d.expect(401, api.CodeTOTPRequired, d.login("")) // it does not fall back to the password alone
	d.expect(500, api.CodeInternal, d.login(totp.Code(secret, totp.Step(*now))))
	d.expect(200, "", d.login(set.Codes[0]))
	d.expect(204, "", d.send("POST", "/two-factor/disable", api.TwoFactorRequest{AuthKey: d.key, SecondFactor: api.SecondFactor{Code: set.Codes[1]}}, nil))
}

// A session alone is not enough for changes that would outlast it.
func TestSensitiveChangesNeedTheMasterPassword(t *testing.T) {
	wrong := make([]byte, 32)
	for path, req := range map[string]any{
		"POST /two-factor":                 api.EnableTwoFactorRequest{AuthKey: wrong, Secret: totp.NewSecret(), Code: "123456"},
		"POST /two-factor/disable":         api.TwoFactorRequest{AuthKey: wrong, SecondFactor: api.SecondFactor{Code: "123456"}},
		"POST /two-factor/app/remove":      api.TwoFactorRequest{AuthKey: wrong, SecondFactor: api.SecondFactor{Code: "123456"}},
		"POST /two-factor/passkeys/new":    api.TwoFactorRequest{AuthKey: wrong},
		"POST /two-factor/passkeys/remove": api.RemovePasskeyRequest{TwoFactorRequest: api.TwoFactorRequest{AuthKey: wrong}, ID: "x"},
		"POST /two-factor/sign-in-code":    api.TwoFactorRequest{AuthKey: wrong, SecondFactor: api.SecondFactor{Passkey: &api.PasskeyAnswer{}}},
		"POST /two-factor/recovery-codes":  api.TwoFactorRequest{AuthKey: wrong, SecondFactor: api.SecondFactor{Code: "123456"}},
		"PUT /backup/key":                  api.BackupKeyRequest{AuthKey: wrong, BackupKey: make([]byte, 32)},
		"POST /backup/drive":               api.ConnectDriveRequest{AuthKey: wrong, ClientID: "x", ClientSecret: "y"},
		"POST /backup/drive/disconnect":    api.AuthKeyRequest{AuthKey: wrong},
		"POST /account/password":           api.ChangePasswordRequest{CurrentAuthKey: wrong},
	} {
		t.Run(path, func(t *testing.T) {
			s, st, _ := newServer(t, false)
			d := signIn(t, s, st)
			method, target, _ := strings.Cut(path, " ")
			for range maxFailures {
				d.expect(401, api.CodeUnauthorized, d.send(method, target, req, nil))
			}
			d.expect(429, api.CodeRateLimited, d.send(method, target, req, nil))
		})
	}
}
