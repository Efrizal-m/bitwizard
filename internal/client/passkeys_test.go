//go:build !js

package client

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/Efrizal-m/bitwizard/internal/api"
	"github.com/Efrizal-m/bitwizard/internal/webauthn/webauthntest"
)

const page = "https://bitwizard.example.ts.net"

// onPage sends requests the way a page of the web vault does.
type onPage struct{}

func (onPage) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Origin", page)
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	return http.DefaultTransport.RoundTrip(r)
}

func answer(t *testing.T, v *Vault, p *webauthntest.Passkey) api.SecondFactor {
	t.Helper()
	ask, err := v.AskPasskey(ctx, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	client, data, signature := p.Get(ask.Challenge, page)
	return api.SecondFactor{Passkey: &api.PasskeyAnswer{ID: p.ID, ClientData: client, AuthenticatorData: data, Signature: signature}}
}

func TestPasskeysEndToEnd(t *testing.T) {
	e := newEnv(t)
	e.setup()
	v := e.login("laptop")
	v.API.HTTP.Transport = onPage{}
	mustSync(t, v)

	// Nothing leaves the device with a wrong password.
	if _, err := v.NewPasskey(ctx, "salah salah salah", noFactor); !errors.Is(err, ErrWrongPassword) {
		t.Fatalf("a new passkey with a wrong password: %v", err)
	}
	ask, err := v.NewPasskey(ctx, testPassword, noFactor)
	if err != nil {
		t.Fatal(err)
	}
	laptop, client, attestation := webauthntest.New(ask.Challenge, page)
	codes, err := v.API.AddPasskey(ctx, api.AddPasskeyRequest{Name: "Laptop", ClientData: client, Attestation: attestation})
	if err != nil || len(codes) == 0 {
		t.Fatalf("add: %v, %v", codes, err)
	}
	if _, err := v.AskPasskey(ctx, "salah salah salah"); !errors.Is(err, ErrWrongPassword) {
		t.Errorf("asking for a passkey with a wrong password: %v", err)
	}

	// This client has no passkeys, and hears what else there is.
	_, err = Login(ctx, e.api(), testEmail, testPassword, noFactor, "terminal")
	var ae *APIError
	if !errors.As(err, &ae) || ae.Code != api.CodeTOTPRequired || !reflect.DeepEqual(ae.Factors, &api.Factors{Passkeys: true}) {
		t.Fatalf("login without a second factor: %+v", ae)
	}
	code, err := v.SignInCode(ctx, testPassword, answer(t, v, laptop))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Login(ctx, e.api(), testEmail, testPassword, typed(code.Code), "terminal"); err != nil {
		t.Fatalf("login with the code: %v", err)
	}

	// The passkey is in the backup, which says that it takes a program that knows passkeys.
	if s, err := v.API.BackupNow(ctx); err != nil || s.Problem != "" {
		t.Fatalf("backup: %+v, %v", s, err)
	}
	_, file, err := v.API.LatestBackup(ctx)
	if err != nil {
		t.Fatal(err)
	}
	b, err := OpenBackup(file, testPassword)
	if err != nil || b.Snapshot.Version != 2 {
		t.Fatalf("backup: %+v, %v", b, err)
	}
	next := newEnv(t)
	if err := Recover(ctx, next.api(), b, next.token, true); err != nil {
		t.Fatal(err)
	}
	if _, err := Login(ctx, next.api(), testEmail, testPassword, noFactor, "laptop"); !IsCode(err, api.CodeTOTPRequired) {
		t.Fatalf("the second factor did not survive: %v", err)
	}
	w, err := Login(ctx, next.api(), testEmail, testPassword, typed(codes[0]), "laptop")
	if err != nil {
		t.Fatal(err)
	}
	w.API.HTTP.Transport = onPage{}
	status, err := w.API.TwoFactor(ctx)
	if err != nil || status.App || len(status.Passkeys) != 1 || status.Passkeys[0].Name != "Laptop" || status.RecoveryCodesLeft != len(codes)-1 {
		t.Fatalf("status after the recovery: %+v, %v", status, err)
	}
	if fresh, err := w.NewRecoveryCodes(ctx, testPassword, answer(t, w, laptop)); err != nil || len(fresh) != len(codes) {
		t.Errorf("new recovery codes: %v, %v", fresh, err)
	}
	if err := w.RemovePasskey(ctx, testPassword, status.Passkeys[0].ID, answer(t, w, laptop)); err != nil {
		t.Fatal(err)
	}
	if _, err := Login(ctx, next.api(), testEmail, testPassword, noFactor, "phone"); err != nil {
		t.Errorf("login after the last passkey is gone: %v", err)
	}
	// Without passkeys, older programs can read the backups again.
	mustSync(t, w)
	w.API.BackupNow(ctx)
	if _, file, err = w.API.LatestBackup(ctx); err != nil {
		t.Fatal(err)
	}
	if b, err := OpenBackup(file, testPassword); err != nil || b.Snapshot.Version != 1 {
		t.Errorf("backup without passkeys: %+v, %v", b, err)
	}
}

// Servers from before passkeys only say that two-factor sign-in is on.
func TestStatusFromAnOlderServer(t *testing.T) {
	for body, want := range map[string]bool{
		`{"enabled":true,"recovery_codes_left":3}`:                                     true,
		`{"enabled":false,"recovery_codes_left":0}`:                                    false,
		`{"enabled":true,"recovery_codes_left":3,"app":false,"passkeys":[{"id":"x"}]}`: false,
	} {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, body) }))
		a, err := NewAPI(ts.URL, false)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := a.TwoFactor(ctx); err != nil || got.App != want {
			t.Errorf("%s: %+v, %v", body, got, err)
		}
		ts.Close()
	}
}
