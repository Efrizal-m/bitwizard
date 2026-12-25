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
	"github.com/Efrizal-m/bitwizard/internal/totp"
	"github.com/Efrizal-m/bitwizard/internal/vaultcrypto"
)

// inbox stands in for an ntfy server and keeps what arrives there.
type inbox struct {
	*httptest.Server
	titles, texts []string
}

func newInbox(t *testing.T) *inbox {
	box := &inbox{}
	box.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m struct{ Title, Message string }
		json.NewDecoder(r.Body).Decode(&m)
		box.titles, box.texts = append(box.titles, strings.TrimPrefix(m.Title, "BitWizard: ")), append(box.texts, m.Message)
		w.Write([]byte(`{"id":"x"}`))
	}))
	t.Cleanup(box.Close)
	return box
}

// news sends what is waiting, and returns what has arrived since the last time.
func (box *inbox) news(s *Server) string {
	s.notify.Run(context.Background())
	out := strings.Join(box.titles, "|")
	box.titles = nil
	return out
}

func (box *inbox) connect(d *device) {
	d.t.Helper()
	ch := api.NotifyChannel{Kind: api.NotifyNtfy, Server: box.URL, Topic: "rahasia-sekali"}
	d.expect(200, "", d.send("POST", "/notify", api.ConnectNotifyRequest{AuthKey: d.key, Zone: "Asia/Jakarta", Channel: ch}, nil))
	code := regexp.MustCompile(`\d{6}`).FindString(box.titles[len(box.titles)-1])
	d.expect(200, "", d.send("POST", "/notify/confirm", api.ConfirmNotifyRequest{Code: code}, nil))
	box.titles = nil
}

func TestNotificationsAreSetUpWithTheMasterPassword(t *testing.T) {
	s, st, _ := newServer(t, false)
	d := signIn(t, s, st)
	box := newInbox(t)
	ch := api.NotifyChannel{Kind: api.NotifyNtfy, Server: box.URL, Topic: "rahasia-sekali"}
	wrong := make([]byte, vaultcrypto.KeySize)
	d.expect(401, api.CodeUnauthorized, d.send("POST", "/notify", api.ConnectNotifyRequest{AuthKey: wrong, Channel: ch}, nil))
	d.expect(400, api.CodeNotifySettings, d.send("POST", "/notify", api.ConnectNotifyRequest{AuthKey: d.key}, nil))
	d.expect(400, api.CodeNotifyExpired, d.send("POST", "/notify/confirm", api.ConfirmNotifyRequest{Code: "123456"}, nil))
	if len(box.titles) != 0 {
		t.Fatalf("sent without a reason: %v", box.titles)
	}
	closed := httptest.NewServer(nil)
	closed.Close()
	unreachable := api.NotifyChannel{Kind: api.NotifyNtfy, Server: closed.URL, Topic: "x"}
	d.expect(502, api.CodeNotifyUnreachable, d.send("POST", "/notify", api.ConnectNotifyRequest{AuthKey: d.key, Channel: unreachable}, nil))

	var status api.NotifyStatus
	d.expect(200, "", d.send("POST", "/notify", api.ConnectNotifyRequest{AuthKey: d.key, Channel: ch}, &status))
	if status.Pending == nil || len(status.Channels) != 0 {
		t.Errorf("status = %+v", status)
	}
	d.expect(400, api.CodeNotifyCode, d.send("POST", "/notify/confirm", api.ConfirmNotifyRequest{Code: "x"}, nil))
	status = api.NotifyStatus{}
	d.expect(200, "", d.send("POST", "/notify/cancel", nil, &status))
	if status.Pending != nil {
		t.Errorf("status = %+v", status)
	}
	box.connect(d)
	status = api.NotifyStatus{}
	d.expect(200, "", d.send("GET", "/notify", nil, &status))
	if len(status.Channels) != 1 || status.Pending != nil {
		t.Errorf("status = %+v", status)
	}
	d.expect(200, "", d.send("POST", "/notify/test", api.NotifyKindRequest{Kind: api.NotifyNtfy}, nil))
	d.expect(404, api.CodeNotFound, d.send("POST", "/notify/test", api.NotifyKindRequest{Kind: api.NotifyEmail}, nil))
	d.expect(401, api.CodeUnauthorized, d.send("POST", "/notify/disconnect", api.DisconnectNotifyRequest{AuthKey: wrong, Kind: api.NotifyNtfy}, nil))
	d.expect(404, api.CodeNotFound, d.send("POST", "/notify/disconnect", api.DisconnectNotifyRequest{AuthKey: d.key, Kind: api.NotifyEmail}, nil))
	d.expect(200, "", d.send("POST", "/notify/disconnect", api.DisconnectNotifyRequest{AuthKey: d.key, Kind: api.NotifyNtfy}, nil))
	if got := box.news(s); got != "Pesan percobaan|Notifikasi ke sini dimatikan" {
		t.Errorf("messages = %s", got)
	}
	for _, path := range []string{"GET /notify", "POST /notify", "POST /notify/confirm", "POST /notify/cancel", "POST /notify/test", "POST /notify/disconnect"} {
		method, path, _ := strings.Cut(path, " ")
		stranger := &device{t: t, h: d.h}
		stranger.expect(401, api.CodeUnauthorized, stranger.send(method, path, nil, nil))
	}
}

func TestTheOwnerHearsOfWhatHappens(t *testing.T) {
	s, st, now := newServer(t, false)
	d := signIn(t, s, st)
	box := newInbox(t)
	box.connect(d)
	step := func(what, want string) {
		t.Helper()
		if got := box.news(s); got != want {
			t.Errorf("%s: messages = %q, want %q", what, got, want)
		}
	}
	d.expect(200, "", d.login(""))
	step("sign in", "Login baru")
	if text := box.texts[len(box.texts)-1]; !strings.HasPrefix(text, "test masuk ke BitWizard.\n\nWaktu: 1 Jan 2027, 07.00 WIB\nAlamat IP: 192.0.2.1\n") {
		t.Errorf("text = %q", text)
	}
	// Somebody tries passwords, first from inside and then from outside.
	wrong := make([]byte, vaultcrypto.KeySize)
	d.expect(401, api.CodeUnauthorized, d.send("POST", "/notify", api.ConnectNotifyRequest{AuthKey: wrong}, nil))
	stranger := &device{t: t, h: d.h, key: wrong}
	for range 3 {
		stranger.expect(401, api.CodeUnauthorized, stranger.login(""))
	}
	step("a few wrong passwords", "")
	stranger.expect(401, api.CodeUnauthorized, stranger.login(""))
	step("one more", "Percobaan masuk gagal berulang kali")
	// An address that is not the owner's cannot be guessed into.
	for range 9 {
		*now = now.Add(time.Hour)
		stranger.send(http.MethodPost, "/auth/login", api.LoginRequest{Email: "lain@example.com", AuthKey: wrong}, nil)
	}
	step("another account", "")

	secret := totp.NewSecret()
	current := func() string { *now = now.Add(30 * time.Second); return totp.Code(secret, totp.Step(*now)) }
	var set api.RecoveryCodes
	d.expect(200, "", d.send("POST", "/two-factor", api.EnableTwoFactorRequest{AuthKey: d.key, Secret: secret, Code: current()}, &set))
	step("two-factor on", "Verifikasi dua langkah diaktifkan")
	if text := box.texts[len(box.texts)-1]; !strings.HasPrefix(text, "Verifikasi dua langkah diaktifkan dari test.\n") {
		t.Errorf("text = %q", text)
	}
	d.expect(401, api.CodeTOTPRequired, d.login(""))
	d.expect(200, "", d.login(current()))
	*now = now.Add(time.Hour)
	step("sign in with a code", "Login baru")
	d.expect(401, api.CodeTOTPRequired, d.login(""))
	*now = now.Add(11 * time.Minute)
	step("nothing after the password", "Master password-mu dipakai")
	*now = now.Add(time.Hour)
	d.expect(401, api.CodeTOTPInvalid, d.login("000000")) // sent along at once
	*now = now.Add(11 * time.Minute)
	step("only a wrong code after the password", "Master password-mu dipakai")
	d.expect(200, "", d.login(set.Codes[0]))
	step("sign in with a recovery code", "Kode pemulihan dipakai|Login baru")
	d.expect(204, "", d.send("POST", "/two-factor/disable", api.TwoFactorRequest{AuthKey: d.key, Code: current()}, nil))
	step("two-factor off", "Verifikasi dua langkah dimatikan")
	d.expect(204, "", d.send("POST", "/audit/exported", api.ExportedRequest{}, nil))
	step("export", "Vault diekspor")
	if text := box.texts[len(box.texts)-1]; !strings.HasPrefix(text, "Isi vault disimpan ke file yang bisa dibaca siapa pun dari test.\n") {
		t.Errorf("text = %q", text)
	}
	d.expect(204, "", d.send("POST", "/account/password", api.ChangePasswordRequest{CurrentAuthKey: d.key, KDF: vaultcrypto.NewKDFParams(),
		AuthKey: make([]byte, vaultcrypto.KeySize), WrappedVaultKey: make([]byte, vaultcrypto.WrappedKeySize)}, nil))
	step("another password", "Master password diganti")
	d.expect(204, "", d.send("DELETE", "/sessions", nil, nil))
	step("everybody out", "Semua perangkat dikeluarkan")
}

// Whoever knows the password could otherwise change it and hang up before the server gets
// to tell the owner.
func TestHangingUpHidesNothing(t *testing.T) {
	s, st, _ := newServer(t, false)
	d := signIn(t, s, st)
	box := newInbox(t)
	box.connect(d)
	req := httptest.NewRequest("GET", "/", nil)
	ctx, hangUp := context.WithCancel(req.Context())
	hangUp()
	u, _ := st.FirstUser(context.Background())
	s.audit(req.WithContext(ctx), u.ID, "password_changed", "")
	if got := box.news(s); got != "Master password diganti" {
		t.Errorf("messages = %q", got)
	}
	events, _ := st.ListAudit(context.Background(), u.ID, 1)
	if len(events) != 1 || events[0].Type != "password_changed" {
		t.Errorf("audit = %+v", events)
	}
}
