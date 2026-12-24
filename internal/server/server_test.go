package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Efrizal-m/bitwizard/internal/api"
	"github.com/Efrizal-m/bitwizard/internal/store"
	"github.com/Efrizal-m/bitwizard/internal/vaultcrypto"
)

// The end-to-end behaviour is covered in internal/client. These tests pin down the
// details a well-behaved client never triggers.

func newServer(t *testing.T, trustProxy bool) (*Server, *store.Store, *time.Time) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "vault.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	s, err := New(context.Background(), Config{Store: st, TrustProxy: trustProxy, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	return s, st, &now
}

func call(h http.Handler, method, path, body string, hdr map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func code(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var e api.Error
	if err := json.Unmarshal(rec.Body.Bytes(), &e); err != nil {
		t.Fatalf("status %d with a non-JSON error body: %q", rec.Code, rec.Body.String())
	}
	return e.Code
}

func TestLimiterBacksOffAndForgets(t *testing.T) {
	now := time.Unix(0, 0)
	l := newLimiter(func() time.Time { return now })
	failTimes := func(n int) {
		for i := 0; i < n; i++ {
			l.fail("k")
		}
	}
	failTimes(maxFailures - 1)
	if l.retryAfter("k") != 0 {
		t.Fatal("locked out before the limit")
	}
	failTimes(1)
	if got := l.retryAfter("k"); got != baseLockout {
		t.Fatalf("first lockout = %v, want %v", got, baseLockout)
	}
	if l.retryAfter("other") != 0 {
		t.Fatal("lockout leaked to another key")
	}
	now = now.Add(baseLockout)
	failTimes(maxFailures)
	if got := l.retryAfter("k"); got != 2*baseLockout {
		t.Fatalf("second lockout = %v, want %v", got, 2*baseLockout)
	}
	for i := 0; i < 20; i++ { // repeated lockouts are capped
		now = now.Add(maxLockout)
		failTimes(maxFailures)
	}
	if got := l.retryAfter("k"); got != maxLockout {
		t.Fatalf("lockout = %v, want the cap %v", got, maxLockout)
	}

	// Failures spread wider than the window never add up to a lockout.
	for i := 0; i < 3*maxFailures; i++ {
		now = now.Add(failureWindow)
		l.fail("slow")
	}
	if l.retryAfter("slow") != 0 {
		t.Fatal("slow failures caused a lockout")
	}

	l.reset("k")
	if l.retryAfter("k") != 0 {
		t.Fatal("reset did not clear the lockout")
	}
	now = now.Add(forgetAfter + time.Second)
	l.sweep()
	if len(l.entries) != 0 {
		t.Fatalf("sweep left %d stale entries", len(l.entries))
	}
}

func TestLimiterStaysBoundedUnderAFloodOfKeys(t *testing.T) {
	now := time.Unix(0, 0)
	l := newLimiter(func() time.Time { return now })
	for i := 0; i < maxFailures; i++ {
		l.fail("attacker")
	}
	for i := 0; i < 3*sweepAbove; i++ {
		l.fail("key-" + strconv.Itoa(i))
	}
	if len(l.entries) > sweepAbove+1 {
		t.Fatalf("limiter holds %d entries", len(l.entries))
	}
	if l.retryAfter("attacker") == 0 {
		t.Fatal("a locked-out key was forgotten during the flood")
	}
}

func TestClientIPOnlyTrustsForwardedHeaderWhenConfigured(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "10.0.0.7:5555"
	req.Header.Set("X-Forwarded-For", "203.0.113.9, 198.51.100.4")

	direct, _, _ := newServer(t, false)
	if got := direct.clientIP(req); got != "10.0.0.7" {
		t.Errorf("without TrustProxy: %q, want the socket address", got)
	}
	proxied, _, _ := newServer(t, true)
	if got := proxied.clientIP(req); got != "198.51.100.4" {
		t.Errorf("with TrustProxy: %q, want the entry our proxy appended", got)
	}
	req.Header.Set("X-Forwarded-For", "not an address")
	if got := proxied.clientIP(req); got != "10.0.0.7" {
		t.Errorf("garbage header: %q, want the socket address", got)
	}
}

func TestResponsesCarrySecurityHeaders(t *testing.T) {
	s, _, _ := newServer(t, true)
	rec := call(s.Handler(), http.MethodGet, "/healthz", "", map[string]string{"X-Forwarded-Proto": "https"})
	if rec.Code != http.StatusOK {
		t.Fatalf("healthz = %d", rec.Code)
	}
	want := map[string]string{
		"X-Content-Type-Options":    "nosniff",
		"X-Frame-Options":           "DENY",
		"Referrer-Policy":           "no-referrer",
		"Cache-Control":             "no-store",
		"Content-Security-Policy":   "default-src 'none'; frame-ancestors 'none'",
		"Strict-Transport-Security": "max-age=31536000",
	}
	for k, v := range want {
		if got := rec.Header().Get(k); got != v {
			t.Errorf("%s = %q, want %q", k, got, v)
		}
	}
	if plain := call(s.Handler(), http.MethodGet, "/healthz", "", nil); plain.Header().Get("Strict-Transport-Security") != "" {
		t.Error("HSTS sent on a plain-http request")
	}
}

func TestRequestsWithoutAValidSessionAreRejected(t *testing.T) {
	s, _, _ := newServer(t, false)
	h := s.Handler()
	for _, target := range []struct{ method, path string }{
		{http.MethodGet, api.Prefix + "/sync"},
		{http.MethodPost, api.Prefix + "/items"},
		{http.MethodPut, api.Prefix + "/items/" + vaultcrypto.NewID()},
		{http.MethodDelete, api.Prefix + "/items/" + vaultcrypto.NewID()},
		{http.MethodGet, api.Prefix + "/sessions"},
		{http.MethodDelete, api.Prefix + "/sessions"},
		{http.MethodPost, api.Prefix + "/account/password"},
		{http.MethodGet, api.Prefix + "/audit"},
		{http.MethodPost, api.Prefix + "/auth/logout"},
	} {
		for _, hdr := range []map[string]string{nil, {"Authorization": "Bearer not-a-session"}, {"Authorization": "Basic abc"}} {
			rec := call(h, target.method, target.path, "{}", hdr)
			if rec.Code != http.StatusUnauthorized || code(t, rec) != api.CodeUnauthorized {
				t.Errorf("%s %s with %v: status %d", target.method, target.path, hdr, rec.Code)
			}
		}
	}
}

func TestMalformedInputIsRejected(t *testing.T) {
	s, st, _ := newServer(t, false)
	h := s.Handler()
	ctx := context.Background()
	token, err := s.NewSetupToken(ctx)
	if err != nil {
		t.Fatal(err)
	}
	valid := api.SetupRequest{
		SetupToken: token, UserID: vaultcrypto.NewID(), Email: " Budi@Example.com ", KDF: vaultcrypto.NewKDFParams(),
		AuthKey: make([]byte, vaultcrypto.KeySize), WrappedVaultKey: make([]byte, vaultcrypto.WrappedKeySize),
	}
	post := func(path string, v any) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(v)
		return call(h, http.MethodPost, path, string(raw), nil)
	}
	bad := map[string]func(*api.SetupRequest){
		"email":       func(r *api.SetupRequest) { r.Email = "no-at-sign" },
		"two at":      func(r *api.SetupRequest) { r.Email = "a@b@c" },
		"user id":     func(r *api.SetupRequest) { r.UserID = "short" },
		"weak kdf":    func(r *api.SetupRequest) { r.KDF.MemKiB = 1024 },
		"auth key":    func(r *api.SetupRequest) { r.AuthKey = r.AuthKey[:16] },
		"wrapped key": func(r *api.SetupRequest) { r.WrappedVaultKey = r.WrappedVaultKey[:10] },
	}
	for name, mutate := range bad {
		req := valid
		mutate(&req)
		if rec := post(api.Prefix+"/setup", req); rec.Code != http.StatusBadRequest {
			t.Errorf("setup with bad %s: status %d", name, rec.Code)
		}
	}
	if n, _ := st.CountUsers(ctx); n != 0 {
		t.Fatal("a rejected setup created an account")
	}
	if rec := post(api.Prefix+"/setup", valid); rec.Code != http.StatusCreated {
		t.Fatalf("valid setup: status %d %s", rec.Code, rec.Body)
	}
	if u, err := st.UserByEmail(ctx, "budi@example.com"); err != nil || u.ID != valid.UserID {
		t.Fatalf("email was not normalised: %v", err)
	}

	// Unknown fields, broken JSON and oversized bodies never reach a handler's logic.
	for name, body := range map[string]string{
		"unknown field": `{"email":"budi@example.com","extra":1}`,
		"broken json":   `{"email":`,
		"oversized":     `{"email":"` + strings.Repeat("a", api.MaxRequestSize) + `"}`,
	} {
		rec := call(h, http.MethodPost, api.Prefix+"/auth/prelogin", body, nil)
		if rec.Code != http.StatusBadRequest || code(t, rec) != api.CodeBadRequest {
			t.Errorf("%s: status %d", name, rec.Code)
		}
	}

	// Log in to exercise item validation.
	login := post(api.Prefix+"/auth/login", api.LoginRequest{Email: "budi@example.com", AuthKey: valid.AuthKey, DeviceName: "t\x00est\n"})
	var session api.LoginResponse
	if err := json.Unmarshal(login.Body.Bytes(), &session); err != nil || session.SessionToken == "" {
		t.Fatalf("login: %d %s", login.Code, login.Body)
	}
	auth := map[string]string{"Authorization": "Bearer " + session.SessionToken}
	item := func(id string, size int) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(api.CreateItemRequest{ID: id, Blob: bytes.Repeat([]byte{1}, size)})
		return call(h, http.MethodPost, api.Prefix+"/items", string(raw), auth)
	}
	if rec := item("not-hex", 100); rec.Code != http.StatusBadRequest {
		t.Errorf("item with a bad ID: status %d", rec.Code)
	}
	if rec := item(vaultcrypto.NewID(), vaultcrypto.Overhead-1); rec.Code != http.StatusBadRequest {
		t.Errorf("item smaller than an empty envelope: status %d", rec.Code)
	}
	if rec := item(vaultcrypto.NewID(), api.MaxBlobSize+1); rec.Code != http.StatusBadRequest {
		t.Errorf("oversized item: status %d", rec.Code)
	}
	id := vaultcrypto.NewID()
	if rec := item(id, 100); rec.Code != http.StatusCreated {
		t.Fatalf("valid item: status %d %s", rec.Code, rec.Body)
	}
	if rec := item(id, 100); rec.Code != http.StatusConflict || code(t, rec) != api.CodeExists {
		t.Errorf("duplicate item ID: status %d", rec.Code)
	}
	if rec := call(h, http.MethodDelete, api.Prefix+"/items/"+id, "", auth); rec.Code != http.StatusBadRequest {
		t.Errorf("delete without base_rev: status %d", rec.Code)
	}
	if rec := call(h, http.MethodGet, api.Prefix+"/sync?since=abc", "", auth); rec.Code != http.StatusBadRequest {
		t.Errorf("sync with a non-numeric since: status %d", rec.Code)
	}
	// Control characters in client-supplied labels are stripped before storage.
	sessions, _ := st.ListSessions(ctx, valid.UserID, 0)
	if len(sessions) != 1 || sessions[0].DeviceName != "test" {
		t.Errorf("device name stored as %q", sessions[0].DeviceName)
	}
}

func TestMaintenancePurgesOldTrash(t *testing.T) {
	s, st, now := newServer(t, false)
	ctx := context.Background()
	u := store.User{ID: vaultcrypto.NewID(), Email: "budi@example.com", KDF: vaultcrypto.NewKDFParams(),
		AuthHash: []byte("h"), WrappedVaultKey: []byte("w"), CreatedAt: now.UnixMilli()}
	if err := st.CreateFirstUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	id := vaultcrypto.NewID()
	st.CreateItem(ctx, u.ID, id, []byte("ciphertext"), now.UnixMilli())
	st.TrashItem(ctx, u.ID, id, 1, now.UnixMilli())

	*now = now.Add(trashRetention - time.Hour)
	s.Maintain(ctx)
	if items, _, _ := st.ItemsSince(ctx, u.ID, 0); items[0].PurgedAt != nil {
		t.Fatal("item purged before the retention period ended")
	}
	*now = now.Add(2 * time.Hour)
	s.Maintain(ctx)
	if items, _, _ := st.ItemsSince(ctx, u.ID, 0); items[0].PurgedAt == nil || items[0].Blob != nil {
		t.Fatalf("item not purged after the retention period: %+v", items[0])
	}
}
