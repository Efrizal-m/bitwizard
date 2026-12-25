// Package server implements BitWizard's HTTP API.
//
// The server authenticates clients, stores their ciphertext and orders their changes.
// It never receives a master password or anything that can decrypt a vault, and it
// writes no request bodies, tokens or ciphertext to its log.
package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Efrizal-m/bitwizard/internal/api"
	"github.com/Efrizal-m/bitwizard/internal/backup"
	"github.com/Efrizal-m/bitwizard/internal/keyring"
	"github.com/Efrizal-m/bitwizard/internal/notify"
	"github.com/Efrizal-m/bitwizard/internal/store"
	"github.com/Efrizal-m/bitwizard/internal/vaultcrypto"
)

const (
	sessionTTL     = 30 * 24 * time.Hour // sliding: extended while the session is used
	touchInterval  = time.Minute
	trashRetention = 30 * 24 * time.Hour
	maxAuditEvents = 10000

	// The session cookie of the web vault. Over HTTPS it carries the __Host- prefix,
	// which makes the browser insist on Secure, Path=/ and no Domain attribute.
	cookieName       = "bitwizard_session"
	secureCookieName = "__Host-" + cookieName

	metaServerSecret = "server_secret"
	metaSetupToken   = "setup_token_hash"

	maxEmailLen  = 254
	maxDeviceLen = 100
	maxAgentLen  = 200
)

// Config holds a Server's dependencies.
type Config struct {
	Store *store.Store
	// Ring encrypts the secrets that the server has to read back.
	Ring *keyring.Ring
	// Backup makes the server's backups, and Notify tells the owner what happens. Both
	// share Store and Ring.
	Backup  *backup.Runner
	Notify  *notify.Notifier
	Logger  *slog.Logger
	Version string
	// TrustProxy makes the server take the client address and scheme from
	// X-Forwarded-For and X-Forwarded-Proto. Enable it only behind a reverse proxy
	// that sets those headers itself; otherwise clients could spoof their address
	// and dodge login throttling.
	TrustProxy bool
	// Web serves the web vault for every path outside the API. Nil leaves it out.
	Web http.Handler
	// OnSetupDone runs after the account has been created.
	OnSetupDone func()
	// Now is the clock; nil means time.Now.
	Now func() time.Time
}

type Server struct {
	st          *store.Store
	ring        *keyring.Ring
	backup      *backup.Runner
	notify      *notify.Notifier
	log         *slog.Logger
	version     string
	trustProxy  bool
	web         http.Handler
	crossOrigin *http.CrossOriginProtection
	onSetupDone func()
	now         func() time.Time
	secret      []byte // keys the fake prelogin salts
	database    string // see api.SyncResponse
	dummyHash   []byte // compared against when the account does not exist
	limiter     *limiter
	asked       *requests
	code        *signInCode
}

// New prepares a server on top of an open store.
func New(ctx context.Context, cfg Config) (*Server, error) {
	s := &Server{
		st: cfg.Store, ring: cfg.Ring, backup: cfg.Backup, notify: cfg.Notify, log: cfg.Logger, version: cfg.Version,
		trustProxy: cfg.TrustProxy, web: cfg.Web, crossOrigin: http.NewCrossOriginProtection(),
		onSetupDone: cfg.OnSetupDone, now: cfg.Now, dummyHash: randomBytes(sha256.Size),
	}
	if s.ring == nil || s.backup == nil || s.notify == nil {
		return nil, errors.New("server: Ring, Backup and Notify are required")
	}
	if s.log == nil {
		s.log = slog.New(slog.DiscardHandler)
	}
	if s.now == nil {
		s.now = time.Now
	}
	s.limiter = newLimiter(s.now)
	s.asked = &requests{now: s.now, open: map[string]request{}}
	s.code = &signInCode{now: s.now}
	secret, err := s.st.GetMeta(ctx, metaServerSecret)
	if errors.Is(err, store.ErrNotFound) {
		secret = randomBytes(32)
		err = s.st.SetMeta(ctx, metaServerSecret, secret)
	}
	if err != nil {
		return nil, err
	}
	s.secret = secret
	// The secret is as old as the database and in no backup, so it can name the database.
	id := hmac.New(sha256.New, secret)
	id.Write([]byte("database-id"))
	s.database = hex.EncodeToString(id.Sum(nil)[:16])
	return s, nil
}

// NewSetupToken returns a fresh setup token while no account exists, replacing any
// earlier one, or "" once the server is initialised. Only the token's hash is stored.
func (s *Server) NewSetupToken(ctx context.Context) (string, error) {
	n, err := s.st.CountUsers(ctx)
	if err != nil {
		return "", err
	}
	if n > 0 {
		return "", s.st.DeleteMeta(ctx, metaSetupToken)
	}
	token := randomToken()
	sum := sha256.Sum256([]byte(token))
	return token, s.st.SetMeta(ctx, metaSetupToken, sum[:])
}

// Handler returns the HTTP handler for the whole API.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("GET "+api.Prefix+"/status", s.handleStatus)
	mux.HandleFunc("POST "+api.Prefix+"/setup", s.handleSetup)
	mux.HandleFunc("POST "+api.Prefix+"/recover", s.handleRecover)
	mux.HandleFunc("POST "+api.Prefix+"/auth/prelogin", s.handlePrelogin)
	mux.HandleFunc("POST "+api.Prefix+"/auth/login", s.handleLogin)
	mux.HandleFunc("POST "+api.Prefix+"/auth/logout", s.auth(s.handleLogout))
	mux.HandleFunc("GET "+api.Prefix+"/session", s.auth(s.handleSession))
	mux.HandleFunc("GET "+api.Prefix+"/sessions", s.auth(s.handleListSessions))
	mux.HandleFunc("DELETE "+api.Prefix+"/sessions", s.auth(s.handleRevokeAllSessions))
	mux.HandleFunc("DELETE "+api.Prefix+"/sessions/{id}", s.auth(s.handleRevokeSession))
	mux.HandleFunc("GET "+api.Prefix+"/sync", s.auth(s.handleSync))
	mux.HandleFunc("POST "+api.Prefix+"/items", s.auth(s.handleCreateItem))
	mux.HandleFunc("POST "+api.Prefix+"/items/batch", s.auth(s.handleCreateItems))
	mux.HandleFunc("PUT "+api.Prefix+"/items/{id}", s.auth(s.handleUpdateItem))
	mux.HandleFunc("DELETE "+api.Prefix+"/items/{id}", s.auth(s.handleDeleteItem))
	mux.HandleFunc("POST "+api.Prefix+"/items/{id}/restore", s.auth(s.handleRestoreItem))
	mux.HandleFunc("PUT "+api.Prefix+"/attachments/{id}", s.auth(s.handlePutAttachment))
	mux.HandleFunc("GET "+api.Prefix+"/attachments/{id}", s.auth(s.handleGetAttachment))
	mux.HandleFunc("POST "+api.Prefix+"/account/password", s.auth(s.handleChangePassword))
	mux.HandleFunc("GET "+api.Prefix+"/two-factor", s.auth(s.handleTwoFactorStatus))
	mux.HandleFunc("POST "+api.Prefix+"/two-factor", s.auth(s.handleEnableTwoFactor))
	mux.HandleFunc("POST "+api.Prefix+"/two-factor/disable", s.auth(s.handleDisableTwoFactor))
	mux.HandleFunc("POST "+api.Prefix+"/two-factor/app/remove", s.auth(s.handleRemoveApp))
	mux.HandleFunc("POST "+api.Prefix+"/two-factor/passkeys", s.auth(s.handleAddPasskey))
	mux.HandleFunc("POST "+api.Prefix+"/two-factor/passkeys/new", s.auth(s.handleNewPasskey))
	mux.HandleFunc("POST "+api.Prefix+"/two-factor/passkeys/ask", s.auth(s.handleAskPasskey))
	mux.HandleFunc("POST "+api.Prefix+"/two-factor/passkeys/remove", s.auth(s.handleRemovePasskey))
	mux.HandleFunc("POST "+api.Prefix+"/two-factor/sign-in-code", s.auth(s.handleSignInCode))
	mux.HandleFunc("POST "+api.Prefix+"/two-factor/recovery-codes", s.auth(s.handleNewRecoveryCodes))
	mux.HandleFunc("GET "+api.Prefix+"/backup", s.auth(s.handleBackupStatus))
	mux.HandleFunc("POST "+api.Prefix+"/backup", s.auth(s.handleBackupNow))
	mux.HandleFunc("PUT "+api.Prefix+"/backup/key", s.auth(s.handleSetBackupKey))
	mux.HandleFunc("GET "+api.Prefix+"/backup/latest", s.auth(s.handleLatestBackup))
	mux.HandleFunc("GET "+api.Prefix+"/backup/latest/file", s.auth(s.handleLatestBackup))
	mux.HandleFunc("POST "+api.Prefix+"/backup/drive", s.auth(s.handleConnectDrive))
	mux.HandleFunc("POST "+api.Prefix+"/backup/drive/disconnect", s.auth(s.handleDisconnectDrive))
	mux.HandleFunc("GET "+api.Prefix+"/notify", s.auth(s.handleNotifyStatus))
	mux.HandleFunc("POST "+api.Prefix+"/notify", s.auth(s.handleConnectNotify))
	mux.HandleFunc("POST "+api.Prefix+"/notify/confirm", s.auth(s.handleConfirmNotify))
	mux.HandleFunc("POST "+api.Prefix+"/notify/cancel", s.auth(s.handleCancelNotify))
	mux.HandleFunc("POST "+api.Prefix+"/notify/test", s.auth(s.handleTestNotify))
	mux.HandleFunc("POST "+api.Prefix+"/notify/disconnect", s.auth(s.handleDisconnectNotify))
	mux.HandleFunc("GET "+api.Prefix+"/audit", s.auth(s.handleAudit))
	mux.HandleFunc("POST "+api.Prefix+"/audit/exported", s.auth(s.handleExported))
	if s.web != nil {
		mux.Handle("GET /", s.web)
	}
	return s.middleware(mux)
}

// Maintain runs the periodic housekeeping once: expired sessions, items that have been in
// the trash for longer than the retention period, attachments that no item came for, and
// stale throttle state.
func (s *Server) Maintain(ctx context.Context) {
	now := s.now()
	if err := s.st.DeleteExpiredSessions(ctx, now.UnixMilli()); err != nil {
		s.log.Error("maintenance: expire sessions", "err", err)
	}
	n, err := s.st.PurgeTrashedBefore(ctx, now.Add(-trashRetention).UnixMilli(), now.UnixMilli())
	if err != nil {
		s.log.Error("maintenance: purge trash", "err", err)
	} else if n > 0 {
		s.log.Info("maintenance: purged trashed items", "count", n)
	}
	if _, err := s.st.DeleteLooseAttachments(ctx, now.Add(-looseFor).UnixMilli()); err != nil {
		s.log.Error("maintenance: delete attachments without an item", "err", err)
	}
	if err := s.st.PruneAudit(ctx, maxAuditEvents); err != nil {
		s.log.Error("maintenance: prune audit log", "err", err)
	}
	s.limiter.sweep()
}

// RunMaintenance calls Maintain at the given interval until ctx is cancelled.
func (s *Server) RunMaintenance(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		s.Maintain(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// ---- middleware ----

type statusWriter struct {
	http.ResponseWriter
	status int
	wrote  bool
}

func (w *statusWriter) WriteHeader(code int) {
	if !w.wrote {
		w.status, w.wrote = code, true
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	w.wrote = true
	return w.ResponseWriter.Write(b)
}

// Unwrap lets http.ResponseController reach the connection's deadlines.
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (s *Server) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		if s.https(r) {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		defer func() {
			if rec := recover(); rec != nil {
				s.log.Error("panic in handler", "path", r.URL.Path, "panic", fmt.Sprint(rec))
				if !sw.wrote {
					fail(sw, http.StatusInternalServerError, api.CodeInternal, "internal error")
				}
			}
			// Only the path is logged: no query string, headers or body.
			s.log.Info("request", "method", r.Method, "path", r.URL.Path, "status", sw.status,
				"ms", time.Since(start).Milliseconds(), "ip", s.clientIP(r))
		}()
		// No other website may make a browser change anything here, whether or not it
		// holds a session cookie. Clients that are not browsers are unaffected.
		if err := s.crossOrigin.Check(r); err != nil {
			fail(sw, http.StatusForbidden, api.CodeCrossOrigin, "cross-origin request refused")
			return
		}
		next.ServeHTTP(sw, r)
	})
}

type authed struct {
	user    *store.User
	session *store.Session
}

// deviceKey is where a request's context has the name of the device that sent it.
type deviceKey struct{}

// auth resolves the bearer token or session cookie to a live session before calling next.
func (s *Server) auth(next func(http.ResponseWriter, *http.Request, authed)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if r.Header.Get("Authorization") == "" {
			token, ok = s.cookieToken(r)
		}
		if !ok || token == "" {
			fail(w, http.StatusUnauthorized, api.CodeUnauthorized, "missing session token")
			return
		}
		ctx, now := r.Context(), s.now()
		sum := sha256.Sum256([]byte(token))
		sess, err := s.st.SessionByTokenHash(ctx, sum[:], now.UnixMilli())
		if errors.Is(err, store.ErrNotFound) {
			fail(w, http.StatusUnauthorized, api.CodeUnauthorized, "session expired or revoked")
			return
		}
		if err != nil {
			s.internal(w, r, err)
			return
		}
		user, err := s.st.UserByID(ctx, sess.UserID)
		if err != nil {
			s.internal(w, r, err)
			return
		}
		if now.UnixMilli()-sess.LastSeenAt >= touchInterval.Milliseconds() {
			sess.LastSeenAt, sess.ExpiresAt = now.UnixMilli(), now.Add(sessionTTL).UnixMilli()
			if err := s.st.TouchSession(ctx, sess.ID, sess.LastSeenAt, sess.ExpiresAt); err != nil {
				s.log.Error("touch session", "err", err)
			}
		}
		r = r.WithContext(context.WithValue(ctx, deviceKey{}, sess.DeviceName))
		next(w, r, authed{user: user, session: sess})
	}
}

// ---- browser sessions ----

// https reports whether the client reached us over TLS, directly or through our proxy.
func (s *Server) https(r *http.Request) bool {
	return r.TLS != nil || (s.trustProxy && r.Header.Get("X-Forwarded-Proto") == "https")
}

func (s *Server) sessionCookie(r *http.Request, token string, maxAge int) *http.Cookie {
	c := &http.Cookie{
		Name: cookieName, Value: token, Path: "/", MaxAge: maxAge,
		HttpOnly: true, SameSite: http.SameSiteStrictMode,
	}
	if s.https(r) {
		c.Name, c.Secure = secureCookieName, true
	}
	return c
}

func (s *Server) cookieToken(r *http.Request) (string, bool) {
	c, err := r.Cookie(s.sessionCookie(r, "", 0).Name)
	if err != nil {
		return "", false
	}
	return c.Value, true
}

func (s *Server) setCookie(w http.ResponseWriter, r *http.Request, token string) {
	http.SetCookie(w, s.sessionCookie(r, token, int(sessionTTL/time.Second)))
}

// clearCookie removes the session cookie from a browser that sent one.
func (s *Server) clearCookie(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.cookieToken(r); ok {
		http.SetCookie(w, s.sessionCookie(r, "", -1))
	}
}

// ---- public endpoints ----

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if err := s.st.Ping(r.Context()); err != nil {
		fail(w, http.StatusServiceUnavailable, api.CodeInternal, "database unavailable")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	user, err := s.st.FirstUser(r.Context())
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.internal(w, r, err)
		return
	}
	out := api.Status{Initialized: user != nil, Version: s.version}
	// Only a client that has been signed in knows the name of the database.
	if named := r.URL.Query().Get("database"); user != nil && subtle.ConstantTimeCompare([]byte(named), []byte(s.database)) == 1 {
		rev, ok := queryInt(r, "rev", -1)
		out.Holds = ok && rev >= 0 && rev <= user.Rev
	}
	writeJSON(w, http.StatusOK, out)
}

// checkSetupToken lets only someone who can read the server's files create its account.
func (s *Server) checkSetupToken(w http.ResponseWriter, r *http.Request, token string) bool {
	ipKey := "setup:" + s.clientIP(r)
	if s.throttled(w, ipKey) {
		return false
	}
	want, err := s.st.GetMeta(r.Context(), metaSetupToken)
	if errors.Is(err, store.ErrNotFound) {
		fail(w, http.StatusConflict, api.CodeInitialized, "this server already has an account")
		return false
	}
	if err != nil {
		s.internal(w, r, err)
		return false
	}
	got := sha256.Sum256([]byte(token))
	if subtle.ConstantTimeCompare(got[:], want) != 1 {
		s.limiter.fail(ipKey)
		fail(w, http.StatusUnauthorized, api.CodeUnauthorized, "invalid setup token")
		return false
	}
	return true
}

// finishSetup makes the setup token useless once there is an account.
func (s *Server) finishSetup(ctx context.Context) {
	if err := s.st.DeleteMeta(ctx, metaSetupToken); err != nil {
		s.log.Error("delete setup token", "err", err)
	}
	if s.onSetupDone != nil {
		s.onSetupDone()
	}
}

// validAccount checks the parts of an account that clients supply. secret is the
// authentication key or its hash, which have the same size.
func validAccount(userID string, kdf vaultcrypto.KDFParams, secret, wrappedVaultKey []byte) bool {
	return vaultcrypto.ValidID(userID) && kdf.Validate() == nil &&
		len(secret) == vaultcrypto.KeySize && len(wrappedVaultKey) == vaultcrypto.WrappedKeySize
}

func (s *Server) handleSetup(w http.ResponseWriter, r *http.Request) {
	var req api.SetupRequest
	if !decode(w, r, &req) || !s.checkSetupToken(w, r, req.SetupToken) {
		return
	}
	ctx := r.Context()
	email, ok := normalizeEmail(req.Email)
	if !ok {
		fail(w, http.StatusBadRequest, api.CodeBadRequest, "invalid email address")
		return
	}
	if !validAccount(req.UserID, req.KDF, req.AuthKey, req.WrappedVaultKey) {
		fail(w, http.StatusBadRequest, api.CodeBadRequest, "malformed user ID, KDF parameters or key material")
		return
	}
	now := s.now().UnixMilli()
	err := s.st.CreateFirstUser(ctx, store.User{
		ID: req.UserID, Email: email, KDF: req.KDF, AuthHash: vaultcrypto.AuthHash(req.AuthKey),
		WrappedVaultKey: req.WrappedVaultKey, CreatedAt: now,
	})
	if errors.Is(err, store.ErrInitialized) {
		fail(w, http.StatusConflict, api.CodeInitialized, "this server already has an account")
		return
	}
	if err != nil {
		s.internal(w, r, err)
		return
	}
	s.finishSetup(ctx)
	s.audit(r, req.UserID, "account_created", "")
	w.WriteHeader(http.StatusCreated)
}

func (s *Server) handlePrelogin(w http.ResponseWriter, r *http.Request) {
	var req api.PreloginRequest
	if !decode(w, r, &req) {
		return
	}
	email, ok := normalizeEmail(req.Email)
	if !ok {
		fail(w, http.StatusBadRequest, api.CodeBadRequest, "invalid email address")
		return
	}
	user, err := s.st.UserByEmail(r.Context(), email)
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, api.PreloginResponse{KDF: user.KDF})
	case errors.Is(err, store.ErrNotFound):
		// Answer for unknown accounts as for real ones, with a salt that stays the
		// same for a given email, so this endpoint does not reveal who has an account.
		mac := hmac.New(sha256.New, s.secret)
		mac.Write([]byte("prelogin-salt\x00" + email))
		writeJSON(w, http.StatusOK, api.PreloginResponse{KDF: vaultcrypto.KDFParams{
			Alg: vaultcrypto.AlgArgon2id, MemKiB: vaultcrypto.DefaultMemKiB, Time: vaultcrypto.DefaultTime,
			Threads: vaultcrypto.DefaultThreads, Salt: mac.Sum(nil)[:vaultcrypto.SaltSize],
		}})
	default:
		s.internal(w, r, err)
	}
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req api.LoginRequest
	if !decode(w, r, &req) {
		return
	}
	email, ok := normalizeEmail(req.Email)
	if !ok || len(req.AuthKey) != vaultcrypto.KeySize {
		fail(w, http.StatusBadRequest, api.CodeBadRequest, "malformed login request")
		return
	}
	ctx, ip, now := r.Context(), s.clientIP(r), s.now()
	ipKey, acctKey := "ip:"+ip, "acct:"+email
	if s.throttled(w, ipKey, acctKey) {
		return
	}
	user, err := s.st.UserByEmail(ctx, email)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.internal(w, r, err)
		return
	}
	want, userID := s.dummyHash, ""
	if user != nil {
		want, userID = user.AuthHash, user.ID
	}
	if match := subtle.ConstantTimeCompare(vaultcrypto.AuthHash(req.AuthKey), want) == 1; user == nil || !match {
		s.limiter.fail(ipKey)
		s.limiter.fail(acctKey)
		s.audit(r, userID, "login_failed", "")
		fail(w, http.StatusUnauthorized, api.CodeUnauthorized, "invalid email or master password")
		return
	}
	f, ok := s.factorsOf(w, r, user)
	if !ok {
		return
	}
	if f.any() {
		if req.Code == "" && req.Passkey == nil {
			s.notify.PasswordAccepted(context.WithoutCancel(ctx), s.event(r, userID, "", ""))
			out := api.Error{Code: api.CodeTOTPRequired, Message: "this account also needs a second factor",
				Factors: &api.Factors{App: f.app, Passkeys: len(f.passkeys) > 0}}
			if req.Web {
				out.Factors.Request = s.askPasskey(r, f.passkeys, toSignIn(userID))
			}
			writeJSON(w, http.StatusUnauthorized, out)
			return
		}
		problem, err := s.checkFactor(r, user, f, req.SecondFactor, toSignIn(userID))
		if err != nil {
			s.internal(w, r, err)
			return
		}
		if problem != "" {
			s.notify.PasswordAccepted(context.WithoutCancel(ctx), s.event(r, userID, "", ""))
			s.refuseFactor(w, r, userID, problem, ipKey, acctKey)
			return
		}
	}
	// Only now: a right password must not clear the count of wrong codes.
	s.limiter.reset(ipKey)
	s.limiter.reset(acctKey)

	token := randomToken()
	sum := sha256.Sum256([]byte(token))
	sess := store.Session{
		ID: vaultcrypto.NewID(), UserID: user.ID, TokenHash: sum[:], DeviceName: cleanText(req.DeviceName, maxDeviceLen, "unknown"),
		CreatedAt: now.UnixMilli(), LastSeenAt: now.UnixMilli(), ExpiresAt: now.Add(sessionTTL).UnixMilli(),
		IP: ip, UserAgent: cleanText(r.UserAgent(), maxAgentLen, "unknown"),
	}
	if err := s.st.CreateSession(ctx, sess); err != nil {
		s.internal(w, r, err)
		return
	}
	s.audit(r, user.ID, "login_success", sess.DeviceName)
	res := api.LoginResponse{
		SessionToken: token, SessionID: sess.ID, ExpiresAt: sess.ExpiresAt,
		UserID: user.ID, KDF: user.KDF, WrappedVaultKey: user.WrappedVaultKey,
	}
	if req.Web {
		// Signing in again in the same browser replaces its session; retire the old one.
		if old, ok := s.cookieToken(r); ok {
			sum := sha256.Sum256([]byte(old))
			if prev, err := s.st.SessionByTokenHash(ctx, sum[:], now.UnixMilli()); err == nil {
				if _, err := s.st.DeleteSession(ctx, prev.UserID, prev.ID); err != nil {
					s.log.Error("retire replaced session", "err", err)
				}
			}
		}
		s.setCookie(w, r, token)
		res.SessionToken = ""
	}
	writeJSON(w, http.StatusOK, res)
}

// ---- authenticated endpoints ----

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request, a authed) {
	if _, err := s.st.DeleteSession(r.Context(), a.user.ID, a.session.ID); err != nil {
		s.internal(w, r, err)
		return
	}
	s.audit(r, a.user.ID, "logout", a.session.DeviceName)
	s.clearCookie(w, r)
	w.WriteHeader(http.StatusNoContent)
}

// handleSession returns what a client needs to unlock the vault it is signed in to.
func (s *Server) handleSession(w http.ResponseWriter, r *http.Request, a authed) {
	if token, ok := s.cookieToken(r); ok && r.Header.Get("Authorization") == "" {
		s.setCookie(w, r, token) // the session's lifetime slides, so the cookie's must too
	}
	writeJSON(w, http.StatusOK, api.SessionInfo{
		SessionID: a.session.ID, ExpiresAt: a.session.ExpiresAt, UserID: a.user.ID, Email: a.user.Email,
		KDF: a.user.KDF, WrappedVaultKey: a.user.WrappedVaultKey,
	})
}

func (s *Server) handleListSessions(w http.ResponseWriter, r *http.Request, a authed) {
	list, err := s.st.ListSessions(r.Context(), a.user.ID, s.now().UnixMilli())
	if err != nil {
		s.internal(w, r, err)
		return
	}
	out := api.SessionList{Sessions: make([]api.Session, 0, len(list))}
	for _, x := range list {
		out.Sessions = append(out.Sessions, api.Session{
			ID: x.ID, DeviceName: x.DeviceName, CreatedAt: x.CreatedAt, LastSeenAt: x.LastSeenAt,
			ExpiresAt: x.ExpiresAt, IP: x.IP, UserAgent: x.UserAgent, Current: x.ID == a.session.ID,
		})
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleRevokeSession(w http.ResponseWriter, r *http.Request, a authed) {
	ok, err := s.st.DeleteSession(r.Context(), a.user.ID, r.PathValue("id"))
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if !ok {
		fail(w, http.StatusNotFound, api.CodeNotFound, "session not found")
		return
	}
	s.audit(r, a.user.ID, "session_revoked", "")
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleRevokeAllSessions(w http.ResponseWriter, r *http.Request, a authed) {
	if err := s.st.DeleteAllSessions(r.Context(), a.user.ID); err != nil {
		s.internal(w, r, err)
		return
	}
	s.audit(r, a.user.ID, "all_sessions_revoked", "")
	s.clearCookie(w, r)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleSync(w http.ResponseWriter, r *http.Request, a authed) {
	since, ok := queryInt(r, "since", 0)
	if !ok || since < 0 {
		fail(w, http.StatusBadRequest, api.CodeBadRequest, "since must be a non-negative integer")
		return
	}
	items, latest, err := s.st.ItemsSince(r.Context(), a.user.ID, since)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	out := api.SyncResponse{LatestRev: latest, Items: make([]api.Item, 0, len(items)), BackupKeyNeeded: a.user.BackupKey == nil, Database: s.database}
	for i := range items {
		out.Items = append(out.Items, toAPIItem(&items[i]))
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleCreateItem(w http.ResponseWriter, r *http.Request, a authed) {
	var req api.CreateItemRequest
	if !decode(w, r, &req) {
		return
	}
	if !validNewItem(req) {
		fail(w, http.StatusBadRequest, api.CodeBadRequest, "invalid item ID, attachments or ciphertext size")
		return
	}
	it, err := s.st.CreateItem(r.Context(), a.user.ID, store.NewItem(req), s.now().UnixMilli())
	if err != nil {
		s.itemError(w, r, nil, err)
		return
	}
	writeJSON(w, http.StatusCreated, toAPIItem(it))
}

func validNewItem(x api.CreateItemRequest) bool {
	return vaultcrypto.ValidID(x.ID) && validBlob(x.Blob) && validAttachments(x.Attachments)
}

// handleCreateItems creates many items at once, as an import does.
func (s *Server) handleCreateItems(w http.ResponseWriter, r *http.Request, a authed) {
	var req api.CreateItemsRequest
	if !s.decodeBulk(w, r, &req) {
		return
	}
	if len(req.Items) == 0 || len(req.Items) > api.MaxBatchItems {
		fail(w, http.StatusBadRequest, api.CodeBadRequest, fmt.Sprintf("a batch holds 1 to %d items", api.MaxBatchItems))
		return
	}
	batch := make([]store.NewItem, len(req.Items))
	for i, x := range req.Items {
		if !validNewItem(x) {
			fail(w, http.StatusBadRequest, api.CodeBadRequest, "invalid item ID, attachments or ciphertext size")
			return
		}
		batch[i] = store.NewItem(x)
	}
	made, err := s.st.CreateItems(r.Context(), a.user.ID, batch, s.now().UnixMilli())
	if err != nil {
		s.itemError(w, r, nil, err)
		return
	}
	out := api.CreateItemsResponse{Items: make([]api.Item, len(made))}
	for i := range made {
		out.Items[i] = toAPIItem(&made[i])
		out.Items[i].Blob = nil // the client has it
	}
	s.audit(r, a.user.ID, "items_imported", strconv.Itoa(len(made)))
	writeJSON(w, http.StatusCreated, out)
}

func (s *Server) handleUpdateItem(w http.ResponseWriter, r *http.Request, a authed) {
	var req api.UpdateItemRequest
	if !decode(w, r, &req) {
		return
	}
	if !validBlob(req.Blob) || !validAttachments(req.Attachments) {
		fail(w, http.StatusBadRequest, api.CodeBadRequest, "invalid attachments or ciphertext size")
		return
	}
	it, err := s.st.UpdateItem(r.Context(), a.user.ID, r.PathValue("id"), req.Blob, req.Attachments, req.BaseRev, s.now().UnixMilli())
	if err != nil {
		s.itemError(w, r, it, err)
		return
	}
	writeJSON(w, http.StatusOK, toAPIItem(it))
}

// handleDeleteItem moves an item to the trash, or erases it when purge=1 is given.
func (s *Server) handleDeleteItem(w http.ResponseWriter, r *http.Request, a authed) {
	baseRev, ok := queryInt(r, "base_rev", -1)
	if !ok || baseRev < 0 {
		fail(w, http.StatusBadRequest, api.CodeBadRequest, "base_rev is required")
		return
	}
	op := s.st.TrashItem
	if r.URL.Query().Get("purge") == "1" {
		op = s.st.PurgeItem
	}
	it, err := op(r.Context(), a.user.ID, r.PathValue("id"), baseRev, s.now().UnixMilli())
	if err != nil {
		s.itemError(w, r, it, err)
		return
	}
	writeJSON(w, http.StatusOK, toAPIItem(it))
}

func (s *Server) handleRestoreItem(w http.ResponseWriter, r *http.Request, a authed) {
	var req api.RevRequest
	if !decode(w, r, &req) {
		return
	}
	it, err := s.st.RestoreItem(r.Context(), a.user.ID, r.PathValue("id"), req.BaseRev, s.now().UnixMilli())
	if err != nil {
		s.itemError(w, r, it, err)
		return
	}
	writeJSON(w, http.StatusOK, toAPIItem(it))
}

func confirmKey(userID string) string { return "password:" + userID }

// confirm checks the master password again before a sensitive change. A session alone,
// such as one left open on a borrowed computer, must not be enough for it.
func (s *Server) confirm(w http.ResponseWriter, r *http.Request, a authed, authKey []byte) bool {
	key := confirmKey(a.user.ID)
	if s.throttled(w, key) {
		return false
	}
	if subtle.ConstantTimeCompare(vaultcrypto.AuthHash(authKey), a.user.AuthHash) != 1 {
		s.limiter.fail(key)
		s.audit(r, a.user.ID, "confirmation_failed", "")
		fail(w, http.StatusUnauthorized, api.CodeUnauthorized, "the master password is wrong")
		return false
	}
	return true
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request, a authed) {
	var req api.ChangePasswordRequest
	if !decode(w, r, &req) || !s.confirm(w, r, a, req.CurrentAuthKey) {
		return
	}
	if !validAccount(a.user.ID, req.KDF, req.AuthKey, req.WrappedVaultKey) {
		fail(w, http.StatusBadRequest, api.CodeBadRequest, "malformed key material or KDF parameters")
		return
	}
	// The old backup key goes with the old password. A client that does not know about
	// backups leaves the new one out; then the next one that does will supply it.
	var backupKey []byte
	if len(req.BackupKey) > 0 {
		var ok bool
		if backupKey, ok = s.sealBackupKey(w, r, a.user.ID, req.BackupKey); !ok {
			return
		}
	}
	err := s.st.UpdateCredentials(r.Context(), a.user.ID, req.KDF, vaultcrypto.AuthHash(req.AuthKey),
		req.WrappedVaultKey, backupKey, s.now().UnixMilli(), a.session.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	s.limiter.reset(confirmKey(a.user.ID))
	s.audit(r, a.user.ID, "password_changed", "")
	if backupKey != nil {
		s.backup.Soon()
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleExported notes an export in the audit log.
func (s *Server) handleExported(w http.ResponseWriter, r *http.Request, a authed) {
	var req api.ExportedRequest
	if !decode(w, r, &req) {
		return
	}
	detail := "unencrypted"
	if req.Encrypted {
		detail = "encrypted"
	}
	s.audit(r, a.user.ID, "vault_exported", detail)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request, a authed) {
	limit, ok := queryInt(r, "limit", 50)
	if !ok || limit < 1 || limit > 500 {
		fail(w, http.StatusBadRequest, api.CodeBadRequest, "limit must be between 1 and 500")
		return
	}
	events, err := s.st.ListAudit(r.Context(), a.user.ID, int(limit))
	if err != nil {
		s.internal(w, r, err)
		return
	}
	out := api.AuditList{Events: make([]api.AuditEvent, 0, len(events))}
	for _, e := range events {
		out.Events = append(out.Events, api.AuditEvent{At: e.At, Type: e.Type, IP: e.IP, UserAgent: e.UserAgent, Detail: e.Detail})
	}
	writeJSON(w, http.StatusOK, out)
}

// ---- helpers ----

// throttled answers 429 and reports true if any of the keys is locked out.
func (s *Server) throttled(w http.ResponseWriter, keys ...string) bool {
	var wait time.Duration
	for _, k := range keys {
		wait = max(wait, s.limiter.retryAfter(k))
	}
	if wait <= 0 {
		return false
	}
	secs := int(wait/time.Second) + 1
	w.Header().Set("Retry-After", strconv.Itoa(secs))
	writeJSON(w, http.StatusTooManyRequests, api.Error{
		Code: api.CodeRateLimited, Message: "too many failed attempts; try again later", RetryAfter: secs,
	})
	return true
}

// event describes what a request did.
func (s *Server) event(r *http.Request, userID, typ, detail string) notify.Event {
	device, _ := r.Context().Value(deviceKey{}).(string)
	return notify.Event{Device: device, AuditEvent: store.AuditEvent{
		UserID: userID, Type: typ, At: s.now().UnixMilli(), IP: s.clientIP(r),
		UserAgent: cleanText(r.UserAgent(), maxAgentLen, "unknown"), Detail: detail,
	}}
}

// audit writes an event to the log, and lets the owner know if it is about the account and
// worth it. A client that hangs up right after a request cannot prevent either.
func (s *Server) audit(r *http.Request, userID, typ, detail string) {
	ctx, e := context.WithoutCancel(r.Context()), s.event(r, userID, typ, detail)
	if err := s.st.AddAudit(ctx, e.AuditEvent); err != nil {
		s.log.Error("write audit event", "type", typ, "err", err)
	}
	if userID != "" {
		s.notify.Tell(ctx, e)
	}
}

func (s *Server) itemError(w http.ResponseWriter, r *http.Request, current *store.Item, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		fail(w, http.StatusNotFound, api.CodeNotFound, "item not found")
	case errors.Is(err, store.ErrExists):
		fail(w, http.StatusConflict, api.CodeExists, "an item with this ID already exists")
	case errors.Is(err, store.ErrTrashed):
		fail(w, http.StatusConflict, api.CodeTrashed, "item is in the trash; restore it first")
	case errors.Is(err, store.ErrNoAttachment):
		fail(w, http.StatusConflict, api.CodeAttachmentMissing, "an attachment of the item has not arrived, or belongs to another item")
	case errors.Is(err, store.ErrConflict):
		e := api.Error{Code: api.CodeConflict, Message: "item was changed elsewhere; sync and try again"}
		if current != nil {
			it := toAPIItem(current)
			e.Item = &it
		}
		writeJSON(w, http.StatusConflict, e)
	default:
		s.internal(w, r, err)
	}
}

func (s *Server) internal(w http.ResponseWriter, r *http.Request, err error) {
	s.log.Error("request failed", "path", r.URL.Path, "err", err)
	fail(w, http.StatusInternalServerError, api.CodeInternal, "internal error")
}

// clientIP returns the address used for throttling and the audit log.
func (s *Server) clientIP(r *http.Request) string {
	if s.trustProxy {
		// The rightmost entry is the one our own proxy appended.
		parts := strings.Split(r.Header.Get("X-Forwarded-For"), ",")
		if ip := net.ParseIP(strings.TrimSpace(parts[len(parts)-1])); ip != nil {
			return ip.String()
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func toAPIItem(it *store.Item) api.Item {
	return api.Item{
		ID: it.ID, Rev: it.Rev, Blob: it.Blob, CreatedAt: it.CreatedAt, UpdatedAt: it.UpdatedAt,
		DeletedAt: it.DeletedAt, Purged: it.PurgedAt != nil,
	}
}

func validBlob(b []byte) bool {
	return len(b) >= vaultcrypto.Overhead && len(b) <= api.MaxBlobSize
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, api.Error{Code: code, Message: message})
}

// decode reads a bounded JSON body into v and answers 400 if it cannot.
func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	return decodeUpTo(w, r, v, api.MaxRequestSize)
}

// decodeFirst is decodeBulk for a body that goes on with something else after its first
// line. It returns the rest.
func (s *Server) decodeFirst(w http.ResponseWriter, r *http.Request, v any) (*bufio.Reader, bool) {
	s.unhurried(w)
	body := bufio.NewReader(r.Body)
	line, err := readLine(body, api.MaxBulkSize)
	if err != nil {
		fail(w, http.StatusBadRequest, api.CodeBadRequest, "malformed or oversized JSON body")
		return nil, false
	}
	return body, decodeJSON(w, bytes.NewReader(line), v)
}

// readLine reads a line of limited length, or what is left at the end.
func readLine(r *bufio.Reader, limit int) ([]byte, error) {
	var line []byte
	for {
		part, err := r.ReadSlice('\n')
		if line = append(line, part...); len(line) > limit {
			return nil, errors.New("the line is too long")
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(err, io.EOF) {
			err = nil
		}
		return line, err
	}
}

// decodeBulk is decode for the few requests that carry a whole vault. They may be larger
// and take longer to arrive.
func (s *Server) decodeBulk(w http.ResponseWriter, r *http.Request, v any) bool {
	s.unhurried(w)
	return decodeUpTo(w, r, v, api.MaxBulkSize)
}

// unhurried gives a request the time to move a lot of data, or to wait for other services.
func (s *Server) unhurried(w http.ResponseWriter) {
	rc := http.NewResponseController(w)
	rc.SetReadDeadline(time.Now().Add(slowRequest))
	rc.SetWriteDeadline(time.Now().Add(slowRequest))
}

func decodeUpTo(w http.ResponseWriter, r *http.Request, v any, limit int64) bool {
	return decodeJSON(w, http.MaxBytesReader(w, r.Body, limit), v)
}

func decodeJSON(w http.ResponseWriter, body io.Reader, v any) bool {
	dec := json.NewDecoder(body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		fail(w, http.StatusBadRequest, api.CodeBadRequest, "malformed or oversized JSON body")
		return false
	}
	return true
}

func queryInt(r *http.Request, name string, fallback int64) (int64, bool) {
	raw := r.URL.Query().Get(name)
	if raw == "" {
		return fallback, true
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	return n, err == nil
}

// normalizeEmail lower-cases and trims an address and applies a loose sanity check.
// The address is only an account name; notifications have settings of their own.
func normalizeEmail(raw string) (string, bool) {
	e := strings.ToLower(strings.TrimSpace(raw))
	at := strings.IndexByte(e, '@')
	if len(e) > maxEmailLen || at < 1 || at != strings.LastIndexByte(e, '@') || at == len(e)-1 {
		return "", false
	}
	for _, c := range e {
		if c <= ' ' || c == 0x7f {
			return "", false
		}
	}
	return e, true
}

// cleanText makes client-supplied labels safe to store and show: valid UTF-8, no
// control characters, bounded length.
func cleanText(raw string, limit int, fallback string) string {
	var b strings.Builder
	for _, c := range strings.ToValidUTF8(raw, "") {
		if c < ' ' || c == 0x7f {
			continue
		}
		if b.Len()+utf8.RuneLen(c) > limit {
			break
		}
		b.WriteRune(c)
	}
	if out := strings.TrimSpace(b.String()); out != "" {
		return out
	}
	return fallback
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

func randomToken() string {
	return base64.RawURLEncoding.EncodeToString(randomBytes(32))
}
