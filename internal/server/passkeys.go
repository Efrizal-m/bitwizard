package server

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Efrizal-m/bitwizard/internal/api"
	"github.com/Efrizal-m/bitwizard/internal/store"
	"github.com/Efrizal-m/bitwizard/internal/vaultcrypto"
	"github.com/Efrizal-m/bitwizard/internal/webauthn"
)

const (
	passkeyPatience  = 5 * time.Minute // for the owner to find the device and approve
	maxOpenRequests  = 1000
	signInCodeFor    = 5 * time.Minute
	signInCodeDigits = 8
)

// requests remembers what the browsers were asked to have a passkey do. Every answer counts
// once, and only for what it was asked for. A restart of the server forgets them all.
type requests struct {
	mu   sync.Mutex
	now  func() time.Time
	open map[string]request // by challenge, in the form that browsers return it in
}

type request struct {
	purpose string
	until   time.Time
}

// What a passkey can be asked for. An answer for one of these is no good for the others.
func toSignIn(userID string) string    { return "sign in:" + userID }
func toChange(sessionID string) string { return "change:" + sessionID }
func toAdd(sessionID string) string    { return "add:" + sessionID }

// add returns the challenge for a new request.
func (q *requests) add(purpose string) []byte {
	q.mu.Lock()
	defer q.mu.Unlock()
	now := q.now()
	maps.DeleteFunc(q.open, func(_ string, r request) bool { return !r.until.After(now) })
	if len(q.open) >= maxOpenRequests { // nobody gets here without the master password or a session
		clear(q.open)
	}
	challenge := randomBytes(32)
	q.open[base64.RawURLEncoding.EncodeToString(challenge)] = request{purpose: purpose, until: now.Add(passkeyPatience)}
	return challenge
}

// take closes a request, and reports whether it was open and for this purpose.
func (q *requests) take(challenge, purpose string) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	r, ok := q.open[challenge]
	delete(q.open, challenge)
	return ok && r.purpose == purpose && r.until.After(q.now())
}

func (q *requests) forget() {
	q.mu.Lock()
	defer q.mu.Unlock()
	clear(q.open)
}

// signInCode is the last api.SignInCode, for as long as it is good.
type signInCode struct {
	mu     sync.Mutex
	now    func() time.Time
	userID string
	digits string
	until  time.Time
}

func (c *signInCode) renew(userID string) (digits string, until time.Time) {
	n, _ := rand.Int(rand.Reader, big.NewInt(1e8)) // it cannot fail
	c.mu.Lock()
	defer c.mu.Unlock()
	c.userID, c.digits, c.until = userID, fmt.Sprintf("%0*d", signInCodeDigits, n), c.now().Add(signInCodeFor)
	return c.digits, c.until
}

func (c *signInCode) take(userID, digits string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.digits == "" || c.userID != userID || !c.until.After(c.now()) || subtle.ConstantTimeCompare([]byte(c.digits), []byte(digits)) != 1 {
		return false
	}
	c.digits = ""
	return true
}

func (c *signInCode) forget() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.digits = ""
}

// origin returns the address of the page that has sent a request, which must not be a GET.
// Browsers always tell. A client that lies only gets a passkey that no page can use.
func origin(r *http.Request) string { return r.Header.Get("Origin") }

// at returns the passkeys that work on pages of an origin, for the browser.
func at(origin string, passkeys []store.Passkey) []api.PasskeyRef {
	refs := []api.PasskeyRef{}
	for _, p := range passkeys {
		if p.Origin == origin {
			refs = append(refs, api.PasskeyRef{ID: p.CredentialID, Transports: p.Transports})
		}
	}
	return refs
}

// askPasskey asks for an answer from one of the passkeys that work on the page. It returns nil
// if there are none.
func (s *Server) askPasskey(r *http.Request, passkeys []store.Passkey, purpose string) *api.PasskeyRequest {
	refs := at(origin(r), passkeys)
	if len(refs) == 0 {
		return nil
	}
	return &api.PasskeyRequest{Challenge: s.asked.add(purpose), Passkeys: refs}
}

// checkPasskey verifies an answer from a passkey. It returns the code of what is wrong with it,
// or "" if nothing is.
func (s *Server) checkPasskey(r *http.Request, userID string, passkeys []store.Passkey, answer *api.PasskeyAnswer, purpose string) (string, error) {
	challenge := webauthn.Challenge(answer.ClientData)
	if !s.asked.take(challenge, purpose) {
		return api.CodePasskeyExpired, nil
	}
	i := slices.IndexFunc(passkeys, func(p store.Passkey) bool { return bytes.Equal(p.CredentialID, answer.ID) })
	if i < 0 {
		s.log.Info("passkey refused: it is not registered here")
		return api.CodePasskeyInvalid, nil
	}
	p := passkeys[i]
	count, err := webauthn.Assertion{
		ClientData: answer.ClientData, AuthenticatorData: answer.AuthenticatorData, Signature: answer.Signature,
	}.Verify(challenge, p.Origin, p.PublicKey)
	if err != nil {
		s.log.Info("passkey refused", "err", err)
		return api.CodePasskeyInvalid, nil
	}
	ok, err := s.st.UsePasskey(r.Context(), userID, p.ID, int64(count), s.now().UnixMilli())
	if err == nil && !ok {
		s.log.Warn("passkey refused: it has counted fewer signatures than before, so there may be two of it", "name", p.Name)
		return api.CodePasskeyInvalid, nil
	}
	return "", err
}

// handleAskPasskey asks for a passkey as the second factor for a change to two-factor sign-in.
func (s *Server) handleAskPasskey(w http.ResponseWriter, r *http.Request, a authed) {
	passkeys, err := s.st.Passkeys(r.Context(), a.user.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	ask := s.askPasskey(r, passkeys, toChange(a.session.ID))
	if ask == nil {
		fail(w, http.StatusConflict, api.CodeTOTPState, "there is no passkey for this address")
		return
	}
	writeJSON(w, http.StatusOK, ask)
}

// handleNewPasskey is the first step of adding a passkey: it checks who asks, and tells the
// browser what to make.
func (s *Server) handleNewPasskey(w http.ResponseWriter, r *http.Request, a authed) {
	var req api.TwoFactorRequest
	if !decode(w, r, &req) || !s.confirm(w, r, a, req.AuthKey) {
		return
	}
	if _, ok := webauthn.RPID(origin(r)); !ok {
		fail(w, http.StatusBadRequest, api.CodePasskeyAddress, "passkeys need HTTPS and an address with a name")
		return
	}
	f, ok := s.factorsOf(w, r, a.user)
	if !ok {
		return
	}
	if len(f.passkeys) >= api.MaxPasskeys {
		fail(w, http.StatusConflict, api.CodePasskeyLimit, "there is no room for another passkey")
		return
	}
	if !s.prove(w, r, a, f, req.SecondFactor) {
		return
	}
	writeJSON(w, http.StatusOK, api.NewPasskeyRequest{
		Challenge: s.asked.add(toAdd(a.session.ID)), Algorithms: webauthn.Algorithms,
		UserID: []byte(a.user.ID), UserName: a.user.Email, Exclude: at(origin(r), f.passkeys),
	})
}

var transport = regexp.MustCompile(`^[a-z-]{1,20}$`)

// handleAddPasskey is the second step. The first one has checked who asks, and its challenge
// is only known to the same session.
func (s *Server) handleAddPasskey(w http.ResponseWriter, r *http.Request, a authed) {
	var req api.AddPasskeyRequest
	if !decode(w, r, &req) {
		return
	}
	challenge := webauthn.Challenge(req.ClientData)
	if !s.asked.take(challenge, toAdd(a.session.ID)) {
		fail(w, http.StatusConflict, api.CodePasskeyExpired, factorProblems[api.CodePasskeyExpired])
		return
	}
	made, err := webauthn.Registration{ClientData: req.ClientData, Attestation: req.Attestation}.Verify(challenge, origin(r))
	if err != nil {
		s.log.Info("new passkey refused", "err", err)
		fail(w, http.StatusBadRequest, api.CodePasskeyInvalid, "the new passkey cannot be used")
		return
	}
	var ways []string
	for _, way := range req.Transports {
		if len(ways) < 8 && transport.MatchString(way) {
			ways = append(ways, way)
		}
	}
	now := s.now().UnixMilli()
	p := store.Passkey{
		ID: vaultcrypto.NewID(), CredentialID: made.ID, PublicKey: made.PublicKey, Origin: origin(r), Transports: ways,
		Name: cleanText(req.Name, maxDeviceLen, "Passkey"), SignCount: int64(made.SignCount), CreatedAt: now,
	}
	codes, hashes := newRecoveryCodes()
	first, err := s.st.AddPasskey(r.Context(), a.user.ID, p, hashes, now)
	if errors.Is(err, store.ErrExists) {
		fail(w, http.StatusConflict, api.CodeExists, "this passkey is registered already")
		return
	}
	if err != nil {
		s.internal(w, r, err)
		return
	}
	s.added(w, r, a, first, codes, "passkey_added", p.Name)
}

func (s *Server) handleRemovePasskey(w http.ResponseWriter, r *http.Request, a authed) {
	var req api.RemovePasskeyRequest
	if !decode(w, r, &req) || !s.confirm(w, r, a, req.AuthKey) {
		return
	}
	f, ok := s.factorsOf(w, r, a.user)
	if !ok {
		return
	}
	i := slices.IndexFunc(f.passkeys, func(p store.Passkey) bool { return p.ID == req.ID })
	if i < 0 {
		fail(w, http.StatusConflict, api.CodeTOTPState, "there is no such passkey")
		return
	}
	if !s.prove(w, r, a, f, req.SecondFactor) {
		return
	}
	left, err := s.st.RemovePasskey(r.Context(), a.user.ID, req.ID, s.now().UnixMilli())
	s.removed(w, r, a, left, err, "passkey_removed", f.passkeys[i].Name)
}

// handleSignInCode makes a code out of a passkey, for a place where that cannot be used. A code
// is not turned into another one, because it could then be kept alive for ever.
func (s *Server) handleSignInCode(w http.ResponseWriter, r *http.Request, a authed) {
	var req api.TwoFactorRequest
	if !decode(w, r, &req) || !s.confirm(w, r, a, req.AuthKey) {
		return
	}
	f, ok := s.factorsOf(w, r, a.user)
	if !ok {
		return
	}
	if req.Passkey == nil || len(f.passkeys) == 0 {
		fail(w, http.StatusConflict, api.CodeTOTPState, "this takes a passkey")
		return
	}
	if !s.prove(w, r, a, f, req.SecondFactor) {
		return
	}
	digits, until := s.code.renew(a.user.ID)
	s.audit(r, a.user.ID, "sign_in_code_created", "")
	writeJSON(w, http.StatusOK, api.SignInCode{Code: strings.Join([]string{digits[:4], digits[4:]}, " "), ExpiresAt: until.UnixMilli()})
}
