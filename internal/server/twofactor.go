package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"net/http"
	"strings"

	"github.com/Efrizal-m/bitwizard/internal/api"
	"github.com/Efrizal-m/bitwizard/internal/keyring"
	"github.com/Efrizal-m/bitwizard/internal/store"
	"github.com/Efrizal-m/bitwizard/internal/totp"
)

const (
	recoveryCodes     = 8
	recoveryCodeChars = 16 // of five bits each

	// Crockford's base32 alphabet has no letters that look like digits.
	recoveryAlphabet = "0123456789abcdefghjkmnpqrstvwxyz"
)

// newRecoveryCodes returns a set of codes as shown to the user, and their hashes. The
// codes are random enough for a plain hash to protect them.
func newRecoveryCodes() (codes []string, hashes [][]byte) {
	for range recoveryCodes {
		raw := make([]byte, recoveryCodeChars)
		rand.Read(raw)
		var b strings.Builder
		for i, c := range raw {
			if i > 0 && i%4 == 0 {
				b.WriteByte('-')
			}
			b.WriteByte(recoveryAlphabet[c%32])
		}
		codes = append(codes, b.String())
		hashes = append(hashes, recoveryHash(b.String()))
	}
	return codes, hashes
}

// recoveryHash hashes a code as typed: case, separators and the letters that Crockford's
// alphabet leaves out because they look like digits do not matter.
func recoveryHash(code string) []byte {
	code = strings.NewReplacer("-", "", " ", "", "o", "0", "i", "1", "l", "1").Replace(strings.ToLower(code))
	sum := sha256.Sum256([]byte("bitwizard/v1/recovery-code\x00" + code))
	return sum[:]
}

// factors is what an account has as its second factor. Two-factor sign-in is on if there is any.
type factors struct {
	app      bool
	passkeys []store.Passkey
}

func (f factors) any() bool { return f.app || len(f.passkeys) > 0 }

func (s *Server) factors(ctx context.Context, user *store.User) (factors, error) {
	passkeys, err := s.st.Passkeys(ctx, user.ID)
	return factors{app: user.TOTPSecret != nil, passkeys: passkeys}, err
}

// factorsOf is factors for a handler. If it reports false, it has answered the request.
func (s *Server) factorsOf(w http.ResponseWriter, r *http.Request, user *store.User) (factors, bool) {
	f, err := s.factors(r.Context(), user)
	if err != nil {
		s.internal(w, r, err)
	}
	return f, err == nil
}

// factorProblems words the codes that checkFactor returns.
var factorProblems = map[string]string{
	api.CodeTOTPInvalid:    "wrong code, or one that was used before",
	api.CodePasskeyInvalid: "the passkey is not the right one, or its answer is wrong",
	api.CodePasskeyExpired: "the passkey was not asked for, or too long ago; try again",
}

// checkFactor verifies a second factor and uses it up. It returns the code of what is wrong
// with it, or "" if nothing is. purpose is what a passkey has to have been asked for.
func (s *Server) checkFactor(r *http.Request, user *store.User, f factors, given api.SecondFactor, purpose string) (string, error) {
	if given.Passkey != nil {
		return s.checkPasskey(r, user.ID, f.passkeys, given.Passkey, purpose)
	}
	ok, err := s.checkCode(r.Context(), r, user, given.Code)
	if err != nil || ok {
		return "", err
	}
	return api.CodeTOTPInvalid, nil
}

// refuseFactor answers a request whose second factor is not right, and counts that as a failure
// under these keys. An answer that comes too late is no attempt to break in.
func (s *Server) refuseFactor(w http.ResponseWriter, r *http.Request, userID, code string, keys ...string) {
	if code != api.CodePasskeyExpired {
		for _, key := range keys {
			s.limiter.fail(key)
		}
		s.audit(r, userID, "two_factor_failed", "")
	}
	fail(w, http.StatusUnauthorized, code, factorProblems[code])
}

// checkCode verifies and spends a code: one from the authenticator app, a recovery code, or one
// that was made with a passkey.
func (s *Server) checkCode(ctx context.Context, r *http.Request, user *store.User, code string) (bool, error) {
	digits := strings.ReplaceAll(code, " ", "")
	switch {
	case strings.Trim(digits, "0123456789") != "":
	case len(digits) == signInCodeDigits:
		ok := s.code.take(user.ID, digits)
		if ok {
			s.audit(r, user.ID, "sign_in_code_used", "")
		}
		return ok, nil
	case len(digits) == 6:
		return s.checkAppCode(ctx, user, digits)
	}
	ok, err := s.st.UseRecoveryCode(ctx, user.ID, recoveryHash(code), s.now().UnixMilli())
	if ok {
		s.audit(r, user.ID, "recovery_code_used", "")
	}
	return ok, err
}

func (s *Server) checkAppCode(ctx context.Context, user *store.User, digits string) (bool, error) {
	if user.TOTPSecret == nil {
		return false, nil
	}
	secret, err := s.ring.Open(keyring.TOTP(user.ID), user.TOTPSecret)
	if err != nil {
		s.log.Error("two-factor codes cannot be checked; sign in with a recovery code, or run `bitwizardd disable-2fa` on the server")
		return false, err
	}
	step, ok := totp.Check(secret, digits, s.now())
	if !ok {
		return false, nil
	}
	return s.st.UseTOTPStep(ctx, user.ID, step)
}

func (s *Server) handleTwoFactorStatus(w http.ResponseWriter, r *http.Request, a authed) {
	f, ok := s.factorsOf(w, r, a.user)
	if !ok {
		return
	}
	left, err := s.st.CountRecoveryCodes(r.Context(), a.user.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	out := api.TwoFactorStatus{Enabled: f.any(), RecoveryCodesLeft: left, App: f.app, Passkeys: []api.Passkey{}}
	for _, p := range f.passkeys {
		x := api.Passkey{ID: p.ID, Name: p.Name, Origin: p.Origin, CreatedAt: p.CreatedAt}
		if p.UsedAt != nil {
			x.UsedAt = *p.UsedAt
		}
		out.Passkeys = append(out.Passkeys, x)
	}
	writeJSON(w, http.StatusOK, out)
}

// prove checks the second factor for a change to two-factor sign-in, if the account has any.
// The master password has been checked before. Everything else that can be wrong with a request
// comes first too, because a recovery code is gone once it has been looked at.
func (s *Server) prove(w http.ResponseWriter, r *http.Request, a authed, f factors, given api.SecondFactor) bool {
	if !f.any() {
		return true
	}
	if given.Code == "" && given.Passkey == nil {
		fail(w, http.StatusConflict, api.CodeTOTPState, "this takes a second factor, because the account has one")
		return false
	}
	problem, err := s.checkFactor(r, a.user, f, given, toChange(a.session.ID))
	if err != nil {
		s.internal(w, r, err)
		return false
	}
	if problem != "" {
		s.refuseFactor(w, r, a.user.ID, problem, confirmKey(a.user.ID))
		return false
	}
	return true
}

// startOver puts an end to whatever was begun with the factors as they were before a change. A
// code made with a passkey must not outlive it, and a passkey that was asked for while there
// was no second factor must not get in once there is one.
func (s *Server) startOver() {
	s.asked.forget()
	s.code.forget()
}

// added ends a request that has added a factor. The first one comes with recovery codes.
func (s *Server) added(w http.ResponseWriter, r *http.Request, a authed, first bool, codes []string, event, name string) {
	s.startOver()
	if first {
		event = "two_factor_enabled"
	} else {
		codes = []string{}
	}
	s.audit(r, a.user.ID, event, name)
	writeJSON(w, http.StatusOK, api.RecoveryCodes{Codes: codes})
}

// removed ends a request that has removed a factor, or has failed to.
func (s *Server) removed(w http.ResponseWriter, r *http.Request, a authed, left bool, err error, event, name string) {
	if err != nil {
		s.internal(w, r, err)
		return
	}
	s.startOver()
	if !left {
		event = "two_factor_disabled"
	}
	s.audit(r, a.user.ID, event, name)
	w.WriteHeader(http.StatusNoContent)
}

// handleEnableTwoFactor adds an authenticator app.
func (s *Server) handleEnableTwoFactor(w http.ResponseWriter, r *http.Request, a authed) {
	var req api.EnableTwoFactorRequest
	if !decode(w, r, &req) || !s.confirm(w, r, a, req.AuthKey) {
		return
	}
	f, ok := s.factorsOf(w, r, a.user)
	if !ok {
		return
	}
	if f.app {
		fail(w, http.StatusConflict, api.CodeTOTPState, "there is an authenticator app already")
		return
	}
	if len(req.Secret) < totp.MinSecretSize || len(req.Secret) > 64 {
		fail(w, http.StatusBadRequest, api.CodeBadRequest, "the secret has the wrong size")
		return
	}
	step, ok := totp.Check(req.Secret, strings.ReplaceAll(req.Code, " ", ""), s.now())
	if !ok {
		fail(w, http.StatusUnauthorized, api.CodeTOTPInvalid, "the code does not fit the secret")
		return
	}
	if !s.prove(w, r, a, f, req.Proof) {
		return
	}
	sealed, err := s.ring.Seal(keyring.TOTP(a.user.ID), req.Secret)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	codes, hashes := newRecoveryCodes()
	first, err := s.st.EnableTOTP(r.Context(), a.user.ID, sealed, step, hashes, s.now().UnixMilli())
	if err != nil {
		s.internal(w, r, err)
		return
	}
	s.added(w, r, a, first, codes, "authenticator_added", "")
}

// changeTwoFactor reads a request to change two-factor sign-in and checks both factors.
func (s *Server) changeTwoFactor(w http.ResponseWriter, r *http.Request, a authed, possible func(factors) bool) bool {
	var req api.TwoFactorRequest
	if !decode(w, r, &req) || !s.confirm(w, r, a, req.AuthKey) {
		return false
	}
	f, ok := s.factorsOf(w, r, a.user)
	if !ok {
		return false
	}
	if !possible(f) {
		fail(w, http.StatusConflict, api.CodeTOTPState, "two-factor sign-in is not on, or not like this")
		return false
	}
	return s.prove(w, r, a, f, req.SecondFactor)
}

func (s *Server) handleRemoveApp(w http.ResponseWriter, r *http.Request, a authed) {
	if !s.changeTwoFactor(w, r, a, func(f factors) bool { return f.app }) {
		return
	}
	left, err := s.st.RemoveTOTP(r.Context(), a.user.ID, s.now().UnixMilli())
	s.removed(w, r, a, left, err, "authenticator_removed", "")
}

func (s *Server) handleDisableTwoFactor(w http.ResponseWriter, r *http.Request, a authed) {
	if !s.changeTwoFactor(w, r, a, factors.any) {
		return
	}
	s.removed(w, r, a, false, s.st.DisableTwoFactor(r.Context(), a.user.ID, s.now().UnixMilli()), "", "")
}

func (s *Server) handleNewRecoveryCodes(w http.ResponseWriter, r *http.Request, a authed) {
	if !s.changeTwoFactor(w, r, a, factors.any) {
		return
	}
	codes, hashes := newRecoveryCodes()
	if err := s.st.ReplaceRecoveryCodes(r.Context(), a.user.ID, hashes, s.now().UnixMilli()); err != nil {
		s.internal(w, r, err)
		return
	}
	s.audit(r, a.user.ID, "recovery_codes_replaced", "")
	writeJSON(w, http.StatusOK, api.RecoveryCodes{Codes: codes})
}
