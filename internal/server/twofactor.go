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

// checkCode verifies and spends a two-factor code or a recovery code.
func (s *Server) checkCode(ctx context.Context, r *http.Request, user *store.User, code string) (bool, error) {
	digits := strings.ReplaceAll(code, " ", "")
	if len(digits) != 6 || strings.Trim(digits, "0123456789") != "" {
		ok, err := s.st.UseRecoveryCode(ctx, user.ID, recoveryHash(code), s.now().UnixMilli())
		if ok {
			s.audit(r, user.ID, "recovery_code_used", "")
		}
		return ok, err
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
	left, err := s.st.CountRecoveryCodes(r.Context(), a.user.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, api.TwoFactorStatus{Enabled: a.user.TOTPSecret != nil, RecoveryCodesLeft: left})
}

func (s *Server) handleEnableTwoFactor(w http.ResponseWriter, r *http.Request, a authed) {
	var req api.EnableTwoFactorRequest
	if !decode(w, r, &req) || !s.confirm(w, r, a, req.AuthKey) {
		return
	}
	if a.user.TOTPSecret != nil {
		fail(w, http.StatusConflict, api.CodeTOTPState, "two-factor sign-in is already on")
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
	sealed, err := s.ring.Seal(keyring.TOTP(a.user.ID), req.Secret)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	codes, hashes := newRecoveryCodes()
	if err := s.st.EnableTOTP(r.Context(), a.user.ID, sealed, step, hashes, s.now().UnixMilli()); err != nil {
		s.internal(w, r, err)
		return
	}
	s.audit(r, a.user.ID, "two_factor_enabled", "")
	writeJSON(w, http.StatusOK, api.RecoveryCodes{Codes: codes})
}

// changeTwoFactor reads a request to change two-factor sign-in and checks both factors.
func (s *Server) changeTwoFactor(w http.ResponseWriter, r *http.Request, a authed) bool {
	var req api.TwoFactorRequest
	if !decode(w, r, &req) || !s.confirm(w, r, a, req.AuthKey) {
		return false
	}
	if a.user.TOTPSecret == nil {
		fail(w, http.StatusConflict, api.CodeTOTPState, "two-factor sign-in is not on")
		return false
	}
	ok, err := s.checkCode(r.Context(), r, a.user, req.Code)
	if err != nil {
		s.internal(w, r, err)
		return false
	}
	if !ok {
		s.limiter.fail(confirmKey(a.user.ID))
		s.audit(r, a.user.ID, "two_factor_failed", "")
		fail(w, http.StatusUnauthorized, api.CodeTOTPInvalid, "wrong code, or one that was used before")
		return false
	}
	return true
}

func (s *Server) handleDisableTwoFactor(w http.ResponseWriter, r *http.Request, a authed) {
	if !s.changeTwoFactor(w, r, a) {
		return
	}
	if err := s.st.DisableTOTP(r.Context(), a.user.ID, s.now().UnixMilli()); err != nil {
		s.internal(w, r, err)
		return
	}
	s.audit(r, a.user.ID, "two_factor_disabled", "")
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleNewRecoveryCodes(w http.ResponseWriter, r *http.Request, a authed) {
	if !s.changeTwoFactor(w, r, a) {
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
