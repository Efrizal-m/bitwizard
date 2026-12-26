package server

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Efrizal-m/bitwizard/internal/api"
	"github.com/Efrizal-m/bitwizard/internal/backup"
	"github.com/Efrizal-m/bitwizard/internal/keyring"
	"github.com/Efrizal-m/bitwizard/internal/store"
	"github.com/Efrizal-m/bitwizard/internal/totp"
	"github.com/Efrizal-m/bitwizard/internal/vaultcrypto"
	"github.com/Efrizal-m/bitwizard/internal/webauthn"
)

// slowRequest is how long requests may take that move a whole vault or talk to Google. The
// largest are backups with many attachments, and not every line is fast.
const slowRequest = 30 * time.Minute

func (s *Server) handleBackupStatus(w http.ResponseWriter, r *http.Request, a authed) {
	status, err := s.backup.Status(r.Context())
	if err != nil {
		s.internal(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, status)
}

// handleBackupNow makes a backup and answers with the new status, which also tells
// whether it worked.
func (s *Server) handleBackupNow(w http.ResponseWriter, r *http.Request, a authed) {
	s.unhurried(w)
	// A client that loses patience must not leave a backup half done.
	s.backup.Run(context.WithoutCancel(r.Context()))
	s.handleBackupStatus(w, r, a)
}

// handleLatestBackup hands out the newest backup: as the file that it is or, for clients
// from before there were attachments, inside of JSON.
func (s *Server) handleLatestBackup(w http.ResponseWriter, r *http.Request, a authed) {
	name, file, err := s.backup.Latest()
	if errors.Is(err, backup.ErrNone) {
		fail(w, http.StatusNotFound, api.CodeNotFound, "there is no backup yet")
		return
	}
	if err != nil {
		s.internal(w, r, err)
		return
	}
	defer file.Close()
	s.unhurried(w)
	s.audit(r, a.user.ID, "backup_downloaded", "")
	if !strings.HasSuffix(r.URL.Path, "/file") {
		content, err := io.ReadAll(file)
		if err != nil {
			s.internal(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, api.BackupFile{Name: name, Content: string(content)})
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	if info, err := file.Stat(); err == nil {
		w.Header().Set("Content-Length", strconv.FormatInt(info.Size(), 10))
	}
	io.Copy(w, file)
}

func (s *Server) handleSetBackupKey(w http.ResponseWriter, r *http.Request, a authed) {
	var req api.BackupKeyRequest
	if !decode(w, r, &req) || !s.confirm(w, r, a, req.AuthKey) {
		return
	}
	sealed, ok := s.sealBackupKey(w, r, a.user.ID, req.BackupKey)
	if !ok {
		return
	}
	if err := s.st.SetBackupKey(r.Context(), a.user.ID, sealed); err != nil {
		s.internal(w, r, err)
		return
	}
	s.backup.Soon()
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) sealBackupKey(w http.ResponseWriter, r *http.Request, userID string, key []byte) ([]byte, bool) {
	if len(key) != vaultcrypto.KeySize {
		fail(w, http.StatusBadRequest, api.CodeBadRequest, "malformed key material")
		return nil, false
	}
	sealed, err := s.ring.Seal(keyring.BackupKey(userID), key)
	if err != nil {
		s.internal(w, r, err)
		return nil, false
	}
	return sealed, true
}

func (s *Server) handleConnectDrive(w http.ResponseWriter, r *http.Request, a authed) {
	var req api.ConnectDriveRequest
	if !decode(w, r, &req) || !s.confirm(w, r, a, req.AuthKey) {
		return
	}
	id, secret := strings.TrimSpace(req.ClientID), strings.TrimSpace(req.ClientSecret)
	if id == "" || secret == "" || len(id) > 500 || len(secret) > 500 {
		fail(w, http.StatusBadRequest, api.CodeBadRequest, "client ID and client secret are required")
		return
	}
	code, err := s.backup.ConnectDrive(r.Context(), id, secret)
	var p *backup.Problem
	if errors.As(err, &p) {
		fail(w, http.StatusBadGateway, p.Code, p.Error())
		return
	}
	if err != nil {
		s.internal(w, r, err)
		return
	}
	s.audit(r, a.user.ID, "drive_connecting", "")
	writeJSON(w, http.StatusOK, code)
}

func (s *Server) handleDisconnectDrive(w http.ResponseWriter, r *http.Request, a authed) {
	var req api.AuthKeyRequest
	if !decode(w, r, &req) || !s.confirm(w, r, a, req.AuthKey) {
		return
	}
	s.unhurried(w) // it waits for a running backup
	if err := s.backup.DisconnectDrive(context.WithoutCancel(r.Context())); err != nil {
		s.internal(w, r, err)
		return
	}
	s.audit(r, a.user.ID, "drive_disconnected", "")
	w.WriteHeader(http.StatusNoContent)
}

// handleRecover fills an empty server from a backup that a client has decrypted.
func (s *Server) handleRecover(w http.ResponseWriter, r *http.Request) {
	// Once there is an account, do not even read the request, which may be large.
	if _, err := s.st.GetMeta(r.Context(), metaSetupToken); errors.Is(err, store.ErrNotFound) {
		fail(w, http.StatusConflict, api.CodeInitialized, "this server already has an account")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, api.MaxBulkSize+2*api.MaxAttachmentTotal)
	// Whatever is wrong, a browser only hears of it once it has sent everything.
	defer io.Copy(io.Discard, r.Body)
	var req api.RecoverRequest
	files, ok := s.decodeFirst(w, r, &req)
	if !ok || !s.checkSetupToken(w, r, req.SetupToken) {
		return
	}
	if err := checkSnapshot(&req.Snapshot); err != nil {
		fail(w, http.StatusBadRequest, api.CodeBadRequest, "unusable backup: "+err.Error())
		return
	}
	err := s.backup.Recover(r.Context(), &req.Snapshot, func(a store.Attachment) ([]byte, error) { return nextAttachment(files, a) })
	switch {
	case errors.Is(err, store.ErrInitialized):
		fail(w, http.StatusConflict, api.CodeInitialized, "this server already has an account")
		return
	case errors.Is(err, errAttachments):
		fail(w, http.StatusBadRequest, api.CodeBadRequest, "unusable backup: "+err.Error())
		return
	case err != nil:
		s.internal(w, r, err)
		return
	}
	s.finishSetup(r.Context())
	s.audit(r, req.Snapshot.Account.UserID, "recovered_from_backup", "")
	w.WriteHeader(http.StatusCreated)
}

var errAttachments = errors.New("its attachments are incomplete or damaged")

// nextAttachment reads the content of an attachment from the lines of a backup file. The
// client has opened every one of them, so this only makes sure that all have arrived.
func nextAttachment(lines *bufio.Reader, a store.Attachment) ([]byte, error) {
	line, err := readLine(lines, 2*api.MaxAttachmentSize)
	if err != nil {
		return nil, errAttachments
	}
	blob, err := vaultcrypto.DecodePart(bytes.TrimSpace(line))
	if err != nil || int64(len(blob)) != a.Size {
		return nil, errAttachments
	}
	return blob, nil
}

func checkPasskeys(passkeys []api.SnapshotPasskey) error {
	seen := map[string]bool{}
	for _, p := range passkeys {
		credential := string(p.CredentialID)
		_, address := webauthn.RPID(p.Origin)
		_, err := webauthn.ParseKey(p.PublicKey)
		if !vaultcrypto.ValidID(p.ID) || seen[p.ID] || credential == "" || seen[credential] || !address || err != nil || p.SignCount < 0 ||
			cleanText(p.Name, maxDeviceLen, "") != p.Name || slices.ContainsFunc(p.Transports, func(way string) bool { return !transport.MatchString(way) }) {
			return errors.New("one of its passkeys is malformed")
		}
		seen[p.ID], seen[credential] = true, true
	}
	return nil
}

// checkSnapshot holds a snapshot to the rules that its parts had to meet when they were
// first stored.
func checkSnapshot(snap *api.Snapshot) error {
	if !snap.Readable() {
		return fmt.Errorf("it has version %d, which this server cannot read", snap.Version)
	}
	a := snap.Account
	if email, ok := normalizeEmail(a.Email); !ok || email != a.Email || !validAccount(a.UserID, a.KDF, a.AuthHash, a.WrappedVaultKey) || a.Rev < 0 {
		return errors.New("its account is malformed")
	}
	if tf := a.TwoFactor; tf != nil {
		if (len(tf.Secret) > 0 || len(tf.Passkeys) == 0) && (len(tf.Secret) < totp.MinSecretSize || len(tf.Secret) > 64) {
			return errors.New("its two-factor secret is malformed")
		}
		if err := checkPasskeys(tf.Passkeys); err != nil {
			return err
		}
		for _, c := range tf.RecoveryCodes {
			if len(c.Hash) != len(recoveryHash("")) {
				return errors.New("its recovery codes are malformed")
			}
		}
	}
	seen := make(map[string]bool, len(snap.Items))
	for _, it := range snap.Items {
		if !vaultcrypto.ValidID(it.ID) || seen[it.ID] || !validBlob(it.Blob) || it.Rev < 1 || it.Rev > a.Rev || it.Purged {
			return errors.New("it holds a malformed item")
		}
		seen[it.ID] = true
	}
	var total int64
	files := make(map[string]bool, len(snap.Attachments))
	for _, f := range snap.Attachments {
		total += f.Size
		if !vaultcrypto.ValidID(f.ID) || files[f.ID] || !seen[f.ItemID] || f.Size < vaultcrypto.Overhead || f.Size > api.MaxAttachmentSize || total > api.MaxAttachmentTotal {
			return errors.New("it holds a malformed attachment")
		}
		files[f.ID] = true
	}
	if d := snap.Drive; d != nil && (d.ClientID == "" || d.RefreshToken == "") {
		return errors.New("its connection to Google Drive is malformed")
	}
	return nil
}
