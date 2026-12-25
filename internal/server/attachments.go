package server

import (
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/Efrizal-m/bitwizard/internal/api"
	"github.com/Efrizal-m/bitwizard/internal/store"
	"github.com/Efrizal-m/bitwizard/internal/vaultcrypto"
)

// looseFor is how long an attachment may wait for the item that it is meant for. That is
// the time of one request, unless something goes wrong or many are on their way.
const looseFor = time.Hour

// handlePutAttachment stores the ciphertext of an attachment, which is the whole body.
func (s *Server) handlePutAttachment(w http.ResponseWriter, r *http.Request, a authed) {
	s.unhurried(w)
	blob, err := io.ReadAll(http.MaxBytesReader(w, r.Body, api.MaxAttachmentSize))
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		fail(w, http.StatusRequestEntityTooLarge, api.CodeAttachmentSize, "the attachment is too large")
		return
	}
	id := r.PathValue("id")
	if err != nil || !vaultcrypto.ValidID(id) || len(blob) < vaultcrypto.Overhead {
		fail(w, http.StatusBadRequest, api.CodeBadRequest, "invalid attachment ID or incomplete content")
		return
	}
	err = s.st.AddAttachment(r.Context(), a.user.ID, id, blob, s.now().UnixMilli(), api.MaxAttachmentTotal)
	switch {
	case errors.Is(err, store.ErrExists):
		fail(w, http.StatusConflict, api.CodeExists, "an attachment with this ID already exists")
	case errors.Is(err, store.ErrFull):
		fail(w, http.StatusInsufficientStorage, api.CodeAttachmentsFull, "there is no room for another attachment")
	case err != nil:
		s.internal(w, r, err)
	default:
		w.WriteHeader(http.StatusCreated)
	}
}

func (s *Server) handleGetAttachment(w http.ResponseWriter, r *http.Request, a authed) {
	blob, err := s.st.AttachmentBlob(r.Context(), a.user.ID, r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		fail(w, http.StatusNotFound, api.CodeAttachmentMissing, "attachment not found")
		return
	}
	if err != nil {
		s.internal(w, r, err)
		return
	}
	s.unhurried(w)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.Itoa(len(blob)))
	w.Write(blob)
}

// validAttachments checks the list of attachments that an item is to have.
func validAttachments(ids []string) bool {
	return len(ids) <= api.MaxItemAttachments && !slices.ContainsFunc(ids, func(id string) bool { return !vaultcrypto.ValidID(id) })
}
