package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Efrizal-m/bitwizard/internal/api"
	"github.com/Efrizal-m/bitwizard/internal/store"
	"github.com/Efrizal-m/bitwizard/internal/vaultcrypto"
)

func TestAttachmentRequests(t *testing.T) {
	s, st, now := newServer(t, false)
	h := s.Handler()
	u, key := account(t, st)
	cookie, _ := webLogin(t, h, key, nil)
	auth := map[string]string{"Cookie": cookie.Name + "=" + cookie.Value}
	put := func(id string, size int) *httptest.ResponseRecorder {
		return call(h, http.MethodPut, api.Prefix+"/attachments/"+id, strings.Repeat("x", size), auth)
	}
	get := func(id string) *httptest.ResponseRecorder {
		return call(h, http.MethodGet, api.Prefix+"/attachments/"+id, "", auth)
	}
	send := func(method, path string, v any) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(v)
		return call(h, method, api.Prefix+path, string(raw), auth)
	}
	want := func(rec *httptest.ResponseRecorder, what string, status int, errorCode string) {
		t.Helper()
		if rec.Code != status || errorCode != "" && code(t, rec) != errorCode {
			t.Errorf("%s: status %d %.200s, want %d %s", what, rec.Code, rec.Body, status, errorCode)
		}
	}

	file := vaultcrypto.NewID()
	want(put("not-hex", 100), "a bad ID", http.StatusBadRequest, api.CodeBadRequest)
	want(put(file, vaultcrypto.Overhead-1), "less than an empty envelope", http.StatusBadRequest, api.CodeBadRequest)
	want(put(file, api.MaxAttachmentSize+1), "more than allowed", http.StatusRequestEntityTooLarge, api.CodeAttachmentSize)
	want(get(file), "what was refused", http.StatusNotFound, api.CodeAttachmentMissing)
	want(put(file, api.MaxAttachmentSize), "the largest that is allowed", http.StatusCreated, "")
	want(put(file, 100), "the same ID again", http.StatusConflict, api.CodeExists)
	rec := get(file)
	if want(rec, "what was sent", http.StatusOK, ""); rec.Body.Len() != api.MaxAttachmentSize || rec.Header().Get("Content-Type") != "application/octet-stream" ||
		rec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("answer: %d bytes, %v", rec.Body.Len(), rec.Header())
	}
	// Another website must not be able to use up the space.
	from := map[string]string{"Cookie": auth["Cookie"], "Sec-Fetch-Site": "cross-site"}
	want(call(h, http.MethodPut, api.Prefix+"/attachments/"+vaultcrypto.NewID(), strings.Repeat("x", 100), from), "from another website", http.StatusForbidden, api.CodeCrossOrigin)

	item, blob := vaultcrypto.NewID(), bytes.Repeat([]byte{1}, 100)
	ids := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = vaultcrypto.NewID()
		}
		return out
	}
	want(send(http.MethodPost, "/items", api.CreateItemRequest{ID: item, Blob: blob, Attachments: []string{"../../etc"}}), "a list with a bad ID", http.StatusBadRequest, api.CodeBadRequest)
	want(send(http.MethodPost, "/items", api.CreateItemRequest{ID: item, Blob: blob, Attachments: ids(api.MaxItemAttachments + 1)}), "a list that is too long", http.StatusBadRequest, api.CodeBadRequest)
	want(send(http.MethodPost, "/items", api.CreateItemRequest{ID: item, Blob: blob, Attachments: ids(1)}), "one that never arrived", http.StatusConflict, api.CodeAttachmentMissing)
	want(send(http.MethodPost, "/items", api.CreateItemRequest{ID: item, Blob: blob, Attachments: []string{file}}), "an item with a file", http.StatusCreated, "")
	want(send(http.MethodPut, "/items/"+item, api.UpdateItemRequest{Blob: blob, BaseRev: 1, Attachments: []string{"x"}}), "a change with a bad ID", http.StatusBadRequest, api.CodeBadRequest)
	want(send(http.MethodPut, "/items/"+item, api.UpdateItemRequest{Blob: blob, BaseRev: 1, Attachments: ids(1)}), "a change with one that never arrived", http.StatusConflict, api.CodeAttachmentMissing)

	// Clients that know nothing of attachments send neither a list nor an empty one.
	want(call(h, http.MethodPut, api.Prefix+"/items/"+item, `{"blob":"`+strings.Repeat("AQEB", 40)+`","base_rev":1}`, auth), "a change by an older client", http.StatusOK, "")
	want(get(file), "the file after that", http.StatusOK, "")
	want(call(h, http.MethodPut, api.Prefix+"/items/"+item, `{"blob":"`+strings.Repeat("AQEB", 40)+`","base_rev":2,"attachments":[]}`, auth), "a change that deletes all", http.StatusOK, "")
	want(get(file), "the file after that", http.StatusNotFound, api.CodeAttachmentMissing)

	// One that no item takes is not kept.
	loose := vaultcrypto.NewID()
	want(put(loose, 100), "a file without an item", http.StatusCreated, "")
	*now = now.Add(looseFor - time.Minute)
	s.Maintain(t.Context())
	want(get(loose), "a file that waits for its item", http.StatusOK, "")
	*now = now.Add(2 * time.Minute)
	s.Maintain(t.Context())
	want(get(loose), "a file that was forgotten", http.StatusNotFound, api.CodeAttachmentMissing)

	// The space is limited.
	for total := 0; total+api.MaxAttachmentSize <= api.MaxAttachmentTotal; total += api.MaxAttachmentSize {
		id := vaultcrypto.NewID()
		want(put(id, api.MaxAttachmentSize), "a large file", http.StatusCreated, "")
		if _, err := st.CreateItem(t.Context(), u.ID, store.NewItem{ID: vaultcrypto.NewID(), Blob: blob, Attachments: []string{id}}, 1); err != nil {
			t.Fatal(err)
		}
	}
	want(put(vaultcrypto.NewID(), api.MaxAttachmentSize), "one more than fits", http.StatusInsufficientStorage, api.CodeAttachmentsFull)
}

func TestNewestBackupComesInTwoForms(t *testing.T) {
	s, st, _ := newServer(t, false)
	h := s.Handler()
	_, key := account(t, st)
	cookie, _ := webLogin(t, h, key, nil)
	auth := map[string]string{"Cookie": cookie.Name + "=" + cookie.Value}
	for _, path := range []string{"/backup/latest", "/backup/latest/file"} {
		if rec := call(h, http.MethodGet, api.Prefix+path, "", auth); rec.Code != http.StatusNotFound || code(t, rec) != api.CodeNotFound {
			t.Errorf("%s without a backup: status %d", path, rec.Code)
		}
	}
	const name, content = "bitwizard-2027-01-01.bitwizard", "baris satu\nbaris dua\n"
	if err := os.WriteFile(filepath.Join(s.backup.Dir, name), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	var old api.BackupFile // as clients of the first versions ask for it
	rec := call(h, http.MethodGet, api.Prefix+"/backup/latest", "", auth)
	if err := json.Unmarshal(rec.Body.Bytes(), &old); err != nil || old.Name != name || old.Content != content {
		t.Errorf("as JSON: %+v, %v", old, err)
	}
	rec = call(h, http.MethodGet, api.Prefix+"/backup/latest/file", "", auth)
	if rec.Body.String() != content || rec.Header().Get("Content-Length") != "21" || rec.Header().Get("Content-Disposition") != `attachment; filename="`+name+`"` {
		t.Errorf("as a file: %q, %v", rec.Body, rec.Header())
	}
	if events, err := st.ListAudit(t.Context(), mustUser(t, st).ID, 10); err != nil || len(events) != 3 || events[0].Type != "backup_downloaded" || events[1].Type != "backup_downloaded" {
		t.Errorf("audit log: %+v, %v", events, err)
	}
}

func mustUser(t *testing.T, st *store.Store) *store.User {
	t.Helper()
	u, err := st.FirstUser(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return u
}
