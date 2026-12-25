package backup

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// fakeGoogle imitates the parts of Google's authorisation server and Drive API that the
// client uses, following their documentation, including how they report errors.
type fakeGoogle struct {
	*httptest.Server
	t *testing.T

	mu       sync.Mutex
	approval string // "", "approved", or an error code such as "access_denied"
	polls    int
	revoked  bool
	refresh  string            // the refresh token that is valid at the moment
	files    map[string]*gfile // by ID
	sessions map[string]*gfile
	nextID   int
	requests []string
	size     string // what the list says about every file, if set
	spoil    bool   // uploads get damaged
	// trouble, if set, may answer a request before the fake does.
	trouble func(w http.ResponseWriter, r *http.Request) bool
}

type gfile struct {
	id, name, mime, parent string
	trashed                bool
	data                   []byte
}

func newFakeGoogle(t *testing.T) *fakeGoogle {
	g := &fakeGoogle{t: t, files: map[string]*gfile{}, sessions: map[string]*gfile{}}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /device/code", g.device)
	mux.HandleFunc("POST /token", g.token)
	mux.HandleFunc("POST /revoke", func(w http.ResponseWriter, r *http.Request) { g.revoked = r.FormValue("token") == g.refresh })
	mux.HandleFunc("GET /drive/v3/about", g.authorized(func(w http.ResponseWriter, r *http.Request) {
		reply(w, 200, map[string]any{"user": map[string]string{"emailAddress": "budi@gmail.com"}})
	}))
	mux.HandleFunc("GET /drive/v3/files", g.authorized(g.list))
	mux.HandleFunc("POST /drive/v3/files", g.authorized(g.create))
	mux.HandleFunc("GET /drive/v3/files/{id}", g.authorized(g.get))
	mux.HandleFunc("PATCH /drive/v3/files/{id}", g.authorized(g.patch))
	mux.HandleFunc("POST /upload/drive/v3/files", g.authorized(g.startUpload))
	mux.HandleFunc("PATCH /upload/drive/v3/files/{id}", g.authorized(g.startUpload))
	mux.HandleFunc("PUT /upload/drive/v3/files", g.finishUpload)
	g.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.mu.Lock()
		defer g.mu.Unlock()
		g.requests = append(g.requests, r.Method+" "+r.URL.Path)
		if g.trouble != nil && g.trouble(w, r) {
			return
		}
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(g.Close)
	return g
}

func reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=UTF-8")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func refuse(w http.ResponseWriter, status int, reason, message string) {
	reply(w, status, map[string]any{"error": map[string]any{
		"code": status, "message": message, "errors": []map[string]string{{"reason": reason, "message": message}},
	}})
}

const (
	clientID     = "123-abc.apps.googleusercontent.com"
	clientSecret = "GOCSPX-rahasia"
)

func (g *fakeGoogle) device(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.FormValue("client_id") != clientID:
		reply(w, 401, map[string]string{"error": "invalid_client", "error_description": "The OAuth client was not found."})
	case r.FormValue("scope") != "https://www.googleapis.com/auth/drive.file":
		reply(w, 400, map[string]string{"error": "invalid_scope"})
	default:
		reply(w, 200, map[string]any{"device_code": "device-1", "user_code": "GQVQ-JKEC", "verification_url": "https://www.google.com/device", "expires_in": 1800, "interval": 5})
	}
}

func (g *fakeGoogle) token(w http.ResponseWriter, r *http.Request) {
	if r.FormValue("client_secret") != clientSecret {
		reply(w, 401, map[string]string{"error": "invalid_client", "error_description": "Unauthorized"})
		return
	}
	switch r.FormValue("grant_type") {
	case "urn:ietf:params:oauth:grant-type:device_code":
		g.polls++
		status := map[string]int{"": 428, "slow_down": 403, "access_denied": 403, "org_internal": 403, "invalid_grant": 400}[g.approval]
		switch {
		case r.FormValue("device_code") != "device-1":
			reply(w, 400, map[string]string{"error": "invalid_grant"})
		case g.approval == "approved":
			g.refresh = "1//refresh-token"
			reply(w, 200, map[string]any{"access_token": "ya29.access", "expires_in": 3599, "refresh_token": g.refresh, "scope": driveScope, "token_type": "Bearer"})
		case g.approval == "":
			reply(w, status, map[string]string{"error": "authorization_pending", "error_description": "Precondition Required"})
		default:
			reply(w, status, map[string]string{"error": g.approval, "error_description": "Forbidden"})
		}
	case "refresh_token":
		if g.refresh == "" || r.FormValue("refresh_token") != g.refresh {
			reply(w, 400, map[string]string{"error": "invalid_grant", "error_description": "Token has been expired or revoked."})
			return
		}
		reply(w, 200, map[string]any{"access_token": "ya29.access", "expires_in": 3599, "scope": driveScope, "token_type": "Bearer"})
	default:
		reply(w, 400, map[string]string{"error": "unsupported_grant_type"})
	}
}

func (g *fakeGoogle) authorized(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer ya29.access" {
			refuse(w, 401, "authError", "Invalid Credentials")
			return
		}
		next(w, r)
	}
}

func describe(f *gfile) map[string]any {
	sum := sha256.Sum256(f.data)
	return map[string]any{"id": f.id, "name": f.name, "trashed": f.trashed, "size": strconv.Itoa(len(f.data)), "sha256Checksum": hex.EncodeToString(sum[:])}
}

var (
	inParents = regexp.MustCompile(`^'([^']+)' in parents and trashed = false$`)
	byName    = regexp.MustCompile(`^name = '([^']+)' and mimeType = '([^']+)' and trashed = false$`)
)

func (g *fakeGoogle) list(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	var match func(*gfile) bool
	if m := inParents.FindStringSubmatch(q); m != nil {
		match = func(f *gfile) bool { return f.parent == m[1] }
	} else if m := byName.FindStringSubmatch(q); m != nil {
		match = func(f *gfile) bool { return f.name == m[1] && f.mime == m[2] }
	} else {
		refuse(w, 400, "invalid", "Invalid Value: "+q)
		return
	}
	var ids []string
	for id, f := range g.files {
		if !f.trashed && match(f) {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	// Answer in pages of ten, to see that the client asks for all of them.
	start, _ := strconv.Atoi(r.FormValue("pageToken"))
	page := map[string]any{}
	if end := start + 10; end < len(ids) {
		page["nextPageToken"] = strconv.Itoa(end)
		ids = ids[:end]
	}
	// Google says nothing about a file that it was not asked for.
	wanted := strings.Split(regexp.MustCompile(`files\((.*)\)`).FindStringSubmatch(r.FormValue("fields"))[1], ",")
	files := []map[string]any{}
	for _, id := range ids[start:] {
		f := describe(g.files[id])
		if g.size != "" {
			f["size"] = g.size
		}
		maps.DeleteFunc(f, func(name string, _ any) bool { return !slices.Contains(wanted, name) })
		files = append(files, f)
	}
	page["files"] = files
	reply(w, 200, page)
}

func (g *fakeGoogle) add(f *gfile) *gfile {
	g.nextID++
	f.id = fmt.Sprintf("file-%03d", g.nextID)
	g.files[f.id] = f
	return f
}

func (g *fakeGoogle) create(w http.ResponseWriter, r *http.Request) {
	var meta struct {
		Name, MimeType string
		Parents        []string
	}
	json.NewDecoder(r.Body).Decode(&meta)
	reply(w, 200, describe(g.add(&gfile{name: meta.Name, mime: meta.MimeType, parent: strings.Join(meta.Parents, ",")})))
}

func (g *fakeGoogle) find(w http.ResponseWriter, r *http.Request) *gfile {
	f := g.files[r.PathValue("id")]
	if f == nil {
		refuse(w, 404, "notFound", "File not found: "+r.PathValue("id"))
	}
	return f
}

func (g *fakeGoogle) get(w http.ResponseWriter, r *http.Request) {
	if f := g.find(w, r); f != nil {
		reply(w, 200, describe(f))
	}
}

func (g *fakeGoogle) patch(w http.ResponseWriter, r *http.Request) {
	if f := g.find(w, r); f != nil {
		var meta struct{ Trashed *bool }
		json.NewDecoder(r.Body).Decode(&meta)
		if meta.Trashed != nil {
			f.trashed = *meta.Trashed
		}
		reply(w, 200, describe(f))
	}
}

func (g *fakeGoogle) startUpload(w http.ResponseWriter, r *http.Request) {
	if r.FormValue("uploadType") != "resumable" || r.Header.Get("X-Upload-Content-Length") == "" {
		refuse(w, 400, "badRequest", "not a resumable upload")
		return
	}
	var meta struct {
		Name    string
		Parents []string
	}
	json.NewDecoder(r.Body).Decode(&meta)
	f := &gfile{name: meta.Name, parent: strings.Join(meta.Parents, ",")}
	if r.PathValue("id") != "" {
		if f = g.find(w, r); f == nil {
			return
		}
	} else if parent := g.files[f.parent]; parent == nil {
		refuse(w, 404, "notFound", "File not found: "+f.parent)
		return
	}
	key := "session-" + strconv.Itoa(len(g.sessions)+1)
	g.sessions[key] = f
	w.Header().Set("Location", g.URL+"/upload/drive/v3/files?uploadType=resumable&upload_id="+key)
}

func (g *fakeGoogle) finishUpload(w http.ResponseWriter, r *http.Request) {
	f := g.sessions[r.FormValue("upload_id")]
	if f == nil {
		refuse(w, 404, "notFound", "no such session")
		return
	}
	f.data, _ = io.ReadAll(r.Body)
	if g.spoil {
		f.data[len(f.data)/2] ^= 1
	}
	if f.id == "" {
		g.add(f)
	}
	reply(w, 200, describe(f))
}

// inFolder returns the files that a user would see in the backup folder.
func (g *fakeGoogle) inFolder() map[string][]byte {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := map[string][]byte{}
	for _, f := range g.files {
		if p := g.files[f.parent]; p != nil && p.name == driveFolder && !p.trashed && !f.trashed {
			if out[f.name] != nil {
				g.t.Errorf("two files named %s", f.name)
			}
			out[f.name] = f.data
		}
	}
	return out
}

func (g *fakeGoogle) set(change func()) {
	g.mu.Lock()
	defer g.mu.Unlock()
	change()
}
