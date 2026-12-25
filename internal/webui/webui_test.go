package webui

import (
	"bytes"
	"compress/gzip"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"
)

func get(h http.Handler, path string, hdr ...string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// fake is the real page with stand-ins for the files that `make web` builds, so these
// tests also run from a plain checkout.
func fake(t *testing.T) *Handler {
	t.Helper()
	files := fstest.MapFS{}
	err := fs.WalkDir(static, "static", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || strings.HasPrefix(name, "static/gen/") {
			return err
		}
		body, err := fs.ReadFile(static, name)
		files[name] = &fstest.MapFile{Data: body}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	io.WriteString(zw, "\x00asm module")
	zw.Close()
	files["static/gen/vault.wasm.gz"] = &fstest.MapFile{Data: gz.Bytes()}
	files["static/gen/wasm_exec.js"] = &fstest.MapFile{Data: []byte("// loader")}
	h, err := load(files)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestPageAndAssets(t *testing.T) {
	h := fake(t)
	if !h.Complete() {
		t.Fatal("handler with a module reports itself incomplete")
	}
	index := get(h, "/")
	body := index.Body.String()
	if index.Code != http.StatusOK || strings.Contains(body, assetsPlaceholder) {
		t.Fatalf("index: status %d, placeholder left: %v", index.Code, strings.Contains(body, assetsPlaceholder))
	}
	if got := index.Header().Get("Cache-Control"); got != "no-cache" {
		t.Errorf("index Cache-Control = %q", got)
	}
	refs := regexp.MustCompile(`(?:href|src)="([^"]+)"`).FindAllStringSubmatch(body, -1)
	if len(refs) < 3 {
		t.Fatalf("index references %d files", len(refs))
	}
	for _, ref := range refs {
		rec := get(h, ref[1])
		if rec.Code != http.StatusOK || !strings.HasPrefix(ref[1], "/assets/") {
			t.Errorf("%s: status %d", ref[1], rec.Code)
		}
		if got := rec.Header().Get("Cache-Control"); !strings.Contains(got, "immutable") {
			t.Errorf("%s: Cache-Control = %q", ref[1], got)
		}
	}
	dir := regexp.MustCompile(`/assets/[0-9a-f]{16}`).FindString(body)

	// The module is stored compressed and must come out right for every client.
	if rec := get(h, dir+"/vault.wasm", "Accept-Encoding", "br, gzip"); rec.Header().Get("Content-Encoding") != "gzip" || rec.Header().Get("Content-Type") != "application/wasm" {
		t.Errorf("compressed module headers: %v", rec.Header())
	}
	if rec := get(h, dir+"/vault.wasm", "Accept-Encoding", "gzip;q=0"); rec.Header().Get("Content-Encoding") != "" || rec.Body.String() != "\x00asm module" {
		t.Errorf("uncompressed module: %v %q", rec.Header(), rec.Body)
	}
	for _, path := range []string{"/index.html", "/assets/", dir + "/", dir + "/.gitignore", dir + "/gen/vault.wasm.gz", "/assets/0000000000000000/app.js", dir + "/../webui.go"} {
		if rec := get(h, path); rec.Code != http.StatusNotFound {
			t.Errorf("%s: status %d, want 404", path, rec.Code)
		}
	}
}

func TestPolicyLeavesNoRoomForInjectedCode(t *testing.T) {
	h := fake(t)
	index := get(h, "/")
	csp := index.Header().Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'none'", "script-src 'self' 'wasm-unsafe-eval';", "form-action 'none'", "frame-ancestors 'none'", "base-uri 'none'", "require-trusted-types-for 'script'"} {
		if !strings.Contains(csp, want) {
			t.Errorf("policy lacks %q", want)
		}
	}
	for _, bad := range []string{"unsafe-inline", "'unsafe-eval'", "http:", "https:", "*", "data:", "blob:"} {
		if strings.Contains(csp, bad) {
			t.Errorf("policy allows %q", bad)
		}
	}
	// The policy would block these, so their presence would mean a broken page.
	if m := regexp.MustCompile(`(?i)<script(?:\s[^>]*)?>[^<]|\son\w+=|\sstyle=|<style|https?://`).FindString(index.Body.String()); m != "" {
		t.Errorf("index.html contains %q", m)
	}
	// Scripts carry the policy too: a worker is governed by its own response headers. The
	// vault's worker, and nothing else, may also reach one address of one other site.
	for path := range h.assets {
		want := csp
		if strings.HasSuffix(path, "/worker.js") {
			want = strings.Replace(csp, "connect-src 'self';", "connect-src 'self' https://api.pwnedpasswords.com/range/;", 1)
		}
		if got := get(h, path).Header().Get("Content-Security-Policy"); got != want || strings.HasSuffix(path, "/worker.js") == (want == csp) {
			t.Errorf("%s has an unexpected policy: %q", path, got)
		}
	}
}

func TestScriptsNeverBuildMarkupOrReachOut(t *testing.T) {
	banned := regexp.MustCompile(`innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function|localStorage|sessionStorage|indexedDB|setAttribute\('on`)
	outside := regexp.MustCompile(`https?://[a-z][^'"\x60\s]*`)
	// Nothing is ever loaded from outside; the policy sees to that. These are a name that
	// happens to look like an address, and a link that the user may follow.
	known := map[string]bool{
		"http://www.w3.org/2000/svg":                                      true,
		"https://github.com/Efrizal-m/bitwizard/blob/main/docs/backup.md": true,
	}
	err := fs.WalkDir(static, "static", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(name, ".js") || strings.HasPrefix(name, "static/gen/") {
			return err
		}
		body, _ := fs.ReadFile(static, name)
		if m := banned.Find(body); m != nil {
			t.Errorf("%s uses %q", name, m)
		}
		for _, m := range outside.FindAllString(string(body), -1) {
			if !known[m] {
				t.Errorf("%s names an outside address (%q)", name, m)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestBuildWithoutModuleSaysSo(t *testing.T) {
	h, err := load(fstest.MapFS{"static/index.html": {Data: []byte("<!doctype html>")}})
	if err != nil {
		t.Fatal(err)
	}
	if rec := get(h, "/"); h.Complete() || rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "make build") {
		t.Fatalf("complete %v, status %d, body %q", h.Complete(), rec.Code, rec.Body)
	}
}
