package webui

import (
	"bytes"
	"compress/gzip"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/Efrizal-m/bitwizard/internal/client"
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
		versioned := strings.HasPrefix(ref[1], "/assets/")
		if rec.Code != http.StatusOK || !versioned && !strings.HasPrefix(ref[1], "/app/") {
			t.Errorf("%s: status %d", ref[1], rec.Code)
		}
		if got := rec.Header().Get("Cache-Control"); strings.Contains(got, "immutable") != versioned {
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
	for _, path := range []string{"/index.html", "/assets/", dir + "/", dir + "/.gitignore", dir + "/gen/vault.wasm.gz", dir + "/sw.js", dir + "/app/icon-192.png", "/assets/0000000000000000/app.js", dir + "/../webui.go"} {
		if rec := get(h, path); rec.Code != http.StatusNotFound {
			t.Errorf("%s: status %d, want 404", path, rec.Code)
		}
	}
}

func TestServiceWorkerKeepsWhatThePageNeeds(t *testing.T) {
	h := fake(t)
	index := get(h, "/")
	worker := get(h, "/sw.js")
	script := worker.Body.String()
	if worker.Code != http.StatusOK || worker.Header().Get("Cache-Control") != "no-cache" || !strings.HasPrefix(worker.Header().Get("Content-Type"), "text/javascript") {
		t.Fatalf("status %d, headers %v", worker.Code, worker.Header())
	}
	dir := regexp.MustCompile(`DIRECTORY = '(/assets/[0-9a-f]{16})'`).FindStringSubmatch(script)
	files := regexp.MustCompile(`FILES = '([^']+)'`).FindStringSubmatch(script)
	if dir == nil || files == nil || strings.Contains(script, "%") {
		t.Fatalf("the names are not filled in:\n%s", script)
	}
	kept := map[string]bool{}
	for _, path := range strings.Fields(files[1]) {
		if rec := get(h, path); rec.Code != http.StatusOK {
			t.Errorf("%s: status %d", path, rec.Code)
		}
		kept[path] = true
	}
	// The page that opens without a server is the same as the one from the server.
	if page := get(h, dir[1]+"/index.html"); page.Body.String() != index.Body.String() || page.Header().Get("Content-Security-Policy") != index.Header().Get("Content-Security-Policy") {
		t.Error("the page that is kept is not the page")
	}
	// Everything that one kept file asks for has to be there too.
	reference := regexp.MustCompile(`(?:from|import) '\./([^']+)'|new URL\('\./([^']+)', import\.meta\.url\)|url\(([\w./-]+)\)|(?:href|src)="(/[\w./-]+)"|"src": "([^"]+)"`)
	count := 0
	for name := range kept {
		if strings.HasSuffix(name, ".woff2") || strings.HasSuffix(name, ".wasm") || strings.HasSuffix(name, ".png") {
			continue
		}
		for _, m := range reference.FindAllStringSubmatch(get(h, name).Body.String(), -1) {
			count++
			target := m[4]
			if target == "" {
				target = path.Dir(name) + "/" + m[1] + m[2] + m[3] + m[5]
			}
			if !kept[target] {
				t.Errorf("%s asks for %s, which is not kept", name, target)
			}
		}
	}
	if count < 40 {
		t.Errorf("only %d references found", count)
	}

	// Another version of any file is another script, which is how browsers notice it.
	files2 := fstest.MapFS{"static/index.html": {Data: []byte("x")}, "static/sw.js": {Data: []byte("'%ASSETS%'")}, "static/a.js": {Data: []byte("1")}}
	first, _ := load(files2)
	files2["static/a.js"] = &fstest.MapFile{Data: []byte("2")}
	second, _ := load(files2)
	if a, b := get(first, "/sw.js").Body.String(), get(second, "/sw.js").Body.String(); a == b || !strings.HasPrefix(a, "'/assets/") {
		t.Errorf("service workers of two versions: %q and %q", a, b)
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
	banned := regexp.MustCompile(`innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function|localStorage|sessionStorage|setAttribute\('on`)
	// Each way to store something in the browser belongs to one file, and to the owner's wish.
	storage := map[string]*regexp.Regexp{"static/offline-copy.js": regexp.MustCompile(`indexedDB`), "static/sw.js": regexp.MustCompile(`caches\.(?:open|match)`)}
	outside := regexp.MustCompile(`https?://[a-z][^'"\x60\s]*`)
	// Nothing is ever loaded from outside; the policy sees to that. These are a name that
	// happens to look like an address, links that the user may follow, and an address that
	// the server may use.
	known := map[string]bool{
		"http://www.w3.org/2000/svg":                                          true,
		"https://github.com/Efrizal-m/bitwizard/blob/main/docs/backup.md":     true,
		"https://github.com/Efrizal-m/bitwizard/blob/main/docs/notifikasi.md": true,
		"https://ntfy.sh": true,
	}
	err := fs.WalkDir(static, "static", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(name, ".js") || strings.HasPrefix(name, "static/gen/") {
			return err
		}
		body, _ := fs.ReadFile(static, name)
		if m := banned.Find(body); m != nil {
			t.Errorf("%s uses %q", name, m)
		}
		for owner, way := range storage {
			if way.Match(body) != (name == owner) {
				t.Errorf("%s and %s: only one of them should use %s", name, owner, way)
			}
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

// The page and the core must agree on what cards and identities have, and on what stays
// hidden.
func TestKindsAreTheSameAsInTheCore(t *testing.T) {
	raw, err := static.ReadFile("static/kinds.js")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string][]client.Part{}
	for _, kind := range regexp.MustCompile(`(?s)\n  (\w+): \{ label: '[^']+', parts: \[(.*?)\] \}`).FindAllStringSubmatch(string(raw), -1) {
		for _, part := range regexp.MustCompile(`\{ key: '(\w+)', label: '[^']+'(, hidden: true)?`).FindAllStringSubmatch(kind[2], -1) {
			got[kind[1]] = append(got[kind[1]], client.Part{Key: part[1], Hidden: part[2] != ""})
		}
	}
	want := map[string][]client.Part{}
	for kind, parts := range client.Parts {
		for _, p := range parts {
			want[kind] = append(want[kind], client.Part{Key: p.Key, Hidden: p.Hidden})
		}
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("kinds.js has\n%+v\nand the core\n%+v", got, want)
	}
}

func TestFileSizeLimitIsTheSameAsInTheCore(t *testing.T) {
	raw, err := static.ReadFile("static/attachments.js")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`const MAX_FILE_SIZE = ([\d_]+);`).FindSubmatch(raw)
	if m == nil || strings.ReplaceAll(string(m[1]), "_", "") != strconv.Itoa(client.MaxFileSize) {
		t.Errorf("attachments.js has %q, and the core %d", m, client.MaxFileSize)
	}
}

// Without a message of its own, a failure shows up as English text.
func TestFailuresHaveMessages(t *testing.T) {
	raw, err := static.ReadFile("static/messages.js")
	if err != nil {
		t.Fatal(err)
	}
	messages := map[string]bool{}
	for _, m := range regexp.MustCompile(`(?m)^  (\w+): '`).FindAllStringSubmatch(string(raw), -1) {
		messages[m[1]] = true
	}
	// Pages deal with these themselves, or they are a mistake of the page.
	silent := map[string]bool{
		"bad_request": true, "exists": true, "invalid": true, "locked": true, "not_initialized": true, "totp_required": true,
		"rate_limited": true, "notify_refused": true, "file_needs_password": true,
	}
	found := 0
	for file, constant := range map[string]string{
		"../api/api.go": `\bCode\w+\s*=\s*"(\w+)"`, "../client/recover.go": `\bFile\w+\s*=\s*"(\w+)"`, "../bridge/bridge.go": `\bcode\w+\s*=\s*"(\w+)"`,
	} {
		source, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range regexp.MustCompile(constant).FindAllStringSubmatch(string(source), -1) {
			if found++; messages[m[1]] == silent[m[1]] {
				t.Errorf("%s: %q has a message: %t", file, m[1], messages[m[1]])
			}
		}
	}
	if found < 40 {
		t.Errorf("only %d codes found", found)
	}
}
