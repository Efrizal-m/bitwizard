// Package webui serves the web vault: a static page that does all its cryptography in
// the browser, using the same Go code as the command-line client compiled to WebAssembly.
//
// Everything is embedded in the server binary and served from the server's own origin.
// The page loads nothing from anywhere else, and its Content-Security-Policy enforces that.
package webui

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"path"
	"slices"
	"strconv"
	"strings"
)

// static holds the hand-written files. static/gen is filled by `make web` with the
// WebAssembly module and Go's loader for it; a plain `go build` leaves it empty.
//
//go:embed all:static
var static embed.FS

// policy allows only this origin's own files. There is no inline script or style, forms
// cannot submit anywhere, and script sinks accept only values from the page's one
// Trusted Types policy, which exists to start the workers.
const policy = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; " +
	"style-src 'self'; font-src 'self'; img-src 'self'; connect-src 'self'; manifest-src 'self'; " +
	"base-uri 'none'; form-action 'none'; frame-ancestors 'none'; " +
	"require-trusted-types-for 'script'; trusted-types bitwizard"

// workerPolicy is for the worker, which goes by the headers of its own script. On top of
// what the page may do, it can compare passwords with the leaked ones that Have I Been
// Pwned knows. It only does so when the user asks for it.
var workerPolicy = strings.Replace(policy, "connect-src 'self'", "connect-src 'self' https://api.pwnedpasswords.com/range/", 1)

const permissions = "camera=(), microphone=(), geolocation=(), payment=(), usb=(), clipboard-read=(), clipboard-write=(self)"

// Placeholders in index.html and sw.js: the versioned asset directory, and the files that
// the page needs to run.
const (
	assetsPlaceholder = "%ASSETS%"
	filesPlaceholder  = "%FILES%"
)

var contentTypes = map[string]string{
	".html":        "text/html; charset=utf-8",
	".css":         "text/css; charset=utf-8",
	".js":          "text/javascript; charset=utf-8",
	".svg":         "image/svg+xml",
	".png":         "image/png",
	".woff2":       "font/woff2",
	".wasm":        "application/wasm",
	".webmanifest": "application/manifest+json",
	".txt":         "text/plain; charset=utf-8",
}

const (
	cacheNever   = "no-cache" // ask the server every time
	cacheForADay = "public, max-age=86400"
	cacheForGood = "public, max-age=31536000, immutable"
)

type asset struct {
	contentType string
	cache       string
	plain       []byte // nil when only the compressed form is embedded
	gzipped     []byte // nil when compression does not help
}

// Handler serves the web vault. The page lives at /, and what it consists of in a
// directory named after a hash of all the files. That lets browsers cache it for good, and
// means an open page can never mix its own scripts with those of a newer server.
//
// Two things need an address that does not change. One is sw.js, which browsers fetch
// again and again to find out about new versions. The other is app/, with what a phone
// takes along when the vault goes on its home screen: a new address would be a new icon.
type Handler struct {
	assets   map[string]asset // by path
	complete bool
}

// New loads the embedded files.
func New() (*Handler, error) {
	return load(static)
}

func load(files fs.FS) (*Handler, error) {
	raw := map[string]asset{}
	sum := sha256.New()
	err := fs.WalkDir(files, "static", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || strings.HasPrefix(d.Name(), ".") {
			return err
		}
		body, err := fs.ReadFile(files, name)
		if err != nil {
			return err
		}
		fmt.Fprintf(sum, "%s\x00%d\x00", name, len(body))
		sum.Write(body)

		public := strings.TrimPrefix(strings.TrimPrefix(name, "static/"), "gen/")
		a := asset{plain: body}
		if bare, ok := strings.CutSuffix(public, ".gz"); ok {
			public, a = bare, asset{gzipped: body}
		}
		a.contentType = contentTypes[path.Ext(public)]
		if a.contentType == "" {
			return fmt.Errorf("webui: no content type for %s", name)
		}
		raw[public] = a
		return nil
	})
	if err != nil {
		return nil, err
	}

	index, ok := raw["index.html"]
	if !ok {
		return nil, fmt.Errorf("webui: index.html is missing")
	}
	dir := "/assets/" + hex.EncodeToString(sum.Sum(nil)[:8])
	index.plain = bytes.ReplaceAll(index.plain, []byte(assetsPlaceholder), []byte(dir))
	raw["index.html"] = index

	h := &Handler{assets: make(map[string]asset, len(raw))}
	add := func(address, cache string, a asset) {
		a.cache = cache
		h.assets[address] = compress(a)
	}
	var needed []string
	for name, a := range raw {
		address, cache := dir+"/"+name, cacheForGood
		if strings.HasPrefix(name, "app/") {
			address, cache = "/"+name, cacheForADay
		}
		if name == "sw.js" {
			continue
		}
		add(address, cache, a)
		if path.Ext(name) != ".txt" {
			needed = append(needed, address)
		}
	}
	add("/", cacheNever, index)
	slices.Sort(needed)
	worker := raw["sw.js"]
	worker.plain = []byte(strings.NewReplacer(assetsPlaceholder, dir, filesPlaceholder, strings.Join(needed, " ")).Replace(string(worker.plain)))
	add("/sw.js", cacheNever, worker)

	_, hasModule := raw["vault.wasm"]
	_, hasLoader := raw["wasm_exec.js"]
	h.complete = hasModule && hasLoader
	return h, nil
}

// compress adds a gzipped form where that makes the asset noticeably smaller.
func compress(a asset) asset {
	if a.gzipped != nil || a.contentType == contentTypes[".woff2"] {
		return a
	}
	var buf bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	zw.Write(a.plain)
	zw.Close()
	if buf.Len() < len(a.plain)*9/10 {
		a.gzipped = buf.Bytes()
	}
	return a
}

// Complete reports whether this binary was built with the WebAssembly module.
func (h *Handler) Complete() bool { return h.complete }

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a, ok := h.assets[r.URL.Path]
	if !ok {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if r.URL.Path == "/" && !h.complete {
		http.Error(w, "This build of the server does not include the web vault. Build it with `make build`.", http.StatusServiceUnavailable)
		return
	}

	hdr := w.Header()
	hdr.Set("Content-Type", a.contentType)
	hdr.Set("Content-Security-Policy", policy)
	if path.Base(r.URL.Path) == "worker.js" {
		hdr.Set("Content-Security-Policy", workerPolicy)
	}
	hdr.Set("Permissions-Policy", permissions)
	hdr.Set("Cache-Control", a.cache)
	hdr.Set("Vary", "Accept-Encoding")
	body := a.plain
	switch {
	case a.gzipped != nil && acceptsGzip(r):
		hdr.Set("Content-Encoding", "gzip")
		body = a.gzipped
	case body == nil:
		zr, err := gzip.NewReader(bytes.NewReader(a.gzipped))
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		if r.Method != http.MethodHead {
			io.Copy(w, zr)
		}
		return
	}
	hdr.Set("Content-Length", strconv.Itoa(len(body)))
	if r.Method != http.MethodHead {
		w.Write(body)
	}
}

func acceptsGzip(r *http.Request) bool {
	for _, part := range strings.Split(r.Header.Get("Accept-Encoding"), ",") {
		name, params, _ := strings.Cut(strings.TrimSpace(part), ";")
		if name == "gzip" && strings.ReplaceAll(params, " ", "") != "q=0" {
			return true
		}
	}
	return false
}
