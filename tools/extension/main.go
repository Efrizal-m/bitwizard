// Command extension packs the browser extension for Chrome and for Firefox.
//
// Both get the same files: those in extension/, the parts of the web vault that they
// share with it, and the core that the Makefile compiles first. Only the manifest differs.
// The result is a directory for each browser, and the same as a zip file that does not
// depend on when or where it was made.
package main

import (
	"archive/zip"
	"compress/flate"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// Files of the web vault that the extension uses as they are.
var shared = []string{
	"device.js", "dom.js", "forms.js", "generator.js", "item-page.js", "live-code.js", "messages.js", "secrets.js",
	"style.css", "icon.svg", "fonts/atkinson-next.woff2", "fonts/atkinson-mono.woff2", "fonts/OFL.txt",
}

func main() {
	log.SetFlags(0)
	core := flag.String("core", "", "the core, compiled to WebAssembly")
	loader := flag.String("loader", "", "wasm_exec.js of the Go version that compiled it")
	out := flag.String("out", "dist/extension", "where the packages go")
	flag.Parse()
	if err := run(*core, *loader, *out); err != nil {
		log.Fatal(err)
	}
}

func run(core, loader, out string) error {
	files := map[string][]byte{}
	add := func(name, path string) error {
		raw, err := os.ReadFile(path)
		files[name] = raw
		return err
	}
	errs := []error{add("core.wasm", core), add("wasm_exec.js", loader), add("THIRD_PARTY_NOTICES.md", "THIRD_PARTY_NOTICES.md")}
	for _, name := range shared {
		errs = append(errs, add(name, filepath.Join("internal/webui/static", name)))
	}
	for _, pattern := range []string{"*.js", "*.html", "*.css", "*.png"} {
		paths, err := filepath.Glob(filepath.Join("extension", pattern))
		errs = append(errs, err)
		for _, path := range paths {
			errs = append(errs, add(filepath.Base(path), path))
		}
	}
	if err := errors.Join(append(errs, complete(files))...); err != nil {
		return err
	}
	for _, browser := range []string{"chrome", "firefox"} {
		var err error
		if files["manifest.json"], err = manifest(browser); err != nil {
			return err
		}
		if err := write(filepath.Join(out, browser), files); err != nil {
			return err
		}
	}
	return nil
}

var reference = regexp.MustCompile(`(?:from|import) '\./([^']+)'|(?:src|href)="([\w./-]+)"|url\(([\w./-]+)\)`)

// complete checks that every file which another one asks for is there.
func complete(files map[string][]byte) error {
	var errs []error
	for name, raw := range files {
		if strings.HasSuffix(name, ".wasm") || strings.HasSuffix(name, ".md") {
			continue
		}
		for _, m := range reference.FindAllSubmatch(raw, -1) {
			target := string(m[1]) + string(m[2]) + string(m[3])
			if _, ok := files[target]; !ok {
				errs = append(errs, fmt.Errorf("%s asks for %s, which is not in the package", name, target))
			}
		}
	}
	return errors.Join(errs...)
}

// manifest adds a browser's own entries to those that both have. Lists are joined.
func manifest(browser string) ([]byte, error) {
	merged := map[string]any{}
	for _, name := range []string{"manifest.json", "manifest." + browser + ".json"} {
		raw, err := os.ReadFile(filepath.Join("extension", name))
		if err != nil {
			return nil, err
		}
		var part map[string]any
		if err := json.Unmarshal(raw, &part); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		for key, value := range part {
			if more, ok := value.([]any); ok {
				have, _ := merged[key].([]any)
				value = append(have, more...)
			}
			merged[key] = value
		}
	}
	return json.MarshalIndent(merged, "", "  ")
}

func write(dir string, files map[string][]byte) (err error) {
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	archive, err := os.Create(dir + ".zip")
	if errors.Is(err, fs.ErrNotExist) {
		if err = os.MkdirAll(filepath.Dir(dir), 0o755); err == nil {
			archive, err = os.Create(dir + ".zip")
		}
	}
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, archive.Close()) }()
	z := zip.NewWriter(archive)
	z.RegisterCompressor(zip.Deflate, func(w io.Writer) (io.WriteCloser, error) { return flate.NewWriter(w, flate.BestCompression) })
	for _, name := range slices.Sorted(maps.Keys(files)) {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(path, files[name], 0o644); err != nil {
			return err
		}
		w, err := z.Create(name)
		if err != nil {
			return err
		}
		if _, err := w.Write(files[name]); err != nil {
			return err
		}
	}
	return z.Close()
}
