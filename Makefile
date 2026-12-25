GO ?= go
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)
WASM_EXEC := $(shell $(GO) env GOROOT)/lib/wasm

.PHONY: build web extension test test-race test-wasm vet vectors release clean

build: web
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o bin/ ./cmd/...

# The web vault's cryptographic core, plus the loader that belongs to this Go version.
# Both are embedded in the server binary and are not kept in git.
GEN := internal/webui/static/gen
web:
	GOOS=js GOARCH=wasm $(GO) build -trimpath -ldflags '-s -w' -o $(GEN)/vault.wasm ./cmd/webvault
	gzip -9 -n -c $(GEN)/vault.wasm > $(GEN)/vault.wasm.gz
	rm $(GEN)/vault.wasm
	cp $(WASM_EXEC)/wasm_exec.js $(GEN)/wasm_exec.js

# The browser extension, as a directory and a zip file for each browser.
extension:
	mkdir -p dist
	GOOS=js GOARCH=wasm $(GO) build -trimpath -ldflags '-s -w' -o dist/extension-core.wasm ./cmd/extension
	$(GO) run ./tools/extension -core dist/extension-core.wasm -loader $(WASM_EXEC)/wasm_exec.js -out dist/extension
	rm dist/extension-core.wasm

test:
	$(GO) test ./...

test-race:
	$(GO) test -race ./...

# The crypto core, the comparison of web addresses and the strength of passwords must come
# out the same in the browser. This runs their tests as WebAssembly under Node.js. The
# environment is trimmed because Go's wasm runner refuses to start when it is very large.
test-wasm:
	env -i HOME="$(HOME)" PATH="$(PATH):$(WASM_EXEC)" GOOS=js GOARCH=wasm $(GO) test ./internal/vaultcrypto/ ./internal/site/ ./internal/strength/

vet:
	$(GO) vet ./...
	GOOS=js GOARCH=wasm $(GO) vet ./cmd/webvault ./cmd/extension ./internal/bridge ./internal/client ./internal/promise ./internal/site

# Regenerates the crypto test vectors from the Python reference implementation.
vectors:
	python3 internal/vaultcrypto/testdata/gen_vectors.py > internal/vaultcrypto/testdata/vectors.json

ARCHS ?= amd64 arm64
release: web
	for arch in $(ARCHS); do \
		CGO_ENABLED=0 GOOS=linux GOARCH=$$arch $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o dist/linux-$$arch/ ./cmd/... || exit 1; \
	done

clean:
	rm -rf bin dist $(GEN)/vault.wasm.gz $(GEN)/wasm_exec.js
