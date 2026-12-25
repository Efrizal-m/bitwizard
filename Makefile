GO ?= go
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)
WASM_EXEC := $(shell $(GO) env GOROOT)/lib/wasm

.PHONY: build test test-race test-wasm vet vectors release clean

build:
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o bin/ ./cmd/...

test:
	$(GO) test ./...

test-race:
	$(GO) test -race ./...

# The crypto core must behave identically in the browser. This runs its tests as
# WebAssembly under Node.js. The environment is trimmed because Go's wasm runner
# refuses to start when the environment is very large.
test-wasm:
	env -i HOME="$(HOME)" PATH="$(PATH):$(WASM_EXEC)" GOOS=js GOARCH=wasm $(GO) test ./internal/vaultcrypto/

vet:
	$(GO) vet ./...

# Regenerates the crypto test vectors from the Python reference implementation.
vectors:
	python3 internal/vaultcrypto/testdata/gen_vectors.py > internal/vaultcrypto/testdata/vectors.json

release:
	for arch in amd64 arm64; do \
		CGO_ENABLED=0 GOOS=linux GOARCH=$$arch $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o dist/linux-$$arch/ ./cmd/... || exit 1; \
	done

clean:
	rm -rf bin dist
