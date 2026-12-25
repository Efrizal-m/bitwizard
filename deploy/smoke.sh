#!/usr/bin/env bash
# End-to-end smoke test for the built binaries.
#
# Starts a throwaway server in a temporary directory, drives it with the CLI as two
# devices, and checks that no plaintext reaches the server's files. It never touches
# a real data directory, so it is safe to run on a machine that hosts a live vault.
#
# Usage: deploy/smoke.sh [directory containing bitwizardd and bwz]
set -euo pipefail

BIN_DIR="$(cd "${1:-bin}" && pwd)"
PORT="${SMOKE_PORT:-18999}"
URL="http://127.0.0.1:$PORT"
WORK="$(mktemp -d)"
SERVER_PID=""

cleanup() {
	[ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null || true
	rm -rf "$WORK"
}
trap cleanup EXIT

step() { printf '\n== %s\n' "$1"; }
fail() { printf 'SMOKE TEST FAILED: %s\n' "$1" >&2; [ -f "$WORK/server.log" ] && tail -n 20 "$WORK/server.log" >&2; exit 1; }
bwz() { BWZ_HOME="$WORK/$1" "$BIN_DIR/bwz" "${@:2}"; }

# A minimal HTTP request, so the test needs no curl: http METHOD PATH [HEADER]...
http() {
	exec 4<>"/dev/tcp/127.0.0.1/$PORT"
	{
		printf '%s %s HTTP/1.1\r\nHost: 127.0.0.1:%s\r\nConnection: close\r\nContent-Length: 0\r\n' "$1" "$2" "$PORT"
		[ $# -lt 3 ] || printf '%s\r\n' "${@:3}"
		printf '\r\n'
	} >&4
	cat <&4 >"$WORK/response"
	exec 4>&-
}

step "start a throwaway server on $URL"
"$BIN_DIR/bitwizardd" --listen "127.0.0.1:$PORT" --data-dir "$WORK/data" 2>"$WORK/server.log" &
SERVER_PID=$!
for _ in $(seq 1 100); do
	(exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null && break
	kill -0 "$SERVER_PID" 2>/dev/null || fail "server exited during start-up"
	sleep 0.1
done
[ -s "$WORK/data/setup-token" ] || fail "server did not write a setup token"
[ "$(stat -c %a "$WORK/data/setup-token")" = "600" ] || fail "setup token file is not private"

step "web vault"
http GET /
grep -q '^HTTP/1.1 200' "$WORK/response" || fail "the page is not served; was the binary built with make?"
grep -q "script-src 'self' 'wasm-unsafe-eval'" "$WORK/response" || fail "the page has no content security policy"
assets="$(sed -n 's|.*src="\(/assets/[0-9a-f]*\)/app.js".*|\1|p' "$WORK/response")"
[ -n "$assets" ] || fail "the page does not reference its script"
http GET "$assets/vault.wasm" 'Accept-Encoding: gzip'
grep -a -q '^Content-Type: application/wasm' "$WORK/response" || fail "the WebAssembly module is not served"
[ "$(wc -c <"$WORK/response")" -gt 500000 ] || fail "the WebAssembly module is truncated"
http POST /api/v1/auth/login 'Origin: https://evil.example' 'Sec-Fetch-Site: cross-site'
grep -q '^HTTP/1.1 403' "$WORK/response" || fail "a request from another website was not refused"

export BWZ_PASSWORD="smoke passphrase $RANDOM-$RANDOM-$RANDOM"
SECRET="smoke-canary-$RANDOM$RANDOM$RANDOM"

step "create the account and sign in on two devices"
bwz laptop setup --server "$URL" --email smoke@example.com --setup-token-file "$WORK/data/setup-token"
[ ! -e "$WORK/data/setup-token" ] || fail "setup token still exists after setup"
bwz laptop login --server "$URL" --email smoke@example.com --device laptop
bwz phone login --server "$URL" --email smoke@example.com --device phone

step "add on the laptop, read on the phone"
bwz laptop add --name "Smoke Login" --username smoke-user --uri https://example.com --tag smoke --generate
generated="$(bwz laptop get "Smoke Login" --field password)"
[ "${#generated}" -eq 20 ] || fail "generated password has length ${#generated}, expected 20"
[ "$(bwz phone get "Smoke Login" --field password)" = "$generated" ] || fail "phone decrypted a different password"

step "edit on the phone, read on the laptop"
printf '%s\n' "$SECRET" | bwz phone edit "Smoke Login" --password-stdin
[ "$(bwz laptop get "Smoke Login" --field password)" = "$SECRET" ] || fail "laptop did not receive the phone's edit"

step "trash and restore"
bwz laptop rm "Smoke Login"
bwz phone list --trash | grep -q "Smoke Login" || fail "trashed item missing from the phone's trash"
bwz phone restore "Smoke Login"
bwz laptop list | grep -q "Smoke Login" || fail "restored item missing on the laptop"

step "wrong master password is refused"
if BWZ_PASSWORD="definitely the wrong one" bwz laptop list >/dev/null 2>&1; then
	fail "vault unlocked with a wrong master password"
fi

step "sessions"
bwz laptop sessions | grep -c -E 'laptop|phone' | grep -qx 2 || fail "expected two sessions"

step "read the local copy while the server is down"
kill "$SERVER_PID" && wait "$SERVER_PID" 2>/dev/null || true
SERVER_PID=""
[ "$(bwz laptop get "Smoke Login" --field username 2>/dev/null)" = "smoke-user" ] || fail "offline read failed"

step "no plaintext in the server's files"
grep -a -l -e "$SECRET" -e "$generated" -e "smoke-user" -e "Smoke Login" "$WORK"/data/* "$WORK/server.log" 2>/dev/null \
	&& fail "plaintext found in the files listed above"
grep -a -q -F "$BWZ_PASSWORD" "$WORK"/data/* "$WORK/server.log" && fail "master password found in the server's files"
grep -a -q "smoke@example.com" "$WORK/data/bitwizard.db" || fail "control check failed: database was not scanned"

printf '\nSMOKE TEST PASSED (%s, %s)\n' "$("$BIN_DIR/bitwizardd" --version)" "$(uname -sm)"
