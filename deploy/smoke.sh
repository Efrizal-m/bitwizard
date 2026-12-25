#!/usr/bin/env bash
# End-to-end smoke test for the built binaries.
#
# Starts a throwaway server in a temporary directory, drives it with the CLI as two
# devices, recovers its backup on a second throwaway server, and checks that no plaintext
# reaches the server's files. It never touches a real data directory, so it is safe to run
# on a machine that hosts a live vault.
#
# Usage: deploy/smoke.sh [directory containing bitwizardd and bwz]
set -euo pipefail

BIN_DIR="$(cd "${1:-bin}" && pwd)"
PORT="${SMOKE_PORT:-18999}"
URL="http://127.0.0.1:$PORT"
WORK="$(mktemp -d)"
SERVER_PID=""

stop_server() {
	[ -n "$SERVER_PID" ] || return 0
	kill "$SERVER_PID" 2>/dev/null || true
	wait "$SERVER_PID" 2>/dev/null || true
	SERVER_PID=""
}
trap 'stop_server; rm -rf "$WORK"' EXIT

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

# start_server NAME starts a server on a data directory of that name.
start_server() {
	"$BIN_DIR/bitwizardd" --listen "127.0.0.1:$PORT" --data-dir "$WORK/$1" 2>>"$WORK/server.log" &
	SERVER_PID=$!
	for _ in $(seq 1 100); do
		(exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null && return
		kill -0 "$SERVER_PID" 2>/dev/null || fail "server exited during start-up"
		sleep 0.1
	done
	fail "server does not answer"
}

step "start a throwaway server on $URL"
start_server data
[ -s "$WORK/data/setup-token" ] || fail "server did not write a setup token"
for f in setup-token server.key; do
	[ "$(stat -c %a "$WORK/data/$f")" = "600" ] || fail "$f is not private"
done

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
export BWZ_FILE_PASSWORD="export passphrase $RANDOM-$RANDOM-$RANDOM"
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

step "the password that was replaced is still known"
[ "$(bwz laptop history "Smoke Login" --show | awk 'NR == 2 { print $NF }')" = "$generated" ] || fail "it is not in the history"
bwz laptop health | grep "Passwords checked: 1. Nothing is wrong" || fail "unexpected report about the passwords"

step "a card with a file on the laptop, read on the phone"
bwz laptop add --type card --name "Smoke Card" --field "number=4111 1111 1111 1111" --field expires=07/99
bwz phone list | grep "Smoke Card" | grep "Visa .* 1111" || fail "the card does not look like one on the phone"
head -c 3000000 /dev/urandom >"$WORK/smoke-scan.bin"
printf '%s\n' "$SECRET" >"$WORK/smoke-codes.txt"
bwz laptop files "Smoke Card" --add "$WORK/smoke-scan.bin" --add "$WORK/smoke-codes.txt"
bwz phone files "Smoke Card" --save smoke-scan.bin --out "$WORK/got.bin"
cmp "$WORK/smoke-scan.bin" "$WORK/got.bin" || fail "the phone received a different file"
[ "$(bwz phone files "Smoke Card" --save 2 --out -)" = "$SECRET" ] || fail "the phone received a different text"
if bwz phone files "Smoke Card" --save 2 --out "$WORK/got.bin" 2>/dev/null; then
	fail "a file on this computer was overwritten"
fi

step "trash and restore"
bwz laptop rm "Smoke Login"
bwz phone list --trash | grep -q "Smoke Login" || fail "trashed item missing from the phone's trash"
bwz phone restore "Smoke Login"
bwz laptop list | grep -q "Smoke Login" || fail "restored item missing on the laptop"

step "notifications are off until the owner sets them up"
bwz laptop notify | grep "Notifications are off" || fail "unexpected answer about notifications"

step "wrong master password is refused"
if BWZ_PASSWORD="definitely the wrong one" bwz laptop list >/dev/null 2>&1; then
	fail "vault unlocked with a wrong master password"
fi

step "sessions"
bwz laptop sessions | grep -c -E 'laptop|phone' | grep -qx 2 || fail "expected two sessions"

step "back up, and test the file"
bwz laptop backup --now --download "$WORK/backup.bitwizard"
cmp "$WORK/backup.bitwizard" "$WORK"/data/backups/bitwizard-*.bitwizard || fail "the downloaded backup is not the one on the server"
bwz spare recover "$WORK/backup.bitwizard" --check >"$WORK/check"
grep "2 items, and 0 in the trash" "$WORK/check" || fail "the backup does not hold the vault"
grep "They have 2 files, of which 0 are missing" "$WORK/check" || fail "the backup does not hold the files"

step "read the local copy while the server is down"
stop_server
[ "$(bwz laptop get "Smoke Login" --field username 2>/dev/null)" = "smoke-user" ] || fail "offline read failed"

step "recover on a new server, from the backup and the master password alone"
start_server recovered
bwz spare recover "$WORK/backup.bitwizard" --server "$URL" --setup-token-file "$WORK/recovered/setup-token"
bwz spare login --server "$URL" --email smoke@example.com --device spare
[ "$(bwz spare get "Smoke Login" --field password)" = "$SECRET" ] || fail "the recovered vault holds a different password"
bwz spare files "Smoke Card" --save smoke-scan.bin --out - | cmp - "$WORK/smoke-scan.bin" || fail "the recovered vault holds a different file"

step "export and import"
bwz spare export --out "$WORK/export.bitwizard"
bwz spare import "$WORK/export.bitwizard" | grep "2 left out" || fail "an item was imported although the vault has it"
bwz spare rm "Smoke Login" --purge
bwz spare rm "Smoke Card" --purge
bwz spare import "$WORK/export.bitwizard"
[ "$(bwz spare get "Smoke Login" --field password)" = "$SECRET" ] || fail "the imported item holds a different password"
bwz spare files "Smoke Card" --save smoke-scan.bin --out - | cmp - "$WORK/smoke-scan.bin" || fail "the imported item holds a different file"
stop_server

step "no plaintext in the servers' files, the backup or the export"
files=("$WORK/data" "$WORK/recovered" "$WORK/server.log" "$WORK/backup.bitwizard" "$WORK/export.bitwizard")
grep -a -r -l -e "$SECRET" -e "$generated" -e "smoke-user" -e "Smoke Login" -e "Smoke Card" -e "4111 *1111" -e "smoke-scan" "${files[@]}" \
	&& fail "plaintext found in the files listed above"
grep -a -r -l -F -e "$BWZ_PASSWORD" -e "$BWZ_FILE_PASSWORD" "${files[@]}" && fail "a password was found in the files listed above"
for f in data/bitwizard.db recovered/bitwizard.db; do
	grep -a -q "smoke@example.com" "$WORK/$f" || fail "control check failed: $f was not scanned"
done

printf '\nSMOKE TEST PASSED (%s, %s)\n' "$("$BIN_DIR/bitwizardd" --version)" "$(uname -sm)"
