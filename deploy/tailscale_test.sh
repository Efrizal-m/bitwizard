#!/usr/bin/env bash
# Tests tailscale.sh with stand-ins for tailscale, systemctl and curl. They keep their
# state in files and note every call that changes something.
set -euo pipefail

SCRIPT="$(cd "$(dirname "$0")" && pwd)/tailscale.sh"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
export WORK BITWIZARD_SETTINGS="$WORK/etc/bitwizard.env" RETRY_AFTER=0
mkdir "$WORK/bin"
stub() { cat >"$WORK/bin/$1"; chmod +x "$WORK/bin/$1"; }

stub id <<<'echo 0'
# shellcheck disable=SC2016 # expanded later, when the stand-in runs
stub systemctl <<<'[ "$1" = is-active ] || echo "systemctl $*" >>"$WORK/calls"'
stub curl <<'SH'
#!/usr/bin/env bash
echo "curl $*" >>"$WORK/curl"
case "$*" in *install.sh) cat >"$3" <<<'echo installer >>"$WORK/calls"; mv "$WORK/tailscale" "$WORK/bin/tailscale"' ;; esac
SH
cat >"$WORK/tailscale" <<'SH'
#!/usr/bin/env bash
case "$*" in
"status --json")
	printf '{\n  "Version": "1.98.1",\n  "BackendState": "%s",\n  "Peer": {"x": {"OS": "android"}}\n}\n' "$(cat "$WORK/state")"
	[ "$(cat "$WORK/state")" = Running ] ;;
"serve status") cat "$WORK/serve" ;;
"ip -4") echo 100.64.0.1 ;;
up*) echo "tailscale $*" >>"$WORK/calls"; echo Running >"$WORK/state" ;;
"serve --bg 8222")
	echo "tailscale $*" >>"$WORK/calls"
	printf 'https://bitwizard.yak-bebop.ts.net (tailnet only)\n|-- / proxy http://127.0.0.1:8222\n' >"$WORK/serve" ;;
*) echo "unexpected: tailscale $*" >&2; exit 64 ;;
esac
SH
chmod +x "$WORK/tailscale"

# run STATE SERVE_STATUS [ARG]... starts the script on a server in that condition.
run() {
	printf '%s\n' "$1" >"$WORK/state"
	printf '%s\n' "$2" >"$WORK/serve"
	: >"$WORK/calls"
	PATH="$WORK/bin:/usr/bin:/bin" "$SCRIPT" "${@:3}" >"$WORK/out" 2>&1
}
fail() { printf 'FAILED: %s\n' "$1" >&2; sed 's/^/  /' "$WORK/out" "$WORK/calls" >&2; exit 1; }
calls() { [ "$(cat "$WORK/calls")" = "$1" ] || fail "$2: expected these calls: $1"; }
says() { grep -qF -- "$1" "$WORK/out" || fail "missing in the output: $1"; }
settings() { [ "$(cat "$BITWIZARD_SETTINGS")" = "$1" ] || fail "unexpected settings: $(cat "$BITWIZARD_SETTINGS")"; }

echo "a new server: installs, signs in, shares"
run NeedsLogin "No serve config" || fail "exit code"
calls $'installer\ntailscale up --hostname=bitwizard\nsystemctl restart bitwizard\ntailscale serve --bg 8222' "new server"
settings BITWIZARD_TRUST_PROXY=1
says "BitWizard is at https://bitwizard.yak-bebop.ts.net"
grep -qF -- '--resolve bitwizard.yak-bebop.ts.net:443:100.64.0.1 https://bitwizard.yak-bebop.ts.net/api/v1/status' "$WORK/curl" || fail "address was not checked"

echo "a second run changes nothing"
run Running "$(cat "$WORK/serve")" || fail "exit code"
calls "" "second run"
says "BitWizard is at https://bitwizard.yak-bebop.ts.net"

echo "other settings stay, and an old value is replaced"
printf 'BITWIZARD_LOG_JSON=1\nBITWIZARD_TRUST_PROXY=0' >"$BITWIZARD_SETTINGS" # no newline at the end
run Stopped "No serve config" vault || fail "exit code"
calls $'tailscale up\nsystemctl restart bitwizard\ntailscale serve --bg 8222' "stopped"
settings $'BITWIZARD_LOG_JSON=1\nBITWIZARD_TRUST_PROXY=1'

echo "a name can be chosen"
run NeedsLogin "No serve config" vault || fail "exit code"
calls $'tailscale up --hostname=vault\ntailscale serve --bg 8222' "name"

echo "something else that is shared already is left alone"
other=$'https://box.yak-bebop.ts.net (tailnet only)\n|-- / proxy http://127.0.0.1:3000'
! run Running "$other" || fail "it went on"
calls "" "other service"
says "https=8443"

echo "BitWizard next to something else, on a port of its own"
run Running "$other"$'\n\nhttps://box.yak-bebop.ts.net:8443 (tailnet only)\n|-- / proxy http://127.0.0.1:8222' || fail "exit code"
calls "" "own port"
says "BitWizard is at https://box.yak-bebop.ts.net:8443"
tail -n 1 "$WORK/curl" | grep -qF -- '--resolve box.yak-bebop.ts.net:8443:100.64.0.1' || fail "wrong address was checked"

echo "an address that is open to the internet gets a warning"
run Running $'# Funnel on:\n#     - https://box.yak-bebop.ts.net\n\nhttps://box.yak-bebop.ts.net (Funnel on)\n|-- / proxy http://127.0.0.1:8222' || fail "exit code"
says "reachable from the whole internet"

echo "an address that does not answer yet is not a failure"
stub curl <<<'exit 22'
run Running $'https://box.yak-bebop.ts.net (tailnet only)\n|-- / proxy http://127.0.0.1:8222' || fail "exit code"
says "does not answer yet"
says "BitWizard is at https://box.yak-bebop.ts.net"

echo "nothing happens while the service is down, or without root"
stub systemctl <<<'exit 3'
! run Running "No serve config" || fail "it went on"
calls "" "service down"
stub id <<<'echo 1000'
! run Running "No serve config" || fail "it went on"
says "must run as root"

echo "TAILSCALE SCRIPT TEST PASSED"
