#!/usr/bin/env bash
# Makes BitWizard reachable from your own phones and laptops through Tailscale, with a
# real HTTPS certificate. Nothing is opened to the internet.
#
# Usage, as root on the server: bitwizard-tailscale [NAME]
#
# NAME is what this server will be called in your tailnet, if it is not part of one yet.
# It ends up in the address and in the public log of certificates. Default: bitwizard.
#
# It is safe to run again. To undo it: tailscale serve --https=443 off
set -euo pipefail

NAME="${1:-bitwizard}"
SETTINGS="${BITWIZARD_SETTINGS:-/etc/bitwizard/bitwizard.env}"
TARGET=http://127.0.0.1:8222

fail() { printf '%s\n' "$1" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || fail "bitwizard-tailscale must run as root"
systemctl is-active --quiet bitwizard || fail "The bitwizard service is not running. Install it first."

if ! command -v tailscale >/dev/null; then
	echo "Installing Tailscale with its official script, https://tailscale.com/install.sh"
	installer="$(mktemp)"
	trap 'rm -f "$installer"' EXIT
	# Downloaded completely before it runs, so a broken connection cannot run half of it.
	if command -v curl >/dev/null; then
		curl -fsSL -o "$installer" https://tailscale.com/install.sh
	else
		wget -q -O "$installer" https://tailscale.com/install.sh
	fi
	sh "$installer"
fi

state="$(tailscale status --json 2>/dev/null | sed -n 's/^ *"BackendState": *"\([A-Za-z]*\)".*/\1/p')" || true
case "$state" in
Running) ;;
Stopped) tailscale up ;;
*)
	echo "Open the link below, and sign in with the account that you will also use on your phone."
	tailscale up --hostname="$NAME"
	;;
esac

# Tailscale ends the TLS connection and passes on who is asking. The server has to know
# that it may believe those headers; it listens on 127.0.0.1 only, so nobody else can
# send them from outside.
if ! grep -qsx 'BITWIZARD_TRUST_PROXY=1' "$SETTINGS"; then
	install -d -m 0755 "$(dirname "$SETTINGS")"
	settings="$(grep -sv '^BITWIZARD_TRUST_PROXY=' "$SETTINGS" || true)"
	printf '%s\n' ${settings:+"$settings"} 'BITWIZARD_TRUST_PROXY=1' >"$SETTINGS"
	systemctl restart bitwizard
fi

shared="$(tailscale serve status)"
if ! grep -qF "proxy $TARGET" <<<"$shared"; then
	if ! grep -q 'No serve config' <<<"$shared"; then
		printf '%s\n\n' "$shared" >&2
		fail "This server already shares the above through Tailscale, and that was left alone. To share BitWizard next to it, run this and then try again: tailscale serve --bg --https=8443 8222"
	fi
	# The first time, this may print a link where HTTPS is switched on for the tailnet.
	tailscale serve --bg 8222
	shared="$(tailscale serve status)"
fi
address="$(awk -v target="$TARGET" '/^https:/ { url = $1 } $NF == target && $(NF-1) == "proxy" { print url; exit }' <<<"$shared")"
[ -n "$address" ] || fail "Tailscale does not share BitWizard yet. See what is wrong with: tailscale serve status"
if grep -F "$address " <<<"$shared" | grep -q 'Funnel on'; then
	echo "WARNING: Tailscale Funnel makes this address reachable from the whole internet." >&2
fi

if command -v curl >/dev/null; then
	echo "Checking the address. The first time takes a moment, because the certificate is issued now."
	host="${address#https://}"
	port="${host##*:}"
	[ "$port" != "$host" ] || port=443
	for attempt in 1 2 3 4 5; do
		! curl -fsS -o /dev/null --max-time 30 --noproxy '*' --resolve "${host%%:*}:$port:$(tailscale ip -4)" "$address/api/v1/status" 2>/dev/null || break
		[ "$attempt" -lt 5 ] || echo "It does not answer yet. Try it from your phone in a few minutes. If it still fails: journalctl -u tailscaled" >&2
		sleep "${RETRY_AFTER:-5}"
	done
fi

cat <<TEXT

BitWizard is at $address
Only devices that are signed in to your tailnet can open it.

On your phone, install the Tailscale app, sign in with the same account, and open that address.

One thing is left to do, or this server drops out of your tailnet in 180 days: open
https://login.tailscale.com/admin/machines, find this server, and choose "Disable key expiry".
TEXT
