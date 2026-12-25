#!/usr/bin/env bash
# Installs or upgrades the BitWizard service on this machine.
#
# Run as root from a directory that holds bitwizardd, bwz, bitwizard.service and
# tailscale.sh.
# It is safe to run again: the account, the database and any overrides in
# /etc/bitwizard are left alone. Before an upgrade the database and the programs are
# copied aside; docs/deploy-vps.md tells how to go back to them.
set -euo pipefail

SRC="$(cd "$(dirname "$0")" && pwd)"
DATA=/var/lib/bitwizard
SNAPSHOTS=/var/backups/bitwizard
PORT=8222

[ "$(id -u)" -eq 0 ] || { echo "install.sh must run as root" >&2; exit 1; }
for f in bitwizardd bwz bitwizard.service tailscale.sh; do
	[ -f "$SRC/$f" ] || { echo "missing $SRC/$f" >&2; exit 1; }
done

if ! id -u bitwizard >/dev/null 2>&1; then
	useradd --system --home-dir "$DATA" --shell /usr/sbin/nologin bitwizard
fi
install -d -m 0700 -o bitwizard -g bitwizard "$DATA"
install -d -m 0755 /etc/bitwizard

# Schema migrations run when the new binary starts, and the old binary does not open the
# result, so both are kept from before the upgrade. The service is stopped first so the
# files are consistent; the write-ahead log is copied too in case the last shutdown was
# not clean. They go where the service cannot write, because root puts them back.
systemctl stop bitwizard 2>/dev/null || true
if [ -f "$DATA/bitwizard.db" ]; then
	snapshot="$SNAPSHOTS/$(date +%Y%m%d-%H%M%S)"
	install -d -m 0700 "$SNAPSHOTS" "$snapshot"
	cp -a "$DATA"/bitwizard.db* "$snapshot/"
	for f in bitwizardd bwz; do
		[ ! -f "/usr/local/bin/$f" ] || cp -a "/usr/local/bin/$f" "$snapshot/"
	done
	# Earlier versions of this script kept them next to the encrypted backups.
	[ ! -d "$DATA/backups" ] || find "$DATA/backups" -mindepth 1 -maxdepth 1 -type d -name '20*-*' -exec mv -t "$SNAPSHOTS" {} +
	# Keep the five most recent snapshots.
	find "$SNAPSHOTS" -mindepth 1 -maxdepth 1 -type d | sort -r | tail -n +6 | xargs -r rm -rf
fi

install -m 0755 "$SRC/bitwizardd" /usr/local/bin/bitwizardd
install -m 0755 "$SRC/bwz" /usr/local/bin/bwz
install -m 0755 "$SRC/tailscale.sh" /usr/local/sbin/bitwizard-tailscale
install -m 0644 "$SRC/bitwizard.service" /etc/systemd/system/bitwizard.service
systemctl daemon-reload
systemctl enable bitwizard >/dev/null 2>&1
systemctl restart bitwizard

for _ in $(seq 1 50); do
	(exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null && break
	sleep 0.2
done
if ! systemctl is-active --quiet bitwizard || ! (exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null; then
	echo "bitwizard did not come up; recent log:" >&2
	journalctl -u bitwizard -n 30 --no-pager >&2 || true
	exit 1
fi

echo "bitwizardd $(/usr/local/bin/bitwizardd --version) is running on 127.0.0.1:$PORT"
if [ -f "$DATA/setup-token" ]; then
	cat <<-TEXT
	No account yet. Create it from your own computer, not on this server, so that the
	master password is never typed here:
	  1. On your computer, open a tunnel and leave it running:
	       ssh -N -L $PORT:127.0.0.1:$PORT USER@THIS_SERVER
	  2. Open http://127.0.0.1:$PORT in your browser.
	  3. Enter the setup token, which this command on the server prints:
	       cat $DATA/setup-token
	TEXT
fi
if ! grep -qsx 'BITWIZARD_TRUST_PROXY=1' /etc/bitwizard/bitwizard.env; then
	echo "To use it from your phone, run this on the server once: bitwizard-tailscale"
fi
