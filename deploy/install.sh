#!/usr/bin/env bash
# Installs or upgrades the BitWizard service on this machine.
#
# Run as root from a directory that holds bitwizardd, bwz and bitwizard.service.
# It is safe to run again: the account, the database and any overrides in
# /etc/bitwizard are left alone, and the database is copied aside before an upgrade.
set -euo pipefail

SRC="$(cd "$(dirname "$0")" && pwd)"
DATA=/var/lib/bitwizard
PORT=8222

[ "$(id -u)" -eq 0 ] || { echo "install.sh must run as root" >&2; exit 1; }
for f in bitwizardd bwz bitwizard.service; do
	[ -f "$SRC/$f" ] || { echo "missing $SRC/$f" >&2; exit 1; }
done

if ! id -u bitwizard >/dev/null 2>&1; then
	useradd --system --home-dir "$DATA" --shell /usr/sbin/nologin bitwizard
fi
install -d -m 0700 -o bitwizard -g bitwizard "$DATA"
install -d -m 0755 /etc/bitwizard

# Schema migrations run when the new binary starts, so keep a copy of the database
# from before the upgrade. The service is stopped first so the files are consistent;
# the write-ahead log is copied too in case the last shutdown was not clean.
systemctl stop bitwizard 2>/dev/null || true
if [ -f "$DATA/bitwizard.db" ]; then
	snapshot="$DATA/backups/$(date +%Y%m%d-%H%M%S)"
	install -d -m 0700 -o bitwizard -g bitwizard "$DATA/backups" "$snapshot"
	cp -a "$DATA"/bitwizard.db* "$snapshot/"
	# Keep the ten most recent snapshots.
	find "$DATA/backups" -mindepth 1 -maxdepth 1 -type d | sort -r | tail -n +11 | xargs -r rm -rf
fi

install -m 0755 "$SRC/bitwizardd" /usr/local/bin/bitwizardd
install -m 0755 "$SRC/bwz" /usr/local/bin/bwz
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
