#!/usr/bin/env bash
# Assembles printer-monitor_<version>_<arch>.deb from an already-built
# release binary. Run from the project root:
#
#   cargo build --release
#   ./packaging/linux/build-deb.sh [version]
#
# Set BIN=path to package a binary from somewhere else.
#
# Needs dpkg-deb (part of dpkg -- already on every Debian/Ubuntu system).
set -euo pipefail

VERSION="${1:-0.1.0}"
ARCH="$(dpkg --print-architecture 2>/dev/null || echo amd64)"
PKG_NAME="printer-monitor"

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT_DIR"

BIN="${BIN:-target/release/printer_monitor}"
if [[ ! -x "$BIN" ]]; then
    echo "error: $BIN not found -- run 'cargo build --release' first" >&2
    exit 1
fi

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

mkdir -p "$STAGE/DEBIAN"
mkdir -p "$STAGE/opt/printer-monitor/bin"
mkdir -p "$STAGE/opt/printer-monitor/migrations/sqlite"
mkdir -p "$STAGE/opt/printer-monitor/migrations/mysql"
mkdir -p "$STAGE/opt/printer-monitor/templates"
mkdir -p "$STAGE/etc/printer-monitor"
mkdir -p "$STAGE/lib/systemd/system"

install -m 755 "$BIN" "$STAGE/opt/printer-monitor/bin/printer_monitor"
cp migrations/sqlite/*.sql "$STAGE/opt/printer-monitor/migrations/sqlite/"
cp migrations/mysql/*.sql "$STAGE/opt/printer-monitor/migrations/mysql/"
cp -r templates/. "$STAGE/opt/printer-monitor/templates/"
install -m 644 .env.example "$STAGE/etc/printer-monitor/.env.example"
install -m 644 packaging/linux/printer-monitor.service "$STAGE/lib/systemd/system/printer-monitor.service"
install -m 644 packaging/linux/printer-monitor-poll.service "$STAGE/lib/systemd/system/printer-monitor-poll.service"
install -m 644 packaging/linux/printer-monitor-poll.timer "$STAGE/lib/systemd/system/printer-monitor-poll.timer"

cat > "$STAGE/DEBIAN/control" <<EOF
Package: $PKG_NAME
Version: $VERSION
Section: net
Priority: optional
Architecture: $ARCH
Maintainer: Printer Monitor packager <noreply@example.com>
Depends: adduser, systemd
Recommends: iputils-ping
Description: Printer fleet monitor over SNMP and IPP
 Polls a fleet of network printers over hand-rolled SNMPv1/v2c/v3 and IPP
 clients, stores results in SQLite or MySQL, and serves a login-gated web
 dashboard with per-printer reports and CSV export. Installs as a systemd
 service (printer-monitor.service) plus a polling timer
 (printer-monitor-poll.timer).
EOF

install -m 755 packaging/linux/postinst "$STAGE/DEBIAN/postinst"
install -m 755 packaging/linux/prerm "$STAGE/DEBIAN/prerm"
install -m 755 packaging/linux/postrm "$STAGE/DEBIAN/postrm"

cat > "$STAGE/DEBIAN/conffiles" <<EOF
/etc/printer-monitor/.env.example
EOF

chmod -R go-w "$STAGE"
OUT="${PKG_NAME}_${VERSION}_${ARCH}.deb"
dpkg-deb --build --root-owner-group "$STAGE" "$OUT"
echo "Built $OUT"
echo "Install with: sudo apt install ./$OUT   (or: sudo dpkg -i ./$OUT)"
