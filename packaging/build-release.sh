#!/usr/bin/env bash
# Builds the release files into dist/: a zip each for Linux and Windows
# (64-bit x86) and SHA256SUMS.txt. The version comes from Cargo.toml. Used by
# .github/workflows/release-build.yml, and works on any Debian/Ubuntu machine:
#
#   sudo apt install musl-tools gcc-mingw-w64-x86-64 zip
#   rustup target add x86_64-unknown-linux-musl x86_64-pc-windows-gnu
#   ./packaging/build-release.sh
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

LINUX=x86_64-unknown-linux-musl
WINDOWS=x86_64-pc-windows-gnu
VERSION="$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -n 1)"
[[ -n "$VERSION" ]] || { echo "error: no version in Cargo.toml" >&2; exit 1; }

cargo build --release --locked --target "$LINUX" --target "$WINDOWS"
TARGET_DIR="${CARGO_TARGET_DIR:-target}"

linux="printer-monitor-$VERSION-linux-x86_64"
windows="printer-monitor-$VERSION-windows-x86_64"
rm -rf dist
mkdir -p "dist/$linux" "dist/$windows"

cp "$TARGET_DIR/$LINUX/release/printer_monitor" README.md packaging/linux/INSTALL.txt .env.example "dist/$linux/"
BIN="$TARGET_DIR/$LINUX/release/printer_monitor" ./packaging/linux/build-deb.sh "$VERSION"
mv "printer-monitor_${VERSION}_amd64.deb" "dist/$linux/"

cp "$TARGET_DIR/$WINDOWS/release/printer_monitor.exe" README.md packaging/windows/INSTALL.txt packaging/windows/*.ps1 "dist/$windows/"
cp -r migrations templates "dist/$windows/"

cd dist
zip -qr "$linux.zip" "$linux"
zip -qr "$windows.zip" "$windows"
rm -r "$linux" "$windows"
sha256sum ./*.zip | sed 's# \./# #' > SHA256SUMS.txt
cat SHA256SUMS.txt
