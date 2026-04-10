#!/bin/sh
set -eu

ROOT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
CACHE_DIR="$ROOT_DIR/.cache/node"
NODE_VERSION="${NODE_VERSION:-v20.19.0}"
detect_platform() {
	os=$(uname -s | tr '[:upper:]' '[:lower:]')
	arch=$(uname -m)
	case "$os" in
		linux) os="linux" ;;
		darwin) os="darwin" ;;
		*) echo "unsupported OS: $os" >&2; exit 1 ;;
	esac
	case "$arch" in
		x86_64|amd64) arch="x64" ;;
		aarch64|arm64) arch="arm64" ;;
		*) echo "unsupported arch: $arch" >&2; exit 1 ;;
	esac
	printf '%s-%s' "$os" "$arch"
}
PLATFORM=$(detect_platform)
ARCHIVE="node-$NODE_VERSION-$PLATFORM.tar.xz"
URL="https://nodejs.org/dist/$NODE_VERSION/$ARCHIVE"
INSTALL_DIR="$CACHE_DIR/node-$NODE_VERSION-$PLATFORM"
BIN_DIR="$INSTALL_DIR/bin"

if [ "${1:-}" = "--print-bin" ]; then
	if [ ! -x "$BIN_DIR/node" ]; then
		"$0" >/dev/null
	fi
	printf '%s\n' "$BIN_DIR"
	exit 0
fi

mkdir -p "$CACHE_DIR"

if [ ! -x "$BIN_DIR/node" ]; then
	tmp_archive="$CACHE_DIR/$ARCHIVE"
	rm -f "$tmp_archive"
	curl -fsSL "$URL" -o "$tmp_archive"
	rm -rf "$INSTALL_DIR"
	mkdir -p "$INSTALL_DIR"
	tar -xJf "$tmp_archive" --strip-components=1 -C "$INSTALL_DIR"
fi

printf '%s\n' "$BIN_DIR"
