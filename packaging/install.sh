#!/bin/sh
# rewind install script.
#
#   curl -fsSL https://get.rewind.sh/install.sh | sh
#
# This script only ever: downloads one release tarball from GitHub,
# checks its sha256 against the checksums file published alongside it,
# and copies the single static binary inside to /usr/local/bin. It
# makes no other change to your system, and it does not run anything
# as root unless you already invoked it as root (or piped it through
# sudo yourself).
#
# Prefer not to pipe a script into a shell? That's a reasonable
# position and rewind is a single static binary with no install-time
# logic worth automating away. Do this instead:
#
#   1. Pick your release from https://github.com/rewind-project/rewind/releases
#   2. Download the tarball for your architecture and its
#      accompanying checksums.txt
#   3. sha256sum -c checksums.txt --ignore-missing
#   4. tar xzf rewind_<version>_linux_<arch>.tar.gz
#   5. sudo install -m 0755 rewind /usr/local/bin/rewind
#   6. sudo rewind init
#
# Or use a distro package instead of this script:
#   - .deb: download the .deb from the same releases page, `dpkg -i`
#   - Homebrew (for driving a remote box from a Mac): brew install
#     rewind-project/tap/rewind

set -eu

REPO="rewind-project/rewind"
INSTALL_DIR="${REWIND_INSTALL_DIR:-/usr/local/bin}"
VERSION="${REWIND_VERSION:-latest}"

log() { printf '%s\n' "$*" >&2; }
die() { log "error: $*"; exit 1; }

need() {
	command -v "$1" >/dev/null 2>&1 || die "'$1' is required but not found on PATH"
}

need curl
need tar
need sha256sum
need mktemp

os="$(uname -s)"
[ "$os" = "Linux" ] || die "rewind only ships Linux builds; detected $os"

arch="$(uname -m)"
case "$arch" in
	x86_64|amd64) goarch="amd64" ;;
	aarch64|arm64) goarch="arm64" ;;
	*) die "unsupported architecture: $arch" ;;
esac

if [ "$VERSION" = "latest" ]; then
	base_url="https://github.com/${REPO}/releases/latest/download"
else
	base_url="https://github.com/${REPO}/releases/download/${VERSION}"
fi

archive="rewind_linux_${goarch}.tar.gz"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

log "Downloading ${archive} (${VERSION})..."
curl -fsSL -o "${tmp}/${archive}" "${base_url}/${archive}"
curl -fsSL -o "${tmp}/checksums.txt" "${base_url}/checksums.txt"

log "Verifying checksum..."
( cd "$tmp" && sha256sum -c checksums.txt --ignore-missing ) \
	|| die "checksum verification failed — the download may be corrupt or tampered with; not installing anything"

tar -xzf "${tmp}/${archive}" -C "$tmp" rewind

if [ -w "$INSTALL_DIR" ]; then
	install -m 0755 "${tmp}/rewind" "${INSTALL_DIR}/rewind"
else
	need sudo
	sudo install -m 0755 "${tmp}/rewind" "${INSTALL_DIR}/rewind"
fi

log "Installed ${INSTALL_DIR}/rewind"
log ""
log "Next: run 'rewind init' as root to see exactly what it will watch"
log "and where its data will live, before it writes anything."
