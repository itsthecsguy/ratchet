#!/usr/bin/env sh
# Install a prebuilt Ratchet release binary from GitHub Releases.
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/itsthecsguy/ratchet/main/scripts/install.sh | sh
#   RATCHET_VERSION=v0.1.4 sh scripts/install.sh
#   RATCHET_INSTALL_DIR="$HOME/.local/bin" sh scripts/install.sh

set -eu

REPO="itsthecsguy/ratchet"
INSTALL_DIR="${RATCHET_INSTALL_DIR:-$HOME/.local/bin}"

need() {
    command -v "$1" >/dev/null 2>&1 || {
        echo "ratchet install: required command not found: $1" >&2
        exit 1
    }
}

need curl
need tar

OS="$(uname -s)"
ARCH="$(uname -m)"

case "$OS" in
    Linux)
        case "$ARCH" in
            x86_64|amd64)  TARGET="x86_64-unknown-linux-gnu" ;;
            aarch64|arm64) TARGET="aarch64-unknown-linux-gnu" ;;
            *)
                echo "ratchet install: unsupported Linux architecture: $ARCH (build with: cargo install --git https://github.com/${REPO} --locked ratchet-cli)" >&2
                exit 1
                ;;
        esac
        ;;
    Darwin)
        case "$ARCH" in
            arm64|aarch64) TARGET="aarch64-apple-darwin" ;;
            x86_64|amd64)  TARGET="x86_64-apple-darwin" ;;
            *)
                echo "ratchet install: unsupported macOS architecture: $ARCH (build with: cargo install --git https://github.com/${REPO} --locked ratchet-cli)" >&2
                exit 1
                ;;
        esac
        ;;
    *)
        echo "ratchet install: unsupported OS: $OS (build with: cargo install --git https://github.com/${REPO} --locked ratchet-cli)" >&2
        exit 1
        ;;
esac

if [ -n "${RATCHET_VERSION:-}" ]; then
    VERSION="$RATCHET_VERSION"
else
    LATEST_URL="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/${REPO}/releases/latest")"
    LATEST_URL="${LATEST_URL%%\?*}"
    LATEST_URL="${LATEST_URL%/}"
    VERSION="${LATEST_URL##*/}"
    case "$VERSION" in
        v*) ;;
        *)
            echo "ratchet install: could not resolve latest release tag (set RATCHET_VERSION=v0.1.4)" >&2
            exit 1
            ;;
    esac
fi

ARCHIVE="ratchet-${VERSION}-${TARGET}.tar.gz"
BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"

TMP_DIR="$(mktemp -d)"
cleanup() { rm -rf "$TMP_DIR"; }
trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM

echo "Downloading ratchet ${VERSION} (${TARGET})..."
curl -fsSL "${BASE_URL}/${ARCHIVE}" -o "${TMP_DIR}/${ARCHIVE}"
curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${TMP_DIR}/SHA256SUMS.txt"

EXPECTED="$(grep "  ${ARCHIVE}\$" "${TMP_DIR}/SHA256SUMS.txt" | awk '{print $1}')"
if [ -z "$EXPECTED" ]; then
    echo "ratchet install: ${ARCHIVE} not listed in SHA256SUMS.txt" >&2
    exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
    ACTUAL="$(sha256sum "${TMP_DIR}/${ARCHIVE}" | awk '{print $1}')"
elif command -v shasum >/dev/null 2>&1; then
    ACTUAL="$(shasum -a 256 "${TMP_DIR}/${ARCHIVE}" | awk '{print $1}')"
else
    echo "ratchet install: neither sha256sum nor shasum found to verify checksum" >&2
    exit 1
fi

if [ "$EXPECTED" != "$ACTUAL" ]; then
    echo "ratchet install: checksum mismatch for ${ARCHIVE}" >&2
    echo "  expected: ${EXPECTED}" >&2
    echo "  actual:   ${ACTUAL}" >&2
    exit 1
fi

tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "${TMP_DIR}"
mkdir -p "${INSTALL_DIR}"
install -m 755 "${TMP_DIR}/ratchet-${VERSION}-${TARGET}/ratchet" "${INSTALL_DIR}/ratchet"

echo "Installed ratchet ${VERSION} to ${INSTALL_DIR}/ratchet"
case ":${PATH}:" in
    *":${INSTALL_DIR}:"*) ;;
    *)
        echo "Note: ${INSTALL_DIR} is not on your PATH. Add it with:"
        echo "  export PATH=\"${INSTALL_DIR}:\$PATH\""
        ;;
esac
