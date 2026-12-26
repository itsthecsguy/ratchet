#!/usr/bin/env sh
# Install a prebuilt Ratchet release binary from GitHub Releases.
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/itsthecsguy/ratchet/main/scripts/install.sh | sh
#   RATCHET_VERSION=v0.1.4 sh scripts/install.sh
#   RATCHET_INSTALL_DIR="$HOME/.local/bin" sh scripts/install.sh
#
# The archive is checked against SHA256SUMS.txt of its release. Where `gh` is
# installed and signed in, its build provenance attestation is verified too:
# built by this repository's release workflow, from the tag. An archive that
# fails that check is not installed. RATCHET_SKIP_ATTESTATION=1 installs on
# the checksum alone. RATCHET_REQUIRE_ATTESTATION=1 installs nothing unless
# `gh` verified the attestation (no `gh`, signed out, an old `gh`, a release
# before v0.2.1 or RATCHET_SKIP_ATTESTATION all stop the install); the
# workflow `ratchet ci init` writes sets it.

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

# fetch URL FILE. A try ends when there is no connection after 15 seconds or
# when less than 1,000 bytes a second arrive for 15 seconds, and the next one
# goes on from the bytes that are there. A server that cannot do that sends the
# file from its start. After each try that got no further the next one waits 60
# seconds longer, for a server or a proxy that needs its time before the file
# comes. Three such tries in a row end it (10,000 bytes more are further), and
# so do 30 minutes. An answer such as 404 is not asked for twice. The checksum
# is taken of the whole file, whatever tries it came from. `ratchet update` has
# the same limits.
fetch() {
    url="$1"
    file="$2"
    end=$(($(date +%s) + 1800))
    best=0
    idle=0
    resume="-C -"
    while :; do
        code=0
        limit=$((15 + 60 * idle))
        part=""
        [ ! -s "$file" ] || part="$resume"
        # shellcheck disable=SC2086 # two words, or none
        answer="$(curl -fsSL --connect-timeout "$limit" --speed-limit 1000 --speed-time "$limit" \
            --max-time $((end - $(date +%s))) $part -w '%{http_code}' -o "$file" "$url")" || code=$?
        [ "$code" -ne 0 ] || return 0
        # The status first: curl's code for a 404 is not the same everywhere.
        case "$answer" in
            408|429|5??) ;;
            416) resume="" ;;
            4??) break ;;
            *)
                case "$code" in
                    33|36) resume="" ;;
                    # No name, no connection, a short answer, a stall, TLS, a
                    # cut line.
                    6|7|16|18|28|35|52|55|56|92) ;;
                    *) break ;;
                esac
                ;;
        esac
        size=0
        [ ! -f "$file" ] || size=$(($(wc -c <"$file")))
        if [ "$size" -ge $((best + 10000)) ]; then
            best="$size"
            idle=0
        else
            idle=$((idle + 1))
        fi
        [ "$idle" -lt 3 ] && [ $(($(date +%s) + 5)) -lt "$end" ] || break
        echo "ratchet install: the download stopped, trying again" >&2
        sleep $((idle + 1))
    done
    echo "ratchet install: could not download ${url}" >&2
    return "$code"
}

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
    LATEST_URL="$(curl -fsSLI --max-time 120 -o /dev/null -w '%{url_effective}' "https://github.com/${REPO}/releases/latest")" || {
        echo "ratchet install: could not ask GitHub for the latest release (try again, or set RATCHET_VERSION=v0.1.4)" >&2
        exit 1
    }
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
    # /releases/latest never names a prerelease; one there was published as
    # a release by mistake, and is installed only when asked for by name.
    case "${VERSION%%+*}" in
        *-*)
            echo "ratchet install: the latest release resolves to ${VERSION}, a prerelease; a prerelease is installed only when asked for: RATCHET_VERSION=${VERSION}" >&2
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
fetch "${BASE_URL}/${ARCHIVE}" "${TMP_DIR}/${ARCHIVE}"
fetch "${BASE_URL}/SHA256SUMS.txt" "${TMP_DIR}/SHA256SUMS.txt"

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

# Releases from v0.2.1 on have attested archives.
attested() {
    v="${VERSION#v}"
    v="${v%%[-+]*}"
    major="${v%%.*}"
    rest="${v#*.}"
    minor="${rest%%.*}"
    patch="${rest#*.}"
    case "${major}${minor}${patch}" in
        ''|*[!0-9]*) return 1 ;;
    esac
    [ "$major" -gt 0 ] || [ "$minor" -gt 2 ] || { [ "$minor" -eq 2 ] && [ "$patch" -ge 1 ]; }
}

# The checksum comes from the same release as the archive, so it says the
# download is whole, not who built it. The attestation says that.
NOT_CHECKED=""
if [ -n "${RATCHET_SKIP_ATTESTATION:-}" ]; then
    NOT_CHECKED="RATCHET_SKIP_ATTESTATION is set"
elif ! attested; then
    NOT_CHECKED="releases before v0.2.1 have no attestation"
elif ! command -v gh >/dev/null 2>&1; then
    NOT_CHECKED="\`gh\` is not installed"
elif ! gh attestation verify --help >/dev/null 2>&1; then
    NOT_CHECKED="this \`gh\` has no \`attestation verify\` (update \`gh\`)"
else
    GH_CODE=0
    GH_ERR="$(GH_PROMPT_DISABLED=1 NO_COLOR=1 gh attestation verify "${TMP_DIR}/${ARCHIVE}" \
        --repo "${REPO}" --hostname github.com \
        --signer-workflow "${REPO}/.github/workflows/release.yml" \
        --source-ref "refs/tags/${VERSION}" 2>&1 >/dev/null </dev/null)" || GH_CODE=$?
    case "$GH_CODE" in
        0) ;;
        4)
            NOT_CHECKED="\`gh\` is not signed in to github.com (\`gh auth login\`)"
            ;;
        *)
            echo "ratchet install: the build provenance of ${ARCHIVE} could not be verified: \`gh attestation verify\` exited ${GH_CODE}" >&2
            [ -z "$GH_ERR" ] || printf '%s\n' "$GH_ERR" | sed 's/^/  /' >&2
            echo "Nothing was installed. An archive that the release workflow of ${REPO} did not build fails this check, and so does a check that cannot reach GitHub: try again. RATCHET_SKIP_ATTESTATION=1 installs on the checksum alone." >&2
            exit 1
            ;;
    esac
fi
if [ -z "$NOT_CHECKED" ]; then
    echo "Verified: SHA-256, and the build provenance attestation (release workflow of ${REPO} at ${VERSION})."
elif [ -n "${RATCHET_REQUIRE_ATTESTATION:-}" ]; then
    echo "ratchet install: the build provenance of ${ARCHIVE} was not checked: ${NOT_CHECKED}." >&2
    echo "Nothing was installed: RATCHET_REQUIRE_ATTESTATION is set, so an archive is installed only once \`gh\` has verified it. In GitHub Actions, give the step the job's token (GH_TOKEN: \${{ github.token }}) and \`attestations: read\`." >&2
    exit 1
else
    echo "Verified: SHA-256. Build provenance not checked: ${NOT_CHECKED}."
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
