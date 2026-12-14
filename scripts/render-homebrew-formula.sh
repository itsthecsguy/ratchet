#!/usr/bin/env bash
# Render a Homebrew Formula/ratchet.rb from a release tag (e.g. v0.1.3) and SHA256SUMS.txt.
set -euo pipefail

if [ "$#" -ne 2 ]; then
  echo "usage: $0 <tag> <SHA256SUMS.txt>" >&2
  exit 2
fi

TAG="$1"
SUMS="$2"
VERSION="${TAG#v}"
REPO="itsthecsguy/ratchet"

# `brew upgrade` takes whatever the tap names, so the tap follows releases
# only: a prerelease (v0.4.0-rc.1) is not rendered.
case "${TAG%%+*}" in
  *-*)
    echo "error: ${TAG} is a prerelease; the Homebrew formula is rendered for releases only" >&2
    exit 1
    ;;
esac

sha_for() {
  local target="$1"
  local file="ratchet-${TAG}-${target}.tar.gz"
  local sha
  sha="$(awk -v f="$file" '$2 == f || $2 == ("*" f) { print $1; exit }' "$SUMS")"
  if [ -z "$sha" ]; then
    echo "error: missing checksum for ${file} in ${SUMS}" >&2
    exit 1
  fi
  printf '%s' "$sha"
}

SHA_DARWIN_ARM64="$(sha_for aarch64-apple-darwin)"
SHA_DARWIN_X64="$(sha_for x86_64-apple-darwin)"
SHA_LINUX_ARM64="$(sha_for aarch64-unknown-linux-gnu)"
SHA_LINUX_X64="$(sha_for x86_64-unknown-linux-gnu)"

cat <<EOF
class Ratchet < Formula
  desc "Typecheck your skills and enforce agent rules deterministically across coding-agent harnesses"
  homepage "https://github.com/${REPO}"
  version "${VERSION}"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/${REPO}/releases/download/${TAG}/ratchet-${TAG}-aarch64-apple-darwin.tar.gz"
      sha256 "${SHA_DARWIN_ARM64}"
    else
      url "https://github.com/${REPO}/releases/download/${TAG}/ratchet-${TAG}-x86_64-apple-darwin.tar.gz"
      sha256 "${SHA_DARWIN_X64}"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/${REPO}/releases/download/${TAG}/ratchet-${TAG}-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "${SHA_LINUX_ARM64}"
    else
      url "https://github.com/${REPO}/releases/download/${TAG}/ratchet-${TAG}-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "${SHA_LINUX_X64}"
    end
  end

  def install
    bin.install "ratchet"
  end

  test do
    assert_match "ratchet #{version}", shell_output("#{bin}/ratchet --version")
  end
end
EOF
