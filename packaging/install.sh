#!/bin/sh
# Universal zero-sudo installer for Switchgear (macOS universal & static Linux musl)
# Usage:
#   curl -fsSL https://pkg.becklabs.dev/switchgear/install.sh | sh
#   SWITCHGEAR_VERSION=v0.2.1 curl -fsSL https://pkg.becklabs.dev/switchgear/install.sh | sh

set -eu

REPO="beckhq/switchgear"
INSTALL_DIR="${SWITCHGEAR_INSTALL_DIR:-$HOME/.local/bin}"
VERSION="${SWITCHGEAR_VERSION:-latest}"

say() {
  printf '%s\n' "$*"
}

err() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}

need() {
  command -v "$1" >/dev/null 2>&1 || err "required command not found: $1"
}

need curl
need tar

OS="$(uname -s)"
ARCH="$(uname -m)"

case "$OS" in
  Darwin)
    TARGET="universal-apple-darwin"
    ;;
  Linux)
    case "$ARCH" in
      x86_64|amd64)
        TARGET="x86_64-unknown-linux-musl"
        ;;
      aarch64|arm64)
        TARGET="aarch64-unknown-linux-musl"
        ;;
      *)
        err "unsupported Linux architecture: $ARCH"
        ;;
    esac
    ;;
  *)
    err "unsupported operating system: $OS"
    ;;
esac

if [ "$VERSION" = "latest" ]; then
  TAG="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" \
    | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' \
    | head -n 1)"
  [ -n "$TAG" ] || err "failed to determine latest release tag from GitHub"
else
  case "$VERSION" in
    v*) TAG="$VERSION" ;;
    *)  TAG="v$VERSION" ;;
  esac
fi

ARCHIVE="switchgear-${TAG}-${TARGET}.tar.gz"
BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"

TMPDIR_WORK="$(mktemp -d)"
trap 'rm -rf "$TMPDIR_WORK"' EXIT INT TERM

say "Downloading switchgear ${TAG} (${TARGET})..."
curl -fsSL "${BASE_URL}/${ARCHIVE}" -o "${TMPDIR_WORK}/${ARCHIVE}"
curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${TMPDIR_WORK}/SHA256SUMS.txt"

EXPECTED_SHA="$(awk -v file="$ARCHIVE" '$2 == file { print $1; exit }' "${TMPDIR_WORK}/SHA256SUMS.txt")"
[ -n "$EXPECTED_SHA" ] || err "checksum for ${ARCHIVE} not found in SHA256SUMS.txt"

if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL_SHA="$(sha256sum "${TMPDIR_WORK}/${ARCHIVE}" | awk '{ print $1 }')"
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL_SHA="$(shasum -a 256 "${TMPDIR_WORK}/${ARCHIVE}" | awk '{ print $1 }')"
else
  err "neither sha256sum nor shasum found to verify download"
fi

[ "$EXPECTED_SHA" = "$ACTUAL_SHA" ] || err "SHA-256 mismatch for ${ARCHIVE} (expected ${EXPECTED_SHA}, got ${ACTUAL_SHA})"
say "Verified SHA-256: ${ACTUAL_SHA}"

tar -xzf "${TMPDIR_WORK}/${ARCHIVE}" -C "${TMPDIR_WORK}"
[ -f "${TMPDIR_WORK}/switchgear" ] || err "archive did not contain switchgear binary"

mkdir -p "$INSTALL_DIR"
cp "${TMPDIR_WORK}/switchgear" "${INSTALL_DIR}/switchgear.tmp.$$"
chmod 0755 "${INSTALL_DIR}/switchgear.tmp.$$"
mv -f "${INSTALL_DIR}/switchgear.tmp.$$" "${INSTALL_DIR}/switchgear"

INSTALLED_VER="$("${INSTALL_DIR}/switchgear" --version 2>/dev/null || true)"
say "Installed ${INSTALLED_VER:-switchgear} to ${INSTALL_DIR}/switchgear"

case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    say ""
    say "Note: ${INSTALL_DIR} is not on your PATH. Add it to your shell rc:"
    say "  export PATH=\"${INSTALL_DIR}:\$PATH\""
    ;;
esac

say ""
say "Next steps:"
say "  switchgear skill install          # let your coding agent guide setup"
say "  switchgear hub --passthrough      # 30s local telemetry on http://127.0.0.1:8317"
