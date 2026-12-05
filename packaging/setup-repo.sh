#!/bin/sh
# One-line Linux repository setup for Beck Labs signed packages (https://pkg.becklabs.dev)
# Auto-detects Arch/Omarchy (pacman), Ubuntu/Debian/WSL2 (apt), or Fedora/RHEL (dnf/yum),
# registers the signed Beck Labs repository, and optionally installs requested packages
# so your OS package manager keeps them automatically updated.
#
# Usage:
#   curl -fsSL https://pkg.becklabs.dev/setup-repo.sh | sudo sh -s -- switchgear
#   curl -fsSL https://pkg.becklabs.dev/setup-repo.sh | sudo sh -s -- switchgear governor

set -eu

REPO_BASE="https://pkg.becklabs.dev"
GPG_URL="${REPO_BASE}/gpg.asc"
GPG_FPR="FF881196B02FA696041C5887774A4CBDE856C3DD"

say() {
  printf '%s\n' "$*"
}

err() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}

[ "$(uname -s)" = "Linux" ] || err "this script is for Linux (macOS users: brew install beckhq/tap/<pkg>)"
[ "$(id -u)" -eq 0 ] || err "please run as root (e.g. curl -fsSL ${REPO_BASE}/setup-repo.sh | sudo sh -s -- switchgear)"
command -v curl >/dev/null 2>&1 || err "required command not found: curl"

for pkg in "$@"; do
  case "$pkg" in
    ''|-*|*[!a-z0-9._-]*)
      err "invalid package name: $pkg"
      ;;
  esac
done

if command -v pacman >/dev/null 2>&1 && command -v pacman-key >/dev/null 2>&1; then
  say "Detected Arch / pacman — configuring [becklabs] repository..."
  curl -fsSL "$GPG_URL" | pacman-key --add -
  pacman-key --lsign-key "$GPG_FPR"

  if ! grep -q '^\[becklabs\]' /etc/pacman.conf; then
    printf '\n[becklabs]\nServer = %s/pacman/$arch\n' "$REPO_BASE" >> /etc/pacman.conf
  fi

  if [ "$#" -gt 0 ]; then
    pacman -Sy --noconfirm "$@"
  else
    pacman -Sy
  fi
  say "Done! Future updates are handled automatically by: sudo pacman -Syu"

elif command -v apt-get >/dev/null 2>&1; then
  say "Detected Debian / Ubuntu (apt) — configuring signed Beck Labs repository..."
  install -d -m 0755 /etc/apt/keyrings
  curl -fsSL "$GPG_URL" -o /etc/apt/keyrings/becklabs.asc
  chmod 0644 /etc/apt/keyrings/becklabs.asc

  cat > /etc/apt/sources.list.d/becklabs.sources <<EOF
Types: deb
URIs: ${REPO_BASE}/apt
Suites: stable
Components: main
Signed-By: /etc/apt/keyrings/becklabs.asc
EOF

  apt-get update
  if [ "$#" -gt 0 ]; then
    apt-get install -y "$@"
  fi
  say "Done! Future updates are handled automatically by: sudo apt upgrade"

elif command -v dnf >/dev/null 2>&1 || command -v yum >/dev/null 2>&1; then
  PM="dnf"
  command -v dnf >/dev/null 2>&1 || PM="yum"
  say "Detected Fedora / RHEL (${PM}) — configuring signed Beck Labs repository..."
  cat > /etc/yum.repos.d/becklabs.repo <<EOF
[becklabs]
name=Beck Labs Repository
baseurl=${REPO_BASE}/rpm
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=${GPG_URL}
EOF

  if [ "$#" -gt 0 ]; then
    "$PM" install -y "$@"
  else
    "$PM" makecache
  fi
  say "Done! Future updates are handled automatically by: sudo ${PM} upgrade"

else
  err "no supported Linux package manager (pacman, apt-get, dnf, yum) found. Use the zero-sudo static installer instead: curl -fsSL ${REPO_BASE}/${1:-switchgear}/install.sh | sh"
fi
