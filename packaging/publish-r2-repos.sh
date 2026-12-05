#!/usr/bin/env bash
# Build and publish signed APT, RPM, and Pacman repositories to Cloudflare R2 (pkg.becklabs.dev).
# Preserves existing packages from other Beck Labs tools in the same bucket.
#
# Required env vars:
#   R2_ENDPOINT             e.g. https://<account_id>.r2.cloudflarestorage.com
#   R2_BUCKET               e.g. becklabs-pkg
#   AWS_ACCESS_KEY_ID       R2 S3 API access key
#   AWS_SECRET_ACCESS_KEY   R2 S3 API secret key
#   PKG_GPG_PRIVATE_KEY     ASCII-armored GPG private signing key
#   PKG_DIR                 Directory containing newly built *.deb, *.rpm, *.pkg.tar.zst
# Optional env vars:
#   PKG_GPG_PASSPHRASE      Passphrase if the signing key is passphrase-protected
#   INSTALL_SH_PATH         Path to switchgear/install.sh to publish
#   INDEX_HTML_PATH         Path to pkg-index.html to publish

set -euo pipefail

: "${R2_ENDPOINT:?R2_ENDPOINT is required}"
: "${R2_BUCKET:?R2_BUCKET is required}"
: "${AWS_ACCESS_KEY_ID:?AWS_ACCESS_KEY_ID is required}"
: "${AWS_SECRET_ACCESS_KEY:?AWS_SECRET_ACCESS_KEY is required}"
: "${PKG_GPG_PRIVATE_KEY:?PKG_GPG_PRIVATE_KEY is required}"
: "${PKG_DIR:?PKG_DIR is required}"

PKG_SLUG="${PKG_SLUG:-switchgear}"
POOL_PREFIX="${PKG_SLUG:0:1}"

export AWS_DEFAULT_REGION="auto"
export AWS_EC2_METADATA_DISABLED="true"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT INT TERM

export GNUPGHOME="${WORK}/gnupg"
mkdir -p "$GNUPGHOME"
chmod 0700 "$GNUPGHOME"

printf '%s\n' "$PKG_GPG_PRIVATE_KEY" | gpg --batch --import

KEY_FPR="$(gpg --list-secret-keys --with-colons | awk -F: '$1 == "fpr" { print $10; exit }')"
[ -n "$KEY_FPR" ] || { echo "error: failed to import GPG signing key" >&2; exit 1; }
echo "Imported signing key fingerprint: ${KEY_FPR}"

GPG_EXTRA=(--batch --yes --pinentry-mode loopback)
if [ -n "${PKG_GPG_PASSPHRASE:-}" ]; then
  printf '%s' "$PKG_GPG_PASSPHRASE" > "${WORK}/gpg-pass"
  chmod 0600 "${WORK}/gpg-pass"
  GPG_EXTRA+=(--passphrase-file "${WORK}/gpg-pass")
fi

gpg --armor --export "$KEY_FPR" > "${WORK}/gpg.asc"

S3="s3://${R2_BUCKET}"
s3_cmd() {
  aws --endpoint-url "$R2_ENDPOINT" s3 "$@"
}

REPO="${WORK}/repo"
mkdir -p \
  "${REPO}/apt/pool/main/${POOL_PREFIX}/${PKG_SLUG}" \
  "${REPO}/apt/dists/stable/main/binary-amd64" \
  "${REPO}/apt/dists/stable/main/binary-arm64" \
  "${REPO}/rpm/packages" \
  "${REPO}/pacman/x86_64" \
  "${REPO}/pacman/aarch64"

echo "Syncing existing packages from ${S3}..."
s3_cmd sync "${S3}/apt/pool" "${REPO}/apt/pool" --only-show-errors || true
s3_cmd sync "${S3}/rpm/packages" "${REPO}/rpm/packages" --only-show-errors || true
s3_cmd sync "${S3}/pacman/x86_64" "${REPO}/pacman/x86_64" --exclude "*" --include "*.pkg.tar.zst*" --only-show-errors || true
s3_cmd sync "${S3}/pacman/aarch64" "${REPO}/pacman/aarch64" --exclude "*" --include "*.pkg.tar.zst*" --only-show-errors || true

# ---- Stage new packages ----
for f in "${PKG_DIR}"/*.deb; do
  [ -f "$f" ] || continue
  cp -f "$f" "${REPO}/apt/pool/main/${POOL_PREFIX}/${PKG_SLUG}/"
done

for f in "${PKG_DIR}"/*.rpm; do
  [ -f "$f" ] || continue
  cp -f "$f" "${REPO}/rpm/packages/"
done

for f in "${PKG_DIR}"/*x86_64*.pkg.tar.zst; do
  [ -f "$f" ] || continue
  cp -f "$f" "${REPO}/pacman/x86_64/"
done

for f in "${PKG_DIR}"/*aarch64*.pkg.tar.zst; do
  [ -f "$f" ] || continue
  cp -f "$f" "${REPO}/pacman/aarch64/"
done

# ---- 1. Build & sign APT repository ----
echo "Building APT repository metadata..."
(
  cd "${REPO}/apt"
  for arch in amd64 arm64; do
    dpkg-scanpackages --multiversion --arch "$arch" pool/main > "dists/stable/main/binary-${arch}/Packages"
    gzip -k -9 -f "dists/stable/main/binary-${arch}/Packages"
  done

  apt-ftparchive \
    -o APT::FTPArchive::Release::Origin="Beck Labs" \
    -o APT::FTPArchive::Release::Label="Beck Labs" \
    -o APT::FTPArchive::Release::Suite="stable" \
    -o APT::FTPArchive::Release::Codename="stable" \
    -o APT::FTPArchive::Release::Architectures="amd64 arm64" \
    -o APT::FTPArchive::Release::Components="main" \
    -o APT::FTPArchive::Release::Description="Beck Labs Official APT Repository" \
    release dists/stable > dists/stable/Release

  gpg "${GPG_EXTRA[@]}" --default-key "$KEY_FPR" --digest-algo SHA256 \
    --clearsign -o dists/stable/InRelease dists/stable/Release
  gpg "${GPG_EXTRA[@]}" --default-key "$KEY_FPR" --digest-algo SHA256 \
    -abs -o dists/stable/Release.gpg dists/stable/Release
)

# ---- 2. Build & sign RPM repository ----
echo "Signing RPM packages and building RPM repository metadata..."
cat > "${WORK}/rpm-gpg" <<EOF
#!/usr/bin/env bash
if [ -f "${WORK}/gpg-pass" ]; then
  exec gpg --batch --yes --pinentry-mode loopback --passphrase-file "${WORK}/gpg-pass" "\$@"
else
  exec gpg --batch --yes --pinentry-mode loopback --passphrase '' "\$@"
fi
EOF
chmod +x "${WORK}/rpm-gpg"

for rpm_file in "${REPO}/rpm/packages/"*.rpm; do
  [ -f "$rpm_file" ] || continue
  if ! rpm -K "$rpm_file" 2>/dev/null | grep -qi "pgp"; then
    rpm --define "_gpg_name ${KEY_FPR}" --define "__gpg ${WORK}/rpm-gpg" --addsign "$rpm_file"
  fi
done
createrepo_c --no-database "${REPO}/rpm"
gpg "${GPG_EXTRA[@]}" --default-key "$KEY_FPR" --digest-algo SHA256 \
  --detach-sign --armor -o "${REPO}/rpm/repodata/repomd.xml.asc" "${REPO}/rpm/repodata/repomd.xml"

# ---- 3. Build & sign Pacman repositories (x86_64 + aarch64) ----
echo "Building Pacman repository databases..."
for arch in x86_64 aarch64; do
  ARCH_DIR="${REPO}/pacman/${arch}"
  shopt -s nullglob
  PKGS=("${ARCH_DIR}"/*.pkg.tar.zst)
  shopt -u nullglob
  [ "${#PKGS[@]}" -gt 0 ] || continue

  for pkg in "${PKGS[@]}"; do
    if [ ! -f "${pkg}.sig" ]; then
      gpg "${GPG_EXTRA[@]}" --default-key "$KEY_FPR" --detach-sign --output "${pkg}.sig" "$pkg"
    fi
  done

  # Build becklabs.db.tar.gz and becklabs.files.tar.gz using official Arch repo-add
  rm -f "${ARCH_DIR}"/becklabs.db* "${ARCH_DIR}"/becklabs.files*
  docker run --rm \
    -u "$(id -u):$(id -g)" \
    -v "${ARCH_DIR}:/repo" \
    -w /repo \
    archlinux:base \
    bash -c 'shopt -s nullglob; repo-add becklabs.db.tar.gz *.pkg.tar.zst'

  # Sign databases on host with our imported GPG key, and materialize real files for S3/R2
  gpg "${GPG_EXTRA[@]}" --default-key "$KEY_FPR" --detach-sign \
    --output "${ARCH_DIR}/becklabs.db.tar.gz.sig" "${ARCH_DIR}/becklabs.db.tar.gz"
  gpg "${GPG_EXTRA[@]}" --default-key "$KEY_FPR" --detach-sign \
    --output "${ARCH_DIR}/becklabs.files.tar.gz.sig" "${ARCH_DIR}/becklabs.files.tar.gz"

  rm -f "${ARCH_DIR}/becklabs.db" "${ARCH_DIR}/becklabs.db.sig" \
        "${ARCH_DIR}/becklabs.files" "${ARCH_DIR}/becklabs.files.sig"
  cp "${ARCH_DIR}/becklabs.db.tar.gz" "${ARCH_DIR}/becklabs.db"
  cp "${ARCH_DIR}/becklabs.db.tar.gz.sig" "${ARCH_DIR}/becklabs.db.sig"
  cp "${ARCH_DIR}/becklabs.files.tar.gz" "${ARCH_DIR}/becklabs.files"
  cp "${ARCH_DIR}/becklabs.files.tar.gz.sig" "${ARCH_DIR}/becklabs.files.sig"
done

# ---- 4. Upload packages first (immutable), then indexes second (short TTL) ----
echo "Uploading packages to ${S3}..."
s3_cmd sync "${REPO}/apt/pool" "${S3}/apt/pool" \
  --cache-control "public, max-age=31536000, immutable" --only-show-errors
s3_cmd sync "${REPO}/rpm/packages" "${S3}/rpm/packages" \
  --cache-control "public, max-age=31536000, immutable" --only-show-errors
for arch in x86_64 aarch64; do
  s3_cmd sync "${REPO}/pacman/${arch}" "${S3}/pacman/${arch}" \
    --exclude "*" --include "*.pkg.tar.zst" --include "*.pkg.tar.zst.sig" \
    --cache-control "public, max-age=31536000, immutable" --only-show-errors
done

echo "Uploading signed repository metadata to ${S3}..."
s3_cmd sync "${REPO}/apt/dists" "${S3}/apt/dists" \
  --delete --cache-control "public, max-age=300" --only-show-errors
s3_cmd sync "${REPO}/rpm/repodata" "${S3}/rpm/repodata" \
  --delete --cache-control "public, max-age=300" --only-show-errors
for arch in x86_64 aarch64; do
  s3_cmd sync "${REPO}/pacman/${arch}" "${S3}/pacman/${arch}" \
    --exclude "*" --include "becklabs.db*" --include "becklabs.files*" \
    --cache-control "public, max-age=300" --only-show-errors
done

s3_cmd cp "${WORK}/gpg.asc" "${S3}/gpg.asc" \
  --content-type "application/pgp-keys" \
  --cache-control "public, max-age=3600" --only-show-errors

if [ -n "${INSTALL_SH_PATH:-}" ] && [ -f "${INSTALL_SH_PATH}" ]; then
  s3_cmd cp "${INSTALL_SH_PATH}" "${S3}/${PKG_SLUG}/install.sh" \
    --content-type "text/x-shellscript; charset=utf-8" \
    --cache-control "public, max-age=300" --only-show-errors
fi

if [ -n "${INDEX_HTML_PATH:-}" ] && [ -f "${INDEX_HTML_PATH}" ]; then
  s3_cmd cp "${INDEX_HTML_PATH}" "${S3}/index.html" \
    --content-type "text/html; charset=utf-8" \
    --cache-control "public, max-age=300" --only-show-errors
fi

if [ -n "${SETUP_REPO_SH_PATH:-}" ] && [ -f "${SETUP_REPO_SH_PATH}" ]; then
  s3_cmd cp "${SETUP_REPO_SH_PATH}" "${S3}/setup-repo.sh" \
    --content-type "text/x-shellscript; charset=utf-8" \
    --cache-control "public, max-age=300" --only-show-errors
fi

echo "Published APT, RPM, and Pacman repositories cleanly to ${S3}."
