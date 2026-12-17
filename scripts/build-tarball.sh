#!/bin/sh
# Build a self-contained VPS release tarball bundling GPG-verified official Node (D13, D15).
#
# Usage:
#   scripts/build-tarball.sh --version 1.0.0-rc.1 --arch amd64 \
#     [--node-version 26.14.0] [--out-dir dist] [--install-sh path/to/install.sh]
set -eu

VERSION=""
ARCH=""
NODE_VERSION="26.14.0"
OUT_DIR="dist"
INSTALL_SH_SRC=""

usage() {
  printf 'Usage: %s --version VER --arch amd64|arm64 [--node-version VER] [--out-dir DIR] [--install-sh PATH]\n' "$0" >&2
  exit 2
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --version) [ "$#" -ge 2 ] || usage; VERSION="$2"; shift 2 ;;
    --version=*) VERSION="${1#*=}"; shift ;;
    --arch) [ "$#" -ge 2 ] || usage; ARCH="$2"; shift 2 ;;
    --arch=*) ARCH="${1#*=}"; shift ;;
    --node-version) [ "$#" -ge 2 ] || usage; NODE_VERSION="$2"; shift 2 ;;
    --node-version=*) NODE_VERSION="${1#*=}"; shift ;;
    --out-dir) [ "$#" -ge 2 ] || usage; OUT_DIR="$2"; shift 2 ;;
    --out-dir=*) OUT_DIR="${1#*=}"; shift ;;
    --install-sh) [ "$#" -ge 2 ] || usage; INSTALL_SH_SRC="$2"; shift 2 ;;
    --install-sh=*) INSTALL_SH_SRC="${1#*=}"; shift ;;
    -h|--help) usage ;;
    *) usage ;;
  esac
done

if [ -z "$VERSION" ] || [ -z "$ARCH" ]; then
  usage
fi

printf '%s' "$VERSION" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+([+-][A-Za-z0-9._-]+)*$' || {
  printf 'build-tarball: invalid --version: %s\n' "$VERSION" >&2
  exit 2
}
printf '%s' "$NODE_VERSION" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' || {
  printf 'build-tarball: invalid --node-version: %s\n' "$NODE_VERSION" >&2
  exit 2
}

case "$ARCH" in
  amd64) NODE_ARCH="x64" ;;
  arm64) NODE_ARCH="arm64" ;;
  *) printf 'build-tarball: unsupported arch %s\n' "$ARCH" >&2; exit 2 ;;
esac

SCRIPT_DIR="$(CDPATH='' cd -P -- "$(dirname "$0")" && pwd)"
REPO_DIR="$(CDPATH='' cd -P -- "${SCRIPT_DIR}/.." && pwd)"
KEYS_DIR="${SCRIPT_DIR}/node-release-keys"
FPR_FILE="${KEYS_DIR}/FINGERPRINTS"

if [ -z "$INSTALL_SH_SRC" ]; then
  INSTALL_SH_SRC="${REPO_DIR}/install.sh"
fi
[ -f "$INSTALL_SH_SRC" ] || { printf 'build-tarball: install.sh not found: %s\n' "$INSTALL_SH_SRC" >&2; exit 1; }
[ -f "$FPR_FILE" ] || { printf 'build-tarball: vendored Node release fingerprints missing: %s\n' "$FPR_FILE" >&2; exit 1; }

command -v curl >/dev/null 2>&1 || { printf 'build-tarball: curl is required\n' >&2; exit 1; }
command -v gpg >/dev/null 2>&1 || { printf 'build-tarball: gpg is required to verify nodejs.org SHASUMS256.txt.sig\n' >&2; exit 1; }
command -v npm >/dev/null 2>&1 || { printf 'build-tarball: npm is required to install runtime dependencies\n' >&2; exit 1; }
command -v tar >/dev/null 2>&1 || { printf 'build-tarball: tar is required\n' >&2; exit 1; }
command -v sha256sum >/dev/null 2>&1 || { printf 'build-tarball: sha256sum is required\n' >&2; exit 1; }

WORK="$(mktemp -d "${TMPDIR:-/tmp}/hermes-p2p-build.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

# Dedicated GNUPGHOME populated exclusively from vendored nodejs/release-keys
GNUPGHOME="${WORK}/gnupg"
export GNUPGHOME
mkdir -p "$GNUPGHOME"
chmod 0700 "$GNUPGHOME"

ALLOWED_FPRS="$(awk '/^[[:space:]]*#/ || /^[[:space:]]*$/ { next } { print toupper($1) }' "$FPR_FILE")"
[ -n "$ALLOWED_FPRS" ] || { printf 'build-tarball: no fingerprints found in %s\n' "$FPR_FILE" >&2; exit 1; }

for fpr in $ALLOWED_FPRS; do
  printf '%s' "$fpr" | grep -Eq '^[0-9A-F]{40}$' || {
    printf 'build-tarball: invalid fingerprint entry: %s\n' "$fpr" >&2
    exit 1
  }
  keyfile="${KEYS_DIR}/${fpr}.asc"
  [ -f "$keyfile" ] || { printf 'build-tarball: missing vendored key file %s\n' "$keyfile" >&2; exit 1; }
  gpg --batch --quiet --import "$keyfile"
done

NODE_BASE="https://nodejs.org/dist/v${NODE_VERSION}"
NODE_TAR="node-v${NODE_VERSION}-linux-${NODE_ARCH}.tar.xz"

printf '[build-tarball] downloading Node v%s (%s) + SHASUMS256 + detached signature\n' "$NODE_VERSION" "$NODE_ARCH"
curl --proto '=https' --tlsv1.2 -fsSL "${NODE_BASE}/SHASUMS256.txt" -o "${WORK}/SHASUMS256.txt"
curl --proto '=https' --tlsv1.2 -fsSL "${NODE_BASE}/SHASUMS256.txt.sig" -o "${WORK}/SHASUMS256.txt.sig"
curl --proto '=https' --tlsv1.2 -fsSL "${NODE_BASE}/${NODE_TAR}" -o "${WORK}/${NODE_TAR}"

# Verify detached signature against vendored Node.js release keys and pin primary fingerprint
GPG_STATUS="${WORK}/gpg-status.txt"
gpg --batch --status-fd 1 --verify "${WORK}/SHASUMS256.txt.sig" "${WORK}/SHASUMS256.txt" > "$GPG_STATUS"
SIG_PRIMARY_FPR="$(awk '$1 == "[GNUPG:]" && $2 == "VALIDSIG" { print toupper($12 ? $12 : $3); exit }' "$GPG_STATUS")"
[ -n "$SIG_PRIMARY_FPR" ] || { printf 'build-tarball: GPG verification did not emit VALIDSIG\n' >&2; exit 1; }
printf '%s\n' "$ALLOWED_FPRS" | grep -qxF "$SIG_PRIMARY_FPR" || {
  printf 'build-tarball: SHASUMS256.txt signed by unapproved key fingerprint: %s\n' "$SIG_PRIMARY_FPR" >&2
  exit 1
}
printf '[build-tarball] verified SHASUMS256.txt.sig (key %s)\n' "$SIG_PRIMARY_FPR"

want_sha="$(awk -v f="$NODE_TAR" '$2 == f { print $1; exit }' "${WORK}/SHASUMS256.txt")"
[ -n "$want_sha" ] || { printf 'build-tarball: %s missing from SHASUMS256.txt\n' "$NODE_TAR" >&2; exit 1; }
got_sha="$(sha256sum "${WORK}/${NODE_TAR}" | awk '{ print $1 }')"
[ "$got_sha" = "$want_sha" ] || { printf 'build-tarball: SHA256 mismatch for %s\n' "$NODE_TAR" >&2; exit 1; }

STAGE="${WORK}/hermes-p2p-v${VERSION}-linux-${ARCH}"
mkdir -p "${STAGE}/node/bin" "${STAGE}/src" "${STAGE}/bin" "${STAGE}/libexec" "${STAGE}/deploy/systemd" "${STAGE}/test" "${STAGE}/licenses"

tar --no-same-owner -xJf "${WORK}/${NODE_TAR}" -C "${WORK}"
NODE_EXTRACTED="${WORK}/node-v${NODE_VERSION}-linux-${NODE_ARCH}"
cp "${NODE_EXTRACTED}/bin/node" "${STAGE}/node/bin/node"
chmod 0755 "${STAGE}/node/bin/node"

# Ship official Node.js LICENSE and bundled third-party license notices
[ -f "${NODE_EXTRACTED}/LICENSE" ] || { printf 'build-tarball: Node.js LICENSE missing from %s\n' "$NODE_TAR" >&2; exit 1; }
cp "${NODE_EXTRACTED}/LICENSE" "${STAGE}/node/LICENSE"
cp "${NODE_EXTRACTED}/LICENSE" "${STAGE}/licenses/NODEJS-LICENSE"
chmod 0644 "${STAGE}/node/LICENSE" "${STAGE}/licenses/NODEJS-LICENSE"
if [ -d "${REPO_DIR}/licenses" ]; then
  cp "${REPO_DIR}"/licenses/* "${STAGE}/licenses/"
  chmod 0644 "${STAGE}"/licenses/*
fi

cp "${REPO_DIR}/package.json" "${REPO_DIR}/package-lock.json" "${REPO_DIR}/LICENSE" "${REPO_DIR}/THIRD_PARTY_NOTICES" "${STAGE}/"
cp "${REPO_DIR}"/src/*.mjs "${STAGE}/src/"
cp "${REPO_DIR}/bin/hermes-p2p" "${STAGE}/bin/hermes-p2p"
chmod 0755 "${STAGE}/bin/hermes-p2p"
cp "$INSTALL_SH_SRC" "${STAGE}/libexec/install.sh"
chmod 0755 "${STAGE}/libexec/install.sh"
cp "${REPO_DIR}"/deploy/systemd/* "${STAGE}/deploy/systemd/"
cp "${REPO_DIR}/test/p2p-invite-vectors.json" "${STAGE}/test/p2p-invite-vectors.json"

(cd "$STAGE" && npm ci --omit=dev --ignore-scripts && rm -f package-lock.json)

# Verify bundled Node runs --smoke-test on native architecture
host_arch="$(uname -m)"
if { [ "$ARCH" = "amd64" ] && [ "$host_arch" = "x86_64" ]; } || { [ "$ARCH" = "arm64" ] && [ "$host_arch" = "aarch64" ]; }; then
  "${STAGE}/node/bin/node" "${STAGE}/src/server.mjs" --smoke-test
fi

mkdir -p "$OUT_DIR"
OUT_TAR="${OUT_DIR}/hermes-p2p-v${VERSION}-linux-${ARCH}.tar.gz"
tar --owner=0 --group=0 --numeric-owner -czf "$OUT_TAR" -C "$STAGE" .
printf '[build-tarball] wrote %s\n' "$OUT_TAR"
