#!/bin/sh
# Single-source release placeholder substitution & guard (D18).
#
# Checked-in release templates (install.sh, deploy/docker/compose.p2p.yml)
# intentionally carry literal @@RELEASE_BASE_URL@@, @@IMAGE@@, and @@VERSION@@
# placeholders (plus optional @@COSIGN_OIDC_ISSUER@@ / @@COSIGN_IDENTITY_REGEXP@@
# support) so no repository URL, release version, or container registry path is
# hard-coded in rendered installers/compose files. Tag pipelines invoke this
# script to render release artifacts into an output directory and FAIL if any
# placeholder survives anywhere in dist/.
#
# Usage:
#   scripts/release-vars.sh --release-base-url URL --image REF --version VER \
#     [--cosign-oidc-issuer URL] [--cosign-identity-regexp RE] --out-dir DIR
#   scripts/release-vars.sh --check-no-placeholders DIR
set -eu

RELEASE_BASE_URL=""
IMAGE=""
VERSION=""
COSIGN_OIDC_ISSUER=""
COSIGN_IDENTITY_REGEXP=""
OUT_DIR=""
CHECK_ONLY_DIR=""

usage() {
  printf 'Usage: %s --release-base-url URL --image REF --version VER [--cosign-oidc-issuer URL] [--cosign-identity-regexp RE] --out-dir DIR\n' "$0" >&2
  printf '       %s --check-no-placeholders DIR\n' "$0" >&2
  exit 2
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --release-base-url) [ "$#" -ge 2 ] || usage; RELEASE_BASE_URL="$2"; shift 2 ;;
    --release-base-url=*) RELEASE_BASE_URL="${1#*=}"; shift ;;
    --image) [ "$#" -ge 2 ] || usage; IMAGE="$2"; shift 2 ;;
    --image=*) IMAGE="${1#*=}"; shift ;;
    --version) [ "$#" -ge 2 ] || usage; VERSION="$2"; shift 2 ;;
    --version=*) VERSION="${1#*=}"; shift ;;
    --cosign-oidc-issuer) [ "$#" -ge 2 ] || usage; COSIGN_OIDC_ISSUER="$2"; shift 2 ;;
    --cosign-oidc-issuer=*) COSIGN_OIDC_ISSUER="${1#*=}"; shift ;;
    --cosign-identity-regexp) [ "$#" -ge 2 ] || usage; COSIGN_IDENTITY_REGEXP="$2"; shift 2 ;;
    --cosign-identity-regexp=*) COSIGN_IDENTITY_REGEXP="${1#*=}"; shift ;;
    --out-dir) [ "$#" -ge 2 ] || usage; OUT_DIR="$2"; shift 2 ;;
    --out-dir=*) OUT_DIR="${1#*=}"; shift ;;
    --check-no-placeholders) [ "$#" -ge 2 ] || usage; CHECK_ONLY_DIR="$2"; shift 2 ;;
    --check-no-placeholders=*) CHECK_ONLY_DIR="${1#*=}"; shift ;;
    -h|--help) usage ;;
    *) usage ;;
  esac
done

check_dir() {
  target="$1"
  [ -d "$target" ] || { printf 'release-vars: directory not found: %s\n' "$target" >&2; exit 1; }
  # Portable POSIX find + awk placeholder guard (works identically across BusyBox, dash, mawk, gawk).
  # Never uses GNU grep -I or `|| true`; fails closed on ANY scanner error or surviving @@TOKEN@@.
  scan_out=""
  scan_rc=0
  scan_out="$(find "$target" -type f \
    ! -name '*.tar.gz' ! -name '*.tgz' ! -name '*.tar.xz' ! -name '*.xz' ! -name '*.gz' \
    -exec awk '/@@[A-Z][A-Z0-9_]*@@/ { printf "%s:%d:%s\n", FILENAME, FNR, $0 }' {} + 2>&1)" || scan_rc=$?
  if [ "$scan_rc" -ne 0 ]; then
    printf 'release-vars: ERROR — placeholder scanner failed (exit %s):\n%s\n' "$scan_rc" "$scan_out" >&2
    exit 1
  fi
  if [ -n "$scan_out" ]; then
    printf 'release-vars: ERROR — unsubstituted placeholder(s) survived in %s:\n%s\n' "$target" "$scan_out" >&2
    exit 1
  fi
}

if [ -n "$CHECK_ONLY_DIR" ]; then
  check_dir "$CHECK_ONLY_DIR"
  printf 'release-vars: placeholder guard passed (%s)\n' "$CHECK_ONLY_DIR"
  exit 0
fi

if [ -z "$RELEASE_BASE_URL" ] || [ -z "$IMAGE" ] || [ -z "$VERSION" ] || [ -z "$OUT_DIR" ]; then
  usage
fi

# Strip trailing slashes from RELEASE_BASE_URL so URL assembly is canonical
while [ "$RELEASE_BASE_URL" != "${RELEASE_BASE_URL%/}" ]; do
  RELEASE_BASE_URL="${RELEASE_BASE_URL%/}"
done

# Derive default Cosign keyless verification values from RELEASE_BASE_URL when omitted
if [ -z "$COSIGN_OIDC_ISSUER" ]; then
  case "$RELEASE_BASE_URL" in
    https://github.com/*)
      COSIGN_OIDC_ISSUER="https://token.actions.githubusercontent.com"
      ;;
    *)
      COSIGN_OIDC_ISSUER="$(printf '%s' "$RELEASE_BASE_URL" | awk '{
        if (match($0, /^https?:\/\/[^\/]+/)) {
          print substr($0, RSTART, RLENGTH)
        }
      }')"
      ;;
  esac
fi
if [ -z "$COSIGN_IDENTITY_REGEXP" ]; then
  case "$RELEASE_BASE_URL" in
    https://github.com/*/releases/download*)
      proj_url="${RELEASE_BASE_URL%%/releases/download*}"
      COSIGN_IDENTITY_REGEXP="$(printf '%s' "$proj_url" | awk '{
        s = $0
        out = ""
        for (i = 1; i <= length(s); i++) {
          c = substr(s, i, 1)
          if (index(".^$*+?()[]{}|\\", c) > 0) out = out "\\" c
          else out = out c
        }
        printf "^%s/\\.github/workflows/release-image\\.yml@refs/tags/v.*$", out
      }')"
      ;;
    *)
      proj_url="${RELEASE_BASE_URL%%/-/releases*}"
      COSIGN_IDENTITY_REGEXP="$(printf '%s' "$proj_url" | awk '{
        s = $0
        out = ""
        for (i = 1; i <= length(s); i++) {
          c = substr(s, i, 1)
          if (index(".^$*+?()[]{}|\\", c) > 0) out = out "\\" c
          else out = out c
        }
        printf "^%s//\\.gitlab-ci\\.yml@refs/tags/v.*$", out
      }')"
      ;;
  esac
fi

reject_placeholder_value() {
  label="$1"
  val="$2"
  mode="${3:-strict}"
  rc=0
  RV_CHECK_VAL="$val" RV_CHECK_MODE="$mode" awk '
    BEGIN {
      s = ENVIRON["RV_CHECK_VAL"]
      m = ENVIRON["RV_CHECK_MODE"]
      if (length(s) == 0) exit 10
      if (index(s, "@@") > 0) exit 11
      if (s ~ /[[:cntrl:][:space:]]/) exit 12
      # Always forbid quotes, backtick, semicolon, and redirections so substituted
      # values can never break out of shell/YAML quoting.
      for (i = 1; i <= length(s); i++) {
        c = substr(s, i, 1)
        if (index("\047\"`;<>", c) > 0) exit 13
      }
      if (m == "regex") {
        if (index(s, "$(") > 0 || index(s, "${") > 0) exit 14
        exit 0
      }
      # Non-regex values must also forbid shell metacharacters, globbing, and query/fragment chars.
      for (i = 1; i <= length(s); i++) {
        c = substr(s, i, 1)
        if (index("$\\|&()*?#[]", c) > 0) exit 14
      }
      if (m == "url-pattern") {
        if (s !~ /^https:\/\/[^\/]/) exit 15
        stripped = s
        while ((pos = index(stripped, "{VERSION}")) > 0) {
          stripped = substr(stripped, 1, pos - 1) substr(stripped, pos + 9)
        }
        if (index(stripped, "{") > 0 || index(stripped, "}") > 0) exit 16
      } else {
        if (index(s, "{") > 0 || index(s, "}") > 0) exit 16
      }
      exit 0
    }
  ' || rc=$?
  if [ "$rc" -ne 0 ]; then
    case "$rc" in
      10) printf 'release-vars: ERROR — %s must not be empty\n' "$label" >&2 ;;
      11) printf 'release-vars: ERROR — %s must not contain @@\n' "$label" >&2 ;;
      12) printf 'release-vars: ERROR — %s must not contain whitespace or control characters\n' "$label" >&2 ;;
      13|14) printf 'release-vars: ERROR — %s must not contain quote or shell metacharacters\n' "$label" >&2 ;;
      15) printf 'release-vars: ERROR — %s must be an https:// URL\n' "$label" >&2 ;;
      16) printf 'release-vars: ERROR — %s contains forbidden braces\n' "$label" >&2 ;;
      *) printf 'release-vars: ERROR — %s validation failed\n' "$label" >&2 ;;
    esac
    exit 2
  fi
}

reject_placeholder_value "--release-base-url" "$RELEASE_BASE_URL" "url-pattern"
reject_placeholder_value "--image" "$IMAGE" "strict"
reject_placeholder_value "--version" "$VERSION" "strict"
reject_placeholder_value "--cosign-oidc-issuer" "$COSIGN_OIDC_ISSUER" "strict"
reject_placeholder_value "--cosign-identity-regexp" "$COSIGN_IDENTITY_REGEXP" "regex"

SCRIPT_DIR="$(CDPATH='' cd -P -- "$(dirname "$0")" && pwd)"
REPO_DIR="$(CDPATH='' cd -P -- "${SCRIPT_DIR}/.." && pwd)"

mkdir -p "$OUT_DIR"

# Pure literal replacement via ENVIRON + index()/substr() (no regex/sed/&/\/| escaping hazards)
render_file() {
  rel="$1"
  src="${REPO_DIR}/${rel}"
  dst="${OUT_DIR}/${rel}"
  [ -f "$src" ] || return 0
  mkdir -p "$(dirname "$dst")"
  RV_BASE="$RELEASE_BASE_URL" \
  RV_IMG="$IMAGE" \
  RV_VER="$VERSION" \
  RV_ISSUER="$COSIGN_OIDC_ISSUER" \
  RV_IDENT="$COSIGN_IDENTITY_REGEXP" \
  awk '
    function rep_all(s, pat, val,    out, pos, plen) {
      out = ""
      plen = length(pat)
      while ((pos = index(s, pat)) > 0) {
        out = out substr(s, 1, pos - 1) val
        s = substr(s, pos + plen)
      }
      return out s
    }
    BEGIN {
      v_base = ENVIRON["RV_BASE"]
      v_img = ENVIRON["RV_IMG"]
      v_ver = ENVIRON["RV_VER"]
      v_iss = ENVIRON["RV_ISSUER"]
      v_id = ENVIRON["RV_IDENT"]
    }
    {
      line = $0
      line = rep_all(line, "@@RELEASE_BASE_URL@@", v_base)
      line = rep_all(line, "@@IMAGE@@", v_img)
      line = rep_all(line, "@@VERSION@@", v_ver)
      line = rep_all(line, "@@COSIGN_OIDC_ISSUER@@", v_iss)
      line = rep_all(line, "@@COSIGN_IDENTITY_REGEXP@@", v_id)
      print line
    }
  ' "$src" > "$dst"
  if [ -x "$src" ]; then
    chmod 0755 "$dst"
  fi
}

render_file "install.sh"
render_file "deploy/docker/compose.p2p.yml"

check_dir "$OUT_DIR"
printf 'release-vars: rendered and verified artifacts in %s\n' "$OUT_DIR"
