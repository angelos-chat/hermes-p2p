#!/bin/sh
# Standalone installer and host lifecycle manager for hermes-p2p (Docker and VPS/systemd modes).
# POSIX sh only — zero bashisms, zero jq/python dependencies.
#
# Release-time placeholders (D18): substituted by scripts/release-vars.sh on tags.
set -eu
umask 022

NL='
'

REAL_UID="$(id -u)"
SCRIPT_PATH_RESOLVED="$0"
if [ -f "$0" ]; then
  SCRIPT_PATH_RESOLVED="$(CDPATH='' cd -P -- "$(dirname -- "$0")" && pwd)/$(basename -- "$0")"
fi
IS_INSTALLED_SCRIPT=0
case "$SCRIPT_PATH_RESOLVED" in
  /opt/hermes-p2p/*|*/releases/*|/usr/local/*|/usr/*) IS_INSTALLED_SCRIPT=1 ;;
esac

# When running as real root from an installed script, ignore ambient URL/image env overrides
# (preventing sudoers env_keep poisoning during upgrade/reconcile); explicit CLI flags still apply.
DEFAULT_RELEASE_BASE_URL='@@RELEASE_BASE_URL@@'
DEFAULT_IMAGE='@@IMAGE@@'
if [ "$REAL_UID" -eq 0 ] && [ "$IS_INSTALLED_SCRIPT" -eq 1 ]; then
  RELEASE_BASE_URL="$DEFAULT_RELEASE_BASE_URL"
else
  RELEASE_BASE_URL="${HERMES_P2P_RELEASE_BASE_URL:-$DEFAULT_RELEASE_BASE_URL}"
  DEFAULT_IMAGE="${HERMES_P2P_IMAGE:-$DEFAULT_IMAGE}"
fi
DEFAULT_VERSION='@@VERSION@@'
case "$DEFAULT_VERSION" in
  '@@'*) DEFAULT_VERSION="1.0.0-rc.1" ;;
esac

MODE=""
INSTANCE="default"
VERSION="$DEFAULT_VERSION"
VERSION_EXPLICIT=0
IMAGE="$DEFAULT_IMAGE"
IMAGE_EXPLICIT=0
CONTAINER=""
TICKETER_NETWORK="none"
GATEWAY_USER=""
GATEWAY_UID_ARG=""
GATEWAY_GID_ARG=""
HERMES_HOME_ARG=""
HERMES_BIN_ARG=""
GATEWAY_SCOPE=""
GATEWAY_UNIT=""
ALLOW_ROOT_GATEWAY=0
PREFIX=""
ROOT_DIR=""
TARBALL_PATH=""
SHA256SUMS_PATH=""
BOOTSTRAP=""
DRY_RUN=0
ASSUME_YES=0
ACTION="install"
PURGE_STATE=0
CONFIRM_INSTANCE=""
NODE_BIN_ARG=""
CONFIG_DIR_ARG=""

log() { printf '[hermes-p2p] %s\n' "$*" >&2; }
warn() { printf '[hermes-p2p] WARN: %s\n' "$*" >&2; }
die() { printf '[hermes-p2p] ERROR: %s\n' "$*" >&2; exit 1; }
usage_err() { printf '[hermes-p2p] USAGE ERROR: %s\n' "$*" >&2; exit 2; }

print_help() {
  cat <<'EOF'
Usage: install.sh [options]

Modes & selection:
  --mode docker|systemd          Install mode (auto-detected if omitted)
  --instance, -i NAME            Instance name (default: default; [a-z0-9][a-z0-9-]{0,31})
  --version VER                  Release version (semver, e.g. 1.0.0-rc.1)
  --bootstrap LIST               Optional comma-separated DHT bootstrap nodes
  --dry-run                      Print planned actions without changing the host
  --yes, -y                      Non-interactive mode (refuses ambiguous multi-candidate setups)

Docker options:
  --container NAME               Target Hermes container name or ID
  --image REF                    hermes-p2p image reference (with @sha256:... recommended)
  --gateway-uid UID[:GID]        Explicit non-root gateway UID (and optional GID)
  --gateway-gid GID              Explicit non-root gateway GID
  --ticketer-network none|container
                                 Ticketer network mode (default: none; container = escape hatch)
  --prefix DIR                   Install prefix override

VPS / systemd options:
  --gateway-user USER            User running the Hermes gateway
  --hermes-home DIR              HERMES_HOME directory of the gateway
  --hermes-bin PATH              Absolute path to the hermes CLI binary
  --gateway-scope system|user|manual
  --gateway-unit UNIT            Existing systemd unit name (if any)
  --allow-root-gateway           Override default refusal of a root-owned Hermes gateway (I2 void)
  --tarball PATH                 Local release tarball (skips download; still verifies SHA256 + smoke)
  --sha256sums PATH              Local SHA256SUMS file
  --root DIR                     Fake root prefix (testing)

Lifecycle actions:
  --upgrade                      Upgrade existing installation (preserves previous release)
  --rollback                     Atomically roll back VPS release to previous version
  --reconcile                    Reconcile Docker container pin or refresh VPS systemd units
  --uninstall                    Remove services/containers (keeps state unless --purge-state)
  --purge-state                  With --uninstall: delete P2P state (requires --confirm-instance NAME or TTY prompt)
  --confirm-instance NAME        Explicitly confirm instance name for --purge-state
EOF
}

validate_instance() {
  case "$1" in
    ''|-*|*[!a-z0-9-]*) usage_err "invalid instance name '$1' (expected lowercase [a-z0-9][a-z0-9-]{0,31})" ;;
  esac
  if [ "${#1}" -gt 32 ]; then
    usage_err "instance name '$1' exceeds 32 characters"
  fi
}

validate_version() {
  case "$1" in
    ''|*/*|*..*|*[!0-9A-Za-z.-]*) usage_err "invalid version '$1' (expected semver like 1.0.0 or 1.0.0-rc.1)" ;;
  esac
  if ! printf '%s\n' "$1" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$'; then
    usage_err "invalid version '$1' (expected semver like 1.0.0 or 1.0.0-rc.1)"
  fi
}

validate_numeric_id() {
  val="$1"
  lbl="$2"
  case "$val" in
    ''|*[!0-9]*) die "invalid ${lbl} '${val}' (expected integer 1..65534)" ;;
  esac
  if [ "$val" -lt 1 ] || [ "$val" -gt 65534 ]; then
    die "${lbl} '${val}' out of allowed non-root range 1..65534"
  fi
}

validate_no_control_chars() {
  val="$1"
  lbl="$2"
  case "$val" in
    *"$NL"*) die "${lbl} contains forbidden control characters or newlines" ;;
  esac
  if [ "$(printf '%s' "$val" | tr -dc '\000-\037\177' | wc -c | tr -d ' ')" -gt 0 ]; then
    die "${lbl} contains forbidden control characters or newlines"
  fi
}

# Escape a string for safe inclusion inside a YAML double-quoted scalar.
yaml_dq_escape() {
  printf '%s' "$1" | awk '
    BEGIN { ORS="" }
    {
      if (NR > 1) printf "\\n"
      gsub(/\\/, "\\\\")
      gsub(/"/, "\\\"")
      gsub(/\t/, "\\t")
      gsub(/\r/, "\\r")
      print
    }
  '
}

# Escape a string for safe inclusion inside a double-quoted systemd directive value.
systemd_escape_val() {
  printf '%s' "$1" | awk '
    BEGIN { ORS="" }
    {
      gsub(/\\/, "\\\\")
      gsub(/"/, "\\\"")
      gsub(/%/, "%%")
      print
    }
  '
}

# Atomically write stdin to target file without following an existing symlink at target.
write_file_atomic() {
  target="$1"
  mode="$2"
  if [ -L "$target" ]; then
    die "refusing to write through symlink: ${target}"
  fi
  parent="$(dirname "$target")"
  mkdir -p "$parent"
  tmp_f="$(mktemp "${parent}/.$(basename "$target").tmp.XXXXXX")"
  cat > "$tmp_f"
  chmod "$mode" "$tmp_f"
  if [ -L "$target" ]; then
    rm -f "$tmp_f"
    die "refusing to overwrite symlink: ${target}"
  fi
  mv -f "$tmp_f" "$target"
}

# Literal string replacement in a file via POSIX awk (zero sed/regex metacharacter issues).
replace_literal_in_file() {
  file="$1"
  old_s="$2"
  new_s="$3"
  mode="$4"
  awk -v pat="$old_s" -v rep="$new_s" '
    function rep_all(s, p, r,    out, idx, plen) {
      out = ""; plen = length(p)
      if (plen == 0) return s
      while ((idx = index(s, p)) > 0) {
        out = out substr(s, 1, idx - 1) r
        s = substr(s, idx + plen)
      }
      return out s
    }
    { print rep_all($0, pat, rep) }
  ' "$file" | write_file_atomic "$file" "$mode"
}

# Production guard: disable test-hook env vars whenever running as real root
# or from an installed release directory without --root.
test_hooks_allowed() {
  if [ "$REAL_UID" -eq 0 ]; then
    return 1
  fi
  if [ "$IS_INSTALLED_SCRIPT" -eq 1 ] && [ -z "$ROOT_DIR" ]; then
    return 1
  fi
  return 0
}

is_effective_root() {
  if test_hooks_allowed && [ -n "${HERMES_P2P_TEST_EUID:-}" ]; then
    [ "$HERMES_P2P_TEST_EUID" = "0" ]
  else
    [ "$REAL_UID" -eq 0 ]
  fi
}

resolve_systemctl_bin() {
  if [ "$REAL_UID" -eq 0 ]; then
    if [ -x "/usr/bin/systemctl" ]; then
      printf '/usr/bin/systemctl\n'
    elif [ -x "/bin/systemctl" ]; then
      printf '/bin/systemctl\n'
    else
      printf '/usr/bin/systemctl\n'
    fi
  else
    printf 'systemctl\n'
  fi
}

parse_args() {
  while [ "$#" -gt 0 ]; do
    case "$1" in
      -h|--help) print_help; exit 0 ;;
      --mode) [ "$#" -ge 2 ] || usage_err "--mode requires a value"; MODE="$2"; shift 2 ;;
      --mode=*) MODE="${1#*=}"; shift ;;
      --instance|-i) [ "$#" -ge 2 ] || usage_err "--instance requires a value"; INSTANCE="$2"; shift 2 ;;
      --instance=*) INSTANCE="${1#*=}"; shift ;;
      --version) [ "$#" -ge 2 ] || usage_err "--version requires a value"; VERSION="$2"; VERSION_EXPLICIT=1; shift 2 ;;
      --version=*) VERSION="${1#*=}"; VERSION_EXPLICIT=1; shift ;;
      --image) [ "$#" -ge 2 ] || usage_err "--image requires a value"; IMAGE="$2"; IMAGE_EXPLICIT=1; shift 2 ;;
      --image=*) IMAGE="${1#*=}"; IMAGE_EXPLICIT=1; shift ;;
      --container) [ "$#" -ge 2 ] || usage_err "--container requires a value"; CONTAINER="$2"; shift 2 ;;
      --container=*) CONTAINER="${1#*=}"; shift ;;
      --ticketer-network) [ "$#" -ge 2 ] || usage_err "--ticketer-network requires a value"; TICKETER_NETWORK="$2"; shift 2 ;;
      --ticketer-network=*) TICKETER_NETWORK="${1#*=}"; shift ;;
      --gateway-user) [ "$#" -ge 2 ] || usage_err "--gateway-user requires a value"; GATEWAY_USER="$2"; shift 2 ;;
      --gateway-user=*) GATEWAY_USER="${1#*=}"; shift ;;
      --gateway-uid) [ "$#" -ge 2 ] || usage_err "--gateway-uid requires a value"; GATEWAY_UID_ARG="$2"; shift 2 ;;
      --gateway-uid=*) GATEWAY_UID_ARG="${1#*=}"; shift ;;
      --gateway-gid) [ "$#" -ge 2 ] || usage_err "--gateway-gid requires a value"; GATEWAY_GID_ARG="$2"; shift 2 ;;
      --gateway-gid=*) GATEWAY_GID_ARG="${1#*=}"; shift ;;
      --hermes-home) [ "$#" -ge 2 ] || usage_err "--hermes-home requires a value"; HERMES_HOME_ARG="$2"; shift 2 ;;
      --hermes-home=*) HERMES_HOME_ARG="${1#*=}"; shift ;;
      --hermes-bin) [ "$#" -ge 2 ] || usage_err "--hermes-bin requires a value"; HERMES_BIN_ARG="$2"; shift 2 ;;
      --hermes-bin=*) HERMES_BIN_ARG="${1#*=}"; shift ;;
      --gateway-scope) [ "$#" -ge 2 ] || usage_err "--gateway-scope requires a value"; GATEWAY_SCOPE="$2"; shift 2 ;;
      --gateway-scope=*) GATEWAY_SCOPE="${1#*=}"; shift ;;
      --gateway-unit) [ "$#" -ge 2 ] || usage_err "--gateway-unit requires a value"; GATEWAY_UNIT="$2"; shift 2 ;;
      --gateway-unit=*) GATEWAY_UNIT="${1#*=}"; shift ;;
      --allow-root-gateway) ALLOW_ROOT_GATEWAY=1; shift ;;
      --prefix) [ "$#" -ge 2 ] || usage_err "--prefix requires a value"; PREFIX="$2"; shift 2 ;;
      --prefix=*) PREFIX="${1#*=}"; shift ;;
      --root) [ "$#" -ge 2 ] || usage_err "--root requires a value"; ROOT_DIR="$2"; shift 2 ;;
      --root=*) ROOT_DIR="${1#*=}"; shift ;;
      --config-dir) [ "$#" -ge 2 ] || usage_err "--config-dir requires a value"; CONFIG_DIR_ARG="$2"; shift 2 ;;
      --config-dir=*) CONFIG_DIR_ARG="${1#*=}"; shift ;;
      --tarball) [ "$#" -ge 2 ] || usage_err "--tarball requires a value"; TARBALL_PATH="$2"; shift 2 ;;
      --tarball=*) TARBALL_PATH="${1#*=}"; shift ;;
      --sha256sums) [ "$#" -ge 2 ] || usage_err "--sha256sums requires a value"; SHA256SUMS_PATH="$2"; shift 2 ;;
      --sha256sums=*) SHA256SUMS_PATH="${1#*=}"; shift ;;
      --bootstrap) [ "$#" -ge 2 ] || usage_err "--bootstrap requires a value"; BOOTSTRAP="$2"; shift 2 ;;
      --bootstrap=*) BOOTSTRAP="${1#*=}"; shift ;;
      --node-bin) [ "$#" -ge 2 ] || usage_err "--node-bin requires a value"; NODE_BIN_ARG="$2"; shift 2 ;;
      --node-bin=*) NODE_BIN_ARG="${1#*=}"; shift ;;
      --dry-run) DRY_RUN=1; shift ;;
      --yes|-y) ASSUME_YES=1; shift ;;
      --upgrade) ACTION="upgrade"; shift ;;
      --rollback) ACTION="rollback"; shift ;;
      --reconcile) ACTION="reconcile"; shift ;;
      --uninstall) ACTION="uninstall"; shift ;;
      --purge-state) PURGE_STATE=1; shift ;;
      --confirm-instance) [ "$#" -ge 2 ] || usage_err "--confirm-instance requires a value"; CONFIRM_INSTANCE="$2"; shift 2 ;;
      --confirm-instance=*) CONFIRM_INSTANCE="${1#*=}"; shift ;;
      *) usage_err "unknown option: $1" ;;
    esac
  done

  validate_instance "$INSTANCE"
  validate_version "$VERSION"
  case "$TICKETER_NETWORK" in
    none|container) ;;
    *) usage_err "--ticketer-network must be 'none' or 'container'" ;;
  esac
  if [ -n "$MODE" ]; then
    case "$MODE" in
      docker|systemd) ;;
      *) usage_err "--mode must be 'docker' or 'systemd'" ;;
    esac
  fi
  if [ -n "$GATEWAY_UID_ARG" ]; then
    case "$GATEWAY_UID_ARG" in
      *:*)
        gw_u_part="${GATEWAY_UID_ARG%%:*}"
        gw_g_part="${GATEWAY_UID_ARG#*:}"
        validate_numeric_id "$gw_u_part" "--gateway-uid"
        validate_numeric_id "$gw_g_part" "--gateway-uid GID"
        GATEWAY_UID_ARG="$gw_u_part"
        if [ -z "$GATEWAY_GID_ARG" ]; then GATEWAY_GID_ARG="$gw_g_part"; fi
        ;;
      *)
        validate_numeric_id "$GATEWAY_UID_ARG" "--gateway-uid"
        ;;
    esac
  fi
  if [ -n "$NODE_BIN_ARG" ] && ! test_hooks_allowed; then
    usage_err "--node-bin is a testing-only override and is refused when running as root or from an installed release"
  fi
  if [ -n "$GATEWAY_GID_ARG" ]; then
    validate_numeric_id "$GATEWAY_GID_ARG" "--gateway-gid"
  fi
}

# Portable non-blocking candidate selection (never reads piped stdin; uses /dev/tty only when interactive).
select_candidate() {
  cand_list="$1"
  kind_label="$2"
  count="$(printf '%s\n' "$cand_list" | sed '/^$/d' | wc -l | tr -d ' ')"
  if [ "$count" -eq 0 ]; then
    die "no ${kind_label} candidates found; specify explicitly via CLI flags"
  fi
  if [ "$count" -eq 1 ]; then
    printf '%s\n' "$cand_list" | sed '/^$/d' | head -n 1
    return 0
  fi
  if [ "$ASSUME_YES" -eq 1 ] || [ ! -t 0 ] || [ ! -r /dev/tty ]; then
    printf '[hermes-p2p] ERROR: multiple %s candidates found (refusing to guess in non-interactive/--yes mode):\n' "$kind_label" >&2
    printf '%s\n' "$cand_list" | sed '/^$/d' | nl -w2 -s'. ' >&2
    exit 2
  fi
  printf 'Multiple %s candidates found:\n' "$kind_label" >/dev/tty
  printf '%s\n' "$cand_list" | sed '/^$/d' | nl -w2 -s'. ' >/dev/tty
  printf 'Select candidate number (1-%s): ' "$count" >/dev/tty
  IFS= read -r choice </dev/tty || die "selection aborted"
  case "$choice" in
    ''|*[!0-9]*) die "invalid selection: $choice" ;;
  esac
  if [ "$choice" -lt 1 ] || [ "$choice" -gt "$count" ]; then
    die "selection out of range: $choice"
  fi
  printf '%s\n' "$cand_list" | sed '/^$/d' | sed -n "${choice}p"
}

detect_mode() {
  if [ -n "$MODE" ]; then
    return 0
  fi
  if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
    cands="$(docker_find_hermes_containers || true)"
    if [ -n "$cands" ]; then
      MODE="docker"
      log "Auto-detected mode: docker"
      return 0
    fi
  fi
  if [ -d "${ROOT_DIR}/run/systemd/system" ]; then
    MODE="systemd"
    log "Auto-detected mode: systemd"
    return 0
  fi
  die "could not auto-detect mode (no running Hermes Docker container and no systemd PID 1); pass --mode docker or --mode systemd"
}

# ============================================================================
# DOCKER MODE (D7, D8, D9)
# ============================================================================

docker_find_hermes_containers() {
  # Discover candidate Hermes gateway containers:
  # Excludes hermes-p2p managed containers and excludes companion dashboard services
  # (e.g. upstream docker-compose.yml creates both `hermes` [gateway run] and `hermes-dashboard` [dashboard ...]).
  # Prefers explicit gateway containers (`gateway` in command or compose service=gateway) when present.
  docker ps -a --format '{{.Names}}|{{.Image}}|{{.Labels}}|{{.Command}}' 2>/dev/null \
    | awk -F'|' '
      $3 !~ /com\.hermes-p2p\.managed=true/ && (tolower($2) ~ /hermes/ || tolower($1) ~ /hermes/) {
        name = $1
        lbl = tolower($3)
        cmd = tolower($4)
        is_dash = (lbl ~ /(^|,)com\.docker\.compose\.service=dashboard(,|$)/) || (cmd ~ /dashboard/ && cmd !~ /gateway/) || (tolower(name) ~ /[-_]dashboard$/ && cmd !~ /gateway/)
        if (is_dash) next
        is_gw = (lbl ~ /(^|,)com\.docker\.compose\.service=gateway(,|$)/) || (cmd ~ /gateway/)
        if (is_gw) {
          gw[++n_gw] = name
        } else {
          other[++n_other] = name
        }
      }
      END {
        if (n_gw > 0) {
          for (i = 1; i <= n_gw; i++) print gw[i]
        } else {
          for (i = 1; i <= n_other; i++) print other[i]
        }
      }
    '
}

docker_paths_init() {
  if [ -n "$PREFIX" ]; then
    DOCKER_BASE="${ROOT_DIR}${PREFIX}/docker"
    SHIM_DIR="${ROOT_DIR}${PREFIX}/bin"
  elif is_effective_root; then
    DOCKER_BASE="${ROOT_DIR}/opt/hermes-p2p/docker"
    SHIM_DIR="${ROOT_DIR}/usr/local/bin"
  else
    DOCKER_BASE="${ROOT_DIR}${HOME}/.config/hermes-p2p/docker"
    SHIM_DIR="${ROOT_DIR}${HOME}/.local/bin"
  fi
  PROJECT_DIR="${DOCKER_BASE}/${INSTANCE}"
  SHIM_PATH="${SHIM_DIR}/hermes-p2p"
  PROJECT_NAME="hermes-p2p-${INSTANCE}"
  STATE_VOLUME="hermes-p2p-${INSTANCE}-state"
  IPC_VOLUME="hermes-p2p-${INSTANCE}-ipc"
  RELAY_VOLUME="hermes-p2p-${INSTANCE}-relay"
}

# Inspect ONLY selected fields of the target Hermes container — NEVER dump or log full env (D9).
docker_inspect_target() {
  target="$1"
  TARGET_ID="$(docker inspect --format '{{.Id}}' "$target" 2>/dev/null)" || die "could not inspect Docker container '$target'"
  case "$TARGET_ID" in
    [0-9a-fA-F]*) ;;
    *) die "unexpected container ID from docker inspect: '$TARGET_ID'" ;;
  esac
  if [ "${#TARGET_ID}" -ne 64 ]; then
    die "expected 64-hex container ID for '$target', got '${TARGET_ID}'"
  fi

  TARGET_NAME="$(docker inspect --format '{{.Name}}' "$target" | sed 's|^/||')"
  TARGET_IMAGE_REF="$(docker inspect --format '{{.Config.Image}}' "$target")"
  TARGET_IMAGE_ID="$(docker inspect --format '{{.Image}}' "$target")"

  # Pin user's Hermes image to its RepoDigest; if local-only, pin image ID and warn (D7).
  HERMES_IMAGE_DIGEST="$(docker image inspect --format '{{if .RepoDigests}}{{index .RepoDigests 0}}{{end}}' "$TARGET_IMAGE_ID" 2>/dev/null || true)"
  if [ -z "$HERMES_IMAGE_DIGEST" ]; then
    case "$TARGET_IMAGE_REF" in
      *@sha256:*) HERMES_IMAGE_DIGEST="$TARGET_IMAGE_REF" ;;
      *)
        HERMES_IMAGE_DIGEST="$TARGET_IMAGE_ID"
        warn "Hermes image '${TARGET_IMAGE_REF}' has no RepoDigest (local-only image); pinning ticketer to local image ID '${HERMES_IMAGE_DIGEST}'. After rebuilding Hermes, run: hermes-p2p --instance ${INSTANCE} reconcile"
        ;;
    esac
  fi
  case "$HERMES_IMAGE_DIGEST" in
    *sha256:[0-9a-fA-F]*) ;;
    *) die "could not resolve pinned sha256 digest for Hermes image '$TARGET_IMAGE_REF'" ;;
  esac

  TARGET_NET_MODE="$(docker inspect --format '{{.HostConfig.NetworkMode}}' "$target")"
  if [ "$TARGET_NET_MODE" = "host" ]; then
    P2P_NET_MODE="host"
  else
    P2P_NET_MODE="container:${TARGET_ID}"
  fi

  # Extract ONLY HERMES_HOME, HERMES_UID, HERMES_GID, PUID, PGID from env (never print/log .Config.Env!).
  ENV_SELECTED="$(docker inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$target" 2>/dev/null \
    | awk -F'=' '$1=="HERMES_HOME" || $1=="HERMES_UID" || $1=="HERMES_GID" || $1=="PUID" || $1=="PGID" { print }' || true)"

  if [ -n "$HERMES_HOME_ARG" ]; then
    HERMES_HOME_CTR="$HERMES_HOME_ARG"
  else
    HERMES_HOME_CTR="$(printf '%s\n' "$ENV_SELECTED" | sed -n 's/^HERMES_HOME=//p' | head -n 1)"
  fi
  ENV_HERMES_UID="$(printf '%s\n' "$ENV_SELECTED" | sed -n 's/^HERMES_UID=//p' | head -n 1)"
  ENV_HERMES_GID="$(printf '%s\n' "$ENV_SELECTED" | sed -n 's/^HERMES_GID=//p' | head -n 1)"
  ENV_PUID="$(printf '%s\n' "$ENV_SELECTED" | sed -n 's/^PUID=//p' | head -n 1)"
  ENV_PGID="$(printf '%s\n' "$ENV_SELECTED" | sed -n 's/^PGID=//p' | head -n 1)"
  ENV_UID="${ENV_HERMES_UID:-$ENV_PUID}"
  ENV_GID="${ENV_HERMES_GID:-$ENV_PGID}"

  # Parse mounts: Type|Name|Source|Destination|RW
  MOUNTS_RAW="$(docker inspect --format '{{range .Mounts}}{{.Type}}|{{.Name}}|{{.Source}}|{{.Destination}}|{{.RW}}{{println}}{{end}}' "$target")"

  MOUNT_LINE=""
  if [ -n "$HERMES_HOME_CTR" ]; then
    norm_home="$(printf '%s' "$HERMES_HOME_CTR" | sed 's|/*$||')"
    [ -n "$norm_home" ] || norm_home="/"
    HERMES_HOME_CTR="$norm_home"
    # 1. Exact destination match; 2. Longest prefix mount covering HERMES_HOME_CTR (never arbitrary first mount!).
    MOUNT_LINE="$(printf '%s\n' "$MOUNTS_RAW" | awk -F'|' -v dst="$HERMES_HOME_CTR" '
      ($1 == "volume" || $1 == "bind") && $4 != "/var/run/docker.sock" {
        d = $4
        sub(/\/+$/, "", d)
        if (d == "") d = "/"
        if (d == dst) { best = $0; bestlen = 999999; exit }
        if (d != "/" && index(dst, d "/") == 1 && length(d) > bestlen) {
          best = $0; bestlen = length(d)
        }
      }
      END { if (best != "") print best }
    ')"
    [ -n "$MOUNT_LINE" ] || die "no container mount covers HERMES_HOME '${HERMES_HOME_CTR}' on container '${TARGET_NAME}'; verify mounts or pass --hermes-home DIR"
  else
    # Only auto-select when there is a SINGLE unambiguous writable volume/bind mount.
    rw_mounts="$(printf '%s\n' "$MOUNTS_RAW" | awk -F'|' '($1 == "volume" || $1 == "bind") && $5 == "true" && $4 != "/var/run/docker.sock" { print }')"
    rw_cnt="$(printf '%s\n' "$rw_mounts" | sed '/^$/d' | wc -l | tr -d ' ')"
    if [ "$rw_cnt" -eq 1 ]; then
      MOUNT_LINE="$(printf '%s\n' "$rw_mounts" | sed '/^$/d' | head -n 1)"
      HERMES_HOME_CTR="$(printf '%s\n' "$MOUNT_LINE" | awk -F'|' '{ print $4 }' | sed 's|/*$||')"
    else
      die "could not unambiguously identify HERMES_HOME mount on container '${TARGET_NAME}' (${rw_cnt} writable mounts); pass --hermes-home DIR"
    fi
  fi

  HERMES_MOUNT_TYPE="$(printf '%s\n' "$MOUNT_LINE" | awk -F'|' '{ print $1 }')"
  HERMES_MOUNT_NAME="$(printf '%s\n' "$MOUNT_LINE" | awk -F'|' '{ print $2 }')"
  HERMES_MOUNT_SOURCE="$(printf '%s\n' "$MOUNT_LINE" | awk -F'|' '{ print $3 }')"
  HERMES_MOUNT_DST="$(printf '%s\n' "$MOUNT_LINE" | awk -F'|' '{ print $4 }' | sed 's|/*$||')"
  [ -n "$HERMES_MOUNT_DST" ] || HERMES_MOUNT_DST="$HERMES_HOME_CTR"
  if [ "$HERMES_MOUNT_TYPE" = "volume" ]; then
    HERMES_HOME_MOUNT="$HERMES_MOUNT_NAME"
  else
    HERMES_HOME_MOUNT="$HERMES_MOUNT_SOURCE"
  fi
  [ -n "$HERMES_HOME_MOUNT" ] || die "resolved empty Hermes home mount source for '$TARGET_NAME'"

  # Detect REAL gateway UID:GID strictly from verified credentials (D9):
  #   1. Stat of live gateway control Unix socket (S_ISSOCK, non-symlink) via :ro home mount, AND/OR
  #   2. Constrained one-shot in the pinned Hermes image (network none, NO home mount, ONLY non-secret
  #      HERMES_UID/HERMES_GID/PUID/PGID env) executing the image privilege-drop logic and reporting `id -u`:`id -g`.
  # NEVER treats directory metadata or unverified baked passwd entries as verification. Fails closed unless --gateway-uid.
  TARGET_CONFIG_USER="$(docker inspect --format '{{.Config.User}}' "$target" 2>/dev/null || true)"

  sock_probe_rc=0
  SOCK_PROBE="$(docker run --rm --network none --cap-drop ALL --cap-add DAC_READ_SEARCH --security-opt no-new-privileges:true \
    --entrypoint /bin/sh \
    -v "${HERMES_HOME_MOUNT}:${HERMES_MOUNT_DST}:ro" \
    "$HERMES_IMAGE_DIGEST" \
    -c '
      home="$1"
      mount_dst="$2"
      sock_p="$home/gateway.sock"
      if [ -e "$home" ] && [ ! -d "$home" ]; then exit 1; fi
      if [ -f "$home/gateway.sock.path" ] && [ ! -L "$home/gateway.sock.path" ]; then
        ptr="$(cat "$home/gateway.sock.path")" || exit 1
        case "$ptr" in
          "") ;;
          "$mount_dst"|"$mount_dst"/*) sock_p="$ptr" ;;
          *) printf "SOCK_PTR_OUTSIDE=%s\n" "$ptr"; sock_p="" ;;
        esac
      fi
      if [ -n "$sock_p" ] && [ -S "$sock_p" ] && [ ! -L "$sock_p" ]; then
        ug="$(stat -c "%u:%g" "$sock_p")" || exit 1
        case "$ug" in
          0:*) ;;
          [0-9]*:[0-9]*) printf "SOCK_UID_GID=%s\n" "$ug" ;;
          *) exit 1 ;;
        esac
      fi
    ' -- "$HERMES_HOME_CTR" "$HERMES_MOUNT_DST" 2>/dev/null)" || sock_probe_rc=$?

  SOCK_PTR_OUTSIDE="$(printf '%s\n' "$SOCK_PROBE" | sed -n 's/^SOCK_PTR_OUTSIDE=//p' | head -n 1)"
  if [ -n "$SOCK_PTR_OUTSIDE" ]; then
    warn "gateway.sock.path points outside ${HERMES_MOUNT_DST} (${SOCK_PTR_OUTSIDE}); ticketer cannot reach a host/tmp fallback socket. Move Hermes home to a shorter path on a Linux filesystem supporting Unix sockets (never broaden mounts)."
  fi

  if [ -n "$GATEWAY_UID_ARG" ]; then
    if [ "$sock_probe_rc" -ne 0 ]; then
      warn "one-shot socket/home probe in Hermes image '${HERMES_IMAGE_DIGEST}' failed (exit ${sock_probe_rc}); continuing with explicit --gateway-uid"
    fi
    GATEWAY_UID="$GATEWAY_UID_ARG"
    GATEWAY_GID="${GATEWAY_GID_ARG:-$GATEWAY_UID_ARG}"
  else
    if [ "$sock_probe_rc" -ne 0 ]; then
      die "one-shot socket/home probe in Hermes image '${HERMES_IMAGE_DIGEST}' failed (exit ${sock_probe_rc}); pass --gateway-uid UID[:GID] to override"
    fi
    SOCK_UG="$(printf '%s\n' "$SOCK_PROBE" | sed -n 's/^SOCK_UID_GID=//p' | head -n 1)"

    if [ -n "$ENV_UID" ]; then
      validate_numeric_id "$ENV_UID" "HERMES_UID/PUID"
      if [ -n "$ENV_GID" ]; then
        validate_numeric_id "$ENV_GID" "HERMES_GID/PGID"
      else
        ENV_GID="$ENV_UID"
      fi
    fi

    # Constrained one-shot executing the stock Hermes image privilege-drop logic (NO mounts, NO network, NO secrets).
    # Grants only the exact capabilities required by usermod/groupmod + s6-setuidgid on Debian stock images:
    # SETUID, SETGID, DAC_OVERRIDE, CHOWN, FOWNER. Fails closed on any usermod/groupmod/drop error.
    # shellcheck disable=SC2016
    DROP_PROBE_SCRIPT='
      cur_u="$(id -u)" || exit 1
      cur_g="$(id -g)" || exit 1
      if [ -n "$cur_u" ] && [ "$cur_u" != "0" ]; then
        printf "DROP_UID_GID=%s:%s\n" "$cur_u" "$cur_g"
        exit 0
      fi
      export PATH="/command:/package/admin/s6/command:${PATH}"
      if ! command -v s6-setuidgid >/dev/null 2>&1; then exit 0; fi
      if ! { [ -f /opt/hermes/docker/main-wrapper.sh ] && grep -q "s6-setuidgid hermes" /opt/hermes/docker/main-wrapper.sh; } && \
         ! { [ -f /opt/hermes/docker/entrypoint.sh ] && grep -q "s6-setuidgid hermes" /opt/hermes/docker/entrypoint.sh; }; then
        exit 0
      fi
      h_uid="${HERMES_UID:-${PUID:-}}"
      h_gid="${HERMES_GID:-${PGID:-}}"
      hermes_u="$(id -u hermes)" || exit 1
      hermes_g="$(id -g hermes)" || exit 1
      if [ -n "$h_uid" ] && [ "$h_uid" != "$hermes_u" ]; then
        usermod -u "$h_uid" hermes >/dev/null 2>&1 || exit 1
      fi
      if [ -n "$h_gid" ] && [ "$h_gid" != "$hermes_g" ]; then
        groupmod -o -g "$h_gid" hermes >/dev/null 2>&1 || exit 1
      fi
      s6-setuidgid hermes /bin/sh -c '\''u="$(id -u)" || exit 1; g="$(id -g)" || exit 1; [ "$u" != "0" ] || exit 1; printf "DROP_UID_GID=%s:%s\n" "$u" "$g"'\'' || exit 1
    '
    drop_probe_rc=0
    if [ -n "$TARGET_CONFIG_USER" ]; then
      DROP_PROBE="$(docker run --rm --network none \
        --cap-drop ALL --cap-add SETUID --cap-add SETGID --cap-add DAC_OVERRIDE --cap-add CHOWN --cap-add FOWNER \
        --security-opt no-new-privileges:true \
        --user "$TARGET_CONFIG_USER" \
        -e "HERMES_UID=${ENV_HERMES_UID:-}" \
        -e "HERMES_GID=${ENV_HERMES_GID:-}" \
        -e "PUID=${ENV_PUID:-}" \
        -e "PGID=${ENV_PGID:-}" \
        --entrypoint /bin/sh \
        "$HERMES_IMAGE_DIGEST" \
        -c "$DROP_PROBE_SCRIPT" 2>/dev/null)" || drop_probe_rc=$?
    else
      DROP_PROBE="$(docker run --rm --network none \
        --cap-drop ALL --cap-add SETUID --cap-add SETGID --cap-add DAC_OVERRIDE --cap-add CHOWN --cap-add FOWNER \
        --security-opt no-new-privileges:true \
        -e "HERMES_UID=${ENV_HERMES_UID:-}" \
        -e "HERMES_GID=${ENV_HERMES_GID:-}" \
        -e "PUID=${ENV_PUID:-}" \
        -e "PGID=${ENV_PGID:-}" \
        --entrypoint /bin/sh \
        "$HERMES_IMAGE_DIGEST" \
        -c "$DROP_PROBE_SCRIPT" 2>/dev/null)" || drop_probe_rc=$?
    fi

    if [ "$drop_probe_rc" -ne 0 ]; then
      die "one-shot privilege-drop probe in Hermes image '${HERMES_IMAGE_DIGEST}' failed (exit ${drop_probe_rc}); pass --gateway-uid UID[:GID] to override"
    fi
    DROP_UG="$(printf '%s\n' "$DROP_PROBE" | sed -n 's/^DROP_UID_GID=//p' | head -n 1)"

    if [ -n "$SOCK_UG" ] && [ -n "$DROP_UG" ]; then
      sock_u="${SOCK_UG%%:*}"
      sock_g="${SOCK_UG#*:}"
      drop_u="${DROP_UG%%:*}"
      drop_g="${DROP_UG#*:}"
      if [ "$sock_u" != "$drop_u" ] || [ "$sock_g" != "$drop_g" ]; then
        die "verified gateway UID:GID mismatch: live gateway.sock is owned by ${sock_u}:${sock_g}, but image privilege-drop probe reported ${drop_u}:${drop_g}; pass --gateway-uid UID[:GID] explicitly"
      fi
      GATEWAY_UID="$sock_u"
      GATEWAY_GID="$sock_g"
    elif [ -n "$SOCK_UG" ]; then
      sock_u="${SOCK_UG%%:*}"
      sock_g="${SOCK_UG#*:}"
      if [ -n "$ENV_UID" ] && [ "$ENV_UID" != "$sock_u" ]; then
        die "verified gateway UID mismatch: container env specifies UID ${ENV_UID}, but live gateway.sock is owned by UID ${sock_u}; pass --gateway-uid UID[:GID] explicitly"
      fi
      GATEWAY_UID="$sock_u"
      GATEWAY_GID="$sock_g"
    elif [ -n "$DROP_UG" ]; then
      GATEWAY_UID="${DROP_UG%%:*}"
      GATEWAY_GID="${DROP_UG#*:}"
    else
      die "could not verify non-root gateway UID:GID from live gateway.sock or image privilege-drop probe; pass --gateway-uid UID[:GID]"
    fi
  fi

  validate_numeric_id "$GATEWAY_UID" "gateway UID"
  validate_numeric_id "$GATEWAY_GID" "gateway GID"

  if [ "$TICKETER_NETWORK" = "container" ]; then
    if [ "$P2P_NET_MODE" = "host" ]; then
      TICKETER_NET_YAML="host"
    else
      TICKETER_NET_YAML="container:${TARGET_ID}"
    fi
  else
    TICKETER_NET_YAML="none"
  fi
}

docker_write_project() {
  mkdir -p "$PROJECT_DIR"
  chmod 0755 "$PROJECT_DIR"

  validate_no_control_chars "$IMAGE" "P2P image"
  validate_no_control_chars "$HERMES_IMAGE_DIGEST" "Hermes image digest"
  validate_no_control_chars "$HERMES_HOME_CTR" "HERMES_HOME"
  validate_no_control_chars "$HERMES_HOME_MOUNT" "Hermes home mount source"
  validate_no_control_chars "$HERMES_MOUNT_DST" "Hermes home mount destination"
  validate_no_control_chars "$BOOTSTRAP" "HERMES_P2P_BOOTSTRAP"
  validate_no_control_chars "$TARGET_NAME" "target container name"

  Y_IMAGE="$(yaml_dq_escape "$IMAGE")"
  Y_HERMES_DIGEST="$(yaml_dq_escape "$HERMES_IMAGE_DIGEST")"
  Y_HERMES_HOME="$(yaml_dq_escape "$HERMES_HOME_CTR")"
  Y_MOUNT_SRC="$(yaml_dq_escape "$HERMES_HOME_MOUNT")"
  Y_MOUNT_DST="$(yaml_dq_escape "$HERMES_MOUNT_DST")"
  Y_P2P_NET="$(yaml_dq_escape "$P2P_NET_MODE")"
  Y_TICK_NET="$(yaml_dq_escape "$TICKETER_NET_YAML")"
  Y_BOOT="$(yaml_dq_escape "$BOOTSTRAP")"

  if [ "$HERMES_MOUNT_TYPE" = "volume" ]; then
    TICKETER_HOME_VOL_LINE="      - \"hermes_home:${Y_MOUNT_DST}\""
    EXTRA_VOL_DECL="$(cat <<EOF
  hermes_home:
    external: true
    name: "${Y_MOUNT_SRC}"
EOF
)"
  else
    TICKETER_HOME_VOL_LINE="      - \"${Y_MOUNT_SRC}:${Y_MOUNT_DST}\""
    EXTRA_VOL_DECL=""
  fi

  write_file_atomic "${PROJECT_DIR}/docker-compose.yml" 0644 <<EOF
# Auto-generated by hermes-p2p install.sh (separate Compose project: ${PROJECT_NAME}).
# Never merge this into your Hermes Compose project.
name: ${PROJECT_NAME}

services:
  hermes-p2p-init:
    image: "${Y_IMAGE}"
    restart: "no"
    user: "0:0"
    network_mode: none
    read_only: true
    cap_drop:
      - ALL
    cap_add:
      - CHOWN
      - FOWNER
      - DAC_OVERRIDE
    security_opt:
      - no-new-privileges:true
    tmpfs:
      - /tmp:rw,noexec,nosuid,size=8m
    environment:
      PATH: /usr/local/bin:/usr/bin:/bin
      HOME: /tmp
      NODE_PATH: ""
      HERMES_P2P_STATE: /p2p-state
      HERMES_P2P_IPC_DIR: /run/hermes-p2p
      HERMES_P2P_RELAY_DIR: /relay
      HERMES_P2P_UID: "${GATEWAY_UID}"
      HERMES_P2P_GID: "${GATEWAY_GID}"
    entrypoint: ["/usr/local/bin/node", "/opt/hermes-p2p/src/init-docker.mjs"]
    volumes:
      - type: volume
        source: p2p_state
        target: /p2p-state
        volume:
          nocopy: true
      - type: volume
        source: p2p_ipc
        target: /run/hermes-p2p
        volume:
          nocopy: true
      - type: volume
        source: p2p_relay
        target: /relay
        volume:
          nocopy: true
    labels:
      com.hermes-p2p.managed: "true"
      com.hermes-p2p.instance: "${INSTANCE}"
      com.hermes-p2p.role: "init"

  hermes-p2p-ticketer:
    image: "${Y_HERMES_DIGEST}"
    restart: unless-stopped
    depends_on:
      hermes-p2p-init:
        condition: service_completed_successfully
    user: "${GATEWAY_UID}:${GATEWAY_GID}"
    network_mode: "${Y_TICK_NET}"
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    tmpfs:
      - /tmp:rw,noexec,nosuid,size=8m
    environment:
      PATH: /opt/hermes/bin:/opt/hermes/.venv/bin:/usr/local/bin:/usr/bin:/bin
      HOME: "${Y_HERMES_HOME}"
      HERMES_HOME: "${Y_HERMES_HOME}"
      HERMES_P2P_TICKET_SOCK: /run/hermes-p2p/tickets.sock
    entrypoint:
      - /usr/local/bin/node
      - /opt/hermes-p2p-relay/ticket-relay.mjs
      - --socket
      - /run/hermes-p2p/tickets.sock
      - --socket-mode
      - "0600"
      - --hermes-bin
      - /opt/hermes/bin/hermes
    volumes:
${TICKETER_HOME_VOL_LINE}
      - type: volume
        source: p2p_relay
        target: /opt/hermes-p2p-relay
        read_only: true
        volume:
          nocopy: true
      - type: volume
        source: p2p_ipc
        target: /run/hermes-p2p
        volume:
          nocopy: true
    labels:
      com.hermes-p2p.managed: "true"
      com.hermes-p2p.instance: "${INSTANCE}"
      com.hermes-p2p.role: "ticketer"

  hermes-p2p:
    image: "${Y_IMAGE}"
    restart: unless-stopped
    depends_on:
      hermes-p2p-init:
        condition: service_completed_successfully
    user: "${GATEWAY_UID}:${GATEWAY_GID}"
    network_mode: "${Y_P2P_NET}"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    tmpfs:
      - /tmp:rw,noexec,nosuid,size=16m
    environment:
      PATH: /usr/local/bin:/usr/bin:/bin
      HOME: /tmp
      NODE_PATH: ""
      HERMES_P2P_CONTAINER: "1"
      HERMES_P2P_STATE: /p2p-state
      HERMES_P2P_TICKET_SOCK: /run/hermes-p2p/tickets.sock
      HERMES_P2P_BOOTSTRAP: "${Y_BOOT}"
    entrypoint:
      - /usr/local/bin/node
      - /opt/hermes-p2p/src/server.mjs
      - --state
      - /p2p-state
    volumes:
      - type: volume
        source: p2p_state
        target: /p2p-state
        volume:
          nocopy: true
      - type: volume
        source: p2p_ipc
        target: /run/hermes-p2p
        read_only: true
        volume:
          nocopy: true
    labels:
      com.hermes-p2p.managed: "true"
      com.hermes-p2p.instance: "${INSTANCE}"
      com.hermes-p2p.role: "keyholder"

volumes:
  p2p_state:
    name: "${STATE_VOLUME}"
  p2p_ipc:
    name: "${IPC_VOLUME}"
  p2p_relay:
    name: "${RELAY_VOLUME}"
${EXTRA_VOL_DECL}
EOF

  write_file_atomic "${PROJECT_DIR}/instance.env" 0644 <<EOF
INSTANCE=${INSTANCE}
MODE=docker
PROJECT_NAME=${PROJECT_NAME}
PROJECT_DIR=${PROJECT_DIR}
P2P_IMAGE=${IMAGE}
TARGET_CONTAINER_NAME=${TARGET_NAME}
TARGET_CONTAINER_ID=${TARGET_ID}
HERMES_IMAGE_DIGEST=${HERMES_IMAGE_DIGEST}
HERMES_HOME=${HERMES_HOME_CTR}
HERMES_MOUNT_TYPE=${HERMES_MOUNT_TYPE}
HERMES_HOME_MOUNT=${HERMES_HOME_MOUNT}
HERMES_MOUNT_DST=${HERMES_MOUNT_DST}
NETWORK_MODE=${TARGET_NET_MODE}
P2P_NETWORK_MODE=${P2P_NET_MODE}
TICKETER_NETWORK=${TICKETER_NETWORK}
GATEWAY_UID=${GATEWAY_UID}
GATEWAY_GID=${GATEWAY_GID}
HERMES_P2P_BOOTSTRAP=${BOOTSTRAP}
STATE_VOLUME=${STATE_VOLUME}
IPC_VOLUME=${IPC_VOLUME}
RELAY_VOLUME=${RELAY_VOLUME}
EOF
}

docker_write_host_shim() {
  mkdir -p "$SHIM_DIR"
  write_file_atomic "$SHIM_PATH" 0755 <<'SHIM_EOF'
#!/bin/sh
# Host shim for Docker-mode hermes-p2p installations (D7, D9, D12, D14).
# Dispatches host-side lifecycle commands on the host (label-filtered to package
# resources only) and key-holder commands into the key-holder container (or a
# one-shot container against the state volume when stopped).
set -eu

DOCKER_BASE="__DOCKER_BASE__"
INSTANCE="default"

# Extract --instance / -i if present while preserving full argv for forwarding.
scan_instance() {
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --instance|-i)
        if [ "$#" -ge 2 ]; then INSTANCE="$2"; shift 2; continue; fi
        ;;
      --instance=*)
        INSTANCE="${1#*=}"; shift; continue
        ;;
      --) break ;;
    esac
    shift
  done
}

find_subcmd() {
  skip_next=0
  for a in "$@"; do
    if [ "$skip_next" -eq 1 ]; then skip_next=0; continue; fi
    case "$a" in
      --qr|--qr=*|--no-qr|--qr-columns=*|--qr-too-narrow=*|--qr-no-color) ;;
      --instance|-i|--state|--config-dir|--label|--ttl|--bootstrap|--name-hint|--wait|--timeout|--version|--confirm-instance|--tarball|--sha256sums|--root|--prefix|--image|--gateway-uid|--gateway-gid)
        skip_next=1 ;;
      --) break ;;
      -*) ;;
      *) printf '%s\n' "$a"; return 0 ;;
    esac
  done
  printf '\n'
}

is_invite_value_flag() {
  case "$1" in
    --instance|-i|--state|--config-dir|--label|--ttl|--bootstrap|--name-hint|--wait|--timeout|--confirm-instance|--tarball|--sha256sums|--root|--prefix|--image|--gateway-uid|--gateway-gid)
      return 0 ;;
    *)
      return 1 ;;
  esac
}

detect_host_qr_style() {
  if [ "${TERM:-}" = "dumb" ]; then
    printf 'ascii\n'
    return 0
  fi
  _loc="${LC_ALL:-}"
  if [ -z "$_loc" ]; then _loc="${LC_CTYPE:-}"; fi
  if [ -z "$_loc" ]; then _loc="${LANG:-}"; fi
  case "$_loc" in
    *[Uu][Tt][Ff]-8*|*[Uu][Tt][Ff]8*) printf 'unicode\n' ;;
    *) printf 'ascii\n' ;;
  esac
}

format_host_qr_cols_flag() {
  _v="$1"
  case "$_v" in
    ''|*[!0-9]*) return 1 ;;
  esac
  while [ "${#_v}" -gt 1 ]; do
    case "$_v" in
      0*) _v="${_v#0}" ;;
      *) break ;;
    esac
  done
  if [ "$_v" = "0" ]; then
    return 1
  fi
  if [ "${#_v}" -gt 4 ]; then
    printf '%s\n' '--qr-columns=1000'
    return 0
  fi
  if [ "$_v" -lt 20 ]; then
    printf '%s=%s\n' '--qr-too-narrow' "$_v"
  elif [ "$_v" -gt 1000 ]; then
    printf '%s\n' '--qr-columns=1000'
  else
    printf '%s=%s\n' '--qr-columns' "$_v"
  fi
  return 0
}

detect_host_qr_cols_flag() {
  if [ -t 2 ] && command -v stty >/dev/null 2>&1; then
    _stty_out="$(stty size <&2 2>/dev/null || true)"
    _stty_rows=""
    _stty_cols=""
    _stty_extra=""
    read -r _stty_rows _stty_cols _stty_extra <<STTY_EOF
${_stty_out}
STTY_EOF
    if [ -n "$_stty_rows" ] && [ -n "$_stty_cols" ] && [ -z "$_stty_extra" ]; then
      if _c="$(format_host_qr_cols_flag "$_stty_cols")"; then
        printf '%s\n' "$_c"
        return 0
      fi
    fi
  fi
  if [ -n "${COLUMNS:-}" ]; then
    if _c="$(format_host_qr_cols_flag "$COLUMNS")"; then
      printf '%s\n' "$_c"
      return 0
    fi
  fi
  return 0
}

run_invite_with_host_qr() {
  _has_json=0
  _has_help=0
  _has_version=0
  _has_no_qr=0
  _has_invalid_qr=0
  _last_qr_mode="none"
  _has_qr_cols=0
  _has_qr_nocolor=0
  _skip_next=0
  for _a in "$@"; do
    if [ "$_skip_next" -eq 1 ]; then _skip_next=0; continue; fi
    case "$_a" in
      --) break ;;
      --json) _has_json=1 ;;
      -h|--help) _has_help=1 ;;
      -V|--version) _has_version=1 ;;
      --no-qr) _has_no_qr=1 ;;
      --qr|--qr=unicode|--qr=ascii) _last_qr_mode="forced" ;;
      --qr=auto) _last_qr_mode="auto" ;;
      --qr=*) _has_invalid_qr=1 ;;
      --qr-columns=*|--qr-too-narrow=*) _has_qr_cols=1 ;;
      --qr-no-color) _has_qr_nocolor=1 ;;
      *)
        if is_invite_value_flag "$_a"; then _skip_next=1; fi
        ;;
    esac
  done

  if [ "$_has_json" -eq 1 ] || [ "$_has_help" -eq 1 ] || [ "$_has_version" -eq 1 ] || [ "$_has_no_qr" -eq 1 ] || [ "$_has_invalid_qr" -eq 1 ]; then
    run_in_keyholder_cmd none "$@"
    return $?
  fi

  # Per https://no-color.org/, NO_COLOR applies only when present and non-empty.
  _host_nocolor=0
  if [ -n "${NO_COLOR:-}" ]; then _host_nocolor=1; fi
  _host_cols_flag="$(detect_host_qr_cols_flag)"

  if [ "$_last_qr_mode" = "forced" ]; then
    _extra1=""
    _extra2=""
    if [ -n "$_host_cols_flag" ] && [ "$_has_qr_cols" -eq 0 ]; then
      _extra1="$_host_cols_flag"
    fi
    if [ "$_host_nocolor" -eq 1 ] && [ "$_has_qr_nocolor" -eq 0 ]; then
      if [ -z "$_extra1" ]; then _extra1="--qr-no-color"; else _extra2="--qr-no-color"; fi
    fi
    if [ -n "$_extra1" ] && [ -n "$_extra2" ]; then
      run_in_keyholder_cmd none "$_extra1" "$_extra2" "$@"
    elif [ -n "$_extra1" ]; then
      run_in_keyholder_cmd none "$_extra1" "$@"
    else
      run_in_keyholder_cmd none "$@"
    fi
    return $?
  fi

  _resolved_flag=""
  _will_render=0
  if [ -t 1 ] && [ -t 2 ]; then
    if [ "$_host_nocolor" -eq 1 ]; then
      _resolved_flag="--qr-no-color"
    else
      _resolved_flag="--qr=$(detect_host_qr_style)"
      _will_render=1
    fi
  else
    _resolved_flag="--no-qr"
  fi

  _extra_cols=""
  if [ "$_will_render" -eq 1 ] && [ -n "$_host_cols_flag" ] && [ "$_has_qr_cols" -eq 0 ]; then
    _extra_cols="$_host_cols_flag"
  fi

  if [ "$_last_qr_mode" = "auto" ]; then
    _orig_n="$#"
    _idx=0
    _past_dd=0
    _skip_next=0
    while [ "$_idx" -lt "$_orig_n" ]; do
      _cur="$1"
      shift
      _idx=$((_idx + 1))
      if [ "$_skip_next" -eq 1 ]; then
        _skip_next=0
        set -- "$@" "$_cur"
        continue
      fi
      if [ "$_past_dd" -eq 0 ] && [ "$_cur" = "--" ]; then
        _past_dd=1
        set -- "$@" "$_cur"
        continue
      fi
      if [ "$_past_dd" -eq 0 ]; then
        case "$_cur" in
          --qr|--qr=unicode|--qr=ascii|--qr=auto)
            continue
            ;;
        esac
        if is_invite_value_flag "$_cur"; then
          _skip_next=1
        fi
      fi
      set -- "$@" "$_cur"
    done
  fi

  if [ "$_resolved_flag" = "--qr-no-color" ] && [ "$_has_qr_nocolor" -eq 1 ]; then
    run_in_keyholder_cmd none "$@"
    return $?
  fi
  if [ -n "$_extra_cols" ]; then
    run_in_keyholder_cmd none "$_resolved_flag" "$_extra_cols" "$@"
  else
    run_in_keyholder_cmd none "$_resolved_flag" "$@"
  fi
  return $?
}

json_escape() {
  printf '%s' "$1" | awk '
    BEGIN { ORS="" }
    {
      if (NR > 1) printf "\\n"
      gsub(/\\/, "\\\\")
      gsub(/"/, "\\\"")
      gsub(/\t/, "\\t")
      gsub(/\r/, "\\r")
      print
    }
  '
}

replace_literal_file() {
  rf="$1"
  r_old="$2"
  r_new="$3"
  tmp_rf="$(mktemp "$(dirname "$rf")/.$(basename "$rf").tmp.XXXXXX")"
  awk -v pat="$r_old" -v rep="$r_new" '
    function rep_all(s, p, r,    out, idx, plen) {
      out = ""; plen = length(p)
      if (plen == 0) return s
      while ((idx = index(s, p)) > 0) {
        out = out substr(s, 1, idx - 1) r
        s = substr(s, idx + plen)
      }
      return out s
    }
    { print rep_all($0, pat, rep) }
  ' "$rf" > "$tmp_rf"
  chmod 0644 "$tmp_rf"
  mv -f "$tmp_rf" "$rf"
}

replace_env_key() {
  rf="$1"
  rk="$2"
  rv="$3"
  tmp_rf="$(mktemp "$(dirname "$rf")/.$(basename "$rf").tmp.XXXXXX")"
  awk -v k="$rk" -v v="$rv" '
    index($0, k "=") == 1 { print k "=" v; found = 1; next }
    { print }
    END { if (!found) print k "=" v }
  ' "$rf" > "$tmp_rf"
  chmod 0644 "$tmp_rf"
  mv -f "$tmp_rf" "$rf"
}

scan_instance "$@"
case "$INSTANCE" in
  ''|-*|*[!a-z0-9-]*) printf 'hermes-p2p: invalid instance name %s\n' "$INSTANCE" >&2; exit 2 ;;
esac

PROJECT_DIR="${DOCKER_BASE}/${INSTANCE}"
META_FILE="${PROJECT_DIR}/instance.env"
COMPOSE_FILE="${PROJECT_DIR}/docker-compose.yml"

load_meta() {
  [ -f "$META_FILE" ] || { printf 'hermes-p2p: instance %s not configured (%s missing)\n' "$INSTANCE" "$META_FILE" >&2; exit 1; }
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in ''|\#*) continue ;; esac
    k="${line%%=*}"
    v="${line#*=}"
    case "$k" in
      PROJECT_NAME) PROJECT_NAME="$v" ;;
      P2P_IMAGE) P2P_IMAGE="$v" ;;
      TARGET_CONTAINER_NAME) TARGET_CONTAINER_NAME="$v" ;;
      TARGET_CONTAINER_ID) TARGET_CONTAINER_ID="$v" ;;
      HERMES_IMAGE_DIGEST) HERMES_IMAGE_DIGEST="$v" ;;
      NETWORK_MODE) NETWORK_MODE="$v" ;;
      P2P_NETWORK_MODE) P2P_NETWORK_MODE="$v" ;;
      GATEWAY_UID) GATEWAY_UID="$v" ;;
      GATEWAY_GID) GATEWAY_GID="$v" ;;
      HERMES_P2P_BOOTSTRAP) HERMES_P2P_BOOTSTRAP="$v" ;;
      STATE_VOLUME) STATE_VOLUME="$v" ;;
      IPC_VOLUME) IPC_VOLUME="$v" ;;
      RELAY_VOLUME) RELAY_VOLUME="$v" ;;
    esac
  done < "$META_FILE"
}

find_role_containers_all() {
  role="$1"
  docker ps -a \
    --filter "label=com.hermes-p2p.managed=true" \
    --filter "label=com.hermes-p2p.instance=${INSTANCE}" \
    --filter "label=com.hermes-p2p.role=${role}" \
    --format '{{.ID}}|{{.State}}'
}

find_role_container() {
  _frc_out="$(find_role_containers_all "$1")" || return $?
  printf '%s\n' "$_frc_out" | head -n 1
}

# Run a CLI command inside the running key holder (or one-shot container when stopped) WITHOUT exec.
run_in_keyholder_cmd() {
  net_flag_mode="$1"
  shift
  kh="$(find_role_container keyholder || true)"
  kh_id="${kh%%|*}"
  kh_state="${kh#*|}"
  if [ -n "$kh_id" ] && [ "$kh_state" = "running" ]; then
    if [ -n "${HERMES_P2P_HOST_DOCTOR_CHECK:-}" ]; then
      docker exec -i -e "HERMES_P2P_HOST_DOCTOR_CHECK=${HERMES_P2P_HOST_DOCTOR_CHECK}" "$kh_id" \
        /usr/local/bin/node /opt/hermes-p2p/src/cli.mjs --state /p2p-state "$@"
    else
      docker exec -i "$kh_id" \
        /usr/local/bin/node /opt/hermes-p2p/src/cli.mjs --state /p2p-state "$@"
    fi
    return $?
  fi
  # Stopped fallback: one-shot hardened container against the state volume.
  # Allow outbound network ONLY for `probe` (UDP reachability test); all other commands use --network none.
  if [ "$net_flag_mode" = "probe" ]; then
    if [ "$NETWORK_MODE" = "host" ]; then
      docker run --rm -i \
        --network host \
        --read-only \
        --cap-drop ALL \
        --security-opt no-new-privileges:true \
        --tmpfs /tmp:rw,noexec,nosuid,size=8m \
        --user "${GATEWAY_UID}:${GATEWAY_GID}" \
        -e PATH=/usr/local/bin:/usr/bin:/bin \
        -e HOME=/tmp \
        -e HERMES_P2P_CONTAINER=1 \
        -e HERMES_P2P_STATE=/p2p-state \
        -e "HERMES_P2P_BOOTSTRAP=${HERMES_P2P_BOOTSTRAP:-}" \
        --mount "type=volume,source=${STATE_VOLUME},target=/p2p-state,volume-nocopy" \
        --entrypoint /usr/local/bin/node \
        "$P2P_IMAGE" \
        /opt/hermes-p2p/src/cli.mjs --state /p2p-state "$@"
    else
      docker run --rm -i \
        --read-only \
        --cap-drop ALL \
        --security-opt no-new-privileges:true \
        --tmpfs /tmp:rw,noexec,nosuid,size=8m \
        --user "${GATEWAY_UID}:${GATEWAY_GID}" \
        -e PATH=/usr/local/bin:/usr/bin:/bin \
        -e HOME=/tmp \
        -e HERMES_P2P_CONTAINER=1 \
        -e HERMES_P2P_STATE=/p2p-state \
        -e "HERMES_P2P_BOOTSTRAP=${HERMES_P2P_BOOTSTRAP:-}" \
        --mount "type=volume,source=${STATE_VOLUME},target=/p2p-state,volume-nocopy" \
        --entrypoint /usr/local/bin/node \
        "$P2P_IMAGE" \
        /opt/hermes-p2p/src/cli.mjs --state /p2p-state "$@"
    fi
    return $?
  fi
  docker run --rm -i \
    --network none \
    --read-only \
    --cap-drop ALL \
    --security-opt no-new-privileges:true \
    --tmpfs /tmp:rw,noexec,nosuid,size=8m \
    --user "${GATEWAY_UID}:${GATEWAY_GID}" \
    -e PATH=/usr/local/bin:/usr/bin:/bin \
    -e HOME=/tmp \
    -e HERMES_P2P_CONTAINER=1 \
    -e HERMES_P2P_STATE=/p2p-state \
    -e "HERMES_P2P_BOOTSTRAP=${HERMES_P2P_BOOTSTRAP:-}" \
    -e "HERMES_P2P_HOST_DOCTOR_CHECK=${HERMES_P2P_HOST_DOCTOR_CHECK:-}" \
    --mount "type=volume,source=${STATE_VOLUME},target=/p2p-state,volume-nocopy" \
    --entrypoint /usr/local/bin/node \
    "$P2P_IMAGE" \
    /opt/hermes-p2p/src/cli.mjs --state /p2p-state "$@"
}

quiesce_keyholder() {
  # Fail closed on docker ps errors or ANY running/unknown package key-holder container.
  kh_ps_rc=0
  kh_all="$(find_role_containers_all keyholder)" || kh_ps_rc=$?
  if [ "$kh_ps_rc" -ne 0 ]; then
    printf 'hermes-p2p: failed to query key-holder container state (docker ps exit %s); aborting\n' "$kh_ps_rc" >&2
    exit 1
  fi
  WAS_RUNNING=0
  need_stop=0
  if [ -z "$kh_all" ]; then
    return 0
  fi
  _q_tmp="$(printf '%s\n' "$kh_all")"
  while IFS= read -r _q_line; do
    [ -n "$_q_line" ] || continue
    _q_state="${_q_line#*|}"
    case "$_q_state" in
      exited|created|dead) ;;
      running|restarting|paused)
        need_stop=1
        ;;
      *)
        printf 'hermes-p2p: cannot verify key-holder container is stopped (unexpected state=%s); aborting\n' "$_q_state" >&2
        exit 1
        ;;
    esac
  done <<EOF
${_q_tmp}
EOF
  if [ "$need_stop" -eq 1 ]; then
    WAS_RUNNING=1
    if ! docker compose -p "$PROJECT_NAME" -f "$COMPOSE_FILE" stop hermes-p2p >&2; then
      printf 'hermes-p2p: failed to stop key-holder container before backup/restore; aborting\n' >&2
      exit 1
    fi
    kh_post_rc=0
    kh_post_all="$(find_role_containers_all keyholder)" || kh_post_rc=$?
    if [ "$kh_post_rc" -ne 0 ]; then
      printf 'hermes-p2p: failed to verify key-holder container stopped (docker ps exit %s); aborting\n' "$kh_post_rc" >&2
      exit 1
    fi
    while IFS= read -r _p_line; do
      [ -n "$_p_line" ] || continue
      _p_state="${_p_line#*|}"
      case "$_p_state" in
        exited|dead|"") ;;
        *)
          printf 'hermes-p2p: key-holder container is not positively stopped (state=%s); aborting\n' "$_p_state" >&2
          exit 1
          ;;
      esac
    done <<EOF
${kh_post_all}
EOF
  fi
}

# Returns 1 (absent) ONLY when the probe exits 0 AND emits exact stdout token ABSENT;
# returns 0 (present or uncertain -> FAIL CLOSED, suppress restart!) on ALL other outcomes.
state_volume_has_restore_journal() {
  _j_rc=0
  _j_out="$(docker run --rm \
    --network none \
    --read-only \
    --cap-drop ALL \
    --security-opt no-new-privileges:true \
    --user "${GATEWAY_UID}:${GATEWAY_GID}" \
    --mount "type=volume,source=${STATE_VOLUME},target=/p2p-state,readonly,volume-nocopy" \
    --entrypoint /usr/local/bin/node \
    "$P2P_IMAGE" \
    -e 'import fs from "node:fs"; try { fs.lstatSync("/p2p-state/.restore.journal"); console.log("PRESENT") } catch (e) { console.log(e.code === "ENOENT" ? "ABSENT" : "ERROR") }' \
    2>/dev/null)" || _j_rc=$?
  if [ "$_j_rc" -eq 0 ] && [ "$_j_out" = "ABSENT" ]; then
    return 1
  fi
  return 0
}

resume_keyholder_if_needed() {
  if [ "${WAS_RUNNING:-0}" -eq 1 ]; then
    WAS_RUNNING=0
    if ! docker compose -p "$PROJECT_NAME" -f "$COMPOSE_FILE" start hermes-p2p >&2; then
      printf 'hermes-p2p: ERROR: failed to restart key-holder container\n' >&2
      return 1
    fi
  fi
  return 0
}

TMP_ARCH_CLEANUP=""
SKIP_RESUME_ON_EXIT=0
cleanup_quiesced_trap() {
  if [ -n "${TMP_ARCH_CLEANUP:-}" ]; then
    rm -f "$TMP_ARCH_CLEANUP" 2>/dev/null || true
    TMP_ARCH_CLEANUP=""
  fi
  if [ "${SKIP_RESUME_ON_EXIT:-0}" -eq 0 ]; then
    resume_keyholder_if_needed || true
  fi
}

SUBCMD="$(find_subcmd "$@")"

case "$SUBCMD" in
  ''|-h|--help|version)
    load_meta
    run_in_keyholder_cmd none "$@"
    ;;
  invite)
    load_meta
    run_invite_with_host_qr "$@"
    ;;
  key|invite-revoke|pair|unpair|list|status)
    load_meta
    run_in_keyholder_cmd none "$@"
    ;;
  probe)
    load_meta
    run_in_keyholder_cmd probe "$@"
    ;;
  doctor)
    load_meta
    # Aggregate host checks + key-holder checks into ONE exit code and ONE valid --json document (no exec!).
    host_status="OK"
    host_msgs=""
    host_hint=""
    host_fail=0
    live_id=""

    add_host_finding() {
      lvl="$1"
      msg="$2"
      hnt="$3"
      if [ -n "$host_msgs" ]; then host_msgs="${host_msgs}; ${msg}"; else host_msgs="$msg"; fi
      case "$lvl" in
        FAIL)
          host_status="FAIL"
          host_fail=1
          if [ -n "$hnt" ]; then host_hint="$hnt"; fi
          ;;
        WARN)
          if [ "$host_status" != "FAIL" ]; then
            host_status="WARN"
            if [ -n "$hnt" ]; then host_hint="$hnt"; fi
          fi
          ;;
      esac
    }

    live_id="$(docker inspect --format '{{.Id}}' "$TARGET_CONTAINER_NAME" 2>/dev/null || true)"
    if [ -z "$live_id" ]; then
      add_host_finding WARN "target Hermes container '${TARGET_CONTAINER_NAME}' not found" "start the Hermes container, then run: hermes-p2p --instance ${INSTANCE} reconcile"
    else
      if [ "$NETWORK_MODE" != "host" ] && [ "$live_id" != "$TARGET_CONTAINER_ID" ]; then
        add_host_finding FAIL "Hermes container '${TARGET_CONTAINER_NAME}' was recreated (pinned $(printf '%s' "$TARGET_CONTAINER_ID" | cut -c1-12) != live $(printf '%s' "$live_id" | cut -c1-12)); key-holder network namespace is stale" "hermes-p2p --instance ${INSTANCE} reconcile"
      fi
      # Also verify Hermes image digest drift (including for host-networked Hermes containers).
      live_img_id="$(docker inspect --format '{{.Image}}' "$TARGET_CONTAINER_NAME" 2>/dev/null || true)"
      live_img_ref="$(docker inspect --format '{{.Config.Image}}' "$TARGET_CONTAINER_NAME" 2>/dev/null || true)"
      live_digest="$(docker image inspect --format '{{if .RepoDigests}}{{index .RepoDigests 0}}{{end}}' "$live_img_id" 2>/dev/null || true)"
      if [ -z "$live_digest" ]; then
        case "$live_img_ref" in
          *@sha256:*) live_digest="$live_img_ref" ;;
          *) live_digest="$live_img_id" ;;
        esac
      fi
      if [ -n "$live_digest" ] && [ -n "${HERMES_IMAGE_DIGEST:-}" ] && [ "$live_digest" != "$HERMES_IMAGE_DIGEST" ]; then
        add_host_finding FAIL "Hermes container '${TARGET_CONTAINER_NAME}' image changed (ticketer pinned ${HERMES_IMAGE_DIGEST} != live ${live_digest})" "hermes-p2p --instance ${INSTANCE} reconcile"
      fi
    fi

    kh_st="$(find_role_container keyholder || true)"
    kh_id_doc="${kh_st%%|*}"
    kh_state="${kh_st#*|}"
    [ -n "$kh_st" ] || kh_state="missing"
    kh_exit_code=""
    if [ -n "$kh_id_doc" ] && { [ "$kh_state" = "restarting" ] || [ "$kh_state" = "exited" ]; }; then
      kh_exit_code="$(docker inspect --format '{{.State.ExitCode}}' "$kh_id_doc" 2>/dev/null || true)"
    fi
    if [ "$kh_exit_code" = "78" ]; then
      if state_volume_has_restore_journal; then
        add_host_finding FAIL "Docker keyholder container in project ${PROJECT_NAME} refused startup (exit 78: interrupted restore journal .restore.journal present)" "hermes-p2p --instance ${INSTANCE} restore --rollback (or re-run restore <archive.tar> --force)"
      else
        add_host_finding WARN "Docker keyholder container in project ${PROJECT_NAME} last exited 78 (previous restore journal resolved; start container to resume)" "hermes-p2p --instance ${INSTANCE} start"
      fi
    elif [ "$kh_state" = "restarting" ]; then
      add_host_finding FAIL "Docker keyholder container in project ${PROJECT_NAME} is in a restart loop" "docker compose -p ${PROJECT_NAME} logs --tail=100"
    elif [ "$kh_state" != "running" ]; then
      add_host_finding WARN "Docker keyholder container in project ${PROJECT_NAME} is ${kh_state}" "hermes-p2p --instance ${INSTANCE} start"
    fi

    tk_st="$(find_role_container ticketer || true)"
    tk_state="${tk_st#*|}"
    [ -n "$tk_st" ] || tk_state="missing"
    if [ "$tk_state" = "restarting" ]; then
      add_host_finding FAIL "Docker ticketer container in project ${PROJECT_NAME} is in a restart loop" "docker compose -p ${PROJECT_NAME} logs --tail=100"
    elif [ "$tk_state" != "running" ]; then
      add_host_finding WARN "Docker ticketer container in project ${PROJECT_NAME} is ${tk_state}" "hermes-p2p --instance ${INSTANCE} start"
    fi

    if [ -z "$host_msgs" ]; then
      host_msgs="Docker project ${PROJECT_NAME} healthy"
    fi

    HERMES_P2P_HOST_DOCTOR_CHECK="$(printf '{"status":"%s","summary":"%s","hint":"%s","details":{"mode":"docker","project":"%s","target_container_name":"%s","pinned_container_id":"%s","live_container_id":"%s","container_keyholder":"%s","container_ticketer":"%s"}}' \
      "$host_status" \
      "$(json_escape "$host_msgs")" \
      "$(json_escape "$host_hint")" \
      "$(json_escape "$PROJECT_NAME")" \
      "$(json_escape "$TARGET_CONTAINER_NAME")" \
      "$(json_escape "$TARGET_CONTAINER_ID")" \
      "$(json_escape "$live_id")" \
      "$(json_escape "$kh_state")" \
      "$(json_escape "$tk_state")")"
    export HERMES_P2P_HOST_DOCTOR_CHECK

    kh_rc=0
    run_in_keyholder_cmd none "$@" --keyholder-only || kh_rc=$?
    if [ "$host_fail" -ne 0 ] || [ "$kh_rc" -ne 0 ]; then
      exit 1
    fi
    exit 0
    ;;
  start)
    load_meta
    if state_volume_has_restore_journal; then
      printf 'hermes-p2p start: refusing to start key-holder container because .restore.journal is present (or state volume could not be inspected); complete with "hermes-p2p --instance %s restore <archive.tar> --force" or roll back with "hermes-p2p --instance %s restore --rollback"\n' "$INSTANCE" "$INSTANCE" >&2
      exit 1
    fi
    exec docker compose -p "$PROJECT_NAME" -f "$COMPOSE_FILE" up -d
    ;;
  stop)
    load_meta
    exec docker compose -p "$PROJECT_NAME" -f "$COMPOSE_FILE" stop
    ;;
  reconcile)
    load_meta
    new_id="$(docker inspect --format '{{.Id}}' "$TARGET_CONTAINER_NAME" 2>/dev/null)" || {
      printf 'hermes-p2p reconcile: target container %s not found\n' "$TARGET_CONTAINER_NAME" >&2
      exit 1
    }
    if [ "${#new_id}" -ne 64 ]; then
      printf 'hermes-p2p reconcile: invalid container ID %s\n' "$new_id" >&2
      exit 1
    fi

    new_img_ref="$(docker inspect --format '{{.Config.Image}}' "$TARGET_CONTAINER_NAME" 2>/dev/null || true)"
    new_img_id="$(docker inspect --format '{{.Image}}' "$TARGET_CONTAINER_NAME" 2>/dev/null || true)"
    new_digest="$(docker image inspect --format '{{if .RepoDigests}}{{index .RepoDigests 0}}{{end}}' "$new_img_id" 2>/dev/null || true)"
    if [ -z "$new_digest" ]; then
      case "$new_img_ref" in
        *@sha256:*) new_digest="$new_img_ref" ;;
        *)
          new_digest="$new_img_id"
          if [ -n "$new_digest" ]; then
            printf 'hermes-p2p reconcile: WARN: Hermes image %s has no RepoDigest; pinning local image ID %s\n' "$new_img_ref" "$new_digest" >&2
          fi
          ;;
      esac
    fi
    new_net_mode="$(docker inspect --format '{{.HostConfig.NetworkMode}}' "$TARGET_CONTAINER_NAME" 2>/dev/null || printf '%s' "$NETWORK_MODE")"
    if [ "$new_net_mode" = "host" ]; then
      new_p2p_net="host"
    else
      new_p2p_net="container:${new_id}"
    fi

    if [ "$new_p2p_net" != "$P2P_NETWORK_MODE" ]; then
      replace_literal_file "$COMPOSE_FILE" "network_mode: \"${P2P_NETWORK_MODE}\"" "network_mode: \"${new_p2p_net}\""
      replace_env_key "$META_FILE" "TARGET_CONTAINER_ID" "$new_id"
      replace_env_key "$META_FILE" "NETWORK_MODE" "$new_net_mode"
      replace_env_key "$META_FILE" "P2P_NETWORK_MODE" "$new_p2p_net"
      printf 'hermes-p2p reconcile: updated network pin %s -> %s\n' "$P2P_NETWORK_MODE" "$new_p2p_net"
    elif [ "$new_id" != "$TARGET_CONTAINER_ID" ]; then
      replace_env_key "$META_FILE" "TARGET_CONTAINER_ID" "$new_id"
    fi

    if [ -n "$new_digest" ] && [ "$new_digest" != "$HERMES_IMAGE_DIGEST" ]; then
      replace_literal_file "$COMPOSE_FILE" "image: \"${HERMES_IMAGE_DIGEST}\"" "image: \"${new_digest}\""
      replace_env_key "$META_FILE" "HERMES_IMAGE_DIGEST" "$new_digest"
      printf 'hermes-p2p reconcile: updated ticketer Hermes image pin -> %s\n' "$new_digest"
    fi

    docker compose -p "$PROJECT_NAME" -f "$COMPOSE_FILE" up -d --force-recreate hermes-p2p-init hermes-p2p-ticketer hermes-p2p
    ;;
  upgrade)
    load_meta
    new_img="$P2P_IMAGE"
    new_ver=""
    shift_next=""
    for a in "$@"; do
      if [ -n "$shift_next" ]; then
        if [ "$shift_next" = "img" ]; then new_img="$a"; else new_ver="$a"; fi
        shift_next=""
        continue
      fi
      case "$a" in
        --image) shift_next="img" ;;
        --image=*) new_img="${a#*=}" ;;
        --version) shift_next="ver" ;;
        --version=*) new_ver="${a#*=}" ;;
      esac
    done
    if [ -n "$new_ver" ] && [ "$new_img" = "$P2P_IMAGE" ]; then
      case "$new_ver" in
        ''|*/*|*..*|*[!0-9A-Za-z.-]*) printf 'hermes-p2p upgrade: invalid --version %s\n' "$new_ver" >&2; exit 2 ;;
      esac
      # Strip @sha256:... and ONLY a :tag in the final path segment (preserves registry:port/repo!).
      img_repo="${P2P_IMAGE%%@*}"
      img_last="${img_repo##*/}"
      case "$img_last" in
        *:*) img_repo="${img_repo%:*}" ;;
      esac
      new_img="${img_repo}:${new_ver}"
    fi
    # Pull latest image (or accept locally available image if pull fails offline)
    if ! docker pull "$new_img" >/dev/null 2>&1; then
      docker image inspect "$new_img" >/dev/null 2>&1 || {
        printf 'hermes-p2p upgrade: could not pull or locate image %s\n' "$new_img" >&2
        exit 1
      }
    fi
    # Re-pin upgraded image to its immutable @sha256:... RepoDigest when available (D15, D17).
    case "$new_img" in
      *@sha256:*) ;;
      *)
        pulled_digest="$(docker image inspect --format '{{if .RepoDigests}}{{index .RepoDigests 0}}{{end}}' "$new_img" 2>/dev/null || true)"
        case "$pulled_digest" in
          *@sha256:*)
            new_img="$pulled_digest"
            ;;
          *)
            printf 'hermes-p2p upgrade: WARN: image %s has no RepoDigest (local-only image); keeping tag reference\n' "$new_img" >&2
            ;;
        esac
        ;;
    esac
    if [ "$new_img" != "$P2P_IMAGE" ]; then
      replace_literal_file "$COMPOSE_FILE" "image: \"${P2P_IMAGE}\"" "image: \"${new_img}\""
      replace_env_key "$META_FILE" "P2P_IMAGE" "$new_img"
    fi
    old_relay_ver="$(docker run --rm --network none --mount "type=volume,source=${RELAY_VOLUME},target=/relay,readonly,volume-nocopy" --entrypoint /bin/cat "$new_img" /relay/.relay-version 2>/dev/null || true)"
    docker compose -p "$PROJECT_NAME" -f "$COMPOSE_FILE" run --rm --no-deps hermes-p2p-init
    new_relay_ver="$(docker run --rm --network none --mount "type=volume,source=${RELAY_VOLUME},target=/relay,readonly,volume-nocopy" --entrypoint /bin/cat "$new_img" /relay/.relay-version 2>/dev/null || true)"
    if [ "$old_relay_ver" != "$new_relay_ver" ]; then
      printf 'hermes-p2p upgrade: relay version changed — recreating ticketer and key holder\n'
      docker compose -p "$PROJECT_NAME" -f "$COMPOSE_FILE" up -d --force-recreate hermes-p2p-ticketer hermes-p2p
    else
      docker compose -p "$PROJECT_NAME" -f "$COMPOSE_FILE" up -d --force-recreate hermes-p2p
    fi
    ;;
  backup)
    load_meta
    archive=""
    want_json=0
    skip_n=0
    seen_cmd=0
    for a in "$@"; do
      if [ "$skip_n" -eq 1 ]; then skip_n=0; continue; fi
      case "$a" in
        --instance|-i|--state|--config-dir) skip_n=1 ;;
        --instance=*|--state=*|--config-dir=*) ;;
        --json) want_json=1 ;;
        --stdout) archive="-" ;;
        -) archive="-" ;;
        -*) printf 'hermes-p2p backup: unknown option %s\n' "$a" >&2; exit 2 ;;
        *)
          if [ "$seen_cmd" -eq 0 ] && [ "$a" = "backup" ]; then
            seen_cmd=1
          elif [ -z "$archive" ]; then
            archive="$a"
          else
            printf 'usage: hermes-p2p backup <file.tar|->\n' >&2
            exit 2
          fi
          ;;
      esac
    done
    [ -n "$archive" ] || { printf 'usage: hermes-p2p backup <file.tar>\n' >&2; exit 2; }

    if [ "$archive" != "-" ]; then
      if [ -L "$archive" ] || [ -d "$archive" ]; then
        printf 'hermes-p2p backup: refusing symlink or directory output path %s\n' "$archive" >&2
        exit 1
      fi
      arch_parent="$(dirname -- "$archive")"
      if [ -L "$arch_parent" ] || [ ! -d "$arch_parent" ]; then
        printf 'hermes-p2p backup: refusing symlink or missing output directory %s\n' "$arch_parent" >&2
        exit 1
      fi
      arch_dir_l="$(CDPATH='' cd -L -- "$arch_parent" && pwd -L)"
      arch_dir="$(CDPATH='' cd -P -- "$arch_parent" && pwd -P)"
      if [ "$arch_dir_l" != "$arch_dir" ]; then
        printf 'hermes-p2p backup: refusing symlink component in output directory ancestry (%s)\n' "$arch_parent" >&2
        exit 1
      fi
      arch_base="$(basename -- "$archive")"
      arch_abs="${arch_dir}/${arch_base}"
      if [ -L "$arch_abs" ] || [ -d "$arch_abs" ]; then
        printf 'hermes-p2p backup: refusing symlink or directory output path %s\n' "$arch_abs" >&2
        exit 1
      fi
    fi

    # D12: quiesce key holder (abort on stop/query failure) and register EXIT trap
    # so any post-stop mktemp/chmod/write failure ALWAYS restarts the key holder and cleans temps!
    quiesce_keyholder
    trap 'cleanup_quiesced_trap' EXIT INT TERM
    rc=0
    if [ "$archive" = "-" ]; then
      docker run --rm \
        --network none \
        --read-only \
        --cap-drop ALL \
        --security-opt no-new-privileges:true \
        --tmpfs /tmp:rw,noexec,nosuid,size=8m \
        --user "${GATEWAY_UID}:${GATEWAY_GID}" \
        -e PATH=/usr/local/bin:/usr/bin:/bin \
        -e HOME=/tmp \
        -e HERMES_P2P_CONTAINER=1 \
        -e HERMES_P2P_STATE=/p2p-state \
        --mount "type=volume,source=${STATE_VOLUME},target=/p2p-state,volume-nocopy" \
        --entrypoint /usr/local/bin/node \
        "$P2P_IMAGE" \
        /opt/hermes-p2p/src/cli.mjs --state /p2p-state --instance "${INSTANCE}" backup --stdout || rc=$?
    else
      old_umask="$(umask)"
      umask 077
      tmp_arch="$(mktemp "${arch_dir}/.hermes-p2p-backup.tmp.XXXXXX")"
      TMP_ARCH_CLEANUP="$tmp_arch"
      chmod 0600 "$tmp_arch"
      umask "$old_umask"
      docker run --rm \
        --network none \
        --read-only \
        --cap-drop ALL \
        --security-opt no-new-privileges:true \
        --tmpfs /tmp:rw,noexec,nosuid,size=8m \
        --user "${GATEWAY_UID}:${GATEWAY_GID}" \
        -e PATH=/usr/local/bin:/usr/bin:/bin \
        -e HOME=/tmp \
        -e HERMES_P2P_CONTAINER=1 \
        -e HERMES_P2P_STATE=/p2p-state \
        --mount "type=volume,source=${STATE_VOLUME},target=/p2p-state,volume-nocopy" \
        --entrypoint /usr/local/bin/node \
        "$P2P_IMAGE" \
        /opt/hermes-p2p/src/cli.mjs --state /p2p-state --instance "${INSTANCE}" backup --stdout > "$tmp_arch" || rc=$?
      if [ "$rc" -eq 0 ]; then
        chmod 0600 "$tmp_arch"
        if [ -L "$arch_abs" ]; then
          rm -f "$tmp_arch"
          TMP_ARCH_CLEANUP=""
          rc=1
        else
          mv -f "$tmp_arch" "$arch_abs"
          TMP_ARCH_CLEANUP=""
          if [ "$want_json" -eq 1 ]; then
            printf '{"schema_version":1,"archive":"%s","classification":"OWNER-EQUIVALENT-SECRET"}\n' "$(json_escape "$arch_abs")"
          else
            printf 'Backup written: %s (mode 0600, OWNER-EQUIVALENT SECRET)\n' "$arch_abs"
            printf 'WARNING: This archive contains server.seed (owner-equivalent secret). Store encrypted and never run the same identity on two hosts.\n' >&2
          fi
        fi
      else
        rm -f "$tmp_arch"
        TMP_ARCH_CLEANUP=""
      fi
    fi
    trap - EXIT INT TERM
    if ! resume_keyholder_if_needed; then
      [ "$rc" -ne 0 ] || rc=1
    fi
    exit "$rc"
    ;;
  restore)
    load_meta
    archive=""
    force_flag=""
    rollback_flag=""
    json_flag=""
    skip_n=0
    seen_cmd=0
    for a in "$@"; do
      if [ "$skip_n" -eq 1 ]; then skip_n=0; continue; fi
      case "$a" in
        --instance|-i|--state|--config-dir) skip_n=1 ;;
        --instance=*|--state=*|--config-dir=*) ;;
        --force) force_flag="--force" ;;
        --rollback) rollback_flag="--rollback" ;;
        --json) json_flag="--json" ;;
        --stdin) archive="-" ;;
        -) archive="-" ;;
        -*) printf 'hermes-p2p restore: unknown option %s\n' "$a" >&2; exit 2 ;;
        *)
          if [ "$seen_cmd" -eq 0 ] && [ "$a" = "restore" ]; then
            seen_cmd=1
          elif [ -z "$archive" ]; then
            archive="$a"
          else
            printf 'usage: hermes-p2p restore <file.tar|-> [--force] | hermes-p2p restore --rollback\n' >&2
            exit 2
          fi
          ;;
      esac
    done
    if [ -n "$rollback_flag" ]; then
      if [ -n "$archive" ]; then
        printf 'usage: hermes-p2p restore --rollback\n' >&2
        exit 2
      fi
    else
      [ -n "$archive" ] || { printf 'usage: hermes-p2p restore <file.tar|-> [--force]\n' >&2; exit 2; }
      if [ "$archive" != "-" ]; then
        if [ ! -f "$archive" ] || [ -L "$archive" ]; then
          printf 'hermes-p2p restore: archive must be an existing regular file (not a symlink): %s\n' "$archive" >&2
          exit 1
        fi
      fi
    fi

    quiesce_keyholder
    trap 'cleanup_quiesced_trap' EXIT INT TERM
    rc=0
    # Stream archive over stdin so the key-holder container NEVER needs access to host files/paths!
    if [ -n "$rollback_flag" ]; then
      # shellcheck disable=SC2086
      docker run --rm \
        --network none \
        --read-only \
        --cap-drop ALL \
        --security-opt no-new-privileges:true \
        --tmpfs /tmp:rw,noexec,nosuid,size=8m \
        --user "${GATEWAY_UID}:${GATEWAY_GID}" \
        -e PATH=/usr/local/bin:/usr/bin:/bin \
        -e HOME=/tmp \
        -e HERMES_P2P_CONTAINER=1 \
        -e HERMES_P2P_STATE=/p2p-state \
        --mount "type=volume,source=${STATE_VOLUME},target=/p2p-state,volume-nocopy" \
        --entrypoint /usr/local/bin/node \
        "$P2P_IMAGE" \
        /opt/hermes-p2p/src/cli.mjs --state /p2p-state --instance "${INSTANCE}" restore --rollback $json_flag || rc=$?
    elif [ "$archive" = "-" ]; then
      # shellcheck disable=SC2086
      docker run --rm -i \
        --network none \
        --read-only \
        --cap-drop ALL \
        --security-opt no-new-privileges:true \
        --tmpfs /tmp:rw,noexec,nosuid,size=8m \
        --user "${GATEWAY_UID}:${GATEWAY_GID}" \
        -e PATH=/usr/local/bin:/usr/bin:/bin \
        -e HOME=/tmp \
        -e HERMES_P2P_CONTAINER=1 \
        -e HERMES_P2P_STATE=/p2p-state \
        --mount "type=volume,source=${STATE_VOLUME},target=/p2p-state,volume-nocopy" \
        --entrypoint /usr/local/bin/node \
        "$P2P_IMAGE" \
        /opt/hermes-p2p/src/cli.mjs --state /p2p-state --instance "${INSTANCE}" restore --stdin $force_flag $json_flag || rc=$?
    else
      # shellcheck disable=SC2086
      docker run --rm -i \
        --network none \
        --read-only \
        --cap-drop ALL \
        --security-opt no-new-privileges:true \
        --tmpfs /tmp:rw,noexec,nosuid,size=8m \
        --user "${GATEWAY_UID}:${GATEWAY_GID}" \
        -e PATH=/usr/local/bin:/usr/bin:/bin \
        -e HOME=/tmp \
        -e HERMES_P2P_CONTAINER=1 \
        -e HERMES_P2P_STATE=/p2p-state \
        --mount "type=volume,source=${STATE_VOLUME},target=/p2p-state,volume-nocopy" \
        --entrypoint /usr/local/bin/node \
        "$P2P_IMAGE" \
        /opt/hermes-p2p/src/cli.mjs --state /p2p-state --instance "${INSTANCE}" restore --stdin $force_flag $json_flag < "$archive" || rc=$?
    fi
    if [ "$rc" -ne 0 ] && state_volume_has_restore_journal; then
      SKIP_RESUME_ON_EXIT=1
      printf 'hermes-p2p: NOT restarting key-holder container because .restore.journal is present; run "hermes-p2p --instance %s restore --rollback" or re-run restore with --force\n' "$INSTANCE" >&2
    fi
    trap - EXIT INT TERM
    if [ "$SKIP_RESUME_ON_EXIT" -eq 0 ]; then
      if ! resume_keyholder_if_needed; then
        [ "$rc" -ne 0 ] || rc=1
      fi
    fi
    exit "$rc"
    ;;
  uninstall)
    load_meta
    purge=0
    confirm=""
    skip_n=""
    for a in "$@"; do
      if [ -n "$skip_n" ]; then
        if [ "$skip_n" = "confirm" ]; then confirm="$a"; fi
        skip_n=""
        continue
      fi
      case "$a" in
        --purge-state) purge=1 ;;
        --confirm-instance) skip_n="confirm" ;;
        --confirm-instance=*) confirm="${a#*=}" ;;
        --instance|-i) skip_n="other" ;;
      esac
    done
    # Validate purge confirmation BEFORE tearing down any containers!
    if [ "$purge" -eq 1 ]; then
      if [ "$confirm" != "$INSTANCE" ]; then
        if [ -t 0 ] && [ -r /dev/tty ]; then
          printf 'Type instance name (%s) to confirm deleting P2P state volume %s: ' "$INSTANCE" "$STATE_VOLUME" >/dev/tty
          IFS= read -r typed </dev/tty || exit 1
          [ "$typed" = "$INSTANCE" ] || { printf 'confirmation mismatch; aborted without modifying services\n' >&2; exit 1; }
        else
          printf 'hermes-p2p uninstall --purge-state requires --confirm-instance %s\n' "$INSTANCE" >&2
          exit 2
        fi
      fi
    fi
    docker compose -p "$PROJECT_NAME" -f "$COMPOSE_FILE" down --remove-orphans
    docker volume rm "$IPC_VOLUME" "$RELAY_VOLUME" >/dev/null 2>&1 || true
    if [ "$purge" -eq 1 ]; then
      if ! docker volume rm "$STATE_VOLUME" >/dev/null 2>&1; then
        printf 'hermes-p2p uninstall: ERROR: failed to remove state volume %s\n' "$STATE_VOLUME" >&2
        exit 1
      fi
      rm -rf "$PROJECT_DIR"
      printf 'hermes-p2p uninstall: removed project %s and purged state volume %s\n' "$PROJECT_NAME" "$STATE_VOLUME"
    else
      printf 'hermes-p2p uninstall: removed containers for %s (state volume %s preserved)\n' "$PROJECT_NAME" "$STATE_VOLUME"
    fi
    ;;
  *)
    load_meta
    run_in_keyholder_cmd none "$@"
    ;;
esac
SHIM_EOF

  replace_literal_in_file "$SHIM_PATH" "__DOCKER_BASE__" "$DOCKER_BASE" 0755
}

run_docker_install() {
  command -v docker >/dev/null 2>&1 || die "docker CLI not found in PATH"
  docker_paths_init

  if [ "$ACTION" = "uninstall" ]; then
    [ -x "$SHIM_PATH" ] || die "host shim $SHIM_PATH not found"
    if [ "$PURGE_STATE" -eq 1 ]; then
      exec "$SHIM_PATH" --instance "$INSTANCE" uninstall --purge-state --confirm-instance "$CONFIRM_INSTANCE"
    else
      exec "$SHIM_PATH" --instance "$INSTANCE" uninstall
    fi
  fi

  if [ "$ACTION" = "upgrade" ]; then
    [ -x "$SHIM_PATH" ] || die "host shim $SHIM_PATH not found (install first before --upgrade)"
    if [ "$DRY_RUN" -eq 1 ]; then
      log "[dry-run] would upgrade Docker stack ${PROJECT_NAME} via ${SHIM_PATH}"
      return 0
    fi
    if [ "$IMAGE_EXPLICIT" -eq 1 ]; then
      exec "$SHIM_PATH" --instance "$INSTANCE" upgrade --image "$IMAGE"
    elif [ "$VERSION_EXPLICIT" -eq 1 ]; then
      exec "$SHIM_PATH" --instance "$INSTANCE" upgrade --version "$VERSION"
    else
      exec "$SHIM_PATH" --instance "$INSTANCE" upgrade
    fi
  fi

  if [ "$ACTION" = "reconcile" ]; then
    [ -x "$SHIM_PATH" ] || die "host shim $SHIM_PATH not found"
    exec "$SHIM_PATH" --instance "$INSTANCE" reconcile
  fi

  if [ -z "$CONTAINER" ]; then
    cands="$(docker_find_hermes_containers)"
    CONTAINER="$(select_candidate "$cands" "Hermes Docker container")"
  fi

  docker_inspect_target "$CONTAINER"

  log "Docker target: container=${TARGET_NAME} (${TARGET_ID}) net=${P2P_NET_MODE} uid=${GATEWAY_UID}:${GATEWAY_GID}"
  log "Hermes home mount: type=${HERMES_MOUNT_TYPE} src=${HERMES_HOME_MOUNT} dst=${HERMES_MOUNT_DST} home=${HERMES_HOME_CTR}"
  log "Compose project: ${PROJECT_NAME} in ${PROJECT_DIR}"

  if [ "$DRY_RUN" -eq 1 ]; then
    log "[dry-run] would write ${PROJECT_DIR}/docker-compose.yml, ${PROJECT_DIR}/instance.env, and ${SHIM_PATH}"
    log "[dry-run] would initialize volumes, generate server.seed (one-shot docker run --network none), and start ${PROJECT_NAME}"
    return 0
  fi

  docker_write_project
  docker_write_host_shim

  # Initialize volumes & publish ticket-relay.mjs via one-shot init container
  docker compose -p "$PROJECT_NAME" -f "${PROJECT_DIR}/docker-compose.yml" run --rm --no-deps hermes-p2p-init

  # Create server.seed once via isolated one-shot `docker run --network none` (never `docker compose run --network none`!)
  PUBKEY="$(docker run --rm \
    --network none \
    --read-only \
    --cap-drop ALL \
    --security-opt no-new-privileges:true \
    --tmpfs /tmp:rw,noexec,nosuid,size=8m \
    --user "${GATEWAY_UID}:${GATEWAY_GID}" \
    -e PATH=/usr/local/bin:/usr/bin:/bin \
    -e HOME=/tmp \
    -e NODE_PATH= \
    -e HERMES_P2P_CONTAINER=1 \
    -e HERMES_P2P_STATE=/p2p-state \
    --mount "type=volume,source=${STATE_VOLUME},target=/p2p-state,volume-nocopy" \
    --entrypoint /usr/local/bin/node \
    "$IMAGE" \
    /opt/hermes-p2p/src/cli.mjs --state /p2p-state --instance "${INSTANCE}" key)"
  PUBKEY="$(printf '%s' "$PUBKEY" | tr -d '\r\n')"
  log "Server P2P public key: ${PUBKEY}"

  # Start the isolated compose project
  docker compose -p "$PROJECT_NAME" -f "${PROJECT_DIR}/docker-compose.yml" up -d
  log "Installed Docker stack (${PROJECT_NAME}) and host shim (${SHIM_PATH})."
  log "Next: create an invite code with: ${SHIM_PATH} --instance ${INSTANCE} invite"
}

# ============================================================================
# VPS / SYSTEMD MODE (D10, D11, D12)
# ============================================================================

check_elf_deps() {
  if test_hooks_allowed && [ "${HERMES_P2P_SKIP_ELF_CHECK:-0}" = "1" ]; then
    return 0
  fi
  if ! command -v ldd >/dev/null 2>&1; then
    die "ldd not found; cannot verify glibc >= 2.33"
  fi
  ldd_out="$(ldd --version 2>&1 || true)"
  case "$ldd_out" in
    *musl*)
      die "musl/Alpine Linux is unsupported (udx-native requires glibc >= 2.33)"
      ;;
  esac
  glibc_ver="$(printf '%s\n' "$ldd_out" | head -n 1 | grep -Eo '[0-9]+\.[0-9]+' | tail -n 1 || true)"
  if [ -n "$glibc_ver" ]; then
    g_maj="${glibc_ver%%.*}"
    g_min="${glibc_ver#*.}"
    if [ "$g_maj" -lt 2 ] || { [ "$g_maj" -eq 2 ] && [ "$g_min" -lt 33 ]; }; then
      die "glibc ${glibc_ver} is too old (requires glibc >= 2.33 for sodium-native; e.g. Debian 12+ or Ubuntu 22.04+)"
    fi
  fi

  libstdcxx=""
  libatomic=""
  if command -v ldconfig >/dev/null 2>&1; then
    libstdcxx="$(ldconfig -p 2>/dev/null | awk '/libstdc\+\+\.so\.6 / { print $NF; exit }' || true)"
    libatomic="$(ldconfig -p 2>/dev/null | awk '/libatomic\.so\.1 / { print $NF; exit }' || true)"
  fi
  if [ -n "$libstdcxx" ] && [ -r "$libstdcxx" ]; then
    if ! grep -qa 'CXXABI_1\.3\.13' "$libstdcxx" 2>/dev/null; then
      die "libstdc++ (${libstdcxx}) lacks CXXABI_1.3.13 (upgrade OS to Debian 12+ or Ubuntu 22.04+)"
    fi
  fi
  if [ -z "$libatomic" ]; then
    for cand in /usr/lib/*/libatomic.so.1 /lib/*/libatomic.so.1 /usr/lib64/libatomic.so.1; do
      if [ -e "$cand" ]; then
        libatomic="$cand"
        break
      fi
    done
  fi
  if [ -z "$libatomic" ]; then
    die "libatomic.so.1 not found (install libatomic1)"
  fi
}

systemd_preflight() {
  is_effective_root || die "VPS/systemd installation requires root privileges (run with sudo)"
  [ -d "${ROOT_DIR}/run/systemd/system" ] || die "systemd PID 1 is required (${ROOT_DIR}/run/systemd/system not found)"

  if test_hooks_allowed && [ -n "${HERMES_P2P_TEST_ARCH:-}" ]; then
    raw_arch="$HERMES_P2P_TEST_ARCH"
  else
    raw_arch="$(uname -m)"
  fi
  case "$raw_arch" in
    x86_64|amd64) ARCH="amd64" ;;
    aarch64|arm64) ARCH="arm64" ;;
    *) die "unsupported architecture '${raw_arch}' (supported: amd64, arm64)" ;;
  esac

  FLOCK_BIN="/usr/bin/flock"
  if test_hooks_allowed && [ -n "${HERMES_P2P_FLOCK_BIN:-}" ]; then
    FLOCK_BIN="$HERMES_P2P_FLOCK_BIN"
  fi
  if [ ! -x "$FLOCK_BIN" ]; then
    _alt_flock="$(command -v flock 2>/dev/null || true)"
    if [ -n "$_alt_flock" ] && [ "$_alt_flock" != "/usr/bin/flock" ]; then
      die "required dependency /usr/bin/flock (util-linux) not found (found flock at ${_alt_flock}, but runtime requires /usr/bin/flock exactly)"
    fi
    die "required dependency /usr/bin/flock (util-linux) not found (runtime requires /usr/bin/flock exactly)"
  fi

  if test_hooks_allowed && [ -n "${HERMES_P2P_RUNUSER_BIN:-}" ]; then
    RUNUSER_BIN="$HERMES_P2P_RUNUSER_BIN"
  elif [ -x "/usr/sbin/runuser" ]; then
    RUNUSER_BIN="/usr/sbin/runuser"
  else
    RUNUSER_BIN="$(command -v runuser 2>/dev/null || true)"
  fi
  if [ -z "$RUNUSER_BIN" ] || [ ! -x "$RUNUSER_BIN" ]; then
    die "required dependency runuser (util-linux) not found"
  fi

  if test_hooks_allowed && [ -n "${HERMES_P2P_SETSID_BIN:-}" ]; then
    SETSID_BIN="$HERMES_P2P_SETSID_BIN"
  elif [ -x "/usr/bin/setsid" ]; then
    SETSID_BIN="/usr/bin/setsid"
  else
    SETSID_BIN="$(command -v setsid 2>/dev/null || true)"
  fi
  if [ -z "$SETSID_BIN" ] || [ ! -x "$SETSID_BIN" ]; then
    die "required dependency setsid (util-linux) not found (needed to detach controlling terminal)"
  fi
  SETSID_SUPPORTS_W=0
  if "$SETSID_BIN" -w true >/dev/null 2>&1; then
    SETSID_SUPPORTS_W=1
  fi

  SYSTEMCTL_BIN="$(resolve_systemctl_bin)"
  check_elf_deps
}

# Single helper for running ANY unprivileged/gateway-controlled program from root without
# root's controlling terminal or tty file descriptors (TIOCSTI defense) AND with an unescapable
# process-group timeout:
# - New session via setsid (drops controlling terminal so open("/dev/tty") -> ENXIO)
# - Records the exact session/pgrp leader PID before dropping privileges via runuser
# - stdin from /dev/null; stdout/stderr strictly via 0700 temp files (never tty fds or $(...) pipes
#   that a forked grandchild could hold open past timeout!)
# - Watchdog kills the ENTIRE process group (-pgid) with SIGTERM then SIGKILL on timeout
#   ONLY while the probe group is still alive (before reap); on normal completion, the live
#   session/pgrp leader kills its own process group before exiting so no descendant can survive
#   and the parent never performs a blind post-reap kill.
# - Clean environment via env -i
# Usage: run_as_user_no_ctty <timeout_secs> <user> <discard|merge> <env_kv...> <cmd> [args...]
# Sets RUN_NO_CTTY_OUT and returns the exact child exit status (124 on timeout).
run_as_user_no_ctty() {
  _tsecs="$1"; shift
  _target_user="$1"; shift
  _stderr_mode="$1"; shift
  RUN_NO_CTTY_OUT=""
  _old_um="$(umask)"
  umask 077
  _run_tmp="$(mktemp -d "${TMPDIR:-/tmp}/hermes-p2p-run.XXXXXX")"
  umask "$_old_um"
  _out_file="${_run_tmp}/out"
  _pgid_file="${_run_tmp}/pgid"
  _rc_file="${_run_tmp}/rc"
  _to_flag="${_run_tmp}/timedout"
  _done_fifo="${_run_tmp}/done.fifo"
  : > "$_out_file"

  # Keep the session/pgrp leader alive (with a non-empty TERM trap so exec'd children still
  # inherit SIG_DFL for TERM) until the probe exits. On normal exit, write the exact exit code,
  # signal the done FIFO (when setsid lacks -w) with fd 3 kept open, and SIGKILL our own live
  # process group atomically while $$ owns the PGID (impossible to hit a reused PGID).
  # shellcheck disable=SC2016
  _pgid_wrap='_pf="$1"; _rf="$2"; _df="$3"; _of="$4"; _em="$5"; shift 5
trap "_got_term=1" TERM
printf "%s\n" "$$" > "$_pf"
_c_rc=0
if [ "$_em" = "merge" ]; then
  "$@" </dev/null >"$_of" 2>&1 || _c_rc=$?
else
  "$@" </dev/null >"$_of" 2>/dev/null || _c_rc=$?
fi
printf "%s\n" "$_c_rc" > "$_rf"
if [ -n "$_df" ]; then
  exec 3>"$_df"
  printf "done\n" >&3
fi
kill -KILL "-$$" 2>/dev/null || true
exit "$_c_rc"'

  if [ "$SETSID_SUPPORTS_W" -eq 1 ]; then
    (
      _ss_rc=0
      "$SETSID_BIN" -w sh -c "$_pgid_wrap" _ "$_pgid_file" "$_rc_file" "" "$_out_file" "$_stderr_mode" \
        "$RUNUSER_BIN" -u "$_target_user" -- env -i "$@" </dev/null >/dev/null 2>&1 || _ss_rc=$?
      if [ -s "$_rc_file" ]; then
        exit "$(cat "$_rc_file" 2>/dev/null || echo 1)"
      fi
      exit "$_ss_rc"
    ) </dev/null >/dev/null 2>&1 &
    _waiter_pid=$!
  else
    _old_um="$(umask)"
    umask 077
    mkfifo "$_done_fifo"
    umask "$_old_um"
    (
      _rd_pid=""
      trap '[ -n "$_rd_pid" ] && kill "$_rd_pid" 2>/dev/null || true; exit 124' TERM INT
      cat "$_done_fifo" >/dev/null 2>&1 &
      _rd_pid=$!
      _ss_rc=0
      "$SETSID_BIN" sh -c "$_pgid_wrap" _ "$_pgid_file" "$_rc_file" "$_done_fifo" "$_out_file" "$_stderr_mode" \
        "$RUNUSER_BIN" -u "$_target_user" -- env -i "$@" </dev/null >/dev/null 2>&1 &
      _ss_pid=$!
      wait "$_ss_pid" || _ss_rc=$?
      if [ "$_ss_rc" -ne 0 ] && [ ! -s "$_pgid_file" ] && [ ! -s "$_rc_file" ]; then
        kill "$_rd_pid" 2>/dev/null || true
        wait "$_rd_pid" 2>/dev/null || true
        exit "$_ss_rc"
      fi
      wait "$_rd_pid" 2>/dev/null || true
      if [ -s "$_rc_file" ]; then
        exit "$(cat "$_rc_file" 2>/dev/null || echo 1)"
      fi
      exit "$_ss_rc"
    ) </dev/null >/dev/null 2>&1 &
    _waiter_pid=$!
  fi

  (
    _sl_pid=""
    trap '[ -n "$_sl_pid" ] && kill "$_sl_pid" 2>/dev/null || true; exit 0' TERM INT
    sleep "$_tsecs" &
    _sl_pid=$!
    wait "$_sl_pid" || exit 0
    if [ -s "$_rc_file" ] || ! kill -0 "$_waiter_pid" 2>/dev/null; then
      exit 0
    fi
    printf '1\n' > "$_to_flag"
    _pg="$(cat "$_pgid_file" 2>/dev/null || true)"
    if [ -n "$_pg" ] && [ ! -s "$_rc_file" ] && kill -0 "$_waiter_pid" 2>/dev/null && kill -0 "-${_pg}" 2>/dev/null; then
      kill -TERM "-${_pg}" 2>/dev/null || true
    fi
    sleep 1 &
    _sl_pid=$!
    wait "$_sl_pid" || true
    if [ -n "$_pg" ] && [ ! -s "$_rc_file" ] && kill -0 "$_waiter_pid" 2>/dev/null && kill -0 "-${_pg}" 2>/dev/null; then
      kill -KILL "-${_pg}" 2>/dev/null || true
    fi
    if kill -0 "$_waiter_pid" 2>/dev/null; then
      kill -TERM "$_waiter_pid" 2>/dev/null || true
      sleep 1 &
      _sl_pid=$!
      wait "$_sl_pid" || true
      if kill -0 "$_waiter_pid" 2>/dev/null; then
        kill -KILL "$_waiter_pid" 2>/dev/null || true
      fi
    fi
  ) </dev/null >/dev/null 2>&1 &
  _wd_pid=$!

  _rc=0
  wait "$_waiter_pid" || _rc=$?
  kill "$_wd_pid" 2>/dev/null || true
  wait "$_wd_pid" 2>/dev/null || true
  if [ -f "$_to_flag" ]; then
    _rc=124
  fi
  RUN_NO_CTTY_OUT="$(head -c 65536 "$_out_file" 2>/dev/null || true)"
  rm -rf "$_run_tmp"
  return "$_rc"
}

resolve_persisted_prefix() {
  # Priority: explicit --prefix -> persisted INSTALL_PREFIX in root-owned instance config ->
  # inferred prefix from installed <root><prefix>/releases/<ver>/libexec/install.sh -> /opt/hermes-p2p.
  if [ -n "$PREFIX" ]; then
    printf '%s\n' "$PREFIX"
    return 0
  fi
  if [ -f "$ENV_FILE" ] && [ ! -L "$ENV_FILE" ]; then
    cfg_pfx="$(awk -F'=' '$1 == "INSTALL_PREFIX" { sub(/^[^=]*=/, ""); print; exit }' "$ENV_FILE" 2>/dev/null || true)"
    if [ -n "$cfg_pfx" ]; then
      printf '%s\n' "$cfg_pfx"
      return 0
    fi
  fi
  case "$SCRIPT_PATH_RESOLVED" in
    */releases/*/libexec/install.sh)
      inferred="${SCRIPT_PATH_RESOLVED%/releases/*/libexec/install.sh}"
      if [ -n "$ROOT_DIR" ]; then
        norm_root="${ROOT_DIR%/}"
        case "$inferred" in
          "${norm_root}"/*) inferred="${inferred#"$norm_root"}" ;;
        esac
      fi
      if [ -n "$inferred" ]; then
        printf '%s\n' "$inferred"
        return 0
      fi
      ;;
  esac
  # Scan sibling root-owned instance configs for upgrade/rollback when --instance wasn't given
  for ef in "${ETC_DIR}"/*.env; do
    if [ ! -f "$ef" ] || [ -L "$ef" ]; then continue; fi
    cfg_pfx="$(awk -F'=' '$1 == "INSTALL_PREFIX" { sub(/^[^=]*=/, ""); print; exit }' "$ef" 2>/dev/null || true)"
    if [ -n "$cfg_pfx" ]; then
      printf '%s\n' "$cfg_pfx"
      return 0
    fi
  done
  printf '/opt/hermes-p2p\n'
}

systemd_paths_init() {
  VAR_BASE="${ROOT_DIR}/var/lib/hermes-p2p"
  STATE_DIR="${VAR_BASE}/${INSTANCE}"
  ETC_DIR="${CONFIG_DIR_ARG:-${ROOT_DIR}/etc/hermes-p2p}"
  ENV_FILE="${ETC_DIR}/${INSTANCE}.env"
  INSTALL_PREFIX="$(resolve_persisted_prefix)"
  validate_no_control_chars "$INSTALL_PREFIX" "INSTALL_PREFIX"
  case "$INSTALL_PREFIX" in
    /*) ;;
    *) die "INSTALL_PREFIX must be an absolute path: ${INSTALL_PREFIX}" ;;
  esac
  case "$INSTALL_PREFIX" in
    */../*|*/..|../*) die "INSTALL_PREFIX must not contain '..': ${INSTALL_PREFIX}" ;;
  esac
  INSTALL_PREFIX="${INSTALL_PREFIX%/}"
  [ -n "$INSTALL_PREFIX" ] || die "INSTALL_PREFIX must not be '/'"
  OPT_BASE="${ROOT_DIR}${INSTALL_PREFIX}"
  UNIT_DIR="${ROOT_DIR}/etc/systemd/system"
  TMPFILES_DIR="${ROOT_DIR}/etc/tmpfiles.d"
  BIN_LINK="${ROOT_DIR}/usr/local/bin/hermes-p2p"
  KH_USER="hermes-p2p-${INSTANCE}"
  IPC_GROUP="hermes-p2p-ipc-${INSTANCE}"
  if test_hooks_allowed && [ -n "${HERMES_P2P_PROC_DIR:-}" ]; then
    PROC_ROOT="$HERMES_P2P_PROC_DIR"
  else
    PROC_ROOT="/proc"
  fi
}

maybe_chown() {
  if [ "$REAL_UID" -eq 0 ]; then
    chown "$1" "$2"
  fi
}

maybe_chown_recursive() {
  if [ "$REAL_UID" -eq 0 ]; then
    chown -R "$1" "$2"
  fi
}

# Quote-aware extraction of Environment=VAR=VAL from systemd unit files.
parse_unit_env_val() {
  unit_file="$1"
  var_name="$2"
  awk -v vname="$var_name" '
    /^Environment=/ {
      line = substr($0, 13)
      n = length(line)
      i = 1
      while (i <= n) {
        while (i <= n && substr(line, i, 1) ~ /[ \t]/) i++
        if (i > n) break
        tok = ""
        q = ""
        while (i <= n) {
          c = substr(line, i, 1)
          if (q != "") {
            if (c == "\\" && q == "\"" && i < n) { i++; tok = tok substr(line, i, 1) }
            else if (c == q) { q = "" }
            else { tok = tok c }
          } else {
            if (c == "\"" || c == "\047") { q = c }
            else if (c ~ /[ \t]/) { break }
            else { tok = tok c }
          }
          i++
        }
        if (index(tok, vname "=") == 1) {
          print substr(tok, length(vname) + 2)
          exit
        }
      }
    }
  ' "$unit_file" 2>/dev/null
}

# Resolve hermes CLI binary from a tokenized command (handles quoted ExecStart,
# python -m hermes_cli..., and python -I -c "... import hermes_bootstrap ...").
resolve_hermes_bin_from_argv() {
  argv_lines="$1"
  gw_home_hint="$2"
  argv0="$(printf '%s\n' "$argv_lines" | sed -n '1p')"
  [ -n "$argv0" ] || return 0
  base0="$(basename -- "$argv0")"
  case "$base0" in
    python|python[0-9]*)
      # 1. Explicit .../hermes script argument
      found_script="$(printf '%s\n' "$argv_lines" | awk 'NR > 1 && $0 ~ /^\/.*\/hermes$/ { print; exit }')"
      if [ -n "$found_script" ]; then
        printf '%s\n' "$found_script"
        return 0
      fi
      # 2. Source-install _launchers.py bootstrap (`python -I -c "... sys.path.insert(0, '<root>') ... import hermes_bootstrap ..."`)
      boot_root="$(printf '%s\n' "$argv_lines" | awk '
        prev == "-c" && ($0 ~ /hermes_bootstrap/ || $0 ~ /hermes_cli/) {
          if (match($0, /sys\.path\.insert\(0,[[:space:]]*[\x27"][^\x27"]+[\x27"]\)/)) {
            seg = substr($0, RSTART, RLENGTH)
            sub(/^sys\.path\.insert\(0,[[:space:]]*[\x27"]/, "", seg)
            sub(/[\x27"]\)$/, "", seg)
            print seg
            exit
          }
        }
        { prev = $0 }
      ')"
      if [ -n "$boot_root" ]; then
        for cand in "${boot_root}/.hermes/bin/hermes" "${boot_root}/bin/hermes" "${boot_root}/.venv/bin/hermes"; do
          if [ -x "$cand" ]; then
            printf '%s\n' "$cand"
            return 0
          fi
        done
      fi
      # 3. Sibling next to python binary (e.g. venv/bin/hermes), then ~/.local/bin/hermes, then /usr/local/bin/hermes
      sib="$(dirname -- "$argv0")/hermes"
      if [ -x "$sib" ]; then
        printf '%s\n' "$sib"
        return 0
      fi
      if [ -n "$gw_home_hint" ] && [ -x "${gw_home_hint}/.local/bin/hermes" ]; then
        printf '%s\n' "${gw_home_hint}/.local/bin/hermes"
        return 0
      fi
      if [ -x "/usr/local/bin/hermes" ]; then
        printf '/usr/local/bin/hermes\n'
        return 0
      fi
      printf '%s\n' "$sib"
      ;;
    *)
      printf '%s\n' "$argv0"
      ;;
  esac
}

# Quote-aware parser for systemd ExecStart= lines (strips -@:+! prefixes, surrounding quotes,
# and unescapes systemd %% -> % and $$ -> $).
parse_unit_exec_bin() {
  unit_file="$1"
  gw_home_hint="$2"
  argv_lines="$(awk '
    function unescape_systemd(s,    out, i, n, c, nxt) {
      out = ""
      n = length(s)
      for (i = 1; i <= n; i++) {
        c = substr(s, i, 1)
        if ((c == "%" || c == "$") && i < n) {
          nxt = substr(s, i + 1, 1)
          if (nxt == c) {
            out = out c
            i++
            continue
          }
        }
        out = out c
      }
      return out
    }
    /^ExecStart=/ {
      line = substr($0, 11)
      # Strip leading whitespace and systemd special prefixes (-, @, :, +, !)
      sub(/^[ \t]+/, "", line)
      while (line ~ /^[-@:+!]/) { line = substr(line, 2) }
      n = length(line)
      i = 1
      while (i <= n) {
        while (i <= n && substr(line, i, 1) ~ /[ \t]/) i++
        if (i > n) break
        tok = ""
        q = ""
        while (i <= n) {
          c = substr(line, i, 1)
          if (q != "") {
            if (c == "\\" && q == "\"" && i < n) { i++; tok = tok substr(line, i, 1) }
            else if (c == q) { q = "" }
            else { tok = tok c }
          } else {
            if (c == "\"" || c == "\047") { q = c }
            else if (c == "\\" && i < n) { i++; tok = tok substr(line, i, 1) }
            else if (c ~ /[ \t]/) { break }
            else { tok = tok c }
          }
          i++
        }
        if (tok != "") print unescape_systemd(tok)
      }
      exit
    }
  ' "$unit_file" 2>/dev/null || true)"
  resolve_hermes_bin_from_argv "$argv_lines" "$gw_home_hint"
}

# Validate candidate binary ownership/permissions so local users cannot inject rogue candidates.
is_valid_candidate_bin() {
  bin_p="$1"
  cand_uid="$2"
  case "$bin_p" in
    /*) ;;
    *) return 1 ;;
  esac
  case "$bin_p" in
    *"$NL"*|*"|"*) return 1 ;;
  esac
  if [ "$(printf '%s' "$bin_p" | tr -dc '\000-\037\177|' | wc -c | tr -d ' ')" -gt 0 ]; then
    return 1
  fi
  [ -f "$bin_p" ] && [ -x "$bin_p" ] || return 1
  b_info="$(stat -c '%u %a' "$bin_p" 2>/dev/null || true)"
  [ -n "$b_info" ] || return 1
  b_uid="${b_info%% *}"
  b_mode="${b_info#* }"
  # Refuse world-writable executable
  b_other="${b_mode#"${b_mode%?}"}"
  case "$b_other" in
    2|3|6|7) return 1 ;;
  esac
  # Binary must be owned by root, the gateway user's UID, or (in non-root fake-root tests) REAL_UID
  if [ "$b_uid" = "0" ] || [ "$b_uid" = "$cand_uid" ]; then
    return 0
  fi
  if test_hooks_allowed && [ "$b_uid" = "$REAL_UID" ]; then
    return 0
  fi
  return 1
}

systemd_discover_candidates() {
  # Emits deduplicated lines: scope|user|hermes_home|hermes_bin|unit
  # Deduplicates by (user, normalized_home), preferring systemd units over /proc manual entries.
  raw_list="$(
    # 1. System units: /etc/systemd/system/hermes-gateway*.service
    for uf in "${ROOT_DIR}"/etc/systemd/system/hermes-gateway*.service; do
      [ -f "$uf" ] || continue
      uname_unit="$(basename "$uf")"
      u_user="$("$SYSTEMCTL_BIN" show "$uname_unit" -p User --value 2>/dev/null || true)"
      if [ -z "$u_user" ]; then
        u_user="$(sed -n 's/^User=//p' "$uf" | head -n 1)"
      fi
      [ -n "$u_user" ] || u_user="root"
      pw_home="$(getent passwd "$u_user" 2>/dev/null | cut -d: -f6 || true)"
      u_home="$(parse_unit_env_val "$uf" "HERMES_HOME")"
      if [ -z "$u_home" ] && [ -n "$pw_home" ]; then
        u_home="${pw_home}/.hermes"
      fi
      u_bin="$(parse_unit_exec_bin "$uf" "$pw_home")"
      [ -n "$u_bin" ] || u_bin="/usr/local/bin/hermes"
      u_home="$(printf '%s' "$u_home" | sed 's|/*$||')"
      if [ "$(printf '%s%s%s%s' "$u_user" "$u_home" "$u_bin" "$uname_unit" | tr -dc '\000-\037\177|' | wc -c | tr -d ' ')" -gt 0 ]; then
        continue
      fi
      printf 'system|%s|%s|%s|%s\n' "$u_user" "$u_home" "$u_bin" "$uname_unit"
    done

    # 2. User units: /home/*/.config/systemd/user/hermes-gateway*.service ($SUDO_USER first)
    user_homes_order=""
    if [ -n "${SUDO_USER:-}" ] && [ -d "${ROOT_DIR}/home/${SUDO_USER}" ]; then
      user_homes_order="${ROOT_DIR}/home/${SUDO_USER}"
    fi
    for hd in "${ROOT_DIR}"/home/*; do
      [ -d "$hd" ] || continue
      if [ "$hd" != "${ROOT_DIR}/home/${SUDO_USER:-}" ]; then
        user_homes_order="${user_homes_order}
${hd}"
      fi
    done
    printf '%s\n' "$user_homes_order" | while IFS= read -r hd; do
      [ -n "$hd" ] || continue
      u_name="$(basename -- "$hd")"
      pw_home="$(getent passwd "$u_name" 2>/dev/null | cut -d: -f6 || true)"
      [ -n "$pw_home" ] || pw_home="/home/${u_name}"
      for uf in "${hd}"/.config/systemd/user/hermes-gateway*.service; do
        [ -f "$uf" ] || continue
        uname_unit="$(basename -- "$uf")"
        u_home="$(parse_unit_env_val "$uf" "HERMES_HOME")"
        [ -n "$u_home" ] || u_home="${pw_home}/.hermes"
        u_bin="$(parse_unit_exec_bin "$uf" "$pw_home")"
        [ -n "$u_bin" ] || u_bin="${pw_home}/.local/bin/hermes"
        u_home="$(printf '%s' "$u_home" | sed 's|/*$||')"
        if [ "$(printf '%s%s%s%s' "$u_name" "$u_home" "$u_bin" "$uname_unit" | tr -dc '\000-\037\177|' | wc -c | tr -d ' ')" -gt 0 ]; then
          continue
        fi
        printf 'user|%s|%s|%s|%s\n' "$u_name" "$u_home" "$u_bin" "$uname_unit"
      done
    done

    # 3. Running `gateway run` processes (parse exact NUL-separated argv; reject LF/CR/'|' injection!)
    for pdir in "${PROC_ROOT}"/[0-9]*; do
      [ -r "${pdir}/cmdline" ] || continue
      # Reject ANY cmdline containing literal LF, CR, or '|' (wc -c catches lone LF too!).
      if [ "$(tr -dc '\n\r|' < "${pdir}/cmdline" 2>/dev/null | wc -c | tr -d ' ')" -gt 0 ]; then
        continue
      fi
      argv_lines="$(tr '\0' '\n' < "${pdir}/cmdline" 2>/dev/null | sed '/^$/d' || true)"
      [ -n "$argv_lines" ] || continue

      # Match ONLY real Hermes gateway commands:
      #   (a) argv0 basename is hermes AND consecutive args "gateway" "run"
      #   (b) argv0 basename is python* AND (arg ends in /hermes OR -m hermes_cli* OR -c "...hermes_bootstrap/hermes_cli...") AND consecutive args "gateway" "run"
      is_gw_proc="$(printf '%s\n' "$argv_lines" | awk '
        NR == 1 {
          a0 = $0
          b0 = a0; sub(/^.*\//, "", b0)
          if (b0 == "hermes") is_hermes = 1
          else if (b0 ~ /^python([0-9.]*)?$/) is_py = 1
        }
        NR > 1 {
          if (is_py && ($0 ~ /^\/.*\/hermes$/ || (prev == "-m" && $0 ~ /^hermes_cli(\.|$)/) || (prev == "-c" && ($0 ~ /hermes_cli/ || $0 ~ /hermes_bootstrap/)))) py_hermes = 1
          if (prev == "gateway" && $0 == "run") has_gw_run = 1
        }
        { prev = $0 }
        END {
          if (has_gw_run && (is_hermes || (is_py && py_hermes))) print "YES"
        }
      ')"
      [ "$is_gw_proc" = "YES" ] || continue

      uid_line="$(awk '/^Uid:/ { print $2, $3; exit }' "${pdir}/status" 2>/dev/null || true)"
      p_ruid="${uid_line%% *}"
      p_euid="${uid_line#* }"
      if [ -z "$p_ruid" ] || [ "$p_ruid" != "$p_euid" ]; then
        continue
      fi
      pw_entry="$(getent passwd "$p_ruid" 2>/dev/null || true)"
      [ -n "$pw_entry" ] || continue
      p_user="$(printf '%s\n' "$pw_entry" | cut -d: -f1)"
      pw_h="$(printf '%s\n' "$pw_entry" | cut -d: -f6)"
      [ -n "$p_user" ] || continue

      p_bin="$(resolve_hermes_bin_from_argv "$argv_lines" "$pw_h")"
      is_valid_candidate_bin "$p_bin" "$p_ruid" || continue

      p_home=""
      if [ -r "${pdir}/environ" ]; then
        p_home="$(tr '\0' '\n' < "${pdir}/environ" 2>/dev/null | sed -n 's/^HERMES_HOME=//p' | head -n 1 || true)"
      fi
      if [ -z "$p_home" ] && [ -n "$pw_h" ]; then
        p_home="${pw_h}/.hermes"
      fi
      p_home="$(printf '%s' "$p_home" | sed 's|/*$||')"
      case "$p_home" in
        /*) ;;
        *) continue ;;
      esac
      if [ "$(printf '%s%s%s' "$p_user" "$p_home" "$p_bin" | tr -dc '\000-\037\177|' | wc -c | tr -d ' ')" -gt 0 ]; then
        continue
      fi
      printf 'manual|%s|%s|%s|\n' "$p_user" "$p_home" "$p_bin"
    done
  )"

  # Deduplicate by (user, normalized hermes_home): systemd unit entry wins over /proc manual entry.
  printf '%s\n' "$raw_list" | awk -F'|' '
    NF >= 4 && $2 != "" && $3 != "" {
      h = $3
      sub(/\/+$/, "", h)
      key = $2 "|" h
      if (!seen[key]++) print $0
    }
  '
}

systemd_resolve_gateway() {
  if [ -n "$GATEWAY_USER" ] && [ -n "$HERMES_HOME_ARG" ] && [ -n "$HERMES_BIN_ARG" ]; then
    GW_SCOPE="${GATEWAY_SCOPE:-manual}"
    GW_USER="$GATEWAY_USER"
    HERMES_HOME_VAL="$HERMES_HOME_ARG"
    HERMES_BIN_VAL="$HERMES_BIN_ARG"
    GW_UNIT="$GATEWAY_UNIT"
  else
    raw_cands="$(systemd_discover_candidates)"
    picked="$(select_candidate "$raw_cands" "Hermes gateway")"
    GW_SCOPE="$(printf '%s\n' "$picked" | cut -d'|' -f1)"
    GW_USER="$(printf '%s\n' "$picked" | cut -d'|' -f2)"
    HERMES_HOME_VAL="$(printf '%s\n' "$picked" | cut -d'|' -f3)"
    HERMES_BIN_VAL="$(printf '%s\n' "$picked" | cut -d'|' -f4)"
    GW_UNIT="$(printf '%s\n' "$picked" | cut -d'|' -f5)"
    [ -n "$GATEWAY_USER" ] && GW_USER="$GATEWAY_USER"
    [ -n "$HERMES_HOME_ARG" ] && HERMES_HOME_VAL="$HERMES_HOME_ARG"
    [ -n "$HERMES_BIN_ARG" ] && HERMES_BIN_VAL="$HERMES_BIN_ARG"
    [ -n "$GATEWAY_SCOPE" ] && GW_SCOPE="$GATEWAY_SCOPE"
    [ -n "$GATEWAY_UNIT" ] && GW_UNIT="$GATEWAY_UNIT"
  fi

  [ -n "$GW_USER" ] || die "could not determine gateway user; pass --gateway-user USER"
  [ -n "$HERMES_HOME_VAL" ] || die "could not determine HERMES_HOME; pass --hermes-home DIR"
  [ -n "$HERMES_BIN_VAL" ] || die "could not determine hermes binary; pass --hermes-bin PATH"
  validate_no_control_chars "$GW_USER" "gateway user"
  validate_no_control_chars "$HERMES_HOME_VAL" "HERMES_HOME"
  validate_no_control_chars "$HERMES_BIN_VAL" "HERMES_BIN"
  if [ -n "$GW_UNIT" ]; then
    validate_no_control_chars "$GW_UNIT" "gateway unit"
    case "$GW_UNIT" in
      -*|*[!A-Za-z0-9_.@:-]*) die "invalid gateway unit name: ${GW_UNIT}" ;;
    esac
  fi
  case "$HERMES_HOME_VAL" in /*) ;; *) die "HERMES_HOME must be an absolute path: ${HERMES_HOME_VAL}" ;; esac
  case "$HERMES_BIN_VAL" in /*) ;; *) die "HERMES_BIN must be an absolute path: ${HERMES_BIN_VAL}" ;; esac

  # D10: Root gateway -> FAIL unless --allow-root-gateway is explicitly set!
  gw_uid="$(getent passwd "$GW_USER" 2>/dev/null | cut -d: -f3 || true)"
  if [ "$GW_USER" = "root" ] || [ "$gw_uid" = "0" ]; then
    if [ "$ALLOW_ROOT_GATEWAY" -ne 1 ]; then
      die "Hermes gateway runs as root; refusing install (pass --allow-root-gateway to override — key-holder isolation I2 will be void)"
    fi
    warn "RUNNING WITH ROOT GATEWAY (--allow-root-gateway): key-holder isolation (I2) is VOID!"
  fi

  GW_HOME="$(getent passwd "$GW_USER" 2>/dev/null | cut -d: -f6 || true)"
  [ -n "$GW_HOME" ] || GW_HOME="$(dirname "$HERMES_HOME_VAL")"
  validate_no_control_chars "$GW_HOME" "gateway HOME"

  if [ "$GW_SCOPE" = "user" ] && command -v loginctl >/dev/null 2>&1; then
    linger_val="$(loginctl show-user "$GW_USER" -p Linger --value 2>/dev/null || true)"
    if [ -n "$linger_val" ] && [ "$linger_val" != "yes" ]; then
      warn "systemd linger is disabled for --user gateway '${GW_USER}' (Linger=${linger_val}); enable with: loginctl enable-linger ${GW_USER}"
    fi
  fi
}

systemd_check_gateway_capability() {
  # D11: NEVER run gateway-user-writable executables as root or with root's ctty!
  _cap_to=30
  if test_hooks_allowed && [ -n "${HERMES_P2P_TEST_PROBE_TIMEOUT:-}" ]; then
    _cap_to="$HERMES_P2P_TEST_PROBE_TIMEOUT"
  fi
  run_as_user_no_ctty "$_cap_to" "$GW_USER" discard \
    "HOME=${GW_HOME}" \
    "HERMES_HOME=${HERMES_HOME_VAL}" \
    "PATH=/usr/local/bin:/usr/bin:/bin" \
    "$HERMES_BIN_VAL" gateway tickets --probe --json || true
  probe_json="$RUN_NO_CTTY_OUT"
  if ! printf '%s' "$probe_json" | grep -Eq '"protocol"[[:space:]]*:[[:space:]]*1'; then
    die "Hermes binary (${HERMES_BIN_VAL}) failed 'gateway tickets --probe' protocol 1 check as user '${GW_USER}'"
  fi
}

# Real bounded AF_UNIX connect() as gateway user (D11; never just `[ -S ]`).
systemd_check_gateway_connectivity() {
  conn_node="$1"
  if [ -z "$conn_node" ] || [ ! -x "$conn_node" ]; then
    if [ -x "/usr/local/bin/node" ]; then
      conn_node="/usr/local/bin/node"
    elif command -v node >/dev/null 2>&1; then
      conn_node="$(command -v node)"
    else
      conn_node=""
    fi
  fi
  if [ -z "$conn_node" ]; then
    warn "cannot run Unix-socket connectivity check before staging bundled Node"
    return 0
  fi

  conn_script='
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
const h = process.env.HERMES_HOME || "";
const cands = [];
const ptrFile = path.join(h, "gateway.sock.path");
try {
  const pst = fs.lstatSync(ptrFile);
  if (pst.isFile() && !pst.isSymbolicLink() && pst.size <= 4096) {
    const p = fs.readFileSync(ptrFile, "utf8").trim();
    if (p) cands.push(p);
  }
} catch {}
cands.push(path.join(h, "gateway.sock"));
function tryConnect(sockPath) {
  return new Promise(resolve => {
    try {
      const st = fs.lstatSync(sockPath);
      if (st.isSymbolicLink() || !st.isSocket()) return resolve(false);
    } catch { return resolve(false); }
    const s = net.connect({ path: sockPath });
    let done = false;
    const fin = (ok) => { if (done) return; done = true; clearTimeout(t); try { s.destroy(); } catch {} resolve(ok); };
    const t = setTimeout(() => fin(false), 1500);
    s.once("connect", () => fin(true));
    s.once("error", () => fin(false));
  });
}
(async () => {
  for (const c of cands) {
    if (await tryConnect(c)) { console.log("OK"); process.exit(0); }
  }
  console.log("DOWN");
  process.exit(0);
})();
'
  if run_as_user_no_ctty 15 "$GW_USER" discard \
    "HOME=${GW_HOME}" \
    "HERMES_HOME=${HERMES_HOME_VAL}" \
    "PATH=/usr/local/bin:/usr/bin:/bin" \
    "$conn_node" --input-type=module -e "$conn_script"; then
    sock_ok="$RUN_NO_CTTY_OUT"
  else
    sock_ok="DOWN"
  fi
  if [ "$sock_ok" != "OK" ]; then
    warn "Hermes gateway control socket is not accepting connections yet; install will complete with tickets: error (start gateway and run: hermes-p2p doctor)"
  fi
}

# Validate release tarball entries BEFORE unpacking (portable across GNU tar, BusyBox tar,
# gawk, Debian 12 mawk, and BusyBox awk — zero {n} ERE intervals, fails closed on tar/awk error).
# - Refuses hardlinks (GNU 'h' / 'link to' AND BusyBox '- ... b -> a'), devices, FIFOs, and path traversal.
# - Refuses symlinks on critical executable/runtime paths.
# - Iteratively resolves EVERY symlink chain across the full archive graph, rejecting any chain
#   that escapes the release root, loops, points to an absolute path, or dangles!
validate_release_tarball() {
  tb="$1"
  tar_err_file="$(mktemp "${TMPDIR:-/tmp}/hermes-p2p-tarerr.XXXXXX")"
  tar_rc=0
  tar_list="$(tar -tzvf "$tb" 2>"$tar_err_file")" || tar_rc=$?
  tar_err="$(cat "$tar_err_file" 2>/dev/null || true)"
  rm -f "$tar_err_file"
  if [ "$tar_rc" -ne 0 ] || [ -z "$tar_list" ]; then
    die "failed to inspect release tarball (tar exit ${tar_rc}): ${tb}"
  fi
  if [ -n "$tar_err" ]; then
    die "refusing unsafe release archive entry (UNSAFE_PATH / tar warning): ${tar_err}"
  fi

  awk_rc=0
  bad_entries="$(printf '%s\n' "$tar_list" | awk '
    function strip_meta_fields(s,    k) {
      sub(/^[ \t]+/, "", s)
      for (k = 0; k < 5; k++) {
        if (!sub(/^[^ \t]+[ \t]+/, "", s)) return ""
      }
      return s
    }
    function check_entry_path(p,    n, i, segs, out) {
      if (p == "" || substr(p, 1, 1) == "/") return ""
      n = split(p, segs, "/")
      out = ""
      for (i = 1; i <= n; i++) {
        if (segs[i] == "" || segs[i] == ".") continue
        if (segs[i] == "..") return ""
        out = (out == "" ? segs[i] : out "/" segs[i])
      }
      return (out == "" ? "." : out)
    }
    function is_critical_path(norm,    tail, slash) {
      # Match either directly at archive root or beneath a single top-level directory.
      tail = norm
      if (tail == "src/server.mjs" || tail == "src/keepalive.mjs" || tail == "src/forward.mjs" || tail == "src/cli.mjs" || tail == "src/state.mjs" ||
          tail == "src/doctor.mjs" || tail == "src/ticket-relay.mjs" || tail == "src/invite.mjs" ||
          tail == "src/probe.mjs" || tail == "src/client.mjs" || tail == "bin/hermes-p2p" ||
          tail == "libexec/install.sh" || tail == "node/bin/node" || tail == "package.json") {
        return 1
      }
      slash = index(norm, "/")
      if (slash > 0) {
        tail = substr(norm, slash + 1)
        if (tail == "src/server.mjs" || tail == "src/keepalive.mjs" || tail == "src/forward.mjs" || tail == "src/cli.mjs" || tail == "src/state.mjs" ||
            tail == "src/doctor.mjs" || tail == "src/ticket-relay.mjs" || tail == "src/invite.mjs" ||
            tail == "src/probe.mjs" || tail == "src/client.mjs" || tail == "bin/hermes-p2p" ||
            tail == "libexec/install.sh" || tail == "node/bin/node" || tail == "package.json") {
          return 1
        }
      }
      return 0
    }
    function join_stack(stk, top,    i, out) {
      out = ""
      for (i = 1; i <= top; i++) {
        out = (out == "" ? stk[i] : out "/" stk[i])
      }
      return out
    }
    function resolve_symlink_full(sym_path,    n_dir, d_segs, stk, top, q, q_head, q_tail, n_t, t_segs, i, seg, cur, hops, next_tgt, n_nt, nt_segs, new_q, new_len, k, resolved) {
      n_dir = split(sym_path, d_segs, "/")
      top = 0
      for (i = 1; i < n_dir; i++) {
        if (d_segs[i] != "" && d_segs[i] != ".") {
          stk[++top] = d_segs[i]
        }
      }
      next_tgt = symlink_target[sym_path]
      if (next_tgt == "" || substr(next_tgt, 1, 1) == "/") return "UNSAFE_SYMLINK_TARGET"
      n_t = split(next_tgt, t_segs, "/")
      q_head = 1
      q_tail = 0
      for (i = 1; i <= n_t; i++) {
        if (t_segs[i] != "" && t_segs[i] != ".") q[++q_tail] = t_segs[i]
      }
      if (q_tail == 0) return "UNSAFE_SYMLINK_TARGET"

      hops = 0
      while (q_head <= q_tail) {
        seg = q[q_head++]
        if (seg == "" || seg == ".") continue
        if (seg == "..") {
          if (top == 0) return "UNSAFE_SYMLINK_ESCAPE"
          top--
          continue
        }
        stk[++top] = seg
        cur = join_stack(stk, top)
        if (cur in symlink_target) {
          hops++
          if (hops > 40) return "SYMLINK_LOOP"
          top--
          next_tgt = symlink_target[cur]
          if (next_tgt == "" || substr(next_tgt, 1, 1) == "/") return "UNSAFE_SYMLINK_TARGET"
          n_nt = split(next_tgt, nt_segs, "/")
          new_len = 0
          for (i = 1; i <= n_nt; i++) {
            if (nt_segs[i] != "" && nt_segs[i] != ".") new_q[++new_len] = nt_segs[i]
          }
          for (k = q_head; k <= q_tail; k++) {
            new_q[++new_len] = q[k]
          }
          delete q
          for (k = 1; k <= new_len; k++) q[k] = new_q[k]
          delete new_q
          q_head = 1
          q_tail = new_len
        }
      }

      if (top == 0) return "UNSAFE_SYMLINK_ESCAPE"
      resolved = join_stack(stk, top)
      if ((resolved in symlink_target)) return "UNSAFE_SYMLINK_TARGET"
      if (!(resolved in entry_type) && !(resolved in dir_exists)) return "DANGLING_SYMLINK"
      return "OK"
    }
    {
      count++
      t = substr($1, 1, 1)
      # Allow regular files (-), directories (d), and confined relative symlinks (l);
      # refuse hardlinks (h), devices (c/b), FIFOs (p), and any unknown type.
      if (t != "-" && t != "d" && t != "l") {
        print "UNSAFE_TYPE:" $0
        bad = 1
        exit 1
      }
      line = strip_meta_fields($0)
      if (line == "") {
        print "MALFORMED_LINE:" $0
        bad = 1
        exit 1
      }
      if (t == "l") {
        idx = index(line, " -> ")
        if (idx == 0) {
          print "BAD_SYMLINK:" line
          bad = 1
          exit 1
        }
        name = substr(line, 1, idx - 1)
        tgt = substr(line, idx + 4)
      } else {
        # BusyBox tar prints hardlinks as `-rw-r--r-- ... dst -> src`; GNU tar prints `link to`.
        if (index(line, " -> ") > 0 || index(line, " link to ") > 0) {
          print "UNSAFE_HARDLINK:" line
          bad = 1
          exit 1
        }
        name = line
        tgt = ""
      }
      norm = check_entry_path(name)
      if (norm == "") {
        print "UNSAFE_PATH:" name
        bad = 1
        exit 1
      }
      if (t == "l") {
        if (norm == "." || tgt == "" || substr(tgt, 1, 1) == "/") {
          print "UNSAFE_SYMLINK_TARGET:" name "->" tgt
          bad = 1
          exit 1
        }
        if (is_critical_path(norm)) {
          print "CRITICAL_SYMLINK:" norm
          bad = 1
          exit 1
        }
        symlink_target[norm] = tgt
        symlink_list[++sym_count] = norm
      }
      entry_type[norm] = t
      all_paths[count] = norm
      if (norm != ".") {
        n_a = split(norm, ap, "/")
        anc = ""
        for (j = 1; j < n_a; j++) {
          anc = (anc == "" ? ap[j] : anc "/" ap[j])
          dir_exists[anc] = 1
        }
      }
    }
    END {
      if (bad) exit 1
      if (count == 0) {
        print "EMPTY_ARCHIVE"
        exit 1
      }
      # 1. Refuse any archive entry whose ancestor component is itself a symlink in the archive
      for (idx_p = 1; idx_p <= count; idx_p++) {
        p = all_paths[idx_p]
        if (p == ".") continue
        n_s = split(p, parts, "/")
        anc = ""
        for (j = 1; j < n_s; j++) {
          anc = (anc == "" ? parts[j] : anc "/" parts[j])
          if (anc in symlink_target) {
            print "SYMLINK_PARENT_TRAVERSAL:" p " via " anc
            exit 1
          }
        }
      }
      # 2. Iteratively resolve EVERY symlink chain across the archive graph; reject escapes, loops, absolutes, and dangling links!
      for (idx_l = 1; idx_l <= sym_count; idx_l++) {
        sp = symlink_list[idx_l]
        verdict = resolve_symlink_full(sp)
        if (verdict != "OK") {
          print verdict ":" sp "->" symlink_target[sp]
          exit 1
        }
      }
    }
  ')" || awk_rc=$?
  if [ "$awk_rc" -ne 0 ] || [ -n "$bad_entries" ]; then
    die "refusing unsafe release archive entry: ${bad_entries:-awk validator failed (exit ${awk_rc})}"
  fi
}

# Defense-in-depth post-extraction check of the staged release tree BEFORE any chmod/chown/execution:
# rejects non-regular/non-dir/non-symlink entries, hardlinks (nlink > 1), symlinks on critical files,
# absolute symlink targets, dangling/cyclic symlinks, and any symlink resolving outside staging_dir.
validate_staged_tree() {
  _st_dir="$1"
  _st_real="$(CDPATH='' cd -P -- "$_st_dir" && pwd -P)" || return 1

  # 1. Refuse any FIFOs, sockets, or device nodes
  _bad_type="$(find "$_st_dir" ! -type f ! -type d ! -type l 2>/dev/null | head -n 1 || true)"
  if [ -n "$_bad_type" ]; then
    printf 'UNSAFE_STAGED_TYPE:%s\n' "$_bad_type" >&2
    return 1
  fi

  # 2. Refuse hardlinked regular files (nlink > 1)
  _hl_err="$(find "$_st_dir" -type f -exec sh -eu -c '
    for f in "$@"; do
      nl="$(stat -c "%h" "$f" 2>/dev/null || echo 99)"
      if [ "$nl" != "1" ]; then
        printf "UNSAFE_HARDLINK:%s (nlink=%s)\n" "$f" "$nl"
        exit 1
      fi
    done
  ' _ {} + 2>&1)" || {
    printf '%s\n' "$_hl_err" >&2
    return 1
  }

  # 3. Critical runtime/executable paths MUST be regular files, never symlinks
  for _crit in src/server.mjs src/keepalive.mjs src/forward.mjs src/cli.mjs src/state.mjs src/doctor.mjs src/ticket-relay.mjs src/invite.mjs src/probe.mjs src/client.mjs bin/hermes-p2p libexec/install.sh node/bin/node package.json; do
    _cp="${_st_dir}/${_crit}"
    if [ -L "$_cp" ]; then
      printf 'CRITICAL_SYMLINK:%s\n' "$_crit" >&2
      return 1
    fi
  done

  # 4. Resolve every symlink in the staged tree iteratively (readlink -f) and verify strictly confined & non-dangling!
  _sym_err="$(find "$_st_dir" -type l -exec sh -eu -c '
    root="$1"; shift
    for l in "$@"; do
      raw="$(readlink "$l")" || { printf "BAD_SYMLINK:%s\n" "$l"; exit 1; }
      case "$raw" in
        ""|/*) printf "UNSAFE_SYMLINK_TARGET:%s->%s\n" "$l" "$raw"; exit 1 ;;
      esac
      if [ ! -e "$l" ]; then
        printf "DANGLING_SYMLINK:%s->%s\n" "$l" "$raw"
        exit 1
      fi
      resolved="$(readlink -f "$l")" || { printf "SYMLINK_RESOLVE_FAILED:%s\n" "$l"; exit 1; }
      case "$resolved" in
        "${root}/"*) ;;
        *) printf "UNSAFE_SYMLINK_ESCAPE:%s->%s\n" "$l" "$resolved"; exit 1 ;;
      esac
    done
  ' _ "$_st_real" {} + 2>&1)" || {
    printf '%s\n' "$_sym_err" >&2
    return 1
  }
  return 0
}

# Resolve the release asset download directory URL for a given version.
# Supports:
#   - explicit URL pattern containing {VERSION}
#     (e.g. https://github.com/<owner>/<repo>/releases/download/v{VERSION}
#      or https://git.example/<org>/<repo>/-/releases/v{VERSION}/downloads)
#   - GitHub releases base ending in /releases/download -> <base>/v<VERSION>
#   - GitLab / generic releases base (e.g. .../-/releases) -> <base>/v<VERSION>/downloads
release_download_base() {
  _rdb_base="$RELEASE_BASE_URL"
  _rdb_ver="$1"
  _rdb_tok='{VERSION}'
  while [ "$_rdb_base" != "${_rdb_base%/}" ]; do
    _rdb_base="${_rdb_base%/}"
  done
  case "$_rdb_base" in
    ''|*'@@'*)
      die "RELEASE_BASE_URL is not configured (unrendered install.sh); download a release install.sh or set HERMES_P2P_RELEASE_BASE_URL"
      ;;
    *'{VERSION}'*)
      _rdb_out=""
      _rdb_rest="$_rdb_base"
      while :; do
        case "$_rdb_rest" in
          *'{VERSION}'*)
            _rdb_out="${_rdb_out}${_rdb_rest%%"$_rdb_tok"*}${_rdb_ver}"
            _rdb_rest="${_rdb_rest#*"$_rdb_tok"}"
            ;;
          *)
            _rdb_out="${_rdb_out}${_rdb_rest}"
            break
            ;;
        esac
      done
      ;;
    */releases/download)
      _rdb_out="${_rdb_base}/v${_rdb_ver}"
      ;;
    *)
      _rdb_out="${_rdb_base}/v${_rdb_ver}/downloads"
      ;;
  esac
  while [ "$_rdb_out" != "${_rdb_out%/}" ]; do
    _rdb_out="${_rdb_out%/}"
  done
  case "$_rdb_out" in
    https://?*) ;;
    *)
      die "invalid RELEASE_BASE_URL (must be an https:// URL)"
      ;;
  esac
  case "$_rdb_out" in
    https:///*)
      die "invalid RELEASE_BASE_URL (missing host)"
      ;;
  esac
  case "$_rdb_out" in
    *'?'*|*'#'*|*'{'*|*'}'*|*'['*|*']'*|*"'"*|*'"'*)
      die "invalid RELEASE_BASE_URL (forbidden characters in URL)"
      ;;
  esac
  if ! _RDB_URL="$_rdb_out" awk 'BEGIN { s = ENVIRON["_RDB_URL"]; if (length(s) == 0 || s ~ /[[:cntrl:][:space:]]/) exit 1 }'; then
    die "invalid RELEASE_BASE_URL (whitespace or control characters in URL)"
  fi
  printf '%s' "$_rdb_out"
}

systemd_stage_and_activate_release() {
  dl_tmp="$(mktemp -d "${TMPDIR:-/tmp}/hermes-p2p-dl.XXXXXX")"
  trap 'rm -rf "$dl_tmp"' EXIT

  tar_name="hermes-p2p-v${VERSION}-linux-${ARCH}.tar.gz"
  if [ -n "$TARBALL_PATH" ]; then
    tb_file="$TARBALL_PATH"
    tb_base="$(basename "$tb_file")"
    sums_file="$SHA256SUMS_PATH"
    [ -n "$sums_file" ] || sums_file="$(dirname "$tb_file")/SHA256SUMS"
  else
    command -v curl >/dev/null 2>&1 || die "curl not found (or pass --tarball and --sha256sums)"
    tb_file="${dl_tmp}/${tar_name}"
    tb_base="$tar_name"
    sums_file="${dl_tmp}/SHA256SUMS"
    dl_base="$(release_download_base "$VERSION")"
    log "Downloading ${tar_name} and SHA256SUMS from ${dl_base}/"
    curl --proto '=https' --tlsv1.2 -fsSLg -o "$tb_file" -- "${dl_base}/${tar_name}" || die "failed to download ${tar_name}"
    curl --proto '=https' --tlsv1.2 -fsSLg -o "$sums_file" -- "${dl_base}/SHA256SUMS" || die "failed to download SHA256SUMS"
  fi

  [ -f "$tb_file" ] || die "tarball not found: ${tb_file}"
  [ -f "$sums_file" ] || die "SHA256SUMS file not found: ${sums_file}"

  # Verify SHA256 BEFORE unpacking anything (D11)
  want_sha="$(awk -v f="$tb_base" '$2 == f || $2 == "*"f { print $1; exit }' "$sums_file")"
  [ -n "$want_sha" ] || die "no checksum entry for ${tb_base} in ${sums_file}"
  got_sha="$(sha256sum "$tb_file" | awk '{ print $1 }')"
  if [ "$got_sha" != "$want_sha" ]; then
    die "SHA256 checksum mismatch for ${tb_base} (expected ${want_sha}, got ${got_sha})"
  fi
  log "SHA256 verified (${tb_base})"

  validate_release_tarball "$tb_file"

  mkdir -p "${OPT_BASE}/releases"
  staging_dir="${OPT_BASE}/releases/${VERSION}.staging.$$"
  mkdir -p "$staging_dir"
  chmod 0755 "$staging_dir"
  # Extract with --no-same-owner so numeric archive UIDs can never grant non-root ownership.
  if ! tar --no-same-owner -xzf "$tb_file" -C "$staging_dir"; then
    rm -rf "$staging_dir"
    die "failed to extract ${tb_file}"
  fi

  # Handle either top-level files or single top-level directory inside tarball
  if [ ! -f "${staging_dir}/src/server.mjs" ]; then
    sub_match="$(find "$staging_dir" -mindepth 2 -maxdepth 2 -name src -type d | head -n 1 || true)"
    if [ -n "$sub_match" ]; then
      inner="$(dirname "$sub_match")"
      mv "$inner" "${staging_dir}.inner"
      rm -rf "$staging_dir"
      mv "${staging_dir}.inner" "$staging_dir"
    fi
  fi
  [ -f "${staging_dir}/src/server.mjs" ] || { rm -rf "$staging_dir"; die "release archive missing src/server.mjs"; }

  # Defense-in-depth validation of the ACTUAL extracted tree BEFORE any chmod/chown/copy/execution!
  if ! validate_staged_tree "$staging_dir"; then
    rm -rf "$staging_dir"
    die "refusing unsafe extracted release tree (symlink escape, dangling link, or hardlink)"
  fi

  # Ensure installed host lifecycle script (libexec/install.sh) is present for VPS upgrade/uninstall/reconcile/rollback.
  if [ ! -e "${staging_dir}/libexec/install.sh" ] && [ -f "$SCRIPT_PATH_RESOLVED" ]; then
    mkdir -p "${staging_dir}/libexec"
    cp "$SCRIPT_PATH_RESOLVED" "${staging_dir}/libexec/install.sh"
  fi
  if [ -L "${staging_dir}/libexec/install.sh" ]; then
    rm -rf "$staging_dir"
    die "refusing symlink at libexec/install.sh"
  fi
  if [ -f "${staging_dir}/libexec/install.sh" ]; then
    chmod 0755 "${staging_dir}/libexec/install.sh"
  fi

  # Normalize ownership to root:root and strip group/world write bits BEFORE executing anything staged!
  maybe_chown_recursive "root:root" "$staging_dir"
  chmod -R go-w "$staging_dir"
  chmod 0755 "$staging_dir"
  [ -f "${staging_dir}/bin/hermes-p2p" ] && chmod 0755 "${staging_dir}/bin/hermes-p2p"
  [ -f "${staging_dir}/node/bin/node" ] && chmod 0755 "${staging_dir}/node/bin/node"

  # Locate bundled Node binary (or explicit --node-bin override for tests)
  if [ -n "$NODE_BIN_ARG" ]; then
    STAGED_NODE="$NODE_BIN_ARG"
  elif [ -x "${staging_dir}/node/bin/node" ]; then
    STAGED_NODE="${staging_dir}/node/bin/node"
  else
    rm -rf "$staging_dir"
    die "release archive missing bundled node/bin/node"
  fi

  # Mandatory --smoke-test gate BEFORE switching `current` symlink (D11); drop to nobody without ctty when real root!
  smoke_ok=0
  if [ "$REAL_UID" -eq 0 ] && getent passwd nobody >/dev/null 2>&1; then
    if run_as_user_no_ctty 30 nobody merge \
      "PATH=/usr/local/bin:/usr/bin:/bin" "HOME=/tmp" \
      "$STAGED_NODE" "${staging_dir}/src/server.mjs" --smoke-test; then
      [ -z "$RUN_NO_CTTY_OUT" ] || printf '%s\n' "$RUN_NO_CTTY_OUT" >&2
      smoke_ok=1
    else
      [ -z "$RUN_NO_CTTY_OUT" ] || printf '%s\n' "$RUN_NO_CTTY_OUT" >&2
    fi
  else
    if "$STAGED_NODE" "${staging_dir}/src/server.mjs" --smoke-test >&2; then
      smoke_ok=1
    fi
  fi
  if [ "$smoke_ok" -ne 1 ]; then
    rm -rf "$staging_dir"
    die "bundled --smoke-test FAILED for release ${VERSION}; previous release left untouched"
  fi
  log "Smoke-test gate passed for release ${VERSION}"

  cur_target=""
  if [ -L "${OPT_BASE}/current" ]; then
    cur_target="$(readlink "${OPT_BASE}/current")"
  fi

  # Never move a live release dir out from under `current`:
  # if releases/<VERSION> already exists and is active, install into a unique sibling dir and
  # atomically switch `current` (and `previous`) so running units never see a dangling symlink.
  final_rel="${OPT_BASE}/releases/${VERSION}"
  if [ -e "$final_rel" ]; then
    if [ "$cur_target" = "$final_rel" ]; then
      final_rel="${OPT_BASE}/releases/${VERSION}.r.$(date +%s).$$"
      mv "$staging_dir" "$final_rel"
    else
      rm -rf "${final_rel}.old.$$"
      mv "$final_rel" "${final_rel}.old.$$"
      mv "$staging_dir" "$final_rel"
      rm -rf "${final_rel}.old.$$"
    fi
  else
    mv "$staging_dir" "$final_rel"
  fi

  # Preserve previous release target for rollback (D11)
  if [ -n "$cur_target" ] && [ "$cur_target" != "$final_rel" ]; then
    tmp_prev="${OPT_BASE}/.previous.tmp.$$"
    ln -s "$cur_target" "$tmp_prev"
    mv -Tf "$tmp_prev" "${OPT_BASE}/previous"
  fi

  # Atomically switch `current` symlink
  tmp_link="${OPT_BASE}/.current.tmp.$$"
  ln -s "$final_rel" "$tmp_link"
  mv -Tf "$tmp_link" "${OPT_BASE}/current"

  mkdir -p "$(dirname "$BIN_LINK")"
  tmp_bin="${BIN_LINK}.tmp.$$"
  ln -s "${OPT_BASE}/current/bin/hermes-p2p" "$tmp_bin"
  mv -Tf "$tmp_bin" "$BIN_LINK"

  rm -rf "$dl_tmp"
  trap - EXIT
}

# Install systemd template units from active release, honoring custom --prefix.
systemd_install_unit_templates() {
  mkdir -p "$UNIT_DIR"
  for ufile in hermes-p2p@.service hermes-p2p-ticketer@.service; do
    src_u="${OPT_BASE}/current/deploy/systemd/${ufile}"
    dst_u="${UNIT_DIR}/${ufile}"
    [ -f "$src_u" ] || die "missing unit template: ${src_u}"
    if [ "$INSTALL_PREFIX" != "/opt/hermes-p2p" ]; then
      awk -v pat="/opt/hermes-p2p" -v rep="$INSTALL_PREFIX" '
        function rep_all(s, p, r,    out, idx, plen) {
          out = ""; plen = length(p)
          while ((idx = index(s, p)) > 0) {
            out = out substr(s, 1, idx - 1) r
            s = substr(s, idx + plen)
          }
          return out s
        }
        { print rep_all($0, pat, rep) }
      ' "$src_u" | write_file_atomic "$dst_u" 0644
    else
      write_file_atomic "$dst_u" 0644 < "$src_u"
    fi
    maybe_chown "root:root" "$dst_u"
  done
}

systemd_write_instance_dropins() {
  # Tmpfiles rule for setgid 2750 IPC dir (D10)
  mkdir -p "$TMPFILES_DIR"
  write_file_atomic "${TMPFILES_DIR}/hermes-p2p-${INSTANCE}.conf" 0644 <<EOF
d /run/hermes-p2p 0755 root root -
d /run/hermes-p2p/${INSTANCE} 2750 ${GW_USER} ${IPC_GROUP} -
EOF
  maybe_chown "root:root" "${TMPFILES_DIR}/hermes-p2p-${INSTANCE}.conf"

  systemd_install_unit_templates

  # Escape paths for safe systemd drop-ins
  esc_hermes_home="$(systemd_escape_val "$HERMES_HOME_VAL")"
  esc_gw_home="$(systemd_escape_val "$GW_HOME")"
  esc_hermes_bin="$(systemd_escape_val "$HERMES_BIN_VAL")"
  esc_bootstrap="$(systemd_escape_val "$BOOTSTRAP")"

  # Per-instance drop-in for key-holder: InaccessiblePaths=-"<HERMES_HOME>" + optional bootstrap ONLY
  # (never exposes HERMES_HOME/HERMES_BIN/GATEWAY_USER via EnvironmentFile!).
  kh_dropin_dir="${UNIT_DIR}/hermes-p2p@${INSTANCE}.service.d"
  mkdir -p "$kh_dropin_dir"
  kh_boot_line=""
  if [ -n "$BOOTSTRAP" ]; then
    kh_boot_line="Environment=\"HERMES_P2P_BOOTSTRAP=${esc_bootstrap}\""
  fi
  write_file_atomic "${kh_dropin_dir}/override.conf" 0644 <<EOF
[Service]
InaccessiblePaths=-"${esc_hermes_home}"
${kh_boot_line}
EOF
  maybe_chown "root:root" "${kh_dropin_dir}/override.conf"

  # Per-instance drop-in for ticketer: User=<gwuser>, ExecStartPre=+install 2750, clean env (D10)
  tk_dropin_dir="${UNIT_DIR}/hermes-p2p-ticketer@${INSTANCE}.service.d"
  mkdir -p "$tk_dropin_dir"
  tk_net_override=""
  if [ "$TICKETER_NETWORK" = "container" ]; then
    tk_net_override="RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6"
  fi
  write_file_atomic "${tk_dropin_dir}/override.conf" 0644 <<EOF
[Service]
User=${GW_USER}
ExecStartPre=+/usr/bin/install -d -m 2750 -o ${GW_USER} -g ${IPC_GROUP} /run/hermes-p2p/%i
Environment="HERMES_HOME=${esc_hermes_home}"
Environment="HOME=${esc_gw_home}"
Environment="HERMES_BIN=${esc_hermes_bin}"
Environment=PATH=/usr/local/bin:/usr/bin:/bin
${tk_net_override}
EOF
  maybe_chown "root:root" "${tk_dropin_dir}/override.conf"
}

systemd_provision_instance() {
  # D10: Per-instance key-holder user & per-instance IPC group.
  # NEVER add $GW_USER to $IPC_GROUP!
  if ! getent group "$IPC_GROUP" >/dev/null 2>&1; then
    groupadd --system "$IPC_GROUP"
  fi
  if ! getent passwd "$KH_USER" >/dev/null 2>&1; then
    useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "$KH_USER"
  fi

  # State directories: /var/lib/hermes-p2p (0711 root) and /var/lib/hermes-p2p/<inst> (0700 keyholder)
  mkdir -p "$VAR_BASE"
  chmod 0711 "$VAR_BASE"
  maybe_chown "root:root" "$VAR_BASE"

  mkdir -p "$STATE_DIR"
  chmod 0700 "$STATE_DIR"
  maybe_chown "${KH_USER}:${KH_USER}" "$STATE_DIR"

  # Root-owned instance config (D5: used by root runuser re-exec; contains NO secrets)
  mkdir -p "$ETC_DIR"
  chmod 0755 "$ETC_DIR"
  maybe_chown "root:root" "$ETC_DIR"
  write_file_atomic "$ENV_FILE" 0644 <<EOF
INSTANCE=${INSTANCE}
MODE=systemd
KEYHOLDER_USER=${KH_USER}
IPC_GROUP=${IPC_GROUP}
STATE_DIR=/var/lib/hermes-p2p/${INSTANCE}
IPC_DIR=/run/hermes-p2p/${INSTANCE}
GATEWAY_USER=${GW_USER}
GATEWAY_SCOPE=${GW_SCOPE}
GATEWAY_UNIT=${GW_UNIT}
ALLOW_ROOT_GATEWAY=${ALLOW_ROOT_GATEWAY}
HERMES_HOME=${HERMES_HOME_VAL}
HERMES_BIN=${HERMES_BIN_VAL}
HERMES_P2P_BOOTSTRAP=${BOOTSTRAP}
TICKETER_NETWORK=${TICKETER_NETWORK}
INSTALL_PREFIX=${INSTALL_PREFIX}
EOF
  maybe_chown "root:root" "$ENV_FILE"

  systemd_write_instance_dropins

  if command -v systemd-tmpfiles >/dev/null 2>&1; then
    systemd-tmpfiles --create "${TMPFILES_DIR}/hermes-p2p-${INSTANCE}.conf" || true
  fi
  "$SYSTEMCTL_BIN" daemon-reload

  # Generate server.seed once as the key-holder user without root's ctty (pass --instance + --config-dir)
  if [ -n "$NODE_BIN_ARG" ]; then
    key_node="$NODE_BIN_ARG"
  else
    key_node="${OPT_BASE}/current/node/bin/node"
  fi
  if ! run_as_user_no_ctty 30 "$KH_USER" discard \
    "PATH=/usr/local/bin:/usr/bin:/bin" \
    "HOME=/tmp" \
    "$key_node" "${OPT_BASE}/current/src/cli.mjs" --instance "$INSTANCE" --config-dir "$ETC_DIR" --state "$STATE_DIR" key; then
    die "failed to generate/read server.seed as key-holder user '${KH_USER}'"
  fi
  PUBKEY="$RUN_NO_CTTY_OUT"
  log "Server P2P public key: ${PUBKEY}"

  # Real bounded Unix-socket connectivity check using staged Node binary
  systemd_check_gateway_connectivity "$key_node"

  "$SYSTEMCTL_BIN" enable --now "hermes-p2p-ticketer@${INSTANCE}.service" "hermes-p2p@${INSTANCE}.service"
  log "Installed systemd services for instance '${INSTANCE}'."
  log "Next: create an invite code with: hermes-p2p --instance ${INSTANCE} invite"
}

systemd_uninstall() {
  # Validate --purge-state confirmation BEFORE disabling/stopping units or modifying files!
  if [ "$PURGE_STATE" -eq 1 ]; then
    if [ "$CONFIRM_INSTANCE" != "$INSTANCE" ]; then
      if [ -t 0 ] && [ -r /dev/tty ]; then
        printf 'Type instance name (%s) to confirm deleting P2P state %s: ' "$INSTANCE" "$STATE_DIR" >/dev/tty
        IFS= read -r typed </dev/tty || die "confirmation aborted"
        [ "$typed" = "$INSTANCE" ] || die "confirmation mismatch; aborted without modifying services"
      else
        usage_err "--purge-state requires --confirm-instance ${INSTANCE}"
      fi
    fi
  fi

  # Stop and disable package units explicitly; fail loudly and leave config/state intact on ANY error.
  for _u in "hermes-p2p@${INSTANCE}.service" "hermes-p2p-ticketer@${INSTANCE}.service"; do
    _u_rc=0
    _u_state="$("$SYSTEMCTL_BIN" is-active "$_u" 2>/dev/null)" || _u_rc=$?
    case "$_u_state" in
      inactive|failed)
        if [ "$_u_rc" -ne 3 ] && [ "$_u_rc" -ne 0 ]; then
          die "cannot verify ${_u} is stopped (systemctl is-active exited ${_u_rc}); aborting uninstall with configuration and state intact"
        fi
        ;;
      *)
        if ! "$SYSTEMCTL_BIN" stop "$_u"; then
          die "failed to stop ${_u}; aborting uninstall with configuration and state intact"
        fi
        _post_rc=0
        _post_state="$("$SYSTEMCTL_BIN" is-active "$_u" 2>/dev/null)" || _post_rc=$?
        case "$_post_state" in
          inactive|failed)
            if [ "$_post_rc" -ne 3 ] && [ "$_post_rc" -ne 0 ]; then
              die "cannot verify ${_u} stopped cleanly (exit ${_post_rc}); aborting uninstall with configuration and state intact"
            fi
            ;;
          *)
            die "cannot verify ${_u} is stopped after stop (state=${_post_state:-unknown}, exit=${_post_rc}); aborting uninstall with configuration and state intact"
            ;;
        esac
        ;;
    esac

    _en_rc=0
    _en_state="$("$SYSTEMCTL_BIN" is-enabled "$_u" 2>/dev/null)" || _en_rc=$?
    case "$_en_state" in
      disabled|static|indirect|masked|not-found) ;;
      "")
        if [ "$_en_rc" -ne 4 ]; then
          if ! "$SYSTEMCTL_BIN" disable "$_u"; then
            die "failed to disable ${_u}; aborting uninstall with configuration and state intact"
          fi
        fi
        ;;
      *)
        if ! "$SYSTEMCTL_BIN" disable "$_u"; then
          die "failed to disable ${_u}; aborting uninstall with configuration and state intact"
        fi
        ;;
    esac
  done

  rm -rf "${UNIT_DIR}/hermes-p2p@${INSTANCE}.service.d" "${UNIT_DIR}/hermes-p2p-ticketer@${INSTANCE}.service.d"
  rm -f "${TMPFILES_DIR}/hermes-p2p-${INSTANCE}.conf" "$ENV_FILE"
  if ! "$SYSTEMCTL_BIN" daemon-reload; then
    warn "systemctl daemon-reload returned non-zero after removing unit drop-ins"
  fi

  if [ "$PURGE_STATE" -eq 1 ]; then
    rm -rf "$STATE_DIR"
    # Clean up per-instance OS user & IPC group on purge
    if getent passwd "$KH_USER" >/dev/null 2>&1 && command -v userdel >/dev/null 2>&1; then
      userdel "$KH_USER" >/dev/null 2>&1 || true
    fi
    if getent group "$IPC_GROUP" >/dev/null 2>&1 && command -v groupdel >/dev/null 2>&1; then
      groupdel "$IPC_GROUP" >/dev/null 2>&1 || true
    fi
    log "Uninstalled instance '${INSTANCE}' and purged state directory ${STATE_DIR}."
  else
    log "Uninstalled instance '${INSTANCE}' (state directory ${STATE_DIR} preserved)."
  fi
}

systemd_upgrade() {
  if [ "$VERSION_EXPLICIT" -eq 0 ] && [ -z "$TARBALL_PATH" ] && [ -L "${OPT_BASE}/current" ]; then
    cur_rel_name="$(basename -- "$(readlink "${OPT_BASE}/current")")"
    if [ "$cur_rel_name" = "$VERSION" ]; then
      usage_err "already running release ${VERSION}; pass --version VER (or --tarball PATH) to upgrade"
    fi
  fi
  systemd_stage_and_activate_release
  systemd_install_unit_templates
  "$SYSTEMCTL_BIN" daemon-reload
  for ef in "${ETC_DIR}"/*.env; do
    [ -f "$ef" ] || continue
    inst="$(basename -- "$ef" .env)"
    "$SYSTEMCTL_BIN" restart "hermes-p2p-ticketer@${inst}.service" "hermes-p2p@${inst}.service"
  done
  log "Upgraded to release ${VERSION} (previous release preserved for rollback at ${OPT_BASE}/previous)."
}

systemd_rollback() {
  [ -L "${OPT_BASE}/previous" ] || die "no previous release found at ${OPT_BASE}/previous"
  prev_rel="$(readlink "${OPT_BASE}/previous")"
  [ -d "$prev_rel" ] || die "previous release target does not exist: ${prev_rel}"
  [ -f "${prev_rel}/src/server.mjs" ] || die "previous release target is incomplete: ${prev_rel}"

  old_cur=""
  if [ -L "${OPT_BASE}/current" ]; then
    old_cur="$(readlink "${OPT_BASE}/current")"
  fi

  tmp_link="${OPT_BASE}/.current.tmp.$$"
  ln -s "$prev_rel" "$tmp_link"
  mv -Tf "$tmp_link" "${OPT_BASE}/current"

  # Swap `previous` to point to the release we rolled back from so a subsequent rollback toggles cleanly.
  if [ -n "$old_cur" ] && [ "$old_cur" != "$prev_rel" ] && [ -d "$old_cur" ]; then
    tmp_prev="${OPT_BASE}/.previous.tmp.$$"
    ln -s "$old_cur" "$tmp_prev"
    mv -Tf "$tmp_prev" "${OPT_BASE}/previous"
  fi

  systemd_install_unit_templates
  "$SYSTEMCTL_BIN" daemon-reload
  for ef in "${ETC_DIR}"/*.env; do
    [ -f "$ef" ] || continue
    inst="$(basename -- "$ef" .env)"
    "$SYSTEMCTL_BIN" restart "hermes-p2p-ticketer@${inst}.service" "hermes-p2p@${inst}.service"
  done
  log "Rolled back atomically to ${prev_rel} and restarted package units."
}

systemd_reconcile() {
  [ -f "$ENV_FILE" ] || die "instance '${INSTANCE}' is not configured (${ENV_FILE} not found)"
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in ''|\#*) continue ;; esac
    k="${line%%=*}"
    v="${line#*=}"
    case "$k" in
      GATEWAY_USER) GW_USER="$v" ;;
      GATEWAY_SCOPE) GW_SCOPE="$v" ;;
      GATEWAY_UNIT) GW_UNIT="$v" ;;
      HERMES_HOME) HERMES_HOME_VAL="$v" ;;
      HERMES_BIN) HERMES_BIN_VAL="$v" ;;
      HERMES_P2P_BOOTSTRAP) BOOTSTRAP="$v" ;;
      TICKETER_NETWORK) TICKETER_NETWORK="$v" ;;
      INSTALL_PREFIX) [ -n "$PREFIX" ] || INSTALL_PREFIX="$v" ;;
    esac
  done < "$ENV_FILE"
  if [ -z "${GW_USER:-}" ] || [ -z "${HERMES_HOME_VAL:-}" ] || [ -z "${HERMES_BIN_VAL:-}" ]; then
    die "incomplete instance config in ${ENV_FILE}"
  fi
  validate_no_control_chars "$INSTALL_PREFIX" "INSTALL_PREFIX"
  INSTALL_PREFIX="${INSTALL_PREFIX%/}"
  OPT_BASE="${ROOT_DIR}${INSTALL_PREFIX}"
  GW_HOME="$(getent passwd "$GW_USER" 2>/dev/null | cut -d: -f6 || true)"
  [ -n "$GW_HOME" ] || GW_HOME="$(dirname -- "$HERMES_HOME_VAL")"

  systemd_write_instance_dropins
  if command -v systemd-tmpfiles >/dev/null 2>&1; then
    systemd-tmpfiles --create "${TMPFILES_DIR}/hermes-p2p-${INSTANCE}.conf" || true
  fi
  "$SYSTEMCTL_BIN" daemon-reload
  "$SYSTEMCTL_BIN" restart "hermes-p2p-ticketer@${INSTANCE}.service" "hermes-p2p@${INSTANCE}.service"
  log "Reconciled systemd units, drop-ins, and tmpfiles for instance '${INSTANCE}'."
}

run_systemd_install() {
  systemd_preflight
  systemd_paths_init

  if [ "$ACTION" = "uninstall" ]; then
    if [ "$DRY_RUN" -eq 1 ]; then
      log "[dry-run] would stop/disable units for instance '${INSTANCE}' (purge=${PURGE_STATE})"
      return 0
    fi
    systemd_uninstall
    return 0
  fi

  if [ "$ACTION" = "upgrade" ]; then
    if [ "$DRY_RUN" -eq 1 ]; then
      log "[dry-run] would verify SHA256 + --smoke-test release ${VERSION}, switch current, and restart package units"
      return 0
    fi
    systemd_upgrade
    return 0
  fi

  if [ "$ACTION" = "rollback" ]; then
    if [ "$DRY_RUN" -eq 1 ]; then
      log "[dry-run] would atomically roll back ${OPT_BASE}/current to ${OPT_BASE}/previous and restart package units"
      return 0
    fi
    systemd_rollback
    return 0
  fi

  if [ "$ACTION" = "reconcile" ]; then
    if [ "$DRY_RUN" -eq 1 ]; then
      log "[dry-run] would refresh unit templates, drop-ins, and tmpfiles for instance '${INSTANCE}'"
      return 0
    fi
    systemd_reconcile
    return 0
  fi

  systemd_resolve_gateway
  systemd_check_gateway_capability

  log "VPS target: instance=${INSTANCE} scope=${GW_SCOPE} gw_user=${GW_USER} hermes_home=${HERMES_HOME_VAL} hermes_bin=${HERMES_BIN_VAL}"
  if [ "$DRY_RUN" -eq 1 ]; then
    systemd_check_gateway_connectivity "$NODE_BIN_ARG"
    log "[dry-run] would verify SHA256 + --smoke-test release ${VERSION}, create ${KH_USER}/${IPC_GROUP}, install units & drop-ins, generate seed, and enable services"
    return 0
  fi

  systemd_stage_and_activate_release
  systemd_provision_instance
}

main() {
  parse_args "$@"
  detect_mode
  case "$MODE" in
    docker) run_docker_install ;;
    systemd) run_systemd_install ;;
  esac
}

main "$@"
