# Docker Deployment Guide

`hermes-p2p` runs alongside any stock `nousresearch/hermes-agent` container in its **own separate Docker Compose project** (`hermes-p2p-<instance>`). Keeping it separate from your Hermes Compose project ensures `docker compose down` on `hermes-p2p` can never stop or remove your Hermes container or data.

---

## Architecture (3 Services)

```
Hermes Native ══ Noise/HyperDHT ══▶ hermes-p2p (key holder, RO rootfs, no Hermes data)
                                       │ (container:<hermes-id> or host netns)
                                       ├──▶ 127.0.0.1:<gateway-port> (Hermes gateway)
                                       └──▶ /run/hermes-p2p/tickets.sock (mode 0600, IPC vol :ro)
                                                ▲
                                    hermes-p2p-ticketer (user's pinned Hermes image, net=none)
                                       └──▶ <HERMES_HOME>/gateway.sock (explicit home mount)
```

1. **`hermes-p2p-init`** (one-shot, `ghcr.io/angelos-chat/hermes-p2p@sha256:<digest>`, `network_mode: none`, root with narrow capabilities `CHOWN`, `FOWNER`, `DAC_OVERRIDE` only):
   - Mounts **only** the three package volumes (`state`, `ipc`, `relay`) — never Hermes data.
   - Refuses symlinks or unexpected existing contents.
   - Applies non-recursive owner/mode fixes (`0700` on fresh empty root-owned state volume, `0700` on IPC, `0755` on relay).
   - Atomically publishes `ticket-relay.mjs` and `.relay-version` into the `relay` volume.
2. **`hermes-p2p-ticketer`** (the **user's Hermes image pinned by `RepoDigest` `@sha256:...`**, or local image ID with a warning if the image exists only locally; gateway numeric UID:GID, `cap_drop: [ALL]`, `no-new-privileges:true`, `tmpfs /tmp`):
   - `network_mode: none` by default (`hermes gateway tickets` uses `AF_UNIX` only).
   - Mounts your Hermes home volume or bind path explicitly at the exact same container path (exact or longest-prefix mount match — **never** `volumes_from` and never falls back to an unrelated writable mount), `relay` as `:ro`, and `ipc` as `rw`. Never mounts `state`.
   - Runs `/usr/local/bin/node /opt/hermes-p2p-relay/ticket-relay.mjs --socket /run/hermes-p2p/tickets.sock --socket-mode 0600 --hermes-bin /opt/hermes/bin/hermes`.
3. **`hermes-p2p`** (key holder, `ghcr.io/angelos-chat/hermes-p2p@sha256:<digest>`, gateway numeric UID:GID, `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, `tmpfs /tmp`):
   - Mounts `state:/p2p-state` (`rw`) and `ipc:/run/hermes-p2p` (`ro`). Never mounts Hermes data, never has `env_file`, never sees `docker.sock`.
   - Network mode is `container:<64-hex-ID>` (pinned by container ID, never by name, to prevent capture by a same-named container) or `host` when Hermes uses `network_mode: host`.

---

## Automated Install

```sh
sh install.sh --mode docker --container <hermes-container-name>
```

What the installer does:
1. Discovers Hermes gateway containers while excluding `hermes-p2p` managed containers and companion dashboard containers (such as `hermes-dashboard` from upstream's stock `docker-compose.yml`), so non-interactive `sh install.sh --mode docker` selects the `hermes` gateway cleanly even without a TTY.
2. Inspects only selected fields of the target container (ID, `RepoDigests`/image ID, network mode, mounts, `HERMES_HOME`, `HERMES_UID`/`HERMES_GID`/`PUID`/`PGID` — never prints unrelated environment variables).
3. Verifies the **real** gateway UID:GID strictly from verified credentials: `stat` of the live `gateway.sock` (`S_ISSOCK`, non-symlink) via a read-only mount (`--cap-drop ALL --cap-add DAC_READ_SEARCH`) and/or a constrained mountless one-shot in your pinned Hermes image (`--cap-drop ALL --cap-add SETUID --cap-add SETGID --cap-add DAC_OVERRIDE --cap-add CHOWN --cap-add FOWNER`) executing the image's privilege-drop logic (`usermod`/`groupmod`/`s6-setuidgid`, failing closed on any error) to report `id -u`:`id -g` (cross-checking UID and GID when both are present). Never trusts directory ownership or unverified image metadata; fails closed unless `--gateway-uid` / `--gateway-gid` are supplied explicitly.
4. Pins `hermes-p2p-ticketer` to the Hermes image's immutable `RepoDigest` (`@sha256:...`), or to its local image ID with an explicit warning when no `RepoDigest` exists.
5. Writes the Compose project and metadata atomically to:
   - Root: `/opt/hermes-p2p/docker/<inst>/` + host shim `/usr/local/bin/hermes-p2p`
   - Non-root `docker`-group user: `~/.config/hermes-p2p/docker/<inst>/` + host shim `~/.local/bin/hermes-p2p`
6. Initializes volumes, generates `server.seed` once via `docker run --rm --network none` (never `docker compose run --network none`), and starts the stack.

### Escape Hatch: Ticketer Network Access

If your Hermes profiles rely on network-backed secret sources evaluated during `hermes gateway tickets` startup, pass `--ticketer-network container` (or set `HERMES_P2P_TICKETER_NETWORK=container:<id>` / `host` in manual Compose):

```sh
sh install.sh --mode docker --container hermes --ticketer-network container
```

---

## Manual Compose Deployment

Download the rendered `compose.p2p.yml` from a GitHub Release (which pins the immutable `ghcr.io/angelos-chat/hermes-p2p@sha256:...` digest for that release; [`deploy/docker/compose.p2p.yml`](../deploy/docker/compose.p2p.yml) in the repo is the unrendered template) into a dedicated directory (e.g. `/opt/hermes-p2p/docker/default/`). Note that `latest` covers stable releases only — for a pre-release or pinned version, open the [Releases page](https://github.com/angelos-chat/hermes-p2p/releases) and replace `latest/download` with `download/<tag>`:

```sh
(
  set -eu
  BASE="https://github.com/angelos-chat/hermes-p2p/releases/latest/download"
  curl --proto '=https' --tlsv1.2 -fsSLO "${BASE}/compose.p2p.yml"
  curl --proto '=https' --tlsv1.2 -fsSLO "${BASE}/SHA256SUMS"
  # Optional keyless Cosign verification of SHA256SUMS (GitHub Actions OIDC):
  # curl --proto '=https' --tlsv1.2 -fsSLO "${BASE}/SHA256SUMS.sigstore.json"
  # cosign verify-blob \
  #   --bundle SHA256SUMS.sigstore.json \
  #   --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  #   --certificate-identity-regexp '^https://github\.com/angelos-chat/hermes-p2p/\.github/workflows/release-image\.yml@refs/tags/v.*$' \
  #   SHA256SUMS
  sha256sum -c SHA256SUMS --ignore-missing
)
```

Create a local `.env` with the variables documented in `compose.p2p.yml`'s header (including numeric `HERMES_P2P_UID` and `HERMES_P2P_GID` matching your Hermes gateway UID/GID), then load and validate `.env`, initialize the volumes, generate `server.seed`, and start the stack:

```sh
(
  set -eu
  set -a; . ./.env; set +a
  case "${HERMES_P2P_UID:-}:${HERMES_P2P_GID:-}" in
    :*|*:|*[!0-9:]*|*:*:*) echo "ERROR: set numeric HERMES_P2P_UID and HERMES_P2P_GID in .env" >&2; exit 1 ;;
  esac
  HERMES_P2P_INSTANCE="${HERMES_P2P_INSTANCE:-default}"
  HERMES_P2P_IMAGE="$(awk '$1 == "image:" && $2 ~ /^ghcr\.io\/angelos-chat\/hermes-p2p@sha256:[0-9a-f]+$/ { print $2; exit }' compose.p2p.yml)"
  test -n "${HERMES_P2P_IMAGE}"
  docker compose -p "hermes-p2p-${HERMES_P2P_INSTANCE}" -f compose.p2p.yml run --rm --no-deps hermes-p2p-init
  docker run --rm --network none \
    --user "${HERMES_P2P_UID}:${HERMES_P2P_GID}" \
    --read-only --cap-drop ALL --security-opt no-new-privileges:true \
    --mount "type=volume,source=hermes-p2p-${HERMES_P2P_INSTANCE}-state,target=/p2p-state,volume-nocopy" \
    --entrypoint /usr/local/bin/node \
    "${HERMES_P2P_IMAGE}" /opt/hermes-p2p/src/cli.mjs --state /p2p-state key
  docker compose -p "hermes-p2p-${HERMES_P2P_INSTANCE}" -f compose.p2p.yml up -d
)
```

If `HERMES_HOME_MOUNT` is a named Docker volume rather than a host bind mount, uncomment the `hermes_home: external: true` declaration at the bottom of `compose.p2p.yml` and reference `hermes_home:${HERMES_HOME}` under `hermes-p2p-ticketer`.

---

## Recreating Your Hermes Container (`reconcile`)

When Hermes is not host-networked, `hermes-p2p` joins `container:<64-hex-ID>`. Recreating or upgrading the Hermes container creates a new container ID (and potentially a new image digest or network mode). The loopback watchdog cannot rejoin a new container ID automatically.

Run:

```sh
hermes-p2p reconcile
```

This re-inspects your Hermes container by name, updates the pinned 64-hex container ID, pinned Hermes image digest/ID, and network mode in Compose, and recreates only the `hermes-p2p` package containers. (If your Hermes home mount path or gateway UID changed, re-run `sh install.sh --mode docker --upgrade`.) `hermes-p2p doctor` also detects and flags a stale container ID pin or Hermes image drift (including on `network_mode: host`), aggregating host and key-holder checks into a single exit code and valid JSON report (`--json`).

---

## Host Shim Dispatch & Lifecycle

The installed `hermes-p2p` host shim splits commands by trust boundary:
- **Host-side commands** (`reconcile`, `upgrade [--version VER | --image REF]`, `uninstall [--purge-state --confirm-instance NAME]`, `backup`, `restore`, `start`, `stop`, host checks of `doctor`) run on the host and strictly filter Docker resources by label (`com.hermes-p2p.managed=true`, `com.hermes-p2p.instance=<inst>`). The key-holder container never has Docker socket access.
- **Key-holder commands** (`key`, `invite`, `invite-revoke`, `pair`, `unpair`, `list`, `status`, `probe`, key-holder checks of `doctor`) execute via `docker exec -i` into the running key holder, or automatically fall back to a one-shot `docker run --rm -i` against the state volume when stopped (forwarding `HERMES_P2P_BOOTSTRAP`, with `--network none` for offline commands and network enabled for `probe`).
- **Terminal QR forwarding (`invite`):** Because key-holder commands run without a container TTY (never `docker exec -t` or `docker run -t`), the host shim detects presentation context on the host (`[ -t 1 ] && [ -t 2 ]`, `stderr` terminal width via `stty size <&2` falling back to `$COLUMNS`, `NO_COLOR` when present and non-empty per [no-color.org](https://no-color.org/), `TERM`, and locale) and passes bounded argv flags (`--qr=unicode|ascii`, `--no-qr`, and internal host-forwarding flags `--qr-columns=N` in `20..1000`, `--qr-too-narrow=N` in `1..19`, and `--qr-no-color`) into the container on both the running and stopped one-shot paths. The `docker -e` allowlist is never widened, and explicit user `--qr` / `--no-qr` flags always take precedence.
- **`backup` / `restore`**: support both `<file.tar>` and `-` (`backup -`, `restore -`), positively verify key-holder quiescence via label-filtered `docker ps` plus an exclusive `.server.lock` `flock(2)` inside the state volume (compatible with PID 1 containers), validate backup output paths and parent directory ancestry against symlinks, register an `EXIT`/`INT`/`TERM` trap to guarantee container restart after post-stop failures unless `.restore.journal` is present or its probe errors (fail closed), stream tar bytes over `stdout`/`stdin` (the container never mounts host archive paths), create backup files with mode `0600` owned by the invoking user, and support `restore --rollback`. If `.restore.journal` is present, `hermes-p2p start` refuses startup, `hermes-p2p doctor` flags exit `78` and `.restore.journal`, and container logs are rate-limited to at most one clear line per minute.
- **`upgrade`** supports `--version <ver>` (preserving registry ports like `registry.local:5000/...` and re-pinning to the pulled image's `@sha256:...` `RepoDigest` when available) and `--image <ref>`, pulls the target image, updates Compose safely without `sed` delimiter injection, re-runs `hermes-p2p-init`, and compares `/relay/.relay-version` so `hermes-p2p-ticketer` is explicitly force-recreated whenever the relay changes.
- **`uninstall`** requires `--confirm-instance <name>` BEFORE taking containers down when `--purge-state` is requested, and checks `docker volume rm` exit codes before reporting state purged.

---

## Known Edge Cases & Platform Notes

- **Control socket fallback to `/tmp/hermes-gw-*` (Docker Desktop / VirtioFS / NFS / very long `HERMES_HOME` paths):** If Unix sockets cannot be bound inside `HERMES_HOME`, upstream Hermes binds under `/tmp/hermes-gw-<hash>/control.sock` and writes the path to `HERMES_HOME/gateway.sock.path`. Because `hermes-p2p-ticketer` only mounts `HERMES_HOME`, it cannot reach `/tmp` inside the Hermes container. `install.sh` and `hermes-p2p doctor` detect and report this exact condition; do not broaden mounts to `/tmp` — use a Linux Docker Engine host with a shorter `HERMES_HOME` path on a local filesystem.
- **Group-writable `HERMES_HOME`:** Because `hermes-p2p-ticketer` runs as a numeric UID without `/etc/passwd` remapping, upstream Hermes refuses a group- or world-writable `HERMES_HOME`. Fix with `chmod go-w <host-bind-path>` (flagged by `hermes-p2p doctor`).
- **Rootless Docker, Podman, SELinux:** Best-effort support. On SELinux-enforcing hosts with bind mounts, append `:z` (shared) to the Hermes home bind mount on `hermes-p2p-ticketer` if label denials occur. Never use `:z` on sensitive host root directories.
- **Localhost dev-server forwarding:** Because `hermes-p2p` shares the Hermes container's network namespace (`container:<id>` or `host`), loopback dev servers started inside the Hermes container are reachable over `GET /_hermes-p2p/v1/tcp/<port>` according to the default allowlist and non-overridable hard denylist (see `README.md` and `docs/protocol-v1.md`). With the manual `compose.p2p.yml` template, set `P2P_FORWARD=off` or `P2P_FORWARD_PORTS=...` in `.env` (passed through) to disable or customize allowed ports. The `install.sh`-generated Compose file does not pass these through: add them under the `hermes-p2p` service's `environment:` in the generated file and run `docker compose up -d` again.
- **CI Isolation Note (D19):** Automated CI (`e2e:docker-stock-hermes`) covers both bridge (`docker network create --internal`) and `network_mode: host` stock-Hermes deployments with zero external egress: before starting the host-network stock Hermes container inside the privileged DinD service namespace, the job installs `iptables`/`ip6tables` `OUTPUT` `DROP` rules allowing only loopback, Docker bridge interfaces, and established replies from local `dockerd` TLS port `2376`, and verifies the block with failing outbound TCP and UDP probes. Both variants complete real invite redemption, REST `200`, WebSocket frame round trip, and container-recreation `reconcile`.
