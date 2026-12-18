<p align="center"><img src="docs/logo.svg" width="160" alt="hermes-p2p logo"></p>

# hermes-p2p

Standalone HyperDHT P2P access sidecar and CLI for stock [Hermes](https://github.com/NousResearch/hermes-agent) deployments. Lets Hermes Native apps connect to your Hermes gateway end-to-end encrypted over Noise/HyperDHT with **no open inbound port, no public domain, and no central account**.

- **License:** MIT (`LICENSE`)
- **Targets:** Linux hosts running stock Hermes in **Docker** (`nousresearch/hermes-agent`) or on a **VPS** (`systemd` system unit, `--user` unit, or manual `hermes gateway run`)
- **Security architecture:** Strict privilege separation between the **key holder** (`server.mjs`, which holds `server.seed` and enforces peer admission) and the **ticket relay** (`ticket-relay.mjs`, which runs in the Hermes gateway trust domain and mints single-use tickets over an `AF_UNIX` socket)

---

## Quickstart

> **Prereleases & version pinning:** `latest` covers stable releases only. For a pre-release (or to pin a specific version), open the [Releases page](https://github.com/angelos-chat/hermes-p2p/releases) and replace `latest/download` with `download/<tag>`.

### Option A — Download, verify, then run (recommended)

```sh
(
  set -eu
  # Latest stable release (for a pre-release or pinned version, open the Releases
  # page and replace latest/download with download/<tag>):
  BASE="https://github.com/angelos-chat/hermes-p2p/releases/latest/download"
  curl --proto '=https' --tlsv1.2 -fsSLO "${BASE}/install.sh"
  curl --proto '=https' --tlsv1.2 -fsSLO "${BASE}/SHA256SUMS"
  # Optional keyless Cosign signature verification of SHA256SUMS (GitHub Actions OIDC):
  # curl --proto '=https' --tlsv1.2 -fsSLO "${BASE}/SHA256SUMS.sigstore.json"
  # cosign verify-blob \
  #   --bundle SHA256SUMS.sigstore.json \
  #   --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  #   --certificate-identity-regexp '^https://github\.com/angelos-chat/hermes-p2p/\.github/workflows/release-image\.yml@refs/tags/v.*$' \
  #   SHA256SUMS
  # Docker host (auto-detects running Hermes container); on a Linux VPS use `sudo sh install.sh --mode systemd`:
  sha256sum -c SHA256SUMS --ignore-missing && sh install.sh
)
```

### Option B — Download and run (without pre-verifying `install.sh`)

> **Note:** Download-then-run (`&&`) makes download errors visible instead of piping empty input into `sh`, and skips pre-verifying `install.sh` itself. Use Option A above to verify `install.sh` against `SHA256SUMS` (and Cosign) before execution. All subsequent release artifacts (`tar.gz` tarballs) are still SHA-256 verified, unpacked with `--no-same-owner`, normalized to `root:root`, and smoke-tested before activation.

```sh
# Docker host (auto-detects running Hermes container):
curl --proto '=https' --tlsv1.2 -fsSLO https://github.com/angelos-chat/hermes-p2p/releases/latest/download/install.sh && sh install.sh --mode docker

# Linux VPS with systemd (requires root / sudo):
curl --proto '=https' --tlsv1.2 -fsSLO https://github.com/angelos-chat/hermes-p2p/releases/latest/download/install.sh && sudo sh install.sh --mode systemd
```

### Manual Docker Compose

For manual Docker Compose deployment without the installer, download the release [`compose.p2p.yml`](https://github.com/angelos-chat/hermes-p2p/releases/latest/download/compose.p2p.yml) (which pins the immutable `ghcr.io/angelos-chat/hermes-p2p@sha256:...` digest for that release; for a pre-release or pinned version, open the [Releases page](https://github.com/angelos-chat/hermes-p2p/releases) and replace `latest/download` with `download/<tag>`) and follow [`docs/docker.md`](docs/docker.md). Verify the pinned container image digest extracted from the downloaded `compose.p2p.yml` with:

```sh
(
  set -eu
  curl --proto '=https' --tlsv1.2 -fsSLO https://github.com/angelos-chat/hermes-p2p/releases/latest/download/compose.p2p.yml
  IMAGE_REF="$(awk '$1 == "image:" && $2 ~ /^ghcr\.io\/angelos-chat\/hermes-p2p@sha256:[0-9a-f]+$/ { print $2; exit }' compose.p2p.yml)"
  test -n "${IMAGE_REF}"
  cosign verify \
    --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
    --certificate-identity-regexp '^https://github\.com/angelos-chat/hermes-p2p/\.github/workflows/release-image\.yml@refs/tags/v.*$' \
    "${IMAGE_REF}"
)
```

---

## Pairing a Device

1. Generate a single-use pairing invite (default TTL 10 minutes; the raw code is printed to `stdout` only, while metadata, warnings, and an optional scannable QR code go to `stderr`):
   ```sh
   hermes-p2p invite --label "My Phone" --ttl 10m
   ```
   When both `stdout` and `stderr` are interactive terminals, `invite` renders a QR code encoding `hermes-p2p://pair?code=<invite>` on `stderr`. Capturing or piping stdout (`CODE=$(hermes-p2p invite)` or `| pbcopy`) automatically suppresses the QR so it does not splash into scrollback.
   - Control QR output with `--qr` (force Unicode half-blocks), `--qr=unicode`, `--qr=ascii`, `--qr=auto`, or `--no-qr`.
   - `NO_COLOR` (when present and non-empty, per [no-color.org](https://no-color.org/)) suppresses automatic QR rendering with a hint (`--qr=ascii` forces uncoloured output meant for light terminal backgrounds). Narrow terminals and oversized links (> 2,953 bytes) print a note instead of wrapping.
   - `--json` is unchanged (frozen schema v1, never emits QR art).
2. Pair in Hermes Native (Angelos):
   - **Recommended:** scan the QR using **Angelos → Add gateway → Scan QR** (in-app scanner), or paste the `hermes-p2p-v1:...` code directly.
   - You can also scan the QR with your phone's system camera app (deep link) or paste/drop a QR screenshot on macOS, then confirm the server fingerprint before tapping **Pair**. Clear your terminal (`clear`) after pairing.
3. Inspect paired devices, status, and diagnostics:
   ```sh
   hermes-p2p list
   hermes-p2p status
   hermes-p2p doctor
   hermes-p2p probe
   ```

Manual key pairing (fallback if you already have a device's 64-hex Ed25519 public key):

```sh
hermes-p2p key                           # show this server's 64-hex public key
hermes-p2p pair <64-hex-pubkey> "Laptop"
```

---

## Revoking Access & Unpairing

```sh
# Revoke a pending invite (also revokes its redeemed device if already redeemed):
hermes-p2p invite-revoke <32-hex-invite-id>

# Unpair an active device by label or full 64-hex key (closes live streams within ~2s):
hermes-p2p unpair "My Phone"
```

---

## Localhost Dev-Server Forwarding

Paired Hermes Native apps can preview localhost dev servers (Vite, Next.js, Astro, Django, Flask, Storybook, etc., including HTTP keep-alive and WebSocket/HMR) over the existing HyperDHT connection with **no open host ports**.

- **Enable/disable:** enabled by default. Set `P2P_FORWARD=off` (or `0`/`false`/`no`) on the key holder to disable it. Current state and active count appear in `hermes-p2p status` and `status.json`.
- **Default allowlist:** `1313,3000-3299,4000-4999,5000-5199,5500-5599,6006,7860,8000-8099,8501,8888-8890`.
- **Custom allowlist:** set `P2P_FORWARD_PORTS` to a comma-separated list of ports or `start-end` ranges (e.g. `3000-3010,5173`). Invalid `P2P_FORWARD` or `P2P_FORWARD_PORTS` syntax fails closed by disabling forwarding with a warning while leaving normal gateway access unaffected.
- **Non-overridable hard denylist:** always wins over both the default allowlist and `P2P_FORWARD_PORTS`:
  - privileged ports (`< 1024`);
  - the live Hermes gateway API port reported by the ticketer (forwarding refuses with `503 unavailable` while the API port is unknown, and aborts active tunnels if a newly reported API port collides);
  - Hermes loopback services (`8642`–`8646`, `9119`, `9120`, `18434`);
  - Chrome DevTools / Node inspector (`9222`–`9229`) and Ollama (`11434`);
  - common database and admin daemons (`1080`, `2375`–`2376`, `2379`–`2380`, `3306`, `3389`, `5432`, `5900`–`5909`, `6000`–`6005`, `6007`–`6009`, `6379`, `6443`, `9200`, `9300`, `10250`, `11211`, `27017`);
  - `hermes-p2p`'s own bound ports (`49737` and the runtime DHT port).
- **Security note:** clients specify only a decimal port (never a host or IP); the key holder connects strictly to literal `127.0.0.1:<port>` (with a single `::1` fallback on `ECONNREFUSED`), never mints gateway tickets on this path, and enforces per-peer (`12`, clamped to `<= max(1, P2P_MAX_STREAMS_PER_PEER - 4)`) and global (`64`) stream caps so chat and API streams keep headroom. Because a paired device already has owner-equivalent interactive agent access, forwarding adds preview convenience without widening network reach beyond loopback and the allowlist. On host-networked or bare-metal VPS installs where other sensitive services share loopback inside an allowlisted range, narrow `P2P_FORWARD_PORTS` or set `P2P_FORWARD=off`. Dev servers that reject `Host: 127.0.0.1:<local>` may need `--host` or `allowedHosts` configured, as forwarded streams carry raw TCP without rewriting `Host`.

---

## Backup & Restore

`server.seed` is your server's persistent DHT identity and is **owner-equivalent secret material**. Both Docker and VPS `backup`/`restore` abort if quiescing fails, stream the tar over `stdout`/`stdin` so the dropped key holder never accesses host paths, and create backup archives with mode `0600` owned by the invoking user. Archives include `server.seed`, `allow.txt`, `redeemed/`, and `revoked.txt` (never pending invites or `status.json`).

```sh
hermes-p2p backup ./hermes-p2p-backup.tar
# Or stream raw tar to stdout (`-`): hermes-p2p backup - > ./hermes-p2p-backup.tar
# Store encrypted off-host! Never run the same identity on two hosts simultaneously.

# Restore onto a fresh host (use --force to replace an existing identity; journaled with recovery copy):
hermes-p2p restore ./hermes-p2p-backup.tar
# If a restore is interrupted, server.mjs and CLI fail closed until rolled back or re-run:
# hermes-p2p restore --rollback
```

---

## Upgrade, Rollback, Reconcile & Uninstall

On VPS installs, prefix lifecycle commands with `sudo` (the launcher dispatches host-side lifecycle operations to the installed `libexec/install.sh`). On Docker installs, the host shim handles them directly.

```sh
# Reconcile after recreating your Hermes container (Docker) or refreshing unit drop-ins (VPS):
hermes-p2p reconcile

# Upgrade (keeps previous VPS release for rollback; pulls & recreates Docker ticketer if relay changed):
hermes-p2p upgrade [--version <ver>]

# Roll back VPS installation to the previous release atomically:
sudo hermes-p2p rollback

# Uninstall services/containers (preserves P2P state and paired devices by default):
hermes-p2p uninstall

# Permanently delete state too (requires typing or passing the instance name):
hermes-p2p uninstall --purge-state --confirm-instance default
```

---

## Documentation

- [Docker deployment guide](docs/docker.md)
- [Linux VPS / systemd deployment guide](docs/vps.md)
- [Protocol v1 & Invite Appendix A specification](docs/protocol-v1.md)
- [State layout v1, locking & CLI schema](docs/state-v1.md)
- [Manual local client bridge (`src/client.mjs`)](docs/client-bridge.md)
- [Security model & threat invariants (I1–I3)](SECURITY.md)
- [Porting provenance & runtime deviations](docs/PORTING.md)
- [Changelog](CHANGELOG.md)
