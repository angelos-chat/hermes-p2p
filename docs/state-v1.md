# State Layout (v1 — Frozen), Locking & CLI Reference

The state directory layout and `status.json` schema v1 are frozen across `1.x` and maintain byte-level compatibility with the original Python state format.

---

## 1. State Directory Layout

Default locations:
- **VPS (systemd):** `/var/lib/hermes-p2p/<instance>` (`0700 hermes-p2p-<inst>:hermes-p2p-<inst>`, parent `/var/lib/hermes-p2p` `0711 root:root`)
- **Docker:** named volume `hermes-p2p-<instance>-state` mounted at `/p2p-state` (`0700 <gw_uid>:<gw_gid>`)
- **Override (tests / power users / migration):** `--state DIR` or `HERMES_P2P_STATE=DIR`

The state directory must **always** reside outside every Hermes home directory (enforced centrally across all CLI commands — both reads and writes, including `list`, `status`, and `probe` — before any state access).

| Path | Mode | Max `nlink` | Description |
|---|---|---|---|
| `server.seed` | `0600` | `1` | 64 lowercase hex chars (32-byte Ed25519 seed) + `\n`. Created once via `O_EXCL`; never automatically regenerated or overwritten. |
| `allow.txt` | `0600` | `1` | Manual paired device keys (`<64-hex>  # <label>`), LF line endings, `# rev <n>` counter bumped on every edit so SHA-256 always changes. |
| `revoked.txt` | `0600` | `1` | Optional host-only revocation list (`<64-hex>  # <label>`). Absent = empty set; any corrupt/malformed line fails closed. Manual `unpair` also records a tombstone here so restoring an older same-identity backup cannot resurrect unpaired keys. |
| `redeemed/` | `0700` | — | Directory of immutable single-use redemption records (`<32-hex-id>.json`, `0600`). |
| `redeemed/<id>.json` | `0600` | **`2`** | Committed via `link(2)` from `.tmp.*` then `unlink(2)` of temp. `nlink == 2` (crash between `link` and `unlink`) is accepted and recovered confined to `redeemed/`; `nlink > 2` is refused for normal reads, while `unpair` still allows revoking the key. |
| `invites/` | `0700` | — | Pending invite records (`<32-hex-id>.json`, `0600`). Stores `listener_seed`, `listener_public_key`, `auth_sha256`, `label`, `created_at`, `expires_at` — **never** plaintext `t` or `auth`. |
| `status.json` | `0600` | `1` | Atomic health snapshot written by `server.mjs` (schema v1 below). |
| `.allow.lock` | `0600` | `1` | Advisory `flock(2)` lock file for host-side CLI mutations. |
| `.server.lock` | `0600` | `1` | Lifetime shared `flock(2)` lock held by `server.mjs` while running; `backup`, `restore`, and `restore --rollback` require an exclusive non-blocking lock on it to authoritatively prove quiescence (including PID 1 containers). |
| `.restore.journal` | `0600` | `1` | Transactional restore marker bound to `previous_public_key`, `target_public_key`, and the recovery snapshot's `.recovery.json` SHA-256 digest. Written & fsynced before any live-state mutation and removed only after post-restore verification succeeds. While present, `server.mjs` refuses startup with exit code `78` (`RestartPreventExitStatus=78` on systemd; rate-limited to one log line per minute in containers) and all CLI state commands fail closed until rolled forward with the matching target archive or rolled back (`restore --rollback`). |
| `.recovery.<stamp>.<rand>/` | `0700` | — | Identity-bound recovery snapshot (with `.recovery.json` binding `public_key`, `seed_sha256`, and file SHA-256 digests) saved inside `<stateDir>` before `--force` restore overwrites existing state (works under root-owned `0711` VPS parents and Docker read-only rootfs). |

---

## 2. Admin Locking (`flock(2)` by Inherited FD)

All state-mutating CLI commands (`pair`, `unpair`, `invite`, `invite-revoke`, `backup`, `restore`) interlock via kernel `flock(2)` on `<stateDir>/.allow.lock`:
1. Node opens `.allow.lock` safely with `O_RDWR | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` (mode `0600`).
2. `fstat` verifies regular file, expected UID, and `nlink === 1`; `fchmod(fd, 0600)` enforces permissions.
3. Node spawns `/usr/bin/flock -x -w 10 3` inheriting only fd 3. `/usr/bin/flock` is never passed a filesystem path.
4. Because `flock(2)` binds to the kernel open file description, the exclusive lock remains held in Node after `flock(1)` exits, is released automatically on `close(fd)` or process crash (no stale-lock files), and interlocks directly with Python `fcntl.flock`.

Redemption commits in `server.mjs` remain lock-free using POSIX `link(2)` (`EEXIST` guarantees single-use).

---

## 3. `status.json` Schema v1

Written atomically by `src/server.mjs` (freshness threshold: `180` seconds):

```json
{
  "version": 1,
  "ts": "2026-12-05T12:00:00.000Z",
  "pid": 12345,
  "config_sha": "<sha256('bootstrap=' + bootstrap.join(','))>",
  "public_key": "<64-lower-hex>",
  "bootstrap": ["88.99.3.86@node1.hyperdht.org:49737", "..."],
  "nodes": [{ "node": "...", "host": "...", "port": 49737, "ok": true, "rtt_ms": 18 }],
  "dht": "starting | ok | degraded",
  "announced": true,
  "firewalled": false,
  "nat_type": "open | consistent | random | unknown",
  "tickets": "starting | ok | error | unsupported",
  "api_port": 9119,
  "paired": 1,
  "allow_sha": "<sha256-or-null>",
  "redeemed_sha": "<sha256-or-null>",
  "revoked_sha": "<sha256-or-null>",
  "pending_invites": [{ "id": "...", "label": "...", "expires_at": 1767226200, "listening": true }],
  "bad_lines": 0,
  "connections": 0,
  "keepalives": 0,
  "forwards": 0,
  "forward_enabled": true,
  "forward_ports": "1313,3000-3299,4000-4999,5000-5199,5500-5599,6006,7860,8000-8099,8501,8888-8890",
  "last_error": null
}
```

Any `null` value for `allow_sha`, `redeemed_sha`, or `revoked_sha` indicates the sidecar is **failing closed** and denying all peers.

`firewalled` (boolean) and `nat_type` (`"open"` | `"consistent"` | `"random"` | `"unknown"`) are additive schema v1 fields derived from the HyperDHT node's firewall state and NAT sampler (`dht.firewalled`, `dht.host`, `dht.port`, `dht.randomized`), without exposing external IP addresses, ports, keys, or secrets. Older sidecars omit them; `hermes-p2p status` surfaces them under `sidecar` (`--json`) and `nat:` (human output), and `hermes-p2p doctor` emits a `WARN` hint on `p2p.dht` when `nat_type` is `"random"`.

`keepalives` (non-negative integer) is an additive schema v1 field reporting the count of currently open relay-local keepalive streams (`GET /_hermes-p2p/v1/keepalive`); keepalive streams are also included in `connections` and count toward `P2P_MAX_STREAMS_PER_PEER`. Older sidecars omit it; `hermes-p2p status` surfaces it under `sidecar.keepalives` (`--json`) and `keepalives:` (human output).

`forwards` (non-negative integer), `forward_enabled` (boolean), and `forward_ports` (canonical `[0-9,-]` allowlist string or `null` when disabled) are additive schema v1 fields reporting localhost dev-server TCP forwarding state (`GET /_hermes-p2p/v1/tcp/<port>`); active and pending forwarded streams are also included in `connections` and count toward `P2P_MAX_STREAMS_PER_PEER`. Older sidecars omit them; `hermes-p2p status` surfaces them under `sidecar` (`--json`) and `forward:` (human output).

---

## 4. Environment Variables (Frozen)

- `HERMES_P2P_STATE` — state directory path
- `HERMES_P2P_TICKET_SOCK` — Unix socket path for `ticket-relay.mjs` (default `/run/hermes-p2p/tickets.sock`)
- `HERMES_P2P_SOCKET_MODE` — relay socket permissions (`0600` default, or `0660` for VPS)
- `HERMES_P2P_BOOTSTRAP` — comma-separated DHT bootstrap list (`host:port` or `ipv4@host:port`)
- `HERMES_P2P_UID` / `HERMES_P2P_GID` — numeric key-holder UID/GID in Docker mode
- `P2P_HERMES_BIN` / `HERMES_BIN` — Hermes CLI path invoked by `ticket-relay.mjs`
- `P2P_*` runtime tuning knobs (`P2P_HOST`, `P2P_ALLOW_POLL_MS`, `P2P_PING_INTERVAL_MS`, `P2P_WATCHDOG_SECS`, `P2P_MAX_STREAMS_PER_PEER`, `P2P_PRE_AUTH_*`, `P2P_MAX_TICKETER_LINE_BYTES`, `P2P_CONTINUE_FALLBACK_MS`, `P2P_LINGER_CLOSE_MS`, `P2P_MAX_TOTAL_BUFFERED_BYTES`, `P2P_KEEPALIVE_INTERVAL_MS`, `P2P_KEEPALIVE_MAX_PER_PEER`, `P2P_FORWARD`, `P2P_FORWARD_PORTS`, `P2P_FORWARD_MAX_PER_PEER`, `P2P_FORWARD_MAX_GLOBAL`, `P2P_FORWARD_CONNECT_TIMEOUT_MS`, `P2P_FORWARD_IDLE_TIMEOUT_MS`, `P2P_INVITE_*`)

---

## 5. CLI `--json` Schema v1 & Exit Codes

All `--json` outputs include `"schema_version": 1`.

- **`hermes-p2p list --json`**: `{ schema_version, paired, pending_invites, expired_invites, revoked_count, bad_lines, allow_sha, redeemed_sha, revoked_sha }`
- **`hermes-p2p status --json`**: `{ schema_version, version, instance, public_key, seed_state, effective_ok, auth_errors, paired, revoked, bad_lines, allow_sha, redeemed_sha, revoked_sha, pending_invites, expired_invites, bootstrap, bootstrap_error, config_sha, status_file, status_age_s, status_fresh, sidecar }`
- **`hermes-p2p invite --json`**: `{ schema_version, id, label, created_at, expires_at, ttl_secs, name_hint, bootstrap, code, warnings }` (non-JSON mode prints **only** `code` to `stdout`; metadata, warnings, and optional QR code go to `stderr`)
- **`hermes-p2p doctor --json`**: `{ schema_version, instance, ok, summary: { ok, warn, fail, skip, info }, checks: [{ id, group, status, summary, hint, details }] }`

### Stable Doctor Check IDs
- `host`: `p2p.install`
- `key-holder`: `p2p.state`, `p2p.state.isolation`, `p2p.config`, `p2p.runtime`, `p2p.dht`, `p2p.devices`
- `relay-reported`: `p2p.ticketer`, `p2p.gateway`

### Exit Codes
| Code | Meaning |
|---|---|
| `0` | Success (`doctor`: zero `FAIL` checks; `probe`: ≥ 1 bootstrap node answered) |
| `1` | Runtime, state, filesystem safety, lock contention, device/invite not found, `doctor` `FAIL`, or `probe` 0 reachable |
| `2` | CLI usage error, invalid flag/argument, or ambiguous target selection |

---

## 6. Backup Archive Format & Restore Semantics

`hermes-p2p backup <file.tar>` quiesces the key holder (aborting if stopping fails), acquires `.allow.lock`, stages inside `<stateDir>` using `O_NOFOLLOW` regular-file copies, and streams a normalized (`--owner=0 --group=0 --numeric-owner`) tar archive to the host/privileged caller, which writes `<file.tar>` with mode `0600` owned by the invoking user (refusing output paths inside `<stateDir>` or symlinks). Archives contain:
- `server.seed`
- `allow.txt`
- `revoked.txt` (when present)
- `redeemed/<id>.json` (when present)
- `manifest.json` (`classification: "OWNER-EQUIVALENT-SECRET"`, `public_key`, `created_at`)

`invites/` and `status.json` are excluded. Both VPS and Docker shims support `-` (`backup -` / `restore -`) for raw archive streaming over `stdout`/`stdin`.

### Quiescence & Journaled Restore Atomicity
- **Authoritative quiescence:** liveness is never inferred from `status.json` PIDs alone (PID 1 is normal inside containers):
  - **systemd:** queries `systemctl is-active hermes-p2p@<inst>.service`, accepting only `inactive` or `failed` (and failing closed on unknown/error states).
  - **Docker:** queries label-filtered `docker ps -a` for the package's key-holder container(s), stopping and positively verifying stopped state (failing closed on query/stop errors, with an `EXIT`/`INT`/`TERM` trap that restarts the container on post-stop errors unless `.restore.journal` is present or its probe fails).
  - **All modes (including manual `--state`):** `server.mjs` holds a shared `flock(2)` on `<stateDir>/.server.lock` for its entire lifetime; `backup`, `restore`, and `restore --rollback` require an exclusive non-blocking `flock(2)` on `.server.lock` for the full duration of the operation (failing closed on any lock contention, symlink/hardlink, or `flock` error).
- **Restore validation, identity binding & journaling:** `restore` streams archive bytes over `stdin` to the dropped key holder, inspects every tar entry before extraction (rejecting absolute paths, `..`, symlinks, hardlinks under GNU and BusyBox tar, FIFOs, devices, and unexpected entries), validates all destination files/directories against symlinks, fails closed if current `revoked.txt` is corrupt, refuses to overwrite an existing `server.seed` without `--force`, saves replaced state to `<stateDir>/.recovery.<stamp>.<rand>/` (`0700`) with an identity-and-digest manifest (`.recovery.json`), and writes + fsyncs `<stateDir>/.restore.journal` bound to `previous_public_key`, `target_public_key`, and `.recovery.json` SHA-256 **before** mutating any live file:
  - **Identity-bound roll-forward:** if `.restore.journal` already exists, `restore` refuses any archive whose `server.seed` public key does not match `journal.target_public_key` (`IDENTITY_MISMATCH`) and validates the recovery snapshot's public key, digests, and non-symlink files before touching live state — eliminating cross-identity device mixing.
  - **Different identity (`--force`):** replaces the entire authorization state (`server.seed`, `allow.txt`, `redeemed/`, `revoked.txt`) via crash-safe directory swap — old `redeemed/` records are never merged into the new identity.
  - **Same identity:** rebuilds `revoked.txt` (unioning recovery + archive revocations) and `redeemed/` deterministically from the validated recovery snapshot + incoming archive, never trusting partially mutated live files.
  - **Commit, failure recovery & temp sweep:** `.restore.journal` (and `.tmp.restore-journal.log`) are unlinked only after verifying post-restore/post-rollback seed and authorization consistency. If interrupted, `server.mjs` exits `78` (`RestartPreventExitStatus=78` on systemd; rate-limited to one log line per minute in Docker), root/Docker wrappers suppress restart (failing closed if the journal probe errors), `doctor` flags exit `78` and `.restore.journal`, and operators recover via `restore --rollback` or rolling forward with the matching archive. Stale `.tmp.backup.*` and `.tmp.restore.*` staging directories are securely wiped and swept (without following symlinks) on subsequent backup/restore/rollback runs.
