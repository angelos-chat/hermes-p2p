# Security Model & Policy

`hermes-p2p` exposes a local, shell-capable Hermes gateway to paired owner devices over HyperDHT (Noise E2EE + mutual authentication). Because a paired device holds **full owner access** to the Hermes instance, the sidecar enforces strict isolation between the **key holder**, the **Hermes agent trust domain**, and the **host operator**.

---

## Core Security Invariants (I1–I3)

### I1 — Host & State Confinement
Host-side CLI operations (`src/state.mjs`, `src/cli.mjs`) never trust paths controlled by the Hermes agent:
- The P2P state directory lives **outside** every Hermes home directory (`0700`, owned by the key-holder UID), enforced centrally before any state access across all CLI commands (both reads and writes, including `list`, `status`, and `probe`).
- Trusted ancestry is validated lexically from `/` down to the state directory before any access: every ancestor must be a real directory (no symlinks), owned by root or the key holder, and not group/world-writable.
- All state files are opened with `O_NOFOLLOW | O_NONBLOCK` and checked via `fstat` for regular file type, owner, mode, and link count (`nlink === 1` for `server.seed`, `allow.txt`, `revoked.txt`, `.allow.lock`, and `invites/*.json`; `nlink <= 2` is tolerated and recovered confined to `redeemed/` for crashes between `link(2)` and `unlink(2)`).
- Writes publish atomically via same-directory temporary files (`O_EXCL`, `0600`) + `fsync` + `rename` + directory `fsync`.
- `server.seed` is created once with `O_EXCL` (`0600`) and is **never** automatically regenerated or overwritten.
- Admin locking uses `flock(2)` on an open file description of `.allow.lock` opened safely by Node (`O_RDWR | O_CREAT | O_NOFOLLOW | O_NONBLOCK`, verified `fstat`, then `/usr/bin/flock -x -w 10 3` on inherited fd 3); `/usr/bin/flock` is never asked to open a path.
- Privilege drop from root happens strictly by `exec` via `runuser -u <keyholder-user> --` (clearing supplementary groups) using the key-holder identity read from the root-owned instance config (`/etc/hermes-p2p/<inst>.env`), **never** from `--state` directory ownership and never in-process via `setuid`/`setgid`.
- Test-only override environment hooks (`HERMES_P2P_TEST_FORCE_ROOT`, `HERMES_P2P_RUNUSER_BIN`, `HERMES_P2P_FLOCK_BIN`, `HERMES_P2P_NODE`) are ignored whenever real `euid === 0` or running from an installed release directory, and are never forwarded across privilege drops.
- Backup and restore enforce authoritative quiescence (Docker container state via label-filtered `docker ps`, systemd unit state via `systemctl is-active`, and a kernel `flock(2)` on `<stateDir>/.server.lock` held shared by `server.mjs` for its lifetime and acquired exclusively non-blocking by backup/restore — failing closed on any uncertainty or error), stream archive bytes over `stdout`/`stdin` across the privilege boundary (the dropped key holder never accesses host archive paths; output archives are created `0600` owned by the invoking user), validate output directory ancestry against symlink escapes, bind both `<stateDir>/.restore.journal` and the `.recovery.*` snapshot (`.recovery.json`) to the seed's public key and file digests before mutating live state (preventing cross-identity mixing and broken-symlink deletion), securely wipe and sweep stale `.tmp.backup.*`/`.tmp.restore.*` staging dirs, and refuse startup with exit code `78` (`RestartPreventExitStatus=78` on systemd; rate-limited to one log line per minute in containers) until rolled forward with the matching target archive or rolled back (`restore --rollback`).

### I2 — Key-Holder Isolation
The key-holder process (`src/server.mjs`) owns `server.seed` and decides peer admission (`(allow.txt ∪ redeemed/*) − revoked.txt`). It **never** sees, mounts, executes, imports, or parses anything controlled by the Hermes agent:
- No Hermes home mount (`InaccessiblePaths=-"<HERMES_HOME>"` + `ProtectHome=yes` on systemd; zero Hermes volume mount verified via `/proc/self/mountinfo` ancestor/child/mountRoot checks in Docker).
- No `EnvironmentFile=` on the key-holder systemd unit, no `env_file` from Hermes, clean `HOME=/tmp`, empty `NODE_PATH`, fixed `PATH=/usr/local/bin:/usr/bin:/bin`, `read_only: true` root filesystem, `cap_drop: [ALL]`, `no-new-privileges:true`.
- Ticket minting is isolated into a separate **ticket relay** (`src/ticket-relay.mjs`) running in the Hermes gateway trust domain (a separate Docker container `hermes-p2p-ticketer` or separate systemd unit `hermes-p2p-ticketer@<inst>.service`), which creates `tickets.sock` under temporary `umask(0o177)` before `chmodSync` (`0600` or `0660`).
- Across the `AF_UNIX` IPC boundary (`tickets.sock`), `server.mjs` treats every line from the relay as untrusted: lines are length-bounded (`P2P_MAX_TICKETER_LINE_BYTES`, default 64 KiB), `api_origin` must be loopback (`127.0.0.1` or `::1`) with a valid port, tickets are validated against RFC 9110 `tchar` regex (max 512 chars), and upstream/relay errors are mapped to a strict allow-list of diagnostic codes before logging or writing `status.json`.
- On VPS hosts, running the Hermes gateway as `root` is **refused by default** because root can traverse the key-holder state directory (voiding I2). Passing `--allow-root-gateway` explicitly acknowledges that I2 does not hold.

### I3 — Absolute Binary Resolution & Supply-Chain Integrity
Neither the key holder nor the ticket relay resolves executables through an agent-writable `PATH`:
- Both Docker services and systemd units invoke `/usr/local/bin/node` (or the bundled `/opt/hermes-p2p/current/node/bin/node`) and the Hermes CLI by absolute path with a sanitized `PATH`.
- On VPS hosts, `install.sh` validates detected candidate binaries and never executes a gateway-user-writable `hermes` binary as root or with root's controlling terminal; every gateway-user probe and `doctor` `HERMES_HOME` inspection runs detached in a new session (`setsid`, `</dev/null`, 0700 temp-file stdio, `runuser -u <gwuser> -- env -i ...`) with an unescapable process-group timeout (`SIGTERM` then `SIGKILL` to `-pgid`) to prevent `TIOCSTI`/terminal-injection attacks and timeout-evasion hangs.
- Release tarballs bundle official Node.js binaries verified against vendored `nodejs/release-keys` GPG signatures (`SHASUMS256.txt.sig`) and `SHASUMS256.txt`, are built with `--owner=0 --group=0 --numeric-owner`, pass both pre-extraction iterative symlink-chain/hardlink validation (under GNU and BusyBox `tar`) and post-extraction staged-tree validation before any `chmod`/`chown`, are normalized to `root:root` (`go-w`), and are smoke-tested under `nobody` before atomic activation.

---

## Trust Boundaries & Attacker Model

1. **Prompt-injected or compromised Hermes agent** (controls `HERMES_HOME` and can mint its own gateway tickets, plant symlinks/FIFOs/executables in its home, or control `ticket-relay.mjs`):
   - **Cannot** read or steal `server.seed` or modify `allow.txt`, `invites/`, `redeemed/`, or `revoked.txt`.
   - **Cannot** hijack peer admission, redirect `server.mjs` to a non-loopback origin, or inject secrets/control sequences into key-holder logs.
2. **Network / public DHT attackers**:
   - **Cannot** decrypt traffic or connect to the main server without a paired Ed25519 key (Noise mutual auth + firewall rejection + rate-limited logs + bounded pre-auth stream pool).
   - **Cannot** brute-force or DoS-burn a pending invite (256-bit secret `t`, bounded per-invite and global evictable stream caps, 1 KiB request cap, 10 s deadline, failed attempts return `invalid`/`busy` without burning the invite).
   - **Can** observe DHT metadata (public IP, announcements, lookups of server public keys and invite listener keys). HyperDHT does not hide IP addresses or peer discovery metadata.
3. **Browser CSRF / DNS rebinding**:
   - `server.mjs` rejects any HTTP or WebSocket request carrying `Origin` or `Sec-Fetch-Site` with `403 Forbidden`, restricts paths strictly to `/api/*` (blocking dot-segments, encoded slashes, and `#` fragments), and strips all client-supplied auth headers, cookies, `x-forwarded-*`, and `?token=`.
   - `client.mjs` (manual local bridge) enforces a loopback `Host` header plus a constant-time per-run 32-byte bearer token (or `0600` `--token-file`) on every request and upgrade, stripping the local token before forwarding.
4. **Leaked invite codes, QR codes & paired devices**:
   - An unused invite code — and any QR code encoding `hermes-p2p://pair?code=<invite>` — is a **live bearer capability** until it expires (default 10m, max 24h) or is revoked via `hermes-p2p invite-revoke <id>`.
   - A redeemed invite grants **persistent full owner access** until explicitly revoked via `hermes-p2p unpair <label|pubkey>` or `hermes-p2p invite-revoke <id>` (revocation closes live streams within ~2 s and is acknowledged in `status.json`). Manual unpairs also record a durable tombstone in `revoked.txt` so older same-identity backups cannot resurrect them.
   - **Terminal scrollback, screenshots & screen-sharing:** A rendered QR remains scannable in terminal scrollback, terminal multiplexers (`tmux`/`screen`), recordings, and screen-shares. Clear the screen (`clear`) after pairing, never run `hermes-p2p invite` with QR output while screen-sharing, and delete any screenshots used for desktop pairing immediately after use. Automatic QR display requires **both** `stdout` and `stderr` to be TTYs so scripted captures (`CODE=$(hermes-p2p invite)` or `| pbcopy`) do not splash a scannable QR onto scrollback.
   - **Custom URL scheme (`hermes-p2p://`) interception & mitigation:** Custom URL schemes on iOS, Android, and macOS are not cryptographically bound to a single app; another locally installed app can register `hermes-p2p://` and intercept links opened from an OS camera app or browser, and OS-level deep-link dispatch may pass the URI through platform activity/intent machinery. **Mitigation:** prefer the **in-app scanner** (**Angelos → Add gateway → Scan QR**), which reads the QR directly without invoking OS URL routing. Clients never auto-redeem links or scans and require explicit confirmation showing the server public-key fingerprint; if an unused invite unexpectedly reports "already used", run `hermes-p2p list` on the server and `hermes-p2p unpair` any unrecognized device immediately.

---

## Operational Security Warnings

- **Never run the same `server.seed` on two hosts simultaneously.** Doing so causes DHT routing collisions (`KEYPAIR_ALREADY_USED` / split-brain reachability) and splits revocation state across hosts.
- **Treat backup archives as owner-equivalent secrets.** Backup tarballs contain `server.seed` and are created with mode `0600`; encrypt them before off-host storage.
- **Cross-instance isolation (VPS):** Each instance runs under its own `hermes-p2p-<inst>` user and `hermes-p2p-ipc-<inst>` group. The gateway user is never added to `hermes-p2p-ipc-<inst>`; setgid `2750` on `/run/hermes-p2p/<inst>` scopes socket group ownership so one instance's ticketer cannot access another instance's IPC socket.

---

## Non-Goals (v1)

- Hiding server IP addresses or DHT lookup metadata from public DHT nodes.
- Protecting against a compromised host `root` user or a compromised Docker daemon.
- Running a sudo-less single-user VPS installation (where gateway and key holder share the same UID, collapsing I2).
- Automatic key rotation or self-hosted bootstrap/relay infrastructure (custom bootstrap nodes are supported via `HERMES_P2P_BOOTSTRAP`).

---

## Reporting Vulnerabilities

Please report security vulnerabilities privately via the project's issue tracker security/confidential reporting mechanism rather than opening a public issue. Include reproduction steps, affected version (`hermes-p2p version`), and deployment mode (Docker or VPS).
