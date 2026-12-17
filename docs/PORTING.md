# Porting & Provenance (`PORTING.md`)

`hermes-p2p` was ported from the original deployment repository's `p2p-sidecar` at commit `73701dd` so that any stock Hermes installation (Docker or VPS) can run the HyperDHT P2P sidecar standalone.

## Source → Destination Mapping

| Original component (`73701dd`) | Destination (`hermes-p2p`) | Porting notes |
|---|---|---|
| `p2p-sidecar/server.mjs` | `src/server.mjs` | Mechanical port; wire protocol, runtime control flow, env vars, state layout, and status schema v1 preserved. |
| `p2p-sidecar/ticket-relay.mjs` | `src/ticket-relay.mjs` | Mechanical port; generic `HERMES_HOME` comments, validated `--socket-mode`, `umask(0o177)` socket creation, and allow-listed stderr classification. |
| `p2p-sidecar/invite.mjs` | `src/invite.mjs` | Mechanical port; `DEFAULT_VECTORS_PATH` updated to `../test/p2p-invite-vectors.json`. |
| `p2p-sidecar/probe.mjs` | `src/probe.mjs` | Mechanical port (unchanged). |
| `p2p-sidecar/client.mjs` | `src/client.mjs` | Mechanical port (unchanged). |
| `p2p-sidecar/selftest.mjs` | `test/selftest.mjs` | Mechanical port; script/import paths updated for `src/` + `test/`; isolated test environment; stabilized linger close timeout on burst test. |
| `p2p-sidecar/test/p2p-invite-vectors.json` | `test/p2p-invite-vectors.json` | Copied byte-identically (SHA-256 `86d579a9b80e53f45044371e75d48ca54b94db979078ed8abbae18cb1781c6a1`); canonical copy now lives here. |
| `p2p-sidecar/package.json` | `package.json` | Renamed to `hermes-p2p`, `version` `1.0.0-rc.1`, `private: false`, `license: MIT`, `bin`, `engines: { node: ">=22" }`, exact pins preserved (`hyperdht@6.37.0`, `b4a@1.9.0`). |
| `p2p-sidecar/package-lock.json` | `package-lock.json` | Copied lockfile with updated root package metadata only; all 57 resolved dependency pins and integrity hashes preserved. |
| Original CLI/state module | `src/state.mjs`, `src/cli.mjs`, `bin/hermes-p2p` | Re-implemented in Node.js with parity verified against golden transcripts (and live differential tests when a reference checkout is provided). |
| Original doctor checks | `src/doctor.mjs` | Re-implemented in Node.js split across host, key-holder, and relay-reported groups with merged exit code and JSON output. |

## Intentional Runtime Deviations

### Import adaptations
- `src/invite.mjs`: updated `DEFAULT_VECTORS_PATH` from `./test/p2p-invite-vectors.json` to `../test/p2p-invite-vectors.json` to match the `src/` + `test/` layout.
- `src/ticket-relay.mjs`: replaced deployment-specific directory path in header comment with generic `HERMES_HOME`.
- `test/selftest.mjs`: updated relative paths to `../src/*` and `../node_modules/hyperdht`, made optional uvicorn Python executable configurable via `P2P_UVICORN_PYTHON`, isolated spawned child environments from host `HERMES_HOME`, and raised `P2P_LINGER_CLOSE_MS` on the burst test fixture above the loopback UDX retransmit window.

### Standalone hardening edits (D2 & D14)
- `src/server.mjs`:
  - Updated the missing `server.seed` operator hint to `` `hermes-p2p key` ``.
  - Added allow-listed diagnostic text sanitization (`KNOWN_TICKETER_ERROR_CODES`, safe protocol numbers, allow-listed `spawn_failed` codes) strictly at log and `status.json` output boundaries. Runtime control flow (retries, generation replacement, unknown upstream error code handling, and client HTTP replies) is preserved identically to `73701dd`.
  - **Narrowly scoped D2 startup/lifetime exceptions (zero wire or post-startup control-flow changes):**
    1. **Restore journal refusal (exit code `78`):** at process startup (`loadAndValidateIdentity()`), before opening `server.seed` or binding HyperDHT, `src/server.mjs` checks via `lstatSync` whether `<stateDir>/.restore.journal` exists and exits immediately with dedicated status `78` (`RestartPreventExitStatus=78` on the systemd unit prevents restart loops; in container mode `HERMES_P2P_CONTAINER=1`, repeated refusal logs are rate-limited to at most one clear line per minute via `<stateDir>/.tmp.restore-journal.log`).
    2. **Authoritative runtime lifetime lock (`.server.lock`):** at startup (`loadAndValidateIdentity()`), `src/server.mjs` opens `<stateDir>/.server.lock` (`O_RDWR|O_CREAT|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC`, `0600`, validated regular file, owner, `nlink === 1`) and acquires a shared kernel `flock(2)` (`/usr/bin/flock -s -n 3` on inherited fd 3) held on the open file description for the process's entire lifetime (re-checking `.restore.journal` afterwards to close any startup race). `backup`, `restore`, and `restore --rollback` require an exclusive non-blocking `flock(2)` on `.server.lock`, providing authoritative quiescence across containers (including PID 1), systemd units, and manual `--state` runs without inferring liveness from `status.json` PIDs. All post-startup wire protocol, ticket minting, and runtime control flow remain byte-for-byte equivalent to `73701dd`.
- `src/ticket-relay.mjs`:
  - Added validated `--socket-mode 0600|0660` (and `HERMES_P2P_SOCKET_MODE`, default `0600`); rejects any other mode with exit code `2`.
  - Wrapped `server.listen(sockPath)` with temporary `process.umask(0o177)` (restored on listen/error) before `chmodSync` so the Unix socket is never momentarily group/world-accessible.
  - Replaced raw truncated child stderr logging with allow-listed diagnostic code classification (`unsupported`, `home_mode_unsafe`, `uid_mismatch`, `socket_unreachable`, `gateway_not_running`, `permission_denied`, `python_error`, `stderr_output`) and validated `err.code` on `spawn_failed`.
- `src/state.mjs`:
  - Manual `unpair` of an `allow.txt` device produces the exact same `allow.txt` bytes as `73701dd` AND also records a tombstone in `revoked.txt` so restoring an older same-identity backup can never resurrect a manually unpaired key. Re-pairing the key via `pair <key>` removes the tombstone from `revoked.txt`.
