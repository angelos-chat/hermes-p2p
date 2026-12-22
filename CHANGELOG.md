# Changelog

All notable changes to `hermes-p2p` will be documented in this file.
Versioning follows [Semantic Versioning](https://semver.org/).

## [Unreleased]
### Fixed
- On Linux VPS installs, a key holder that had been running for longer than the `/tmp` age limit (10 days by default) stopped serving every paired device: `systemd-tmpfiles` removed its internal `proxy.sock` from the unit's `PrivateTmp`, and each admitted stream was then reset with nothing in the journal. `hermes-p2p@.service` now sets `RuntimeDirectory=hermes-p2p-proxy-%i` (mode `0700`) and the key holder creates the socket under `RUNTIME_DIRECTORY`, falling back to the temp dir (with a warning if `RUNTIME_DIRECTORY` is set but unusable) for Docker and manual runs. `hermes-p2p upgrade` and `reconcile` install the new unit; restarting an affected key holder restores service in the meantime.
- A failed hand-off to the internal proxy socket is now logged (`WARN: proxy hand-off failed for peer <prefix>: <code> (...)`, at most once per 10 seconds with the number of suppressed failures) instead of silently resetting the stream.

### Changed
- Updated `udx-native` to 1.22.3 (queued UDP packets are copied before a delayed send; delayed acks; one RTT sample per ack) and `dht-rpc` to 6.31.1.

## [1.0.0] - 2026-12-17
### Changed
- First stable release. Same code as 1.0.0-rc.9; earlier pre-release images are no longer published.

## [1.0.0-rc.9] - 2026-12-17
### Changed
- The GitHub repository moved to `angelos-chat/hermes-p2p`. Release downloads, the container image (`ghcr.io/angelos-chat/hermes-p2p`) and the cosign signing identity (`https://github.com/angelos-chat/hermes-p2p/.github/workflows/release-image.yml@refs/tags/v*`) now use the new path; older releases keep their original image and identity.
- Stopped injecting `X-Hermes-P2P-Forward-Ports` upstream on proxied REST and WebSocket routes (client-sent copies remain stripped), and routed query, `Origin`/`Sec-Fetch-Site`, and `Upgrade` rejections on `/_hermes-p2p/v1/forward/policy` through the marked JSON error responder (`X-Hermes-P2P-Forward: 1` + `{"code":"..."}`).

## [1.0.0-rc.8] - 2026-12-16
### Changed
- The public container image no longer carries a buildx provenance attestation, which embedded GitHub push metadata even in `mode=min`. The cosign keyless signature (bound to this workflow and tag) and the SBOM attestation are unchanged.

## [1.0.0-rc.7] - 2026-12-16
### Added
- Added a relay-local forwarding policy endpoint (`GET /_hermes-p2p/v1/forward/policy`) for admitted peers, returning `{enabled, allow_ranges, ports_spec, hard_deny_ranges}` with the `X-Hermes-P2P-Forward: 1` marker, so Hermes Native clients can show which localhost ports they may preview. Proxied `/api/*` requests and ticketed WebSocket upgrades now carry `X-Hermes-P2P-Forward-Ports` (`ports_spec` or `off`); clients can't set it themselves.

### Changed
- The public container image now carries minimal build provenance (`mode=min`) instead of `mode=max`, so image attestations no longer embed the GitHub push event. Cosign signing and the SBOM are unchanged.

## [1.0.0-rc.6] - 2026-12-10
### Added
- Added an optional, relay-local loopback TCP forwarding endpoint (`GET /_hermes-p2p/v1/tcp/<port>` with `Connection: Upgrade` and `Upgrade: hermes-p2p-tcp`, implemented in `src/forward.mjs` and wired into `src/server.mjs`) so paired Hermes Native clients can reach localhost dev servers (including HTTP/1.1 keep-alive and WebSocket/HMR) over the gateway's existing HyperDHT route with zero new holepunches, no open host ports, and no gateway ticket minting.
  - Replies `101 Switching Protocols` after connecting to literal `127.0.0.1:<port>` (with a single `::1:<port>` fallback on `ECONNREFUSED`), then pumps raw bidirectional TCP bytes via `pumpBidirectional` without byte caps or feeding the gateway loopback watchdog (`noteLoopbackResult`).
  - Carries `X-Hermes-P2P-Forward: 1` on every response (with JSON `{"code":"..."}` error bodies for `disabled`, `port_not_allowed`, `connect_refused`, `connect_timeout`, `busy`, `unavailable`, `bad_request`, `method_not_allowed`, `upgrade_required`, and `forbidden`) so clients can distinguish supporting servers from older releases' unmarked `403`, and enforces a request-smuggling guard rejecting any bytes pipelined after the upgrade head before `101`.
  - Enabled by default (`P2P_FORWARD=off` disables) on the common dev-server allowlist (`1313,3000-3299,4000-4999,5000-5199,5500-5599,6006,7860,8000-8099,8501,8888-8890`, overridable via `P2P_FORWARD_PORTS`; invalid syntax fails closed for forwarding with a warning), with a non-overridable hard denylist (`< 1024`, live ticketer `api_port` with fail-closed `503 unavailable` while unknown and immediate teardown on `api_port` collision, Hermes services `8642`–`8646`/`9119`/`9120`/`18434`, CDP/inspector `9222`–`9229`, Ollama `11434`, DB/admin daemons, and `hermes-p2p`'s own ports).
  - Enforces per-peer (`P2P_FORWARD_MAX_PER_PEER`, default `12` including pending opens, clamped to `<= max(1, P2P_MAX_STREAMS_PER_PEER - 4)`) and global (`P2P_FORWARD_MAX_GLOBAL`, default `64`) caps, `5000` ms connect timeout (`P2P_FORWARD_CONNECT_TIMEOUT_MS`), `15` min data-resetting idle timeout (`P2P_FORWARD_IDLE_TIMEOUT_MS`), and synchronous teardown on peer revocation and server shutdown.
- Exposed forwarding state (`forwards`, `forward_enabled`, `forward_ports`) in `status.json`, `hermes-p2p status --json`, and `hermes-p2p status` human output (`forward:`), added `src/forward.mjs` to all `install.sh` critical-file checks and Dockerfile syntax checks, passed `P2P_FORWARD` / `P2P_FORWARD_PORTS` through `deploy/docker/compose.p2p.yml`, and documented the feature and wire contract in `README.md`, `docs/protocol-v1.md`, `docs/state-v1.md`, `docs/docker.md`, and `docs/vps.md`.

## [1.0.0-rc.5] - 2026-12-07
### Added
- Added an optional, relay-local keepalive endpoint (`GET /_hermes-p2p/v1/keepalive`) handled directly by `src/server.mjs` (via `src/keepalive.mjs`) before ticket minting or upstream forwarding so `reusableSocket` clients can keep a punched HyperDHT socket/route and carrier NAT mapping alive across idle gaps without touching the ticketer or upstream Hermes gateway. Responds `200`, `content-type: text/plain`, `cache-control: no-store`, `connection: close`, chunked with an immediate `ok\n` heartbeat and periodic heartbeats every `P2P_KEEPALIVE_INTERVAL_MS` (default `15000` ms, clamped `100`–`min(60000, P2P_HALF_CLOSE_IDLE_MS - 1000)` ms); discards any pipelined requests on the same stream, enforces a per-peer replace cap (`P2P_KEEPALIVE_MAX_PER_PEER`, default `2`, bounded `1`–`2`, gracefully replacing the oldest keepalive without `ECONNRESET`), counts toward `P2P_MAX_STREAMS_PER_PEER`, closes immediately on peer revocation or server shutdown, and is documented as an additive optional v1 extension in `docs/protocol-v1.md` (with `403`/`404`/`405`/`503`/`400` fallback guidance).
- Exposed active keepalive count as `keepalives` in `status.json`, `hermes-p2p status --json` (`sidecar.keepalives`), and `hermes-p2p status` human output (`keepalives:`), documented in `docs/state-v1.md`.

## [1.0.0-rc.4] - 2026-12-07
### Added
- Exposed the node's NAT view (`firewalled` boolean and `nat_type`: `open`, `consistent`, `random`, or `unknown`) in `status.json`, `hermes-p2p status` (JSON under `sidecar` and human `nat:` line), and `hermes-p2p doctor` (`p2p.dht` details and `WARN` hint `"server behind a randomizing NAT: mobile clients may fail to connect"` when `nat_type` is `random`), documented in `docs/state-v1.md`.

### Changed
- Enabled HyperDHT `reusableSocket: true` on the main relay server (`src/server.mjs`) so clients opting into `reusableSocket` can reuse an already-punched UDX route across subsequent streams without re-triggering the per-DHT random-punch throttle (while keeping per-connection Noise handshakes, firewall allowlist checks, and stream limits intact; non-opting-in clients and single-use open-firewall invite listeners keep `reusableSocket: false`).
- Added a pre-holepunch `accept` check on the main relay server (`src/server.mjs`): a client (including legacy non-`reusableSocket` clients) at the `MAX_STREAMS_PER_PEER` active authenticated stream cap now gets `PEER_BUSY` (`ERROR.TRY_LATER`) before the holepunch instead of opening a stream that is destroyed post-holepunch, preventing saturated clients from consuming holepunch slots (clients should treat `PEER_BUSY` as retryable).

## [1.0.0-rc.3] - 2026-12-07
### Added
- Split public GitHub Releases workflow jobs (`release-build` and `release-publish`) in `.github/workflows/release-image.yml`: `release-build` (`contents: read`, no OIDC token, pinned `actions/setup-node` reading `NODE_VERSION` from `scripts/build-tarball.sh`) renders release templates with the published `ghcr.io` immutable digest, builds `amd64`/`arm64` VPS tarballs, writes `SHA256SUMS`, and uploads artifacts via SHA-pinned `actions/upload-artifact`; `release-publish` (`contents: write`, `id-token: write`, never runs `npm` or repo code) downloads and verifies the artifact, keyless-signs and verifies `SHA256SUMS.sigstore.json` with Cosign (GitHub Actions OIDC), and atomically publishes via draft -> upload -> publish (`--draft=false`) with idempotent re-run handling and `--latest=false` for prereleases and backport tags.

### Changed
- `install.sh` assigns rendered defaults outside `${...:-...}` so `{VERSION}` URL patterns never terminate POSIX parameter expansion early, supports both GitLab (`<base>/v<VERSION>/downloads/<file>`) and GitHub (`<base>/v<VERSION>/<file>` via `{VERSION}` URL patterns or `/releases/download` bases) layouts, validates download URLs strictly (`https://`, strips all trailing slashes, rejects whitespace/control/glob/query/fragment/quote characters), and invokes `curl` with `-g` and `--`.
- `scripts/release-vars.sh` rejects quote and shell metacharacters in substituted values and renders only templated release artifacts (`install.sh`, `deploy/docker/compose.p2p.yml`).
- Public docs (`README.md`, `docs/docker.md`, `docs/vps.md`) use download-then-run GitHub Release commands (no `curl | sh` pipes, no raw `@@...@@` placeholders, no executable `<digest>` placeholders), place optional Cosign verification of `SHA256SUMS` before `sha256sum -c`, and load/validate `.env` under `sh -u` in the manual Docker Compose key-generation recipe.

### Fixed
- Fresh Docker installs no longer fail with "/p2p-state has unexpected owner uid 0": every p2p volume mount disables Docker's empty-volume copy-up, and the image creates its mount points owned by 10000:10000.

## [1.0.0-rc.2] - 2026-12-06

### Changed
- VPS tarball bundles Node 26.14.0 (was 26.12.1), the same release as the pinned Docker base image.
- Minimum supported Node is now 22 (`engines: >=22`); Node 20 (end-of-life 2026-04-30) is dropped from the relay compatibility matrix.

### Added
- CI `lint:node-pins` job: fails when the tarball `NODE_VERSION`, the Node inside the digest-pinned `NODE_IMAGE`, the Dockerfile `NODE_IMAGE` default, or the tarball builder default disagree.

### Fixed
- GitHub release workflow smoke-tests each platform of the pushed multi-arch digest (removes the local image between platforms).

## [1.0.0-rc.1] - 2026-12-05

### Added
- Normative pairing link v1 specification (`hermes-p2p://pair?code=<invite>`) in `docs/protocol-v1.md`, single-source Node encoder/parser (`src/pairing-link.mjs`, zero network imports), and canonical cross-language test vectors (`test/p2p-pairing-link-vectors.json`).
- Vendored Project Nayuki QR-Code-generator (`src/qrcodegen.mjs`, MIT license at `licenses/qrcodegen-MIT.txt`, updated `THIRD_PARTY_NOTICES`) with zero new npm dependencies.
- Terminal and PNG/PGM QR renderer (`src/qr-render.mjs`) using Byte mode, smallest version at ECC-L with `boostEcl`, 4-module quiet zone, bright-white (`30;107`, with `30;47` fallback for limited-color terminals) SGR Unicode half-blocks and ASCII fallback (with ASCII-only captions/notes), `NO_COLOR` (non-empty per no-color.org)/`TERM=dumb`/narrow-width/capacity handling, non-fatal fallback guarantees, and committed PNG test fixtures under `test/qr-fixtures/`.
- CLI `invite` QR flags (`--qr[=auto|unicode|ascii]`, `--no-qr`, internal `--qr-columns=N`, `--qr-too-narrow=N`, and `--qr-no-color`; rejected outside `invite` with exit 2), both-TTY auto detection keeping `stdout` strictly `code\n` and `--json` frozen, subcommand scanner updates across `bin/hermes-p2p`, `install.sh`, and `src/cli.mjs`, and bounded host-to-keyholder argv presentation forwarding for VPS `runuser` re-exec and Docker host shims (running and stopped paths, never `docker exec -t`, no widened env allowlists).
- Standalone repository layout (`src/`, `bin/hermes-p2p`, `deploy/docker/`, `deploy/systemd/`, `install.sh`, `Dockerfile`, `docs/`, `licenses/`, `scripts/node-release-keys/`).
- Mechanical port of `server.mjs`, `ticket-relay.mjs`, `invite.mjs`, `probe.mjs`, `client.mjs`, and the loopback `hyperdht/testnet` self-test suite with frozen wire protocol, exact `73701dd` runtime control flow, invite v1 format, env vars, state layout, and `status.json` schema v1.
- Canonical golden invite vectors (`test/p2p-invite-vectors.json`, SHA-256 `86d579a9b80e53f45044371e75d48ca54b94db979078ed8abbae18cb1781c6a1`).
- Validated `--socket-mode 0600|0660` option and `umask(0o177)` socket creation on `src/ticket-relay.mjs`, plus allow-listed log/`status.json` diagnostic sanitization (without altering `server.mjs` runtime control flow).
- Zero-addon Node.js CLI (`bin/hermes-p2p`, `src/cli.mjs`) and safe filesystem layer (`src/state.mjs`) with Ed25519 via `node:crypto`, `flock(2)`-by-fd locking on `.allow.lock`, central Hermes-home exclusion, trusted ancestry validation, `redeemed/` `nlink==2` crash recovery, `runuser` exec-only privilege drop, production test-hook lockdown, streaming `backup`/`restore` with crash-safe identity replacement and revocation preservation, and versioned `--json` output.
- Committed golden parity transcripts (`test/reference/transcripts.json`, including real CLI `list --json`, `status --json`, and `invite-revoke`) and bidirectional live differential + `flock(2)` interlock test suite (`test/parity.test.mjs`).
- Split `doctor` diagnostics (`src/doctor.mjs`) merging host, gateway-user, key-holder (including ancestor/child/mountRoot `/proc/self/mountinfo` isolation and local duplicate-seed scans), and relay-reported checks into a single exit code and JSON document on both VPS and Docker.
- Isolated Docker Compose stack (`src/init-docker.mjs`, multi-arch `Dockerfile`, `deploy/docker/compose.p2p.yml`), Docker installer branch with verified UID detection, `RepoDigest` pinning, `docker run --network none` seed generation, and host shim (`reconcile`, `upgrade`, `uninstall`, streaming `backup`/`restore`, merged `doctor`).
- Hardened Linux VPS systemd template units (`hermes-p2p@.service`, `hermes-p2p-ticketer@.service`), quote-aware stock unit and `/proc` discovery with bounded `AF_UNIX` connectivity probe, per-instance user/IPC group provisioning, tmpfiles, ELF/glibc preflight, SHA-256 + `--no-same-owner` + `root:root` + non-root `--smoke-test` staging gate, and host-side `upgrade`, `rollback`, `reconcile`, and `uninstall` via installed `libexec/install.sh`.
- Digest-pinned GitLab CI pipeline (`.gitlab-ci.yml`), POSIX `awk` single-source placeholder substitution + D18 pre-push guard (`scripts/release-vars.sh`), tarball builder with vendored `nodejs/release-keys` GPG verification and bundled licenses (`scripts/build-tarball.sh`), and Python AST upstream route-drift checker (`scripts/check-route-drift.py`, `scripts/check-route-drift.mjs`).
