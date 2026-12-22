# Linux VPS / systemd Deployment Guide

`hermes-p2p` installs as a pair of hardened `systemd` template units with **per-instance OS privilege separation** and a bundled, GPG-verified Node.js runtime (zero host Node installation required).

---

## Requirements & Preflight

`install.sh --mode systemd` verifies these prerequisites before touching the host:
- **Linux `amd64` (`x86_64`) or `arm64` (`aarch64`)** with **`systemd` as PID 1**
- **Root privileges** (`sudo`; a sudo-less single-user mode is out of scope for v1 because it collapses key-holder isolation I2)
- **`util-linux` tools:** `/usr/bin/flock`, `runuser`, and `setsid` (all gateway-user probes run in a new session with stdin `/dev/null`, 0700 temp-file stdio, clean `env -i`, and an unescapable process-group timeout that kills the entire `setsid` process group on timeout so gateway-controlled code never inherits root's controlling terminal or hangs the installer)
- **glibc ≥ 2.33**, **`libstdc++.so.6` (`CXXABI_1.3.13`)**, and **`libatomic.so.1`** (Debian 12+, Ubuntu 22.04+/24.04+; Alpine/musl and Debian 11 / Ubuntu 20.04 are rejected at preflight because `udx-native` / `sodium-native` require glibc ≥ 2.33)
- **Hermes CLI** supporting `hermes gateway tickets --probe` protocol 1

---

## Account & Directory Layout (Per Instance)

For an instance named `<inst>` (default `default`, grammar `[a-z0-9][a-z0-9-]{0,31}`):

| Resource | Path / Name | Ownership & Mode | Purpose |
|---|---|---|---|
| Key-holder system user | `hermes-p2p-<inst>` | nologin system account | Runs `hermes-p2p@<inst>.service`, owns state dir |
| IPC group | `hermes-p2p-ipc-<inst>` | system group (no login members) | Read/connect access to `/run/hermes-p2p/<inst>/tickets.sock` |
| State parent | `/var/lib/hermes-p2p` | `0711 root:root` | Traversable parent without listing siblings |
| Instance state dir | `/var/lib/hermes-p2p/<inst>` | `0700 hermes-p2p-<inst>:hermes-p2p-<inst>` | `server.seed`, `allow.txt`, `redeemed/`, `revoked.txt`, `invites/`, `status.json` |
| IPC socket dir | `/run/hermes-p2p/<inst>` | `2750 <gwuser>:hermes-p2p-ipc-<inst>` | Setgid assigns IPC group to `tickets.sock` (mode `0660`) |
| Instance config | `/etc/hermes-p2p/<inst>.env` | `0644 root:root` | Root-owned metadata for `runuser` re-exec (no secrets) |
| Releases | `/opt/hermes-p2p/releases/<ver>` | `root:root` (`go-w`) | Verified release tree + bundled `node/bin/node` + `libexec/install.sh`; `current` & `previous` symlinks |
| CLI launcher | `/usr/local/bin/hermes-p2p` | symlink to `current/bin/hermes-p2p` | Invokes bundled Node + `src/cli.mjs` (and dispatches host lifecycle to `libexec/install.sh`) |

### Why Cross-Instance IPC Is Isolated
Only `hermes-p2p@<inst>.service` receives `SupplementaryGroups=hermes-p2p-ipc-<inst>`. The gateway user (`<gwuser>`) is **never** added to `hermes-p2p-ipc-<inst>`: the setgid bit (`2750`) on `/run/hermes-p2p/<inst>` automatically assigns `hermes-p2p-ipc-<inst>` to `tickets.sock`, and Linux allows the socket owner (`<gwuser>`) to `chmod 0660` without being in the group. Even when two instances share a host, instance A's key holder cannot open instance B's socket.

---

## Systemd Units

Both units are installed as **system units** (supporting system-unit, `--user`, and manual Hermes gateways identically):

- **`/etc/systemd/system/hermes-p2p@.service`** + drop-in `/etc/systemd/system/hermes-p2p@<inst>.service.d/override.conf`:
  - `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `PrivateDevices=yes`, `NoNewPrivileges=yes`, empty `CapabilityBoundingSet=`, `UMask=0077`, `MemoryMax=256M`, `RestartPreventExitStatus=78` (prevents restart loops while `.restore.journal` exists), no `EnvironmentFile=`.
  - `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK` (`AF_NETLINK` is required by `dht-rpc`/`udx-native` network interface enumeration).
  - `ReadWritePaths=/var/lib/hermes-p2p/%i`, `ReadOnlyPaths=-/run/hermes-p2p/%i`, drop-in `InaccessiblePaths=-"<HERMES_HOME>"` (with systemd `%` escaping).
  - `RuntimeDirectory=hermes-p2p-proxy-%i`, `RuntimeDirectoryMode=0700`: `/run/hermes-p2p-proxy-<inst>` holds the key holder's internal `proxy.sock` and is removed when the unit stops. It is deliberately not in `PrivateTmp`, because `systemd-tmpfiles` ages `/tmp` (private tmp included) and would remove the socket under a long-running key holder.
  - `MemoryDenyWriteExecute` is intentionally omitted (incompatible with V8 JIT).
- **`/etc/systemd/system/hermes-p2p-ticketer@.service`** + drop-in `/etc/systemd/system/hermes-p2p-ticketer@<inst>.service.d/override.conf`:
  - Drop-in sets `User=<gwuser>`, `ExecStartPre=+/usr/bin/install -d -m 2750 -o <gwuser> -g hermes-p2p-ipc-<inst> /run/hermes-p2p/%i`, and explicit `HERMES_HOME`, `HOME`, `HERMES_BIN`, `PATH`.
  - `UMask=0077`, `NoNewPrivileges=yes`, `RestrictAddressFamilies=AF_UNIX` (add `--ticketer-network container` only if profile secrets require outbound network during ticket minting).
  - **No `PrivateTmp`** (so `/tmp/hermes-gw-<hash>/control.sock` fallback remains visible) and **no `ProtectHome`**.

---

## Installation

### Download, verify, then run (recommended)

> **Prereleases & version pinning:** `latest` covers stable releases only. For a pre-release (or to pin a specific version), open the [Releases page](https://github.com/angelos-chat/hermes-p2p/releases) and replace `latest/download` with `download/<tag>`.

```sh
(
  set -eu
  BASE="https://github.com/angelos-chat/hermes-p2p/releases/latest/download"
  curl --proto '=https' --tlsv1.2 -fsSLO "${BASE}/install.sh"
  curl --proto '=https' --tlsv1.2 -fsSLO "${BASE}/SHA256SUMS"
  # Optional keyless Cosign verification of SHA256SUMS (GitHub Actions OIDC):
  # curl --proto '=https' --tlsv1.2 -fsSLO "${BASE}/SHA256SUMS.sigstore.json"
  # cosign verify-blob \
  #   --bundle SHA256SUMS.sigstore.json \
  #   --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  #   --certificate-identity-regexp '^https://github\.com/angelos-chat/hermes-p2p/\.github/workflows/release-image\.yml@refs/tags/v.*$' \
  #   SHA256SUMS
  sha256sum -c SHA256SUMS --ignore-missing && sudo sh install.sh --mode systemd
)
```

### Explicit flags (automation / multiple gateways)

In `--yes` / non-interactive mode, the installer **refuses to guess** if more than one Hermes gateway candidate is detected (system units, `/home/*/.config/systemd/user/hermes-gateway*.service`, or running `gateway run` processes, deduplicated by `(user, HERMES_HOME)` with unit definitions taking precedence over `/proc`). Specify flags explicitly:

```sh
sudo sh install.sh \
  --mode systemd \
  --instance default \
  --gateway-user hermes \
  --hermes-home /home/hermes/.hermes \
  --hermes-bin /home/hermes/.local/bin/hermes \
  --gateway-scope user \
  --yes
```

- **Dry run:** add `--dry-run` to preview detection and planned actions without modifying the host.
- **`--user` gateways without linger:** `install.sh` and `hermes-p2p doctor` check `loginctl show-user <gwuser> -p Linger` and emit a `WARN` if linger is disabled (`sudo loginctl enable-linger <gwuser>`).
- **Gateway running as `root`:** refused (`FAIL`) by default because root can read `/var/lib/hermes-p2p/<inst>/server.seed`, voiding I2. Override only if you accept that risk with `--allow-root-gateway`.
- **Gateway stopped at install:** the capability probe (`--probe`) still succeeds offline; real bounded `AF_UNIX` socket connectivity is probed as the gateway user, and install finishes cleanly with `tickets: error` until the gateway starts.
- **Localhost dev-server forwarding:** Enabled by default on the common dev-server allowlist with a non-overridable hard denylist (`< 1024`, live `api_port`, Hermes services, DB/admin daemons, and `hermes-p2p`'s own ports; see `README.md`). Because bare-metal VPS installs share host loopback, operators running other local services inside allowlisted ranges can set `Environment=P2P_FORWARD=off` or `Environment=P2P_FORWARD_PORTS=...` in `/etc/systemd/system/hermes-p2p@<inst>.service.d/override.conf` and restart the service.

---

## Staging, Upgrade, Reconcile & Rollback

Every install and upgrade runs under `umask 022`, downloads the release tarball and `SHA256SUMS` over TLS 1.2+, verifies SHA-256 **before** unpacking, validates every archive entry (iteratively resolving symlink chains across the archive graph and rejecting escapes, loops, dangling/absolute links, critical-file symlinks, hardlinks under GNU and BusyBox tar, traversal, special files, or tar/awk errors), unpacks with `tar --no-same-owner`, re-validates the extracted staging tree before any `chmod`/`chown`, normalizes ownership to `root:root` (`chmod -R go-w`), runs the bundled Node `--smoke-test` gate as `nobody`, and only then atomically switches `<prefix>/current` via `mv -Tf`. The prior release target is saved at `<prefix>/previous` (and `rollback` swaps `current` and `previous`). Custom `--prefix` values are persisted in `/etc/hermes-p2p/<inst>.env` and honored automatically by `reconcile`, `upgrade`, `rollback`, and `uninstall`.

```sh
# Upgrade to a newer version (preserves previous release, restarts only package units):
sudo hermes-p2p upgrade --version <new-version>

# Refresh systemd units, drop-ins, and tmpfiles for an existing instance:
sudo hermes-p2p reconcile

# Atomic rollback to the previous installed release:
sudo hermes-p2p rollback

# Equivalent manual atomic rollback if the launcher itself cannot run:
target="$(readlink /opt/hermes-p2p/previous)"
sudo ln -s "$target" /opt/hermes-p2p/.current.next
sudo mv -Tf /opt/hermes-p2p/.current.next /opt/hermes-p2p/current
sudo systemctl restart hermes-p2p-ticketer@default.service hermes-p2p@default.service
```

---

## Running CLI Commands as Root vs Key Holder

- **State & pairing commands** (`sudo hermes-p2p --instance default invite`): the CLI reads `KEYHOLDER_USER` from the root-owned `/etc/hermes-p2p/default.env` and re-execs via `runuser -u hermes-p2p-default --` (clearing supplementary groups) **before opening any state file**. For `invite`, the parent evaluates host TTY state (`stdout` and `stderr`), `stderr` terminal width, `NO_COLOR` (when present and non-empty, per [no-color.org](https://no-color.org/)), `TERM`, and locale before privilege drop and forwards bounded presentation argv flags (`--qr=unicode|ascii`, `--no-qr`, and internal host-forwarding flags `--qr-columns=N` in `20..1000`, `--qr-too-narrow=N` in `1..19`, and `--qr-no-color`) without widening the `cleanEnv` environment allowlist; explicit user `--qr` / `--no-qr` flags always win.
- **`doctor`** (`sudo hermes-p2p doctor [--json]`): runs host systemd/unit checks as root, inspects `HERMES_HOME` as `GATEWAY_USER` via `setsid -w` + `runuser` + `env -i` (never sharing root's controlling terminal), runs key-holder state/runtime checks as `KEYHOLDER_USER` via `runuser` (including `--keyholder-only`), and merges all checks into a single exit code and a single JSON document.
- **`backup` / `restore`**: root positively verifies `hermes-p2p@<inst>.service` is `inactive`/`failed` (aborting immediately on stop or query failure), streams archive bytes over `stdout`/`stdin` to/from the dropped key-holder process (so the key holder never accesses host archive paths; output archives are created `0600` owned by the invoking user), refuses to restart the unit if an interrupted restore leaves `.restore.journal`, and supports `restore --rollback`.

---

## Uninstall

Uninstall stops both `hermes-p2p@<inst>.service` and `hermes-p2p-ticketer@<inst>.service`, positively verifies both are `inactive`/`failed`, and disables them **before** touching configuration or state; any failure aborts loudly and leaves all configuration and state intact.

```sh
# Remove units, drop-ins, tmpfiles, and instance config while KEEPING paired state:
sudo hermes-p2p uninstall

# Permanently delete /var/lib/hermes-p2p/<inst> and per-instance system user/group as well
# (confirmation is validated BEFORE stopping or disabling any units):
sudo hermes-p2p uninstall --purge-state --confirm-instance default
```
