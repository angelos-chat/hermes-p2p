# Manual Local Client Bridge (`src/client.mjs`)

Hermes Native apps connect to `hermes-p2p` directly in-process via Bare Kit and do **not** need a local TCP proxy. `src/client.mjs` is provided as a manual fallback local TCP bridge (`127.0.0.1:<port>`) for desktop development, debugging, or environments without native HyperDHT bindings.

> `src/client.mjs` is not used by server deployments and is only needed on the client machine.

---

## Setup & Usage

```sh
npm ci --omit=dev --ignore-scripts

# 1. Generate (once) and print this client device's 64-hex Ed25519 public key:
node src/client.mjs --key
# Pair the printed public key on your Hermes server:
#   hermes-p2p pair <64-hex-client-pubkey> "Workstation"

# 2. Start the local loopback bridge (prints a random 64-hex per-run bearer token once):
node src/client.mjs <64-hex-server-public-key> --port 8765

# Optional: load a fixed 0600 bearer token file instead of printing a random per-run token:
node src/client.mjs <64-hex-server-public-key> --port 8765 --token-file ~/.hermes-p2p-client/bridge.token
```

Point your client at `ws://127.0.0.1:8765/api/ws` (remote mode, credential kind `ticket`, token = the local bearer token printed at startup or stored in `--token-file`).

---

## CLI Options

| Flag / Env | Default | Description |
|---|---|---|
| `--key` | — | Create `client.seed` (`0600`, `O_EXCL`) if absent and print the 64-hex device public key |
| `<server-public-key>` | *(required)* | 64-hex server public key from `hermes-p2p key` |
| `--port PORT` | `8765` | Local `127.0.0.1` listening port (`0` for ephemeral) |
| `--state DIR` / `HERMES_P2P_STATE` | `~/.hermes-p2p-client` | Client state directory (`0700`) holding `client.seed` (`0600`) |
| `--bootstrap host:port,...` / `HERMES_P2P_BOOTSTRAP` | HyperDHT public defaults | Custom DHT bootstrap nodes |
| `--token-file FILE` | *(random per-run)* | `0600` regular file (not symlink) with ≥ 16 non-whitespace ASCII chars (no commas) |

---

## Security Properties

- **Local bearer token required on every request & upgrade:** Checked in constant time (`x-hermes-gateway-ticket` header or `Sec-WebSocket-Protocol: hermes-gateway-ticket.<tok>`) and stripped before forwarding over HyperDHT. Unauthenticated requests return `401 Unauthorized` without dialing the DHT.
- **DNS-rebinding protection:** Every HTTP request and WebSocket upgrade must present a single loopback `Host` header (`127.0.0.1:<port>` or `localhost:<port>`); other `Host` headers return `403 Forbidden`.
- **Full HTTP/1.1 framing awareness:** Tracks `Content-Length`, chunked transfer-encoding, keep-alive, pipelined requests, and `101 Switching Protocols` transitions so secondary requests on a keep-alive connection cannot bypass token/Host checks or smuggle forbidden trailers.
- **Key storage caveat:** `client.seed` (`0600`) is a plaintext key file on disk (SSH-key equivalent, not OS Keychain-backed). Protect `~/.hermes-p2p-client` accordingly.
