# Protocol Specification (v1 — Frozen)

This document is the normative v1 specification for `hermes-p2p`: transport, peer admission, HTTP/WebSocket proxying, ticket broker IPC, Invite Protocol v1 (Appendix A), and the Pairing Link & QR Envelope (Section 5). Wire formats, environment variables, and schemas documented here are frozen for `1.x`.

---

## 1. Transport & Peer Admission

- **Overlay:** HyperDHT (`hyperdht@6.37.0`) over UDX/UDP with Noise XX mutual authentication and end-to-end encryption. No inbound TCP/UDP listening port is opened on any host interface; the sidecar announces its 32-byte Ed25519 public key (derived from `server.seed`) on the DHT.
- **Default bootstrap nodes:**
  - `88.99.3.86@node1.hyperdht.org:49737`
  - `142.93.90.113@node2.hyperdht.org:49737`
  - `138.68.147.8@node3.hyperdht.org:49737`
  - Overridden completely (no silent fallback) by `--bootstrap` / `HERMES_P2P_BOOTSTRAP`.
- **Effective authorization set:**
  ```
  EffectiveKeys = (allow.txt ∪ redeemed/*.json) − revoked.txt
  ```
  Polled every `P2P_ALLOW_POLL_MS` (default `2000` ms) with SHA-256 change detection. Any unreadable, missing (when seed/redeemed exist), symlinked, or corrupt store fails **closed** (denies all peers and closes active invite listeners). Revoking a peer destroys its pre-auth and active streams synchronously before acknowledging the new hash in `status.json`.
- **Pre-auth stream pool:** Accepted DHT streams from paired keys wait in a bounded FIFO pool (`P2P_PRE_AUTH_DEADLINE_MS=10000`, `P2P_PRE_AUTH_MAX_PER_PEER=32`, `P2P_PRE_AUTH_MAX_STREAMS=128`) until their first authenticated data byte arrives, preventing silent/replayed handshakes from consuming `P2P_MAX_STREAMS_PER_PEER` (default `32`) or proxy sockets.

---

## 2. HTTP & WebSocket Proxy Policy

Paired clients never hold a persistent gateway credential. For each request or WebSocket upgrade, `src/server.mjs` validates the request, mints a single-use upstream gateway ticket via the ticket relay, injects it upstream, and relays the response.

### Path & Header Sanitization
- Requests with `Origin` or `Sec-Fetch-Site` headers → **`403 Forbidden`**.
- Requests nominating protected headers (`content-length`, `transfer-encoding`, `host`, `content-type`) in `Connection` → **`400 Bad Request`**.
- Request targets must start with `/api/` (or match the exact relay-local endpoints `/_hermes-p2p/v1/keepalive` for HTTP `GET`, `/_hermes-p2p/v1/forward/policy` for HTTP `GET`, or `/_hermes-p2p/v1/tcp/<port>` for HTTP `Upgrade: hermes-p2p-tcp`, documented below), must not contain `//` prefix, `\`, `://`, `#`, control characters, or `.`/`..`/encoded-slash path segments → **`403 Forbidden`** (or `400` on invalid percent-encoding).
- Duplicate `?profile=` query parameters → **`400 Bad Request`**.
- Stripped before forwarding: `x-hermes-gateway-ticket`, `x-hermes-session-token`, `x-hermes-p2p-forward-ports`, `authorization`, `cookie`, `forwarded`, `x-forwarded-*`, `expect`, `keep-alive`, `te`, `proxy-connection`, `trailer`, RFC 9110 §7.6.1 hop-by-hop headers nominated in `Connection`, and the `?token=` query parameter (other query parameters are preserved).

### Route → Ticket Grant Table

| Transport | Method / Path | Ticket `purpose` | Ticket `profile` |
|---|---|---|---|
| REST | `POST /api/profiles` | `native-profile-create` | `null` |
| REST | `/api/profiles/` collection suffixes (`active`, `import`, `sessions`, `sessions/pull-requests`, `projects` + `/tree`) | `native-http` | `?profile=` (excluding `current`) |
| REST | `GET /api/profiles/sessions/sidebar` | `native-http` | `?recents_profile=` (excluding `current`) |
| REST | `PATCH` or `DELETE /api/profiles/<name>` | `native-profile-registry` | decoded `<name>` |
| REST | `/api/profiles/<name>/...` (other methods/subpaths) | `native-http` | decoded `<name>` |
| REST | All other `/api/*` routes | `native-http` | `?profile=` or JSON `body.profile` |
| WS | `/api/ws`, `/api/audio/speak-stream`, `/api/audio/transcribe-stream` | `interactive` | **omitted** (host-scoped; injected as `Sec-WebSocket-Protocol: hermes-gateway-ticket.<tok>`) |
| WS | `/api/plugins/...` | `native-http` | `?profile=` (injected as `x-hermes-gateway-ticket`) |
| WS | `/api/display/ws` | *(none — passthrough)* | *(none; strips `?token=`)* |
| WS | Any other path | *(rejected `403`)* | — |

### JSON `body.profile` Inspection & Streaming Uploads
- When a `native-http` request has no URL profile and a JSON (or empty) `Content-Type` on a route not in `SKIP_JSON_BODY_INSPECT_PATHS` (`image-upload`, `files/upload`, `audio/transcribe`, `ops/transfer/chunk`), `server.mjs` buffers up to `P2P_MAX_JSON_BODY_BYTES` (default 10 MiB; `/api/sessions/import`: 26 MiB) within a process-wide memory budget (`P2P_MAX_TOTAL_BUFFERED_BYTES=96 MiB`, charged at 3×) to inspect `body.profile`.
- Non-buffered streaming uploads use a dedicated per-request upstream connection with `Expect: 100-continue` (fallback `P2P_CONTINUE_FALLBACK_MS=5000`), relaying pre-body and mid-body gateway rejections cleanly with `Connection: close`.

### Relay-Local Keepalive Endpoint (Additive v1 Extension, Optional)
Clients using HyperDHT `reusableSocket` may open one long-lived keepalive stream per connected gateway to keep the punched UDX socket and cached `SocketRoutes` entry from closing during idle gaps (HyperDHT's `LINGER_TIME` closes idle punched sockets after 3 s) and to keep NAT / carrier-grade NAT UDP mappings fresh.

- **Endpoint:** `GET /_hermes-p2p/v1/keepalive` (exact path, no query string, no trailing slash). The `/_hermes-p2p/v1/` prefix is reserved for relay-local endpoints and can never collide with proxied Hermes `/api/*` routes.
- **Admission & request rules:**
  - Admitted (allowlisted) peers only (enforced at the HyperDHT Noise/firewall layer and re-checked in the HTTP layer).
  - Handled directly by `src/server.mjs` before any ticket mint or upstream connection — never contacts the ticketer or upstream Hermes gateway, and remains available even if the ticketer or gateway is down.
  - Same origin/framing validation as proxied routes (`Origin` / `Sec-Fetch-Site` → `403 Forbidden`; protected headers nominated in `Connection` → `400 Bad Request`; WebSocket `Upgrade` → `403 Forbidden`).
  - Method must be `GET` (other methods → `405 Method Not Allowed`).
  - No query string (`400 Bad Request`) and **no request body** (`Transfer-Encoding` or non-zero `Content-Length` → `400 Bad Request`; absent body or `Content-Length: 0` accepted).
- **Response:**
  - Status: `200 OK`
  - Headers: `Content-Type: text/plain`, `Cache-Control: no-store`, `Connection: close`, and `Transfer-Encoding: chunked` on HTTP/1.1.
  - Body: immediately writes a short LF-terminated heartbeat line (`ok\n`), then writes `ok\n` every `P2P_KEEPALIVE_INTERVAL_MS` (default `15000` ms / 15 s; env-tunable, clamped to `100`–`min(60000, P2P_HALF_CLOSE_IDLE_MS - 1000)` ms, i.e., `29000` ms with the default `30000` ms half-close idle timeout) until the client closes, the stream is replaced, the peer is revoked, or the server shuts down. Clients should treat any received heartbeat line/bytes on the `200 text/plain` stream as liveness, keep the stream open (not half-closed) while reading, and never pipeline additional requests on the keepalive stream (any pipelined requests after a keepalive on the same stream are discarded).
- **Limits & teardown:**
  - **Per-peer concurrency cap:** at most `P2P_KEEPALIVE_MAX_PER_PEER` concurrent keepalives per peer (default `2`, bounded `1`–`2`). Opening a new keepalive beyond the cap replaces the **oldest** keepalive for that peer; the server stops heartbeats on the replaced stream and ends it gracefully with chunked EOF (`0\r\n\r\n` + FIN, with a bounded fallback abort of `min(P2P_LINGER_CLOSE_MS, 2000)` ms for unresponsive peers) so live `reusableSocket` clients do not receive `ECONNRESET` or evict their cached route. Clients should normally hold 1 keepalive per gateway (briefly 2 during make-before-break rotation).
  - **Stream quota & status:** every active keepalive counts toward `P2P_MAX_STREAMS_PER_PEER` and `connections` in `status.json`, and is reported separately as `keepalives` in `status.json` and `hermes-p2p status`.
  - **Revocation & shutdown:** peer revocation (unpair / `revoked.txt` / fail-closed auth) and server shutdown destroy active keepalive streams immediately via the existing stream teardown path.
- **Old-server compatibility & client fallback:**
  - Older `hermes-p2p` servers (e.g., `v1.0.0-rc.4` and earlier) reject all non-`/api/` paths before ticket minting and return **`403 Forbidden`** (`Content-Type: text/plain; charset=utf-8`, body `Forbidden\n`, `Connection: close`) for `GET /_hermes-p2p/v1/keepalive`. Supporting servers may also return `403` for forbidden headers (`Origin` / `Sec-Fetch-Site`) or a transient revocation race, `400` for malformed requests, `405` for non-`GET` methods, and `503` during shutdown.
  - Clients MUST treat `403`, `404`, or `405` on `GET /_hermes-p2p/v1/keepalive` as "keepalive unavailable for this session": stop requesting keepalive for the current session (do not retry in a tight loop and do **not** change client admission/pairing state — revoked peers are normally rejected at the HyperDHT firewall before HTTP and have active streams torn down) and fall back cleanly to normal on-demand REST/WS streams. Treat `503` as transient unavailability (retry with backoff) and `400` as a client request bug (do not retry unchanged).

### Relay-Local TCP Forwarding Endpoint (Additive v1 Extension, Optional)
Paired clients may tunnel raw loopback TCP connections (for example, localhost dev servers with HTTP/1.1 keep-alive and WebSocket/HMR) over ordinary promoted streams on the gateway's existing HyperDHT route without minting gateway tickets or opening host ports.

- **Request:**
  ```http
  GET /_hermes-p2p/v1/tcp/<port> HTTP/1.1
  Host: <host>
  Connection: Upgrade
  Upgrade: hermes-p2p-tcp
  ```
  - `<port>` MUST be a canonical decimal integer in `1..65535` (no leading zeros, no query string, no trailing slash, no hostname/IP).
  - Same `Origin` / `Sec-Fetch-Site` (`403`) and protected `Connection` header (`400`) checks as proxied routes.
  - No `Content-Length` or `Transfer-Encoding` headers, and **request-smuggling guard:** any bytes pipelined after the upgrade request head (`\r\n\r\n`) before the server sends `101` are rejected immediately with `400` (`bad_request`) and never forwarded upstream.
  - Non-upgrade HTTP requests to `/_hermes-p2p/v1/tcp/...` discard any pipelined requests on the same stream and return `426 Upgrade Required` (`upgrade_required`).
- **Admission & upstream connect:**
  - Admitted (allowlisted) peers only; never mints a gateway ticket and never proxies through the Hermes API.
  - Connects to literal `127.0.0.1:<port>` (no DNS), falling back once to literal `::1:<port>` on `ECONNREFUSED` within the shared connect deadline (`P2P_FORWARD_CONNECT_TIMEOUT_MS`, default `5000` ms).
  - Dev-server connect failures NEVER feed `noteLoopbackResult` (gateway loopback watchdog is unaffected).
- **Success response** (sent only after the loopback TCP connect succeeds):
  ```http
  HTTP/1.1 101 Switching Protocols
  Connection: Upgrade
  Upgrade: hermes-p2p-tcp
  X-Hermes-P2P-Forward: 1
  ```
  Immediately after `\r\n\r\n`, the stream carries raw bidirectional TCP bytes via `pumpBidirectional`.
- **Marker & error responses:** every reply on `/_hermes-p2p/v1/tcp/...` from a supporting server carries `X-Hermes-P2P-Forward: 1`. Error responses include `Content-Type: application/json; charset=utf-8`, `Cache-Control: no-store`, `Connection: close`, and a JSON body `{"code":"<code>"}\n`:

  | HTTP Status | JSON `code` | Meaning |
  |---|---|---|
  | `403` | `disabled` | Forwarding is disabled (`P2P_FORWARD=off` or invalid `P2P_FORWARD` / `P2P_FORWARD_PORTS`). |
  | `403` | `port_not_allowed` | Port is in the non-overridable hard denylist or outside the configured allowlist. |
  | `403` | `forbidden` | Peer is not currently allowed (revocation race). |
  | `502` | `connect_refused` | Nothing listening on `127.0.0.1:<port>` (or `::1:<port>` fallback) or immediate connect failure. |
  | `504` | `connect_timeout` | Loopback connect exceeded `P2P_FORWARD_CONNECT_TIMEOUT_MS` (default `5000` ms). |
  | `429` | `busy` | Per-peer or global forwarded-stream cap reached (including pending opens). |
  | `503` | `unavailable` | Ticketer `api_port` is currently unknown (`null`, fail-closed) or server is shutting down. |
  | `400` | `bad_request` | Invalid port/path/query, wrong `Upgrade` protocol, `Content-Length`/`Transfer-Encoding` present, or pipelined bytes before `101`. |
  | `405` | `method_not_allowed` | Non-`GET` method on upgrade (`Allow: GET`). |
  | `426` | `upgrade_required` | Missing `Connection: Upgrade` or non-upgrade request (`Upgrade: hermes-p2p-tcp`). |

- **Policy, hard denylist & limits:**
  - Enabled by default (`P2P_FORWARD=off` disables). Default allowlist: `1313,3000-3299,4000-4999,5000-5199,5500-5599,6006,7860,8000-8099,8501,8888-8890`, overridable via `P2P_FORWARD_PORTS` (invalid syntax disables forwarding with a warning while leaving gateway proxying unaffected).
  - Non-overridable hard denylist: `< 1024`, live ticketer `api_port` (plus immediate teardown of any pending/active tunnel colliding with a newly reported `api_port`), Hermes loopback services (`8642`–`8646`, `9119`, `9120`, `18434`), CDP / Node inspector (`9222`–`9229`), Ollama (`11434`), DB/admin daemons (`1080`, `2375`–`2376`, `2379`–`2380`, `3306`, `3389`, `5432`, `5900`–`5909`, `6000`–`6005`, `6007`–`6009`, `6379`, `6443`, `9200`, `9300`, `10250`, `11211`, `27017`), and `hermes-p2p`'s own ports (`49737` + bound DHT port).
  - Concurrency caps (counting both pending opens and active tunnels): per-peer `P2P_FORWARD_MAX_PER_PEER` (default `12`, clamped to `<= max(1, P2P_MAX_STREAMS_PER_PEER - 4)` so `/api/ws`, keepalive, and REST keep headroom), global `P2P_FORWARD_MAX_GLOBAL` (default `64`, clamped `1`–`1024`).
  - Timeouts & lifecycle: connect timeout `P2P_FORWARD_CONNECT_TIMEOUT_MS` (default `5000` ms); active idle timeout `P2P_FORWARD_IDLE_TIMEOUT_MS` (default `900000` ms / 15 min, resetting on data in either direction); no cumulative byte cap; registered in the peer cancel set so revocation and shutdown tear down pending and active tunnels immediately.
- **Policy discovery endpoint (`GET /_hermes-p2p/v1/forward/policy`):**
  - Exact path only (wrong path such as a trailing slash or subpath → generic `403 Forbidden` without the marker). Every reply on `/_hermes-p2p/v1/forward/policy` carries `X-Hermes-P2P-Forward: 1` and a JSON body (`{"code":"..."}` on errors): query string, request body (`Transfer-Encoding` or non-zero `Content-Length`), or protected `Connection` headers → `400` (`bad_request`); forbidden headers (`Origin`, `Sec-Fetch-Site`, or `Upgrade` with or without `Connection: Upgrade`) or disallowed peer → `403` (`forbidden`); non-`GET` method → `405` (`method_not_allowed`, `Allow: GET`); server shutting down → `503` (`unavailable`). Never contacts the ticketer or upstream gateway.
  - Returns `200 OK` with `X-Hermes-P2P-Forward: 1`, `Content-Type: application/json; charset=utf-8`, `Cache-Control: no-store`, `Connection: close`, and JSON body:
    ```json
    {"enabled":true,"allow_ranges":[[1313,1313],[3000,3299],...],"ports_spec":"1313,3000-3299,...","hard_deny_ranges":[[1,1023],...]}
    ```
    When disabled (`P2P_FORWARD=off` or invalid config), `enabled` is `false`, `allow_ranges` is `[]`, and `ports_spec` is `null`. `hard_deny_ranges` is the static list; the live ticketer `api_port`, `49737`, and the bound DHT port are also refused at connect time (`403` `port_not_allowed`).
- **Old-server compatibility:** servers prior to `v1.0.0-rc.6` reject `/_hermes-p2p/v1/tcp/<port>` with a plain `403 Forbidden` **without** `X-Hermes-P2P-Forward: 1`. Clients MUST map an authenticated `403` or `404` lacking `X-Hermes-P2P-Forward: 1` to "This gateway's P2P server is too old for dev-server preview; upgrade hermes-p2p". (Servers without `/_hermes-p2p/v1/forward/policy` return `403`/`404` on that path as well.)

---

## 3. Ticket Broker IPC Protocol (Protocol 1)

`src/ticket-relay.mjs` listens on `HERMES_P2P_TICKET_SOCK` (default `/run/hermes-p2p/tickets.sock`, `--socket-mode 0600|0660`) and bridges each accepted Unix-socket connection 1:1 to `hermes gateway tickets --serve --json` using UTF-8 newline-delimited JSON (request cap `16 KiB`, response cap `64 KiB`).

- **Startup hello:**
  ```json
  {"type":"hello","protocol":1,"endpoint":{"api_origin":"http://127.0.0.1:<port>","instance_id":"..."}}
  ```
  `server.mjs` accepts only `protocol === 1` and strictly validates `api_origin` is loopback (`127.0.0.1` or `::1`, `http:`, valid port, no credentials/path/query/fragment).
- **Ticket request / response:**
  ```json
  {"id":"1","purpose":"native-http","profile":"work"}
  {"id":"1","ok":true,"ticket":"<urlsafe-token>","expires_in":30}
  ```
- **Error mapping:** `profile_not_served` / `unknown_profile` / `profile_scope_mismatch` → HTTP `403`; `invalid_request` / `unsupported_purpose` → HTTP `400`; `ticket_unavailable` / `stale_instance` / `ticketer_exited` / `ticket_timeout` → single retry on a fresh relay generation before returning HTTP `503`. All untrusted error/reason codes and child stderr lines are mapped to an allow-list before logging or writing `status.json`.

---

## 4. Invite Protocol v1 (Normative Appendix A)

Canonical cross-language test vectors live in [`test/p2p-invite-vectors.json`](../test/p2p-invite-vectors.json) (61 vectors: 3 valid, 2 decode-only valid, 56 invalid; SHA-256 `86d579a9b80e53f45044371e75d48ca54b94db979078ed8abbae18cb1781c6a1`).

### Key Derivation (HKDF-SHA256)
From a random 32-byte invite secret `t` with salt `"hermes-p2p-invite-v1"`:
- `listener_seed = HKDF-SHA256(t, salt, info="keypair", L=32)` → Ed25519 keypair (`listener_public_key`)
- `auth          = HKDF-SHA256(t, salt, info="auth",    L=32)` → `auth_sha256 = SHA-256(auth)` (plaintext `t` and `auth` **never** touch disk)
- `id            = hex(HKDF-SHA256(t, salt, info="id", L=16))` (32 lowercase hex chars)

### Code Framing
```
hermes-p2p-v1:<base64url_nopad(utf8(compact_json))>.<base64url_nopad(sha256("hermes-p2p-v1:" + body)[0..4])>
```
Payload object:
```json
{"v":1,"s":"<64-lower-hex-server-pk>","t":"<43-char-b64url-secret>","e":1767226200,"n":"optional-hint","b":["optional:49737"]}
```

### Normative Parsing & Error Precedence
1. **Outer string:** ASCII only (`0x00`–`0x7F`; non-ASCII → `bad_encoding`), raw length ≤ `4096` (`too_long`), strip ASCII whitespace `[ \t\r\n\v\f]+`, verify prefix `hermes-p2p-v1:` (`bad_prefix`), separator `.` + 6-char base64url checksum (`bad_format`), constant-time checksum match (`bad_checksum`), canonical unpadded base64url + strict UTF-8 without BOM (`bad_encoding`).
2. **Strict RFC 8259 JSON (`bad_json`):** Rejects leading BOM, `NaN`/`Infinity`, non-finite numbers, integers outside IEEE-754 finite double range outside top-level `v`/`e`, lone UTF-16 surrogates, nesting > 32.
3. **Duplicate keys (`duplicate_key`):** Rejected at any depth; takes precedence over root type and schema checks, while `bad_json` takes precedence over `duplicate_key`.
4. **Schema:** Root must be JSON object (`bad_json`), `v` strict integer literal (`bad_field` if missing/float; `unsupported_version` if integer ≠ 1, checked before other fields), `s` 64 lowercase hex, `t` 43-char canonical base64url (32 bytes), `e` strict safe integer in `1..2^53-1`, optional `n` 1–64 printable Unicode scalars, optional `b` 1–8 valid `host:port` / `ipv4@host:port` entries (`bad_field`).
5. **Printable text rule (`n` and device labels):** Rejects Unicode categories `Cc`, `Cf`, `Cs`, `Co`, `Cn`, `Zl`, `Zp`, and non-ASCII `Zs` (allowing ASCII space `U+0020`). Readers of persisted `redeemed/*.json` degrade unrecognized stored labels to `""` to tolerate cross-runtime ICU/Unicode `Cn` drift while keeping key validation strict.

### Redemption Wire Exchange
1. Client connects over HyperDHT to `listener_public_key` using its persistent device keypair.
2. Client sends one JSON line (≤ 1024 bytes, terminated by `\n`, no trailing bytes, 10 s deadline):
   ```json
   {"v":1,"s":"<server-pk>","auth":"<43-char-b64url-auth>"}
   ```
3. Server verifies `s`, constant-time `sha256(auth) === auth_sha256`, peer not equal to server key, peer not revoked, and fresh auth stores healthy, then commits atomically via `link(2)` into `redeemed/<id>.json` (`EEXIST` → `used`).
4. Server immediately reloads `effectiveAuth` synchronously and replies:
   - Success: `{"ok":true,"label":"<label>"}\n`
   - Failure: `{"ok":false,"error":"bad_request|invalid|expired|used|revoked|busy"}\n`
   Failed attempts never burn the invite.

---

## 5. Pairing Link & QR Envelope (v1 — Normative)

Canonical cross-language test vectors live in [`test/p2p-pairing-link-vectors.json`](../test/p2p-pairing-link-vectors.json) (SHA-256 `9871d43d643f0f2b8b034c636d994df6dec82f2cbc751abc71d83adad029ad39`).

### Canonical Writer Format
Writers emit the exact lowercase URI with an empty path and the Invite Protocol v1 code verbatim (its alphabet `A-Za-z0-9-_.:` is legal in a URI query without percent-encoding):

```text
hermes-p2p://pair?code=<invite>
```

There is no link-level version parameter: the inner invite carries its own version (`hermes-p2p-v1:`), and an incompatible future link envelope MUST use a new host.

### Grammar & Reader Normalization
Two normative entry points exist:
- **General pairing input parser** (in-app scanner, paste, image import): accepts a `hermes-p2p://pair` link (`from_link: true`) OR a raw `hermes-p2p-v1:` invite code (`from_link: false`).
- **Link-only parser** (OS custom-scheme deep-link handlers): accepts only a `hermes-p2p://pair` link (`from_link: true`); raw `hermes-p2p-v1:` codes are rejected as `not_hermes`.

### Error Classes & Normative Precedence
All parser errors map to one of five closed error classes. Error messages MUST be fixed strings and MUST NEVER echo the input or invite secret:

| Error Class | Meaning |
|---|---|
| `not_hermes` | Empty input, non-`hermes-p2p:` scheme (and not a `hermes-p2p-v1:` raw code in the general parser), or raw code passed to the link-only parser. |
| `too_long` | Input exceeds the pre-parse cap of **16,384 UTF-8 bytes** (16 KiB) after trimming outer ASCII whitespace. |
| `malformed_link` | Any syntax violation on a `hermes-p2p:` URI: non-ASCII, control characters, embedded whitespace, `#fragment` (including empty `#`), opaque form (`hermes-p2p:pair`) or missing `//`, userinfo (`@`), port (`:`), invalid host syntax, extra path beyond empty or single `/`, missing/empty/valueless/duplicate `code`, percent-encoded `code` key (`%63ode`), empty query segment or key, literal `+`, malformed `%` escape, or percent-encoded non-ASCII/control/whitespace inside `code`. |
| `unsupported_link` | An otherwise syntactically well-formed `hermes-p2p://<host>[/]?...&code=<printable-ascii>` URI whose ASCII-lowercased host is valid hostname syntax other than `pair` (clients advise updating the app). |
| `invite:<class>` | Inner Invite Protocol v1 failure where `<class>` is the Appendix A error class (`bad_prefix`, `bad_format`, `bad_checksum`, `bad_encoding`, `bad_json`, `duplicate_key`, `unsupported_version`, `bad_field`, `too_long`). |

Strict evaluation order (total precedence: `not_hermes` / `too_long` → `malformed_link` → `unsupported_link` → `invite:<class>`):
1. **Outer trim:** Strip leading and trailing ASCII whitespace (`0x09`–`0x0D`, `0x20`, i.e., `[ \t\r\n\v\f]`; non-ASCII whitespace such as `U+00A0` NBSP, `U+3000`, and `U+FEFF` BOM MUST NOT be trimmed). If empty → `not_hermes`.
2. **Pre-parse cap:** If UTF-8 byte length of the trimmed string exceeds `16384` → `too_long`.
3. **Dispatch:**
   - If the trimmed string starts with ASCII case-insensitive `hermes-p2p:` → continue to step 4 (link parsing).
   - Else if using the general input parser AND the trimmed string starts with exact lowercase `hermes-p2p-v1:` → validate directly with Invite Protocol v1 (step 8) with `from_link = false` and `canonical_code` equal to the ASCII-whitespace-stripped invite code.
   - Else → `not_hermes`.
4. **Character set & fragment (`malformed_link`):** Every byte in the trimmed link MUST be printable non-space ASCII (`0x21`–`0x7E`, rejecting non-ASCII, controls, `0x7F` DEL, and embedded whitespace), and `#` MUST NOT appear anywhere (even a trailing empty `#`) → else `malformed_link`.
5. **Authority & path (`malformed_link`):** After the 11-byte `hermes-p2p:` scheme, `//` is mandatory (opaque `hermes-p2p:pair` and single-slash forms → `malformed_link`). Split at the first `?` into `authority_and_path` and optional `query`, then split `authority_and_path` at the first `/` into `authority` and `path`. `authority` MUST be 1–253 ASCII bytes without `@` (userinfo) or `:` (port), composed of `.`-separated labels of 1–63 bytes each matching `^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$` (rejecting underscores, leading/trailing hyphens, empty labels, and IPv6 bracket literals), and `path` MUST be empty `""` or `"/"` (rejecting `"//"` and any subpath) → else `malformed_link`.
6. **Query syntax & `code` parameter (`malformed_link` — runs BEFORE host dispatch):** `query` MUST be present and non-empty (`malformed_link`). Split on `&`; every segment MUST be non-empty (rejecting leading `&`, `&&`, and trailing `&`) and split at its first `=` into a non-empty `raw_key` and optional `raw_val`. Both `raw_key` and `raw_val` MUST reject literal `+` and malformed `%` escapes (anything not followed by two ASCII hex digits `[0-9A-Fa-f]`). Percent-decode `raw_key` once as raw bytes:
   - If `raw_key === "code"` (exact lowercase literal): `raw_val` MUST be present and non-empty, and `code` MUST appear at most once (duplicates → `malformed_link`). Percent-decode `raw_val` **exactly once** (`%3A`/`%3a`, `%2B`/`%2b`, etc. accepted); every decoded byte MUST be printable non-space ASCII (`0x21`–`0x7E`, rejecting percent-encoded non-ASCII, controls, `0x7F` DEL, and whitespace).
   - Otherwise: if the decoded key bytes equal ASCII `code` (e.g., `%63ode`, whether alone, valueless, or alongside a literal `code`) → `malformed_link`. All other syntactically valid unknown parameters (including uppercase `CODE`, empty values, `=` inside values, and arbitrary raw byte `%XX` escapes such as `%FF` or `%00` without UTF-8 validation) are **ignored** (clients MUST NOT act on them).
   - Exactly one literal `code` parameter MUST have been parsed → else `malformed_link`.
7. **Host dispatch (`unsupported_link`):** ASCII-lowercase `authority`. Only after steps 4–6 succeed: if the host is not `pair` → `unsupported_link` (runs BEFORE inner invite validation so future envelopes on new hosts report `unsupported_link` rather than `invite:*`).
8. **Inner invite validation (`invite:<class>`):** Pass the single-decoded `code` (or trimmed raw invite) to the normative Invite Protocol v1 parser (Appendix A: 4096-byte cap, checksum, strict JSON, schema). Any Appendix A error `<class>` maps to `invite:<class>`.

### QR Code Envelope & Capacity
- **Payload:** The QR symbol encodes the canonical link `hermes-p2p://pair?code=<invite>` in **Byte mode** (UTF-8 / ASCII bytes).
- **Encoding policy:** Choose the smallest QR Code Model 2 version (1–40) that fits the link at Error Correction Level **L**, then boost error correction (`M`, `Q`, `H`) within that same version when spare capacity allows (`boostEcl`).
- **Quiet zone:** Standard **4-module** light quiet zone on all four sides.
- **Capacity bound:** QR Code Model 2 Version 40 ECC-L holds at most **2,953 bytes** in Byte mode (`23`-byte link prefix + up to `2,930`-byte invite code). Because Invite Protocol v1 allows codes up to `4,096` bytes (e.g., long custom bootstrap lists), valid invites whose pairing link exceeds `2,953` bytes cannot be encoded as a single QR symbol; writers MUST print a note and fall back to the text invite code rather than failing invite creation or emitting an animated/multi-part QR.
- **Security note:** Custom URL schemes (`hermes-p2p://`) are not cryptographically bound to a single app on mobile/desktop operating systems; any locally installed app can register the same scheme. Pairing links carry a live single-use bearer credential, so clients MUST never auto-redeem on link open, and operators should prefer scanning via the in-app scanner rather than the OS camera app (see [`SECURITY.md`](../SECURITY.md)).
