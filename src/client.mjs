#!/usr/bin/env node
// hermes-p2p client: local 127.0.0.1 TCP bridge to a hermes-p2p server over HyperDHT.
//
// Usage:
//   node client.mjs --key [--state DIR]
//   node client.mjs <server-public-key> [--port 8765] [--state DIR] [--bootstrap host:port,...] [--token-file FILE]
//
// Point Hermes Native at   ws://127.0.0.1:8765/api/ws   (mode "remote",
// credential kind "ticket", token: the per-run bearer token printed at startup
// or loaded from --token-file).
//
// Security: Each run requires the local bearer token on EVERY incoming local
// HTTP request and WebSocket upgrade (via `x-hermes-gateway-ticket` header or
// `Sec-WebSocket-Protocol: hermes-gateway-ticket.<tok>`), verified in constant
// time and stripped before forwarding over HyperDHT. A loopback Host header is
// also required on every request to block DNS rebinding. HTTP/1.1 framing is
// tracked per connection so keep-alive, pipelined, and mid-connection upgrade
// requests cannot bypass validation or leak the local bridge token upstream.

import fs from 'node:fs'
import os from 'node:os'
import net from 'node:net'
import path from 'node:path'
import crypto from 'node:crypto'
import DHT from 'hyperdht'
import b4a from 'b4a'

const DEFAULT_BOOTSTRAP = [
  '88.99.3.86@node1.hyperdht.org:49737',
  '142.93.90.113@node2.hyperdht.org:49737',
  '138.68.147.8@node3.hyperdht.org:49737'
]

const MAX_HEAD_BYTES = 16384
const MAX_RESP_HEAD_BYTES = 65536
const MAX_CHUNK_LINE_BYTES = 4096
const CONNECT_TIMEOUT_MS = 15000
const IPV4_RE = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/
const HOST_RE = /^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$/
const REQ_LINE_RE = /^([!#$%&'*+\-.^_`|~0-9A-Za-z]+) ([^\s\x00-\x1f\x7f]+) HTTP\/(1\.[01])$/
const HEADER_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/
const FORBIDDEN_REQ_TRAILERS = new Set([
  'x-hermes-gateway-ticket',
  'sec-websocket-protocol',
  'host',
  'content-length',
  'transfer-encoding',
  'upgrade',
  'connection'
])
const RESP_STATUS_RE = /^HTTP\/1\.[01] (\d{3})(?: [^\r\n]*)?$/
const CHUNK_SIZE_RE = /^([0-9a-fA-F]{1,16})[ \t]*(?:;[^\r\n]*)?$/
const EMPTY_BUF = Buffer.alloc(0)

const args = process.argv.slice(2)
function argValue (name) {
  const i = args.indexOf(name)
  return i >= 0 && i + 1 < args.length ? args[i + 1] : null
}

const log = (...a) => console.log(new Date().toISOString(), ...a)
const warn = (...a) => console.error(new Date().toISOString(), 'WARN:', ...a)

if (args.includes('-h') || args.includes('--help')) {
  console.log('Usage:')
  console.log('  node client.mjs --key [--state DIR]')
  console.log('  node client.mjs <server-public-key> [--port 8765] [--state DIR] [--bootstrap host:port,...] [--token-file FILE]')
  process.exit(0)
}

function parseBootstrapSpec (spec) {
  if (!spec || /[\s\x00-\x1f\x7f]/.test(spec)) {
    throw new Error(`invalid bootstrap node: ${JSON.stringify(spec)}`)
  }
  const colon = spec.lastIndexOf(':')
  if (colon <= 0 || colon === spec.length - 1) {
    throw new Error(`bootstrap node must be host:port (got ${JSON.stringify(spec)})`)
  }
  const hostPart = spec.slice(0, colon)
  const portStr = spec.slice(colon + 1)
  if (!/^\d{1,5}$/.test(portStr)) {
    throw new Error(`invalid bootstrap port in ${JSON.stringify(spec)}`)
  }
  const port = Number(portStr)
  if (port < 1 || port > 65535) {
    throw new Error(`bootstrap port out of range in ${JSON.stringify(spec)}`)
  }
  if (hostPart.includes('@')) {
    const parts = hostPart.split('@')
    if (parts.length !== 2 || !IPV4_RE.test(parts[0]) || !HOST_RE.test(parts[1])) {
      throw new Error(`invalid ip@host bootstrap node: ${JSON.stringify(spec)}`)
    }
    return spec
  }
  if (!IPV4_RE.test(hostPart) && !HOST_RE.test(hostPart)) {
    throw new Error(`invalid bootstrap host in ${JSON.stringify(spec)}`)
  }
  return spec
}

const stateDir = path.resolve(
  argValue('--state') || process.env.HERMES_P2P_STATE || path.join(os.homedir(), '.hermes-p2p-client')
)

// ---------- hardened identity storage (D10: O_EXCL 0600 seed, 0700 dir) ----------
function ensureAndLoadClientKeyPair () {
  if (!fs.existsSync(stateDir)) {
    fs.mkdirSync(stateDir, { recursive: true, mode: 0o700 })
    fs.chmodSync(stateDir, 0o700)
  }
  const dirSt = fs.lstatSync(stateDir)
  if (dirSt.isSymbolicLink() || !dirSt.isDirectory()) {
    console.error(`client: state path ${stateDir} must be a real directory (not a symlink)`)
    process.exit(1)
  }
  if ((dirSt.mode & 0o077) !== 0) {
    console.error(`client: state directory ${stateDir} has loose permissions (${(dirSt.mode & 0o777).toString(8).padStart(4, '0')}); run: chmod 0700 ${stateDir}`)
    process.exit(1)
  }

  const seedFile = path.join(stateDir, 'client.seed')
  try {
    const fd = fs.openSync(seedFile, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600)
    try {
      const hex = crypto.randomBytes(32).toString('hex') + '\n'
      fs.writeSync(fd, hex)
      fs.fsyncSync(fd)
      fs.fchmodSync(fd, 0o600)
    } finally {
      fs.closeSync(fd)
    }
  } catch (e) {
    if (e.code !== 'EEXIST') {
      console.error(`client: could not create ${seedFile}: ${e.code || e.message}`)
      process.exit(1)
    }
  }

  const st = fs.lstatSync(seedFile)
  if (st.isSymbolicLink() || !st.isFile()) {
    console.error(`client: ${seedFile} must be a regular file (not a symlink)`)
    process.exit(1)
  }
  if ((st.mode & 0o777) !== 0o600) {
    console.error(`client: ${seedFile} has mode ${(st.mode & 0o777).toString(8).padStart(4, '0')}, expected 0600; run: chmod 0600 ${seedFile}`)
    process.exit(1)
  }
  if (st.size > 128) {
    console.error(`client: ${seedFile} is malformed (unexpected size)`)
    process.exit(1)
  }
  const fd = fs.openSync(seedFile, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW)
  let raw
  try {
    const fst = fs.fstatSync(fd)
    if (!fst.isFile() || (fst.mode & 0o777) !== 0o600 || fst.size > 128) {
      console.error(`client: ${seedFile} failed post-open validation`)
      process.exit(1)
    }
    raw = fs.readFileSync(fd, 'utf8')
  } finally {
    fs.closeSync(fd)
  }
  if (!/^[0-9a-f]{64}\n?$/.test(raw)) {
    console.error(`client: ${seedFile} is corrupt (expected 64 lowercase hex chars); refusing to overwrite`)
    process.exit(1)
  }
  const seedBuf = b4a.from(raw.slice(0, 64), 'hex')
  const kp = DHT.keyPair(seedBuf)
  seedBuf.fill(0)
  return kp
}

const keyPair = ensureAndLoadClientKeyPair()
const clientPubHex = b4a.toString(keyPair.publicKey, 'hex')

if (args.includes('--key')) {
  console.log(clientPubHex)
  process.exit(0)
}

// Parse positional <server-public-key> (skipping flag values)
const FLAGS_WITH_VALUE = new Set(['--port', '--state', '--bootstrap', '--token-file'])
let serverKeyHex = null
for (let i = 0; i < args.length; i++) {
  if (FLAGS_WITH_VALUE.has(args[i])) { i++; continue }
  if (args[i].startsWith('-')) continue
  serverKeyHex = args[i]
  break
}
if (!serverKeyHex || !/^[0-9a-f]{64}$/i.test(serverKeyHex)) {
  console.error('usage: node client.mjs <server-public-key> [--port 8765] [--state DIR] [--bootstrap host:port,...] [--token-file FILE]')
  console.error('       node client.mjs --key [--state DIR]')
  process.exit(2)
}
serverKeyHex = serverKeyHex.toLowerCase()
const serverKey = b4a.from(serverKeyHex, 'hex')

const portArg = argValue('--port')
const listenPort = portArg !== null ? Number(portArg) : 8765
if (!Number.isInteger(listenPort) || listenPort < 0 || listenPort > 65535) {
  console.error('client: invalid --port value')
  process.exit(2)
}

// Finding #16: validate --bootstrap / HERMES_P2P_BOOTSTRAP identically to server.mjs & probe.mjs.
const rawBootstrap = argValue('--bootstrap') ?? process.env.HERMES_P2P_BOOTSTRAP ?? ''
const explicitBootstrap = rawBootstrap.trim()
let bootstrapList
try {
  if (/[\x00-\x1f\x7f]/.test(rawBootstrap)) {
    throw new Error('control character in bootstrap list')
  }
  if (explicitBootstrap.length > 0) {
    const items = explicitBootstrap.split(',').map(s => s.trim())
    if (items.some(s => !s)) throw new Error('empty entry in bootstrap list')
    bootstrapList = items.map(parseBootstrapSpec)
  } else {
    bootstrapList = [...DEFAULT_BOOTSTRAP]
  }
} catch (e) {
  console.error('client: invalid bootstrap configuration:', e.message)
  process.exit(2)
}

// ---------- Per-run local bearer token (C2) ----------
function loadOrGenerateBridgeToken () {
  const tokenFileArg = argValue('--token-file')
  if (tokenFileArg !== null) {
    const tf = path.resolve(tokenFileArg)
    let raw
    try {
      const st = fs.lstatSync(tf)
      if (st.isSymbolicLink() || !st.isFile()) {
        console.error(`client: --token-file ${tf} must be a regular file (not a symlink)`)
        process.exit(2)
      }
      if ((st.mode & 0o077) !== 0) {
        console.error(`client: --token-file ${tf} has loose permissions (${(st.mode & 0o777).toString(8).padStart(4, '0')}); run: chmod 0600 ${tf}`)
        process.exit(2)
      }
      if (st.size > 4096) {
        console.error(`client: --token-file ${tf} is too large`)
        process.exit(2)
      }
      const fd = fs.openSync(tf, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW)
      try {
        const fst = fs.fstatSync(fd)
        if (!fst.isFile() || (fst.mode & 0o077) !== 0 || fst.size > 4096) {
          console.error(`client: --token-file ${tf} failed post-open validation`)
          process.exit(2)
        }
        raw = fs.readFileSync(fd, 'utf8')
      } finally {
        fs.closeSync(fd)
      }
    } catch (e) {
      console.error(`client: cannot read --token-file ${tf}: ${e.code || e.message}`)
      process.exit(2)
    }
    const tok = raw.replace(/\r?\n$/, '')
    if (!tok || tok.length < 16 || /[\s\x00-\x1f\x7f,]/.test(tok)) {
      console.error('client: --token-file must contain a single-line token of at least 16 non-whitespace ASCII characters (no commas)')
      process.exit(2)
    }
    return { token: tok, fromFile: true }
  }
  return { token: crypto.randomBytes(32).toString('hex'), fromFile: false }
}

const { token: bridgeToken, fromFile: bridgeTokenFromFile } = loadOrGenerateBridgeToken()
const bridgeTokenDigest = crypto.createHash('sha256').update(bridgeToken, 'utf8').digest()
const bridgeTokenByteLen = Buffer.byteLength(bridgeToken, 'utf8')

function verifyBridgeToken (candidate) {
  if (typeof candidate !== 'string' || candidate.length === 0) return false
  const candDigest = crypto.createHash('sha256').update(candidate, 'utf8').digest()
  return crypto.timingSafeEqual(candDigest, bridgeTokenDigest) &&
    Buffer.byteLength(candidate, 'utf8') === bridgeTokenByteLen
}

// ---------- DNS rebinding Host check + local bearer token check & strip (D10, C2) ----------
function parseAndCheckRequestHead (headStr, boundPort) {
  const lines = headStr.split('\r\n')
  if (lines.length < 2) return { ok: false, status: 400, reason: 'malformed HTTP request' }
  if (/[\r\n\x00]/.test(lines[0])) {
    return { ok: false, status: 400, reason: 'invalid HTTP request line' }
  }
  const reqMatch = REQ_LINE_RE.exec(lines[0])
  if (!reqMatch) return { ok: false, status: 400, reason: 'malformed HTTP request line' }
  const method = reqMatch[1].toUpperCase()
  if (method === 'CONNECT') {
    return { ok: false, status: 403, reason: 'CONNECT method not permitted' }
  }

  const hosts = []
  const presentedTokens = []
  const contentLengths = []
  const transferEncodings = []
  const upgradeVals = []
  const forwardedLines = [lines[0]]

  for (let i = 1; i < lines.length; i++) {
    const line = lines[i]
    if (!line) break
    if (/[\r\n\x00]/.test(line)) {
      return { ok: false, status: 400, reason: 'invalid HTTP header value' }
    }
    const colon = line.indexOf(':')
    if (colon <= 0) return { ok: false, status: 400, reason: 'malformed HTTP header' }
    const rawName = line.slice(0, colon)
    if (!HEADER_NAME_RE.test(rawName)) {
      return { ok: false, status: 400, reason: 'invalid HTTP header name' }
    }
    const name = rawName.toLowerCase()
    const rawVal = line.slice(colon + 1).trim()
    if (name === 'host') {
      hosts.push(rawVal.toLowerCase())
      forwardedLines.push(line)
      continue
    }
    if (name === 'x-hermes-gateway-ticket') {
      presentedTokens.push(rawVal)
      // Always strip local bridge token header before forwarding over DHT.
      continue
    }
    if (name === 'sec-websocket-protocol') {
      const kept = []
      for (const proto of rawVal.split(',').map(s => s.trim()).filter(Boolean)) {
        if (proto.toLowerCase().startsWith('hermes-gateway-ticket.')) {
          presentedTokens.push(proto.slice('hermes-gateway-ticket.'.length))
        } else {
          kept.push(proto)
        }
      }
      if (kept.length > 0) {
        forwardedLines.push(`${rawName}: ${kept.join(', ')}`)
      }
      continue
    }
    if (name === 'content-length') {
      for (const part of rawVal.split(',').map(s => s.trim())) {
        if (!/^\d+$/.test(part)) {
          return { ok: false, status: 400, reason: 'invalid Content-Length header' }
        }
        contentLengths.push(part)
      }
    } else if (name === 'transfer-encoding') {
      for (const part of rawVal.split(',').map(s => s.trim().toLowerCase())) {
        if (!part) return { ok: false, status: 400, reason: 'empty Transfer-Encoding token' }
        transferEncodings.push(part)
      }
    } else if (name === 'upgrade') {
      if (rawVal) upgradeVals.push(rawVal)
    }
    forwardedLines.push(line)
  }

  if (hosts.length !== 1) {
    return { ok: false, status: 403, reason: hosts.length === 0 ? 'missing Host header' : 'duplicate Host header' }
  }
  const h = hosts[0]
  const allowed = new Set([`127.0.0.1:${boundPort}`, `localhost:${boundPort}`])
  if (boundPort === 80) {
    allowed.add('127.0.0.1')
    allowed.add('localhost')
  }
  if (!allowed.has(h)) {
    return { ok: false, status: 403, reason: `rejected Host header (${h})` }
  }

  if (presentedTokens.length === 0) {
    return { ok: false, status: 401, reason: 'missing local bridge token' }
  }
  if (presentedTokens.length > 1) {
    return { ok: false, status: 401, reason: 'duplicate local bridge token' }
  }
  if (!verifyBridgeToken(presentedTokens[0])) {
    return { ok: false, status: 401, reason: 'invalid local bridge token' }
  }

  // RFC 9112 §6.3 request framing validation (block CL+TE / conflicting CL smuggling).
  if (transferEncodings.length > 0 && contentLengths.length > 0) {
    return { ok: false, status: 400, reason: 'conflicting Transfer-Encoding and Content-Length' }
  }
  let bodyKind = 'none'
  let contentLength = 0
  if (transferEncodings.length > 0) {
    const chunkedCount = transferEncodings.filter(t => t === 'chunked').length
    if (transferEncodings[transferEncodings.length - 1] !== 'chunked' || chunkedCount !== 1) {
      return { ok: false, status: 400, reason: 'unsupported Transfer-Encoding' }
    }
    bodyKind = 'chunked'
  } else if (contentLengths.length > 0) {
    const firstVal = Number(contentLengths[0])
    if (!Number.isSafeInteger(firstVal) || firstVal < 0) {
      return { ok: false, status: 400, reason: 'invalid Content-Length value' }
    }
    for (const v of contentLengths) {
      if (Number(v) !== firstVal) {
        return { ok: false, status: 400, reason: 'conflicting Content-Length headers' }
      }
    }
    bodyKind = firstVal > 0 ? 'cl' : 'none'
    contentLength = firstVal
  }

  return {
    ok: true,
    method,
    bodyKind,
    contentLength,
    isUpgrade: upgradeVals.length > 0,
    forwardedHead: forwardedLines.join('\r\n')
  }
}

function parseResponseHead (headStr) {
  const lines = headStr.split('\r\n')
  if (lines.length === 0) return { ok: false }
  const m = RESP_STATUS_RE.exec(lines[0])
  if (!m) return { ok: false }
  const status = Number(m[1])
  const transferEncodings = []
  const contentLengths = []
  for (let i = 1; i < lines.length; i++) {
    const line = lines[i]
    if (!line) break
    const colon = line.indexOf(':')
    if (colon <= 0) continue
    const name = line.slice(0, colon).trim().toLowerCase()
    const rawVal = line.slice(colon + 1).trim()
    if (name === 'transfer-encoding') {
      for (const part of rawVal.split(',').map(s => s.trim().toLowerCase()).filter(Boolean)) {
        transferEncodings.push(part)
      }
    } else if (name === 'content-length') {
      for (const part of rawVal.split(',').map(s => s.trim()).filter(Boolean)) {
        contentLengths.push(part)
      }
    }
  }
  let bodyKind = 'eof'
  let contentLength = 0
  if (transferEncodings.length > 0 && transferEncodings[transferEncodings.length - 1] === 'chunked') {
    bodyKind = 'chunked'
  } else if (contentLengths.length > 0 && contentLengths.every(v => /^\d+$/.test(v))) {
    const n = Number(contentLengths[0])
    if (Number.isSafeInteger(n) && n >= 0 && contentLengths.every(v => Number(v) === n)) {
      bodyKind = 'cl'
      contentLength = n
    }
  }
  return { ok: true, status, bodyKind, contentLength }
}

function buildHttpErrorResponse (status, reasonText) {
  const statusTexts = { 400: 'Bad Request', 401: 'Unauthorized', 403: 'Forbidden' }
  const text = statusTexts[status] || 'Bad Request'
  const body = (reasonText || text) + '\n'
  return (
    `HTTP/1.1 ${status} ${text}\r\n` +
    'Content-Type: text/plain; charset=utf-8\r\n' +
    `Content-Length: ${Buffer.byteLength(body)}\r\n` +
    'Connection: close\r\n\r\n' +
    body
  )
}

function appendBuf (existing, chunk) {
  if (!chunk || chunk.length === 0) return existing
  return existing.length === 0 ? chunk : Buffer.concat([existing, chunk])
}

// Incremental HTTP/1.1 chunked transfer-coding framer (for both requests and responses).
// Calls writeFn(slice) for each exact wire slice; returns { buf, done, paused, error }.
function stepChunked (state, buf, writeFn, isRequest = false) {
  while (buf.length > 0) {
    if (state.phase === 'size') {
      const idx = buf.indexOf('\r\n')
      if (idx === -1) {
        if (buf.length > MAX_CHUNK_LINE_BYTES) return { buf, done: false, paused: false, error: 'chunk size line too large' }
        return { buf, done: false, paused: false, error: null }
      }
      if (idx > MAX_CHUNK_LINE_BYTES) return { buf, done: false, paused: false, error: 'chunk size line too large' }
      const lineStr = buf.subarray(0, idx).toString('latin1')
      if (isRequest && /[\r\n\x00]/.test(lineStr)) {
        return { buf, done: false, paused: false, error: 'invalid chunk size line' }
      }
      const m = CHUNK_SIZE_RE.exec(lineStr)
      if (!m) return { buf, done: false, paused: false, error: 'malformed chunk size' }
      const size = Number.parseInt(m[1], 16)
      if (!Number.isSafeInteger(size) || size < 0) return { buf, done: false, paused: false, error: 'chunk size overflow' }
      const slice = buf.subarray(0, idx + 2)
      buf = buf.subarray(idx + 2)
      const ok = writeFn(slice)
      if (size === 0) {
        state.phase = 'trailers'
        state.trailerBytes = 0
      } else {
        state.phase = 'data'
        state.rem = size
      }
      if (!ok) return { buf, done: false, paused: true, error: null }
    } else if (state.phase === 'data') {
      const take = Math.min(state.rem, buf.length)
      const slice = buf.subarray(0, take)
      buf = buf.subarray(take)
      state.rem -= take
      const ok = writeFn(slice)
      if (state.rem === 0) state.phase = 'crlf'
      if (!ok) return { buf, done: false, paused: true, error: null }
    } else if (state.phase === 'crlf') {
      if (buf.length < 2) return { buf, done: false, paused: false, error: null }
      if (buf[0] !== 0x0d || buf[1] !== 0x0a) return { buf, done: false, paused: false, error: 'malformed chunk terminator' }
      const slice = buf.subarray(0, 2)
      buf = buf.subarray(2)
      const ok = writeFn(slice)
      state.phase = 'size'
      if (!ok) return { buf, done: false, paused: true, error: null }
    } else if (state.phase === 'trailers') {
      const idx = buf.indexOf('\r\n')
      if (idx === -1) {
        if (state.trailerBytes + buf.length > MAX_HEAD_BYTES) {
          return { buf, done: false, paused: false, error: 'chunked trailers too large' }
        }
        return { buf, done: false, paused: false, error: null }
      }
      state.trailerBytes += idx + 2
      if (state.trailerBytes > MAX_HEAD_BYTES) {
        return { buf, done: false, paused: false, error: 'chunked trailers too large' }
      }
      if (isRequest && idx > 0) {
        const trailerLine = buf.subarray(0, idx).toString('latin1')
        if (/[\r\n\x00]/.test(trailerLine)) {
          return { buf, done: false, paused: false, error: 'invalid HTTP trailer' }
        }
        const colon = trailerLine.indexOf(':')
        if (colon <= 0) {
          return { buf, done: false, paused: false, error: 'malformed HTTP trailer' }
        }
        const rawName = trailerLine.slice(0, colon)
        if (!HEADER_NAME_RE.test(rawName)) {
          return { buf, done: false, paused: false, error: 'invalid HTTP trailer name' }
        }
        const lower = rawName.toLowerCase()
        if (FORBIDDEN_REQ_TRAILERS.has(lower)) {
          return { buf, done: false, paused: false, error: `forbidden HTTP trailer (${lower})` }
        }
      }
      const slice = buf.subarray(0, idx + 2)
      buf = buf.subarray(idx + 2)
      const ok = writeFn(slice)
      if (idx === 0) {
        return { buf, done: true, paused: !ok, error: null }
      }
      if (!ok) return { buf, done: false, paused: true, error: null }
    }
  }
  return { buf, done: false, paused: false, error: null }
}

function diagnoseDialError (err) {
  const code = err?.code || ''
  const msg = String(err?.message || '')
  if (/PEER_CONNECTION_FAILED|ECONNRESET|NOISE|FIREWALL|ABORTED/i.test(code + ' ' + msg)) {
    return `connection rejected by server (${code || msg}) — is this device key (${clientPubHex.slice(0, 8)}…) paired in server allow.txt?`
  }
  if (/PEER_NOT_FOUND|LOOKUP|TIMEOUT|ETIMEDOUT/i.test(code + ' ' + msg)) {
    return `DHT lookup/connect timed out (${code || msg}) — check the server is running and both hosts allow outbound UDP`
  }
  return `p2p error (${code || msg})`
}

// ---------- backpressure-aware per-request HTTP/1.1 framing pump ----------
// Validates Host + local bearer token and strips the token on EVERY HTTP request
// and WebSocket upgrade on a local TCP connection, switching to raw bidirectional
// streaming only after an authenticated Upgrade receives HTTP 101 Switching Protocols.
const HALF_CLOSE_IDLE_MS = (() => {
  const n = Number(process.env.P2P_HALF_CLOSE_IDLE_MS)
  return Number.isFinite(n) && n >= 100 ? Math.floor(n) : 30000
})()
const LINGER_CLOSE_MS = (() => {
  const n = Number(process.env.P2P_LINGER_CLOSE_MS)
  return Number.isFinite(n) && n >= 50 ? Math.floor(n) : 8000
})()

function pumpHttpFramed (sock, stream, {
  firstReqCheck,
  firstStrippedHead,
  initialInBuf,
  initialSockEnded,
  boundPort,
  onDone,
  postHalfCloseMs = HALF_CLOSE_IDLE_MS,
  lingerCloseMs = LINGER_CLOSE_MS
}) {
  let sockEnded = Boolean(initialSockEnded)
  let streamEnded = false
  let sockFinished = false
  let streamFinished = false
  let sockClosed = Boolean(sock.destroyed)
  let streamClosed = Boolean(stream.destroyed)
  let streamWriteClosed = false
  let settled = false
  let aborted = false
  let idleTimer = null

  // Request-side (sock -> stream) HTTP/1.1 framing state
  let inBuf = initialInBuf && initialInBuf.length > 0 ? initialInBuf : EMPTY_BUF
  let reqState = 'HEAD' // 'HEAD' | 'BODY_CL' | 'BODY_CHUNKED' | 'WAIT_UPGRADE' | 'UPGRADED' | 'REJECTED'
  let reqBodyRem = 0
  let reqChunkState = null
  let reqPostBodyUpgrade = false
  let sockPausedForStream = false
  let pendingReject = null // { status, reason }

  // Response-side (stream -> sock) HTTP/1.1 framing state
  let respBuf = EMPTY_BUF
  let respState = 'HEAD' // 'HEAD' | 'BODY_CL' | 'BODY_CHUNKED' | 'PASSTHROUGH_EOF' | 'UPGRADED'
  let respBodyRem = 0
  let respChunkState = null
  let streamPausedForSock = false
  const inFlightReqs = [] // FIFO of { method, isUpgrade }
  let upgraded = false
  let rejectSent = false

  const clearTimer = () => {
    if (idleTimer) { clearTimeout(idleTimer); idleTimer = null }
  }
  const checkSettled = () => {
    if (settled || !sockClosed || !streamClosed) return
    settled = true
    clearTimer()
    if (onDone) onDone()
  }
  const abort = () => {
    if (aborted) return
    aborted = true
    clearTimer()
    try { sock.destroy() } catch {}
    try { stream.destroy() } catch {}
    sockClosed = true
    streamClosed = true
    if (!settled) {
      settled = true
      if (onDone) onDone()
    }
  }
  const isHalfClosed = () => sockEnded || streamEnded || sockClosed || streamClosed
  const armIdleTimer = () => {
    if (settled || aborted || !isHalfClosed()) return
    const ms = ((streamClosed && sockFinished) || (sockClosed && streamFinished))
      ? Math.min(postHalfCloseMs, lingerCloseMs)
      : postHalfCloseMs
    if (idleTimer) clearTimeout(idleTimer)
    idleTimer = setTimeout(() => { idleTimer = null; abort() }, ms)
    if (idleTimer.unref) idleTimer.unref()
  }

  const endStreamWrite = () => {
    if (aborted || streamWriteClosed || streamClosed || stream.destroyed || streamFinished) return
    try { stream.end() } catch { abort() }
  }

  const syncSockFlow = () => {
    if (aborted || sockClosed || sock.destroyed) return
    if (streamWriteClosed || streamClosed || stream.destroyed) {
      // Upstream already closed: resume sock so any client close/EOF fires cleanly.
      try { sock.resume() } catch {}
      return
    }
    const wantPause = sockPausedForStream || reqState === 'WAIT_UPGRADE' || reqState === 'REJECTED'
    if (wantPause) {
      try { sock.pause() } catch {}
    } else {
      try { sock.resume() } catch {}
    }
  }

  const syncStreamFlow = () => {
    if (aborted || streamClosed || stream.destroyed) return
    if (streamPausedForSock) {
      try { stream.pause() } catch {}
    } else {
      try { stream.resume() } catch {}
    }
  }

  const sendRejectAndClose = (status, reason) => {
    if (rejectSent || aborted) return
    rejectSent = true
    pendingReject = null
    reqState = 'REJECTED'
    inBuf = EMPTY_BUF
    clearTimer()
    warn(`blocked local connection: ${reason}`)
    try { stream.destroy() } catch {}
    streamClosed = true
    streamWriteClosed = true
    if (sockClosed || sock.destroyed || !sock.writable) {
      abort()
      return
    }
    try {
      sock.end(buildHttpErrorResponse(status), () => {
        try { sock.destroy() } catch {}
      })
      const t = setTimeout(() => { abort() }, 500)
      if (t.unref) t.unref()
    } catch {
      abort()
    }
  }

  const maybeFlushPendingReject = () => {
    if (!pendingReject || inFlightReqs.length > 0 || respState !== 'HEAD' || aborted || rejectSent) return false
    const { status, reason } = pendingReject
    sendRejectAndClose(status, reason)
    return true
  }

  const rejectRequest = (status, reason) => {
    reqState = 'REJECTED'
    inBuf = EMPTY_BUF
    if (inFlightReqs.length === 0 && respState === 'HEAD') {
      sendRejectAndClose(status, reason)
      return
    }
    pendingReject = { status, reason }
    // Stop sending further requests upstream while waiting for in-flight response(s) to complete.
    endStreamWrite()
    syncSockFlow()
  }

  const finishDownstreamAfterStreamEnd = () => {
    if (aborted || rejectSent) return
    if (pendingReject && respState === 'HEAD') {
      const { status, reason } = pendingReject
      sendRejectAndClose(status, reason)
      return
    }
    if (!sockClosed && !sock.destroyed && !sockFinished) {
      try { sock.end() } catch { return abort() }
    }
    armIdleTimer()
  }

  const enterPostHeadReqState = check => {
    if (check.bodyKind === 'cl' && check.contentLength > 0) {
      reqState = 'BODY_CL'
      reqBodyRem = check.contentLength
      reqPostBodyUpgrade = check.isUpgrade
    } else if (check.bodyKind === 'chunked') {
      reqState = 'BODY_CHUNKED'
      reqChunkState = { phase: 'size', rem: 0, trailerBytes: 0 }
      reqPostBodyUpgrade = check.isUpgrade
    } else if (check.isUpgrade) {
      reqState = 'WAIT_UPGRADE'
      reqPostBodyUpgrade = false
    } else {
      reqState = 'HEAD'
      reqPostBodyUpgrade = false
    }
  }

  const writeToStream = buf => {
    if (aborted || streamWriteClosed || streamClosed || stream.destroyed) return false
    const ok = stream.write(buf)
    if (!ok) sockPausedForStream = true
    return ok
  }

  const writeToSock = buf => {
    if (aborted || sockClosed || sock.destroyed) return false
    const ok = sock.write(buf)
    if (!ok) streamPausedForSock = true
    return ok
  }

  const processReqInput = () => {
    while (!aborted && !rejectSent && !streamWriteClosed && !streamClosed && !stream.destroyed && !sockPausedForStream) {
      if (upgraded) {
        if (inBuf.length > 0) {
          const out = inBuf
          inBuf = EMPTY_BUF
          writeToStream(out)
        }
        break
      }
      if (reqState === 'WAIT_UPGRADE' || reqState === 'REJECTED') {
        break
      }
      if (reqState === 'HEAD') {
        if (inBuf.length === 0) break
        const endIdx = inBuf.indexOf('\r\n\r\n')
        if (endIdx === -1) {
          if (inBuf.length > MAX_HEAD_BYTES) {
            rejectRequest(400, 'request headers too large')
          } else if (sockEnded) {
            rejectRequest(400, 'incomplete HTTP headers before EOF')
          }
          break
        }
        if (endIdx > MAX_HEAD_BYTES) {
          rejectRequest(400, 'request headers too large')
          break
        }
        const headStr = inBuf.subarray(0, endIdx).toString('latin1')
        inBuf = inBuf.subarray(endIdx + 4)
        const check = parseAndCheckRequestHead(headStr, boundPort)
        if (!check.ok) {
          rejectRequest(check.status, check.reason)
          break
        }
        inFlightReqs.push({ method: check.method, isUpgrade: check.isUpgrade })
        const strippedHeadBuf = Buffer.from(check.forwardedHead + '\r\n\r\n', 'latin1')
        enterPostHeadReqState(check)
        writeToStream(strippedHeadBuf)
        continue
      }
      if (reqState === 'BODY_CL') {
        if (inBuf.length === 0) break
        const take = Math.min(reqBodyRem, inBuf.length)
        const slice = inBuf.subarray(0, take)
        inBuf = inBuf.subarray(take)
        reqBodyRem -= take
        if (reqBodyRem === 0) {
          reqState = reqPostBodyUpgrade ? 'WAIT_UPGRADE' : 'HEAD'
          reqPostBodyUpgrade = false
        }
        writeToStream(slice)
        continue
      }
      if (reqState === 'BODY_CHUNKED') {
        if (inBuf.length === 0) break
        const res = stepChunked(reqChunkState, inBuf, writeToStream, true)
        inBuf = res.buf
        if (res.error) {
          rejectRequest(400, res.error)
          break
        }
        if (res.done) {
          reqChunkState = null
          reqState = reqPostBodyUpgrade ? 'WAIT_UPGRADE' : 'HEAD'
          reqPostBodyUpgrade = false
        }
        if (res.paused || !res.done) break
        continue
      }
      break
    }

    if (!aborted && !rejectSent && sockEnded && inBuf.length === 0 && !pendingReject && reqState !== 'WAIT_UPGRADE' && reqState !== 'REJECTED') {
      endStreamWrite()
      armIdleTimer()
    }
    syncSockFlow()
  }

  const processRespInput = () => {
    while (!aborted && !rejectSent && !sockClosed && !sock.destroyed && !streamPausedForSock) {
      if (upgraded || respState === 'PASSTHROUGH_EOF') {
        if (respBuf.length > 0) {
          const out = respBuf
          respBuf = EMPTY_BUF
          writeToSock(out)
        }
        break
      }
      if (respState === 'HEAD') {
        if (respBuf.length === 0) break
        const endIdx = respBuf.indexOf('\r\n\r\n')
        if (endIdx === -1) {
          if (respBuf.length > MAX_RESP_HEAD_BYTES) {
            respState = 'PASSTHROUGH_EOF'
            continue
          }
          break
        }
        const headBuf = respBuf.subarray(0, endIdx + 4)
        const headStr = respBuf.subarray(0, endIdx).toString('latin1')
        respBuf = respBuf.subarray(endIdx + 4)
        const parsed = parseResponseHead(headStr)
        writeToSock(headBuf)
        if (!parsed.ok) {
          respState = 'PASSTHROUGH_EOF'
          continue
        }
        const status = parsed.status
        if (status >= 100 && status <= 199) {
          if (status === 101 && inFlightReqs.length > 0 && inFlightReqs[0].isUpgrade) {
            inFlightReqs.shift()
            upgraded = true
            respState = 'UPGRADED'
            reqState = 'UPGRADED'
            reqPostBodyUpgrade = false
            processReqInput()
            continue
          }
          // Interim 1xx (e.g. 100 Continue): keep current inFlightReqs[0], await final response.
          continue
        }
        const curReq = inFlightReqs.shift() || { method: 'GET', isUpgrade: false }
        let resumeUpgradeReq = false
        if (curReq.isUpgrade) {
          // Server rejected the upgrade (non-101): remain in strict HTTP mode.
          if (reqState === 'WAIT_UPGRADE') {
            reqState = 'HEAD'
            resumeUpgradeReq = true
          } else if (reqPostBodyUpgrade && !inFlightReqs.some(r => r.isUpgrade)) {
            // Early non-101 arrived while the upgrade request's body was still streaming:
            // do not stall in WAIT_UPGRADE once the request body finishes.
            reqPostBodyUpgrade = false
          }
        }
        // Establish response body framing BEFORE resuming any buffered request input so an
        // unauthenticated second request cannot preempt or corrupt this response's body.
        if (curReq.method === 'HEAD' || status === 204 || status === 304) {
          if (resumeUpgradeReq) processReqInput()
          if (maybeFlushPendingReject()) break
          continue
        }
        if (parsed.bodyKind === 'chunked') {
          respState = 'BODY_CHUNKED'
          respChunkState = { phase: 'size', rem: 0, trailerBytes: 0 }
        } else if (parsed.bodyKind === 'cl') {
          if (parsed.contentLength === 0) {
            if (resumeUpgradeReq) processReqInput()
            if (maybeFlushPendingReject()) break
            continue
          }
          respState = 'BODY_CL'
          respBodyRem = parsed.contentLength
        } else {
          respState = 'PASSTHROUGH_EOF'
        }
        if (resumeUpgradeReq) processReqInput()
        continue
      }
      if (respState === 'BODY_CL') {
        if (respBuf.length === 0) break
        const take = Math.min(respBodyRem, respBuf.length)
        const slice = respBuf.subarray(0, take)
        respBuf = respBuf.subarray(take)
        respBodyRem -= take
        const ok = writeToSock(slice)
        if (respBodyRem === 0) {
          respState = 'HEAD'
          if (maybeFlushPendingReject()) break
        }
        if (!ok) break
        continue
      }
      if (respState === 'BODY_CHUNKED') {
        if (respBuf.length === 0) break
        const res = stepChunked(respChunkState, respBuf, writeToSock)
        respBuf = res.buf
        if (res.error) {
          respState = 'PASSTHROUGH_EOF'
          continue
        }
        if (res.done) {
          respChunkState = null
          respState = 'HEAD'
          if (maybeFlushPendingReject()) break
        }
        if (res.paused || !res.done) break
        continue
      }
      break
    }
    syncStreamFlow()
  }

  sock.on('data', chunk => {
    if (aborted || rejectSent || streamWriteClosed || streamClosed || stream.destroyed) return
    if (isHalfClosed()) armIdleTimer()
    inBuf = appendBuf(inBuf, chunk)
    processReqInput()
  })
  stream.on('drain', () => {
    sockPausedForStream = false
    if (aborted || rejectSent) return
    processReqInput()
  })
  sock.on('end', () => {
    sockEnded = true
    if (aborted || rejectSent) return
    processReqInput()
    armIdleTimer()
  })
  stream.on('finish', () => {
    streamFinished = true
    armIdleTimer()
    checkSettled()
  })

  stream.on('data', chunk => {
    if (aborted || rejectSent || sockClosed || sock.destroyed) return
    if (isHalfClosed()) armIdleTimer()
    respBuf = appendBuf(respBuf, chunk)
    processRespInput()
  })
  sock.on('drain', () => {
    streamPausedForSock = false
    if (aborted || rejectSent) return
    processRespInput()
    if (streamEnded && respBuf.length === 0) {
      finishDownstreamAfterStreamEnd()
    }
  })
  stream.on('end', () => {
    streamEnded = true
    if (aborted || rejectSent) return
    processRespInput()
    if (respBuf.length === 0) {
      finishDownstreamAfterStreamEnd()
    }
  })
  sock.on('finish', () => {
    sockFinished = true
    armIdleTimer()
    checkSettled()
  })

  sock.on('error', abort)
  // stream has already emitted 'open' before pumpHttpFramed starts, so never blame
  // pairing/firewall (diagnoseDialError) for post-open transport errors.
  stream.on('error', e => {
    if (aborted || rejectSent) return
    if (streamEnded) {
      streamWriteClosed = true
      streamClosed = true
      try { sock.resume() } catch {}
      try { stream.destroy() } catch {}
      if (respBuf.length === 0) {
        finishDownstreamAfterStreamEnd()
      }
      armIdleTimer()
      checkSettled()
      return
    }
    warn(`p2p stream error after open (${e?.code || e?.message || 'closed'})`)
    abort()
  })
  sock.once('close', () => {
    sockClosed = true
    if (aborted || settled) return
    if (rejectSent) {
      checkSettled()
      return
    }
    if (!sockEnded || !sockFinished) return abort()
    endStreamWrite()
    armIdleTimer()
    checkSettled()
  })
  stream.once('close', () => {
    streamClosed = true
    if (aborted || settled) return
    if (rejectSent) {
      checkSettled()
      return
    }
    if (!streamEnded) return abort()
    if (respBuf.length === 0) {
      finishDownstreamAfterStreamEnd()
    }
    armIdleTimer()
    checkSettled()
  })

  // Flush the already-validated first request head, then process any pipelined/body bytes.
  inFlightReqs.push({ method: firstReqCheck.method, isUpgrade: firstReqCheck.isUpgrade })
  enterPostHeadReqState(firstReqCheck)
  writeToStream(firstStrippedHead)
  processReqInput()

  return { abort }
}

const dhtOpts = { bootstrap: bootstrapList }
if (process.env.P2P_HOST) dhtOpts.host = process.env.P2P_HOST
const dht = new DHT(dhtOpts)
const activeConns = new Set()
let boundPort = listenPort

const local = net.createServer({ allowHalfOpen: true }, sock => {
  const chunks = []
  let buffered = 0
  let headerChecked = false
  let rejected = false
  let sockEndedEarly = false
  let stream = null
  let pump = null
  let dialTimer = null
  let closed = false

  const conn = {
    abort () {
      if (closed) return
      closed = true
      activeConns.delete(conn)
      if (dialTimer) { clearTimeout(dialTimer); dialTimer = null }
      if (pump) {
        pump.abort()
      } else {
        if (stream) { try { stream.destroy() } catch {} }
        try { sock.destroy() } catch {}
      }
    }
  }
  activeConns.add(conn)

  const onEarlyEnd = () => {
    sockEndedEarly = true
    // Finding #9: local TCP client half-closed before \r\n\r\n — reject with 400 if partial
    // headers arrived, otherwise close cleanly so sock and activeConns never leak.
    if (!headerChecked && !rejected && !closed) {
      if (buffered > 0) {
        rejectHttp(400, 'incomplete HTTP headers before EOF')
      } else {
        conn.abort()
      }
    }
  }
  sock.once('end', onEarlyEnd)

  const onPreError = () => conn.abort()
  const onPreClose = () => {
    if (!pump) conn.abort()
  }
  sock.on('error', onPreError)
  sock.on('close', onPreClose)

  const rejectHttp = (status, reason) => {
    if (rejected || closed) return
    rejected = true
    headerChecked = true
    sock.removeListener('data', onData)
    sock.removeListener('end', onEarlyEnd)
    activeConns.delete(conn)
    if (dialTimer) { clearTimeout(dialTimer); dialTimer = null }
    warn(`blocked local connection: ${reason}`)
    if (sock.destroyed || !sock.writable) {
      try { sock.destroy() } catch {}
      return
    }
    try {
      sock.end(buildHttpErrorResponse(status), () => { try { sock.destroy() } catch {} })
      const t = setTimeout(() => { try { sock.destroy() } catch {} }, 500)
      if (t.unref) t.unref()
    } catch {
      conn.abort()
    }
  }

  const onData = chunk => {
    if (headerChecked || rejected || closed) return
    chunks.push(chunk)
    buffered += chunk.length
    const joined = Buffer.concat(chunks)
    const endIdx = joined.indexOf('\r\n\r\n')
    if (endIdx === -1) {
      if (buffered > MAX_HEAD_BYTES) {
        rejectHttp(400, 'request headers too large')
      }
      return
    }
    // Finding #16: enforce header-size cap even when \r\n\r\n arrives in the same chunk.
    if (endIdx > MAX_HEAD_BYTES) {
      return rejectHttp(400, 'request headers too large')
    }
    headerChecked = true
    sock.pause()
    sock.removeListener('data', onData)

    const headStr = joined.subarray(0, endIdx).toString('latin1')
    const check = parseAndCheckRequestHead(headStr, boundPort)
    if (!check.ok) {
      return rejectHttp(check.status, check.reason)
    }
    const firstStrippedHead = Buffer.from(check.forwardedHead + '\r\n\r\n', 'latin1')
    const trailingBytes = joined.subarray(endIdx + 4)

    stream = dht.connect(serverKey, { keyPair })
    let opened = false
    dialTimer = setTimeout(() => {
      if (!opened && !closed) {
        warn(diagnoseDialError({ code: 'ETIMEDOUT', message: 'connect timeout' }))
        conn.abort()
      }
    }, CONNECT_TIMEOUT_MS)
    if (dialTimer.unref) dialTimer.unref()

    const onPreStreamError = e => {
      if (!opened && !closed) {
        warn(diagnoseDialError(e))
        conn.abort()
      }
    }
    const onPreStreamClose = () => {
      if (!opened && !closed) conn.abort()
    }
    stream.on('error', onPreStreamError)
    stream.on('close', onPreStreamClose)

    stream.once('open', () => {
      if (closed || sock.destroyed) return conn.abort()
      opened = true
      if (dialTimer) { clearTimeout(dialTimer); dialTimer = null }
      // Hand off lifecycle cleanly to pumpHttpFramed.
      sock.removeListener('end', onEarlyEnd)
      sock.removeListener('error', onPreError)
      sock.removeListener('close', onPreClose)
      stream.removeListener('error', onPreStreamError)
      stream.removeListener('close', onPreStreamClose)
      pump = pumpHttpFramed(sock, stream, {
        firstReqCheck: check,
        firstStrippedHead,
        initialInBuf: trailingBytes,
        initialSockEnded: sockEndedEarly,
        boundPort,
        onDone: () => {
          closed = true
          activeConns.delete(conn)
        }
      })
    })
  }

  sock.on('data', onData)
})

let isListening = false
local.on('error', err => {
  const detail = err?.code || err?.message || 'error'
  if (!isListening) {
    console.error(`client: cannot listen on 127.0.0.1:${boundPort} (${detail})`)
    try { dht.destroy().catch(() => {}) } catch {}
    process.exit(1)
  }
  console.error(`client: server error (${detail})`)
  if (!local.listening) {
    try { dht.destroy().catch(() => {}) } catch {}
    process.exit(1)
  }
})

local.listen(listenPort, '127.0.0.1', () => {
  isListening = true
  boundPort = local.address().port
  log('this device key:', clientPubHex)
  log(`forwarding 127.0.0.1:${boundPort} -> ${serverKeyHex.slice(0, 8)}… over HyperDHT`)
  if (bridgeTokenFromFile) {
    log(`Hermes Native endpoint: ws://127.0.0.1:${boundPort}/api/ws  (credential kind: ticket, token: loaded from --token-file)`)
  } else {
    log(`Hermes Native endpoint: ws://127.0.0.1:${boundPort}/api/ws  (credential kind: ticket, token: ${bridgeToken})`)
  }
})

let shuttingDown = false
async function shutdown (sig) {
  if (shuttingDown) return
  shuttingDown = true
  log(`shutting down (${sig})`)
  for (const c of [...activeConns]) {
    c.abort()
  }
  activeConns.clear()
  try { local.close() } catch {}
  try {
    await Promise.race([dht.destroy(), new Promise(r => setTimeout(r, 2000))])
  } catch {}
  process.exit(0)
}

process.on('SIGINT', () => { shutdown('SIGINT') })
process.on('SIGTERM', () => { shutdown('SIGTERM') })
