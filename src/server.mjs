#!/usr/bin/env node
// hermes-p2p server: exposes a local Hermes gateway over HyperDHT (Holepunch / Keet stack).
//
// Security properties:
// - No listening port on any network interface: announces the instance public key on the DHT.
// - Noise E2EE + mutual authentication; firewall admits only 64-hex client keys in allow.txt.
// - Paired clients never hold a gateway credential: mints a single-use upstream ticket per
//   REST request / WS upgrade over the ticket relay Unix socket (p2p-ticketer container).
// - allow.txt contents are polled (~2 s, hash compare) with bounded live revocation and
//   fail-closed semantics on unreadable/missing allowlist.
// - Never logs tickets, header values, or the server seed.
//
// Usage:
//   node server.mjs --smoke-test
//   node server.mjs [--state DIR] [--ticket-sock PATH] [--bootstrap host:port,...]

import fs from 'node:fs'
import os from 'node:os'
import net from 'node:net'
import dns from 'node:dns/promises'
import path from 'node:path'
import http from 'node:http'
import crypto from 'node:crypto'
import { spawnSync } from 'node:child_process'
import DHT from 'hyperdht'
import b4a from 'b4a'
import {
  EMPTY_SHA256,
  INVITE_MAX_REQ_BYTES,
  b64urlDecodeNoPad,
  commitRedemption,
  decodeUtf8StrictNoBom,
  parseStrictJson,
  readPendingInvites,
  readRedeemed,
  readRevoked,
  stripHashComment,
  verifyInviteVectors
} from './invite.mjs'
import { classifyDhtNat } from './state.mjs'
import { KEEPALIVE_PATH, createKeepaliveRegistry, resolveKeepaliveConfig } from './keepalive.mjs'
import { FORWARD_POLICY_PATH, createForwardRegistry, isForwardPath, resolveForwardConfig } from './forward.mjs'

const STATUS_VERSION = 1
const DEFAULT_BOOTSTRAP = [
  '88.99.3.86@node1.hyperdht.org:49737',
  '142.93.90.113@node2.hyperdht.org:49737',
  '138.68.147.8@node3.hyperdht.org:49737'
]

// RFC 8032 Section 7.1 Test Vector 1 (verified against DHT.keyPair / libsodium).
const SMOKE_SEED_HEX = '9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60'
const SMOKE_PUB_HEX = 'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a'

const PEER_KEY = Symbol('p2pPeerHex')
const CANCEL_SET = Symbol('p2pCancelSet')
const ABORT_STREAM = Symbol('p2pAbortStream')
const STOP_REQ_FORWARD = Symbol('p2pStopReqForward')
const CONN_CLOSING = Symbol('p2pConnClosing')
const UPGRADED = Symbol('p2pUpgraded')
const HTTP_IN_FLIGHT = Symbol('p2pHttpInFlight')

const args = process.argv.slice(2)
function argValue (name) {
  const i = args.indexOf(name)
  return i >= 0 && i + 1 < args.length ? args[i + 1] : null
}

function envInt (name, fallback, min = 1) {
  const raw = process.env[name]
  if (raw === undefined || raw === '') return fallback
  const n = Number(raw)
  return Number.isFinite(n) && n >= min ? Math.floor(n) : fallback
}

const log = (...a) => console.log(new Date().toISOString(), ...a)
const warn = (...a) => console.error(new Date().toISOString(), 'WARN:', ...a)

// ---------- --smoke-test (offline, build-time verification) ----------
async function runSmokeTest () {
  const seed = b4a.from(SMOKE_SEED_HEX, 'hex')
  const kp = DHT.keyPair(seed)
  const got = b4a.toString(kp.publicKey, 'hex')
  if (got !== SMOKE_PUB_HEX) {
    throw new Error(`DHT.keyPair mismatch: expected ${SMOKE_PUB_HEX}, got ${got}`)
  }
  const vecRes = verifyInviteVectors()
  const d = new DHT({ bootstrap: [], port: 0, host: '127.0.0.1' })
  try {
    await d.bind()
    const addr = d.address()
    if (!addr || !addr.port) {
      throw new Error('UDX socket failed to bind')
    }
  } finally {
    await d.destroy()
  }
  console.log(`p2p-sidecar smoke-test ok (invite vectors: ${vecRes.valid} valid, ${vecRes.decodeOnlyValid} decode-only, ${vecRes.invalid} invalid)`)
}

if (args.includes('--smoke-test')) {
  try {
    await runSmokeTest()
    process.exit(0)
  } catch (e) {
    console.error('p2p-sidecar smoke-test FAILED:', e?.message || String(e))
    process.exit(1)
  }
}

// ---------- configuration & bootstrap validation ----------
const stateDir = path.resolve(
  argValue('--state') || process.env.HERMES_P2P_STATE || path.join(os.homedir(), '.hermes-p2p')
)
const ticketSockPath = path.resolve(
  argValue('--ticket-sock') || process.env.HERMES_P2P_TICKET_SOCK || '/run/hermes-p2p/tickets.sock'
)
const dhtBindHost = process.env.P2P_HOST || undefined
// Upstream Hermes gateway tickets are secrets.token_urlsafe(32) (43 base64url chars,
// max 256 in TicketStore.redeem). Allow RFC 9110 tchar tokens up to 512 chars — valid in
// both X-Hermes-Gateway-Ticket and Sec-WebSocket-Protocol while rejecting CR/LF/NUL/spaces/>0x7e.
const TICKET_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,512}$/

const MAX_TICKETER_LINE_BYTES = envInt('P2P_MAX_TICKETER_LINE_BYTES', 65536, 256)

const ALLOW_POLL_MS = envInt('P2P_ALLOW_POLL_MS', 2000, 100)
const PING_INTERVAL_MS = envInt('P2P_PING_INTERVAL_MS', 60000, 500)
const PING_TIMEOUT_MS = envInt('P2P_PING_TIMEOUT_MS', 2500, 200)
const LISTEN_TIMEOUT_MS = envInt('P2P_LISTEN_TIMEOUT_MS', 10000, 500)
const LISTEN_MIN_BACKOFF_MS = envInt('P2P_LISTEN_MIN_BACKOFF_MS', 5000, 50)
const WATCHDOG_MS = envInt('P2P_WATCHDOG_SECS', 30, 1) * 1000
const MINT_TIMEOUT_MS = envInt('P2P_MINT_TIMEOUT_MS', 10000, 500)
const TICKETER_MIN_BACKOFF_MS = envInt('P2P_TICKETER_MIN_BACKOFF_MS', 1000, 50)
const DEGRADED_LOG_INTERVAL_MS = envInt('P2P_DEGRADED_LOG_INTERVAL_MS', 10 * 60 * 1000, 1000)
const MAX_STREAMS_PER_PEER = envInt('P2P_MAX_STREAMS_PER_PEER', 32, 1)
const PRE_AUTH_DEADLINE_MS = envInt('P2P_PRE_AUTH_DEADLINE_MS', 10000, 100)
const PRE_AUTH_MAX_STREAMS = envInt('P2P_PRE_AUTH_MAX_STREAMS', 128, 1)
const PRE_AUTH_MAX_PER_PEER = envInt('P2P_PRE_AUTH_MAX_PER_PEER', 32, 1)
const MAX_PENDING_MINTS = envInt('P2P_MAX_PENDING_MINTS', 64, 1)
const MAX_HEADER_BYTES = envInt('P2P_MAX_HEADER_BYTES', 16384, 1024)
const MAX_JSON_BODY_BYTES = envInt('P2P_MAX_JSON_BODY_BYTES', 10 * 1024 * 1024, 1024)
const MAX_TOTAL_BUFFERED_BYTES = envInt('P2P_MAX_TOTAL_BUFFERED_BYTES', 96 * 1024 * 1024, 1024)
const BUFFER_MEM_FACTOR = 3
const MAX_PROFILE_LEN = 256
const HALF_CLOSE_IDLE_MS = envInt('P2P_HALF_CLOSE_IDLE_MS', 30000, 100)
const LINGER_CLOSE_MS = envInt('P2P_LINGER_CLOSE_MS', 8000, 50)
const KEEPALIVE_CFG = resolveKeepaliveConfig(process.env, {
  halfCloseIdleMs: HALF_CLOSE_IDLE_MS,
  lingerCloseMs: LINGER_CLOSE_MS
})
const FORWARD_CFG = resolveForwardConfig(process.env, {
  maxStreamsPerPeer: MAX_STREAMS_PER_PEER,
  warn
})
const KEEPALIVE_STATUS_DEFER_MS = 250
// Compatibility fallback for non-uvicorn servers that ignore Expect: 100-continue; uvicorn
// emits 100 Continue on first receive() or rejects pre-body without 100 Continue.
const CONTINUE_FALLBACK_MS = envInt('P2P_CONTINUE_FALLBACK_MS', 5000, 10)
const PROXY_CONNECT_DELAY_MS = envInt('P2P_PROXY_CONNECT_DELAY_MS', 0, 0)
const INVITE_DEADLINE_MS = envInt('P2P_INVITE_DEADLINE_MS', 10000, 100)
const INVITE_FLUSH_TIMEOUT_MS = envInt('P2P_INVITE_FLUSH_TIMEOUT_MS', 2500, 100)
const INVITE_MAX_CONCURRENT = envInt('P2P_INVITE_MAX_CONCURRENT', 16, 1)
const INVITE_MAX_GLOBAL_CONCURRENT = envInt(
  'P2P_INVITE_MAX_GLOBAL_CONCURRENT',
  Math.min(1024, INVITE_MAX_CONCURRENT * 8),
  1
)
const INVITE_FIREWALL_MAX_STREAMS = Math.min(4096, INVITE_MAX_GLOBAL_CONCURRENT * 4)
const INVITE_PEER_BURST = envInt('P2P_INVITE_PEER_BURST', 5, 1)
const INVITE_GLOBAL_BURST = envInt('P2P_INVITE_GLOBAL_BURST', 20, 1)
const INVITE_RATE_WINDOW_MS = envInt('P2P_INVITE_RATE_WINDOW_MS', 60000, 100)

const IPV4_RE = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/
const HOST_RE = /^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$/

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
    return { spec, suggestedIp: parts[0], host: parts[1], port }
  }
  if (!IPV4_RE.test(hostPart) && !HOST_RE.test(hostPart)) {
    throw new Error(`invalid bootstrap host in ${JSON.stringify(spec)}`)
  }
  return { spec, suggestedIp: null, host: hostPart, port }
}

const rawBootstrap = argValue('--bootstrap') ?? process.env.HERMES_P2P_BOOTSTRAP ?? ''
const explicitBootstrap = rawBootstrap.trim()
let bootstrapList
try {
  if (/[\x00-\x1f\x7f]/.test(rawBootstrap)) {
    throw new Error('control character in bootstrap list')
  }
  if (explicitBootstrap.length > 0) {
    const items = explicitBootstrap.split(',').map(s => s.trim())
    if (items.some(s => !s)) {
      throw new Error('empty entry in bootstrap list')
    }
    bootstrapList = items.map(s => parseBootstrapSpec(s).spec)
  } else {
    bootstrapList = [...DEFAULT_BOOTSTRAP]
  }
} catch (e) {
  console.error('p2p-sidecar: invalid bootstrap configuration:', e.message)
  process.exit(2)
}

const parsedBootstrap = bootstrapList.map(parseBootstrapSpec)
const configSha = crypto.createHash('sha256').update('bootstrap=' + bootstrapList.join(',')).digest('hex')

// ---------- strict state & seed validation (D2) ----------
const RESTORE_JOURNAL_EXIT_CODE = 78
const JOURNAL_LOG_INTERVAL_MS = envInt('P2P_JOURNAL_LOG_INTERVAL_MS', 60000, 100)

function failState (msg, code = 1) {
  console.error('p2p-sidecar: state error:', msg)
  process.exit(code)
}

function failRestoreJournal (msg, journalStat) {
  let shouldLog = true
  if (process.env.HERMES_P2P_CONTAINER === '1') {
    const markerPath = path.join(stateDir, '.tmp.restore-journal.log')
    const now = Date.now()
    const jSig = journalStat ? `${journalStat.ino}:${Math.trunc(journalStat.mtimeMs)}:${journalStat.size}` : 'err'
    try {
      const st = fs.lstatSync(markerPath)
      if (!st.isSymbolicLink() && st.isFile() && st.size <= 256) {
        const fd = fs.openSync(markerPath, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0))
        let prev = ''
        try { prev = fs.readFileSync(fd, 'utf8').trim() } finally { fs.closeSync(fd) }
        const tab = prev.indexOf('\t')
        if (tab > 0) {
          const prevSig = prev.slice(0, tab)
          const prevMs = Number(prev.slice(tab + 1))
          if (prevSig === jSig && Number.isFinite(prevMs) && now >= prevMs && (now - prevMs) < JOURNAL_LOG_INTERVAL_MS) {
            shouldLog = false
          }
        }
      }
    } catch {}
    if (shouldLog) {
      try {
        const tmp = path.join(stateDir, `.tmp.restore-journal.log.${process.pid}.${crypto.randomBytes(4).toString('hex')}`)
        const wfd = fs.openSync(tmp, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | (fs.constants.O_NOFOLLOW || 0), 0o600)
        try {
          fs.fchmodSync(wfd, 0o600)
          fs.writeFileSync(wfd, `${jSig}\t${now}\n`, 'utf8')
        } finally {
          fs.closeSync(wfd)
        }
        try {
          const cur = fs.lstatSync(markerPath)
          if (cur.isSymbolicLink() || !cur.isFile()) {
            try { fs.unlinkSync(tmp) } catch {}
          } else {
            fs.renameSync(tmp, markerPath)
          }
        } catch (e) {
          if (e.code === 'ENOENT') fs.renameSync(tmp, markerPath)
          else { try { fs.unlinkSync(tmp) } catch {} }
        }
      } catch {}
    }
  }
  if (shouldLog) {
    console.error('p2p-sidecar: state error:', msg)
  }
  process.exit(RESTORE_JOURNAL_EXIT_CODE)
}

function checkNoRestoreJournal () {
  const restoreJournalFile = path.join(stateDir, '.restore.journal')
  let jSt = null
  try {
    jSt = fs.lstatSync(restoreJournalFile)
  } catch (e) {
    if (e.code === 'ENOENT') return
    failRestoreJournal(`cannot inspect restore journal ${restoreJournalFile} (${e.code || e.message})`, null)
  }
  failRestoreJournal(
    `interrupted restore in progress (${restoreJournalFile} exists); complete with \`hermes-p2p restore <archive.tar> --force\` or roll back with \`hermes-p2p restore --rollback\``,
    jSt
  )
}

// Narrow D2 startup/lifetime exception: hold a shared flock(2) on .server.lock for the server's
// entire lifetime so backup/restore can authoritatively prove quiescence (including PID 1 containers).
function acquireServerRuntimeLock () {
  const lockFile = path.join(stateDir, '.server.lock')
  const flockBin = '/usr/bin/flock'
  let fd
  try {
    fd = fs.openSync(
      lockFile,
      fs.constants.O_RDWR | fs.constants.O_CREAT | (fs.constants.O_NOFOLLOW || 0) | (fs.constants.O_NONBLOCK || 0) | (fs.constants.O_CLOEXEC || 0),
      0o600
    )
  } catch (e) {
    failState(`cannot open runtime lock ${lockFile} (${e.code || e.message})`)
  }
  try {
    const st = fs.fstatSync(fd)
    if (!st.isFile()) {
      failState('.server.lock is not a regular file')
    }
    if (typeof process.geteuid === 'function' && st.uid !== process.geteuid()) {
      failState(`.server.lock has unexpected owner uid ${st.uid}`)
    }
    if (st.nlink > 1) {
      failState(`.server.lock is hard-linked (nlink=${st.nlink})`)
    }
    fs.fchmodSync(fd, 0o600)
    const r = spawnSync(flockBin, ['-s', '-n', '3'], {
      stdio: ['ignore', 'ignore', 'pipe', fd],
      encoding: 'utf8'
    })
    if (r.error) {
      failState(`cannot execute ${flockBin} for runtime lock ${lockFile} (${r.error.code || r.error.message})`)
    }
    if (r.status !== 0) {
      failState(`cannot acquire runtime lock ${lockFile} (exit ${r.status}; backup/restore in progress?)`)
    }
  } catch (e) {
    try { fs.closeSync(fd) } catch {}
    failState(`runtime lock error on ${lockFile} (${e.code || e.message})`)
  }
  return fd
}

let serverRuntimeLockFd = null

function loadAndValidateIdentity () {
  let dirSt
  try {
    dirSt = fs.lstatSync(stateDir)
  } catch (e) {
    failState(`state directory ${stateDir} is missing or inaccessible (${e.code || e.message})`)
  }
  if (dirSt.isSymbolicLink()) {
    failState(`state directory ${stateDir} must not be a symlink`)
  }
  if (!dirSt.isDirectory()) {
    failState(`state path ${stateDir} is not a directory`)
  }
  const dirMode = dirSt.mode & 0o777
  if (dirMode !== 0o700) {
    failState(`state directory ${stateDir} has mode ${dirMode.toString(8).padStart(4, '0')}, expected 0700`)
  }

  // Narrow D2 startup-only exception: refuse to start while an interrupted restore journal exists
  // (dedicated exit code 78 for RestartPreventExitStatus=, rate-limited in Docker).
  checkNoRestoreJournal()
  serverRuntimeLockFd = acquireServerRuntimeLock()
  // Re-check after acquiring .server.lock to close any startup race with a crashed restore.
  checkNoRestoreJournal()

  const seedFile = path.join(stateDir, 'server.seed')
  let seedSt
  try {
    seedSt = fs.lstatSync(seedFile)
  } catch {
    failState(`server.seed not found in ${stateDir} — run \`hermes-p2p key\` first`)
  }
  if (seedSt.isSymbolicLink()) {
    failState('server.seed must not be a symlink')
  }
  if (!seedSt.isFile()) {
    failState('server.seed is not a regular file')
  }
  const seedMode = seedSt.mode & 0o777
  if (seedMode !== 0o600) {
    failState(`server.seed has mode ${seedMode.toString(8).padStart(4, '0')}, expected 0600`)
  }
  if (seedSt.size > 128) {
    failState('server.seed is malformed (unexpected size)')
  }

  let fd
  let raw
  try {
    fd = fs.openSync(seedFile, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW)
    const fst = fs.fstatSync(fd)
    if (!fst.isFile() || (fst.mode & 0o777) !== 0o600 || fst.size > 128) {
      failState('server.seed failed post-open validation')
    }
    raw = fs.readFileSync(fd, 'utf8')
  } catch (e) {
    failState(`could not read server.seed (${e.code || 'error'})`)
  } finally {
    if (fd !== undefined) {
      try { fs.closeSync(fd) } catch {}
    }
  }

  if (!/^[0-9a-f]{64}\n?$/.test(raw)) {
    failState('server.seed is corrupt (expected 64 lowercase hex characters); refusing to regenerate')
  }

  const seedBuf = b4a.from(raw.slice(0, 64), 'hex')
  const kp = DHT.keyPair(seedBuf)
  seedBuf.fill(0)
  return kp
}

const keyPair = loadAndValidateIdentity()
const publicKeyHex = b4a.toString(keyPair.publicKey, 'hex')
const allowFile = path.join(stateDir, 'allow.txt')
const statusFile = path.join(stateDir, 'status.json')

// ---------- allowlist & live revocation (D4) ----------
function readAllowlist () {
  let st
  try {
    st = fs.lstatSync(allowFile)
  } catch (e) {
    return { ok: false, keys: new Set(), sha: null, badLines: 0, error: e.code === 'ENOENT' ? 'allow.txt missing' : 'allow.txt unreadable' }
  }
  if (st.isSymbolicLink() || !st.isFile()) {
    return { ok: false, keys: new Set(), sha: null, badLines: 0, error: 'allow.txt is not a regular file' }
  }
  let fd
  let buf
  try {
    fd = fs.openSync(allowFile, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW)
    const fst = fs.fstatSync(fd)
    if (!fst.isFile()) {
      return { ok: false, keys: new Set(), sha: null, badLines: 0, error: 'allow.txt is not a regular file' }
    }
    buf = fs.readFileSync(fd)
  } catch {
    return { ok: false, keys: new Set(), sha: null, badLines: 0, error: 'allow.txt unreadable' }
  } finally {
    if (fd !== undefined) {
      try { fs.closeSync(fd) } catch {}
    }
  }

  const sha = crypto.createHash('sha256').update(buf).digest('hex')
  const text = buf.toString('utf8')
  const keys = new Set()
  let badLines = 0
  for (const rawLine of text.split(/\r?\n/)) {
    const clean = stripHashComment(rawLine).replace(/^[ \t]+|[ \t]+$/g, '')
    if (!clean) continue
    if (/^[0-9a-f]{64}$/i.test(clean)) {
      keys.add(clean.toLowerCase())
    } else {
      badLines++
    }
  }
  return { ok: true, keys, sha, badLines, error: null }
}

function computeEffectiveAuth (al, red, rev) {
  if (!al.ok || !red.ok || !rev.ok) {
    return { ok: false, keys: new Set() }
  }
  const keys = new Set()
  for (const k of al.keys) {
    if (!rev.keys.has(k)) keys.add(k)
  }
  for (const k of red.keys) {
    if (!rev.keys.has(k)) keys.add(k)
  }
  return { ok: true, keys }
}

let allowState = readAllowlist()
let redeemedState = readRedeemed(stateDir, publicKeyHex)
let revokedState = readRevoked(stateDir)
let effectiveAuth = computeEffectiveAuth(allowState, redeemedState, revokedState)

if (!allowState.ok) {
  warn('allowlist fail-closed:', allowState.error)
} else if (allowState.badLines > 0) {
  warn(`allow.txt contains ${allowState.badLines} invalid line(s) (ignored)`)
}
if (!redeemedState.ok) {
  warn('redeemed/ fail-closed:', redeemedState.error)
}
if (!revokedState.ok) {
  warn('revoked.txt fail-closed:', revokedState.error)
}

function isPeerAllowed (peerHex) {
  return Boolean(peerHex && effectiveAuth.ok && effectiveAuth.keys.has(peerHex))
}

// Map<peerHex, Set<pair>> where pair = { stream, local, srvSock, abort, revoked }
const activePeers = new Map()
// Bounded FIFO pool of accepted DHT streams awaiting their first authenticated data byte (C1 / 4a).
// Keeps silent/replayed handshakes from consuming per-peer MAX_STREAMS_PER_PEER slots or proxy sockets,
// with both a global cap (PRE_AUTH_MAX_STREAMS) and a per-peer cap (PRE_AUTH_MAX_PER_PEER).
const preAuthStreams = new Set()
const preAuthByPeer = new Map()
function addPreAuth (pre) {
  preAuthStreams.add(pre)
  let set = preAuthByPeer.get(pre.peerHex)
  if (!set) {
    set = new Set()
    preAuthByPeer.set(pre.peerHex, set)
  }
  set.add(pre)
}
function removePreAuth (pre) {
  preAuthStreams.delete(pre)
  const set = preAuthByPeer.get(pre.peerHex)
  if (set) {
    set.delete(pre)
    if (set.size === 0) preAuthByPeer.delete(pre.peerHex)
  }
}
let totalConnections = 0
let keepaliveStatusTimer = null

function scheduleKeepaliveStatusWrite () {
  if (shuttingDown || keepaliveStatusTimer) return
  keepaliveStatusTimer = setTimeout(() => {
    keepaliveStatusTimer = null
    if (!shuttingDown) writeStatus()
  }, KEEPALIVE_STATUS_DEFER_MS)
  if (keepaliveStatusTimer.unref) keepaliveStatusTimer.unref()
}

function getOwnBoundPorts () {
  const ports = new Set()
  const addAddr = (sock) => {
    try {
      const p = sock?.address?.()?.port
      if (Number.isInteger(p) && p >= 1 && p <= 65535) ports.add(p)
    } catch {}
  }
  addAddr(dhtInstance)
  addAddr(dhtInstance?.io?.serverSocket)
  addAddr(dhtInstance?.io?.clientSocket)
  return ports
}

const keepalives = createKeepaliveRegistry({
  ...KEEPALIVE_CFG,
  isPeerAllowed: peerHex => isPeerAllowed(peerHex),
  isShuttingDown: () => shuttingDown,
  onStatusChange: scheduleKeepaliveStatusWrite,
  sendHttpError: (req, res, code, onDetach) => sendHttpError(req, res, code, onDetach),
  abortStreamSym: ABORT_STREAM,
  stopReqForwardSym: STOP_REQ_FORWARD,
  connClosingSym: CONN_CLOSING
})

const forwards = createForwardRegistry({
  config: FORWARD_CFG,
  isPeerAllowed: peerHex => isPeerAllowed(peerHex),
  isShuttingDown: () => shuttingDown,
  getApiPort: () => status.apiPort,
  getOwnPorts: getOwnBoundPorts,
  onStatusChange: scheduleKeepaliveStatusWrite,
  pumpBidirectional,
  detachSrvSockForClose,
  abortStreamSym: ABORT_STREAM,
  stopReqForwardSym: STOP_REQ_FORWARD,
  connClosingSym: CONN_CLOSING,
  upgradedSym: UPGRADED
})

function trackPeerConn (peerHex, pair) {
  let set = activePeers.get(peerHex)
  if (!set) {
    set = new Set()
    activePeers.set(peerHex, set)
  }
  set.add(pair)
  totalConnections++
}

function untrackPeerConn (peerHex, pair) {
  const set = activePeers.get(peerHex)
  if (!set || !set.delete(pair)) return
  totalConnections = Math.max(0, totalConnections - 1)
  if (set.size === 0) activePeers.delete(peerHex)
}

function revokeDisallowedPeers () {
  for (const pre of [...preAuthStreams]) {
    if (isPeerAllowed(pre.peerHex)) continue
    pre.evict('revoked')
  }
  for (const [peerHex, set] of activePeers.entries()) {
    if (isPeerAllowed(peerHex)) continue
    const count = set.size
    for (const pair of [...set]) {
      pair.revoked = true
      pair.abort()
    }
    log(`revoked ${count} live connection(s) for peer ${peerHex.slice(0, 8)}`)
  }
}

function pollAuthState () {
  const nextAllow = readAllowlist()
  const nextRedeemed = readRedeemed(stateDir, publicKeyHex)
  const nextRevoked = readRevoked(stateDir)
  const changed = (
    nextAllow.ok !== allowState.ok || nextAllow.sha !== allowState.sha || nextAllow.badLines !== allowState.badLines ||
    nextRedeemed.ok !== redeemedState.ok || nextRedeemed.sha !== redeemedState.sha ||
    nextRevoked.ok !== revokedState.ok || nextRevoked.sha !== revokedState.sha
  )
  if (!changed) return false
  const wasEffectiveOk = effectiveAuth.ok
  allowState = nextAllow
  redeemedState = nextRedeemed
  revokedState = nextRevoked
  effectiveAuth = computeEffectiveAuth(allowState, redeemedState, revokedState)
  if (!effectiveAuth.ok) {
    const errs = [
      !allowState.ok ? allowState.error : null,
      !redeemedState.ok ? redeemedState.error : null,
      !revokedState.ok ? revokedState.error : null
    ].filter(Boolean)
    warn('authorization fail-closed (denying all):', errs.join('; '))
  } else {
    if (!wasEffectiveOk) log('authorization state recovered')
    log(
      `authorization reloaded: ${effectiveAuth.keys.size} paired key(s)` +
      ` (allow=${allowState.keys.size}, redeemed=${redeemedState.keys.size}, revoked=${revokedState.keys.size}` +
      `${allowState.badLines ? `, ${allowState.badLines} bad line(s)` : ''})`
    )
  }
  // Synchronously cancel/destroy every revoked peer's sockets & in-flight mints BEFORE writing status ack.
  revokeDisallowedPeers()
  writeStatus()
  return true
}

// ---------- backpressure-aware bidirectional pump (one rule: settle only when BOTH sides closed) ----------
function pumpBidirectional (a, b, { onDone, onAbort, initialAData = null, initialAEnded = false, postHalfCloseMs = HALF_CLOSE_IDLE_MS, lingerCloseMs = LINGER_CLOSE_MS } = {}) {
  let aEnded = Boolean(initialAEnded || a.readableEnded)
  let bEnded = Boolean(b.readableEnded)
  let aFinished = Boolean(a.writableFinished)
  let bFinished = Boolean(b.writableFinished)
  let aClosed = Boolean(a.destroyed)
  let bClosed = Boolean(b.destroyed)
  let bWriteClosed = false
  let bPeerClosed = false
  let settled = false
  let aborted = false
  let idleTimer = null

  const clearTimer = () => {
    if (idleTimer) { clearTimeout(idleTimer); idleTimer = null }
  }
  const checkSettled = () => {
    if (settled || !aClosed || !bClosed) return
    settled = true
    clearTimer()
    if (onDone) onDone()
  }
  const abort = () => {
    if (aborted) return
    aborted = true
    clearTimer()
    try { a.destroy() } catch {}
    try { b.destroy() } catch {}
    aClosed = true
    bClosed = true
    if (!settled) {
      settled = true
      if (onAbort) onAbort()
      else if (onDone) onDone()
    }
  }
  const isHalfClosed = () => aEnded || bEnded || aClosed || bClosed
  const armIdleTimer = () => {
    if (settled || aborted || !isHalfClosed()) return
    const ms = ((bClosed && aFinished) || (aClosed && bFinished))
      ? Math.min(postHalfCloseMs, lingerCloseMs)
      : postHalfCloseMs
    if (idleTimer) clearTimeout(idleTimer)
    idleTimer = setTimeout(() => { idleTimer = null; abort() }, ms)
    if (idleTimer.unref) idleTimer.unref()
  }
  const maybeEndBAfterPeerClose = () => {
    if (!aborted && bPeerClosed && bEnded && !bClosed && !b.destroyed && !bFinished) {
      bWriteClosed = true
      try { b.end() } catch { try { b.destroy() } catch {} }
    }
  }

  let canResumeA = true
  if (initialAData && initialAData.length > 0 && !aborted && !bWriteClosed && !bClosed && !b.destroyed) {
    try {
      canResumeA = b.write(initialAData)
    } catch {
      abort()
      canResumeA = false
    }
  }

  a.on('data', chunk => {
    if (aborted || bWriteClosed || bClosed || b.destroyed) return
    if (isHalfClosed()) armIdleTimer()
    if (!b.write(chunk)) a.pause()
  })
  if (!canResumeA || aEnded) {
    try { a.pause() } catch {}
  }
  b.on('drain', () => {
    if (!aborted && !bWriteClosed && !aClosed && !a.destroyed) a.resume()
  })
  a.on('end', () => {
    aEnded = true
    if (aborted) return
    if (!bWriteClosed && !bClosed && !b.destroyed && !bFinished) {
      try { b.end() } catch { return abort() }
    }
    armIdleTimer()
  })
  b.on('finish', () => {
    bFinished = true
    armIdleTimer()
    checkSettled()
  })

  b.on('data', chunk => {
    if (aborted || aClosed || a.destroyed) return
    if (isHalfClosed()) armIdleTimer()
    if (!a.write(chunk)) b.pause()
  })
  a.on('drain', () => {
    if (!aborted && !bClosed && !b.destroyed) b.resume()
  })
  b.on('end', () => {
    bEnded = true
    if (aborted) return
    if ((bWriteClosed || bPeerClosed) && !bClosed && !b.destroyed && !bFinished) {
      try { b.end() } catch {}
    }
    if (!aClosed && !a.destroyed && !aFinished) {
      try { a.end() } catch { return abort() }
    }
    armIdleTimer()
  })
  a.on('finish', () => {
    aFinished = true
    armIdleTimer()
    checkSettled()
  })

  a.on('error', abort)
  b.on('error', abort)

  a.once('close', () => {
    aClosed = true
    if (aborted || settled) return
    if (!aEnded || !aFinished) return abort()
    if (!bClosed && !b.destroyed && !bFinished) {
      try { b.end() } catch { return abort() }
    }
    armIdleTimer()
    checkSettled()
  })
  b.once('close', () => {
    bClosed = true
    if (aborted || settled) return
    if (!bEnded) return abort()
    if (!aClosed && !a.destroyed && !aFinished) {
      try { a.end() } catch { return abort() }
    }
    armIdleTimer()
    checkSettled()
  })

  if (!aborted && aEnded && !bWriteClosed && !bClosed && !b.destroyed && !bFinished) {
    try { b.end() } catch { abort() }
    armIdleTimer()
  }
  checkSettled()

  return {
    abort,
    canResumeA,
    stopAForward () {
      bWriteClosed = true
      // Keep draining (discarding) inbound upload chunks so the UDX receive window never stalls.
      try { a.resume() } catch {}
    },
    noteBPeerClosed () {
      bPeerClosed = true
      maybeEndBAfterPeerClose()
    }
  }
}

// ---------- rate-limited rejection log (D6) ----------
const REJECT_LOG_WINDOW_MS = 10000
const REJECT_LOG_GLOBAL_CAP = 5
let rejectWindowStart = Date.now()
let rejectWindowLogged = 0
let rejectWindowSuppressed = 0
const rejectKeyLastLog = new Map()

function logRejectedPeer (peerHex) {
  const now = Date.now()
  if (now - rejectWindowStart >= REJECT_LOG_WINDOW_MS) {
    if (rejectWindowSuppressed > 0) {
      log(`rejected ${rejectWindowSuppressed} additional unpaired connection attempt(s) in last ${REJECT_LOG_WINDOW_MS / 1000}s`)
    }
    rejectWindowStart = now
    rejectWindowLogged = 0
    rejectWindowSuppressed = 0
    for (const [k, t] of rejectKeyLastLog.entries()) {
      if (now - t >= REJECT_LOG_WINDOW_MS * 6) rejectKeyLastLog.delete(k)
    }
  }
  const prefix = peerHex.slice(0, 8)
  const last = rejectKeyLastLog.get(prefix) || 0
  if (now - last < REJECT_LOG_WINDOW_MS || rejectWindowLogged >= REJECT_LOG_GLOBAL_CAP) {
    rejectWindowSuppressed++
    return
  }
  rejectKeyLastLog.set(prefix, now)
  rejectWindowLogged++
  log('rejected unpaired key', prefix)
}

// ---------- status tracking + atomic status.json (0600) ----------
const status = {
  dht: 'starting',
  announced: false,
  nodes: parsedBootstrap.map(b => ({ node: b.spec, host: b.suggestedIp || b.host, port: b.port, ok: false, rtt_ms: null, error: 'pending' })),
  tickets: 'starting',
  apiPort: null,
  lastError: null
}

// Invite listeners state (declared before writeStatus so snapshots include pending_invites)
const inviteListeners = new Map()
const globalEvictableInviteStreams = new Set()
const badInvitePubkeyWarned = new Map()
let totalInviteStreams = 0
let lastInvitesDirMtimeMs = undefined
let lastInvitesError = null

function snapshotPendingInvites () {
  const items = []
  for (const entry of inviteListeners.values()) {
    if (entry.redeemed || entry.closed || entry.waitingForFlush) continue
    items.push({
      id: entry.id,
      label: entry.label,
      expires_at: entry.expiresAt,
      listening: Boolean(entry.listening && !entry.revoked && !entry.closing),
      _createdAt: entry.createdAt
    })
  }
  items.sort((a, b) => (a._createdAt - b._createdAt) || a.id.localeCompare(b.id))
  return items.map(({ _createdAt, ...rest }) => rest)
}

let dhtInstance = null
let lastReportedFirewalled = true
let lastReportedNatType = 'unknown'

function writeStatus () {
  if (keepaliveStatusTimer) {
    clearTimeout(keepaliveStatusTimer)
    keepaliveStatusTimer = null
  }
  const nat = classifyDhtNat(dhtInstance)
  lastReportedFirewalled = nat.firewalled
  lastReportedNatType = nat.nat_type
  const payload = {
    version: STATUS_VERSION,
    ts: new Date().toISOString(),
    pid: process.pid,
    config_sha: configSha,
    public_key: publicKeyHex,
    bootstrap: bootstrapList,
    nodes: status.nodes,
    dht: status.dht,
    announced: status.announced,
    firewalled: nat.firewalled,
    nat_type: nat.nat_type,
    tickets: status.tickets,
    api_port: status.apiPort,
    paired: effectiveAuth.ok ? effectiveAuth.keys.size : 0,
    allow_sha: allowState.ok ? allowState.sha : null,
    redeemed_sha: redeemedState.ok ? redeemedState.sha : null,
    revoked_sha: revokedState.ok ? revokedState.sha : null,
    pending_invites: snapshotPendingInvites(),
    bad_lines: allowState.ok ? allowState.badLines : 0,
    connections: totalConnections,
    keepalives: keepalives.count,
    forwards: forwards.count,
    forward_enabled: FORWARD_CFG.enabled,
    forward_ports: FORWARD_CFG.enabled ? FORWARD_CFG.portsSpec : null,
    last_error: status.lastError
  }
  const tmp = path.join(stateDir, `.status.json.tmp.${process.pid}.${crypto.randomBytes(4).toString('hex')}`)
  try {
    fs.writeFileSync(tmp, JSON.stringify(payload, null, 2) + '\n', { mode: 0o600 })
    fs.chmodSync(tmp, 0o600)
    fs.renameSync(tmp, statusFile)
  } catch (e) {
    try { fs.unlinkSync(tmp) } catch {}
    warn('could not write status.json:', e.code || e.message)
  }
}

// ---------- supervised ticketer + watchdog (D5, D12c) ----------
let ticketer = null
let ticketerGen = 0
let ticketerBackoffMs = TICKETER_MIN_BACKOFF_MS
let ticketerTimer = null
let ticketerUnsupported = false
let pendingMintCount = 0
let shuttingDown = false
let loopbackFailSince = null

function stripBrackets (hostname) {
  return hostname.startsWith('[') && hostname.endsWith(']') ? hostname.slice(1, -1) : hostname
}

function validateLoopbackOrigin (raw) {
  if (typeof raw !== 'string' || !raw) return null
  let u
  try { u = new URL(raw) } catch { return null }
  if (u.protocol !== 'http:') return null
  if (u.username || u.password || u.search || u.hash) return null
  if (u.pathname && u.pathname !== '/') return null
  const host = stripBrackets(u.hostname)
  if (host !== '127.0.0.1' && host !== '::1') return null
  if (!u.port || !/^\d{1,5}$/.test(u.port)) return null
  const port = Number(u.port)
  if (port < 1 || port > 65535) return null
  return { url: u, host, port, hostHeader: u.host }
}

function killTicketer (t, reason) {
  if (!t || t.dead) return
  t.dead = true
  if (ticketer === t) ticketer = null
  for (const p of t.pending.values()) {
    clearTimeout(p.timer)
    p.reject(Object.assign(new Error(reason || 'ticketer stopped'), { code: 'ticketer_exited', gen: t.gen, retryable: true }))
  }
  t.pending.clear()
  if (t.helloTimer) {
    clearTimeout(t.helloTimer)
    t.helloTimer = null
  }
  try { t.sock?.destroy() } catch {}
}

function scheduleTicketerRespawn (delayMs) {
  if (shuttingDown) return
  if (ticketerTimer) clearTimeout(ticketerTimer)
  const wait = delayMs ?? ticketerBackoffMs
  ticketerTimer = setTimeout(() => {
    ticketerTimer = null
    if (!shuttingDown && !ticketer) {
      startTicketer()
    }
  }, wait)
  if (ticketerTimer.unref) ticketerTimer.unref()
}

const KNOWN_TICKETER_ERROR_CODES = new Set([
  'unsupported', 'spawn_failed', 'shutdown',
  'absent', 'starting', 'draining', 'incompatible', 'inaccessible', 'conflict',
  'invalid_request', 'unsupported_purpose', 'unknown_profile', 'profile_not_served',
  'profile_scope_mismatch', 'ticket_unavailable', 'stale_instance', 'ticketer_exited',
  'ticket_timeout', 'overload', 'invalid_origin', 'invalid_ticket',
  'runtime_protocol', 'profile_mismatch', 'profile_parked', 'idle_exit',
  'invalid_runtime_state', 'session_authority_unavailable', 'invalid_runtime_identity',
  'invalid_api_origin', 'invalid_supervisor', 'control_timeout', 'authorization',
  'foreign_stale_lock', 'invalid_control_peer', 'unsafe_control_path',
  'unsafe_control_permissions', 'unsafe_control_peer', 'unsafe_control_pointer',
  'invalid_control_pointer', 'incomplete_control_response', 'oversized_control_response',
  'invalid_control_response', 'gateway_elevated', 'gateway_other_session',
  'home_mode_unsafe', 'uid_mismatch', 'socket_unreachable', 'gateway_not_running',
  'error'
])

function sanitizeTicketerCode (raw, fallback = 'unknown_error') {
  if (typeof raw !== 'string') return fallback
  return KNOWN_TICKETER_ERROR_CODES.has(raw) ? raw : fallback
}

function startTicketer () {
  if (shuttingDown) return null
  if (ticketerTimer) {
    clearTimeout(ticketerTimer)
    ticketerTimer = null
  }
  const gen = ++ticketerGen
  const sock = net.connect({ path: ticketSockPath })
  const t = {
    gen,
    sock,
    target: null,
    pending: new Map(),
    seq: 0,
    dead: false,
    connected: false,
    lastSockErr: null,
    readyDone: false,
    helloTimer: null,
    ready: null
  }
  ticketer = t

  t.ready = new Promise((resolve, reject) => {
    const finishOk = () => {
      if (t.readyDone) return
      t.readyDone = true
      if (t.helloTimer) { clearTimeout(t.helloTimer); t.helloTimer = null }
      resolve(t)
    }
    const finishErr = (err) => {
      if (t.readyDone) return
      t.readyDone = true
      if (t.helloTimer) { clearTimeout(t.helloTimer); t.helloTimer = null }
      reject(err)
    }

    const failHello = (lastError, errCode, { unsupported = false, retryable = true, killReason = null, respawnMs, quiet = false } = {}) => {
      if (unsupported) ticketerUnsupported = true
      status.tickets = unsupported ? 'unsupported' : 'error'
      status.apiPort = null
      status.lastError = lastError
      writeStatus()
      if (!quiet) warn(`ticketer[#${gen}] ${lastError}`)
      const errProps = { code: errCode, gen, retryable, ...(unsupported || errCode === 'invalid_origin' ? { httpStatus: 503 } : {}) }
      finishErr(Object.assign(new Error(lastError), errProps))
      if (killReason) killTicketer(t, killReason)
      if (respawnMs !== undefined) {
        scheduleTicketerRespawn(respawnMs)
      } else {
        ticketerBackoffMs = Math.min(ticketerBackoffMs * 2, 30000)
        scheduleTicketerRespawn()
      }
    }

    const failPostHello = (lastError, killReason) => {
      status.tickets = 'error'
      status.apiPort = null
      status.lastError = lastError
      writeStatus()
      warn(`ticketer[#${gen}] ${lastError}`)
      killTicketer(t, killReason)
      ticketerBackoffMs = Math.min(ticketerBackoffMs * 2, 30000)
      scheduleTicketerRespawn()
    }

    const extractErrCode = (msg, fallback) => (
      (typeof msg.error === 'object' && msg.error && msg.error.code)
        ? String(msg.error.code)
        : (typeof msg.error === 'string' ? msg.error : String(msg.reason_code || fallback))
    )

    const extractReasonCode = (msg) => {
      const raw = (typeof msg.error === 'object' && msg.error && typeof msg.error.reason_code === 'string')
        ? msg.error.reason_code
        : (typeof msg.reason_code === 'string' ? msg.reason_code : null)
      return sanitizeTicketerCode(raw, null)
    }

    t.helloTimer = setTimeout(() => {
      if (t.dead || t.readyDone) return
      failHello('ticketer hello timeout', 'ticket_unavailable', { killReason: 'hello timeout' })
    }, MINT_TIMEOUT_MS)
    if (t.helloTimer.unref) t.helloTimer.unref()

    const handleLine = line => {
      if (t.dead) return
      let msg
      try { msg = JSON.parse(line) } catch { msg = null }
      if (!msg || typeof msg !== 'object' || Array.isArray(msg)) {
        if (!t.target) {
          return failHello('malformed JSON from ticketer', 'ticket_unavailable', { killReason: 'malformed json' })
        }
        return failPostHello('malformed JSON from ticketer — disconnecting', 'malformed json')
      }
      if (!t.target) {
        if (msg.type === 'hello') {
          if (msg.protocol !== 1) {
            const protoLabel = typeof msg.protocol === 'number' && Number.isSafeInteger(msg.protocol)
              ? String(msg.protocol)
              : 'invalid'
            return failHello(`unsupported tickets protocol: ${protoLabel}`, 'unsupported', {
              unsupported: true, retryable: false, killReason: 'unsupported protocol', respawnMs: 60000
            })
          }
          const validated = validateLoopbackOrigin(msg.endpoint?.api_origin)
          if (!validated) {
            return failHello('refused non-loopback or missing api_origin in ticketer hello', 'invalid_origin', {
              retryable: false, killReason: 'invalid api_origin'
            })
          }
          t.target = validated
          ticketerUnsupported = false
          ticketerBackoffMs = TICKETER_MIN_BACKOFF_MS
          status.tickets = 'ok'
          status.apiPort = validated.port
          forwards.abortPort(validated.port)
          if (status.lastError && /ticket|api_origin/.test(status.lastError)) status.lastError = null
          log(`ticketer[#${gen}] ready (gateway loopback port ${validated.port})`)
          writeStatus()
          finishOk()
          return
        }
        if (msg.type === 'error') {
          const code = extractErrCode(msg, 'error')
          const reasonCode = extractReasonCode(msg)
          if (code === 'unsupported') {
            return failHello('hermes gateway tickets subcommand unavailable', 'unsupported', {
              unsupported: true, retryable: false, killReason: 'unsupported', respawnMs: 60000
            })
          }
          if (code === 'spawn_failed') {
            return failHello('failed to spawn ticketer', 'ticket_unavailable', { retryable: false, killReason: 'spawn failed' })
          }
          const safeCode = sanitizeTicketerCode(code, 'error')
          const detail = reasonCode ? `${safeCode} (${reasonCode})` : safeCode
          return failHello(`ticketer hello error: ${detail}`, 'ticket_unavailable', { killReason: 'hello error' })
        }
        return failHello('unexpected ticketer hello message', 'ticket_unavailable', { killReason: 'bad hello', quiet: true })
      }

      // Ticket response line — NEVER log msg or ticket value
      const id = msg.id !== undefined && msg.id !== null ? String(msg.id) : null
      if (!id) {
        // Upstream ticketer replies { id: null, ok: false, error: { code: 'invalid_request', ... } }
        // on unreadable/over-long lines; fail the oldest pending request immediately instead of stalling.
        if (msg.ok === false && t.pending.size > 0) {
          const firstKey = t.pending.keys().next().value
          const p = t.pending.get(firstKey)
          t.pending.delete(firstKey)
          clearTimeout(p.timer)
          const code = extractErrCode(msg, 'invalid_request')
          p.reject(Object.assign(new Error(`ticket refused: ${sanitizeTicketerCode(code)}`), { code, gen }))
        }
        return
      }
      const p = t.pending.get(id)
      if (!p) return
      t.pending.delete(id)
      clearTimeout(p.timer)
      if (msg.ok !== false && typeof msg.ticket === 'string' && TICKET_RE.test(msg.ticket)) {
        p.resolve(msg.ticket)
      } else if (msg.ok !== false && typeof msg.ticket === 'string') {
        warn(`ticketer[#${gen}] returned malformed ticket (rejected)`)
        p.reject(Object.assign(new Error('malformed ticket'), { code: 'invalid_ticket', httpStatus: 502, retryable: false, gen }))
      } else {
        const code = extractErrCode(msg, 'ticket_unavailable')
        p.reject(Object.assign(new Error(`ticket refused: ${sanitizeTicketerCode(code)}`), { code, gen }))
      }
    }

    // Bounded line framing over untrusted ticketer Unix socket (replaces unbounded readline).
    let lineChunks = []
    let lineBytes = 0
    const handleLineOverflow = () => {
      lineChunks = []
      lineBytes = 0
      if (!t.target) {
        failHello(`ticketer line exceeded ${MAX_TICKETER_LINE_BYTES} bytes`, 'ticket_unavailable', { killReason: 'line too long' })
      } else {
        failPostHello(`ticketer line exceeded ${MAX_TICKETER_LINE_BYTES} bytes — disconnecting`, 'line too long')
      }
    }

    sock.on('connect', () => {
      t.connected = true
    })

    sock.on('data', chunk => {
      if (t.dead) return
      let offset = 0
      while (offset < chunk.length) {
        const nl = chunk.indexOf(0x0a, offset)
        if (nl === -1) {
          const rem = chunk.subarray(offset)
          if (lineBytes + rem.length > MAX_TICKETER_LINE_BYTES) {
            return handleLineOverflow()
          }
          lineChunks.push(rem)
          lineBytes += rem.length
          return
        }
        const segLen = nl - offset
        if (lineBytes + segLen > MAX_TICKETER_LINE_BYTES) {
          return handleLineOverflow()
        }
        const tail = chunk.subarray(offset, nl)
        let lineBuf
        if (lineChunks.length === 0) {
          lineBuf = tail
        } else {
          lineChunks.push(tail)
          lineBuf = Buffer.concat(lineChunks, lineBytes + segLen)
          lineChunks = []
          lineBytes = 0
        }
        if (lineBuf.length > 0 && lineBuf[lineBuf.length - 1] === 0x0d) {
          lineBuf = lineBuf.subarray(0, lineBuf.length - 1)
        }
        offset = nl + 1
        handleLine(lineBuf.toString('utf8'))
        if (t.dead) return
      }
    })

    sock.on('error', err => {
      t.lastSockErr = err.code || err.message || 'error'
      if (t.dead) return
      if (!t.connected) {
        t.dead = true
        if (ticketer === t) ticketer = null
        failHello(`could not connect to ticketer socket (${t.lastSockErr})`, 'ticket_unavailable', { retryable: false })
        try { sock.destroy() } catch {}
      } else {
        try { sock.destroy() } catch {}
      }
    })

    sock.on('close', () => {
      const wasDead = t.dead
      t.dead = true
      if (ticketer === t) ticketer = null
      if (t.helloTimer) { clearTimeout(t.helloTimer); t.helloTimer = null }
      for (const p of t.pending.values()) {
        clearTimeout(p.timer)
        p.reject(Object.assign(new Error('ticketer disconnected'), { code: 'ticketer_exited', gen, retryable: true }))
      }
      t.pending.clear()

      if (!wasDead && !shuttingDown) {
        const detail = t.lastSockErr ? ` (${t.lastSockErr})` : ''
        log(`ticketer[#${gen}] disconnected${detail}`)
        failHello(`ticketer disconnected${detail}`, 'ticketer_exited', { quiet: true })
      } else {
        finishErr(Object.assign(new Error('ticketer closed'), { code: 'ticketer_exited', gen, retryable: true }))
      }
    })
  })

  t.ready.catch(() => {})
  return t
}

function isTicketerAlive (t) {
  return Boolean(
    t &&
    !t.dead &&
    t.target &&
    t.sock &&
    !t.sock.destroyed &&
    t.sock.writable
  )
}

async function getReadyTicketer () {
  if (ticketerUnsupported) {
    throw Object.assign(new Error('tickets unsupported'), { httpStatus: 503, code: 'unsupported', retryable: false })
  }
  if (!ticketer || ticketer.dead) startTicketer()
  const t = ticketer
  if (!t) throw Object.assign(new Error('shutting down'), { httpStatus: 503, code: 'shutdown', retryable: false })
  await t.ready
  if (!isTicketerAlive(t)) {
    throw Object.assign(new Error('ticketer not alive'), { code: 'ticketer_exited', gen: t.gen, retryable: true })
  }
  return t
}

// Single-flight generation replacement: only kill the exact generation that failed;
// concurrent callers await the same replacement generation instead of killing each other.
async function replaceTicketerForFailedGen (failedGen) {
  if (failedGen !== null && ticketer && ticketer.gen === failedGen) {
    killTicketer(ticketer, `stale generation ${failedGen}`)
  }
  return getReadyTicketer()
}

const RETRYABLE_TICKET_CODES = new Set(['ticket_unavailable', 'stale_instance', 'ticketer_exited', 'ticket_timeout'])
const FORBIDDEN_TICKET_CODES = new Set(['profile_not_served', 'unknown_profile', 'profile_scope_mismatch'])
const BAD_REQUEST_TICKET_CODES = new Set(['invalid_request', 'unsupported_purpose'])

async function mintOnce (t, purpose, profile) {
  if (!isTicketerAlive(t)) {
    throw Object.assign(new Error('ticketer dead or socket closed'), { code: 'ticketer_exited', gen: t?.gen ?? null, retryable: true })
  }
  if (pendingMintCount >= MAX_PENDING_MINTS) {
    throw Object.assign(new Error('too many pending mints'), { httpStatus: 503, code: 'overload', retryable: false })
  }
  pendingMintCount++
  try {
    const id = String(++t.seq)
    const req = { id, purpose }
    if (purpose !== 'interactive' && profile) req.profile = profile
    const ticket = await new Promise((resolve, reject) => {
      const failWrite = () => {
        if (t.pending.delete(id)) {
          clearTimeout(timer)
          reject(Object.assign(new Error('ticketer socket write failed'), { code: 'ticketer_exited', gen: t.gen, retryable: true }))
        }
      }
      const timer = setTimeout(() => {
        if (t.pending.delete(id)) {
          reject(Object.assign(new Error('ticket timeout'), { code: 'ticket_timeout', gen: t.gen, retryable: true }))
        }
      }, MINT_TIMEOUT_MS)
      if (timer.unref) timer.unref()
      t.pending.set(id, { resolve, reject, timer })
      try {
        t.sock.write(JSON.stringify(req) + '\n', err => {
          if (err) failWrite()
        })
      } catch {
        failWrite()
      }
    })
    return { ticket, target: t.target, gen: t.gen }
  } finally {
    pendingMintCount = Math.max(0, pendingMintCount - 1)
  }
}

async function mintWithSingleRetry (purpose, profile) {
  let t = null
  try {
    t = await getReadyTicketer()
    return await mintOnce(t, purpose, profile)
  } catch (e) {
    const code = e?.code || ''
    if (e?.retryable !== false && RETRYABLE_TICKET_CODES.has(code)) {
      const failedGen = t?.gen ?? e?.gen ?? null
      log(`mint returned ${code} (gen=${failedGen}); replacing ticketer if still active and retrying once`)
      try {
        const fresh = await replaceTicketerForFailedGen(failedGen)
        return await mintOnce(fresh, purpose, profile)
      } catch (e2) {
        throw classifyMintError(e2)
      }
    }
    throw classifyMintError(e)
  }
}

function classifyMintError (e) {
  if (e?.httpStatus) return e
  const code = e?.code || 'ticket_unavailable'
  if (FORBIDDEN_TICKET_CODES.has(code)) {
    return Object.assign(new Error('forbidden'), { httpStatus: 403, code })
  }
  if (BAD_REQUEST_TICKET_CODES.has(code)) {
    return Object.assign(new Error('bad request'), { httpStatus: 400, code })
  }
  return Object.assign(new Error('service unavailable'), { httpStatus: 503, code })
}

// Watchdog (D12c): detect stuck stale network namespace after `hermes` container recreation.
function noteLoopbackResult (ok, gen) {
  if (ok) {
    loopbackFailSince = null
    return
  }
  const now = Date.now()
  if (loopbackFailSince === null) {
    loopbackFailSince = now
  }
  if (gen && ticketer && ticketer.gen === gen) {
    killTicketer(ticketer, 'loopback connect failed')
    scheduleTicketerRespawn(TICKETER_MIN_BACKOFF_MS)
  }
  const elapsed = now - loopbackFailSince
  if (elapsed >= WATCHDOG_MS && !shuttingDown) {
    console.error(
      new Date().toISOString(),
      `FATAL: loopback to api_origin unreachable for ${Math.round(elapsed / 1000)}s — exiting so restart policy rejoins hermes network namespace`
    )
    status.lastError = 'loopback watchdog tripped'
    writeStatus()
    cleanupSync()
    process.exit(1)
  }
}

function probeLoopback () {
  if (shuttingDown || !ticketer || !ticketer.target) return
  const t = ticketer
  const { host, port } = t.target
  const sock = net.connect({ host, port })
  let settled = false
  const finish = (ok) => {
    if (settled) return
    settled = true
    clearTimeout(timer)
    sock.destroy()
    noteLoopbackResult(ok, t.gen)
  }
  const timer = setTimeout(() => finish(false), 2000)
  if (timer.unref) timer.unref()
  sock.once('connect', () => finish(true))
  sock.once('error', () => finish(false))
}

// ---------- route table, header policy & upgrade validation (D6) ----------
const PROFILE_COLLECTION_ROUTES = {
  active: new Set(['GET', 'POST']),
  import: new Set(['POST']),
  'projects/tree': new Set(['GET']),
  sessions: new Set(['GET']),
  'sessions/pull-requests': new Set(['POST']),
  'sessions/sidebar': new Set(['GET'])
}

const INTERACTIVE_WS_PATHS = new Set([
  '/api/ws',
  '/api/audio/speak-stream',
  '/api/audio/transcribe-stream'
])

const STRIP_HEADERS = new Set([
  'x-hermes-gateway-ticket',
  'x-hermes-session-token',
  'x-hermes-p2p-forward-ports',
  'authorization',
  'cookie',
  'forwarded',
  'expect',
  'keep-alive',
  'te',
  'proxy-connection',
  'trailer'
])

const HEADER_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/
const CTL_RE = /[\x00-\x1f\x7f]/

function validateProfileValue (val) {
  if (val === null || val === undefined) return { ok: true, profile: null }
  if (typeof val !== 'string') return { ok: false, profile: null }
  if (val.length > MAX_PROFILE_LEN || CTL_RE.test(val)) return { ok: false, profile: null }
  const s = val.trim()
  if (!s || s.toLowerCase() === 'current') return { ok: true, profile: null }
  return { ok: true, profile: s }
}

const PROTECTED_REQUEST_HEADERS = new Set([
  'content-length',
  'transfer-encoding',
  'host',
  'content-type'
])

function validateIncoming (req, { allowRelayLocal = false, allowForward = false } = {}) {
  let hdrStatus = ('origin' in req.headers || 'sec-fetch-site' in req.headers) ? 403 : 0
  // Reject Connection headers nominating framing headers, Host, or Content-Type
  // (request smuggling / body.profile media-type bypass).
  if (!hdrStatus) {
    for (const tok of parseConnectionTokens(req.headers.connection)) {
      if (PROTECTED_REQUEST_HEADERS.has(tok)) { hdrStatus = 400; break }
    }
  }
  const rawUrl = req.url || ''
  // Reject literal '#' to prevent URL-parser vs ASGI/uvicorn fragment desync.
  if (
    !rawUrl.startsWith('/') ||
    rawUrl.startsWith('//') ||
    rawUrl.includes('\\') ||
    rawUrl.includes('://') ||
    rawUrl.includes('#') ||
    CTL_RE.test(rawUrl)
  ) {
    return { ok: false, status: hdrStatus || 403 }
  }
  let u
  try {
    u = new URL(rawUrl, 'http://127.0.0.1')
  } catch {
    return { ok: false, status: hdrStatus || 400 }
  }
  if (u.origin !== 'http://127.0.0.1') {
    return { ok: false, status: hdrStatus || 403 }
  }
  // Reject dot-segments and encoded slash/backslash tricks before checking route prefix.
  const rawPathOnly = rawUrl.split('?', 1)[0]
  for (const seg of rawPathOnly.split('/')) {
    if (!seg) continue
    let dec
    try { dec = decodeURIComponent(seg) } catch { return { ok: false, status: hdrStatus || 400 } }
    if (dec === '.' || dec === '..' || dec.includes('/') || dec.includes('\\') || CTL_RE.test(dec)) {
      return { ok: false, status: hdrStatus || 403 }
    }
  }
  if (allowForward && rawPathOnly === FORWARD_POLICY_PATH) {
    return { ok: true, relayLocal: 'forward-policy', url: u, rawUrl, hdrStatus }
  }
  if (hdrStatus) return { ok: false, status: hdrStatus }
  if (allowRelayLocal && rawPathOnly === KEEPALIVE_PATH) {
    if (rawUrl !== KEEPALIVE_PATH) {
      return { ok: false, status: 400 }
    }
    return { ok: true, relayLocal: 'keepalive', url: u, cleanTarget: KEEPALIVE_PATH }
  }
  if (allowForward && isForwardPath(rawPathOnly)) {
    return { ok: true, relayLocal: 'forward', url: u, rawUrl }
  }
  if (!u.pathname.startsWith('/api/')) {
    return { ok: false, status: 403 }
  }
  if (u.searchParams.getAll('profile').length > 1) {
    return { ok: false, status: 400 }
  }
  return { ok: true, url: u, cleanTarget: stripTokenParam(rawUrl) }
}

function stripTokenParam (rawUrl) {
  const qIdx = rawUrl.indexOf('?')
  if (qIdx === -1) return rawUrl
  const pathPart = rawUrl.slice(0, qIdx)
  const queryPart = rawUrl.slice(qIdx + 1)
  const kept = []
  for (const pair of queryPart.split('&')) {
    if (!pair) continue
    const eq = pair.indexOf('=')
    const rawKey = eq === -1 ? pair : pair.slice(0, eq)
    let key
    try { key = decodeURIComponent(rawKey.replace(/\+/g, ' ')) } catch { key = rawKey }
    if (key === 'token') continue
    kept.push(pair)
  }
  return kept.length > 0 ? `${pathPart}?${kept.join('&')}` : pathPart
}

function parseConnectionTokens (rawConn) {
  const tokens = new Set()
  if (rawConn !== undefined) {
    const connStr = Array.isArray(rawConn) ? rawConn.join(',') : String(rawConn)
    for (const part of connStr.split(',')) {
      const tok = part.trim().toLowerCase()
      if (tok) tokens.add(tok)
    }
  }
  return tokens
}

// Strip auth/proxy headers plus RFC 9110 §7.6.1 hop-by-hop headers (and any header names
// listed in the client's Connection header) so clients never control the upstream connection mode.
function sanitizeHeaders (rawHeaders, targetHostHeader, { isUpgrade = false } = {}) {
  const connTokens = parseConnectionTokens(rawHeaders.connection)
  const out = {}
  for (const [k, v] of Object.entries(rawHeaders)) {
    const lk = k.toLowerCase()
    if (STRIP_HEADERS.has(lk) || lk.startsWith('x-forwarded-')) continue
    const dropByConn = connTokens.has(lk) && !PROTECTED_REQUEST_HEADERS.has(lk)
    if (!isUpgrade && (lk === 'connection' || lk === 'upgrade' || dropByConn)) continue
    if (isUpgrade && lk !== 'upgrade' && lk !== 'connection' && dropByConn) continue
    out[lk] = v
  }
  if (isUpgrade) out.connection = 'Upgrade'
  out.host = targetHostHeader
  return out
}

// Strip RFC 9110 §7.6.1 hop-by-hop response headers so upstream Connection: keep-alive never
// overrides the client's Connection: close on res.writeHead().
function sanitizeResponseHeaders (rawHeaders) {
  const connTokens = parseConnectionTokens(rawHeaders.connection)
  const out = {}
  for (const [k, v] of Object.entries(rawHeaders)) {
    const lk = k.toLowerCase()
    if (
      lk === 'connection' || lk === 'keep-alive' || lk === 'proxy-connection' ||
      lk === 'upgrade' || lk === 'te' || connTokens.has(lk)
    ) continue
    out[lk] = v
  }
  return out
}

// Mirrors upstream hermes_cli/dashboard_auth/native_http.py & apps/desktop/electron/local-gateway.ts.
// Only /api/profiles/sessions/sidebar reads recents_profile; all other unprefixed routes read profile only.
function restGrant (method, pathname, searchParams) {
  const m = (method || 'GET').toUpperCase()
  const p = pathname.replace(/\/+$/, '')
  if (m === 'POST' && p === '/api/profiles') {
    return ['native-profile-create', null]
  }
  if (p.startsWith('/api/profiles/')) {
    const suffix = p.slice('/api/profiles/'.length)
    if (suffix) {
      const colMethods = PROFILE_COLLECTION_ROUTES[suffix]
      if (colMethods && colMethods.has(m)) {
        const key = suffix === 'sessions/sidebar' ? 'recents_profile' : 'profile'
        if (searchParams.getAll(key).length > 1) return null
        const pv = validateProfileValue(searchParams.get(key))
        return pv.ok ? ['native-http', pv.profile] : null
      }
      const slash = suffix.indexOf('/')
      const rawName = slash === -1 ? suffix : suffix.slice(0, slash)
      let name
      try { name = decodeURIComponent(rawName) } catch { return null }
      const pv = validateProfileValue(name)
      if (!pv.ok) return null
      if (slash === -1 && (m === 'PATCH' || m === 'DELETE')) {
        return ['native-profile-registry', pv.profile]
      }
      return ['native-http', pv.profile]
    }
  }
  const pv = validateProfileValue(searchParams.get('profile'))
  return pv.ok ? ['native-http', pv.profile] : null
}

// Routes whose JSON schema takes no `profile` field (or query-only profile) and allows large
// payloads (/api/chat/image-upload ~33.4 MiB, /api/files/upload ~100 MiB,
// /api/audio/transcribe ~33.4 MiB, /api/ops/transfer/chunk ~10.67 MiB).
const SKIP_JSON_BODY_INSPECT_PATHS = new Set([
  '/api/chat/image-upload',
  '/api/files/upload',
  '/api/audio/transcribe',
  '/api/ops/transfer/chunk'
])

// Per-route JSON body caps matching upstream ceilings for routes that carry profile in JSON body.
const ROUTE_JSON_BODY_CAPS = new Map([
  ['/api/sessions/import', 26 * 1024 * 1024] // upstream _SESSION_IMPORT_MAX_BYTES = 25 MiB (+1 MiB slack)
])

function jsonBodyLimitForPath (pathname) {
  return ROUTE_JSON_BODY_CAPS.get(pathname.replace(/\/+$/, '')) ?? MAX_JSON_BODY_BYTES
}

function shouldInspectJsonBody (req, pathname, purpose, urlProfile) {
  if (purpose !== 'native-http' || urlProfile !== null) return false
  if (SKIP_JSON_BODY_INSPECT_PATHS.has(pathname.replace(/\/+$/, ''))) return false
  const method = (req.method || 'GET').toUpperCase()
  const clRaw = req.headers['content-length']
  const hasTe = 'transfer-encoding' in req.headers
  if (clRaw !== undefined && !hasTe && Number(clRaw) === 0) return false
  if ((method === 'GET' || method === 'HEAD' || method === 'OPTIONS') && clRaw === undefined && !hasTe) return false
  const ct = String(req.headers['content-type'] || '').split(';', 1)[0].trim().toLowerCase()
  return !ct || ct === 'application/json' || (ct.startsWith('application/') && ct.endsWith('+json'))
}

// Process-wide buffered JSON body budget (charged at ~3x for chunks + concat + utf8/JSON.parse)
// so concurrent large saves cannot OOM the 256M sidecar.
let totalBufferedBytes = 0

function readCappedBody (req, limit, isAborted) {
  return new Promise((resolve, reject) => {
    const clRaw = req.headers['content-length']
    if (clRaw !== undefined && !('transfer-encoding' in req.headers)) {
      const cl = Number(clRaw)
      if (Number.isFinite(cl)) {
        if (cl > limit) {
          return reject(Object.assign(new Error('payload too large'), { httpStatus: 413 }))
        }
        if (totalBufferedBytes + cl * BUFFER_MEM_FACTOR > MAX_TOTAL_BUFFERED_BYTES) {
          return reject(Object.assign(new Error('buffer budget exceeded'), { httpStatus: 503 }))
        }
      }
    }
    const chunks = []
    let size = 0
    let reserved = 0
    let done = false
    let released = false
    const release = () => {
      if (released) return
      released = true
      totalBufferedBytes = Math.max(0, totalBufferedBytes - reserved)
      reserved = 0
    }
    const finishErr = err => {
      if (done) return
      done = true
      chunks.length = 0
      cleanup()
      release()
      reject(err)
    }
    const onData = chunk => {
      if (done) return
      if (isAborted()) return finishErr(Object.assign(new Error('aborted'), { aborted: true }))
      size += chunk.length
      if (size > limit) {
        return finishErr(Object.assign(new Error('payload too large'), { httpStatus: 413 }))
      }
      const charge = chunk.length * BUFFER_MEM_FACTOR
      if (totalBufferedBytes + charge > MAX_TOTAL_BUFFERED_BYTES) {
        return finishErr(Object.assign(new Error('buffer budget exceeded'), { httpStatus: 503 }))
      }
      totalBufferedBytes += charge
      reserved += charge
      chunks.push(chunk)
    }
    const onEnd = () => {
      if (done) return
      done = true
      cleanup()
      const body = Buffer.concat(chunks)
      chunks.length = 0
      resolve({ body, release })
    }
    const onAbort = () => finishErr(Object.assign(new Error('aborted'), { aborted: true }))
    const cleanup = () => {
      req.removeListener('data', onData)
      req.removeListener('end', onEnd)
      req.removeListener('aborted', onAbort)
      req.removeListener('error', onAbort)
    }
    req.on('data', onData)
    req.on('end', onEnd)
    req.on('aborted', onAbort)
    req.on('error', onAbort)
  })
}

const GENERIC_STATUS_TEXT = {
  400: 'Bad Request',
  403: 'Forbidden',
  405: 'Method Not Allowed',
  413: 'Payload Too Large',
  502: 'Bad Gateway',
  503: 'Service Unavailable'
}

// Detach srvSock from http.Server on an early error/close response while request bytes may
// still be arriving: stop stream->local forwarding, black-hole srvSock reads (never parse
// buffered bytes as a new request, no EPIPE on local), and destroy once flushed + ended (or 2s
// after flush).
function detachSrvSockForClose (req, res, srvSock, onFlush) {
  srvSock[CONN_CLOSING] = true
  srvSock[STOP_REQ_FORWARD]?.()
  try { req.resume() } catch {}
  try { res.detachSocket(srvSock) } catch {}
  srvSock.removeAllListeners('data')
  srvSock.on('data', () => {})
  srvSock.resume()

  let postFinishTimer = null
  const clearPost = () => { if (postFinishTimer) { clearTimeout(postFinishTimer); postFinishTimer = null } }
  srvSock.once('finish', () => {
    if (onFlush) onFlush()
    if (srvSock.readableEnded) { try { srvSock.destroy() } catch {} }
    else {
      postFinishTimer = setTimeout(() => { try { srvSock.destroy() } catch {} }, 2000)
      if (postFinishTimer.unref) postFinishTimer.unref()
    }
  })
  srvSock.once('end', () => {
    if (srvSock.readableEnded && srvSock.writableFinished) { clearPost(); try { srvSock.destroy() } catch {} }
  })
  srvSock.once('close', clearPost)
}

function formatHttpErrorResponse (code) {
  const text = GENERIC_STATUS_TEXT[code] || 'Error'
  const body = text + '\n'
  return (
    `HTTP/1.1 ${code} ${text}\r\n` +
    'Content-Type: text/plain; charset=utf-8\r\n' +
    `Content-Length: ${Buffer.byteLength(body)}\r\n` +
    'Connection: close\r\n\r\n' +
    body
  )
}

function sendHttpError (req, res, code, onDetach) {
  if (res.destroyed || res.writableEnded) return
  const body = (GENERIC_STATUS_TEXT[code] || 'Error') + '\n'
  const srvSock = req?.socket || null
  if (srvSock) srvSock[CONN_CLOSING] = true
  if (!res.headersSent && req && !req.complete && srvSock && !srvSock.destroyed && srvSock.writable) {
    try {
      detachSrvSockForClose(req, res, srvSock)
      if (onDetach) onDetach()
      srvSock.end(formatHttpErrorResponse(code))
      return
    } catch {
      try { srvSock.destroy() } catch {}
      return
    }
  }
  try {
    if (!res.headersSent) {
      res.writeHead(code, {
        'content-type': 'text/plain; charset=utf-8',
        'content-length': Buffer.byteLength(body),
        connection: 'close'
      })
    }
    res.end(body)
  } catch {
    try { res.destroy() } catch {}
  }
}

// Relay a gateway-originated early error/close response while the client may still be uploading:
// keep downstream-close/revocation wired to destroy upstream, reset an idle timeout on progress,
// and close srvSock cleanly after flush.
function relayEarlyGatewayResponse (req, res, srvSock, up, upRes, onDone) {
  const code = upRes.statusCode || 502
  const statusMsg = upRes.statusMessage || GENERIC_STATUS_TEXT[code] || ''
  const raw = upRes.rawHeaders || []
  const connTokens = parseConnectionTokens(upRes.headers?.connection)
  let isChunked = false
  for (let i = 0; i + 1 < raw.length; i += 2) {
    if (raw[i].toLowerCase() === 'transfer-encoding' && /\bchunked\b/i.test(raw[i + 1])) { isChunked = true; break }
  }
  let head = `HTTP/1.1 ${code}${statusMsg ? ' ' + statusMsg : ''}\r\n`
  for (let i = 0; i + 1 < raw.length; i += 2) {
    const lk = raw[i].toLowerCase()
    if (
      lk === 'connection' || lk === 'keep-alive' || lk === 'proxy-connection' ||
      lk === 'upgrade' || lk === 'te' || connTokens.has(lk) ||
      (isChunked && lk === 'content-length')
    ) continue
    head += `${raw[i]}: ${raw[i + 1]}\r\n`
  }
  head += 'Connection: close\r\n\r\n'

  let relayEnded = false
  let idleTimer = null
  let doneCalled = false
  const finishMeta = () => {
    if (doneCalled) return
    doneCalled = true
    if (idleTimer) { clearTimeout(idleTimer); idleTimer = null }
    if (onDone) onDone()
  }
  const destroyUpstream = () => {
    try { upRes.destroy() } catch {}
    try { up.destroy() } catch {}
  }
  const abortEarly = () => {
    if (relayEnded) return
    relayEnded = true
    destroyUpstream()
    try { srvSock.destroy() } catch {}
    srvSock[ABORT_STREAM]?.()
    finishMeta()
  }
  const touchIdle = () => {
    if (relayEnded || srvSock.writableFinished) return
    if (idleTimer) clearTimeout(idleTimer)
    idleTimer = setTimeout(abortEarly, HALF_CLOSE_IDLE_MS)
    if (idleTimer.unref) idleTimer.unref()
  }

  detachSrvSockForClose(req, res, srvSock, () => {
    relayEnded = true
    setImmediate(() => { try { up.destroy() } catch {} })
    finishMeta()
  })
  srvSock.once('close', () => {
    if (!relayEnded) { relayEnded = true; destroyUpstream() }
    finishMeta()
  })
  srvSock.on('drain', touchIdle)

  upRes.on('error', abortEarly)
  upRes.on('aborted', abortEarly)
  upRes.on('close', () => { if (!upRes.complete && !relayEnded) abortEarly() })

  touchIdle()
  try { srvSock.write(head) } catch { return abortEarly() }
  upRes.on('data', chunk => {
    if (relayEnded || srvSock.destroyed || !srvSock.writable) return abortEarly()
    touchIdle()
    try {
      const payload = isChunked
        ? Buffer.concat([Buffer.from(chunk.length.toString(16) + '\r\n'), chunk, Buffer.from('\r\n')])
        : chunk
      if (!srvSock.write(payload)) {
        upRes.pause()
        srvSock.once('drain', () => { if (!relayEnded && !upRes.destroyed) upRes.resume() })
      }
    } catch { abortEarly() }
  })
  upRes.on('end', () => {
    if (!relayEnded && !srvSock.destroyed && srvSock.writable) {
      try { srvSock.end(isChunked ? '0\r\n\r\n' : undefined) } catch { abortEarly() }
    }
  })
}

function sendUpgradeError (socket, code) {
  if (!socket || socket.destroyed || !socket.writable) return
  try {
    socket.end(formatHttpErrorResponse(code), () => { try { socket.destroy() } catch {} })
    const t = setTimeout(() => { try { socket.destroy() } catch {} }, 500)
    if (t.unref) t.unref()
  } catch {
    try { socket.destroy() } catch {}
  }
}

function forceCloseInHttpHead (headStr) {
  const lines = headStr.split('\r\n')
  const out = [lines[0]]
  for (let i = 1; i < lines.length; i++) {
    const line = lines[i]
    if (!line) continue
    const lower = line.toLowerCase()
    if (lower.startsWith('connection:') || lower.startsWith('keep-alive:')) continue
    out.push(line)
  }
  out.push('Connection: close')
  return out.join('\r\n')
}

// Minimal RFC 9112 chunked transfer-coding detector, used solely for refused-upgrade relays.
// Returns 'more' | 'done' | 'error' so invalid framing aborts the relay instead of completing it.
function makeChunkedEndDetector () {
  let state = 'size'
  let buf = Buffer.alloc(0)
  let remaining = 0
  return function feed (chunk) {
    if (state === 'done' || state === 'error') return state
    if (chunk && chunk.length) buf = Buffer.concat([buf, chunk])
    while (buf.length > 0 && state !== 'done' && state !== 'error') {
      if (state === 'size') {
        const nl = buf.indexOf('\r\n')
        if (nl === -1) return 'more'
        const line = buf.subarray(0, nl).toString('latin1').split(';', 1)[0].trim()
        buf = buf.subarray(nl + 2)
        if (!/^[0-9a-fA-F]+$/.test(line)) { state = 'error'; return 'error' }
        remaining = parseInt(line, 16)
        state = remaining === 0 ? 'trailer' : 'data'
      } else if (state === 'data') {
        if (buf.length < remaining) {
          remaining -= buf.length
          buf = Buffer.alloc(0)
          return 'more'
        }
        buf = buf.subarray(remaining)
        remaining = 0
        state = 'data_crlf'
      } else if (state === 'data_crlf') {
        if (buf.length < 2) return 'more'
        if (buf[0] !== 13 || buf[1] !== 10) { state = 'error'; return 'error' }
        buf = buf.subarray(2)
        state = 'size'
      } else if (state === 'trailer') {
        const nl = buf.indexOf('\r\n')
        if (nl === -1) return 'more'
        if (nl === 0) {
          buf = buf.subarray(2)
          state = 'done'
          return 'done'
        }
        buf = buf.subarray(nl + 2)
      }
    }
    return state === 'done' ? 'done' : state === 'error' ? 'error' : 'more'
  }
}

// ---------- internal authenticating proxy (private mkdtemp 0700) ----------
// proxy.sock lives as long as the process, so it goes in the service manager's runtime directory
// when there is one (systemd RuntimeDirectory= exports RUNTIME_DIRECTORY, ':'-joined when several
// are set). The temp dir is the fallback for Docker and manual runs only: systemd-tmpfiles ages
// /tmp, a unit's PrivateTmp included, and unlinks the socket under a sidecar that has been up
// longer than the age limit, after which every admitted stream is reset.
const SOCK_PATH_MAX_BYTES = 103 // sun_path is 104 bytes on macOS, 108 on Linux, including the NUL
function mkProxySockDir (base) {
  const dir = fs.mkdtempSync(path.join(base, 'hermes-p2p-'))
  try {
    fs.chmodSync(dir, 0o700)
  } catch (err) {
    try { fs.rmdirSync(dir) } catch {}
    throw err
  }
  return dir
}
function createProxySockDir () {
  const raw = String(process.env.RUNTIME_DIRECTORY || '')
  if (raw) {
    const first = raw.split(':')[0]
    let reason = 'not an existing absolute directory'
    try {
      if (path.isAbsolute(first) && fs.statSync(first).isDirectory()) {
        // 'hermes-p2p-XXXXXX' is what mkdtemp appends; check the length before creating anything.
        if (Buffer.byteLength(path.join(first, 'hermes-p2p-XXXXXX', 'proxy.sock')) > SOCK_PATH_MAX_BYTES) {
          reason = 'socket path too long'
        } else {
          return mkProxySockDir(first)
        }
      }
    } catch (err) {
      reason = String(err?.code || 'unusable')
    }
    warn(`ignoring RUNTIME_DIRECTORY (${reason}); proxy.sock falls back to the temp dir`)
  }
  return mkProxySockDir(os.tmpdir())
}
const sockDir = createProxySockDir()
const sockPath = path.join(sockDir, 'proxy.sock')

// A failed hand-off resets the peer's stream, so it must leave a trace: one line per window, with
// the count it stands for. A peer that went away or was revoked mid-connect is not a failure.
const PROXY_SOCK_GONE_CODES = new Set(['ENOENT', 'ENOTDIR', 'ECONNREFUSED'])
let proxyHandoffLastLog = 0
let proxyHandoffSuppressed = 0
const peerGoneError = message => Object.assign(new Error(message), { peerGone: true })

function logProxyHandoffFailure (peerHex, err) {
  if (shuttingDown || err?.peerGone) return
  const now = Date.now()
  if (now - proxyHandoffLastLog < REJECT_LOG_WINDOW_MS) {
    proxyHandoffSuppressed++
    return
  }
  const code = /^[A-Z][A-Z0-9_]{0,31}$/.test(String(err?.code || '')) ? err.code : 'ERROR'
  const detail = PROXY_SOCK_GONE_CODES.has(code)
    ? `${sockPath} is gone; no paired device can connect until the sidecar is restarted`
    : sockPath
  const more = proxyHandoffSuppressed > 0 ? `, ${proxyHandoffSuppressed} more since the last report` : ''
  proxyHandoffLastLog = now
  proxyHandoffSuppressed = 0
  warn(`proxy hand-off failed for peer ${peerHex.slice(0, 8)}: ${code} (${detail}${more})`)
}

// Explicit per-connection 16-byte nonce correlation over proxy.sock (Findings #4 & #5):
// no FIFO ordering that could shift peer attribution on timeouts, and clean teardown if
// the peer aborts/unpairs while connectToProxy is in flight.
const PROXY_TOKEN_BYTES = 16
const pendingProxyConns = new Map() // tokHex -> { peerHex, pair, local, resolve, reject, timer, settled }

function connectToProxy (peerHex, pair) {
  return new Promise((resolve, reject) => {
    const tok = crypto.randomBytes(PROXY_TOKEN_BYTES)
    const tokHex = tok.toString('hex')
    let delayTimer = null
    const entry = {
      peerHex,
      pair,
      local: null,
      resolve,
      reject,
      timer: null,
      settled: false
    }

    const fail = (err) => {
      if (entry.settled) return
      entry.settled = true
      if (entry.timer) { clearTimeout(entry.timer); entry.timer = null }
      if (delayTimer) { clearTimeout(delayTimer); delayTimer = null }
      pendingProxyConns.delete(tokHex)
      if (pair.cancelConnect === cancelConnect) pair.cancelConnect = null
      try { entry.local?.destroy() } catch {}
      reject(err)
    }

    const cancelConnect = () => fail(peerGoneError('proxy.sock connect cancelled'))
    pair.cancelConnect = cancelConnect

    const startConnect = () => {
      delayTimer = null
      if (entry.settled || pair.closed || pair.revoked || pair.stream.destroyed || !isPeerAllowed(peerHex)) {
        return fail(peerGoneError('peer closed before proxy connect'))
      }
      pendingProxyConns.set(tokHex, entry)
      entry.timer = setTimeout(() => fail(Object.assign(new Error('proxy.sock connect timeout'), { code: 'ETIMEDOUT' })), 2000)
      if (entry.timer.unref) entry.timer.unref()

      const local = net.connect({ path: sockPath, allowHalfOpen: true })
      entry.local = local
      local.once('connect', () => {
        if (entry.settled) return
        try {
          local.write(tok)
        } catch (err) {
          fail(err)
        }
      })
      local.once('error', fail)
    }

    if (PROXY_CONNECT_DELAY_MS > 0) {
      delayTimer = setTimeout(startConnect, PROXY_CONNECT_DELAY_MS)
      if (delayTimer.unref) delayTimer.unref()
    } else {
      startConnect()
    }
  })
}

async function handleProxyRequest (req, res) {
  const srvSock = req.socket
  // Never process a pipelined request after an error/closing response on this connection (R3#3).
  if (srvSock?.[CONN_CLOSING]) {
    req.resume()
    return
  }
  const peerHex = srvSock?.[PEER_KEY] || null
  const cancelSet = srvSock?.[CANCEL_SET] || null
  if (srvSock) srvSock[HTTP_IN_FLIGHT] = (srvSock[HTTP_IN_FLIGHT] || 0) + 1
  let inFlightDec = false
  const decInFlight = () => {
    if (inFlightDec) return
    inFlightDec = true
    if (srvSock) srvSock[HTTP_IN_FLIGHT] = Math.max(0, (srvSock[HTTP_IN_FLIGHT] || 1) - 1)
  }

  const v = validateIncoming(req, { allowRelayLocal: true, allowForward: true })
  if (v.ok && v.relayLocal === 'keepalive') {
    keepalives.handleRequest(req, res, srvSock, peerHex, cancelSet, decInFlight)
    return
  }
  if (v.ok && v.relayLocal === 'forward-policy') {
    forwards.handlePolicyRequest(req, res, srvSock, peerHex, decInFlight, v.hdrStatus)
    return
  }
  if (v.ok && v.relayLocal === 'forward') {
    forwards.handleNonUpgradeRequest(req, res, srvSock, peerHex, decInFlight)
    return
  }

  let cancelled = false
  let earlyRelaying = false
  let up = null
  let upResRef = null
  let reqAgent = null
  let continueTimer = null
  let releaseBodyBudget = null
  const clearContinueTimer = () => {
    if (continueTimer) { clearTimeout(continueTimer); continueTimer = null }
  }
  const destroyReqAgent = () => {
    if (reqAgent) {
      const a = reqAgent
      reqAgent = null
      try { a.destroy() } catch {}
    }
  }
  const destroyUpstream = () => {
    clearContinueTimer()
    if (upResRef) { try { upResRef.destroy() } catch {} }
    if (up) { try { up.destroy() } catch {} }
    destroyReqAgent()
  }
  const freeBudget = () => {
    if (releaseBodyBudget) {
      const fn = releaseBodyBudget
      releaseBodyBudget = null
      fn()
    }
  }
  const cancel = () => {
    if (cancelled) return
    cancelled = true
    freeBudget()
    destroyUpstream()
    if (earlyRelaying && srvSock && !srvSock.destroyed) {
      try { srvSock.destroy() } catch {}
    }
  }
  const onErrorDetach = () => {
    decInFlight()
    freeBudget()
    if (cancelSet) cancelSet.delete(cancel)
  }
  const isAborted = () => (
    cancelled ||
    (!earlyRelaying && req.destroyed && !req.complete) ||
    (!earlyRelaying && res.destroyed) ||
    !srvSock ||
    srvSock.destroyed ||
    (peerHex !== null && !isPeerAllowed(peerHex))
  )

  const onReqAborted = () => { if (!earlyRelaying) cancel() }
  const onResFinish = () => {
    if (earlyRelaying) return
    decInFlight()
    if (reqAgent) {
      try { up?.destroy() } catch {}
      destroyReqAgent()
    }
    // With httpAllowHalfOpen=true, close srvSock explicitly once the peer has sent EOF
    // and no further pipelined request is in flight (never while CONN_CLOSING relay owns it).
    if (srvSock && !srvSock[CONN_CLOSING]) {
      setImmediate(() => {
        if (
          srvSock.readableEnded &&
          (srvSock[HTTP_IN_FLIGHT] || 0) === 0 &&
          !srvSock[UPGRADED] &&
          !srvSock[CONN_CLOSING] &&
          !srvSock.destroyed &&
          !srvSock.writableEnded
        ) {
          try { srvSock.end() } catch {}
        }
      })
    }
  }
  const onResClose = () => {
    if (earlyRelaying) return
    decInFlight()
    freeBudget()
    if (cancelSet) cancelSet.delete(cancel)
    if (!res.writableEnded) cancel()
    else if (reqAgent) {
      try { up?.destroy() } catch {}
      destroyReqAgent()
    }
  }

  if (cancelSet) cancelSet.add(cancel)
  req.once('aborted', onReqAborted)
  res.once('finish', onResFinish)
  res.once('close', onResClose)

  try {
    if (!v.ok) {
      return sendHttpError(req, res, v.status, onErrorDetach)
    }
    const grant = restGrant(req.method, v.url.pathname, v.url.searchParams)
    if (!grant) {
      return sendHttpError(req, res, 400, onErrorDetach)
    }
    let [purpose, profile] = grant

    let bufferedBody = null
    if (shouldInspectJsonBody(req, v.url.pathname, purpose, profile)) {
      try {
        const resBody = await readCappedBody(req, jsonBodyLimitForPath(v.url.pathname), isAborted)
        bufferedBody = resBody.body
        releaseBodyBudget = resBody.release
      } catch (e) {
        if (e?.aborted || isAborted()) return
        return sendHttpError(req, res, e?.httpStatus || 400, onErrorDetach)
      }
      if (isAborted()) return
      if (bufferedBody.length > 0) {
        let parsed = null
        try {
          parsed = JSON.parse(bufferedBody.toString('utf8'))
        } catch {
          // Malformed JSON: leave profile unscoped so upstream route validation owns the 400/422.
        }
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed) && typeof parsed.profile === 'string') {
          const pv = validateProfileValue(parsed.profile)
          if (!pv.ok) {
            return sendHttpError(req, res, 400, onErrorDetach)
          }
          profile = pv.profile
        }
      }
    }

    if (isAborted()) return

    let minted
    try {
      minted = await mintWithSingleRetry(purpose, profile)
    } catch (e) {
      if (isAborted()) return
      log('rest mint refused:', sanitizeTicketerCode(e?.code, 'unknown_error'))
      return sendHttpError(req, res, e?.httpStatus || 503, onErrorDetach)
    }

    if (isAborted()) return

    const clRaw = req.headers['content-length']
    const hasStreamBody = bufferedBody === null && (
      'transfer-encoding' in req.headers ||
      (clRaw !== undefined && Number.isFinite(Number(clRaw)) && Number(clRaw) > 0)
    )
    const headers = sanitizeHeaders(req.headers, minted.target.hostHeader)
    headers['x-hermes-gateway-ticket'] = minted.ticket
    if (hasStreamBody) {
      headers.expect = '100-continue'
      // Per-request keep-alive agent: uvicorn keeps the socket open and discards remaining body
      // instead of closing with RST (httptools_impl.py), while isolating this socket from globalAgent.
      reqAgent = new http.Agent({ keepAlive: true, maxSockets: 1 })
    }

    let settled = false
    let upGotResponse = false
    let pipeStarted = false
    try {
      up = http.request({
        host: minted.target.host,
        port: minted.target.port,
        method: req.method,
        path: v.cleanTarget,
        ...(reqAgent ? { agent: reqAgent } : {}),
        headers
      }, upRes => {
        upGotResponse = true
        upResRef = upRes
        clearContinueTimer()
        if (isAborted()) {
          destroyUpstream()
          return
        }
        noteLoopbackResult(true, minted.gen)
        // Any response arriving before the client finished uploading (including early 200 on a
        // streaming upload!) must stop forwarding, force Connection: close, and destroy up+reqAgent.
        const isEarlyClose = !req.complete && (
          hasStreamBody ||
          (upRes.statusCode || 502) >= 400 ||
          /\bclose\b/i.test(String(upRes.headers.connection || ''))
        )
        if (isEarlyClose && srvSock && !srvSock.destroyed && srvSock.writable) {
          earlyRelaying = true
          req.removeListener('aborted', onReqAborted)
          res.removeListener('finish', onResFinish)
          res.removeListener('close', onResClose)
          try { req.unpipe(up) } catch {}
          return relayEarlyGatewayResponse(req, res, srvSock, up, upRes, () => {
            decInFlight()
            freeBudget()
            if (cancelSet) cancelSet.delete(cancel)
            setImmediate(() => {
              try { up?.destroy() } catch {}
              destroyReqAgent()
            })
          })
        }
        res.writeHead(upRes.statusCode || 502, sanitizeResponseHeaders(upRes.headers))
        const onUpDrop = () => {
          if (!res.writableEnded) {
            try { res.destroy() } catch {}
            srvSock?.[ABORT_STREAM]?.()
          }
          destroyReqAgent()
        }
        upRes.on('error', onUpDrop)
        upRes.on('aborted', onUpDrop)
        upRes.on('close', () => {
          if (!upRes.complete && !res.writableEnded) onUpDrop()
          else if (reqAgent) {
            setImmediate(() => {
              try { up?.destroy() } catch {}
              destroyReqAgent()
            })
          }
        })
        upRes.pipe(res)
      })
    } catch (err) {
      clearContinueTimer()
      freeBudget()
      destroyReqAgent()
      log('rest http.request failed:', err?.code || err?.name || 'error')
      return sendHttpError(req, res, 502, onErrorDetach)
    }

    up.on('error', err => {
      clearContinueTimer()
      freeBudget()
      if (settled) return
      settled = true
      if (err && (err.code === 'ECONNREFUSED' || err.code === 'EHOSTUNREACH' || err.code === 'ENETUNREACH')) {
        noteLoopbackResult(false, minted.gen)
      }
      // Do not tear down an already-received gateway response when the write half hits EPIPE/ECONNRESET.
      if (upGotResponse || up.res || isAborted()) return
      destroyReqAgent()
      log('rest upstream error:', err?.code || 'error')
      if (!res.headersSent) {
        sendHttpError(req, res, 502, onErrorDetach)
      } else if (!res.writableEnded) {
        try { res.destroy() } catch {}
        srvSock?.[ABORT_STREAM]?.()
      }
    })

    if (bufferedBody !== null) {
      up.once('close', freeBudget)
      up.end(bufferedBody, freeBudget)
    } else if (hasStreamBody) {
      req.on('error', () => { if (!earlyRelaying) destroyUpstream() })
      const startPipe = () => {
        if (pipeStarted || upGotResponse || isAborted() || up.destroyed) return
        pipeStarted = true
        clearContinueTimer()
        req.pipe(up)
      }
      up.once('continue', startPipe)
      continueTimer = setTimeout(startPipe, CONTINUE_FALLBACK_MS)
      if (continueTimer.unref) continueTimer.unref()
      up.flushHeaders()
    } else {
      req.on('error', () => { if (!earlyRelaying) destroyUpstream() })
      req.pipe(up)
    }
  } finally {
    if (!up) {
      freeBudget()
      destroyReqAgent()
    }
    if (cancelSet && !earlyRelaying && (isAborted() || res.writableEnded)) {
      cancelSet.delete(cancel)
    }
  }
}

const proxy = http.createServer({ maxHeaderSize: MAX_HEADER_BYTES, requestTimeout: 0 }, (req, res) => {
  handleProxyRequest(req, res).catch(err => {
    warn('rest handler error:', err?.code || err?.name || 'error')
    try {
      if (!res.writableEnded) res.destroy()
    } catch {}
    try { req.socket?.[ABORT_STREAM]?.() } catch {}
  })
})
proxy.httpAllowHalfOpen = true

// Raw Unix-socket listener: verifies the 16-byte per-connection nonce, binds PEER_KEY/CANCEL_SET,
// then hands the socket to `proxy` via proxy.emit('connection', srvSock).
const rawProxyServer = net.createServer({ allowHalfOpen: true }, srvSock => {
  srvSock.on('error', () => {})
  const hsChunks = []
  let hsLen = 0
  let done = false
  const hsTimer = setTimeout(() => {
    if (done) return
    done = true
    try { srvSock.destroy() } catch {}
  }, 2000)
  if (hsTimer.unref) hsTimer.unref()

  const cleanupHs = () => {
    clearTimeout(hsTimer)
    srvSock.removeListener('data', onHsData)
    srvSock.removeListener('end', onHsEnd)
    srvSock.removeListener('close', onHsEnd)
  }

  const onHsEnd = () => {
    if (done) return
    done = true
    cleanupHs()
    try { srvSock.destroy() } catch {}
  }

  const onHsData = chunk => {
    if (done) return
    hsChunks.push(chunk)
    hsLen += chunk.length
    if (hsLen < PROXY_TOKEN_BYTES) return
    done = true
    cleanupHs()
    srvSock.pause()

    const joined = hsChunks.length === 1 ? hsChunks[0] : Buffer.concat(hsChunks)
    const tokHex = joined.subarray(0, PROXY_TOKEN_BYTES).toString('hex')
    const rest = joined.subarray(PROXY_TOKEN_BYTES)
    const entry = pendingProxyConns.get(tokHex)
    if (entry) pendingProxyConns.delete(tokHex)

    if (
      !entry ||
      entry.settled ||
      entry.pair.closed ||
      entry.pair.revoked ||
      entry.pair.stream.destroyed ||
      !isPeerAllowed(entry.peerHex)
    ) {
      if (entry && !entry.settled) {
        entry.settled = true
        if (entry.timer) { clearTimeout(entry.timer); entry.timer = null }
        try { entry.local?.destroy() } catch {}
        entry.reject(peerGoneError('peer closed or revoked during proxy handshake'))
      }
      try { srvSock.destroy() } catch {}
      return
    }

    entry.settled = true
    if (entry.timer) { clearTimeout(entry.timer); entry.timer = null }
    entry.pair.cancelConnect = null
    srvSock[PEER_KEY] = entry.peerHex
    srvSock[CANCEL_SET] = new Set()
    if (rest.length > 0) srvSock.unshift(rest)
    proxy.emit('connection', srvSock)
    srvSock.resume()
    entry.resolve({ local: entry.local, srvSock })
  }

  srvSock.on('data', onHsData)
  srvSock.once('end', onHsEnd)
  srvSock.once('close', onHsEnd)
})

async function handleProxyUpgrade (req, socket, head) {
  if (socket?.[CONN_CLOSING]) {
    try { socket.destroy() } catch {}
    return
  }
  const peerHex = socket?.[PEER_KEY] || null
  const cancelSet = socket?.[CANCEL_SET] || null
  const v = validateIncoming(req, { allowForward: true })
  if (v.ok && (v.relayLocal === 'forward' || v.relayLocal === 'forward-policy')) {
    return forwards.handleUpgrade(req, socket, head, peerHex, cancelSet, v.rawUrl)
  }
  let cancelled = false
  let up = null
  let pump = null
  let hsTimer = null

  const cleanupCancel = () => {
    if (hsTimer) { clearTimeout(hsTimer); hsTimer = null }
    if (cancelSet) cancelSet.delete(cancel)
  }

  const cancel = () => {
    if (cancelled) return
    cancelled = true
    cleanupCancel()
    if (pump) {
      pump.abort()
    } else {
      if (up) { try { up.destroy() } catch {} }
      try { socket.destroy() } catch {}
    }
  }

  const isAborted = () => (
    cancelled ||
    socket.destroyed ||
    !socket.writable ||
    (peerHex !== null && !isPeerAllowed(peerHex))
  )

  socket.on('error', cancel)
  socket.on('close', cancel)
  if (cancelSet) cancelSet.add(cancel)

  if (!v.ok) {
    cleanupCancel()
    return sendUpgradeError(socket, v.status)
  }
  if ((req.method || '').toUpperCase() !== 'GET') {
    cleanupCancel()
    return sendUpgradeError(socket, 405)
  }
  if (
    String(req.headers.upgrade || '').trim().toLowerCase() !== 'websocket' ||
    'content-length' in req.headers ||
    'transfer-encoding' in req.headers
  ) {
    cleanupCancel()
    return sendUpgradeError(socket, 400)
  }

  const pathname = v.url.pathname
  let mode = null
  if (INTERACTIVE_WS_PATHS.has(pathname)) {
    mode = 'interactive'
  } else if (pathname.startsWith('/api/plugins/') && pathname.length > '/api/plugins/'.length) {
    mode = 'plugin'
  } else if (pathname === '/api/display/ws') {
    mode = 'display'
  } else {
    cleanupCancel()
    return sendUpgradeError(socket, 403)
  }

  let target
  let gen = null
  let ticket = null
  try {
    if (mode === 'interactive') {
      const m = await mintWithSingleRetry('interactive', null)
      ticket = m.ticket
      target = m.target
      gen = m.gen
    } else if (mode === 'plugin') {
      const pv = validateProfileValue(v.url.searchParams.get('profile'))
      if (!pv.ok) {
        cleanupCancel()
        return sendUpgradeError(socket, 400)
      }
      const m = await mintWithSingleRetry('native-http', pv.profile)
      ticket = m.ticket
      target = m.target
      gen = m.gen
    } else {
      const t = await getReadyTicketer()
      target = t.target
      gen = t.gen
    }
  } catch (e) {
    cleanupCancel()
    if (isAborted()) return
    log('ws mint/target error:', sanitizeTicketerCode(e?.code, 'unknown_error'))
    return sendUpgradeError(socket, e?.httpStatus || 503)
  }

  // Re-check after await: abort BEFORE net.connect if client disconnected or peer was revoked!
  if (isAborted()) {
    cleanupCancel()
    return
  }

  const headers = sanitizeHeaders(req.headers, target.hostHeader, { isUpgrade: true })
  const rawProtos = String(req.headers['sec-websocket-protocol'] || '')
    .split(',')
    .map(s => s.trim())
    .filter(Boolean)
    .filter(p => !p.toLowerCase().startsWith('hermes-gateway-ticket.'))

  if (mode === 'interactive') {
    if (!rawProtos.includes('hermes-gateway-v1')) rawProtos.unshift('hermes-gateway-v1')
    rawProtos.push('hermes-gateway-ticket.' + ticket)
    headers['sec-websocket-protocol'] = rawProtos.join(', ')
  } else {
    if (rawProtos.length > 0) headers['sec-websocket-protocol'] = rawProtos.join(', ')
    else delete headers['sec-websocket-protocol']
    if (mode === 'plugin') {
      headers['x-hermes-gateway-ticket'] = ticket
    }
  }

  // Strict CR/LF/NUL validation before serializing raw HTTP/1.1 upgrade head (D6).
  if (!/^[A-Z]+$/.test(req.method) || /[\r\n\0 ]/.test(v.cleanTarget)) {
    cleanupCancel()
    return sendUpgradeError(socket, 400)
  }
  let rawHead = `${req.method} ${v.cleanTarget} HTTP/1.1\r\n`
  for (const [k, val] of Object.entries(headers)) {
    if (!HEADER_NAME_RE.test(k)) {
      cleanupCancel()
      return sendUpgradeError(socket, 400)
    }
    const vals = Array.isArray(val) ? val : [val]
    for (const item of vals) {
      const sv = String(item)
      if (/[\r\n\0\u0100-\uffff]/.test(sv)) {
        cleanupCancel()
        return sendUpgradeError(socket, 502)
      }
      rawHead += `${k}: ${sv}\r\n`
    }
  }
  rawHead += '\r\n'

  up = net.connect({ host: target.host, port: target.port, allowHalfOpen: true })
  let connected = false
  let handshakeDone = false
  const respChunks = []
  let respBytes = 0

  const failPreHandshake = (code) => {
    if (handshakeDone) return
    handshakeDone = true
    cleanupCancel()
    try { up.destroy() } catch {}
    if (!isAborted()) sendUpgradeError(socket, code)
  }

  hsTimer = setTimeout(() => failPreHandshake(502), MINT_TIMEOUT_MS)
  if (hsTimer.unref) hsTimer.unref()

  // Finding #6: pause client socket until gateway answers 101 so no pipelined bytes can
  // reach the gateway on a refused upgrade (e.g. 403 + Connection: keep-alive).
  socket.pause()

  const onUpData = chunk => {
    if (handshakeDone || isAborted()) return
    respChunks.push(chunk)
    respBytes += chunk.length
    const joined = Buffer.concat(respChunks)
    const idx = joined.indexOf('\r\n\r\n')
    if (idx === -1) {
      if (respBytes > MAX_HEADER_BYTES) failPreHandshake(502)
      return
    }
    if (idx > MAX_HEADER_BYTES) return failPreHandshake(502)

    handshakeDone = true
    if (hsTimer) { clearTimeout(hsTimer); hsTimer = null }
    up.removeListener('data', onUpData)

    const headStr = joined.subarray(0, idx).toString('latin1')
    const rest = joined.subarray(idx + 4)
    const statusMatch = headStr.match(/^HTTP\/1\.1 (\d{3})\b/)
    const statusCode = statusMatch ? Number(statusMatch[1]) : 0

    if (statusCode === 101) {
      if (isAborted()) {
        cleanupCancel()
        try { up.destroy() } catch {}
        return
      }
      try {
        socket.write(joined)
        if (head && head.length) up.write(head)
      } catch {
        return cancel()
      }
      // Hand off socket lifecycle cleanly to pumpBidirectional (matching client.mjs);
      // cancelSet still triggers cancel() on peer revocation or shutdown.
      socket.removeListener('error', cancel)
      socket.removeListener('close', cancel)
      socket[UPGRADED] = true
      pump = pumpBidirectional(socket, up, { onDone: cleanupCancel })
      socket.resume()
      return
    }

    // Refused upgrade (non-101): relay response with Connection: close and NEVER forward client bytes.
    // RFC 9112: Transfer-Encoding: chunked takes precedence over Content-Length.
    const isChunked = /^transfer-encoding:\s*.*\bchunked\b/im.test(headStr)
    const clMatch = isChunked ? null : headStr.match(/^content-length:\s*(\d+)\s*$/im)
    const expectedBody = clMatch ? Number(clMatch[1]) : null
    const safeHead = forceCloseInHttpHead(
      isChunked ? headStr.replace(/\r\ncontent-length:[^\r\n]*/ig, '') : headStr
    ) + '\r\n\r\n'
    const chunkedFeed = isChunked ? makeChunkedEndDetector() : null
    let relayed = rest.length
    let relayFinished = false
    let relayTimer = null

    const finishRelay = (abort = false) => {
      if (relayFinished) return
      relayFinished = true
      if (relayTimer) { clearTimeout(relayTimer); relayTimer = null }
      cleanupCancel()
      try { up.destroy() } catch {}
      if (abort || socket.destroyed || !socket.writable) {
        try { socket.destroy() } catch {}
        if (abort) socket[ABORT_STREAM]?.()
      } else {
        try { socket.end(() => { try { socket.destroy() } catch {} }) } catch { try { socket.destroy() } catch {} }
      }
    }

    try {
      socket.write(safeHead)
      if (rest.length > 0) socket.write(rest)
    } catch {
      return finishRelay(true)
    }

    if (chunkedFeed) {
      const st = chunkedFeed(rest)
      if (st !== 'more') return finishRelay(st === 'error')
    } else if (expectedBody !== null && relayed >= expectedBody) {
      return finishRelay(false)
    }

    relayTimer = setTimeout(() => finishRelay(false), 2000)
    if (relayTimer.unref) relayTimer.unref()
    up.on('data', more => {
      if (relayFinished) return
      if (socket.destroyed || !socket.writable) return finishRelay(true)
      try { socket.write(more) } catch { return finishRelay(true) }
      relayed += more.length
      if (chunkedFeed) {
        const st = chunkedFeed(more)
        if (st !== 'more') finishRelay(st === 'error')
      } else if (expectedBody !== null && relayed >= expectedBody) {
        finishRelay(false)
      }
    })
    up.once('end', () => finishRelay(false))
    up.once('close', () => finishRelay(false))
  }

  up.on('data', onUpData)
  up.once('connect', () => {
    if (isAborted()) {
      cleanupCancel()
      try { up.destroy() } catch {}
      return
    }
    connected = true
    noteLoopbackResult(true, gen)
    try {
      up.write(rawHead)
    } catch {
      failPreHandshake(502)
    }
  })
  up.on('error', err => {
    if (!connected && err && (err.code === 'ECONNREFUSED' || err.code === 'EHOSTUNREACH' || err.code === 'ENETUNREACH')) {
      noteLoopbackResult(false, gen)
    }
    if (!handshakeDone) {
      failPreHandshake(502)
    } else if (!pump) {
      cleanupCancel()
      try { socket.destroy() } catch {}
    }
  })
  up.once('end', () => {
    if (!handshakeDone) failPreHandshake(502)
  })
  up.once('close', () => {
    if (!handshakeDone) failPreHandshake(502)
  })
}

proxy.on('upgrade', (req, socket, head) => {
  handleProxyUpgrade(req, socket, head).catch(err => {
    warn('upgrade handler error:', err?.code || err?.name || 'error')
    try { socket.destroy() } catch {}
    try { socket?.[ABORT_STREAM]?.() } catch {}
  })
})

const prevUmask = process.umask(0o177)
await new Promise((resolve, reject) => {
  rawProxyServer.once('error', reject)
  rawProxyServer.listen(sockPath, resolve)
})
process.umask(prevUmask)
fs.chmodSync(sockPath, 0o600)

// ---------- active bootstrap ping (D8, Finding #12) ----------
function raceTimeout (promise, ms, errCode) {
  if (ms <= 0) return Promise.reject(Object.assign(new Error(errCode), { code: errCode }))
  let timer
  return Promise.race([
    promise,
    new Promise((_, reject) => {
      timer = setTimeout(() => reject(Object.assign(new Error(errCode), { code: errCode })), ms)
      if (timer.unref) timer.unref()
    })
  ]).finally(() => clearTimeout(timer))
}

async function lookupIpv4Bounded (host, remainingMs) {
  const looked = await raceTimeout(dns.lookup(host, { family: 4 }), remainingMs, 'dns timeout')
  return looked.address
}

async function pingIp (dht, ip, port, timeoutMs) {
  if (timeoutMs <= 0) return { ok: false, rtt_ms: null, error: 'timeout' }
  const t0 = Date.now()
  try {
    await dht.bind()
    const res = await raceTimeout(dht.ping({ host: ip, port }, { retry: false }), timeoutMs, 'timeout')
    if (!res || typeof res !== 'object') return { ok: false, rtt_ms: null, error: 'invalid reply' }
    return { ok: true, rtt_ms: typeof res.rtt === 'number' ? res.rtt : (Date.now() - t0), error: null }
  } catch (e) {
    return { ok: false, rtt_ms: null, error: e?.code || e?.message || 'timeout' }
  }
}

async function pingBootstrapEntry (dht, entry, timeoutMs) {
  const deadline = Date.now() + Math.max(100, timeoutMs)
  if (entry.suggestedIp) {
    const firstBudget = Math.max(100, Math.floor((deadline - Date.now()) * 0.6))
    const first = await pingIp(dht, entry.suggestedIp, entry.port, firstBudget)
    if (first.ok) {
      return { node: entry.spec, host: entry.suggestedIp, port: entry.port, ok: true, rtt_ms: first.rtt_ms }
    }
    const remDns = deadline - Date.now()
    if (remDns > 0) {
      try {
        const fbIp = await lookupIpv4Bounded(entry.host, remDns)
        if (fbIp && fbIp !== entry.suggestedIp) {
          const remPing = deadline - Date.now()
          if (remPing > 0) {
            const second = await pingIp(dht, fbIp, entry.port, remPing)
            return {
              node: entry.spec,
              host: fbIp,
              port: entry.port,
              ok: second.ok,
              rtt_ms: second.rtt_ms,
              ...(second.ok ? {} : { error: second.error })
            }
          }
        }
      } catch {}
    }
    return { node: entry.spec, host: entry.suggestedIp, port: entry.port, ok: false, rtt_ms: null, error: first.error }
  }

  let ip = entry.host
  if (!IPV4_RE.test(ip)) {
    try {
      ip = await lookupIpv4Bounded(entry.host, deadline - Date.now())
    } catch (e) {
      return { node: entry.spec, host: null, port: entry.port, ok: false, rtt_ms: null, error: e?.code || 'dns error' }
    }
  }
  const r = await pingIp(dht, ip, entry.port, deadline - Date.now())
  return {
    node: entry.spec,
    host: ip,
    port: entry.port,
    ok: r.ok,
    rtt_ms: r.rtt_ms,
    ...(r.ok ? {} : { error: r.error })
  }
}

// ---------- DHT server + blocked-UDP recovery (Findings #2, #4, #5, #7, #8, #10, #12, #14) ----------
const dhtOpts = { bootstrap: bootstrapList }
if (dhtBindHost) dhtOpts.host = dhtBindHost
const dht = new DHT(dhtOpts)
dhtInstance = dht

function createDhtServer () {
  return dht.createServer({
    // Server-side SocketRoutes entries live as long as the underlying UDX socket (bounded by paired allowlist; server never dials out).
    reusableSocket: true,
    firewall (remotePublicKey) {
      const peerHex = b4a.toString(remotePublicKey, 'hex').toLowerCase()
      const ok = isPeerAllowed(peerHex)
      if (!ok) logRejectedPeer(peerHex)
      return !ok // true = reject
    },
    accept (remotePublicKey) {
      const peerHex = b4a.toString(remotePublicKey, 'hex').toLowerCase()
      const existing = activePeers.get(peerHex)
      if (existing && existing.size >= MAX_STREAMS_PER_PEER) {
        return false // reply TRY_LATER / PEER_BUSY before holepunching
      }
      return true
    }
  }, stream => {
    const peerHex = b4a.toString(stream.remotePublicKey, 'hex').toLowerCase()
    const prefix = peerHex.slice(0, 8)
    if (!isPeerAllowed(peerHex)) {
      logRejectedPeer(peerHex)
      stream.destroy()
      return
    }

    // Hold newly accepted streams in a bounded pre-auth pool until the first
    // authenticated data frame arrives (C1 / 4a). Replayed Noise IK handshakes
    // that cannot send authenticated data never consume MAX_STREAMS_PER_PEER
    // slots or proxy.sock connections, and the pool is strictly bounded per-peer
    // and globally with oldest-first eviction + a short first-byte deadline.
    const peerPreSet = preAuthByPeer.get(peerHex)
    while (peerPreSet && peerPreSet.size >= PRE_AUTH_MAX_PER_PEER) {
      const oldestPeer = peerPreSet.values().next().value
      if (!oldestPeer) break
      oldestPeer.evict('peer pre-auth pool full')
    }
    while (preAuthStreams.size >= PRE_AUTH_MAX_STREAMS) {
      const oldest = preAuthStreams.values().next().value
      if (!oldest) break
      oldest.evict('pre-auth pool full')
    }

    const pre = {
      peerHex,
      stream,
      timer: null,
      done: false,
      evict () {
        if (pre.done) return
        pre.done = true
        removePreAuth(pre)
        if (pre.timer) { clearTimeout(pre.timer); pre.timer = null }
        detachPre()
        try { stream.destroy() } catch {}
      }
    }

    const onPreError = () => pre.evict()
    const onPreClose = () => pre.evict()
    const onPreEnd = () => pre.evict()

    const detachPre = () => {
      stream.removeListener('data', onFirstData)
      stream.removeListener('error', onPreError)
      stream.removeListener('close', onPreClose)
      stream.removeListener('end', onPreEnd)
    }

    const promote = (firstChunk) => {
      if (!isPeerAllowed(peerHex)) {
        logRejectedPeer(peerHex)
        stream.destroy()
        return
      }
      const existing = activePeers.get(peerHex)
      if (existing && existing.size >= MAX_STREAMS_PER_PEER) {
        warn(`peer ${prefix} hit concurrent stream limit (${MAX_STREAMS_PER_PEER})`)
        stream.destroy()
        return
      }

      log('connection from', prefix)
      let streamEndedEarly = Boolean(stream.readableEnded)
      stream.once('end', () => { streamEndedEarly = true })
      let pump = null
      const pair = {
        stream,
        local: null,
        srvSock: null,
        cancelConnect: null,
        revoked: false,
        closed: false,
        abort () {
          if (pair.closed) return
          pair.closed = true
          untrackPeerConn(peerHex, pair)
          if (pair.cancelConnect) {
            const fn = pair.cancelConnect
            pair.cancelConnect = null
            try { fn() } catch {}
          }
          if (pair.srvSock?.[CANCEL_SET]) {
            for (const fn of [...pair.srvSock[CANCEL_SET]]) {
              try { fn() } catch {}
            }
          }
          if (pump) {
            pump.abort()
          } else {
            try { pair.local?.destroy() } catch {}
            try { stream.destroy() } catch {}
          }
          try { pair.srvSock?.destroy() } catch {}
        }
      }
      trackPeerConn(peerHex, pair)
      stream.on('error', () => pair.abort())
      stream.once('close', () => {
        if (!pump) pair.abort()
      })

      connectToProxy(peerHex, pair).then(({ local, srvSock }) => {
        if (pair.closed || pair.revoked || stream.destroyed || !isPeerAllowed(peerHex)) {
          try { local.destroy() } catch {}
          try { srvSock.destroy() } catch {}
          pair.abort()
          return
        }
        pair.local = local
        pair.srvSock = srvSock
        srvSock[ABORT_STREAM] = () => pair.abort()
        srvSock[UPGRADED] = false
        srvSock[HTTP_IN_FLIGHT] = 0
        // With httpAllowHalfOpen=true, close srvSock on idle client EOF (0-byte, idle keep-alive),
        // but never while CONN_CLOSING (an early error relay owns srvSock).
        srvSock.once('end', () => {
          setImmediate(() => {
            if (
              (srvSock[HTTP_IN_FLIGHT] || 0) === 0 &&
              !srvSock[UPGRADED] &&
              !srvSock[CONN_CLOSING] &&
              !srvSock.destroyed &&
              !srvSock.writableEnded
            ) {
              try { srvSock.end() } catch {}
            }
          })
        })

        pump = pumpBidirectional(stream, local, {
          initialAData: firstChunk,
          initialAEnded: streamEndedEarly,
          onDone: () => {
            if (pair.closed) return
            pair.closed = true
            untrackPeerConn(peerHex, pair)
          },
          onAbort: () => pair.abort()
        })
        srvSock[STOP_REQ_FORWARD] = () => pump.stopAForward()
        if (srvSock.destroyed) pump.noteBPeerClosed()
        else srvSock.once('close', () => pump.noteBPeerClosed())
        if (pump.canResumeA && !streamEndedEarly) stream.resume()
      }, err => {
        logProxyHandoffFailure(peerHex, err)
        pair.abort()
      })
    }

    const onFirstData = chunk => {
      if (pre.done) return
      if (!chunk || chunk.length === 0) return
      pre.done = true
      removePreAuth(pre)
      if (pre.timer) { clearTimeout(pre.timer); pre.timer = null }
      // Pause DHT stream immediately until proxy.sock nonce handshake completes.
      stream.pause()
      detachPre()
      promote(chunk)
    }

    addPreAuth(pre)
    pre.timer = setTimeout(() => pre.evict(), PRE_AUTH_DEADLINE_MS)
    if (pre.timer.unref) pre.timer.unref()
    stream.on('error', onPreError)
    stream.once('close', onPreClose)
    stream.once('end', onPreEnd)
    stream.on('data', onFirstData)
  })
}

let server = createDhtServer()
let listenCompleted = false
let listenInFlight = false
let listenClosing = false
let retryNowOnClose = false
let listenBackoffMs = LISTEN_MIN_BACKOFF_MS
let listenRetryTimer = null
let announcePollTimer = null
let pingInFlight = false
let lastReachable = 0
let wasDegraded = false
let lastDegradedLogAt = 0
let lastDhtFirewalled = Boolean(dht.firewalled)
let openRefreshNeeded = false

function syncStatusNatIfChanged () {
  if (shuttingDown) return
  const nat = classifyDhtNat(dht)
  if (nat.firewalled !== lastReportedFirewalled || nat.nat_type !== lastReportedNatType) {
    writeStatus()
  }
}

// If quickFirewall transitions the node from firewalled -> open after an initial listen
// announced from the ephemeral clientSocket, schedule an announcer refresh so relays
// re-bind to the open serverSocket promptly instead of waiting for the 5-minute cycle.
dht.on('nat-update', () => {
  const nowFirewalled = Boolean(dht.firewalled)
  const becameOpen = lastDhtFirewalled && !nowFirewalled
  lastDhtFirewalled = nowFirewalled
  if (shuttingDown) return
  syncStatusNatIfChanged()
  if (!becameOpen) return
  if (listenCompleted) {
    try { server.refresh() } catch {}
  } else if (listenInFlight) {
    openRefreshNeeded = true
  }
  for (const entry of inviteListeners.values()) {
    if (entry.listenCompleted && !entry.closing && !entry.closed && !entry.revoked && !entry.redeemed) {
      try { entry.server.refresh() } catch {}
    }
  }
})
dht.on('ready', syncStatusNatIfChanged)
dht.on('add-node', () => {
  if (lastReportedNatType === 'unknown') syncStatusNatIfChanged()
})

function serverHasRelays () {
  const ann = server?._announcer
  if (!ann) return false
  return (Array.isArray(ann.relays) && ann.relays.length > 0) ||
    (Array.isArray(ann.relayAddresses) && ann.relayAddresses.length > 0)
}

function logDegradedRateLimited (msg) {
  const now = Date.now()
  if (!wasDegraded || (now - lastDegradedLogAt) >= DEGRADED_LOG_INTERVAL_MS) {
    warn(msg)
    lastDegradedLogAt = now
  }
  wasDegraded = true
}

function scheduleAnnounceCheck () {
  if (shuttingDown || announcePollTimer) return
  let tries = 0
  announcePollTimer = setInterval(() => {
    tries++
    if (shuttingDown || lastReachable === 0) {
      clearInterval(announcePollTimer)
      announcePollTimer = null
      return
    }
    if (listenCompleted && serverHasRelays()) {
      clearInterval(announcePollTimer)
      announcePollTimer = null
      status.dht = 'ok'
      status.announced = true
      wasDegraded = false
      if (status.lastError && /bootstrap|UDP|listen/.test(status.lastError)) status.lastError = null
      log('DHT server announced on bootstrap/relay nodes')
      writeStatus()
      return
    }
    // dht-rpc doesn't emit nat-update when firewalled flips without a host/port change.
    syncStatusNatIfChanged()
    if (tries >= 20) {
      clearInterval(announcePollTimer)
      announcePollTimer = null
    }
  }, 500)
  if (announcePollTimer.unref) announcePollTimer.unref()
}

async function runBootstrapPing () {
  if (shuttingDown || pingInFlight) return
  pingInFlight = true
  try {
    const results = await Promise.all(parsedBootstrap.map(e => pingBootstrapEntry(dht, e, PING_TIMEOUT_MS)))
    const reachable = results.filter(r => r.ok).length
    const prevReachable = lastReachable
    lastReachable = reachable
    status.nodes = results

    if (reachable > 0) {
      wasDegraded = false
      const announcedNow = Boolean(listenCompleted && serverHasRelays())
      status.announced = announcedNow
      status.dht = announcedNow ? 'ok' : 'starting'
      if (status.lastError && /bootstrap|UDP|listen/.test(status.lastError)) status.lastError = null

      // Skip backoff ONCE on the 0 -> >0 reachable-transition edge (Finding #1);
      // persistent listen failures while already reachable stay exponentially backed off.
      const becameReachable = prevReachable === 0
      if (!listenCompleted && becameReachable) {
        listenBackoffMs = LISTEN_MIN_BACKOFF_MS
        if (listenClosing) {
          retryNowOnClose = true
        } else if (!listenInFlight) {
          if (listenRetryTimer) { clearTimeout(listenRetryTimer); listenRetryTimer = null }
          log(`DHT bootstrap reachable (${reachable}/${results.length}) — retrying announce`)
          attemptListen()
        }
      } else if (listenCompleted && (!announcedNow || becameReachable)) {
        log(`DHT bootstrap reachable (${reachable}/${results.length}) — refreshing DHT & announcement`)
        try { dht.refresh() } catch {}
        try { server.refresh() } catch {}
        if (!announcedNow) scheduleAnnounceCheck()
      }
      if (becameReachable) {
        refreshPendingInviteListeners(true)
      } else {
        refreshPendingInviteListeners(false)
      }
    } else {
      retryNowOnClose = false
      markInviteListenersUnreachable()
      status.dht = 'degraded'
      status.announced = false
      status.lastError = `0/${results.length} bootstrap nodes answered (outbound UDP blocked?)`
      logDegradedRateLimited(status.lastError)
    }
    writeStatus()
  } finally {
    pingInFlight = false
  }
}

function scheduleListenRetry () {
  if (shuttingDown || listenCompleted || listenInFlight || listenClosing || listenRetryTimer) return
  const wait = listenBackoffMs
  listenBackoffMs = Math.min(listenBackoffMs * 2, 60000)
  listenRetryTimer = setTimeout(() => {
    listenRetryTimer = null
    attemptListen()
  }, wait)
  if (listenRetryTimer.unref) listenRetryTimer.unref()
}

// Await attemptServer.close() before allocating a replacement server, and always back off
// unless a 0 -> >0 bootstrap reachability edge explicitly requested one immediate retry.
function resetServerAndRetry (attemptServer, reason) {
  status.dht = 'degraded'
  status.announced = false
  status.lastError = reason
  logDegradedRateLimited(status.lastError)
  writeStatus()
  listenClosing = true
  attemptServer.close().catch(() => {}).finally(() => {
    listenClosing = false
    listenInFlight = false
    if (shuttingDown || listenCompleted) return
    server = createDhtServer()
    if (retryNowOnClose && lastReachable > 0) {
      retryNowOnClose = false
      listenBackoffMs = LISTEN_MIN_BACKOFF_MS
      if (listenRetryTimer) { clearTimeout(listenRetryTimer); listenRetryTimer = null }
      attemptListen()
    } else {
      retryNowOnClose = false
      scheduleListenRetry()
    }
  })
}

function attemptListen () {
  if (shuttingDown || listenCompleted || listenInFlight || listenClosing) return
  listenInFlight = true
  openRefreshNeeded = false
  const attemptServer = server
  let timedOut = false

  const timer = setTimeout(() => {
    if (listenCompleted || shuttingDown || server !== attemptServer) return
    timedOut = true
    resetServerAndRetry(attemptServer, 'DHT announce timed out (outbound UDP blocked?)')
  }, LISTEN_TIMEOUT_MS)
  if (timer.unref) timer.unref()

  attemptServer.listen(keyPair).then(() => {
    clearTimeout(timer)
    if (timedOut || shuttingDown || server !== attemptServer) {
      attemptServer.close().catch(() => {})
      return
    }
    listenInFlight = false
    listenCompleted = true
    listenBackoffMs = LISTEN_MIN_BACKOFF_MS
    if (openRefreshNeeded) {
      openRefreshNeeded = false
      try { server.refresh() } catch {}
    }
    log('DHT server listening')
    if (lastReachable > 0 && serverHasRelays()) {
      status.dht = 'ok'
      status.announced = true
      wasDegraded = false
      if (status.lastError && /bootstrap|UDP|listen/.test(status.lastError)) status.lastError = null
      writeStatus()
    } else if (lastReachable > 0) {
      try { dht.refresh() } catch {}
      try { server.refresh() } catch {}
      scheduleAnnounceCheck()
    } else {
      runBootstrapPing().catch(() => {})
    }
  }, err => {
    clearTimeout(timer)
    if (timedOut || shuttingDown || server !== attemptServer) return
    resetServerAndRetry(attemptServer, `DHT listen error: ${err?.code || err?.message || 'error'}`)
  })
}

// ---------- per-invite listeners, rate limits & atomic redemption (N4, N5, N6, Appendix A) ----------
function checkInviteRateLimit (entry, peerHex) {
  const now = Date.now()
  const cutoff = now - INVITE_RATE_WINDOW_MS
  while (entry.globalAttempts.length > 0 && entry.globalAttempts[0] <= cutoff) {
    entry.globalAttempts.shift()
  }
  if (entry.globalAttempts.length >= INVITE_GLOBAL_BURST) {
    return false
  }
  let arr = entry.peerAttempts.get(peerHex)
  if (arr) {
    while (arr.length > 0 && arr[0] <= cutoff) arr.shift()
    if (arr.length === 0) {
      entry.peerAttempts.delete(peerHex)
      arr = null
    }
  }
  if (arr && arr.length >= INVITE_PEER_BURST) {
    return false
  }
  return true
}

function recordInviteFailure (entry, peerHex) {
  const now = Date.now()
  const cutoff = now - INVITE_RATE_WINDOW_MS
  while (entry.globalAttempts.length > 0 && entry.globalAttempts[0] <= cutoff) entry.globalAttempts.shift()
  entry.globalAttempts.push(now)
  if (entry.globalAttempts.length > INVITE_GLOBAL_BURST) entry.globalAttempts.shift()
  let arr = entry.peerAttempts.get(peerHex)
  if (!arr) {
    if (entry.peerAttempts.size >= 256) {
      const oldest = entry.peerAttempts.keys().next().value
      if (oldest !== undefined) entry.peerAttempts.delete(oldest)
    }
    arr = []
    entry.peerAttempts.set(peerHex, arr)
  } else {
    while (arr.length > 0 && arr[0] <= cutoff) arr.shift()
  }
  arr.push(now)
  if (arr.length > INVITE_PEER_BURST) arr.shift()
}

function logInviteFailureRateLimited (entry, peerHex, reason) {
  const now = Date.now()
  if (now - entry.logWindowStart >= 10000) {
    entry.logWindowStart = now
    entry.logWindowCount = 0
  }
  if (entry.logWindowCount >= 5) return
  entry.logWindowCount++
  log(`invite ${entry.id.slice(0, 8)}... rejected peer ${peerHex.slice(0, 8)} (${reason})`)
}

function pickEvictVictim (set, exclude, peerHex) {
  let samePeer = null
  let oldest = null
  for (const s of set) {
    if (s === exclude) continue
    if (s._replied) return s
    if (!samePeer && s._peerHex === peerHex) samePeer = s
    if (!oldest) oldest = s
  }
  return samePeer || oldest
}

function pickGlobalEvictVictim (entry, exclude, peerHex) {
  let ownReplied = null
  let anyReplied = null
  let ownSamePeer = null
  let anySamePeer = null
  let bestLoad = 0
  let bestVictim = null
  for (const s of globalEvictableInviteStreams) {
    if (s === exclude) continue
    const sEntry = s._entry
    if (s._replied) {
      if (sEntry === entry && !ownReplied) ownReplied = s
      if (!anyReplied) anyReplied = s
      continue
    }
    if (s._peerHex === peerHex) {
      if (sEntry === entry && !ownSamePeer) ownSamePeer = s
      if (!anySamePeer) anySamePeer = s
    }
    const load = sEntry ? sEntry.evictable.size : 1
    if (
      load > bestLoad ||
      (load === bestLoad && sEntry === entry && bestVictim?._entry !== entry)
    ) {
      bestLoad = load
      bestVictim = s
    }
  }
  return ownReplied || anyReplied || ownSamePeer || anySamePeer || bestVictim
}

function handleInviteStream (entry, stream) {
  if (!stream || stream.destroyed || !stream.remotePublicKey || stream.remotePublicKey.length !== 32) {
    try { stream?.destroy?.() } catch {}
    return
  }
  stream.on('error', () => {})
  const peerHex = b4a.toString(stream.remotePublicKey, 'hex').toLowerCase()
  if (entry.revoked || entry.closing) {
    try { stream.destroy() } catch {}
    return
  }

  entry.activeStreams.add(stream)
  totalInviteStreams++
  stream._entry = entry
  stream._peerHex = peerHex
  stream._replied = false

  let released = false
  let replied = false
  let gotLine = false
  let deadlineTimer = null
  let lingerTimer = null

  const clearTimers = () => {
    if (deadlineTimer) { clearTimeout(deadlineTimer); deadlineTimer = null }
    if (lingerTimer) { clearTimeout(lingerTimer); lingerTimer = null }
  }

  // Single idempotent accounting release (invoked synchronously on eviction and on 'close').
  const release = () => {
    if (released) return
    released = true
    clearTimers()
    entry.evictable.delete(stream)
    globalEvictableInviteStreams.delete(stream)
    if (entry.activeStreams.delete(stream)) {
      totalInviteStreams = Math.max(0, totalInviteStreams - 1)
    }
    if (entry.waitingForFlush && entry.activeStreams.size === 0) {
      finishCloseInviteServer(entry)
    }
  }
  const evict = () => {
    release()
    try { stream.destroy() } catch {}
  }
  stream._evict = evict
  stream.once('close', release)

  const replyAndEnd = (obj) => {
    if (replied || released || stream.destroyed) return
    replied = true
    stream._replied = true
    if (deadlineTimer) { clearTimeout(deadlineTimer); deadlineTimer = null }
    try {
      stream.end(Buffer.from(JSON.stringify(obj) + '\n', 'utf8'))
    } catch {
      evict()
      return
    }
    lingerTimer = setTimeout(() => {
      lingerTimer = null
      evict()
    }, 2000)
    if (lingerTimer.unref) lingerTimer.unref()
  }

  stream._replyUsed = () => replyAndEnd({ ok: false, error: 'used' })

  if (entry.redeemed) {
    replyAndEnd({ ok: false, error: 'used' })
    return
  }
  if (Math.floor(Date.now() / 1000) >= entry.expiresAt) {
    replyAndEnd({ ok: false, error: 'expired' })
    closeInviteListener(entry.id, { preserveStreamsForFlush: true })
    return
  }

  // Single admission invariant: every open stream (idle or already answered with a failure)
  // lives in the evictable sets; evicted streams leave accounting synchronously.
  // Per-invite victim priority: (1) oldest already-replied stream, (2) oldest stream from the
  // same peer key, (3) oldest overall within that invite.
  // Global victim priority: (1) oldest already-replied stream anywhere (preferring entry on ties),
  // (2) oldest stream from the same peer key anywhere (preferring entry on ties), (3) oldest
  // stream on the invite holding the most evictable streams (ties -> entry, then oldest stream).
  entry.evictable.add(stream)
  globalEvictableInviteStreams.add(stream)
  while (entry.evictable.size > INVITE_MAX_CONCURRENT) {
    const victim = pickEvictVictim(entry.evictable, stream, peerHex)
    if (!victim) break
    victim._evict()
  }
  while (globalEvictableInviteStreams.size > INVITE_MAX_GLOBAL_CONCURRENT) {
    const victim = pickGlobalEvictVictim(entry, stream, peerHex)
    if (!victim) break
    victim._evict()
  }

  deadlineTimer = setTimeout(() => {
    deadlineTimer = null
    if (!replied && !released) {
      recordInviteFailure(entry, peerHex)
      logInviteFailureRateLimited(entry, peerHex, 'deadline')
      evict()
    }
  }, INVITE_DEADLINE_MS)
  if (deadlineTimer.unref) deadlineTimer.unref()

  const chunks = []
  let totalBytes = 0

  const failDestroy = (reason) => {
    recordInviteFailure(entry, peerHex)
    logInviteFailureRateLimited(entry, peerHex, reason)
    evict()
  }

  // Rate limits apply ONLY to failures; a valid 256-bit auth always proceeds to commit.
  const replyFailure = (errorCode, logReason) => {
    const withinLimit = checkInviteRateLimit(entry, peerHex)
    recordInviteFailure(entry, peerHex)
    if (!withinLimit) {
      logInviteFailureRateLimited(entry, peerHex, 'rate_limited')
      return replyAndEnd({ ok: false, error: 'busy' })
    }
    if (logReason) logInviteFailureRateLimited(entry, peerHex, logReason)
    return replyAndEnd({ ok: false, error: errorCode })
  }

  const processLine = (lineBuf) => {
    let lineStr
    try {
      lineStr = decodeUtf8StrictNoBom(lineBuf)
    } catch {
      return failDestroy('bad_utf8')
    }
    if (!lineStr.length) {
      return replyFailure('bad_request', 'bad_request')
    }

    let msg
    try {
      msg = parseStrictJson(lineStr, new Set(['v']))
    } catch {
      return replyFailure('bad_request', 'bad_request')
    }
    if (!msg || typeof msg !== 'object' || Array.isArray(msg)) {
      return replyFailure('bad_request', 'bad_request')
    }
    if (
      msg.v !== 1 ||
      typeof msg.s !== 'string' || !/^[0-9a-f]{64}$/.test(msg.s) ||
      typeof msg.auth !== 'string' || msg.auth.length !== 43
    ) {
      return replyFailure('bad_request', 'bad_request')
    }

    let authBuf
    try {
      authBuf = b64urlDecodeNoPad(msg.auth, 32)
    } catch {
      return replyFailure('bad_request', 'bad_request')
    }

    if (peerHex === publicKeyHex || peerHex === entry.listenerPublicKeyHex) {
      authBuf.fill(0)
      return replyFailure('bad_request', 'bad_request')
    }

    if (entry.revoked || entry.closing) {
      authBuf.fill(0)
      evict()
      return
    }
    if (entry.redeemed) {
      authBuf.fill(0)
      return replyAndEnd({ ok: false, error: 'used' })
    }
    const nowSec = Math.floor(Date.now() / 1000)
    if (nowSec >= entry.expiresAt) {
      authBuf.fill(0)
      replyAndEnd({ ok: false, error: 'expired' })
      closeInviteListener(entry.id, { preserveStreamsForFlush: true })
      return
    }

    if (msg.s !== publicKeyHex) {
      authBuf.fill(0)
      return replyFailure('invalid', 'wrong_server_key')
    }

    const gotHash = crypto.createHash('sha256').update(authBuf).digest()
    authBuf.fill(0)
    if (!crypto.timingSafeEqual(gotHash, entry.authSha256Buf)) {
      return replyFailure('invalid', 'bad_auth')
    }

    // Re-read all authorization inputs synchronously right before commit so stale
    // poll state (revoked.txt edits, deleted allow.txt, corrupt redeemed/) never burns an invite.
    pollAuthState()
    if (!effectiveAuth.ok) {
      return replyAndEnd({ ok: false, error: 'busy' })
    }
    if (revokedState.keys.has(peerHex)) {
      return replyFailure('invalid', 'device_revoked')
    }

    const commitRes = commitRedemption(stateDir, entry, peerHex, nowSec)
    if (!commitRes.ok) {
      if (commitRes.error === 'used') {
        entry.redeemed = true
        replyAndEnd({ ok: false, error: 'used' })
        closeInviteListener(entry.id, { preserveStreamsForFlush: true })
        return
      }
      if (commitRes.error === 'expired') {
        replyAndEnd({ ok: false, error: 'expired' })
        closeInviteListener(entry.id, { preserveStreamsForFlush: true })
        return
      }
      if (commitRes.error === 'revoked') {
        entry.revoked = true
        evict()
        closeInviteListener(entry.id, { revoke: true })
        return
      }
      warn(`invite ${entry.id.slice(0, 8)}... commit failed (${commitRes.error})`)
      return replyAndEnd({ ok: false, error: 'busy' })
    }

    entry.redeemed = true
    // Synchronously reload redeemed/ into effectiveAuth BEFORE replying so immediate main-server dial succeeds!
    pollAuthState()
    log(`invite ${entry.id.slice(0, 8)}... redeemed by peer ${peerHex.slice(0, 8)} (${entry.label})`)

    for (const other of [...entry.activeStreams]) {
      if (other !== stream) {
        try { other._replyUsed?.() } catch {}
      }
    }
    entry.evictable.delete(stream)
    globalEvictableInviteStreams.delete(stream)
    replyAndEnd({ ok: true, label: entry.label })
    closeInviteListener(entry.id, { preserveStreamsForFlush: true })
  }

  stream.on('data', chunk => {
    if (replied || released || stream.destroyed) return
    if (gotLine) {
      return failDestroy('trailing_data')
    }
    totalBytes += chunk.length
    const nlInChunk = chunk.indexOf(0x0a)
    if (nlInChunk === -1) {
      if (totalBytes > INVITE_MAX_REQ_BYTES) {
        return failDestroy('oversized')
      }
      chunks.push(chunk)
      return
    }
    chunks.push(chunk)
    const full = Buffer.concat(chunks)
    const nlIdx = full.indexOf(0x0a)
    if (nlIdx + 1 > INVITE_MAX_REQ_BYTES) {
      return failDestroy('oversized')
    }
    if (full.length > nlIdx + 1) {
      return failDestroy('trailing_data')
    }
    gotLine = true
    if (deadlineTimer) { clearTimeout(deadlineTimer); deadlineTimer = null }
    processLine(full.subarray(0, nlIdx))
  })

  stream.on('end', () => {
    if (!gotLine && !replied && !released) {
      failDestroy('eof_before_newline')
    }
  })
}

function createInviteDhtServer (entry) {
  return dht.createServer({
    // Invite listeners are single-use with an open firewall; never retain
    // reusable socket routes or linger timers for unauthenticated peers.
    reusableSocket: false,
    firewall (remotePublicKey) {
      if (!remotePublicKey || remotePublicKey.length !== 32) return true
      if (entry.revoked || entry.closing || entry.closed) return true
      if (totalInviteStreams >= INVITE_FIREWALL_MAX_STREAMS) return true
      return false
    }
  }, stream => handleInviteStream(entry, stream))
}

function finishCloseInviteServer (entry) {
  if (entry.flushTimer) { clearTimeout(entry.flushTimer); entry.flushTimer = null }
  entry.waitingForFlush = false
  if (entry.serverCloseStarted) return
  entry.serverCloseStarted = true
  const invId = entry.id
  const srvToClose = entry.server
  Promise.resolve(srvToClose?.close?.()).catch(() => {}).finally(() => {
    entry.closed = true
    if (inviteListeners.get(invId) === entry) {
      inviteListeners.delete(invId)
    }
    if (!shuttingDown) writeStatus()
  })
}

function closeInviteListener (invId, { revoke = false, preserveStreamsForFlush = false } = {}) {
  const entry = inviteListeners.get(invId)
  if (!entry || entry.closed) return
  if (revoke) entry.revoked = true
  entry.closing = true
  entry.listening = false
  entry.retryNowOnClose = false
  if (entry.listenRetryTimer) { clearTimeout(entry.listenRetryTimer); entry.listenRetryTimer = null }
  if (entry.listenTimer) { clearTimeout(entry.listenTimer); entry.listenTimer = null }

  // Revocation (or non-flush close) cancels any deferred flush wait and closes immediately.
  if (revoke || !preserveStreamsForFlush) {
    for (const s of [...entry.activeStreams]) {
      try { s._evict ? s._evict() : s.destroy() } catch {}
    }
    finishCloseInviteServer(entry)
    return
  }

  // Preserve only already-replied streams for flush; evict any un-replied idle streams immediately.
  for (const s of [...entry.activeStreams]) {
    if (!s._replied) {
      try { s._evict ? s._evict() : s.destroy() } catch {}
    } else {
      entry.evictable.delete(s)
      globalEvictableInviteStreams.delete(s)
    }
  }

  // Deferred close for reply flush: firewall already rejects new peers (entry.closing=true);
  // wait until active streams close (or bounded flush timeout) before server.close() destroys
  // rawStream on blind-relay connections (hyperdht 6.37.0 _clearAll()).
  if (entry.activeStreams.size === 0) {
    finishCloseInviteServer(entry)
    return
  }
  if (!entry.waitingForFlush && !entry.serverCloseStarted) {
    entry.waitingForFlush = true
    entry.flushTimer = setTimeout(() => {
      entry.flushTimer = null
      for (const s of [...entry.activeStreams]) {
        try { s._evict ? s._evict() : s.destroy() } catch {}
      }
      finishCloseInviteServer(entry)
    }, INVITE_FLUSH_TIMEOUT_MS)
    if (entry.flushTimer.unref) entry.flushTimer.unref()
  }
}

function scheduleInviteListenRetry (entry) {
  if (shuttingDown || entry.closing || entry.closed || entry.revoked || entry.redeemed || entry.listenCompleted || entry.listenInFlight || entry.listenRetryTimer) return
  const wait = entry.listenBackoffMs
  entry.listenBackoffMs = Math.min(entry.listenBackoffMs * 2, 60000)
  entry.listenRetryTimer = setTimeout(() => {
    entry.listenRetryTimer = null
    if (Math.floor(Date.now() / 1000) >= entry.expiresAt) {
      closeInviteListener(entry.id, { preserveStreamsForFlush: true })
      return
    }
    attemptInviteListen(entry)
  }, wait)
  if (entry.listenRetryTimer.unref) entry.listenRetryTimer.unref()
}

function attemptInviteListen (entry) {
  if (shuttingDown || entry.closing || entry.closed || entry.revoked || entry.redeemed || entry.listenCompleted || entry.listenInFlight || entry.listenClosing) return
  if (Math.floor(Date.now() / 1000) >= entry.expiresAt) {
    closeInviteListener(entry.id, { preserveStreamsForFlush: true })
    return
  }
  entry.listenInFlight = true
  const attemptServer = entry.server
  let timedOut = false

  const resetAndRetry = () => {
    entry.listenClosing = true
    Promise.resolve(attemptServer.close()).catch(() => {}).finally(() => {
      entry.listenClosing = false
      entry.listenInFlight = false
      if (shuttingDown || entry.closing || entry.closed || entry.revoked || entry.redeemed || entry.listenCompleted) return
      entry.server = createInviteDhtServer(entry)
      if (entry.retryNowOnClose && lastReachable > 0) {
        entry.retryNowOnClose = false
        entry.listenBackoffMs = LISTEN_MIN_BACKOFF_MS
        if (entry.listenRetryTimer) { clearTimeout(entry.listenRetryTimer); entry.listenRetryTimer = null }
        attemptInviteListen(entry)
      } else {
        entry.retryNowOnClose = false
        scheduleInviteListenRetry(entry)
      }
    })
  }

  entry.listenTimer = setTimeout(() => {
    entry.listenTimer = null
    if (entry.listenCompleted || entry.closing || entry.closed || shuttingDown || entry.server !== attemptServer) return
    timedOut = true
    resetAndRetry()
  }, LISTEN_TIMEOUT_MS)
  if (entry.listenTimer.unref) entry.listenTimer.unref()

  attemptServer.listen(entry.keyPair).then(() => {
    if (entry.listenTimer) { clearTimeout(entry.listenTimer); entry.listenTimer = null }
    if (entry.waitingForFlush && !timedOut && !shuttingDown && !entry.revoked && entry.server === attemptServer) {
      entry.listenInFlight = false
      return
    }
    if (timedOut || shuttingDown || entry.closing || entry.closed || entry.revoked || entry.redeemed || entry.server !== attemptServer) {
      attemptServer.close().catch(() => {})
      return
    }
    entry.listenInFlight = false
    entry.listenCompleted = true
    entry.listening = lastReachable > 0
    entry.listenBackoffMs = LISTEN_MIN_BACKOFF_MS
    log(`invite listener ready: ${entry.id.slice(0, 8)}... (${entry.label})`)
    if (lastReachable === 0) {
      runBootstrapPing().catch(() => {})
    }
    writeStatus()
  }, () => {
    if (entry.listenTimer) { clearTimeout(entry.listenTimer); entry.listenTimer = null }
    if (timedOut || shuttingDown || entry.closing || entry.closed || entry.revoked || entry.redeemed || entry.server !== attemptServer) return
    resetAndRetry()
  })
}

function markInviteListenersUnreachable () {
  for (const entry of inviteListeners.values()) {
    entry.retryNowOnClose = false
    if (entry.listening) entry.listening = false
  }
}

function refreshPendingInviteListeners (becameReachable) {
  for (const entry of inviteListeners.values()) {
    if (entry.closing || entry.closed || entry.revoked || entry.redeemed) continue
    if (entry.listenCompleted) {
      const wasListening = entry.listening
      entry.listening = true
      if (becameReachable || !wasListening) {
        try { entry.server.refresh() } catch {}
      }
    } else if (becameReachable) {
      entry.listenBackoffMs = LISTEN_MIN_BACKOFF_MS
      if (entry.listenClosing) {
        entry.retryNowOnClose = true
      } else if (!entry.listenInFlight) {
        if (entry.listenRetryTimer) { clearTimeout(entry.listenRetryTimer); entry.listenRetryTimer = null }
        attemptInviteListen(entry)
      }
    }
  }
}

function pollInvites () {
  if (shuttingDown) return

  // Fail closed: never read invites with an empty redeemed set or keep invite listeners open
  // while any authorization store (allow.txt, redeemed/, revoked.txt) is unhealthy.
  if (!effectiveAuth.ok) {
    for (const [id, entry] of [...inviteListeners.entries()]) {
      closeInviteListener(id, entry.redeemed ? { preserveStreamsForFlush: true } : { revoke: true })
    }
    return
  }

  const nowSec = Math.floor(Date.now() / 1000)
  const redeemedIds = new Set(redeemedState.records.keys())
  const scan = readPendingInvites(stateDir, redeemedIds, nowSec)

  // Clean up crash-leftover invites/<id>.json files that are already durably in redeemed/.
  for (const stalePath of scan.staleRedeemedFiles) {
    try { fs.unlinkSync(stalePath) } catch {}
  }

  let statusNeedsWrite = false
  if (scan.dirMtimeMs !== lastInvitesDirMtimeMs) {
    if (lastInvitesDirMtimeMs !== undefined) statusNeedsWrite = true
    lastInvitesDirMtimeMs = scan.dirMtimeMs
  }

  if (!scan.ok) {
    if (scan.error !== lastInvitesError) {
      warn('invites/ disabled:', scan.error)
      lastInvitesError = scan.error
    }
    for (const [id, entry] of [...inviteListeners.entries()]) {
      closeInviteListener(id, entry.redeemed ? { preserveStreamsForFlush: true } : { revoke: true })
    }
    if (statusNeedsWrite) writeStatus()
    return
  }
  if (lastInvitesError !== null) {
    log('invites/ recovered')
    lastInvitesError = null
  }

  // Prune deduped mismatch warnings for invite IDs no longer pending.
  for (const warnedId of [...badInvitePubkeyWarned.keys()]) {
    if (!scan.pending.has(warnedId)) badInvitePubkeyWarned.delete(warnedId)
  }

  // Stop any listeners whose invites/<id>.json was deleted (revoked), expired, or redeemed.
  for (const [id, entry] of [...inviteListeners.entries()]) {
    if (!scan.pending.has(id) || entry.expiresAt <= nowSec) {
      if (entry.redeemed) {
        closeInviteListener(id, { preserveStreamsForFlush: true })
      } else if (entry.expiresAt <= nowSec && fs.existsSync(path.join(stateDir, 'invites', `${id}.json`))) {
        closeInviteListener(id, { preserveStreamsForFlush: true })
      } else {
        closeInviteListener(id, { revoke: true })
      }
    }
  }

  // Start listeners for any new valid pending invites.
  for (const [id, rec] of scan.pending.entries()) {
    if (inviteListeners.has(id)) continue
    const seedBuf = b4a.from(rec.listenerSeedHex, 'hex')
    const kp = DHT.keyPair(seedBuf)
    seedBuf.fill(0)
    const derivedPkHex = b4a.toString(kp.publicKey, 'hex')
    if (rec.listenerPublicKeyHex && rec.listenerPublicKeyHex !== derivedPkHex) {
      const warnSig = `${rec.listenerSeedHex}:${rec.listenerPublicKeyHex}`
      if (badInvitePubkeyWarned.get(id) !== warnSig) {
        badInvitePubkeyWarned.set(id, warnSig)
        warn(`ignoring invite ${id.slice(0, 8)}... with mismatched listener_public_key`)
      }
      continue
    }
    badInvitePubkeyWarned.delete(id)
    const entry = {
      id,
      label: rec.label,
      authSha256: rec.authSha256,
      authSha256Buf: Buffer.from(rec.authSha256, 'hex'),
      listenerPublicKeyHex: derivedPkHex,
      createdAt: rec.createdAt,
      expiresAt: rec.expiresAt,
      keyPair: kp,
      server: null,
      listenCompleted: false,
      listening: false,
      listenInFlight: false,
      listenClosing: false,
      retryNowOnClose: false,
      listenTimer: null,
      listenRetryTimer: null,
      listenBackoffMs: LISTEN_MIN_BACKOFF_MS,
      flushTimer: null,
      waitingForFlush: false,
      serverCloseStarted: false,
      revoked: false,
      redeemed: false,
      closing: false,
      closed: false,
      activeStreams: new Set(),
      evictable: new Set(),
      peerAttempts: new Map(),
      globalAttempts: [],
      logWindowStart: Date.now(),
      logWindowCount: 0
    }
    entry.server = createInviteDhtServer(entry)
    inviteListeners.set(id, entry)
    statusNeedsWrite = true
    attemptInviteListen(entry)
  }

  if (statusNeedsWrite) writeStatus()
}

function pollAll () {
  pollAuthState()
  pollInvites()
}

// ---------- startup order (Plan step 2) ----------
writeStatus()
log('hermes-p2p server starting')
log('server public key:', publicKeyHex)
log('paired clients:', effectiveAuth.ok ? effectiveAuth.keys.size : 0, `(${allowFile})`)
log('bootstrap nodes:', bootstrapList.join(', '))
log('dev-server forwarding:', FORWARD_CFG.enabled
  ? `on (max_per_peer=${FORWARD_CFG.maxPerPeer}, max_global=${FORWARD_CFG.maxGlobal}, ports=${FORWARD_CFG.portsSpec})`
  : `off${FORWARD_CFG.configError ? ` (${FORWARD_CFG.configError})` : ''}`)

startTicketer()
attemptListen()
pollInvites()
runBootstrapPing().catch(() => {})

const allowTimer = setInterval(pollAll, ALLOW_POLL_MS)
const pingTimer = setInterval(() => { runBootstrapPing().catch(() => {}) }, PING_INTERVAL_MS)
const watchdogIntervalMs = Math.min(5000, Math.max(500, Math.floor(WATCHDOG_MS / 4)))
const watchdogTimer = setInterval(probeLoopback, watchdogIntervalMs)

// ---------- clean shutdown ----------
function cleanupSync () {
  clearInterval(allowTimer)
  clearInterval(pingTimer)
  clearInterval(watchdogTimer)
  if (ticketerTimer) clearTimeout(ticketerTimer)
  if (listenRetryTimer) clearTimeout(listenRetryTimer)
  if (announcePollTimer) clearInterval(announcePollTimer)
  if (keepaliveStatusTimer) { clearTimeout(keepaliveStatusTimer); keepaliveStatusTimer = null }
  if (ticketer) killTicketer(ticketer, 'shutdown')
  for (const entry of inviteListeners.values()) {
    entry.closing = true
    if (entry.listenTimer) { clearTimeout(entry.listenTimer); entry.listenTimer = null }
    if (entry.listenRetryTimer) { clearTimeout(entry.listenRetryTimer); entry.listenRetryTimer = null }
    if (entry.flushTimer) { clearTimeout(entry.flushTimer); entry.flushTimer = null }
    for (const s of [...entry.activeStreams]) {
      try { s.destroy() } catch {}
    }
    entry.activeStreams.clear()
    entry.evictable.clear()
  }
  globalEvictableInviteStreams.clear()
  for (const pre of [...preAuthStreams]) {
    try { pre.evict() } catch {}
  }
  preAuthStreams.clear()
  preAuthByPeer.clear()
  for (const set of activePeers.values()) {
    for (const pair of [...set]) {
      try { pair.abort() } catch {}
    }
  }
  activePeers.clear()
  keepalives.closeAll()
  forwards.closeAll()
  for (const entry of pendingProxyConns.values()) {
    if (entry.timer) clearTimeout(entry.timer)
    try { entry.local?.destroy() } catch {}
  }
  pendingProxyConns.clear()
  try { rawProxyServer.close() } catch {}
  try { proxy.close() } catch {}
  try { fs.unlinkSync(sockPath) } catch {}
  try { fs.rmSync(sockDir, { recursive: true, force: true }) } catch {}
}

async function shutdown (sig, exitCode = 0) {
  if (shuttingDown) return
  shuttingDown = true
  log(`shutting down (${sig})`)
  try {
    cleanupSync()
  } catch (err) {
    warn('cleanupSync error:', err?.code || err?.name || 'error')
  }
  try {
    await Promise.race([
      (async () => {
        await Promise.all([...inviteListeners.values()].map(e => Promise.resolve(e.server?.close?.()).catch(() => {})))
        inviteListeners.clear()
        try { await server.close() } catch {}
        try { await dht.destroy() } catch {}
      })(),
      new Promise(resolve => setTimeout(resolve, 3000))
    ])
  } catch {}
  process.exit(exitCode)
}

const NON_FATAL_PROCESS_CODES = new Set([
  'ERR_INVALID_CHAR',
  'ERR_HTTP_INVALID_HEADER_VALUE',
  'EPIPE',
  'ECONNRESET',
  'ERR_STREAM_DESTROYED',
  'ERR_STREAM_WRITE_AFTER_END'
])

process.on('unhandledRejection', err => {
  warn('unhandledRejection:', err?.code || err?.name || 'error')
  if (err && NON_FATAL_PROCESS_CODES.has(err.code)) return
  shutdown('unhandledRejection', 1)
})
process.on('uncaughtException', (err, origin) => {
  warn('uncaughtException:', origin || 'unknown', err?.code || err?.name || 'error')
  if (err && NON_FATAL_PROCESS_CODES.has(err.code)) return
  shutdown('uncaughtException', 1)
})

process.on('SIGINT', () => { shutdown('SIGINT', 0) })
process.on('SIGTERM', () => { shutdown('SIGTERM', 0) })
