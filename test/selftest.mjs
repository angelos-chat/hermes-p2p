#!/usr/bin/env node
// Offline end-to-end self-test for p2p-sidecar (loopback hyperdht/testnet, fake gateway,
// fake hermes ticketer, no internet, no Docker).
//
// Usage: cd p2p-sidecar && npm ci --ignore-scripts && node selftest.mjs

import fs from 'node:fs'
import os from 'node:os'
import net from 'node:net'
import path from 'node:path'
import http from 'node:http'
import dgram from 'node:dgram'
import crypto from 'node:crypto'
import { createRequire } from 'node:module'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { spawn, spawnSync as rawSpawnSync } from 'node:child_process'
import DHT from 'hyperdht'
import createTestnet from 'hyperdht/testnet.js'
import b4a from 'b4a'
import { commitRedemption, decodeInvite, readRedeemed, readRevoked, validateLabel, verifyInviteVectors } from '../src/invite.mjs'
import { cleanTestEnv, mkTempDir } from './helpers.mjs'

function selftestEnv (extra = {}) {
  const base = process.env.P2P_UVICORN_PYTHON
    ? cleanTestEnv({ P2P_UVICORN_PYTHON: process.env.P2P_UVICORN_PYTHON, ...extra })
    : cleanTestEnv(extra)
  return base
}

function spawnSync (cmd, argv, opts = {}) {
  const { env, ...rest } = opts || {}
  return rawSpawnSync(cmd, argv, { ...rest, env: selftestEnv(env || {}) })
}

const require = createRequire(import.meta.url)
const BlindRelay = require('blind-relay')

const HERE = path.dirname(fileURLToPath(import.meta.url))
const REPO = path.resolve(HERE, '..')
const SRC_DIR = path.join(REPO, 'src')
const SERVER_MJS = path.join(SRC_DIR, 'server.mjs')
const RELAY_MJS = path.join(SRC_DIR, 'ticket-relay.mjs')
const CLIENT_MJS = path.join(SRC_DIR, 'client.mjs')
const PROBE_MJS = path.join(SRC_DIR, 'probe.mjs')
const CLI_MJS = path.join(SRC_DIR, 'cli.mjs')
const BIN_CLI = path.join(REPO, 'bin', 'hermes-p2p')

const passed = []
const failed = []

function ok (cond, label) {
  ;(cond ? passed : failed).push(label)
  console.log((cond ? '  ok    ' : '  FAIL  ') + label)
}

function sleep (ms) {
  return new Promise(r => setTimeout(r, ms))
}

async function waitFor (fn, timeoutMs = 8000, stepMs = 50) {
  const deadline = Date.now() + timeoutMs
  let lastErr
  while (Date.now() < deadline) {
    try {
      const v = await fn()
      if (v) return v
    } catch (e) { lastErr = e }
    await sleep(stepMs)
  }
  if (lastErr) throw lastErr
  return false
}

function runCmd (cmd, argv, env = {}) {
  return new Promise((resolve, reject) => {
    const p = spawn(cmd, argv, { env: selftestEnv(env), stdio: ['ignore', 'pipe', 'pipe'] })
    let stdout = ''
    let stderr = ''
    p.stdout.on('data', d => { stdout += String(d) })
    p.stderr.on('data', d => { stderr += String(d) })
    p.on('error', reject)
    p.on('close', status => resolve({ status, stdout, stderr }))
  })
}

function decodeChunked (str) {
  let out = ''
  let i = 0
  while (i < str.length) {
    const nl = str.indexOf('\r\n', i)
    if (nl === -1) break
    const size = parseInt(str.slice(i, nl).trim(), 16)
    if (!Number.isFinite(size) || size === 0) break
    out += str.slice(nl + 2, nl + 2 + size)
    i = nl + 2 + size + 2
  }
  return out
}

// ---------- Minimal RFC 6455 WebSocket handshake helper (no external ws dep) ----------
function wsAcceptKey (secKey) {
  return crypto.createHash('sha1').update(secKey + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64')
}

function encodeWsTextFrame (text, masked = true) {
  const payload = Buffer.from(text, 'utf8')
  const len = payload.length
  let header
  if (len < 126) {
    header = Buffer.from([0x81, (masked ? 0x80 : 0) | len])
  } else if (len <= 65535) {
    header = Buffer.alloc(4)
    header[0] = 0x81
    header[1] = (masked ? 0x80 : 0) | 126
    header.writeUInt16BE(len, 2)
  } else {
    throw new Error('frame too large for test helper')
  }
  if (!masked) {
    return Buffer.concat([header, payload])
  }
  const mask = crypto.randomBytes(4)
  const out = Buffer.alloc(len)
  for (let i = 0; i < len; i++) out[i] = payload[i] ^ mask[i & 3]
  return Buffer.concat([header, mask, out])
}

function decodeWsFirstTextFrame (buf) {
  if (buf.length < 2) return null
  const masked = (buf[1] & 0x80) !== 0
  let len = buf[1] & 0x7f
  let offset = 2
  if (len === 126) {
    if (buf.length < 4) return null
    len = buf.readUInt16BE(2)
    offset = 4
  }
  const maskStart = offset
  if (masked) offset += 4
  if (buf.length < offset + len) return null
  const payload = Buffer.from(buf.subarray(offset, offset + len))
  if (masked) {
    const mask = buf.subarray(maskStart, maskStart + 4)
    for (let i = 0; i < len; i++) payload[i] ^= mask[i & 3]
  }
  return payload.toString('utf8')
}

// ---------- Fake gateway (HTTP + WS, single-use ticket enforcement) ----------
const BIG_DOWNLOAD_BYTES = 2 * 1024 * 1024 + 345678
const BIG_DOWNLOAD_BUF = crypto.randomBytes(BIG_DOWNLOAD_BYTES)
const BIG_DOWNLOAD_SHA = crypto.createHash('sha256').update(BIG_DOWNLOAD_BUF).digest('hex')
const MED_DOWNLOAD_BUF = crypto.randomBytes(300 * 1024)
const MED_DOWNLOAD_SHA = crypto.createHash('sha256').update(MED_DOWNLOAD_BUF).digest('hex')
const FRAG_413_BODY = Buffer.alloc(300 * 1024, 0x58)

function startFakeGateway (ticketStore, tag = 'gw1') {
  const postCounts = new Map()
  const seenRequests = []
  const seenUpgrades = []
  let activeUpgrades = 0
  let activeSlowEarly = 0
  let activeConns = 0
  let wsHalfCloseResult = null

  const handleRequest = (req, res) => {
    const chunks = []
    req.on('data', c => chunks.push(c))
    req.on('end', () => {
      const bodyBuf = Buffer.concat(chunks)
      const u = new URL(req.url, 'http://127.0.0.1')
      const ticket = req.headers['x-hermes-gateway-ticket']
      const grant = ticket ? ticketStore.redeem(String(ticket)) : null
      seenRequests.push({
        tag,
        method: req.method,
        url: req.url,
        headers: { ...req.headers },
        bodyLen: bodyBuf.length,
        grant
      })
      if (!grant) {
        res.writeHead(401, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ detail: 'invalid or reused ticket' }))
        return
      }
      if (req.method === 'POST') {
        const key = u.pathname
        postCounts.set(key, (postCounts.get(key) || 0) + 1)
      }
      if (u.searchParams.get('drop_mid') === '1') {
        req.socket.destroy()
        return
      }
      // Finding #4a: send 200 OK headers with Content-Length: 50000, write 100 bytes, then drop TCP socket.
      if (u.pathname === '/api/drop-mid-body') {
        res.writeHead(200, { 'content-type': 'application/octet-stream', 'content-length': '50000' })
        res.write(Buffer.alloc(100, 0x58))
        setTimeout(() => { req.socket.destroy() }, 30)
        return
      }
      // Finding #1: multi-MB Connection: close download
      if (u.pathname === '/api/download-big') {
        res.writeHead(200, {
          'content-type': 'application/octet-stream',
          'content-length': String(BIG_DOWNLOAD_BUF.length),
          connection: 'close'
        })
        res.end(BIG_DOWNLOAD_BUF)
        return
      }
      // Round 4 Finding #3: 300 KiB Connection: close download (UDX tail-packet linger check)
      if (u.pathname === '/api/download-300k') {
        res.writeHead(200, {
          'content-type': 'application/octet-stream',
          'content-length': String(MED_DOWNLOAD_BUF.length),
          connection: 'close'
        })
        res.end(MED_DOWNLOAD_BUF)
        return
      }
      // Finding #7a: slow streaming response (6 chunks x 150ms = 900ms > 400ms half-close idle timeout)
      if (u.pathname === '/api/slow-stream') {
        res.writeHead(200, { 'content-type': 'text/plain', connection: 'close' })
        let i = 0
        const sendNext = () => {
          if (res.destroyed) return
          if (i < 6) {
            res.write(`chunk${i++}\n`)
            setTimeout(sendNext, 150)
          } else {
            res.end()
          }
        }
        sendNext()
        return
      }
      const payload = JSON.stringify({
        ok: true,
        tag,
        method: req.method,
        path: u.pathname,
        query: u.search,
        purpose: grant.purpose,
        profile: grant.profile,
        bodyLen: bodyBuf.length,
        bodyText: bodyBuf.length <= 4096 ? bodyBuf.toString('utf8') : null,
        bodySha: bodyBuf.length > 0 ? crypto.createHash('sha256').update(bodyBuf).digest('hex') : null,
        hasSessionHeader: 'x-hermes-session-token' in req.headers,
        hasAuthHeader: 'authorization' in req.headers,
        hasCookieHeader: 'cookie' in req.headers,
        hasForwardedHeader: Object.keys(req.headers).some(k => k.startsWith('x-forwarded-')),
        hasTokenQuery: u.searchParams.has('token')
      })
      res.writeHead(200, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(payload) })
      res.end(payload)
    })
  }

  const srv = http.createServer(handleRequest)
  srv.on('connection', sock => {
    activeConns++
    sock.once('close', () => { activeConns = Math.max(0, activeConns - 1) })
  })
  // Round 4 & 5 Findings #1 & #2: explicit Expect: 100-continue handler covering pre-body rejection
  // (immediate, 150ms-delayed 300 KiB, early-200 keep-alive), mid-body read-once-then-413,
  // fragmented-header >256 KiB, two-write, EOF-delimited, forced-RST, and >2s slow early relay.
  srv.on('checkContinue', (req, res) => {
    const u0 = new URL(req.url, 'http://127.0.0.1')
    const p = u0.pathname
    if (p === '/api/files/pre-body-413' || p === '/api/files/pre-delay-300k' || p === '/api/files/early-200-ka') {
      const ticket = req.headers['x-hermes-gateway-ticket']
      const grant = ticket ? ticketStore.redeem(String(ticket)) : null
      seenRequests.push({ tag, method: req.method, url: req.url, headers: { ...req.headers }, bodyLen: 0, grant })
      if (p === '/api/files/pre-delay-300k') {
        setTimeout(() => {
          if (res.destroyed) return
          res.writeHead(413, {
            'content-type': 'text/plain; charset=utf-8',
            'content-length': String(FRAG_413_BODY.length)
          })
          res.end(FRAG_413_BODY)
        }, 150)
        return
      }
      if (p === '/api/files/early-200-ka') {
        const body = 'early-ok\n'
        res.writeHead(200, {
          'content-type': 'text/plain; charset=utf-8',
          'content-length': String(Buffer.byteLength(body))
        })
        res.end(body)
        return
      }
      const body = 'Pre-Body Too Large\n'
      res.writeHead(413, {
        'content-type': 'text/plain; charset=utf-8',
        'content-length': String(Buffer.byteLength(body)),
        connection: 'close'
      })
      res.end(body)
      return
    }
    const midModes = new Set([
      '/api/files/mid-read-once-413',
      '/api/files/mid-frag-300k',
      '/api/files/mid-two-write-413',
      '/api/files/mid-eof-413',
      '/api/files/mid-rst-413',
      '/api/files/slow-early-413'
    ])
    if (!midModes.has(p)) {
      res.writeContinue()
      handleRequest(req, res)
      return
    }
    const ticket = req.headers['x-hermes-gateway-ticket']
    const grant = ticket ? ticketStore.redeem(String(ticket)) : null
    seenRequests.push({ tag, method: req.method, url: req.url, headers: { ...req.headers }, bodyLen: 0, grant })
    res.writeContinue()
    let got = 0
    let replied = false
    req.on('data', c => {
      if (replied) return
      got += c.length
      if (p === '/api/files/mid-read-once-413') {
        replied = true
        // Like uvicorn keep-alive: drain remaining upload chunks silently while sending 413.
        req.resume()
        const body = 'Mid-Read-Once 413\n'
        res.writeHead(413, {
          'content-type': 'text/plain; charset=utf-8',
          'content-length': String(Buffer.byteLength(body))
        })
        res.end(body)
        return
      }
      if (got < 32 * 1024) return
      replied = true
      req.pause()
      const sock = req.socket
      if (p === '/api/files/mid-frag-300k') {
        res.detachSocket(sock)
        sock.on('error', () => {})
        sock.write('HTTP/1.1 413 Pay')
        setTimeout(() => {
          if (!sock.destroyed) sock.write(`load Too Large\r\nContent-Type: text/plain\r\nContent-Length: ${FRAG_413_BODY.length}\r\nConnection: close\r\n\r\n`)
          setTimeout(() => { if (!sock.destroyed) sock.end(FRAG_413_BODY) }, 5)
        }, 5)
      } else if (p === '/api/files/mid-two-write-413') {
        res.writeHead(413, { 'content-type': 'text/plain', 'content-length': '18', connection: 'close' })
        res.write('Gateway ')
        setTimeout(() => { if (!res.destroyed) res.end('Too Large\n') }, 5)
      } else if (p === '/api/files/mid-eof-413') {
        res.detachSocket(sock)
        sock.on('error', () => {})
        sock.write('HTTP/1.1 413 Payload Too Large\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nEOF-part1-')
        setTimeout(() => { if (!sock.destroyed) sock.end('part2\n') }, 5)
      } else if (p === '/api/files/mid-rst-413') {
        res.detachSocket(sock)
        sock.on('error', () => {})
        const b = 'Forced RST 413\n'
        sock.write(`HTTP/1.1 413 Payload Too Large\r\nContent-Type: text/plain\r\nContent-Length: ${b.length}\r\nConnection: close\r\n\r\n${b}`)
        sock.resetAndDestroy()
      } else if (p === '/api/files/slow-early-413') {
        activeSlowEarly++
        let decDone = false
        const decSlow = () => { if (!decDone) { decDone = true; activeSlowEarly = Math.max(0, activeSlowEarly - 1) } }
        sock.once('close', decSlow)
        res.writeHead(413, { 'content-type': 'text/plain', connection: 'close' })
        const chars = '0123456789abcdef'
        let idx = 0
        const iv = setInterval(() => {
          if (res.destroyed || sock.destroyed) { clearInterval(iv); decSlow(); return }
          res.write(chars[idx++])
          if (idx >= chars.length) {
            clearInterval(iv)
            res.end()
          }
        }, 150)
      }
    })
  })

  srv.on('upgrade', (req, socket) => {
    const u = new URL(req.url, 'http://127.0.0.1')
    seenUpgrades.push({ tag, url: req.url, pathname: u.pathname })
    const secKey = req.headers['sec-websocket-key']
    if (!secKey) { socket.destroy(); return }

    // Finding #6: gateway refuses upgrade with 403 + Connection: keep-alive and watches for any pipelined request
    if (u.pathname === '/api/plugins/refuse-ka/ws') {
      socket.write('HTTP/1.1 403 Forbidden\r\nConnection: keep-alive\r\nContent-Length: 6\r\n\r\ndenied')
      socket.on('data', extra => {
        const s = extra.toString('latin1')
        if (s.includes('GET ') || s.includes('/index.html')) {
          seenRequests.push({ tag, method: 'PIPELINED', url: s.slice(0, 80), grant: null })
        }
      })
      socket.on('error', () => {})
      return
    }
    // Finding #13: gateway refuses upgrade with chunked keep-alive response (keeping TCP open)
    if (u.pathname === '/api/plugins/refuse-chunked/ws') {
      socket.write('HTTP/1.1 403 Forbidden\r\nConnection: keep-alive\r\nTransfer-Encoding: chunked\r\n\r\n6\r\ndenied\r\n0\r\n\r\n')
      socket.on('error', () => {})
      return
    }
    // Round 4 Finding #7: refused upgrade with malformed chunked framing closes as error promptly
    if (u.pathname === '/api/plugins/refuse-bad-chunk/ws') {
      socket.write('HTTP/1.1 403 Forbidden\r\nConnection: keep-alive\r\nTransfer-Encoding: chunked\r\n\r\nZZZZ\r\n')
      socket.on('error', () => {})
      return
    }
    // Round 4 Finding #8: refused upgrade with both Content-Length and Transfer-Encoding -> TE wins
    if (u.pathname === '/api/plugins/refuse-te-cl/ws') {
      socket.write('HTTP/1.1 403 Forbidden\r\nConnection: keep-alive\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n6\r\ndenied\r\n0\r\n\r\n')
      socket.on('error', () => {})
      return
    }

    let selectedProto = null
    let meta = { tag, path: u.pathname, query: u.search, hasTokenQuery: u.searchParams.has('token') }

    if (u.pathname === '/api/ws' || u.pathname === '/api/audio/speak-stream' || u.pathname === '/api/audio/transcribe-stream') {
      const protos = String(req.headers['sec-websocket-protocol'] || '').split(',').map(s => s.trim()).filter(Boolean)
      const ticketProtos = protos.filter(p => p.startsWith('hermes-gateway-ticket.'))
      if (!protos.includes('hermes-gateway-v1') || ticketProtos.length !== 1) {
        socket.end('HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n')
        return
      }
      const rawTicket = ticketProtos[0].slice('hermes-gateway-ticket.'.length)
      const grant = ticketStore.redeem(rawTicket)
      if (!grant || grant.purpose !== 'interactive' || grant.profile !== null) {
        socket.end('HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n')
        return
      }
      selectedProto = 'hermes-gateway-v1'
      meta = { ...meta, purpose: grant.purpose, profile: grant.profile, protos }
    } else if (u.pathname.startsWith('/api/plugins/')) {
      const rawTicket = req.headers['x-hermes-gateway-ticket']
      const grant = rawTicket ? ticketStore.redeem(String(rawTicket)) : null
      if (!grant || grant.purpose !== 'native-http') {
        socket.end('HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n')
        return
      }
      meta = { ...meta, purpose: grant.purpose, profile: grant.profile }
    } else if (u.pathname === '/api/display/ws') {
      const disp = u.searchParams.get('display_ticket')
      if (disp !== 'disp-ok-123' || 'x-hermes-gateway-ticket' in req.headers) {
        socket.end('HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n')
        return
      }
      meta = { ...meta, displayTicket: disp, purpose: 'passthrough' }
    } else {
      socket.end('HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n')
      return
    }

    activeUpgrades++
    socket.once('close', () => { activeUpgrades = Math.max(0, activeUpgrades - 1) })
    const accept = wsAcceptKey(secKey)
    let resp = `HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n`
    if (selectedProto) resp += `Sec-WebSocket-Protocol: ${selectedProto}\r\n`
    resp += '\r\n'
    socket.write(resp)
    socket.write(encodeWsTextFrame(JSON.stringify(meta), false))
    if (u.pathname === '/api/plugins/ws-halfclose/ws') {
      wsHalfCloseResult = null
      let hcErr = null
      const hcChunks = []
      const finishHc = ended => {
        if (wsHalfCloseResult) return
        const all = Buffer.concat(hcChunks)
        wsHalfCloseResult = {
          ended,
          err: ended ? hcErr : (hcErr || 'closed_without_end'),
          len: all.length,
          sha256: crypto.createHash('sha256').update(all).digest('hex')
        }
      }
      socket.on('error', e => { hcErr = e.code || String(e) })
      socket.once('close', () => finishHc(false))
      socket.pause()
      setTimeout(() => {
        socket.end()
        // Keep upstream paused long enough for srvSock in the dedicated high-HWM sidecar to
        // read the full client payload + FIN while up.writableLength > 0.
        setTimeout(() => {
          if (socket.destroyed) return finishHc(false)
          socket.on('data', c => hcChunks.push(c))
          socket.on('end', () => finishHc(true))
          socket.resume()
        }, 1200)
      }, 20)
      return
    }
    socket.on('data', buf => {
      const msg = decodeWsFirstTextFrame(buf)
      if (msg === 'ping') socket.write(encodeWsTextFrame('pong:' + tag, false))
    })
    socket.on('error', () => {})
  })

  return new Promise(resolve => {
    srv.listen(0, '127.0.0.1', () => {
      resolve({
        server: srv,
        port: srv.address().port,
        postCounts,
        seenRequests,
        seenUpgrades,
        get activeUpgrades () { return activeUpgrades },
        get activeSlowEarly () { return activeSlowEarly },
        get activeConns () { return activeConns },
        get wsHalfCloseResult () { return wsHalfCloseResult }
      })
    })
  })
}

// ---------- File-backed shared ticket store (between test process and fake hermes binary) ----------
function makeFakeHermesScript (scriptPath, ctrlFile, ticketsFile, mintLogFile) {
  const code = `#!/usr/bin/env node
import fs from 'node:fs'
import crypto from 'node:crypto'
import readline from 'node:readline'

const ctrlFile = ${JSON.stringify(ctrlFile)}
const ticketsFile = ${JSON.stringify(ticketsFile)}
const mintLogFile = ${JSON.stringify(mintLogFile)}

function readCtrl () {
  return JSON.parse(fs.readFileSync(ctrlFile, 'utf8'))
}

const ctrl0 = readCtrl()
const myInstanceId = ctrl0.instanceId || 'inst-1'

if (ctrl0.mode === 'missing_cmd') {
  console.error("hermes gateway: error: argument subcmd: invalid choice: 'tickets'")
  process.exit(2)
}

if (ctrl0.mode === 'bad_proto') {
  process.stdout.write(JSON.stringify({ type: 'hello', protocol: 2, endpoint: { api_origin: ctrl0.apiOrigin } }) + '\\n')
  process.exit(0)
}

if (ctrl0.mode === 'hello_error') {
  process.stdout.write(JSON.stringify({ type: 'error', error: { code: 'not_running', message: 'gateway down' } }) + '\\n')
  process.exit(7)
}

process.stdout.write(JSON.stringify({
  type: 'hello',
  protocol: 1,
  endpoint: { api_origin: ctrl0.apiOrigin, instance_id: myInstanceId }
}) + '\\n')

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity })
rl.on('line', line => {
  let req
  try { req = JSON.parse(line) } catch { return }
  const ctrl = readCtrl()
  fs.appendFileSync(mintLogFile, JSON.stringify({ instanceId: myInstanceId, req }) + '\\n')

  const reply = () => {
    const cur = readCtrl()
    if (req.purpose === 'interactive' && 'profile' in req) {
      process.stdout.write(JSON.stringify({ id: req.id, ok: false, error: { code: 'invalid_request', message: 'interactive takes no profile' } }) + '\\n')
      return
    }

    // Simulate upstream gateway /restart: old child answers ticket_unavailable once instanceId changed
    if ((cur.instanceId || 'inst-1') !== myInstanceId) {
      process.stdout.write(JSON.stringify({ id: req.id, ok: false, error: { code: 'ticket_unavailable', message: 'stale gateway instance' } }) + '\\n')
      return
    }

    if (req.profile === 'missing' || req.profile === 'delayed-missing') {
      process.stdout.write(JSON.stringify({ id: req.id, ok: false, error: { code: 'profile_not_served', message: 'profile not served' } }) + '\\n')
      return
    }

    // Finding #10: simulate upstream ticketer { id: null, ok: false, error: { code: 'invalid_request' } } reply
    if (req.profile === 'trigger-null-id') {
      process.stdout.write(JSON.stringify({ id: null, ok: false, error: { code: 'invalid_request', message: 'simulated line error' } }) + '\\n')
      return
    }

    // Finding #11: simulate ticketer dying abruptly once (before replying) so sidecar must fast-fail & retry
    if (req.profile === 'kill-ticketer-once') {
      const marker = ctrlFile + '.killed-once'
      if (!fs.existsSync(marker)) {
        fs.writeFileSync(marker, '1')
        process.exit(1)
      }
    }

    const ticket = 'tk_' + crypto.randomBytes(16).toString('hex')
    fs.appendFileSync(ticketsFile, JSON.stringify({
      ticket,
      purpose: req.purpose,
      profile: 'profile' in req ? req.profile : null
    }) + '\\n')
    process.stdout.write(JSON.stringify({ id: req.id, ok: true, ticket, expires_in: 60 }) + '\\n')
  }

  const delay = Number(ctrl.mintDelayMs || 0)
  if (delay > 0) setTimeout(reply, delay)
  else reply()
})
`
  fs.writeFileSync(scriptPath, code, { mode: 0o755 })
  fs.chmodSync(scriptPath, 0o755)
}

function makeTicketStore (ticketsFile) {
  const used = new Set()
  return {
    allIssued () {
      if (!fs.existsSync(ticketsFile)) return []
      return fs.readFileSync(ticketsFile, 'utf8').split('\n').filter(Boolean).map(l => JSON.parse(l))
    },
    redeem (ticket) {
      if (used.has(ticket)) return null
      const rows = this.allIssued()
      const hit = rows.find(r => r.ticket === ticket)
      if (!hit) return null
      used.add(ticket)
      return hit
    }
  }
}

// ---------- Helper: raw HTTP request over a HyperDHT stream ----------
function httpOverStream (dht, serverPubBuf, clientKp, rawReq, timeoutMs = 15000, extraConnectOpts = {}) {
  return new Promise((resolve, reject) => {
    const stream = dht.connect(serverPubBuf, { keyPair: clientKp, ...extraConnectOpts })
    const chunks = []
    let opened = false
    const timer = setTimeout(() => { stream.destroy(); reject(new Error('stream timeout')) }, timeoutMs)
    stream.on('open', () => {
      opened = true
      stream.write(rawReq)
    })
    stream.on('data', c => chunks.push(c))
    stream.on('end', () => {
      clearTimeout(timer)
      try { stream.end() } catch {}
      const raw = Buffer.concat(chunks).toString('utf8')
      const idx = raw.indexOf('\r\n\r\n')
      const head = idx >= 0 ? raw.slice(0, idx) : raw
      let body = idx >= 0 ? raw.slice(idx + 4) : ''
      if (/transfer-encoding:\s*chunked/i.test(head)) body = decodeChunked(body)
      const statusMatch = head.match(/^HTTP\/1\.\d (\d{3})/)
      resolve({ status: statusMatch ? Number(statusMatch[1]) : 0, head, body, raw })
    })
    stream.on('error', e => {
      clearTimeout(timer)
      reject(Object.assign(e, { opened }))
    })
  })
}

function wsOverStream (dht, serverPubBuf, clientKp, pathAndQuery, extraHeaders = {}) {
  return new Promise((resolve, reject) => {
    const stream = dht.connect(serverPubBuf, { keyPair: clientKp })
    const key = crypto.randomBytes(16).toString('base64')
    const hdrs = {
      Host: '127.0.0.1:8765',
      Upgrade: 'websocket',
      Connection: 'Upgrade',
      'Sec-WebSocket-Key': key,
      'Sec-WebSocket-Version': '13',
      ...extraHeaders
    }
    let req = `GET ${pathAndQuery} HTTP/1.1\r\n`
    for (const [k, v] of Object.entries(hdrs)) req += `${k}: ${v}\r\n`
    req += '\r\n'

    let buf = Buffer.alloc(0)
    let upgraded = false
    const timer = setTimeout(() => { stream.destroy(); reject(new Error('ws timeout')) }, 8000)

    stream.on('open', () => stream.write(req))
    stream.on('data', c => {
      buf = Buffer.concat([buf, c])
      if (!upgraded) {
        const idx = buf.indexOf('\r\n\r\n')
        if (idx === -1) return
        const head = buf.subarray(0, idx).toString('utf8')
        const rest = buf.subarray(idx + 4)
        const statusMatch = head.match(/^HTTP\/1\.\d (\d{3})/)
        const status = statusMatch ? Number(statusMatch[1]) : 0
        if (status !== 101) {
          clearTimeout(timer)
          stream.destroy()
          return resolve({ status, head, stream: null, firstMsg: null })
        }
        upgraded = true
        buf = rest
      }
      if (upgraded) {
        const first = decodeWsFirstTextFrame(buf)
        if (first !== null) {
          clearTimeout(timer)
          resolve({ status: 101, stream, firstMsg: JSON.parse(first) })
        }
      }
    })
    stream.on('error', e => { clearTimeout(timer); reject(e) })
  })
}

function rawTcpHttp (port, rawReq, { halfClose = false, timeoutMs = 15000 } = {}) {
  return new Promise((resolve, reject) => {
    const sock = net.connect({ port, host: '127.0.0.1', allowHalfOpen: true }, () => {
      sock.write(rawReq)
      if (halfClose) sock.end()
    })
    const chunks = []
    const timer = setTimeout(() => { sock.destroy(); reject(new Error('tcp timeout')) }, timeoutMs)
    sock.on('data', c => chunks.push(c))
    sock.on('end', () => {
      clearTimeout(timer)
      try {
        if (sock.writableLength > 0) sock.destroy()
        else sock.end()
      } catch {}
      const rawBuf = Buffer.concat(chunks)
      let offset = 0
      const interimStatuses = []
      while (true) {
        const sep = rawBuf.indexOf('\r\n\r\n', offset)
        if (sep === -1) break
        const h = rawBuf.subarray(offset, sep).toString('latin1')
        const m = h.match(/^HTTP\/1\.\d (\d{3})/)
        const st = m ? Number(m[1]) : 0
        if (st >= 100 && st < 200) {
          interimStatuses.push(st)
          offset = sep + 4
          continue
        }
        break
      }
      const finalBuf = rawBuf.subarray(offset)
      const sep = finalBuf.indexOf('\r\n\r\n')
      const head = sep >= 0 ? finalBuf.subarray(0, sep).toString('latin1') : finalBuf.toString('latin1')
      let bodyBuf = sep >= 0 ? finalBuf.subarray(sep + 4) : Buffer.alloc(0)
      let body = bodyBuf.toString('utf8')
      if (/transfer-encoding:\s*chunked/i.test(head)) {
        body = decodeChunked(body)
        bodyBuf = Buffer.from(body, 'utf8')
      }
      const statusMatch = head.match(/^HTTP\/1\.\d (\d{3})/)
      resolve({ status: statusMatch ? Number(statusMatch[1]) : 0, interimStatuses, head, body, bodyBuf })
    })
    sock.on('error', e => { clearTimeout(timer); reject(e) })
  })
}

// ---------- Main test runner ----------
const tmp = mkTempDir('p2p-e2e-')
const children = []
let tn = null
let clientDht = null
let gw1 = null
let gw2 = null
let gw3 = null
let recTn = null
let silentUdp = null

function spawnManaged (cmd, argv, env = {}) {
  const logs = []
  const p = spawn(cmd, argv, { env: selftestEnv(env), stdio: ['ignore', 'pipe', 'pipe'] })
  p.stdout.on('data', d => logs.push(String(d)))
  p.stderr.on('data', d => logs.push(String(d)))
  children.push(p)
  return { proc: p, logs: () => logs.join('') }
}

async function startTicketRelay (sockPath, hermesBinPath, extraEnv = {}, extraArgs = []) {
  const proc = spawnManaged(process.execPath, [RELAY_MJS, '--socket', sockPath, '--hermes-bin', hermesBinPath, ...extraArgs], {
    P2P_RELAY_MAX_CONNS: '32',
    ...extraEnv
  })
  const ready = await waitFor(() => {
    if (proc.proc.exitCode !== null) throw new Error(`ticket-relay exited early (${proc.proc.exitCode}): ${proc.logs()}`)
    try { return fs.lstatSync(sockPath).isSocket() } catch { return false }
  }, 5000)
  if (!ready) throw new Error(`ticket-relay did not create socket ${sockPath}: ${proc.logs()}`)
  return proc
}

try {
  // 1. --smoke-test
  console.log('== smoke-test & CLI/DHT cross-checks')
  const smoke = spawnSync(process.execPath, [SERVER_MJS, '--smoke-test'], { encoding: 'utf8', timeout: 10000 })
  ok(smoke.status === 0 && smoke.stdout.includes('smoke-test ok'), 'server.mjs --smoke-test exits 0')

  // 2. Cross-check Node CLI Ed25519 (node:crypto) == DHT.keyPair on a hex-text seed
  const stateDir = path.join(tmp, 'srv-state')
  const pyKey = spawnSync(process.execPath, [CLI_MJS, '--state', stateDir, 'key'], { encoding: 'utf8', timeout: 10000 })
  const serverPubHex = pyKey.stdout.trim()
  const serverSeedHex = fs.readFileSync(path.join(stateDir, 'server.seed'), 'utf8').trim()
  const nodePubHex = b4a.toString(DHT.keyPair(b4a.from(serverSeedHex, 'hex')).publicKey, 'hex')
  ok(pyKey.status === 0 && serverPubHex === nodePubHex, 'CLI node:crypto Ed25519 pubkey == DHT.keyPair(seed)')

  // 3. Start loopback hyperdht testnet (3 nodes)
  tn = await createTestnet(3, { host: '127.0.0.1' })
  const bootstrapStr = tn.bootstrap.map(b => `${b.host}:${b.port}`).join(',')

  // 4. Cross-check bin/hermes-p2p probe --json against a real hyperdht/testnet node!
  const cliProbe = await runCmd(BIN_CLI, [
    'probe', '--bootstrap', `${tn.bootstrap[0].host}:${tn.bootstrap[0].port}`, '--timeout', '1500', '--json'
  ])
  const cliProbeDoc = cliProbe.status === 0 ? JSON.parse(cliProbe.stdout) : null
  ok(cliProbe.status === 0 && cliProbeDoc?.ok === true && cliProbeDoc?.nodes?.length === 1 && typeof cliProbeDoc.nodes[0].rtt_ms === 'number',
    'bin/hermes-p2p probe --json answered by real hyperdht/testnet node')

  // 5. probe.mjs against testnet node vs silent UDP port
  silentUdp = dgram.createSocket('udp4')
  await new Promise(r => silentUdp.bind(0, '127.0.0.1', r))
  const silentPort = silentUdp.address().port

  const probeOk = await runCmd(process.execPath, [PROBE_MJS, '--bootstrap', bootstrapStr, '--timeout', '1500'])
  const probeOkDoc = probeOk.status === 0 ? JSON.parse(probeOk.stdout) : null
  ok(probeOk.status === 0 && probeOkDoc?.ok === true && probeOkDoc.reachable === tn.bootstrap.length,
    `probe.mjs reports ${tn.bootstrap.length}/${tn.bootstrap.length} on testnet`)

  const probeFail = await runCmd(process.execPath, [PROBE_MJS, '--bootstrap', `127.0.0.1:${silentPort}`, '--timeout', '500'])
  const probeFailDoc = probeFail.stdout ? JSON.parse(probeFail.stdout) : null
  ok(probeFail.status === 1 && probeFailDoc?.ok === false && probeFailDoc.reachable === 0, 'probe.mjs exits 1 on silent UDP port')

  // Finding #19: probe.mjs --help prints usage and exits 0 without probing
  const probeHelp = await runCmd(process.execPath, [PROBE_MJS, '--help'])
  ok(probeHelp.status === 0 && probeHelp.stdout.includes('Usage:'), 'probe.mjs --help prints usage and exits 0')

  // Finding #12: probe.mjs bounds slow dns.lookup by --timeout and reports 'dns timeout'
  const slowDnsHook = path.join(tmp, 'slow-dns-hook.mjs')
  fs.writeFileSync(slowDnsHook, "import dns from 'node:dns/promises'\ndns.lookup = () => new Promise(r => setTimeout(() => r({ address: '127.0.0.1', family: 4 }), 5000))\n")
  const dnsT0 = Date.now()
  const probeDns = await runCmd(process.execPath, ['--import', slowDnsHook, PROBE_MJS, '--bootstrap', 'slow.example.invalid:49737', '--timeout', '350'])
  const dnsElapsed = Date.now() - dnsT0
  const probeDnsDoc = probeDns.stdout ? JSON.parse(probeDns.stdout) : null
  ok(probeDns.status === 1 && dnsElapsed < 1500 && probeDnsDoc?.nodes?.[0]?.error === 'dns timeout',
    `probe.mjs bounds slow DNS by --timeout (${dnsElapsed}ms, error=${probeDnsDoc?.nodes?.[0]?.error})`)

  // Finding #16: client.mjs exits 2 on invalid --bootstrap
  const cliBadBoot = await runCmd(process.execPath, [CLIENT_MJS, 'a'.repeat(64), '--bootstrap', 'not-a-hostport', '--state', path.join(tmp, 'badboot-cli')])
  ok(cliBadBoot.status === 2 && cliBadBoot.stderr.includes('invalid bootstrap'), 'client.mjs exits 2 on invalid --bootstrap')

  // 6. Start fake gateway #1, fake hermes binary, and sidecar server
  console.log('\n== sidecar e2e on loopback testnet')
  const ctrlFile = path.join(tmp, 'ticketer-ctrl.json')
  const ticketsFile = path.join(tmp, 'tickets.jsonl')
  const mintLogFile = path.join(tmp, 'mints.jsonl')
  const fakeHermes = path.join(tmp, 'fake-hermes.mjs')
  const ticketStore = makeTicketStore(ticketsFile)

  gw1 = await startFakeGateway(ticketStore, 'gw1')
  fs.writeFileSync(ctrlFile, JSON.stringify({ mode: 'ok', apiOrigin: `http://127.0.0.1:${gw1.port}`, instanceId: 'inst-1' }))
  makeFakeHermesScript(fakeHermes, ctrlFile, ticketsFile, mintLogFile)

  const mainTicketSock = path.join(tmp, 'main-tickets.sock')
  const mainRelay = await startTicketRelay(mainTicketSock, fakeHermes)
  ok(fs.lstatSync(mainTicketSock).isSocket() && (fs.lstatSync(mainTicketSock).mode & 0o777) === 0o600,
    'ticket-relay.mjs creates 0600 Unix socket')
  const mode660Sock = path.join(tmp, 'mode660-tickets.sock')
  const mode660Relay = await startTicketRelay(mode660Sock, fakeHermes, {}, ['--socket-mode', '0660'])
  const mode660Bits = fs.lstatSync(mode660Sock).mode & 0o777
  ok(fs.lstatSync(mode660Sock).isSocket() && mode660Bits === 0o660 && (mode660Bits & 0o007) === 0,
    'ticket-relay.mjs creates 0660 Unix socket with --socket-mode 0660 (world bits 0)')
  mode660Relay.proc.kill('SIGTERM')
  const badModeRes = spawnSync(process.execPath, [RELAY_MJS, '--socket', path.join(tmp, 'badmode.sock'), '--socket-mode', '0666'], { encoding: 'utf8' })
  ok(badModeRes.status === 2, 'ticket-relay.mjs rejects invalid --socket-mode 0666 with exit 2')

  const pairedKp = DHT.keyPair(crypto.randomBytes(32))
  const pairedHex = b4a.toString(pairedKp.publicKey, 'hex')
  const unpairedKp = DHT.keyPair(crypto.randomBytes(32))

  // Pair via src/cli.mjs
  const pairRes = spawnSync(process.execPath, [CLI_MJS, '--state', stateDir, 'pair', pairedHex, 'test-client'], { encoding: 'utf8' })
  ok(pairRes.status === 0, 'paired test client via src/cli.mjs')

  const srv = spawnManaged(process.execPath, [SERVER_MJS, '--state', stateDir, '--bootstrap', bootstrapStr], {
    HERMES_P2P_TICKET_SOCK: mainTicketSock,
    P2P_ALLOW_POLL_MS: '250',
    P2P_PING_INTERVAL_MS: '5000',
    P2P_PING_TIMEOUT_MS: '1500',
    P2P_TICKETER_MIN_BACKOFF_MS: '100',
    P2P_HOST: '127.0.0.1'
  })

  const statusPath = path.join(stateDir, 'status.json')
  const ready = await waitFor(() => {
    if (!fs.existsSync(statusPath)) return false
    const st = JSON.parse(fs.readFileSync(statusPath, 'utf8'))
    return st.dht === 'ok' && st.announced === true && st.tickets === 'ok' && st.api_port === gw1.port ? st : false
  }, 10000)
  ok(Boolean(ready), 'server announced on testnet, tickets ok, status.json fresh')

  clientDht = new DHT({ bootstrap: tn.bootstrap, host: '127.0.0.1' })
  await clientDht.ready()
  const serverPubBuf = b4a.from(serverPubHex, 'hex')

  // 7. Unpaired client rejected at firewall
  let unpairedRejected = false
  try {
    await httpOverStream(clientDht, serverPubBuf, unpairedKp, 'GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n')
  } catch {
    unpairedRejected = true
  }
  ok(unpairedRejected, 'unpaired client key rejected at firewall')

  // 8. Paired REST for every grant & route family
  console.log('\n== REST grants & header/path policy')
  const grantCases = [
    ['GET', '/api/status', 'native-http', null],
    ['GET', '/api/config?profile=current', 'native-http', null],
    ['GET', '/api/cron/jobs?profile=work', 'native-http', 'work'],
    ['POST', '/api/profiles', 'native-profile-create', null],
    ['POST', '/api/profiles/', 'native-profile-create', null],
    ['PATCH', '/api/profiles/work', 'native-profile-registry', 'work'],
    ['DELETE', '/api/profiles/ops%20x/', 'native-profile-registry', 'ops x'],
    ['PATCH', '/api/profiles/active', 'native-profile-registry', 'active'],
    ['PUT', '/api/profiles/work', 'native-http', 'work'],
    ['PUT', '/api/profiles/work/soul', 'native-http', 'work'],
    ['GET', '/api/profiles/' + 'projects/tree?profile=work', 'native-http', 'work'],
    ['GET', '/api/profiles/sessions/sidebar?recents_profile=work', 'native-http', 'work'],
    ['GET', '/api/profiles/sessions?profile=work', 'native-http', 'work'],
    ['POST', '/api/profiles/sessions/pull-requests?profile=work', 'native-http', 'work'],
    ['GET', '/api/profiles/import', 'native-http', 'import'],
    ['POST', '/api/profiles/import', 'native-http', null],
    ['GET', '/api/profiles/active', 'native-http', null],
    // Finding #13: unprefixed routes ignore recents_profile (only /api/profiles/sessions/sidebar uses it)
    ['GET', '/api/status?recents_profile=work', 'native-http', null]
  ]
  for (const [method, url, wantPurpose, wantProfile] of grantCases) {
    const r = await httpOverStream(
      clientDht, serverPubBuf, pairedKp,
      `${method} ${url} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n`
    )
    const body = r.status === 200 ? JSON.parse(r.body) : null
    ok(r.status === 200 && body?.purpose === wantPurpose && body?.profile === wantProfile,
      `REST ${method} ${url} -> ${wantPurpose} (${wantProfile})`)
  }

  // 9. Client-sent credentials & ?token= stripped
  const stripRes = await httpOverStream(
    clientDht, serverPubBuf, pairedKp,
    'GET /api/status?token=client-secret-tok&keep=1 HTTP/1.1\r\n' +
    'Host: 127.0.0.1\r\n' +
    'X-Hermes-Gateway-Ticket: forged-ticket-secret-xyz\r\n' +
    'X-Hermes-Session-Token: forged-session-secret-xyz\r\n' +
    'Authorization: Bearer forged-auth-secret-xyz\r\n' +
    'Cookie: sid=forged-cookie-secret-xyz\r\n' +
    'X-Forwarded-For: 1.2.3.4\r\n' +
    'Connection: close\r\n\r\n'
  )
  const stripBody = stripRes.status === 200 ? JSON.parse(stripRes.body) : null
  ok(
    stripRes.status === 200 &&
    stripBody &&
    !stripBody.hasSessionHeader &&
    !stripBody.hasAuthHeader &&
    !stripBody.hasCookieHeader &&
    !stripBody.hasForwardedHeader &&
    !stripBody.hasTokenQuery &&
    stripBody.query === '?keep=1',
    'client auth/forwarded headers and ?token= stripped while preserving other query params'
  )

  // 10. Forbidden paths & browser headers (Origin, Sec-Fetch-Site) -> 403
  for (const [label, raw] of [
    ['Origin header', 'GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: https://evil.example\r\nConnection: close\r\n\r\n'],
    ['empty Origin header', 'GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: \r\nConnection: close\r\n\r\n'],
    ['Sec-Fetch-Site header', 'GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\nSec-Fetch-Site: cross-site\r\nConnection: close\r\n\r\n'],
    ['root path /', 'GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n'],
    ['non-api /index.html', 'GET /index.html HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n'],
    ['traversal /api/../secret', 'GET /api/../secret HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n'],
    ['encoded traversal /api/%2e%2e/secret', 'GET /api/%2e%2e/secret HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n'],
    // Finding #17: reject literal '#' in request target
    ['literal fragment /api/status#frag', 'GET /api/status#frag HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n']
  ]) {
    const r = await httpOverStream(clientDht, serverPubBuf, pairedKp, raw)
    ok(r.status === 403 && !r.body.includes('/secret') && !r.body.includes('evil.example'),
      `HTTP 403 + generic body: ${label}`)
  }

  // Finding #5: JSON body.profile inspection + 1 MiB cap (413) + non-JSON streaming bypass
  console.log('\n== JSON body.profile & 413 cap (Finding #5)')
  const jsonBodyStr = JSON.stringify({ title: 'renamed', profile: 'work' })
  for (const [label, ctHeader] of [
    ['application/json', 'Content-Type: application/json\r\n'],
    ['empty content-type', ''],
    ['application/merge-patch+json', 'Content-Type: application/merge-patch+json\r\n']
  ]) {
    const r = await httpOverStream(
      clientDht, serverPubBuf, pairedKp,
      `PATCH /api/sessions/s1 HTTP/1.1\r\nHost: 127.0.0.1\r\n${ctHeader}Content-Length: ${Buffer.byteLength(jsonBodyStr)}\r\nConnection: close\r\n\r\n${jsonBodyStr}`
    )
    const b = r.status === 200 ? JSON.parse(r.body) : null
    ok(r.status === 200 && b?.purpose === 'native-http' && b?.profile === 'work' && b?.bodyText === jsonBodyStr,
      `JSON body.profile (${label}) mints for work and forwards body unchanged`)
  }
  // URL profile takes precedence over body.profile (body still forwarded unchanged for upstream check)
  const rUrlWins = await httpOverStream(
    clientDht, serverPubBuf, pairedKp,
    `PATCH /api/sessions/s1?profile=alpha HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(jsonBodyStr)}\r\nConnection: close\r\n\r\n${jsonBodyStr}`
  )
  const bUrlWins = rUrlWins.status === 200 ? JSON.parse(rUrlWins.body) : null
  ok(rUrlWins.status === 200 && bUrlWins?.profile === 'alpha' && bUrlWins?.bodyText === jsonBodyStr,
    'URL ?profile= takes precedence over body.profile while forwarding body unchanged')
  // Finding #6 (round 2): 10 MiB JSON body cap allows 8.5 MiB /api/fs/write-text save,
  // skips buffering on /api/chat/image-upload (>10 MiB), and rejects >10 MiB generic JSON with 413.
  const fsSaveJson = JSON.stringify({ path: 'big.txt', content: 'a'.repeat(8.5 * 1024 * 1024) })
  const rFsSave = await httpOverStream(
    clientDht, serverPubBuf, pairedKp,
    `POST /api/fs/write-text HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(fsSaveJson)}\r\nConnection: close\r\n\r\n${fsSaveJson}`
  )
  ok(rFsSave.status === 200 && JSON.parse(rFsSave.body).bodyLen === Buffer.byteLength(fsSaveJson),
    '8.5 MiB JSON POST /api/fs/write-text succeeds within 10 MiB cap')

  const imgUploadJson = JSON.stringify({ data_url: 'data:image/png;base64,' + 'A'.repeat(10.5 * 1024 * 1024) })
  const rImgUpload = await httpOverStream(
    clientDht, serverPubBuf, pairedKp,
    `POST /api/chat/image-upload HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(imgUploadJson)}\r\nConnection: close\r\n\r\n${imgUploadJson}`
  )
  ok(rImgUpload.status === 200 && JSON.parse(rImgUpload.body).bodyLen === Buffer.byteLength(imgUploadJson),
    '>10 MiB JSON POST /api/chat/image-upload streams through without 413')

  // Round 3 Finding #5: per-route caps (/api/sessions/import >=25 MiB, /api/ops/transfer/chunk >=10.67 MiB, /api/files/upload skipped)
  const sessImpJson = JSON.stringify({ profile: 'work', sessions: 's'.repeat(12 * 1024 * 1024) })
  const rSessImp = await httpOverStream(
    clientDht, serverPubBuf, pairedKp,
    `POST /api/sessions/import HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(sessImpJson)}\r\nConnection: close\r\n\r\n${sessImpJson}`,
    25000
  )
  const bSessImp = rSessImp.status === 200 ? JSON.parse(rSessImp.body) : null
  ok(rSessImp.status === 200 && bSessImp?.profile === 'work' && bSessImp?.bodyLen === Buffer.byteLength(sessImpJson),
    '12 MiB POST /api/sessions/import mints for body.profile=work and reaches gateway intact')

  const filesUpJson = JSON.stringify({ path: 'blob.bin', data_url: 'data:application/octet-stream;base64,' + 'B'.repeat(12 * 1024 * 1024) })
  const rFilesUp = await httpOverStream(
    clientDht, serverPubBuf, pairedKp,
    `POST /api/files/upload HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(filesUpJson)}\r\nConnection: close\r\n\r\n${filesUpJson}`,
    25000
  )
  ok(rFilesUp.status === 200 && JSON.parse(rFilesUp.body).bodyLen === Buffer.byteLength(filesUpJson),
    '12 MiB JSON POST /api/files/upload skips body buffering and streams through without 413')

  const xferChunkJson = JSON.stringify({ data: 'C'.repeat(11 * 1024 * 1024) })
  const rXferChunk = await httpOverStream(
    clientDht, serverPubBuf, pairedKp,
    `POST /api/ops/transfer/chunk HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(xferChunkJson)}\r\nConnection: close\r\n\r\n${xferChunkJson}`,
    25000
  )
  ok(rXferChunk.status === 200 && JSON.parse(rXferChunk.body).bodyLen === Buffer.byteLength(xferChunkJson),
    '11 MiB JSON POST /api/ops/transfer/chunk skips body buffering and streams through without 413')

  // Round 4 Finding #4: >10 MiB JSON POST /api/audio/transcribe streams through without buffering/413
  const audioTxJson = JSON.stringify({ data_url: 'data:audio/webm;base64,' + 'D'.repeat(12 * 1024 * 1024) })
  const rAudioTx = await httpOverStream(
    clientDht, serverPubBuf, pairedKp,
    `POST /api/audio/transcribe HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(audioTxJson)}\r\nConnection: close\r\n\r\n${audioTxJson}`,
    25000
  )
  ok(rAudioTx.status === 200 && JSON.parse(rAudioTx.body).bodyLen === Buffer.byteLength(audioTxJson),
    '12 MiB JSON POST /api/audio/transcribe skips body buffering and streams through without 413')

  // Round 3 Finding #3: request pipelined behind a rejected request (small & large body) is NEVER minted or forwarded
  const mintsBeforePipe403 = fs.readFileSync(mintLogFile, 'utf8').split('\n').filter(Boolean).length
  const pipeSmall = await httpOverStream(
    clientDht, serverPubBuf, pairedKp,
    'POST /not-api HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 5\r\n\r\nhello' +
    'GET /api/pipelined-after-403-small HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n'
  )
  const bigRejBody = 'r'.repeat(200 * 1024)
  const pipeBig = await httpOverStream(
    clientDht, serverPubBuf, pairedKp,
    `POST /not-api HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: ${bigRejBody.length}\r\n\r\n${bigRejBody}` +
    'GET /api/pipelined-after-403-big HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n'
  )
  await sleep(150)
  const mintsAfterPipe403 = fs.readFileSync(mintLogFile, 'utf8').split('\n').filter(Boolean).length
  const leakedPipe403 = gw1.seenRequests.some(r => r.url.includes('/api/pipelined-after-403'))
  ok(
    pipeSmall.status === 403 && pipeBig.status === 403 &&
    !leakedPipe403 && mintsAfterPipe403 === mintsBeforePipe403,
    'pipelined GET /api/... behind rejected POST /not-api (small & 200 KiB) is never minted or forwarded'
  )

  const bigJson = JSON.stringify({ profile: 'work', pad: 'x'.repeat(10 * 1024 * 1024 + 512) })
  const r413 = await httpOverStream(
    clientDht, serverPubBuf, pairedKp,
    `PATCH /api/sessions/s1 HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(bigJson)}\r\nConnection: close\r\n\r\n${bigJson}`
  )
  ok(r413.status === 413 && r413.body === 'Payload Too Large\n',
    'JSON body > 10 MiB without URL profile -> 413 Payload Too Large')

  // Finding #10 (round 2): oversized (>256) or control-char profile rejected with 400 BEFORE minting
  const mintsBeforeBadProf = fs.readFileSync(mintLogFile, 'utf8').split('\n').filter(Boolean).length
  const longProf = 'p'.repeat(300)
  const rBadBodyProf = await httpOverStream(
    clientDht, serverPubBuf, pairedKp,
    `PATCH /api/sessions/s1 HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(JSON.stringify({ profile: longProf }))}\r\nConnection: close\r\n\r\n${JSON.stringify({ profile: longProf })}`
  )
  const rBadQueryProf = await httpOverStream(
    clientDht, serverPubBuf, pairedKp,
    `GET /api/status?profile=${longProf} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n`
  )
  const ctlBody = JSON.stringify({ profile: 'bad\u0007prof' })
  const rCtlBodyProf = await httpOverStream(
    clientDht, serverPubBuf, pairedKp,
    `PATCH /api/sessions/s1 HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(ctlBody)}\r\nConnection: close\r\n\r\n${ctlBody}`
  )
  const wsBadProf = await wsOverStream(clientDht, serverPubBuf, pairedKp, `/api/plugins/demo/ws?profile=${longProf}`)
  const mintsAfterBadProf = fs.readFileSync(mintLogFile, 'utf8').split('\n').filter(Boolean).length
  ok(
    rBadBodyProf.status === 400 && rBadQueryProf.status === 400 && rCtlBodyProf.status === 400 && wsBadProf.status === 400 &&
    mintsAfterBadProf === mintsBeforeBadProf,
    'profile >256 chars or with control chars rejected with 400 before minting (REST + WS)'
  )

  // Finding #10: id:null invalid_request from ticketer fails fast (400) without killing healthy ticketer
  const nullIdStart = Date.now()
  const rNullId = await httpOverStream(
    clientDht, serverPubBuf, pairedKp,
    'GET /api/status?profile=trigger-null-id HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n'
  )
  const nullIdMs = Date.now() - nullIdStart
  const rAfterNullId = await httpOverStream(
    clientDht, serverPubBuf, pairedKp,
    'GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n'
  )
  ok(rNullId.status === 400 && nullIdMs < 1500 && rAfterNullId.status === 200,
    `ticketer id:null invalid_request fails fast with 400 (${nullIdMs}ms) without killing ticketer`)

  // Finding #11: ticketer dying abruptly fast-fails and retries cleanly (<2s, not 10s MINT_TIMEOUT_MS)
  const killStart = Date.now()
  const rKillRetry = await httpOverStream(
    clientDht, serverPubBuf, pairedKp,
    'GET /api/status?profile=kill-ticketer-once HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n'
  )
  const killMs = Date.now() - killStart
  ok(rKillRetry.status === 200 && killMs < 3000,
    `abrupt ticketer death fast-fails and recovers on single retry (${killMs}ms)`)
  // > 1 MiB non-JSON body (octet-stream) is streamed, NOT buffered and NOT 413
  const bigBin = Buffer.alloc(1024 * 1024 + 4096, 0x42)
  const bigBinSha = crypto.createHash('sha256').update(bigBin).digest('hex')
  const rBin = await httpOverStream(
    clientDht, serverPubBuf, pairedKp,
    Buffer.concat([
      Buffer.from(`POST /api/audio/upload HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/octet-stream\r\nContent-Length: ${bigBin.length}\r\nConnection: close\r\n\r\n`),
      bigBin
    ])
  )
  const bBin = rBin.status === 200 ? JSON.parse(rBin.body) : null
  ok(rBin.status === 200 && bBin?.bodyLen === bigBin.length && bBin?.bodySha === bigBinSha,
    'non-JSON body > 1 MiB streams through unchanged without 413')

  // 11. WebSocket routes
  console.log('\n== WebSocket routes')
  const wsMain = await wsOverStream(clientDht, serverPubBuf, pairedKp, '/api/ws?profile=work&token=bad', {
    'Sec-WebSocket-Protocol': 'hermes-gateway-v1, hermes-gateway-ticket.p2p'
  })
  ok(
    wsMain.status === 101 &&
    wsMain.firstMsg?.purpose === 'interactive' &&
    wsMain.firstMsg?.profile === null &&
    !wsMain.firstMsg?.hasTokenQuery &&
    !wsMain.firstMsg?.protos.includes('hermes-gateway-ticket.p2p'),
    '/api/ws rewrites subprotocol, mints interactive without profile, strips ?token='
  )
  wsMain.stream?.destroy()

  for (const audioPath of ['/api/audio/speak-stream', '/api/audio/transcribe-stream']) {
    const wsAudio = await wsOverStream(clientDht, serverPubBuf, pairedKp, audioPath, {
      'Sec-WebSocket-Protocol': 'hermes-gateway-v1, hermes-gateway-ticket.placeholder'
    })
    ok(wsAudio.status === 101 && wsAudio.firstMsg?.purpose === 'interactive' && wsAudio.firstMsg?.profile === null,
      `${audioPath} uses interactive subprotocol without profile`)
    wsAudio.stream?.destroy()
  }

  const wsPlugin = await wsOverStream(clientDht, serverPubBuf, pairedKp, '/api/plugins/demo/ws?profile=work')
  ok(wsPlugin.status === 101 && wsPlugin.firstMsg?.purpose === 'native-http' && wsPlugin.firstMsg?.profile === 'work',
    '/api/plugins/... WS receives x-hermes-gateway-ticket (native-http, profile=work)')
  wsPlugin.stream?.destroy()

  const issuedBeforeDisplay = ticketStore.allIssued().length
  const wsDisp = await wsOverStream(clientDht, serverPubBuf, pairedKp, '/api/display/ws?display_ticket=disp-ok-123&token=dropme')
  const issuedAfterDisplay = ticketStore.allIssued().length
  ok(
    wsDisp.status === 101 &&
    wsDisp.firstMsg?.purpose === 'passthrough' &&
    wsDisp.firstMsg?.displayTicket === 'disp-ok-123' &&
    !wsDisp.firstMsg?.hasTokenQuery &&
    issuedAfterDisplay === issuedBeforeDisplay,
    '/api/display/ws passthrough without minting a ticket (and strips ?token=)'
  )
  wsDisp.stream?.destroy()

  const wsBlocked = await wsOverStream(clientDht, serverPubBuf, pairedKp, '/api/pty')
  ok(wsBlocked.status === 403, 'disallowed WS route /api/pty -> 403')

  const wsOrigin = await wsOverStream(clientDht, serverPubBuf, pairedKp, '/api/ws', { Origin: 'http://127.0.0.1:8765' })
  ok(wsOrigin.status === 403, 'WS with Origin header -> 403')

  // Finding #6: refused upgrade with Connection: keep-alive must NOT allow pipelining into gateway
  const refusedKa = await new Promise((resolve, reject) => {
    const stream = clientDht.connect(serverPubBuf, { keyPair: pairedKp })
    const key = crypto.randomBytes(16).toString('base64')
    const chunks = []
    const t = setTimeout(() => { stream.destroy(); reject(new Error('refuse-ka timeout')) }, 6000)
    stream.on('open', () => {
      stream.write(
        `GET /api/plugins/refuse-ka/ws HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ${key}\r\nSec-WebSocket-Version: 13\r\n\r\n` +
        'GET /index.html HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n'
      )
    })
    stream.on('data', c => chunks.push(c))
    stream.on('end', () => { clearTimeout(t); stream.destroy(); resolve(Buffer.concat(chunks).toString('utf8')) })
    stream.on('close', () => { clearTimeout(t); resolve(Buffer.concat(chunks).toString('utf8')) })
    stream.on('error', () => { clearTimeout(t); resolve(Buffer.concat(chunks).toString('utf8')) })
  })
  const leakedPipelined = gw1.seenRequests.some(r => r.method === 'PIPELINED' || r.url.includes('/index.html'))
  ok(refusedKa.startsWith('HTTP/1.1 403') && refusedKa.includes('denied') && !leakedPipelined,
    'refused upgrade (403 keep-alive) relays response, closes stream, and never forwards pipelined request')

  // Finding #13 (round 2): refused upgrade with chunked keep-alive response closes promptly (not waiting 2000ms timer)
  const chunkRefT0 = Date.now()
  const refusedChunked = await new Promise((resolve, reject) => {
    const stream = clientDht.connect(serverPubBuf, { keyPair: pairedKp })
    const key = crypto.randomBytes(16).toString('base64')
    const chunks = []
    const t = setTimeout(() => { stream.destroy(); reject(new Error('refuse-chunked timeout')) }, 5000)
    stream.on('open', () => {
      stream.write(`GET /api/plugins/refuse-chunked/ws HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ${key}\r\nSec-WebSocket-Version: 13\r\n\r\n`)
    })
    stream.on('data', c => chunks.push(c))
    stream.on('end', () => { clearTimeout(t); stream.destroy(); resolve({ ms: Date.now() - chunkRefT0, text: Buffer.concat(chunks).toString('utf8') }) })
    stream.on('close', () => { clearTimeout(t); resolve({ ms: Date.now() - chunkRefT0, text: Buffer.concat(chunks).toString('utf8') }) })
    stream.on('error', () => { clearTimeout(t); resolve({ ms: Date.now() - chunkRefT0, text: Buffer.concat(chunks).toString('utf8') }) })
  })
  ok(refusedChunked.text.startsWith('HTTP/1.1 403') && refusedChunked.text.includes('denied') && refusedChunked.ms < 1000,
    `refused upgrade (403 chunked keep-alive) relays and closes promptly (${refusedChunked.ms}ms < 1000ms)`)

  // Round 4 Finding #7: malformed chunked framing on refused upgrade aborts promptly (not waiting 2s timer)
  const badChunkStart = Date.now()
  const refBadChunk = await new Promise((resolve, reject) => {
    const stream = clientDht.connect(serverPubBuf, { keyPair: pairedKp })
    const key = crypto.randomBytes(16).toString('base64')
    const chunks = []
    const t = setTimeout(() => { stream.destroy(); reject(new Error('refuse-bad-chunk timeout')) }, 4000)
    stream.on('open', () => {
      stream.write(`GET /api/plugins/refuse-bad-chunk/ws HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ${key}\r\nSec-WebSocket-Version: 13\r\n\r\n`)
    })
    stream.on('data', c => chunks.push(c))
    stream.on('close', () => { clearTimeout(t); resolve(Buffer.concat(chunks).toString('utf8')) })
    stream.on('error', () => { clearTimeout(t); resolve(Buffer.concat(chunks).toString('utf8')) })
  })
  const badChunkMs = Date.now() - badChunkStart
  ok(badChunkMs < 1000 && !refBadChunk.includes('0\r\n\r\n') && (!refBadChunk || refBadChunk.startsWith('HTTP/1.1 403')),
    `refused upgrade with invalid chunked framing aborts as error promptly (${badChunkMs}ms < 1000ms)`)

  // Round 4 Finding #8: refused upgrade with both TE: chunked and CL: 2 -> TE wins, strips CL
  const refTeCl = await new Promise((resolve, reject) => {
    const stream = clientDht.connect(serverPubBuf, { keyPair: pairedKp })
    const key = crypto.randomBytes(16).toString('base64')
    const chunks = []
    const t = setTimeout(() => { stream.destroy(); reject(new Error('refuse-te-cl timeout')) }, 4000)
    stream.on('open', () => {
      stream.write(`GET /api/plugins/refuse-te-cl/ws HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ${key}\r\nSec-WebSocket-Version: 13\r\n\r\n`)
    })
    stream.on('data', c => chunks.push(c))
    stream.on('end', () => { clearTimeout(t); stream.destroy(); resolve(Buffer.concat(chunks).toString('utf8')) })
    stream.on('close', () => { clearTimeout(t); resolve(Buffer.concat(chunks).toString('utf8')) })
    stream.on('error', () => { clearTimeout(t); resolve(Buffer.concat(chunks).toString('utf8')) })
  })
  const teClHead = refTeCl.split('\r\n\r\n', 1)[0] || ''
  ok(refTeCl.startsWith('HTTP/1.1 403') && refTeCl.includes('6\r\ndenied\r\n0\r\n\r\n') && !/content-length:/i.test(teClHead),
    'refused upgrade with both TE:chunked and Content-Length prioritizes TE and strips CL (RFC 9112)')

  // Round 7 Finding #1: after upstream closes its write side on an upgraded WS, a large final
  // client payload + FIN must still drain cleanly to upstream (pre-handshake socket close/error
  // cancel listeners were removed on handoff to pumpBidirectional). Use a dedicated sidecar
  // preloaded with a 24 MiB default stream highWaterMark so up.write() never pauses srvSock:
  // srvSock deterministically reads client FIN and emits 'close' while up.writableLength > 0.
  const hcPreload = path.join(tmp, 'hc-preload.mjs')
  fs.writeFileSync(
    hcPreload,
    "import { setDefaultHighWaterMark } from 'node:stream'\nsetDefaultHighWaterMark(false, 24 * 1024 * 1024)\n"
  )
  const hcDir = path.join(tmp, 'hc-state')
  const hcPubHex = spawnSync(process.execPath, [CLI_MJS, '--state', hcDir, 'key'], { encoding: 'utf8' }).stdout.trim()
  const hcPubBuf = b4a.from(hcPubHex, 'hex')
  spawnSync(process.execPath, [CLI_MJS, '--state', hcDir, 'pair', pairedHex, 'hc-cli'], { encoding: 'utf8' })
  const hcSrv = spawnManaged(
    process.execPath,
    ['--import', hcPreload, SERVER_MJS, '--state', hcDir, '--bootstrap', bootstrapStr],
    {
      HERMES_P2P_TICKET_SOCK: mainTicketSock,
      P2P_HOST: '127.0.0.1',
      P2P_PING_INTERVAL_MS: '500'
    }
  )
  const hcStatusPath = path.join(hcDir, 'status.json')
  await waitFor(() => {
    if (!fs.existsSync(hcStatusPath)) return false
    const st = JSON.parse(fs.readFileSync(hcStatusPath, 'utf8'))
    return st.dht === 'ok' && st.announced === true && st.tickets === 'ok'
  }, 10000)
  const wsHc = await wsOverStream(clientDht, hcPubBuf, pairedKp, '/api/plugins/ws-halfclose/ws')
  try {
    if (wsHc.status === 101 && wsHc.stream) {
      await new Promise((resolve, reject) => {
        if (wsHc.stream.readableEnded) return resolve()
        const t = setTimeout(() => reject(new Error('ws-halfclose server FIN timeout')), 5000)
        wsHc.stream.once('end', () => { clearTimeout(t); resolve() })
        wsHc.stream.once('error', e => { clearTimeout(t); reject(e) })
      })
      wsHc.stream.on('error', () => {})
      const oneFrame = encodeWsTextFrame('h'.repeat(60 * 1024), true)
      const frameCount = 200 // ~12 MiB (> kernel loopback snd+rcv buffers, < 24 MiB HWM)
      const hcHash = crypto.createHash('sha256')
      let framesWritten = 0
      for (let i = 0; i < frameCount; i++) {
        if (wsHc.stream.destroyed) break
        hcHash.update(oneFrame)
        framesWritten++
        if (!wsHc.stream.write(oneFrame)) {
          await new Promise(resolve => {
            let settled = false
            const done = () => {
              if (settled) return
              settled = true
              clearTimeout(dt)
              wsHc.stream.removeListener('drain', done)
              wsHc.stream.removeListener('error', done)
              wsHc.stream.removeListener('close', done)
              resolve()
            }
            const dt = setTimeout(done, 5000)
            wsHc.stream.once('drain', done)
            wsHc.stream.once('error', done)
            wsHc.stream.once('close', done)
          })
          if (wsHc.stream.destroyed) break
        }
      }
      if (!wsHc.stream.destroyed) wsHc.stream.end()
      const hcRes = await waitFor(() => gw1.wsHalfCloseResult, 12000)
      const expectedLen = oneFrame.length * frameCount
      const expectedSha = hcHash.digest('hex')
      ok(
        framesWritten === frameCount &&
        Boolean(hcRes) && hcRes.ended && hcRes.err === null &&
        hcRes.len === expectedLen && hcRes.sha256 === expectedSha,
        `WS post-handshake half-close drains ${expectedLen}B final client frames after upstream FIN intact (got=${hcRes ? hcRes.len : 0}B, err=${hcRes ? hcRes.err : 'none'})`
      )
    } else {
      ok(false, `WS post-handshake half-close failed to upgrade (status=${wsHc.status})`)
    }
  } finally {
    try { wsHc.stream?.destroy() } catch {}
    try { hcSrv.proc.kill('SIGTERM') } catch {}
  }

  // Round 7 Finding #2: reject non-websocket Upgrade or upgrade carrying CL/TE with 400 before minting
  const mintsBeforeBadUp = fs.readFileSync(mintLogFile, 'utf8').split('\n').filter(Boolean).length
  const upgradesBeforeBadUp = gw1.seenUpgrades.length
  const badUpKey = crypto.randomBytes(16).toString('base64')
  const rUpProto = await httpOverStream(
    clientDht, serverPubBuf, pairedKp,
    'GET /api/ws HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: h2c\r\nConnection: Upgrade\r\n\r\n'
  )
  const rUpCl = await httpOverStream(
    clientDht, serverPubBuf, pairedKp,
    `GET /api/ws HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ${badUpKey}\r\nSec-WebSocket-Version: 13\r\nContent-Length: 5\r\n\r\nhello`
  )
  const rUpTe = await httpOverStream(
    clientDht, serverPubBuf, pairedKp,
    `GET /api/ws HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ${badUpKey}\r\nSec-WebSocket-Version: 13\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n`
  )
  await sleep(100)
  const mintsAfterBadUp = fs.readFileSync(mintLogFile, 'utf8').split('\n').filter(Boolean).length
  ok(
    rUpProto.status === 400 && rUpCl.status === 400 && rUpTe.status === 400 &&
    mintsAfterBadUp === mintsBeforeBadUp && gw1.seenUpgrades.length === upgradesBeforeBadUp,
    `invalid Upgrade (h2c=${rUpProto.status}, CL=${rUpCl.status}, TE=${rUpTe.status}) rejected 400 before minting`
  )

  // 12. No unscoped fallback on profile_not_served
  console.log('\n== ticket edge cases, gateway restart & no-replay')
  const mintsBeforeMissing = fs.readFileSync(mintLogFile, 'utf8').split('\n').filter(Boolean).length
  const missingRes = await httpOverStream(
    clientDht, serverPubBuf, pairedKp,
    'GET /api/cron/jobs?profile=missing HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n'
  )
  const mintsAfterMissing = fs.readFileSync(mintLogFile, 'utf8').split('\n').filter(Boolean)
  ok(missingRes.status === 403 && mintsAfterMissing.length === mintsBeforeMissing + 1,
    'profile_not_served -> 403 with NO unscoped fallback mint')

  // 13. Forwarded write is NEVER replayed on mid-response upstream drop
  const postRes = await httpOverStream(
    clientDht, serverPubBuf, pairedKp,
    'POST /api/sessions/write-once?drop_mid=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}'
  )
  ok(postRes.status === 502 && gw1.postCounts.get('/api/sessions/write-once') === 1,
    'forwarded POST failing mid-response returns 502 and is NEVER replayed (count=1)')

  // 13b. Finding #4a: post-headers mid-body drop tears down downstream promptly (does not hang)
  const dropStart = Date.now()
  const dropOut = await new Promise(resolve => {
    const stream = clientDht.connect(serverPubBuf, { keyPair: pairedKp })
    const chunks = []
    let errored = false
    const t = setTimeout(() => { stream.destroy(); resolve({ timedOut: true, bytes: 0 }) }, 3000)
    stream.on('open', () => stream.write('GET /api/drop-mid-body HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n'))
    stream.on('data', c => chunks.push(c))
    stream.on('error', () => { errored = true })
    stream.on('close', () => {
      clearTimeout(t)
      const raw = Buffer.concat(chunks)
      const sep = raw.indexOf('\r\n\r\n')
      const bodyLen = sep >= 0 ? raw.length - (sep + 4) : 0
      resolve({ timedOut: false, errored, bodyLen, elapsed: Date.now() - dropStart })
    })
  })
  ok(!dropOut.timedOut && dropOut.errored && dropOut.bodyLen < 50000 && dropOut.elapsed < 2500,
    `post-headers mid-body drop terminates client with error promptly (${dropOut.elapsed}ms, body=${dropOut.bodyLen}B)`)

  // 14. Gateway restart + Finding #3: 6 concurrent requests across restart ALL succeed
  gw2 = await startFakeGateway(ticketStore, 'gw2')
  fs.writeFileSync(ctrlFile, JSON.stringify({ mode: 'ok', apiOrigin: `http://127.0.0.1:${gw2.port}`, instanceId: 'inst-2' }))
  const concurrentRestart = await Promise.all(
    Array.from({ length: 6 }, (_, idx) =>
      httpOverStream(
        clientDht, serverPubBuf, pairedKp,
        `GET /api/status?req=${idx} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n`
      )
    )
  )
  const allSixOk = concurrentRestart.every(r => r.status === 200 && JSON.parse(r.body).tag === 'gw2')
  ok(allSixOk, '6 concurrent requests across gateway restart (ticket_unavailable + new port) ALL succeed on gw2')

  // 14b. Findings #2 & #4b: disconnect during delayed rejected/successful WS & REST mint
  console.log('\n== disconnect/unpair cancellation during delayed mint (Findings #2 & #4b)')
  fs.writeFileSync(ctrlFile, JSON.stringify({ mode: 'ok', apiOrigin: `http://127.0.0.1:${gw2.port}`, instanceId: 'inst-2', mintDelayMs: 450 }))
  try {
    // 1. Peer disconnect during a rejected WS mint must NOT crash sidecar
    await new Promise(resolve => {
      const s = clientDht.connect(serverPubBuf, { keyPair: pairedKp })
      const k = crypto.randomBytes(16).toString('base64')
      s.on('open', () => {
        s.write(`GET /api/plugins/abort-rej/ws?profile=delayed-missing HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ${k}\r\nSec-WebSocket-Version: 13\r\n\r\n`)
        setTimeout(() => { s.destroy(); resolve() }, 100)
      })
      s.on('error', () => resolve())
    })
    await sleep(600)
    ok(srv.proc.exitCode === null, 'peer disconnect during delayed rejected WS mint does not crash sidecar')

    // 2. Peer disconnect during a delayed successful WS mint never reaches gateway & leaks no upstream socket
    const upgBeforeDisc = gw2.seenUpgrades.length
    const activeBeforeDisc = gw2.activeUpgrades
    await new Promise(resolve => {
      const s = clientDht.connect(serverPubBuf, { keyPair: pairedKp })
      const k = crypto.randomBytes(16).toString('base64')
      s.on('open', () => {
        s.write(`GET /api/plugins/abort-ok/ws HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ${k}\r\nSec-WebSocket-Version: 13\r\n\r\n`)
        setTimeout(() => { s.destroy(); resolve() }, 100)
      })
      s.on('error', () => resolve())
    })
    await sleep(650)
    ok(gw2.seenUpgrades.length === upgBeforeDisc && gw2.activeUpgrades === activeBeforeDisc,
      'peer disconnect during delayed successful WS mint never reaches gateway and leaks no socket')

    // 3. Peer disconnect during a delayed successful REST mint never forwards to gateway
    const reqsBeforeDisc = gw2.seenRequests.filter(r => r.url.includes('/api/abort-rest-disc')).length
    await new Promise(resolve => {
      const s = clientDht.connect(serverPubBuf, { keyPair: pairedKp })
      s.on('open', () => {
        s.write('GET /api/abort-rest-disc HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n')
        setTimeout(() => { s.destroy(); resolve() }, 100)
      })
      s.on('error', () => resolve())
    })
    await sleep(650)
    ok(gw2.seenRequests.filter(r => r.url.includes('/api/abort-rest-disc')).length === reqsBeforeDisc,
      'peer disconnect during delayed REST mint never forwards to gateway')

    // 4. Unpair during a delayed successful WS AND REST mint (after revocation ack!) never reaches gateway
    const revKp = DHT.keyPair(crypto.randomBytes(32))
    const revHex = b4a.toString(revKp.publicKey, 'hex')
    await runCmd(process.execPath, [CLI_MJS, '--state', stateDir, 'pair', revHex, 'rev-mid-mint'])
    await waitFor(() => JSON.parse(fs.readFileSync(statusPath, 'utf8')).paired === 2, 4000)

    fs.writeFileSync(ctrlFile, JSON.stringify({ mode: 'ok', apiOrigin: `http://127.0.0.1:${gw2.port}`, instanceId: 'inst-2', mintDelayMs: 900 }))
    const upgBeforeRev = gw2.seenUpgrades.filter(u => u.pathname === '/api/plugins/rev-mid/ws').length
    const restBeforeRev = gw2.seenRequests.filter(r => r.url.includes('/api/rev-mid-rest')).length

    const wsRevStream = clientDht.connect(serverPubBuf, { keyPair: revKp })
    wsRevStream.on('error', () => {})
    wsRevStream.on('open', () => {
      const k = crypto.randomBytes(16).toString('base64')
      wsRevStream.write(`GET /api/plugins/rev-mid/ws HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ${k}\r\nSec-WebSocket-Version: 13\r\n\r\n`)
    })
    const restRevStream = clientDht.connect(serverPubBuf, { keyPair: revKp })
    restRevStream.on('error', () => {})
    restRevStream.on('open', () => {
      restRevStream.write('GET /api/rev-mid-rest HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n')
    })

    await sleep(150) // Both requests are now awaiting the 900ms delayed mint
    const unpMid = await runCmd(process.execPath, [CLI_MJS, '--state', stateDir, 'unpair', 'rev-mid-mint', '--wait', '4'])
    await sleep(950) // Let the delayed mint finish — neither upgrade nor REST may reach gw2!
    wsRevStream.destroy()
    restRevStream.destroy()
    ok(unpMid.status === 0 && unpMid.stdout.includes('revoked'), 'mid-mint unpair observed revocation ack')
    ok(gw2.seenUpgrades.filter(u => u.pathname === '/api/plugins/rev-mid/ws').length === upgBeforeRev,
      'WS upgrade in-flight during unpair never reaches gateway after revocation ack')
    ok(gw2.seenRequests.filter(r => r.url.includes('/api/rev-mid-rest')).length === restBeforeRev,
      'REST request in-flight during unpair never reaches gateway after revocation ack')
  } finally {
    fs.writeFileSync(ctrlFile, JSON.stringify({ mode: 'ok', apiOrigin: `http://127.0.0.1:${gw2.port}`, instanceId: 'inst-2' }))
  }

  // 15. Client bridge (client.mjs) + Host header check
  console.log('\n== client.mjs bridge & Host check')
  const clientStateDir = path.join(tmp, 'client-state')
  const cliKeyRes = spawnSync(process.execPath, [CLIENT_MJS, '--key', '--state', clientStateDir], { encoding: 'utf8', timeout: 10000 })
  const bridgePubHex = cliKeyRes.stdout.trim()
  ok(cliKeyRes.status === 0 && /^[0-9a-f]{64}$/.test(bridgePubHex), 'client.mjs --key creates 0600 seed and prints pubkey')
  spawnSync(process.execPath, [CLI_MJS, '--state', stateDir, 'pair', bridgePubHex, 'mac-bridge'], { encoding: 'utf8' })
  await waitFor(() => {
    const st = JSON.parse(fs.readFileSync(statusPath, 'utf8'))
    return st.paired === 2
  }, 5000)

  const bridgeTokens = new Map()
  const extractBridgeToken = (logs) => {
    const m = logs.match(/token:\s*([0-9a-f]{64})/)
    return m ? m[1] : null
  }
  const bridge = spawnManaged(process.execPath, [
    CLIENT_MJS, serverPubHex, '--port', '0', '--state', clientStateDir, '--bootstrap', bootstrapStr
  ], { P2P_HOST: '127.0.0.1' })
  const bridgePort = await waitFor(() => {
    const m = bridge.logs().match(/forwarding 127\.0\.0\.1:(\d+)/)
    return m && extractBridgeToken(bridge.logs()) ? Number(m[1]) : false
  }, 8000)
  const bridgeToken = extractBridgeToken(bridge.logs())
  bridgeTokens.set(bridgePort, bridgeToken)
  ok(Boolean(bridgePort) && /^[0-9a-f]{64}$/.test(bridgeToken || ''), 'client.mjs started on ephemeral loopback port and printed 64-hex per-run token')

  const brGood1 = await rawTcpHttp(bridgePort, `GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:${bridgePort}\r\nX-Hermes-Gateway-Ticket: ${bridgeToken}\r\nConnection: close\r\n\r\n`)
  ok(brGood1.status === 200 && JSON.parse(brGood1.body).tag === 'gw2', 'client.mjs forwards valid Host: 127.0.0.1:<port> with valid token')

  const brGood2 = await rawTcpHttp(bridgePort, `GET /api/status HTTP/1.1\r\nHost: localhost:${bridgePort}\r\nX-Hermes-Gateway-Ticket: ${bridgeToken}\r\nConnection: close\r\n\r\n`)
  ok(brGood2.status === 200, 'client.mjs forwards valid Host: localhost:<port> with valid token')

  const brEvil = await rawTcpHttp(bridgePort, `GET /api/status HTTP/1.1\r\nHost: evil.rebind.example:${bridgePort}\r\nConnection: close\r\n\r\n`)
  ok(brEvil.status === 403, 'client.mjs rejects DNS-rebinding Host header with 403')

  // Finding #16: oversized header (>16 KiB) arriving in a single chunk with \r\n\r\n -> 400
  const hugeHdr = `GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:${bridgePort}\r\nX-Pad: ${'A'.repeat(17000)}\r\nConnection: close\r\n\r\n`
  const brHuge = await rawTcpHttp(bridgePort, hugeHdr)
  ok(brHuge.status === 400, 'client.mjs rejects >16 KiB single-chunk header with 400')

  // Finding #1: multi-MB Connection: close download through client.mjs + server.mjs is byte-exact!
  const brBig = await rawTcpHttp(bridgePort, `GET /api/download-big HTTP/1.1\r\nHost: 127.0.0.1:${bridgePort}\r\nX-Hermes-Gateway-Ticket: ${bridgeToken}\r\nConnection: close\r\n\r\n`, { timeoutMs: 20000 })
  const brBigSha = crypto.createHash('sha256').update(brBig.bodyBuf).digest('hex')
  ok(brBig.status === 200 && brBig.bodyBuf.length === BIG_DOWNLOAD_BYTES && brBigSha === BIG_DOWNLOAD_SHA,
    `multi-MB Connection: close download through client.mjs+server.mjs is byte-exact (${brBig.bodyBuf.length}/${BIG_DOWNLOAD_BYTES}B)`)

  // Finding #1: half-closed client (write request then immediately end()) gets the full response (both Connection: close and default keep-alive)!
  const brHalf = await rawTcpHttp(bridgePort, `GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:${bridgePort}\r\nX-Hermes-Gateway-Ticket: ${bridgeToken}\r\nConnection: close\r\n\r\n`, { halfClose: true })
  ok(brHalf.status === 200 && JSON.parse(brHalf.body).tag === 'gw2',
    'half-closed client (Connection: close, write + end()) through client.mjs+server.mjs receives full response')
  const brHalfKa = await rawTcpHttp(bridgePort, `GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:${bridgePort}\r\nX-Hermes-Gateway-Ticket: ${bridgeToken}\r\n\r\n`, { halfClose: true })
  ok(brHalfKa.status === 200 && JSON.parse(brHalfKa.body).tag === 'gw2',
    'half-closed client (HTTP/1.1 keep-alive default, write + end()) receives full response without hanging')

  // Finding #8 (round 2): pipelined keep-alive requests + half-close through client.mjs+server.mjs
  const brPipe = await new Promise((resolve, reject) => {
    const sock = net.connect({ port: bridgePort, host: '127.0.0.1', allowHalfOpen: true }, () => {
      sock.write(
        `GET /api/status?p=1 HTTP/1.1\r\nHost: 127.0.0.1:${bridgePort}\r\nX-Hermes-Gateway-Ticket: ${bridgeToken}\r\n\r\n` +
        `GET /api/status?p=2 HTTP/1.1\r\nHost: 127.0.0.1:${bridgePort}\r\nX-Hermes-Gateway-Ticket: ${bridgeToken}\r\n\r\n`
      )
      sock.end()
    })
    const chunks = []
    const t = setTimeout(() => { sock.destroy(); reject(new Error('pipelined timeout')) }, 8000)
    sock.on('data', c => chunks.push(c))
    sock.on('end', () => { clearTimeout(t); resolve(Buffer.concat(chunks).toString('utf8')) })
    sock.on('error', e => { clearTimeout(t); reject(e) })
  })
  const pipeCount200 = (brPipe.match(/HTTP\/1\.1 200 OK/g) || []).length
  ok(pipeCount200 === 2 && brPipe.includes('?p=1') && brPipe.includes('?p=2'),
    `pipelined keep-alive requests + half-close return both responses (${pipeCount200}/2)`)

  // Finding #9 (round 2): local TCP client half-closing before \r\n\r\n (0 bytes closes; partial headers -> 400)
  const eofZero = await new Promise(resolve => {
    const t0 = Date.now()
    const s = net.connect({ port: bridgePort, host: '127.0.0.1', allowHalfOpen: true }, () => s.end())
    const chunks = []
    const t = setTimeout(() => { s.destroy(); resolve({ timedOut: true }) }, 2000)
    s.on('data', c => chunks.push(c))
    s.on('close', () => { clearTimeout(t); resolve({ timedOut: false, ms: Date.now() - t0, bytes: Buffer.concat(chunks).length }) })
    s.on('error', () => {})
  })
  ok(!eofZero.timedOut && eofZero.bytes === 0 && eofZero.ms < 1000,
    `client.mjs 0-byte local half-close closes promptly (${eofZero.ms}ms)`)

  const eofPartial = await new Promise(resolve => {
    const t0 = Date.now()
    const s = net.connect({ port: bridgePort, host: '127.0.0.1', allowHalfOpen: true }, () => {
      s.write('GET /api/partial HTTP/1.1\r\nHost: 127.0.0.1')
      s.end()
    })
    const chunks = []
    const t = setTimeout(() => { s.destroy(); resolve({ timedOut: true, text: '' }) }, 2000)
    s.on('data', c => chunks.push(c))
    s.on('close', () => { clearTimeout(t); resolve({ timedOut: false, ms: Date.now() - t0, text: Buffer.concat(chunks).toString('utf8') }) })
    s.on('error', () => {})
  })
  ok(!eofPartial.timedOut && eofPartial.text.startsWith('HTTP/1.1 400') && eofPartial.ms < 1000,
    `client.mjs partial-header local half-close returns 400 and closes promptly (${eofPartial.ms}ms)`)

  // Round 7 Finding #4: client.mjs handles local listen EADDRINUSE with clean one-line diagnostic & exit 1
  const busySrv = net.createServer()
  await new Promise(resolve => busySrv.listen(0, '127.0.0.1', resolve))
  const busyPort = busySrv.address().port
  let busyOut
  try {
    busyOut = await Promise.race([
      runCmd(process.execPath, [
        CLIENT_MJS, serverPubHex, '--port', String(busyPort), '--state', clientStateDir, '--bootstrap', bootstrapStr
      ], { P2P_HOST: '127.0.0.1' }),
      sleep(5000).then(() => ({ status: -1, stdout: '', stderr: 'timeout' }))
    ])
  } finally {
    await new Promise(resolve => busySrv.close(resolve))
  }
  const busyErrLines = busyOut.stderr.trim().split('\n').filter(Boolean)
  ok(
    busyOut.status === 1 &&
    busyErrLines.length === 1 &&
    busyErrLines[0].includes(`cannot listen on 127.0.0.1:${busyPort}`) &&
    busyErrLines[0].includes('EADDRINUSE') &&
    !busyOut.stderr.includes('at '),
    `client.mjs EADDRINUSE exits 1 with clean one-line diagnostic (status=${busyOut.status})`
  )

  // Findings #1, #7a, #7b (round 2): dedicated sidecar+bridge for repeated >cap 413 uploads,
  // streaming response outliving P2P_HALF_CLOSE_IDLE_MS, and empty/malformed EOF slot release
  console.log('\n== repeated 413 uploads, idle half-close streaming, slot release & delayed-connect cleanup')
  const r2Dir = path.join(tmp, 'r2-state')
  const r2PubHex = spawnSync(process.execPath, [CLI_MJS, '--state', r2Dir, 'key'], { encoding: 'utf8' }).stdout.trim()
  const r2PubBuf = b4a.from(r2PubHex, 'hex')
  spawnSync(process.execPath, [CLI_MJS, '--state', r2Dir, 'pair', bridgePubHex, 'r2-bridge'], { encoding: 'utf8' })
  spawnSync(process.execPath, [CLI_MJS, '--state', r2Dir, 'pair', pairedHex, 'r2-direct'], { encoding: 'utf8' })
  const r2Srv = spawnManaged(process.execPath, [SERVER_MJS, '--state', r2Dir, '--bootstrap', bootstrapStr], {
    HERMES_P2P_TICKET_SOCK: mainTicketSock,
    P2P_HOST: '127.0.0.1',
    P2P_PING_INTERVAL_MS: '500',
    P2P_MAX_JSON_BODY_BYTES: String(512 * 1024),
    P2P_HALF_CLOSE_IDLE_MS: '400',
    P2P_LINGER_CLOSE_MS: '2000',
    P2P_MAX_STREAMS_PER_PEER: '12'
  })
  const r2StatusPath = path.join(r2Dir, 'status.json')
  await waitFor(() => {
    if (!fs.existsSync(r2StatusPath)) return false
    const st = JSON.parse(fs.readFileSync(r2StatusPath, 'utf8'))
    return st.dht === 'ok' && st.announced === true && st.tickets === 'ok'
  }, 10000)

  const r2Bridge = spawnManaged(process.execPath, [
    CLIENT_MJS, r2PubHex, '--port', '0', '--state', clientStateDir, '--bootstrap', bootstrapStr
  ], { P2P_HOST: '127.0.0.1', P2P_HALF_CLOSE_IDLE_MS: '400', P2P_LINGER_CLOSE_MS: '2000' })
  const r2BridgePort = await waitFor(() => {
    const m = r2Bridge.logs().match(/forwarding 127\.0\.0\.1:(\d+)/)
    return m && extractBridgeToken(r2Bridge.logs()) ? Number(m[1]) : false
  }, 8000)
  const r2BridgeToken = extractBridgeToken(r2Bridge.logs())
  bridgeTokens.set(r2BridgePort, r2BridgeToken)

  // Finding #1: 5 consecutive 1.5 MiB JSON uploads through client.mjs+server.mjs ALWAYS yield full 413
  const bigUploadJson = JSON.stringify({ profile: 'work', pad: 'z'.repeat(1536 * 1024) })
  const bigUploadReq = `PATCH /api/sessions/s1 HTTP/1.1\r\nHost: 127.0.0.1:${r2BridgePort}\r\nX-Hermes-Gateway-Ticket: ${r2BridgeToken}\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(bigUploadJson)}\r\nConnection: close\r\n\r\n${bigUploadJson}`
  let ok413Runs = 0
  for (let i = 0; i < 5; i++) {
    const r = await rawTcpHttp(r2BridgePort, bigUploadReq, { timeoutMs: 10000 })
    if (r.status === 413 && r.body === 'Payload Too Large\n') ok413Runs++
  }
  ok(ok413Runs === 5 && !r2Bridge.logs().includes('is this device key'),
    `repeated >cap JSON upload (1.5 MiB x5) through client.mjs+server.mjs always returns full 413 (${ok413Runs}/5, no pairing blame)`)

  // Round 4 Finding #3: 300 KiB Connection: close download (x10) under default LINGER_CLOSE_MS (8000ms) -> 0 truncations
  let ok300kRuns = 0
  for (let i = 0; i < 10; i++) {
    const r300 = await rawTcpHttp(
      bridgePort,
      `GET /api/download-300k HTTP/1.1\r\nHost: 127.0.0.1:${bridgePort}\r\nX-Hermes-Gateway-Ticket: ${bridgeToken}\r\nConnection: close\r\n\r\n`,
      { timeoutMs: 12000 }
    )
    if (r300.status === 200 && r300.bodyBuf.length === MED_DOWNLOAD_BUF.length &&
        crypto.createHash('sha256').update(r300.bodyBuf).digest('hex') === MED_DOWNLOAD_SHA) {
      ok300kRuns++
    }
  }
  ok(ok300kRuns === 10,
    `300 KiB Connection: close download (x10) under default LINGER_CLOSE_MS is byte-exact (${ok300kRuns}/10)`)

  // Round 4 Findings #1 & #2: Expect: 100-continue pre-body 413 + mid-body early 413 modes (10x each through main bridge+server with default LINGER_CLOSE_MS)
  const bigOctet = Buffer.alloc(2 * 1024 * 1024, 0x45)
  const mkOctetReq = (port, pathname, extraHdrs = '') => {
    const tok = bridgeTokens.get(port)
    const tokHdr = tok ? `X-Hermes-Gateway-Ticket: ${tok}\r\n` : ''
    return Buffer.concat([
      Buffer.from(`POST ${pathname} HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\n${tokHdr}Content-Type: application/octet-stream\r\nContent-Length: ${bigOctet.length}\r\n${extraHdrs}Connection: close\r\n\r\n`),
      bigOctet
    ])
  }

  let okPre413 = 0
  const preReq = mkOctetReq(bridgePort, '/api/files/pre-body-413')
  for (let i = 0; i < 10; i++) {
    const r = await rawTcpHttp(bridgePort, preReq, { timeoutMs: 10000 })
    if (r.status === 413 && r.body === 'Pre-Body Too Large\n') okPre413++
  }
  // Round 5 Finding #1d: RFC 9110 §7.6.1 hop-by-hop + Connection-nominated request headers are stripped
  const rHop = await httpOverStream(
    clientDht, serverPubBuf, pairedKp,
    'GET /api/status?hopcheck=1 HTTP/1.1\r\n' +
    'Host: 127.0.0.1\r\n' +
    'Connection: close, X-Custom-Hop\r\n' +
    'X-Custom-Hop: secret-hop\r\n' +
    'Keep-Alive: timeout=5\r\n' +
    'TE: trailers\r\n' +
    'Proxy-Connection: keep-alive\r\n' +
    'Trailer: X-End\r\n' +
    'Upgrade: h2c\r\n\r\n'
  )
  const seenHop = gw2.seenRequests.find(r => r.url === '/api/status?hopcheck=1')
  const sh = seenHop?.headers || {}
  ok(
    rHop.status === 200 &&
    Boolean(seenHop) &&
    !('x-custom-hop' in sh) &&
    !('keep-alive' in sh) &&
    !('te' in sh) &&
    !('proxy-connection' in sh) &&
    !('trailer' in sh) &&
    !('upgrade' in sh) &&
    String(sh.connection || '').toLowerCase() !== 'close',
    'RFC 9110 §7.6.1 hop-by-hop and Connection-nominated request headers are stripped upstream'
  )

  // Round 6 Finding #1 + Round 7 Finding #5: Connection naming framing/routing headers
  // (content-length, transfer-encoding, host, content-type) or duplicate profile/recents_profile
  // query parameters MUST return 400 before minting.
  const mintsBeforeSmuggle = fs.readFileSync(mintLogFile, 'utf8').split('\n').filter(Boolean).length
  const gwReqsBeforeSmuggle = gw2.seenRequests.length
  const gwUpgradesBeforeSmuggle = gw2.seenUpgrades.length
  const smuggledBody = 'GET /not-api HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n'
  const rSmugDel = await httpOverStream(
    clientDht, serverPubBuf, pairedKp,
    `DELETE /api/status?smuggle=del HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive, content-length\r\nContent-Length: ${smuggledBody.length}\r\n\r\n${smuggledBody}`
  )
  const rSmugPost = await httpOverStream(
    clientDht, serverPubBuf, pairedKp,
    `POST /api/status?smuggle=post HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive, content-length\r\nContent-Length: ${smuggledBody.length}\r\n\r\n${smuggledBody}`
  )
  const rSmugTe = await httpOverStream(
    clientDht, serverPubBuf, pairedKp,
    'POST /api/status?smuggle=te HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: transfer-encoding\r\nContent-Length: 0\r\n\r\n'
  )
  const rSmugHost = await httpOverStream(
    clientDht, serverPubBuf, pairedKp,
    'GET /api/status?smuggle=host HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: host\r\n\r\n'
  )
  const ctSmugBody = JSON.stringify({ profile: 'work' })
  const rSmugCt = await httpOverStream(
    clientDht, serverPubBuf, pairedKp,
    `POST /api/sessions/s1 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive, content-type\r\nContent-Type: application/json\r\nContent-Length: ${ctSmugBody.length}\r\n\r\n${ctSmugBody}`
  )
  const rDupProf = await httpOverStream(
    clientDht, serverPubBuf, pairedKp,
    'GET /api/cron/jobs?profile=a&profile=b HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n'
  )
  const rDupRecents = await httpOverStream(
    clientDht, serverPubBuf, pairedKp,
    'GET /api/profiles/sessions/sidebar?recents_profile=a&recents_profile=b HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n'
  )
  const wsDupProf = await wsOverStream(clientDht, serverPubBuf, pairedKp, '/api/plugins/demo/ws?profile=a&profile=b')
  await sleep(100)
  const mintsAfterSmuggle = fs.readFileSync(mintLogFile, 'utf8').split('\n').filter(Boolean).length
  ok(
    rSmugDel.status === 400 && rSmugPost.status === 400 && rSmugTe.status === 400 &&
    rSmugHost.status === 400 && rSmugCt.status === 400 &&
    rDupProf.status === 400 && rDupRecents.status === 400 && wsDupProf.status === 400 &&
    mintsAfterSmuggle === mintsBeforeSmuggle &&
    gw2.seenRequests.length === gwReqsBeforeSmuggle &&
    gw2.seenUpgrades.length === gwUpgradesBeforeSmuggle,
    `Connection nominating protected headers (CL/TE/host/CT) and duplicate profile/recents_profile return 400 (${rSmugDel.status},${rSmugPost.status},${rSmugTe.status},${rSmugHost.status},${rSmugCt.status},${rDupProf.status},${rDupRecents.status},${wsDupProf.status}) with 0 mints and 0 gateway requests`
  )

  const rClientExpect = await rawTcpHttp(bridgePort, mkOctetReq(bridgePort, '/api/files/pre-body-413', 'Expect: 100-continue\r\n'), { timeoutMs: 10000 })
  ok(okPre413 === 10 && rClientExpect.status === 413 && rClientExpect.body === 'Pre-Body Too Large\n' && rClientExpect.interimStatuses.includes(100),
    `gateway pre-body checkContinue 413 (10x=${okPre413}/10; client Expect -> 100+${rClientExpect.status}) always returns full 413`)

  // Round 5 Finding #1a/b (fake gateway): 150ms-delayed pre-body 300 KiB 413 (x10) & mid-body read-once-then-413 (x10)
  let okDelay300k = 0
  const delay300kReq = mkOctetReq(bridgePort, '/api/files/pre-delay-300k')
  for (let i = 0; i < 10; i++) {
    const r = await rawTcpHttp(bridgePort, delay300kReq, { timeoutMs: 12000 })
    if (r.status === 413 && r.bodyBuf.length === FRAG_413_BODY.length && r.bodyBuf.equals(FRAG_413_BODY)) okDelay300k++
  }
  ok(okDelay300k === 10,
    `fake-gateway 150ms-delayed pre-body 300 KiB 413 (10x) always returns byte-exact 413 (${okDelay300k}/10)`)

  let okMidOnce = 0
  const midOnceReq = mkOctetReq(bridgePort, '/api/files/mid-read-once-413')
  for (let i = 0; i < 10; i++) {
    const r = await rawTcpHttp(bridgePort, midOnceReq, { timeoutMs: 12000 })
    if (r.status === 413 && r.body === 'Mid-Read-Once 413\n') okMidOnce++
  }
  ok(okMidOnce === 10,
    `fake-gateway mid-body read-once-then-413 (10x) always returns full 413 (${okMidOnce}/10)`)

  let okFrag300k = 0
  const fragReq = mkOctetReq(bridgePort, '/api/files/mid-frag-300k')
  for (let i = 0; i < 10; i++) {
    const r = await rawTcpHttp(bridgePort, fragReq, { timeoutMs: 12000 })
    if (r.status === 413 && r.bodyBuf.length === FRAG_413_BODY.length && r.bodyBuf.equals(FRAG_413_BODY)) okFrag300k++
  }
  ok(okFrag300k === 10,
    `mid-body 413 with fragmented header and 300 KiB (>256 KiB) body (10x) always returns byte-exact 413 (${okFrag300k}/10)`)

  let okTwoWrite = 0
  const twoWriteReq = mkOctetReq(bridgePort, '/api/files/mid-two-write-413')
  for (let i = 0; i < 10; i++) {
    const r = await rawTcpHttp(bridgePort, twoWriteReq, { timeoutMs: 10000 })
    if (r.status === 413 && r.body === 'Gateway Too Large\n') okTwoWrite++
  }
  ok(okTwoWrite === 10,
    `mid-body two-write 413 (10x) through client.mjs+server.mjs always returns full 413 (${okTwoWrite}/10)`)

  let okEof413 = 0
  const eofReq = mkOctetReq(bridgePort, '/api/files/mid-eof-413')
  for (let i = 0; i < 10; i++) {
    const r = await rawTcpHttp(bridgePort, eofReq, { timeoutMs: 10000 })
    if (r.status === 413 && r.body === 'EOF-part1-part2\n') okEof413++
  }
  ok(okEof413 === 10,
    `mid-body EOF-delimited Connection: close 413 (10x) through client.mjs+server.mjs always returns full 413 (${okEof413}/10)`)

  // Round 5 Finding #2: Forced RST right after writing 413 MUST fail explicitly on timeout and
  // preserve received bytes — accept ONLY complete 413, complete 502, or clean 0-byte closure.
  let okRstClean = 0
  let rstFailure = null
  const rstReq = mkOctetReq(bridgePort, '/api/files/mid-rst-413')
  for (let i = 0; i < 5; i++) {
    const r = await new Promise(resolve => {
      const sock = net.connect({ port: bridgePort, host: '127.0.0.1', allowHalfOpen: true }, () => sock.write(rstReq))
      const cs = []
      let done = false
      const finish = info => {
        if (done) return
        done = true
        clearTimeout(t)
        try { sock.destroy() } catch {}
        resolve({ ...info, bytes: Buffer.concat(cs) })
      }
      const t = setTimeout(() => finish({ timedOut: true, ended: false, errCode: null }), 8000)
      sock.on('data', c => cs.push(c))
      sock.on('end', () => finish({ timedOut: false, ended: true, errCode: null }))
      sock.on('error', e => finish({ timedOut: false, ended: false, errCode: e.code || String(e) }))
      sock.on('close', () => finish({ timedOut: false, ended: true, errCode: null }))
    })
    let good = false
    if (!r.timedOut) {
      if (r.bytes.length === 0 && (r.ended || Boolean(r.errCode))) {
        good = true
      } else {
        const sep = r.bytes.indexOf('\r\n\r\n')
        if (sep >= 0) {
          const head = r.bytes.subarray(0, sep).toString('latin1')
          const body = r.bytes.subarray(sep + 4).toString('utf8')
          const m = head.match(/^HTTP\/1\.\d (\d{3})/)
          const st = m ? Number(m[1]) : 0
          if ((st === 413 && body === 'Forced RST 413\n') || (st === 502 && body === 'Bad Gateway\n')) {
            good = true
          }
        }
      }
    }
    if (good) okRstClean++
    else if (!rstFailure) rstFailure = { timedOut: r.timedOut, len: r.bytes.length, errCode: r.errCode }
  }
  ok(okRstClean === 5 && srv.proc.exitCode === null,
    `mid-body 413 + forced gateway RST yields complete 413/502 or clean 0-byte closure with no hang/partial (${okRstClean}/5${rstFailure ? ', fail=' + JSON.stringify(rstFailure) : ''})`)

  // Round 4 Finding #2a: slow early 413 streaming 1 byte every 150ms for 2.4s (>2s & >400ms HALF_CLOSE_IDLE_MS) arrives complete!
  const slowEarlyReq = mkOctetReq(r2BridgePort, '/api/files/slow-early-413')
  const rSlowEarly = await rawTcpHttp(r2BridgePort, slowEarlyReq, { timeoutMs: 12000 })
  ok(rSlowEarly.status === 413 && rSlowEarly.body === '0123456789abcdef',
    `slow early 413 streaming 1B/150ms for 2.4s (>2s & >400ms idle) arrives complete (status=${rSlowEarly.status}, len=${rSlowEarly.body.length})`)

  // Round 4 Finding #2b: client stops uploading (half-closes) after seeing 413 headers -> full 413 body still arrives
  const rStopUpload = await new Promise((resolve, reject) => {
    const s = net.connect({ port: r2BridgePort, host: '127.0.0.1', allowHalfOpen: true }, () => {
      s.write(slowEarlyReq.subarray(0, 128 * 1024))
    })
    const cs = []
    let endedUpload = false
    const t = setTimeout(() => { s.destroy(); reject(new Error('stop-upload timeout')) }, 12000)
    s.on('data', c => {
      cs.push(c)
      if (!endedUpload && Buffer.concat(cs).includes('\r\n\r\n')) {
        endedUpload = true
        s.end()
      }
    })
    s.on('end', () => {
      clearTimeout(t)
      s.destroy()
      const raw = Buffer.concat(cs).toString('utf8')
      const sep = raw.indexOf('\r\n\r\n')
      const head = sep >= 0 ? raw.slice(0, sep) : raw
      const body = sep >= 0 ? decodeChunked(raw.slice(sep + 4)) : ''
      const m = head.match(/^HTTP\/1\.\d (\d{3})/)
      resolve({ status: m ? Number(m[1]) : 0, body })
    })
    s.on('error', e => { clearTimeout(t); reject(e) })
  })
  ok(rStopUpload.status === 413 && rStopUpload.body === '0123456789abcdef',
    `client stopping upload (FIN) after seeing 413 headers still receives full 413 body (status=${rStopUpload.status}, len=${rStopUpload.body.length})`)

  // Round 4 Finding #2c: downstream close mid-relay leaves 0 upstream gateway sockets open (x3)
  for (let i = 0; i < 3; i++) {
    await new Promise((resolve, reject) => {
      const s = net.connect({ port: r2BridgePort, host: '127.0.0.1', allowHalfOpen: true }, () => {
        s.write(slowEarlyReq.subarray(0, 128 * 1024))
      })
      const t = setTimeout(() => { s.destroy(); reject(new Error('mid-relay-close timeout')) }, 8000)
      s.on('data', () => {
        clearTimeout(t)
        s.destroy()
        resolve()
      })
      s.on('error', () => { clearTimeout(t); resolve() })
    })
  }
  const zeroSlowGw = await waitFor(() => gw2.activeSlowEarly === 0, 4000)
  ok(Boolean(zeroSlowGw),
    `downstream close mid-relay (x3) closes all upstream gateway sockets promptly (activeSlowEarly=${gw2.activeSlowEarly})`)

  // Round 5 Finding #1c + Round 6 Finding #2: FD counts of sidecar AND gateway active socket count
  // stay flat across 15 pre-body rejections + 3 early-200 streaming POSTs with client
  // Connection: keep-alive. Run on main srv+bridge (production default LINGER_CLOSE_MS=8000):
  // confirmed root cause of the earlier r2Srv flake was 250 ms test linger < ~1000 ms UDX RTO
  // under 2 MiB loopback bursts, causing the linger timer to abort streams before UDX retransmit.
  const countFds = pid => {
    try { return fs.readdirSync(`/proc/${pid}/fd`).length } catch { return null }
  }
  await sleep(600)
  const fdSrvBase = countFds(srv.proc.pid)
  const fdGwBase = gw2.activeConns
  const fdPreReq = mkOctetReq(bridgePort, '/api/files/pre-body-413')
  let fdPreOk = 0
  const fdPreFails = []
  for (let i = 0; i < 15; i++) {
    const r = await rawTcpHttp(bridgePort, fdPreReq, { timeoutMs: 10000 })
      .catch(e => ({ status: 0, body: '', err: e.code || String(e) }))
    if (r.status === 413 && r.body === 'Pre-Body Too Large\n') fdPreOk++
    else fdPreFails.push({ i, status: r.status, len: r.body.length, err: r.err || null })
  }
  const fdEarly200Req = Buffer.concat([
    Buffer.from(`POST /api/files/early-200-ka HTTP/1.1\r\nHost: 127.0.0.1:${bridgePort}\r\nX-Hermes-Gateway-Ticket: ${bridgeToken}\r\nContent-Type: application/octet-stream\r\nContent-Length: ${bigOctet.length}\r\nConnection: keep-alive\r\n\r\n`),
    bigOctet
  ])
  let fdEarly200Ok = 0
  const fdEarlyFails = []
  for (let i = 0; i < 3; i++) {
    const r = await rawTcpHttp(bridgePort, fdEarly200Req, { timeoutMs: 10000 })
      .catch(e => ({ status: 0, body: '', err: e.code || String(e) }))
    if (r.status === 200 && r.body === 'early-ok\n') fdEarly200Ok++
    else fdEarlyFails.push({ i, status: r.status, len: r.body.length, err: r.err || null })
  }
  const fdFlat = await waitFor(() => {
    const sf = countFds(srv.proc.pid)
    return (fdSrvBase === null || sf <= fdSrvBase + 1) && gw2.activeConns <= fdGwBase
      ? { sf, gw: gw2.activeConns }
      : false
  }, 4000)
  const fdFailNote = (fdPreFails.length || fdEarlyFails.length)
    ? ` fails=${JSON.stringify({ pre: fdPreFails, early200: fdEarlyFails })}`
    : ''
  ok(fdPreOk === 15 && fdEarly200Ok === 3 && Boolean(fdFlat),
    `15 pre-body 413s (${fdPreOk}/15) + 3 early-200 keep-alive streaming POSTs (${fdEarly200Ok}/3) keep sidecar FDs (${fdSrvBase}->${fdFlat ? fdFlat.sf : countFds(srv.proc.pid)}) and gateway sockets (${fdGwBase}->${fdFlat ? fdFlat.gw : gw2.activeConns}) flat${fdFailNote}`)

  // Round 5 Finding #1 (optional real uvicorn): pre-body 413 (10x), 150ms-delayed pre-body 300 KiB 413 (10x),
  // mid-body read-once-then-413 (10x), 2 MiB streaming upload, and flat FDs on sidecar + uvicorn.
  const uvPy = process.env.P2P_UVICORN_PYTHON || ''
  const hasUvicorn = Boolean(uvPy) && fs.existsSync(uvPy) &&
    spawnSync(uvPy, ['-c', 'import uvicorn'], { encoding: 'utf8' }).status === 0
  if (hasUvicorn) {
    const uvAppDir = path.join(tmp, 'uv-app')
    fs.mkdirSync(uvAppDir, { recursive: true })
    fs.writeFileSync(path.join(uvAppDir, 'app.py'),
      'import asyncio\n' +
      'BIG300K = b"X" * (300 * 1024)\n' +
      'async def app(scope, receive, send):\n' +
      '    if scope["type"] != "http": return\n' +
      '    p = scope["path"]\n' +
      '    if p == "/api/files/uv-pre-413":\n' +
      '        body = b"Uvicorn Pre-Body 413\\n"\n' +
      '        await send({"type":"http.response.start","status":413,"headers":[(b"content-type",b"text/plain"),(b"content-length",str(len(body)).encode())]}\n' +
      '        )\n' +
      '        await send({"type":"http.response.body","body":body})\n' +
      '        return\n' +
      '    if p == "/api/files/uv-pre-delay-300k":\n' +
      '        await asyncio.sleep(0.15)\n' +
      '        await send({"type":"http.response.start","status":413,"headers":[(b"content-type",b"text/plain"),(b"content-length",str(len(BIG300K)).encode())]})\n' +
      '        await send({"type":"http.response.body","body":BIG300K})\n' +
      '        return\n' +
      '    if p == "/api/files/uv-mid-413":\n' +
      '        await receive()\n' +
      '        body = b"Uvicorn Mid-Body 413\\n"\n' +
      '        await send({"type":"http.response.start","status":413,"headers":[(b"content-type",b"text/plain"),(b"content-length",str(len(body)).encode())]})\n' +
      '        await send({"type":"http.response.body","body":body})\n' +
      '        return\n' +
      '    got = 0\n' +
      '    while True:\n' +
      '        msg = await receive()\n' +
      '        got += len(msg.get("body", b""))\n' +
      '        if not msg.get("more_body", False): break\n' +
      '    body = f"uv-ok:{got}\\n".encode()\n' +
      '    await send({"type":"http.response.start","status":200,"headers":[(b"content-type",b"text/plain"),(b"content-length",str(len(body)).encode())]})\n' +
      '    await send({"type":"http.response.body","body":body})\n'
    )
    const tmpUvSock = net.createServer()
    await new Promise(r => tmpUvSock.listen(0, '127.0.0.1', r))
    const uvPort = tmpUvSock.address().port
    await new Promise(r => tmpUvSock.close(r))
    const uvProc = spawnManaged(uvPy, [
      '-m', 'uvicorn', '--app-dir', uvAppDir, 'app:app',
      '--host', '127.0.0.1', '--port', String(uvPort), '--log-level', 'error'
    ])
    const uvUp = await waitFor(async () => new Promise(r => {
      const s = net.connect({ port: uvPort, host: '127.0.0.1' }, () => { s.destroy(); r(true) })
      s.on('error', () => r(false))
    }), 8000)
    if (uvUp) {
      const uvCtrl = path.join(tmp, 'uv-ctrl.json')
      const uvHermes = path.join(tmp, 'uv-hermes.mjs')
      fs.writeFileSync(uvCtrl, JSON.stringify({ mode: 'ok', apiOrigin: `http://127.0.0.1:${uvPort}`, instanceId: 'uv-1' }))
      makeFakeHermesScript(uvHermes, uvCtrl, path.join(tmp, 'uv-t.jsonl'), path.join(tmp, 'uv-m.jsonl'))
      const uvTicketSock = path.join(tmp, 'uv-tickets.sock')
      await startTicketRelay(uvTicketSock, uvHermes)
      const uvStateDir = path.join(tmp, 'uv-state')
      const uvPubHex = spawnSync(process.execPath, [CLI_MJS, '--state', uvStateDir, 'key'], { encoding: 'utf8' }).stdout.trim()
      spawnSync(process.execPath, [CLI_MJS, '--state', uvStateDir, 'pair', bridgePubHex, 'uv-bridge'], { encoding: 'utf8' })
      spawnSync(process.execPath, [CLI_MJS, '--state', uvStateDir, 'pair', pairedHex, 'uv-cli'], { encoding: 'utf8' })
      const uvSrv = spawnManaged(process.execPath, [SERVER_MJS, '--state', uvStateDir, '--bootstrap', bootstrapStr], {
        HERMES_P2P_TICKET_SOCK: uvTicketSock,
        P2P_HOST: '127.0.0.1',
        P2P_MAX_STREAMS_PER_PEER: '20'
      })
      const uvStatusPath = path.join(uvStateDir, 'status.json')
      await waitFor(() => fs.existsSync(uvStatusPath) && JSON.parse(fs.readFileSync(uvStatusPath, 'utf8')).announced === true, 10000)
      const uvBridge = spawnManaged(process.execPath, [
        CLIENT_MJS, uvPubHex, '--port', '0', '--state', clientStateDir, '--bootstrap', bootstrapStr
      ], { P2P_HOST: '127.0.0.1' })
      const uvBridgePort = await waitFor(() => {
        const m = uvBridge.logs().match(/forwarding 127\.0\.0\.1:(\d+)/)
        return m && extractBridgeToken(uvBridge.logs()) ? Number(m[1]) : false
      }, 8000)
      bridgeTokens.set(uvBridgePort, extractBridgeToken(uvBridge.logs()))
      await sleep(300)
      const uvSrvFdsBase = countFds(uvSrv.proc.pid)
      const uvGwFdsBase = countFds(uvProc.proc.pid)

      const uvPreReq = mkOctetReq(uvBridgePort, '/api/files/uv-pre-413')
      let uvOk413 = 0
      for (let i = 0; i < 10; i++) {
        const r = await rawTcpHttp(uvBridgePort, uvPreReq, { timeoutMs: 10000 })
        if (r.status === 413 && r.body === 'Uvicorn Pre-Body 413\n') uvOk413++
      }
      const uvDelayReq = mkOctetReq(uvBridgePort, '/api/files/uv-pre-delay-300k')
      let uvDelayOk = 0
      for (let i = 0; i < 10; i++) {
        const r = await rawTcpHttp(uvBridgePort, uvDelayReq, { timeoutMs: 12000 })
        if (r.status === 413 && r.bodyBuf.length === FRAG_413_BODY.length && r.bodyBuf.equals(FRAG_413_BODY)) uvDelayOk++
      }
      const uvMidReq = mkOctetReq(uvBridgePort, '/api/files/uv-mid-413')
      let uvMidOk = 0
      for (let i = 0; i < 10; i++) {
        const r = await rawTcpHttp(uvBridgePort, uvMidReq, { timeoutMs: 12000 })
        if (r.status === 413 && r.body === 'Uvicorn Mid-Body 413\n') uvMidOk++
      }
      const uvOkReq = mkOctetReq(uvBridgePort, '/api/files/uv-ok')
      const uvOkRes = await rawTcpHttp(uvBridgePort, uvOkReq, { timeoutMs: 15000 })
      const uvFdsFlat = await waitFor(() => {
        const sf = countFds(uvSrv.proc.pid)
        const gf = countFds(uvProc.proc.pid)
        return (uvSrvFdsBase === null || sf <= uvSrvFdsBase + 1) && (uvGwFdsBase === null || gf <= uvGwFdsBase + 1)
          ? { sf, gf }
          : false
      }, 4000)
      ok(uvOk413 === 10 && uvOkRes.status === 200 && uvOkRes.body === `uv-ok:${bigOctet.length}\n`,
        `real uvicorn pre-body 413 (10x -> ${uvOk413}/10) and 2 MiB streaming upload (${uvOkRes.status}, ${uvOkRes.body.trim()}) through client.mjs+server.mjs`)
      ok(uvDelayOk === 10,
        `real uvicorn 150ms-delayed pre-body 300 KiB 413 (10x -> ${uvDelayOk}/10) through client.mjs+server.mjs`)
      ok(uvMidOk === 10 && Boolean(uvFdsFlat),
        `real uvicorn mid-body read-once-then-413 (10x -> ${uvMidOk}/10) with flat FDs (srv ${uvSrvFdsBase}->${uvFdsFlat ? uvFdsFlat.sf : countFds(uvSrv.proc.pid)}, uv ${uvGwFdsBase}->${uvFdsFlat ? uvFdsFlat.gf : countFds(uvProc.proc.pid)})`)
    } else {
      console.log('  skip  real uvicorn test (uvicorn failed to bind)')
      uvProc.proc.kill('SIGTERM')
    }
  } else {
    console.log('  skip  real uvicorn test (uvicorn not importable from /opt/hermes/.venv)')
  }

  // Round 5 Finding #3: client.mjs validates client.seed with fstatSync(fd) (size <= 128, mode 0600)
  const badCliDir = path.join(tmp, 'bad-cli-seed')
  fs.mkdirSync(badCliDir, { mode: 0o700 })
  fs.writeFileSync(path.join(badCliDir, 'client.seed'), 'a'.repeat(200) + '\n', { mode: 0o600 })
  const badCliSize = spawnSync(process.execPath, [CLIENT_MJS, '--key', '--state', badCliDir], { encoding: 'utf8', timeout: 5000 })
  fs.writeFileSync(path.join(badCliDir, 'client.seed'), 'a'.repeat(64) + '\n', { mode: 0o644 })
  fs.chmodSync(path.join(badCliDir, 'client.seed'), 0o644)
  const badCliMode = spawnSync(process.execPath, [CLIENT_MJS, '--key', '--state', badCliDir], { encoding: 'utf8', timeout: 5000 })
  ok(badCliSize.status !== 0 && badCliMode.status !== 0,
    'client.mjs refuses oversized (>128B) and loose-mode (0644) client.seed')

  // Round 3 Finding #2: lingering non-closing clients MUST NOT leak TCP FDs in client.mjs or DHT streams in server.mjs
  // Wait for any previous test sockets to settle before recording baselines
  await sleep(600)
  const cliFdsBase = countFds(r2Bridge.proc.pid)
  const srvFdsBase = countFds(r2Srv.proc.pid)
  const heldTcpSocks = []
  for (let i = 0; i < 8; i++) {
    const got = await new Promise((resolve, reject) => {
      const s = net.connect({ port: r2BridgePort, host: '127.0.0.1', allowHalfOpen: true }, () => {
        s.write(`GET /api/status?linger_cli=${i} HTTP/1.1\r\nHost: 127.0.0.1:${r2BridgePort}\r\nX-Hermes-Gateway-Ticket: ${r2BridgeToken}\r\nConnection: close\r\n\r\n`)
      })
      heldTcpSocks.push(s)
      const cs = []
      const t = setTimeout(() => reject(new Error('linger tcp timeout')), 8000)
      s.on('data', c => cs.push(c))
      s.on('end', () => { clearTimeout(t); resolve(Buffer.concat(cs).toString('utf8')) })
      s.on('error', () => {})
    })
    if (!got.startsWith('HTTP/1.1 200')) throw new Error('unexpected linger_cli status')
  }
  const cliLingerCleaned = await waitFor(() => {
    const cf = countFds(r2Bridge.proc.pid)
    return cliFdsBase === null || cf <= cliFdsBase + 1 ? cf : false
  }, 6000)
  for (const s of heldTcpSocks) s.destroy()

  const heldDhtStreams = []
  for (let i = 0; i < 6; i++) {
    const got = await new Promise((resolve, reject) => {
      const st = clientDht.connect(r2PubBuf, { keyPair: pairedKp })
      heldDhtStreams.push(st)
      const cs = []
      const t = setTimeout(() => reject(new Error('linger dht timeout')), 8000)
      st.on('open', () => st.write(`GET /api/status?linger_srv=${i} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n`))
      st.on('data', c => cs.push(c))
      st.on('end', () => { clearTimeout(t); resolve(Buffer.concat(cs).toString('utf8')) })
      st.on('error', () => {})
    })
    if (!got.startsWith('HTTP/1.1 200')) throw new Error('unexpected linger_srv status')
  }
  const srvLingerCleaned = await waitFor(() => {
    const st = JSON.parse(fs.readFileSync(r2StatusPath, 'utf8'))
    const sf = countFds(r2Srv.proc.pid)
    return st.connections === 0 && (srvFdsBase === null || sf <= srvFdsBase + 1)
      ? { conns: st.connections, sf }
      : false
  }, 6000)
  for (const st of heldDhtStreams) st.destroy()
  ok(Boolean(cliLingerCleaned !== false && srvLingerCleaned),
    `non-closing clients leak 0 TCP FDs in client.mjs (${cliFdsBase}->${cliLingerCleaned !== false ? cliLingerCleaned : countFds(r2Bridge.proc.pid)}) and 0 DHT streams in server.mjs (${srvFdsBase}->${srvLingerCleaned ? srvLingerCleaned.sf : countFds(r2Srv.proc.pid)}, conns=${srvLingerCleaned ? srvLingerCleaned.conns : '?'})`)

  // Round 3 Finding #8: truncated POST body + client half-close aborts immediately (not stalling for HALF_CLOSE_IDLE_MS)
  const truncStart = Date.now()
  const gwReqsBeforeTrunc = gw2.seenRequests.filter(r => r.url.includes('/api/trunc-post')).length
  const truncOut = await new Promise(resolve => {
    const st = clientDht.connect(serverPubBuf, { keyPair: pairedKp })
    const cs = []
    const t = setTimeout(() => { st.destroy(); resolve({ timedOut: true, ms: Date.now() - truncStart }) }, 3000)
    st.on('open', () => {
      st.write('POST /api/trunc-post HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: 50000\r\n\r\n{"profile":"work"')
      st.end()
    })
    st.on('data', c => cs.push(c))
    st.on('close', () => { clearTimeout(t); resolve({ timedOut: false, ms: Date.now() - truncStart, text: Buffer.concat(cs).toString('utf8') }) })
    st.on('error', () => {})
  })
  const gwReqsAfterTrunc = gw2.seenRequests.filter(r => r.url.includes('/api/trunc-post')).length
  ok(!truncOut.timedOut && truncOut.ms < 1500 && gwReqsAfterTrunc === gwReqsBeforeTrunc,
    `truncated POST body + half-close aborts promptly (${truncOut.ms}ms, not 30s) without forwarding`)

  // Round 3 Finding #6: process-wide buffered JSON body budget -> 503 when exceeded, cleanly released after
  const budDir = path.join(tmp, 'bud-state')
  const budPubHex = spawnSync(process.execPath, [CLI_MJS, '--state', budDir, 'key'], { encoding: 'utf8' }).stdout.trim()
  const budPubBuf = b4a.from(budPubHex, 'hex')
  spawnSync(process.execPath, [CLI_MJS, '--state', budDir, 'pair', pairedHex, 'bud-cli'], { encoding: 'utf8' })
  const budSrv = spawnManaged(process.execPath, [SERVER_MJS, '--state', budDir, '--bootstrap', bootstrapStr], {
    HERMES_P2P_TICKET_SOCK: mainTicketSock,
    P2P_HOST: '127.0.0.1',
    P2P_MAX_JSON_BODY_BYTES: String(512 * 1024),
    P2P_MAX_TOTAL_BUFFERED_BYTES: String(256 * 1024)
  })
  const budStatusPath = path.join(budDir, 'status.json')
  await waitFor(() => {
    if (!fs.existsSync(budStatusPath)) return false
    const st = JSON.parse(fs.readFileSync(budStatusPath, 'utf8'))
    return st.dht === 'ok' && st.announced === true && st.tickets === 'ok'
  }, 10000)
  fs.writeFileSync(ctrlFile, JSON.stringify({ mode: 'ok', apiOrigin: `http://127.0.0.1:${gw2.port}`, instanceId: 'inst-2', mintDelayMs: 400 }))
  try {
    // Round 4 Finding #5: ~3x memory accounting: 100 KiB body charges 300 KiB > 256 KiB budget -> 503;
    // concurrent 60 KiB bodies (180+180=360 > 256 KiB) -> (200, 503), then releases cleanly -> 200.
    const body100k = JSON.stringify({ profile: 'work', pad: 'a'.repeat(100 * 1024) })
    const req100k = `PATCH /api/sessions/s1 HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(body100k)}\r\nConnection: close\r\n\r\n${body100k}`
    const bSingleOver = await httpOverStream(clientDht, budPubBuf, pairedKp, req100k)
    const body60k = JSON.stringify({ profile: 'work', pad: 'b'.repeat(60 * 1024) })
    const req60k = `PATCH /api/sessions/s1 HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(body60k)}\r\nConnection: close\r\n\r\n${body60k}`
    const [b1, b2] = await Promise.all([
      httpOverStream(clientDht, budPubBuf, pairedKp, req60k),
      sleep(80).then(() => httpOverStream(clientDht, budPubBuf, pairedKp, req60k))
    ])
    const statuses = [b1.status, b2.status].sort((x, y) => x - y)
    const b3 = await httpOverStream(clientDht, budPubBuf, pairedKp, req60k)
    ok(bSingleOver.status === 503 && statuses[0] === 200 && statuses[1] === 503 && b3.status === 200 && budSrv.proc.exitCode === null,
      `process-wide JSON buffer budget (3x accounting: 100K->${bSingleOver.status}, concurrent 60K->${statuses.join(',')}, next=${b3.status})`)
  } finally {
    fs.writeFileSync(ctrlFile, JSON.stringify({ mode: 'ok', apiOrigin: `http://127.0.0.1:${gw2.port}`, instanceId: 'inst-2' }))
  }

  // Finding #7a: streaming response lasting 900ms (> 400ms P2P_HALF_CLOSE_IDLE_MS) to half-closed client completes intact
  const rSlowHalf = await rawTcpHttp(
    r2BridgePort,
    `GET /api/slow-stream HTTP/1.1\r\nHost: 127.0.0.1:${r2BridgePort}\r\nX-Hermes-Gateway-Ticket: ${r2BridgeToken}\r\nConnection: close\r\n\r\n`,
    { halfClose: true, timeoutMs: 8000 }
  )
  ok(rSlowHalf.status === 200 && rSlowHalf.body === 'chunk0\nchunk1\nchunk2\nchunk3\nchunk4\nchunk5\n',
    'half-closed client streaming response (900ms > 400ms idle timeout) receives all chunks intact')

  // Finding #7b: 16 empty 0-byte + 16 malformed partial half-closed streams release MAX_STREAMS_PER_PEER=12 slots promptly
  for (let i = 0; i < 16; i++) {
    await new Promise(resolve => {
      const s = clientDht.connect(r2PubBuf, { keyPair: pairedKp })
      s.resume()
      s.on('open', () => s.end())
      s.on('close', resolve)
      s.on('error', resolve)
      setTimeout(() => { s.destroy(); resolve() }, 1500)
    })
  }
  for (let i = 0; i < 16; i++) {
    await new Promise(resolve => {
      const s = clientDht.connect(r2PubBuf, { keyPair: pairedKp })
      s.resume()
      s.on('open', () => { s.write('GET /api/partial HTTP/1.1\r\nHost: x'); s.end() })
      s.on('close', resolve)
      s.on('error', resolve)
      setTimeout(() => { s.destroy(); resolve() }, 1500)
    })
  }
  await sleep(400)
  const rAfterSlots = await httpOverStream(
    clientDht, r2PubBuf, pairedKp,
    'GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n'
  )
  ok(rAfterSlots.status === 200,
    'empty & malformed half-closed streams (16+16) release MAX_STREAMS_PER_PEER=12 slots promptly')

  // Findings #4 & #5: abort/unpair while connectToProxy is delayed leaks ZERO Unix sockets and preserves attribution
  const dlyDir = path.join(tmp, 'dly-state')
  const dlyPubHex = spawnSync(process.execPath, [CLI_MJS, '--state', dlyDir, 'key'], { encoding: 'utf8' }).stdout.trim()
  const dlyPubBuf = b4a.from(dlyPubHex, 'hex')
  const dlyRevKp = DHT.keyPair(crypto.randomBytes(32))
  const dlyRevHex = b4a.toString(dlyRevKp.publicKey, 'hex')
  spawnSync(process.execPath, [CLI_MJS, '--state', dlyDir, 'pair', pairedHex, 'dly-keep'], { encoding: 'utf8' })
  spawnSync(process.execPath, [CLI_MJS, '--state', dlyDir, 'pair', dlyRevHex, 'dly-rev'], { encoding: 'utf8' })
  const dlySrv = spawnManaged(process.execPath, [SERVER_MJS, '--state', dlyDir, '--bootstrap', bootstrapStr], {
    HERMES_P2P_TICKET_SOCK: mainTicketSock,
    P2P_HOST: '127.0.0.1',
    P2P_ALLOW_POLL_MS: '100',
    P2P_PING_INTERVAL_MS: '500',
    P2P_PROXY_CONNECT_DELAY_MS: '250'
  })
  const dlyStatusPath = path.join(dlyDir, 'status.json')
  await waitFor(() => {
    if (!fs.existsSync(dlyStatusPath)) return false
    const st = JSON.parse(fs.readFileSync(dlyStatusPath, 'utf8'))
    return st.dht === 'ok' && st.announced === true && st.tickets === 'ok'
  }, 10000)
  const fdsBefore = countFds(dlySrv.proc.pid)
  // Open 2 streams that error/destroy mid-delay + 2 streams from a peer unpaired mid-delay
  for (let i = 0; i < 2; i++) {
    const s = clientDht.connect(dlyPubBuf, { keyPair: pairedKp })
    s.on('error', () => {})
    s.on('open', () => setTimeout(() => s.destroy(), 40))
  }
  const dlyRevStreams = []
  for (let i = 0; i < 2; i++) {
    const s = clientDht.connect(dlyPubBuf, { keyPair: dlyRevKp })
    s.on('error', () => {})
    dlyRevStreams.push(s)
  }
  await sleep(60)
  await runCmd(process.execPath, [CLI_MJS, '--state', dlyDir, 'unpair', 'dly-rev', '--wait', '3'])
  for (const s of dlyRevStreams) s.destroy()
  const dlyZero = await waitFor(() => {
    const st = JSON.parse(fs.readFileSync(dlyStatusPath, 'utf8'))
    const fds = countFds(dlySrv.proc.pid)
    return st.connections === 0 && (fdsBefore === null || fds <= fdsBefore + 2) ? { st, fds } : false
  }, 4000)
  const dlyStAfter = dlyZero ? dlyZero.st : JSON.parse(fs.readFileSync(dlyStatusPath, 'utf8'))
  const fdsAfter = dlyZero ? dlyZero.fds : countFds(dlySrv.proc.pid)
  const dlyKeepResp = await httpOverStream(
    clientDht, dlyPubBuf, pairedKp,
    'GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n'
  )
  ok(
    dlyStAfter.connections === 0 &&
    (fdsBefore === null || fdsAfter <= fdsBefore + 2) &&
    dlyKeepResp.status === 200,
    `abort/unpair during delayed connectToProxy leaks no sockets (conns=${dlyStAfter.connections}, fds=${fdsBefore}->${fdsAfter}) and preserves attribution`
  )

  // Finding #15 (round 2): pair-then-unpair within one poll interval acks promptly as 'revoked' (not 'pending')
  const fastCycleKp = DHT.keyPair(crypto.randomBytes(32))
  const fastCycleHex = b4a.toString(fastCycleKp.publicKey, 'hex')
  await runCmd(process.execPath, [CLI_MJS, '--state', stateDir, 'pair', fastCycleHex, 'fast-cycle'])
  const fastUnp = await runCmd(process.execPath, [CLI_MJS, '--state', stateDir, 'unpair', 'fast-cycle', '--wait', '3'])
  ok(fastUnp.status === 0 && fastUnp.stdout.includes('revoked'),
    'pair-then-unpair within one poll interval acks promptly as revoked (via # rev bump)')

  // 16. Live unpair closes an open WebSocket within the bound
  console.log('\n== live revocation & fail-closed allowlist')
  const liveWs = await wsOverStream(clientDht, serverPubBuf, pairedKp, '/api/ws', {
    'Sec-WebSocket-Protocol': 'hermes-gateway-v1, hermes-gateway-ticket.p2p'
  })
  ok(liveWs.status === 101, 'opened live WS before unpair')
  let wsClosedAt = null
  liveWs.stream.on('close', () => { wsClosedAt = Date.now() })
  const unpairStart = Date.now()
  const unpairRes = await runCmd(process.execPath, [CLI_MJS, '--state', stateDir, 'unpair', 'test-client', '--wait', '4'])
  await waitFor(() => wsClosedAt !== null, 4000)
  ok(unpairRes.status === 0 && unpairRes.stdout.includes('revoked'), 'src/cli.mjs unpair observed sidecar allow_sha ack')
  ok(wsClosedAt !== null && (wsClosedAt - unpairStart) < 4000, `live WS closed on unpair within bound (${wsClosedAt ? wsClosedAt - unpairStart : 'never'}ms)`)

  // 17. Unreadable allowlist denies all (fail closed)
  if (process.getuid && process.getuid() !== 0) {
    const allowPath = path.join(stateDir, 'allow.txt')
    fs.chmodSync(allowPath, 0o000)
    try {
      const denied = await waitFor(() => {
        const st = JSON.parse(fs.readFileSync(statusPath, 'utf8'))
        return st.allow_sha === null && st.paired === 0
      }, 4000)
      ok(Boolean(denied), 'unreadable allow.txt sets allow_sha=null, paired=0')
      const brDenied = await rawTcpHttp(bridgePort, `GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:${bridgePort}\r\nX-Hermes-Gateway-Ticket: ${bridgeToken}\r\nConnection: close\r\n\r\n`).catch(() => ({ status: 0 }))
      ok(brDenied.status === 0, 'unreadable allow.txt denies previously paired bridge client')
    } finally {
      fs.chmodSync(allowPath, 0o600)
    }
  }

  // 18. Silent bootstrap -> degraded status, process stays up + Finding #14 degraded log rate-limit
  console.log('\n== degraded UDP, recovery, non-loopback origin, unsupported protocol & log hygiene')
  const degDir = path.join(tmp, 'deg-state')
  spawnSync(process.execPath, [CLI_MJS, '--state', degDir, 'key'], { encoding: 'utf8' })
  const degSrv = spawnManaged(process.execPath, [SERVER_MJS, '--state', degDir, '--bootstrap', `127.0.0.1:${silentPort}`], {
    HERMES_P2P_TICKET_SOCK: mainTicketSock,
    P2P_PING_TIMEOUT_MS: '300',
    P2P_LISTEN_TIMEOUT_MS: '600',
    P2P_PING_INTERVAL_MS: '500',
    P2P_DEGRADED_LOG_INTERVAL_MS: '600000',
    P2P_HOST: '127.0.0.1'
  })
  const degStatusPath = path.join(degDir, 'status.json')
  const degReady = await waitFor(() => {
    if (!fs.existsSync(degStatusPath)) return false
    const st = JSON.parse(fs.readFileSync(degStatusPath, 'utf8'))
    return st.dht === 'degraded' && st.announced === false && Array.isArray(st.nodes) && st.nodes[0]?.error === 'timeout' ? st : false
  }, 6000)
  ok(Boolean(degReady) && degSrv.proc.exitCode === null, 'silent bootstrap -> degraded status.json and process stays up')
  await sleep(1600) // ~3 more ping cycles while degraded
  const degWarnLines = degSrv.logs().split('\n').filter(l => l.includes('WARN:') && /bootstrap|announce timed out/.test(l))
  ok(degWarnLines.length <= 2, `degraded WARN log is rate-limited across repeated ping cycles (${degWarnLines.length} lines)`)

  // 18b. Finding #10: recovery from blocked UDP (past listen timeout) to working UDP -> announced: true + client dial succeeds
  const recPortSock = dgram.createSocket('udp4')
  await new Promise(r => recPortSock.bind(0, '127.0.0.1', r))
  const recPort = recPortSock.address().port
  await new Promise(r => recPortSock.close(r))

  const recDir = path.join(tmp, 'rec-state')
  const recKeyOut = spawnSync(process.execPath, [CLI_MJS, '--state', recDir, 'key'], { encoding: 'utf8' })
  const recPubHex = recKeyOut.stdout.trim()
  const recClientKp = DHT.keyPair(crypto.randomBytes(32))
  spawnSync(process.execPath, [CLI_MJS, '--state', recDir, 'pair', b4a.toString(recClientKp.publicKey, 'hex'), 'rec-cli'], { encoding: 'utf8' })
  const recSrv = spawnManaged(process.execPath, [SERVER_MJS, '--state', recDir, '--bootstrap', `127.0.0.1:${recPort}`], {
    HERMES_P2P_TICKET_SOCK: mainTicketSock,
    P2P_PING_TIMEOUT_MS: '1200',
    P2P_LISTEN_TIMEOUT_MS: '500',
    P2P_PING_INTERVAL_MS: '600',
    P2P_HOST: '127.0.0.1'
  })
  const recStatusPath = path.join(recDir, 'status.json')
  // Finding #2 (round 2): wait specifically until attemptListen() HAS timed out, so close()+recreate is exercised!
  const recDegraded = await waitFor(() => {
    if (!fs.existsSync(recStatusPath)) return false
    const st = JSON.parse(fs.readFileSync(recStatusPath, 'utf8'))
    return st.dht === 'degraded' && st.announced === false && recSrv.logs().includes('DHT announce timed out') ? st : false
  }, 6000)
  ok(Boolean(recDegraded), 'recovery test: starts degraded with unreachable bootstrap (past listen timeout)')

  // Now bring up a testnet node on that exact port!
  recTn = await createTestnet(3, { host: '127.0.0.1', port: recPort })
  const recRecovered = await waitFor(() => {
    if (!fs.existsSync(recStatusPath)) return false
    const st = JSON.parse(fs.readFileSync(recStatusPath, 'utf8'))
    return st.dht === 'ok' && st.announced === true ? st : false
  }, 15000)
  ok(Boolean(recRecovered) && recSrv.proc.exitCode === null && !recSrv.logs().includes('KEYPAIR_ALREADY_USED'),
    'recovery from timed-out listen -> dht=ok, announced=true with zero KEYPAIR_ALREADY_USED')
  const recDialDht = new DHT({ bootstrap: recTn.bootstrap, host: '127.0.0.1' })
  try {
    await recDialDht.ready()
    const recResp = await httpOverStream(
      recDialDht, b4a.from(recPubHex, 'hex'), recClientKp,
      'GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n'
    )
    ok(recResp.status === 200 && JSON.parse(recResp.body).ok === true,
      'recovery from blocked UDP -> client dial succeeds (200 OK)')
  } finally {
    await recDialDht.destroy().catch(() => {})
  }

  // Round 3 Finding #1: persistent listen() failure while bootstrap is reachable MUST back off (no hot loop)
  const failListenDir = path.join(tmp, 'faillisten-state')
  spawnSync(process.execPath, [CLI_MJS, '--state', failListenDir, 'key'], { encoding: 'utf8' })
  const failListenCountFile = path.join(tmp, 'fail-listen-count.txt')
  const failListenHook = path.join(tmp, 'fail-listen-hook.mjs')
  const hyperdhtUrl = pathToFileURL(path.join(REPO, 'node_modules', 'hyperdht', 'index.js')).href
  fs.writeFileSync(
    failListenHook,
    `import fs from 'node:fs'\n` +
    `import DHT from ${JSON.stringify(hyperdhtUrl)}\n` +
    `const orig = DHT.prototype.createServer\n` +
    `DHT.prototype.createServer = function (...a) {\n` +
    `  const s = orig.apply(this, a)\n` +
    `  s.listen = () => {\n` +
    `    fs.appendFileSync(${JSON.stringify(failListenCountFile)}, '1\\n')\n` +
    `    return Promise.reject(new Error('SIMULATED_LISTEN_FAIL'))\n` +
    `  }\n` +
    `  return s\n` +
    `}\n`
  )
  const failListenSrv = spawnManaged(
    process.execPath,
    ['--import', failListenHook, SERVER_MJS, '--state', failListenDir, '--bootstrap', bootstrapStr],
    {
      HERMES_P2P_TICKET_SOCK: mainTicketSock,
      P2P_PING_INTERVAL_MS: '300',
      P2P_PING_TIMEOUT_MS: '1000',
      P2P_LISTEN_MIN_BACKOFF_MS: '250',
      P2P_HOST: '127.0.0.1'
    }
  )
  await sleep(1400)
  const failListenCount = fs.existsSync(failListenCountFile)
    ? fs.readFileSync(failListenCountFile, 'utf8').split('\n').filter(Boolean).length
    : 0
  ok(failListenCount >= 1 && failListenCount <= 6 && failListenSrv.proc.exitCode === null,
    `persistent listen() rejection with reachable bootstrap backs off cleanly (${failListenCount} attempts in 1.4s, no hot loop)`)

  // 19. Non-loopback hello api_origin refused
  const nonLoopDir = path.join(tmp, 'nonloop-state')
  spawnSync(process.execPath, [CLI_MJS, '--state', nonLoopDir, 'key'], { encoding: 'utf8' })
  const nlCtrl = path.join(tmp, 'nl-ctrl.json')
  const nlHermes = path.join(tmp, 'nl-hermes.mjs')
  fs.writeFileSync(nlCtrl, JSON.stringify({ mode: 'ok', apiOrigin: 'http://192.168.1.99:9119', instanceId: 'nl' }))
  makeFakeHermesScript(nlHermes, nlCtrl, path.join(tmp, 'nl-t.jsonl'), path.join(tmp, 'nl-m.jsonl'))
  const nlTicketSock = path.join(tmp, 'nl-tickets.sock')
  await startTicketRelay(nlTicketSock, nlHermes)
  const nlSrv = spawnManaged(process.execPath, [SERVER_MJS, '--state', nonLoopDir, '--bootstrap', bootstrapStr], {
    HERMES_P2P_TICKET_SOCK: nlTicketSock,
    P2P_PING_TIMEOUT_MS: '1000',
    P2P_TICKETER_MIN_BACKOFF_MS: '2000',
    P2P_HOST: '127.0.0.1'
  })
  const nlSt = await waitFor(() => {
    const p = path.join(nonLoopDir, 'status.json')
    if (!fs.existsSync(p)) return false
    const st = JSON.parse(fs.readFileSync(p, 'utf8'))
    return st.tickets === 'error' && String(st.last_error || '').includes('non-loopback') ? st : false
  }, 6000)
  ok(Boolean(nlSt) && nlSrv.proc.exitCode === null, 'non-loopback ticketer hello api_origin refused')

  // 20. Unsupported tickets protocol -> status.tickets === 'unsupported'
  const unsupDir = path.join(tmp, 'unsup-state')
  spawnSync(process.execPath, [CLI_MJS, '--state', unsupDir, 'key'], { encoding: 'utf8' })
  const usCtrl = path.join(tmp, 'us-ctrl.json')
  const usHermes = path.join(tmp, 'us-hermes.mjs')
  fs.writeFileSync(usCtrl, JSON.stringify({ mode: 'bad_proto', apiOrigin: `http://127.0.0.1:${gw1.port}` }))
  makeFakeHermesScript(usHermes, usCtrl, path.join(tmp, 'us-t.jsonl'), path.join(tmp, 'us-m.jsonl'))
  const usTicketSock = path.join(tmp, 'us-tickets.sock')
  await startTicketRelay(usTicketSock, usHermes)
  spawnManaged(process.execPath, [SERVER_MJS, '--state', unsupDir, '--bootstrap', bootstrapStr], {
    HERMES_P2P_TICKET_SOCK: usTicketSock,
    P2P_PING_TIMEOUT_MS: '1000',
    P2P_HOST: '127.0.0.1'
  })
  const usSt = await waitFor(() => {
    const p = path.join(unsupDir, 'status.json')
    if (!fs.existsSync(p)) return false
    const st = JSON.parse(fs.readFileSync(p, 'utf8'))
    return st.tickets === 'unsupported' ? st : false
  }, 6000)
  ok(Boolean(usSt), 'protocol != 1 sets status.tickets = unsupported')

  // Round 7 Finding #3: mintWithSingleRetry honours retryable === false (unspawnable hermes binary
  // fails fast with 503 without retrying once).
  const noBinDir = path.join(tmp, 'nobin-state')
  const noBinPubHex = spawnSync(process.execPath, [CLI_MJS, '--state', noBinDir, 'key'], { encoding: 'utf8' }).stdout.trim()
  const noBinPubBuf = b4a.from(noBinPubHex, 'hex')
  spawnSync(process.execPath, [CLI_MJS, '--state', noBinDir, 'pair', pairedHex, 'nobin-cli'], { encoding: 'utf8' })
  const noBinTicketSock = path.join(tmp, 'nobin-tickets.sock')
  await startTicketRelay(noBinTicketSock, path.join(tmp, 'nonexistent-hermes-bin'))
  const noBinSrv = spawnManaged(process.execPath, [SERVER_MJS, '--state', noBinDir, '--bootstrap', bootstrapStr], {
    HERMES_P2P_TICKET_SOCK: noBinTicketSock,
    P2P_PING_TIMEOUT_MS: '1000',
    P2P_TICKETER_MIN_BACKOFF_MS: '60000',
    P2P_HOST: '127.0.0.1'
  })
  const noBinStatusPath = path.join(noBinDir, 'status.json')
  await waitFor(() => {
    if (!fs.existsSync(noBinStatusPath)) return false
    const st = JSON.parse(fs.readFileSync(noBinStatusPath, 'utf8'))
    return st.dht === 'ok' && st.announced === true && st.tickets === 'error'
  }, 10000)
  const noBinT0 = Date.now()
  const rNoBin = await httpOverStream(
    clientDht, noBinPubBuf, pairedKp,
    'GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n'
  )
  const noBinMs = Date.now() - noBinT0
  const sawTicketer2 = await waitFor(() => noBinSrv.logs().includes('ticketer[#2]'), 2000)
  const noBinLogs = noBinSrv.logs()
  ok(
    rNoBin.status === 503 && noBinMs < 1500 && Boolean(sawTicketer2) &&
    !noBinLogs.includes('retrying once') && !noBinLogs.includes('ticketer[#3]'),
    `unspawnable hermes binary fails fast with 503 (${noBinMs}ms) without retrying (retryable=false)`
  )

  // 20b. D12(c) loopback watchdog exits non-zero when api_origin stays unreachable
  const wdDir = path.join(tmp, 'wd-state')
  spawnSync(process.execPath, [CLI_MJS, '--state', wdDir, 'key'], { encoding: 'utf8' })
  const deadSrv = net.createServer()
  await new Promise(r => deadSrv.listen(0, '127.0.0.1', r))
  const deadPort = deadSrv.address().port
  await new Promise(r => deadSrv.close(r))
  const wdCtrl = path.join(tmp, 'wd-ctrl.json')
  const wdHermes = path.join(tmp, 'wd-hermes.mjs')
  fs.writeFileSync(wdCtrl, JSON.stringify({ mode: 'ok', apiOrigin: `http://127.0.0.1:${deadPort}`, instanceId: 'wd' }))
  makeFakeHermesScript(wdHermes, wdCtrl, path.join(tmp, 'wd-t.jsonl'), path.join(tmp, 'wd-m.jsonl'))
  const wdTicketSock = path.join(tmp, 'wd-tickets.sock')
  await startTicketRelay(wdTicketSock, wdHermes)
  const wdSrv = spawnManaged(process.execPath, [SERVER_MJS, '--state', wdDir, '--bootstrap', bootstrapStr], {
    HERMES_P2P_TICKET_SOCK: wdTicketSock,
    P2P_WATCHDOG_SECS: '2',
    P2P_TICKETER_MIN_BACKOFF_MS: '100',
    P2P_HOST: '127.0.0.1'
  })
  const wdCode = await new Promise(resolve => {
    const t = setTimeout(() => resolve(null), 6000)
    wdSrv.proc.once('exit', code => { clearTimeout(t); resolve(code) })
  })
  ok(wdCode === 1 && wdSrv.logs().includes('loopback to api_origin unreachable'),
    'loopback watchdog exits non-zero (1) when api_origin stays unreachable')

  // 21. No ticket, seed, or client header secret values in sidecar logs
  const mainLogs = srv.logs()
  const allTickets = ticketStore.allIssued().map(r => r.ticket)
  const leakedTicket = allTickets.some(tk => mainLogs.includes(tk))
  const leakedSecret = [
    serverSeedHex,
    'forged-ticket-secret-xyz',
    'forged-session-secret-xyz',
    'forged-auth-secret-xyz',
    'forged-cookie-secret-xyz',
    'client-secret-tok'
  ].some(s => mainLogs.includes(s))
  ok(!leakedTicket && allTickets.length > 0, `no minted ticket in sidecar logs (checked ${allTickets.length} tickets)`)
  ok(!leakedSecret, 'no seed or client header/query secret in sidecar logs')

  // 22. Invite-code pairing, redemption, rate limits, races, expiry, revocation, restart persistence & leak scan
  console.log('\n== invite v1 protocol, redemption, rate limits, concurrency, expiry, revocation & restart')
  const vecStats = verifyInviteVectors()
  ok(vecStats.valid >= 3 && vecStats.decodeOnlyValid >= 2 && vecStats.invalid >= 15,
    `invite.mjs golden vectors verified (${vecStats.valid} valid, ${vecStats.decodeOnlyValid} decode-only, ${vecStats.invalid} invalid)`)

  const invStateDir = path.join(tmp, 'inv-e2e-state')
  const invPubHex = spawnSync(process.execPath, [CLI_MJS, '--state', invStateDir, 'key'], { encoding: 'utf8' }).stdout.trim()
  const invPubBuf = b4a.from(invPubHex, 'hex')
  const invServerSeedHex = fs.readFileSync(path.join(invStateDir, 'server.seed'), 'utf8').trim()
  const invStatusPath = path.join(invStateDir, 'status.json')

  function startInviteServer () {
    return spawnManaged(process.execPath, [SERVER_MJS, '--state', invStateDir, '--bootstrap', bootstrapStr], {
      HERMES_P2P_TICKET_SOCK: mainTicketSock,
      P2P_HOST: '127.0.0.1',
      P2P_ALLOW_POLL_MS: '250',
      P2P_PING_INTERVAL_MS: '1000',
      P2P_INVITE_PEER_BURST: '3',
      P2P_INVITE_GLOBAL_BURST: '25',
      P2P_INVITE_RATE_WINDOW_MS: '60000',
      P2P_INVITE_DEADLINE_MS: '800'
    })
  }

  function redeemOverDht (listenerPkBuf, deviceKp, rawPayload, timeoutMs = 5000) {
    return new Promise(resolve => {
      const stream = clientDht.connect(listenerPkBuf, { keyPair: deviceKp })
      const chunks = []
      let opened = false
      let errored = false
      let settled = false
      const done = (timedOut) => {
        if (settled) return
        settled = true
        clearTimeout(timer)
        const text = Buffer.concat(chunks).toString('utf8')
        const line = text.split('\n')[0] || ''
        let json = null
        try { if (line) json = JSON.parse(line) } catch {}
        resolve({ opened, errored, timedOut, text, line, json })
      }
      const timer = setTimeout(() => { try { stream.destroy() } catch {}; done(true) }, timeoutMs)
      stream.on('open', () => {
        opened = true
        if (rawPayload !== null && rawPayload !== undefined) {
          stream.write(rawPayload)
        }
      })
      stream.on('data', c => chunks.push(c))
      stream.on('error', () => { errored = true })
      stream.on('close', () => done(false))
    })
  }

  async function expectMainRejected (deviceKp) {
    try {
      await httpOverStream(
        clientDht, invPubBuf, deviceKp,
        'GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n',
        3000
      )
      return false
    } catch {
      return true
    }
  }

  let invSrv = startInviteServer()
  await waitFor(() => {
    if (!fs.existsSync(invStatusPath)) return false
    const st = JSON.parse(fs.readFileSync(invStatusPath, 'utf8'))
    return st.dht === 'ok' && st.announced === true && st.tickets === 'ok'
  }, 10000)

  const inviteSecretsToScan = [invServerSeedHex]

  // 22a. Create invite #1 via src/cli.mjs; verify status.json + list show listening=true
  const inv1Cli = await runCmd(process.execPath, [
    CLI_MJS, '--state', invStateDir, 'invite', '--label', 'inv-phone', '--ttl', '10m', '--bootstrap', bootstrapStr
  ])
  const inv1Code = inv1Cli.stdout.trim()
  const inv1 = decodeInvite(inv1Code)
  inviteSecretsToScan.push(inv1Code, inv1.tB64u, inv1.t.toString('hex'), inv1.authB64u, inv1.authHex, inv1.listenerSeedHex)
  ok(inv1Cli.status === 0 && inv1.s === invPubHex, 'created invite #1 via src/cli.mjs and decoded with invite.mjs')

  const inv1Listening = await waitFor(() => {
    const st = JSON.parse(fs.readFileSync(invStatusPath, 'utf8'))
    return Array.isArray(st.pending_invites) && st.pending_invites.some(p => p.id === inv1.id && p.listening === true)
  }, 6000)
  ok(Boolean(inv1Listening), 'sidecar started invite #1 listener and reported listening=true in status.json')

  const listPendingCli = await runCmd(process.execPath, [CLI_MJS, '--state', invStateDir, 'list', '--json'])
  const listPendingDoc = JSON.parse(listPendingCli.stdout)
  ok(
    listPendingCli.status === 0 &&
    listPendingDoc.pending_invites.some(p => p.id === inv1.id && p.label === 'inv-phone' && p.listening === true),
    'src/cli.mjs list --json shows pending invite with listening=true'
  )

  // 22b. Bad wire inputs + wrong secret rate-limited (NOT burned!)
  const badWireKp = DHT.keyPair(crypto.randomBytes(32))
  const dupKeyRes = await redeemOverDht(
    inv1.listenerPublicKey, badWireKp,
    `{"v":1,"v":1,"s":"${invPubHex}","auth":"${inv1.authB64u}"}\n`
  )
  ok(dupKeyRes.json?.ok === false && dupKeyRes.json?.error === 'bad_request',
    'invite listener rejects duplicate-key JSON with bad_request')

  const wrongSrvRes = await redeemOverDht(
    inv1.listenerPublicKey, badWireKp,
    JSON.stringify({ v: 1, s: '00'.repeat(32), auth: inv1.authB64u }) + '\n'
  )
  ok(wrongSrvRes.json?.ok === false && wrongSrvRes.json?.error === 'invalid',
    'invite listener rejects wrong server key s with invalid')

  const badWireKp2 = DHT.keyPair(crypto.randomBytes(32))
  const overRes = await redeemOverDht(inv1.listenerPublicKey, badWireKp2, 'A'.repeat(1500) + '\n')
  ok(!overRes.timedOut && overRes.json === null, 'invite listener destroys >1 KiB payload without burning')

  const trailRes = await redeemOverDht(
    inv1.listenerPublicKey, badWireKp2,
    JSON.stringify({ v: 1, s: invPubHex, auth: inv1.authB64u }) + '\nextra'
  )
  ok(!trailRes.timedOut && trailRes.json === null, 'invite listener destroys trailing data after newline without burning')

  const silentRedeemRes = await redeemOverDht(inv1.listenerPublicKey, badWireKp2, null, 3000)
  ok(!silentRedeemRes.timedOut && silentRedeemRes.json === null, 'invite listener enforces deadline timeout without burning')

  // Attacker with fresh keypair sends wrong auth 3 times (burst=3) -> 3x invalid, 4th -> busy!
  const attackerKp = DHT.keyPair(crypto.randomBytes(32))
  const wrongAuth = Buffer.alloc(32, 0x77).toString('base64url')
  const wrongMsg = JSON.stringify({ v: 1, s: invPubHex, auth: wrongAuth }) + '\n'
  const badAttempts = []
  for (let i = 0; i < 4; i++) {
    badAttempts.push(await redeemOverDht(inv1.listenerPublicKey, attackerKp, wrongMsg))
  }
  ok(
    badAttempts[0].json?.error === 'invalid' &&
    badAttempts[1].json?.error === 'invalid' &&
    badAttempts[2].json?.error === 'invalid' &&
    badAttempts[3].json?.error === 'busy',
    `wrong secret rate-limited per peer (3x invalid, 4th=${badAttempts[3].json?.error}) without burning invite`
  )

  // 22c. Legitimate device redeems invite #1 -> IMMEDIATE main-server REST + WS access (zero sleep!)
  const invDevKp = DHT.keyPair(crypto.randomBytes(32))
  const invDevHex = b4a.toString(invDevKp.publicKey, 'hex')
  const okRedeem = await redeemOverDht(
    inv1.listenerPublicKey, invDevKp,
    JSON.stringify({ v: 1, s: invPubHex, auth: inv1.authB64u }) + '\n'
  )
  ok(okRedeem.json?.ok === true && okRedeem.json?.label === 'inv-phone',
    'legitimate device redeems invite #1 after attacker rate-limit and receives {ok:true, label}')

  // Immediately dial main server REST + WS with ZERO sleep!
  const immRest = await httpOverStream(
    clientDht, invPubBuf, invDevKp,
    'GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n'
  )
  ok(immRest.status === 200 && JSON.parse(immRest.body).ok === true,
    'redeemed device gets IMMEDIATE main-server REST 200 OK (no poll wait)')

  const liveInvWs = await wsOverStream(clientDht, invPubBuf, invDevKp, '/api/ws', {
    'Sec-WebSocket-Protocol': 'hermes-gateway-v1'
  })
  ok(liveInvWs.status === 101, 'redeemed device gets IMMEDIATE main-server WS 101 Switching Protocols')

  const redFile1 = path.join(invStateDir, 'redeemed', `${inv1.id}.json`)
  const invFile1 = path.join(invStateDir, 'invites', `${inv1.id}.json`)
  ok(
    fs.existsSync(redFile1) &&
    (fs.statSync(redFile1).mode & 0o777) === 0o600 &&
    !fs.existsSync(invFile1),
    'redeemed/<id>.json persisted atomically (0600) and invites/<id>.json cleaned up'
  )

  // 22d. Replay fails (invite listener closed / cannot reuse)
  const replayKp = DHT.keyPair(crypto.randomBytes(32))
  const replayRes = await redeemOverDht(
    inv1.listenerPublicKey, replayKp,
    JSON.stringify({ v: 1, s: invPubHex, auth: inv1.authB64u }) + '\n',
    2500
  )
  ok(replayRes.json?.ok !== true && await expectMainRejected(replayKp),
    'replay of redeemed invite fails and replay device is rejected on main server')

  // 22e. Concurrent redemption: 3 devices race simultaneously -> exactly ONE wins!
  const inv2Cli = await runCmd(process.execPath, [
    CLI_MJS, '--state', invStateDir, 'invite', '--label', 'race-dev', '--ttl', '10m', '--bootstrap', bootstrapStr
  ])
  const inv2Code = inv2Cli.stdout.trim()
  const inv2 = decodeInvite(inv2Code)
  inviteSecretsToScan.push(inv2Code, inv2.tB64u, inv2.t.toString('hex'), inv2.authB64u, inv2.authHex, inv2.listenerSeedHex)
  await waitFor(() => {
    const st = JSON.parse(fs.readFileSync(invStatusPath, 'utf8'))
    return Array.isArray(st.pending_invites) && st.pending_invites.some(p => p.id === inv2.id && p.listening === true)
  }, 6000)

  const raceKps = [
    DHT.keyPair(crypto.randomBytes(32)),
    DHT.keyPair(crypto.randomBytes(32)),
    DHT.keyPair(crypto.randomBytes(32))
  ]
  const inv2Req = JSON.stringify({ v: 1, s: invPubHex, auth: inv2.authB64u }) + '\n'
  const raceResults = await Promise.all(raceKps.map(kp => redeemOverDht(inv2.listenerPublicKey, kp, inv2Req)))
  const raceWinners = raceResults.map((r, idx) => ({ r, idx })).filter(x => x.r.json?.ok === true)
  const raceLosers = raceResults.map((r, idx) => ({ r, idx })).filter(x => x.r.json?.ok !== true)
  ok(raceWinners.length === 1 && raceLosers.length === 2,
    `concurrent 3-way redemption: exactly 1 winner (${raceWinners.length}/3), 2 losers`)
  const raceWinnerKp = raceKps[raceWinners[0].idx]
  const raceWinnerRest = await httpOverStream(
    clientDht, invPubBuf, raceWinnerKp,
    'GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n'
  )
  const losersRejected = (await Promise.all(raceLosers.map(x => expectMainRejected(raceKps[x.idx])))).every(Boolean)
  ok(raceWinnerRest.status === 200 && losersRejected,
    'concurrent redemption winner has main-server access while all losers are rejected')

  // 22f. Expiry: short TTL (2s) invite expires and cannot be redeemed
  const inv3Cli = await runCmd(process.execPath, [
    CLI_MJS, '--state', invStateDir, 'invite', '--label', 'short-ttl', '--ttl', '2s', '--bootstrap', bootstrapStr
  ])
  const inv3Code = inv3Cli.stdout.trim()
  const inv3 = decodeInvite(inv3Code)
  inviteSecretsToScan.push(inv3Code, inv3.tB64u, inv3.t.toString('hex'), inv3.authB64u, inv3.authHex, inv3.listenerSeedHex)
  await waitFor(() => {
    const st = JSON.parse(fs.readFileSync(invStatusPath, 'utf8'))
    return Array.isArray(st.pending_invites) && st.pending_invites.some(p => p.id === inv3.id && p.listening === true)
  }, 6000)
  // Wait past expiry + poll tick
  await waitFor(() => {
    const st = JSON.parse(fs.readFileSync(invStatusPath, 'utf8'))
    return Math.floor(Date.now() / 1000) > inv3.e &&
      Array.isArray(st.pending_invites) && !st.pending_invites.some(p => p.id === inv3.id)
  }, 6000)
  const expKp = DHT.keyPair(crypto.randomBytes(32))
  const expRes = await redeemOverDht(
    inv3.listenerPublicKey, expKp,
    JSON.stringify({ v: 1, s: invPubHex, auth: inv3.authB64u }) + '\n',
    2500
  )
  ok(
    expRes.json?.ok !== true &&
    !fs.existsSync(path.join(invStateDir, 'redeemed', `${inv3.id}.json`)) &&
    await expectMainRejected(expKp),
    'expired invite closes listener and cannot be redeemed'
  )

  // 22g. Pending invite-revoke closes listener, acks, and blocks redemption
  const inv4Cli = await runCmd(process.execPath, [
    CLI_MJS, '--state', invStateDir, 'invite', '--label', 'to-revoke', '--ttl', '10m', '--bootstrap', bootstrapStr
  ])
  const inv4Code = inv4Cli.stdout.trim()
  const inv4 = decodeInvite(inv4Code)
  inviteSecretsToScan.push(inv4Code, inv4.tB64u, inv4.t.toString('hex'), inv4.authB64u, inv4.authHex, inv4.listenerSeedHex)
  await waitFor(() => {
    const st = JSON.parse(fs.readFileSync(invStatusPath, 'utf8'))
    return Array.isArray(st.pending_invites) && st.pending_invites.some(p => p.id === inv4.id && p.listening === true)
  }, 6000)
  const revPendingCli = await runCmd(process.execPath, [CLI_MJS, '--state', invStateDir, 'invite-revoke', inv4.id, '--wait', '4'])
  const revPendingKp = DHT.keyPair(crypto.randomBytes(32))
  const revPendingDial = await redeemOverDht(
    inv4.listenerPublicKey, revPendingKp,
    JSON.stringify({ v: 1, s: invPubHex, auth: inv4.authB64u }) + '\n',
    2500
  )
  ok(
    revPendingCli.status === 0 &&
    revPendingCli.stdout.includes('listener closed') &&
    revPendingDial.json?.ok !== true &&
    await expectMainRejected(revPendingKp),
    'invite-revoke of pending invite closes listener with ack and prevents redemption'
  )

  // 22h. unpair of redeemed device closes live WS within bound, updates revoked_sha, keeps immutable redeemed record; pair unrevokes
  let invWsClosedAt = null
  liveInvWs.stream.on('close', () => { invWsClosedAt = Date.now() })
  const unpInvStart = Date.now()
  const unpInvCli = await runCmd(process.execPath, [CLI_MJS, '--state', invStateDir, 'unpair', 'inv-phone', '--wait', '4'])
  await waitFor(() => invWsClosedAt !== null, 4000)
  ok(
    unpInvCli.status === 0 &&
    unpInvCli.stdout.includes('revoked') &&
    invWsClosedAt !== null && (invWsClosedAt - unpInvStart) < 4000 &&
    fs.existsSync(redFile1) &&
    await expectMainRejected(invDevKp),
    `unpair of redeemed device closes live WS (${invWsClosedAt ? invWsClosedAt - unpInvStart : 'never'}ms), acks revoked_sha, keeps immutable redeemed record`
  )

  // Re-pair via manual pair <key> removes from revoked.txt and restores access
  const rePairCli = await runCmd(process.execPath, [CLI_MJS, '--state', invStateDir, 'pair', invDevHex, 'inv-phone-restored'])
  await waitFor(() => {
    const st = JSON.parse(fs.readFileSync(invStatusPath, 'utf8'))
    return st.paired === 2
  }, 4000)
  const rePairRest = await httpOverStream(
    clientDht, invPubBuf, invDevKp,
    'GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n'
  )
  ok(rePairCli.status === 0 && rePairRest.status === 200,
    'pair <key> removes device from revoked.txt and restores main-server access')

  // 22i. invite-revoke of ALREADY-REDEEMED invite #2 reports it, revokes device key, and closes its live WS!
  const raceWinnerWs = await wsOverStream(clientDht, invPubBuf, raceWinnerKp, '/api/ws', {
    'Sec-WebSocket-Protocol': 'hermes-gateway-v1'
  })
  ok(raceWinnerWs.status === 101, 'opened live WS for raceWinnerKp before invite-revoke')
  let raceWsClosedAt = null
  raceWinnerWs.stream.on('close', () => { raceWsClosedAt = Date.now() })
  const irRedCli = await runCmd(process.execPath, [CLI_MJS, '--state', invStateDir, 'invite-revoke', inv2.id, '--wait', '4'])
  await waitFor(() => raceWsClosedAt !== null, 4000)
  ok(
    irRedCli.status === 0 &&
    irRedCli.stdout.includes('already redeemed') &&
    irRedCli.stdout.includes('revoked device key') &&
    raceWsClosedAt !== null &&
    await expectMainRejected(raceWinnerKp),
    'invite-revoke on already-redeemed invite revokes device key and closes its live WS'
  )

  // 22j. Restart persistence (redeemed+unrevoked device stays allowed, revoked device stays denied,
  //      and re-planting an already-redeemed invite file is ignored & cleaned up!)
  const invSrvLogs1 = invSrv.logs()
  invSrv.proc.kill('SIGTERM')
  await waitFor(() => invSrv.proc.exitCode !== null, 5000)

  // Re-plant a copy of invites/<inv1.id>.json to simulate crash/backup replay across restart
  const replantedPath = path.join(invStateDir, 'invites', `${inv1.id}.json`)
  fs.writeFileSync(replantedPath, JSON.stringify({
    version: 1,
    id: inv1.id,
    listener_seed: inv1.listenerSeedHex,
    listener_public_key: inv1.listenerPublicKeyHex,
    auth_sha256: inv1.authSha256,
    label: 'replanted',
    created_at: Math.floor(Date.now() / 1000),
    expires_at: Math.floor(Date.now() / 1000) + 600
  }) + '\n', { mode: 0o600 })
  fs.chmodSync(replantedPath, 0o600)

  const invSrv2 = startInviteServer()
  await waitFor(() => {
    if (!fs.existsSync(invStatusPath)) return false
    const st = JSON.parse(fs.readFileSync(invStatusPath, 'utf8'))
    return st.pid === invSrv2.proc.pid && st.dht === 'ok' && st.announced === true && st.tickets === 'ok'
  }, 10000)
  const postRestartRest = await httpOverStream(
    clientDht, invPubBuf, invDevKp,
    'GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n'
  )
  const postRestartRevokedDenied = await expectMainRejected(raceWinnerKp)
  const replantedCleaned = await waitFor(() => !fs.existsSync(replantedPath), 3000)
  ok(
    postRestartRest.status === 200 && postRestartRevokedDenied && Boolean(replantedCleaned),
    'restart persistence: allowed stays allowed, revoked stays denied, single-use redeemed/<id>.json blocks replanted invite'
  )

  // 22k. Fail-closed on corrupt revoked.txt and corrupt redeemed/
  const invRevFile = path.join(invStateDir, 'revoked.txt')
  const savedRevBytes = fs.readFileSync(invRevFile)
  try {
    fs.writeFileSync(invRevFile, 'corrupt-line-not-hex\n', { mode: 0o600 })
    const revFailClosed = await waitFor(() => {
      const st = JSON.parse(fs.readFileSync(invStatusPath, 'utf8'))
      return st.revoked_sha === null && st.paired === 0
    }, 4000)
    ok(Boolean(revFailClosed) && await expectMainRejected(invDevKp),
      'corrupt revoked.txt fails closed (revoked_sha=null, paired=0, denies paired device)')
  } finally {
    fs.writeFileSync(invRevFile, savedRevBytes, { mode: 0o600 })
  }
  await waitFor(() => JSON.parse(fs.readFileSync(invStatusPath, 'utf8')).paired === 1, 4000)

  const corruptRedFile = path.join(invStateDir, 'redeemed', `${'ff'.repeat(16)}.json`)
  try {
    fs.writeFileSync(corruptRedFile, '{corrupt json', { mode: 0o600 })
    const redFailClosed = await waitFor(() => {
      const st = JSON.parse(fs.readFileSync(invStatusPath, 'utf8'))
      return st.redeemed_sha === null && st.paired === 0
    }, 4000)
    ok(Boolean(redFailClosed) && await expectMainRejected(invDevKp),
      'corrupt redeemed/<id>.json fails closed (redeemed_sha=null, paired=0, denies paired device)')
  } finally {
    try { fs.unlinkSync(corruptRedFile) } catch {}
  }
  await waitFor(() => JSON.parse(fs.readFileSync(invStatusPath, 'utf8')).paired === 1, 4000)

  // 22l. Leak scan across all invite sidecar logs & status.json
  const allInvLogsAndStatus = invSrvLogs1 + '\n' + invSrv2.logs() + '\n' + fs.readFileSync(invStatusPath, 'utf8')
  const leakedInvSecret = inviteSecretsToScan.find(sec => allInvLogsAndStatus.includes(sec))
  ok(!leakedInvSecret, `no invite code, t, auth, listener_seed, or server.seed in invite sidecar logs or status.json`)

  // 22m. Round-1 review regressions: Findings 1, 2, 3, 4, 10
  console.log('\n== Round-1 review regressions (blind-relay flush, fresh auth gate, stranger DoS, parsing parity & log dedup)')

  // Finding 4 (JS side): validateLabel rejects line-separators & non-printables; readRevoked LF-only + BOM fail-closed
  const badJsLabels = ['a\u2028b', 'a\u2029b', 'a\u200bb', 'a\u202eb', 'a\u00a0b', '\ufeffa', 'a\ud800b']
  const allBadLabelsThrew = badJsLabels.every(lbl => {
    try { validateLabel(lbl); return false } catch { return true }
  })
  const f4Dir = path.join(tmp, 'f4-rev-check')
  fs.mkdirSync(f4Dir, { mode: 0o700 })
  const f4Key = 'ab'.repeat(32)
  fs.writeFileSync(path.join(f4Dir, 'revoked.txt'), `${f4Key}  # a\u2028b\u2029c\n`, { mode: 0o600 })
  const f4RevU2028 = readRevoked(f4Dir)
  fs.writeFileSync(path.join(f4Dir, 'revoked.txt'), Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from('# Revoked\n')]), { mode: 0o600 })
  const f4RevBomComment = readRevoked(f4Dir)
  ok(
    allBadLabelsThrew && f4RevU2028.ok && f4RevU2028.keys.has(f4Key) && !f4RevBomComment.ok,
    'Finding 4/6 (JS): validateLabel rejects forbidden Unicode chars; readRevoked cuts at first # and fails closed on BOM'
  )

  // Finding 3: Stranger DoS (25+ bad attempts from fresh keys + held silent idle streams) cannot block legitimate redemption
  const f3Cli = await runCmd(process.execPath, [
    CLI_MJS, '--state', invStateDir, 'invite', '--label', 'dos-survivor', '--ttl', '10m', '--bootstrap', bootstrapStr
  ])
  const f3Code = f3Cli.stdout.trim()
  const f3 = decodeInvite(f3Code)
  await waitFor(() => {
    const st = JSON.parse(fs.readFileSync(invStatusPath, 'utf8'))
    return Array.isArray(st.pending_invites) && st.pending_invites.some(p => p.id === f3.id && p.listening === true)
  }, 6000)

  const f3BadPayload = JSON.stringify({ v: 1, s: invPubHex, auth: Buffer.alloc(32, 0x55).toString('base64url') }) + '\n'
  let f3SawInvalid = 0
  let f3SawBusy = 0
  for (let i = 0; i < 28; i++) {
    const freshAttacker = DHT.keyPair(crypto.randomBytes(32))
    const r = await redeemOverDht(f3.listenerPublicKey, freshAttacker, f3BadPayload)
    if (r.json?.error === 'invalid') f3SawInvalid++
    else if (r.json?.error === 'busy') f3SawBusy++
  }
  // Also hold 6 silent idle streams open (> INVITE_MAX_CONCURRENT=4) simultaneously
  const idleHolders = []
  for (let i = 0; i < 6; i++) {
    const s = clientDht.connect(f3.listenerPublicKey, { keyPair: DHT.keyPair(crypto.randomBytes(32)) })
    s.on('error', () => {})
    idleHolders.push(s)
  }
  await sleep(150)
  const f3LegitKp = DHT.keyPair(crypto.randomBytes(32))
  const f3LegitRes = await redeemOverDht(
    f3.listenerPublicKey, f3LegitKp,
    JSON.stringify({ v: 1, s: invPubHex, auth: f3.authB64u }) + '\n'
  )
  for (const s of idleHolders) { try { s.destroy() } catch {} }
  const f3LegitRest = f3LegitRes.json?.ok === true
    ? await httpOverStream(
      clientDht, invPubBuf, f3LegitKp,
      'GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n'
    )
    : { status: 0 }
  ok(
    f3SawInvalid >= 1 && f3SawBusy >= 1 &&
    f3LegitRes.json?.ok === true && f3LegitRes.json?.label === 'dos-survivor' &&
    f3LegitRest.status === 200,
    `Finding 3: after ${f3SawInvalid} invalid + ${f3SawBusy} rate-limited bad attempts from fresh keys and 6 idle streams, legitimate device still redeems ok + REST 200`
  )

  // Finding 2 (c) & 2 (b, poll-tick): corrupt redeemed/ must NOT start listeners for already-redeemed crash-leftovers
  // and must close existing invite listeners; missing allow.txt must close invite listeners and recover cleanly
  const f2cCli = await runCmd(process.execPath, [
    CLI_MJS, '--state', invStateDir, 'invite', '--label', 'f2c-pending', '--ttl', '10m', '--bootstrap', bootstrapStr
  ])
  const f2c = decodeInvite(f2cCli.stdout.trim())
  await waitFor(() => {
    const st = JSON.parse(fs.readFileSync(invStatusPath, 'utf8'))
    return Array.isArray(st.pending_invites) && st.pending_invites.some(p => p.id === f2c.id && p.listening === true)
  }, 6000)

  const f2cLeftoverPath = path.join(invStateDir, 'invites', `${inv1.id}.json`)
  const f2cCorruptRed = path.join(invStateDir, 'redeemed', `${'ee'.repeat(16)}.json`)
  try {
    fs.writeFileSync(f2cLeftoverPath, JSON.stringify({
      version: 1,
      id: inv1.id,
      listener_seed: inv1.listenerSeedHex,
      listener_public_key: inv1.listenerPublicKeyHex,
      auth_sha256: inv1.authSha256,
      label: 'leftover-under-corrupt',
      created_at: Math.floor(Date.now() / 1000),
      expires_at: Math.floor(Date.now() / 1000) + 600
    }) + '\n', { mode: 0o600 })
    fs.chmodSync(f2cLeftoverPath, 0o600)
    fs.writeFileSync(f2cCorruptRed, '{corrupt redeemed', { mode: 0o600 })
    fs.chmodSync(f2cCorruptRed, 0o600)

    const closedOnCorrupt = await waitFor(() => {
      const st = JSON.parse(fs.readFileSync(invStatusPath, 'utf8'))
      return st.redeemed_sha === null && Array.isArray(st.pending_invites) && st.pending_invites.length === 0
    }, 4000)
    await sleep(600) // ~2 poll ticks while corrupt: must NOT start listener for inv1 or f2c!
    const stStillClosed = JSON.parse(fs.readFileSync(invStatusPath, 'utf8'))
    ok(
      Boolean(closedOnCorrupt) && stStillClosed.pending_invites.length === 0,
      'Finding 2c: corrupt redeemed/ closes active invite listeners and refuses to start already-redeemed leftover listener'
    )
  } finally {
    try { fs.unlinkSync(f2cCorruptRed) } catch {}
  }
  const f2cRecovered = await waitFor(() => {
    const st = JSON.parse(fs.readFileSync(invStatusPath, 'utf8'))
    return st.redeemed_sha !== null &&
      !fs.existsSync(f2cLeftoverPath) &&
      Array.isArray(st.pending_invites) && st.pending_invites.some(p => p.id === f2c.id && p.listening === true)
  }, 5000)
  ok(Boolean(f2cRecovered), 'Finding 2c: after removing corrupt redeemed file, leftover is cleaned and pending invite resumes')

  // Missing allow.txt closes invite listeners on poll tick and recovers cleanly when restored
  const invAllowFile = path.join(invStateDir, 'allow.txt')
  const savedInvAllow = fs.readFileSync(invAllowFile)
  try {
    fs.unlinkSync(invAllowFile)
    const closedOnMissingAllow = await waitFor(() => {
      const st = JSON.parse(fs.readFileSync(invStatusPath, 'utf8'))
      return st.allow_sha === null && Array.isArray(st.pending_invites) && st.pending_invites.length === 0
    }, 4000)
    ok(Boolean(closedOnMissingAllow), 'Finding 2b (poll): missing allow.txt closes invite listeners while fail-closed')
  } finally {
    fs.writeFileSync(invAllowFile, savedInvAllow, { mode: 0o600 })
    fs.chmodSync(invAllowFile, 0o600)
  }
  const f2cAfterAllowRestore = await waitFor(() => {
    const st = JSON.parse(fs.readFileSync(invStatusPath, 'utf8'))
    return st.allow_sha !== null &&
      Array.isArray(st.pending_invites) && st.pending_invites.some(p => p.id === f2c.id && p.listening === true)
  }, 5000)
  ok(Boolean(f2cAfterAllowRestore), 'Finding 2b (poll): restoring allow.txt resumes pending invite listener')

  // Finding 10: mismatched listener_public_key warning is logged once across multiple poll ticks
  const f10Id = 'a1'.repeat(16)
  const f10Path = path.join(invStateDir, 'invites', `${f10Id}.json`)
  try {
    fs.writeFileSync(f10Path, JSON.stringify({
      version: 1,
      id: f10Id,
      listener_seed: '42'.repeat(32),
      listener_public_key: '00'.repeat(32),
      auth_sha256: '33'.repeat(32),
      label: 'bad-pk',
      created_at: Math.floor(Date.now() / 1000),
      expires_at: Math.floor(Date.now() / 1000) + 600
    }) + '\n', { mode: 0o600 })
    fs.chmodSync(f10Path, 0o600)
    await sleep(950) // ~3-4 poll ticks at 250ms
    const f10Matches = (invSrv2.logs().match(new RegExp(`ignoring invite ${f10Id.slice(0, 8)}\\.\\.\\. with mismatched listener_public_key`, 'g')) || []).length
    ok(f10Matches === 1, `Finding 10: mismatched listener_public_key logged once across multiple poll ticks (count=${f10Matches})`)
  } finally {
    try { fs.unlinkSync(f10Path) } catch {}
  }

  // Finding 2 (a) & (b) inside a long poll window: synchronous auth re-read right before commit!
  const f2Dir = path.join(tmp, 'f2-longpoll-state')
  const f2PubHex = spawnSync(process.execPath, [CLI_MJS, '--state', f2Dir, 'key'], { encoding: 'utf8' }).stdout.trim()
  const f2PubBuf = b4a.from(f2PubHex, 'hex')
  const f2StatusPath = path.join(f2Dir, 'status.json')
  const f2Inv1Cli = await runCmd(process.execPath, [
    CLI_MJS, '--state', f2Dir, 'invite', '--label', 'f2-rev-window', '--ttl', '10m', '--bootstrap', bootstrapStr
  ])
  const f2Inv1 = decodeInvite(f2Inv1Cli.stdout.trim())
  const f2Inv2Cli = await runCmd(process.execPath, [
    CLI_MJS, '--state', f2Dir, 'invite', '--label', 'f2-allow-window', '--ttl', '10m', '--bootstrap', bootstrapStr
  ])
  const f2Inv2 = decodeInvite(f2Inv2Cli.stdout.trim())

  const f2Srv = spawnManaged(process.execPath, [SERVER_MJS, '--state', f2Dir, '--bootstrap', bootstrapStr], {
    HERMES_P2P_TICKET_SOCK: mainTicketSock,
    P2P_HOST: '127.0.0.1',
    P2P_ALLOW_POLL_MS: '60000',
    P2P_PING_INTERVAL_MS: '1000'
  })
  await waitFor(() => {
    if (!fs.existsSync(f2StatusPath)) return false
    const st = JSON.parse(fs.readFileSync(f2StatusPath, 'utf8'))
    return st.dht === 'ok' && st.announced === true && st.tickets === 'ok' &&
      Array.isArray(st.pending_invites) &&
      st.pending_invites.some(p => p.id === f2Inv1.id && p.listening === true) &&
      st.pending_invites.some(p => p.id === f2Inv2.id && p.listening === true)
  }, 10000)

  // 2a: Add peer to revoked.txt INSIDE the 60s poll window -> redemption returns invalid AND does NOT burn invite!
  const f2RevokedKp = DHT.keyPair(crypto.randomBytes(32))
  const f2RevokedHex = b4a.toString(f2RevokedKp.publicKey, 'hex')
  fs.writeFileSync(path.join(f2Dir, 'revoked.txt'), `# Revoked\n# rev 1\n${f2RevokedHex}  # pre-revoked\n`, { mode: 0o600 })
  fs.chmodSync(path.join(f2Dir, 'revoked.txt'), 0o600)
  const f2aBlocked = await redeemOverDht(
    f2Inv1.listenerPublicKey, f2RevokedKp,
    JSON.stringify({ v: 1, s: f2PubHex, auth: f2Inv1.authB64u }) + '\n'
  )
  const f2aNotBurned = fs.existsSync(path.join(f2Dir, 'invites', `${f2Inv1.id}.json`)) &&
    !fs.existsSync(path.join(f2Dir, 'redeemed', `${f2Inv1.id}.json`))
  const f2aGoodKp = DHT.keyPair(crypto.randomBytes(32))
  const f2aGood = await redeemOverDht(
    f2Inv1.listenerPublicKey, f2aGoodKp,
    JSON.stringify({ v: 1, s: f2PubHex, auth: f2Inv1.authB64u }) + '\n'
  )
  const f2aGoodRest = f2aGood.json?.ok === true
    ? await httpOverStream(
      clientDht, f2PubBuf, f2aGoodKp,
      'GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n'
    )
    : { status: 0 }
  ok(
    f2aBlocked.json?.ok === false && f2aBlocked.json?.error === 'invalid' &&
    f2aNotBurned && f2aGood.json?.ok === true && f2aGoodRest.status === 200,
    `Finding 2a: revoked.txt edit inside 60s poll window rejects revoked peer (err=${f2aBlocked.json?.error}) without burning invite; clean peer still redeems ok`
  )

  // 2b: Delete allow.txt INSIDE the 60s poll window -> redemption returns busy AND does NOT burn invite!
  const f2AllowPath = path.join(f2Dir, 'allow.txt')
  const savedF2Allow = fs.readFileSync(f2AllowPath)
  fs.unlinkSync(f2AllowPath)
  const f2bPeerKp = DHT.keyPair(crypto.randomBytes(32))
  const f2bBlocked = await redeemOverDht(
    f2Inv2.listenerPublicKey, f2bPeerKp,
    JSON.stringify({ v: 1, s: f2PubHex, auth: f2Inv2.authB64u }) + '\n'
  )
  const f2bNotBurned = fs.existsSync(path.join(f2Dir, 'invites', `${f2Inv2.id}.json`)) &&
    !fs.existsSync(path.join(f2Dir, 'redeemed', `${f2Inv2.id}.json`))
  // Restore allow.txt -> same invite can now redeem cleanly and immediately access main server!
  fs.writeFileSync(f2AllowPath, savedF2Allow, { mode: 0o600 })
  fs.chmodSync(f2AllowPath, 0o600)
  const f2bAfter = await redeemOverDht(
    f2Inv2.listenerPublicKey, f2bPeerKp,
    JSON.stringify({ v: 1, s: f2PubHex, auth: f2Inv2.authB64u }) + '\n'
  )
  const f2bRest = f2bAfter.json?.ok === true
    ? await httpOverStream(
      clientDht, f2PubBuf, f2bPeerKp,
      'GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n'
    )
    : { status: 0 }
  ok(
    f2bBlocked.json?.ok === false && f2bBlocked.json?.error === 'busy' &&
    f2bNotBurned && f2bAfter.json?.ok === true && f2bRest.status === 200,
    `Finding 2b: missing allow.txt inside 60s poll window replies busy (err=${f2bBlocked.json?.error}) without burning invite; after restoring allow.txt, redemption + REST succeed`
  )
  f2Srv.proc.kill('SIGTERM')

  // Finding 1: Blind-relay relayed redemption preserves {ok:true}, {error:"expired"}, and {error:"used"} replies
  // (reproduces symmetric-NAT / cellular blind-relay path where hyperdht 6.37.0 immediate server.close() destroys hs.rawStream)
  const relayDht = new DHT({ bootstrap: tn.bootstrap, host: '127.0.0.1', firewalled: false })
  const relayCliDht = new DHT({ bootstrap: tn.bootstrap, host: '127.0.0.1', firewalled: true })
  let relaySrv = null
  try {
    await Promise.all([relayDht.ready(), relayCliDht.ready()])
    const blindRelay = new BlindRelay.Server({
      createStream: opts => relayDht.createRawStream({ ...opts, framed: true })
    })
    relaySrv = relayDht.createServer({ shareLocalAddress: true }, stream => {
      stream.on('error', () => {})
      const sess = blindRelay.accept(stream, { id: stream.remotePublicKey })
      sess.on('error', () => {})
    })
    await relaySrv.listen()

    // Hook server.mjs's DHT to simulate a firewalled server behind NAT (shareLocalAddress: false, firewalled: true)
    // and optionally delay listen() resolution on one target invite key until its redemption stream is flushing
    // (reproduces Round-2 Finding 2 deterministically over blind-relay).
    const relayHook = path.join(tmp, 'firewalled-dht-hook.mjs')
    const listenReadyFile = path.join(tmp, 'rel-delay-listen-ready.txt')
    fs.writeFileSync(
      relayHook,
      `import fs from 'node:fs'\n` +
      `import DHT from ${JSON.stringify(hyperdhtUrl)}\n` +
      `const delayPk = process.env.P2P_TEST_DELAY_LISTEN_PK || ''\n` +
      `const readyFile = process.env.P2P_TEST_LISTEN_READY_FILE || ''\n` +
      `const origCreateServer = DHT.prototype.createServer\n` +
      `DHT.prototype.createServer = function (opts, onconn) {\n` +
      `  if (typeof opts === 'function') { onconn = opts; opts = {} }\n` +
      `  let releaseDelayedListen = null\n` +
      `  let isDelayedTarget = false\n` +
      `  const wrappedOnConn = (stream) => {\n` +
      `    if (isDelayedTarget && releaseDelayedListen) {\n` +
      `      stream.cork()\n` +
      `      const origEnd = stream.end.bind(stream)\n` +
      `      stream.end = function (...a) {\n` +
      `        const ret = origEnd(...a)\n` +
      `        const fn = releaseDelayedListen\n` +
      `        releaseDelayedListen = null\n` +
      `        if (fn) setTimeout(fn, 5)\n` +
      `        setTimeout(() => { try { stream.uncork() } catch {} }, 40)\n` +
      `        return ret\n` +
      `      }\n` +
      `    }\n` +
      `    if (onconn) onconn(stream)\n` +
      `  }\n` +
      `  const srv = origCreateServer.call(this, { ...(opts || {}), shareLocalAddress: false }, wrappedOnConn)\n` +
      `  const origListen = srv.listen.bind(srv)\n` +
      `  srv.listen = function (kp) {\n` +
      `    const pkHex = kp?.publicKey ? Buffer.from(kp.publicKey).toString('hex') : ''\n` +
      `    if (delayPk && pkHex === delayPk) {\n` +
      `      isDelayedTarget = true\n` +
      `      return new Promise((resolve, reject) => {\n` +
      `        origListen(kp).then(() => {\n` +
      `          releaseDelayedListen = resolve\n` +
      `          if (readyFile) { try { fs.writeFileSync(readyFile, 'ready\\n') } catch {} }\n` +
      `        }, reject)\n` +
      `      })\n` +
      `    }\n` +
      `    return origListen(kp)\n` +
      `  }\n` +
      `  return srv\n` +
      `}\n` +
      `const origDhtReady = DHT.prototype.ready\n` +
      `DHT.prototype.ready = function (...a) {\n` +
      `  this.firewalled = true\n` +
      `  return origDhtReady.apply(this, a)\n` +
      `}\n`
    )

    const relStateDir = path.join(tmp, 'rel-state')
    const relPubHex = spawnSync(process.execPath, [CLI_MJS, '--state', relStateDir, 'key'], { encoding: 'utf8' }).stdout.trim()
    const relPubBuf = b4a.from(relPubHex, 'hex')
    const relStatusPath = path.join(relStateDir, 'status.json')

    const relInvOk = decodeInvite((await runCmd(process.execPath, [
      CLI_MJS, '--state', relStateDir, 'invite', '--label', 'relayed-phone', '--ttl', '10m', '--bootstrap', bootstrapStr
    ])).stdout.trim())
    const relInvExp = decodeInvite((await runCmd(process.execPath, [
      CLI_MJS, '--state', relStateDir, 'invite', '--label', 'relayed-exp', '--ttl', '8s', '--bootstrap', bootstrapStr
    ])).stdout.trim())
    const relInvUsed = decodeInvite((await runCmd(process.execPath, [
      CLI_MJS, '--state', relStateDir, 'invite', '--label', 'relayed-used', '--ttl', '10m', '--bootstrap', bootstrapStr
    ])).stdout.trim())
    const relInvListenRace = decodeInvite((await runCmd(process.execPath, [
      CLI_MJS, '--state', relStateDir, 'invite', '--label', 'relayed-listen-race', '--ttl', '10m', '--bootstrap', bootstrapStr
    ])).stdout.trim())

    const relSrv = spawnManaged(
      process.execPath,
      ['--import', relayHook, SERVER_MJS, '--state', relStateDir, '--bootstrap', bootstrapStr],
      {
        HERMES_P2P_TICKET_SOCK: mainTicketSock,
        P2P_HOST: '127.0.0.1',
        P2P_ALLOW_POLL_MS: '60000',
        P2P_LISTEN_TIMEOUT_MS: '30000',
        P2P_PING_INTERVAL_MS: '1000',
        P2P_TEST_DELAY_LISTEN_PK: relInvListenRace.listenerPublicKeyHex,
        P2P_TEST_LISTEN_READY_FILE: listenReadyFile
      }
    )
    await waitFor(() => {
      if (!fs.existsSync(relStatusPath) || !fs.existsSync(listenReadyFile)) return false
      const st = JSON.parse(fs.readFileSync(relStatusPath, 'utf8'))
      return st.dht === 'ok' && st.announced === true && st.tickets === 'ok' &&
        Array.isArray(st.pending_invites) &&
        st.pending_invites.some(p => p.id === relInvOk.id && p.listening === true) &&
        st.pending_invites.some(p => p.id === relInvExp.id && p.listening === true) &&
        st.pending_invites.some(p => p.id === relInvUsed.id && p.listening === true)
    }, 10000)

    function redeemRelayed (listenerPkBuf, deviceKp, rawPayload, timeoutMs = 8000) {
      return new Promise(resolve => {
        const stream = relayCliDht.connect(listenerPkBuf, {
          keyPair: deviceKp,
          relayThrough: () => relaySrv.publicKey,
          fastOpen: false,
          reusableSocket: false
        })
        const chunks = []
        let errCode = null
        let settled = false
        const done = (timedOut) => {
          if (settled) return
          settled = true
          clearTimeout(timer)
          const text = Buffer.concat(chunks).toString('utf8')
          const line = text.split('\n')[0] || ''
          let json = null
          try { if (line) json = JSON.parse(line) } catch {}
          resolve({ timedOut, errCode, text, json })
        }
        const timer = setTimeout(() => { try { stream.destroy() } catch {}; done(true) }, timeoutMs)
        stream.on('open', () => {
          stream.write(rawPayload)
        })
        stream.on('data', c => chunks.push(c))
        stream.on('end', () => { try { stream.end() } catch {} })
        stream.on('error', e => { errCode = e.code || e.message })
        stream.on('close', () => done(false))
      })
    }

    // Round-2 Finding 2 (run first while delayed listen() is still pending):
    // attemptInviteListen() resolving while entry.waitingForFlush is true MUST NOT call
    // attemptServer.close() and reset the relayed {ok:true} reply!
    const matchedBeforeR2F2 = blindRelay.stats.pairings.matched
    const relRaceKp = DHT.keyPair(crypto.randomBytes(32))
    const relRaceRes = await redeemRelayed(
      relInvListenRace.listenerPublicKey, relRaceKp,
      JSON.stringify({ v: 1, s: relPubHex, auth: relInvListenRace.authB64u }) + '\n'
    )
    const matchedAfterR2F2 = blindRelay.stats.pairings.matched
    const relRaceRest = relRaceRes.json?.ok === true
      ? await httpOverStream(
        relayCliDht, relPubBuf, relRaceKp,
        'GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n',
        10000,
        { relayThrough: () => relaySrv.publicKey, fastOpen: false, reusableSocket: false }
      )
      : { status: 0 }
    const relRaceClosed = await waitFor(() => {
      const st = JSON.parse(fs.readFileSync(relStatusPath, 'utf8'))
      return Array.isArray(st.pending_invites) && !st.pending_invites.some(p => p.id === relInvListenRace.id)
    }, 5000)
    ok(
      matchedAfterR2F2 > matchedBeforeR2F2 &&
      !relRaceRes.timedOut && relRaceRes.errCode === null &&
      relRaceRes.json?.ok === true && relRaceRes.json?.label === 'relayed-listen-race' &&
      relRaceRest.status === 200 && Boolean(relRaceClosed),
      `Round-2 Finding 2: blind-relay listen() resolving mid-flush delivers {ok:true} cleanly (err=${relRaceRes.errCode}, relayMatched=${matchedAfterR2F2 - matchedBeforeR2F2}) and admits main server`
    )

    // 1a. Relayed {ok:true} redemption (must arrive cleanly with no ECONNRESET + immediate main-server REST!)
    const matchedBeforeOk = blindRelay.stats.pairings.matched
    const relDevKp = DHT.keyPair(crypto.randomBytes(32))
    const relOkRes = await redeemRelayed(
      relInvOk.listenerPublicKey, relDevKp,
      JSON.stringify({ v: 1, s: relPubHex, auth: relInvOk.authB64u }) + '\n'
    )
    const matchedAfterOk = blindRelay.stats.pairings.matched
    const relMainRest = relOkRes.json?.ok === true
      ? await httpOverStream(
        relayCliDht, relPubBuf, relDevKp,
        'GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n',
        10000,
        { relayThrough: () => relaySrv.publicKey, fastOpen: false, reusableSocket: false }
      )
      : { status: 0 }
    ok(
      matchedAfterOk > matchedBeforeOk &&
      !relOkRes.timedOut && relOkRes.errCode === null &&
      relOkRes.json?.ok === true && relOkRes.json?.label === 'relayed-phone' &&
      relMainRest.status === 200,
      `Finding 1a: blind-relay relayed redemption delivers {ok:true, label} cleanly (err=${relOkRes.errCode}, relayMatched=${matchedAfterOk - matchedBeforeOk}) and admits main server`
    )

    // 1c. Relayed {ok:false, error:"used"} reply is received intact when redeemed/<id>.json already exists on disk
    fs.mkdirSync(path.join(relStateDir, 'redeemed'), { recursive: true, mode: 0o700 })
    fs.writeFileSync(path.join(relStateDir, 'redeemed', `${relInvUsed.id}.json`), JSON.stringify({
      version: 1,
      id: relInvUsed.id,
      device_public_key: '99'.repeat(32),
      label: 'prior-winner',
      redeemed_at: Math.floor(Date.now() / 1000)
    }) + '\n', { mode: 0o600 })
    const matchedBeforeUsed = blindRelay.stats.pairings.matched
    const relUsedRes = await redeemRelayed(
      relInvUsed.listenerPublicKey, DHT.keyPair(crypto.randomBytes(32)),
      JSON.stringify({ v: 1, s: relPubHex, auth: relInvUsed.authB64u }) + '\n'
    )
    const matchedAfterUsed = blindRelay.stats.pairings.matched
    ok(
      matchedAfterUsed > matchedBeforeUsed &&
      !relUsedRes.timedOut && relUsedRes.errCode === null &&
      relUsedRes.json?.ok === false && relUsedRes.json?.error === 'used',
      `Finding 1c: blind-relay relayed used invite delivers {ok:false,error:"used"} cleanly (err=${relUsedRes.errCode}, json=${JSON.stringify(relUsedRes.json)})`
    )

    // 1b. Relayed {ok:false, error:"expired"} reply is received intact (reply before deferred close)
    await waitFor(() => Math.floor(Date.now() / 1000) >= relInvExp.e, 10000)
    const matchedBeforeExp = blindRelay.stats.pairings.matched
    const relExpRes = await redeemRelayed(
      relInvExp.listenerPublicKey, DHT.keyPair(crypto.randomBytes(32)),
      JSON.stringify({ v: 1, s: relPubHex, auth: relInvExp.authB64u }) + '\n'
    )
    const matchedAfterExp = blindRelay.stats.pairings.matched
    ok(
      matchedAfterExp > matchedBeforeExp &&
      !relExpRes.timedOut && relExpRes.errCode === null &&
      relExpRes.json?.ok === false && relExpRes.json?.error === 'expired',
      `Finding 1b: blind-relay relayed expired invite delivers {ok:false,error:"expired"} cleanly (err=${relExpRes.errCode}, json=${JSON.stringify(relExpRes.json)})`
    )

    relSrv.proc.kill('SIGTERM')
  } finally {
    try { await relaySrv?.close() } catch {}
    try { await relayCliDht.destroy() } catch {}
    try { await relayDht.destroy() } catch {}
  }

  // 22n. Round-2 review regressions: Findings 1 (a/b x10 each), 5 (JS), 7 (JS)
  console.log('\n== Round-2 review regressions (single-invariant eviction x10, commitRedemption mode, tolerant redeemed label)')

  // Round-2 Finding 5 (JS) & Finding 7 (JS): unterminated \r rejected, commitRedemption rejects mode != 0600,
  // readRedeemed tolerates rejected/drifted label while keeping key validation strict
  const r2UnitDir = path.join(tmp, 'r2-unit-dir')
  fs.mkdirSync(r2UnitDir, { mode: 0o700 })
  const r2UnitKey = '8a'.repeat(32)
  fs.writeFileSync(path.join(r2UnitDir, 'revoked.txt'), `${r2UnitKey}\r`, { mode: 0o600 })
  const r2RevCr = readRevoked(r2UnitDir)
  fs.writeFileSync(path.join(r2UnitDir, 'revoked.txt'), `${r2UnitKey}\r\n`, { mode: 0o600 })
  const r2RevCrlf = readRevoked(r2UnitDir)
  ok(
    !r2RevCr.ok && r2RevCrlf.ok && r2RevCrlf.keys.has(r2UnitKey),
    'Round-2 Finding 5 (JS): readRevoked rejects unterminated trailing \\r and accepts CRLF'
  )

  const r2BadModeId = '8b'.repeat(16)
  fs.mkdirSync(path.join(r2UnitDir, 'invites'), { mode: 0o700 })
  const r2BadModePath = path.join(r2UnitDir, 'invites', `${r2BadModeId}.json`)
  fs.writeFileSync(r2BadModePath, '{"version":1}\n', { mode: 0o644 })
  fs.chmodSync(r2BadModePath, 0o644)
  const r2CommitRes = commitRedemption(r2UnitDir, {
    id: r2BadModeId,
    label: 'loose',
    createdAt: Math.floor(Date.now() / 1000) - 5,
    expiresAt: Math.floor(Date.now() / 1000) + 600
  }, r2UnitKey)
  ok(
    !r2CommitRes.ok && r2CommitRes.error === 'bad_mode' &&
    !fs.existsSync(path.join(r2UnitDir, 'redeemed', `${r2BadModeId}.json`)),
    `Round-2 Finding 5 (JS): commitRedemption rejects loose-mode (0644) invite file (error=${r2CommitRes.error})`
  )

  const r2RedDir = path.join(r2UnitDir, 'redeemed')
  fs.mkdirSync(r2RedDir, { recursive: true, mode: 0o700 })
  const r2RedTolId = '8c'.repeat(16)
  fs.writeFileSync(path.join(r2RedDir, `${r2RedTolId}.json`), JSON.stringify({
    version: 1,
    id: r2RedTolId,
    device_public_key: r2UnitKey,
    label: 'drifted\u200blabel',
    redeemed_at: Math.floor(Date.now() / 1000)
  }) + '\n', { mode: 0o600 })
  const r2RedTol = readRedeemed(r2UnitDir, '00'.repeat(32))
  const r2RedBadKeyId = '8d'.repeat(16)
  fs.writeFileSync(path.join(r2RedDir, `${r2RedBadKeyId}.json`), JSON.stringify({
    version: 1,
    id: r2RedBadKeyId,
    device_public_key: 'not-64-hex',
    label: 'ok-label',
    redeemed_at: Math.floor(Date.now() / 1000)
  }) + '\n', { mode: 0o600 })
  const r2RedStrictKey = readRedeemed(r2UnitDir, '00'.repeat(32))
  fs.unlinkSync(path.join(r2RedDir, `${r2RedBadKeyId}.json`))
  ok(
    r2RedTol.ok && r2RedTol.keys.has(r2UnitKey) && r2RedTol.records.get(r2RedTolId)?.label === '' &&
    !r2RedStrictKey.ok,
    'Round-2 Finding 7 (JS): readRedeemed tolerates rejected label (degrades to "") while keeping key validation strict'
  )

  // Round-3 Item 4 (JS) & Item 5 (JS): readRedeemed rejects invite_created_at > MAX_SAFE_INTEGER;
  // commitRedemption rejects loose-mode (0755) and symlinked invites/ directory with bad_mode
  const r3OverSafeId = '8e'.repeat(16)
  fs.writeFileSync(
    path.join(r2RedDir, `${r3OverSafeId}.json`),
    `{"version":1,"id":"${r3OverSafeId}","device_public_key":"${r2UnitKey}","label":"ok","redeemed_at":1700000000,"invite_created_at":9007199254740992}\n`,
    { mode: 0o600 }
  )
  const r3RedOverSafe = readRedeemed(r2UnitDir, '00'.repeat(32))
  fs.unlinkSync(path.join(r2RedDir, `${r3OverSafeId}.json`))
  ok(!r3RedOverSafe.ok, 'Round-3 Item 4 (JS): readRedeemed rejects invite_created_at > 2^53-1')

  const r3InvDir = path.join(r2UnitDir, 'invites')
  fs.chmodSync(r2BadModePath, 0o600)
  fs.chmodSync(r3InvDir, 0o755)
  let r3CommitLooseDir
  try {
    r3CommitLooseDir = commitRedemption(r2UnitDir, {
      id: r2BadModeId,
      label: 'loose-dir',
      createdAt: Math.floor(Date.now() / 1000) - 5,
      expiresAt: Math.floor(Date.now() / 1000) + 600
    }, r2UnitKey)
  } finally {
    fs.chmodSync(r3InvDir, 0o700)
  }
  const r3SymState = path.join(tmp, 'r3-sym-inv-state')
  fs.mkdirSync(r3SymState, { mode: 0o700 })
  fs.symlinkSync(r3InvDir, path.join(r3SymState, 'invites'))
  const r3CommitSymDir = commitRedemption(r3SymState, {
    id: r2BadModeId,
    label: 'sym-dir',
    createdAt: Math.floor(Date.now() / 1000) - 5,
    expiresAt: Math.floor(Date.now() / 1000) + 600
  }, r2UnitKey)
  ok(
    !r3CommitLooseDir.ok && r3CommitLooseDir.error === 'bad_mode' &&
    !r3CommitSymDir.ok && r3CommitSymDir.error === 'bad_mode',
    `Round-3 Item 5 (JS): commitRedemption rejects 0755 (${r3CommitLooseDir.error}) and symlinked (${r3CommitSymDir.error}) invites/ dir`
  )

  // Round-2 Finding 1 (MAJOR):
  //   (a) 10 streams held open simultaneously after each sent "\n" / bad JSON -> legit still gets {ok:true} + REST 200 (10/10 runs)
  //   (b) Burst of 14 fast idle opens -> legit still gets {ok:true} + REST 200 (10/10 runs)
  const r2DosDir = path.join(tmp, 'r2-dos-state')
  const r2DosPubHex = spawnSync(process.execPath, [CLI_MJS, '--state', r2DosDir, 'key'], { encoding: 'utf8' }).stdout.trim()
  const r2DosPubBuf = b4a.from(r2DosPubHex, 'hex')
  const r2DosStatusPath = path.join(r2DosDir, 'status.json')
  const r2DosSrv = spawnManaged(process.execPath, [SERVER_MJS, '--state', r2DosDir, '--bootstrap', bootstrapStr], {
    HERMES_P2P_TICKET_SOCK: mainTicketSock,
    P2P_HOST: '127.0.0.1',
    P2P_ALLOW_POLL_MS: '150',
    P2P_PING_INTERVAL_MS: '1000',
    P2P_INVITE_MAX_CONCURRENT: '4',
    P2P_INVITE_DEADLINE_MS: '5000'
  })
  await waitFor(() => {
    if (!fs.existsSync(r2DosStatusPath)) return false
    const st = JSON.parse(fs.readFileSync(r2DosStatusPath, 'utf8'))
    return st.dht === 'ok' && st.announced === true && st.tickets === 'ok'
  }, 10000)

  async function mkListeningDosInvite (label) {
    const cli = await runCmd(process.execPath, [
      CLI_MJS, '--state', r2DosDir, 'invite', '--label', label, '--ttl', '10m', '--bootstrap', bootstrapStr
    ])
    const dec = decodeInvite(cli.stdout.trim())
    const ready = await waitFor(() => {
      const st = JSON.parse(fs.readFileSync(r2DosStatusPath, 'utf8'))
      return Array.isArray(st.pending_invites) && st.pending_invites.some(p => p.id === dec.id && p.listening === true)
    }, 6000)
    if (!ready) throw new Error(`invite ${label} did not become listening`)
    return dec
  }

  // 1(a): 10 rounds of 10 half-open failure-answered streams held open at once
  let r2f1aPassed = 0
  const r2f1aFails = []
  for (let round = 0; round < 10; round++) {
    const inv = await mkListeningDosInvite(`r2f1a-${round}`)
    const held = []
    const openedPromises = []
    for (let j = 0; j < 10; j++) {
      const s = clientDht.connect(inv.listenerPublicKey, { keyPair: DHT.keyPair(crypto.randomBytes(32)) })
      s.on('error', () => {})
      held.push(s)
      openedPromises.push(new Promise(resolve => {
        const t = setTimeout(resolve, 1000)
        s.on('open', () => {
          // Send bad line or bare "\n" and deliberately KEEP write half open (linger!)
          s.write(j % 2 === 0 ? '\n' : '{bad\n')
        })
        s.once('data', () => { clearTimeout(t); resolve() })
        s.once('close', () => { clearTimeout(t); resolve() })
      }))
    }
    await Promise.all(openedPromises)
    const legitKp = DHT.keyPair(crypto.randomBytes(32))
    const res = await redeemOverDht(
      inv.listenerPublicKey, legitKp,
      JSON.stringify({ v: 1, s: r2DosPubHex, auth: inv.authB64u }) + '\n',
      4000
    )
    const rest = res.json?.ok === true
      ? await httpOverStream(
        clientDht, r2DosPubBuf, legitKp,
        'GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n',
        5000
      )
      : { status: 0 }
    for (const s of held) { try { s.destroy() } catch {} }
    if (res.json?.ok === true && rest.status === 200) r2f1aPassed++
    else r2f1aFails.push({ round, opened: res.opened, timedOut: res.timedOut, json: res.json, rest: rest.status })
  }
  ok(
    r2f1aPassed === 10,
    `Round-2 Finding 1a: 10 held half-open failure-answered streams never lock out legit redemption + REST 200 (${r2f1aPassed}/10${r2f1aFails.length ? ', fails=' + JSON.stringify(r2f1aFails.slice(0, 2)) : ''})`
  )

  // 1(b): 10 rounds of a burst of 14 fast idle opens immediately followed by legitimate redemption
  let r2f1bPassed = 0
  const r2f1bFails = []
  for (let round = 0; round < 10; round++) {
    const inv = await mkListeningDosInvite(`r2f1b-${round}`)
    const idleBurst = []
    const burstSettled = []
    for (let j = 0; j < 14; j++) {
      const s = clientDht.connect(inv.listenerPublicKey, { keyPair: DHT.keyPair(crypto.randomBytes(32)) })
      s.on('error', () => {})
      idleBurst.push(s)
      burstSettled.push(new Promise(resolve => {
        const t = setTimeout(resolve, 500)
        s.once('open', () => { clearTimeout(t); resolve() })
        s.once('close', () => { clearTimeout(t); resolve() })
      }))
    }
    await Promise.all(burstSettled)
    const legitKp = DHT.keyPair(crypto.randomBytes(32))
    const res = await redeemOverDht(
      inv.listenerPublicKey, legitKp,
      JSON.stringify({ v: 1, s: r2DosPubHex, auth: inv.authB64u }) + '\n',
      4000
    )
    const rest = res.json?.ok === true
      ? await httpOverStream(
        clientDht, r2DosPubBuf, legitKp,
        'GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n',
        5000
      )
      : { status: 0 }
    for (const s of idleBurst) { try { s.destroy() } catch {} }
    if (res.json?.ok === true && rest.status === 200) r2f1bPassed++
    else r2f1bFails.push({ round, opened: res.opened, timedOut: res.timedOut, json: res.json, rest: rest.status })
  }
  ok(
    r2f1bPassed === 10,
    `Round-2 Finding 1b: burst of 14 fast idle opens never locks out legit redemption + REST 200 (${r2f1bPassed}/10${r2f1bFails.length ? ', fails=' + JSON.stringify(r2f1bFails.slice(0, 2)) : ''})`
  )

  // Round-3 Item 2a (scenario #1, 10x on cap=4): legit waits until 3 peers get replied ("\n")
  // AND a 4th newcomer is admitted (forcing an eviction before legit sends) -> priority (1) evicts
  // a replied stream (confirmed closed before legit sends), NOT legit!
  let r3f2aPassed = 0
  const r3f2aFails = []
  for (let round = 0; round < 10; round++) {
    const inv = await mkListeningDosInvite(`r3f2a-${round}`)
    const legitKp = DHT.keyPair(crypto.randomBytes(32))
    const legitPayload = JSON.stringify({ v: 1, s: r2DosPubHex, auth: inv.authB64u }) + '\n'
    const extras = []
    let legitOpenedResolve
    const legitOpened = new Promise(resolve => { legitOpenedResolve = resolve })
    let triggerLegitSend = null
    let legitClosed = false
    const legitDone = new Promise(resolve => {
      const s = clientDht.connect(inv.listenerPublicKey, { keyPair: legitKp })
      const cs = []
      let sent = false
      let errCode = null
      let settled = false
      const finish = (timedOut) => {
        if (settled) return
        settled = true
        legitClosed = true
        clearTimeout(t)
        const line = Buffer.concat(cs).toString('utf8').split('\n')[0] || ''
        let json = null
        try { if (line) json = JSON.parse(line) } catch {}
        resolve({ timedOut, sent, errCode, json })
      }
      const t = setTimeout(() => { try { s.destroy() } catch {}; finish(true) }, 4000)
      triggerLegitSend = () => {
        if (!sent && !s.destroyed) { sent = true; s.write(legitPayload) }
      }
      s.on('open', () => {
        legitOpenedResolve()
      })
      s.on('data', c => cs.push(c))
      s.on('end', () => { try { s.end() } catch {} })
      s.on('error', e => { errCode = e.code || e.message })
      s.on('close', () => finish(false))
    })

    await legitOpened
    await sleep(30)
    // 3 peers connect and send "\n" (answered with bad_request and held lingering)
    let repliedClosed = 0
    const threeReplied = []
    for (let j = 0; j < 3; j++) {
      const s = clientDht.connect(inv.listenerPublicKey, { keyPair: DHT.keyPair(crypto.randomBytes(32)) })
      s.on('error', () => {})
      s.once('close', () => { repliedClosed++ })
      extras.push(s)
      threeReplied.push(new Promise(resolve => {
        const t = setTimeout(resolve, 600)
        s.on('open', () => s.write('\n'))
        s.once('data', () => { clearTimeout(t); resolve() })
        s.once('close', () => { clearTimeout(t); resolve() })
      }))
    }
    await Promise.all(threeReplied)
    // 4th newcomer arrives while legit is still awaiting -> wait for newcomer admission AND eviction!
    let newcomerOpened = false
    const newcomer = clientDht.connect(inv.listenerPublicKey, { keyPair: DHT.keyPair(crypto.randomBytes(32)) })
    newcomer.on('error', () => {})
    extras.push(newcomer)
    await new Promise(resolve => {
      const t = setTimeout(resolve, 1500)
      newcomer.once('open', () => { newcomerOpened = true; clearTimeout(t); resolve() })
      newcomer.once('close', () => { clearTimeout(t); resolve() })
    })
    await waitFor(() => repliedClosed >= 1 || legitClosed, 600)
    const evictedRepliedBeforeSend = repliedClosed >= 1
    triggerLegitSend()

    const legitRes = await legitDone
    const rest = legitRes.json?.ok === true
      ? await httpOverStream(
        clientDht, r2DosPubBuf, legitKp,
        'GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n',
        5000
      )
      : { status: 0 }
    for (const s of extras) { try { s.destroy() } catch {} }
    if (newcomerOpened && evictedRepliedBeforeSend && legitRes.json?.ok === true && rest.status === 200) r3f2aPassed++
    else {
      r3f2aFails.push({ round, newcomerOpened, evictedRepliedBeforeSend, repliedClosed, ...legitRes, rest: rest.status })
      try { fs.unlinkSync(path.join(r2DosDir, 'invites', `${inv.id}.json`)) } catch {}
    }
  }
  ok(
    r3f2aPassed === 10,
    `Round-3 Finding 2a: replied lingering stream evicted before legit sends on cap=4 (${r3f2aPassed}/10${r3f2aFails.length ? ', fails=' + JSON.stringify(r3f2aFails.slice(0, 2)) : ''})`
  )

  // Round-3 Item 2b (scenario #2, 10x on cap=4): single attacker key opening streams every 15ms
  // continuously while legit waits 80ms -> priority (2) evicts same-peer streams, NOT legit!
  let r3f2bPassed = 0
  const r3f2bFails = []
  for (let round = 0; round < 10; round++) {
    const inv = await mkListeningDosInvite(`r3f2b-${round}`)
    const oneAttackerKp = DHT.keyPair(crypto.randomBytes(32))
    const attStreams = []
    let attacking = true
    const attTimer = setInterval(() => {
      if (!attacking) return
      const s = clientDht.connect(inv.listenerPublicKey, { keyPair: oneAttackerKp })
      s.on('error', () => {})
      attStreams.push(s)
    }, 15)
    await sleep(75) // fill cap=4 with oneAttackerKp streams

    const legitKp = DHT.keyPair(crypto.randomBytes(32))
    const legitPayload = JSON.stringify({ v: 1, s: r2DosPubHex, auth: inv.authB64u }) + '\n'
    const legitRes = await new Promise(resolve => {
      const s = clientDht.connect(inv.listenerPublicKey, { keyPair: legitKp })
      const cs = []
      let sent = false
      let errCode = null
      let settled = false
      let sendTimer = null
      const finish = (timedOut) => {
        if (settled) return
        settled = true
        clearTimeout(t)
        if (sendTimer) clearTimeout(sendTimer)
        const line = Buffer.concat(cs).toString('utf8').split('\n')[0] || ''
        let json = null
        try { if (line) json = JSON.parse(line) } catch {}
        resolve({ timedOut, sent, errCode, json })
      }
      const t = setTimeout(() => { try { s.destroy() } catch {}; finish(true) }, 4000)
      s.on('open', () => {
        sendTimer = setTimeout(() => {
          sendTimer = null
          if (!s.destroyed) { sent = true; s.write(legitPayload) }
        }, 80)
      })
      s.on('data', c => cs.push(c))
      s.on('end', () => { try { s.end() } catch {} })
      s.on('error', e => { errCode = e.code || e.message })
      s.on('close', () => finish(false))
    })
    attacking = false
    clearInterval(attTimer)
    for (const s of attStreams) { try { s.destroy() } catch {} }

    const rest = legitRes.json?.ok === true
      ? await httpOverStream(
        clientDht, r2DosPubBuf, legitKp,
        'GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n',
        5000
      )
      : { status: 0 }
    if (legitRes.json?.ok === true && rest.status === 200) r3f2bPassed++
    else {
      r3f2bFails.push({ round, ...legitRes, rest: rest.status })
      try { fs.unlinkSync(path.join(r2DosDir, 'invites', `${inv.id}.json`)) } catch {}
    }
  }
  ok(
    r3f2bPassed === 10,
    `Round-3 Finding 2b: single-key 15ms stream flood evicts same-peer streams, not 80ms-RTT legit (${r3f2bPassed}/10${r3f2bFails.length ? ', fails=' + JSON.stringify(r3f2bFails.slice(0, 2)) : ''})`
  )
  r2DosSrv.proc.kill('SIGTERM')

  // Round-3 Item 2c (concurrent flood, 10x on cap=4):
  // 6 concurrent workers continuously send "\n" (replied & lingering) and reconnect across cap=4,
  // driving real evictions while legit waits 220ms before sending -> priority (1) evicts replied
  // worker streams, NOT legit (reverts to failure under FIFO drop-oldest).
  const r3FloodDir = path.join(tmp, 'r3-flood-state')
  const r3FloodPubHex = spawnSync(process.execPath, [CLI_MJS, '--state', r3FloodDir, 'key'], { encoding: 'utf8' }).stdout.trim()
  const r3FloodPubBuf = b4a.from(r3FloodPubHex, 'hex')
  const r3FloodStatusPath = path.join(r3FloodDir, 'status.json')
  const r3FloodSrv = spawnManaged(process.execPath, [SERVER_MJS, '--state', r3FloodDir, '--bootstrap', bootstrapStr], {
    HERMES_P2P_TICKET_SOCK: mainTicketSock,
    P2P_HOST: '127.0.0.1',
    P2P_ALLOW_POLL_MS: '150',
    P2P_PING_INTERVAL_MS: '1000',
    P2P_INVITE_MAX_CONCURRENT: '4',
    P2P_INVITE_DEADLINE_MS: '5000'
  })
  await waitFor(() => {
    if (!fs.existsSync(r3FloodStatusPath)) return false
    const st = JSON.parse(fs.readFileSync(r3FloodStatusPath, 'utf8'))
    return st.dht === 'ok' && st.announced === true && st.tickets === 'ok'
  }, 10000)

  let r3f2cPassed = 0
  const r3f2cFails = []
  for (let round = 0; round < 10; round++) {
    const cli = await runCmd(process.execPath, [
      CLI_MJS, '--state', r3FloodDir, 'invite', '--label', `r3f2c-${round}`, '--ttl', '10m', '--bootstrap', bootstrapStr
    ])
    const inv = decodeInvite(cli.stdout.trim())
    const invReady = await waitFor(() => {
      const st = JSON.parse(fs.readFileSync(r3FloodStatusPath, 'utf8'))
      return Array.isArray(st.pending_invites) && st.pending_invites.some(p => p.id === inv.id && p.listening === true)
    }, 6000)
    if (!invReady) {
      r3f2cFails.push({ round, reason: 'not_listening' })
      continue
    }

    let flooding = true
    let countEvictions = false
    let evictionsDuringLegit = 0
    const floodSockets = new Set()
    const workers = []
    for (let w = 0; w < 6; w++) {
      workers.push((async () => {
        await sleep(w * 20)
        while (flooding) {
          const kp = DHT.keyPair(crypto.randomBytes(32))
          await new Promise(resolve => {
            const s = clientDht.connect(inv.listenerPublicKey, { keyPair: kp })
            floodSockets.add(s)
            let timedOut = false
            let gotReply = false
            const t = setTimeout(() => { timedOut = true; try { s.destroy() } catch {}; resolve() }, 1500)
            s.on('open', () => { s.write('\n') })
            s.on('data', () => { gotReply = true })
            s.on('error', () => {})
            s.on('close', () => {
              clearTimeout(t)
              floodSockets.delete(s)
              if (countEvictions && flooding && !timedOut && gotReply) evictionsDuringLegit++
              resolve()
            })
          })
          if (flooding) await sleep(15 + w * 4)
        }
      })())
    }
    await sleep(160) // let all 6 workers saturate cap=4 with replied streams

    const legitKp = DHT.keyPair(crypto.randomBytes(32))
    const legitPayload = JSON.stringify({ v: 1, s: r3FloodPubHex, auth: inv.authB64u }) + '\n'
    countEvictions = true
    const legitRes = await new Promise(resolve => {
      const s = clientDht.connect(inv.listenerPublicKey, { keyPair: legitKp })
      const cs = []
      let sent = false
      let errCode = null
      let settled = false
      let sendTimer = null
      const finish = (timedOut) => {
        if (settled) return
        settled = true
        clearTimeout(t)
        if (sendTimer) clearTimeout(sendTimer)
        const line = Buffer.concat(cs).toString('utf8').split('\n')[0] || ''
        let json = null
        try { if (line) json = JSON.parse(line) } catch {}
        resolve({ timedOut, sent, errCode, json })
      }
      const t = setTimeout(() => { try { s.destroy() } catch {}; finish(true) }, 4000)
      s.on('open', () => {
        sendTimer = setTimeout(() => {
          sendTimer = null
          if (!s.destroyed) { sent = true; s.write(legitPayload) }
        }, 220)
      })
      s.on('data', c => cs.push(c))
      s.on('end', () => { try { s.end() } catch {} })
      s.on('error', e => { errCode = e.code || e.message })
      s.on('close', () => finish(false))
    })
    countEvictions = false
    flooding = false
    for (const s of floodSockets) { try { s.destroy() } catch {} }
    await Promise.all(workers)

    const rest = legitRes.json?.ok === true
      ? await httpOverStream(
        clientDht, r3FloodPubBuf, legitKp,
        'GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n',
        5000
      )
      : { status: 0 }
    if (evictionsDuringLegit >= 2 && legitRes.json?.ok === true && rest.status === 200) r3f2cPassed++
    else {
      r3f2cFails.push({ round, evictionsDuringLegit, ...legitRes, rest: rest.status })
      try { fs.unlinkSync(path.join(r3FloodDir, 'invites', `${inv.id}.json`)) } catch {}
    }
  }
  ok(
    r3f2cPassed === 10,
    `Round-3 Finding 2c: 6 concurrent continuous flood workers drive evictions on cap=4 without blocking 220ms-RTT legit (${r3f2cPassed}/10${r3f2cFails.length ? ', fails=' + JSON.stringify(r3f2cFails.slice(0, 2)) : ''})`
  )
  r3FloodSrv.proc.kill('SIGTERM')

  // Delta Item 1 (fair global eviction across invites):
  // On global overflow, pickGlobalEvictVictim selects:
  //   (1) oldest already-replied stream anywhere (preferring entry on ties),
  //   (2) oldest stream from the newcomer's peer key anywhere (preferring entry on ties),
  //   (3) oldest stream on the invite with the most evictable streams (ties -> entry, then oldest).
  const deltaIsoDir = path.join(tmp, 'delta-iso-state')
  const deltaIsoPubHex = spawnSync(process.execPath, [CLI_MJS, '--state', deltaIsoDir, 'key'], { encoding: 'utf8' }).stdout.trim()
  const deltaIsoPubBuf = b4a.from(deltaIsoPubHex, 'hex')
  const deltaIsoStatusPath = path.join(deltaIsoDir, 'status.json')
  const deltaIsoSrv = spawnManaged(process.execPath, [SERVER_MJS, '--state', deltaIsoDir, '--bootstrap', bootstrapStr], {
    HERMES_P2P_TICKET_SOCK: mainTicketSock,
    P2P_HOST: '127.0.0.1',
    P2P_ALLOW_POLL_MS: '150',
    P2P_PING_INTERVAL_MS: '1000',
    P2P_INVITE_MAX_CONCURRENT: '16',
    P2P_INVITE_MAX_GLOBAL_CONCURRENT: '32',
    P2P_INVITE_DEADLINE_MS: '30000'
  })
  await waitFor(() => {
    if (!fs.existsSync(deltaIsoStatusPath)) return false
    const st = JSON.parse(fs.readFileSync(deltaIsoStatusPath, 'utf8'))
    return st.dht === 'ok' && st.announced === true && st.tickets === 'ok'
  }, 10000)

  const mkIsoInvite = async (label) => {
    const cli = await runCmd(process.execPath, [
      CLI_MJS, '--state', deltaIsoDir, 'invite', '--label', label, '--ttl', '10m', '--bootstrap', bootstrapStr
    ])
    const inv = decodeInvite(cli.stdout.trim())
    const ready = await waitFor(() => {
      const st = JSON.parse(fs.readFileSync(deltaIsoStatusPath, 'utf8'))
      return Array.isArray(st.pending_invites) && st.pending_invites.some(p => p.id === inv.id && p.listening === true)
    }, 6000)
    if (!ready) throw new Error(`delta-iso invite ${label} did not listen`)
    return inv
  }

  const openTrackedIdle = (inv, liveSet, onClosed) => new Promise(resolve => {
    const s = clientDht.connect(inv.listenerPublicKey, { keyPair: DHT.keyPair(crypto.randomBytes(32)) })
    s.on('error', () => {})
    liveSet.add(s)
    s.once('close', () => {
      liveSet.delete(s)
      if (onClosed) onClosed()
    })
    const t = setTimeout(() => resolve(s), 1500)
    s.once('open', () => { clearTimeout(t); resolve(s) })
    s.once('close', () => { clearTimeout(t); resolve(s) })
  })

  const openTrackedReplied = (inv, liveSet, onClosed) => new Promise(resolve => {
    const s = clientDht.connect(inv.listenerPublicKey, { keyPair: DHT.keyPair(crypto.randomBytes(32)) })
    s.on('error', () => {})
    liveSet.add(s)
    s.once('close', () => {
      liveSet.delete(s)
      if (onClosed) onClosed()
    })
    const t = setTimeout(() => resolve(s), 1500)
    s.on('open', () => { s.write('\n') })
    s.once('data', () => { clearTimeout(t); resolve(s) })
    s.once('close', () => { clearTimeout(t); resolve(s) })
  })

  const startHeldLegit = (inv, pubHex) => {
    const legitKp = DHT.keyPair(crypto.randomBytes(32))
    const legitPayload = JSON.stringify({ v: 1, s: pubHex, auth: inv.authB64u }) + '\n'
    let openedResolve
    const opened = new Promise(resolve => { openedResolve = resolve })
    let triggerSend = null
    let closed = false
    const done = new Promise(resolve => {
      const s = clientDht.connect(inv.listenerPublicKey, { keyPair: legitKp })
      const cs = []
      let sent = false
      let errCode = null
      let settled = false
      const finish = (timedOut) => {
        if (settled) return
        settled = true
        closed = true
        clearTimeout(t)
        const line = Buffer.concat(cs).toString('utf8').split('\n')[0] || ''
        let json = null
        try { if (line) json = JSON.parse(line) } catch {}
        resolve({ timedOut, sent, errCode, json })
      }
      const t = setTimeout(() => { try { s.destroy() } catch {}; finish(true) }, 5000)
      triggerSend = () => {
        if (!sent && !s.destroyed) { sent = true; s.write(legitPayload) }
      }
      s.on('open', () => { openedResolve() })
      s.on('data', c => cs.push(c))
      s.on('end', () => { try { s.end() } catch {} })
      s.on('error', e => { errCode = e.code || e.message })
      s.on('close', () => finish(false))
    })
    return { legitKp, opened, triggerSend, isClosed: () => closed, done }
  }

  const isoInvB = await mkIsoInvite('delta-iso-B')
  const isoInvC = await mkIsoInvite('delta-iso-C')
  const isoInvD = await mkIsoInvite('delta-iso-D')

  // Delta Item 1a (10x on cap=16, global=32):
  // Saturate B(16) and C(16); admit legit on A (evicts 1 -> B+C=31); then churn 36 opens strictly
  // targeting whichever of B or C has <16 live streams so every open overflows global=32 without
  // hitting per-invite cap=16 (draining all 31 pre-legit streams under oldest-overall so 09be348
  // evicts legit on churn #32). Fair global eviction evicts B/C hogs, never lone legit on A.
  const isoLiveB = new Set()
  const isoLiveC = new Set()
  await Promise.all([
    ...Array.from({ length: 16 }, () => openTrackedIdle(isoInvB, isoLiveB)),
    ...Array.from({ length: 16 }, () => openTrackedIdle(isoInvC, isoLiveC))
  ])
  let deltaIso1aPassed = 0
  const deltaIso1aFails = []
  for (let round = 0; round < 10; round++) {
    // Top up B & C to 16 each (= 32 global)
    const topUps = []
    while (isoLiveB.size + topUps.filter(x => x === 'B').length < 16) topUps.push('B')
    while (isoLiveC.size + topUps.filter(x => x === 'C').length < 16) topUps.push('C')
    await Promise.all(topUps.map(which => openTrackedIdle(which === 'B' ? isoInvB : isoInvC, which === 'B' ? isoLiveB : isoLiveC)))

    const invA = await mkIsoInvite(`delta-iso1a-A-${round}`)
    const legit = startHeldLegit(invA, deltaIsoPubHex)
    await legit.opened
    await waitFor(() => isoLiveB.size + isoLiveC.size <= 31 || legit.isClosed(), 400)

    let churns = 0
    for (let k = 0; k < 36 && !legit.isClosed(); k++) {
      const targetInv = isoLiveB.size < 16 ? isoInvB : isoInvC
      const targetSet = isoLiveB.size < 16 ? isoLiveB : isoLiveC
      await openTrackedIdle(targetInv, targetSet)
      churns++
      await waitFor(() => isoLiveB.size + isoLiveC.size <= 31 || legit.isClosed(), 250)
    }
    legit.triggerSend()
    const legitRes = await legit.done
    const rest = legitRes.json?.ok === true
      ? await httpOverStream(
        clientDht, deltaIsoPubBuf, legit.legitKp,
        'GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n',
        5000
      )
      : { status: 0 }
    if (churns === 36 && legitRes.json?.ok === true && rest.status === 200) deltaIso1aPassed++
    else {
      deltaIso1aFails.push({ round, churns, ...legitRes, rest: rest.status })
      try { fs.unlinkSync(path.join(deltaIsoDir, 'invites', `${invA.id}.json`)) } catch {}
    }
  }
  for (const s of [...isoLiveB, ...isoLiveC]) { try { s.destroy() } catch {} }
  await sleep(50)
  ok(
    deltaIso1aPassed === 10,
    `Delta Item 1a: global-overflow churn (36x on B/C <16) never evicts lone legit on A (cap=16, global=32) (${deltaIso1aPassed}/10${deltaIso1aFails.length ? ', fails=' + JSON.stringify(deltaIso1aFails.slice(0, 2)) : ''})`
  )

  // Delta Item 1b (5x on cap=16, global=32, 2 idle hog invites + 1 stray on A):
  // Fails 0/5 under 60e11db own-invite-first (stray on A evicts legit on A).
  let deltaIso1bPassed = 0
  const deltaIso1bFails = []
  for (let round = 0; round < 5; round++) {
    const invA = await mkIsoInvite(`delta-iso1b-A-${round}`)
    const roundB = new Set()
    const roundC = new Set()
    let hogClosed = 0
    await Promise.all([
      ...Array.from({ length: 16 }, () => openTrackedIdle(isoInvB, roundB, () => { hogClosed++ })),
      ...Array.from({ length: 16 }, () => openTrackedIdle(isoInvC, roundC, () => { hogClosed++ }))
    ])
    const legit = startHeldLegit(invA, deltaIsoPubHex)
    await legit.opened
    await waitFor(() => hogClosed >= 1 || legit.isClosed(), 400)

    let strayOpened = false
    const stray = clientDht.connect(invA.listenerPublicKey, { keyPair: DHT.keyPair(crypto.randomBytes(32)) })
    stray.on('error', () => {})
    await new Promise(resolve => {
      const t = setTimeout(resolve, 1500)
      stray.once('open', () => { strayOpened = true; clearTimeout(t); resolve() })
      stray.once('close', () => { clearTimeout(t); resolve() })
    })
    await waitFor(() => hogClosed >= 2 || legit.isClosed(), 500)
    const evictedHogs = hogClosed
    legit.triggerSend()
    const legitRes = await legit.done
    try { stray.destroy() } catch {}
    for (const s of [...roundB, ...roundC]) { try { s.destroy() } catch {} }
    await sleep(40)

    const rest = legitRes.json?.ok === true
      ? await httpOverStream(
        clientDht, deltaIsoPubBuf, legit.legitKp,
        'GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n',
        5000
      )
      : { status: 0 }
    if (strayOpened && evictedHogs >= 2 && legitRes.json?.ok === true && rest.status === 200) deltaIso1bPassed++
    else {
      deltaIso1bFails.push({ round, strayOpened, evictedHogs, ...legitRes, rest: rest.status })
      try { fs.unlinkSync(path.join(deltaIsoDir, 'invites', `${invA.id}.json`)) } catch {}
    }
  }
  ok(
    deltaIso1bPassed === 5,
    `Delta Item 1b: 2 idle hog invites (16x2=32) + 1 stray on A evicts a hog, not lone legit on A (${deltaIso1bPassed}/5${deltaIso1bFails.length ? ', fails=' + JSON.stringify(deltaIso1bFails.slice(0, 2)) : ''})`
  )

  // Delta Item 1c (5x on cap=16, global=32, 2 replied hog invites + 1 stray on A):
  // Fails 0/5 under 60e11db own-invite-first (inverts replied-first priority and evicts legit on A).
  let deltaIso1cPassed = 0
  const deltaIso1cFails = []
  for (let round = 0; round < 5; round++) {
    const invA = await mkIsoInvite(`delta-iso1c-A-${round}`)
    const roundB = new Set()
    const roundC = new Set()
    let hogClosed = 0
    await Promise.all([
      ...Array.from({ length: 16 }, () => openTrackedReplied(isoInvB, roundB, () => { hogClosed++ })),
      ...Array.from({ length: 16 }, () => openTrackedReplied(isoInvC, roundC, () => { hogClosed++ }))
    ])
    const legit = startHeldLegit(invA, deltaIsoPubHex)
    await legit.opened
    await waitFor(() => hogClosed >= 1 || legit.isClosed(), 400)

    let strayOpened = false
    const stray = clientDht.connect(invA.listenerPublicKey, { keyPair: DHT.keyPair(crypto.randomBytes(32)) })
    stray.on('error', () => {})
    await new Promise(resolve => {
      const t = setTimeout(resolve, 1500)
      stray.once('open', () => { strayOpened = true; clearTimeout(t); resolve() })
      stray.once('close', () => { clearTimeout(t); resolve() })
    })
    await waitFor(() => hogClosed >= 2 || legit.isClosed(), 500)
    const evictedHogs = hogClosed
    legit.triggerSend()
    const legitRes = await legit.done
    try { stray.destroy() } catch {}
    for (const s of [...roundB, ...roundC]) { try { s.destroy() } catch {} }
    await sleep(40)

    const rest = legitRes.json?.ok === true
      ? await httpOverStream(
        clientDht, deltaIsoPubBuf, legit.legitKp,
        'GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n',
        5000
      )
      : { status: 0 }
    if (strayOpened && evictedHogs >= 2 && legitRes.json?.ok === true && rest.status === 200) deltaIso1cPassed++
    else {
      deltaIso1cFails.push({ round, strayOpened, evictedHogs, ...legitRes, rest: rest.status })
      try { fs.unlinkSync(path.join(deltaIsoDir, 'invites', `${invA.id}.json`)) } catch {}
    }
  }
  ok(
    deltaIso1cPassed === 5,
    `Delta Item 1c: 2 replied hog invites (16x2=32) + 1 stray on A evicts a replied hog, not lone legit on A (${deltaIso1cPassed}/5${deltaIso1cFails.length ? ', fails=' + JSON.stringify(deltaIso1cFails.slice(0, 2)) : ''})`
  )

  // Delta Item 1d (5x on cap=16, global=32, empty-invite D arrival while B(15)/C(16) are newer than A(1)):
  // Fails 0/5 under BOTH 09be348 (oldest-overall) AND 60e11db (own-invite-first fallback to oldest-overall).
  let deltaIso1dPassed = 0
  const deltaIso1dFails = []
  for (let round = 0; round < 5; round++) {
    const invA = await mkIsoInvite(`delta-iso1d-A-${round}`)
    // Legit opens on A FIRST so A(1) is strictly older than all streams on B(15) and C(16).
    const legit = startHeldLegit(invA, deltaIsoPubHex)
    await legit.opened
    await sleep(20)

    const roundB = new Set()
    const roundC = new Set()
    let hogClosed = 0
    await Promise.all([
      ...Array.from({ length: 15 }, () => openTrackedIdle(isoInvB, roundB, () => { hogClosed++ })),
      ...Array.from({ length: 16 }, () => openTrackedIdle(isoInvC, roundC, () => { hogClosed++ }))
    ])
    // Empty invite D receives 1 arrival (global = 33 > 32) -> must evict from most-loaded C(16), NOT oldest A(1)!
    let dOpened = false
    const dStream = clientDht.connect(isoInvD.listenerPublicKey, { keyPair: DHT.keyPair(crypto.randomBytes(32)) })
    dStream.on('error', () => {})
    await new Promise(resolve => {
      const t = setTimeout(resolve, 1500)
      dStream.once('open', () => { dOpened = true; clearTimeout(t); resolve() })
      dStream.once('close', () => { clearTimeout(t); resolve() })
    })
    await waitFor(() => hogClosed >= 1 || legit.isClosed(), 500)
    const evictedHogs = hogClosed
    legit.triggerSend()
    const legitRes = await legit.done
    try { dStream.destroy() } catch {}
    for (const s of [...roundB, ...roundC]) { try { s.destroy() } catch {} }
    await sleep(40)

    const rest = legitRes.json?.ok === true
      ? await httpOverStream(
        clientDht, deltaIsoPubBuf, legit.legitKp,
        'GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n',
        5000
      )
      : { status: 0 }
    if (dOpened && evictedHogs >= 1 && legitRes.json?.ok === true && rest.status === 200) deltaIso1dPassed++
    else {
      deltaIso1dFails.push({ round, dOpened, evictedHogs, ...legitRes, rest: rest.status })
      try { fs.unlinkSync(path.join(deltaIsoDir, 'invites', `${invA.id}.json`)) } catch {}
    }
  }
  ok(
    deltaIso1dPassed === 5,
    `Delta Item 1d: empty-invite D arrival while B(15)/C(16) are newer than A(1) evicts a hog, not oldest legit on A (${deltaIso1dPassed}/5${deltaIso1dFails.length ? ', fails=' + JSON.stringify(deltaIso1dFails.slice(0, 2)) : ''})`
  )
  deltaIsoSrv.proc.kill('SIGTERM')

  // Delta Item 1e (5x on DEFAULT caps 16/128, no cap env overrides):
  // 8 saturated idle hog invites (8x16=128) + 1 stray on A -> fails 0/5 under 60e11db own-invite-first,
  // passes 5/5 under fair global eviction (most-loaded hog invite evicted instead of lone legit on A).
  const deltaDefDir = path.join(tmp, 'delta-def-state')
  const deltaDefPubHex = spawnSync(process.execPath, [CLI_MJS, '--state', deltaDefDir, 'key'], { encoding: 'utf8' }).stdout.trim()
  const deltaDefPubBuf = b4a.from(deltaDefPubHex, 'hex')
  const deltaDefStatusPath = path.join(deltaDefDir, 'status.json')
  const deltaDefSrv = spawnManaged(process.execPath, [SERVER_MJS, '--state', deltaDefDir, '--bootstrap', bootstrapStr], {
    HERMES_P2P_TICKET_SOCK: mainTicketSock,
    P2P_HOST: '127.0.0.1',
    P2P_ALLOW_POLL_MS: '150',
    P2P_PING_INTERVAL_MS: '1000',
    P2P_INVITE_DEADLINE_MS: '30000'
  })
  await waitFor(() => {
    if (!fs.existsSync(deltaDefStatusPath)) return false
    const st = JSON.parse(fs.readFileSync(deltaDefStatusPath, 'utf8'))
    return st.dht === 'ok' && st.announced === true && st.tickets === 'ok'
  }, 10000)

  const mkDefInvite = async (label) => {
    const cli = await runCmd(process.execPath, [
      CLI_MJS, '--state', deltaDefDir, 'invite', '--label', label, '--ttl', '10m', '--bootstrap', bootstrapStr
    ])
    const inv = decodeInvite(cli.stdout.trim())
    const ready = await waitFor(() => {
      const st = JSON.parse(fs.readFileSync(deltaDefStatusPath, 'utf8'))
      return Array.isArray(st.pending_invites) && st.pending_invites.some(p => p.id === inv.id && p.listening === true)
    }, 6000)
    if (!ready) throw new Error(`delta-def invite ${label} did not listen`)
    return inv
  }

  const hogInvs = []
  const hogLives = []
  let defHogClosed = 0
  for (let h = 0; h < 8; h++) {
    hogInvs.push(await mkDefInvite(`delta-def-hog-${h}`))
    hogLives.push(new Set())
  }
  for (let h = 0; h < 8; h++) {
    await Promise.all(Array.from({ length: 16 }, () => openTrackedIdle(hogInvs[h], hogLives[h], () => { defHogClosed++ })))
  }

  let deltaIso1ePassed = 0
  const deltaIso1eFails = []
  for (let round = 0; round < 5; round++) {
    // Top up all 8 hog invites to 16 each (= 128 global default)
    for (let h = 0; h < 8; h++) {
      const need = 16 - hogLives[h].size
      if (need > 0) {
        await Promise.all(Array.from({ length: need }, () => openTrackedIdle(hogInvs[h], hogLives[h], () => { defHogClosed++ })))
      }
    }
    const baseClosed = defHogClosed
    const invA = await mkDefInvite(`delta-def-A-${round}`)
    const legit = startHeldLegit(invA, deltaDefPubHex)
    await legit.opened
    await waitFor(() => (defHogClosed - baseClosed) >= 1 || legit.isClosed(), 500)

    let strayOpened = false
    const stray = clientDht.connect(invA.listenerPublicKey, { keyPair: DHT.keyPair(crypto.randomBytes(32)) })
    stray.on('error', () => {})
    await new Promise(resolve => {
      const t = setTimeout(resolve, 1500)
      stray.once('open', () => { strayOpened = true; clearTimeout(t); resolve() })
      stray.once('close', () => { clearTimeout(t); resolve() })
    })
    await waitFor(() => (defHogClosed - baseClosed) >= 2 || legit.isClosed(), 500)
    legit.triggerSend()
    const legitRes = await legit.done
    try { stray.destroy() } catch {}

    const rest = legitRes.json?.ok === true
      ? await httpOverStream(
        clientDht, deltaDefPubBuf, legit.legitKp,
        'GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n',
        5000
      )
      : { status: 0 }
    if (strayOpened && (defHogClosed - baseClosed) >= 2 && legitRes.json?.ok === true && rest.status === 200) deltaIso1ePassed++
    else {
      deltaIso1eFails.push({ round, strayOpened, evictedHogs: defHogClosed - baseClosed, ...legitRes, rest: rest.status })
      try { fs.unlinkSync(path.join(deltaDefDir, 'invites', `${invA.id}.json`)) } catch {}
    }
  }
  for (const liveSet of hogLives) {
    for (const s of liveSet) { try { s.destroy() } catch {} }
  }
  ok(
    deltaIso1ePassed === 5,
    `Delta Item 1e: default caps (16/128) with 8 saturated idle hog invites + 1 stray on A evicts a hog, not lone legit on A (${deltaIso1ePassed}/5${deltaIso1eFails.length ? ', fails=' + JSON.stringify(deltaIso1eFails.slice(0, 2)) : ''})`
  )
  deltaDefSrv.proc.kill('SIGTERM')

  // General flush-survival invariant test ({ok:true} reply under global overflow, 5x):
  // Cork the server's stream.end({ok:true}) reply for 120ms and trigger global overflow from
  // other empty invites during the cork window. Verifies the end-to-end flush-protection
  // invariant (removing the flushing stream from both eviction sets in processLine and
  // closeInviteListener) so global overflow evicts other idle streams and never destroys {ok:true}.
  const okCorkHook = path.join(tmp, 'ok-flush-cork-hook.mjs')
  const okCorkMarker = path.join(tmp, 'ok-flush-cork-marker.txt')
  fs.writeFileSync(
    okCorkHook,
    `import fs from 'node:fs'\n` +
    `import DHT from ${JSON.stringify(hyperdhtUrl)}\n` +
    `const markerFile = process.env.P2P_TEST_OK_CORK_MARKER || ''\n` +
    `const origCreateServer = DHT.prototype.createServer\n` +
    `DHT.prototype.createServer = function (opts, onconn) {\n` +
    `  if (typeof opts === 'function') { onconn = opts; opts = {} }\n` +
    `  const wrappedOnConn = (stream) => {\n` +
    `    const origEnd = stream.end.bind(stream)\n` +
    `    stream.end = function (...a) {\n` +
    `      const first = typeof a[0] === 'string' ? a[0] : (Buffer.isBuffer(a[0]) ? a[0].toString('utf8') : '')\n` +
    `      if (first.includes('"ok":true')) {\n` +
    `        stream.cork()\n` +
    `        const ret = origEnd(...a)\n` +
    `        if (markerFile) { try { fs.appendFileSync(markerFile, 'ok\\n') } catch {} }\n` +
    `        setTimeout(() => { try { stream.uncork() } catch {} }, 120)\n` +
    `        return ret\n` +
    `      }\n` +
    `      return origEnd(...a)\n` +
    `    }\n` +
    `    if (onconn) onconn(stream)\n` +
    `  }\n` +
    `  return origCreateServer.call(this, opts, wrappedOnConn)\n` +
    `}\n`
  )
  const deltaOkDir = path.join(tmp, 'delta-ok-state')
  const deltaOkPubHex = spawnSync(process.execPath, [CLI_MJS, '--state', deltaOkDir, 'key'], { encoding: 'utf8' }).stdout.trim()
  const deltaOkPubBuf = b4a.from(deltaOkPubHex, 'hex')
  const deltaOkStatusPath = path.join(deltaOkDir, 'status.json')
  const deltaOkSrv = spawnManaged(
    process.execPath,
    ['--import', okCorkHook, SERVER_MJS, '--state', deltaOkDir, '--bootstrap', bootstrapStr],
    {
      HERMES_P2P_TICKET_SOCK: mainTicketSock,
      P2P_HOST: '127.0.0.1',
      P2P_ALLOW_POLL_MS: '150',
      P2P_PING_INTERVAL_MS: '1000',
      P2P_INVITE_MAX_CONCURRENT: '4',
      P2P_INVITE_MAX_GLOBAL_CONCURRENT: '4',
      P2P_INVITE_DEADLINE_MS: '10000',
      P2P_TEST_OK_CORK_MARKER: okCorkMarker
    }
  )
  await waitFor(() => {
    if (!fs.existsSync(deltaOkStatusPath)) return false
    const st = JSON.parse(fs.readFileSync(deltaOkStatusPath, 'utf8'))
    return st.dht === 'ok' && st.announced === true && st.tickets === 'ok'
  }, 10000)

  const mkOkFlushInvite = async (label) => {
    const cli = await runCmd(process.execPath, [
      CLI_MJS, '--state', deltaOkDir, 'invite', '--label', label, '--ttl', '10m', '--bootstrap', bootstrapStr
    ])
    const inv = decodeInvite(cli.stdout.trim())
    const ready = await waitFor(() => {
      const st = JSON.parse(fs.readFileSync(deltaOkStatusPath, 'utf8'))
      return Array.isArray(st.pending_invites) && st.pending_invites.some(p => p.id === inv.id && p.listening === true)
    }, 6000)
    if (!ready) throw new Error(`delta-ok invite ${label} did not listen`)
    return inv
  }

  const okInvB = await mkOkFlushInvite('delta-ok-B')
  const okInvC = await mkOkFlushInvite('delta-ok-C')
  const okInvD = await mkOkFlushInvite('delta-ok-D')
  let deltaOkPassed = 0
  const deltaOkFails = []
  for (let round = 0; round < 5; round++) {
    const invA = await mkOkFlushInvite(`delta-ok-A-${round}`)
    const roundStreams = []
    let cClosed = 0
    // Fill 3 idle streams on C (global = 3)
    const cOpened = []
    for (let j = 0; j < 3; j++) {
      const s = clientDht.connect(okInvC.listenerPublicKey, { keyPair: DHT.keyPair(crypto.randomBytes(32)) })
      s.on('error', () => {})
      s.once('close', () => { cClosed++ })
      roundStreams.push(s)
      cOpened.push(new Promise(resolve => {
        const t = setTimeout(resolve, 1500)
        s.once('open', () => { clearTimeout(t); resolve() })
        s.once('close', () => { clearTimeout(t); resolve() })
      }))
    }
    await Promise.all(cOpened)

    // Start legit redemption on A (server corks {ok:true} for 120ms and appends a line to okCorkMarker)
    const legitKp = DHT.keyPair(crypto.randomBytes(32))
    const legitPayload = JSON.stringify({ v: 1, s: deltaOkPubHex, auth: invA.authB64u }) + '\n'
    const legitPromise = new Promise(resolve => {
      const s = clientDht.connect(invA.listenerPublicKey, { keyPair: legitKp })
      const cs = []
      let errCode = null
      let settled = false
      const finish = (timedOut) => {
        if (settled) return
        settled = true
        clearTimeout(t)
        const line = Buffer.concat(cs).toString('utf8').split('\n')[0] || ''
        let json = null
        try { if (line) json = JSON.parse(line) } catch {}
        resolve({ timedOut, errCode, json })
      }
      const t = setTimeout(() => { try { s.destroy() } catch {}; finish(true) }, 5000)
      s.on('open', () => { s.write(legitPayload) })
      s.on('data', c => cs.push(c))
      s.on('end', () => { try { s.end() } catch {} })
      s.on('error', e => { errCode = e.code || e.message })
      s.on('close', () => finish(false))
    })
    const sawMarker = await waitFor(() => {
      if (!fs.existsSync(okCorkMarker)) return false
      return fs.readFileSync(okCorkMarker, 'utf8').trim().split('\n').filter(Boolean).length >= round + 1
    }, 3000)

    // Immediately overflow global cap=4 from B and D (empty invites -> global fallback runs during A's corked flush!)
    if (sawMarker) {
      for (const targetInv of [okInvB, okInvD, okInvB, okInvD]) {
        const s = clientDht.connect(targetInv.listenerPublicKey, { keyPair: DHT.keyPair(crypto.randomBytes(32)) })
        s.on('error', () => {})
        roundStreams.push(s)
      }
      await waitFor(() => cClosed >= 1, 500)
    }

    const evictedC = cClosed
    const legitRes = await legitPromise
    for (const s of roundStreams) { try { s.destroy() } catch {} }
    await sleep(30) // let server clean up closed streams before next round

    const rest = legitRes.json?.ok === true
      ? await httpOverStream(
        clientDht, deltaOkPubBuf, legitKp,
        'GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n',
        5000
      )
      : { status: 0 }
    if (sawMarker && evictedC >= 1 && legitRes.errCode === null && legitRes.json?.ok === true && legitRes.json?.label === `delta-ok-A-${round}` && rest.status === 200) {
      deltaOkPassed++
    } else {
      deltaOkFails.push({ round, sawMarker, evictedC, errCode: legitRes.errCode, timedOut: legitRes.timedOut, json: legitRes.json, rest: rest.status })
      try { fs.unlinkSync(path.join(deltaOkDir, 'invites', `${invA.id}.json`)) } catch {}
    }
  }
  ok(
    deltaOkPassed === 5,
    `Flush-survival invariant: global overflow during corked {ok:true} flush never destroys the {ok:true} stream (${deltaOkPassed}/5${deltaOkFails.length ? ', fails=' + JSON.stringify(deltaOkFails.slice(0, 2)) : ''})`
  )
  deltaOkSrv.proc.kill('SIGTERM')

  // ---------- Socket ticketer client & relay tests (Plan B: split trust domains) ----------
  console.log('\n== socket ticketer client & relay resilience (reconnect, malformed, oversized, slow, unsupported)')
  const sockTestDir = path.join(tmp, 'sock-ticketer-state')
  const sockTestPubHex = spawnSync(process.execPath, [CLI_MJS, '--state', sockTestDir, 'key'], { encoding: 'utf8' }).stdout.trim()
  const sockTestPubBuf = b4a.from(sockTestPubHex, 'hex')
  spawnSync(process.execPath, [CLI_MJS, '--state', sockTestDir, 'pair', pairedHex, 'sock-cli'], { encoding: 'utf8' })
  const sockTestStatus = path.join(sockTestDir, 'status.json')

  // S1. Relay restart / automatic reconnect on same Unix socket
  const recRelaySock = path.join(tmp, 'reconn-tickets.sock')
  const recRelay1 = await startTicketRelay(recRelaySock, fakeHermes)
  const recSockSrv = spawnManaged(process.execPath, [SERVER_MJS, '--state', sockTestDir, '--bootstrap', bootstrapStr], {
    HERMES_P2P_TICKET_SOCK: recRelaySock,
    P2P_HOST: '127.0.0.1',
    P2P_TICKETER_MIN_BACKOFF_MS: '100',
    P2P_PING_INTERVAL_MS: '2000'
  })
  await waitFor(() => {
    if (!fs.existsSync(sockTestStatus)) return false
    const st = JSON.parse(fs.readFileSync(sockTestStatus, 'utf8'))
    return st.dht === 'ok' && st.announced === true && st.tickets === 'ok'
  }, 10000)
  const sr1 = await httpOverStream(clientDht, sockTestPubBuf, pairedKp, 'GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n')
  ok(sr1.status === 200, 'socket ticketer: initial request through ticket-relay.mjs succeeds (200)')

  // Kill relay #1, confirm server stays alive, then restart relay #2 on same socket -> reconnects & serves 200
  recRelay1.proc.kill('SIGTERM')
  await waitFor(() => recRelay1.proc.exitCode !== null, 3000)
  await waitFor(() => {
    const st = JSON.parse(fs.readFileSync(sockTestStatus, 'utf8'))
    return st.tickets === 'error'
  }, 3000)
  const recRelay2 = await startTicketRelay(recRelaySock, fakeHermes)
  const reconnected = await waitFor(() => {
    const st = JSON.parse(fs.readFileSync(sockTestStatus, 'utf8'))
    return st.tickets === 'ok'
  }, 6000)
  const sr2 = await httpOverStream(clientDht, sockTestPubBuf, pairedKp, 'GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n')
  ok(Boolean(reconnected) && sr2.status === 200 && recSockSrv.proc.exitCode === null,
    'socket ticketer: automatically reconnects after ticket-relay restart and serves 200')
  recSockSrv.proc.kill('SIGTERM')
  recRelay2.proc.kill('SIGTERM')

  // S2. Unsupported `missing_cmd` stderr relayed by ticket-relay.mjs -> status.tickets === 'unsupported'
  const missCmdDir = path.join(tmp, 'misscmd-state')
  spawnSync(process.execPath, [CLI_MJS, '--state', missCmdDir, 'key'], { encoding: 'utf8' })
  const mcCtrl = path.join(tmp, 'mc-ctrl.json')
  const mcHermes = path.join(tmp, 'mc-hermes.mjs')
  fs.writeFileSync(mcCtrl, JSON.stringify({ mode: 'missing_cmd', apiOrigin: `http://127.0.0.1:${gw2.port}` }))
  makeFakeHermesScript(mcHermes, mcCtrl, path.join(tmp, 'mc-t.jsonl'), path.join(tmp, 'mc-m.jsonl'))
  const mcSock = path.join(tmp, 'mc-tickets.sock')
  const mcRelay = await startTicketRelay(mcSock, mcHermes)
  const mcSrv = spawnManaged(process.execPath, [SERVER_MJS, '--state', missCmdDir, '--bootstrap', bootstrapStr], {
    HERMES_P2P_TICKET_SOCK: mcSock,
    P2P_HOST: '127.0.0.1',
    P2P_PING_TIMEOUT_MS: '1000'
  })
  const mcSt = await waitFor(() => {
    const p = path.join(missCmdDir, 'status.json')
    if (!fs.existsSync(p)) return false
    const st = JSON.parse(fs.readFileSync(p, 'utf8'))
    return st.tickets === 'unsupported' ? st : false
  }, 6000)
  ok(Boolean(mcSt), 'ticket-relay.mjs maps missing `tickets` subcommand stderr to status.tickets = unsupported')
  mcSrv.proc.kill('SIGTERM')
  mcRelay.proc.kill('SIGTERM')

  // S3. Untrusted Unix socket fuzzing: malformed JSON (pre-hello + post-hello), oversized line (> cap), and slow/silent peer
  const fuzzDir = path.join(tmp, 'fuzz-ticketer-state')
  const fuzzPubHex = spawnSync(process.execPath, [CLI_MJS, '--state', fuzzDir, 'key'], { encoding: 'utf8' }).stdout.trim()
  const fuzzPubBuf = b4a.from(fuzzPubHex, 'hex')
  spawnSync(process.execPath, [CLI_MJS, '--state', fuzzDir, 'pair', pairedHex, 'fuzz-cli'], { encoding: 'utf8' })
  const fuzzStatus = path.join(fuzzDir, 'status.json')
  const fuzzSock = path.join(tmp, 'fuzz-tickets.sock')
  const validHelloLine = JSON.stringify({ type: 'hello', protocol: 1, endpoint: { api_origin: `http://127.0.0.1:${gw2.port}`, instance_id: 'fuzz' } }) + '\n'
  const issueValidTicket = (req) => {
    const tk = 'tk_' + crypto.randomBytes(16).toString('hex')
    fs.appendFileSync(ticketsFile, JSON.stringify({ ticket: tk, purpose: req.purpose, profile: 'profile' in req ? req.profile : null }) + '\n')
    return JSON.stringify({ id: req.id, ok: true, ticket: tk, expires_in: 60 }) + '\n'
  }
  // Sequence of behaviors for each incoming Unix socket connection:
  //   conn 1: silent (triggers hello timeout at 500ms)
  //   conn 2: malformed pre-hello JSON
  //   conn 3: oversized pre-hello line (no newline, 1024B > 512B cap)
  //   conn 4: valid hello, then malformed JSON on first mint request
  //   conn 5: valid hello, then oversized line (1024B > 512B cap) on mint request
  //   conn 6: valid hello, then silent on mint request (triggers mint timeout at 500ms)
  //   conn 7+: valid hello + valid ticket!
  let fuzzConnNum = 0
  const fuzzModesSeen = []
  const fuzzUnixSrv = net.createServer(sock => {
    const n = ++fuzzConnNum
    fuzzModesSeen.push(n)
    sock.on('error', () => {})
    if (n === 1) {
      // Slow/silent pre-hello peer (never writes hello)
      return
    }
    if (n === 2) {
      sock.write('{corrupt-pre-hello\n')
      return
    }
    if (n === 3) {
      sock.write('X'.repeat(1024)) // > 512 byte cap without newline
      return
    }
    sock.write(validHelloLine)
    let buf = ''
    sock.on('data', chunk => {
      buf += chunk.toString('utf8')
      let nl
      while ((nl = buf.indexOf('\n')) !== -1) {
        const line = buf.slice(0, nl)
        buf = buf.slice(nl + 1)
        let req
        try { req = JSON.parse(line) } catch { continue }
        if (n === 4) {
          sock.write('NOT_JSON_POST_HELLO\n')
          return
        }
        if (n === 5) {
          sock.write('{"id":"1","pad":"' + 'Z'.repeat(1024) + '"}\n')
          return
        }
        if (n === 6) {
          // Slow/silent post-hello mint: never replies -> triggers MINT_TIMEOUT_MS + retry
          return
        }
        sock.write(issueValidTicket(req))
      }
    })
  })
  await new Promise(resolve => fuzzUnixSrv.listen(fuzzSock, resolve))
  const fuzzSrv = spawnManaged(process.execPath, [SERVER_MJS, '--state', fuzzDir, '--bootstrap', bootstrapStr], {
    HERMES_P2P_TICKET_SOCK: fuzzSock,
    P2P_HOST: '127.0.0.1',
    P2P_MINT_TIMEOUT_MS: '500',
    P2P_TICKETER_MIN_BACKOFF_MS: '60',
    P2P_MAX_TICKETER_LINE_BYTES: '512',
    P2P_PING_INTERVAL_MS: '2000'
  })
  try {
    // Wait until server survives conns 1 (hello timeout), 2 (malformed pre-hello), 3 (oversized pre-hello) and reaches conn 4 (ready)
    const fuzzReady4 = await waitFor(() => {
      if (!fs.existsSync(fuzzStatus)) return false
      const st = JSON.parse(fs.readFileSync(fuzzStatus, 'utf8'))
      return fuzzConnNum >= 4 && st.dht === 'ok' && st.announced === true && st.tickets === 'ok'
    }, 10000)
    ok(Boolean(fuzzReady4) && fuzzSrv.proc.exitCode === null,
      `socket ticketer: survived pre-hello timeout, malformed JSON, and >512B overflow (conns=${fuzzConnNum})`)

    // Request 1 hits conn 4 (malformed post-hello) -> single retry hits conn 5 (oversized post-hello) -> 503 fast, no crash
    const fReq1 = await httpOverStream(clientDht, fuzzPubBuf, pairedKp, 'GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n')
    ok(fReq1.status === 503 && fuzzConnNum >= 5 && fuzzSrv.proc.exitCode === null,
      `socket ticketer: post-hello malformed JSON + oversized line fail cleanly with 503 (conns=${fuzzConnNum})`)

    // Request 2 hits conn 6 (slow/silent mint timeout ~500ms) -> single retry hits conn 7 (healthy!) -> 200!
    const fReq2 = await httpOverStream(clientDht, fuzzPubBuf, pairedKp, 'GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n')
    const fLogs = fuzzSrv.logs()
    ok(
      fReq2.status === 200 &&
      fuzzConnNum >= 7 &&
      fLogs.includes('hello timeout') &&
      fLogs.includes('malformed JSON') &&
      fLogs.includes('exceeded 512 bytes'),
      `socket ticketer: slow mint timeout retries onto healthy conn and returns 200 (conns=${fuzzConnNum})`
    )
  } finally {
    fuzzSrv.proc.kill('SIGTERM')
    try { fuzzUnixSrv.close() } catch {}
    try { fs.unlinkSync(fuzzSock) } catch {}
  }

  // S4. Missing Unix socket fails fast with 503 (retryable=false) without retrying synchronously
  const noSockDir = path.join(tmp, 'nosock-state')
  const noSockPubHex = spawnSync(process.execPath, [CLI_MJS, '--state', noSockDir, 'key'], { encoding: 'utf8' }).stdout.trim()
  const noSockPubBuf = b4a.from(noSockPubHex, 'hex')
  spawnSync(process.execPath, [CLI_MJS, '--state', noSockDir, 'pair', pairedHex, 'nosock-cli'], { encoding: 'utf8' })
  const noSockSrv = spawnManaged(process.execPath, [SERVER_MJS, '--state', noSockDir, '--bootstrap', bootstrapStr], {
    HERMES_P2P_TICKET_SOCK: path.join(tmp, 'does-not-exist-tickets.sock'),
    P2P_HOST: '127.0.0.1',
    P2P_TICKETER_MIN_BACKOFF_MS: '60000',
    P2P_PING_INTERVAL_MS: '2000'
  })
  const noSockStatus = path.join(noSockDir, 'status.json')
  await waitFor(() => {
    if (!fs.existsSync(noSockStatus)) return false
    const st = JSON.parse(fs.readFileSync(noSockStatus, 'utf8'))
    return st.dht === 'ok' && st.announced === true && st.tickets === 'error'
  }, 10000)
  const noSockT0 = Date.now()
  const rNoSock = await httpOverStream(clientDht, noSockPubBuf, pairedKp, 'GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n')
  const noSockMs = Date.now() - noSockT0
  ok(
    rNoSock.status === 503 && noSockMs < 1500 && !noSockSrv.logs().includes('retrying once'),
    `socket ticketer: missing Unix socket fails fast with 503 (${noSockMs}ms) without retrying`
  )
  noSockSrv.proc.kill('SIGTERM')

  // ---------- Pre-auth stream pool (C1 / 4a) ----------
  console.log('\n== pre-auth stream pool (C1 / 4a) & client.mjs local bearer token (C2 / 3)')
  const preDir = path.join(tmp, 'preauth-state')
  const prePubHex = spawnSync(process.execPath, [CLI_MJS, '--state', preDir, 'key'], { encoding: 'utf8' }).stdout.trim()
  const prePubBuf = b4a.from(prePubHex, 'hex')
  const preRevKp = DHT.keyPair(crypto.randomBytes(32))
  const preRevHex = b4a.toString(preRevKp.publicKey, 'hex')
  spawnSync(process.execPath, [CLI_MJS, '--state', preDir, 'pair', pairedHex, 'pre-cli'], { encoding: 'utf8' })
  spawnSync(process.execPath, [CLI_MJS, '--state', preDir, 'pair', bridgePubHex, 'pre-bridge'], { encoding: 'utf8' })
  spawnSync(process.execPath, [CLI_MJS, '--state', preDir, 'pair', preRevHex, 'pre-rev'], { encoding: 'utf8' })
  const preStatusPath = path.join(preDir, 'status.json')
  const preSrv = spawnManaged(process.execPath, [SERVER_MJS, '--state', preDir, '--bootstrap', bootstrapStr], {
    HERMES_P2P_TICKET_SOCK: mainTicketSock,
    P2P_HOST: '127.0.0.1',
    P2P_ALLOW_POLL_MS: '150',
    P2P_PING_INTERVAL_MS: '2000',
    P2P_MAX_STREAMS_PER_PEER: '4',
    P2P_PRE_AUTH_MAX_STREAMS: '8',
    P2P_PRE_AUTH_DEADLINE_MS: '800'
  })
  await waitFor(() => {
    if (!fs.existsSync(preStatusPath)) return false
    const st = JSON.parse(fs.readFileSync(preStatusPath, 'utf8'))
    return st.dht === 'ok' && st.announced === true && st.tickets === 'ok'
  }, 10000)

  // C1.1: 6 silent streams (> MAX_STREAMS_PER_PEER=4) do NOT consume per-peer slots; same peer's active request returns 200
  const silentStreams = []
  for (let i = 0; i < 6; i++) {
    const s = clientDht.connect(prePubBuf, { keyPair: pairedKp })
    s.on('error', () => {})
    await new Promise(resolve => {
      const t = setTimeout(resolve, 2000)
      s.once('open', () => { clearTimeout(t); resolve() })
      s.once('close', () => { clearTimeout(t); resolve() })
    })
    silentStreams.push(s)
  }
  await sleep(100)
  const stDuringSilent = JSON.parse(fs.readFileSync(preStatusPath, 'utf8'))
  const preActiveResp = await httpOverStream(
    clientDht, prePubBuf, pairedKp,
    'GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n'
  )
  ok(
    stDuringSilent.connections === 0 && preActiveResp.status === 200,
    `C1: 6 silent streams (> MAX_STREAMS_PER_PEER=4) consume 0 per-peer slots (conns=${stDuringSilent.connections}) and active request returns 200`
  )
  for (const s of silentStreams) { try { s.destroy() } catch {} }
  await sleep(100)

  // C1.2: Per-peer & global pre-auth pool caps tested with a LONG (30s) first-byte deadline
  // so deadline expiry cannot mask a broken cap (review 9a + nit 12).
  const capDir = path.join(tmp, 'preauth-cap-state')
  const capPubHex = spawnSync(process.execPath, [CLI_MJS, '--state', capDir, 'key'], { encoding: 'utf8' }).stdout.trim()
  const capPubBuf = b4a.from(capPubHex, 'hex')
  const capPeer2Kp = DHT.keyPair(crypto.randomBytes(32))
  const capPeer2Hex = b4a.toString(capPeer2Kp.publicKey, 'hex')
  spawnSync(process.execPath, [CLI_MJS, '--state', capDir, 'pair', pairedHex, 'cap-peer1'], { encoding: 'utf8' })
  spawnSync(process.execPath, [CLI_MJS, '--state', capDir, 'pair', capPeer2Hex, 'cap-peer2'], { encoding: 'utf8' })
  const capStatusPath = path.join(capDir, 'status.json')
  const capSrv = spawnManaged(process.execPath, [SERVER_MJS, '--state', capDir, '--bootstrap', bootstrapStr], {
    HERMES_P2P_TICKET_SOCK: mainTicketSock,
    P2P_HOST: '127.0.0.1',
    P2P_ALLOW_POLL_MS: '150',
    P2P_PING_INTERVAL_MS: '2000',
    P2P_MAX_STREAMS_PER_PEER: '4',
    P2P_PRE_AUTH_MAX_STREAMS: '8',
    P2P_PRE_AUTH_MAX_PER_PEER: '6',
    P2P_PRE_AUTH_DEADLINE_MS: '30000'
  })
  await waitFor(() => {
    if (!fs.existsSync(capStatusPath)) return false
    const st = JSON.parse(fs.readFileSync(capStatusPath, 'utf8'))
    return st.dht === 'ok' && st.announced === true && st.tickets === 'ok'
  }, 10000)

  const capPeer2Streams = []
  const capPeer2Closed = []
  for (let i = 0; i < 2; i++) {
    const s = clientDht.connect(capPubBuf, { keyPair: capPeer2Kp })
    s.on('error', () => {})
    s.once('close', () => capPeer2Closed.push(i))
    await new Promise(resolve => {
      const t = setTimeout(resolve, 2000)
      s.once('open', () => { clearTimeout(t); resolve() })
      s.once('close', () => { clearTimeout(t); resolve() })
    })
    capPeer2Streams.push(s)
  }
  const capPeer1Streams = []
  const capPeer1Closed = []
  for (let i = 0; i < 8; i++) {
    const s = clientDht.connect(capPubBuf, { keyPair: pairedKp })
    s.on('error', () => {})
    s.once('close', () => capPeer1Closed.push(i))
    await new Promise(resolve => {
      const t = setTimeout(resolve, 2000)
      s.once('open', () => { clearTimeout(t); resolve() })
      s.once('close', () => { clearTimeout(t); resolve() })
    })
    capPeer1Streams.push(s)
  }
  const peerCapEvicted = await waitFor(() => [0, 1].every(idx => capPeer1Closed.includes(idx)), 1500)
  await sleep(150)
  ok(
    Boolean(peerCapEvicted) && capPeer1Closed.length === 2 && capPeer2Closed.length === 0,
    `C1: per-peer pre-auth cap (6, deadline=30s) evicts peer1 oldest 2 (closed=${capPeer1Closed.join(',')}) without touching peer2 (peer2Closed=${capPeer2Closed.length})`
  )

  // Now exceed global cap (8) by opening 3 more silent streams from peer2 -> evicts globally oldest 3 (peer2[0..1] + peer1[2])
  for (let i = 2; i < 5; i++) {
    const s = clientDht.connect(capPubBuf, { keyPair: capPeer2Kp })
    s.on('error', () => {})
    s.once('close', () => capPeer2Closed.push(i))
    await new Promise(resolve => {
      const t = setTimeout(resolve, 2000)
      s.once('open', () => { clearTimeout(t); resolve() })
      s.once('close', () => { clearTimeout(t); resolve() })
    })
    capPeer2Streams.push(s)
  }
  const globalCapEvicted = await waitFor(
    () => [0, 1].every(idx => capPeer2Closed.includes(idx)) && capPeer1Closed.includes(2),
    1500
  )
  const capStillOk = await httpOverStream(
    clientDht, capPubBuf, pairedKp,
    'GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n'
  )
  ok(
    Boolean(globalCapEvicted) && capStillOk.status === 200,
    `C1: global pre-auth cap (8, deadline=30s) evicts oldest streams across peers promptly (p1=${capPeer1Closed.join(',')}, p2=${capPeer2Closed.join(',')}) and active request succeeds`
  )
  for (const s of [...capPeer1Streams, ...capPeer2Streams]) { try { s.destroy() } catch {} }
  capSrv.proc.kill('SIGTERM')
  await sleep(100)

  // C1.3: First-byte deadline (P2P_PRE_AUTH_DEADLINE_MS=800) closes silent stream promptly
  const deadlineStart = Date.now()
  const deadlineClosedMs = await new Promise(resolve => {
    const s = clientDht.connect(prePubBuf, { keyPair: pairedKp })
    s.on('error', () => {})
    const t = setTimeout(() => { try { s.destroy() } catch {}; resolve(-1) }, 3500)
    s.once('close', () => { clearTimeout(t); resolve(Date.now() - deadlineStart) })
  })
  ok(
    deadlineClosedMs >= 500 && deadlineClosedMs < 2500,
    `C1: silent pre-auth stream closed by first-byte deadline (${deadlineClosedMs}ms, deadline=800ms)`
  )

  // C1.4: First authenticated byte promotes stream cleanly even when sent in split chunks after a pause
  const splitRes = await new Promise((resolve, reject) => {
    const s = clientDht.connect(prePubBuf, { keyPair: pairedKp })
    const chunks = []
    const t = setTimeout(() => { s.destroy(); reject(new Error('split promote timeout')) }, 6000)
    s.on('open', () => {
      setTimeout(() => {
        s.write('GET /api/sta')
        setTimeout(() => {
          s.write('tus HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n')
        }, 40)
      }, 150)
    })
    s.on('data', c => chunks.push(c))
    s.on('end', () => { clearTimeout(t); s.end(); resolve(Buffer.concat(chunks).toString('utf8')) })
    s.on('error', e => { clearTimeout(t); reject(e) })
  })
  ok(splitRes.startsWith('HTTP/1.1 200'), 'C1: first authenticated byte promotes delayed split-chunk stream cleanly (200)')

  // C1.5: Live revocation also destroys silent streams in pre-auth pool
  const revPreSock = clientDht.connect(prePubBuf, { keyPair: preRevKp })
  revPreSock.on('error', () => {})
  await new Promise(resolve => {
    const t = setTimeout(resolve, 2000)
    revPreSock.once('open', () => { clearTimeout(t); resolve() })
    revPreSock.once('close', () => { clearTimeout(t); resolve() })
  })
  let revPreClosed = revPreSock.destroyed
  revPreSock.once('close', () => { revPreClosed = true })
  await runCmd(process.execPath, [CLI_MJS, '--state', preDir, 'unpair', 'pre-rev', '--wait', '3'])
  const revPreClosedOk = await waitFor(() => revPreClosed, 2000)
  ok(Boolean(revPreClosedOk), 'C1: unpair revokes and closes silent streams waiting in pre-auth pool')

  // ---------- client.mjs local bearer token (C2 / 3) ----------
  // Instrument DHT.prototype.connect to prove missing/wrong token returns 401 BEFORE any DHT dial!
  const dialHook = path.join(tmp, 'client-dial-hook.mjs')
  const dialCountFile = path.join(tmp, 'client-dial-count.txt')
  fs.writeFileSync(dialCountFile, '')
  fs.writeFileSync(
    dialHook,
    `import fs from 'node:fs'\n` +
    `import DHT from ${JSON.stringify(hyperdhtUrl)}\n` +
    `const f = ${JSON.stringify(dialCountFile)}\n` +
    `const orig = DHT.prototype.connect\n` +
    `DHT.prototype.connect = function (...a) {\n` +
    `  fs.appendFileSync(f, 'dial\\n')\n` +
    `  return orig.apply(this, a)\n` +
    `}\n`
  )
  const tokBridge = spawnManaged(
    process.execPath,
    ['--import', dialHook, CLIENT_MJS, prePubHex, '--port', '0', '--state', clientStateDir, '--bootstrap', bootstrapStr],
    { P2P_HOST: '127.0.0.1' }
  )
  const tokBridgePort = await waitFor(() => {
    const m = tokBridge.logs().match(/forwarding 127\.0\.0\.1:(\d+)/)
    return m && extractBridgeToken(tokBridge.logs()) ? Number(m[1]) : false
  }, 8000)
  const tokBridgeSecret = extractBridgeToken(tokBridge.logs())
  const dialCount = () => fs.readFileSync(dialCountFile, 'utf8').split('\n').filter(Boolean).length

  // C2.1: Missing token -> 401 BEFORE any DHT dial
  const rNoTok = await rawTcpHttp(tokBridgePort, `GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:${tokBridgePort}\r\nConnection: close\r\n\r\n`)
  ok(rNoTok.status === 401 && dialCount() === 0,
    `C2: missing bridge token returns 401 before any DHT dial (status=${rNoTok.status}, dials=${dialCount()})`)

  // C2.2: Wrong header token & wrong WS subprotocol token & duplicate token -> 401 BEFORE any DHT dial
  const rWrongHdr = await rawTcpHttp(tokBridgePort, `GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:${tokBridgePort}\r\nX-Hermes-Gateway-Ticket: wrong-token-value\r\nConnection: close\r\n\r\n`)
  const rWrongWs = await rawTcpHttp(
    tokBridgePort,
    `GET /api/ws HTTP/1.1\r\nHost: 127.0.0.1:${tokBridgePort}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ${crypto.randomBytes(16).toString('base64')}\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: hermes-gateway-v1, hermes-gateway-ticket.p2p\r\n\r\n`
  )
  const rDupTok = await rawTcpHttp(
    tokBridgePort,
    `GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:${tokBridgePort}\r\nX-Hermes-Gateway-Ticket: ${tokBridgeSecret}\r\nX-Hermes-Gateway-Ticket: ${tokBridgeSecret}\r\nConnection: close\r\n\r\n`
  )
  ok(
    rWrongHdr.status === 401 && rWrongWs.status === 401 && rDupTok.status === 401 && dialCount() === 0,
    `C2: wrong header (${rWrongHdr.status}), wrong WS subprotocol (${rWrongWs.status}), and duplicate token (${rDupTok.status}) return 401 with 0 DHT dials (dials=${dialCount()})`
  )

  // C2.3: Valid header token -> 200, dials DHT once, token is stripped before reaching gateway
  const gwCountBefore = gw2.seenRequests.length
  const rRightHdr = await rawTcpHttp(
    tokBridgePort,
    `GET /api/status?toktest=hdr HTTP/1.1\r\nHost: 127.0.0.1:${tokBridgePort}\r\nX-Hermes-Gateway-Ticket: ${tokBridgeSecret}\r\nConnection: close\r\n\r\n`
  )
  const seenHdrReq = gw2.seenRequests.slice(gwCountBefore).find(r => r.url === '/api/status?toktest=hdr')
  ok(
    rRightHdr.status === 200 &&
    dialCount() === 1 &&
    Boolean(seenHdrReq) &&
    seenHdrReq.headers['x-hermes-gateway-ticket'] !== tokBridgeSecret &&
    !preSrv.logs().includes(tokBridgeSecret),
    'C2: valid header token succeeds (200), dials DHT, and strips local token before forwarding'
  )

  // C2.4: Valid WS subprotocol token (hermes-gateway-ticket.<tok>) -> WS 101 works and local token is stripped
  const wsUpBefore = gw2.seenUpgrades.length
  const wsBridgeRes = await new Promise((resolve, reject) => {
    const s = net.connect({ port: tokBridgePort, host: '127.0.0.1' }, () => {
      const k = crypto.randomBytes(16).toString('base64')
      s.write(
        `GET /api/ws HTTP/1.1\r\nHost: 127.0.0.1:${tokBridgePort}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n` +
        `Sec-WebSocket-Key: ${k}\r\nSec-WebSocket-Version: 13\r\n` +
        `Sec-WebSocket-Protocol: hermes-gateway-v1, hermes-gateway-ticket.${tokBridgeSecret}\r\n\r\n`
      )
    })
    let buf = Buffer.alloc(0)
    const t = setTimeout(() => { s.destroy(); reject(new Error('ws bridge timeout')) }, 8000)
    s.on('data', c => {
      buf = Buffer.concat([buf, c])
      const sep = buf.indexOf('\r\n\r\n')
      if (sep === -1) return
      const head = buf.subarray(0, sep).toString('latin1')
      const m = head.match(/^HTTP\/1\.1 (\d{3})/)
      const status = m ? Number(m[1]) : 0
      const rest = buf.subarray(sep + 4)
      const frame = decodeWsFirstTextFrame(rest)
      if (status !== 101 || frame !== null) {
        clearTimeout(t)
        s.destroy()
        resolve({ status, firstMsg: frame ? JSON.parse(frame) : null })
      }
    })
    s.on('error', e => { clearTimeout(t); reject(e) })
  })
  const seenWsUp = gw2.seenUpgrades[wsUpBefore]
  ok(
    wsBridgeRes.status === 101 &&
    wsBridgeRes.firstMsg?.purpose === 'interactive' &&
    Boolean(seenWsUp) &&
    Array.isArray(wsBridgeRes.firstMsg?.protos) &&
    !wsBridgeRes.firstMsg.protos.some(p => String(p).includes(tokBridgeSecret)),
    'C2: valid WS subprotocol token upgrades (101) and strips local token before forwarding'
  )

  // C2.6: Per-request auth + Host check + token stripping on keep-alive, pipelined, chunked, and mid-connection Upgrade
  function readOneHttpResp (sock, state, timeoutMs = 6000) {
    return new Promise((resolve, reject) => {
      const t = setTimeout(() => { cleanup(); reject(new Error('ka resp timeout')) }, timeoutMs)
      const tryParse = () => {
        const sep = state.buf.indexOf('\r\n\r\n')
        if (sep === -1) return false
        const head = state.buf.subarray(0, sep).toString('latin1')
        const sm = head.match(/^HTTP\/1\.[01] (\d{3})/)
        const status = sm ? Number(sm[1]) : 0
        if (status === 101) {
          const rest = state.buf.subarray(sep + 4)
          const frame = decodeWsFirstTextFrame(rest)
          if (frame === null) return false
          state.buf = Buffer.alloc(0)
          cleanup()
          resolve({ status, head, body: frame, firstMsg: JSON.parse(frame) })
          return true
        }
        const clm = head.match(/\r\nContent-Length:\s*(\d+)/i)
        const cl = clm ? Number(clm[1]) : 0
        if (state.buf.length < sep + 4 + cl) return false
        const body = state.buf.subarray(sep + 4, sep + 4 + cl).toString('utf8')
        state.buf = state.buf.subarray(sep + 4 + cl)
        cleanup()
        resolve({ status, head, body })
        return true
      }
      const onData = c => { state.buf = Buffer.concat([state.buf, c]); tryParse() }
      const onErr = e => { cleanup(); reject(e) }
      const onEnd = () => {
        if (!tryParse()) { cleanup(); resolve({ status: 0, head: '', body: state.buf.toString('utf8'), eof: true }) }
      }
      const cleanup = () => {
        clearTimeout(t)
        sock.removeListener('data', onData)
        sock.removeListener('error', onErr)
        sock.removeListener('end', onEnd)
      }
      sock.on('data', onData)
      sock.on('error', onErr)
      sock.on('end', onEnd)
      tryParse()
    })
  }

  // C2.6a: Auth'd Req 1 (200) -> unauth'd Req 2 on same keep-alive socket -> 401 (never reaches gateway)
  const kaUnauthBefore = gw2.seenRequests.length
  const kaUnauthRes = await new Promise((resolve, reject) => {
    const s = net.connect({ port: tokBridgePort, host: '127.0.0.1' }, async () => {
      try {
        const st = { buf: Buffer.alloc(0) }
        s.write(`GET /api/status?ka=u1 HTTP/1.1\r\nHost: 127.0.0.1:${tokBridgePort}\r\nX-Hermes-Gateway-Ticket: ${tokBridgeSecret}\r\nConnection: keep-alive\r\n\r\n`)
        const r1 = await readOneHttpResp(s, st)
        s.write(`GET /api/status?ka=u2-unauth HTTP/1.1\r\nHost: 127.0.0.1:${tokBridgePort}\r\nConnection: keep-alive\r\n\r\n`)
        const r2 = await readOneHttpResp(s, st)
        s.destroy()
        resolve({ r1, r2 })
      } catch (e) { s.destroy(); reject(e) }
    })
    s.on('error', reject)
  })
  const kaUnauthLeaked = gw2.seenRequests.slice(kaUnauthBefore).some(r => r.url === '/api/status?ka=u2-unauth')
  ok(
    kaUnauthRes.r1.status === 200 && kaUnauthRes.r2.status === 401 && !kaUnauthLeaked,
    `C2.6a: keep-alive req 1 (200) -> unauthenticated req 2 returns 401 (got ${kaUnauthRes.r2.status}) and never reaches gateway`
  )

  // C2.6b: Auth'd Req 1 (200) -> bad-Host Req 2 on same keep-alive socket -> 403 (never reaches gateway)
  const kaHostBefore = gw2.seenRequests.length
  const kaHostRes = await new Promise((resolve, reject) => {
    const s = net.connect({ port: tokBridgePort, host: '127.0.0.1' }, async () => {
      try {
        const st = { buf: Buffer.alloc(0) }
        s.write(`GET /api/status?ka=h1 HTTP/1.1\r\nHost: 127.0.0.1:${tokBridgePort}\r\nX-Hermes-Gateway-Ticket: ${tokBridgeSecret}\r\nConnection: keep-alive\r\n\r\n`)
        const r1 = await readOneHttpResp(s, st)
        s.write(`GET /api/status?ka=h2-evil HTTP/1.1\r\nHost: evil.attacker:9999\r\nX-Hermes-Gateway-Ticket: ${tokBridgeSecret}\r\nConnection: keep-alive\r\n\r\n`)
        const r2 = await readOneHttpResp(s, st)
        s.destroy()
        resolve({ r1, r2 })
      } catch (e) { s.destroy(); reject(e) }
    })
    s.on('error', reject)
  })
  const kaHostLeaked = gw2.seenRequests.slice(kaHostBefore).some(r => r.url === '/api/status?ka=h2-evil')
  ok(
    kaHostRes.r1.status === 200 && kaHostRes.r2.status === 403 && !kaHostLeaked,
    `C2.6b: keep-alive req 1 (200) -> bad-Host req 2 returns 403 (got ${kaHostRes.r2.status}) and never reaches gateway`
  )

  // C2.6c: Auth'd Req 1 (200) -> auth'd Req 2 (200) on same keep-alive socket -> both succeed and token stripped from req 2
  const kaBothBefore = gw2.seenRequests.length
  const kaBothRes = await new Promise((resolve, reject) => {
    const s = net.connect({ port: tokBridgePort, host: '127.0.0.1' }, async () => {
      try {
        const st = { buf: Buffer.alloc(0) }
        s.write(`GET /api/status?ka=b1 HTTP/1.1\r\nHost: 127.0.0.1:${tokBridgePort}\r\nX-Hermes-Gateway-Ticket: ${tokBridgeSecret}\r\nConnection: keep-alive\r\n\r\n`)
        const r1 = await readOneHttpResp(s, st)
        s.write(`GET /api/status?ka=b2 HTTP/1.1\r\nHost: 127.0.0.1:${tokBridgePort}\r\nX-Hermes-Gateway-Ticket: ${tokBridgeSecret}\r\nConnection: close\r\n\r\n`)
        const r2 = await readOneHttpResp(s, st)
        s.destroy()
        resolve({ r1, r2 })
      } catch (e) { s.destroy(); reject(e) }
    })
    s.on('error', reject)
  })
  const kaSeenB2 = gw2.seenRequests.slice(kaBothBefore).find(r => r.url === '/api/status?ka=b2')
  ok(
    kaBothRes.r1.status === 200 && kaBothRes.r2.status === 200 && Boolean(kaSeenB2) &&
    kaSeenB2.headers['x-hermes-gateway-ticket'] !== tokBridgeSecret,
    'C2.6c: keep-alive req 1 (200) -> authenticated req 2 (200) succeeds and strips local token from req 2'
  )

  // C2.6d: Auth'd Req 1 (200) -> unauthenticated WS Upgrade on same keep-alive socket -> 401 (never reaches gateway)
  const kaWsUnauthBefore = gw2.seenUpgrades.length
  const kaWsUnauthRes = await new Promise((resolve, reject) => {
    const s = net.connect({ port: tokBridgePort, host: '127.0.0.1' }, async () => {
      try {
        const st = { buf: Buffer.alloc(0) }
        s.write(`GET /api/status?ka=wsu1 HTTP/1.1\r\nHost: 127.0.0.1:${tokBridgePort}\r\nX-Hermes-Gateway-Ticket: ${tokBridgeSecret}\r\nConnection: keep-alive\r\n\r\n`)
        const r1 = await readOneHttpResp(s, st)
        const k = crypto.randomBytes(16).toString('base64')
        s.write(
          `GET /api/ws?ka=unauth HTTP/1.1\r\nHost: 127.0.0.1:${tokBridgePort}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n` +
          `Sec-WebSocket-Key: ${k}\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: hermes-gateway-v1\r\n\r\n`
        )
        const r2 = await readOneHttpResp(s, st)
        s.destroy()
        resolve({ r1, r2 })
      } catch (e) { s.destroy(); reject(e) }
    })
    s.on('error', reject)
  })
  ok(
    kaWsUnauthRes.r1.status === 200 && kaWsUnauthRes.r2.status === 401 &&
    gw2.seenUpgrades.length === kaWsUnauthBefore,
    `C2.6d: keep-alive req 1 (200) -> unauthenticated WS upgrade returns 401 (got ${kaWsUnauthRes.r2.status}) and never reaches gateway`
  )

  // C2.6e: Auth'd Req 1 (200) -> authenticated WS Upgrade on same keep-alive socket -> 101 and strips local token
  const kaWsAuthBefore = gw2.seenUpgrades.length
  const kaWsAuthRes = await new Promise((resolve, reject) => {
    const s = net.connect({ port: tokBridgePort, host: '127.0.0.1' }, async () => {
      try {
        const st = { buf: Buffer.alloc(0) }
        s.write(`GET /api/status?ka=wsa1 HTTP/1.1\r\nHost: 127.0.0.1:${tokBridgePort}\r\nX-Hermes-Gateway-Ticket: ${tokBridgeSecret}\r\nConnection: keep-alive\r\n\r\n`)
        const r1 = await readOneHttpResp(s, st)
        const k = crypto.randomBytes(16).toString('base64')
        s.write(
          `GET /api/ws?ka=auth HTTP/1.1\r\nHost: 127.0.0.1:${tokBridgePort}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n` +
          `Sec-WebSocket-Key: ${k}\r\nSec-WebSocket-Version: 13\r\n` +
          `Sec-WebSocket-Protocol: hermes-gateway-v1, hermes-gateway-ticket.${tokBridgeSecret}\r\n\r\n`
        )
        const r2 = await readOneHttpResp(s, st)
        s.destroy()
        resolve({ r1, r2 })
      } catch (e) { s.destroy(); reject(e) }
    })
    s.on('error', reject)
  })
  ok(
    kaWsAuthRes.r1.status === 200 && kaWsAuthRes.r2.status === 101 &&
    kaWsAuthRes.r2.firstMsg?.purpose === 'interactive' &&
    gw2.seenUpgrades.length === kaWsAuthBefore + 1 &&
    !kaWsAuthRes.r2.firstMsg.protos.some(p => String(p).includes(tokBridgeSecret)),
    'C2.6e: keep-alive req 1 (200) -> authenticated WS upgrade succeeds (101) and strips local token'
  )

  // C2.6f: Pipelined in ONE write: auth'd Req 1 + unauth'd Req 2 -> 200 then 401, req 2 never reaches gateway
  const pipeUnauthBefore = gw2.seenRequests.length
  const pipeUnauthRaw = await new Promise((resolve, reject) => {
    const s = net.connect({ port: tokBridgePort, host: '127.0.0.1', allowHalfOpen: true }, () => {
      s.write(
        `GET /api/status?tokpipe=1 HTTP/1.1\r\nHost: 127.0.0.1:${tokBridgePort}\r\nX-Hermes-Gateway-Ticket: ${tokBridgeSecret}\r\n\r\n` +
        `GET /api/status?tokpipe=2-unauth HTTP/1.1\r\nHost: 127.0.0.1:${tokBridgePort}\r\n\r\n`
      )
      s.end()
    })
    const chunks = []
    const t = setTimeout(() => { s.destroy(); reject(new Error('pipe unauth timeout')) }, 8000)
    s.on('data', c => chunks.push(c))
    s.on('end', () => { clearTimeout(t); resolve(Buffer.concat(chunks).toString('utf8')) })
    s.on('error', e => { clearTimeout(t); reject(e) })
  })
  const pipeUnauthLeaked = gw2.seenRequests.slice(pipeUnauthBefore).some(r => r.url === '/api/status?tokpipe=2-unauth')
  ok(
    pipeUnauthRaw.includes('HTTP/1.1 200 OK') &&
    pipeUnauthRaw.includes('HTTP/1.1 401 Unauthorized') &&
    !pipeUnauthLeaked,
    'C2.6f: pipelined auth req 1 + unauth req 2 returns 200 then 401 and req 2 never reaches gateway'
  )

  // C2.6g: Chunked POST Req 1 (auth'd) -> 200, then unauth'd Req 2 on same keep-alive socket -> 401
  const chunkUnauthBefore = gw2.seenRequests.length
  const chunkUnauthRes = await new Promise((resolve, reject) => {
    const s = net.connect({ port: tokBridgePort, host: '127.0.0.1' }, async () => {
      try {
        const st = { buf: Buffer.alloc(0) }
        s.write(
          `POST /api/chat?ka=chk1 HTTP/1.1\r\nHost: 127.0.0.1:${tokBridgePort}\r\n` +
          `X-Hermes-Gateway-Ticket: ${tokBridgeSecret}\r\nContent-Type: application/json\r\n` +
          `Transfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n` +
          `2\r\n{}\r\n0\r\n\r\n`
        )
        const r1 = await readOneHttpResp(s, st)
        s.write(`GET /api/status?ka=chk2-unauth HTTP/1.1\r\nHost: 127.0.0.1:${tokBridgePort}\r\nConnection: keep-alive\r\n\r\n`)
        const r2 = await readOneHttpResp(s, st)
        s.destroy()
        resolve({ r1, r2 })
      } catch (e) { s.destroy(); reject(e) }
    })
    s.on('error', reject)
  })
  const chunkUnauthLeaked = gw2.seenRequests.slice(chunkUnauthBefore).some(r => r.url === '/api/status?ka=chk2-unauth')
  ok(
    chunkUnauthRes.r1.status === 200 && chunkUnauthRes.r2.status === 401 && !chunkUnauthLeaked,
    `C2.6g: chunked POST req 1 (200) -> unauthenticated req 2 returns 401 (got ${chunkUnauthRes.r2.status}) and never reaches gateway`
  )

  // R2-11b: client.mjs rejects bare \n, bare \r, \x00 in header values with 400 BEFORE any DHT dial,
  //         and rejects forbidden/malformed chunked request trailers with 400.
  const dialsBeforeCtrl = dialCount()
  const rBareLf = await rawTcpHttp(
    tokBridgePort,
    `GET /api/status?r2=lf HTTP/1.1\r\nHost: 127.0.0.1:${tokBridgePort}\r\n` +
    `X-Hermes-Gateway-Ticket: ${tokBridgeSecret}\r\nX-Pad: a\nContent-Length: 45\r\nConnection: close\r\n\r\n`
  )
  const rBareCr = await rawTcpHttp(
    tokBridgePort,
    `GET /api/status?r2=cr HTTP/1.1\r\nHost: 127.0.0.1:${tokBridgePort}\r\n` +
    `X-Hermes-Gateway-Ticket: ${tokBridgeSecret}\r\nX-Pad: a\rX-Evil: 1\r\nConnection: close\r\n\r\n`
  )
  const rNulHdr = await rawTcpHttp(
    tokBridgePort,
    `GET /api/status?r2=nul HTTP/1.1\r\nHost: 127.0.0.1:${tokBridgePort}\r\n` +
    `X-Hermes-Gateway-Ticket: ${tokBridgeSecret}\r\nX-Pad: a\x00b\r\nConnection: close\r\n\r\n`
  )
  ok(
    rBareLf.status === 400 && rBareCr.status === 400 && rNulHdr.status === 400 &&
    dialCount() === dialsBeforeCtrl,
    `R2-11b: bare LF (${rBareLf.status}), bare CR (${rBareCr.status}), and NUL (${rNulHdr.status}) in header values rejected 400 with 0 extra DHT dials`
  )

  const rBadTrailerTok = await rawTcpHttp(
    tokBridgePort,
    `POST /api/chat?r2=trtok HTTP/1.1\r\nHost: 127.0.0.1:${tokBridgePort}\r\n` +
    `X-Hermes-Gateway-Ticket: ${tokBridgeSecret}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n` +
    `2\r\n{}\r\n0\r\nX-Hermes-Gateway-Ticket: smuggled\r\n\r\n`
  )
  const rBadTrailerLf = await rawTcpHttp(
    tokBridgePort,
    `POST /api/chat?r2=trlf HTTP/1.1\r\nHost: 127.0.0.1:${tokBridgePort}\r\n` +
    `X-Hermes-Gateway-Ticket: ${tokBridgeSecret}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n` +
    `2\r\n{}\r\n0\r\nX-Foo: a\nX-Bar: b\r\n\r\n`
  )
  ok(
    rBadTrailerTok.status === 400 && rBadTrailerLf.status === 400,
    `R2-11b: chunked request rejects forbidden ticket trailer (${rBadTrailerTok.status}) and bare-LF trailer (${rBadTrailerLf.status}) with 400`
  )
  tokBridge.proc.kill('SIGTERM')

  // R2-11c & R2-11d: Mock HyperDHT peer with controlled response streaming to test:
  //   - Mid-response rejection (unauth req 2 during in-flight CL body never corrupts resp 1)
  //   - POST + Upgrade + body + early 403 non-101 response (no WAIT_UPGRADE deadlock)
  const mockPeerKp = DHT.keyPair(crypto.randomBytes(32))
  const mockPeerHex = b4a.toString(mockPeerKp.publicKey, 'hex')
  let mockSawUnauth2 = false
  let mockSawUp200Unauth = false
  let releaseSlowBody = null
  const mockPeerSrv = clientDht.createServer(stream => {
    stream.on('error', () => {})
    let rbuf = ''
    let mode = null
    let bodySeen = 0
    let earlySent = false
    let afterSent = false
    stream.on('data', chunk => {
      rbuf += chunk.toString('latin1')
      if (rbuf.includes('/midresp-unauth')) mockSawUnauth2 = true
      if (rbuf.includes('/up-200-unauth')) mockSawUp200Unauth = true
      if (mode === null && rbuf.includes('\r\n\r\n')) {
        if (rbuf.startsWith('GET /midresp-slow ')) {
          mode = 'slow'
          // Send headers + first 3 of 10 body bytes; hold remaining 7 bytes until client triggers release.
          stream.write('HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nABC')
          releaseSlowBody = () => {
            if (!stream.destroyed) {
              try { stream.write('DEFGHIJ') } catch {}
            }
          }
        } else if (rbuf.startsWith('GET /up-200 ')) {
          mode = 'up-200'
          // Reply with normal 200 OK + 10-byte body split across writes (R3 P2).
          stream.write('HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n')
          setTimeout(() => {
            if (!stream.destroyed) {
              try { stream.write('12345') } catch {}
              setTimeout(() => {
                if (!stream.destroyed) {
                  try { stream.write('67890') } catch {}
                }
              }, 40)
            }
          }, 40)
        } else if (rbuf.startsWith('POST /early-up ')) {
          mode = 'early-up'
          const headEnd = rbuf.indexOf('\r\n\r\n') + 4
          rbuf = rbuf.slice(headEnd)
        }
      }
      if (mode === 'early-up') {
        if (!earlySent && rbuf.length >= 5) {
          earlySent = true
          // Immediately reply 403 BEFORE the remaining 5 bytes of the 10-byte body arrive!
          stream.write('HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n')
        }
        if (earlySent && !afterSent) {
          if (bodySeen < 10) {
            const take = Math.min(10 - bodySeen, rbuf.length)
            bodySeen += take
            rbuf = rbuf.slice(take)
          }
          if (bodySeen === 10 && rbuf.includes('GET /after-early-403 ') && rbuf.includes('\r\n\r\n')) {
            afterSent = true
            stream.write('HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK')
            stream.end()
          }
        }
      }
    })
  })
  await mockPeerSrv.listen(mockPeerKp)
  const mockBridge = spawnManaged(
    process.execPath,
    [CLIENT_MJS, mockPeerHex, '--port', '0', '--state', clientStateDir, '--bootstrap', bootstrapStr],
    { P2P_HOST: '127.0.0.1' }
  )
  const mockBridgePort = await waitFor(() => {
    const m = mockBridge.logs().match(/forwarding 127\.0\.0\.1:(\d+)/)
    return m && extractBridgeToken(mockBridge.logs()) ? Number(m[1]) : false
  }, 8000)
  const mockBridgeTok = extractBridgeToken(mockBridge.logs())

  // R2-11c: Send auth'd GET /midresp-slow, receive 200 header + "ABC", send unauth GET /midresp-unauth
  //         mid-body, then release "DEFGHIJ" -> client gets full "ABCDEFGHIJ" THEN clean 401!
  const midRespRes = await new Promise((resolve, reject) => {
    const s = net.connect({ port: mockBridgePort, host: '127.0.0.1' }, () => {
      s.write(
        `GET /midresp-slow HTTP/1.1\r\nHost: 127.0.0.1:${mockBridgePort}\r\n` +
        `X-Hermes-Gateway-Ticket: ${mockBridgeTok}\r\nConnection: keep-alive\r\n\r\n`
      )
    })
    let buf = Buffer.alloc(0)
    let sentSecond = false
    let premature401 = false
    const t = setTimeout(() => { s.destroy(); reject(new Error('midresp timeout')) }, 8000)
    s.on('data', c => {
      buf = Buffer.concat([buf, c])
      const str = buf.toString('latin1')
      if (!sentSecond && str.includes('\r\n\r\nABC')) {
        sentSecond = true
        s.write(`GET /midresp-unauth HTTP/1.1\r\nHost: 127.0.0.1:${mockBridgePort}\r\nConnection: keep-alive\r\n\r\n`)
        setTimeout(() => {
          if (buf.toString('latin1').includes('401 Unauthorized')) premature401 = true
          if (releaseSlowBody) releaseSlowBody()
        }, 120)
      }
    })
    s.on('end', () => {
      clearTimeout(t)
      resolve({ raw: buf.toString('latin1'), premature401 })
    })
    s.on('error', e => { clearTimeout(t); reject(e) })
  })
  const sep1 = midRespRes.raw.indexOf('\r\n\r\n')
  const body1 = sep1 !== -1 ? midRespRes.raw.slice(sep1 + 4, sep1 + 14) : ''
  const after1 = sep1 !== -1 ? midRespRes.raw.slice(sep1 + 14) : ''
  ok(
    !midRespRes.premature401 &&
    midRespRes.raw.startsWith('HTTP/1.1 200 OK') &&
    body1 === 'ABCDEFGHIJ' &&
    after1.startsWith('HTTP/1.1 401 Unauthorized') &&
    !mockSawUnauth2,
    `R2-11c: mid-response unauth req waits for body completion (body1=${JSON.stringify(body1)}, premature401=${midRespRes.premature401}, leaked=${mockSawUnauth2}) then returns clean 401`
  )

  // R2-11d: POST with Upgrade + CL=10 receives early 403 after 5 bytes; remaining 5 bytes + next req succeed (no WAIT_UPGRADE deadlock)
  const earlyUpRes = await new Promise((resolve, reject) => {
    const s = net.connect({ port: mockBridgePort, host: '127.0.0.1' }, async () => {
      try {
        const st = { buf: Buffer.alloc(0) }
        s.write(
          `POST /early-up HTTP/1.1\r\nHost: 127.0.0.1:${mockBridgePort}\r\n` +
          `X-Hermes-Gateway-Ticket: ${mockBridgeTok}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n` +
          `Content-Length: 10\r\n\r\n12345`
        )
        const r1 = await readOneHttpResp(s, st, 4000)
        // Now send the remaining 5 bytes of the POST body followed by a normal keep-alive request
        s.write(
          `67890` +
          `GET /after-early-403 HTTP/1.1\r\nHost: 127.0.0.1:${mockBridgePort}\r\n` +
          `X-Hermes-Gateway-Ticket: ${mockBridgeTok}\r\nConnection: close\r\n\r\n`
        )
        const r2 = await readOneHttpResp(s, st, 4000)
        s.destroy()
        resolve({ r1, r2 })
      } catch (e) { s.destroy(); reject(e) }
    })
    s.on('error', reject)
  })
  ok(
    earlyUpRes.r1.status === 403 && earlyUpRes.r2.status === 200 && earlyUpRes.r2.body === 'OK',
    `R2-11d: POST with Upgrade+body receiving early 403 (${earlyUpRes.r1.status}) does not deadlock in WAIT_UPGRADE; next req returns ${earlyUpRes.r2.status} (${earlyUpRes.r2.body})`
  )

  // R3-2 (P2): Upgrade request answered with normal 200 + CL=10 body while an unauthenticated
  // 2nd request is buffered must deliver the complete 10-byte 200 body BEFORE returning 401.
  const up200Raw = await new Promise((resolve, reject) => {
    const s = net.connect({ port: mockBridgePort, host: '127.0.0.1' }, () => {
      s.write(
        `GET /up-200 HTTP/1.1\r\nHost: 127.0.0.1:${mockBridgePort}\r\n` +
        `X-Hermes-Gateway-Ticket: ${mockBridgeTok}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n` +
        `GET /up-200-unauth HTTP/1.1\r\nHost: 127.0.0.1:${mockBridgePort}\r\nConnection: keep-alive\r\n\r\n`
      )
    })
    const chunks = []
    const t = setTimeout(() => { s.destroy(); reject(new Error('up-200 timeout')) }, 8000)
    s.on('data', c => chunks.push(c))
    s.on('end', () => { clearTimeout(t); resolve(Buffer.concat(chunks).toString('latin1')) })
    s.on('error', e => { clearTimeout(t); reject(e) })
  })
  const upSep = up200Raw.indexOf('\r\n\r\n')
  const upBody = upSep !== -1 ? up200Raw.slice(upSep + 4, upSep + 14) : ''
  const upAfter = upSep !== -1 ? up200Raw.slice(upSep + 14) : ''
  ok(
    up200Raw.startsWith('HTTP/1.1 200 OK') &&
    upBody === '1234567890' &&
    upAfter.startsWith('HTTP/1.1 401 Unauthorized') &&
    !mockSawUp200Unauth,
    `R3-2: Upgrade answered with 200 + buffered unauth req delivers full body (${JSON.stringify(upBody)}) before 401 (leaked=${mockSawUp200Unauth})`
  )
  mockBridge.proc.kill('SIGTERM')
  try { await mockPeerSrv.close() } catch {}

  // R2-7 & R3-4: Rogue ticketer sending CR/LF, bare LF, NUL, >0xFF, AND header-legal but TICKET_RE-illegal
  // tickets (space, comma, tab, >512 chars) on BOTH REST and WS must return 502 cleanly without reaching gw2
  // or crashing server.mjs; subsequent valid REST & WS tickets succeed.
  const rogueDir = path.join(tmp, 'rogue-ticketer-state')
  const roguePubHex = spawnSync(process.execPath, [CLI_MJS, '--state', rogueDir, 'key'], { encoding: 'utf8' }).stdout.trim()
  const roguePubBuf = b4a.from(roguePubHex, 'hex')
  spawnSync(process.execPath, [CLI_MJS, '--state', rogueDir, 'pair', pairedHex, 'rogue-client'], { encoding: 'utf8' })
  const rogueSockPath = path.join(tmp, 'rogue-ticketer.sock')
  const rogueQueue = [
    // REST bad tickets: control chars, >0xFF, AND Node-header-valid TICKET_RE violations
    'bad\r\nX-Injected: 1',
    'bad\nline',
    'bad\x00nul',
    'bad\u0100utf',
    'bad space',
    'bad,comma',
    'bad\ttab',
    'x'.repeat(600),
    'VALID',
    // WS bad tickets (space, comma) + valid WS ticket
    'ws space',
    'ws,comma',
    'VALID'
  ]
  const rogueTicketerSrv = net.createServer(sock => {
    sock.write(JSON.stringify({
      type: 'hello',
      protocol: 1,
      endpoint: {
        api_origin: `http://127.0.0.1:${gw2.port}`,
        instance_id: 'rogue-test'
      }
    }) + '\n')
    let buf = ''
    sock.on('data', chunk => {
      buf += chunk.toString('utf8')
      let nl
      while ((nl = buf.indexOf('\n')) !== -1) {
        const line = buf.slice(0, nl).trim()
        buf = buf.slice(nl + 1)
        if (!line) continue
        const req = JSON.parse(line)
        const next = rogueQueue.shift() || 'VALID'
        let ticket = next
        if (next === 'VALID') {
          ticket = 'tk_' + crypto.randomBytes(16).toString('hex')
          fs.appendFileSync(ticketsFile, JSON.stringify({
            ticket, purpose: req.purpose || 'native-http', profile: req.profile || null, gwTag: 'gw2'
          }) + '\n')
        }
        sock.write(JSON.stringify({ id: req.id, ok: true, ticket, expires_in: 60 }) + '\n')
      }
    })
  })
  await new Promise(resolve => rogueTicketerSrv.listen(rogueSockPath, resolve))
  const rogueStatusPath = path.join(rogueDir, 'status.json')
  const rogueSrv = spawnManaged(process.execPath, [SERVER_MJS, '--state', rogueDir, '--bootstrap', bootstrapStr], {
    HERMES_P2P_TICKET_SOCK: rogueSockPath,
    P2P_HOST: '127.0.0.1',
    P2P_ALLOW_POLL_MS: '150',
    P2P_PING_INTERVAL_MS: '2000'
  })
  await waitFor(() => {
    if (!fs.existsSync(rogueStatusPath)) return false
    const st = JSON.parse(fs.readFileSync(rogueStatusPath, 'utf8'))
    return st.dht === 'ok' && st.announced === true && st.tickets === 'ok'
  }, 10000)

  const gw2ReqBeforeRogue = gw2.seenRequests.length
  const gw2UpBeforeRogue = gw2.seenUpgrades.length
  const rogueStatuses = []
  for (let i = 0; i < 9; i++) {
    const resp = await httpOverStream(
      clientDht, roguePubBuf, pairedKp,
      `GET /api/status?rogue=${i} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n`,
      5000
    )
    rogueStatuses.push(resp.status)
  }
  const rogueGwLeaks = gw2.seenRequests.slice(gw2ReqBeforeRogue).filter(r => r.url !== '/api/status?rogue=8')
  ok(
    rogueSrv.proc.exitCode === null &&
    rogueStatuses.slice(0, 8).every(st => st === 502) &&
    rogueStatuses[8] === 200 &&
    rogueGwLeaks.length === 0,
    `R2-7/R3-4 (REST): CR/LF, LF, NUL, >0xFF, space, comma, tab, >512B tickets rejected 502 (${rogueStatuses.slice(0, 8).join(',')}) with 0 gateway leaks, valid ticket returns ${rogueStatuses[8]}`
  )
  const rogueWsStatuses = []
  for (let i = 0; i < 3; i++) {
    const w = await wsOverStream(clientDht, roguePubBuf, pairedKp, `/api/ws?roguews=${i}`, {
      'Sec-WebSocket-Protocol': 'hermes-gateway-v1'
    })
    rogueWsStatuses.push(w.status)
    try { w.stream?.destroy() } catch {}
  }
  const rogueWsLeaks = gw2.seenUpgrades.slice(gw2UpBeforeRogue).filter(u => !String(u.url).includes('roguews=2'))
  ok(
    rogueSrv.proc.exitCode === null &&
    rogueWsStatuses[0] === 502 &&
    rogueWsStatuses[1] === 502 &&
    rogueWsStatuses[2] === 101 &&
    rogueWsLeaks.length === 0,
    `R3-4 (WS): space/comma tickets rejected 502 (${rogueWsStatuses.slice(0, 2).join(',')}) with 0 gateway leaks, valid WS ticket upgrades ${rogueWsStatuses[2]}`
  )
  rogueSrv.proc.kill('SIGTERM')
  rogueTicketerSrv.close()

  // C2.5: --token-file (0600 regular file works & does not print secret; 0644 / symlink / short rejected with exit 2)
  const tfGood = path.join(tmp, 'bridge-token.txt')
  const tfSecret = 'fixed-bridge-token-0123456789abcdef'
  fs.writeFileSync(tfGood, tfSecret + '\n', { mode: 0o600 })
  fs.chmodSync(tfGood, 0o600)
  const tfBridge = spawnManaged(process.execPath, [
    CLIENT_MJS, prePubHex, '--port', '0', '--state', clientStateDir, '--bootstrap', bootstrapStr, '--token-file', tfGood
  ], { P2P_HOST: '127.0.0.1' })
  const tfPort = await waitFor(() => {
    const m = tfBridge.logs().match(/forwarding 127\.0\.0\.1:(\d+)/)
    return m ? Number(m[1]) : false
  }, 8000)
  const rTfBad = await rawTcpHttp(tfPort, `GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:${tfPort}\r\nX-Hermes-Gateway-Ticket: wrong-file-token\r\nConnection: close\r\n\r\n`)
  const rTfOk = await rawTcpHttp(tfPort, `GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:${tfPort}\r\nX-Hermes-Gateway-Ticket: ${tfSecret}\r\nConnection: close\r\n\r\n`)
  ok(
    rTfBad.status === 401 && rTfOk.status === 200 && !tfBridge.logs().includes(tfSecret),
    'C2: --token-file authenticates requests (401 wrong, 200 right) without echoing token to logs'
  )
  tfBridge.proc.kill('SIGTERM')

  const tfLoose = path.join(tmp, 'bridge-token-loose.txt')
  fs.writeFileSync(tfLoose, tfSecret + '\n', { mode: 0o644 })
  fs.chmodSync(tfLoose, 0o644)
  const tfSym = path.join(tmp, 'bridge-token-sym.txt')
  fs.symlinkSync(tfGood, tfSym)
  const tfShort = path.join(tmp, 'bridge-token-short.txt')
  fs.writeFileSync(tfShort, 'tooshort\n', { mode: 0o600 })
  fs.chmodSync(tfShort, 0o600)
  const rLoose = await runCmd(process.execPath, [CLIENT_MJS, prePubHex, '--state', clientStateDir, '--bootstrap', bootstrapStr, '--token-file', tfLoose])
  const rSym = await runCmd(process.execPath, [CLIENT_MJS, prePubHex, '--state', clientStateDir, '--bootstrap', bootstrapStr, '--token-file', tfSym])
  const rShort = await runCmd(process.execPath, [CLIENT_MJS, prePubHex, '--state', clientStateDir, '--bootstrap', bootstrapStr, '--token-file', tfShort])
  ok(
    rLoose.status === 2 && rSym.status === 2 && rShort.status === 2,
    `C2: --token-file rejects loose mode (${rLoose.status}), symlink (${rSym.status}), and short token (${rShort.status}) with exit 2`
  )
  preSrv.proc.kill('SIGTERM')
  mainRelay.proc.kill('SIGTERM')

  // Delta-review Item 5: server.mjs shutdown() wraps cleanupSync() so a throw cannot skip DHT close or process.exit
  {
    const srvSrc = fs.readFileSync(SERVER_MJS, 'utf8')
    const mShutdown = srvSrc.match(/async function shutdown \([\s\S]*?\n\}/)
    ok(Boolean(mShutdown), 'Delta-5: located shutdown() in server.mjs')
    if (mShutdown) {
      let shuttingDown = false
      let exitedWith = null
      let dhtDestroyed = false
      let serverClosed = false
      let warned = false
      const fn = new Function(
        'log', 'warn', 'cleanupSync', 'inviteListeners', 'server', 'dht', 'process',
        'getShuttingDown', 'setShuttingDown',
        `${mShutdown[0].replace(/\bshuttingDown = true\b/, 'setShuttingDown(true)').replace(/\bif \(shuttingDown\)/, 'if (getShuttingDown())')}\nreturn shutdown`
      )(
        () => {},
        () => { warned = true },
        () => { throw new Error('boom in cleanupSync') },
        new Map(),
        { close: async () => { serverClosed = true } },
        { destroy: async () => { dhtDestroyed = true } },
        { exit: code => { exitedWith = code } },
        () => shuttingDown,
        v => { shuttingDown = v }
      )
      await fn('uncaughtException', 1)
      ok(
        warned && serverClosed && dhtDestroyed && exitedWith === 1,
        `Delta-5: shutdown() catches cleanupSync() throw and still closes server/dht and calls process.exit(1) (warned=${warned}, server=${serverClosed}, dht=${dhtDestroyed}, exit=${exitedWith})`
      )
    }
  }
} finally {
  for (const p of children) {
    try { p.kill('SIGTERM') } catch {}
  }
  await sleep(300)
  for (const p of children) {
    try { if (p.exitCode === null) p.kill('SIGKILL') } catch {}
  }
  try { await clientDht?.destroy() } catch {}
  try { await tn?.destroy() } catch {}
  try { await recTn?.destroy() } catch {}
  try { gw1?.server.close() } catch {}
  try { gw2?.server.close() } catch {}
  try { gw3?.server.close() } catch {}
  try { silentUdp?.close() } catch {}
  try { fs.rmSync(tmp, { recursive: true, force: true }) } catch {}
}

console.log(`\np2p-sidecar selftest: ${passed.length} passed, ${failed.length} failed`)
process.exit(failed.length ? 1 : 0)
