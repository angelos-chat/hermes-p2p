import test from 'node:test'
import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import crypto from 'node:crypto'
import fs from 'node:fs'
import http from 'node:http'
import net from 'node:net'
import path from 'node:path'
import { spawnSync } from 'node:child_process'
import b4a from 'b4a'
import {
  configSha, createOrReadKey, normalizeStatusForward,
  pairDevice, parseBootstrapList, unpairDevice
} from '../src/state.mjs'
import {
  DEFAULT_FORWARD_ENABLED, DEFAULT_FORWARD_PORTS, FORWARD_MARKER_HEADER,
  FORWARD_PATH_PREFIX, FORWARD_POLICY_PATH,
  FORWARD_UPGRADE_PROTOCOL, HARD_DENY_RANGES,
  checkForwardPolicy, createForwardRegistry, isForwardPath, isHardDeniedPort,
  parseForwardPortPath, parsePortList, resolveForwardConfig
} from '../src/forward.mjs'
import { KEEPALIVE_PATH } from '../src/keepalive.mjs'
import { cleanTestEnv, mkTempDir } from './helpers.mjs'
import {
  BIN_CLI, GET_STATUS, createHarness, newPeer, parseHeaders, sendRawHttp,
  settleBounded, waitFor, waitStreamClose, withRetryRouteDestroyGuard, withTimeout
} from './helpers/dht-harness.mjs'

const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'

function makeForwardReq (port, { method = 'GET', pathOverride = null, extraHeaders = '', upgrade = FORWARD_UPGRADE_PROTOCOL, connection = 'Upgrade' } = {}) {
  const target = pathOverride ?? `${FORWARD_PATH_PREFIX}/${port}`
  let req = `${method} ${target} HTTP/1.1\r\nHost: 127.0.0.1\r\n`
  if (connection !== null) req += `Connection: ${connection}\r\n`
  if (upgrade !== null) req += `Upgrade: ${upgrade}\r\n`
  if (extraHeaders) req += extraHeaders
  return req + '\r\n'
}

function makeWsFrame (text, { masked = false } = {}) {
  const payload = Buffer.from(text, 'utf8')
  assert.ok(payload.length < 126)
  if (!masked) return Buffer.concat([Buffer.from([0x81, payload.length]), payload])
  const mask = Buffer.from([0x12, 0x34, 0x56, 0x78])
  const out = Buffer.alloc(payload.length)
  for (let i = 0; i < payload.length; i++) out[i] = payload[i] ^ mask[i & 3]
  return Buffer.concat([Buffer.from([0x81, 0x80 | payload.length]), mask, out])
}

function parseWsFrame (buf) {
  if (buf.length < 2) return null
  const masked = (buf[1] & 0x80) !== 0
  const len = buf[1] & 0x7f
  const off = 2 + (masked ? 4 : 0)
  if (buf.length < off + len) return null
  const payload = Buffer.from(buf.subarray(off, off + len))
  if (masked) {
    const mask = buf.subarray(2, 6)
    for (let i = 0; i < len; i++) payload[i] ^= mask[i & 3]
  }
  return { text: payload.toString('utf8'), totalLen: off + len }
}

async function listenInRange (srv, host, lo = 4100, hi = 4999, extraOpts = {}) {
  const start = lo + Math.floor(Math.random() * (hi - lo + 1))
  for (let i = 0; i <= hi - lo; i++) {
    const port = lo + ((start - lo + i) % (hi - lo + 1))
    try {
      await new Promise((resolve, reject) => {
        const onErr = (err) => { srv.removeListener('listening', onListen); reject(err) }
        const onListen = () => { srv.removeListener('error', onErr); resolve() }
        srv.once('error', onErr)
        srv.once('listening', onListen)
        srv.listen({ host, port, ...extraOpts })
      })
      return port
    } catch (err) {
      if (err?.code === 'EADDRINUSE' || err?.code === 'EACCES') continue
      throw err
    }
  }
  throw new Error(`no free port in ${lo}-${hi} on ${host}`)
}

async function allocateUnusedPortInRange (lo = 4100, hi = 4999) {
  const probe = net.createServer()
  const port = await listenInRange(probe, '127.0.0.1', lo, hi)
  await new Promise(r => probe.close(r))
  return port
}

function startDevUpstream ({ host = '127.0.0.1', ipv6Only = false, bodyBytes = 0 } = {}) {
  let reqCount = 0
  let wsCount = 0
  const sockets = new Set()
  const srv = http.createServer((req, res) => {
    reqCount++
    if (req.url === '/large' && bodyBytes > 0) {
      res.writeHead(200, { 'content-type': 'application/octet-stream', 'content-length': bodyBytes })
      const chunk = Buffer.alloc(65536, 0x61)
      let rem = bodyBytes
      const writeMore = () => {
        while (rem > 0) {
          const n = Math.min(rem, chunk.length)
          rem -= n
          if (!res.write(n === chunk.length ? chunk : chunk.subarray(0, n))) {
            res.once('drain', writeMore)
            return
          }
        }
        res.end()
      }
      writeMore()
      return
    }
    const payload = JSON.stringify({ ok: true, seq: reqCount, url: req.url, host })
    res.writeHead(200, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(payload) })
    res.end(payload)
  })
  srv.on('connection', s => {
    sockets.add(s)
    s.once('close', () => sockets.delete(s))
  })
  srv.on('upgrade', (req, socket, head) => {
    wsCount++
    const key = req.headers['sec-websocket-key'] || ''
    const accept = crypto.createHash('sha1').update(key + WS_GUID).digest('base64')
    socket.write(
      'HTTP/1.1 101 Switching Protocols\r\n' +
      'Upgrade: websocket\r\n' +
      'Connection: Upgrade\r\n' +
      `Sec-WebSocket-Accept: ${accept}\r\n\r\n`
    )
    let buf = head && head.length ? Buffer.from(head) : Buffer.alloc(0)
    socket.on('data', chunk => {
      buf = Buffer.concat([buf, chunk])
      let frame
      while ((frame = parseWsFrame(buf)) !== null) {
        buf = buf.subarray(frame.totalLen)
        socket.write(makeWsFrame(`hmr:${frame.text}`))
      }
    })
    socket.on('error', () => {})
  })
  return {
    srv,
    get reqCount () { return reqCount },
    get wsCount () { return wsCount },
    async startInRange (lo = 4100, hi = 4999) {
      const port = await listenInRange(srv, host, lo, hi, ipv6Only ? { ipv6Only: true } : {})
      return port
    },
    async startEphemeral () {
      await new Promise((resolve, reject) => {
        srv.once('error', reject)
        srv.listen({ host, port: 0, ...(ipv6Only ? { ipv6Only: true } : {}) }, resolve)
      })
      return srv.address().port
    },
    async close () {
      for (const s of sockets) { try { s.destroy() } catch {} }
      try { srv.closeAllConnections?.() } catch {}
      await settleBounded(new Promise(r => srv.listening ? srv.close(r) : r()), 2000)
    }
  }
}

function openForwardUpgrade (dht, srvPubBuf, connectOpts, rawReq, { timeoutMs = 8000 } = {}) {
  return new Promise((resolve, reject) => {
    const s = dht.connect(srvPubBuf, connectOpts)
    let settled = false
    let buf = Buffer.alloc(0)
    let rawSocket = null
    let closed = false
    const closePromise = new Promise(res => s.once('close', () => { closed = true; res() }))
    const timer = setTimeout(() => {
      if (settled) return
      settled = true
      try { s.destroy() } catch {}
      reject(new Error('forward upgrade timed out'))
    }, timeoutMs)
    timer.unref?.()

    const finish = (err, val, { closeStream = false } = {}) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      if (err) {
        waitStreamClose(s, { destroy: true, ms: 2000 }).finally(() => reject(err))
      } else if (closeStream) {
        waitStreamClose(s, { destroy: true, ms: 2000 }).finally(() => resolve(val))
      } else {
        resolve(val)
      }
    }

    s.on('open', () => {
      rawSocket = s.rawStream?.socket || null
      s.write(rawReq)
    })

    const onData = chunk => {
      buf = Buffer.concat([buf, chunk])
      const idx = buf.indexOf('\r\n\r\n')
      if (idx === -1) return
      const parsed = parseHeaders(buf.subarray(0, idx).toString('latin1'))
      const rest = buf.subarray(idx + 4)
      if (parsed.status === 101) {
        s.removeListener('data', onData)
        finish(null, {
          stream: s,
          status: parsed.status,
          headers: parsed.headers,
          extra: rest,
          rawSocket,
          get closed () { return closed },
          closePromise,
          close: ({ destroy = true } = {}) => waitStreamClose(s, { destroy, ms: 2000 })
        })
        return
      }
      const cl = Number(parsed.headers['content-length'] ?? -1)
      if (cl >= 0 && rest.length < cl) return
      s.removeListener('data', onData)
      const bodyStr = (cl >= 0 ? rest.subarray(0, cl) : rest).toString('utf8')
      let json = null
      try { json = JSON.parse(bodyStr) } catch {}
      finish(null, { status: parsed.status, headers: parsed.headers, body: bodyStr, json, rawSocket }, { closeStream: true })
    }

    s.on('data', onData)
    s.on('end', () => {
      if (settled) return
      const idx = buf.indexOf('\r\n\r\n')
      if (idx !== -1) {
        const parsed = parseHeaders(buf.subarray(0, idx).toString('latin1'))
        const bodyStr = buf.subarray(idx + 4).toString('utf8')
        let json = null
        try { json = JSON.parse(bodyStr) } catch {}
        finish(null, { status: parsed.status, headers: parsed.headers, body: bodyStr, json, rawSocket })
      } else {
        finish(new Error('stream ended before HTTP response headers'))
      }
    })
    s.on('error', err => finish(err))
    s.on('close', () => finish(new Error('stream closed before upgrade response')))
  })
}

async function readHttpResponseFromStream (stream, initialBuf = Buffer.alloc(0), timeoutMs = 5000) {
  return withTimeout(new Promise((resolve, reject) => {
    let buf = Buffer.from(initialBuf)
    const check = () => {
      const idx = buf.indexOf('\r\n\r\n')
      if (idx === -1) return false
      const parsed = parseHeaders(buf.subarray(0, idx).toString('latin1'))
      const cl = Number(parsed.headers['content-length'] ?? -1)
      const bodyPart = buf.subarray(idx + 4)
      if (cl >= 0 && bodyPart.length < cl) return false
      cleanup()
      resolve({
        status: parsed.status,
        headers: parsed.headers,
        body: cl >= 0 ? bodyPart.subarray(0, cl) : bodyPart,
        rest: cl >= 0 ? bodyPart.subarray(cl) : Buffer.alloc(0)
      })
      return true
    }
    const onData = chunk => { buf = Buffer.concat([buf, chunk]); check() }
    const onErr = err => { cleanup(); reject(err) }
    const onEnd = () => {
      const idx = buf.indexOf('\r\n\r\n')
      cleanup()
      if (idx === -1) return reject(new Error('EOF before HTTP headers'))
      const parsed = parseHeaders(buf.subarray(0, idx).toString('latin1'))
      resolve({ status: parsed.status, headers: parsed.headers, body: buf.subarray(idx + 4), rest: Buffer.alloc(0) })
    }
    const cleanup = () => {
      stream.removeListener('data', onData)
      stream.removeListener('error', onErr)
      stream.removeListener('end', onEnd)
    }
    if (check()) return
    stream.on('data', onData)
    stream.once('error', onErr)
    stream.once('end', onEnd)
  }), timeoutMs, 'readHttpResponseFromStream')
}

function makeFakeSocket () {
  const sock = new EventEmitter()
  sock.destroyed = false
  sock.writable = true
  sock.readableEnded = false
  sock.readableLength = 0
  sock.writes = []
  sock.ended = false
  sock.paused = false
  sock.pause = () => { sock.paused = true }
  sock.resume = () => { sock.paused = false }
  sock.write = (chunk) => { sock.writes.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk))); return true }
  sock.end = (chunk, cb) => {
    if (chunk !== undefined) sock.write(chunk)
    sock.ended = true
    sock.writable = false
    if (typeof cb === 'function') cb()
  }
  sock.destroy = () => {
    if (sock.destroyed) return
    sock.destroyed = true
    sock.writable = false
    sock.emit('close')
  }
  return sock
}

test('unit: policy parsing, default allowlist, hard denylist, cap clamping, and status CLI normalization', { timeout: 30_000 }, () => {
  assert.equal(DEFAULT_FORWARD_ENABLED, true)
  assert.equal(isForwardPath('/_hermes-p2p/v1/tcp'), true)
  assert.equal(isForwardPath('/_hermes-p2p/v1/tcp/5173'), true)
  assert.equal(isForwardPath('/_hermes-p2p/v1/tcp2/5173'), false)
  assert.equal(isForwardPath(KEEPALIVE_PATH), false)

  // Path port parsing
  assert.equal(parseForwardPortPath('/_hermes-p2p/v1/tcp/1'), 1)
  assert.equal(parseForwardPortPath('/_hermes-p2p/v1/tcp/5173'), 5173)
  assert.equal(parseForwardPortPath('/_hermes-p2p/v1/tcp/65535'), 65535)
  for (const bad of [
    '/_hermes-p2p/v1/tcp', '/_hermes-p2p/v1/tcp/', '/_hermes-p2p/v1/tcp/0',
    '/_hermes-p2p/v1/tcp/05173', '/_hermes-p2p/v1/tcp/65536', '/_hermes-p2p/v1/tcp/-1',
    '/_hermes-p2p/v1/tcp/5173/', '/_hermes-p2p/v1/tcp/5173/extra', '/_hermes-p2p/v1/tcp/5173?a=1',
    '/_hermes-p2p/v1/tcp/abc', '/api/status'
  ]) {
    assert.equal(parseForwardPortPath(bad), null, `expected null for ${bad}`)
  }

  // Default config & every promised dev-server port works (none shadowed by HARD_DENY_RANGES)
  const warnings = []
  const defCfg = resolveForwardConfig({}, { maxStreamsPerPeer: 32, warn: m => warnings.push(m) })
  assert.equal(defCfg.enabled, true)
  assert.equal(defCfg.portsSpec, DEFAULT_FORWARD_PORTS)
  assert.equal(defCfg.maxPerPeer, 12)
  assert.equal(defCfg.maxGlobal, 64)
  assert.equal(defCfg.connectTimeoutMs, 5000)
  assert.equal(defCfg.idleTimeoutMs, 900000)
  assert.deepEqual(warnings, [])

  for (const [lo, hi] of defCfg.allowRanges) {
    for (let p = lo; p <= hi; p++) {
      assert.equal(isHardDeniedPort(p, { apiPort: 8642 }), false, `default allowed port ${p} must not be shadowed by HARD_DENY_RANGES`)
    }
  }
  for (const p of [1313, 3000, 3299, 4000, 4173, 4200, 4321, 5000, 5173, 5199, 5500, 6006, 7860, 8000, 8080, 8501, 8888, 8890]) {
    assert.deepEqual(checkForwardPolicy(defCfg, p, { apiPort: 8642 }), { ok: true }, `expected default allow for ${p}`)
  }
  for (const p of [1312, 3300, 5200, 6005, 6007, 7861, 8100, 9000, 12345]) {
    assert.deepEqual(checkForwardPolicy(defCfg, p, { apiPort: 8642 }), { ok: false, status: 403, code: 'port_not_allowed' })
  }

  // Fail-closed 503 unavailable when api_port == null
  assert.deepEqual(checkForwardPolicy(defCfg, 5173, { apiPort: null }), { ok: false, status: 503, code: 'unavailable' })

  // Hard denylist ALWAYS wins, even with P2P_FORWARD_PORTS=1-65535
  const wideCfg = resolveForwardConfig({ P2P_FORWARD_PORTS: '1-65535' }, { maxStreamsPerPeer: 32 })
  assert.equal(wideCfg.enabled, true)
  const mustDeny = [
    1, 22, 80, 443, 1023,
    1080, 2375, 2376, 2379, 2380, 3306, 3389, 5432,
    5900, 5909, 6000, 6005, 6007, 6009, 6379, 6443,
    8642, 8644, 8645, 8646, 9119, 9120, 9200, 9222, 9229, 9300,
    10250, 11211, 11434, 18434, 27017, 49737
  ]
  for (const p of mustDeny) {
    assert.deepEqual(checkForwardPolicy(wideCfg, p, { apiPort: 19999 }), { ok: false, status: 403, code: 'port_not_allowed' }, `hard denylist must block ${p}`)
  }
  // Dynamic api_port & hermes-p2p's own bound port always hard-denied even if inside default allowlist
  assert.deepEqual(checkForwardPolicy(defCfg, 5173, { apiPort: 5173 }), { ok: false, status: 403, code: 'port_not_allowed' })
  assert.deepEqual(checkForwardPolicy(defCfg, 5173, { apiPort: 8642, ownPorts: new Set([5173]) }), { ok: false, status: 403, code: 'port_not_allowed' })
  assert.ok(HARD_DENY_RANGES.length > 0)

  // P2P_FORWARD=off & invalid syntax fail closed with warning
  assert.equal(resolveForwardConfig({ P2P_FORWARD: 'off' }).enabled, false)
  assert.equal(resolveForwardConfig({ P2P_FORWARD: '0' }).enabled, false)
  assert.equal(resolveForwardConfig({ P2P_FORWARD: 'false' }).enabled, false)
  assert.equal(resolveForwardConfig({ P2P_FORWARD: '' }).enabled, true)
  assert.equal(resolveForwardConfig({ P2P_FORWARD_PORTS: '' }).enabled, true)
  for (const badPorts of ['   ', ',', '5173,', ',5173', '0', '65536', '5173-5170', '05173', 'abc', '5173-5174-5175', '5173\n5174']) {
    const w = []
    const cfg = resolveForwardConfig({ P2P_FORWARD_PORTS: badPorts }, { warn: m => w.push(m) })
    assert.equal(cfg.enabled, false, `expected disabled for invalid P2P_FORWARD_PORTS=${JSON.stringify(badPorts)}`)
    assert.equal(w.length, 1)
    assert.deepEqual(checkForwardPolicy(cfg, 5173, { apiPort: 8642 }), { ok: false, status: 403, code: 'disabled' })
  }
  assert.equal(parsePortList('3000, 5173-5179').spec, '3000,5173-5179')
  const badFlagWarns = []
  assert.equal(resolveForwardConfig({ P2P_FORWARD: 'maybe' }, { warn: m => badFlagWarns.push(m) }).enabled, false)
  assert.equal(badFlagWarns.length, 1)

  // Cap clamping: <= max(1, MAX_STREAMS_PER_PEER - 4) of CONFIGURED total
  assert.equal(resolveForwardConfig({}, { maxStreamsPerPeer: 32 }).maxPerPeer, 12)
  assert.equal(resolveForwardConfig({ P2P_FORWARD_MAX_PER_PEER: '99' }, { maxStreamsPerPeer: 32 }).maxPerPeer, 28)
  assert.equal(resolveForwardConfig({}, { maxStreamsPerPeer: 10 }).maxPerPeer, 6)
  assert.equal(resolveForwardConfig({}, { maxStreamsPerPeer: 8 }).maxPerPeer, 4)
  assert.equal(resolveForwardConfig({}, { maxStreamsPerPeer: 3 }).maxPerPeer, 1)
  assert.equal(resolveForwardConfig({ P2P_FORWARD_MAX_PER_PEER: '2' }, { maxStreamsPerPeer: 10 }).maxPerPeer, 2)

  // normalizeStatusForward & CLI status output (including ANSI rejection)
  assert.deepEqual(
    normalizeStatusForward({ forward_enabled: true, forwards: 2, forward_ports: '3000-3299,5173' }),
    { enabled: true, count: 2, ports: '3000-3299,5173' }
  )
  assert.deepEqual(
    normalizeStatusForward({ forward_enabled: 'yes', forwards: -1, forward_ports: 'evil\x1b[31m' }),
    { enabled: null, count: null, ports: null }
  )

  const tmp = mkTempDir('p2p-fwd-status-')
  try {
    const stateDir = path.join(tmp, 'state')
    const { publicKey } = createOrReadKey(stateDir)
    const pair = pairDevice(stateDir, 'aa'.repeat(32), 'device')
    const boot = parseBootstrapList('127.0.0.1:49800')
    const env = cleanTestEnv({ HERMES_P2P_BOOTSTRAP: '127.0.0.1:49800' })
    const writeFixture = (extra) => {
      const doc = {
        version: 1, ts: new Date().toISOString(), pid: 12345, config_sha: configSha(boot), public_key: publicKey, bootstrap: boot,
        nodes: [{ node: '127.0.0.1:49800', host: '127.0.0.1', port: 49800, ok: true, rtt_ms: 5 }],
        dht: 'ok', announced: true, firewalled: false, nat_type: 'open', tickets: 'ok', api_port: 8642, paired: 1,
        allow_sha: pair.allow_sha, redeemed_sha: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
        revoked_sha: pair.revoked_sha, pending_invites: [], bad_lines: 0, connections: 2, keepalives: 1, last_error: null, ...extra
      }
      fs.writeFileSync(path.join(stateDir, 'status.json'), JSON.stringify(doc, null, 2) + '\n', { mode: 0o600 })
      fs.chmodSync(path.join(stateDir, 'status.json'), 0o600)
    }

    writeFixture({ forward_enabled: true, forwards: 2, forward_ports: '5173,8000-8099' })
    const rOn = spawnSync(BIN_CLI, ['--state', stateDir, 'status'], { encoding: 'utf8', env, timeout: 10_000 })
    const rJson = spawnSync(BIN_CLI, ['--state', stateDir, 'status', '--json'], { encoding: 'utf8', env, timeout: 10_000 })
    assert.deepEqual([rOn.status, rJson.status], [0, 0])
    assert.match(rOn.stdout, /^forward:\s+on \(active=2, ports=5173,8000-8099\)$/m)
    assert.equal(JSON.parse(rJson.stdout).sidecar.forward_enabled, true)
    assert.equal(JSON.parse(rJson.stdout).sidecar.forwards, 2)

    writeFixture({ forward_enabled: false, forwards: 0, forward_ports: null })
    const rOff = spawnSync(BIN_CLI, ['--state', stateDir, 'status'], { encoding: 'utf8', env, timeout: 10_000 })
    assert.equal(rOff.status, 0)
    assert.match(rOff.stdout, /^forward:\s+off \(active=0\)$/m)

    // Older rc.5 fixture or tainted ANSI value omits forward line safely
    for (const extra of [{}, { forward_enabled: 'evil', forwards: 'evil', forward_ports: '5173\x1b[31m' }]) {
      writeFixture(extra)
      const r = spawnSync(BIN_CLI, ['--state', stateDir, 'status'], { encoding: 'utf8', env, timeout: 10_000 })
      assert.equal(r.status, 0)
      assert.ok(!/^forward:/m.test(r.stdout))
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})

test('unit (fake timers): pending opens count toward per-peer & global caps, idle timeout resets on data, pre-101 smuggling rejected, abortPort works', { timeout: 30_000 }, async (t) => {
  t.mock.timers.enable({ apis: ['setTimeout'] })
  try {
    const ABORT = Symbol('abort')
    const STOP_FWD = Symbol('stopFwd')
    const CLOSING = Symbol('closing')
    const UPGRADED = Symbol('upgraded')
    let apiPort = 8642
    const pendingConnects = []

    const cfg = resolveForwardConfig(
      { P2P_FORWARD_MAX_PER_PEER: '2', P2P_FORWARD_MAX_GLOBAL: '3', P2P_FORWARD_IDLE_TIMEOUT_MS: '900000' },
      { maxStreamsPerPeer: 32 }
    )

    const reg = createForwardRegistry({
      config: cfg,
      isPeerAllowed: () => true,
      isShuttingDown: () => false,
      getApiPort: () => apiPort,
      getOwnPorts: () => new Set(),
      onStatusChange: () => {},
      pumpBidirectional: (a, b, { onDone, onAbort }) => ({
        canResumeA: true,
        abort () { a.destroy(); b.destroy(); onAbort?.() },
        finish () { onDone?.() }
      }),
      detachSrvSockForClose: () => {},
      abortStreamSym: ABORT,
      stopReqForwardSym: STOP_FWD,
      connClosingSym: CLOSING,
      upgradedSym: UPGRADED,
      connectFn: (port, { onCancel }) => new Promise(resolve => {
        let done = false
        const settle = (v) => { if (!done) { done = true; resolve(v) } }
        onCancel?.(() => settle({ ok: false, aborted: true }))
        pendingConnects.push({ port, settle })
      })
    })

    const mkReq = (port) => ({ method: 'GET', url: `${FORWARD_PATH_PREFIX}/${port}`, headers: { connection: 'Upgrade', upgrade: FORWARD_UPGRADE_PROTOCOL } })
    const peerA = 'aa'.repeat(32)
    const peerB = 'bb'.repeat(32)

    // 1. Pending opens count toward per-peer cap (2) and global cap (3)
    const s1 = makeFakeSocket()
    const s2 = makeFakeSocket()
    const s3 = makeFakeSocket()
    const s4 = makeFakeSocket()
    const s5 = makeFakeSocket()
    const p1 = reg.handleUpgrade(mkReq(5173), s1, Buffer.alloc(0), peerA, new Set(), `${FORWARD_PATH_PREFIX}/5173`)
    const p2 = reg.handleUpgrade(mkReq(5174), s2, Buffer.alloc(0), peerA, new Set(), `${FORWARD_PATH_PREFIX}/5174`)
    assert.equal(reg.count, 2)
    assert.equal(reg.peerCount(peerA), 2)

    // 3rd for peer A hits per-peer cap -> 429 busy with marker
    await reg.handleUpgrade(mkReq(5175), s3, Buffer.alloc(0), peerA, new Set(), `${FORWARD_PATH_PREFIX}/5175`)
    const r3 = Buffer.concat(s3.writes).toString('utf8')
    assert.match(r3, /^HTTP\/1\.1 429 Too Many Requests\r\n/)
    assert.match(r3, new RegExp(`^${FORWARD_MARKER_HEADER}: 1\r$`, 'm'))
    assert.ok(r3.includes('{"code":"busy"}'))

    // Peer B takes slot 3 (global cap = 3); Peer B's 2nd hits global cap -> 429 busy
    const p4 = reg.handleUpgrade(mkReq(5173), s4, Buffer.alloc(0), peerB, new Set(), `${FORWARD_PATH_PREFIX}/5173`)
    assert.equal(reg.count, 3)
    await reg.handleUpgrade(mkReq(5174), s5, Buffer.alloc(0), peerB, new Set(), `${FORWARD_PATH_PREFIX}/5174`)
    assert.match(Buffer.concat(s5.writes).toString('utf8'), /429 Too Many Requests[\s\S]*\{"code":"busy"\}/)

    // 2. Pre-101 async smuggling while connect is pending rejects with 400 bad_request and frees slot
    s2.emit('data', Buffer.from('SMUGGLED'))
    await p2
    const r2 = Buffer.concat(s2.writes).toString('utf8')
    assert.match(r2, /^HTTP\/1\.1 400 Bad Request\r\n/)
    assert.ok(r2.includes('{"code":"bad_request"}'))
    assert.equal(reg.peerCount(peerA), 1)
    assert.equal(reg.count, 2)

    // 3. Complete connect for s1 & s4 -> 101 Switching Protocols + 15-min idle timeout resetting on data
    const up1 = makeFakeSocket()
    const up4 = makeFakeSocket()
    pendingConnects[0].settle({ ok: true, socket: up1 })
    pendingConnects[2].settle({ ok: true, socket: up4 })
    await Promise.all([p1, p4])
    assert.match(Buffer.concat(s1.writes).toString('utf8'), /^HTTP\/1\.1 101 Switching Protocols\r\n[\s\S]*X-Hermes-P2P-Forward: 1\r\n\r\n$/)
    assert.equal(s1[UPGRADED], true)

    // Advance 14 min 59s, emit data on up1 -> resets idle timer for s1; s4 stays idle
    t.mock.timers.tick(899_000)
    assert.equal(s1.destroyed, false)
    assert.equal(s4.destroyed, false)
    up1.emit('data', Buffer.from('hmr ping'))
    t.mock.timers.tick(1_000)
    // s4 hits 900_000ms idle timeout and aborts; s1 stays alive!
    assert.equal(s4.destroyed, true)
    assert.equal(up4.destroyed, true)
    assert.equal(s1.destroyed, false)
    assert.equal(reg.count, 1)

    // Client-side data also resets s1's idle timer (1_000ms already elapsed since up1 data)
    t.mock.timers.tick(898_000)
    s1.emit('data', Buffer.from('hmr pong'))
    t.mock.timers.tick(2_000)
    assert.equal(s1.destroyed, false)

    // 4. abortPort tears down active tunnel matching newly reported api_port
    apiPort = 5173
    assert.equal(reg.abortPort(5173), 1)
    assert.equal(s1.destroyed, true)
    assert.equal(up1.destroyed, true)
    assert.equal(reg.count, 0)
  } finally {
    t.mock.timers.reset()
  }
})

test('unit: handlePolicyRequest returns policy JSON and enforces method, body, peer, and shutdown guards', () => {
  const ABORT = Symbol('abort')
  const STOP_FWD = Symbol('stopFwd')
  const CLOSING = Symbol('closing')
  const UPGRADED = Symbol('upgraded')
  let peerAllowed = true
  let shuttingDown = false
  const makeReg = (cfg) => createForwardRegistry({
    config: cfg,
    isPeerAllowed: () => peerAllowed,
    isShuttingDown: () => shuttingDown,
    getApiPort: () => 8642,
    getOwnPorts: () => new Set(),
    onStatusChange: () => {},
    pumpBidirectional: () => ({ canResumeA: true, abort () {} }),
    detachSrvSockForClose: () => {},
    abortStreamSym: ABORT,
    stopReqForwardSym: STOP_FWD,
    connClosingSym: CLOSING,
    upgradedSym: UPGRADED
  })
  const callPolicy = (reg, { method = 'GET', headers = {}, complete = true } = {}) => {
    const sock = makeFakeSocket()
    let decCount = 0
    let resStatus = null
    let resHeaders = null
    let resBody = ''
    const res = {
      destroyed: false,
      writableEnded: false,
      headersSent: false,
      writeHead (s, h) { resStatus = s; resHeaders = h; this.headersSent = true },
      end (b) { resBody = String(b || ''); this.writableEnded = true }
    }
    const req = { method, url: FORWARD_POLICY_PATH, headers, complete }
    reg.handlePolicyRequest(req, res, sock, 'aa'.repeat(32), () => { decCount++ })
    return { sock, decCount, resStatus, resHeaders, resBody }
  }

  const defReg = makeReg(resolveForwardConfig({}, { maxStreamsPerPeer: 32 }))
  const okRes = callPolicy(defReg)
  assert.equal(okRes.resStatus, 200)
  assert.equal(okRes.resHeaders[FORWARD_MARKER_HEADER.toLowerCase()], '1')
  assert.equal(okRes.decCount, 1)
  const okJson = JSON.parse(okRes.resBody)
  assert.equal(okJson.enabled, true)
  assert.equal(okJson.ports_spec, DEFAULT_FORWARD_PORTS)
  assert.deepEqual(okJson.allow_ranges, parsePortList(DEFAULT_FORWARD_PORTS).ranges)
  assert.deepEqual(okJson.hard_deny_ranges, HARD_DENY_RANGES)

  const offReg = makeReg(resolveForwardConfig({ P2P_FORWARD: 'off' }, { maxStreamsPerPeer: 32 }))
  const offRes = callPolicy(offReg)
  assert.equal(offRes.resStatus, 200)
  assert.deepEqual(JSON.parse(offRes.resBody), {
    enabled: false, allow_ranges: [], ports_spec: null, hard_deny_ranges: HARD_DENY_RANGES
  })

  const postRes = callPolicy(defReg, { method: 'POST' })
  assert.equal(postRes.resStatus, 405)
  assert.equal(postRes.resHeaders.allow, 'GET')
  assert.equal(JSON.parse(postRes.resBody).code, 'method_not_allowed')

  const bodyRes = callPolicy(defReg, { headers: { 'content-length': '5' } })
  assert.equal(bodyRes.resStatus, 400)
  assert.equal(JSON.parse(bodyRes.resBody).code, 'bad_request')

  const zeroClRes = callPolicy(defReg, { headers: { 'content-length': '0' } })
  assert.equal(zeroClRes.resStatus, 200)

  peerAllowed = false
  assert.equal(callPolicy(defReg).resStatus, 403)
  peerAllowed = true
  shuttingDown = true
  assert.equal(callPolicy(defReg).resStatus, 503)
})

test('testnet: HTTP keep-alive, WebSocket/HMR, 5MB stream, marker & all error codes, smuggling guard, ::1 fallback, and zero gateway tickets', { timeout: 90_000 }, () =>
  withRetryRouteDestroyGuard(async () => {
    const h = await createHarness('p2p-fwd-main-', { nodes: 10 })
    const devV4 = startDevUpstream({ host: '127.0.0.1', bodyBytes: 5 * 1024 * 1024 })
    const devV6 = startDevUpstream({ host: '::1', ipv6Only: true })
    try {
      const devV4Port = await devV4.startInRange(4100, 4499)
      const devV6Port = await devV6.startInRange(4500, 4899)
      const closedPort = await allocateUnusedPortInRange(4900, 4999)

      const stateDir = path.join(h.tmp, 'state')
      const { publicKey: srvPubHex } = createOrReadKey(stateDir)
      const srvPubBuf = b4a.from(srvPubHex, 'hex')
      const [cliKp, cliPubHex] = newPeer()
      pairDevice(stateDir, cliPubHex, 'laptop')

      const srv = h.startServer(stateDir)
      const ready = await h.waitForStatus(stateDir, st => st.dht === 'ok' && st.announced === true && st.tickets === 'ok')
      assert.ok(ready, `server not ready: ${srv.logs()}`)
      assert.equal(ready.forward_enabled, true)
      assert.equal(ready.forwards, 0)
      assert.equal(ready.forward_ports, DEFAULT_FORWARD_PORTS)

      const clientDht = await h.makeClientDht()
      const cliOpts = { keyPair: cliKp, reusableSocket: true, localConnection: false }

      // 1. Raw TCP HTTP/1.1 keep-alive (two sequential requests on ONE forwarded stream)
      const fwd1 = await openForwardUpgrade(clientDht, srvPubBuf, cliOpts, makeForwardReq(devV4Port))
      assert.equal(fwd1.status, 101)
      assert.equal(fwd1.headers[FORWARD_MARKER_HEADER.toLowerCase()], '1')
      assert.equal(fwd1.headers.upgrade, FORWARD_UPGRADE_PROTOCOL)
      assert.ok(await h.waitForStatus(stateDir, st => st.forwards === 1, 3000))

      fwd1.stream.write('GET /first HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n')
      const r1 = await readHttpResponseFromStream(fwd1.stream, fwd1.extra)
      assert.equal(r1.status, 200)
      assert.equal(JSON.parse(r1.body.toString('utf8')).url, '/first')

      fwd1.stream.write('GET /second HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n')
      const r2 = await readHttpResponseFromStream(fwd1.stream, r1.rest)
      assert.equal(r2.status, 200)
      assert.equal(JSON.parse(r2.body.toString('utf8')).url, '/second')
      await fwd1.close({ destroy: true })

      // 2. 5 MB streamed HTTP body (no byte cap, clean backpressure)
      const fwdLarge = await openForwardUpgrade(clientDht, srvPubBuf, cliOpts, makeForwardReq(devV4Port))
      assert.equal(fwdLarge.status, 101)
      fwdLarge.stream.write('GET /large HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n')
      const rLarge = await readHttpResponseFromStream(fwdLarge.stream, fwdLarge.extra, 15_000)
      assert.equal(rLarge.status, 200)
      assert.equal(rLarge.body.length, 5 * 1024 * 1024)
      await fwdLarge.close({ destroy: true })

      // 3. WebSocket / HMR upgrade + bidirectional frame round trip through 101 tunnel
      const fwdWs = await openForwardUpgrade(clientDht, srvPubBuf, cliOpts, makeForwardReq(devV4Port))
      assert.equal(fwdWs.status, 101)
      const wsKey = crypto.randomBytes(16).toString('base64')
      const wantAccept = crypto.createHash('sha1').update(wsKey + WS_GUID).digest('base64')
      fwdWs.stream.write(
        'GET /@vite/client HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n' +
        `Sec-WebSocket-Key: ${wsKey}\r\nSec-WebSocket-Version: 13\r\n\r\n`
      )
      const wsResp = await withTimeout(new Promise((resolve, reject) => {
        let buf = Buffer.from(fwdWs.extra)
        let phase = 'head'
        const onData = chunk => {
          buf = Buffer.concat([buf, chunk])
          if (phase === 'head') {
            const idx = buf.indexOf('\r\n\r\n')
            if (idx === -1) return
            const parsed = parseHeaders(buf.subarray(0, idx).toString('latin1'))
            assert.equal(parsed.status, 101)
            assert.equal(parsed.headers['sec-websocket-accept'], wantAccept)
            buf = buf.subarray(idx + 4)
            phase = 'frame'
            fwdWs.stream.write(makeWsFrame('update:App.tsx', { masked: true }))
          }
          if (phase === 'frame') {
            const frame = parseWsFrame(buf)
            if (frame) { cleanup(); resolve(frame.text) }
          }
        }
        const cleanup = () => { fwdWs.stream.removeListener('data', onData); fwdWs.stream.removeListener('error', reject) }
        fwdWs.stream.on('data', onData)
        fwdWs.stream.once('error', reject)
      }), 8000, 'WS HMR frame round trip')
      assert.equal(wsResp, 'hmr:update:App.tsx')
      await fwdWs.close({ destroy: true })
      assert.equal(devV4.wsCount, 1)

      // 4. ::1 IPv6-only fallback on ECONNREFUSED from 127.0.0.1
      const fwdV6 = await openForwardUpgrade(clientDht, srvPubBuf, cliOpts, makeForwardReq(devV6Port))
      assert.equal(fwdV6.status, 101)
      assert.equal(fwdV6.headers[FORWARD_MARKER_HEADER.toLowerCase()], '1')
      fwdV6.stream.write('GET /ipv6 HTTP/1.1\r\nHost: [::1]\r\nConnection: close\r\n\r\n')
      const rV6 = await readHttpResponseFromStream(fwdV6.stream, fwdV6.extra)
      assert.equal(rV6.status, 200)
      assert.deepEqual(JSON.parse(rV6.body.toString('utf8')), { ok: true, seq: 1, url: '/ipv6', host: '::1' })
      await fwdV6.close({ destroy: true })

      // 5. Error codes & marker header (port_not_allowed, connect_refused, bad_request, method_not_allowed, upgrade_required)
      for (const [label, req, wantStatus, wantCode] of [
        ['privileged port', makeForwardReq(22), 403, 'port_not_allowed'],
        ['postgres denylist', makeForwardReq(5432), 403, 'port_not_allowed'],
        ['hermes dashboard denylist', makeForwardReq(9119), 403, 'port_not_allowed'],
        ['hermes key-proxy denylist', makeForwardReq(8645), 403, 'port_not_allowed'],
        ['CDP denylist', makeForwardReq(9222), 403, 'port_not_allowed'],
        ['Ollama denylist', makeForwardReq(11434), 403, 'port_not_allowed'],
        ['unlisted port', makeForwardReq(7777), 403, 'port_not_allowed'],
        ['live api_port', makeForwardReq(ready.api_port), 403, 'port_not_allowed'],
        ['connect refused', makeForwardReq(closedPort), 502, 'connect_refused'],
        ['non-GET method', makeForwardReq(devV4Port, { method: 'POST' }), 405, 'method_not_allowed'],
        ['wrong upgrade proto', makeForwardReq(devV4Port, { upgrade: 'websocket' }), 400, 'bad_request'],
        ['content-length on upgrade', makeForwardReq(devV4Port, { extraHeaders: 'Content-Length: 0\r\n' }), 400, 'bad_request'],
        ['query string', makeForwardReq(devV4Port, { pathOverride: `${FORWARD_PATH_PREFIX}/${devV4Port}?x=1` }), 400, 'bad_request'],
        ['invalid port 0', makeForwardReq(0, { pathOverride: `${FORWARD_PATH_PREFIX}/0` }), 400, 'bad_request']
      ]) {
        const res = await openForwardUpgrade(clientDht, srvPubBuf, cliOpts, req)
        assert.equal(res.status, wantStatus, `${label}: got ${res.status} ${res.body}`)
        assert.equal(res.headers[FORWARD_MARKER_HEADER.toLowerCase()], '1', `${label}: missing marker header`)
        assert.equal(res.json?.code, wantCode, `${label}: expected code ${wantCode}, got ${res.body}`)
      }

      // 6. Request-smuggling guards:
      // 6a. Pipelined bytes after upgrade request head before 101 -> 400 bad_request, upstream untouched
      const reqCountBefore = devV4.reqCount
      const smuggleRes = await openForwardUpgrade(
        clientDht, srvPubBuf, cliOpts,
        makeForwardReq(devV4Port) + 'GET /smuggled HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n'
      )
      assert.equal(smuggleRes.status, 400)
      assert.equal(smuggleRes.headers[FORWARD_MARKER_HEADER.toLowerCase()], '1')
      assert.equal(smuggleRes.json?.code, 'bad_request')
      assert.equal(devV4.reqCount, reqCountBefore, 'smuggled bytes must never reach upstream')

      // 6b. Non-upgrade GET + pipelined GET /api/status -> 426 upgrade_required, 0 tickets minted
      const nonUpgRes = await sendRawHttp(
        clientDht, srvPubBuf, cliOpts,
        `GET ${FORWARD_PATH_PREFIX}/${devV4Port} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n${GET_STATUS}`
      )
      assert.equal(nonUpgRes.status, 426)
      assert.equal(nonUpgRes.headers[FORWARD_MARKER_HEADER.toLowerCase()], '1')
      assert.equal(JSON.parse(nonUpgRes.body).code, 'upgrade_required')

      // 6c. Origin header still rejected 403
      const originRes = await sendRawHttp(
        clientDht, srvPubBuf, cliOpts,
        makeForwardReq(devV4Port, { extraHeaders: 'Origin: https://evil.example\r\n' })
      )
      assert.equal(originRes.status, 403)

      // Zero gateway tickets minted across all forwarding operations!
      assert.equal(h.gw.mintCount, 0, 'forwarding must never mint gateway tickets')
      assert.equal(h.gw.gwReqCount, 0, 'forwarding must never hit Hermes gateway API')
      assert.ok(await h.waitForStatus(stateDir, st => st.forwards === 0 && st.connections === 0, 4000))
    } finally {
      await Promise.all([devV4.close(), devV6.close(), h.cleanup()])
    }
  })
)

test('testnet: P2P_FORWARD=off, invalid P2P_FORWARD_PORTS, api_port==null (503 unavailable), dynamic api_port collision abort, and watchdog isolation', { timeout: 90_000 }, () =>
  withRetryRouteDestroyGuard(async () => {
    const h = await createHarness('p2p-fwd-policy-', { nodes: 10 })
    const dev = startDevUpstream({ host: '127.0.0.1' })
    const customTicketerSockets = new Set()
    let customTicketerSrv = null
    try {
      const devPort = await dev.startInRange(4100, 4699)
      const closedPort = await allocateUnusedPortInRange(4700, 4999)
      const [cliKp, cliPubHex] = newPeer()
      const clientDht = await h.makeClientDht()
      const cliOpts = { keyPair: cliKp, reusableSocket: true, localConnection: false }

      // 1. P2P_FORWARD=off -> 403 disabled with marker, normal /api/status unaffected
      const dirOff = path.join(h.tmp, 'state-off')
      const { publicKey: pubOff } = createOrReadKey(dirOff)
      pairDevice(dirOff, cliPubHex, 'cli')
      const srvOff = h.startServer(dirOff, { env: { P2P_FORWARD: 'off' } })
      const stOff = await h.waitForStatus(dirOff, st => st.dht === 'ok' && st.announced === true && st.tickets === 'ok')
      assert.ok(stOff, srvOff.logs())
      assert.equal(stOff.forward_enabled, false)
      assert.equal(stOff.forward_ports, null)
      const rOff = await openForwardUpgrade(clientDht, b4a.from(pubOff, 'hex'), cliOpts, makeForwardReq(devPort))
      assert.equal(rOff.status, 403)
      assert.equal(rOff.headers[FORWARD_MARKER_HEADER.toLowerCase()], '1')
      assert.equal(rOff.json?.code, 'disabled')
      assert.equal((await sendRawHttp(clientDht, b4a.from(pubOff, 'hex'), cliOpts, GET_STATUS)).status, 200)
      await srvOff.stop()

      // 2. Invalid P2P_FORWARD_PORTS -> forwarding disabled with warning, gateway unaffected
      const dirBad = path.join(h.tmp, 'state-badports')
      const { publicKey: pubBad } = createOrReadKey(dirBad)
      pairDevice(dirBad, cliPubHex, 'cli')
      const srvBad = h.startServer(dirBad, { env: { P2P_FORWARD_PORTS: 'not-a-port' } })
      const stBad = await h.waitForStatus(dirBad, st => st.dht === 'ok' && st.announced === true && st.tickets === 'ok')
      assert.ok(stBad, srvBad.logs())
      assert.equal(stBad.forward_enabled, false)
      assert.match(srvBad.stderr(), /invalid P2P_FORWARD_PORTS/i)
      const rBad = await openForwardUpgrade(clientDht, b4a.from(pubBad, 'hex'), cliOpts, makeForwardReq(devPort))
      assert.equal(rBad.status, 403)
      assert.equal(rBad.headers[FORWARD_MARKER_HEADER.toLowerCase()], '1')
      assert.equal(rBad.json?.code, 'disabled')
      assert.equal((await sendRawHttp(clientDht, b4a.from(pubBad, 'hex'), cliOpts, GET_STATUS)).status, 200)
      await srvBad.stop()

      // 2b. Custom P2P_FORWARD_PORTS override allows non-default port while hard denylist still wins
      const customDev = startDevUpstream({ host: '127.0.0.1' })
      try {
        const customPort = await customDev.startInRange(7100, 7499)
        const dirCustom = path.join(h.tmp, 'state-custom')
        const { publicKey: pubCustom } = createOrReadKey(dirCustom)
        pairDevice(dirCustom, cliPubHex, 'cli')
        const srvCustom = h.startServer(dirCustom, { env: { P2P_FORWARD_PORTS: `5432,${customPort}` } })
        const stCustom = await h.waitForStatus(dirCustom, st => st.dht === 'ok' && st.announced === true && st.tickets === 'ok')
        assert.ok(stCustom, srvCustom.logs())
        assert.equal(stCustom.forward_ports, `5432,${customPort}`)
        const rCustomOk = await openForwardUpgrade(clientDht, b4a.from(pubCustom, 'hex'), cliOpts, makeForwardReq(customPort))
        assert.equal(rCustomOk.status, 101)
        rCustomOk.stream.write('GET /custom HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n')
        const rCustomBody = await readHttpResponseFromStream(rCustomOk.stream, rCustomOk.extra)
        assert.equal(rCustomBody.status, 200)
        assert.equal(JSON.parse(rCustomBody.body.toString('utf8')).url, '/custom')
        await rCustomOk.close({ destroy: true })
        // 5432 is in P2P_FORWARD_PORTS, yet hard denylist MUST still win!
        const rHardDeny = await openForwardUpgrade(clientDht, b4a.from(pubCustom, 'hex'), cliOpts, makeForwardReq(5432))
        assert.equal(rHardDeny.status, 403)
        assert.equal(rHardDeny.headers[FORWARD_MARKER_HEADER.toLowerCase()], '1')
        assert.equal(rHardDeny.json?.code, 'port_not_allowed')
        await srvCustom.stop()
      } finally {
        await customDev.close()
      }

      // 3. Watchdog isolation: repeated dev-server ECONNREFUSED NEVER calls noteLoopbackResult or trips watchdog
      const dirWd = path.join(h.tmp, 'state-watchdog')
      const { publicKey: pubWd } = createOrReadKey(dirWd)
      pairDevice(dirWd, cliPubHex, 'cli')
      const srvWd = h.startServer(dirWd, { env: { P2P_WATCHDOG_SECS: '1' } })
      assert.ok(await h.waitForStatus(dirWd, st => st.dht === 'ok' && st.announced === true && st.tickets === 'ok'), srvWd.logs())
      const wdStart = Date.now()
      for (let i = 0; i < 6; i++) {
        const res = await openForwardUpgrade(clientDht, b4a.from(pubWd, 'hex'), cliOpts, makeForwardReq(closedPort))
        assert.equal(res.status, 502)
        assert.equal(res.headers[FORWARD_MARKER_HEADER.toLowerCase()], '1')
        assert.equal(res.json?.code, 'connect_refused')
        if (Date.now() - wdStart < 1400) await new Promise(r => setTimeout(r, 300))
      }
      assert.equal(srvWd.proc.exitCode, null, `watchdog must not kill server on dev-server ECONNREFUSED: ${srvWd.logs()}`)
      const wdRest = await sendRawHttp(clientDht, b4a.from(pubWd, 'hex'), cliOpts, GET_STATUS)
      assert.equal(wdRest.status, 200)
      const wdSt = await h.waitForStatus(dirWd, st => st.tickets === 'ok' && st.last_error === null, 3000)
      assert.ok(wdSt, `gateway health must stay unaffected: ${srvWd.logs()}`)
      await srvWd.stop()

      // 4. Ticketer down (api_port == null -> 503 unavailable), then ticketer reports api_port == devPort -> active forward aborted!
      const dynSock = path.join(h.tmp, 'dyn-tickets.sock')
      let reportedApiPort = null
      let holdHello = true
      customTicketerSrv = net.createServer(sock => {
        customTicketerSockets.add(sock)
        sock.once('close', () => customTicketerSockets.delete(sock))
        if (!holdHello && reportedApiPort !== null) {
          sock.write(JSON.stringify({ type: 'hello', protocol: 1, endpoint: { api_origin: `http://127.0.0.1:${reportedApiPort}` } }) + '\n')
        }
      })
      await new Promise((res, rej) => { customTicketerSrv.once('error', rej); customTicketerSrv.listen(dynSock, res) })

      const dirDyn = path.join(h.tmp, 'state-dyn')
      const { publicKey: pubDyn } = createOrReadKey(dirDyn)
      pairDevice(dirDyn, cliPubHex, 'cli')
      const srvDyn = h.startServer(dirDyn, { ticketSock: dynSock, env: { P2P_TICKETER_MIN_BACKOFF_MS: '100' } })
      assert.ok(await h.waitForStatus(dirDyn, st => st.dht === 'ok' && st.announced === true, 10_000), srvDyn.logs())

      // While api_port == null -> 503 unavailable with marker
      const rUnavail = await openForwardUpgrade(clientDht, b4a.from(pubDyn, 'hex'), cliOpts, makeForwardReq(devPort))
      assert.equal(rUnavail.status, 503)
      assert.equal(rUnavail.headers[FORWARD_MARKER_HEADER.toLowerCase()], '1')
      assert.equal(rUnavail.json?.code, 'unavailable')

      // Now ticketer reports an unrelated api_port -> devPort opens cleanly
      const fakeGwPort = await allocateUnusedPortInRange(5000, 5150)
      reportedApiPort = fakeGwPort
      holdHello = false
      for (const s of customTicketerSockets) {
        s.write(JSON.stringify({ type: 'hello', protocol: 1, endpoint: { api_origin: `http://127.0.0.1:${reportedApiPort}` } }) + '\n')
      }
      assert.ok(await h.waitForStatus(dirDyn, st => st.tickets === 'ok' && st.api_port === fakeGwPort, 5000))

      const activeFwd = await openForwardUpgrade(clientDht, b4a.from(pubDyn, 'hex'), cliOpts, makeForwardReq(devPort))
      assert.equal(activeFwd.status, 101)
      assert.ok(await h.waitForStatus(dirDyn, st => st.forwards === 1, 3000))

      // Ticketer reconnects and reports api_port === devPort -> active forward MUST be aborted immediately!
      reportedApiPort = devPort
      for (const s of [...customTicketerSockets]) s.destroy()
      await withTimeout(activeFwd.closePromise, 5000, 'active forward abort on api_port collision')
      assert.ok(await h.waitForStatus(dirDyn, st => st.api_port === devPort && st.forwards === 0, 5000))
      const rNowDenied = await openForwardUpgrade(clientDht, b4a.from(pubDyn, 'hex'), cliOpts, makeForwardReq(devPort))
      assert.equal(rNowDenied.status, 403)
      assert.equal(rNowDenied.json?.code, 'port_not_allowed')
      await srvDyn.stop()
    } finally {
      for (const s of customTicketerSockets) { try { s.destroy() } catch {} }
      if (customTicketerSrv) await settleBounded(new Promise(r => customTicketerSrv.listening ? customTicketerSrv.close(r) : r()), 2000)
      await Promise.all([dev.close(), h.cleanup()])
    }
  })
)

test('testnet: caps (clamped to MAX_STREAMS_PER_PEER-4, headroom for /api/status + keepalive, pending timeout 504), revocation, and SIGTERM shutdown', { timeout: 90_000 }, () =>
  withRetryRouteDestroyGuard(async () => {
    const h = await createHarness('p2p-fwd-caps-', { nodes: 10 })
    const dev = startDevUpstream({ host: '127.0.0.1' })
    try {
      const devPort = await dev.startInRange(4100, 4799)
      const slowPort = await allocateUnusedPortInRange(4800, 4999)

      const stateDir = path.join(h.tmp, 'state')
      const { publicKey: srvPubHex } = createOrReadKey(stateDir)
      const srvPubBuf = b4a.from(srvPubHex, 'hex')
      const [peerAKp, peerAPubHex] = newPeer()
      const [peerBKp, peerBPubHex] = newPeer()
      pairDevice(stateDir, peerAPubHex, 'peer-a')
      pairDevice(stateDir, peerBPubHex, 'peer-b')

      // Hook net.connect on slowPort only so we deterministically exercise connect_timeout (504) & pending caps in real server.mjs
      const hookPath = path.join(h.tmp, 'slow-connect-hook.mjs')
      fs.writeFileSync(hookPath, [
        "import net from 'node:net'",
        "import { EventEmitter } from 'node:events'",
        'const origConnect = net.connect',
        'net.connect = function (opts, ...rest) {',
        `  if (opts && typeof opts === 'object' && opts.port === ${slowPort}) {`,
        '    const s = new EventEmitter()',
        '    s.destroyed = false; s.writable = false; s.pause = () => {}; s.resume = () => {}',
        '    s.destroy = () => { if (!s.destroyed) { s.destroyed = true; s.emit("close") } }',
        '    return s',
        '  }',
        '  return origConnect.call(this, opts, ...rest)',
        '}'
      ].join('\n') + '\n')

      // MAX_STREAMS_PER_PEER=6 -> forward cap clamped to max(1, 6 - 4) = 2 even though default is 12!
      const srv = h.startServer(stateDir, {
        env: {
          NODE_OPTIONS: `--import=${hookPath}`,
          P2P_MAX_STREAMS_PER_PEER: '6',
          P2P_FORWARD_CONNECT_TIMEOUT_MS: '500'
        }
      })
      assert.ok(await h.waitForStatus(stateDir, st => st.dht === 'ok' && st.announced === true && st.tickets === 'ok'), srv.logs())

      const dhtA = await h.makeClientDht()
      const dhtB = await h.makeClientDht()
      const optsA = { keyPair: peerAKp, reusableSocket: true, localConnection: false }
      const optsB = { keyPair: peerBKp, reusableSocket: true, localConnection: false }

      // 1. Connect timeout -> 504 connect_timeout with marker;
      //    while 2 pending opens are in flight, a 3rd request hits 429 busy immediately!
      const pSlow1 = openForwardUpgrade(dhtA, srvPubBuf, optsA, makeForwardReq(slowPort))
      const pSlow2 = openForwardUpgrade(dhtA, srvPubBuf, optsA, makeForwardReq(slowPort))
      await new Promise(r => setTimeout(r, 120))
      const rPendingBusy = await openForwardUpgrade(dhtA, srvPubBuf, optsA, makeForwardReq(devPort))
      assert.equal(rPendingBusy.status, 429, `expected 429 busy while 2 pending opens hold peer cap: ${rPendingBusy.body}`)
      assert.equal(rPendingBusy.headers[FORWARD_MARKER_HEADER.toLowerCase()], '1')
      assert.equal(rPendingBusy.json?.code, 'busy')
      const [rTimeout1, rTimeout2] = await Promise.all([pSlow1, pSlow2])
      for (const rTimeout of [rTimeout1, rTimeout2]) {
        assert.equal(rTimeout.status, 504)
        assert.equal(rTimeout.headers[FORWARD_MARKER_HEADER.toLowerCase()], '1')
        assert.equal(rTimeout.json?.code, 'connect_timeout')
      }

      // 1b. Async pre-101 smuggling bytes sent while connectLoopback is pending -> immediate 400 bad_request
      const asyncSmuggle = await withTimeout(new Promise((resolve, reject) => {
        const s = dhtA.connect(srvPubBuf, optsA)
        const chunks = []
        s.on('open', () => {
          s.write(makeForwardReq(slowPort))
          setTimeout(() => { try { if (!s.destroyed) s.write('SMUGGLED_BEFORE_101') } catch {} }, 60)
        })
        s.on('data', c => chunks.push(c))
        s.on('end', () => {
          const raw = Buffer.concat(chunks).toString('utf8')
          const idx = raw.indexOf('\r\n\r\n')
          const parsed = parseHeaders(idx === -1 ? raw : raw.slice(0, idx))
          const body = idx === -1 ? '' : raw.slice(idx + 4)
          waitStreamClose(s, { destroy: true, ms: 2000 }).finally(() => resolve({ status: parsed.status, headers: parsed.headers, json: JSON.parse(body) }))
        })
        s.on('error', reject)
      }), 5000, 'async pre-101 smuggling')
      assert.equal(asyncSmuggle.status, 400)
      assert.equal(asyncSmuggle.headers[FORWARD_MARKER_HEADER.toLowerCase()], '1')
      assert.equal(asyncSmuggle.json?.code, 'bad_request')

      // 2. Clamped per-peer cap = 2: open 2 forwards for peer A; 3rd gets 429 busy,
      //    while /api/status and peer B still succeed (headroom preserved!)
      const fA1 = await openForwardUpgrade(dhtA, srvPubBuf, optsA, makeForwardReq(devPort))
      const fA2 = await openForwardUpgrade(dhtA, srvPubBuf, optsA, makeForwardReq(devPort))
      assert.equal(fA1.status, 101)
      assert.equal(fA2.status, 101)

      const rBusy = await openForwardUpgrade(dhtA, srvPubBuf, optsA, makeForwardReq(devPort))
      assert.equal(rBusy.status, 429)
      assert.equal(rBusy.headers[FORWARD_MARKER_HEADER.toLowerCase()], '1')
      assert.equal(rBusy.json?.code, 'busy')

      // Headroom: /api/status still succeeds for peer A while forward cap is saturated!
      const apiRes = await sendRawHttp(dhtA, srvPubBuf, optsA, GET_STATUS)
      assert.equal(apiRes.status, 200, 'REST /api/status must retain headroom when forward cap is full')

      // Peer B opens its own forward independently
      const fB1 = await openForwardUpgrade(dhtB, srvPubBuf, optsB, makeForwardReq(devPort))
      assert.equal(fB1.status, 101)
      assert.ok(await h.waitForStatus(stateDir, st => st.forwards === 3, 4000))

      // 3. Revoke Peer A -> both Peer A forwards tear down immediately; Peer B's forward stays alive!
      const unpairRes = unpairDevice(stateDir, peerAPubHex, { waitSecs: 0 })
      await Promise.all([
        withTimeout(fA1.closePromise, 4000, 'revoked fA1 close'),
        withTimeout(fA2.closePromise, 4000, 'revoked fA2 close')
      ])
      assert.ok(await h.waitForStatus(
        stateDir,
        st => st.allow_sha === unpairRes.allow_sha && st.revoked_sha === unpairRes.revoked_sha && st.forwards === 1,
        4000
      ))
      fB1.stream.write('GET /still-alive HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n')
      const rAlive = await readHttpResponseFromStream(fB1.stream, fB1.extra)
      assert.equal(rAlive.status, 200)
      assert.equal(JSON.parse(rAlive.body.toString('utf8')).url, '/still-alive')

      // 4. SIGTERM shuts down Peer B's open forward cleanly with exit code 0
      srv.proc.kill('SIGTERM')
      await withTimeout(fB1.closePromise, 4000, 'shutdown fB1 close')
      const exitInfo = await withTimeout(srv.exited, 4000, 'server clean exit')
      assert.equal(exitInfo.code, 0, `expected exit code 0 on SIGTERM, got ${JSON.stringify(exitInfo)}`)
    } finally {
      await Promise.all([dev.close(), h.cleanup()])
    }
  })
)

test('testnet (10-node firewalled): forwarded HTTP + WebSocket streams reuse keepalive-anchored SocketRef past 3s LINGER_TIME with zero new punches', { timeout: 90_000 }, () =>
  withRetryRouteDestroyGuard(async () => {
    const h = await createHarness('p2p-fwd-linger-', { nodes: 10 })
    const dev = startDevUpstream({ host: '127.0.0.1' })
    try {
      const devPort = await dev.startInRange(4100, 4999)
      const stateDir = path.join(h.tmp, 'state-fw')
      const { publicKey: srvPubHex } = createOrReadKey(stateDir)
      const srvPubBuf = b4a.from(srvPubHex, 'hex')
      const [cliKp, cliPubHex] = newPeer()
      pairDevice(stateDir, cliPubHex, 'mobile-client')

      const srv = h.startServer(stateDir, { firewalled: true, env: { P2P_KEEPALIVE_INTERVAL_MS: '500' } })
      const ready = await h.waitForStatus(stateDir, st => st.dht === 'ok' && st.announced === true && st.tickets === 'ok')
      assert.ok(ready, `firewalled server not ready: ${srv.logs()}`)
      assert.deepEqual([ready.firewalled, ready.nat_type], [true, 'consistent'])

      const clientDht = await h.makeClientDht({ firewalled: true, quickFirewall: false })
      const cliOpts = { keyPair: cliKp, reusableSocket: true, localConnection: false, fastOpen: false }

      // Open keepalive anchor to latch a pooled punched SocketRef route
      const kaStream = clientDht.connect(srvPubBuf, cliOpts)
      await withTimeout(new Promise((resolve, reject) => {
        let seen = ''
        kaStream.on('open', () => kaStream.write(`GET ${KEEPALIVE_PATH} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n`))
        kaStream.on('data', c => {
          seen += c.toString('utf8')
          if (seen.includes('\r\n\r\n') && seen.includes('ok\n')) resolve()
        })
        kaStream.once('error', reject)
        kaStream.once('close', () => reject(new Error('keepalive closed early')))
      }), 8000, 'keepalive anchor open')

      const route = clientDht._socketPool.routes.get(srvPubBuf)
      assert.ok(route, 'keepalive must populate pooled route on firewalled client')
      assert.equal(clientDht._socketPool.lookup(route.socket)?.reusable, true)
      const before = [clientDht.stats.queries.total, { ...clientDht.stats.punches }, clientDht.stats.socketPool.socketsAdded]

      // Wait past HyperDHT's 3000 ms LINGER_TIME
      await new Promise(r => setTimeout(r, 3400))
      assert.equal(clientDht._socketPool.routes.get(srvPubBuf), route, 'anchored route must survive past LINGER_TIME')

      // Forwarded HTTP stream reuses the exact anchored SocketRef with ZERO new punches or queries
      const fwdHttp = await openForwardUpgrade(clientDht, srvPubBuf, cliOpts, makeForwardReq(devPort))
      assert.equal(fwdHttp.status, 101)
      assert.equal(fwdHttp.rawSocket, route.socket, 'forwarded HTTP stream must reuse anchored SocketRef')
      fwdHttp.stream.write('GET /post-linger HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n')
      const httpRes = await readHttpResponseFromStream(fwdHttp.stream, fwdHttp.extra)
      assert.equal(httpRes.status, 200)
      assert.equal(JSON.parse(httpRes.body.toString('utf8')).url, '/post-linger')
      await fwdHttp.close({ destroy: true })

      // Second forwarded stream (WebSocket/HMR) ALSO reuses the exact anchored SocketRef with ZERO new punches
      const fwdWs = await openForwardUpgrade(clientDht, srvPubBuf, cliOpts, makeForwardReq(devPort))
      assert.equal(fwdWs.status, 101)
      assert.equal(fwdWs.rawSocket, route.socket, 'forwarded WS stream must reuse anchored SocketRef')
      const wsKey = crypto.randomBytes(16).toString('base64')
      fwdWs.stream.write(
        'GET /hmr HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n' +
        `Sec-WebSocket-Key: ${wsKey}\r\nSec-WebSocket-Version: 13\r\n\r\n`
      )
      const wsEcho = await withTimeout(new Promise((resolve, reject) => {
        let buf = Buffer.from(fwdWs.extra)
        let upgraded = false
        const onData = chunk => {
          buf = Buffer.concat([buf, chunk])
          if (!upgraded) {
            const idx = buf.indexOf('\r\n\r\n')
            if (idx === -1) return
            assert.equal(parseHeaders(buf.subarray(0, idx).toString('latin1')).status, 101)
            buf = buf.subarray(idx + 4)
            upgraded = true
            fwdWs.stream.write(makeWsFrame('ping', { masked: true }))
          }
          const frame = parseWsFrame(buf)
          if (frame) { cleanup(); resolve(frame.text) }
        }
        const cleanup = () => { fwdWs.stream.removeListener('data', onData); fwdWs.stream.removeListener('error', reject) }
        fwdWs.stream.on('data', onData)
        fwdWs.stream.once('error', reject)
      }), 8000, 'firewalled WS HMR round trip')
      assert.equal(wsEcho, 'hmr:ping')
      await fwdWs.close({ destroy: true })

      assert.deepEqual(
        [clientDht.stats.queries.total, clientDht.stats.punches, clientDht.stats.socketPool.socketsAdded],
        before,
        'forwarded streams past LINGER must reuse anchored route with zero new punches or DHT queries'
      )
      assert.equal(h.gw.mintCount, 0)
      assert.equal(h.gw.gwReqCount, 0)
      await waitStreamClose(kaStream, { destroy: true })
    } finally {
      await Promise.all([dev.close(), h.cleanup()])
    }
  })
)

test('testnet: GET /_hermes-p2p/v1/forward/policy & X-Hermes-P2P-Forward-Ports stripping', { timeout: 90_000 }, () =>
  withRetryRouteDestroyGuard(async () => {
    const h = await createHarness('p2p-fwd-policy-http-', { nodes: 10 })
    const capturedRestHeaders = []
    const capturedWsHeaders = []
    const gwSrv = http.createServer((req, res) => {
      capturedRestHeaders.push({ url: req.url, headers: { ...req.headers } })
      const body = JSON.stringify({ ok: true })
      res.writeHead(200, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) })
      res.end(body)
    })
    gwSrv.on('upgrade', (req, socket) => {
      capturedWsHeaders.push({ url: req.url, headers: { ...req.headers } })
      const key = req.headers['sec-websocket-key'] || ''
      const accept = crypto.createHash('sha1').update(key + WS_GUID).digest('base64')
      const protos = String(req.headers['sec-websocket-protocol'] || '').split(',').map(s => s.trim()).filter(Boolean)
      const protoHdr = protos.includes('hermes-gateway-v1') ? 'Sec-WebSocket-Protocol: hermes-gateway-v1\r\n' : ''
      socket.write(
        'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n' +
        `Sec-WebSocket-Accept: ${accept}\r\n${protoHdr}\r\n`
      )
      socket.end()
    })
    const relaySock = path.join(h.tmp, 'hdr-tickets.sock')
    const relaySockets = new Set()
    const relaySrv = net.createServer(sock => {
      relaySockets.add(sock)
      sock.once('close', () => relaySockets.delete(sock))
      sock.write(JSON.stringify({ type: 'hello', protocol: 1, endpoint: { api_origin: `http://127.0.0.1:${gwSrv.address().port}` } }) + '\n')
      let buf = ''
      sock.on('data', chunk => {
        buf += chunk.toString('utf8')
        for (let nl; (nl = buf.indexOf('\n')) !== -1;) {
          const msg = JSON.parse(buf.slice(0, nl))
          buf = buf.slice(nl + 1)
          sock.write(JSON.stringify({ id: msg.id, ok: true, ticket: `tok_${msg.id}` }) + '\n')
        }
      })
    })
    const listen = (srv, ...args) => new Promise((res, rej) => { srv.once('error', rej); srv.listen(...args, res) })
    await listen(gwSrv, 0, '127.0.0.1')
    await listen(relaySrv, relaySock)

    try {
      assert.equal(FORWARD_POLICY_PATH, '/_hermes-p2p/v1/forward/policy')
      const [cliKp, cliPubHex] = newPeer()
      const clientDht = await h.makeClientDht()
      const cliOpts = { keyPair: cliKp, reusableSocket: true, localConnection: false }

      // 1. Default policy + header injection/stripping
      const dirDef = path.join(h.tmp, 'state-def')
      const { publicKey: pubDef } = createOrReadKey(dirDef)
      const pubDefBuf = b4a.from(pubDef, 'hex')
      pairDevice(dirDef, cliPubHex, 'cli')
      const srvDef = h.startServer(dirDef, { ticketSock: relaySock })
      assert.ok(await h.waitForStatus(dirDef, st => st.dht === 'ok' && st.announced === true && st.tickets === 'ok'), srvDef.logs())

      const polDef = await sendRawHttp(
        clientDht, pubDefBuf, cliOpts,
        `GET ${FORWARD_POLICY_PATH} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n`
      )
      assert.equal(polDef.status, 200)
      assert.equal(polDef.headers[FORWARD_MARKER_HEADER.toLowerCase()], '1')
      const defJson = JSON.parse(polDef.body)
      assert.equal(defJson.enabled, true)
      assert.equal(defJson.ports_spec, DEFAULT_FORWARD_PORTS)
      assert.deepEqual(defJson.allow_ranges, parsePortList(DEFAULT_FORWARD_PORTS).ranges)
      assert.deepEqual(defJson.hard_deny_ranges, HARD_DENY_RANGES)

      // Error cases on policy endpoint (all carry X-Hermes-P2P-Forward: 1 and JSON {code})
      const polPost = await sendRawHttp(
        clientDht, pubDefBuf, cliOpts,
        `POST ${FORWARD_POLICY_PATH} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n`
      )
      assert.equal(polPost.status, 405)
      assert.equal(polPost.headers[FORWARD_MARKER_HEADER.toLowerCase()], '1')
      assert.equal(polPost.headers.allow, 'GET')
      assert.equal(JSON.parse(polPost.body).code, 'method_not_allowed')

      const polQuery = await sendRawHttp(
        clientDht, pubDefBuf, cliOpts,
        `GET ${FORWARD_POLICY_PATH}?x=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n`
      )
      assert.equal(polQuery.status, 400)
      assert.equal(polQuery.headers[FORWARD_MARKER_HEADER.toLowerCase()], '1')
      assert.equal(JSON.parse(polQuery.body).code, 'bad_request')

      const polBody = await sendRawHttp(
        clientDht, pubDefBuf, cliOpts,
        `GET ${FORWARD_POLICY_PATH} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello`
      )
      assert.equal(polBody.status, 400)
      assert.equal(polBody.headers[FORWARD_MARKER_HEADER.toLowerCase()], '1')
      assert.equal(JSON.parse(polBody.body).code, 'bad_request')

      const polOrigin = await sendRawHttp(
        clientDht, pubDefBuf, cliOpts,
        `GET ${FORWARD_POLICY_PATH} HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: https://evil.example\r\nConnection: close\r\n\r\n`
      )
      assert.equal(polOrigin.status, 403)
      assert.equal(polOrigin.headers[FORWARD_MARKER_HEADER.toLowerCase()], '1')
      assert.equal(JSON.parse(polOrigin.body).code, 'forbidden')

      const polUpgrade = await sendRawHttp(
        clientDht, pubDefBuf, cliOpts,
        `GET ${FORWARD_POLICY_PATH} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n`
      )
      assert.equal(polUpgrade.status, 403)
      assert.equal(polUpgrade.headers[FORWARD_MARKER_HEADER.toLowerCase()], '1')
      assert.equal(JSON.parse(polUpgrade.body).code, 'forbidden')

      const polStandaloneUpg = await sendRawHttp(
        clientDht, pubDefBuf, cliOpts,
        `GET ${FORWARD_POLICY_PATH} HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: close\r\n\r\n`
      )
      assert.equal(polStandaloneUpg.status, 403)
      assert.equal(polStandaloneUpg.headers[FORWARD_MARKER_HEADER.toLowerCase()], '1')
      assert.equal(JSON.parse(polStandaloneUpg.body).code, 'forbidden')

      // Policy calls never hit upstream gateway
      assert.equal(capturedRestHeaders.length, 0)

      // Client-sent X-Hermes-P2P-Forward-Ports is stripped and never reaches the gateway on REST or /api/ws
      const restRes = await sendRawHttp(
        clientDht, pubDefBuf, cliOpts,
        'GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Hermes-P2P-Forward-Ports: 1-65535\r\nConnection: close\r\n\r\n'
      )
      assert.equal(restRes.status, 200)
      assert.equal('x-hermes-p2p-forward-ports' in capturedRestHeaders[0].headers, false)

      const wsInteractive = await openForwardUpgrade(
        clientDht, pubDefBuf, cliOpts,
        'GET /api/ws HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nX-Hermes-P2P-Forward-Ports: 9999\r\n\r\n'
      )
      assert.equal(wsInteractive.status, 101)
      await wsInteractive.close({ destroy: true })

      assert.equal(capturedWsHeaders.length, 1)
      assert.equal('x-hermes-p2p-forward-ports' in capturedWsHeaders[0].headers, false)
      await srvDef.stop()

      // 2. Custom P2P_FORWARD_PORTS policy
      const dirCustom = path.join(h.tmp, 'state-custom-pol')
      const { publicKey: pubCustom } = createOrReadKey(dirCustom)
      const pubCustomBuf = b4a.from(pubCustom, 'hex')
      pairDevice(dirCustom, cliPubHex, 'cli')
      const srvCustom = h.startServer(dirCustom, { ticketSock: relaySock, env: { P2P_FORWARD_PORTS: '3000,7100-7199' } })
      assert.ok(await h.waitForStatus(dirCustom, st => st.dht === 'ok' && st.announced === true && st.tickets === 'ok'), srvCustom.logs())
      const polCustom = await sendRawHttp(
        clientDht, pubCustomBuf, cliOpts,
        `GET ${FORWARD_POLICY_PATH} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n`
      )
      assert.equal(polCustom.status, 200)
      const customJson = JSON.parse(polCustom.body)
      assert.deepEqual(customJson, {
        enabled: true,
        allow_ranges: [[3000, 3000], [7100, 7199]],
        ports_spec: '3000,7100-7199',
        hard_deny_ranges: HARD_DENY_RANGES
      })
      await srvCustom.stop()

      // 3. P2P_FORWARD=off policy
      const dirOff = path.join(h.tmp, 'state-off-pol')
      const { publicKey: pubOff } = createOrReadKey(dirOff)
      const pubOffBuf = b4a.from(pubOff, 'hex')
      pairDevice(dirOff, cliPubHex, 'cli')
      const srvOff = h.startServer(dirOff, { ticketSock: relaySock, env: { P2P_FORWARD: 'off' } })
      assert.ok(await h.waitForStatus(dirOff, st => st.dht === 'ok' && st.announced === true && st.tickets === 'ok'), srvOff.logs())
      const polOff = await sendRawHttp(
        clientDht, pubOffBuf, cliOpts,
        `GET ${FORWARD_POLICY_PATH} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n`
      )
      assert.equal(polOff.status, 200)
      assert.deepEqual(JSON.parse(polOff.body), {
        enabled: false,
        allow_ranges: [],
        ports_spec: null,
        hard_deny_ranges: HARD_DENY_RANGES
      })
      await srvOff.stop()
    } finally {
      for (const s of relaySockets) { try { s.destroy() } catch {} }
      try { gwSrv.closeAllConnections?.() } catch {}
      await Promise.all([
        settleBounded(new Promise(r => relaySrv.listening ? relaySrv.close(r) : r()), 2000),
        settleBounded(new Promise(r => gwSrv.listening ? gwSrv.close(r) : r()), 2000),
        h.cleanup()
      ])
    }
  })
)
