import test from 'node:test'
import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import fs from 'node:fs'
import path from 'node:path'
import { spawnSync } from 'node:child_process'
import b4a from 'b4a'
import {
  configSha, createOrReadKey, normalizeStatusKeepalives,
  pairDevice, parseBootstrapList, unpairDevice
} from '../src/state.mjs'
import { KEEPALIVE_PATH, createKeepaliveRegistry, resolveKeepaliveConfig } from '../src/keepalive.mjs'
import { cleanTestEnv, mkTempDir } from './helpers.mjs'
import {
  BIN_CLI, GET_STATUS, connectExpectError, createHarness, newPeer, openHeldStream,
  parseHeaders, sendRawHttp, waitFor, waitStreamClose, withRetryRouteDestroyGuard, withTimeout
} from './helpers/dht-harness.mjs'

const GET_KEEPALIVE = `GET ${KEEPALIVE_PATH} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n`
const GET_STATUS_KA = 'GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n'

function makeChunkDecoder () {
  let buf = Buffer.alloc(0)
  let eof = false
  const chunks = []
  return {
    get chunks () { return chunks },
    get eof () { return eof },
    feed (data) {
      if (eof || !data || data.length === 0) return
      buf = Buffer.concat([buf, data])
      while (buf.length > 0 && !eof) {
        const nl = buf.indexOf('\r\n')
        if (nl === -1) return
        const size = parseInt(buf.subarray(0, nl).toString('latin1').split(';', 1)[0].trim(), 16)
        if (!Number.isFinite(size) || size < 0) return
        if (size === 0) {
          if (buf.length < nl + 4) return
          eof = true
          buf = buf.subarray(nl + 4)
          return
        }
        const end = nl + 2 + size + 2
        if (buf.length < end) return
        chunks.push(buf.subarray(nl + 2, nl + 2 + size).toString('utf8'))
        buf = buf.subarray(end)
      }
    }
  }
}

function openKeepaliveStream (dht, srvPubBuf, connectOpts, { rawReq = GET_KEEPALIVE, autoEndOnEof = true, timeoutMs = 8000 } = {}) {
  return new Promise((resolve, reject) => {
    const s = dht.connect(srvPubBuf, connectOpts)
    let settled = false
    let headBuf = Buffer.alloc(0)
    let headParsed = null
    let rawSocket = null
    let ended = false
    let closed = false
    let errSeen = null
    const decoder = makeChunkDecoder()

    const endPromise = new Promise(res => { s.once('end', () => { ended = true; res() }) })
    const closePromise = new Promise(res => { s.once('close', () => { closed = true; res() }) })
    const timer = setTimeout(() => {
      if (settled) return
      settled = true
      try { s.destroy() } catch {}
      reject(new Error('keepalive open timed out'))
    }, timeoutMs)
    timer.unref?.()

    const handle = {
      stream: s,
      get status () { return headParsed?.status || 0 },
      get headers () { return headParsed?.headers || {} },
      get rawSocket () { return rawSocket },
      get chunks () { return decoder.chunks },
      get eof () { return decoder.eof },
      get ended () { return ended },
      get closed () { return closed },
      get error () { return errSeen },
      endPromise,
      closePromise,
      async waitChunks (count, ms = 5000) {
        const ok = await waitFor(() => decoder.chunks.length >= count || closed || ended, ms, 20)
        assert.ok(ok && decoder.chunks.length >= count, `expected >= ${count} heartbeat chunks, got ${decoder.chunks.length} (ended=${ended}, closed=${closed})`)
        return [...decoder.chunks]
      },
      close: ({ destroy = true } = {}) => waitStreamClose(s, { destroy, ms: 2000 })
    }

    s.on('open', () => { rawSocket = s.rawStream?.socket || null; s.write(rawReq) })
    s.on('data', chunk => {
      if (!headParsed) {
        headBuf = Buffer.concat([headBuf, chunk])
        const idx = headBuf.indexOf('\r\n\r\n')
        if (idx === -1) return
        headParsed = parseHeaders(headBuf.subarray(0, idx).toString('latin1'))
        const rest = headBuf.subarray(idx + 4)
        headBuf = Buffer.alloc(0)
        if (rest.length > 0) decoder.feed(rest)
      } else {
        decoder.feed(chunk)
      }
      if (!settled && headParsed && (headParsed.status !== 200 || decoder.chunks.length >= 1)) {
        settled = true
        clearTimeout(timer)
        resolve(handle)
      }
    })
    s.on('end', () => {
      if (autoEndOnEof && !s.destroyed && !s.writableEnded) { try { s.end() } catch {} }
      if (!settled) { settled = true; clearTimeout(timer); resolve(handle) }
    })
    s.on('error', err => {
      errSeen = err
      if (!settled) { settled = true; clearTimeout(timer); reject(err) }
    })
    s.on('close', () => {
      if (!settled) { settled = true; clearTimeout(timer); reject(new Error('keepalive stream closed before response')) }
    })
  })
}

test('unit: normalizeStatusKeepalives and status CLI (JSON + human) expose keepalives safely', { timeout: 30_000 }, () => {
  assert.equal(normalizeStatusKeepalives({ keepalives: 0 }), 0)
  assert.equal(normalizeStatusKeepalives({ keepalives: 3 }), 3)
  for (const bad of [null, undefined, {}, { keepalives: -1 }, { keepalives: 1.5 }, { keepalives: '1' }, { keepalives: 'evil\x1b[31m' }, { keepalives: NaN }]) {
    assert.equal(normalizeStatusKeepalives(bad), null, `expected null for ${JSON.stringify(bad)}`)
  }

  const tmp = mkTempDir('p2p-ka-status-')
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
        dht: 'ok', announced: true, firewalled: false, nat_type: 'open', tickets: 'ok', api_port: 9119, paired: 1,
        allow_sha: pair.allow_sha, redeemed_sha: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
        revoked_sha: pair.revoked_sha, pending_invites: [], bad_lines: 0, connections: 2, last_error: null, ...extra
      }
      fs.writeFileSync(path.join(stateDir, 'status.json'), JSON.stringify(doc, null, 2) + '\n', { mode: 0o600 })
      fs.chmodSync(path.join(stateDir, 'status.json'), 0o600)
    }

    for (const n of [0, 1, 2]) {
      writeFixture({ keepalives: n })
      const rJson = spawnSync(BIN_CLI, ['--state', stateDir, 'status', '--json'], { encoding: 'utf8', env, timeout: 10_000 })
      const rHuman = spawnSync(BIN_CLI, ['--state', stateDir, 'status'], { encoding: 'utf8', env, timeout: 10_000 })
      assert.deepEqual([rJson.status, rHuman.status], [0, 0])
      assert.equal(JSON.parse(rJson.stdout).sidecar.keepalives, n)
      assert.match(rHuman.stdout, new RegExp(`^keepalives:\\s+${n}$`, 'm'))
    }
    for (const extra of [{}, { keepalives: 'evil\x1b[31m' }]) {
      writeFixture(extra)
      const r = spawnSync(BIN_CLI, ['--state', stateDir, 'status'], { encoding: 'utf8', env, timeout: 10_000 })
      assert.equal(r.status, 0, r.stderr)
      assert.ok(!/^keepalives:/m.test(r.stdout))
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})

test('unit (fake timers): keepalive config clamping, exact cadence, pipelining guard, replace fallback, and teardown', { timeout: 30_000 }, (t) => {
  // 1. Clamping (interval bounds, half-close ceiling, maxPerPeer bounds, replace linger ceiling)
  assert.deepEqual(resolveKeepaliveConfig({}), { intervalMs: 15000, maxPerPeer: 2, replaceLingerMs: 2000 })
  assert.equal(resolveKeepaliveConfig({ P2P_KEEPALIVE_INTERVAL_MS: '1' }).intervalMs, 100)
  assert.equal(resolveKeepaliveConfig({ P2P_KEEPALIVE_INTERVAL_MS: '50' }).intervalMs, 100)
  for (const bad of ['', '0', '-5', 'abc', 'NaN']) {
    assert.equal(resolveKeepaliveConfig({ P2P_KEEPALIVE_INTERVAL_MS: bad }).intervalMs, 15000)
    assert.equal(resolveKeepaliveConfig({ P2P_KEEPALIVE_MAX_PER_PEER: bad }).maxPerPeer, 2)
  }
  assert.equal(resolveKeepaliveConfig({ P2P_KEEPALIVE_INTERVAL_MS: '60000' }, { halfCloseIdleMs: 30000 }).intervalMs, 29000)
  assert.equal(resolveKeepaliveConfig({ P2P_KEEPALIVE_INTERVAL_MS: '999999' }, { halfCloseIdleMs: 120000 }).intervalMs, 60000)
  assert.equal(resolveKeepaliveConfig({}, { halfCloseIdleMs: 500 }).intervalMs, 100)
  assert.equal(resolveKeepaliveConfig({ P2P_KEEPALIVE_MAX_PER_PEER: '1' }).maxPerPeer, 1)
  assert.equal(resolveKeepaliveConfig({ P2P_KEEPALIVE_MAX_PER_PEER: '99' }).maxPerPeer, 2)
  assert.equal(resolveKeepaliveConfig({}, { lingerCloseMs: 250 }).replaceLingerMs, 250)

  // 2. Deterministic cadence, CONN_CLOSING + STOP_REQ_FORWARD ordering, replace linger, revocation & shutdown
  t.mock.timers.enable({ apis: ['setInterval', 'setTimeout'] })
  try {
    const ABORT = Symbol('abort')
    const STOP_FWD = Symbol('stopFwd')
    const CLOSING = Symbol('closing')
    let allowed = true
    let shuttingDown = false
    let statusChanges = 0
    const errors = []

    const reg = createKeepaliveRegistry({
      intervalMs: 15000,
      maxPerPeer: 2,
      replaceLingerMs: 2000,
      isPeerAllowed: () => allowed,
      isShuttingDown: () => shuttingDown,
      onStatusChange: () => { statusChanges++ },
      sendHttpError: (_req, _res, code) => { errors.push(code) },
      abortStreamSym: ABORT,
      stopReqForwardSym: STOP_FWD,
      connClosingSym: CLOSING
    })

    const makeConn = (method = 'GET', headers = {}) => {
      const order = []
      const req = Object.assign(new EventEmitter(), {
        method,
        headers,
        resume () { order.push(['resume', srvSock[CLOSING], stopFwdCalls]) }
      })
      const writes = []
      const res = Object.assign(new EventEmitter(), {
        destroyed: false,
        writableEnded: false,
        head: null,
        ended: false,
        writeHead (code, hdrs) { order.push(['writeHead', srvSock[CLOSING], stopFwdCalls]); this.head = { code, hdrs } },
        write (chunk) { writes.push(chunk); return true },
        end () { this.ended = true; this.writableEnded = true },
        destroy () { this.destroyed = true }
      })
      let abortCalls = 0
      let stopFwdCalls = 0
      let decCalls = 0
      let decDone = false
      const srvSock = Object.assign(new EventEmitter(), {
        destroyed: false,
        writable: true,
        [ABORT]: () => { abortCalls++ },
        [STOP_FWD]: () => { stopFwdCalls++; order.push(['stopFwd', srvSock[CLOSING], stopFwdCalls]) }
      })
      const cancelSet = new Set()
      const decInFlight = () => { if (!decDone) { decDone = true; decCalls++ } }
      return {
        req, res, srvSock, cancelSet, decInFlight, writes, order,
        get abortCalls () { return abortCalls },
        get stopFwdCalls () { return stopFwdCalls },
        get decCalls () { return decCalls }
      }
    }

    // Immediate heartbeat + CONN_CLOSING & STOP_REQ_FORWARD set BEFORE resume() and writeHead()
    const c1 = makeConn()
    reg.handleRequest(c1.req, c1.res, c1.srvSock, 'aa'.repeat(32), c1.cancelSet, c1.decInFlight)
    assert.equal(reg.count, 1)
    assert.equal(c1.srvSock[CLOSING], true)
    assert.equal(c1.stopFwdCalls, 1)
    assert.deepEqual(c1.order, [['stopFwd', true, 1], ['resume', true, 1], ['writeHead', true, 1]])
    assert.deepEqual(c1.res.head, { code: 200, hdrs: { 'content-type': 'text/plain', 'cache-control': 'no-store', connection: 'close' } })
    assert.deepEqual(c1.writes, ['ok\n'])

    // Exact cadence: nothing at intervalMs - 1, tick at intervalMs, 3 more ticks at 3 * intervalMs
    t.mock.timers.tick(14999)
    assert.equal(c1.writes.length, 1)
    t.mock.timers.tick(1)
    assert.equal(c1.writes.length, 2)
    t.mock.timers.tick(45000)
    assert.equal(c1.writes.length, 5)

    // Replace cap (2) + zombie fallback abort at replaceLingerMs (even after srvSock closes)
    const c2 = makeConn()
    const c3 = makeConn()
    reg.handleRequest(c2.req, c2.res, c2.srvSock, 'aa'.repeat(32), c2.cancelSet, c2.decInFlight)
    reg.handleRequest(c3.req, c3.res, c3.srvSock, 'aa'.repeat(32), c3.cancelSet, c3.decInFlight)
    assert.equal(reg.count, 2)
    assert.equal(c1.res.ended, true)
    assert.equal(c1.res.destroyed, false)
    assert.equal(c1.decCalls, 1)
    // Closing srvSock after graceful res.end() must NOT cancel the zombie fallback timer
    c1.srvSock.emit('close')
    t.mock.timers.tick(1999)
    assert.equal(c1.abortCalls, 0)
    assert.equal(c1.writes.length, 5, 'replaced keepalive must not emit further heartbeats')
    t.mock.timers.tick(1)
    assert.equal(c1.abortCalls, 1, 'zombie fallback timer must abort stream at replaceLingerMs')
    assert.equal(c1.cancelSet.size, 0)

    // Client close detaches listeners & stops interval
    const c2WritesBefore = c2.writes.length
    c2.srvSock.emit('close')
    assert.equal(reg.count, 1)
    assert.equal(c2.decCalls, 1)
    assert.equal(c2.cancelSet.size, 0)
    t.mock.timers.tick(30000)
    assert.equal(c2.writes.length, c2WritesBefore)
    assert.ok(c3.writes.length >= 3)

    // Per-tick revocation aborts immediately on next tick
    allowed = false
    const c3WritesBefore = c3.writes.length
    t.mock.timers.tick(15000)
    assert.equal(reg.count, 0)
    assert.equal(c3.res.destroyed, true)
    assert.equal(c3.abortCalls, 1)
    assert.equal(c3.writes.length, c3WritesBefore)

    // Shutdown closeAll aborts open keepalives and leaves no active timers
    allowed = true
    const c4 = makeConn()
    reg.handleRequest(c4.req, c4.res, c4.srvSock, 'bb'.repeat(32), c4.cancelSet, c4.decInFlight)
    assert.equal(reg.count, 1)
    shuttingDown = true
    reg.closeAll()
    assert.equal(reg.count, 0)
    assert.equal(c4.res.destroyed, true)
    assert.equal(c4.abortCalls, 1)
    t.mock.timers.tick(60000)
    assert.equal(c4.writes.length, 1)
    assert.ok(statusChanges >= 4)
    assert.deepEqual(errors, [])
  } finally {
    t.mock.timers.reset()
  }
})

test('testnet: keepalive contract, validation, pipelined REST discard, same-connection reuse, and ticketer-down independence', { timeout: 60_000 }, () =>
  withRetryRouteDestroyGuard(async () => {
    const h = await createHarness('p2p-ka-main-')
    try {
      const stateDir = path.join(h.tmp, 'state')
      const { publicKey: srvPubHex } = createOrReadKey(stateDir)
      const srvPubBuf = b4a.from(srvPubHex, 'hex')
      const [cliKp, cliPubHex] = newPeer()
      const [unpairedKp] = newPeer()
      pairDevice(stateDir, cliPubHex, 'phone')

      const srv = h.startServer(stateDir, { env: { P2P_KEEPALIVE_INTERVAL_MS: '120' } })
      const ready = await h.waitForStatus(stateDir, st => st.dht === 'ok' && st.announced === true && st.tickets === 'ok')
      assert.ok(ready, `server not ready: ${srv.logs()}`)
      assert.equal(ready.keepalives, 0)

      const clientDht = await h.makeClientDht()
      const cliOpts = { keyPair: cliKp, reusableSocket: true, localConnection: false }

      // 1. Response contract, immediate first heartbeat, and progress within generous deadline
      const ka = await openKeepaliveStream(clientDht, srvPubBuf, cliOpts)
      assert.equal(ka.status, 200)
      assert.equal(ka.headers['content-type'], 'text/plain')
      assert.equal(ka.headers['cache-control'], 'no-store')
      assert.match(ka.headers['transfer-encoding'] || '', /\bchunked\b/i)
      assert.equal(ka.chunks[0], 'ok\n', 'first heartbeat must arrive immediately')
      const progressed = await ka.waitChunks(3, 5000)
      assert.deepEqual(progressed.slice(0, 3), ['ok\n', 'ok\n', 'ok\n'])

      // Status exposes keepalives=1 in status.json and CLI (JSON + human)
      assert.ok(await h.waitForStatus(stateDir, st => st.keepalives === 1, 3000), `expected keepalives=1: ${srv.logs()}`)
      const cliEnv = cleanTestEnv({ HERMES_P2P_BOOTSTRAP: h.bootstrapStr })
      const rJson = spawnSync(BIN_CLI, ['--state', stateDir, 'status', '--json'], { encoding: 'utf8', env: cliEnv, timeout: 10_000 })
      const rHuman = spawnSync(BIN_CLI, ['--state', stateDir, 'status'], { encoding: 'utf8', env: cliEnv, timeout: 10_000 })
      assert.equal(JSON.parse(rJson.stdout).sidecar.keepalives, 1)
      assert.match(rHuman.stdout, /^keepalives:\s+1$/m)
      assert.equal(h.gw.mintCount, 0)
      assert.equal(h.gw.gwReqCount, 0)

      // 2. Request validation (method, body, query, Origin, WS upgrade, unpaired peer) — still 0 mints/upstream
      assert.equal((await sendRawHttp(clientDht, srvPubBuf, cliOpts, `POST ${KEEPALIVE_PATH} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\n\r\n`)).status, 405)
      assert.equal((await sendRawHttp(clientDht, srvPubBuf, cliOpts, `GET ${KEEPALIVE_PATH} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 4\r\n\r\nbody`)).status, 400)
      assert.equal((await sendRawHttp(clientDht, srvPubBuf, cliOpts, `GET ${KEEPALIVE_PATH} HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n`)).status, 400)
      assert.equal((await sendRawHttp(clientDht, srvPubBuf, cliOpts, `GET ${KEEPALIVE_PATH}?foo=1 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n`)).status, 400)
      assert.equal((await sendRawHttp(clientDht, srvPubBuf, cliOpts, `GET ${KEEPALIVE_PATH} HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: https://evil.example\r\n\r\n`)).status, 403)
      assert.equal((await sendRawHttp(
        clientDht, srvPubBuf, cliOpts,
        `GET ${KEEPALIVE_PATH} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n`
      )).status, 403)
      const kaZeroCl = await openKeepaliveStream(clientDht, srvPubBuf, cliOpts, {
        rawReq: `GET ${KEEPALIVE_PATH} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\n\r\n`
      })
      assert.equal(kaZeroCl.status, 200)
      await kaZeroCl.close({ destroy: true })
      assert.ok(await connectExpectError(clientDht, srvPubBuf, { keyPair: unpairedKp, reusableSocket: false, localConnection: false }, 2500))
      assert.equal(h.gw.mintCount, 0)
      assert.equal(h.gw.gwReqCount, 0)

      // 3. Pipelined REST requests after keepalive on the SAME stream must be discarded (0 mints, 0 upstream)
      const kaPipe = await openKeepaliveStream(clientDht, srvPubBuf, cliOpts, {
        rawReq: GET_KEEPALIVE + GET_STATUS_KA.repeat(20)
      })
      assert.equal(kaPipe.status, 200)
      assert.equal(kaPipe.chunks[0], 'ok\n')
      // Also write additional REST requests after keepalive headers arrive
      kaPipe.stream.write(GET_STATUS_KA.repeat(5))
      const pipeChunks = await kaPipe.waitChunks(3, 5000)
      assert.deepEqual(pipeChunks.slice(0, 3), ['ok\n', 'ok\n', 'ok\n'])
      assert.equal(h.gw.mintCount, 0, 'pipelined REST after keepalive must mint 0 tickets')
      assert.equal(h.gw.gwReqCount, 0, 'pipelined REST after keepalive must hit upstream 0 times')

      // Separate DHT stream over the same reusableSocket still works while keepalives are open
      const routeBefore = clientDht._socketPool.routes.get(srvPubBuf)
      assert.ok(routeBefore)
      const punchesBefore = { ...clientDht.stats.punches }
      const queriesBefore = clientDht.stats.queries.total
      const restRes = await sendRawHttp(clientDht, srvPubBuf, cliOpts, GET_STATUS)
      assert.equal(restRes.status, 200, `separate-stream REST failed: ${restRes.raw}`)
      assert.equal(restRes.rawSocket, ka.rawSocket, 'REST must reuse keepalive UDX socket')
      assert.deepEqual(clientDht.stats.punches, punchesBefore)
      assert.equal(clientDht.stats.queries.total, queriesBefore)
      assert.equal(h.gw.mintCount, 1)
      assert.equal(h.gw.gwReqCount, 1)
      await kaPipe.close({ destroy: true })

      // 4. Sequential HTTP/1.1 keep-alive on ONE stream: REST then keepalive
      const seqStream = clientDht.connect(srvPubBuf, cliOpts)
      await withTimeout(new Promise((resolve, reject) => {
        let buf = ''; let phase = 'rest'; const dec = makeChunkDecoder()
        seqStream.on('open', () => seqStream.write(GET_STATUS_KA))
        seqStream.on('data', chunk => {
          if (phase === 'rest') {
            buf += chunk.toString('utf8')
            const idx = buf.indexOf('\r\n\r\n')
            if (idx === -1) return
            const { status, headers } = parseHeaders(buf.slice(0, idx))
            if (Buffer.byteLength(buf.slice(idx + 4)) < Number(headers['content-length'] || 0)) return
            assert.equal(status, 200)
            phase = 'ka_head'; buf = ''
            seqStream.write(GET_KEEPALIVE)
            return
          }
          if (phase === 'ka_head') {
            buf += chunk.toString('utf8')
            const idx = buf.indexOf('\r\n\r\n')
            if (idx === -1) return
            const { status, headers } = parseHeaders(buf.slice(0, idx))
            assert.equal(status, 200)
            assert.equal(headers['content-type'], 'text/plain')
            phase = 'ka_body'
            const rest = buf.slice(idx + 4)
            if (rest.length > 0) dec.feed(Buffer.from(rest, 'utf8'))
          } else {
            dec.feed(chunk)
          }
          if (dec.chunks.length >= 2) resolve()
        })
        seqStream.on('error', reject)
      }), 5000, 'same-stream REST then keepalive')
      await waitStreamClose(seqStream, { destroy: true })
      assert.equal(h.gw.mintCount, 2)
      assert.equal(h.gw.gwReqCount, 2)

      await ka.close({ destroy: true })
      assert.ok(await h.waitForStatus(stateDir, st => st.keepalives === 0 && st.connections === 0, 4000))

      // 5. Available even when the ticketer socket is completely unreachable
      const stateDir2 = path.join(h.tmp, 'state-notick')
      const { publicKey: srv2PubHex } = createOrReadKey(stateDir2)
      pairDevice(stateDir2, cliPubHex, 'phone')
      const srv2 = h.startServer(stateDir2, {
        ticketSock: path.join(h.tmp, 'does-not-exist.sock'),
        env: { P2P_KEEPALIVE_INTERVAL_MS: '120' }
      })
      assert.ok(await h.waitForStatus(stateDir2, st => st.dht === 'ok' && st.announced === true, 10_000), srv2.logs())
      const kaNoTick = await openKeepaliveStream(clientDht, b4a.from(srv2PubHex, 'hex'), cliOpts)
      assert.equal(kaNoTick.status, 200)
      assert.equal(kaNoTick.chunks[0], 'ok\n')
      await kaNoTick.waitChunks(2, 5000)
      await kaNoTick.close({ destroy: true })
    } finally {
      await h.cleanup()
    }
  })
)

test('testnet: per-peer replace cap, peer isolation, graceful EOF route preservation, and MAX_STREAMS_PER_PEER', { timeout: 60_000 }, () =>
  withRetryRouteDestroyGuard(async () => {
    const h = await createHarness('p2p-ka-cap-')
    try {
      const stateDir = path.join(h.tmp, 'state')
      const { publicKey: srvPubHex } = createOrReadKey(stateDir)
      const srvPubBuf = b4a.from(srvPubHex, 'hex')
      const [peerAKp, peerAPubHex] = newPeer()
      const [peerBKp, peerBPubHex] = newPeer()
      pairDevice(stateDir, peerAPubHex, 'peer-a')
      pairDevice(stateDir, peerBPubHex, 'peer-b')

      const srv = h.startServer(stateDir, {
        env: { P2P_KEEPALIVE_INTERVAL_MS: '120', P2P_MAX_STREAMS_PER_PEER: '3', P2P_LINGER_CLOSE_MS: '300' }
      })
      assert.ok(await h.waitForStatus(stateDir, st => st.dht === 'ok' && st.announced === true && st.tickets === 'ok'), srv.logs())

      const dhtA = await h.makeClientDht()
      const dhtB = await h.makeClientDht()
      const optsA = { keyPair: peerAKp, reusableSocket: true, localConnection: false }
      const optsB = { keyPair: peerBKp, reusableSocket: true, localConnection: false }

      // Default cap = 2: open #1 and #2 for peer A, plus B1 for peer B
      const kaA1 = await openKeepaliveStream(dhtA, srvPubBuf, optsA)
      const kaA2 = await openKeepaliveStream(dhtA, srvPubBuf, optsA, { autoEndOnEof: false })
      const kaB1 = await openKeepaliveStream(dhtB, srvPubBuf, optsB)
      assert.ok(await h.waitForStatus(stateDir, st => st.keepalives === 3, 4000))

      // Opening #3 replaces oldest (#1) gracefully with chunked EOF and preserves cached SocketRoutes entry
      const routeABefore = dhtA._socketPool.routes.get(srvPubBuf)
      assert.ok(routeABefore)
      const kaA3 = await openKeepaliveStream(dhtA, srvPubBuf, optsA)
      await withTimeout(kaA1.closePromise, 3000, 'kaA1 replaced close')
      assert.equal(kaA1.eof, true, 'replaced keepalive must end cleanly with chunked EOF')
      assert.equal(kaA1.error, null, 'graceful replace must not emit ECONNRESET')
      assert.equal(dhtA._socketPool.routes.get(srvPubBuf), routeABefore, 'graceful replace must preserve cached SocketRoutes entry')
      // Wait for server to untrack closed kaA1 before dialing #4 against MAX_STREAMS_PER_PEER=3
      assert.ok(await h.waitForStatus(stateDir, st => st.keepalives === 3 && st.connections === 3, 4000))

      // Opening #4 replaces zombie #2 (autoEndOnEof: false) and fallback linger timer closes it cleanly
      const kaA4 = await openKeepaliveStream(dhtA, srvPubBuf, optsA)
      await withTimeout(kaA2.closePromise, 3000, 'zombie kaA2 fallback abort')
      assert.equal(kaA2.eof, true)

      await Promise.all([
        kaA3.waitChunks(kaA3.chunks.length + 1, 5000),
        kaA4.waitChunks(kaA4.chunks.length + 1, 5000),
        kaB1.waitChunks(kaB1.chunks.length + 1, 5000)
      ])
      assert.ok(await h.waitForStatus(stateDir, st => st.keepalives === 3 && st.connections === 3, 4000))

      // Keepalives count toward MAX_STREAMS_PER_PEER (3): 2 keepalives + 1 held REST = 3 -> 4th gets PEER_BUSY
      h.gw.setHoldResponses(true)
      const heldRest = await openHeldStream(dhtA, srvPubBuf, optsA)
      const busyErr = await connectExpectError(dhtA, srvPubBuf, { keyPair: peerAKp, reusableSocket: false, localConnection: false }, 4000)
      assert.equal(busyErr?.code, 'PEER_BUSY', `expected PEER_BUSY at MAX_STREAMS_PER_PEER=3, got: ${busyErr?.code || busyErr?.message}`)

      h.gw.setHoldResponses(false)
      h.gw.releaseHeld()
      await Promise.all([
        waitStreamClose(heldRest, { destroy: true }),
        kaA3.close({ destroy: true }),
        kaA4.close({ destroy: true }),
        kaB1.close({ destroy: true })
      ])
      assert.ok(await h.waitForStatus(stateDir, st => st.keepalives === 0 && st.connections === 0, 4000))
    } finally {
      await h.cleanup()
    }
  })
)

test('testnet: revocation closes keepalive immediately and shutdown closes open keepalive cleanly', { timeout: 60_000 }, () =>
  withRetryRouteDestroyGuard(async () => {
    const h = await createHarness('p2p-ka-rev-shut-')
    try {
      const stateDir = path.join(h.tmp, 'state')
      const { publicKey: srvPubHex } = createOrReadKey(stateDir)
      const srvPubBuf = b4a.from(srvPubHex, 'hex')
      const [peerAKp, peerAPubHex] = newPeer()
      const [peerBKp, peerBPubHex] = newPeer()
      pairDevice(stateDir, peerAPubHex, 'peer-a')
      pairDevice(stateDir, peerBPubHex, 'peer-b')

      const srv = h.startServer(stateDir, { env: { P2P_KEEPALIVE_INTERVAL_MS: '120' } })
      assert.ok(await h.waitForStatus(stateDir, st => st.dht === 'ok' && st.announced === true && st.tickets === 'ok'), srv.logs())

      const dhtA = await h.makeClientDht()
      const dhtB = await h.makeClientDht()
      const kaA = await openKeepaliveStream(dhtA, srvPubBuf, { keyPair: peerAKp, reusableSocket: true, localConnection: false }, { autoEndOnEof: false })
      const kaB = await openKeepaliveStream(dhtB, srvPubBuf, { keyPair: peerBKp, reusableSocket: true, localConnection: false }, { autoEndOnEof: false })
      assert.ok(await h.waitForStatus(stateDir, st => st.keepalives === 2, 4000))

      // 1. Revoke Peer A: its keepalive closes immediately, status reflects keepalives=1, Peer B stays alive
      const unpairRes = unpairDevice(stateDir, peerAPubHex, { waitSecs: 0 })
      await withTimeout(kaA.closePromise, 4000, 'revoked kaA close')
      assert.ok(await h.waitForStatus(
        stateDir,
        st => st.allow_sha === unpairRes.allow_sha && st.revoked_sha === unpairRes.revoked_sha && st.keepalives === 1,
        4000
      ), `expected keepalives=1 after revoking Peer A: ${srv.logs()}`)
      await kaB.waitChunks(kaB.chunks.length + 1, 5000)

      // 2. Shutdown server (SIGTERM): Peer B's open keepalive closes promptly and server exits 0
      srv.proc.kill('SIGTERM')
      await withTimeout(kaB.closePromise, 4000, 'shutdown kaB close')
      const exitInfo = await withTimeout(srv.exited, 4000, 'server clean exit')
      assert.equal(exitInfo.code, 0, `expected exit code 0 on SIGTERM, got ${JSON.stringify(exitInfo)}`)
    } finally {
      await h.cleanup()
    }
  })
)

test('testnet: firewalled server + client keep punched SocketRef alive past 3s LINGER_TIME via keepalive', { timeout: 60_000 }, () =>
  withRetryRouteDestroyGuard(async () => {
    const h = await createHarness('p2p-ka-linger-')
    try {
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

      const ka = await openKeepaliveStream(clientDht, srvPubBuf, cliOpts)
      const route = clientDht._socketPool.routes.get(srvPubBuf)
      assert.ok(route, 'keepalive must populate pooled route on firewalled client')
      assert.equal(clientDht._socketPool.lookup(route.socket)?.reusable, true)
      assert.equal(h.gw.mintCount, 0)

      const before = [clientDht.stats.queries.total, { ...clientDht.stats.punches }, clientDht.stats.socketPool.socketsAdded]
      const chunksAtStart = ka.chunks.length

      // Hold open past hyperdht's 3000ms LINGER_TIME
      await new Promise(r => setTimeout(r, 3400))
      assert.equal(ka.closed, false, 'keepalive must remain open across >3s idle gap')
      await ka.waitChunks(chunksAtStart + 1, 5000)
      assert.equal(clientDht._socketPool.routes.get(srvPubBuf), route, 'punched SocketRoutes entry must survive past LINGER_TIME')

      // Subsequent REST stream reuses the exact same punched SocketRef with zero new punches or DHT queries
      const rest = await sendRawHttp(clientDht, srvPubBuf, cliOpts, GET_STATUS)
      assert.equal(rest.status, 200, `post-idle REST failed: ${rest.raw}`)
      assert.equal(rest.rawSocket, route.socket, 'post-idle REST must reuse keepalive punched socket')
      assert.deepEqual([clientDht.stats.queries.total, clientDht.stats.punches, clientDht.stats.socketPool.socketsAdded], before)
      assert.equal(h.gw.mintCount, 1)
      assert.equal(h.gw.gwReqCount, 1)

      await ka.close({ destroy: true })
    } finally {
      await h.cleanup()
    }
  })
)
