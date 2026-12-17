import fs from 'node:fs'
import net from 'node:net'
import http from 'node:http'
import path from 'node:path'
import crypto from 'node:crypto'
import { spawn } from 'node:child_process'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { createRequire } from 'node:module'
import DHT from 'hyperdht'
import b4a from 'b4a'
import { cleanTestEnv, mkTempDir } from '../helpers.mjs'

const require = createRequire(import.meta.url)
export const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..')
export const SERVER_MJS = path.join(REPO, 'src', 'server.mjs')
export const BIN_CLI = path.join(REPO, 'bin', 'hermes-p2p')
export const HYPERDHT_URL = pathToFileURL(require.resolve('hyperdht')).href
export const GET_STATUS = 'GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n'

export function withTimeout (promise, ms, label) {
  let timer
  const timeout = new Promise((_, rej) => {
    timer = setTimeout(() => rej(new Error(`${label} timed out after ${ms}ms`)), ms)
    timer.unref?.()
  })
  return Promise.race([Promise.resolve(promise), timeout]).finally(() => clearTimeout(timer))
}

export const settleBounded = async (p, ms = 5000) => { try { await withTimeout(p, ms, 'teardown') } catch {} }
export const readJsonOr = (p, fb) => { try { return fs.existsSync(p) ? JSON.parse(fs.readFileSync(p, 'utf8')) : fb } catch { return fb } }
export const newPeer = () => { const kp = DHT.keyPair(crypto.randomBytes(32)); return [kp, b4a.toString(kp.publicKey, 'hex')] }

export async function waitFor (fn, timeoutMs = 8000, stepMs = 30) {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    const v = await fn()
    if (v) return v
    await new Promise(r => setTimeout(r, stepMs).unref?.())
  }
  return false
}

export function parseHeaders (headStr) {
  const lines = headStr.split('\r\n')
  const status = Number(/^HTTP\/1\.\d (\d{3})/.exec(lines[0] || '')?.[1] || 0)
  const headers = {}
  for (let i = 1; i < lines.length; i++) {
    const colon = lines[i].indexOf(':')
    if (colon <= 0) continue
    const k = lines[i].slice(0, colon).trim().toLowerCase()
    const v = lines[i].slice(colon + 1).trim()
    headers[k] = k in headers ? `${headers[k]}, ${v}` : v
  }
  return { status, headers }
}

export function startFakeGatewayAndTicketer (tmp) {
  let gwReqCount = 0
  let mintCount = 0
  let holdResponses = false
  const heldResponses = []
  const relayConns = new Set()
  const gwSrv = http.createServer((req, res) => {
    gwReqCount++
    if (holdResponses) {
      heldResponses.push(res)
      res.writeHead(200, { 'content-type': 'text/plain' })
      res.write('held\n')
      return
    }
    const body = JSON.stringify({ ok: true, seq: gwReqCount })
    res.writeHead(200, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) })
    res.end(body)
  })
  const relaySock = path.join(tmp, 'tickets.sock')
  const relaySrv = net.createServer(sock => {
    relayConns.add(sock)
    sock.once('close', () => relayConns.delete(sock))
    sock.write(JSON.stringify({ type: 'hello', protocol: 1, endpoint: { api_origin: `http://127.0.0.1:${gwSrv.address().port}` } }) + '\n')
    let buf = ''
    sock.on('data', chunk => {
      buf += chunk.toString('utf8')
      for (let nl; (nl = buf.indexOf('\n')) !== -1;) {
        const msg = JSON.parse(buf.slice(0, nl))
        buf = buf.slice(nl + 1)
        mintCount++
        sock.write(JSON.stringify({ id: msg.id, ok: true, ticket: `tok_${msg.id}` }) + '\n')
      }
    })
  })
  const listen = (srv, ...args) => withTimeout(new Promise((res, rej) => { srv.once('error', rej); srv.listen(...args, res) }), 5000, 'listen')
  return {
    relaySock,
    get gwReqCount () { return gwReqCount },
    get mintCount () { return mintCount },
    setHoldResponses (flag) { holdResponses = flag },
    releaseHeld () { while (heldResponses.length) { try { heldResponses.pop().end('{"ok":true}') } catch {} } },
    async start () { await listen(gwSrv, 0, '127.0.0.1'); await listen(relaySrv, relaySock) },
    async close () {
      this.releaseHeld()
      for (const s of relayConns) { try { s.destroy() } catch {} }
      try { gwSrv.closeAllConnections?.() } catch {}
      await Promise.all([relaySrv, gwSrv].map(s => settleBounded(new Promise(r => s.listening ? s.close(r) : r()), 2000)))
    }
  }
}

export function writeServerHook (hookPath, { captureCallsPath = null, captureRoutesPath = null, firewalled = false } = {}) {
  const lines = ["import fs from 'node:fs'", `import DHT from ${JSON.stringify(HYPERDHT_URL)}`]
  if (firewalled || captureRoutesPath) {
    lines.push('const origBind = DHT.prototype.bind', 'DHT.prototype.bind = function (...a) {')
    if (firewalled) lines.push('  this.firewalled = true; this.io.firewalled = true; this._quickFirewall = false; this._updateNetworkState = async () => false')
    if (captureRoutesPath) {
      lines.push(
        `  if (!this.__routeHooked) { this.__routeHooked = true; const added = []; const origAdd = this._socketPool.routes.add.bind(this._socketPool.routes); ` +
        `this._socketPool.routes.add = (pk, rs) => { added.push(Buffer.from(pk).toString('hex')); fs.writeFileSync(${JSON.stringify(captureRoutesPath)}, JSON.stringify(added)); return origAdd(pk, rs) } }`
      )
    }
    lines.push('  return origBind.apply(this, a)', '}')
  }
  if (captureCallsPath || firewalled) {
    lines.push('const origCreateServer = DHT.prototype.createServer', 'DHT.prototype.createServer = function (opts, onconn) {')
    lines.push(`  const srv = origCreateServer.call(this, ${firewalled ? '{ ...(opts || {}), shareLocalAddress: false }' : 'opts'}, onconn)`)
    if (captureCallsPath) {
      lines.push(
        `  const origListen = srv.listen.bind(srv); srv.listen = function (kp, ...rest) { ` +
        `fs.appendFileSync(${JSON.stringify(captureCallsPath)}, JSON.stringify({ publicKey: kp?.publicKey ? Buffer.from(kp.publicKey).toString('hex') : null, ` +
        `reusableSocket: opts?.reusableSocket, internalReusableSocket: srv._reusableSocket, hasFirewall: typeof opts?.firewall === 'function', ` +
        `hasAccept: typeof opts?.accept === 'function' }) + '\\n'); return origListen(kp, ...rest) }`
      )
    }
    lines.push('  return srv', '}')
  }
  fs.writeFileSync(hookPath, lines.join('\n') + '\n')
}

// Upstream bug in hyperdht@6.37.0 (node_modules/hyperdht/lib/connect.js:176-178):
// retryRoute() omits try/catch for the non-pooled c.dht.socket branch, so destroying a
// firewall-dropped reusableSocket reconnect emits an unhandledRejection (REQUEST_DESTROYED).
// Scoped strictly to that stack and forwards all other unhandledRejections unchanged.
function isUpstreamRetryRouteDestroyed (err) {
  if (!err || err.name !== 'DHTError' || err.code !== 'REQUEST_DESTROYED') return false
  const stack = typeof err.stack === 'string' ? err.stack : ''
  return /hyperdht[\\/]lib[\\/]connect\.js/.test(stack) && /dht-rpc[\\/]lib[\\/]session\.js/.test(stack)
}

export async function withRetryRouteDestroyGuard (fn) {
  const saved = process.rawListeners('unhandledRejection')
  const firedOnce = new Set()
  for (const listener of saved) process.removeListener('unhandledRejection', listener)
  const guard = (reason, promise) => {
    if (isUpstreamRetryRouteDestroyed(reason)) return
    if (saved.length === 0) { process.nextTick(() => { throw reason }); return }
    for (const listener of saved) {
      if (typeof listener.listener === 'function') {
        if (firedOnce.has(listener)) continue
        firedOnce.add(listener)
      }
      listener.call(process, reason, promise)
    }
  }
  process.on('unhandledRejection', guard)
  try {
    return await fn()
  } finally {
    await new Promise(resolve => setImmediate(resolve))
    process.removeListener('unhandledRejection', guard)
    for (const listener of saved) {
      if (typeof listener.listener === 'function') {
        if (!firedOnce.has(listener)) process.once('unhandledRejection', listener.listener)
      } else {
        process.on('unhandledRejection', listener)
      }
    }
  }
}

export async function waitStreamClose (s, { destroy = false, ms = 2000 } = {}) {
  if (!s) return
  const noop = () => {}
  s.on('error', noop)
  try {
    if (!s.destroyed) {
      const closed = new Promise(resolve => { s.once('close', resolve) })
      if (destroy) {
        try { s.destroy() } catch {}
        await settleBounded(closed, ms)
      } else {
        const naturalMs = Math.min(ms, 1000)
        await settleBounded(closed, naturalMs)
        if (!s.destroyed) {
          try { s.destroy() } catch {}
          await settleBounded(closed, Math.max(250, ms - naturalMs))
        }
      }
    }
  } finally {
    s.removeListener('error', noop)
  }
}

export function runDhtStream (dht, pubBuf, opts, ms, label, wire, { destroyOnSuccess = false, keepOpenOnSuccess = false } = {}) {
  return new Promise((resolve, reject) => {
    const s = dht.connect(pubBuf, opts)
    let settled = false
    const finish = (err, val) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      const done = () => (err ? reject(err) : resolve(val))
      if (!err && keepOpenOnSuccess) { done(); return }
      waitStreamClose(s, { destroy: Boolean(err || destroyOnSuccess), ms: 2000 }).finally(done)
    }
    const timer = setTimeout(() => finish(new Error(`${label} timeout`)), ms)
    timer.unref?.()
    wire(s, finish)
  })
}

export const sendRawHttp = (dht, pub, opts, rawReq = GET_STATUS, { halfClose = true, timeoutMs = 8000 } = {}) =>
  runDhtStream(dht, pub, opts, timeoutMs, 'dht http', (s, finish) => {
    const chunks = []
    let rawSocket = null
    s.on('open', () => { rawSocket = s.rawStream?.socket || null; s.write(rawReq); if (halfClose) s.end() })
    s.on('data', c => chunks.push(c))
    s.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8')
      const idx = raw.indexOf('\r\n\r\n')
      const parsed = parseHeaders(idx === -1 ? raw : raw.slice(0, idx))
      finish(null, { status: parsed.status, headers: parsed.headers, body: idx === -1 ? '' : raw.slice(idx + 4), raw, rawSocket })
    })
    s.on('error', err => finish(err))
    s.on('close', () => finish(new Error('dht http stream closed before end')))
  })

export const httpOverDht = (dht, pub, opts, ms = 8000) => sendRawHttp(dht, pub, opts, GET_STATUS, { timeoutMs: ms })

export const openHeldStream = (dht, pub, opts, ms = 6000) => runDhtStream(dht, pub, opts, ms, 'held stream', (s, finish) => {
  s.once('open', () => { s.write(GET_STATUS); s.once('data', () => { s.on('error', () => {}); finish(null, s) }) })
  s.once('error', err => finish(err))
  s.once('close', () => finish(new Error('held stream closed early')))
}, { keepOpenOnSuccess: true })

export const connectExpectError = (dht, pub, opts, ms = 4000) => runDhtStream(dht, pub, opts, ms, 'connect error', (s, finish) => {
  s.once('error', err => finish(null, err))
  s.once('open', () => finish(null, null))
  s.once('close', () => finish(null, new Error('stream closed without error')))
}, { destroyOnSuccess: true }).catch(err => err)

// A loopback HyperDHT testnet whose nodes are owned before any await, so a stalled bootstrap can
// still be torn down (hyperdht/testnet.js only returns its nodes once all of them are ready).
export async function startOwnedTestnet (size, owned) {
  const bootstrap = []
  for (let i = 0; i < size; i++) {
    if (owned.aborted) throw new Error('testnet start aborted')
    const node = new DHT({ ephemeral: false, firewalled: false, bootstrap: [...bootstrap], host: '127.0.0.1' })
    owned.push(node)
    await node.fullyBootstrapped()
    if (i === 0) bootstrap.push({ host: '127.0.0.1', port: node.address().port })
  }
  return { bootstrap }
}

export async function createHarness (prefix, { nodes = 4 } = {}) {
  const tmp = mkTempDir(prefix)
  const procs = []; const dhts = []; const streams = new Set()
  const tnNodes = []; let tn = null; let gw = null
  const cleanup = async () => {
    await Promise.all([...streams].map(s => waitStreamClose(s, { destroy: true, ms: 2000 })))
    streams.clear()
    await Promise.all(procs.map(p => p.stop()))
    await Promise.all(dhts.map(d => settleBounded(d.destroy(), 5000)))
    if (gw) await settleBounded(gw.close(), 3000)
    tnNodes.aborted = true
    for (const node of tnNodes.reverse()) await settleBounded(node.destroy(), 5000)
    try { fs.rmSync(tmp, { recursive: true, force: true }) } catch {}
  }
  try {
    tn = await withTimeout(startOwnedTestnet(nodes, tnNodes), 15_000, 'testnet start')
    gw = startFakeGatewayAndTicketer(tmp)
    await gw.start()
  } catch (err) { await cleanup(); throw err }
  const bootstrapStr = tn.bootstrap.map(b => `${b.host}:${b.port}`).join(',')
  return {
    tmp, gw, bootstrapStr,
    trackStream: s => (streams.add(s), s),
    startServer (stateDir, { hookOpts = null, firewalled = false, ticketSock = gw.relaySock, env = {} } = {}) {
      const args = []
      const effectiveHook = hookOpts || (firewalled ? { firewalled: true } : null)
      if (effectiveHook) {
        const hookPath = path.join(tmp, `hook-${procs.length}.mjs`)
        writeServerHook(hookPath, effectiveHook)
        args.push('--import', hookPath)
      }
      args.push(SERVER_MJS, '--state', stateDir, '--ticket-sock', ticketSock, '--bootstrap', bootstrapStr)
      const proc = spawn(process.execPath, args, {
        env: cleanTestEnv({ P2P_HOST: '127.0.0.1', P2P_ALLOW_POLL_MS: '100', ...env }),
        stdio: ['ignore', 'pipe', 'pipe']
      })
      let out = ''; let err = ''
      proc.stdout.on('data', d => { out += String(d) })
      proc.stderr.on('data', d => { err += String(d) })
      const exited = new Promise(resolve => {
        if (proc.exitCode !== null || proc.signalCode !== null) resolve({ code: proc.exitCode, signal: proc.signalCode })
        else {
          proc.once('exit', (code, signal) => resolve({ code, signal }))
          proc.once('error', () => resolve({ code: null, signal: null }))
        }
      })
      const handle = {
        proc, exited,
        stdout: () => out, stderr: () => err, logs: () => out + '\n' + err,
        async stop () {
          if (proc.exitCode === null && proc.signalCode === null) {
            try { proc.kill('SIGTERM') } catch {}
            await settleBounded(exited, 3000)
            if (proc.exitCode === null && proc.signalCode === null) { try { proc.kill('SIGKILL') } catch {}; await settleBounded(exited, 3000) }
          }
          try { proc.stdout.destroy(); proc.stderr.destroy() } catch {}
        }
      }
      procs.push(handle)
      return handle
    },
    async makeClientDht (extra = {}) {
      const d = new DHT({ bootstrap: tn.bootstrap, host: '127.0.0.1', ...extra })
      const origConnect = d.connect.bind(d)
      d.connect = (...args) => { const s = origConnect(...args); streams.add(s); return s }
      dhts.push(d)
      await withTimeout(d.ready(), 10_000, 'clientDht.ready')
      return d
    },
    waitForStatus: (dir, pred, ms = 10_000) => waitFor(() => { const st = readJsonOr(path.join(dir, 'status.json'), null); return st && pred(st) ? st : false }, ms),
    cleanup
  }
}
