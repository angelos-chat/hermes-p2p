import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import net from 'node:net'
import http from 'node:http'
import path from 'node:path'
import crypto from 'node:crypto'
import { spawn, spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import DHT from 'hyperdht'
import testnet from 'hyperdht/testnet.js'
import b4a from 'b4a'
import { cleanTestEnv, mkTempDir } from './helpers.mjs'

const HERE = path.dirname(fileURLToPath(import.meta.url))
const REPO = path.resolve(HERE, '..')
const SERVER_MJS = path.join(REPO, 'src', 'server.mjs')

function sleep (ms) {
  return new Promise(r => setTimeout(r, ms))
}

async function waitFor (fn, timeoutMs = 6000, stepMs = 40) {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    const v = await fn()
    if (v) return v
    await sleep(stepMs)
  }
  return false
}

function startProc (cmd, argv, env = {}) {
  const proc = spawn(cmd, argv, {
    env: cleanTestEnv(env),
    stdio: ['ignore', 'pipe', 'pipe']
  })
  let out = ''
  let err = ''
  proc.stdout.on('data', d => { out += String(d) })
  proc.stderr.on('data', d => { err += String(d) })
  return {
    proc,
    stdout: () => out,
    stderr: () => err,
    logs: () => out + '\n' + err,
    async stop () {
      if (proc.exitCode === null && proc.signalCode === null) {
        try { proc.kill('SIGTERM') } catch {}
        await waitFor(() => proc.exitCode !== null || proc.signalCode !== null, 2000, 20)
        if (proc.exitCode === null && proc.signalCode === null) {
          try { proc.kill('SIGKILL') } catch {}
        }
      }
    }
  }
}

function httpOverDht (clientDht, serverPubBuf, keyPair, rawReq) {
  return new Promise((resolve, reject) => {
    const s = clientDht.connect(serverPubBuf, { keyPair })
    const chunks = []
    const timer = setTimeout(() => { s.destroy(); reject(new Error('dht http timeout')) }, 8000)
    s.on('open', () => { s.write(rawReq); s.end() })
    s.on('data', c => chunks.push(c))
    s.on('end', () => {
      clearTimeout(timer)
      const raw = Buffer.concat(chunks).toString('utf8')
      const m = /^HTTP\/1\.\d (\d{3})/.exec(raw)
      resolve({ status: m ? Number(m[1]) : 0, raw })
    })
    s.on('error', e => { clearTimeout(timer); reject(e) })
  })
}

test('D2 runtime parity: missing seed message is generic and rogue hello errors are sanitized', async () => {
  const tmp = mkTempDir('p2p-srv-d2-hello-')
  try {
    // 1. Missing server.seed message must reference hermes-p2p key, not legacy tooling
    const emptyState = path.join(tmp, 'empty-state')
    fs.mkdirSync(emptyState, { mode: 0o700 })
    fs.chmodSync(emptyState, 0o700)
    const rMissing = spawnSync(process.execPath, [SERVER_MJS, '--state', emptyState, '--bootstrap', '127.0.0.1:49999'], {
      encoding: 'utf8',
      env: cleanTestEnv()
    })
    assert.equal(rMissing.status, 1)
    assert.match(rMissing.stderr, /hermes-p2p key/)

    // 2. Rogue relay sending unknown error code + secret payload -> sanitized in status.json & logs
    const stateDir = path.join(tmp, 'state')
    fs.mkdirSync(stateDir, { mode: 0o700 })
    fs.chmodSync(stateDir, 0o700)
    fs.writeFileSync(path.join(stateDir, 'server.seed'), crypto.randomBytes(32).toString('hex') + '\n', { mode: 0o600 })
    fs.chmodSync(path.join(stateDir, 'server.seed'), 0o600)
    fs.writeFileSync(path.join(stateDir, 'allow.txt'), '# empty\n', { mode: 0o600 })
    fs.chmodSync(path.join(stateDir, 'allow.txt'), 0o600)

    const rogueSecret = 'ROGUE_LEAK_PAYLOAD_12345'
    const rogueSock = path.join(tmp, 'rogue.sock')
    const rogueSrv = net.createServer(s => {
      s.end(JSON.stringify({
        type: 'error',
        error: {
          code: 'unlisted_attacker_code_' + rogueSecret,
          reason_code: 'also_unlisted_' + rogueSecret,
          message: 'secret path ' + rogueSecret
        }
      }) + '\n')
    })
    await new Promise(r => rogueSrv.listen(rogueSock, r))
    const srvRogue = startProc(process.execPath, [
      SERVER_MJS, '--state', stateDir, '--ticket-sock', rogueSock, '--bootstrap', '127.0.0.1:1'
    ], { P2P_HOST: '127.0.0.1', P2P_PING_TIMEOUT_MS: '200', P2P_LISTEN_TIMEOUT_MS: '500', P2P_TICKETER_MIN_BACKOFF_MS: '5000' })
    try {
      const sawErr = await waitFor(() => {
        const sp = path.join(stateDir, 'status.json')
        if (!fs.existsSync(sp)) return false
        const st = JSON.parse(fs.readFileSync(sp, 'utf8'))
        return st.tickets === 'error' && String(st.last_error || '').includes('ticketer hello error:')
      }, 4000)
      assert.ok(sawErr, `expected sanitized hello error in status.json, logs: ${srvRogue.logs()}`)
      const statusRaw = fs.readFileSync(path.join(stateDir, 'status.json'), 'utf8')
      assert.ok(!statusRaw.includes(rogueSecret), 'rogue secret must never enter status.json')
      assert.ok(!srvRogue.logs().includes(rogueSecret), 'rogue secret must never enter server logs')
    } finally {
      await srvRogue.stop()
      rogueSrv.close()
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})

test('D2 control-flow parity (73701dd): unknown upstream mint error code does NOT retry or replace ticketer, while ticket_unavailable DOES retry once', async () => {
  const tmp = mkTempDir('p2p-srv-d2-flow-')
  let tn = null
  let clientDht = null
  let gwSrv = null
  let relaySrv = null
  let srv = null
  try {
    tn = await testnet(3, { host: '127.0.0.1' })
    const bootstrapStr = tn.bootstrap.map(b => `${b.host}:${b.port}`).join(',')

    gwSrv = http.createServer((req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ ok: true }))
    })
    await new Promise(r => gwSrv.listen(0, '127.0.0.1', r))
    const gwPort = gwSrv.address().port

    // Fake ticketer relay that tracks exact connection generations and mint requests.
    const secretPayload = 'UPSTREAM_SECRET_987654'
    let relayMode = 'unknown_code'
    let relayConnections = 0
    const seenMints = []
    const relaySock = path.join(tmp, 'relay.sock')
    relaySrv = net.createServer(sock => {
      const connNum = ++relayConnections
      sock.write(JSON.stringify({ type: 'hello', protocol: 1, endpoint: { api_origin: `http://127.0.0.1:${gwPort}` } }) + '\n')
      let buf = ''
      sock.on('data', chunk => {
        buf += chunk.toString('utf8')
        let nl
        while ((nl = buf.indexOf('\n')) !== -1) {
          const line = buf.slice(0, nl)
          buf = buf.slice(nl + 1)
          const req = JSON.parse(line)
          seenMints.push({ connNum, id: req.id, mode: relayMode })
          if (relayMode === 'unknown_code') {
            sock.write(JSON.stringify({
              id: req.id,
              ok: false,
              error: { code: 'future_unlisted_code_' + secretPayload }
            }) + '\n')
          } else if (relayMode === 'retryable_once') {
            if (connNum === 1) {
              sock.write(JSON.stringify({
                id: req.id,
                ok: false,
                error: { code: 'ticket_unavailable' }
              }) + '\n')
            } else {
              sock.write(JSON.stringify({ id: req.id, ok: true, ticket: 'tok_after_retry_123' }) + '\n')
            }
          }
        }
      })
    })
    await new Promise(r => relaySrv.listen(relaySock, r))

    const stateDir = path.join(tmp, 'state')
    fs.mkdirSync(stateDir, { mode: 0o700 })
    fs.chmodSync(stateDir, 0o700)
    const srvSeed = crypto.randomBytes(32)
    const srvKp = DHT.keyPair(srvSeed)
    const cliKp = DHT.keyPair(crypto.randomBytes(32))
    fs.writeFileSync(path.join(stateDir, 'server.seed'), srvSeed.toString('hex') + '\n', { mode: 0o600 })
    fs.chmodSync(path.join(stateDir, 'server.seed'), 0o600)
    fs.writeFileSync(path.join(stateDir, 'allow.txt'), b4a.toString(cliKp.publicKey, 'hex') + '  # cli\n', { mode: 0o600 })
    fs.chmodSync(path.join(stateDir, 'allow.txt'), 0o600)

    srv = startProc(process.execPath, [
      SERVER_MJS, '--state', stateDir, '--ticket-sock', relaySock, '--bootstrap', bootstrapStr
    ], { P2P_HOST: '127.0.0.1', P2P_PING_INTERVAL_MS: '500' })

    const ready = await waitFor(() => {
      const sp = path.join(stateDir, 'status.json')
      if (!fs.existsSync(sp)) return false
      const st = JSON.parse(fs.readFileSync(sp, 'utf8'))
      return st.dht === 'ok' && st.announced === true && st.tickets === 'ok'
    }, 10000)
    assert.ok(ready, `server not ready: ${srv.logs()}`)
    assert.equal(relayConnections, 1, 'initial hello should open exactly 1 ticketer connection')

    clientDht = new DHT({ bootstrap: tn.bootstrap, host: '127.0.0.1' })
    await clientDht.ready()

    // Case 1: Unknown upstream code MUST NOT trigger generation replacement or retry (exact 73701dd behavior!),
    // MUST return HTTP 503, and MUST sanitize logged error text.
    relayMode = 'unknown_code'
    const resUnknown = await httpOverDht(
      clientDht, srvKp.publicKey, cliKp,
      'GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n'
    )
    assert.equal(resUnknown.status, 503, `expected 503 on unknown upstream code, got: ${resUnknown.raw}`)
    assert.equal(seenMints.length, 1, `unknown upstream code must NOT retry (saw ${seenMints.length} mints)`)
    assert.equal(relayConnections, 1, `unknown upstream code must NOT replace ticketer generation (saw ${relayConnections} connections)`)
    assert.ok(!srv.logs().includes(secretPayload), 'unknown upstream code text must be sanitized before logging')
    assert.ok(srv.logs().includes('rest mint refused: unknown_error'), `expected sanitized log line in: ${srv.logs()}`)

    // Case 2: Retryable code ('ticket_unavailable') MUST replace ticketer generation and retry once -> HTTP 200!
    relayMode = 'retryable_once'
    const resRetry = await httpOverDht(
      clientDht, srvKp.publicKey, cliKp,
      'GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n'
    )
    assert.equal(resRetry.status, 200, `expected 200 after single retry on ticket_unavailable, got: ${resRetry.raw}`)
    assert.equal(seenMints.length, 3, 'expected 1 initial attempt + 1 retry attempt on new generation')
    assert.equal(relayConnections, 2, 'ticket_unavailable must replace ticketer generation once')
  } finally {
    if (srv) await srv.stop()
    if (clientDht) { try { await clientDht.destroy() } catch {} }
    if (tn) { try { await tn.destroy() } catch {} }
    if (relaySrv) { try { relaySrv.close() } catch {} }
    if (gwSrv) { try { gwSrv.close() } catch {} }
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})
