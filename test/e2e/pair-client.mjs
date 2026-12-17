#!/usr/bin/env node
// Reusable HyperDHT pairing + REST/WS round-trip + reconnect E2E client.
//
// Used by BOTH:
//   - Local loopback testnet E2E test (`test/e2e-pair.test.mjs`)
//   - CI stock-Hermes Docker E2E job (`e2e:docker-stock-hermes` in `.gitlab-ci.yml`)
//
// Zero filesystem writes (accepts CLIENT_SEED_HEX / --seed-hex so non-root uid 10000
// containers never EACCES on fresh root-owned Docker volumes).
//
// Usage:
//   node test/e2e/pair-client.mjs --mode pair --invite-code CODE --bootstrap HOST:PORT [--seed-hex 64HEX]
//   node test/e2e/pair-client.mjs --mode reconnect --server-pubkey 64HEX --bootstrap HOST:PORT --seed-hex 64HEX

import crypto from 'node:crypto'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import DHT from 'hyperdht'
import { decodeInvite } from '../../src/invite.mjs'

function parseBootstrap (raw) {
  const list = String(raw || '').split(',').map(s => s.trim()).filter(Boolean)
  if (list.length === 0) throw new Error('missing --bootstrap / TESTNET_BOOT')
  return list.map(spec => {
    const idx = spec.lastIndexOf(':')
    if (idx <= 0) throw new Error(`invalid bootstrap spec: ${spec}`)
    const host = spec.slice(0, idx)
    const port = Number(spec.slice(idx + 1))
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error(`invalid bootstrap port in ${spec}`)
    }
    return { host, port }
  })
}

function withTimeout (promise, ms, label) {
  let timer
  return Promise.race([
    promise,
    new Promise((_resolve, reject) => {
      timer = setTimeout(() => reject(new Error(`timed out after ${ms}ms during ${label}`)), ms)
      if (timer.unref) timer.unref()
    })
  ]).finally(() => clearTimeout(timer))
}

const FIREWALL_NAMES = {
  0: 'UNKNOWN',
  1: 'OPEN',
  2: 'CONSISTENT',
  3: 'RANDOM'
}

function fmtFirewall (fw) {
  if (fw === null || fw === undefined) return null
  return FIREWALL_NAMES[fw] || `CODE_${fw}`
}

function fmtAddr (addr) {
  if (!addr || !addr.host) return null
  return addr.port ? `${addr.host}:${addr.port}` : String(addr.host)
}

function snapshotDhtState (dht, bootstrap) {
  if (!dht) return null
  let serverAddr = null
  let clientAddr = null
  let remoteAddr = null
  let localAddr = null
  try { serverAddr = fmtAddr(dht.io?.serverSocket?.address?.()) } catch {}
  try { clientAddr = fmtAddr(dht.io?.clientSocket?.address?.()) } catch {}
  try { remoteAddr = fmtAddr(dht.remoteAddress?.()) } catch {}
  try { localAddr = fmtAddr(dht.localAddress?.()) } catch {}
  return {
    bootstrap: (bootstrap || []).map(fmtAddr),
    firewalled: Boolean(dht.firewalled),
    ephemeral: Boolean(dht.ephemeral),
    local_firewall: remoteAddr ? 'OPEN' : (dht.firewalled ? 'FIREWALLED' : 'OPEN_UNBOUND'),
    dht_nodes: dht.nodes?.length ?? 0,
    nat_host: dht.host || null,
    nat_port: dht.port || 0,
    remote_address: remoteAddr,
    local_address: localAddr,
    server_socket: serverAddr,
    client_socket: clientAddr,
    punches: dht.stats?.punches ? { ...dht.stats.punches } : null,
    requests: dht.stats?.requests ? { ...dht.stats.requests } : null
  }
}

function createPhaseTracker (dht) {
  const state = {
    phase: 'init',
    startedAt: Date.now(),
    relaysTried: [],
    handshakes: [],
    holepunchRounds: [],
    holepunchDecision: null,
    stream: null
  }

  const reset = (phase) => {
    state.phase = phase
    state.startedAt = Date.now()
    state.relaysTried = []
    state.handshakes = []
    state.holepunchRounds = []
    state.holepunchDecision = null
    state.stream = null
  }

  const recordHolepunchDecision = (remoteFirewall, localFirewall, remoteAddresses, localAddresses) => {
    state.holepunchDecision = {
      remote_firewall: fmtFirewall(remoteFirewall),
      local_firewall: fmtFirewall(localFirewall),
      remote_addresses: Array.isArray(remoteAddresses) ? remoteAddresses.map(fmtAddr).filter(Boolean) : [],
      local_addresses: Array.isArray(localAddresses) ? localAddresses.map(fmtAddr).filter(Boolean) : []
    }
  }

  const attachSocket = (sock) => {
    const s = {
      connected: false,
      opened_ms: null,
      local_address: null,
      remote_address: null,
      packets_tx: 0,
      packets_rx: 0,
      retransmits: 0,
      rto_count: 0,
      inflight: 0
    }
    state.stream = s
    const captureRaw = () => {
      const raw = sock?.rawStream
      if (!raw) return
      s.connected = Boolean(raw.connected)
      const loc = raw.localHost && raw.localPort ? `${raw.localHost}:${raw.localPort}` : null
      const rem = raw.remoteHost && raw.remotePort ? `${raw.remoteHost}:${raw.remotePort}` : null
      if (loc) s.local_address = loc
      if (rem) s.remote_address = rem
      if (typeof raw.packetsTransmitted === 'number') s.packets_tx = raw.packetsTransmitted
      if (typeof raw.packetsReceived === 'number') s.packets_rx = raw.packetsReceived
      if (typeof raw.retransmits === 'number') s.retransmits = raw.retransmits
      if (typeof raw.rtoCount === 'number') s.rto_count = raw.rtoCount
      if (typeof raw.inflight === 'number') s.inflight = raw.inflight
    }
    sock.on('open', () => {
      s.opened_ms = Date.now() - state.startedAt
      captureRaw()
    })
    sock.on('error', () => { captureRaw() })
    sock.on('close', () => { captureRaw() })
    return { captureRaw }
  }

  if (dht?._router) {
    const router = dht._router
    if (typeof router.peerHandshake === 'function') {
      const origHandshake = router.peerHandshake.bind(router)
      router.peerHandshake = async function (target, opts, to) {
        const relayStr = fmtAddr(to)
        if (relayStr && !state.relaysTried.includes(relayStr)) {
          state.relaysTried.push(relayStr)
        }
        try {
          const res = await origHandshake(target, opts, to)
          state.handshakes.push({
            relay: relayStr,
            relayed: Boolean(res?.relayed),
            server_address: fmtAddr(res?.serverAddress),
            client_address: fmtAddr(res?.clientAddress)
          })
          return res
        } catch (err) {
          state.handshakes.push({
            relay: relayStr,
            error: err?.code || err?.message || String(err)
          })
          throw err
        }
      }
    }
    if (typeof router.peerHolepunch === 'function') {
      const origHolepunch = router.peerHolepunch.bind(router)
      router.peerHolepunch = async function (target, opts, to) {
        const entry = {
          relay: fmtAddr(to),
          peer_address: fmtAddr(opts?.peerAddress)
        }
        try {
          const res = await origHolepunch(target, opts, to)
          entry.reply_peer_address = fmtAddr(res?.peerAddress)
          entry.seen_local = fmtAddr(res?.to)
          state.holepunchRounds.push(entry)
          return res
        } catch (err) {
          entry.error = err?.code || err?.message || String(err)
          state.holepunchRounds.push(entry)
          throw err
        }
      }
    }
  }

  return {
    reset,
    attachSocket,
    recordHolepunchDecision,
    connectOpts (keyPair) {
      return {
        keyPair,
        holepunch (remoteFirewall, localFirewall, remoteAddresses, localAddresses) {
          recordHolepunchDecision(remoteFirewall, localFirewall, remoteAddresses, localAddresses)
          return true
        }
      }
    },
    snapshot (bootstrap) {
      return {
        phase: state.phase,
        elapsed_ms: Date.now() - state.startedAt,
        dht: snapshotDhtState(dht, bootstrap),
        relays_tried: state.relaysTried,
        handshakes: state.handshakes,
        holepunch_rounds: state.holepunchRounds,
        holepunch_decision: state.holepunchDecision,
        stream: state.stream
      }
    }
  }
}

function redeemInviteOnce (dht, inv, keyPair, timeoutMs = 15000, tracker = null) {
  return withTimeout(new Promise((resolve, reject) => {
    const sock = dht.connect(inv.listenerPublicKey, tracker ? tracker.connectOpts(keyPair) : { keyPair })
    const sockTrack = tracker ? tracker.attachSocket(sock) : null
    let buf = ''
    let done = false
    const finish = (err, val) => {
      if (done) return
      done = true
      if (sockTrack) sockTrack.captureRaw()
      try { sock.destroy() } catch {}
      if (err) reject(err)
      else resolve(val)
    }
    sock.on('error', err => finish(err))
    sock.on('close', () => {
      if (!done) finish(new Error(`invite redemption stream closed early (buf=${JSON.stringify(buf.slice(0, 120))})`))
    })
    sock.on('data', chunk => {
      buf += chunk.toString('utf8')
      const nl = buf.indexOf('\n')
      if (nl >= 0) {
        try {
          finish(null, JSON.parse(buf.slice(0, nl).trim()))
        } catch (e) {
          finish(new Error(`invalid invite redemption JSON: ${e.message}`))
        }
      }
    })
    // decodeInvite() returns `s` (64-hex server public key) and `authB64u` (base64url auth token).
    sock.write(JSON.stringify({ v: 1, s: inv.s, auth: inv.authB64u }) + '\n')
  }), timeoutMs, 'invite redemption')
}

function httpGetStatus (dht, serverPubKeyBuf, keyPair, pathStr = '/api/status', timeoutMs = 15000, tracker = null) {
  return withTimeout(new Promise((resolve, reject) => {
    const sock = dht.connect(serverPubKeyBuf, tracker ? tracker.connectOpts(keyPair) : { keyPair })
    const sockTrack = tracker ? tracker.attachSocket(sock) : null
    const chunks = []
    let done = false
    const finish = (err, val) => {
      if (done) return
      done = true
      if (sockTrack) sockTrack.captureRaw()
      try { sock.destroy() } catch {}
      if (err) reject(err)
      else resolve(val)
    }
    sock.on('error', err => finish(err))
    sock.on('data', c => chunks.push(c))
    sock.on('end', () => finish(null, Buffer.concat(chunks).toString('utf8')))
    sock.write(`GET ${pathStr} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n`)
  }), timeoutMs, `REST GET ${pathStr}`)
}

const WS_MAGIC_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'

function encodeClientWsFrame (opcode, payloadBuf = Buffer.alloc(0)) {
  const payload = Buffer.isBuffer(payloadBuf) ? payloadBuf : Buffer.from(payloadBuf)
  const maskKey = crypto.randomBytes(4)
  let header
  if (payload.length < 126) {
    header = Buffer.allocUnsafe(2)
    header[0] = 0x80 | (opcode & 0x0f)
    header[1] = 0x80 | payload.length
  } else if (payload.length < 65536) {
    header = Buffer.allocUnsafe(4)
    header[0] = 0x80 | (opcode & 0x0f)
    header[1] = 0x80 | 126
    header.writeUInt16BE(payload.length, 2)
  } else {
    header = Buffer.allocUnsafe(10)
    header[0] = 0x80 | (opcode & 0x0f)
    header[1] = 0x80 | 127
    header.writeBigUInt64BE(BigInt(payload.length), 2)
  }
  const masked = Buffer.allocUnsafe(payload.length)
  for (let i = 0; i < payload.length; i++) {
    masked[i] = payload[i] ^ maskKey[i & 3]
  }
  return Buffer.concat([header, maskKey, masked])
}

function tryPopWsFrame (buf) {
  if (buf.length < 2) return null
  const b0 = buf[0]
  const b1 = buf[1]
  const fin = (b0 & 0x80) !== 0
  const opcode = b0 & 0x0f
  const masked = (b1 & 0x80) !== 0
  let len = b1 & 0x7f
  let offset = 2
  if (len === 126) {
    if (buf.length < offset + 2) return null
    len = buf.readUInt16BE(offset)
    offset += 2
  } else if (len === 127) {
    if (buf.length < offset + 8) return null
    const big = buf.readBigUInt64BE(offset)
    if (big > 16n * 1024n * 1024n) throw new Error('WS frame too large')
    len = Number(big)
    offset += 8
  }
  let maskKey = null
  if (masked) {
    if (buf.length < offset + 4) return null
    maskKey = buf.subarray(offset, offset + 4)
    offset += 4
  }
  if (buf.length < offset + len) return null
  const rawPayload = Buffer.from(buf.subarray(offset, offset + len))
  if (maskKey) {
    for (let i = 0; i < rawPayload.length; i++) rawPayload[i] ^= maskKey[i & 3]
  }
  return {
    frame: { fin, opcode, payload: rawPayload },
    rest: buf.subarray(offset + len)
  }
}

function parseHttpHeaders (headerText) {
  const lines = headerText.split('\r\n')
  const statusLine = lines[0] || ''
  const headers = Object.create(null)
  for (let i = 1; i < lines.length; i++) {
    const colon = lines[i].indexOf(':')
    if (colon <= 0) continue
    const k = lines[i].slice(0, colon).trim().toLowerCase()
    const v = lines[i].slice(colon + 1).trim()
    headers[k] = headers[k] ? `${headers[k]}, ${v}` : v
  }
  return { statusLine, headers }
}

function wsRoundTripCheck (dht, serverPubKeyBuf, keyPair, pathStr = '/api/ws', timeoutMs = 15000, tracker = null) {
  return withTimeout(new Promise((resolve, reject) => {
    const wsKey = crypto.randomBytes(16).toString('base64')
    const expectedAccept = crypto.createHash('sha1').update(wsKey + WS_MAGIC_GUID).digest('base64')
    const pingId = `e2e-ping-${crypto.randomBytes(12).toString('hex')}`
    const outboundText = JSON.stringify({ jsonrpc: '2.0', id: pingId, method: 'gateway.ping' })
    const sock = dht.connect(serverPubKeyBuf, tracker ? tracker.connectOpts(keyPair) : { keyPair })
    const sockTrack = tracker ? tracker.attachSocket(sock) : null
    let rawBuf = Buffer.alloc(0)
    let upgraded = false
    let done = false
    const finish = (err, val) => {
      if (done) return
      done = true
      if (sockTrack) sockTrack.captureRaw()
      try { sock.destroy() } catch {}
      if (err) reject(err)
      else resolve(val)
    }
    sock.on('error', err => finish(err))
    sock.on('close', () => {
      if (!done) {
        const stage = upgraded ? 'after HTTP 101 before receiving WebSocket frame reply' : 'before HTTP 101 headers'
        finish(new Error(`WS stream closed ${stage}`))
      }
    })
    sock.on('end', () => {
      if (!done) {
        const stage = upgraded ? 'after HTTP 101 before receiving WebSocket frame reply' : 'before HTTP 101 headers'
        finish(new Error(`WS stream ended ${stage}`))
      }
    })
    sock.on('data', chunk => {
      if (done) return
      rawBuf = Buffer.concat([rawBuf, Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)])
      if (!upgraded) {
        const sep = rawBuf.indexOf('\r\n\r\n')
        if (sep < 0) return
        const headText = rawBuf.subarray(0, sep).toString('utf8')
        rawBuf = rawBuf.subarray(sep + 4)
        const { statusLine, headers } = parseHttpHeaders(headText)
        if (!/^HTTP\/1\.1 101\b/.test(statusLine)) {
          return finish(new Error(`WS ${pathStr} upgrade failed: ${statusLine}`))
        }
        if ((headers.upgrade || '').toLowerCase() !== 'websocket') {
          return finish(new Error(`WS ${pathStr} missing Upgrade: websocket header`))
        }
        if (!(headers.connection || '').toLowerCase().includes('upgrade')) {
          return finish(new Error(`WS ${pathStr} missing Connection: Upgrade header`))
        }
        if (headers['sec-websocket-accept'] !== expectedAccept) {
          return finish(new Error(`WS ${pathStr} Sec-WebSocket-Accept mismatch`))
        }
        upgraded = true
        // Send a real masked RFC 6455 text frame and require a matching reply frame beyond HTTP 101!
        sock.write(encodeClientWsFrame(0x1, Buffer.from(outboundText, 'utf8')))
      }
      while (!done) {
        let popped
        try {
          popped = tryPopWsFrame(rawBuf)
        } catch (e) {
          return finish(e)
        }
        if (!popped) break
        rawBuf = popped.rest
        const { opcode, payload } = popped.frame
        if (opcode === 0x9) {
          // Server Ping -> answer with Pong
          try { sock.write(encodeClientWsFrame(0xA, payload)) } catch {}
          continue
        }
        if (opcode === 0x8) {
          return finish(new Error('WS server sent Close frame before replying to round-trip frame'))
        }
        if (opcode === 0x1) {
          const text = payload.toString('utf8').trim()
          if (text === outboundText) {
            const closeBody = Buffer.alloc(2)
            closeBody.writeUInt16BE(1000, 0)
            try { sock.write(encodeClientWsFrame(0x8, closeBody)) } catch {}
            return finish(null, { status: 101, ws_roundtrip: true, ws_reply_kind: 'echo', ping_id: pingId })
          }
          try {
            const msg = JSON.parse(text)
            if (msg && typeof msg === 'object' && msg.id === pingId && msg.result && msg.result.ok === true) {
              const closeBody = Buffer.alloc(2)
              closeBody.writeUInt16BE(1000, 0)
              try { sock.write(encodeClientWsFrame(0x8, closeBody)) } catch {}
              return finish(null, { status: 101, ws_roundtrip: true, ws_reply_kind: 'jsonrpc_ok', ping_id: pingId })
            }
          } catch {}
          // Ignore unsolicited initial server frames (e.g. Hermes `gateway.ready`) and keep reading for pingId reply.
        }
      }
    })
    sock.write(
      `GET ${pathStr} HTTP/1.1\r\n` +
      'Host: 127.0.0.1\r\n' +
      'Upgrade: websocket\r\n' +
      'Connection: Upgrade\r\n' +
      `Sec-WebSocket-Key: ${wsKey}\r\n` +
      'Sec-WebSocket-Version: 13\r\n\r\n'
    )
  }), timeoutMs, `WS round-trip ${pathStr}`)
}

export async function runPairE2e ({
  mode = 'pair',
  inviteCode = process.env.INV_CODE || '',
  serverPubKeyHex = process.env.SERVER_PUB || '',
  bootstrapRaw = process.env.TESTNET_BOOT || '',
  seedHex = process.env.CLIENT_SEED_HEX || '',
  restPath = '/api/status',
  wsPath = '/api/ws',
  timeoutMs = 15000
} = {}) {
  const bootstrap = parseBootstrap(bootstrapRaw)
  let seed
  if (seedHex && seedHex.trim()) {
    const clean = seedHex.trim().toLowerCase()
    if (!/^[0-9a-f]{64}$/.test(clean)) throw new Error('CLIENT_SEED_HEX / --seed-hex must be 64 lowercase hex chars')
    seed = Buffer.from(clean, 'hex')
  } else {
    seed = crypto.randomBytes(32)
  }
  const keyPair = DHT.keyPair(seed)
  const clientPubHex = Buffer.from(keyPair.publicKey).toString('hex')
  seed.fill(0)

  const dhtOpts = { bootstrap }
  const hostOpt = process.env.P2P_HOST || (bootstrap.every(b => b.host === '127.0.0.1') ? '127.0.0.1' : '')
  if (hostOpt) dhtOpts.host = hostOpt
  const dht = new DHT(dhtOpts)
  const tracker = createPhaseTracker(dht)
  try {
    tracker.reset('DHT ready')
    await withTimeout(dht.ready(), timeoutMs, 'DHT ready')

    if (mode === 'pair') {
      tracker.reset('decode invite')
      if (!inviteCode || !inviteCode.trim()) throw new Error('missing --invite-code / INV_CODE')
      const inv = decodeInvite(inviteCode.trim())
      if (!inv || typeof inv.s !== 'string' || !/^[0-9a-f]{64}$/.test(inv.s)) {
        throw new Error('decodeInvite did not return a valid 64-hex server key `s`')
      }
      const serverPubBuf = Buffer.from(inv.s, 'hex')

      tracker.reset('invite redemption')
      const redRes = await redeemInviteOnce(dht, inv, keyPair, timeoutMs, tracker)
      if (!redRes || redRes.ok !== true) {
        throw new Error(`invite redemption failed: ${JSON.stringify(redRes)}`)
      }

      tracker.reset(`REST GET ${restPath}`)
      const restRaw = await httpGetStatus(dht, serverPubBuf, keyPair, restPath, timeoutMs, tracker)
      if (!/^HTTP\/1\.1 200\b/.test(restRaw)) {
        throw new Error(`REST ${restPath} failed: ${restRaw.slice(0, 200)}`)
      }

      tracker.reset(`WS round-trip ${wsPath}`)
      const wsRes = await wsRoundTripCheck(dht, serverPubBuf, keyPair, wsPath, timeoutMs, tracker)

      return {
        ok: true,
        mode: 'pair',
        server_pubkey: inv.s,
        client_pubkey: clientPubHex,
        rest_status: 200,
        ws_status: wsRes.status,
        ws_roundtrip: wsRes.ws_roundtrip,
        ws_reply_kind: wsRes.ws_reply_kind
      }
    }

    if (mode === 'reconnect') {
      tracker.reset('parse server key')
      const cleanSrv = String(serverPubKeyHex || '').trim().toLowerCase()
      if (!/^[0-9a-f]{64}$/.test(cleanSrv)) throw new Error('missing or invalid --server-pubkey / SERVER_PUB')
      const serverPubBuf = Buffer.from(cleanSrv, 'hex')

      tracker.reset(`REST GET ${restPath}`)
      const restRaw = await httpGetStatus(dht, serverPubBuf, keyPair, restPath, timeoutMs, tracker)
      if (!/^HTTP\/1\.1 200\b/.test(restRaw)) {
        throw new Error(`post-reconcile REST ${restPath} failed: ${restRaw.slice(0, 200)}`)
      }

      tracker.reset(`WS round-trip ${wsPath}`)
      const wsRes = await wsRoundTripCheck(dht, serverPubBuf, keyPair, wsPath, timeoutMs, tracker)

      return {
        ok: true,
        mode: 'reconnect',
        server_pubkey: cleanSrv,
        client_pubkey: clientPubHex,
        rest_status: 200,
        ws_status: wsRes.status,
        ws_roundtrip: wsRes.ws_roundtrip,
        ws_reply_kind: wsRes.ws_reply_kind
      }
    }

    throw new Error(`unsupported mode: ${mode} (expected 'pair' or 'reconnect')`)
  } catch (err) {
    const diag = tracker.snapshot(bootstrap)
    if (err && typeof err === 'object') {
      err.phase = diag.phase
      err.diagnostics = diag
    }
    throw err
  } finally {
    await dht.destroy()
  }
}

function parseCliArgs (argv) {
  const cfg = {}
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    if (a === '--mode') cfg.mode = argv[++i]
    else if (a === '--invite-code') cfg.inviteCode = argv[++i]
    else if (a === '--server-pubkey') cfg.serverPubKeyHex = argv[++i]
    else if (a === '--bootstrap') cfg.bootstrapRaw = argv[++i]
    else if (a === '--seed-hex') cfg.seedHex = argv[++i]
    else if (a === '--timeout-ms') cfg.timeoutMs = Number(argv[++i])
    else throw new Error(`unknown option: ${a}`)
  }
  return cfg
}

const isEntrypoint = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))
if (isEntrypoint) {
  runPairE2e(parseCliArgs(process.argv.slice(2)))
    .then(res => {
      console.log(JSON.stringify(res))
      process.exit(0)
    })
    .catch(err => {
      const phase = err?.phase || 'startup'
      const codePrefix = err?.code ? `${err.code}: ` : ''
      console.error(`pair-client E2E FAILED [phase=${phase}]: ${codePrefix}${err?.message || String(err)}`)
      if (err?.diagnostics) {
        console.error(`pair-client DHT diagnostics: ${JSON.stringify(err.diagnostics)}`)
      }
      process.exit(1)
    })
}
