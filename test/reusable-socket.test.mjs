import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { spawnSync } from 'node:child_process'
import { createRequire } from 'node:module'
import b4a from 'b4a'
import {
  VALID_NAT_TYPES, classifyDhtNat, configSha, createInvite, createOrReadKey,
  decodeInvite, normalizeStatusNat, pairDevice, parseBootstrapList, unpairDevice
} from '../src/state.mjs'
import { formatDoctorHuman, runDoctor } from '../src/doctor.mjs'
import { cleanTestEnv, mkTempDir } from './helpers.mjs'
import {
  BIN_CLI, connectExpectError, createHarness, httpOverDht, newPeer, openHeldStream,
  readJsonOr, runDhtStream, waitFor, waitStreamClose, withRetryRouteDestroyGuard
} from './helpers/dht-harness.mjs'

const require = createRequire(import.meta.url)
const NatSampler = require('nat-sampler')

const redeemInviteOverDht = (dht, inv, opts, ms = 8000) => runDhtStream(dht, b4a.from(inv.listenerPublicKeyHex, 'hex'), opts, ms, 'invite redeem', (s, finish) => {
  let buf = ''
  s.on('open', () => s.write(JSON.stringify({ v: 1, s: inv.s, auth: inv.authB64u }) + '\n'))
  s.on('data', c => { buf += c.toString('utf8'); const nl = buf.indexOf('\n'); if (nl !== -1) { try { finish(null, JSON.parse(buf.slice(0, nl))) } catch (e) { finish(e) } } })
  s.on('error', err => finish(err))
  s.on('close', () => finish(new Error('invite stream closed early')))
}, { destroyOnSuccess: true })

function instrumentHandshakes (dht) {
  const attempts = []
  const completed = []
  const orig = dht._router.peerHandshake.bind(dht._router)
  dht._router.peerHandshake = async function (target, opts, to) {
    attempts.push({ host: to.host, port: to.port })
    const res = await orig(target, opts, to)
    completed.push({ relayed: res.relayed, to: { host: to.host, port: to.port } })
    return res
  }
  return { attempts, completed }
}

async function assertSequentialRouteReuse (clientDht, srvPubBuf, connectOpts, { expectPooled = false } = {}) {
  const { completed } = instrumentHandshakes(clientDht)
  assert.equal(clientDht._socketPool.routes.get(srvPubBuf), null)

  const r1 = await httpOverDht(clientDht, srvPubBuf, connectOpts)
  assert.equal(r1.status, 200, `connect #1 failed: ${r1.raw}`)
  const route1 = clientDht._socketPool.routes.get(srvPubBuf)
  assert.ok(route1, 'first connect must populate client route table')
  if (expectPooled) {
    assert.equal(clientDht._socketPool.lookup(route1.socket)?.reusable, true)
    assert.ok(clientDht.stats.punches.consistent >= 1 && clientDht.stats.socketPool.socketsAdded >= 1)
  } else {
    assert.ok(route1.socket === clientDht.socket || clientDht._socketPool.lookup(route1.socket)?.reusable === true)
  }
  assert.deepEqual([completed.length, completed[0].relayed], [1, true])

  const before = [clientDht.stats.queries.total, { ...clientDht.stats.punches }, clientDht.stats.socketPool.socketsAdded]
  const r2 = await httpOverDht(clientDht, srvPubBuf, connectOpts)
  assert.equal(r2.status, 200, `connect #2 failed: ${r2.raw}`)
  assert.deepEqual([completed.length, completed[1].relayed, completed[1].to], [2, false, route1.address])
  assert.deepEqual([clientDht.stats.queries.total, clientDht.stats.punches, clientDht.stats.socketPool.socketsAdded], before)
  assert.equal(r2.rawSocket, route1.socket)
}

test('unit: classifyDhtNat and normalizeStatusNat handle all NAT states and malformed/missing fields safely', { timeout: 30_000 }, () => {
  for (const [input, want] of [
    [null, { firewalled: true, nat_type: 'unknown' }],
    [undefined, { firewalled: true, nat_type: 'unknown' }],
    [{}, { firewalled: true, nat_type: 'unknown' }],
    [{ firewalled: false, host: null, port: 0, randomized: false }, { firewalled: false, nat_type: 'open' }],
    [{ firewalled: false, host: '198.51.100.10', port: 49737, randomized: false }, { firewalled: false, nat_type: 'open' }],
    [{ firewalled: true, host: '198.51.100.10', port: 49737, randomized: false }, { firewalled: true, nat_type: 'consistent' }],
    [{ host: '198.51.100.10', port: 49737 }, { firewalled: true, nat_type: 'consistent' }],
    [{ firewalled: true, host: '198.51.100.10', port: 0, randomized: true }, { firewalled: true, nat_type: 'random' }],
    [{ firewalled: true, host: '198.51.100.10', port: 0 }, { firewalled: true, nat_type: 'random' }],
    [{ firewalled: true, host: null, port: 0, randomized: false }, { firewalled: true, nat_type: 'unknown' }]
  ]) assert.deepEqual(classifyDhtNat(input), want)

  // Missing or invalid port/host/randomized must produce 'unknown', never synthetic 0 / 'random'
  for (const bad of [
    { firewalled: true, host: '198.51.100.10' },
    { host: '198.51.100.10' },
    ...[undefined, null, NaN, -1, 65536, 1.5, '0', '49737'].map(port => ({ firewalled: true, host: '198.51.100.10', port })),
    { firewalled: true, host: '', port: 0 },
    { firewalled: true, host: 123, port: 49737 },
    { firewalled: true, host: '198.51.100.10', port: 0, randomized: false },
    { firewalled: true, host: '198.51.100.10', randomized: 'yes' }
  ]) assert.deepEqual(classifyDhtNat(bad), { firewalled: true, nat_type: 'unknown' }, `bad input: ${JSON.stringify(bad)}`)

  // Real NatSampler progression: 0 -> unknown, 1 -> unknown, 2 same -> consistent, 2 different ports -> random
  const wrap = s => ({ firewalled: true, _nat: s, get host () { return s.host }, get port () { return s.port }, get randomized () { return s.host !== null && s.port === 0 } })
  const consistent = new NatSampler()
  assert.deepEqual(classifyDhtNat(wrap(consistent)), { firewalled: true, nat_type: 'unknown' })
  consistent.add('203.0.113.5', 49737)
  assert.deepEqual(classifyDhtNat(wrap(consistent)), { firewalled: true, nat_type: 'unknown' })
  consistent.add('203.0.113.5', 49737)
  const cRes = classifyDhtNat(wrap(consistent))
  assert.deepEqual(cRes, { firewalled: true, nat_type: 'consistent' })
  assert.ok(!JSON.stringify(cRes).includes('203.0.113.5') && !JSON.stringify(cRes).includes('49737'))

  const random = new NatSampler()
  random.add('203.0.113.6', 40001)
  random.add('203.0.113.6', 40002)
  assert.deepEqual(classifyDhtNat(wrap(random)), { firewalled: true, nat_type: 'random' })

  for (const t of VALID_NAT_TYPES) assert.deepEqual(normalizeStatusNat({ firewalled: true, nat_type: t }), { firewalled: true, nat_type: t })
  assert.deepEqual(normalizeStatusNat({}), { firewalled: null, nat_type: null })
  assert.deepEqual(normalizeStatusNat({ firewalled: 'yes', nat_type: 'evil\x1b[31m' }), { firewalled: null, nat_type: null })
})

test('unit: status (JSON + human) and doctor expose firewalled/nat_type and emit randomizing NAT hint', { timeout: 30_000 }, async () => {
  const tmp = mkTempDir('p2p-nat-status-')
  try {
    const stateDir = path.join(tmp, 'state')
    const cfgDir = path.join(tmp, 'etc')
    fs.mkdirSync(cfgDir, { mode: 0o755 })
    const { publicKey } = createOrReadKey(stateDir)
    const pair = pairDevice(stateDir, 'aa'.repeat(32), 'phone')
    const boot = parseBootstrapList('127.0.0.1:49800')
    const seedHex = fs.readFileSync(path.join(stateDir, 'server.seed'), 'utf8').trim()
    const env = cleanTestEnv({ HERMES_P2P_BOOTSTRAP: '127.0.0.1:49800' })
    const writeFixture = (extra) => {
      const doc = {
        version: 1, ts: new Date().toISOString(), pid: 12345, config_sha: configSha(boot), public_key: publicKey, bootstrap: boot,
        nodes: [{ node: '127.0.0.1:49800', host: '127.0.0.1', port: 49800, ok: true, rtt_ms: 5 }],
        dht: 'ok', announced: true, tickets: 'ok', api_port: 9119, paired: 1, allow_sha: pair.allow_sha,
        redeemed_sha: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
        revoked_sha: pair.revoked_sha, pending_invites: [], bad_lines: 0, connections: 0, last_error: null, ...extra
      }
      fs.writeFileSync(path.join(stateDir, 'status.json'), JSON.stringify(doc, null, 2) + '\n', { mode: 0o600 })
      fs.chmodSync(path.join(stateDir, 'status.json'), 0o600)
    }

    for (const [fw, natType, wantStatus, wantHint] of [
      [false, 'open', 'OK', ''], [true, 'consistent', 'OK', ''], [true, 'unknown', 'OK', ''],
      [true, 'random', 'WARN', 'server behind a randomizing NAT: mobile clients may fail to connect']
    ]) {
      writeFixture({ firewalled: fw, nat_type: natType })
      const rJson = spawnSync(BIN_CLI, ['--state', stateDir, 'status', '--json'], { encoding: 'utf8', env, timeout: 10_000 })
      const rHuman = spawnSync(BIN_CLI, ['--state', stateDir, 'status'], { encoding: 'utf8', env, timeout: 10_000 })
      assert.deepEqual([rJson.status, rHuman.status], [0, 0])
      const stJson = JSON.parse(rJson.stdout)
      assert.deepEqual([stJson.sidecar.firewalled, stJson.sidecar.nat_type], [fw, natType])
      assert.match(rHuman.stdout, new RegExp(`^nat:\\s+${natType} \\(firewalled=${fw}\\)$`, 'm'))
      assert.ok(!rJson.stdout.includes(seedHex) && !rHuman.stdout.includes(seedHex))

      const report = await runDoctor({
        instanceName: 'prod', stateDir, configDir: cfgDir, bootstrapRaw: '127.0.0.1:49800', noNet: false, isContainer: false,
        env: cleanTestEnv(), probeFn: () => ({ ok: true, reachable: 1, total: 1, nodes: [] }), tcpCheckFn: async () => ({ ok: true, error: null })
      })
      const dhtCheck = report.checks.find(c => c.id === 'p2p.dht')
      assert.deepEqual([dhtCheck.status, dhtCheck.hint, dhtCheck.details.firewalled, dhtCheck.details.nat_type, report.ok], [wantStatus, wantHint, fw, natType, true])
      const humanDoc = formatDoctorHuman(report)
      assert.ok(!humanDoc.includes(seedHex) && (!wantHint || humanDoc.includes(wantHint)))
    }

    writeFixture({})
    const rLegacy = spawnSync(BIN_CLI, ['--state', stateDir, 'status'], { encoding: 'utf8', env, timeout: 10_000 })
    assert.equal(rLegacy.status, 0, rLegacy.stderr)
    assert.ok(!/^nat:/m.test(rLegacy.stdout))
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})

test('testnet: open server enables reusableSocket, reuses UDX route across connects, and reports live NAT status', { timeout: 60_000 }, async () => {
  const h = await createHarness('p2p-reuse-open-')
  try {
    const stateDir = path.join(h.tmp, 'state')
    const { publicKey: srvPubHex } = createOrReadKey(stateDir)
    const [cliKp, cliPubHex] = newPeer()
    pairDevice(stateDir, cliPubHex, 'open-client')
    const inv = createInvite(stateDir, { label: 'opts-check', ttlSecs: 600, bootstrap: [h.bootstrapStr] })
    const decodedInv = decodeInvite(inv.code)
    const captureFile = path.join(h.tmp, 'create-server-calls.jsonl')

    const srv = h.startServer(stateDir, { hookOpts: { captureCallsPath: captureFile } })
    const ready = await h.waitForStatus(stateDir, st =>
      st.dht === 'ok' && st.announced === true && st.tickets === 'ok' &&
      Array.isArray(st.pending_invites) && st.pending_invites.some(p => p.id === inv.id && p.listening === true)
    )
    assert.ok(ready, `server not ready: ${srv.logs()}`)
    assert.equal(typeof ready.firewalled, 'boolean')
    assert.equal(ready.nat_type, ready.firewalled ? 'consistent' : 'open')
    assert.equal('host' in ready || 'port' in ready, false)

    // Single createServer option capture verifies main server (reusableSocket+accept) and invite listener (false)
    const calls = fs.readFileSync(captureFile, 'utf8').trim().split('\n').map(l => JSON.parse(l))
    const mainCall = calls.find(c => c.publicKey === srvPubHex)
    const invCall = calls.find(c => c.publicKey === decodedInv.listenerPublicKeyHex)
    assert.deepEqual([mainCall?.reusableSocket, mainCall?.internalReusableSocket, mainCall?.hasFirewall, mainCall?.hasAccept], [true, true, true, true])
    assert.deepEqual([invCall?.reusableSocket, invCall?.internalReusableSocket, invCall?.hasFirewall], [false, false, true])

    await assertSequentialRouteReuse(await h.makeClientDht(), b4a.from(srvPubHex, 'hex'), { keyPair: cliKp, reusableSocket: true, localConnection: false })
  } finally {
    await h.cleanup()
  }
})

test('testnet: firewalled server reuses punched SocketRef across sequential connects (fastOpen: false)', { timeout: 60_000 }, async () => {
  const h = await createHarness('p2p-reuse-fw-')
  try {
    const stateDir = path.join(h.tmp, 'state-fw')
    const { publicKey: srvPubHex } = createOrReadKey(stateDir)
    const [cliKp, cliPubHex] = newPeer()
    pairDevice(stateDir, cliPubHex, 'fw-client')

    const srv = h.startServer(stateDir, { hookOpts: { firewalled: true } })
    const ready = await h.waitForStatus(stateDir, st => st.dht === 'ok' && st.announced === true && st.tickets === 'ok')
    assert.ok(ready, `firewalled server not ready: ${srv.logs()}`)
    assert.deepEqual([ready.firewalled, ready.nat_type], [true, 'consistent'])

    const clientDht = await h.makeClientDht({ firewalled: true, quickFirewall: false })
    await assertSequentialRouteReuse(
      clientDht, b4a.from(srvPubHex, 'hex'),
      { keyPair: cliKp, reusableSocket: true, localConnection: false, fastOpen: false },
      { expectPooled: true }
    )
  } finally {
    await h.cleanup()
  }
})

test('testnet: firewall, revocation over cached route, PEER_BUSY cap recovery, legacy client, and invite', { timeout: 60_000 }, async () => {
  const h = await createHarness('p2p-reuse-sec-')
  try {
    const stateDir = path.join(h.tmp, 'state-sec')
    const { publicKey: srvPubHex } = createOrReadKey(stateDir)
    const srvPubBuf = b4a.from(srvPubHex, 'hex')
    const [cliKp, cliPubHex] = newPeer()
    const [unpairedKp, unpairedPubHex] = newPeer()
    const [oldCliKp, oldCliPubHex] = newPeer()
    const [invCliKp] = newPeer()

    pairDevice(stateDir, cliPubHex, 'reusable-client')
    pairDevice(stateDir, oldCliPubHex, 'legacy-client')
    const inv = createInvite(stateDir, { label: 'invite-no-reuse', ttlSecs: 600, bootstrap: [h.bootstrapStr] })
    const decodedInv = decodeInvite(inv.code)
    const routesFile = path.join(h.tmp, 'srv-routes.json')

    const srv = h.startServer(stateDir, { hookOpts: { captureRoutesPath: routesFile }, env: { P2P_MAX_STREAMS_PER_PEER: '2' } })
    const ready = await h.waitForStatus(stateDir, st =>
      st.dht === 'ok' && st.announced === true && st.tickets === 'ok' &&
      st.paired === 2 && st.pending_invites.some(p => p.id === inv.id && p.listening === true)
    )
    assert.ok(ready, `server not ready: ${srv.logs()}`)

    const clientDht = await h.makeClientDht()
    const { attempts } = instrumentHandshakes(clientDht)
    const cliOpts = { keyPair: cliKp, reusableSocket: true, localConnection: false }

    // 1. Paired connect caches route on client and server
    assert.equal((await httpOverDht(clientDht, srvPubBuf, cliOpts)).status, 200)
    assert.ok(clientDht._socketPool.routes.get(srvPubBuf) && readJsonOr(routesFile, []).includes(cliPubHex))

    // 2. Unpaired key over same clientDht (with cached route) is rejected by firewall (logged + absent from server routes)
    await withRetryRouteDestroyGuard(() =>
      assert.rejects(() => httpOverDht(clientDht, srvPubBuf, { keyPair: unpairedKp, reusableSocket: true, localConnection: false }, 2000))
    )
    assert.ok(await waitFor(() => srv.logs().includes(`rejected unpaired key ${unpairedPubHex.slice(0, 8)}`), 3000), `expected firewall log: ${srv.logs()}`)
    assert.ok(!readJsonOr(routesFile, []).includes(unpairedPubHex))

    // 3. Real revocation: pair -> connect -> unpair -> cached-route reconnect rejected (direct dial + firewall log) -> re-pair control
    assert.equal((await httpOverDht(clientDht, srvPubBuf, cliOpts)).status, 200)
    const unpairRes = unpairDevice(stateDir, cliPubHex, { waitSecs: 0 })
    assert.ok(await h.waitForStatus(stateDir, st => st.allow_sha === unpairRes.allow_sha && st.revoked_sha === unpairRes.revoked_sha, 5000))
    const cachedRoute = clientDht._socketPool.routes.get(srvPubBuf)
    assert.ok(cachedRoute, 'route must still be cached before revoked reconnect')
    const attemptsBefore = attempts.length
    await withRetryRouteDestroyGuard(() =>
      assert.rejects(() => httpOverDht(clientDht, srvPubBuf, cliOpts, 2000))
    )
    assert.ok(attempts.slice(attemptsBefore).some(a => a.host === cachedRoute.address.host && a.port === cachedRoute.address.port))
    assert.ok(await waitFor(() => srv.logs().includes(`rejected unpaired key ${cliPubHex.slice(0, 8)}`), 3000), `expected revocation log: ${srv.logs()}`)

    const rePairRes = pairDevice(stateDir, cliPubHex, 'reusable-client')
    assert.ok(await h.waitForStatus(stateDir, st => st.allow_sha === rePairRes.allow_sha && st.revoked_sha === rePairRes.revoked_sha, 5000))
    assert.equal((await httpOverDht(clientDht, srvPubBuf, cliOpts)).status, 200, 're-paired client must reconnect')

    // 4. Pre-holepunch accept() cap (MAX_STREAMS_PER_PEER=2) returns PEER_BUSY and recovers after saturated streams close
    h.gw.setHoldResponses(true)
    const held1 = h.trackStream(await openHeldStream(clientDht, srvPubBuf, cliOpts))
    const held2 = h.trackStream(await openHeldStream(clientDht, srvPubBuf, cliOpts))
    const thirdErr = await connectExpectError(clientDht, srvPubBuf, { keyPair: cliKp, reusableSocket: false, localConnection: false }, 4000)
    assert.equal(thirdErr?.code, 'PEER_BUSY', `expected PEER_BUSY, got: ${thirdErr?.code || thirdErr?.message || thirdErr}`)
    h.gw.setHoldResponses(false)
    h.gw.releaseHeld()
    await Promise.all([waitStreamClose(held1, { destroy: true }), waitStreamClose(held2, { destroy: true })])
    assert.ok(await h.waitForStatus(stateDir, st => st.connections === 0, 5000), 'server must clear closed streams')
    assert.equal((await httpOverDht(clientDht, srvPubBuf, cliOpts)).status, 200, 'client must recover after saturated streams close')

    // 5. Legacy client (reusableSocket: false) connects cleanly without caching a route on either side
    const oldClientDht = await h.makeClientDht()
    assert.equal((await httpOverDht(oldClientDht, srvPubBuf, { keyPair: oldCliKp, reusableSocket: false, localConnection: false })).status, 200)
    assert.equal(oldClientDht._socketPool.routes.get(srvPubBuf), null)
    assert.ok(!readJsonOr(routesFile, []).includes(oldCliPubHex))

    // 6. Invite listener keeps reusableSocket: false even when client opts in
    const redRes = await redeemInviteOverDht(clientDht, decodedInv, { keyPair: invCliKp, reusableSocket: true, localConnection: false })
    assert.equal(redRes.ok, true)
    assert.equal(clientDht._socketPool.routes.get(b4a.from(decodedInv.listenerPublicKeyHex, 'hex')), null)
  } finally {
    await h.cleanup()
  }
})
