import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import b4a from 'b4a'
import { createOrReadKey, pairDevice } from '../src/state.mjs'
import { createHarness, httpOverDht, newPeer, waitFor } from './helpers/dht-harness.mjs'

// The internal proxy.sock carries every admitted peer stream. A sidecar runs for weeks, so the
// socket must not sit where an age-based cleaner (systemd-tmpfiles ages /tmp, including a unit's
// PrivateTmp) removes it under a running process, and a hand-off that fails must be visible.

const HANDOFF_WARN = /WARN: proxy hand-off failed for peer ([0-9a-f]{8}): (\S+)/
const handoffWarnings = text => [...text.matchAll(new RegExp(HANDOFF_WARN.source, 'g'))]

function proxySockDirs (base) {
  return fs.readdirSync(base).filter(n => n.startsWith('hermes-p2p-')).map(n => path.join(base, n))
}

async function startPaired (h, env) {
  const stateDir = path.join(h.tmp, 'state')
  const { publicKey: srvPubHex } = createOrReadKey(stateDir)
  const [cliKp, cliPubHex] = newPeer()
  pairDevice(stateDir, cliPubHex, 'proxy-sock-client')
  const srv = h.startServer(stateDir, { env })
  const ready = await h.waitForStatus(stateDir, st => st.dht === 'ok' && st.announced === true && st.tickets === 'ok')
  assert.ok(ready, `server not ready: ${srv.logs()}`)
  const dht = await h.makeClientDht()
  const request = () => httpOverDht(dht, b4a.from(srvPubHex, 'hex'), { keyPair: cliKp, localConnection: false })
  return { srv, request, cliPubHex }
}

function mkdirs (h, ...names) {
  return names.map(n => { const d = path.join(h.tmp, n); fs.mkdirSync(d, { mode: 0o700 }); return d })
}

test('testnet: proxy.sock is created under RUNTIME_DIRECTORY (first entry), not the temp dir, and removed on shutdown', { timeout: 60_000 }, async t => {
  const h = await createHarness('p2p-proxy-rt-')
  try {
    const [otherRuntimeDir, tmpDir] = mkdirs(h, 'run-other', 'tmp')
    // Kept short and outside h.tmp: a long temp root (macOS) must not trip the sun_path fallback.
    const runtimeDir = fs.mkdtempSync('/tmp/p2p-rt-')
    t.after(() => fs.rmSync(runtimeDir, { recursive: true, force: true }))
    // systemd joins several RuntimeDirectory= entries with ':'; the first one is ours.
    const { srv, request } = await startPaired(h, { RUNTIME_DIRECTORY: `${runtimeDir}:${otherRuntimeDir}`, TMPDIR: tmpDir })

    const dirs = proxySockDirs(runtimeDir)
    assert.equal(dirs.length, 1, `expected one proxy dir under RUNTIME_DIRECTORY, got ${JSON.stringify(fs.readdirSync(runtimeDir))}`)
    assert.equal(fs.statSync(dirs[0]).mode & 0o777, 0o700)
    const sockStat = fs.statSync(path.join(dirs[0], 'proxy.sock'))
    assert.equal(sockStat.isSocket(), true)
    assert.equal(sockStat.mode & 0o777, 0o600)
    assert.deepEqual(proxySockDirs(tmpDir), [], 'nothing long-lived may be left in the temp dir')
    assert.deepEqual(proxySockDirs(otherRuntimeDir), [])

    const res = await request()
    assert.equal(res.status, 200, `request through the relocated socket failed: ${res.raw}\n${srv.logs()}`)

    await srv.stop()
    assert.deepEqual(fs.readdirSync(runtimeDir), [], 'shutdown must remove the proxy dir')
  } finally {
    await h.cleanup()
  }
})

test('testnet: without a usable RUNTIME_DIRECTORY the proxy.sock falls back to the temp dir (Docker, manual runs)', { timeout: 60_000 }, async () => {
  const cases = [
    ['unset', () => undefined],
    ['relative', () => 'run/relative'],
    ['missing', () => '/nonexistent/hermes-p2p-runtime'],
    ['empty first entry', () => ':/nonexistent/hermes-p2p-runtime'],
    // An existing directory whose socket path would not fit in sun_path must not stop the sidecar.
    ['too long', h => mkdirs(h, 'r'.repeat(90))[0]]
  ]
  for (const [label, runtimeValueFor] of cases) {
    const h = await createHarness('p2p-proxy-tmp-')
    try {
      const [tmpDir] = mkdirs(h, 'tmp')
      const runtimeValue = runtimeValueFor(h)
      const { srv, request } = await startPaired(h, { RUNTIME_DIRECTORY: runtimeValue, TMPDIR: tmpDir })
      const dirs = proxySockDirs(tmpDir)
      assert.equal(dirs.length, 1, `${label}: expected the proxy dir under TMPDIR`)
      assert.equal(fs.statSync(path.join(dirs[0], 'proxy.sock')).isSocket(), true)
      if (label === 'too long') assert.deepEqual(fs.readdirSync(runtimeValue), [], 'nothing may be left behind in the rejected directory')
      const res = await request()
      assert.equal(res.status, 200, `${label}: ${res.raw}\n${srv.logs()}`)
      // An ignored value is reported once so a mis-set unit is not silently back on /tmp.
      assert.equal(/WARN: ignoring RUNTIME_DIRECTORY/.test(srv.stderr()), runtimeValue !== undefined, `${label}: ${srv.stderr()}`)
    } finally {
      await h.cleanup()
    }
  }
})

test('testnet: a proxy.sock removed under a running sidecar is logged (rate-limited), never silent', { timeout: 60_000 }, async () => {
  const h = await createHarness('p2p-proxy-gone-')
  try {
    const [tmpDir] = mkdirs(h, 'tmp')
    const { srv, request, cliPubHex } = await startPaired(h, { TMPDIR: tmpDir })

    const ok = await request()
    assert.equal(ok.status, 200, `baseline request failed: ${ok.raw}\n${srv.logs()}`)
    assert.deepEqual(handoffWarnings(srv.stderr()), [], 'a working hand-off must not warn')

    // What an age-based temp cleaner does to a long-running sidecar.
    const [dir] = proxySockDirs(tmpDir)
    fs.rmSync(dir, { recursive: true, force: true })

    // Concurrent, so all of them land inside one rate-limit window whatever the machine load.
    const attempts = 4
    const outcomes = await Promise.all(Array.from({ length: attempts }, () => request().then(r => r.status, () => 'reset')))
    assert.ok(!outcomes.includes(200), `no request can succeed while the socket is gone: ${outcomes}`)

    assert.ok(await waitFor(() => HANDOFF_WARN.test(srv.stderr()), 5000), `hand-off failure was not logged: ${srv.logs()}`)
    await srv.stop() // stderr is complete once the process has exited
    const warned = handoffWarnings(srv.stderr())
    assert.equal(warned.length, 1, `${attempts} failures inside one window must log once: ${srv.stderr()}`)
    assert.deepEqual([warned[0][1], warned[0][2]], [cliPubHex.slice(0, 8), 'ENOENT'])
    const line = srv.stderr().split('\n').find(l => l.includes('proxy hand-off failed'))
    assert.ok(line.includes(path.join(dir, 'proxy.sock')), `the log must name the missing socket: ${line}`)
    assert.ok(!line.includes(cliPubHex), 'only the 8-char peer prefix may be logged')
  } finally {
    await h.cleanup()
  }
})
