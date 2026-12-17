import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { configSha, createOrReadKey, createStateBackup, pairDevice, parseBootstrapList, restoreStateBackup, rollbackStateRestore } from '../src/state.mjs'
import { checkHostInstall, execBounded, formatDoctorHuman, inspectHermesHomeHost, mergeDoctorReports, parseMountinfo, runDoctor } from '../src/doctor.mjs'
import { cleanTestEnv, mkTempDir } from './helpers.mjs'

const HERE = path.dirname(fileURLToPath(import.meta.url))
const REPO = path.resolve(HERE, '..')
const BIN_CLI = path.join(REPO, 'bin', 'hermes-p2p')

function byId (report, id) {
  return report.checks.find(c => c.id === id)
}

test('doctor: healthy fixture passes all host, key-holder, and relay-reported groups', async () => {
  const tmp = mkTempDir('p2p-doc-ok-')
  try {
    const stateDir = path.join(tmp, 'state')
    const cfgDir = path.join(tmp, 'etc')
    const hermesHome = path.join(tmp, 'hermes-home')
    fs.mkdirSync(cfgDir, { mode: 0o755 })
    fs.mkdirSync(hermesHome, { mode: 0o750 })
    fs.chmodSync(hermesHome, 0o750)

    const { publicKey } = createOrReadKey(stateDir)
    const pair = pairDevice(stateDir, 'aa'.repeat(32), 'phone')
    const boot = parseBootstrapList('127.0.0.1:49800')
    fs.writeFileSync(path.join(stateDir, 'status.json'), JSON.stringify({
      version: 1,
      ts: new Date().toISOString(),
      pid: 12345,
      config_sha: configSha(boot),
      public_key: publicKey,
      bootstrap: boot,
      nodes: [{ node: '127.0.0.1:49800', host: '127.0.0.1', port: 49800, ok: true, rtt_ms: 4 }],
      dht: 'ok',
      announced: true,
      tickets: 'ok',
      api_port: 9119,
      paired: 1,
      allow_sha: pair.allow_sha,
      redeemed_sha: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      revoked_sha: pair.revoked_sha,
      pending_invites: [],
      bad_lines: 0,
      connections: 0,
      last_error: null
    }), { mode: 0o600 })

    const report = await runDoctor({
      instanceName: 'prod',
      stateDir,
      configDir: cfgDir,
      instanceCfg: {
        MODE: 'systemd',
        GATEWAY_USER: 'hermes',
        GATEWAY_SCOPE: 'user',
        HERMES_HOME: hermesHome,
        STATE_DIR: stateDir
      },
      bootstrapRaw: '127.0.0.1:49800',
      noNet: false,
      isContainer: false,
      env: cleanTestEnv(),
      execFn: (cmd, argv) => {
        if (cmd === 'systemctl' && argv[0] === 'is-active') return { status: 0, stdout: 'active\n', stderr: '', error: null }
        if (cmd === 'loginctl') return { status: 0, stdout: 'yes\n', stderr: '', error: null }
        return { status: 0, stdout: '', stderr: '', error: null }
      },
      probeFn: () => ({ ok: true, reachable: 1, total: 1, nodes: [] }),
      tcpCheckFn: async () => ({ ok: true, error: null })
    })

    assert.equal(report.ok, true, formatDoctorHuman(report))
    assert.equal(report.schema_version, 1)
    assert.deepEqual(report.checks.map(c => c.group), [
      'host', 'key-holder', 'key-holder', 'key-holder', 'key-holder', 'key-holder', 'key-holder', 'relay-reported', 'relay-reported'
    ])
    for (const c of report.checks) {
      assert.equal(c.status, 'OK', `expected OK for ${c.id}, got ${c.status}: ${c.summary}`)
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})

test('doctor: flags isolation violations (state inside home, ambient HERMES_HOME, duplicate seed, mountinfo ancestor/child/root/artifact heuristics)', async () => {
  const tmp = mkTempDir('p2p-doc-iso-')
  try {
    const cfgDir = path.join(tmp, 'etc')
    fs.mkdirSync(cfgDir, { mode: 0o755 })
    const hermesHome = path.join(tmp, 'hermes-home')
    fs.mkdirSync(hermesHome, { mode: 0o700 })
    const stateInside = path.join(hermesHome, 'p2p')
    createOrReadKey(stateInside)

    // Sibling instance with IDENTICAL seed
    const sibState = path.join(tmp, 'sib-state')
    fs.mkdirSync(sibState, { mode: 0o700 })
    fs.chmodSync(sibState, 0o700)
    fs.copyFileSync(path.join(stateInside, 'server.seed'), path.join(sibState, 'server.seed'))
    fs.chmodSync(path.join(sibState, 'server.seed'), 0o600)
    fs.writeFileSync(path.join(cfgDir, 'other.env'), `STATE_DIR=${sibState}\nHERMES_HOME=${hermesHome}\n`, { mode: 0o644 })

    const fakeMountinfo = [
      '10 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw',
      `11 10 8:2 / ${stateInside} rw,relatime - ext4 /dev/sdb1 rw`,
      `12 10 8:3 / ${hermesHome} rw,relatime - ext4 /dev/sdc1 rw`
    ].join('\n')
    assert.equal(parseMountinfo(fakeMountinfo).length, 3)

    const report = await runDoctor({
      instanceName: 'main',
      stateDir: stateInside,
      configDir: cfgDir,
      instanceCfg: { MODE: 'docker', HERMES_HOME: hermesHome, STATE_DIR: stateInside },
      noNet: true,
      isContainer: true,
      env: cleanTestEnv(),
      mountinfoText: fakeMountinfo,
      execFn: () => ({ status: 0, stdout: 'running\n', stderr: '', error: null })
    })

    const iso = byId(report, 'p2p.state.isolation')
    assert.equal(iso.status, 'FAIL')
    assert.match(iso.summary, /overlaps Hermes home/)
    assert.match(iso.summary, /shares server\.seed with local instance 'other'/)
    assert.match(iso.summary, /exposes Hermes home mount/)
    const seedVal = fs.readFileSync(path.join(stateInside, 'server.seed'), 'utf8').trim()
    assert.ok(!JSON.stringify(report).includes(seedVal))

    // Ambient HERMES_HOME overlapping stateDir MUST be caught explicitly
    const cleanState = path.join(tmp, 'clean-state')
    createOrReadKey(cleanState)
    const ambRep = await runDoctor({
      instanceName: 'amb',
      stateDir: cleanState,
      configDir: path.join(tmp, 'empty-cfg'),
      noNet: true,
      isContainer: false,
      env: cleanTestEnv({ HERMES_HOME: tmp })
    })
    assert.equal(byId(ambRep, 'p2p.state.isolation').status, 'FAIL')

    // Mountinfo isolation robustness:
    // (a) Ancestor mount exposing /var/lib when HERMES_HOME is /var/lib/hermes/data
    // (b) Child mount exposing /var/lib/hermes/data/sub
    // (c) Bind mount whose mountRoot overlaps HERMES_HOME mounted at /mnt/sneaky
    // (d) Unconfigured mount containing gateway.sock or config.yaml+.env (artifact heuristic!)
    const mountCases = [
      {
        name: 'ancestor mount',
        line: '20 1 8:4 / /srv/container-data rw - ext4 /dev/sdd1 rw',
        home: '/srv/container-data/hermes',
        wantMount: '/srv/container-data'
      },
      {
        name: 'child mount',
        line: '21 1 8:5 / /srv/hermes-data/sub rw - ext4 /dev/sde1 rw',
        home: '/srv/hermes-data',
        wantMount: '/srv/hermes-data/sub'
      },
      {
        name: 'host mountRoot bind',
        line: '22 1 8:6 /srv/hermes-data /mnt/unrelated rw - ext4 /dev/sdf1 rw',
        home: '/srv/hermes-data',
        wantMount: '/mnt/unrelated'
      }
    ]
    for (const mc of mountCases) {
      const rep = await runDoctor({
        instanceName: 'mtest',
        stateDir: cleanState,
        configDir: path.join(tmp, 'empty-cfg'),
        instanceCfg: { MODE: 'docker', HERMES_HOME: mc.home },
        noNet: true,
        isContainer: true,
        env: cleanTestEnv(),
        mountinfoText: `10 1 8:1 / / rw - ext4 /dev/sda1 rw\n${mc.line}\n`,
        execFn: () => ({ status: 0, stdout: 'running\n', stderr: '', error: null })
      })
      const isoC = byId(rep, 'p2p.state.isolation')
      assert.equal(isoC.status, 'FAIL', `mountinfo ${mc.name} must FAIL`)
      assert.ok(isoC.details.visible_hermes_mounts.includes(mc.wantMount), `expected ${mc.wantMount} in visible_hermes_mounts`)
    }

    // Artifact heuristic test: unconfigured mount /mnt/mystery containing config.yaml + .env OR gateway.sock
    const repArtifact = await runDoctor({
      instanceName: 'mart',
      stateDir: cleanState,
      configDir: path.join(tmp, 'empty-cfg'),
      noNet: true,
      isContainer: true,
      env: cleanTestEnv(),
      mountinfoText: '10 1 8:1 / / rw - ext4 /dev/sda1 rw\n25 1 8:9 / /mnt/mystery rw - ext4 /dev/sdz1 rw\n',
      probeMountArtifacts: true,
      existsSyncFn: (p) => p === '/mnt/mystery/config.yaml' || p === '/mnt/mystery/.env'
    })
    assert.equal(byId(repArtifact, 'p2p.state.isolation').status, 'FAIL')
    assert.ok(byId(repArtifact, 'p2p.state.isolation').details.visible_hermes_mounts.includes('/mnt/mystery'))
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})

test('doctor: flags Docker stale ID pin, VPS root gateway, linger=no, home mode go-w, socket pointer, and distinguishes partnered vs unpartnered redeemed nlink=2', async () => {
  const tmp = mkTempDir('p2p-doc-edge-')
  try {
    const stateDir = path.join(tmp, 'state')
    const hermesHome = path.join(tmp, 'hermes-home')
    fs.mkdirSync(hermesHome, { mode: 0o770 })
    fs.chmodSync(hermesHome, 0o770)
    fs.writeFileSync(path.join(hermesHome, 'gateway.sock.path'), '/tmp/hermes-gw-0123456789abcdef/control.sock\n', { mode: 0o600 })
    createOrReadKey(stateDir)
    fs.writeFileSync(path.join(stateDir, 'status.json'), JSON.stringify({
      version: 1,
      ts: new Date().toISOString(),
      pid: 99,
      config_sha: configSha(parseBootstrapList('127.0.0.1:49800')),
      nodes: [{ node: '127.0.0.1:49800', host: '127.0.0.1', port: 49800, ok: false, rtt_ms: null, error: 'timeout' }],
      dht: 'degraded',
      announced: false,
      tickets: 'error',
      api_port: null,
      last_error: 'ticketer hello error: inaccessible (unsafe_control_permissions)'
    }), { mode: 0o600 })

    // 1. Docker stale ID pin + go-w + socket pointer + blocked UDP caveat
    const dockerReport = await runDoctor({
      instanceName: 'd1',
      stateDir,
      configDir: path.join(tmp, 'empty-cfg'),
      instanceCfg: {
        MODE: 'docker',
        TARGET_CONTAINER_NAME: 'hermes',
        TARGET_CONTAINER_ID: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
        NETWORK_MODE: 'bridge',
        HERMES_HOME: hermesHome
      },
      bootstrapRaw: '127.0.0.1:49800',
      noNet: false,
      isContainer: false,
      env: cleanTestEnv(),
      execFn: (cmd, argv) => {
        if (cmd === 'docker' && argv[0] === 'inspect') return { status: 0, stdout: 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n', stderr: '', error: null }
        return { status: 0, stdout: 'running\n', stderr: '', error: null }
      },
      probeFn: () => ({ ok: false, reachable: 0, total: 1, nodes: [] })
    })
    assert.equal(dockerReport.ok, false)
    assert.equal(byId(dockerReport, 'p2p.install').status, 'FAIL')
    assert.match(byId(dockerReport, 'p2p.install').hint, /reconcile/)
    assert.equal(byId(dockerReport, 'p2p.ticketer').status, 'FAIL')
    assert.match(byId(dockerReport, 'p2p.ticketer').summary, /group\/world-writable/)
    assert.match(byId(dockerReport, 'p2p.ticketer').summary, /gateway\.sock\.path points outside/)
    assert.equal(byId(dockerReport, 'p2p.dht').status, 'FAIL')
    assert.match(byId(dockerReport, 'p2p.dht').hint, /necessary but not sufficient/)

    // 2. VPS root gateway FAIL + linger=no WARN
    const vpsReport = await runDoctor({
      instanceName: 'v1',
      stateDir,
      configDir: path.join(tmp, 'empty-cfg'),
      instanceCfg: { MODE: 'systemd', GATEWAY_USER: 'root', GATEWAY_SCOPE: 'user' },
      noNet: true,
      isContainer: false,
      env: cleanTestEnv(),
      execFn: (cmd) => {
        if (cmd === 'systemctl') return { status: 0, stdout: 'active\n', stderr: '', error: null }
        if (cmd === 'loginctl') return { status: 0, stdout: 'no\n', stderr: '', error: null }
        return { status: 0, stdout: '', stderr: '', error: null }
      }
    })
    assert.equal(byId(vpsReport, 'p2p.install').status, 'FAIL')
    assert.match(byId(vpsReport, 'p2p.install').summary, /gateway runs as root/)
    assert.match(byId(vpsReport, 'p2p.install').summary, /linger disabled/)

    // 3. CLI `bin/hermes-p2p --state ... doctor --json --no-net` wiring
    const rCli = spawnSync(BIN_CLI, ['--state', stateDir, '--config-dir', path.join(tmp, 'empty-cfg'), 'doctor', '--json', '--no-net'], {
      encoding: 'utf8',
      env: cleanTestEnv({ HERMES_P2P_BOOTSTRAP: '127.0.0.1:49800' })
    })
    assert.equal(rCli.status, 1, rCli.stderr)
    const parsed = JSON.parse(rCli.stdout)
    assert.equal(parsed.schema_version, 1)
    assert.equal(parsed.ok, false)
    assert.ok(parsed.checks.some(c => c.id === 'p2p.state'))
    assert.equal(byId(parsed, 'p2p.dht').status, 'FAIL')

    // Clean state exits 0
    const cleanState = path.join(tmp, 'clean-state')
    createOrReadKey(cleanState)
    const rCliOk = spawnSync(BIN_CLI, ['--state', cleanState, '--config-dir', path.join(tmp, 'empty-cfg'), 'doctor', '--json', '--no-net'], {
      encoding: 'utf8',
      env: cleanTestEnv()
    })
    assert.equal(rCliOk.status, 0, rCliOk.stdout + rCliOk.stderr)
    assert.equal(JSON.parse(rCliOk.stdout).ok, true)

    // 4. Distinguished nlink=2 in redeemed/: .tmp.*-partnered -> INFO, external hardlink -> WARN
    const n2State = path.join(tmp, 'nlink2-state')
    createOrReadKey(n2State)
    const redDir = path.join(n2State, 'redeemed')
    fs.mkdirSync(redDir, { mode: 0o700 })
    const inv1 = '11111111111111111111111111111111'
    const inv2 = '22222222222222222222222222222222'
    const rec1 = JSON.stringify({ version: 1, id: inv1, device_public_key: 'aa'.repeat(32), label: 'p1', redeemed_at: 1700000100 }) + '\n'
    const rec2 = JSON.stringify({ version: 1, id: inv2, device_public_key: 'bb'.repeat(32), label: 'p2', redeemed_at: 1700000101 }) + '\n'
    fs.writeFileSync(path.join(redDir, `.tmp.${inv1}.1.abc`), rec1, { mode: 0o600 })
    fs.linkSync(path.join(redDir, `.tmp.${inv1}.1.abc`), path.join(redDir, `${inv1}.json`))
    // Partnered only -> INFO
    const repPartner = await runDoctor({ instanceName: 'p', stateDir: n2State, configDir: path.join(tmp, 'empty-cfg'), noNet: true, isContainer: false, env: cleanTestEnv() })
    assert.equal(byId(repPartner, 'p2p.state').status, 'INFO')
    assert.match(byId(repPartner, 'p2p.state').summary, /crash-interrupted/)
    // Add unpartnered external hardlink -> WARN!
    fs.writeFileSync(path.join(redDir, `${inv2}.json`), rec2, { mode: 0o600 })
    fs.linkSync(path.join(redDir, `${inv2}.json`), path.join(tmp, 'external-link'))
    const repExt = await runDoctor({ instanceName: 'p', stateDir: n2State, configDir: path.join(tmp, 'empty-cfg'), noNet: true, isContainer: false, env: cleanTestEnv() })
    assert.equal(byId(repExt, 'p2p.state').status, 'WARN')
    assert.match(byId(repExt, 'p2p.state').summary, /external hard-link/)
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})

test('VPS root doctor drops via runuser and merges host + key-holder JSON; Docker host check merges into one JSON & exit code', async () => {
  const tmp = mkTempDir('p2p-doc-split-')
  try {
    const stateDir = path.join(tmp, 'state')
    const cfgDir = path.join(tmp, 'etc')
    const stubBin = path.join(tmp, 'stub-bin')
    const hermesHome = path.join(tmp, 'alice-hermes')
    fs.mkdirSync(cfgDir, { mode: 0o755 })
    fs.mkdirSync(stubBin, { mode: 0o755 })
    fs.mkdirSync(hermesHome, { mode: 0o770 })
    fs.chmodSync(hermesHome, 0o770) // group-writable -> host home check MUST flag FAIL!

    createOrReadKey(stateDir)
    pairDevice(stateDir, 'aa'.repeat(32), 'phone')
    fs.writeFileSync(
      path.join(cfgDir, 'prod.env'),
      `INSTANCE=prod\nMODE=systemd\nKEYHOLDER_USER=hermes-p2p-prod\nGATEWAY_USER=alice\nGATEWAY_SCOPE=user\nSTATE_DIR=${stateDir}\nHERMES_HOME=${hermesHome}\n`,
      { mode: 0o644 }
    )

    const runuserLog = path.join(tmp, 'runuser.jsonl')
    const stubRunuser = path.join(stubBin, 'runuser')
    fs.writeFileSync(stubRunuser, `#!/usr/bin/env node
import fs from 'node:fs'
import { spawnSync } from 'node:child_process'
const args = process.argv.slice(2)
fs.appendFileSync(${JSON.stringify(runuserLog)}, JSON.stringify(args) + '\\n')
const idx = args.indexOf('--')
const r = spawnSync(args[idx + 1], args.slice(idx + 2), { stdio: 'inherit' })
process.exit(r.status ?? 1)
`, { mode: 0o755 })
    fs.chmodSync(stubRunuser, 0o755)

    fs.writeFileSync(path.join(stubBin, 'systemctl'), '#!/bin/sh\necho active\nexit 0\n', { mode: 0o755 })
    fs.chmodSync(path.join(stubBin, 'systemctl'), 0o755)
    fs.writeFileSync(path.join(stubBin, 'loginctl'), '#!/bin/sh\necho yes\nexit 0\n', { mode: 0o755 })
    fs.chmodSync(path.join(stubBin, 'loginctl'), 0o755)

    // 1. VPS root doctor: drops to key-holder AND gateway user, merges into ONE JSON doc, exits 1 due to go-w home!
    const rFail = spawnSync(BIN_CLI, ['--instance', 'prod', '--config-dir', cfgDir, 'doctor', '--json', '--no-net'], {
      encoding: 'utf8',
      env: cleanTestEnv({
        PATH: `${stubBin}:/usr/local/bin:/usr/bin:/bin`,
        HERMES_P2P_TEST_FORCE_ROOT: '1',
        HERMES_P2P_RUNUSER_BIN: stubRunuser
      })
    })
    assert.equal(rFail.status, 1, rFail.stdout + rFail.stderr)
    const docFail = JSON.parse(rFail.stdout)
    assert.equal(docFail.schema_version, 1)
    assert.equal(docFail.ok, false)
    assert.equal(byId(docFail, 'p2p.install').status, 'OK')
    assert.equal(byId(docFail, 'p2p.state').status, 'OK')
    assert.equal(byId(docFail, 'p2p.ticketer').status, 'FAIL')
    assert.match(byId(docFail, 'p2p.ticketer').summary, /group\/world-writable/)
    const runuserCalls = fs.readFileSync(runuserLog, 'utf8').trim().split('\n').map(l => JSON.parse(l))
    assert.ok(runuserCalls.some(a => a[0] === '-u' && a[1] === 'hermes-p2p-prod' && a.includes('--keyholder-only')), 'must run key-holder doctor via runuser')
    assert.ok(runuserCalls.some(a => a[0] === '-u' && a[1] === 'alice' && a.includes('-i') && a.includes('HOME=/tmp')), 'must inspect HERMES_HOME as gateway user via runuser with clean env -i')

    // Direct unit assertion that inspectHermesHomeHost detaches ctty via setsid -w and clears env via env -i
    const capturedExec = []
    inspectHermesHomeHost({
      instanceCfg: { MODE: 'systemd', GATEWAY_USER: 'alice', HERMES_HOME: hermesHome },
      euid: 0,
      execFn: (cmd, argv) => {
        capturedExec.push({ cmd, argv })
        return { status: 0, stdout: '{"mode":488,"pointer":null}\n', stderr: '', error: null }
      }
    })
    assert.equal(capturedExec.length, 1)
    assert.match(capturedExec[0].cmd, /setsid$/)
    assert.equal(capturedExec[0].argv[0], '-w')
    assert.ok(capturedExec[0].argv.includes('-u') && capturedExec[0].argv.includes('alice'))
    assert.ok(capturedExec[0].argv.includes('-i') && capturedExec[0].argv.includes('HOME=/tmp'))

    // Fix HERMES_HOME mode -> root doctor exits 0 with one merged JSON document!
    fs.chmodSync(hermesHome, 0o750)
    const rOk = spawnSync(BIN_CLI, ['--instance', 'prod', '--config-dir', cfgDir, 'doctor', '--json', '--no-net'], {
      encoding: 'utf8',
      env: cleanTestEnv({
        PATH: `${stubBin}:/usr/local/bin:/usr/bin:/bin`,
        HERMES_P2P_TEST_FORCE_ROOT: '1',
        HERMES_P2P_RUNUSER_BIN: stubRunuser
      })
    })
    assert.equal(rOk.status, 0, rOk.stdout + rOk.stderr)
    const docOk = JSON.parse(rOk.stdout)
    assert.equal(docOk.ok, true)
    assert.equal(byId(docOk, 'p2p.install').status, 'OK')
    assert.equal(byId(docOk, 'p2p.state').status, 'OK')

    // 2. Docker shim host-check merge via HERMES_P2P_HOST_DOCTOR_CHECK
    const hostCheckJson = JSON.stringify({
      status: 'FAIL',
      summary: 'Hermes container recreated (111111111111 != 222222222222)',
      hint: 'hermes-p2p --instance prod reconcile',
      details: { mode: 'docker' }
    })
    const rDockerMerged = spawnSync(BIN_CLI, ['--state', stateDir, '--config-dir', path.join(tmp, 'empty-cfg'), 'doctor', '--keyholder-only', '--json', '--no-net'], {
      encoding: 'utf8',
      env: cleanTestEnv({ HERMES_P2P_HOST_DOCTOR_CHECK: hostCheckJson })
    })
    assert.equal(rDockerMerged.status, 1)
    const docMerged = JSON.parse(rDockerMerged.stdout)
    assert.equal(docMerged.ok, false)
    assert.equal(byId(docMerged, 'p2p.install').status, 'FAIL')
    assert.match(byId(docMerged, 'p2p.install').hint, /reconcile/)

    // 3. Root `doctor --keyholder-only` MUST ALSO drop privileges via runuser!
    fs.writeFileSync(runuserLog, '')
    const rRootKhOnly = spawnSync(BIN_CLI, ['--instance', 'prod', '--config-dir', cfgDir, 'doctor', '--keyholder-only', '--json', '--no-net'], {
      encoding: 'utf8',
      env: cleanTestEnv({
        PATH: `${stubBin}:/usr/local/bin:/usr/bin:/bin`,
        HERMES_P2P_TEST_FORCE_ROOT: '1',
        HERMES_P2P_RUNUSER_BIN: stubRunuser
      })
    })
    assert.equal(rRootKhOnly.status, 0, rRootKhOnly.stdout + rRootKhOnly.stderr)
    const khOnlyCalls = fs.readFileSync(runuserLog, 'utf8').trim().split('\n').map(l => JSON.parse(l))
    assert.ok(khOnlyCalls.some(a => a[0] === '-u' && a[1] === 'hermes-p2p-prod' && a.includes('--keyholder-only')), 'root doctor --keyholder-only must drop via runuser')

    // 4. Nested mountinfo artifact (/data/.hermes under /data) & ANSI sanitization of gateway.sock.path
    const nestedRep = await runDoctor({
      instanceName: 'nested',
      stateDir,
      configDir: path.join(tmp, 'empty-cfg'),
      noNet: true,
      isContainer: true,
      env: cleanTestEnv(),
      mountinfoText: '10 1 8:1 / / rw - ext4 /dev/sda1 rw\n30 1 8:10 / /data rw - ext4 /dev/sdx1 rw\n',
      probeMountArtifacts: true,
      readdirSyncFn: (p) => (p === '/data' ? ['.hermes'] : []),
      existsSyncFn: (p) => p === '/data/.hermes/config.yaml' || p === '/data/.hermes/.env'
    })
    assert.equal(byId(nestedRep, 'p2p.state.isolation').status, 'FAIL')
    assert.ok(byId(nestedRep, 'p2p.state.isolation').details.visible_hermes_mounts.includes('/data'))

    // ANSI escape in gateway.sock.path must be sanitized before terminal output!
    const ansiHome = path.join(tmp, 'ansi-home')
    fs.mkdirSync(ansiHome, { mode: 0o700 })
    fs.writeFileSync(path.join(ansiHome, 'gateway.sock.path'), '/tmp/\x1b[31mevil\x1b[0m/control.sock\n', { mode: 0o600 })
    const ansiRep = await runDoctor({
      instanceName: 'ansi',
      stateDir,
      configDir: path.join(tmp, 'empty-cfg'),
      instanceCfg: { MODE: 'systemd', HERMES_HOME: ansiHome },
      noNet: true,
      isContainer: false,
      env: cleanTestEnv(),
      execFn: () => ({ status: 0, stdout: 'active\n', stderr: '', error: null })
    })
    assert.ok(!JSON.stringify(ansiRep).includes('\x1b'), 'doctor output must never contain raw ANSI escapes from gateway.sock.path')
    assert.ok(!formatDoctorHuman(ansiRep).includes('\x1b'))
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})

test('doctor: reports exit-78 restore journal refusal on systemd & Docker, and execBounded kills whole setsid process group on timeout', () => {
  // 1. systemd exit-78 journal refusal
  const sysCheck = checkHostInstall({
    instanceName: 'prod',
    instanceCfg: { MODE: 'systemd', GATEWAY_USER: 'hermes' },
    execFn: (cmd, argv) => {
      if (cmd === 'systemctl' && argv[0] === 'is-active' && argv[1] === 'hermes-p2p@prod.service') {
        return { status: 3, stdout: 'failed\n', stderr: '', error: null }
      }
      if (cmd === 'systemctl' && argv[0] === 'show' && argv[1] === 'hermes-p2p@prod.service') {
        return { status: 0, stdout: '78\n', stderr: '', error: null }
      }
      return { status: 0, stdout: 'active\n', stderr: '', error: null }
    }
  })
  assert.equal(sysCheck.status, 'FAIL')
  assert.equal(sysCheck.details.keyholder_exit_status, 78)
  assert.match(sysCheck.summary, /exit 78.*interrupted restore journal/)
  assert.match(sysCheck.hint, /restore --rollback/)

  // 2. Docker exit-78 journal refusal
  const docCheck = checkHostInstall({
    instanceName: 'prod',
    instanceCfg: { MODE: 'docker', TARGET_CONTAINER_NAME: 'hermes', TARGET_CONTAINER_ID: 'a'.repeat(64), NETWORK_MODE: 'bridge' },
    execFn: (cmd, argv) => {
      if (cmd === 'docker' && argv[0] === 'inspect' && argv[2] === '{{.Id}}') {
        return { status: 0, stdout: 'a'.repeat(64) + '\n', stderr: '', error: null }
      }
      if (cmd === 'docker' && argv[0] === 'ps' && argv.includes('label=com.hermes-p2p.role=keyholder')) {
        if (argv.includes('{{.ID}}')) return { status: 0, stdout: 'kh123456\n', stderr: '', error: null }
        return { status: 0, stdout: 'restarting\n', stderr: '', error: null }
      }
      if (cmd === 'docker' && argv[0] === 'inspect' && argv[2] === '{{.State.ExitCode}}') {
        return { status: 0, stdout: '78\n', stderr: '', error: null }
      }
      return { status: 0, stdout: 'running\n', stderr: '', error: null }
    }
  })
  assert.equal(docCheck.status, 'FAIL')
  assert.equal(docCheck.details.keyholder_exit_status, 78)
  assert.match(docCheck.summary, /exit 78.*interrupted restore journal/)
  assert.match(docCheck.hint, /restore --rollback/)

  // 3. execBounded unescapable timeout: kills entire setsid process group even when grandchild traps TERM and holds stdout open!
  const tmp = mkTempDir('p2p-doc-timeout-')
  try {
    const childPidFile = path.join(tmp, 'grandchild.pid')
    const setsidBin = fs.existsSync('/usr/bin/setsid') ? '/usr/bin/setsid' : 'setsid'
    const t0 = Date.now()
    const res = execBounded(setsidBin, [
      '-w', '/bin/sh', '-c',
      `sh -c 'trap "" TERM; echo $$ > "$1"; sleep 30' _ ${JSON.stringify(childPidFile)} & echo STARTED; sleep 30`
    ], { timeoutMs: 800 })
    const elapsed = Date.now() - t0
    assert.ok(elapsed < 4000, `execBounded must not hang on leaked grandchild stdout (elapsed=${elapsed}ms)`)
    assert.equal(res.error, 'ETIMEDOUT')
    const gpid = Number(fs.readFileSync(childPidFile, 'utf8').trim())
    assert.ok(Number.isInteger(gpid) && gpid > 1)
    // SIGKILL delivery is asynchronous, and in containers whose PID 1 does not reap
    // orphans the killed grandchild lingers as a zombie: poll briefly and count a
    // zombie (state Z/X in /proc/<pid>/stat) as dead.
    const isAlive = (pid) => {
      try { process.kill(pid, 0) } catch (e) { if (e.code === 'ESRCH') return false; throw e }
      try {
        const st = fs.readFileSync(`/proc/${pid}/stat`, 'utf8')
        const state = st.slice(st.lastIndexOf(')') + 2, st.lastIndexOf(')') + 3)
        if (state === 'Z' || state === 'X') return false
      } catch { return false }
      return true
    }
    let alive = isAlive(gpid)
    for (let i = 0; alive && i < 40; i++) {
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 50)
      alive = isAlive(gpid)
    }
    assert.equal(alive, false, `grandchild pid ${gpid} must be SIGKILLed when setsid process group times out`)
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})

test('doctor exit-78 refresh (agy 3): refreshes p2p.install after rollback and roll-forward for systemd, Docker, and mergeDoctorReports', async () => {
  const tmp = mkTempDir('p2p-doc-exit78-refresh-')
  try {
    const stateDir = path.join(tmp, 'state')
    const cfgDir = path.join(tmp, 'etc')
    fs.mkdirSync(cfgDir, { mode: 0o755 })
    createOrReadKey(stateDir)
    pairDevice(stateDir, 'aa'.repeat(32), 'dev1')
    const bkFile = path.join(tmp, 'bk.tar')
    createStateBackup(stateDir, bkFile, { instanceName: 'prod' })

    const sysExit78Exec = (cmd, argv) => {
      if (cmd === 'systemctl' && argv[0] === 'is-active' && argv[1] === 'hermes-p2p@prod.service') {
        return { status: 3, stdout: 'failed\n', stderr: '', error: null }
      }
      if (cmd === 'systemctl' && argv[0] === 'show' && argv[1] === 'hermes-p2p@prod.service') {
        return { status: 0, stdout: '78\n', stderr: '', error: null }
      }
      return { status: 0, stdout: 'active\n', stderr: '', error: null }
    }
    const dockerExit78Exec = (cmd, argv) => {
      if (cmd === 'docker' && argv[0] === 'inspect' && argv[2] === '{{.Id}}') {
        return { status: 0, stdout: 'a'.repeat(64) + '\n', stderr: '', error: null }
      }
      if (cmd === 'docker' && argv[0] === 'ps' && argv.includes('label=com.hermes-p2p.role=keyholder')) {
        if (argv.includes('{{.ID}}')) return { status: 0, stdout: 'kh123456\n', stderr: '', error: null }
        return { status: 0, stdout: 'exited\n', stderr: '', error: null }
      }
      if (cmd === 'docker' && argv[0] === 'inspect' && argv[2] === '{{.State.ExitCode}}') {
        return { status: 0, stdout: '78\n', stderr: '', error: null }
      }
      return { status: 0, stdout: 'running\n', stderr: '', error: null }
    }

    // 1. Trigger interrupted restore leaving .restore.journal
    assert.throws(() => {
      restoreStateBackup(stateDir, bkFile, {
        force: true,
        onStage: (s) => { if (s === 'after_journal') throw new Error('stop at journal') }
      })
    }, /stop at journal/)

    // Before rollback: BOTH systemd and Docker report FAIL with "interrupted restore journal present"
    const sysBefore = await runDoctor({
      instanceName: 'prod',
      stateDir,
      configDir: cfgDir,
      instanceCfg: { MODE: 'systemd', GATEWAY_USER: 'hermes' },
      noNet: true,
      isContainer: false,
      env: cleanTestEnv(),
      execFn: sysExit78Exec
    })
    assert.equal(byId(sysBefore, 'p2p.state').status, 'FAIL')
    assert.equal(byId(sysBefore, 'p2p.install').status, 'FAIL')
    assert.match(byId(sysBefore, 'p2p.install').summary, /exit 78: interrupted restore journal present/)
    assert.match(byId(sysBefore, 'p2p.install').hint, /restore --rollback/)

    const docBefore = await runDoctor({
      instanceName: 'prod',
      stateDir,
      configDir: cfgDir,
      instanceCfg: { MODE: 'docker', TARGET_CONTAINER_NAME: 'hermes', TARGET_CONTAINER_ID: 'a'.repeat(64), NETWORK_MODE: 'bridge' },
      noNet: true,
      isContainer: false,
      env: cleanTestEnv(),
      execFn: dockerExit78Exec
    })
    assert.equal(byId(docBefore, 'p2p.state').status, 'FAIL')
    assert.equal(byId(docBefore, 'p2p.install').status, 'FAIL')
    assert.match(byId(docBefore, 'p2p.install').summary, /exit 78: interrupted restore journal present/)

    // 2. Rollback clears .restore.journal (unit/container still reports exit 78 until started!)
    rollbackStateRestore(stateDir)

    const sysAfterRb = await runDoctor({
      instanceName: 'prod',
      stateDir,
      configDir: cfgDir,
      instanceCfg: { MODE: 'systemd', GATEWAY_USER: 'hermes' },
      noNet: true,
      isContainer: false,
      env: cleanTestEnv(),
      execFn: sysExit78Exec
    })
    assert.equal(byId(sysAfterRb, 'p2p.state').status, 'OK')
    assert.equal(byId(sysAfterRb, 'p2p.state').details.restore_journal_present, false)
    assert.equal(byId(sysAfterRb, 'p2p.install').status, 'WARN')
    assert.equal(byId(sysAfterRb, 'p2p.install').details.keyholder_exit_resolved, true)
    assert.match(byId(sysAfterRb, 'p2p.install').summary, /last exited 78.*resolved/)
    assert.ok(!byId(sysAfterRb, 'p2p.install').summary.includes('present'), 'must not claim journal is present after rollback')
    assert.match(byId(sysAfterRb, 'p2p.install').hint, /systemctl start hermes-p2p@prod\.service/)

    const docAfterRb = await runDoctor({
      instanceName: 'prod',
      stateDir,
      configDir: cfgDir,
      instanceCfg: { MODE: 'docker', TARGET_CONTAINER_NAME: 'hermes', TARGET_CONTAINER_ID: 'a'.repeat(64), NETWORK_MODE: 'bridge' },
      noNet: true,
      isContainer: false,
      env: cleanTestEnv(),
      execFn: dockerExit78Exec
    })
    assert.equal(byId(docAfterRb, 'p2p.state').status, 'OK')
    assert.equal(byId(docAfterRb, 'p2p.install').status, 'WARN')
    assert.equal(byId(docAfterRb, 'p2p.install').details.keyholder_exit_resolved, true)
    assert.match(byId(docAfterRb, 'p2p.install').summary, /last exited 78.*resolved/)
    assert.ok(!byId(docAfterRb, 'p2p.install').summary.includes('present'))
    assert.match(byId(docAfterRb, 'p2p.install').hint, /hermes-p2p --instance prod start/)

    // 3. Roll-forward clearing .restore.journal also refreshes the exit-78 message!
    assert.throws(() => {
      restoreStateBackup(stateDir, bkFile, {
        force: true,
        onStage: (s) => { if (s === 'after_journal') throw new Error('stop for roll-forward') }
      })
    }, /stop for roll-forward/)
    restoreStateBackup(stateDir, bkFile, { force: true })

    const sysAfterFwd = await runDoctor({
      instanceName: 'prod',
      stateDir,
      configDir: cfgDir,
      instanceCfg: { MODE: 'systemd', GATEWAY_USER: 'hermes' },
      noNet: true,
      isContainer: false,
      env: cleanTestEnv(),
      execFn: sysExit78Exec
    })
    assert.equal(byId(sysAfterFwd, 'p2p.state').status, 'OK')
    assert.equal(byId(sysAfterFwd, 'p2p.install').status, 'WARN')
    assert.match(byId(sysAfterFwd, 'p2p.install').summary, /last exited 78.*resolved/)
    assert.ok(!byId(sysAfterFwd, 'p2p.install').summary.includes('present'))

    // 4. mergeDoctorReports ALSO refreshes an unrefreshed hostCheck when keyholderReport confirms journal is absent!
    const rawHostSys = checkHostInstall({
      instanceName: 'prod',
      instanceCfg: { MODE: 'systemd', GATEWAY_USER: 'hermes' },
      execFn: sysExit78Exec
    })
    assert.equal(rawHostSys.status, 'FAIL')
    const mergedSys = mergeDoctorReports({
      instanceName: 'prod',
      hostCheck: rawHostSys,
      keyholderReport: {
        checks: [
          { id: 'p2p.install', group: 'host', status: 'SKIP', summary: 'skipped', hint: '', details: {} },
          { id: 'p2p.state', group: 'key-holder', status: 'OK', summary: 'ok', hint: '', details: { restore_journal_present: false } }
        ]
      }
    })
    assert.equal(mergedSys.ok, true)
    assert.equal(byId(mergedSys, 'p2p.install').status, 'WARN')
    assert.match(byId(mergedSys, 'p2p.install').summary, /last exited 78.*resolved/)
    assert.ok(!byId(mergedSys, 'p2p.install').summary.includes('present'))
    assert.match(byId(mergedSys, 'p2p.install').hint, /systemctl start hermes-p2p@prod\.service/)
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})
