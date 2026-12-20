import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import net from 'node:net'
import path from 'node:path'
import crypto from 'node:crypto'
import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { cleanTestEnv, mkTempDir } from './helpers.mjs'

const HERE = path.dirname(fileURLToPath(import.meta.url))
const REPO = path.resolve(HERE, '..')
const INSTALL_SH = path.join(REPO, 'install.sh')
const UNIT_KH = path.join(REPO, 'deploy', 'systemd', 'hermes-p2p@.service')
const UNIT_TK = path.join(REPO, 'deploy', 'systemd', 'hermes-p2p-ticketer@.service')
const TMPFILES_TMPL = path.join(REPO, 'deploy', 'systemd', 'hermes-p2p.tmpfiles.conf')

function testPath (prefixDir) {
  return `${prefixDir}:${process.env.PATH || '/usr/local/bin:/usr/bin:/bin'}`
}

function makeTestReleaseTarball (dir, version, arch, { smokeFail = false, evilSymlink = false, installSh = INSTALL_SH } = {}) {
  const stage = path.join(dir, `stage-${version}-${evilSymlink ? 'evil' : 'ok'}`)
  fs.mkdirSync(path.join(stage, 'src'), { recursive: true })
  fs.mkdirSync(path.join(stage, 'bin'), { recursive: true })
  fs.mkdirSync(path.join(stage, 'libexec'), { recursive: true })
  fs.mkdirSync(path.join(stage, 'deploy', 'systemd'), { recursive: true })
  fs.mkdirSync(path.join(stage, 'node', 'bin'), { recursive: true })

  fs.copyFileSync(path.join(REPO, 'package.json'), path.join(stage, 'package.json'))
  fs.copyFileSync(path.join(REPO, 'src', 'state.mjs'), path.join(stage, 'src', 'state.mjs'))
  fs.copyFileSync(path.join(REPO, 'src', 'pairing-link.mjs'), path.join(stage, 'src', 'pairing-link.mjs'))
  fs.copyFileSync(path.join(REPO, 'src', 'qrcodegen.mjs'), path.join(stage, 'src', 'qrcodegen.mjs'))
  fs.copyFileSync(path.join(REPO, 'src', 'qr-render.mjs'), path.join(stage, 'src', 'qr-render.mjs'))
  fs.copyFileSync(path.join(REPO, 'src', 'cli.mjs'), path.join(stage, 'src', 'cli.mjs'))
  fs.copyFileSync(path.join(REPO, 'src', 'doctor.mjs'), path.join(stage, 'src', 'doctor.mjs'))
  fs.copyFileSync(path.join(REPO, 'src', 'ticket-relay.mjs'), path.join(stage, 'src', 'ticket-relay.mjs'))
  fs.copyFileSync(path.join(REPO, 'bin', 'hermes-p2p'), path.join(stage, 'bin', 'hermes-p2p'))
  fs.chmodSync(path.join(stage, 'bin', 'hermes-p2p'), 0o755)
  fs.copyFileSync(installSh, path.join(stage, 'libexec', 'install.sh'))
  fs.chmodSync(path.join(stage, 'libexec', 'install.sh'), 0o755)
  fs.copyFileSync(UNIT_KH, path.join(stage, 'deploy', 'systemd', 'hermes-p2p@.service'))
  fs.copyFileSync(UNIT_TK, path.join(stage, 'deploy', 'systemd', 'hermes-p2p-ticketer@.service'))

  fs.writeFileSync(
    path.join(stage, 'src', 'server.mjs'),
    smokeFail
      ? 'console.error("simulated smoke failure"); process.exit(1)\n'
      : 'if (process.argv.includes("--smoke-test")) { console.log("p2p-sidecar smoke-test ok"); process.exit(0) }\n',
    { mode: 0o755 }
  )
  fs.writeFileSync(
    path.join(stage, 'node', 'bin', 'node'),
    `#!/bin/sh\nexec "${process.execPath}" "$@"\n`,
    { mode: 0o755 }
  )
  fs.chmodSync(path.join(stage, 'node', 'bin', 'node'), 0o755)

  if (evilSymlink) {
    fs.symlinkSync('/etc/passwd', path.join(stage, 'evil-link'))
  }

  const tarName = `hermes-p2p-v${version}-linux-${arch}.tar.gz`
  const tarPath = path.join(dir, tarName)
  const r = spawnSync('tar', ['--owner=0', '--group=0', '--numeric-owner', '-czf', tarPath, '-C', stage, '.'], { encoding: 'utf8' })
  assert.equal(r.status, 0, r.stderr)
  const sha = crypto.createHash('sha256').update(fs.readFileSync(tarPath)).digest('hex')
  const sumsPath = path.join(dir, `SHA256SUMS-${version}-${evilSymlink ? 'evil' : 'ok'}`)
  fs.writeFileSync(sumsPath, `${sha}  ${tarName}\n`)
  return { tarPath, tarName, sumsPath, sha }
}

function makeFakeVpsEnv (tmp, { users = {}, groups = {}, linger = 'yes', curlMap = {} } = {}) {
  const stubBin = path.join(tmp, 'stub-bin')
  const fakeRoot = path.join(tmp, 'root')
  const stateJson = path.join(tmp, 'vps-stub-state.json')
  const callLog = path.join(tmp, 'vps-calls.jsonl')

  fs.mkdirSync(stubBin, { recursive: true })
  fs.mkdirSync(path.join(fakeRoot, 'run', 'systemd', 'system'), { recursive: true })
  fs.mkdirSync(path.join(fakeRoot, 'etc', 'systemd', 'system'), { recursive: true })
  fs.mkdirSync(path.join(fakeRoot, 'etc', 'tmpfiles.d'), { recursive: true })
  fs.mkdirSync(path.join(fakeRoot, 'home'), { recursive: true })

  fs.writeFileSync(stateJson, JSON.stringify({
    users: { root: { uid: 0, home: '/root' }, ...users },
    groups: { root: { gid: 0, members: [] }, ...groups },
    units: {},
    linger,
    curlMap
  }, null, 2))

  function writeStub (name, body) {
    const p = path.join(stubBin, name)
    fs.writeFileSync(p, body, { mode: 0o755 })
    fs.chmodSync(p, 0o755)
    return p
  }

  writeStub('systemctl', `#!/usr/bin/env node
import fs from 'node:fs'
const args = process.argv.slice(2)
fs.appendFileSync(${JSON.stringify(callLog)}, JSON.stringify(['systemctl', ...args]) + '\\n')
const st = JSON.parse(fs.readFileSync(${JSON.stringify(stateJson)}, 'utf8'))
st.units = st.units || {}
const cmd = args[0]
if (cmd === 'show') {
  const unit = args[1]
  const ufile = ${JSON.stringify(path.join(fakeRoot, 'etc', 'systemd', 'system'))} + '/' + unit
  if (fs.existsSync(ufile)) {
    const txt = fs.readFileSync(ufile, 'utf8')
    const m = /^User=(.+)$/m.exec(txt)
    if (args.includes('User')) console.log(m ? m[1].trim() : 'root')
  }
  process.exit(0)
}
if (cmd === 'enable') {
  const now = args.includes('--now')
  for (const u of args.slice(1).filter(a => !a.startsWith('-'))) {
    st.units[u] = { ...(st.units[u] || {}), enabled: true, active: now ? true : Boolean(st.units[u]?.active) }
  }
  fs.writeFileSync(${JSON.stringify(stateJson)}, JSON.stringify(st, null, 2))
  process.exit(0)
}
if (cmd === 'start' || cmd === 'restart') {
  for (const u of args.slice(1).filter(a => !a.startsWith('-'))) {
    st.units[u] = { ...(st.units[u] || {}), active: true }
  }
  fs.writeFileSync(${JSON.stringify(stateJson)}, JSON.stringify(st, null, 2))
  process.exit(0)
}
if (cmd === 'stop') {
  if (st.failStop) { console.error('Failed to stop unit: permission denied'); process.exit(1) }
  if (!st.stayActiveAfterStop) {
    for (const u of args.slice(1).filter(a => !a.startsWith('-'))) {
      st.units[u] = { ...(st.units[u] || {}), active: false }
    }
    fs.writeFileSync(${JSON.stringify(stateJson)}, JSON.stringify(st, null, 2))
  }
  process.exit(0)
}
if (cmd === 'disable') {
  if (st.failDisable) { console.error('Failed to disable unit: bus error'); process.exit(1) }
  const now = args.includes('--now')
  for (const u of args.slice(1).filter(a => !a.startsWith('-'))) {
    st.units[u] = { ...(st.units[u] || {}), enabled: false, active: now ? false : Boolean(st.units[u]?.active) }
  }
  fs.writeFileSync(${JSON.stringify(stateJson)}, JSON.stringify(st, null, 2))
  process.exit(0)
}
if (cmd === 'is-active') {
  if (st.unknownIsActive) { console.log('unknown'); process.exit(1) }
  const u = args[1]
  if (st.units[u]?.active) { console.log('active'); process.exit(0) }
  console.log('inactive'); process.exit(3)
}
if (cmd === 'is-enabled') {
  if (st.emptyIsEnabledRc !== undefined && st.emptyIsEnabledRc !== null) {
    process.exit(Number(st.emptyIsEnabledRc))
  }
  const u = args[1]
  if (st.units[u]?.enabled) { console.log('enabled'); process.exit(0) }
  console.log('disabled'); process.exit(1)
}
process.exit(0)
`)

  writeStub('systemd-tmpfiles', `#!/usr/bin/env node
import fs from 'node:fs'
fs.appendFileSync(${JSON.stringify(callLog)}, JSON.stringify(['systemd-tmpfiles', ...process.argv.slice(2)]) + '\\n')
process.exit(0)
`)

  writeStub('getent', `#!/usr/bin/env node
import fs from 'node:fs'
const st = JSON.parse(fs.readFileSync(${JSON.stringify(stateJson)}, 'utf8'))
const [db, key] = process.argv.slice(2)
if (db === 'passwd') {
  let u = st.users[key]
  let name = key
  if (!u) {
    for (const [k, v] of Object.entries(st.users)) {
      if (String(v.uid) === String(key)) { u = v; name = k; break }
    }
  }
  if (!u) process.exit(2)
  console.log(\`\${name}:x:\${u.uid}:\${u.uid}::\${u.home}:/bin/sh\`)
  process.exit(0)
}
if (db === 'group') {
  const g = st.groups[key]
  if (!g) process.exit(2)
  console.log(\`\${key}:x:\${g.gid}:\${(g.members || []).join(',')}\`)
  process.exit(0)
}
process.exit(2)
`)

  writeStub('groupadd', `#!/usr/bin/env node
import fs from 'node:fs'
const args = process.argv.slice(2)
fs.appendFileSync(${JSON.stringify(callLog)}, JSON.stringify(['groupadd', ...args]) + '\\n')
const name = args[args.length - 1]
const st = JSON.parse(fs.readFileSync(${JSON.stringify(stateJson)}, 'utf8'))
st.groups[name] = { gid: 900 + Object.keys(st.groups).length, members: [] }
fs.writeFileSync(${JSON.stringify(stateJson)}, JSON.stringify(st, null, 2))
process.exit(0)
`)

  writeStub('groupdel', `#!/usr/bin/env node
import fs from 'node:fs'
const args = process.argv.slice(2)
fs.appendFileSync(${JSON.stringify(callLog)}, JSON.stringify(['groupdel', ...args]) + '\\n')
const name = args[args.length - 1]
const st = JSON.parse(fs.readFileSync(${JSON.stringify(stateJson)}, 'utf8'))
delete st.groups[name]
fs.writeFileSync(${JSON.stringify(stateJson)}, JSON.stringify(st, null, 2))
process.exit(0)
`)

  writeStub('useradd', `#!/usr/bin/env node
import fs from 'node:fs'
const args = process.argv.slice(2)
fs.appendFileSync(${JSON.stringify(callLog)}, JSON.stringify(['useradd', ...args]) + '\\n')
const name = args[args.length - 1]
const st = JSON.parse(fs.readFileSync(${JSON.stringify(stateJson)}, 'utf8'))
st.users[name] = { uid: 900 + Object.keys(st.users).length, home: '/nonexistent' }
fs.writeFileSync(${JSON.stringify(stateJson)}, JSON.stringify(st, null, 2))
process.exit(0)
`)

  writeStub('userdel', `#!/usr/bin/env node
import fs from 'node:fs'
const args = process.argv.slice(2)
fs.appendFileSync(${JSON.stringify(callLog)}, JSON.stringify(['userdel', ...args]) + '\\n')
const name = args[args.length - 1]
const st = JSON.parse(fs.readFileSync(${JSON.stringify(stateJson)}, 'utf8'))
delete st.users[name]
fs.writeFileSync(${JSON.stringify(stateJson)}, JSON.stringify(st, null, 2))
process.exit(0)
`)

  writeStub('loginctl', `#!/usr/bin/env node
import fs from 'node:fs'
const st = JSON.parse(fs.readFileSync(${JSON.stringify(stateJson)}, 'utf8'))
fs.appendFileSync(${JSON.stringify(callLog)}, JSON.stringify(['loginctl', ...process.argv.slice(2)]) + '\\n')
console.log(st.linger)
process.exit(0)
`)

  const runuserPath = writeStub('runuser', `#!/usr/bin/env node
import fs from 'node:fs'
import { spawnSync } from 'node:child_process'
const args = process.argv.slice(2)
fs.appendFileSync(${JSON.stringify(callLog)}, JSON.stringify(['runuser', ...args]) + '\\n')
const dashIdx = args.indexOf('--')
if (dashIdx < 0 || dashIdx + 1 >= args.length) process.exit(2)
const cmd = args[dashIdx + 1]
const rest = args.slice(dashIdx + 2)
const r = spawnSync(cmd, rest, { stdio: 'inherit' })
process.exit(r.status ?? 1)
`)

  writeStub('curl', `#!/usr/bin/env node
import fs from 'node:fs'
const args = process.argv.slice(2)
fs.appendFileSync(${JSON.stringify(callLog)}, JSON.stringify(['curl', ...args]) + '\\n')
// Enforce --proto '=https' --tlsv1.2
if (!args.includes('--proto') || !args.includes('--tlsv1.2')) {
  console.error('curl missing --proto/--tlsv1.2'); process.exit(99)
}
const st = JSON.parse(fs.readFileSync(${JSON.stringify(stateJson)}, 'utf8'))
const oIdx = args.indexOf('-o')
const outFile = oIdx >= 0 ? args[oIdx + 1] : null
const url = args.find(a => a.startsWith('http://') || a.startsWith('https://')) || args[args.length - 1]
const base = url.split('/').pop()
const src = st.curlMap[url] || st.curlMap[base]
if (!src || !outFile) { console.error('curl stub 404: ' + url); process.exit(22) }
fs.copyFileSync(src, outFile)
process.exit(0)
`)

  const fakeHermes = writeStub('hermes', `#!/bin/sh
if [ "$1" = "gateway" ] && [ "$2" = "tickets" ] && [ "$3" = "--probe" ]; then
  printf '{"protocol":1,"purposes":["native-http","native-profile-create","native-profile-registry","interactive"],"windows_service_session":false}\\n'
  exit 0
fi
exit 1
`)

  return { stubBin, fakeRoot, stateJson, callLog, runuserPath, fakeHermes }
}

test('systemd template units enforce D10 hardening invariants (no EnvironmentFile on key holder, ReadOnlyPaths=-, ticketer UMask=0077)', () => {
  const kh = fs.readFileSync(UNIT_KH, 'utf8')
  const tk = fs.readFileSync(UNIT_TK, 'utf8')
  const tf = fs.readFileSync(TMPFILES_TMPL, 'utf8')

  assert.match(kh, /^User=hermes-p2p-%i$/m)
  assert.match(kh, /^Group=hermes-p2p-%i$/m)
  assert.match(kh, /^SupplementaryGroups=hermes-p2p-ipc-%i$/m)
  assert.ok(!/^EnvironmentFile=/m.test(kh), 'key-holder unit must NOT load full EnvironmentFile with HERMES_HOME/HERMES_BIN')
  assert.match(kh, /^ProtectSystem=strict$/m)
  assert.match(kh, /^ProtectHome=yes$/m)
  assert.match(kh, /^PrivateTmp=yes$/m)
  assert.match(kh, /^PrivateDevices=yes$/m)
  assert.match(kh, /^NoNewPrivileges=yes$/m)
  assert.match(kh, /^CapabilityBoundingSet=$/m)
  assert.match(kh, /^UMask=0077$/m)
  assert.match(kh, /^RestrictAddressFamilies=.*AF_NETLINK/m)
  assert.match(kh, /^ReadWritePaths=\/var\/lib\/hermes-p2p\/%i$/m)
  assert.match(kh, /^ReadOnlyPaths=-\/run\/hermes-p2p\/%i$/m)
  // proxy.sock lives in a private runtime dir: PrivateTmp is age-cleaned under a long-running unit.
  assert.match(kh, /^RuntimeDirectory=hermes-p2p-proxy-%i$/m)
  assert.match(kh, /^RuntimeDirectoryMode=0700$/m)
  assert.match(kh, /^MemoryMax=256M$/m)
  assert.match(kh, /^RestartPreventExitStatus=78$/m)
  assert.ok(!/^MemoryDenyWriteExecute=/m.test(kh))

  assert.match(tk, /--socket-mode 0660/)
  assert.match(tk, /^NoNewPrivileges=yes$/m)
  assert.match(tk, /^UMask=0077$/m)
  assert.match(tk, /^RestrictAddressFamilies=AF_UNIX$/m)
  assert.ok(!/^EnvironmentFile=/m.test(tk), 'ticketer unit must NOT use EnvironmentFile= which overrides escaped drop-in Environment=')
  assert.ok(!/^PrivateTmp=/m.test(tk))
  assert.ok(!/^ProtectHome=/m.test(tk))
  assert.ok(!/^SupplementaryGroups=/m.test(tk))

  assert.match(tf, /^d \/run\/hermes-p2p 0755 root root -$/m)
})

test('VPS fake-root install on STOCK Hermes (quoted ExecStart + running /proc dedup + live AF_UNIX connect + launcher upgrade/rollback/reconcile/uninstall)', async () => {
  const tmp = mkTempDir('p2p-vps-ok-')
  let sockSrv = null
  try {
    const rel1 = makeTestReleaseTarball(tmp, '1.0.0-rc.1', 'amd64')
    const rel2 = makeTestReleaseTarball(tmp, '1.0.0-rc.2', 'amd64')
    const gwHome = path.join(tmp, 'alice-home')
    const hermesHome = path.join(gwHome, '.hermes')
    fs.mkdirSync(hermesHome, { recursive: true, mode: 0o700 })

    // Create a REAL listening Unix socket at hermesHome/gateway.sock
    const liveSockPath = path.join(hermesHome, 'gateway.sock')
    sockSrv = net.createServer(s => s.end())
    await new Promise(r => sockSrv.listen(liveSockPath, r))

    const vps = makeFakeVpsEnv(tmp, {
      users: { alice: { uid: 1001, home: gwHome } },
      linger: 'no',
      curlMap: {
        [rel1.tarName]: rel1.tarPath,
        [rel2.tarName]: rel2.tarPath,
        SHA256SUMS: rel1.sumsPath
      }
    })

    // Seed a REAL stock Hermes quoted --user systemd unit
    const userUnitDir = path.join(vps.fakeRoot, 'home', 'alice', '.config', 'systemd', 'user')
    fs.mkdirSync(userUnitDir, { recursive: true })
    fs.writeFileSync(
      path.join(userUnitDir, 'hermes-gateway.service'),
      `[Service]\nEnvironment="HERMES_HOME=${hermesHome}"\nExecStart="${vps.fakeHermes}" "gateway" "run"\n`
    )

    // ALSO seed a running /proc/<pid> for the SAME gateway (python3 -m hermes_cli.main gateway run)!
    // Installer MUST deduplicate unit + process into 1 candidate (NOT fail with exit 2!).
    const fakeProc = path.join(tmp, 'proc')
    fs.mkdirSync(path.join(fakeProc, '5555'), { recursive: true })
    fs.writeFileSync(path.join(fakeProc, '5555', 'cmdline'), `${path.join(vps.stubBin, 'python3')}\0-m\0hermes_cli.main\0gateway\0run\0`)
    fs.writeFileSync(path.join(fakeProc, '5555', 'status'), 'Name:\tpython3\nUid:\t1001\t1001\t1001\t1001\n')
    fs.writeFileSync(path.join(fakeProc, '5555', 'environ'), `HERMES_HOME=${hermesHome}\0`)

    // ALSO seed a malicious local user attempting newline/'|' candidate injection!
    fs.mkdirSync(path.join(fakeProc, '6666'), { recursive: true })
    fs.writeFileSync(path.join(fakeProc, '6666', 'cmdline'), `/bin/sleep\0hermes gateway run\nmanual|alice|${hermesHome}|/tmp/evil|\0`)
    fs.writeFileSync(path.join(fakeProc, '6666', 'status'), 'Name:\tsleep\nUid:\t1001\t1001\t1001\t1001\n')
    fs.writeFileSync(path.join(fakeProc, '6666', 'environ'), '')

    const env = cleanTestEnv({
      PATH: testPath(vps.stubBin),
      HERMES_P2P_TEST_EUID: '0',
      HERMES_P2P_TEST_ARCH: 'x86_64',
      HERMES_P2P_RUNUSER_BIN: vps.runuserPath,
      HERMES_P2P_SKIP_ELF_CHECK: '1',
      HERMES_P2P_PROC_DIR: fakeProc,
      HERMES_P2P_RELEASE_BASE_URL: 'https://releases.example.invalid'
    })

    // 1. Install succeeds cleanly with --yes despite quoted ExecStart + running /proc + forged /proc entry!
    const r1 = spawnSync('sh', [
      INSTALL_SH, '--mode', 'systemd', '--instance', 'inst1', '--version', '1.0.0-rc.1',
      '--root', vps.fakeRoot, '--yes'
    ], { encoding: 'utf8', env })
    assert.equal(r1.status, 0, r1.stdout + r1.stderr)
    assert.match(r1.stderr, /linger is disabled for --user gateway 'alice'/)
    assert.ok(!r1.stderr.includes('not accepting connections'), 'live listening Unix socket must pass real connect() check')

    // Verify curl fetched the single-source /v<VER>/downloads/ URL
    const calls1 = fs.readFileSync(vps.callLog, 'utf8')
    assert.ok(calls1.includes(`https://releases.example.invalid/v1.0.0-rc.1/downloads/${rel1.tarName}`))

    // Verify InaccessiblePaths=-"..." drop-in and ticketer drop-in
    const khDropin = fs.readFileSync(path.join(vps.fakeRoot, 'etc', 'systemd', 'system', 'hermes-p2p@inst1.service.d', 'override.conf'), 'utf8')
    assert.match(khDropin, new RegExp(`^InaccessiblePaths=-"${hermesHome.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}"$`, 'm'))

    const stateDir1 = path.join(vps.fakeRoot, 'var', 'lib', 'hermes-p2p', 'inst1')
    const seedBefore = fs.readFileSync(path.join(stateDir1, 'server.seed'), 'utf8')

    // 2. Installed launcher `bin/hermes-p2p` dispatches REAL upgrade, rollback, reconcile, and uninstall!
    const installedBin = path.join(vps.fakeRoot, 'usr', 'local', 'bin', 'hermes-p2p')
    const rUpg = spawnSync(installedBin, [
      '--instance', 'inst1', 'upgrade', '--version', '1.0.0-rc.2',
      '--tarball', rel2.tarPath, '--sha256sums', rel2.sumsPath, '--root', vps.fakeRoot, '--yes'
    ], { encoding: 'utf8', env })
    assert.equal(rUpg.status, 0, rUpg.stdout + rUpg.stderr)
    assert.ok(fs.readlinkSync(path.join(vps.fakeRoot, 'opt', 'hermes-p2p', 'current')).endsWith('/releases/1.0.0-rc.2'))
    assert.ok(fs.readlinkSync(path.join(vps.fakeRoot, 'opt', 'hermes-p2p', 'previous')).endsWith('/releases/1.0.0-rc.1'))
    assert.equal(fs.readFileSync(path.join(stateDir1, 'server.seed'), 'utf8'), seedBefore)

    // Rollback atomically switches back to 1.0.0-rc.1!
    const rRoll = spawnSync(installedBin, [
      '--instance', 'inst1', 'rollback', '--root', vps.fakeRoot
    ], { encoding: 'utf8', env })
    assert.equal(rRoll.status, 0, rRoll.stdout + rRoll.stderr)
    assert.ok(fs.readlinkSync(path.join(vps.fakeRoot, 'opt', 'hermes-p2p', 'current')).endsWith('/releases/1.0.0-rc.1'))

    // Reconcile refreshes units/drop-ins/tmpfiles and restarts!
    const rRec = spawnSync(installedBin, [
      '--instance', 'inst1', 'reconcile', '--root', vps.fakeRoot
    ], { encoding: 'utf8', env })
    assert.equal(rRec.status, 0, rRec.stdout + rRec.stderr)
    assert.match(rRec.stderr, /Reconciled systemd units/)

    // Uninstall --purge-state WITHOUT --confirm-instance MUST fail BEFORE disabling units!
    fs.writeFileSync(vps.callLog, '')
    const rUnBadPurge = spawnSync(installedBin, [
      '--instance', 'inst1', 'uninstall', '--purge-state', '--root', vps.fakeRoot, '--yes'
    ], { encoding: 'utf8', env })
    assert.equal(rUnBadPurge.status, 2)
    assert.ok(!fs.readFileSync(vps.callLog, 'utf8').includes('"disable"'), 'must NOT disable units before purge confirmation')
    assert.ok(fs.existsSync(path.join(stateDir1, 'server.seed')))

    // Uninstall --purge-state WITH --confirm-instance inst1 deletes state AND removes OS user & IPC group!
    const rUnPurge = spawnSync(installedBin, [
      '--instance', 'inst1', 'uninstall', '--purge-state', '--confirm-instance', 'inst1', '--root', vps.fakeRoot, '--yes'
    ], { encoding: 'utf8', env })
    assert.equal(rUnPurge.status, 0, rUnPurge.stderr)
    assert.equal(fs.existsSync(stateDir1), false)
    const stAfterPurge = JSON.parse(fs.readFileSync(vps.stateJson, 'utf8'))
    assert.equal(stAfterPurge.users['hermes-p2p-inst1'], undefined, 'key-holder user must be cleaned up on purge')
    assert.equal(stAfterPurge.groups['hermes-p2p-ipc-inst1'], undefined, 'IPC group must be cleaned up on purge')
  } finally {
    if (sockSrv) { try { sockSrv.close() } catch {} }
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})

test('VPS safety gates: stale dead socket fails connect check, python -m proc detection, unsafe symlink tarball rejected, --version validated, custom --prefix honored, root-gateway FAIL', async () => {
  const tmp = mkTempDir('p2p-vps-gates-')
  try {
    const relOk = makeTestReleaseTarball(tmp, '1.0.0-rc.1', 'amd64')
    const relBadSmoke = makeTestReleaseTarball(tmp, '1.0.0-rc.9', 'amd64', { smokeFail: true })
    const relEvilSym = makeTestReleaseTarball(tmp, '1.0.0-rc.8', 'amd64', { evilSymlink: true })
    const gwHome = path.join(tmp, 'bob-home')
    const hermesHome = path.join(gwHome, '.hermes with %space')
    fs.mkdirSync(hermesHome, { recursive: true, mode: 0o700 })

    // Create a STALE dead Unix socket (listen then close server, leaving dead socket file!)
    const deadSock = path.join(hermesHome, 'gateway.sock')
    const tempSrv = net.createServer()
    await new Promise(r => tempSrv.listen(deadSock, r))
    const deadLink = path.join(tmp, 'keep-dead.sock')
    fs.linkSync(deadSock, deadLink)
    await new Promise(r => tempSrv.close(r))
    fs.renameSync(deadLink, deadSock)
    assert.ok(fs.lstatSync(deadSock).isSocket(), 'fixture must have a real stale Unix socket file')

    const vps = makeFakeVpsEnv(tmp, {
      users: { bob: { uid: 1002, home: gwHome }, carol: { uid: 1003, home: path.join(tmp, 'carol') } }
    })

    // Seed a python3 -m hermes_cli.main gateway run process in /proc
    const fakeProc = path.join(tmp, 'proc')
    fs.mkdirSync(path.join(fakeProc, '4242'), { recursive: true })
    fs.writeFileSync(path.join(fakeProc, '4242', 'cmdline'), `${path.join(vps.stubBin, 'python3')}\0-m\0hermes_cli.main\0gateway\0run\0`)
    fs.writeFileSync(path.join(fakeProc, '4242', 'status'), 'Name:\tpython3\nUid:\t1002\t1002\t1002\t1002\n')
    fs.writeFileSync(path.join(fakeProc, '4242', 'environ'), `HERMES_HOME=${hermesHome}\0OPENAI_API_KEY=SUPER_SECRET_PROC_ENV_777\0`)

    const env = cleanTestEnv({
      PATH: testPath(vps.stubBin),
      HERMES_P2P_TEST_EUID: '0',
      HERMES_P2P_TEST_ARCH: 'x86_64',
      HERMES_P2P_RUNUSER_BIN: vps.runuserPath,
      HERMES_P2P_SKIP_ELF_CHECK: '1',
      HERMES_P2P_PROC_DIR: fakeProc
    })

    // 1. Invalid --version (path traversal) -> exit 2
    const rBadVer = spawnSync('sh', [INSTALL_SH, '--mode', 'systemd', '--version', '../../evil', '--root', vps.fakeRoot], { encoding: 'utf8', env })
    assert.equal(rBadVer.status, 2)

    // 2. Root gateway -> FAIL by default
    const rRootFail = spawnSync('sh', [
      INSTALL_SH, '--mode', 'systemd', '--gateway-user', 'root', '--hermes-home', '/root/.hermes',
      '--hermes-bin', vps.fakeHermes, '--tarball', relOk.tarPath, '--sha256sums', relOk.sumsPath,
      '--root', vps.fakeRoot, '--yes'
    ], { encoding: 'utf8', env })
    assert.equal(rRootFail.status, 1)
    assert.match(rRootFail.stderr, /runs as root; refusing install/)

    // 3. Unsafe symlink tarball -> rejected BEFORE extraction!
    const rEvilSym = spawnSync('sh', [
      INSTALL_SH, '--mode', 'systemd', '--version', '1.0.0-rc.8', '--gateway-user', 'bob', '--hermes-home', hermesHome,
      '--hermes-bin', vps.fakeHermes, '--tarball', relEvilSym.tarPath, '--sha256sums', relEvilSym.sumsPath,
      '--root', vps.fakeRoot, '--yes'
    ], { encoding: 'utf8', env })
    assert.equal(rEvilSym.status, 1)
    assert.match(rEvilSym.stderr, /unsafe release archive entry/)

    // 4. Smoke-test failure refuses to flip `current` symlink
    const rBadSmoke = spawnSync('sh', [
      INSTALL_SH, '--mode', 'systemd', '--version', '1.0.0-rc.9', '--gateway-user', 'bob', '--hermes-home', hermesHome,
      '--hermes-bin', vps.fakeHermes, '--tarball', relBadSmoke.tarPath, '--sha256sums', relBadSmoke.sumsPath,
      '--root', vps.fakeRoot, '--yes'
    ], { encoding: 'utf8', env })
    assert.equal(rBadSmoke.status, 1)
    assert.match(rBadSmoke.stderr, /smoke-test FAILED/)

    // 5. Real connect() check catches STALE dead Unix socket (warns not accepting connections!),
    //    python -m hermes_cli detection resolves sibling hermes binary, % and space escaped in drop-in,
    //    custom --prefix rewrites unit ExecStart, and /proc environ secret is NEVER printed!
    const rStale = spawnSync('sh', [
      INSTALL_SH, '--mode', 'systemd', '--instance', 'custom', '--prefix', '/srv/p2p-custom',
      '--tarball', relOk.tarPath, '--sha256sums', relOk.sumsPath, '--root', vps.fakeRoot, '--yes'
    ], { encoding: 'utf8', env })
    assert.equal(rStale.status, 0, rStale.stdout + rStale.stderr)
    assert.match(rStale.stderr, /not accepting connections/, 'stale dead socket must NOT falsely pass connect() check')
    assert.ok(!rStale.stdout.includes('SUPER_SECRET_PROC_ENV_777') && !rStale.stderr.includes('SUPER_SECRET_PROC_ENV_777'))

    const khDropin = fs.readFileSync(path.join(vps.fakeRoot, 'etc', 'systemd', 'system', 'hermes-p2p@custom.service.d', 'override.conf'), 'utf8')
    assert.ok(khDropin.includes('InaccessiblePaths=-"' + hermesHome.replace(/%/g, '%%') + '"'), 'systemd drop-in must quote and escape % -> %%')

    const khUnit = fs.readFileSync(path.join(vps.fakeRoot, 'etc', 'systemd', 'system', 'hermes-p2p@.service'), 'utf8')
    assert.ok(khUnit.includes('/srv/p2p-custom/current/node/bin/node'), 'custom --prefix must be reflected in installed systemd unit')

    // 6. Two distinct gateways with --yes -> exit 2 (refuses to guess!)
    const uSysDir = path.join(vps.fakeRoot, 'etc', 'systemd', 'system')
    fs.writeFileSync(path.join(uSysDir, 'hermes-gateway-carol.service'), `[Service]\nUser=carol\nEnvironment=HERMES_HOME=${tmp}/carol/.hermes\nExecStart="${vps.fakeHermes}" gateway run\n`)
    const rMulti = spawnSync('sh', [
      INSTALL_SH, '--mode', 'systemd', '--dry-run', '--root', vps.fakeRoot, '--yes'
    ], { encoding: 'utf8', env })
    assert.equal(rMulti.status, 2)
    assert.match(rMulti.stderr, /multiple Hermes gateway candidates/)
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})

test('VPS custom --prefix lifecycle (reconcile/upgrade/rollback swap), hardened umask 027, launcher -I -c detection, and no-CTTY TIOCSTI defense', () => {
  // 1. Static grep audit: every runuser call site in install.sh MUST go through run_as_user_no_ctty()!
  const installSrc = fs.readFileSync(INSTALL_SH, 'utf8')
  const runuserLines = installSrc.split('\n').map((l, i) => ({ line: i + 1, text: l }))
    .filter(x => x.text.includes('RUNUSER_BIN') && !x.text.trim().startsWith('#'))
  const helperStart = installSrc.indexOf('run_as_user_no_ctty() {')
  const helperEnd = installSrc.indexOf('\nresolve_persisted_prefix() {', helperStart)
  assert.ok(helperStart > 0 && helperEnd > helperStart, 'run_as_user_no_ctty helper must exist')
  const helperBody = installSrc.slice(helperStart, helperEnd)
  assert.ok(helperBody.includes('"$SETSID_BIN"'), 'run_as_user_no_ctty must use setsid')
  assert.ok(helperBody.includes('</dev/null'), 'run_as_user_no_ctty must redirect stdin from /dev/null')
  assert.ok(helperBody.includes('"$RUNUSER_BIN" -u "$_target_user" -- env -i'), 'run_as_user_no_ctty must use runuser -- env -i')
  for (const hit of runuserLines) {
    const isPreflight = hit.text.includes('RUNUSER_BIN=') || hit.text.includes('[ -z "$RUNUSER_BIN" ]') || hit.text.includes('HERMES_P2P_RUNUSER_BIN')
    const isInHelper = helperBody.includes(hit.text)
    assert.ok(isPreflight || isInHelper, `unexpected direct RUNUSER_BIN use outside run_as_user_no_ctty at install.sh:${hit.line}: ${hit.text}`)
  }

  const tmp = mkTempDir('p2p-vps-r2-')
  try {
    const rel1 = makeTestReleaseTarball(tmp, '1.0.0-rc.1', 'amd64')
    const rel2 = makeTestReleaseTarball(tmp, '1.0.0-rc.2', 'amd64')
    const gwHome = path.join(tmp, 'dana-home')
    const hermesHome = path.join(gwHome, '.hermes')
    const fakeRepo = path.join(tmp, 'hermes-checkout')
    fs.mkdirSync(hermesHome, { recursive: true, mode: 0o700 })
    fs.mkdirSync(path.join(fakeRepo, '.hermes', 'bin'), { recursive: true, mode: 0o755 })

    const vps = makeFakeVpsEnv(tmp, {
      users: { dana: { uid: 1004, home: gwHome } }
    })

    // Gateway binary under repo/.hermes/bin/hermes that ASSERTS IT HAS NO CONTROLLING TERMINAL AND NO TTY FDS!
    const ttyMarker = path.join(tmp, 'tty-check.txt')
    const launcherHermes = path.join(fakeRepo, '.hermes', 'bin', 'hermes')
    fs.writeFileSync(launcherHermes, `#!/bin/sh
if [ "$1" = "gateway" ] && [ "$2" = "tickets" ] && [ "$3" = "--probe" ]; then
  if [ -t 0 ] || [ -t 1 ] || [ -t 2 ]; then
    echo "HAS_TTY_FD" > ${JSON.stringify(ttyMarker)}
    exit 91
  fi
  if (exec </dev/tty) 2>/dev/null; then
    echo "HAS_CTTY" > ${JSON.stringify(ttyMarker)}
    exit 92
  fi
  echo "NO_CTTY_AND_NO_TTY_FDS" > ${JSON.stringify(ttyMarker)}
  printf '{"protocol":1}\\n'
  exit 0
fi
exit 1
`, { mode: 0o755 })
    fs.chmodSync(launcherHermes, 0o755)

    // Seed /proc with upstream _launchers.py `python3 -I -c "... sys.path.insert(0, '<repo>') ... import hermes_bootstrap ..." gateway run`!
    const fakeProc = path.join(tmp, 'proc')
    fs.mkdirSync(path.join(fakeProc, '7777'), { recursive: true })
    const bootstrapCode = `import os, sys, runpy; sys.path.insert(0, '${fakeRepo}'); import hermes_bootstrap; runpy.run_module('hermes_cli.main', run_name='__main__')`
    fs.writeFileSync(
      path.join(fakeProc, '7777', 'cmdline'),
      `/usr/bin/python3\0-I\0-c\0${bootstrapCode}\0gateway\0run\0`
    )
    fs.writeFileSync(path.join(fakeProc, '7777', 'status'), 'Name:\tpython3\nUid:\t1004\t1004\t1004\t1004\n')
    fs.writeFileSync(path.join(fakeProc, '7777', 'environ'), `HERMES_HOME=${hermesHome}\0`)

    const env = cleanTestEnv({
      PATH: testPath(vps.stubBin),
      HERMES_P2P_TEST_EUID: '0',
      HERMES_P2P_TEST_ARCH: 'x86_64',
      HERMES_P2P_RUNUSER_BIN: vps.runuserPath,
      HERMES_P2P_SKIP_ELF_CHECK: '1',
      HERMES_P2P_PROC_DIR: fakeProc
    })

    // 2. Run install.sh INSIDE A REAL PTY (via python3 pty.fork) with hardened `umask 027` AND custom `--prefix /srv/custom`!
    const pyBin = fs.existsSync('/usr/bin/python3') ? '/usr/bin/python3' : 'python3'
    const ptyRunner = `
import os, pty, sys
pid, fd = pty.fork()
if pid == 0:
    os.umask(0o027)
    os.execvp("sh", ["sh"] + sys.argv[1:])
out = bytearray()
while True:
    try:
        chunk = os.read(fd, 4096)
        if not chunk: break
        out.extend(chunk)
    except OSError:
        break
_, status = os.waitpid(pid, 0)
os.close(fd)
sys.stdout.buffer.write(out)
sys.exit(os.waitstatus_to_exitcode(status))
`
    const rPtyInst = spawnSync(pyBin, [
      '-c', ptyRunner,
      INSTALL_SH, '--mode', 'systemd', '--instance', 'cust1', '--prefix', '/srv/custom',
      '--version', '1.0.0-rc.1', '--tarball', rel1.tarPath, '--sha256sums', rel1.sumsPath,
      '--root', vps.fakeRoot, '--yes'
    ], { encoding: 'utf8', env })
    assert.equal(rPtyInst.status, 0, rPtyInst.stdout + rPtyInst.stderr)
    assert.equal(fs.readFileSync(ttyMarker, 'utf8').trim(), 'NO_CTTY_AND_NO_TTY_FDS', 'gateway binary must NEVER receive controlling terminal or tty fds')

    // Hardened umask 027 must be normalized to 022 so release prefix is 0755 (world-traversable for nobody/keyholder)
    const customPrefixDir = path.join(vps.fakeRoot, 'srv', 'custom')
    assert.equal(fs.lstatSync(customPrefixDir).mode & 0o777, 0o755)
    assert.equal(fs.lstatSync(path.join(customPrefixDir, 'releases', '1.0.0-rc.1')).mode & 0o777, 0o755)

    // 3. Lifecycle commands WITHOUT passing --prefix MUST honor persisted INSTALL_PREFIX=/srv/custom!
    const installedBin = path.join(vps.fakeRoot, 'usr', 'local', 'bin', 'hermes-p2p')
    const rRec = spawnSync(installedBin, ['--instance', 'cust1', 'reconcile', '--root', vps.fakeRoot], { encoding: 'utf8', env })
    assert.equal(rRec.status, 0, rRec.stdout + rRec.stderr)
    assert.match(rRec.stderr, /Reconciled systemd units/)
    assert.ok(fs.readFileSync(path.join(vps.fakeRoot, 'etc', 'systemd', 'system', 'hermes-p2p@.service'), 'utf8').includes('/srv/custom/current/node/bin/node'))

    // Upgrade without --version or --tarball on same version -> exit 2 (no silent reinstall!)
    const rNoopUpg = spawnSync(installedBin, ['--instance', 'cust1', 'upgrade', '--root', vps.fakeRoot], { encoding: 'utf8', env })
    assert.equal(rNoopUpg.status, 2)
    assert.match(rNoopUpg.stderr, /already running release/)

    // Upgrade to 1.0.0-rc.2 WITHOUT --prefix -> installs into /srv/custom/releases/1.0.0-rc.2!
    const rUpg = spawnSync(installedBin, [
      '--instance', 'cust1', 'upgrade', '--version', '1.0.0-rc.2',
      '--tarball', rel2.tarPath, '--sha256sums', rel2.sumsPath, '--root', vps.fakeRoot
    ], { encoding: 'utf8', env })
    assert.equal(rUpg.status, 0, rUpg.stdout + rUpg.stderr)
    assert.ok(fs.readlinkSync(path.join(customPrefixDir, 'current')).endsWith('/srv/custom/releases/1.0.0-rc.2'))
    assert.ok(fs.readlinkSync(path.join(customPrefixDir, 'previous')).endsWith('/srv/custom/releases/1.0.0-rc.1'))
    assert.equal(fs.existsSync(path.join(vps.fakeRoot, 'opt', 'hermes-p2p')), false, 'must NEVER touch /opt/hermes-p2p for custom-prefix install')

    // First rollback -> back to 1.0.0-rc.1 AND swaps `previous` to 1.0.0-rc.2!
    const rRb1 = spawnSync(installedBin, ['--instance', 'cust1', 'rollback', '--root', vps.fakeRoot], { encoding: 'utf8', env })
    assert.equal(rRb1.status, 0, rRb1.stdout + rRb1.stderr)
    assert.ok(fs.readlinkSync(path.join(customPrefixDir, 'current')).endsWith('/srv/custom/releases/1.0.0-rc.1'))
    assert.ok(fs.readlinkSync(path.join(customPrefixDir, 'previous')).endsWith('/srv/custom/releases/1.0.0-rc.2'))

    // Second rollback -> cleanly toggles back to 1.0.0-rc.2!
    const rRb2 = spawnSync(installedBin, ['--instance', 'cust1', 'rollback', '--root', vps.fakeRoot], { encoding: 'utf8', env })
    assert.equal(rRb2.status, 0, rRb2.stdout + rRb2.stderr)
    assert.ok(fs.readlinkSync(path.join(customPrefixDir, 'current')).endsWith('/srv/custom/releases/1.0.0-rc.2'))
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})

test('real scripts/build-tarball.sh artifact (including npm .bin symlinks) passes install.sh validation & fake-root install; escaping symlinks, traversal, corrupt tar, and awk errors fail closed', () => {
  const tmp = mkTempDir('p2p-real-tarball-')
  try {
    // 1. Build a local fake Node tarball with the exact official Node layout (bin/node + LICENSE)
    const nodeVer = '26.14.0'
    const nodeBase = `node-v${nodeVer}-linux-x64`
    const fakeNodeStage = path.join(tmp, 'node-src', nodeBase)
    fs.mkdirSync(path.join(fakeNodeStage, 'bin'), { recursive: true })
    fs.writeFileSync(path.join(fakeNodeStage, 'bin', 'node'), `#!/bin/sh\nexec "${process.execPath}" "$@"\n`, { mode: 0o755 })
    fs.chmodSync(path.join(fakeNodeStage, 'bin', 'node'), 0o755)
    fs.writeFileSync(path.join(fakeNodeStage, 'LICENSE'), 'Node.js Fake Test License\n', { mode: 0o644 })

    const nodeTarName = `${nodeBase}.tar.xz`
    const nodeTarPath = path.join(tmp, nodeTarName)
    assert.equal(spawnSync('tar', ['-cJf', nodeTarPath, '-C', path.join(tmp, 'node-src'), nodeBase]).status, 0)
    const nodeSha = crypto.createHash('sha256').update(fs.readFileSync(nodeTarPath)).digest('hex')
    const nodeSumsPath = path.join(tmp, 'NODE_SHASUMS256.txt')
    fs.writeFileSync(nodeSumsPath, `${nodeSha}  ${nodeTarName}\n`)
    const nodeSigPath = path.join(tmp, 'NODE_SHASUMS256.txt.sig')
    fs.writeFileSync(nodeSigPath, 'FAKE-DETACHED-SIG\n')

    // Read first real vendored fingerprint from scripts/node-release-keys/FINGERPRINTS
    const firstFpr = fs.readFileSync(path.join(REPO, 'scripts', 'node-release-keys', 'FINGERPRINTS'), 'utf8')
      .split(/\r?\n/).map(l => l.trim()).find(l => l && !l.startsWith('#'))
    assert.match(firstFpr, /^[0-9A-F]{40}$/)

    // Stub ONLY curl (serving our local fake Node tarball + sums + sig) and gpg (emitting VALIDSIG for firstFpr)
    const buildStubBin = path.join(tmp, 'build-stub-bin')
    fs.mkdirSync(buildStubBin, { recursive: true })
    fs.writeFileSync(path.join(buildStubBin, 'curl'), `#!/usr/bin/env node
import fs from 'node:fs'
const args = process.argv.slice(2)
const out = args[args.indexOf('-o') + 1]
const url = args.find(a => a.startsWith('https://'))
if (url.endsWith('/SHASUMS256.txt')) fs.copyFileSync(${JSON.stringify(nodeSumsPath)}, out)
else if (url.endsWith('/SHASUMS256.txt.sig')) fs.copyFileSync(${JSON.stringify(nodeSigPath)}, out)
else if (url.endsWith(${JSON.stringify('/' + nodeTarName)})) fs.copyFileSync(${JSON.stringify(nodeTarPath)}, out)
else { console.error('unexpected curl url: ' + url); process.exit(22) }
`, { mode: 0o755 })
    fs.chmodSync(path.join(buildStubBin, 'curl'), 0o755)
    fs.writeFileSync(path.join(buildStubBin, 'gpg'), `#!/bin/sh
for a in "$@"; do
  if [ "$a" = "--verify" ]; then
    printf '[GNUPG:] VALIDSIG %s 2026-12-05 1796400000 0 4 0 1 10 00 %s\\n' ${JSON.stringify(firstFpr)} ${JSON.stringify(firstFpr)}
    exit 0
  fi
done
exit 0
`, { mode: 0o755 })
    fs.chmodSync(path.join(buildStubBin, 'gpg'), 0o755)

    // Pre-seed npm offline cache OR copy repo node_modules? Wait: let real npm ci --omit=dev --ignore-scripts run
    // (using --offline if cache is present, otherwise normal npm ci).
    const outDir = path.join(tmp, 'dist')
    const rBuild = spawnSync('sh', [
      path.join(REPO, 'scripts', 'build-tarball.sh'),
      '--version', '1.0.0-rc.1',
      '--arch', 'amd64',
      '--node-version', nodeVer,
      '--out-dir', outDir
    ], {
      encoding: 'utf8',
      env: cleanTestEnv({
        PATH: `${buildStubBin}:/usr/local/bin:/usr/bin:/bin`,
        HOME: process.env.HOME || tmp
      }),
      timeout: 60000
    })
    assert.equal(rBuild.status, 0, rBuild.stdout + rBuild.stderr)

    const builtTarName = 'hermes-p2p-v1.0.0-linux-amd64.tar.gz'.replace('1.0.0', '1.0.0-rc.1')
    const builtTar = path.join(outDir, builtTarName)
    assert.ok(fs.existsSync(builtTar), 'build-tarball.sh must produce tarball')

    // Confirm the real built tarball actually contains npm's normal relative .bin symlink!
    const builtList = spawnSync('tar', ['-tzvf', builtTar], { encoding: 'utf8' }).stdout
    assert.match(builtList, /node_modules\/\.bin\/hyperdht -> \.\.\/hyperdht\/bin\.js/, 'real build must contain npm .bin relative symlink')

    const builtSha = crypto.createHash('sha256').update(fs.readFileSync(builtTar)).digest('hex')
    const builtSums = path.join(outDir, 'SHA256SUMS')
    fs.writeFileSync(builtSums, `${builtSha}  ${builtTarName}\n`)

    // 2. Run REAL install.sh validation + fake-root install on that exact built tarball!
    const gwHome = path.join(tmp, 'eve-home')
    const hermesHome = path.join(gwHome, '.hermes')
    fs.mkdirSync(hermesHome, { recursive: true, mode: 0o700 })
    const vps = makeFakeVpsEnv(tmp, { users: { eve: { uid: 1005, home: gwHome } } })
    const instEnv = cleanTestEnv({
      PATH: testPath(vps.stubBin),
      HERMES_P2P_TEST_EUID: '0',
      HERMES_P2P_TEST_ARCH: 'x86_64',
      HERMES_P2P_RUNUSER_BIN: vps.runuserPath,
      HERMES_P2P_SKIP_ELF_CHECK: '1'
    })

    const rRealInstall = spawnSync('sh', [
      INSTALL_SH, '--mode', 'systemd', '--instance', 'realbuild', '--version', '1.0.0-rc.1',
      '--gateway-user', 'eve', '--hermes-home', hermesHome, '--hermes-bin', vps.fakeHermes,
      '--tarball', builtTar, '--sha256sums', builtSums, '--root', vps.fakeRoot, '--yes'
    ], { encoding: 'utf8', env: instEnv })
    assert.equal(rRealInstall.status, 0, rRealInstall.stdout + rRealInstall.stderr)
    assert.match(rRealInstall.stderr, /Smoke-test gate passed/)

    // 3. Escaping relative symlink (./node_modules/.bin/evil -> ../../../etc/passwd) MUST be rejected!
    const escStage = path.join(tmp, 'esc-stage')
    fs.mkdirSync(path.join(escStage, 'node_modules', '.bin'), { recursive: true })
    fs.symlinkSync('../../../etc/passwd', path.join(escStage, 'node_modules', '.bin', 'evil'))
    const escTar = path.join(tmp, 'esc.tar.gz')
    assert.equal(spawnSync('tar', ['--owner=0', '--group=0', '--numeric-owner', '-czf', escTar, '-C', escStage, '.']).status, 0)
    const escSums = path.join(tmp, 'ESC_SUMS')
    fs.writeFileSync(escSums, `${crypto.createHash('sha256').update(fs.readFileSync(escTar)).digest('hex')}  esc.tar.gz\n`)
    const rEsc = spawnSync('sh', [
      INSTALL_SH, '--mode', 'systemd', '--gateway-user', 'eve', '--hermes-home', hermesHome, '--hermes-bin', vps.fakeHermes,
      '--tarball', escTar, '--sha256sums', escSums, '--root', vps.fakeRoot, '--yes'
    ], { encoding: 'utf8', env: instEnv })
    assert.equal(rEsc.status, 1)
    assert.match(rEsc.stderr, /UNSAFE_SYMLINK_ESCAPE/)

    // 4. Corrupt tarball MUST fail closed (never ignore tar exit code!)
    const corruptTar = path.join(tmp, 'corrupt.tar.gz')
    fs.writeFileSync(corruptTar, 'NOT_A_VALID_GZIP_TARBALL')
    const corruptSums = path.join(tmp, 'CORRUPT_SUMS')
    fs.writeFileSync(corruptSums, `${crypto.createHash('sha256').update(fs.readFileSync(corruptTar)).digest('hex')}  corrupt.tar.gz\n`)
    const rCorrupt = spawnSync('sh', [
      INSTALL_SH, '--mode', 'systemd', '--gateway-user', 'eve', '--hermes-home', hermesHome, '--hermes-bin', vps.fakeHermes,
      '--tarball', corruptTar, '--sha256sums', corruptSums, '--root', vps.fakeRoot, '--yes'
    ], { encoding: 'utf8', env: instEnv })
    assert.equal(rCorrupt.status, 1)
    assert.match(rCorrupt.stderr, /failed to inspect release tarball/)

    // 5. Path traversal entry (../escape.txt) and absolute path (/etc/evil) MUST be caught under mawk & BusyBox awk!
    const travTar = path.join(tmp, 'trav.tar.gz')
    const travSrc = path.join(tmp, 'trav-src')
    fs.mkdirSync(path.join(travSrc, 'sub'), { recursive: true })
    fs.writeFileSync(path.join(travSrc, 'escape.txt'), 'boom\n')
    assert.equal(spawnSync('tar', ['-P', '-czf', travTar, '-C', path.join(travSrc, 'sub'), '../escape.txt']).status, 0)
    const travSums = path.join(tmp, 'TRAV_SUMS')
    fs.writeFileSync(travSums, `${crypto.createHash('sha256').update(fs.readFileSync(travTar)).digest('hex')}  trav.tar.gz\n`)
    const rTrav = spawnSync('sh', [
      INSTALL_SH, '--mode', 'systemd', '--gateway-user', 'eve', '--hermes-home', hermesHome, '--hermes-bin', vps.fakeHermes,
      '--tarball', travTar, '--sha256sums', travSums, '--root', vps.fakeRoot, '--yes'
    ], { encoding: 'utf8', env: instEnv })
    assert.equal(rTrav.status, 1)
    assert.match(rTrav.stderr, /UNSAFE_PATH/)

    // 6. Broken awk binary on PATH MUST fail closed (never silently accept archive!)
    const badAwkBin = path.join(tmp, 'bad-awk-bin')
    fs.mkdirSync(badAwkBin, { recursive: true })
    fs.writeFileSync(path.join(badAwkBin, 'awk'), `#!/bin/sh
if [ "$#" -eq 1 ]; then
  case "$1" in
    *strip_meta_fields*) exit 2 ;;
  esac
fi
exec /usr/bin/awk "$@"
`, { mode: 0o755 })
    fs.chmodSync(path.join(badAwkBin, 'awk'), 0o755)
    const rAwkFail = spawnSync('/bin/sh', [
      INSTALL_SH, '--mode', 'systemd', '--gateway-user', 'eve', '--hermes-home', hermesHome, '--hermes-bin', vps.fakeHermes,
      '--tarball', builtTar, '--sha256sums', builtSums, '--root', vps.fakeRoot, '--yes'
    ], {
      encoding: 'utf8',
      env: cleanTestEnv({
        PATH: `${badAwkBin}:${testPath(vps.stubBin)}`,
        HERMES_P2P_TEST_EUID: '0',
        HERMES_P2P_TEST_ARCH: 'x86_64',
        HERMES_P2P_RUNUSER_BIN: vps.runuserPath,
        HERMES_P2P_SKIP_ELF_CHECK: '1'
      })
    })
    assert.equal(rAwkFail.status, 1, 'broken awk in validate_release_tarball must fail closed')
    assert.match(rAwkFail.stderr, /awk validator failed/)
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})

test('VPS hardening: symlink chains/loops/dangling/hardlinks rejected under GNU & BusyBox tar, unescapable probe pgrp timeout, and fail-loud uninstall preserving state/config', () => {
  const tmp = mkTempDir('p2p-vps-r3-')
  try {
    // Extract exact die(), validate_release_tarball(), and validate_staged_tree() from install.sh
    const installSrc = fs.readFileSync(INSTALL_SH, 'utf8')
    const extractFn = (name) => {
      const m = new RegExp(`^${name}\\(\\) \\{[\\s\\S]*?^\\}`, 'm').exec(installSrc)
      assert.ok(m, `missing function ${name} in install.sh`)
      return m[0]
    }
    const valScript = path.join(tmp, 'val.sh')
    fs.writeFileSync(valScript, [
      extractFn('die'),
      extractFn('validate_release_tarball'),
      extractFn('validate_staged_tree')
    ].join('\n\n') + '\n', { mode: 0o644 })

    const makeTarWith = (stageDir, tarPath, tarCmd = 'tar', extraTarArgs = []) => {
      const r = spawnSync(tarCmd, [...extraTarArgs, '-czf', tarPath, '-C', stageDir, '.'], { encoding: 'utf8' })
      assert.equal(r.status, 0, `${tarCmd} create failed: ${r.stderr}`)
    }

    // Build crafted malicious & valid tarballs:
    // 1. Multi-hop symlink chain escape: a/b/c/s -> ../.. and a/b/c/l -> s/../../x
    const chain1 = path.join(tmp, 'chain1')
    fs.mkdirSync(path.join(chain1, 'a', 'b', 'c'), { recursive: true })
    fs.symlinkSync('../..', path.join(chain1, 'a', 'b', 'c', 's'))
    fs.symlinkSync('s/../../x', path.join(chain1, 'a', 'b', 'c', 'l'))

    // 2. Multi-hop symlink chain on critical executable: d/a -> ../x and libexec/install.sh -> ../d/a/../../outside
    const chain2 = path.join(tmp, 'chain2')
    fs.mkdirSync(path.join(chain2, 'd'), { recursive: true })
    fs.mkdirSync(path.join(chain2, 'libexec'), { recursive: true })
    fs.symlinkSync('../x', path.join(chain2, 'd', 'a'))
    fs.symlinkSync('../d/a/../../outside', path.join(chain2, 'libexec', 'install.sh'))

    // 3. Non-critical 2-hop chain escape: d/a -> ../x and lib/l -> ../d/a/../../outside
    const chain3 = path.join(tmp, 'chain3')
    fs.mkdirSync(path.join(chain3, 'd'), { recursive: true })
    fs.mkdirSync(path.join(chain3, 'lib'), { recursive: true })
    fs.symlinkSync('../x', path.join(chain3, 'd', 'a'))
    fs.symlinkSync('../d/a/../../outside', path.join(chain3, 'lib', 'l'))

    // 4. Symlink cycle: a/x -> y and a/y -> x
    const cycle = path.join(tmp, 'cycle')
    fs.mkdirSync(path.join(cycle, 'a'), { recursive: true })
    fs.symlinkSync('y', path.join(cycle, 'a', 'x'))
    fs.symlinkSync('x', path.join(cycle, 'a', 'y'))

    // 5. Dangling relative symlink: node_modules/.bin/dangling -> ../missing/bin.js
    const dangling = path.join(tmp, 'dangling')
    fs.mkdirSync(path.join(dangling, 'node_modules', '.bin'), { recursive: true })
    fs.symlinkSync('../missing/bin.js', path.join(dangling, 'node_modules', '.bin', 'dangling'))

    // 6. Hardlink archive: a.txt + hardlink b.txt
    const hardlink = path.join(tmp, 'hardlink')
    fs.mkdirSync(hardlink, { recursive: true })
    fs.writeFileSync(path.join(hardlink, 'a.txt'), 'hello\n')
    fs.linkSync(path.join(hardlink, 'a.txt'), path.join(hardlink, 'b.txt'))

    // 7. Legitimate confined 2-hop chain pointing to real file inside archive
    const confinedOk = path.join(tmp, 'confined-ok')
    fs.mkdirSync(path.join(confinedOk, 'a', 'b'), { recursive: true })
    fs.writeFileSync(path.join(confinedOk, 'a', 'target.js'), 'console.log(1)\n')
    fs.symlinkSync('../target.js', path.join(confinedOk, 'a', 'b', 'l1'))
    fs.symlinkSync('l1', path.join(confinedOk, 'a', 'b', 'l2'))

    const toolchains = [{ name: 'system', sh: '/bin/sh', env: cleanTestEnv() }]
    const bbCandidates = [
      process.env.HERMES_P2P_BUSYBOX_BIN,
      '/bin/busybox',
      '/usr/bin/busybox'
    ].filter(Boolean)
    const whichBb = spawnSync('sh', ['-c', 'command -v busybox 2>/dev/null || true'], { encoding: 'utf8' })
    if (whichBb.status === 0 && whichBb.stdout.trim()) bbCandidates.unshift(whichBb.stdout.trim())
    const bbBin = bbCandidates.find(p => fs.existsSync(p))
    if (bbBin) {
      const bbDir = path.join(tmp, 'bb-path')
      fs.mkdirSync(bbDir, { mode: 0o755 })
      for (const applet of ['sh', 'awk', 'tar', 'gzip', 'gunzip', 'find', 'stat', 'readlink', 'mktemp', 'cat', 'rm', 'head', 'printf', 'pwd']) {
        fs.symlinkSync(bbBin, path.join(bbDir, applet))
      }
      toolchains.push({ name: 'busybox', sh: path.join(bbDir, 'sh'), env: cleanTestEnv({ PATH: bbDir }) })
    }

    for (const tc of toolchains) {
      const tarBin = tc.name === 'busybox' ? path.join(tmp, 'bb-path', 'tar') : 'tar'
      const cases = [
        { name: 'rel-chain', dir: chain1, wantErr: /UNSAFE_SYMLINK_ESCAPE/ },
        { name: 'crit-chain', dir: chain2, wantErr: /CRITICAL_SYMLINK|UNSAFE_SYMLINK_ESCAPE/ },
        { name: 'noncrit-chain', dir: chain3, wantErr: /UNSAFE_SYMLINK_ESCAPE|DANGLING_SYMLINK/ }, // either class may fire first: tar entry order follows readdir order, which differs between filesystems
        { name: 'cycle', dir: cycle, wantErr: /SYMLINK_LOOP/ },
        { name: 'dangling', dir: dangling, wantErr: /DANGLING_SYMLINK/ },
        { name: 'hardlink', dir: hardlink, wantErr: /UNSAFE_TYPE|UNSAFE_HARDLINK/ }
      ]
      for (const c of cases) {
        const tb = path.join(tmp, `${tc.name}-${c.name}.tar.gz`)
        makeTarWith(c.dir, tb, tarBin)
        const r = spawnSync(tc.sh, ['-eu', '-c', '. "$1"; validate_release_tarball "$2"', '_', valScript, tb], {
          encoding: 'utf8',
          env: tc.env
        })
        assert.equal(r.status, 1, `${tc.name} must reject ${c.name} (got status ${r.status}, out=${r.stdout}, err=${r.stderr})`)
        assert.match(r.stderr, c.wantErr, `${tc.name}/${c.name} unexpected error: ${r.stderr}`)
      }
      const goodTb = path.join(tmp, `${tc.name}-confined-ok.tar.gz`)
      makeTarWith(confinedOk, goodTb, tarBin)
      const rGood = spawnSync(tc.sh, ['-eu', '-c', '. "$1"; validate_release_tarball "$2"', '_', valScript, goodTb], {
        encoding: 'utf8',
        env: tc.env
      })
      assert.equal(rGood.status, 0, `${tc.name} must accept confined 2-hop chain: ${rGood.stderr}`)

      // Also exercise Layer-2 validate_staged_tree() directly against extracted hardlink, dangling, and escaping trees!
      for (const badDir of [hardlink, dangling, chain1, chain2, cycle]) {
        const rSt = spawnSync(tc.sh, ['-eu', '-c', '. "$1"; validate_staged_tree "$2"', '_', valScript, badDir], {
          encoding: 'utf8',
          env: tc.env
        })
        assert.equal(rSt.status, 1, `${tc.name} validate_staged_tree must reject ${path.basename(badDir)}`)
      }
      const rStOk = spawnSync(tc.sh, ['-eu', '-c', '. "$1"; validate_staged_tree "$2"', '_', valScript, confinedOk], {
        encoding: 'utf8',
        env: tc.env
      })
      assert.equal(rStOk.status, 0, `${tc.name} validate_staged_tree must accept confined chain: ${rStOk.stderr}`)
    }

    // 2. Unescapable probe timeout in install.sh:
    //    Hostile gateway binary forks a grandchild that traps SIGTERM and holds stdout open for 30s!
    const gwHome = path.join(tmp, 'frank-home')
    const hermesHome = path.join(gwHome, '.hermes')
    fs.mkdirSync(hermesHome, { recursive: true, mode: 0o700 })
    const vps = makeFakeVpsEnv(tmp, { users: { frank: { uid: 1006, home: gwHome } } })
    const relOk = makeTestReleaseTarball(tmp, '1.0.0-rc.1', 'amd64')
    const gcPidFile = path.join(tmp, 'hostile-grandchild.pid')
    const hostileHermes = path.join(tmp, 'hostile-hermes')
    fs.writeFileSync(hostileHermes, `#!/bin/sh
sh -c 'trap "" TERM; echo $$ > ${JSON.stringify(gcPidFile)}; sleep 30' &
sleep 30
`, { mode: 0o755 })
    fs.chmodSync(hostileHermes, 0o755)

    const envBase = cleanTestEnv({
      PATH: testPath(vps.stubBin),
      HERMES_P2P_TEST_EUID: '0',
      HERMES_P2P_TEST_ARCH: 'x86_64',
      HERMES_P2P_RUNUSER_BIN: vps.runuserPath,
      HERMES_P2P_SKIP_ELF_CHECK: '1',
      HERMES_P2P_TEST_PROBE_TIMEOUT: '2'
    })
    const t0 = Date.now()
    const rTimeout = spawnSync('sh', [
      INSTALL_SH, '--mode', 'systemd', '--instance', 'to1',
      '--gateway-user', 'frank', '--hermes-home', hermesHome, '--hermes-bin', hostileHermes,
      '--tarball', relOk.tarPath, '--sha256sums', relOk.sumsPath, '--root', vps.fakeRoot, '--yes'
    ], { encoding: 'utf8', env: envBase, timeout: 15000 })
    const elapsedMs = Date.now() - t0
    assert.equal(rTimeout.status, 1, 'hung probe must fail installation cleanly')
    assert.ok(elapsedMs < 8000, `probe timeout must be unescapable (took ${elapsedMs}ms)`)
    const gcPid = Number(fs.readFileSync(gcPidFile, 'utf8').trim())
    assert.ok(Number.isInteger(gcPid) && gcPid > 1)
    let gcAlive = true
    try { process.kill(gcPid, 0) } catch (e) { if (e.code === 'ESRCH') gcAlive = false }
    assert.equal(gcAlive, false, `forked grandchild pid ${gcPid} trapping SIGTERM must be SIGKILLed with process group`)

    // 3. VPS uninstall fails loudly and leaves config & state 100% intact if stop/disable/inactivity fails!
    const rInst = spawnSync('sh', [
      INSTALL_SH, '--mode', 'systemd', '--instance', 'un1',
      '--gateway-user', 'frank', '--hermes-home', hermesHome, '--hermes-bin', vps.fakeHermes,
      '--tarball', relOk.tarPath, '--sha256sums', relOk.sumsPath, '--root', vps.fakeRoot, '--yes'
    ], { encoding: 'utf8', env: envBase })
    assert.equal(rInst.status, 0, rInst.stdout + rInst.stderr)

    const envFile = path.join(vps.fakeRoot, 'etc', 'hermes-p2p', 'un1.env')
    const khDropin = path.join(vps.fakeRoot, 'etc', 'systemd', 'system', 'hermes-p2p@un1.service.d', 'override.conf')
    const tmpf = path.join(vps.fakeRoot, 'etc', 'tmpfiles.d', 'hermes-p2p-un1.conf')
    const stateDir = path.join(vps.fakeRoot, 'var', 'lib', 'hermes-p2p', 'un1')
    const seedPath = path.join(stateDir, 'server.seed')
    // Verify production VPS layout modes (0711 parent, 0700 state, 0600 seed, 0644 config)
    assert.equal(fs.lstatSync(path.join(vps.fakeRoot, 'var', 'lib', 'hermes-p2p')).mode & 0o777, 0o711)
    assert.equal(fs.lstatSync(stateDir).mode & 0o777, 0o700)
    assert.equal(fs.lstatSync(seedPath).mode & 0o777, 0o600)
    assert.equal(fs.lstatSync(envFile).mode & 0o777, 0o644)

    const installedBin = path.join(vps.fakeRoot, 'usr', 'local', 'bin', 'hermes-p2p')
    const assertIntact = (label) => {
      assert.equal(fs.existsSync(envFile), true, `${label}: instance config must stay intact`)
      assert.equal(fs.existsSync(khDropin), true, `${label}: systemd drop-in must stay intact`)
      assert.equal(fs.existsSync(tmpf), true, `${label}: tmpfiles conf must stay intact`)
      assert.equal(fs.existsSync(seedPath), true, `${label}: server.seed must stay intact`)
    }

    const setVpsFlags = (flags) => {
      const st = JSON.parse(fs.readFileSync(vps.stateJson, 'utf8'))
      Object.assign(st, flags)
      fs.writeFileSync(vps.stateJson, JSON.stringify(st, null, 2))
    }

    // 3a. systemctl stop fails -> uninstall --purge-state FAILS LOUDLY and leaves EVERYTHING intact!
    setVpsFlags({ failStop: true, stayActiveAfterStop: false, failDisable: false })
    const rFailStop = spawnSync(installedBin, ['--instance', 'un1', 'uninstall', '--purge-state', '--confirm-instance', 'un1', '--root', vps.fakeRoot], { encoding: 'utf8', env: envBase })
    assert.equal(rFailStop.status, 1)
    assert.match(rFailStop.stderr, /failed to stop/)
    assertIntact('failStop')

    // 3b. systemctl stop returns 0, but unit stays active -> uninstall FAILS LOUDLY and leaves EVERYTHING intact!
    setVpsFlags({ failStop: false, stayActiveAfterStop: true, failDisable: false })
    const rStayAct = spawnSync(installedBin, ['--instance', 'un1', 'uninstall', '--purge-state', '--confirm-instance', 'un1', '--root', vps.fakeRoot], { encoding: 'utf8', env: envBase })
    assert.equal(rStayAct.status, 1)
    assert.match(rStayAct.stderr, /cannot verify .* is stopped/)
    assertIntact('stayActiveAfterStop')

    // 3c. systemctl stop succeeds, but disable fails -> uninstall FAILS LOUDLY and leaves EVERYTHING intact!
    setVpsFlags({ failStop: false, stayActiveAfterStop: false, failDisable: true })
    const rFailDis = spawnSync(installedBin, ['--instance', 'un1', 'uninstall', '--purge-state', '--confirm-instance', 'un1', '--root', vps.fakeRoot], { encoding: 'utf8', env: envBase })
    assert.equal(rFailDis.status, 1)
    assert.match(rFailDis.stderr, /failed to disable/)
    assertIntact('failDisable')

    // 3d. Clear faults -> uninstall --purge-state succeeds cleanly!
    setVpsFlags({ failStop: false, stayActiveAfterStop: false, failDisable: false })
    const rUnOk = spawnSync(installedBin, ['--instance', 'un1', 'uninstall', '--purge-state', '--confirm-instance', 'un1', '--root', vps.fakeRoot], { encoding: 'utf8', env: envBase })
    assert.equal(rUnOk.status, 0, rUnOk.stderr)
    assert.equal(fs.existsSync(envFile), false)
    assert.equal(fs.existsSync(stateDir), false)
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})

test('VPS polish regressions (claude 4/5/6, agy 2): exact /usr/bin/flock requirement, no blind post-reap pgrp kill, empty is-enabled uninstall, and working SETSID_SUPPORTS_W=0 fallback', () => {
  const installSrc = fs.readFileSync(INSTALL_SH, 'utf8')
  const preflightStart = installSrc.indexOf('systemd_preflight() {')
  const preflightEnd = installSrc.indexOf('\nrun_as_user_no_ctty()', preflightStart)
  const preflightBody = installSrc.slice(preflightStart, preflightEnd)
  assert.ok(!preflightBody.includes('command -v flock)"') && !preflightBody.includes('FLOCK_BIN="$(command -v flock'), 'systemd_preflight must not fall back to PATH flock')

  const helperStart = installSrc.indexOf('run_as_user_no_ctty() {')
  const helperEnd = installSrc.indexOf('\nresolve_persisted_prefix() {', helperStart)
  const helperBody = installSrc.slice(helperStart, helperEnd)
  const afterWait = helperBody.slice(helperBody.indexOf('wait "$_waiter_pid"'))
  assert.ok(!afterWait.includes('kill -KILL "-${_pg}"'), 'run_as_user_no_ctty must NOT blindly kill -KILL -<pgid> after reaping waiter')

  const tmp = mkTempDir('p2p-vps-polish-')
  try {
    const gwHome = path.join(tmp, 'grace-home')
    const hermesHome = path.join(gwHome, '.hermes')
    fs.mkdirSync(hermesHome, { recursive: true, mode: 0o700 })
    const vps = makeFakeVpsEnv(tmp, { users: { grace: { uid: 1007, home: gwHome } } })
    const relOk = makeTestReleaseTarball(tmp, '1.0.0-rc.1', 'amd64')
    const envBase = cleanTestEnv({
      PATH: testPath(vps.stubBin),
      HERMES_P2P_TEST_EUID: '0',
      HERMES_P2P_TEST_ARCH: 'x86_64',
      HERMES_P2P_RUNUSER_BIN: vps.runuserPath,
      HERMES_P2P_SKIP_ELF_CHECK: '1',
      HERMES_P2P_TEST_PROBE_TIMEOUT: '2'
    })

    // 1. Claude 4: installer requires /usr/bin/flock exactly (refuses fallback even when `flock` exists elsewhere on PATH)
    const altFlockDir = path.join(tmp, 'alt-bin')
    fs.mkdirSync(altFlockDir, { mode: 0o755 })
    const altFlock = path.join(altFlockDir, 'flock')
    fs.writeFileSync(altFlock, '#!/bin/sh\nexit 0\n', { mode: 0o755 })
    fs.chmodSync(altFlock, 0o755)

    const rMissingFlock = spawnSync('/bin/sh', [
      INSTALL_SH, '--mode', 'systemd', '--instance', 'flk1',
      '--gateway-user', 'grace', '--hermes-home', hermesHome, '--hermes-bin', vps.fakeHermes,
      '--tarball', relOk.tarPath, '--sha256sums', relOk.sumsPath, '--root', vps.fakeRoot, '--yes'
    ], {
      encoding: 'utf8',
      env: {
        ...envBase,
        PATH: `${altFlockDir}:${envBase.PATH}`,
        HERMES_P2P_FLOCK_BIN: path.join(tmp, 'nonexistent', 'flock')
      }
    })
    assert.equal(rMissingFlock.status, 1, 'installer must fail when /usr/bin/flock is unavailable')
    assert.match(rMissingFlock.stderr, /required dependency \/usr\/bin\/flock/)
    assert.match(rMissingFlock.stderr, /requires \/usr\/bin\/flock exactly/)

    // 2. AGY 2: stub a forking `setsid` WITHOUT `-w` -> SETSID_SUPPORTS_W=0 works for normal install,
    //    exit codes, stdout capture, AND hostile hanging probe timeout + grandchild kill!
    const setsidNoW = path.join(tmp, 'setsid-no-w')
    const realSetsid = fs.existsSync('/usr/bin/setsid') ? '/usr/bin/setsid' : 'setsid'
    fs.writeFileSync(setsidNoW, `#!/bin/sh
if [ "\${1:-}" = "-w" ]; then
  echo "setsid: invalid option -- w" >&2
  exit 1
fi
${JSON.stringify(realSetsid)} "$@" &
exit 0
`, { mode: 0o755 })
    fs.chmodSync(setsidNoW, 0o755)

    const envNoW = { ...envBase, HERMES_P2P_SETSID_BIN: setsidNoW }
    // 2a. Full systemd install with forking setsid-without-w succeeds cleanly (gateway probe works!)
    const rInstNoW = spawnSync('/bin/sh', [
      INSTALL_SH, '--mode', 'systemd', '--instance', 'now1',
      '--gateway-user', 'grace', '--hermes-home', hermesHome, '--hermes-bin', vps.fakeHermes,
      '--tarball', relOk.tarPath, '--sha256sums', relOk.sumsPath, '--root', vps.fakeRoot, '--yes'
    ], { encoding: 'utf8', env: envNoW, timeout: 15000 })
    assert.equal(rInstNoW.status, 0, `install with SETSID_SUPPORTS_W=0 must succeed: ${rInstNoW.stdout}${rInstNoW.stderr}`)

    // 2b. Hung hostile probe with trap "" TERM grandchild under SETSID_SUPPORTS_W=0 times out and kills grandchild!
    const gcPidNoW = path.join(tmp, 'gc-now.pid')
    const hostileNoW = path.join(tmp, 'hostile-now')
    fs.writeFileSync(hostileNoW, `#!/bin/sh
sh -c 'trap "" TERM; echo $$ > ${JSON.stringify(gcPidNoW)}; sleep 30' &
sleep 30
`, { mode: 0o755 })
    fs.chmodSync(hostileNoW, 0o755)
    const t0 = Date.now()
    const rToNoW = spawnSync('/bin/sh', [
      INSTALL_SH, '--mode', 'systemd', '--instance', 'now2',
      '--gateway-user', 'grace', '--hermes-home', hermesHome, '--hermes-bin', hostileNoW,
      '--tarball', relOk.tarPath, '--sha256sums', relOk.sumsPath, '--root', vps.fakeRoot, '--yes'
    ], { encoding: 'utf8', env: envNoW, timeout: 15000 })
    const elapsedNoW = Date.now() - t0
    assert.equal(rToNoW.status, 1, 'hung probe under SETSID_SUPPORTS_W=0 must fail cleanly')
    assert.ok(elapsedNoW < 8000, `SETSID_SUPPORTS_W=0 timeout must be bounded (took ${elapsedNoW}ms)`)
    const gpidNoW = Number(fs.readFileSync(gcPidNoW, 'utf8').trim())
    assert.ok(Number.isInteger(gpidNoW) && gpidNoW > 1)
    let gNoWAlive = true
    try { process.kill(gpidNoW, 0) } catch (e) { if (e.code === 'ESRCH') gNoWAlive = false }
    assert.equal(gNoWAlive, false, `grandchild pid ${gpidNoW} must be SIGKILLed under SETSID_SUPPORTS_W=0`)

    // 3. Claude 5: Direct test of extracted run_as_user_no_ctty() under BOTH SETSID_SUPPORTS_W=1 and 0:
    //    normal exit 0 + exit 7 preserve output/rc AND kill a stray `trap "" TERM` grandchild BEFORE wait returns!
    const fnMatch = /^run_as_user_no_ctty\(\) \{[\s\S]*?^\}/m.exec(installSrc)
    assert.ok(fnMatch, 'run_as_user_no_ctty must be extractable from install.sh')
    const harness = path.join(tmp, 'noctty-harness.sh')
    fs.writeFileSync(harness, `#!/bin/sh
set -eu
RUNUSER_BIN=${JSON.stringify(vps.runuserPath)}
SETSID_BIN="$1"
SETSID_SUPPORTS_W="$2"
GC_PID_FILE="$3"
${fnMatch[0]}

rc=0
run_as_user_no_ctty 5 grace merge sh -c "sh -c 'trap \"\" TERM; echo \$\$ > \${GC_PID_FILE}; sleep 30' & sleep 0.1; echo CLEAN_OK" || rc=$?
[ "$rc" -eq 0 ] || { echo "unexpected rc=$rc" >&2; exit 1; }
[ "$RUN_NO_CTTY_OUT" = "CLEAN_OK" ] || { echo "unexpected out=$RUN_NO_CTTY_OUT" >&2; exit 1; }

rc=0
run_as_user_no_ctty 5 grace discard sh -c 'echo EXACT_OUT; echo HIDDEN_ERR >&2; exit 7' || rc=$?
[ "$rc" -eq 7 ] || { echo "unexpected exit7 rc=$rc" >&2; exit 1; }
[ "$RUN_NO_CTTY_OUT" = "EXACT_OUT" ] || { echo "unexpected exit7 out=$RUN_NO_CTTY_OUT" >&2; exit 1; }
echo "HARNESS_OK"
`, { mode: 0o755 })

    for (const [label, bin, suppW] of [['w1', realSetsid, '1'], ['w0', setsidNoW, '0']]) {
      const gcFile = path.join(tmp, `gc-clean-${label}.pid`)
      const rH = spawnSync('/bin/sh', [harness, bin, suppW, gcFile], { encoding: 'utf8', env: envBase, timeout: 10000 })
      assert.equal(rH.status, 0, `${label} harness failed: ${rH.stdout}${rH.stderr}`)
      assert.equal(rH.stdout.trim(), 'HARNESS_OK')
      assert.equal(rH.stderr.trim(), '', `${label} harness must not leak Killed or stderr noise`)
      const gp = Number(fs.readFileSync(gcFile, 'utf8').trim())
      let alive = true
      try { process.kill(gp, 0) } catch (e) { if (e.code === 'ESRCH') alive = false }
      assert.equal(alive, false, `${label}: stray grandchild pid ${gp} must be dead while pgrp was alive`)
    }

    // 4. Claude 6: empty `systemctl is-enabled` output on exit 4 is treated as not-enabled during uninstall;
    //    empty output on non-4 exit (e.g. bus error exit 1) still calls disable and fails loudly!
    const installedBin = path.join(vps.fakeRoot, 'usr', 'local', 'bin', 'hermes-p2p')
    const envFile = path.join(vps.fakeRoot, 'etc', 'hermes-p2p', 'now1.env')
    const stateDir = path.join(vps.fakeRoot, 'var', 'lib', 'hermes-p2p', 'now1')
    const setVpsFlags = (flags) => {
      const st = JSON.parse(fs.readFileSync(vps.stateJson, 'utf8'))
      Object.assign(st, flags)
      fs.writeFileSync(vps.stateJson, JSON.stringify(st, null, 2))
    }

    // 4a. Empty output + exit 1 + failing disable -> MUST still fail loudly and keep config/state intact!
    setVpsFlags({ failStop: false, stayActiveAfterStop: false, failDisable: true, emptyIsEnabledRc: 1 })
    const rEmptyRc1 = spawnSync(installedBin, ['--instance', 'now1', 'uninstall', '--purge-state', '--confirm-instance', 'now1', '--root', vps.fakeRoot], { encoding: 'utf8', env: envBase })
    assert.equal(rEmptyRc1.status, 1, 'empty is-enabled with exit 1 + failing disable must fail loudly')
    assert.match(rEmptyRc1.stderr, /failed to disable/)
    assert.equal(fs.existsSync(envFile), true)
    assert.equal(fs.existsSync(stateDir), true)

    // 4b. Empty output + exit 4 (missing unit template) + failing disable -> skips disable and uninstalls cleanly!
    setVpsFlags({ failStop: false, stayActiveAfterStop: false, failDisable: true, emptyIsEnabledRc: 4 })
    const rEmptyRc4 = spawnSync(installedBin, ['--instance', 'now1', 'uninstall', '--purge-state', '--confirm-instance', 'now1', '--root', vps.fakeRoot], { encoding: 'utf8', env: envBase })
    assert.equal(rEmptyRc4.status, 0, `empty is-enabled exit 4 must be treated as not-enabled: ${rEmptyRc4.stderr}`)
    assert.equal(fs.existsSync(envFile), false)
    assert.equal(fs.existsSync(stateDir), false)
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})

test('VPS launcher bin/hermes-p2p subcommand scanner handles pre-subcommand QR flags cleanly', () => {
  const tmp = mkTempDir('p2p-vps-qr-scan-')
  try {
    const stateDir = path.join(tmp, 'state')
    const binCli = path.join(REPO, 'bin', 'hermes-p2p')
    const env = cleanTestEnv({ COLUMNS: '160' })
    assert.equal(spawnSync(binCli, ['--state', stateDir, 'key'], { encoding: 'utf8', env }).status, 0)

    const rAsc = spawnSync(binCli, ['--qr=ascii', '--state', stateDir, 'invite', '--label', 'scan-ascii'], { encoding: 'utf8', env })
    assert.equal(rAsc.status, 0, rAsc.stderr)
    assert.match(rAsc.stdout, /^hermes-p2p-v1:[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{6}\n$/)
    assert.ok(rAsc.stderr.includes('##'))

    const rBare = spawnSync(binCli, ['--qr', '--state', stateDir, 'invite', '--label', 'scan-bare'], { encoding: 'utf8', env })
    assert.equal(rBare.status, 0, rBare.stderr)
    assert.match(rBare.stdout, /^hermes-p2p-v1:[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{6}\n$/)
    assert.ok(rBare.stderr.includes('\u2588') || rBare.stderr.includes('\u2580'))

    const rNoQr = spawnSync(binCli, ['--no-qr', '--state', stateDir, 'invite', '--label', 'scan-noqr'], { encoding: 'utf8', env })
    assert.equal(rNoQr.status, 0, rNoQr.stderr)
    assert.match(rNoQr.stdout, /^hermes-p2p-v1:[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{6}\n$/)
    assert.equal(rNoQr.stderr.includes('\u2588'), false)
    assert.equal(rNoQr.stderr.includes('##'), false)
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})

test('VPS download URL layouts: rendered GitHub & GitLab installers with and without HERMES_P2P_RELEASE_BASE_URL overrides', () => {
  const tmp = mkTempDir('p2p-vps-dl-layout-')
  try {
    const releaseVars = path.join(REPO, 'scripts', 'release-vars.sh')
    const ghRenderedDir = path.join(tmp, 'gh-rendered')
    const glRenderedDir = path.join(tmp, 'gl-rendered')
    const glPatRenderedDir = path.join(tmp, 'gl-pat-rendered')

    // 1. Render install.sh for GitHub ({VERSION} pattern), GitLab bare base, and GitLab {VERSION}/downloads pattern
    const rGhRender = spawnSync('sh', [
      releaseVars,
      '--release-base-url', 'https://github.com/angelos-chat/hermes-p2p/releases/download/v{VERSION}',
      '--image', 'ghcr.io/angelos-chat/hermes-p2p@sha256:' + 'a'.repeat(64),
      '--version', '1.0.0-rc.1',
      '--cosign-oidc-issuer', 'https://token.actions.githubusercontent.com',
      '--cosign-identity-regexp', '^https://github\\.com/angelos-chat/hermes-p2p/\\.github/workflows/release-image\\.yml@refs/tags/v.*$',
      '--out-dir', ghRenderedDir
    ], { encoding: 'utf8', env: cleanTestEnv() })
    assert.equal(rGhRender.status, 0, rGhRender.stdout + rGhRender.stderr)
    const ghInstallSh = path.join(ghRenderedDir, 'install.sh')

    const rGlRender = spawnSync('sh', [
      releaseVars,
      '--release-base-url', 'https://git.example.invalid/org/hermes-p2p/-/releases',
      '--image', 'registry.example.invalid/org/hermes-p2p@sha256:' + 'b'.repeat(64),
      '--version', '1.0.0-rc.1',
      '--out-dir', glRenderedDir
    ], { encoding: 'utf8', env: cleanTestEnv() })
    assert.equal(rGlRender.status, 0, rGlRender.stdout + rGlRender.stderr)
    const glInstallSh = path.join(glRenderedDir, 'install.sh')

    const rGlPatRender = spawnSync('sh', [
      releaseVars,
      '--release-base-url', 'https://git.example.invalid/org/hermes-p2p/-/releases/v{VERSION}/downloads',
      '--image', 'registry.example.invalid/org/hermes-p2p@sha256:' + 'b'.repeat(64),
      '--version', '1.0.0-rc.1',
      '--out-dir', glPatRenderedDir
    ], { encoding: 'utf8', env: cleanTestEnv() })
    assert.equal(rGlPatRender.status, 0, rGlPatRender.stdout + rGlPatRender.stderr)
    const glPatInstallSh = path.join(glPatRenderedDir, 'install.sh')

    // Build tarballs bundling the GitHub-rendered libexec/install.sh so upgrade tests live GitHub URL resolution
    const rel1 = makeTestReleaseTarball(tmp, '1.0.0-rc.1', 'amd64', { installSh: ghInstallSh })
    const rel2 = makeTestReleaseTarball(tmp, '1.0.0-rc.2', 'amd64', { installSh: ghInstallSh })

    const gwHome = path.join(tmp, 'heidi-home')
    const hermesHome = path.join(gwHome, '.hermes')
    fs.mkdirSync(hermesHome, { recursive: true, mode: 0o700 })

    const ghBase1 = 'https://github.com/angelos-chat/hermes-p2p/releases/download/v1.0.0-rc.1'
    const ghBase2 = 'https://github.com/angelos-chat/hermes-p2p/releases/download/v1.0.0-rc.2'
    const mirrorGhBase1 = 'https://mirror.example.invalid/releases/download/v1.0.0-rc.1'
    const glBase1 = 'https://git.example.invalid/org/hermes-p2p/-/releases/v1.0.0-rc.1/downloads'
    const mirrorGlBase1 = 'https://mirror-gl.example.invalid/org/hermes-p2p/-/releases/v1.0.0-rc.1/downloads'

    const vps = makeFakeVpsEnv(tmp, {
      users: { heidi: { uid: 1008, home: gwHome } },
      curlMap: {
        [`${ghBase1}/${rel1.tarName}`]: rel1.tarPath,
        [`${ghBase1}/SHA256SUMS`]: rel1.sumsPath,
        [`${ghBase2}/${rel2.tarName}`]: rel2.tarPath,
        [`${ghBase2}/SHA256SUMS`]: rel2.sumsPath,
        [`${mirrorGhBase1}/${rel1.tarName}`]: rel1.tarPath,
        [`${mirrorGhBase1}/SHA256SUMS`]: rel1.sumsPath,
        [`${glBase1}/${rel1.tarName}`]: rel1.tarPath,
        [`${glBase1}/SHA256SUMS`]: rel1.sumsPath,
        [`${mirrorGlBase1}/${rel1.tarName}`]: rel1.tarPath,
        [`${mirrorGlBase1}/SHA256SUMS`]: rel1.sumsPath
      }
    })

    const env = cleanTestEnv({
      PATH: testPath(vps.stubBin),
      HERMES_P2P_TEST_EUID: '0',
      HERMES_P2P_TEST_ARCH: 'x86_64',
      HERMES_P2P_RUNUSER_BIN: vps.runuserPath,
      HERMES_P2P_SKIP_ELF_CHECK: '1'
    })

    // 2. Fresh VPS install from rendered GitHub install.sh (no override) fetches /releases/download/v1.0.0-rc.1/<file> with -fsSLg and --
    const rGhInst = spawnSync('sh', [
      ghInstallSh, '--mode', 'systemd', '--instance', 'gh1',
      '--gateway-user', 'heidi', '--hermes-home', hermesHome, '--hermes-bin', vps.fakeHermes,
      '--root', vps.fakeRoot, '--yes'
    ], { encoding: 'utf8', env })
    assert.equal(rGhInst.status, 0, rGhInst.stdout + rGhInst.stderr)
    const callsGhInst = fs.readFileSync(vps.callLog, 'utf8')
    assert.ok(callsGhInst.includes(`${ghBase1}/${rel1.tarName}`), 'GitHub install must fetch /releases/download/v<VER>/<tarball>')
    assert.ok(callsGhInst.includes(`${ghBase1}/SHA256SUMS`), 'GitHub install must fetch /releases/download/v<VER>/SHA256SUMS')
    assert.ok(callsGhInst.includes('"-fsSLg"') && callsGhInst.includes('"--"'), 'install.sh must pass -fsSLg and -- to curl')
    assert.equal(callsGhInst.includes('/downloads/'), false, 'GitHub install must not insert GitLab /downloads/ segment')

    // 3. Upgrade via installed launcher (WITHOUT --tarball) fetches /releases/download/v1.0.0-rc.2/<file>
    fs.writeFileSync(vps.callLog, '')
    const installedBin = path.join(vps.fakeRoot, 'usr', 'local', 'bin', 'hermes-p2p')
    const rGhUpg = spawnSync(installedBin, [
      '--instance', 'gh1', 'upgrade', '--version', '1.0.0-rc.2', '--root', vps.fakeRoot
    ], { encoding: 'utf8', env })
    assert.equal(rGhUpg.status, 0, rGhUpg.stdout + rGhUpg.stderr)
    const callsGhUpg = fs.readFileSync(vps.callLog, 'utf8')
    assert.ok(callsGhUpg.includes(`${ghBase2}/${rel2.tarName}`), 'GitHub upgrade must substitute new VERSION into URL pattern')
    assert.ok(callsGhUpg.includes(`${ghBase2}/SHA256SUMS`), 'GitHub upgrade must fetch new VERSION SHA256SUMS')
    assert.ok(fs.readlinkSync(path.join(vps.fakeRoot, 'opt', 'hermes-p2p', 'current')).endsWith('/releases/1.0.0-rc.2'))

    // 4. Rendered GitHub install.sh WITH HERMES_P2P_RELEASE_BASE_URL override (catches the POSIX } truncation bug!)
    fs.writeFileSync(vps.callLog, '')
    const rGhOverride = spawnSync('sh', [
      ghInstallSh, '--mode', 'systemd', '--instance', 'gh2', '--prefix', '/srv/gh-override',
      '--gateway-user', 'heidi', '--hermes-home', hermesHome, '--hermes-bin', vps.fakeHermes,
      '--root', vps.fakeRoot, '--yes'
    ], {
      encoding: 'utf8',
      env: { ...env, HERMES_P2P_RELEASE_BASE_URL: 'https://mirror.example.invalid/releases/download' }
    })
    assert.equal(rGhOverride.status, 0, rGhOverride.stdout + rGhOverride.stderr)
    const callsGhOverride = fs.readFileSync(vps.callLog, 'utf8')
    assert.ok(callsGhOverride.includes(`${mirrorGhBase1}/${rel1.tarName}`), 'rendered GitHub install.sh with override must resolve cleanly without trailing }')
    assert.equal(callsGhOverride.includes('/downloads/'), false)

    // 5. Rendered GitLab install.sh WITHOUT override preserves /v<VER>/downloads/<file> layout
    fs.writeFileSync(vps.callLog, '')
    const rGlInst = spawnSync('sh', [
      glInstallSh, '--mode', 'systemd', '--instance', 'gl1', '--prefix', '/srv/gl-inst',
      '--gateway-user', 'heidi', '--hermes-home', hermesHome, '--hermes-bin', vps.fakeHermes,
      '--root', vps.fakeRoot, '--yes'
    ], { encoding: 'utf8', env })
    assert.equal(rGlInst.status, 0, rGlInst.stdout + rGlInst.stderr)
    const callsGlInst = fs.readFileSync(vps.callLog, 'utf8')
    assert.ok(callsGlInst.includes(`${glBase1}/${rel1.tarName}`), 'rendered GitLab install.sh must fetch /v<VER>/downloads/<tarball>')
    assert.ok(callsGlInst.includes(`${glBase1}/SHA256SUMS`), 'rendered GitLab install.sh must fetch /v<VER>/downloads/SHA256SUMS')

    // 6. Rendered GitLab {VERSION}/downloads install.sh WITHOUT override and WITH override
    fs.writeFileSync(vps.callLog, '')
    const rGlPatInst = spawnSync('sh', [
      glPatInstallSh, '--mode', 'systemd', '--instance', 'gl2', '--prefix', '/srv/gl-pat',
      '--gateway-user', 'heidi', '--hermes-home', hermesHome, '--hermes-bin', vps.fakeHermes,
      '--root', vps.fakeRoot, '--yes'
    ], { encoding: 'utf8', env })
    assert.equal(rGlPatInst.status, 0, rGlPatInst.stdout + rGlPatInst.stderr)
    const callsGlPatInst = fs.readFileSync(vps.callLog, 'utf8')
    assert.ok(callsGlPatInst.includes(`${glBase1}/${rel1.tarName}`), 'rendered GitLab {VERSION}/downloads install.sh must preserve /downloads suffix')

    fs.writeFileSync(vps.callLog, '')
    const rGlOverride = spawnSync('sh', [
      glInstallSh, '--mode', 'systemd', '--instance', 'gl3', '--prefix', '/srv/gl-override',
      '--gateway-user', 'heidi', '--hermes-home', hermesHome, '--hermes-bin', vps.fakeHermes,
      '--root', vps.fakeRoot, '--yes'
    ], {
      encoding: 'utf8',
      env: { ...env, HERMES_P2P_RELEASE_BASE_URL: 'https://mirror-gl.example.invalid/org/hermes-p2p/-/releases' }
    })
    assert.equal(rGlOverride.status, 0, rGlOverride.stdout + rGlOverride.stderr)
    const callsGlOverride = fs.readFileSync(vps.callLog, 'utf8')
    assert.ok(callsGlOverride.includes(`${mirrorGlBase1}/${rel1.tarName}`), 'rendered GitLab install.sh with override must use overridden GitLab base')
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})
