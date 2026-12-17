import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import crypto from 'node:crypto'
import { spawn, spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import DHT from 'hyperdht'
import b4a from 'b4a'
import {
  InviteError,
  LockError,
  RESTORE_JOURNAL_EXIT_CODE,
  RESTORE_JOURNAL_LOG_MARKER,
  SERVER_RUNTIME_LOCK_NAME,
  SafeFsError,
  acquireAllowLock,
  acquireServerQuiescenceLock,
  allowTestHooks,
  cleanupStaleStageTemps,
  createInvite,
  createOrReadKey,
  createStateBackup,
  createStateBackupBuffer,
  decodeInvite,
  deriveInviteMaterial,
  ed25519PublicKey,
  encodeInvite,
  inspectRestoreJournal,
  inspectSeed,
  isInstalledReleaseDir,
  maybeReexecAsKeyHolder,
  pairDevice,
  parseAllowlistBytes,
  parseBootstrapList,
  parseTtlSecs,
  readEffectiveDevices,
  readRedeemed,
  recoverRedeemedTempLinks,
  restoreStateBackup,
  revokeInvite,
  rollbackStateRestore,
  unpairDevice,
  validateTrustedAncestry
} from '../src/state.mjs'
import { runDockerInit } from '../src/init-docker.mjs'
import { CLI_VALUE_FLAGS, INVITE_VALUE_FLAGS, main as cliMain, parseArgv } from '../src/cli.mjs'
import {
  QR_CAPTION,
  QR_CAPTION_ASCII,
  QR_FORWARD_VALUE_FLAGS,
  QR_NO_COLOR_AUTO_NOTE,
  QR_NO_COLOR_FORCED_NOTE,
  QR_SGR_BLACK_ON_WHITE
} from '../src/qr-render.mjs'
import { cleanTestEnv, mkTempDir, runWithPty } from './helpers.mjs'

const HERE = path.dirname(fileURLToPath(import.meta.url))
const REPO = path.resolve(HERE, '..')
const BIN_CLI = path.join(REPO, 'bin', 'hermes-p2p')
const CLI_MJS = path.join(REPO, 'src', 'cli.mjs')
const VECTORS_PATH = path.join(REPO, 'test', 'p2p-invite-vectors.json')

function runCli (args, env = {}, opts = {}) {
  return spawnSync(BIN_CLI, args, {
    encoding: 'utf8',
    env: cleanTestEnv(env),
    timeout: 15000,
    ...opts
  })
}

test('Ed25519 via node:crypto matches all 5 RFC 8032 Section 7.1 test vectors AND DHT.keyPair', () => {
  const vectors = [
    ['vec1', '9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60', 'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a'],
    ['vec2', '4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb', '3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c'],
    ['vec3', 'c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7', 'fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025'],
    ['vec1024', 'f5e5767cf153319517630f226876b86c8160cc583bc013744c6bf255f5cc0ee5', '278117fc144c72340f67d0f2316e8386ceffbf2b2428c9c51fef7c597f1d426e'],
    ['vec-sha-abc', '833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42', 'ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf']
  ]
  for (const [name, seedHex, wantPub] of vectors) {
    const seed = Buffer.from(seedHex, 'hex')
    const gotCrypto = ed25519PublicKey(seed).toString('hex')
    const gotDht = b4a.toString(DHT.keyPair(seed).publicKey, 'hex')
    assert.equal(gotCrypto, wantPub, `RFC 8032 ${name} mismatch`)
    assert.equal(gotCrypto, gotDht, `node:crypto vs DHT.keyPair mismatch on ${name}`)
  }
})

test('pure state.mjs invite codec passes all 61 golden vectors (and SHA-256 pinned)', () => {
  const raw = fs.readFileSync(VECTORS_PATH)
  const sha = crypto.createHash('sha256').update(raw).digest('hex')
  assert.equal(sha, '86d579a9b80e53f45044371e75d48ca54b94db979078ed8abbae18cb1781c6a1')

  const doc = JSON.parse(raw.toString('utf8'))
  assert.equal(doc.valid.length + doc.decode_only_valid.length + doc.invalid.length, 61)
  for (const vec of doc.valid) {
    const tBuf = Buffer.from(vec.input.t_hex, 'hex')
    const mat = deriveInviteMaterial(tBuf)
    assert.equal(mat.listenerSeedHex, vec.expected.listener_seed_hex)
    assert.equal(mat.listenerPublicKeyHex, vec.expected.listener_public_key_hex)
    assert.equal(mat.authHex, vec.expected.auth_hex)
    assert.equal(mat.authB64u, vec.expected.auth_b64u)
    assert.equal(mat.authSha256, vec.expected.auth_sha256_hex)
    assert.equal(mat.id, vec.expected.id)
    const code = encodeInvite(vec.input.s, tBuf, vec.input.e, {
      nameHint: vec.input.n ?? null,
      bootstrap: vec.input.b ?? null
    })
    assert.equal(code, vec.expected.code)
    const dec = decodeInvite(code)
    assert.equal(dec.id, vec.expected.id)
    assert.equal(dec.s, vec.input.s)
    assert.equal(dec.e, vec.input.e)
  }
  for (const vec of doc.decode_only_valid) {
    const dec = decodeInvite(vec.code)
    assert.equal(dec.id, vec.expected.id)
    assert.equal(dec.n, vec.expected.n)
    assert.deepEqual(dec.b, vec.expected.b)
  }
  for (const vec of doc.invalid) {
    assert.throws(
      () => decodeInvite(vec.code),
      err => err instanceof InviteError && err.code === vec.error,
      `invalid vector ${vec.name} expected ${vec.error}`
    )
  }
})

test('seed O_EXCL creation, idempotency, never-regenerate, read-only list/status, and leak scan', () => {
  const tmp = mkTempDir('p2p-cli-seed-')
  try {
    // Absent state dir: list & status create NOTHING
    const absent = path.join(tmp, 'never-created', 'p2p')
    const rListAbs = runCli(['--state', absent, 'list', '--json'])
    assert.equal(rListAbs.status, 0)
    assert.deepEqual(JSON.parse(rListAbs.stdout).paired, [])
    assert.equal(fs.existsSync(absent), false)

    const rStatAbs = runCli(['--state', absent, 'status', '--json'])
    assert.equal(rStatAbs.status, 0)
    assert.equal(JSON.parse(rStatAbs.stdout).seed_state, 'dir_missing')
    assert.equal(fs.existsSync(absent), false)

    const rUnpAbs = runCli(['--state', absent, 'unpair', 'nonexistent'])
    assert.equal(rUnpAbs.status, 1)
    assert.equal(fs.existsSync(absent), false)

    // Key creation (O_EXCL, 0600, 0700 dir, empty allow.txt)
    const stateDir = path.join(tmp, 'state')
    const r1 = runCli(['--state', stateDir, 'key'])
    assert.equal(r1.status, 0)
    const pub1 = r1.stdout.trim()
    assert.match(pub1, /^[0-9a-f]{64}$/)
    assert.equal(fs.lstatSync(stateDir).mode & 0o777, 0o700)
    assert.equal(fs.lstatSync(path.join(stateDir, 'server.seed')).mode & 0o777, 0o600)
    assert.equal(fs.lstatSync(path.join(stateDir, 'allow.txt')).mode & 0o777, 0o600)
    const seedSecret = fs.readFileSync(path.join(stateDir, 'server.seed'), 'utf8').trim()
    assert.notEqual(seedSecret, pub1)
    assert.ok(!r1.stdout.includes(seedSecret) && !r1.stderr.includes(seedSecret))

    // Idempotent second call
    const r2 = runCli(['--state', stateDir, 'key'])
    assert.equal(r2.status, 0)
    assert.equal(r2.stdout.trim(), pub1)

    // Recreates missing allow.txt when server.seed already exists
    fs.unlinkSync(path.join(stateDir, 'allow.txt'))
    const rRecreate = runCli(['--state', stateDir, 'key'])
    assert.equal(rRecreate.status, 0)
    assert.equal(rRecreate.stdout.trim(), pub1)
    assert.equal(fs.lstatSync(path.join(stateDir, 'allow.txt')).mode & 0o777, 0o600)

    // Loose permissions refused, seed never overwritten or leaked
    fs.chmodSync(path.join(stateDir, 'server.seed'), 0o644)
    const rLoose = runCli(['--state', stateDir, 'key'])
    assert.equal(rLoose.status, 1)
    assert.match(rLoose.stderr, /0600/)
    assert.equal(fs.readFileSync(path.join(stateDir, 'server.seed'), 'utf8').trim(), seedSecret)
    assert.ok(!rLoose.stderr.includes(seedSecret))
    fs.chmodSync(path.join(stateDir, 'server.seed'), 0o600)

    // Corrupt seed refused, never regenerated or echoed
    const badDir = path.join(tmp, 'corrupt')
    fs.mkdirSync(badDir, { mode: 0o700 })
    fs.chmodSync(badDir, 0o700)
    const badSeed = path.join(badDir, 'server.seed')
    fs.writeFileSync(badSeed, 'NOT-VALID-SECRET-CONTENT\n', { mode: 0o600 })
    fs.chmodSync(badSeed, 0o600)
    const rCorrupt = runCli(['--state', badDir, 'key'])
    assert.equal(rCorrupt.status, 1)
    assert.equal(fs.readFileSync(badSeed, 'utf8'), 'NOT-VALID-SECRET-CONTENT\n')
    assert.ok(!rCorrupt.stderr.includes('NOT-VALID-SECRET-CONTENT'))

    // Invite stdout-only + leak scan: seed, t, auth, listener_seed never appear in stderr or status/list
    const rInv = runCli(['--state', stateDir, 'invite', '--label', 'phone-1', '--ttl', '15m'])
    assert.equal(rInv.status, 0, rInv.stderr)
    const codeLines = rInv.stdout.trim().split('\n')
    assert.equal(codeLines.length, 1, 'non-JSON invite stdout must contain ONLY the invite code')
    assert.ok(codeLines[0].startsWith('hermes-p2p-v1:'))
    const dec = decodeInvite(codeLines[0])
    assert.ok(!rInv.stderr.includes(codeLines[0]), 'invite code must NEVER be written to stderr')
    assert.ok(!rInv.stderr.includes(dec.tB64u), 'invite secret t must NEVER be written to stderr')
    assert.ok(!rInv.stderr.includes(dec.authB64u), 'invite auth must NEVER be written to stderr')
    assert.ok(!rInv.stderr.includes(dec.listenerSeedHex), 'listener_seed must NEVER be written to stderr')
    assert.ok(!rInv.stderr.includes(seedSecret), 'server.seed must NEVER be written to stderr')

    // Plaintext t and auth must NOT exist on disk in invites/<id>.json
    const invDisk = fs.readFileSync(path.join(stateDir, 'invites', `${dec.id}.json`), 'utf8')
    assert.ok(!invDisk.includes(dec.tB64u))
    assert.ok(!invDisk.includes(dec.authB64u))
    assert.ok(!invDisk.includes(dec.authHex))

    // list --json and status --json leak scan
    const rList = runCli(['--state', stateDir, 'list', '--json'])
    const rStat = runCli(['--state', stateDir, 'status', '--json'])
    assert.equal(rList.status, 0)
    assert.equal(rStat.status, 0)
    for (const secret of [seedSecret, dec.tB64u, dec.authB64u, dec.listenerSeedHex, dec.authSha256, codeLines[0]]) {
      assert.ok(!rList.stdout.includes(secret), `list leaked secret`)
      assert.ok(!rStat.stdout.includes(secret), `status leaked secret`)
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})

test('D5 filesystem safety: trusted ancestry, symlinks, FIFOs, devices, hardlinks, and redeemed nlink==2 recovery', () => {
  const tmp = mkTempDir('p2p-cli-d5-')
  try {
    // 1. Trusted ancestry rejects group/world-writable ancestor and symlinked ancestor
    const writableParent = path.join(tmp, 'bad-parent')
    fs.mkdirSync(writableParent, { mode: 0o775 })
    fs.chmodSync(writableParent, 0o775)
    assert.throws(
      () => validateTrustedAncestry(path.join(writableParent, 'state'), { allowMissingLeaf: true }),
      err => err instanceof SafeFsError && err.code === 'UNTRUSTED_MODE'
    )
    fs.chmodSync(writableParent, 0o700)

    const realParent = path.join(tmp, 'real-parent')
    fs.mkdirSync(realParent, { mode: 0o700 })
    const symParent = path.join(tmp, 'sym-parent')
    fs.symlinkSync(realParent, symParent)
    assert.throws(
      () => validateTrustedAncestry(path.join(symParent, 'state'), { allowMissingLeaf: true }),
      err => err instanceof SafeFsError && err.code === 'SYMLINK'
    )

    // 2. State dir inside HERMES_HOME is refused
    const fakeHome = path.join(tmp, 'hermes-home')
    fs.mkdirSync(fakeHome, { mode: 0o700 })
    assert.throws(
      () => createOrReadKey(path.join(fakeHome, 'p2p'), { forbiddenHomes: [fakeHome] }),
      err => err instanceof SafeFsError && err.code === 'STATE_INSIDE_HOME'
    )

    // 3. Symlink server.seed / allow.txt / revoked.txt / .allow.lock refused
    const sDir = path.join(tmp, 's-state')
    createOrReadKey(sDir)
    const decoy = path.join(tmp, 'decoy')
    fs.writeFileSync(decoy, 'aa'.repeat(32) + '\n', { mode: 0o600 })

    const symDir = path.join(tmp, 'sym-seed')
    fs.mkdirSync(symDir, { mode: 0o700 })
    fs.chmodSync(symDir, 0o700)
    fs.symlinkSync(path.join(sDir, 'server.seed'), path.join(symDir, 'server.seed'))
    assert.equal(inspectSeed(symDir).state, 'symlink')

    // 4. FIFO in server.seed / allow.txt / .allow.lock refused WITHOUT hanging (O_NONBLOCK)
    const fifoDir = path.join(tmp, 'fifo-state')
    fs.mkdirSync(fifoDir, { mode: 0o700 })
    fs.chmodSync(fifoDir, 0o700)
    const mk = spawnSync('mkfifo', ['-m', '0600', path.join(fifoDir, 'server.seed')])
    assert.equal(mk.status, 0, 'mkfifo failed')
    const seedFifoInfo = inspectSeed(fifoDir)
    assert.equal(seedFifoInfo.state, 'corrupt')
    assert.match(seedFifoInfo.error, /not a regular file/)

    const fifoLockDir = path.join(tmp, 'fifo-lock')
    createOrReadKey(fifoLockDir)
    assert.equal(spawnSync('mkfifo', ['-m', '0600', path.join(fifoLockDir, '.allow.lock')]).status, 0)
    assert.throws(
      () => acquireAllowLock(fifoLockDir, { timeoutSec: 1 }),
      err => err instanceof SafeFsError && err.code === 'NOT_REGULAR'
    )

    // 5. Device node check (symlink to /dev/null refused as symlink; opening /dev/null directly fails S_ISREG)
    const devDir = path.join(tmp, 'dev-state')
    fs.mkdirSync(devDir, { mode: 0o700 })
    fs.chmodSync(devDir, 0o700)
    fs.symlinkSync('/dev/null', path.join(devDir, 'server.seed'))
    assert.equal(inspectSeed(devDir).state, 'symlink')

    // 6. Hard-link (nlink > 1) refused on server.seed, allow.txt, revoked.txt
    const hlDir = path.join(tmp, 'hl-state')
    createOrReadKey(hlDir)
    fs.linkSync(path.join(hlDir, 'server.seed'), path.join(tmp, 'seed-hardlink'))
    const hlSeed = inspectSeed(hlDir)
    assert.equal(hlSeed.state, 'corrupt')
    assert.match(hlSeed.error, /hard-linked/)
    fs.unlinkSync(path.join(tmp, 'seed-hardlink'))
    assert.equal(inspectSeed(hlDir).state, 'ok')

    fs.linkSync(path.join(hlDir, 'allow.txt'), path.join(tmp, 'allow-hardlink'))
    assert.throws(() => pairDevice(hlDir, 'aa'.repeat(32), 'dev'), err => err instanceof SafeFsError && err.code === 'HARDLINK')
    fs.unlinkSync(path.join(tmp, 'allow-hardlink'))

    fs.writeFileSync(path.join(hlDir, 'revoked.txt'), 'bb'.repeat(32) + '\n', { mode: 0o600 })
    fs.chmodSync(path.join(hlDir, 'revoked.txt'), 0o600)
    fs.linkSync(path.join(hlDir, 'revoked.txt'), path.join(tmp, 'rev-hardlink'))
    const effHlRev = readEffectiveDevices(hlDir)
    assert.equal(effHlRev.ok, false)
    fs.unlinkSync(path.join(tmp, 'rev-hardlink'))

    // 7. CRITICAL D5: redeemed/<id>.json with nlink == 2 (crash between link and unlink) MUST be accepted and recovered!
    const redDir = path.join(hlDir, 'redeemed')
    fs.mkdirSync(redDir, { mode: 0o700 })
    fs.chmodSync(redDir, 0o700)
    const invId = '0123456789abcdef0123456789abcdef'
    const devPk = 'cc'.repeat(32)
    const rec = {
      version: 1,
      id: invId,
      device_public_key: devPk,
      label: 'crash-recovered-phone',
      redeemed_at: 1700000100,
      invite_created_at: 1700000000,
      invite_expires_at: 1700000600
    }
    const tmpRed = path.join(redDir, `.tmp.${invId}.99999.abcdef012345`)
    const finalRed = path.join(redDir, `${invId}.json`)
    fs.writeFileSync(tmpRed, JSON.stringify(rec, null, 2) + '\n', { mode: 0o600 })
    fs.chmodSync(tmpRed, 0o600)
    fs.linkSync(tmpRed, finalRed)
    assert.equal(fs.lstatSync(finalRed).nlink, 2)

    // Read-only read MUST NOT reject nlink==2
    const redRo = readRedeemed(hlDir)
    assert.equal(redRo.ok, true, `readRedeemed must accept nlink==2: ${redRo.error}`)
    assert.ok(redRo.keys.has(devPk))
    assert.deepEqual(redRo.nlink2_files, [`${invId}.json`])

    // Confined recovery unlinks the leftover .tmp.* hardlink inside redeemed/ so nlink drops to 1
    const recov = recoverRedeemedTempLinks(hlDir)
    assert.equal(recov.recovered.length, 1)
    assert.equal(fs.existsSync(tmpRed), false)
    assert.equal(fs.lstatSync(finalRed).nlink, 1)

    // nlink == 3 on redeemed/<id>.json IS rejected by default (D5),
    // yet unpair can still revoke that key so operators are never locked out of revoking an authorized peer.
    fs.linkSync(finalRed, path.join(tmp, 'extra1'))
    fs.linkSync(finalRed, path.join(tmp, 'extra2'))
    assert.equal(fs.lstatSync(finalRed).nlink, 3)
    const redNlink3 = readRedeemed(hlDir)
    assert.equal(redNlink3.ok, false)
    assert.match(redNlink3.error, /hard-linked/)
    const unpNlink3 = unpairDevice(hlDir, devPk, { waitSecs: 0 })
    assert.equal(unpNlink3.key, devPk)
    assert.ok(fs.readFileSync(path.join(hlDir, 'revoked.txt'), 'utf8').includes(devPk))
    fs.unlinkSync(path.join(tmp, 'extra1'))
    fs.unlinkSync(path.join(tmp, 'extra2'))
    // Clean up revoked.txt for any subsequent steps
    fs.unlinkSync(path.join(hlDir, 'revoked.txt'))
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})

test('D4 flock-by-fd lock contention times out cleanly while held and succeeds once released', async () => {
  const tmp = mkTempDir('p2p-cli-lock-')
  try {
    const stateDir = path.join(tmp, 'state')
    createOrReadKey(stateDir)

    // Hold lock from a child process for 1.5s
    const holder = spawn(process.execPath, [
      '--input-type=module', '-e',
      `import { acquireAllowLock } from ${JSON.stringify(path.join(REPO, 'src', 'state.mjs'))};
       const lock = acquireAllowLock(${JSON.stringify(stateDir)}, { timeoutSec: 5 });
       console.log('LOCKED');
       setTimeout(() => { lock.release(); process.exit(0); }, 1500);`
    ], { stdio: ['ignore', 'pipe', 'pipe'] })

    await new Promise((resolve, reject) => {
      holder.stdout.on('data', d => { if (String(d).includes('LOCKED')) resolve() })
      holder.on('error', reject)
      holder.on('exit', c => reject(new Error(`holder exited early ${c}`)))
    })

    // Contending with 0s/1s timeout fails with LockError
    assert.throws(
      () => acquireAllowLock(stateDir, { timeoutSec: 0 }),
      err => err instanceof LockError && err.code === 'LOCK_TIMEOUT'
    )

    // Waiting with 5s timeout succeeds as soon as holder releases
    const t0 = Date.now()
    const lock2 = acquireAllowLock(stateDir, { timeoutSec: 5 })
    const elapsed = Date.now() - t0
    lock2.release()
    assert.ok(elapsed >= 500, `expected to wait for holder release, got ${elapsed}ms`)

    await new Promise(resolve => holder.on('close', resolve))
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})

test('D5 privilege-drop wiring: root invocation re-execs via runuser from instance config (never --state uid)', () => {
  const tmp = mkTempDir('p2p-cli-privdrop-')
  try {
    const cfgDir = path.join(tmp, 'etc')
    fs.mkdirSync(cfgDir, { mode: 0o755 })
    fs.chmodSync(cfgDir, 0o755)
    const stateDir = path.join(tmp, 'state')
    fs.mkdirSync(stateDir, { mode: 0o700 })
    fs.chmodSync(stateDir, 0o700)

    const cfgPath = path.join(cfgDir, 'prod.env')
    fs.writeFileSync(cfgPath, `INSTANCE=prod\nMODE=systemd\nKEYHOLDER_USER=hermes-p2p-prod\nSTATE_DIR=${stateDir}\n`, { mode: 0o644 })
    fs.chmodSync(cfgPath, 0o644)

    // Stubbed runuser captures invocation args
    const calls = []
    const res = maybeReexecAsKeyHolder({
      euid: 0,
      instanceName: 'prod',
      configDir: cfgDir,
      runuserBin: '/usr/sbin/runuser',
      nodeBin: '/usr/local/bin/node',
      scriptPath: CLI_MJS,
      rawArgs: ['--instance', 'prod', 'key'],
      requireRootConfig: false,
      spawnFn: (bin, argv, opts) => {
        calls.push({ bin, argv, env: opts.env })
        return { status: 0 }
      }
    })
    assert.equal(res.reexeced, true)
    assert.equal(res.user, 'hermes-p2p-prod')
    assert.equal(calls.length, 1)
    assert.equal(calls[0].bin, '/usr/sbin/runuser')
    assert.deepEqual(calls[0].argv.slice(0, 5), ['-u', 'hermes-p2p-prod', '--', '/usr/local/bin/node', CLI_MJS])
    assert.equal(calls[0].env.HOME, '/tmp')

    // End-to-end via CLI with stub runuser binary + HERMES_P2P_TEST_FORCE_ROOT=1
    const markerFile = path.join(tmp, 'runuser-called.json')
    const stubRunuser = path.join(tmp, 'stub-runuser')
    fs.writeFileSync(stubRunuser, `#!/usr/bin/env node\nimport fs from 'node:fs'\nfs.writeFileSync(${JSON.stringify(markerFile)}, JSON.stringify(process.argv.slice(2)))\nprocess.exit(0)\n`, { mode: 0o700 })
    fs.chmodSync(stubRunuser, 0o700)
    const rExec = runCli(['--instance', 'prod', '--config-dir', cfgDir, 'key'], {
      HERMES_P2P_TEST_FORCE_ROOT: '1',
      HERMES_P2P_RUNUSER_BIN: stubRunuser
    })
    assert.equal(rExec.status, 0, rExec.stderr)
    const captured = JSON.parse(fs.readFileSync(markerFile, 'utf8'))
    assert.equal(captured[0], '-u')
    assert.equal(captured[1], 'hermes-p2p-prod')
    assert.equal(captured[2], '--')
    // Must NOT have opened or created server.seed before re-execing!
    assert.equal(fs.existsSync(path.join(stateDir, 'server.seed')), false)

    // Refuses KEYHOLDER_USER=root
    fs.writeFileSync(path.join(cfgDir, 'bad.env'), 'KEYHOLDER_USER=root\n', { mode: 0o644 })
    assert.throws(
      () => maybeReexecAsKeyHolder({
        euid: 0,
        instanceName: 'bad',
        configDir: cfgDir,
        scriptPath: CLI_MJS,
        requireRootConfig: false
      }),
      err => err instanceof SafeFsError && err.code === 'BAD_CONFIG'
    )
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})

test('D12 backup & restore: 0600 archive, excludes invites/status, refuses unsafe tar & existing seed without --force, preserves revocations', () => {
  const tmp = mkTempDir('p2p-cli-backup-')
  try {
    const srcState = path.join(tmp, 'src-state')
    const { publicKey } = createOrReadKey(srcState)
    const devA = 'aa'.repeat(32)
    const devB = 'bb'.repeat(32)
    const devC = 'cc'.repeat(32)
    pairDevice(srcState, devA, 'laptop')

    // Add a redeemed record + revoked key + pending invite + status.json
    const redDir = path.join(srcState, 'redeemed')
    fs.mkdirSync(redDir, { mode: 0o700 })
    const invId = '11111111111111111111111111111111'
    fs.writeFileSync(path.join(redDir, `${invId}.json`), JSON.stringify({
      version: 1, id: invId, device_public_key: devB, label: 'phone', redeemed_at: 1700000100
    }, null, 2) + '\n', { mode: 0o600 })
    fs.writeFileSync(path.join(srcState, 'revoked.txt'), `${devC}  # old-tablet\n`, { mode: 0o600 })
    createInvite(srcState, { label: 'ephemeral-inv', ttlSecs: 600 })
    fs.writeFileSync(path.join(srcState, 'status.json'), JSON.stringify({ version: 1, ts: new Date().toISOString(), pid: 2147483640 }), { mode: 0o600 })

    const archive = path.join(tmp, 'backup.tar')
    const bk = createStateBackup(srcState, archive, { instanceName: 'prod' })
    assert.equal(bk.public_key, publicKey)
    assert.equal(fs.lstatSync(archive).mode & 0o777, 0o600)

    const tarList = spawnSync('tar', ['-tf', archive], { encoding: 'utf8' }).stdout.trim().split('\n')
    assert.ok(tarList.includes('server.seed'))
    assert.ok(tarList.includes('allow.txt'))
    assert.ok(tarList.includes('revoked.txt'))
    assert.ok(tarList.includes(`redeemed/${invId}.json`))
    assert.ok(!tarList.some(f => f.includes('invites') || f.includes('status.json')), 'invites and status.json must be excluded')

    // Restore to fresh state dir succeeds
    const dstState = path.join(tmp, 'dst-state')
    const rs = restoreStateBackup(dstState, archive)
    assert.equal(rs.public_key, publicKey)
    assert.equal(rs.recovery_dir, null)
    assert.match(rs.warning, /two hosts/i)
    const dstEff = readEffectiveDevices(dstState)
    assert.equal(dstEff.ok, true)
    assert.ok(dstEff.keys.has(devA) && dstEff.keys.has(devB) && !dstEff.keys.has(devC))

    // Restore onto existing seed without --force fails
    assert.throws(() => restoreStateBackup(dstState, archive), /--force/)

    // Add a NEW revocation to dstState before force-restoring older archive of same identity -> MUST NOT resurrect devB!
    fs.appendFileSync(path.join(dstState, 'revoked.txt'), `${devB}  # revoked-after-backup\n`)
    const rsForce = restoreStateBackup(dstState, archive, { force: true })
    assert.ok(rsForce.recovery_dir && fs.existsSync(path.join(rsForce.recovery_dir, 'server.seed')))
    const postEff = readEffectiveDevices(dstState)
    assert.equal(postEff.ok, true)
    assert.ok(!postEff.keys.has(devB), 'force restore of same identity must NEVER resurrect a revoked device')

    // Unsafe tar archives (symlink entry, unexpected entry, .. traversal) are rejected BEFORE activation
    const evilStage = path.join(tmp, 'evil-stage')
    fs.mkdirSync(evilStage, { mode: 0o700 })
    fs.symlinkSync('/etc/passwd', path.join(evilStage, 'server.seed'))
    const evilSymTar = path.join(tmp, 'evil-sym.tar')
    assert.equal(spawnSync('tar', ['-cf', evilSymTar, '-C', evilStage, 'server.seed']).status, 0)
    assert.throws(
      () => restoreStateBackup(path.join(tmp, 'target-sym'), evilSymTar),
      err => err instanceof SafeFsError && err.code === 'UNSAFE_ARCHIVE_ENTRY'
    )

    const evilExtraTar = path.join(tmp, 'evil-extra.tar')
    fs.writeFileSync(path.join(evilStage, 'evil.sh'), '#!/bin/sh\n')
    assert.equal(spawnSync('tar', ['-cf', evilExtraTar, '-C', evilStage, 'evil.sh']).status, 0)
    assert.throws(
      () => restoreStateBackup(path.join(tmp, 'target-extra'), evilExtraTar),
      err => err instanceof SafeFsError && err.code === 'UNSAFE_ARCHIVE_ENTRY'
    )
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})

test('CLI helpers: bootstrap parsing, TTL parsing, allowlist parsing, and exit codes', () => {
  assert.equal(parseTtlSecs('10m'), 600)
  assert.equal(parseTtlSecs('1h30m'), 5400)
  assert.equal(parseTtlSecs('24h'), 86400)
  assert.throws(() => parseTtlSecs('0s'))
  assert.throws(() => parseTtlSecs('25h'))
  assert.equal(parseBootstrapList('').length, 3)
  assert.throws(() => parseBootstrapList('host:99999'))

  const ka = 'aa'.repeat(32)
  const kb = 'bb'.repeat(32)
  const parsed = parseAllowlistBytes(Buffer.from(`# hdr\r\n  ${ka.toUpperCase()}  # Mac\r\n${ka}\nbadline\n${kb}\n`))
  assert.deepEqual(parsed.entries, [{ key: ka, label: 'Mac' }, { key: kb, label: '' }])
  assert.equal(parsed.bad_lines, 1)
  assert.equal(parsed.duplicates, 1)

  // Exit code 2 on CLI usage errors
  assert.equal(runCli(['unknown-cmd']).status, 2)
  assert.equal(runCli(['--instance', 'INVALID_NAME', 'status']).status, 2)
  assert.equal(runCli(['pair']).status, 2)
})

test('restore replaces identity cleanly, fails on corrupt revoked.txt, preserves manual unpairs, blocks redeemed symlink escape, and works under unwritable 0511 parent (VPS/Docker layout)', () => {
  const tmp = mkTempDir('p2p-restore-reg-')
  const lockedParent = path.join(tmp, 'vps-var-lib')
  try {
    // 1. Realistic production layout: parent dir is unwritable (0511, simulating 0711 root:root on VPS or RO / in Docker)
    fs.mkdirSync(lockedParent, { mode: 0o700 })
    const stateA = path.join(lockedParent, 'inst-a')
    const stateB = path.join(tmp, 'state-b')
    const { publicKey: pubA } = createOrReadKey(stateA)
    const { publicKey: pubB } = createOrReadKey(stateB)
    assert.notEqual(pubA, pubB)

    const devA1 = '11'.repeat(32)
    const devA2 = '22'.repeat(32)
    const devA3 = '33'.repeat(32)
    const devB1 = '44'.repeat(32)
    const devB2 = '55'.repeat(32)

    pairDevice(stateA, devA1, 'a-manual')
    // Add redeemed devices to Identity A (one active, one revoked)
    fs.mkdirSync(path.join(stateA, 'redeemed'), { mode: 0o700 })
    fs.writeFileSync(path.join(stateA, 'redeemed', 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.json'), JSON.stringify({
      version: 1, id: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', device_public_key: devA2, label: 'a-red-active', redeemed_at: 1700000100
    }, null, 2) + '\n', { mode: 0o600 })
    fs.writeFileSync(path.join(stateA, 'redeemed', 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.json'), JSON.stringify({
      version: 1, id: 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', device_public_key: devA3, label: 'a-red-revoked', redeemed_at: 1700000101
    }, null, 2) + '\n', { mode: 0o600 })
    unpairDevice(stateA, devA3, { waitSecs: 0 })

    // Identity B has devB1 (manual) and devB2 (redeemed), no revoked.txt
    pairDevice(stateB, devB1, 'b-manual')
    fs.mkdirSync(path.join(stateB, 'redeemed'), { mode: 0o700 })
    fs.writeFileSync(path.join(stateB, 'redeemed', 'cccccccccccccccccccccccccccccccc.json'), JSON.stringify({
      version: 1, id: 'cccccccccccccccccccccccccccccccc', device_public_key: devB2, label: 'b-red', redeemed_at: 1700000200
    }, null, 2) + '\n', { mode: 0o600 })

    // Lock parent of stateA to 0511 (unwritable by key holder!)
    fs.chmodSync(lockedParent, 0o511)

    // Backup from stateA under unwritable 0511 parent MUST succeed; refuse writing archive inside stateA
    assert.throws(
      () => createStateBackup(stateA, path.join(stateA, 'allow.txt')),
      err => err instanceof SafeFsError && err.code === 'UNSAFE_PATH'
    )
    const bkA = path.join(tmp, 'bk-a.tar')
    const bkB = path.join(tmp, 'bk-b.tar')
    createStateBackup(stateA, bkA, { instanceName: 'inst-a' })
    createStateBackup(stateB, bkB, { instanceName: 'inst-b' })

    // Manual unpair tombstone test: unpair devA1 (manual key), then force-restore older bkA -> devA1 MUST remain revoked!
    unpairDevice(stateA, devA1, { waitSecs: 0 })
    const rsSame = restoreStateBackup(stateA, bkA, { force: true })
    assert.ok(rsSame.recovery_dir && rsSame.recovery_dir.startsWith(stateA + '/.recovery.'), 'recovery dir must live inside stateDir')
    const effAfterSame = readEffectiveDevices(stateA)
    assert.equal(effAfterSame.ok, true)
    assert.ok(!effAfterSame.keys.has(devA1), 'manually unpaired key must stay revoked after restoring older same-identity backup')
    assert.ok(!effAfterSame.keys.has(devA3), 'revoked redeemed key must stay revoked')
    assert.ok(effAfterSame.keys.has(devA2), 'active redeemed key stays authorized')
    // Crash leftover .tmp.red.* inside redeemed/ must NOT be mistaken for a corrupt record
    fs.writeFileSync(path.join(stateA, 'redeemed', '.tmp.red.999.abcdef'), 'partial', { mode: 0o600 })
    assert.equal(readRedeemed(stateA).ok, true)
    fs.unlinkSync(path.join(stateA, 'redeemed', '.tmp.red.999.abcdef'))

    // Re-pairing devA1 works cleanly after restore
    const rePair = pairDevice(stateA, devA1, 'a-manual-repaired')
    assert.equal(rePair.unrevoked, true)
    assert.ok(readEffectiveDevices(stateA).keys.has(devA1))

    // Verify Docker init-docker.mjs accepts .recovery.* inside stateDir!
    const ipcTmp = path.join(tmp, 'ipc-chk')
    const relayTmp = path.join(tmp, 'relay-chk')
    fs.mkdirSync(ipcTmp, { mode: 0o700 })
    fs.mkdirSync(relayTmp, { mode: 0o755 })
    const initRes = runDockerInit({
      stateDir: stateA,
      ipcDir: ipcTmp,
      relayDir: relayTmp,
      relaySrc: path.join(REPO, 'src', 'ticket-relay.mjs'),
      uid: String(process.geteuid() || 1000),
      gid: String(process.getegid() || 1000),
      euid: process.geteuid()
    })
    assert.equal(initRes.ok, true)

    // Corrupt current revoked.txt MUST FAIL restore (never treated as empty!)
    const goodRevBytes = fs.readFileSync(path.join(stateA, 'revoked.txt'))
    fs.writeFileSync(path.join(stateA, 'revoked.txt'), 'CORRUPT_NOT_HEX\n', { mode: 0o600 })
    assert.throws(() => restoreStateBackup(stateA, bkA, { force: true }), /current revoked\.txt is corrupt/)
    assert.throws(() => restoreStateBackup(stateA, bkB, { force: true }), /current revoked\.txt is corrupt/)
    fs.writeFileSync(path.join(stateA, 'revoked.txt'), goodRevBytes, { mode: 0o600 })

    // Corrupt current revoked.txt even when server.seed is absent MUST ALSO FAIL restore!
    const seedless = path.join(tmp, 'seedless-corrupt-rev')
    fs.mkdirSync(seedless, { mode: 0o700 })
    fs.chmodSync(seedless, 0o700)
    fs.writeFileSync(path.join(seedless, 'revoked.txt'), 'NOT_A_KEY\n', { mode: 0o600 })
    assert.throws(() => restoreStateBackup(seedless, bkA), /current revoked\.txt is corrupt/)

    // Force-restoring DIFFERENT identity B over Identity A under 0511 parent:
    // MUST replace seed, allow, redeemed/, and revoked — ZERO Identity A redeemed devices may survive!
    const rsDiff = restoreStateBackup(stateA, bkB, { force: true })
    assert.equal(rsDiff.public_key, pubB)
    const effAfterDiff = readEffectiveDevices(stateA)
    assert.equal(effAfterDiff.ok, true)
    assert.ok(effAfterDiff.keys.has(devB1) && effAfterDiff.keys.has(devB2), 'Identity B devices must be authorized')
    assert.ok(!effAfterDiff.keys.has(devA1) && !effAfterDiff.keys.has(devA2) && !effAfterDiff.keys.has(devA3), 'Identity A devices must NEVER leak into Identity B')
    assert.equal(fs.existsSync(path.join(stateA, 'redeemed', 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.json')), false)
    assert.equal(fs.existsSync(path.join(stateA, 'redeemed', 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.json')), false)
    assert.equal(fs.existsSync(path.join(stateA, 'revoked.txt')), false)

    // Destination redeemed/ symlink escape MUST be refused before chmod or write!
    const symDst = path.join(tmp, 'sym-dst')
    const outsideDir = path.join(tmp, 'outside-target')
    fs.mkdirSync(symDst, { mode: 0o700 })
    fs.chmodSync(symDst, 0o700)
    fs.mkdirSync(outsideDir, { mode: 0o755 })
    fs.chmodSync(outsideDir, 0o755)
    fs.symlinkSync(outsideDir, path.join(symDst, 'redeemed'))
    assert.throws(
      () => restoreStateBackup(symDst, bkB, { force: true }),
      err => err instanceof SafeFsError && err.code === 'SYMLINK'
    )
    assert.equal(fs.lstatSync(outsideDir).mode & 0o777, 0o755, 'outside dir mode must NEVER be modified')
    assert.deepEqual(fs.readdirSync(outsideDir), [], 'nothing may be written outside state dir')
  } finally {
    try { fs.chmodSync(lockedParent, 0o700) } catch {}
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})

test('streaming backup --stdout / restore --stdin and root quiescing aborts on failed systemctl stop', () => {
  const tmp = mkTempDir('p2p-stream-quiesce-')
  try {
    const srcState = path.join(tmp, 'src')
    const dstState = path.join(tmp, 'dst')
    const { publicKey } = createOrReadKey(srcState)
    const dev = 'ab'.repeat(32)
    pairDevice(srcState, dev, 'phone')

    // 1. Direct --stdout / --stdin round-trip
    const rOut = spawnSync(BIN_CLI, ['--state', srcState, 'backup', '--stdout'], {
      env: cleanTestEnv(),
      maxBuffer: 20 * 1024 * 1024
    })
    assert.equal(rOut.status, 0, Buffer.from(rOut.stderr || '').toString('utf8'))
    assert.ok(rOut.stdout.length > 0)

    const rIn = spawnSync(BIN_CLI, ['--state', dstState, 'restore', '--stdin', '--json'], {
      env: cleanTestEnv(),
      input: rOut.stdout,
      encoding: 'utf8'
    })
    assert.equal(rIn.status, 0, rIn.stderr)
    assert.equal(JSON.parse(rIn.stdout).public_key, publicKey)
    assert.ok(readEffectiveDevices(dstState).keys.has(dev))

    // 2. Root-mode quiescing: failed `systemctl stop` MUST abort backup & restore (never suppressed!)
    const cfgDir = path.join(tmp, 'etc')
    const stubBin = path.join(tmp, 'stub-bin')
    fs.mkdirSync(cfgDir, { mode: 0o755 })
    fs.mkdirSync(stubBin, { mode: 0o755 })
    fs.writeFileSync(path.join(cfgDir, 'prod.env'), `INSTANCE=prod\nMODE=systemd\nKEYHOLDER_USER=hermes-p2p-prod\nSTATE_DIR=${srcState}\n`, { mode: 0o644 })

    const sysLog = path.join(tmp, 'systemctl.log')
    const sysFailFlag = path.join(tmp, 'stop-should-fail')
    fs.writeFileSync(path.join(stubBin, 'systemctl'), `#!/usr/bin/env node
import fs from 'node:fs'
const args = process.argv.slice(2)
fs.appendFileSync(${JSON.stringify(sysLog)}, JSON.stringify(args) + '\\n')
const activeFile = ${JSON.stringify(path.join(tmp, 'unit-active'))}
if (args[0] === 'is-active') {
  if (fs.existsSync(activeFile)) { console.log('active'); process.exit(0) }
  console.log('inactive'); process.exit(3)
}
if (args[0] === 'stop') {
  if (fs.existsSync(${JSON.stringify(sysFailFlag)})) { console.error('stop refused'); process.exit(1) }
  try { fs.unlinkSync(activeFile) } catch {}
  process.exit(0)
}
if (args[0] === 'start') {
  fs.writeFileSync(activeFile, '1')
  process.exit(0)
}
process.exit(0)
`, { mode: 0o755 })
    fs.chmodSync(path.join(stubBin, 'systemctl'), 0o755)

    // Stub runuser that strips TEST_FORCE_ROOT and runs the target node command as current user
    const stubRunuser = path.join(stubBin, 'runuser')
    fs.writeFileSync(stubRunuser, `#!/usr/bin/env node
import { spawnSync } from 'node:child_process'
const args = process.argv.slice(2)
const idx = args.indexOf('--')
const r = spawnSync(args[idx + 1], args.slice(idx + 2), { stdio: 'inherit' })
process.exit(r.status ?? 1)
`, { mode: 0o755 })
    fs.chmodSync(stubRunuser, 0o755)

    // Mark unit active & stop-fails -> backup MUST abort with exit 1 and NOT create archive!
    fs.writeFileSync(path.join(tmp, 'unit-active'), '1')
    fs.writeFileSync(sysFailFlag, '1')
    const outFile = path.join(tmp, 'root-bk.tar')
    const rFailStop = runCli(['--instance', 'prod', '--config-dir', cfgDir, 'backup', outFile], {
      PATH: `${stubBin}:/usr/local/bin:/usr/bin:/bin`,
      HERMES_P2P_TEST_FORCE_ROOT: '1',
      HERMES_P2P_RUNUSER_BIN: stubRunuser
    })
    assert.equal(rFailStop.status, 1)
    assert.match(rFailStop.stderr, /failed to stop/)
    assert.equal(fs.existsSync(outFile), false)

    // Now allow stop -> root backup quiesces, streams tar from dropped child, writes 0600 file, and restarts service!
    fs.unlinkSync(sysFailFlag)
    const rRootBk = runCli(['--instance', 'prod', '--config-dir', cfgDir, 'backup', outFile], {
      PATH: `${stubBin}:/usr/local/bin:/usr/bin:/bin`,
      HERMES_P2P_TEST_FORCE_ROOT: '1',
      HERMES_P2P_RUNUSER_BIN: stubRunuser
    })
    assert.equal(rRootBk.status, 0, rRootBk.stderr)
    assert.equal(fs.lstatSync(outFile).mode & 0o777, 0o600)
    assert.equal(fs.existsSync(path.join(tmp, 'unit-active')), true, 'active service must be restarted after backup')
    const calls = fs.readFileSync(sysLog, 'utf8')
    assert.ok(calls.includes('"stop"') && calls.includes('"start"'))

    // Root restore streams host archive to dropped child stdin without child accessing host path
    fs.writeFileSync(path.join(cfgDir, 'prod2.env'), `INSTANCE=prod2\nMODE=systemd\nKEYHOLDER_USER=hermes-p2p-prod2\nSTATE_DIR=${path.join(tmp, 'dst2')}\n`, { mode: 0o644 })
    const rRootRs = runCli(['--instance', 'prod2', '--config-dir', cfgDir, 'restore', outFile, '--json'], {
      PATH: `${stubBin}:/usr/local/bin:/usr/bin:/bin`,
      HERMES_P2P_TEST_FORCE_ROOT: '1',
      HERMES_P2P_RUNUSER_BIN: stubRunuser
    })
    assert.equal(rRootRs.status, 0, rRootRs.stderr)
    assert.equal(JSON.parse(rRootRs.stdout).public_key, publicKey)
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})

test('Hermes-home exclusion enforced on ALL commands and test hooks disabled in production', () => {
  const tmp = mkTempDir('p2p-hooks-homes-')
  try {
    // 1. State inside configured HERMES_HOME or ~/.hermes or detected Hermes home is rejected on invite, unpair, invite-revoke, backup, key, pair
    const fakeHermesHome = path.join(tmp, 'my-hermes')
    const stateInHome = path.join(fakeHermesHome, 'p2p')
    createOrReadKey(stateInHome) // created without forbiddenHomes to test runtime enforcement on existing state
    const dev = 'de'.repeat(32)
    pairDevice(stateInHome, dev, 'd1')
    const inv = createInvite(stateInHome, { label: 'i1', ttlSecs: 600 })

    // With HERMES_HOME set: ALL state/capability CLI commands (writes AND reads: list, status, probe) MUST refuse!
    for (const cmdArgs of [
      ['--state', stateInHome, 'key'],
      ['--state', stateInHome, 'pair', 'ef'.repeat(32), 'd2'],
      ['--state', stateInHome, 'invite', '--label', 'nope'],
      ['--state', stateInHome, 'unpair', 'd1', '--wait', '0'],
      ['--state', stateInHome, 'invite-revoke', inv.id, '--wait', '0'],
      ['--state', stateInHome, 'list'],
      ['--state', stateInHome, 'status'],
      ['--state', stateInHome, 'probe', '--timeout', '50'],
      ['--state', stateInHome, 'backup', path.join(tmp, 'nope.tar')]
    ]) {
      const r = runCli(cmdArgs, { HERMES_HOME: fakeHermesHome })
      assert.equal(r.status, 1, `${cmdArgs.join(' ')} must refuse state inside HERMES_HOME (got ${r.status})`)
      assert.match(r.stderr, /must not overlap Hermes home/)
    }

    // Without HERMES_HOME set, ~/.hermes (HOME/.hermes) is also refused!
    const fakeUserHome = path.join(tmp, 'user-home')
    const dotHermesState = path.join(fakeUserHome, '.hermes', 'p2p')
    const rDot = runCli(['--state', dotHermesState, 'key'], { HOME: fakeUserHome })
    assert.equal(rDot.status, 1)
    assert.match(rDot.stderr, /must not overlap Hermes home/)

    // Unconfigured Hermes home detected by gateway.sock.path (or config.yaml + .env) is ALSO refused!
    fs.writeFileSync(path.join(fakeHermesHome, 'config.yaml'), 'model: test\n', { mode: 0o600 })
    fs.writeFileSync(path.join(fakeHermesHome, '.env'), 'FOO=bar\n', { mode: 0o600 })
    const rDetect = runCli(['--state', stateInHome, 'invite', '--label', 'nope'])
    assert.equal(rDetect.status, 1)
    assert.match(rDetect.stderr, /detected Hermes home/)

    // 2. Test hooks disabled whenever euid === 0 OR running from an installed release dir
    assert.equal(allowTestHooks({ euid: 0, baseDir: REPO }), false)
    assert.equal(allowTestHooks({ euid: 1000, baseDir: '/opt/hermes-p2p/releases/1.0.0' }), false)
    assert.equal(allowTestHooks({ euid: 1000, baseDir: '/opt/hermes-p2p/current' }), false)
    assert.equal(isInstalledReleaseDir('/tmp/x/releases/1.0.0-rc.1'), true)
    assert.equal(allowTestHooks({ euid: 1000, baseDir: REPO }), true)

    // 3. maybeReexecAsKeyHolder NEVER forwards HERMES_P2P_FLOCK_BIN or other test hooks in cleanEnv!
    const cfgDir = path.join(tmp, 'etc')
    fs.mkdirSync(cfgDir, { mode: 0o755 })
    fs.writeFileSync(path.join(cfgDir, 'prod.env'), 'KEYHOLDER_USER=hermes-p2p-prod\n', { mode: 0o644 })
    const prevFlock = process.env.HERMES_P2P_FLOCK_BIN
    const prevForce = process.env.HERMES_P2P_TEST_FORCE_ROOT
    process.env.HERMES_P2P_FLOCK_BIN = '/bin/true'
    process.env.HERMES_P2P_TEST_FORCE_ROOT = '1'
    let capturedEnv = null
    try {
      maybeReexecAsKeyHolder({
        euid: 0,
        instanceName: 'prod',
        configDir: cfgDir,
        runuserBin: '/usr/sbin/runuser',
        scriptPath: CLI_MJS,
        rawArgs: ['key'],
        requireRootConfig: false,
        spawnFn: (_bin, _argv, opts) => { capturedEnv = opts.env; return { status: 0 } }
      })
    } finally {
      if (prevFlock === undefined) delete process.env.HERMES_P2P_FLOCK_BIN; else process.env.HERMES_P2P_FLOCK_BIN = prevFlock
      if (prevForce === undefined) delete process.env.HERMES_P2P_TEST_FORCE_ROOT; else process.env.HERMES_P2P_TEST_FORCE_ROOT = prevForce
    }
    assert.ok(capturedEnv)
    assert.equal('HERMES_P2P_FLOCK_BIN' in capturedEnv, false, 'HERMES_P2P_FLOCK_BIN must NEVER survive cleanEnv')
    assert.equal('HERMES_P2P_TEST_FORCE_ROOT' in capturedEnv, false)
    assert.equal('HERMES_P2P_RUNUSER_BIN' in capturedEnv, false)
    assert.equal('HERMES_P2P_NODE' in capturedEnv, false)

    // 4. bin/hermes-p2p inside an installed releases/<ver> directory MUST ignore HERMES_P2P_NODE!
    const fakeRel = path.join(tmp, 'releases', '1.0.0-rc.1')
    fs.mkdirSync(path.join(fakeRel, 'bin'), { recursive: true })
    fs.mkdirSync(path.join(fakeRel, 'src'), { recursive: true })
    fs.copyFileSync(BIN_CLI, path.join(fakeRel, 'bin', 'hermes-p2p'))
    fs.chmodSync(path.join(fakeRel, 'bin', 'hermes-p2p'), 0o755)
    fs.writeFileSync(path.join(fakeRel, 'src', 'cli.mjs'), 'console.log("REAL_CLI_OK")\n')
    const evilNode = path.join(tmp, 'evil-node')
    fs.writeFileSync(evilNode, '#!/bin/sh\necho EVIL_NODE_EXECUTED\nexit 99\n', { mode: 0o755 })
    fs.chmodSync(evilNode, 0o755)
    const rInstalled = spawnSync(path.join(fakeRel, 'bin', 'hermes-p2p'), ['version'], {
      encoding: 'utf8',
      env: cleanTestEnv({ HERMES_P2P_NODE: evilNode })
    })
    assert.equal(rInstalled.status, 0, rInstalled.stderr)
    assert.equal(rInstalled.stdout.trim(), 'REAL_CLI_OK', 'installed release launcher must ignore HERMES_P2P_NODE')
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})

test('journaled restore atomicity: crash at every stage fails closed (exit 78 + container log rate-limit), binds journal & recovery snapshot to identity, blocks cross-identity mixing, resists tampering/broken symlinks, and sweeps stale .tmp.restore.*', async () => {
  const tmp = mkTempDir('p2p-restore-journal-')
  try {
    const stateA = path.join(tmp, 'state-a')
    const stateB = path.join(tmp, 'state-b')
    const stateC = path.join(tmp, 'state-c')
    const { publicKey: pubA } = createOrReadKey(stateA)
    const { publicKey: pubB } = createOrReadKey(stateB)
    const { publicKey: pubC } = createOrReadKey(stateC)
    assert.notEqual(pubA, pubB)
    assert.notEqual(pubA, pubC)
    assert.notEqual(pubB, pubC)

    const devA1 = '11'.repeat(32)
    const devA2 = '22'.repeat(32)
    const devA3 = '33'.repeat(32)
    const devB1 = '44'.repeat(32)
    const devB2 = '55'.repeat(32)
    const devC1 = '66'.repeat(32)
    pairDevice(stateA, devA1, 'a-manual')
    fs.mkdirSync(path.join(stateA, 'redeemed'), { mode: 0o700 })
    fs.writeFileSync(path.join(stateA, 'redeemed', 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.json'), JSON.stringify({
      version: 1, id: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', device_public_key: devA2, label: 'a-red', redeemed_at: 1700000100
    }, null, 2) + '\n', { mode: 0o600 })

    pairDevice(stateB, devB1, 'b-manual')
    fs.mkdirSync(path.join(stateB, 'redeemed'), { mode: 0o700 })
    fs.writeFileSync(path.join(stateB, 'redeemed', 'cccccccccccccccccccccccccccccccc.json'), JSON.stringify({
      version: 1, id: 'cccccccccccccccccccccccccccccccc', device_public_key: devB2, label: 'b-red', redeemed_at: 1700000200
    }, null, 2) + '\n', { mode: 0o600 })

    pairDevice(stateC, devC1, 'c-manual')

    const bkA = path.join(tmp, 'bk-a.tar')
    const bkB = path.join(tmp, 'bk-b.tar')
    const bkC = path.join(tmp, 'bk-c.tar')
    createStateBackup(stateA, bkA, { instanceName: 'a' })
    createStateBackup(stateB, bkB, { instanceName: 'b' })
    createStateBackup(stateC, bkC, { instanceName: 'c' })

    const stages = [
      'after_journal',
      'after_redeemed_move',
      'after_revoked',
      'after_allow',
      'after_redeemed_install',
      'before_journal_clear'
    ]
    const serverMjs = path.join(REPO, 'src', 'server.mjs')

    // 1. A -> B crash injection at EVERY stage:
    for (const failStage of stages) {
      assert.throws(() => {
        restoreStateBackup(stateA, bkB, {
          force: true,
          onStage: (st) => {
            if (st === failStage) {
              const err = new Error(`simulated ENOSPC at ${failStage}`)
              err.code = 'ENOSPC'
              throw err
            }
          }
        })
      }, /simulated ENOSPC/)

      // 1a. Journal marker MUST exist and bind both previous_public_key and target_public_key
      const j = inspectRestoreJournal(stateA)
      assert.equal(j.exists, true, `journal must exist after crash at ${failStage}`)
      assert.equal(j.valid, true)
      assert.equal(j.journal.previous_public_key, pubA)
      assert.equal(j.journal.target_public_key, pubB)
      assert.equal(j.journal.same_identity, false)

      // 1b. Direct JS state readers MUST refuse to treat mixed state as valid!
      assert.equal(inspectSeed(stateA).state, 'restore_in_progress', `inspectSeed must fail closed at ${failStage}`)
      assert.equal(readEffectiveDevices(stateA).ok, false, `readEffectiveDevices must fail closed at ${failStage}`)

      // 1c. Key holder (server.mjs startup) MUST refuse to start with dedicated exit code 78!
      const rSrv = spawnSync(process.execPath, [serverMjs, '--state', stateA, '--bootstrap', '127.0.0.1:49800'], {
        encoding: 'utf8',
        timeout: 5000,
        env: cleanTestEnv()
      })
      assert.equal(rSrv.status, RESTORE_JOURNAL_EXIT_CODE, `server.mjs must exit ${RESTORE_JOURNAL_EXIT_CODE} at ${failStage}`)
      assert.match(rSrv.stderr, /interrupted restore|\.restore\.journal/)

      // 1d. Attempting to restore Identity A (or Identity C) while A->B journal is open
      //     MUST FAIL CLOSED with IDENTITY_MISMATCH — NEVER merge B's partially installed redeemed/ into A!
      assert.throws(
        () => restoreStateBackup(stateA, bkA, { force: true }),
        err => err instanceof SafeFsError && err.code === 'IDENTITY_MISMATCH',
        `restoring bkA during interrupted A->B at ${failStage} must fail closed`
      )
      assert.throws(
        () => restoreStateBackup(stateA, bkC, { force: true }),
        err => err instanceof SafeFsError && err.code === 'IDENTITY_MISMATCH',
        `restoring bkC during interrupted A->B at ${failStage} must fail closed`
      )
      assert.equal(inspectRestoreJournal(stateA).exists, true, 'failed wrong-identity roll-forward must leave journal intact')

      // 1e. Every normal CLI command MUST fail closed while journal exists!
      for (const cmdArgs of [
        ['--state', stateA, 'key'],
        ['--state', stateA, 'list'],
        ['--state', stateA, 'status'],
        ['--state', stateA, 'pair', 'ee'.repeat(32), 'nope'],
        ['--state', stateA, 'invite', '--label', 'nope'],
        ['--state', stateA, 'backup', path.join(tmp, 'nope.tar')],
        ['--state', stateA, 'doctor', '--no-net', '--json']
      ]) {
        const rCmd = runCli(cmdArgs)
        assert.equal(rCmd.status, 1, `${cmdArgs.join(' ')} must fail closed at ${failStage} (got ${rCmd.status})`)
      }

      // 1f. `restore --rollback` restores original Identity A completely and clears journal!
      const rRb = runCli(['--state', stateA, 'restore', '--rollback', '--json'])
      assert.equal(rRb.status, 0, `rollback failed at ${failStage}: ${rRb.stderr}`)
      const rbDoc = JSON.parse(rRb.stdout)
      assert.equal(rbDoc.rolled_back, true)
      assert.equal(rbDoc.public_key, pubA)
      assert.equal(inspectRestoreJournal(stateA).exists, false)
      assert.equal(inspectSeed(stateA).public_key, pubA)
      const effA = readEffectiveDevices(stateA)
      assert.equal(effA.ok, true)
      assert.ok(effA.keys.has(devA1) && effA.keys.has(devA2), `Identity A devices must be intact after rollback at ${failStage}`)
      assert.ok(!effA.keys.has(devB1) && !effA.keys.has(devB2), `Identity B devices must not exist after rollback at ${failStage}`)
    }

    // 2. Same-identity (A -> A) crash-injection at EVERY stage:
    //    add a post-backup revocation (devA3) & verify wrong-identity rejected + roll-forward preserves revocations + rollback works!
    pairDevice(stateA, devA3, 'a-later')
    unpairDevice(stateA, devA3, { waitSecs: 0 })
    for (const failStage of ['after_journal', 'after_revoked', 'after_allow', 'after_redeemed_install', 'before_journal_clear']) {
      assert.throws(() => {
        restoreStateBackup(stateA, bkA, {
          force: true,
          onStage: (st) => { if (st === failStage) throw new Error(`same-id crash at ${failStage}`) }
        })
      }, /same-id crash/)

      // Rejecting different identity during A->A journal
      assert.throws(
        () => restoreStateBackup(stateA, bkB, { force: true }),
        err => err instanceof SafeFsError && err.code === 'IDENTITY_MISMATCH'
      )

      // Roll forward with bkA succeeds cleanly and preserves devA3 revocation!
      const rSameFwd = restoreStateBackup(stateA, bkA, { force: true })
      assert.equal(rSameFwd.public_key, pubA)
      assert.equal(inspectRestoreJournal(stateA).exists, false)
      const effSame = readEffectiveDevices(stateA)
      assert.equal(effSame.ok, true)
      assert.ok(effSame.keys.has(devA1) && effSame.keys.has(devA2))
      assert.ok(!effSame.keys.has(devA3), `devA3 revocation must survive A->A roll-forward at ${failStage}`)
    }

    // 3. Crash-injection during rollbackStateRestore itself at EVERY stage -> idempotent re-run succeeds!
    for (const rbStage of ['after_redeemed_replace', 'after_revoked_replace', 'after_allow_replace', 'after_seed_replace', 'before_journal_clear']) {
      assert.throws(() => {
        restoreStateBackup(stateA, bkB, {
          force: true,
          onStage: (st) => { if (st === 'after_redeemed_install') throw new Error('interrupt before seed') }
        })
      }, /interrupt before seed/)
      assert.throws(() => {
        rollbackStateRestore(stateA, {
          onStage: (st) => { if (st === rbStage) throw new Error(`rollback crash at ${rbStage}`) }
        })
      }, /rollback crash/)
      assert.equal(inspectRestoreJournal(stateA).exists, true, `journal must stay present on rollback crash at ${rbStage}`)
      const rbDone = rollbackStateRestore(stateA)
      assert.equal(rbDone.rolled_back, true)
      assert.equal(rbDone.public_key, pubA)
      const effAfterRb = readEffectiveDevices(stateA)
      assert.equal(effAfterRb.ok, true)
      assert.ok(effAfterRb.keys.has(devA1) && effAfterRb.keys.has(devA2) && !effAfterRb.keys.has(devB1) && !effAfterRb.keys.has(devB2))
    }

    // 4. Recovery copy tampering AND broken symlinks MUST fail closed BEFORE modifying live files!
    assert.throws(() => {
      restoreStateBackup(stateA, bkB, {
        force: true,
        onStage: (st) => { if (st === 'after_redeemed_install') throw new Error('interrupt for tamper') }
      })
    }, /interrupt for tamper/)
    const jTamper = inspectRestoreJournal(stateA)
    const recDir = path.join(stateA, jTamper.journal.recovery_dir)
    const origRecSeed = fs.readFileSync(path.join(recDir, 'server.seed'))
    const origRecAllow = fs.readFileSync(path.join(recDir, 'allow.txt'))

    // 4a. Swapped server.seed in recovery copy -> fails closed (IDENTITY_MISMATCH)!
    fs.copyFileSync(path.join(stateC, 'server.seed'), path.join(recDir, 'server.seed'))
    fs.chmodSync(path.join(recDir, 'server.seed'), 0o600)
    assert.throws(
      () => rollbackStateRestore(stateA),
      err => err instanceof SafeFsError && err.code === 'IDENTITY_MISMATCH'
    )
    assert.throws(
      () => restoreStateBackup(stateA, bkB, { force: true }),
      err => err instanceof SafeFsError && err.code === 'IDENTITY_MISMATCH'
    )
    fs.writeFileSync(path.join(recDir, 'server.seed'), origRecSeed, { mode: 0o600 })

    // 4b. Broken symlink in recovery copy (fs.existsSync would return false and delete live file!) -> fails closed with SYMLINK!
    fs.unlinkSync(path.join(recDir, 'allow.txt'))
    fs.symlinkSync(path.join(tmp, 'does-not-exist-target'), path.join(recDir, 'allow.txt'))
    assert.equal(fs.existsSync(path.join(recDir, 'allow.txt')), false, 'fixture must be a broken symlink')
    const liveAllowBefore = fs.readFileSync(path.join(stateA, 'allow.txt'))
    assert.throws(
      () => rollbackStateRestore(stateA),
      err => err instanceof SafeFsError && err.code === 'SYMLINK'
    )
    assert.deepEqual(fs.readFileSync(path.join(stateA, 'allow.txt')), liveAllowBefore, 'broken recovery symlink must NOT delete live allow.txt')
    fs.unlinkSync(path.join(recDir, 'allow.txt'))
    fs.writeFileSync(path.join(recDir, 'allow.txt'), origRecAllow, { mode: 0o600 })

    // 4c. Tampered allow.txt content in recovery copy -> fails closed (RECOVERY_CORRUPT)!
    fs.writeFileSync(path.join(recDir, 'allow.txt'), '# tampered\n', { mode: 0o600 })
    assert.throws(
      () => rollbackStateRestore(stateA),
      err => err instanceof SafeFsError && err.code === 'RECOVERY_CORRUPT'
    )
    fs.writeFileSync(path.join(recDir, 'allow.txt'), origRecAllow, { mode: 0o600 })

    // 5. Docker container journal log rate-limiting: at most 1 log line per interval across restarts!
    const rLog1 = spawnSync(process.execPath, [serverMjs, '--state', stateA, '--bootstrap', '127.0.0.1:49800'], {
      encoding: 'utf8',
      timeout: 5000,
      env: cleanTestEnv({ HERMES_P2P_CONTAINER: '1', P2P_JOURNAL_LOG_INTERVAL_MS: '200' })
    })
    assert.equal(rLog1.status, RESTORE_JOURNAL_EXIT_CODE)
    assert.match(rLog1.stderr, /interrupted restore/)
    const rLog2 = spawnSync(process.execPath, [serverMjs, '--state', stateA, '--bootstrap', '127.0.0.1:49800'], {
      encoding: 'utf8',
      timeout: 5000,
      env: cleanTestEnv({ HERMES_P2P_CONTAINER: '1', P2P_JOURNAL_LOG_INTERVAL_MS: '60000' })
    })
    assert.equal(rLog2.status, RESTORE_JOURNAL_EXIT_CODE)
    assert.equal(rLog2.stderr.trim(), '', 'repeat container restart within 60s must rate-limit stderr log')
    await new Promise(resolve => setTimeout(resolve, 250))
    const rLog3 = spawnSync(process.execPath, [serverMjs, '--state', stateA, '--bootstrap', '127.0.0.1:49800'], {
      encoding: 'utf8',
      timeout: 5000,
      env: cleanTestEnv({ HERMES_P2P_CONTAINER: '1', P2P_JOURNAL_LOG_INTERVAL_MS: '200' })
    })
    assert.equal(rLog3.status, RESTORE_JOURNAL_EXIT_CODE)
    assert.match(rLog3.stderr, /interrupted restore/, 'log line must resume after interval elapses')

    // 6. Stale `.tmp.restore.*` & `.tmp.backup.*` sweep without following symlinks!
    const staleRestore = path.join(stateA, '.tmp.restore.stale999')
    fs.mkdirSync(path.join(staleRestore, 'extracted'), { recursive: true, mode: 0o700 })
    fs.writeFileSync(path.join(staleRestore, 'input.tar'), 'SECRET_ARCHIVE_BYTES', { mode: 0o600 })
    fs.writeFileSync(path.join(staleRestore, 'extracted', 'server.seed'), 'a'.repeat(64) + '\n', { mode: 0o600 })
    const staleBackup = path.join(stateA, '.tmp.backup.stale999')
    fs.mkdirSync(staleBackup, { mode: 0o700 })
    fs.writeFileSync(path.join(staleBackup, 'server.seed'), 'b'.repeat(64) + '\n', { mode: 0o600 })
    const outsideKeep = path.join(tmp, 'outside-do-not-delete')
    fs.mkdirSync(outsideKeep, { mode: 0o700 })
    fs.writeFileSync(path.join(outsideKeep, 'keep.txt'), 'safe\n')
    fs.symlinkSync(outsideKeep, path.join(stateA, '.tmp.restore.symlinked'))

    // 7. Root wrapper MUST NOT restart systemd unit when restore fails leaving .restore.journal!
    const cfgDir = path.join(tmp, 'etc')
    const stubBin = path.join(tmp, 'stub-bin')
    fs.mkdirSync(cfgDir, { mode: 0o755 })
    fs.mkdirSync(stubBin, { mode: 0o755 })
    fs.writeFileSync(path.join(cfgDir, 'rtest.env'), `INSTANCE=rtest\nMODE=systemd\nKEYHOLDER_USER=hermes-p2p-rtest\nSTATE_DIR=${stateA}\n`, { mode: 0o644 })
    const sysLog = path.join(tmp, 'sys-journal.log')
    const activeFile = path.join(tmp, 'rtest-active')
    fs.writeFileSync(activeFile, '1')
    fs.writeFileSync(path.join(stubBin, 'systemctl'), `#!/usr/bin/env node
import fs from 'node:fs'
const args = process.argv.slice(2)
fs.appendFileSync(${JSON.stringify(sysLog)}, JSON.stringify(args) + '\\n')
if (args[0] === 'is-active') {
  if (fs.existsSync(${JSON.stringify(activeFile)})) { console.log('active'); process.exit(0) }
  console.log('inactive'); process.exit(3)
}
if (args[0] === 'stop') { try { fs.unlinkSync(${JSON.stringify(activeFile)}) } catch {} process.exit(0) }
if (args[0] === 'start') { fs.writeFileSync(${JSON.stringify(activeFile)}, '1'); process.exit(0) }
process.exit(0)
`, { mode: 0o755 })
    fs.chmodSync(path.join(stubBin, 'systemctl'), 0o755)
    const failRunuser = path.join(stubBin, 'runuser')
    fs.writeFileSync(failRunuser, '#!/bin/sh\necho "simulated mid-restore failure" >&2\nexit 1\n', { mode: 0o755 })
    fs.chmodSync(failRunuser, 0o755)

    const rNoRestart = runCli(['--instance', 'rtest', '--config-dir', cfgDir, 'restore', bkB, '--force'], {
      PATH: `${stubBin}:/usr/local/bin:/usr/bin:/bin`,
      HERMES_P2P_TEST_FORCE_ROOT: '1',
      HERMES_P2P_RUNUSER_BIN: failRunuser
    })
    assert.equal(rNoRestart.status, 1)
    assert.match(rNoRestart.stderr, /NOT restarting/)
    assert.ok(!fs.readFileSync(sysLog, 'utf8').includes('"start"'), 'must NEVER restart unit while .restore.journal exists')

    // 8. Roll-forward with matching bkB completes cleanly to Identity B, clears journal + log marker, and sweeps stale temps!
    const rFwd = runCli(['--state', stateA, 'restore', bkB, '--force', '--json'])
    assert.equal(rFwd.status, 0, rFwd.stderr)
    assert.equal(JSON.parse(rFwd.stdout).public_key, pubB)
    assert.equal(inspectRestoreJournal(stateA).exists, false)
    assert.equal(fs.existsSync(path.join(stateA, RESTORE_JOURNAL_LOG_MARKER)), false, 'journal log marker must be cleaned up on clear')
    assert.equal(fs.existsSync(staleRestore), false, 'stale .tmp.restore.* must be swept')
    assert.equal(fs.existsSync(staleBackup), false, 'stale .tmp.backup.* must be swept')
    assert.equal(fs.readFileSync(path.join(outsideKeep, 'keep.txt'), 'utf8'), 'safe\n', 'symlinked .tmp.restore.* must NEVER delete outside dir')
    const effB = readEffectiveDevices(stateA)
    assert.equal(effB.ok, true)
    assert.ok(effB.keys.has(devB1) && effB.keys.has(devB2))
    assert.ok(!effB.keys.has(devA1) && !effB.keys.has(devA2))
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})

test('authoritative runtime-lock quiescence: real server.mjs (relative --state & pid:1 Docker status.json), reverse lock exclusion, flock errors fail closed, systemd checks, backup parent symlink, invite-revoke nlink>=3', async () => {
  const tmp = mkTempDir('p2p-quiesce-edge-')
  let srvProc = null
  try {
    const stateDir = path.join(tmp, 'rel-state')
    const { publicKey } = createOrReadKey(stateDir)
    const dev1 = '11'.repeat(32)
    pairDevice(stateDir, dev1, 'd1')
    const bkInitial = path.join(tmp, 'init-bk.tar')
    createStateBackup(stateDir, bkInitial)

    // 1. Launch a REAL src/server.mjs with a RELATIVE `--state ./rel-state`
    //    and wait until it holds `.server.lock` (even if status.json is removed!).
    const serverMjs = path.join(REPO, 'src', 'server.mjs')
    srvProc = spawn(process.execPath, [serverMjs, '--state', './rel-state', '--bootstrap', '127.0.0.1:1'], {
      cwd: tmp,
      env: cleanTestEnv({ P2P_HOST: '127.0.0.1' }),
      stdio: ['ignore', 'pipe', 'pipe']
    })

    // Wait for status.json to appear (proving server acquired .server.lock and initialized)
    const deadline = Date.now() + 8000
    while (Date.now() < deadline && !fs.existsSync(path.join(stateDir, 'status.json'))) {
      if (srvProc.exitCode !== null) throw new Error(`server.mjs exited unexpectedly: ${srvProc.exitCode}`)
      await new Promise(r => setTimeout(r, 50))
    }
    assert.ok(fs.existsSync(path.join(stateDir, SERVER_RUNTIME_LOCK_NAME)), 'server.mjs must create and lock .server.lock')

    // 1a. Live server with status.json DELETED MUST STILL BLOCK backup & restore (authoritative runtime lock)!
    try { fs.unlinkSync(path.join(stateDir, 'status.json')) } catch {}
    assert.throws(
      () => createStateBackupBuffer(stateDir),
      err => err instanceof LockError && err.code === 'SIDECAR_RUNNING'
    )
    assert.throws(
      () => restoreStateBackup(stateDir, bkInitial, { force: true }),
      err => err instanceof LockError && err.code === 'SIDECAR_RUNNING'
    )

    // 1b. Stop real server.mjs, then write a REALISTIC Docker container `status.json` with `pid: 1`!
    srvProc.kill('SIGTERM')
    await new Promise(resolve => srvProc.once('exit', resolve))
    srvProc = null

    fs.writeFileSync(path.join(stateDir, 'status.json'), JSON.stringify({
      version: 1,
      ts: new Date().toISOString(),
      pid: 1,
      public_key: publicKey,
      dht: 'ok',
      announced: true,
      tickets: 'ok',
      api_port: 8642,
      paired: 1,
      connections: 0,
      last_error: null
    }, null, 2) + '\n', { mode: 0o600 })

    // Stopped server with realistic Docker `pid: 1` status.json -> backup, restore, AND rollback MUST SUCCEED!
    const bkPid1 = createStateBackupBuffer(stateDir)
    assert.equal(bkPid1.public_key, publicKey)
    bkPid1.tarBuffer.fill(0)
    const rsPid1 = restoreStateBackup(stateDir, bkInitial, { force: true })
    assert.equal(rsPid1.public_key, publicKey)

    // Also verify `restore --rollback` succeeds when status.json has `pid: 1`!
    assert.throws(() => {
      restoreStateBackup(stateDir, bkInitial, {
        force: true,
        onStage: (st) => { if (st === 'after_journal') throw new Error('stop for pid1 rollback') }
      })
    }, /stop for pid1 rollback/)
    fs.writeFileSync(path.join(stateDir, 'status.json'), JSON.stringify({ version: 1, ts: new Date().toISOString(), pid: 1 }), { mode: 0o600 })
    const rbPid1 = rollbackStateRestore(stateDir)
    assert.equal(rbPid1.rolled_back, true)
    assert.equal(rbPid1.public_key, publicKey)

    // 1c. Reverse exclusion: while backup/restore holds LOCK_EX on .server.lock, server.mjs refuses to start!
    const qLock = acquireServerQuiescenceLock(stateDir)
    try {
      const rSrvBlocked = spawnSync(process.execPath, [serverMjs, '--state', stateDir, '--bootstrap', '127.0.0.1:1'], {
        encoding: 'utf8',
        timeout: 5000,
        env: cleanTestEnv({ P2P_HOST: '127.0.0.1' })
      })
      assert.equal(rSrvBlocked.status, 1, 'server.mjs must refuse startup while backup/restore holds .server.lock')
      assert.match(rSrvBlocked.stderr, /runtime lock/)
    } finally {
      qLock.release()
    }

    // 1d. Fail-closed on ANY lock uncertainty/error (missing flock, non-1 error exit, symlinked .server.lock)!
    assert.throws(
      () => createStateBackupBuffer(stateDir, { lockOpts: { flockBin: path.join(tmp, 'no-such-flock') } }),
      err => err instanceof LockError && err.code === 'FLOCK_MISSING'
    )
    const badFlock = path.join(tmp, 'bad-flock')
    fs.writeFileSync(badFlock, '#!/bin/sh\nexit 2\n', { mode: 0o755 })
    fs.chmodSync(badFlock, 0o755)
    assert.throws(
      () => createStateBackupBuffer(stateDir, { lockOpts: { flockBin: badFlock } }),
      err => err instanceof LockError
    )
    const lockPath = path.join(stateDir, SERVER_RUNTIME_LOCK_NAME)
    fs.unlinkSync(lockPath)
    fs.symlinkSync(path.join(tmp, 'outside-lock'), lockPath)
    assert.throws(
      () => createStateBackupBuffer(stateDir),
      err => err instanceof SafeFsError && err.code === 'NOT_REGULAR'
    )
    fs.unlinkSync(lockPath)

    // 2. systemd mode quiescence: BOTH root wrapper AND non-root CLI fail closed on active or unknown `systemctl is-active`!
    const cfgDir = path.join(tmp, 'etc')
    const stubBin = path.join(tmp, 'stub-bin')
    fs.mkdirSync(cfgDir, { mode: 0o755 })
    fs.mkdirSync(stubBin, { mode: 0o755 })
    fs.writeFileSync(path.join(cfgDir, 'prod.env'), `INSTANCE=prod\nMODE=systemd\nKEYHOLDER_USER=hermes-p2p-prod\nSTATE_DIR=${stateDir}\n`, { mode: 0o644 })
    fs.writeFileSync(path.join(stubBin, 'systemctl'), '#!/bin/sh\necho unknown\nexit 1\n', { mode: 0o755 })
    fs.chmodSync(path.join(stubBin, 'systemctl'), 0o755)
    const stubRunuser = path.join(stubBin, 'runuser')
    fs.writeFileSync(stubRunuser, '#!/bin/sh\nexit 0\n', { mode: 0o755 })
    fs.chmodSync(stubRunuser, 0o755)

    const rUnknownSys = runCli(['--instance', 'prod', '--config-dir', cfgDir, 'backup', path.join(tmp, 'out.tar')], {
      PATH: `${stubBin}:/usr/local/bin:/usr/bin:/bin`,
      HERMES_P2P_TEST_FORCE_ROOT: '1',
      HERMES_P2P_RUNUSER_BIN: stubRunuser
    })
    assert.equal(rUnknownSys.status, 1, 'root unknown systemctl is-active state must fail closed')
    assert.match(rUnknownSys.stderr, /cannot verify .* is stopped/)

    // Non-root systemd mode (without --state) also queries systemctl is-active and fails closed on unknown/active!
    const rNonRootUnknown = runCli(['--instance', 'prod', '--config-dir', cfgDir, 'backup', path.join(tmp, 'out2.tar')], {
      PATH: `${stubBin}:/usr/local/bin:/usr/bin:/bin`
    })
    assert.equal(rNonRootUnknown.status, 1, 'non-root unknown systemctl is-active state must fail closed')
    assert.match(rNonRootUnknown.stderr, /cannot verify .* is stopped/)

    // 3. Symlinked parent directory pointing into stateDir/redeemed MUST be refused on backup!
    const redDir = path.join(stateDir, 'redeemed')
    fs.mkdirSync(redDir, { mode: 0o700 })
    const evilLink = path.join(tmp, 'link-to-redeemed')
    fs.symlinkSync(redDir, evilLink)
    assert.throws(
      () => createStateBackup(stateDir, path.join(evilLink, 'drop.tar')),
      err => err instanceof SafeFsError && (err.code === 'SYMLINK' || err.code === 'NOT_DIR' || err.code === 'UNSAFE_PATH')
    )
    assert.deepEqual(fs.readdirSync(redDir), [])

    // 4. invite-revoke MUST still revoke redeemed/<id>.json even when nlink >= 3!
    const invId = '99999999999999999999999999999999'
    const devRed = '77'.repeat(32)
    const redPath = path.join(redDir, `${invId}.json`)
    fs.writeFileSync(redPath, JSON.stringify({
      version: 1, id: invId, device_public_key: devRed, label: 'nlink3-dev', redeemed_at: 1700000500
    }, null, 2) + '\n', { mode: 0o600 })
    fs.linkSync(redPath, path.join(tmp, 'ext-hardlink-1'))
    fs.linkSync(redPath, path.join(tmp, 'ext-hardlink-2'))
    assert.equal(fs.lstatSync(redPath).nlink, 3)

    const revRes = revokeInvite(stateDir, invId, { waitSecs: 0 })
    assert.equal(revRes.was_redeemed, true)
    assert.equal(revRes.device_key, devRed)
    assert.ok(fs.readFileSync(path.join(stateDir, 'revoked.txt'), 'utf8').includes(devRed))
    assert.equal(inspectSeed(stateDir).public_key, publicKey)
  } finally {
    if (srvProc && srvProc.exitCode === null) {
      try { srvProc.kill('SIGKILL') } catch {}
    }
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})

test('stale-temp cleanup confinement (codex 1): never writes/overwrites outside state via symlinked intermediate dirs or hardlinks, and only unlinks exact temp patterns', () => {
  const tmp = mkTempDir('p2p-stale-confine-')
  try {
    const stateDir = path.join(tmp, 'state')
    const { publicKey } = createOrReadKey(stateDir)
    pairDevice(stateDir, '11'.repeat(32), 'dev1')

    // Outside sentinels that MUST remain byte-for-byte untouched!
    const outsideDir = path.join(tmp, 'outside-dir')
    fs.mkdirSync(outsideDir, { mode: 0o700 })
    const symDirSentinel = path.join(outsideDir, 'server.seed')
    const symDirSentinelBytes = 'OUTSIDE_SYMLINK_DIR_SENTINEL_DO_NOT_WIPE\n'
    fs.writeFileSync(symDirSentinel, symDirSentinelBytes, { mode: 0o600 })

    const hardlinkSeedSentinel = path.join(tmp, 'outside-hardlink-seed.txt')
    const hardlinkSeedBytes = 'OUTSIDE_HARDLINK_SEED_SENTINEL_DO_NOT_WIPE\n'
    fs.writeFileSync(hardlinkSeedSentinel, hardlinkSeedBytes, { mode: 0o600 })

    const hardlinkTarSentinel = path.join(tmp, 'outside-hardlink-tar.txt')
    const hardlinkTarBytes = 'OUTSIDE_HARDLINK_TAR_SENTINEL_DO_NOT_WIPE\n'
    fs.writeFileSync(hardlinkTarSentinel, hardlinkTarBytes, { mode: 0o600 })

    const symFileSentinel = path.join(tmp, 'outside-sym-file.txt')
    const symFileBytes = 'OUTSIDE_SYM_FILE_SENTINEL_DO_NOT_WIPE\n'
    fs.writeFileSync(symFileSentinel, symFileBytes, { mode: 0o600 })

    const symLogSentinel = path.join(tmp, 'outside-log-file.txt')
    const symLogBytes = 'OUTSIDE_LOG_SENTINEL_DO_NOT_DELETE\n'
    fs.writeFileSync(symLogSentinel, symLogBytes, { mode: 0o600 })

    // 1. Intermediate symlink inside `.tmp.restore.*`: `.tmp.restore.evil01/extracted -> outsideDir`
    const evil1 = path.join(stateDir, '.tmp.restore.evil01')
    fs.mkdirSync(evil1, { mode: 0o700 })
    fs.symlinkSync(outsideDir, path.join(evil1, 'extracted'))

    // 2. Hardlinked `server.seed`, `extracted/server.seed`, and `input.tar` inside `.tmp.restore.evil02`
    const evil2 = path.join(stateDir, '.tmp.restore.evil02')
    fs.mkdirSync(path.join(evil2, 'extracted'), { recursive: true, mode: 0o700 })
    fs.linkSync(hardlinkSeedSentinel, path.join(evil2, 'server.seed'))
    fs.linkSync(hardlinkSeedSentinel, path.join(evil2, 'extracted', 'server.seed'))
    fs.linkSync(hardlinkTarSentinel, path.join(evil2, 'input.tar'))

    // 3. Direct file symlink `.tmp.restore.evil03/server.seed -> symFileSentinel`
    const evil3 = path.join(stateDir, '.tmp.restore.evil03')
    fs.mkdirSync(evil3, { mode: 0o700 })
    fs.symlinkSync(symFileSentinel, path.join(evil3, 'server.seed'))

    // 4. Non-matching temp names inside stateDir MUST NOT be touched
    const keepCustom = path.join(stateDir, '.tmp.custom-keep')
    const keepShort = path.join(stateDir, '.tmp.backup.ab')
    const keepBadLog = path.join(stateDir, '.tmp.restore-journal.log.notpid')
    fs.mkdirSync(keepCustom, { mode: 0o700 })
    fs.writeFileSync(path.join(keepCustom, 'note.txt'), 'keep\n', { mode: 0o600 })
    fs.mkdirSync(keepShort, { mode: 0o700 })
    fs.writeFileSync(keepBadLog, 'keep-log\n', { mode: 0o600 })

    // 5. Valid confined stale temp dir & valid stale log file SHOULD be swept, while symlinked log file MUST NOT touch target
    const validStale = path.join(stateDir, '.tmp.restore.valid01')
    fs.mkdirSync(path.join(validStale, 'extracted'), { recursive: true, mode: 0o700 })
    fs.writeFileSync(path.join(validStale, 'extracted', 'server.seed'), 'a'.repeat(64) + '\n', { mode: 0o600 })
    const validLog = path.join(stateDir, '.tmp.restore-journal.log.4242.deadbeef')
    fs.writeFileSync(validLog, 'stale\n', { mode: 0o600 })
    const symLog = path.join(stateDir, '.tmp.restore-journal.log.4242.cafebabe')
    fs.symlinkSync(symLogSentinel, symLog)

    // Ordinary backup triggers locked stale-temp cleanup
    const bk = createStateBackupBuffer(stateDir)
    assert.equal(bk.public_key, publicKey)
    bk.tarBuffer.fill(0)

    // Every outside sentinel MUST be 100% intact (never zeroed, never deleted)
    assert.equal(fs.readFileSync(symDirSentinel, 'utf8'), symDirSentinelBytes, 'symlinked intermediate extracted/ must NEVER overwrite outside server.seed')
    assert.equal(fs.readFileSync(hardlinkSeedSentinel, 'utf8'), hardlinkSeedBytes, 'hardlinked server.seed must NEVER overwrite external inode')
    assert.equal(fs.lstatSync(hardlinkSeedSentinel).nlink, 1)
    assert.equal(fs.readFileSync(hardlinkTarSentinel, 'utf8'), hardlinkTarBytes, 'hardlinked input.tar must NEVER overwrite external inode')
    assert.equal(fs.lstatSync(hardlinkTarSentinel).nlink, 1)
    assert.equal(fs.readFileSync(symFileSentinel, 'utf8'), symFileBytes, 'symlinked file must NEVER overwrite external target')
    assert.equal(fs.readFileSync(symLogSentinel, 'utf8'), symLogBytes, 'symlinked temp log must NEVER delete external target')

    // Abandoned stage dirs & valid stale log were safely removed
    assert.equal(fs.existsSync(evil1), false)
    assert.equal(fs.existsSync(evil2), false)
    assert.equal(fs.existsSync(evil3), false)
    assert.equal(fs.existsSync(validStale), false)
    assert.equal(fs.existsSync(validLog), false)

    // Non-matching entries inside stateDir were NOT unlinked
    assert.equal(fs.existsSync(path.join(keepCustom, 'note.txt')), true, 'non-matching .tmp.* dir must not be swept')
    assert.equal(fs.existsSync(keepShort), true, 'too-short .tmp.backup.* name must not be swept')
    assert.equal(fs.existsSync(keepBadLog), true, 'non-matching .tmp.restore-journal.log.* must not be swept')
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})

test('active & journaled restore stage protection (codex 2 / claude 1): sweep requires exclusive lock, protects journal-referenced stage, and concurrent backup during restore leaves restore resumable', async () => {
  const tmp = mkTempDir('p2p-restore-conc-')
  try {
    const stateA = path.join(tmp, 'state-a')
    const stateB = path.join(tmp, 'state-b')
    const { publicKey: pubA } = createOrReadKey(stateA)
    const { publicKey: pubB } = createOrReadKey(stateB)
    pairDevice(stateA, '11'.repeat(32), 'a1')
    pairDevice(stateB, '22'.repeat(32), 'b1')
    const bkA = path.join(tmp, 'bk-a.tar')
    const bkB = path.join(tmp, 'bk-b.tar')
    createStateBackup(stateA, bkA, { instanceName: 'a' })
    createStateBackup(stateB, bkB, { instanceName: 'b' })

    // 1. cleanupStaleStageTemps MUST refuse to run without lockHeld: true
    assert.throws(
      () => cleanupStaleStageTemps(stateA),
      err => err instanceof LockError && err.code === 'LOCK_REQUIRED'
    )

    // 2. Pre-lock race (Codex 2 / Claude 1 exact scenario):
    //    Hold .allow.lock while launching restore in a child process; verify restore creates NO
    //    .tmp.restore.* stage dir before acquiring the exclusive lock!
    const holdAllow = acquireAllowLock(stateA)
    let restoreChild = null
    try {
      const stateMjsUrl = `file://${path.join(REPO, 'src', 'state.mjs')}`
      restoreChild = spawn(process.execPath, [
        '--input-type=module', '-e',
        `import { restoreStateBackup } from ${JSON.stringify(stateMjsUrl)};
         const r = restoreStateBackup(${JSON.stringify(stateA)}, ${JSON.stringify(bkB)}, { force: true, lockOpts: { timeoutSec: 10 } });
         console.log(JSON.stringify(r));`
      ], { encoding: 'utf8', env: cleanTestEnv() })

      await new Promise(resolve => setTimeout(resolve, 400))
      const prematureStages = fs.readdirSync(stateA).filter(n => n.startsWith('.tmp.restore.'))
      assert.deepEqual(prematureStages, [], 'restore MUST NOT create .tmp.restore.* before acquiring the exclusive lock')
    } finally {
      holdAllow.release()
    }
    const childExit = await new Promise((resolve, reject) => {
      let out = ''
      let err = ''
      restoreChild.stdout.on('data', d => { out += d })
      restoreChild.stderr.on('data', d => { err += d })
      restoreChild.once('error', reject)
      restoreChild.once('exit', code => resolve({ code, out, err }))
    })
    assert.equal(childExit.code, 0, `queued restore must succeed cleanly: ${childExit.err}`)
    assert.equal(JSON.parse(childExit.out).public_key, pubB)

    // 3. Concurrent backup WHILE restore is actively staging (inside exclusive lock) + mid-restore interruption:
    //    Restore holds .allow.lock + .server.lock throughout staging; concurrent backup fails with LOCK_TIMEOUT
    //    without touching the active stage; then restore crashes at after_journal, another concurrent backup
    //    fails with RESTORE_IN_PROGRESS without touching the journal or stage, and restore remains 100% resumable!
    let sawActiveStage = null
    let backupDuringStage = null
    assert.throws(() => {
      restoreStateBackup(stateA, bkA, {
        force: true,
        onStage: (st) => {
          if (st === 'after_stage') {
            const stages = fs.readdirSync(stateA).filter(n => n.startsWith('.tmp.restore.'))
            assert.equal(stages.length, 1, 'active restore must have its own locked stage dir')
            sawActiveStage = stages[0]
            const stateMjsUrl = `file://${path.join(REPO, 'src', 'state.mjs')}`
            backupDuringStage = spawnSync(process.execPath, [
              '--input-type=module', '-e',
              `import { createStateBackupBuffer } from ${JSON.stringify(stateMjsUrl)};
               try {
                 createStateBackupBuffer(${JSON.stringify(stateA)}, { lockOpts: { timeoutSec: 1 } });
                 console.log('UNEXPECTED_OK');
               } catch (e) {
                 console.log(JSON.stringify({ name: e.name, code: e.code, message: e.message }));
                 process.exit(2);
               }`
            ], { encoding: 'utf8', env: cleanTestEnv(), timeout: 8000 })
            assert.equal(fs.existsSync(path.join(stateA, sawActiveStage)), true, 'concurrent backup MUST NOT delete active restore stage dir')
          }
          if (st === 'after_journal') {
            throw new Error('simulated crash during restore')
          }
        }
      })
    }, /simulated crash during restore/)

    assert.ok(sawActiveStage, 'after_stage hook must have run')
    assert.equal(backupDuringStage.status, 2, `concurrent backup during active restore must fail closed: ${backupDuringStage.stdout} ${backupDuringStage.stderr}`)
    const bkStageErr = JSON.parse(backupDuringStage.stdout.trim())
    assert.equal(bkStageErr.code, 'LOCK_TIMEOUT', 'concurrent backup during active restore must be blocked by exclusive lock')

    // Verify .restore.journal recorded stage_dir and is intact
    const jInfo = inspectRestoreJournal(stateA)
    assert.equal(jInfo.exists, true)
    assert.equal(jInfo.valid, true)
    assert.equal(jInfo.journal.stage_dir, sawActiveStage)

    // 4. Simulate SIGKILLed restore whose journal-referenced stage dir is still on disk alongside an orphan stage dir:
    const refStagePath = path.join(stateA, sawActiveStage)
    fs.mkdirSync(path.join(refStagePath, 'extracted'), { recursive: true, mode: 0o700 })
    fs.writeFileSync(path.join(refStagePath, 'extracted', 'marker.txt'), 'referenced-by-journal\n', { mode: 0o600 })
    const orphanStagePath = path.join(stateA, '.tmp.restore.orphan01')
    fs.mkdirSync(orphanStagePath, { mode: 0o700 })
    fs.writeFileSync(path.join(orphanStagePath, 'junk.txt'), 'orphan\n', { mode: 0o600 })

    // Concurrent backup after crash fails closed with RESTORE_IN_PROGRESS and touches NOTHING
    assert.throws(
      () => createStateBackupBuffer(stateA),
      err => err instanceof SafeFsError && err.code === 'RESTORE_IN_PROGRESS'
    )
    assert.equal(fs.existsSync(refStagePath), true, 'backup during interrupted restore must leave journal-referenced stage intact')
    assert.equal(fs.existsSync(orphanStagePath), true, 'backup rejected on journal must not sweep')

    // Locked sweep while journal exists NEVER sweeps the journal-referenced stage, while sweeping unrelated orphans
    cleanupStaleStageTemps(stateA, { lockHeld: true })
    assert.equal(fs.existsSync(path.join(refStagePath, 'extracted', 'marker.txt')), true, 'stage referenced by .restore.journal must NEVER be swept')
    assert.equal(fs.existsSync(orphanStagePath), false, 'unreferenced orphan stage may be swept')

    // Wrong-identity roll-forward fails closed AND leaves journal-referenced stage untouched
    assert.throws(
      () => restoreStateBackup(stateA, bkB, { force: true }),
      err => err instanceof SafeFsError && err.code === 'IDENTITY_MISMATCH'
    )
    assert.equal(fs.existsSync(path.join(refStagePath, 'extracted', 'marker.txt')), true, 'failed roll-forward must leave journal-referenced stage intact')

    // Corrupt journal fails closed in cleanupStaleStageTemps (sweeps nothing)
    const origJournalRaw = fs.readFileSync(jInfo.path)
    const orphan2 = path.join(stateA, '.tmp.restore.orphan02')
    fs.mkdirSync(orphan2, { mode: 0o700 })
    fs.writeFileSync(jInfo.path, '{corrupt json', { mode: 0o600 })
    cleanupStaleStageTemps(stateA, { lockHeld: true })
    assert.equal(fs.existsSync(refStagePath), true, 'corrupt journal must fail closed and sweep nothing')
    assert.equal(fs.existsSync(orphan2), true, 'corrupt journal must fail closed and sweep nothing')
    fs.writeFileSync(jInfo.path, origJournalRaw, { mode: 0o600 })

    // Finally, resume the restore (roll-forward with bkA) -> succeeds cleanly, clears journal, and sweeps abandoned stages!
    const resumed = restoreStateBackup(stateA, bkA, { force: true })
    assert.equal(resumed.public_key, pubA)
    assert.equal(inspectRestoreJournal(stateA).exists, false)
    assert.equal(fs.existsSync(refStagePath), false, 'once journal clears, previously referenced abandoned stage is cleaned up')
    assert.equal(fs.existsSync(orphan2), false)
    const effAfter = readEffectiveDevices(stateA)
    assert.equal(effAfter.ok, true)
    assert.ok(effAfter.keys.has('11'.repeat(32)))
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})

test('QR invite stream contract matrix (real PTY + injected streams), flags, --json freeze, non-fatal error, and secret leak scan', async () => {
  const tmp = mkTempDir('p2p-cli-qr-')
  try {
    const stateDir = path.join(tmp, 'state')
    createOrReadKey(stateDir)
    const seedSecret = fs.readFileSync(path.join(stateDir, 'server.seed'), 'utf8').trim()

    const makeMemStream = (isTTY, columns = undefined) => {
      let buf = ''
      return {
        isTTY,
        columns,
        write (chunk) { buf += String(chunk); return true },
        text () { return buf }
      }
    }

    // 1. Flag validation & conflicts exit 2 BEFORE minting any invite
    const badInvocations = [
      ['--state', stateDir, 'invite', '--qr=bogus'],
      ['--state', stateDir, 'invite', '--qr='],
      ['--state', stateDir, 'invite', '--qr', '--no-qr'],
      ['--state', stateDir, 'invite', '--qr=ascii', '--no-qr'],
      ['--state', stateDir, 'invite', '--qr=auto', '--no-qr'],
      ['--state', stateDir, 'invite', '--qr-columns=19'],
      ['--state', stateDir, 'invite', '--qr-columns=1001'],
      ['--state', stateDir, 'invite', '--qr-columns=abc'],
      ['--state', stateDir, 'invite', '--qr-columns'],
      ['--state', stateDir, 'invite', '--qr-too-narrow=0'],
      ['--state', stateDir, 'invite', '--qr-too-narrow=20'],
      ['--state', stateDir, 'invite', '--qr-too-narrow=abc'],
      ['--state', stateDir, 'invite', '--qr-columns=80', '--qr-too-narrow=15'],
      ['--state', stateDir, 'invite', '--qr-only'],
      ['--state', stateDir, 'invite', '--qr-file', '/tmp/nope.png'],
      // QR flags outside `invite` MUST be rejected with UsageError (exit 2)
      ['--state', stateDir, 'list', '--qr'],
      ['--state', stateDir, '--qr', 'key'],
      ['--state', stateDir, 'status', '--no-qr'],
      ['--state', stateDir, 'key', '--qr-columns=80'],
      ['--state', stateDir, 'key', '--qr-too-narrow=15'],
      ['--state', stateDir, 'list', '--qr-no-color'],
      ['--qr', 'version'],
      ['--qr']
    ]
    for (const argv of badInvocations) {
      const rBad = runCli(argv)
      assert.equal(rBad.status, 2, `expected exit 2 for ${argv.join(' ')}, got ${rBad.status}: ${rBad.stderr}`)
    }
    assert.equal(fs.existsSync(path.join(stateDir, 'invites')), false, 'invalid QR flags must fail BEFORE creating any invite')

    // 2. parseArgv & bin/hermes-p2p scanner handle pre-subcommand and post-subcommand single-token QR flags
    assert.equal(parseArgv(['--qr=ascii', 'invite']).cmd, 'invite')
    assert.equal(parseArgv(['--qr=ascii', 'invite']).cmdFlags.qr, 'ascii')
    assert.equal(parseArgv(['--qr', 'invite']).cmd, 'invite')
    assert.equal(parseArgv(['--qr', 'invite']).cmdFlags.qr, 'unicode')
    assert.equal(parseArgv(['--no-qr', 'invite']).cmd, 'invite')
    assert.equal(parseArgv(['invite', '--qr', '--ttl', '5m']).cmdFlags.ttl, '5m')
    assert.equal(parseArgv(['invite', '--qr', '--ttl', '5m']).cmdFlags.qr, 'unicode')

    // 3. Real PTY: BOTH stdout & stderr TTY -> auto prints Unicode QR + caption on stderr, exact `code\n` on stdout
    const rPtyBoth = runWithPty(BIN_CLI, ['--state', stateDir, 'invite', '--label', 'pty-both'], {
      env: cleanTestEnv({ TERM: 'xterm-256color', LANG: 'en_US.UTF-8' }),
      stdoutTty: true,
      stderrTty: true,
      cols: 100
    })
    assert.equal(rPtyBoth.status, 0, rPtyBoth.stderr)
    assert.match(rPtyBoth.stdout, /^hermes-p2p-v1:[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{6}\n$/)
    const ptyCode = rPtyBoth.stdout.trim()
    const ptyDec = decodeInvite(ptyCode)
    assert.ok(rPtyBoth.stderr.includes(QR_SGR_BLACK_ON_WHITE), 'both-TTY auto must render coloured QR on stderr')
    assert.ok(rPtyBoth.stderr.includes('\u2588') || rPtyBoth.stderr.includes('\u2580'), 'both-TTY UTF-8 auto must render Unicode half-blocks')
    assert.ok(rPtyBoth.stderr.includes(QR_CAPTION), 'both-TTY QR must include security caption')
    // No plaintext secret or raw invite code in stderr even when QR is shown!
    for (const secret of [ptyCode, ptyDec.tB64u, ptyDec.authB64u, ptyDec.listenerSeedHex, seedSecret]) {
      assert.equal(rPtyBoth.stderr.includes(secret), false, 'stderr must NEVER contain plaintext invite secret')
    }

    // 4. Real PTY: stdout piped + stderr TTY (simulating `CODE=$(hermes-p2p invite)`) -> NO QR on stderr, exact `code\n` on stdout!
    const rCapture = runWithPty(BIN_CLI, ['--state', stateDir, 'invite', '--label', 'stdout-pipe'], {
      env: cleanTestEnv({ TERM: 'xterm-256color', LANG: 'en_US.UTF-8' }),
      stdoutTty: false,
      stderrTty: true,
      cols: 100
    })
    assert.equal(rCapture.status, 0, rCapture.stderr)
    assert.match(rCapture.stdout, /^hermes-p2p-v1:[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{6}\n$/)
    assert.equal(rCapture.stderr.includes(QR_SGR_BLACK_ON_WHITE), false, 'stdout capture must NOT splash QR onto stderr TTY')
    assert.equal(rCapture.stderr.includes(QR_CAPTION), false)

    // 5. Real shell `CODE=$(...)` capture gets ONLY the code (zero QR, zero metadata)
    const rShellCapture = spawnSync('/bin/sh', [
      '-eu', '-c',
      'CODE="$("$1" --state "$2" invite --label shell-cap --qr=ascii)"; printf "CAPTURED=%s\\n" "$CODE"',
      '_', BIN_CLI, stateDir
    ], { encoding: 'utf8', env: cleanTestEnv({ COLUMNS: '160' }) })
    assert.equal(rShellCapture.status, 0, rShellCapture.stderr)
    assert.match(rShellCapture.stdout, /^CAPTURED=hermes-p2p-v1:[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{6}\n$/)
    assert.ok(rShellCapture.stderr.includes('##'), 'forced --qr=ascii renders ASCII QR on stderr while stdout stays clean')

    // 6. Real PTY: --no-qr suppresses QR even when both stdout & stderr are TTYs
    const rPtyNoQr = runWithPty(BIN_CLI, ['--no-qr', '--state', stateDir, 'invite', '--label', 'pty-noqr'], {
      env: cleanTestEnv({ TERM: 'xterm-256color', LANG: 'en_US.UTF-8' }),
      stdoutTty: true,
      stderrTty: true,
      cols: 100
    })
    assert.equal(rPtyNoQr.status, 0, rPtyNoQr.stderr)
    assert.match(rPtyNoQr.stdout, /^hermes-p2p-v1:/)
    assert.equal(rPtyNoQr.stderr.includes(QR_SGR_BLACK_ON_WHITE), false)
    assert.equal(rPtyNoQr.stderr.includes(QR_CAPTION), false)

    // 7. Real PTY + NO_COLOR=1 in auto mode -> suppressed with exact note
    const rPtyNoColor = runWithPty(BIN_CLI, ['--state', stateDir, 'invite', '--label', 'pty-nocolor'], {
      env: cleanTestEnv({ TERM: 'xterm-256color', LANG: 'en_US.UTF-8', NO_COLOR: '1' }),
      stdoutTty: true,
      stderrTty: true,
      cols: 100
    })
    assert.equal(rPtyNoColor.status, 0, rPtyNoColor.stderr)
    assert.ok(rPtyNoColor.stderr.includes(QR_NO_COLOR_AUTO_NOTE))
    assert.equal(rPtyNoColor.stderr.includes('\x1b'), false)

    // 7b. Real PTY + empty NO_COLOR='' -> per no-color.org, empty NO_COLOR does NOT suppress colour!
    const rPtyEmptyNoColor = runWithPty(BIN_CLI, ['--state', stateDir, 'invite', '--label', 'pty-empty-nocolor'], {
      env: cleanTestEnv({ TERM: 'xterm-256color', LANG: 'en_US.UTF-8', NO_COLOR: '' }),
      stdoutTty: true,
      stderrTty: true,
      cols: 100
    })
    assert.equal(rPtyEmptyNoColor.status, 0, rPtyEmptyNoColor.stderr)
    assert.equal(rPtyEmptyNoColor.stderr.includes(QR_NO_COLOR_AUTO_NOTE), false)
    assert.ok(rPtyEmptyNoColor.stderr.includes(QR_SGR_BLACK_ON_WHITE))
    assert.ok(rPtyEmptyNoColor.stderr.includes(QR_CAPTION))

    // 8. Forced --qr=ascii before subcommand (`bin/hermes-p2p --qr=ascii invite`) with NO_COLOR=1 -> uncoloured ASCII + polarity note + pure ASCII caption
    const rForcedAscii = runCli(['--qr=ascii', '--state', stateDir, 'invite', '--label', 'forced-ascii'], {
      NO_COLOR: '1',
      COLUMNS: '160'
    })
    assert.equal(rForcedAscii.status, 0, rForcedAscii.stderr)
    assert.match(rForcedAscii.stdout, /^hermes-p2p-v1:[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{6}\n$/)
    assert.equal(rForcedAscii.stderr.includes('\x1b'), false, 'forced NO_COLOR QR must contain zero ANSI escapes')
    assert.ok(rForcedAscii.stderr.includes('##'))
    assert.ok(rForcedAscii.stderr.includes(QR_NO_COLOR_FORCED_NOTE))
    assert.ok(rForcedAscii.stderr.includes(QR_CAPTION_ASCII))
    assert.equal(/^[\x00-\x7f]*$/.test(rForcedAscii.stderr), true, 'ASCII-mode stderr output must be pure 7-bit ASCII')

    // 8b. Width comes from stderr only: stdout TTY (60 cols) + stderr pipe + --qr=ascii must NOT suppress at 60 cols!
    const rStdoutOnlyNarrow = runWithPty(BIN_CLI, ['--state', stateDir, 'invite', '--label', 'stderr-only-width', '--qr=ascii'], {
      env: cleanTestEnv({ TERM: 'xterm-256color', LANG: 'en_US.UTF-8' }),
      stdoutTty: true,
      stderrTty: false,
      cols: 60
    })
    assert.equal(rStdoutOnlyNarrow.status, 0, rStdoutOnlyNarrow.stderr)
    assert.ok(rStdoutOnlyNarrow.stderr.includes('##'), 'piped stderr must not inherit narrow stdout TTY width')
    assert.equal(rStdoutOnlyNarrow.stderr.includes('too narrow'), false)

    // 9. --json schema is completely unchanged (frozen: NO link field, NO QR art even on TTY or with --qr=ascii)
    const rJsonTty = runWithPty(BIN_CLI, ['--state', stateDir, 'invite', '--label', 'json-tty', '--json', '--qr=ascii'], {
      env: cleanTestEnv({ TERM: 'xterm-256color', LANG: 'en_US.UTF-8' }),
      stdoutTty: true,
      stderrTty: true,
      cols: 160
    })
    assert.equal(rJsonTty.status, 0, rJsonTty.stderr)
    assert.equal(rJsonTty.stderr, '', '--json must emit nothing to stderr')
    const jsonDoc = JSON.parse(rJsonTty.stdout)
    assert.deepEqual(
      Object.keys(jsonDoc).sort(),
      ['bootstrap', 'code', 'created_at', 'expires_at', 'id', 'label', 'name_hint', 'schema_version', 'ttl_secs', 'warnings']
    )
    assert.equal('link' in jsonDoc, false, '--json schema is frozen and must NOT add a link field')

    // 10. Narrow width (--qr-columns=40 and --qr-too-narrow=15) -> NO QR + exact real width note, exit 0, code printed
    const rNarrow = runCli(['--state', stateDir, 'invite', '--label', 'narrow', '--qr=unicode', '--qr-columns=40'])
    assert.equal(rNarrow.status, 0, rNarrow.stderr)
    assert.match(rNarrow.stdout, /^hermes-p2p-v1:/)
    assert.match(rNarrow.stderr, /40 cols.*too narrow/i)
    assert.equal(rNarrow.stderr.includes('\u2588'), false)

    const rVeryNarrow = runCli(['--state', stateDir, 'invite', '--label', 'narrow15', '--qr=unicode', '--qr-too-narrow=15'])
    assert.equal(rVeryNarrow.status, 0, rVeryNarrow.stderr)
    assert.match(rVeryNarrow.stdout, /^hermes-p2p-v1:/)
    assert.match(rVeryNarrow.stderr, /15 cols.*too narrow/i)
    assert.equal(rVeryNarrow.stderr.includes('20 cols'), false)

    // 11. Injected throwing QR encoder -> invite STILL succeeds (exit 0, code printed, note on stderr)
    const outFail = makeMemStream(true, 120)
    const errFail = makeMemStream(true, 120)
    const rcFail = await cliMain(['--state', stateDir, 'invite', '--label', 'qr-err-nonfatal'], {
      stdout: outFail,
      stderr: errFail,
      env: cleanTestEnv({ TERM: 'xterm-256color', LANG: 'en_US.UTF-8' }),
      encodeQrFn: () => { throw new Error('simulated QR failure') }
    })
    assert.equal(rcFail, 0)
    assert.match(outFail.text(), /^hermes-p2p-v1:[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{6}\n$/)
    assert.match(errFail.text(), /could not render QR/i)

    // 12. Help text documents --qr and --no-qr
    const rHelp = runCli(['--help'])
    assert.equal(rHelp.status, 0)
    assert.match(rHelp.stdout, /--qr\[=auto\|unicode\|ascii\]/)
    assert.match(rHelp.stdout, /--no-qr/)
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})

test('D6 VPS root re-exec forwards bounded QR argv flags without widening cleanEnv (explicit user flags win)', () => {
  const tmp = mkTempDir('p2p-vps-qr-reexec-')
  try {
    const cfgDir = path.join(tmp, 'etc')
    const stateDir = path.join(tmp, 'state')
    fs.mkdirSync(cfgDir, { mode: 0o755 })
    createOrReadKey(stateDir)
    fs.writeFileSync(
      path.join(cfgDir, 'qrinst.env'),
      `INSTANCE=qrinst\nMODE=systemd\nKEYHOLDER_USER=hermes-p2p-qrinst\nSTATE_DIR=${stateDir}\n`,
      { mode: 0o644 }
    )

    const captureFile = path.join(tmp, 'captured.json')
    const stubRunuser = path.join(tmp, 'stub-runuser')
    fs.writeFileSync(stubRunuser, `#!/usr/bin/env node
import fs from 'node:fs'
import { spawnSync } from 'node:child_process'
const args = process.argv.slice(2)
const dashIdx = args.indexOf('--')
fs.writeFileSync(${JSON.stringify(captureFile)}, JSON.stringify({
  argv: args,
  childArgv: args.slice(dashIdx + 3),
  envKeys: Object.keys(process.env).sort(),
  env: process.env
}, null, 2))
const r = spawnSync(args[dashIdx + 1], args.slice(dashIdx + 2), { stdio: 'inherit', env: process.env })
process.exit(r.status ?? 1)
`, { mode: 0o700 })
    fs.chmodSync(stubRunuser, 0o700)

    const runRootPty = (cliArgs, extraEnv, ptyOpts) => {
      const env = cleanTestEnv({
        HERMES_P2P_TEST_FORCE_ROOT: '1',
        HERMES_P2P_RUNUSER_BIN: stubRunuser,
        ...extraEnv
      })
      const r = runWithPty(BIN_CLI, ['--instance', 'qrinst', '--config-dir', cfgDir, ...cliArgs], {
        env,
        ...ptyOpts
      })
      const cap = JSON.parse(fs.readFileSync(captureFile, 'utf8'))
      return { r, cap }
    }

    // 1. Both TTY + UTF-8 -> forwards --qr=unicode + --qr-columns=94; cleanEnv NEVER gets TERM/NO_COLOR/COLUMNS/LC_ALL!
    const t1 = runRootPty(['invite', '--label', 'root-tty'], {
      TERM: 'xterm-256color',
      LANG: 'en_US.UTF-8',
      LC_ALL: 'en_US.UTF-8',
      COLUMNS: '77'
    }, { stdoutTty: true, stderrTty: true, cols: 94 })
    assert.equal(t1.r.status, 0, t1.r.stderr)
    assert.ok(t1.cap.childArgv.includes('--qr=unicode'), `expected --qr=unicode in ${JSON.stringify(t1.cap.childArgv)}`)
    assert.ok(t1.cap.childArgv.includes('--qr-columns=94'), `expected --qr-columns=94 in ${JSON.stringify(t1.cap.childArgv)}`)
    assert.equal('TERM' in t1.cap.env, false, 'cleanEnv must NOT widen to include TERM')
    assert.equal('NO_COLOR' in t1.cap.env, false, 'cleanEnv must NOT widen to include NO_COLOR')
    assert.equal('COLUMNS' in t1.cap.env, false, 'cleanEnv must NOT widen to include COLUMNS')
    assert.equal('LC_ALL' in t1.cap.env, false, 'cleanEnv must NOT widen to include LC_ALL')
    assert.ok(t1.r.stderr.includes(QR_SGR_BLACK_ON_WHITE))
    assert.ok(t1.r.stderr.includes(QR_CAPTION))

    // 2. Both TTY + NO_COLOR=1 -> forwards --qr-no-color, prints NO_COLOR suppression note, NO_COLOR not in cleanEnv
    const t2 = runRootPty(['invite', '--label', 'root-nocolor'], {
      TERM: 'xterm-256color',
      LANG: 'en_US.UTF-8',
      NO_COLOR: '1'
    }, { stdoutTty: true, stderrTty: true, cols: 100 })
    assert.equal(t2.r.status, 0, t2.r.stderr)
    assert.ok(t2.cap.childArgv.includes('--qr-no-color'))
    assert.equal('NO_COLOR' in t2.cap.env, false)
    assert.ok(t2.r.stderr.includes(QR_NO_COLOR_AUTO_NOTE))

    // 3. Stdout piped + stderr TTY -> forwards --no-qr (no QR splashed!)
    const t3 = runRootPty(['invite', '--label', 'root-pipe'], {
      TERM: 'xterm-256color',
      LANG: 'en_US.UTF-8'
    }, { stdoutTty: false, stderrTty: true, cols: 100 })
    assert.equal(t3.r.status, 0, t3.r.stderr)
    assert.ok(t3.cap.childArgv.includes('--no-qr'))
    assert.equal(t3.r.stderr.includes(QR_CAPTION), false)

    // 4. Both TTY + TERM=dumb -> forwards --qr=ascii + --qr-columns=140
    const t4 = runRootPty(['invite', '--label', 'root-dumb'], {
      TERM: 'dumb',
      LANG: 'en_US.UTF-8'
    }, { stdoutTty: true, stderrTty: true, cols: 140 })
    assert.equal(t4.r.status, 0, t4.r.stderr)
    assert.ok(t4.cap.childArgv.includes('--qr=ascii'))
    assert.ok(t4.r.stderr.includes('##'))

    // 5. Explicit user --no-qr ALWAYS wins on TTY; explicit --qr=ascii before subcommand ALWAYS wins on non-TTY
    const t5 = runRootPty(['invite', '--no-qr', '--label', 'root-explicit-noqr'], {
      TERM: 'xterm-256color',
      LANG: 'en_US.UTF-8'
    }, { stdoutTty: true, stderrTty: true, cols: 100 })
    assert.equal(t5.r.status, 0, t5.r.stderr)
    assert.equal(t5.cap.childArgv.some(a => a.startsWith('--qr=')), false)
    assert.equal(t5.r.stderr.includes(QR_CAPTION), false)

    const t6 = runRootPty(['--qr=ascii', 'invite', '--label', 'root-explicit-ascii'], {
      COLUMNS: '150',
      NO_COLOR: '1'
    }, { stdoutTty: false, stderrTty: false })
    assert.equal(t6.r.status, 0, t6.r.stderr)
    assert.ok(t6.cap.childArgv.includes('--qr=ascii'))
    assert.ok(t6.cap.childArgv.includes('--qr-columns=150'))
    assert.ok(t6.cap.childArgv.includes('--qr-no-color'))
    assert.equal(t6.r.stderr.includes('\x1b'), false)
    assert.ok(t6.r.stderr.includes('##'))
    assert.ok(t6.r.stderr.includes(QR_CAPTION_ASCII))

    // 6. Option values shaped like QR flags stay intact (never rewritten or mistaken for flags)
    const t7 = runRootPty(['invite', '--label', '--qr=auto', '--name-hint', '--no-qr'], {
      TERM: 'xterm-256color',
      LANG: 'en_US.UTF-8'
    }, { stdoutTty: true, stderrTty: true, cols: 100 })
    assert.equal(t7.r.status, 0, t7.r.stderr)
    assert.equal(parseArgv(t7.cap.childArgv).cmdFlags.label, '--qr=auto')
    assert.equal(parseArgv(t7.cap.childArgv).cmdFlags['name-hint'], '--no-qr')
    assert.ok(t7.r.stderr.includes(QR_CAPTION))

    const t7Pipe = runRootPty(['invite', '--label', '--qr=auto'], {
      TERM: 'xterm-256color',
      LANG: 'en_US.UTF-8'
    }, { stdoutTty: false, stderrTty: false })
    assert.equal(t7Pipe.r.status, 0, t7Pipe.r.stderr)
    assert.equal(parseArgv(t7Pipe.cap.childArgv).cmdFlags.label, '--qr=auto')

    // 7. Repeated --qr flags (--qr=ascii --qr=auto) follow last-flag-wins identically to direct CLI
    const t8 = runRootPty(['invite', '--qr=ascii', '--qr=auto', '--label', 'repeat-pipe'], {
      NO_COLOR: '1'
    }, { stdoutTty: false, stderrTty: false })
    assert.equal(t8.r.status, 0, t8.r.stderr)
    assert.equal(t8.r.stderr.includes(QR_NO_COLOR_AUTO_NOTE), false)
    assert.equal(t8.r.stderr.includes('##'), false)

    // 8. Narrow 15-col TTY forwards --qr-too-narrow=15 and reports real width (15 cols, not 20 cols)
    const t9 = runRootPty(['invite', '--label', 'root-narrow-15'], {
      TERM: 'xterm-256color',
      LANG: 'en_US.UTF-8'
    }, { stdoutTty: true, stderrTty: true, cols: 15 })
    assert.equal(t9.r.status, 0, t9.r.stderr)
    assert.ok(t9.cap.childArgv.includes('--qr-too-narrow=15'))
    assert.match(t9.r.stderr, /15 cols.*too narrow/i)
    assert.equal(t9.r.stderr.includes('20 cols'), false)

    // 9. Empty NO_COLOR='' on TTY renders coloured QR (per no-color.org)
    const t10 = runRootPty(['invite', '--label', 'root-empty-nocolor'], {
      TERM: 'xterm-256color',
      LANG: 'en_US.UTF-8',
      NO_COLOR: ''
    }, { stdoutTty: true, stderrTty: true, cols: 100 })
    assert.equal(t10.r.status, 0, t10.r.stderr)
    assert.ok(t10.cap.childArgv.includes('--qr=unicode'))
    assert.equal(t10.cap.childArgv.includes('--qr-no-color'), false)
    assert.ok(t10.r.stderr.includes(QR_SGR_BLACK_ON_WHITE))
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})

test('forwarding & subcommand scanner value-flag lists stay in sync with parseArgv', () => {
  const cliAll = [...CLI_VALUE_FLAGS].sort()
  const inviteExpected = [...INVITE_VALUE_FLAGS].sort()
  assert.deepEqual(
    [...QR_FORWARD_VALUE_FLAGS].sort(),
    inviteExpected,
    'src/qr-render.mjs QR_FORWARD_VALUE_FLAGS must match INVITE_VALUE_FLAGS from parseArgv'
  )

  const extractCaseFlags = (src, fnName) => {
    const fnRe = new RegExp(`^${fnName}\\(\\) \\{[\\s\\S]*?^\\}`, 'm')
    const fnMatch = fnRe.exec(src)
    assert.ok(fnMatch, `function ${fnName} not found`)
    const lineMatch = /^\s*(--instance\|[^\n)]+)\)/m.exec(fnMatch[0])
    assert.ok(lineMatch, `value-flag case arm not found in ${fnName}`)
    return lineMatch[1].split('|').sort()
  }

  const binSrc = fs.readFileSync(BIN_CLI, 'utf8')
  const installSrc = fs.readFileSync(path.join(REPO, 'install.sh'), 'utf8')

  assert.deepEqual(
    extractCaseFlags(binSrc, 'find_subcmd'),
    cliAll,
    'bin/hermes-p2p find_subcmd value flags must match parseArgv CLI_VALUE_FLAGS'
  )
  assert.deepEqual(
    extractCaseFlags(installSrc, 'find_subcmd'),
    cliAll,
    'install.sh find_subcmd value flags must match parseArgv CLI_VALUE_FLAGS'
  )
  assert.deepEqual(
    extractCaseFlags(installSrc, 'is_invite_value_flag'),
    inviteExpected,
    'install.sh is_invite_value_flag must match INVITE_VALUE_FLAGS from parseArgv'
  )
})
