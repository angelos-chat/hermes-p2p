import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { spawn, spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import {
  LockError,
  acquireAllowLock,
  configSha,
  createInvite,
  createOrReadKey,
  decodeInvite,
  deriveInviteMaterial,
  ed25519PublicKey,
  encodeInvite,
  pairDevice,
  parseAllowlistBytes,
  parseBootstrapList,
  parseRevokedBytes,
  parseTtlSecs,
  readEffectiveDevices,
  readInvites,
  readRedeemed,
  revokeInvite,
  sanitizeNameHint,
  unpairDevice,
  validateLabel
} from '../src/state.mjs'
import { cleanTestEnv, mkTempDir } from './helpers.mjs'

const HERE = path.dirname(fileURLToPath(import.meta.url))
const REPO = path.resolve(HERE, '..')
const BIN_CLI = path.join(REPO, 'bin', 'hermes-p2p')
const TRANSCRIPTS_PATH = path.join(HERE, 'reference', 'transcripts.json')

const T = JSON.parse(fs.readFileSync(TRANSCRIPTS_PATH, 'utf8'))

test('parity (golden): Ed25519 seeds -> pubkeys match Python reference transcripts', () => {
  for (const row of T.ed25519_seeds) {
    const got = ed25519PublicKey(Buffer.from(row.seed_hex, 'hex')).toString('hex')
    assert.equal(got, row.public_key_hex, `seed ${row.name}`)
  }
})

test('parity (golden): bootstrap parsing, config_sha, TTLs, labels, and name hints', () => {
  for (const row of T.bootstrap_cases) {
    const parsed = parseBootstrapList(row.raw)
    assert.deepEqual(parsed, row.parsed)
    assert.equal(configSha(parsed), row.config_sha)
  }
  for (const row of T.ttl_valid) {
    assert.equal(parseTtlSecs(row.raw), row.seconds, `ttl ${row.raw}`)
  }
  for (const bad of T.ttl_invalid) {
    assert.throws(() => parseTtlSecs(bad), `expected invalid TTL for ${JSON.stringify(bad)}`)
  }
  for (const row of T.label_valid) {
    assert.equal(validateLabel(row.raw), row.normalized)
  }
  for (const bad of T.label_invalid) {
    assert.throws(() => validateLabel(bad), `expected invalid label for ${JSON.stringify(bad)}`)
  }
  for (const row of T.name_hint_cases) {
    assert.equal(sanitizeNameHint(row.raw), row.sanitized)
  }
})

test('parity (golden): fixed invite derivations, byte-identical codes, and decoded fields', () => {
  for (const row of T.invites_fixed) {
    const tBuf = Buffer.from(row.input.t_hex, 'hex')
    const mat = deriveInviteMaterial(tBuf)
    assert.equal(mat.id, row.expected.id)
    assert.equal(mat.listenerSeedHex, row.expected.listener_seed_hex)
    assert.equal(mat.listenerPublicKeyHex, row.expected.listener_public_key_hex)
    assert.equal(mat.authHex, row.expected.auth_hex)
    assert.equal(mat.authB64u, row.expected.auth_b64u)
    assert.equal(mat.authSha256, row.expected.auth_sha256)

    const code = encodeInvite(row.input.s, tBuf, row.input.e, {
      nameHint: row.input.n,
      bootstrap: row.input.b
    })
    assert.equal(code, row.expected.code, `invite ${row.name} code must be byte-identical`)

    const dec = decodeInvite(code)
    assert.equal(dec.s, row.expected.decoded_s)
    assert.equal(dec.e, row.expected.decoded_e)
    assert.equal(dec.n, row.expected.decoded_n)
    assert.deepEqual(dec.b, row.expected.decoded_b)
  }
})

test('parity (golden): allow.txt and revoked.txt raw-bytes parsing', () => {
  const rawAllow = Buffer.from(T.allowlist_parsing.raw_b64, 'base64')
  const al = parseAllowlistBytes(rawAllow)
  assert.deepEqual(al.entries, T.allowlist_parsing.entries)
  assert.equal(al.sha256, T.allowlist_parsing.sha256)
  assert.equal(al.bad_lines, T.allowlist_parsing.bad_lines)
  assert.equal(al.duplicates, T.allowlist_parsing.duplicates)

  for (const row of T.revoked_parsing) {
    const raw = Buffer.from(row.raw_b64, 'base64')
    const r = parseRevokedBytes(raw)
    assert.equal(r.ok, row.ok, `revoked ${row.name}`)
    assert.deepEqual([...r.keys].sort(), row.keys, `revoked keys ${row.name}`)
    assert.equal(r.sha256, row.sha256, `revoked sha ${row.name}`)
  }
})

test('parity (golden): full state workflow, real CLI list/status JSON outputs, invite-revoke, and reconciled manual-unpair tombstone', () => {
  const wf = T.state_workflow
  const tmp = mkTempDir('p2p-parity-wf-')
  try {
    const stateDir = path.join(tmp, 'state')
    fs.mkdirSync(stateDir, { mode: 0o700 })
    fs.chmodSync(stateDir, 0o700)
    fs.writeFileSync(path.join(stateDir, 'server.seed'), wf.fixed_server_seed_hex + '\n', { mode: 0o600 })
    fs.chmodSync(path.join(stateDir, 'server.seed'), 0o600)

    const { publicKey, created } = createOrReadKey(stateDir)
    assert.equal(publicKey, wf.fixed_server_pk)
    assert.equal(created, false)
    assert.deepEqual(fs.readFileSync(path.join(stateDir, 'allow.txt')), Buffer.from(wf.allow_after_key_b64, 'base64'))

    const p1 = pairDevice(stateDir, wf.keys.ka.toUpperCase(), 'MacBook')
    assert.deepEqual(p1, wf.pair1)
    assert.deepEqual(fs.readFileSync(path.join(stateDir, 'allow.txt')), Buffer.from(wf.allow_after_pair1_b64, 'base64'))

    const p1Dup = pairDevice(stateDir, wf.keys.ka, 'MacBook')
    assert.deepEqual(p1Dup, wf.pair1_dup)

    const p1Upd = pairDevice(stateDir, wf.keys.ka, 'MacBook Pro')
    assert.deepEqual(p1Upd, wf.pair1_upd)
    assert.deepEqual(fs.readFileSync(path.join(stateDir, 'allow.txt')), Buffer.from(wf.allow_after_upd_b64, 'base64'))

    const p2 = pairDevice(stateDir, wf.keys.kb, '')
    assert.deepEqual(p2, wf.pair2)
    assert.deepEqual(fs.readFileSync(path.join(stateDir, 'allow.txt')), Buffer.from(wf.allow_after_pair2_b64, 'base64'))

    // Write exact same redeemed record
    const redDir = path.join(stateDir, 'redeemed')
    fs.mkdirSync(redDir, { mode: 0o700 })
    fs.chmodSync(redDir, 0o700)
    const redFile = path.join(redDir, `${wf.redeemed_record.id}.json`)
    fs.writeFileSync(redFile, JSON.stringify(wf.redeemed_record, null, 2) + '\n', { mode: 0o600 })
    fs.chmodSync(redFile, 0o600)

    // Deterministic invite creation
    const invRes = createInvite(stateDir, {
      label: 'iPad',
      ttlSecs: 600,
      nameHint: 'default',
      bootstrap: ['127.0.0.1:49800'],
      now: wf.fixed_now,
      secretBytes: Buffer.from(wf.fixed_t_hex, 'hex')
    })
    assert.deepEqual(invRes, wf.invite_created)
    const invFileBytes = fs.readFileSync(path.join(stateDir, 'invites', `${invRes.id}.json`))
    assert.deepEqual(invFileBytes, Buffer.from(wf.invite_file_b64, 'base64'))

    // Real CLI `list --json` and `status --json` parity against golden Python CLI transcripts
    const cliState = path.join(tmp, 'cli-state')
    fs.mkdirSync(cliState, { mode: 0o700 })
    fs.chmodSync(cliState, 0o700)
    fs.writeFileSync(path.join(cliState, 'server.seed'), wf.fixed_server_seed_hex + '\n', { mode: 0o600 })
    fs.chmodSync(path.join(cliState, 'server.seed'), 0o600)
    createOrReadKey(cliState)
    pairDevice(cliState, wf.keys.ka, 'MacBook Pro')
    const cliRedDir = path.join(cliState, 'redeemed')
    fs.mkdirSync(cliRedDir, { mode: 0o700 })
    fs.chmodSync(cliRedDir, 0o700)
    fs.writeFileSync(path.join(cliRedDir, `${wf.redeemed_record.id}.json`), JSON.stringify(wf.redeemed_record, null, 2) + '\n', { mode: 0o600 })
    fs.chmodSync(path.join(cliRedDir, `${wf.redeemed_record.id}.json`), 0o600)

    const rCliList = spawnSync(BIN_CLI, ['--state', cliState, 'list', '--json'], { encoding: 'utf8', env: cleanTestEnv() })
    assert.equal(rCliList.status, 0, rCliList.stderr)
    const gotListJson = JSON.parse(rCliList.stdout)
    for (const [k, v] of Object.entries(wf.cli_list_json)) {
      assert.deepEqual(gotListJson[k], v, `real CLI list --json field ${k} mismatch`)
    }

    const rCliStat = spawnSync(BIN_CLI, ['--state', cliState, 'status', '--json'], { encoding: 'utf8', env: cleanTestEnv() })
    assert.equal(rCliStat.status, 0, rCliStat.stderr)
    const gotStatJson = JSON.parse(rCliStat.stdout)
    assert.equal(gotStatJson.schema_version, 1)
    assert.equal(gotStatJson.instance, 'default')
    for (const [k, v] of Object.entries(wf.cli_status_json)) {
      if (k === 'enabled') continue // legacy deployment-repo toggle; standalone replaces with schema_version/version/instance
      assert.deepEqual(gotStatJson[k], v, `real CLI status --json field ${k} mismatch`)
    }

    // Golden invite-revoke parity: pending invite AND already-redeemed invite!
    const invPend = createInvite(cliState, {
      label: 'revoke-me',
      ttlSecs: 600,
      now: wf.fixed_now,
      secretBytes: Buffer.from(wf.fixed_t_hex_2, 'hex')
    })
    const gotRevPend = revokeInvite(cliState, invPend.id, { waitSecs: 0 })
    assert.deepEqual(gotRevPend, wf.revoke_pending)
    const gotRevRed = revokeInvite(cliState, wf.redeemed_record.id, { waitSecs: 0 })
    assert.deepEqual(gotRevRed, wf.revoke_redeemed)
    assert.deepEqual(
      fs.readFileSync(path.join(cliState, 'revoked.txt')),
      Buffer.from(wf.revoked_after_inv_revoke_b64, 'base64'),
      'revoked.txt after invite-revoke of redeemed invite must be byte-identical'
    )

    // Unpair redeemed key kc + re-pair unrevoke (on a copy matching allow_after_unpair_kb) -> byte-identical revoked.txt & allow.txt!
    const redUnpState = path.join(tmp, 'red-unp-state')
    fs.mkdirSync(redUnpState, { mode: 0o700 })
    fs.chmodSync(redUnpState, 0o700)
    fs.writeFileSync(path.join(redUnpState, 'server.seed'), wf.fixed_server_seed_hex + '\n', { mode: 0o600 })
    fs.writeFileSync(path.join(redUnpState, 'allow.txt'), Buffer.from(wf.allow_after_unpair_kb_b64, 'base64'), { mode: 0o600 })
    fs.mkdirSync(path.join(redUnpState, 'redeemed'), { mode: 0o700 })
    fs.writeFileSync(path.join(redUnpState, 'redeemed', `${wf.redeemed_record.id}.json`), JSON.stringify(wf.redeemed_record, null, 2) + '\n', { mode: 0o600 })

    const uRed = unpairDevice(redUnpState, 'iPhone', { waitSecs: 0 })
    assert.deepEqual(uRed, wf.unpair_redeemed)
    assert.deepEqual(fs.readFileSync(path.join(redUnpState, 'revoked.txt')), Buffer.from(wf.revoked_after_unpair_kc_b64, 'base64'))

    const pUnrev = pairDevice(redUnpState, wf.keys.kc, 'iPhone Restored')
    assert.deepEqual(pUnrev, wf.pair_unrevoke)
    assert.deepEqual(fs.readFileSync(path.join(redUnpState, 'allow.txt')), Buffer.from(wf.allow_after_unrev_b64, 'base64'))
    assert.deepEqual(fs.readFileSync(path.join(redUnpState, 'revoked.txt')), Buffer.from(wf.revoked_after_unrev_b64, 'base64'))

    // Reconciled security enhancement:
    // Unpairing a manual allow.txt key produces byte-identical allow.txt AND also records a
    // tombstone in revoked.txt so restoring an older same-identity backup can never resurrect it!
    const uAllow = unpairDevice(stateDir, wf.keys.kb, { waitSecs: 0 })
    assert.equal(uAllow.key, wf.unpair_allow.key)
    assert.equal(uAllow.allow_sha, wf.unpair_allow.allow_sha)
    assert.deepEqual(fs.readFileSync(path.join(stateDir, 'allow.txt')), Buffer.from(wf.allow_after_unpair_kb_b64, 'base64'))
    assert.ok(fs.readFileSync(path.join(stateDir, 'revoked.txt'), 'utf8').includes(wf.keys.kb), 'manual unpair writes revocation tombstone')
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})

// Optional live differential + flock interlock when HERMES_REPO is set (D6)
const HERMES_REPO = process.env.HERMES_REPO || ''
const P2P_PY = HERMES_REPO ? path.join(HERMES_REPO, 'lib', 'p2p.py') : ''
const PYTHON_BIN = fs.existsSync('/usr/bin/python3') ? '/usr/bin/python3' : 'python3'

test('parity (live differential, bidirectional invite/state interop, invite-revoke, exit codes, and flock interlock when HERMES_REPO is set)', { skip: !HERMES_REPO }, async () => {
  assert.ok(fs.existsSync(P2P_PY), `HERMES_REPO set to ${HERMES_REPO} but ${P2P_PY} does not exist`)
  const tmp = mkTempDir('p2p-live-diff-')
  try {
    const pyState = path.join(tmp, 'py-state')
    const jsState = path.join(tmp, 'js-state')
    for (const d of [pyState, jsState]) {
      fs.mkdirSync(d, { mode: 0o700 })
      fs.chmodSync(d, 0o700)
      fs.writeFileSync(path.join(d, 'server.seed'), '22'.repeat(32) + '\n', { mode: 0o600 })
      fs.chmodSync(path.join(d, 'server.seed'), 0o600)
    }

    const runPyOn = (dir, args) => spawnSync(PYTHON_BIN, ['-I', P2P_PY, '--state', dir, ...args], {
      encoding: 'utf8',
      env: cleanTestEnv(),
      timeout: 10000
    })
    const runJsOn = (dir, args) => spawnSync(BIN_CLI, ['--state', dir, ...args], {
      encoding: 'utf8',
      env: cleanTestEnv(),
      timeout: 10000
    })

    // 1. key
    const kPy = runPyOn(pyState, ['key'])
    const kJs = runJsOn(jsState, ['key'])
    assert.equal(kPy.status, 0)
    assert.equal(kJs.status, 0)
    assert.equal(kJs.stdout.trim(), kPy.stdout.trim(), 'live key mismatch')
    assert.deepEqual(fs.readFileSync(path.join(jsState, 'allow.txt')), fs.readFileSync(path.join(pyState, 'allow.txt')))

    // 2. pair + list --json + status --json + cross-reading each other's state!
    const dev1 = 'ab'.repeat(32)
    const dev2 = 'cd'.repeat(32)
    const dev3 = 'ef'.repeat(32)
    assert.equal(runPyOn(pyState, ['pair', dev1, 'laptop']).status, 0)
    assert.equal(runJsOn(jsState, ['pair', dev1, 'laptop']).status, 0)
    assert.equal(runPyOn(pyState, ['pair', dev2, 'phone']).status, 0)
    assert.equal(runJsOn(jsState, ['pair', dev2, 'phone']).status, 0)
    assert.deepEqual(fs.readFileSync(path.join(jsState, 'allow.txt')), fs.readFileSync(path.join(pyState, 'allow.txt')))

    // Seed identical redeemed record in both state dirs
    const redId = '1234567890abcdef1234567890abcdef'
    const redRec = JSON.stringify({
      version: 1, id: redId, device_public_key: dev3, label: 'ipad-redeemed', redeemed_at: 1700000500
    }, null, 2) + '\n'
    for (const d of [pyState, jsState]) {
      fs.mkdirSync(path.join(d, 'redeemed'), { mode: 0o700 })
      fs.writeFileSync(path.join(d, 'redeemed', `${redId}.json`), redRec, { mode: 0o600 })
    }

    const lPy = JSON.parse(runPyOn(pyState, ['list', '--json']).stdout)
    const lJs = JSON.parse(runJsOn(jsState, ['list', '--json']).stdout)
    const lPyReadsJs = JSON.parse(runPyOn(jsState, ['list', '--json']).stdout)
    const lJsReadsPy = JSON.parse(runJsOn(pyState, ['list', '--json']).stdout)
    for (const field of ['paired', 'pending_invites', 'expired_invites', 'revoked_count', 'bad_lines', 'allow_sha', 'redeemed_sha', 'revoked_sha']) {
      assert.deepEqual(lJs[field], lPy[field], `list --json field ${field} mismatch`)
      assert.deepEqual(lPyReadsJs[field], lPy[field], `Python reading JS state mismatch on ${field}`)
      assert.deepEqual(lJsReadsPy[field], lPy[field], `JS reading Python state mismatch on ${field}`)
    }

    const sPy = JSON.parse(runPyOn(pyState, ['status', '--json']).stdout)
    const sJs = JSON.parse(runJsOn(jsState, ['status', '--json']).stdout)
    for (const field of ['public_key', 'seed_state', 'effective_ok', 'auth_errors', 'paired', 'revoked', 'bad_lines', 'allow_sha', 'redeemed_sha', 'revoked_sha', 'bootstrap', 'config_sha', 'status_file', 'status_fresh', 'sidecar']) {
      assert.deepEqual(sJs[field], sPy[field], `status --json field ${field} mismatch`)
    }

    // 3. Unpair redeemed device -> byte-identical revoked.txt!
    assert.equal(runPyOn(pyState, ['unpair', 'ipad-redeemed', '--wait', '0']).status, 0)
    assert.equal(runJsOn(jsState, ['unpair', 'ipad-redeemed', '--wait', '0']).status, 0)
    assert.deepEqual(fs.readFileSync(path.join(jsState, 'revoked.txt')), fs.readFileSync(path.join(pyState, 'revoked.txt')))

    // 4. Exit-code parity (exit 1) on "not found" errors
    assert.equal(runPyOn(pyState, ['unpair', 'does-not-exist', '--wait', '0']).status, 1)
    assert.equal(runJsOn(jsState, ['unpair', 'does-not-exist', '--wait', '0']).status, 1)
    assert.equal(runPyOn(pyState, ['invite-revoke', '0'.repeat(32), '--wait', '0']).status, 1)
    assert.equal(runJsOn(jsState, ['invite-revoke', '0'.repeat(32), '--wait', '0']).status, 1)

    // 5. Bidirectional invite interop:
    //    5a: JS creates invite -> Python decodes AND Python revokes it cleanly!
    const invJsOut = runJsOn(jsState, ['invite', '--label', 'from-js', '--ttl', '10m', '--bootstrap', '127.0.0.1:49800'])
    assert.equal(invJsOut.status, 0, invJsOut.stderr)
    const jsCode = invJsOut.stdout.trim()
    const pyDec = spawnSync(PYTHON_BIN, [
      '-I', '-c',
      'import importlib.util, json, sys; spec = importlib.util.spec_from_file_location("p", sys.argv[1]); m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m); d = m.decode_invite(sys.argv[2]); print(json.dumps({"id": d["id"], "s": d["s"], "e": d["e"], "b": d["b"], "auth_sha256": d["auth_sha256"]}))',
      P2P_PY, jsCode
    ], { encoding: 'utf8', env: cleanTestEnv() })
    assert.equal(pyDec.status, 0, pyDec.stderr)
    const jsDec = decodeInvite(jsCode)
    const pyDecDoc = JSON.parse(pyDec.stdout)
    assert.equal(pyDecDoc.id, jsDec.id)
    assert.equal(pyDecDoc.s, jsDec.s)
    assert.equal(pyDecDoc.auth_sha256, jsDec.authSha256)
    // Python revokes the JS-created pending invite!
    assert.equal(runPyOn(jsState, ['invite-revoke', jsDec.id, '--wait', '0']).status, 0)
    assert.equal(fs.existsSync(path.join(jsState, 'invites', `${jsDec.id}.json`)), false)

    //    5b: Python creates invite -> JS decodes AND JS revokes it cleanly!
    const invPyOut = runPyOn(pyState, ['invite', '--label', 'from-py', '--ttl', '10m', '--bootstrap', '127.0.0.1:49800'])
    assert.equal(invPyOut.status, 0, invPyOut.stderr)
    const pyCode = invPyOut.stdout.trim()
    const jsDecFromPy = decodeInvite(pyCode)
    assert.equal(jsDecFromPy.s, kPy.stdout.trim())
    assert.deepEqual(jsDecFromPy.b, ['127.0.0.1:49800'])
    assert.ok(fs.existsSync(path.join(pyState, 'invites', `${jsDecFromPy.id}.json`)))
    // JS revokes the Python-created pending invite!
    const jsRevPyInv = runJsOn(pyState, ['invite-revoke', jsDecFromPy.id, '--wait', '0'])
    assert.equal(jsRevPyInv.status, 0, jsRevPyInv.stderr)
    assert.equal(fs.existsSync(path.join(pyState, 'invites', `${jsDecFromPy.id}.json`)), false)

    // 6. Bidirectional flock(2) interlock between Node flock-by-fd and Python fcntl.flock on .allow.lock (D4 & D6)!
    const nodeLock = acquireAllowLock(jsState, { timeoutSec: 2 })
    try {
      const pyTry = spawnSync(PYTHON_BIN, [
        '-I', '-c',
        `import fcntl, os, sys
fd = os.open(sys.argv[1], os.O_RDWR | os.O_CREAT, 0o600)
try:
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    print("ACQUIRED")
except BlockingIOError:
    print("BLOCKED")
finally:
    os.close(fd)`,
        path.join(jsState, '.allow.lock')
      ], { encoding: 'utf8', env: cleanTestEnv() })
      assert.equal(pyTry.status, 0, pyTry.stderr)
      assert.equal(pyTry.stdout.trim(), 'BLOCKED', 'Python fcntl.flock must see Node flock-by-fd')
    } finally {
      nodeLock.release()
    }

    const pyHolder = spawn(PYTHON_BIN, [
      '-I', '-c',
      `import fcntl, os, sys, time
fd = os.open(sys.argv[1], os.O_RDWR | os.O_CREAT, 0o600)
fcntl.flock(fd, fcntl.LOCK_EX)
print("PY_LOCKED", flush=True)
time.sleep(1.2)
fcntl.flock(fd, fcntl.LOCK_UN)
os.close(fd)`,
      path.join(jsState, '.allow.lock')
    ], { stdio: ['ignore', 'pipe', 'pipe'], env: cleanTestEnv() })

    await new Promise((resolve, reject) => {
      pyHolder.stdout.on('data', d => { if (String(d).includes('PY_LOCKED')) resolve() })
      pyHolder.on('error', reject)
      pyHolder.on('exit', c => reject(new Error(`pyHolder exited early ${c}`)))
    })

    assert.throws(
      () => acquireAllowLock(jsState, { timeoutSec: 0 }),
      err => err instanceof LockError && err.code === 'LOCK_TIMEOUT',
      'Node flock-by-fd must see Python fcntl.flock'
    )

    const waitedLock = acquireAllowLock(jsState, { timeoutSec: 5 })
    waitedLock.release()
    await new Promise(resolve => pyHolder.on('close', resolve))
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})
