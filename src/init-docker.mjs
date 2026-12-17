#!/usr/bin/env node
// One-shot Docker volume initializer for hermes-p2p (D7).
//
// Runs as root inside the `hermes-p2p-init` container with:
//   network_mode: none, read_only: true, cap_drop: [ALL],
//   cap_add: [CHOWN, FOWNER, DAC_OVERRIDE], mounting ONLY p2p volumes
//   (/p2p-state, /run/hermes-p2p, /relay) — NEVER Hermes data.
//
// Responsibilities:
// 1. Refuse symlinks or unexpected existing contents in any volume.
// 2. Apply non-recursive ownership/mode fixes (only chown /p2p-state when
//    empty and root-owned; never recursively chown existing host bind mounts).
// 3. Atomically publish ticket-relay.mjs + .relay-version marker into /relay.

import fs from 'node:fs'
import path from 'node:path'
import crypto from 'node:crypto'
import { fileURLToPath } from 'node:url'

const HERE = path.dirname(fileURLToPath(import.meta.url))
const REPO = path.resolve(HERE, '..')

const ALLOWED_STATE_EXACT = new Set([
  'server.seed',
  'allow.txt',
  'revoked.txt',
  'status.json',
  '.allow.lock',
  '.server.lock',
  '.restore.journal',
  'invites',
  'redeemed',
  'lost+found'
])
const ALLOWED_STATE_PREFIXES = ['.tmp.', '.recovery.', '.status.json.tmp.', '.allow.tmp.', '.revoked.tmp.', '.seed.tmp.', '.restore.journal.tmp.']
const ALLOWED_IPC_EXACT = new Set(['tickets.sock', 'lost+found'])
const ALLOWED_RELAY_EXACT = new Set(['ticket-relay.mjs', '.relay-version', 'lost+found'])
const ALLOWED_RELAY_PREFIXES = ['.ticket-relay.mjs.tmp.', '.relay-version.tmp.']

function isAllowedName (name, exactSet, prefixes = []) {
  if (exactSet.has(name)) return true
  return prefixes.some(p => name.startsWith(p))
}

function assertRealDir (dirPath, label) {
  let st
  try {
    st = fs.lstatSync(dirPath)
  } catch (e) {
    throw new Error(`${label} (${dirPath}) is unavailable: ${e.code || e.message}`)
  }
  if (st.isSymbolicLink()) throw new Error(`${label} (${dirPath}) must not be a symlink`)
  if (!st.isDirectory()) throw new Error(`${label} (${dirPath}) is not a directory`)
  return st
}

function validateDirEntries (dirPath, label, exactSet, prefixes = [], { allowSocketsOnly = false } = {}) {
  const names = fs.readdirSync(dirPath).sort()
  const nonSystem = []
  for (const name of names) {
    const full = path.join(dirPath, name)
    const st = fs.lstatSync(full)
    if (st.isSymbolicLink()) {
      throw new Error(`${label} contains refused symlink entry: ${name}`)
    }
    if (!isAllowedName(name, exactSet, prefixes)) {
      throw new Error(`${label} contains unexpected entry: ${name}`)
    }
    if (allowSocketsOnly && name !== 'lost+found' && !st.isSocket()) {
      throw new Error(`${label} entry ${name} is not a Unix socket`)
    }
    if (name !== 'lost+found') nonSystem.push(name)
  }
  return nonSystem
}

function fsyncDirBestEffort (dirPath) {
  let dfd
  try {
    dfd = fs.openSync(dirPath, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0))
    fs.fsyncSync(dfd)
  } catch {} finally {
    if (dfd !== undefined) {
      try { fs.closeSync(dfd) } catch {}
    }
  }
}

function atomicPublish (dirPath, filename, dataBuf, mode) {
  const target = path.join(dirPath, filename)
  try {
    const st = fs.lstatSync(target)
    if (st.isSymbolicLink() || !st.isFile()) {
      throw new Error(`refusing to overwrite non-regular file ${target}`)
    }
  } catch (e) {
    if (e.code !== 'ENOENT') throw e
  }
  const tmp = path.join(dirPath, `.${filename}.tmp.${process.pid}.${crypto.randomBytes(6).toString('hex')}`)
  const fd = fs.openSync(tmp, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | (fs.constants.O_NOFOLLOW || 0), mode)
  try {
    fs.fchmodSync(fd, mode)
    fs.writeFileSync(fd, dataBuf)
    fs.fsyncSync(fd)
  } finally {
    fs.closeSync(fd)
  }
  try {
    fs.renameSync(tmp, target)
    fsyncDirBestEffort(dirPath)
  } catch (e) {
    try { fs.unlinkSync(tmp) } catch {}
    throw e
  }
}

function parseNumericId (raw, label) {
  const s = String(raw ?? '').trim()
  if (!/^[0-9]{1,5}$/.test(s)) throw new Error(`invalid ${label}: ${JSON.stringify(raw)}`)
  const n = Number(s)
  if (!Number.isInteger(n) || n < 1 || n > 65534) {
    throw new Error(`${label} must be in range 1..65534 (refusing root 0); got ${n}`)
  }
  return n
}

export function runDockerInit ({
  stateDir = process.env.HERMES_P2P_STATE || '/p2p-state',
  ipcDir = process.env.HERMES_P2P_IPC_DIR || '/run/hermes-p2p',
  relayDir = process.env.HERMES_P2P_RELAY_DIR || '/relay',
  relaySrc = process.env.HERMES_P2P_RELAY_SRC || path.join(HERE, 'ticket-relay.mjs'),
  version = null,
  uid = process.env.HERMES_P2P_UID || '10000',
  gid = process.env.HERMES_P2P_GID || '10000',
  euid = typeof process.geteuid === 'function' ? process.geteuid() : 0,
  chownFn = (p, u, g) => fs.chownSync(p, u, g),
  chmodFn = (p, m) => fs.chmodSync(p, m)
} = {}) {
  const targetUid = parseNumericId(uid, 'HERMES_P2P_UID')
  const targetGid = parseNumericId(gid, 'HERMES_P2P_GID')

  const stateSt = assertRealDir(stateDir, 'state volume')
  const ipcSt = assertRealDir(ipcDir, 'ipc volume')
  assertRealDir(relayDir, 'relay volume')

  const stateEntries = validateDirEntries(stateDir, 'state volume', ALLOWED_STATE_EXACT, ALLOWED_STATE_PREFIXES)
  validateDirEntries(ipcDir, 'ipc volume', ALLOWED_IPC_EXACT, [], { allowSocketsOnly: true })
  validateDirEntries(relayDir, 'relay volume', ALLOWED_RELAY_EXACT, ALLOWED_RELAY_PREFIXES)

  // Non-recursive ownership & mode fixes on state volume:
  // ONLY chown when empty and currently root-owned (fresh Docker volume).
  let stateChowned = false
  if (stateEntries.length === 0 && stateSt.uid === 0) {
    chownFn(stateDir, targetUid, targetGid)
    chmodFn(stateDir, 0o700)
    stateChowned = true
  } else if (stateSt.uid === targetUid) {
    if (stateEntries.length === 0 && euid === 0 && stateSt.gid !== targetGid) {
      chownFn(stateDir, targetUid, targetGid)
      stateChowned = true
    }
    if ((stateSt.mode & 0o777) !== 0o700) {
      chmodFn(stateDir, 0o700)
    }
  } else if (stateSt.uid === 0 && stateEntries.length > 0) {
    throw new Error(`state volume (${stateDir}) is root-owned but non-empty; refusing recursive chown`)
  } else if (euid === 0 && stateSt.uid !== targetUid) {
    throw new Error(`state volume (${stateDir}) is owned by uid ${stateSt.uid}, expected ${targetUid}; refusing chown`)
  }

  // Non-recursive ownership & mode fix on IPC volume (0700 gateway/key-holder uid)
  if (ipcSt.uid !== targetUid || ipcSt.gid !== targetGid) {
    if (euid === 0) chownFn(ipcDir, targetUid, targetGid)
  }
  chmodFn(ipcDir, 0o700)

  // Relay volume: root-owned 0755 dir, 0644 files (mounted :ro in ticketer)
  if (euid === 0) chownFn(relayDir, 0, 0)
  chmodFn(relayDir, 0o755)

  // Validate and atomically publish ticket-relay.mjs + .relay-version marker
  const srcSt = fs.lstatSync(relaySrc)
  if (srcSt.isSymbolicLink() || !srcSt.isFile()) {
    throw new Error(`relay source (${relaySrc}) must be a regular file`)
  }
  const relayBytes = fs.readFileSync(relaySrc)
  const relaySha = crypto.createHash('sha256').update(relayBytes).digest('hex')

  let pkgVer = version
  if (!pkgVer) {
    try {
      pkgVer = JSON.parse(fs.readFileSync(path.join(REPO, 'package.json'), 'utf8')).version || 'unknown'
    } catch {
      pkgVer = 'unknown'
    }
  }

  const versionContent = `version=${pkgVer}\nsha256=${relaySha}\n`
  const versionPath = path.join(relayDir, '.relay-version')
  let prevSha = null
  try {
    const prev = fs.readFileSync(versionPath, 'utf8')
    const m = /^sha256=([0-9a-f]{64})$/m.exec(prev)
    if (m) prevSha = m[1]
  } catch {}

  atomicPublish(relayDir, 'ticket-relay.mjs', relayBytes, 0o644)
  atomicPublish(relayDir, '.relay-version', Buffer.from(versionContent, 'utf8'), 0o644)

  return {
    ok: true,
    uid: targetUid,
    gid: targetGid,
    stateChowned,
    relayVersion: pkgVer,
    relaySha256: relaySha,
    relayChanged: prevSha !== relaySha
  }
}

const isEntrypoint = (() => {
  if (!process.argv[1]) return false
  try {
    return fs.realpathSync(process.argv[1]) === fs.realpathSync(fileURLToPath(import.meta.url))
  } catch {
    return path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))
  }
})()

if (isEntrypoint) {
  try {
    const res = runDockerInit()
    console.log(
      `hermes-p2p init ok: uid=${res.uid}:${res.gid} state_chowned=${res.stateChowned} ` +
      `relay=${res.relayVersion} sha256=${res.relaySha256.slice(0, 12)} changed=${res.relayChanged}`
    )
    process.exit(0)
  } catch (e) {
    console.error(`hermes-p2p init FAILED: ${e.message}`)
    process.exit(1)
  }
}
