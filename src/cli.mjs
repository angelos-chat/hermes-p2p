#!/usr/bin/env node
// hermes-p2p CLI (D3, D4, D5, D12, D14).
//
// Exit codes:
//   0  success (doctor: no FAIL)
//   1  runtime / state / safety / lock error (or doctor FAIL)
//   2  CLI usage / invalid arguments / ambiguous selection

import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { spawnSync } from 'node:child_process'
import {
  STATUS_FRESH_SECS,
  SafeFsError,
  UsageError,
  allowTestHooks,
  assertNoRestoreJournal,
  assertStateOutsideHomes,
  configSha,
  createInvite,
  createOrReadKey,
  createStateBackup,
  createStateBackupBuffer,
  discoverForbiddenHomes,
  inspectSeed,
  maybeReexecAsKeyHolder,
  normalizeStatusForward,
  normalizeStatusKeepalives,
  normalizeStatusNat,
  openRegularReadSafe,
  pairDevice,
  parseBootstrapList,
  parseIsoTs,
  parseTtlSecs,
  readEffectiveDevices,
  readInvites,
  readRootInstanceConfig,
  readStatusJson,
  restoreStateBackup,
  revokeInvite,
  rollbackStateRestore,
  sanitizeNameHint,
  unpairDevice,
  validateBackupOutputPath,
  validateInstanceName,
  writeArchiveFileSafe
} from './state.mjs'
import { encodePairingLink } from './pairing-link.mjs'
import {
  buildForwardedQrArgs,
  detectTerminalColumns,
  formatInviteQr,
  isNoColor,
  parseQrColumns,
  parseQrTooNarrow
} from './qr-render.mjs'

const HERE = path.dirname(fileURLToPath(import.meta.url))
const REPO = path.resolve(HERE, '..')
const PROBE_MJS = path.join(HERE, 'probe.mjs')
const SCHEMA_VERSION = 1

function readPackageVersion () {
  try {
    const pkg = JSON.parse(fs.readFileSync(path.join(REPO, 'package.json'), 'utf8'))
    return pkg.version || '1.0.0-rc.1'
  } catch {
    return '1.0.0-rc.1'
  }
}

const PKG_VERSION = readPackageVersion()

const KEYHOLDER_COMMANDS = new Set([
  'key',
  'pair',
  'unpair',
  'list',
  'status',
  'invite',
  'invite-revoke',
  'probe',
  'backup',
  'restore'
])

function printHelp () {
  console.log(`hermes-p2p ${PKG_VERSION} — standalone HyperDHT P2P access sidecar for Hermes

Usage:
  hermes-p2p [global options] <command> [command options]

Global options:
  --instance, -i NAME   Instance name (default: default)
  --state DIR           Explicit P2P state directory (tests / power users)
  --config-dir DIR      Instance config directory (default: /etc/hermes-p2p)
  --json                Emit machine-readable JSON (schema_version: 1)
  -h, --help            Show help
  -V, --version         Show version

Commands:
  key                                      Print (or create once) the server P2P public key
  invite [--label L] [--ttl 10m] [--bootstrap LIST] [--name-hint NAME]
         [--qr[=auto|unicode|ascii] | --no-qr]
                                           Create a single-use pairing invite (code on stdout,
                                           optional QR on stderr when stdout & stderr are TTYs)
  invite-revoke <id> [--wait SECS]         Revoke a pending invite (or its redeemed device)
  pair <64-hex-pubkey> [label]             Pair a device public key manually
  unpair <64-hex-pubkey|label> [--wait S]  Unpair and revoke a paired device
  list                                     List paired devices and pending invites (read-only)
  status                                   Show passive P2P status (read-only, zero network)
  probe [--bootstrap LIST] [--timeout MS]  Active HyperDHT bootstrap UDP reachability probe
  doctor [--no-net]                        Run host, key-holder, and relay diagnostics
  backup <file.tar|->                      Create 0600 owner-equivalent backup of auth state
  restore <file.tar|-> [--force]           Validate and restore auth state from backup
  restore --rollback                       Roll back an interrupted restore from its recovery copy
  reconcile                                Re-pin Docker container or refresh VPS systemd units
  upgrade [--version VER]                  Upgrade release (preserves previous version for rollback)
  rollback                                 Atomically roll back VPS release to previous version
  uninstall [--purge-state --confirm-instance NAME]
                                           Uninstall instance services (keeps state by default)
  version                                  Print version information

Exit codes:
  0  Success (doctor: no FAIL)
  1  Runtime, state, filesystem safety, lock, or doctor FAIL error
  2  CLI usage, invalid arguments, or ambiguous selection`)
}

function formatTtlHuman (secs) {
  const s = Math.max(0, Math.trunc(secs))
  if (s >= 3600) {
    const h = Math.floor(s / 3600)
    const rem = s % 3600
    const m = Math.floor(rem / 60)
    const r = rem % 60
    if (m) return `${h}h${m}m`
    return r ? `${h}h0m${r}s` : `${h}h`
  }
  if (s >= 60) {
    const m = Math.floor(s / 60)
    const r = s % 60
    return r ? `${m}m${r}s` : `${m}m`
  }
  return `${s}s`
}

function listeningMap (stState, stDoc) {
  if (stState !== 'ok' || !stDoc) return {}
  const ts = parseIsoTs(stDoc.ts)
  if (ts === null || ((Date.now() / 1000) - ts) > STATUS_FRESH_SECS) return {}
  const out = {}
  if (Array.isArray(stDoc.pending_invites)) {
    for (const item of stDoc.pending_invites) {
      if (item && typeof item === 'object' && typeof item.id === 'string') {
        out[item.id] = Boolean(item.listening)
      }
    }
  }
  return out
}

function formatPendingInvites (invPending, lmap) {
  return invPending.map(p => {
    const ignored = p.ignored_reason || null
    const listening = ignored ? false : Boolean(lmap[p.id])
    const state = ignored ? `ignored: ${ignored}` : (listening ? 'listening' : 'pending')
    const entry = {
      id: p.id,
      label: p.label,
      expires_at: p.expires_at,
      remaining_s: p.remaining_s,
      listening,
      state
    }
    if (ignored) entry.ignored_reason = ignored
    return entry
  })
}

function formatExpiredInvites (invExpired) {
  return invExpired.map(p => {
    const entry = { id: p.id, label: p.label, expires_at: p.expires_at }
    if (p.ignored_reason) entry.ignored_reason = p.ignored_reason
    return entry
  })
}

export const CLI_VALUE_FLAGS = new Set([
  '--instance', '-i', '--state', '--config-dir',
  '--label', '--ttl', '--bootstrap', '--name-hint', '--wait', '--timeout', '--version',
  '--confirm-instance', '--tarball', '--sha256sums', '--root', '--prefix', '--image',
  '--gateway-uid', '--gateway-gid'
])

// Value-taking flags applicable to `invite` forwarding (excludes `--version`, which is boolean outside `upgrade`).
export const INVITE_VALUE_FLAGS = new Set([...CLI_VALUE_FLAGS].filter(f => f !== '--version'))

export function parseArgv (argv) {
  const opts = {
    instance: null,
    state: null,
    configDir: process.env.HERMES_P2P_CONFIG_DIR || '/etc/hermes-p2p',
    asJson: false,
    help: false,
    version: false,
    cmd: null,
    cmdArgs: []
  }

  const VALUE_FLAGS = CLI_VALUE_FLAGS
  const cmdFlags = {}
  const positionals = []
  let seenQr = false
  let seenNoQr = false

  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    if (a === '--') {
      for (let j = i + 1; j < argv.length; j++) positionals.push(argv[j])
      break
    }
    if (a === '-h' || a === '--help') {
      opts.help = true
      continue
    }
    if (a === '-V') {
      opts.version = true
      continue
    }
    if (a === '--version' && opts.cmd !== 'upgrade') {
      opts.version = true
      continue
    }
    if (a === '--json') {
      opts.asJson = true
      continue
    }
    if (a === '--qr') {
      seenQr = true
      cmdFlags.qr = 'unicode'
      continue
    }
    if (a.startsWith('--qr=')) {
      const val = a.slice('--qr='.length)
      if (val !== 'auto' && val !== 'unicode' && val !== 'ascii') {
        throw new UsageError(`invalid --qr value ${JSON.stringify(val)} (expected auto, unicode, or ascii)`)
      }
      seenQr = true
      cmdFlags.qr = val
      continue
    }
    if (a === '--no-qr') {
      seenNoQr = true
      cmdFlags['no-qr'] = true
      continue
    }
    // Internal host-forwarding flags (D6): --qr-columns=20..1000, --qr-too-narrow=1..19, --qr-no-color.
    if (a.startsWith('--qr-columns=')) {
      const rawCols = a.slice('--qr-columns='.length)
      const cols = parseQrColumns(rawCols)
      if (cols === null) {
        throw new UsageError(`invalid --qr-columns value ${JSON.stringify(rawCols)} (expected integer 20-1000)`)
      }
      cmdFlags['qr-columns'] = cols
      continue
    }
    if (a.startsWith('--qr-too-narrow=')) {
      const rawCols = a.slice('--qr-too-narrow='.length)
      const cols = parseQrTooNarrow(rawCols)
      if (cols === null) {
        throw new UsageError(`invalid --qr-too-narrow value ${JSON.stringify(rawCols)} (expected integer 1-19)`)
      }
      cmdFlags['qr-too-narrow'] = cols
      continue
    }
    if (a === '--qr-no-color') {
      cmdFlags['qr-no-color'] = true
      continue
    }
    if (a === '--instance' || a === '-i') {
      if (i + 1 >= argv.length) throw new UsageError(`${a} requires a value`)
      opts.instance = validateInstanceName(argv[++i])
      continue
    }
    if (a.startsWith('--instance=')) {
      opts.instance = validateInstanceName(a.slice('--instance='.length))
      continue
    }
    if (a === '--state') {
      if (i + 1 >= argv.length) throw new UsageError('--state requires a directory path')
      opts.state = argv[++i]
      continue
    }
    if (a.startsWith('--state=')) {
      opts.state = a.slice('--state='.length)
      continue
    }
    if (a === '--config-dir') {
      if (i + 1 >= argv.length) throw new UsageError('--config-dir requires a directory path')
      opts.configDir = argv[++i]
      continue
    }
    if (a.startsWith('--config-dir=')) {
      opts.configDir = a.slice('--config-dir='.length)
      continue
    }
    if (a === '--no-net' || a === '--force' || a === '--rollback' || a === '--purge-state' || a === '--yes' || a === '--all' || a === '--dry-run' || a === '--keyholder-only' || a === '--stdout' || a === '--stdin') {
      cmdFlags[a.slice(2)] = true
      continue
    }
    if (VALUE_FLAGS.has(a)) {
      if (i + 1 >= argv.length) throw new UsageError(`${a} requires a value`)
      cmdFlags[a.slice(2)] = argv[++i]
      continue
    }
    if (a.startsWith('--') && a.includes('=')) {
      const eq = a.indexOf('=')
      const fk = a.slice(2, eq)
      const fv = a.slice(eq + 1)
      if (VALUE_FLAGS.has('--' + fk)) {
        cmdFlags[fk] = fv
        continue
      }
      throw new UsageError(`unknown option: --${fk}`)
    }
    if (a.startsWith('-') && a.length > 1) {
      throw new UsageError(`unknown option: ${a}`)
    }
    if (opts.cmd === null) {
      opts.cmd = a
    } else {
      positionals.push(a)
    }
  }

  if (seenQr && seenNoQr) {
    throw new UsageError('cannot combine --qr and --no-qr')
  }
  if (cmdFlags['qr-columns'] !== undefined && cmdFlags['qr-too-narrow'] !== undefined) {
    throw new UsageError('cannot combine --qr-columns and --qr-too-narrow')
  }

  const usedQrFlag = seenQr
    ? '--qr'
    : (seenNoQr
        ? '--no-qr'
        : (cmdFlags['qr-columns'] !== undefined
            ? '--qr-columns'
            : (cmdFlags['qr-too-narrow'] !== undefined
                ? '--qr-too-narrow'
                : (cmdFlags['qr-no-color'] ? '--qr-no-color' : null))))
  if (usedQrFlag && opts.cmd !== 'invite') {
    throw new UsageError(`${usedQrFlag} is only supported with the invite command`)
  }

  opts.cmdFlags = cmdFlags
  opts.cmdArgs = positionals
  return opts
}

function resolveStateContext (opts, { requireRootConfig = false } = {}) {
  let instanceCfg = null
  const instanceName = opts.instance || 'default'
  try {
    instanceCfg = readRootInstanceConfig(instanceName, { configDir: opts.configDir, requireRootOwned: requireRootConfig }).values
  } catch {}

  let stateDir = opts.state || process.env.HERMES_P2P_STATE || null
  if (!stateDir) {
    if (instanceCfg && instanceCfg.STATE_DIR) {
      stateDir = instanceCfg.STATE_DIR
    } else {
      stateDir = path.join('/var/lib/hermes-p2p', instanceName)
    }
  }

  const forbiddenHomes = discoverForbiddenHomes({
    instanceCfg,
    configDir: opts.configDir,
    env: process.env
  })

  const bootstrapRaw = opts.cmdFlags.bootstrap ?? process.env.HERMES_P2P_BOOTSTRAP ?? (instanceCfg && instanceCfg.HERMES_P2P_BOOTSTRAP) ?? ''

  return {
    instanceName,
    explicitInstance: opts.instance !== null,
    explicitState: opts.state !== null,
    stateDir,
    instanceCfg,
    forbiddenHomes,
    bootstrapRaw
  }
}

function resolveSystemctlBin (realEuid) {
  if (realEuid === 0) {
    if (fs.existsSync('/usr/bin/systemctl')) return '/usr/bin/systemctl'
    if (fs.existsSync('/bin/systemctl')) return '/bin/systemctl'
    return '/usr/bin/systemctl'
  }
  return 'systemctl'
}

function readStdinBounded (maxBytes = 16 * 1024 * 1024, timeoutMs = 30000) {
  const chunks = []
  let total = 0
  const limit = maxBytes + 1
  const buf = Buffer.allocUnsafe(65536)
  const sleepView = new Int32Array(new SharedArrayBuffer(4))
  const deadline = Date.now() + timeoutMs
  while (total < limit) {
    let n
    try {
      n = fs.readSync(0, buf, 0, Math.min(buf.length, limit - total), null)
    } catch (e) {
      if (e.code === 'EAGAIN' || e.code === 'EWOULDBLOCK') {
        if (Date.now() >= deadline) {
          throw new SafeFsError('timed out waiting for stdin archive stream', 'TIMEOUT')
        }
        Atomics.wait(sleepView, 0, 0, 10)
        continue
      }
      throw e
    }
    if (n === 0) break
    chunks.push(Buffer.from(buf.subarray(0, n)))
    total += n
  }
  if (total > maxBytes) {
    throw new SafeFsError(`stdin archive exceeds ${maxBytes} byte limit`, 'TOO_LARGE')
  }
  return Buffer.concat(chunks, total)
}

function parseSudoOwner (realEuid) {
  if (realEuid !== 0) return { uid: null, gid: null }
  const su = process.env.SUDO_UID
  const sg = process.env.SUDO_GID
  if (su && sg && /^[0-9]+$/.test(su) && /^[0-9]+$/.test(sg)) {
    const uid = Number(su)
    const gid = Number(sg)
    if (Number.isSafeInteger(uid) && uid >= 0 && Number.isSafeInteger(gid) && gid >= 0) {
      return { uid, gid }
    }
  }
  return { uid: null, gid: null }
}

function assertSystemdUnitInactive (instName, cfg, realEuid) {
  if (!cfg || cfg.MODE !== 'systemd') return
  const systemctl = resolveSystemctlBin(realEuid)
  const unit = `hermes-p2p@${instName}.service`
  const st = spawnSync(systemctl, ['is-active', unit], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] })
  if (st.error) {
    throw new Error(`cannot verify ${unit} is stopped via ${systemctl} (${st.error.code || st.error.message}); aborting backup/restore`)
  }
  const state = (st.stdout || '').trim()
  if ((state === 'inactive' || state === 'failed') && (st.status === 3 || st.status === 0)) {
    return
  }
  if (state === 'active' || state === 'activating' || state === 'reloading' || state === 'deactivating') {
    throw new Error(`${unit} is ${state}; stop it before backup/restore (or run via sudo to quiesce automatically)`)
  }
  throw new Error(`cannot verify ${unit} is stopped (systemctl is-active exited ${st.status}, state=${JSON.stringify(state || 'empty')}); aborting backup/restore`)
}

function quiesceSystemdUnit (instName, cfg, realEuid) {
  if (!cfg || cfg.MODE !== 'systemd') return null
  const systemctl = resolveSystemctlBin(realEuid)
  const unit = `hermes-p2p@${instName}.service`
  const st = spawnSync(systemctl, ['is-active', unit], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] })
  if (st.error) {
    throw new Error(`cannot query service state via ${systemctl}: ${st.error.code || st.error.message}`)
  }
  const state = (st.stdout || '').trim()
  // Positively verify stopped states only; NEVER treat unknown/error/empty output as inactive!
  if ((state === 'inactive' || state === 'failed') && (st.status === 3 || st.status === 0)) {
    return null
  }
  if (state === 'active' || state === 'activating' || state === 'reloading' || state === 'deactivating') {
    const stopRes = spawnSync(systemctl, ['stop', unit], { stdio: 'inherit' })
    if (stopRes.error || stopRes.status !== 0) {
      throw new Error(`failed to stop ${unit} before backup/restore (exit ${stopRes.status ?? 'error'}); aborting`)
    }
    const postSt = spawnSync(systemctl, ['is-active', unit], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] })
    if (postSt.error) {
      throw new Error(`cannot verify ${unit} stopped after stop command (${postSt.error.code || postSt.error.message}); aborting`)
    }
    const postState = (postSt.stdout || '').trim()
    if (postState !== 'inactive' && postState !== 'failed') {
      throw new Error(`${unit} is not positively stopped after stop (state=${JSON.stringify(postState || 'unknown')}, exit=${postSt.status}); aborting backup/restore`)
    }
    return { unit, systemctl }
  }
  throw new Error(`cannot verify ${unit} is stopped (systemctl is-active exited ${st.status}, state=${JSON.stringify(state || 'empty')}); aborting backup/restore`)
}

function handleRootStreamingBackupRestore (opts, { realEuid, requireRootConfig, instName, scriptPath }) {
  const isBackup = opts.cmd === 'backup'
  const isRollback = !isBackup && Boolean(opts.cmdFlags.rollback)
  const isStreamOut = isBackup && (Boolean(opts.cmdFlags.stdout) || (opts.cmdArgs.length === 1 && opts.cmdArgs[0] === '-'))
  const isStreamIn = !isBackup && !isRollback && (Boolean(opts.cmdFlags.stdin) || (opts.cmdArgs.length === 1 && opts.cmdArgs[0] === '-'))

  // 1. Validate CLI arguments BEFORE touching any service or reading state.
  if (isBackup) {
    if (isStreamOut && opts.cmdArgs.length > 1) {
      throw new UsageError('usage: hermes-p2p backup <archive.tar|->')
    }
    if (!isStreamOut && opts.cmdArgs.length !== 1) {
      throw new UsageError('usage: hermes-p2p backup <archive.tar>')
    }
  } else if (isRollback) {
    if (opts.cmdArgs.length > 0 || opts.cmdFlags.stdin) {
      throw new UsageError('usage: hermes-p2p restore --rollback')
    }
  } else {
    if (isStreamIn && opts.cmdArgs.length > 1) {
      throw new UsageError('usage: hermes-p2p restore <archive.tar|-> [--force]')
    }
    if (!isStreamIn && opts.cmdArgs.length !== 1) {
      throw new UsageError('usage: hermes-p2p restore <archive.tar> [--force]')
    }
  }

  // 2. Read root-owned instance config (fails closed if missing/untrusted).
  const cfg = readRootInstanceConfig(instName, { configDir: opts.configDir, requireRootOwned: requireRootConfig }).values
  const stateCheckDir = opts.state || cfg.STATE_DIR || path.join('/var/lib/hermes-p2p', instName)

  // 3. Validate host archive path / read input archive on the privileged host side BEFORE quiescing
  //    so the dropped key-holder process NEVER needs access to the host archive path!
  let outAbs = null
  let restoreBuf = null
  const { uid: sudoUid, gid: sudoGid } = parseSudoOwner(realEuid)
  if (isBackup && !isStreamOut) {
    const validated = validateBackupOutputPath(opts.cmdArgs[0], {
      stateDir: stateCheckDir,
      ownerUid: sudoUid
    })
    outAbs = validated.outAbs
  } else if (!isBackup && !isRollback) {
    if (isStreamIn) {
      restoreBuf = readStdinBounded(16 * 1024 * 1024)
    } else {
      const archAbs = path.resolve(opts.cmdArgs[0])
      restoreBuf = openRegularReadSafe(archAbs, { label: archAbs, expectedUid: null, maxBytes: 16 * 1024 * 1024, maxNlink: 1 }).data
    }
  }

  // 4. Quiesce the key-holder service (failed stop or unknown state ABORTS — never suppressed!).
  const quiesced = quiesceSystemdUnit(instName, cfg, realEuid)
  let exitCode = 1
  try {
    const childArgs = ['--instance', instName, '--config-dir', opts.configDir, '--state', stateCheckDir]

    if (isBackup) {
      childArgs.push('backup', '--stdout')
      const reexec = maybeReexecAsKeyHolder({
        euid: 0,
        instanceName: instName,
        configDir: opts.configDir,
        scriptPath,
        rawArgs: childArgs,
        requireRootConfig,
        stdio: ['ignore', 'pipe', 'pipe']
      })
      const stderrText = reexec.stderr ? Buffer.from(reexec.stderr).toString('utf8') : ''
      if (reexec.status !== 0) {
        if (stderrText) process.stderr.write(stderrText)
        exitCode = reexec.status
      } else {
        const tarBuf = Buffer.isBuffer(reexec.stdout) ? reexec.stdout : Buffer.from(reexec.stdout || '')
        try {
          if (isStreamOut) {
            process.stdout.write(tarBuf)
          } else {
            writeArchiveFileSafe(outAbs, tarBuf, {
              stateDir: stateCheckDir,
              ownerUid: sudoUid,
              ownerGid: sudoGid
            })
            if (opts.asJson) {
              console.log(JSON.stringify({
                schema_version: SCHEMA_VERSION,
                archive: outAbs,
                classification: 'OWNER-EQUIVALENT-SECRET'
              }, null, 2))
            } else {
              console.log(`Backup written: ${outAbs} (mode 0600, OWNER-EQUIVALENT SECRET)`)
              console.error('WARNING: This archive contains server.seed (owner-equivalent secret). Store encrypted and never run the same identity on two hosts.')
            }
          }
          exitCode = 0
        } finally {
          tarBuf.fill(0)
        }
      }
    } else if (isRollback) {
      childArgs.push('restore', '--rollback')
      if (opts.asJson) childArgs.push('--json')
      const reexec = maybeReexecAsKeyHolder({
        euid: 0,
        instanceName: instName,
        configDir: opts.configDir,
        scriptPath,
        rawArgs: childArgs,
        requireRootConfig,
        stdio: ['ignore', 'inherit', 'inherit']
      })
      exitCode = reexec.status
    } else {
      childArgs.push('restore', '--stdin')
      if (opts.cmdFlags.force) childArgs.push('--force')
      if (opts.asJson) childArgs.push('--json')
      const reexec = maybeReexecAsKeyHolder({
        euid: 0,
        instanceName: instName,
        configDir: opts.configDir,
        scriptPath,
        rawArgs: childArgs,
        requireRootConfig,
        stdio: ['pipe', 'inherit', 'inherit'],
        input: restoreBuf
      })
      exitCode = reexec.status
    }
  } finally {
    if (restoreBuf) restoreBuf.fill(0)
    if (quiesced) {
      let journalBlockingRestart = false
      if (!isBackup && exitCode !== 0) {
        try {
          fs.lstatSync(path.join(stateCheckDir, '.restore.journal'))
          journalBlockingRestart = true
        } catch (e) {
          if (e.code !== 'ENOENT') journalBlockingRestart = true
        }
      }
      if (journalBlockingRestart) {
        console.error(`hermes-p2p: NOT restarting ${quiesced.unit} because an interrupted restore journal (.restore.journal) is present; complete with \`hermes-p2p restore <archive.tar> --force\` or roll back with \`hermes-p2p restore --rollback\``)
      } else {
        const startRes = spawnSync(quiesced.systemctl, ['start', quiesced.unit], { stdio: 'inherit' })
        if (startRes.error || startRes.status !== 0) {
          console.error(`hermes-p2p: failed to restart ${quiesced.unit} after ${opts.cmd}`)
          if (exitCode === 0) exitCode = 1
        }
      }
    }
  }
  return exitCode
}

function parseWaitSecs (raw, fallback = 5.0) {
  if (raw === undefined || raw === null) return fallback
  const n = Number(raw)
  if (!Number.isFinite(n) || n < 0 || n > 300) {
    throw new UsageError(`invalid --wait value: ${JSON.stringify(raw)}`)
  }
  return n
}

async function cmdRootDoctor (opts, { realEuid, requireRootConfig, instName, scriptPath }) {
  const {
    checkHostInstall,
    execBounded,
    formatDoctorHuman,
    inspectHermesHomeHost,
    mergeDoctorReports
  } = await import('./doctor.mjs')

  const cfg = readRootInstanceConfig(instName, {
    configDir: opts.configDir,
    requireRootOwned: requireRootConfig
  }).values

  const systemctlBin = resolveSystemctlBin(realEuid)
  const cleanChildEnv = {
    PATH: realEuid === 0 ? '/usr/local/bin:/usr/bin:/bin' : (process.env.PATH || '/usr/local/bin:/usr/bin:/bin'),
    HOME: '/tmp',
    LANG: 'C.UTF-8'
  }
  const execFn = (cmd, argv) => {
    const bin = cmd === 'systemctl' ? systemctlBin : cmd
    return execBounded(bin, argv, { timeoutMs: 5000, env: cleanChildEnv })
  }

  const hostHome = inspectHermesHomeHost({
    instanceCfg: cfg,
    execFn,
    euid: realEuid === 0 ? 0 : 0
  })

  const childArgs = ['--instance', instName, '--config-dir', opts.configDir]
  if (opts.state) childArgs.push('--state', opts.state)
  childArgs.push('doctor', '--keyholder-only', '--json')
  if (opts.cmdFlags['no-net']) childArgs.push('--no-net')

  let keyholderReport = null
  let khErr = null
  try {
    const reexec = maybeReexecAsKeyHolder({
      euid: 0,
      instanceName: instName,
      configDir: opts.configDir,
      scriptPath,
      rawArgs: childArgs,
      requireRootConfig,
      stdio: ['ignore', 'pipe', 'pipe'],
      encoding: 'utf8'
    })
    const out = String(reexec.stdout || '').trim()
    if (out) {
      try {
        keyholderReport = JSON.parse(out)
      } catch (parseErr) {
        khErr = `invalid JSON from key-holder doctor: ${parseErr.message}`
      }
    } else {
      khErr = `key-holder doctor exited ${reexec.status}: ${String(reexec.stderr || '').trim() || 'no output'}`
    }
  } catch (e) {
    khErr = e.message
  }

  if (!keyholderReport) {
    keyholderReport = {
      checks: [{
        id: 'p2p.state',
        group: 'key-holder',
        status: 'FAIL',
        summary: `key-holder diagnostics failed (${khErr || 'unknown error'})`,
        hint: 'verify instance config KEYHOLDER_USER and state directory ownership',
        details: {}
      }]
    }
  }

  const khStateCheck = Array.isArray(keyholderReport.checks)
    ? keyholderReport.checks.find(c => c.id === 'p2p.state')
    : null
  const restoreJournalPresent = typeof khStateCheck?.details?.restore_journal_present === 'boolean'
    ? khStateCheck.details.restore_journal_present
    : null

  const hostCheck = checkHostInstall({
    instanceName: instName,
    instanceCfg: cfg,
    execFn,
    keyholderOnly: false,
    restoreJournalPresent
  })

  const merged = mergeDoctorReports({
    instanceName: instName,
    hostCheck,
    hostHome,
    keyholderReport
  })

  if (opts.asJson) {
    console.log(JSON.stringify(merged, null, 2))
  } else {
    console.log(formatDoctorHuman(merged))
  }
  return merged.ok ? 0 : 1
}

async function cmdDoctor (opts, ctx) {
  const { runDoctor, formatDoctorHuman } = await import('./doctor.mjs')
  const report = await runDoctor({
    instanceName: ctx.instanceName,
    stateDir: ctx.stateDir,
    configDir: opts.configDir,
    instanceCfg: ctx.instanceCfg,
    bootstrapRaw: ctx.bootstrapRaw,
    noNet: Boolean(opts.cmdFlags['no-net']),
    keyholderOnly: Boolean(opts.cmdFlags['keyholder-only'])
  })
  if (opts.asJson) {
    console.log(JSON.stringify(report, null, 2))
  } else {
    console.log(formatDoctorHuman(report))
  }
  return report.ok ? 0 : 1
}

function cmdProbe (opts, ctx) {
  const probeArgs = [PROBE_MJS]
  const rawBoot = ctx.bootstrapRaw
  if (rawBoot && rawBoot.trim()) {
    probeArgs.push('--bootstrap', rawBoot)
  }
  if (opts.cmdFlags.timeout !== undefined) {
    probeArgs.push('--timeout', String(opts.cmdFlags.timeout))
  }
  const r = spawnSync(process.execPath, probeArgs, { encoding: 'utf8' })
  if (r.error) {
    console.error(`hermes-p2p: probe failed: ${r.error.message}`)
    return 1
  }
  if (opts.asJson) {
    if (r.stdout.trim()) {
      try {
        const doc = JSON.parse(r.stdout)
        console.log(JSON.stringify({ schema_version: SCHEMA_VERSION, ...doc }, null, 2))
      } catch {
        process.stdout.write(r.stdout)
      }
    } else if (r.stderr.trim()) {
      process.stderr.write(r.stderr)
    }
    return r.status ?? 1
  }
  if (r.stdout.trim()) {
    try {
      const doc = JSON.parse(r.stdout)
      console.log(doc.verdict || r.stdout.trim())
      for (const n of (doc.nodes || [])) {
        const state = n.ok ? `ok (${n.rtt_ms}ms)` : `fail (${n.error || 'timeout'})`
        console.log(`  ${n.node} [${n.host || '-'}]: ${state}`)
      }
    } catch {
      process.stdout.write(r.stdout)
    }
  }
  if (r.stderr.trim()) process.stderr.write(r.stderr)
  return r.status ?? 1
}

function runHostLifecycleScript (subcmd, opts, _ctx, rawArgv = []) {
  const candidates = [
    path.join(REPO, 'libexec', 'install.sh'),
    path.join(REPO, 'install.sh')
  ]
  const scriptPath = candidates.find(p => {
    try {
      const st = fs.lstatSync(p)
      return !st.isSymbolicLink() && st.isFile()
    } catch {
      return false
    }
  })
  if (!scriptPath) {
    console.error(`hermes-p2p ${subcmd}: host lifecycle script (install.sh) not found under ${REPO}`)
    return 1
  }
  const forwarded = ['--mode', 'systemd', `--${subcmd}`]
  let removed = false
  let skipNext = false
  const valFlags = new Set(['--instance', '-i', '--state', '--config-dir', '--version', '--confirm-instance', '--tarball', '--sha256sums', '--root', '--prefix', '--image', '--gateway-uid', '--gateway-gid'])
  for (const a of rawArgv) {
    if (skipNext) {
      skipNext = false
      forwarded.push(a)
      continue
    }
    if (!removed && a === subcmd) {
      removed = true
      continue
    }
    if (valFlags.has(a)) skipNext = true
    forwarded.push(a)
  }
  const r = spawnSync('sh', [scriptPath, ...forwarded], { stdio: 'inherit' })
  if (r.error) {
    console.error(`hermes-p2p ${subcmd}: failed to execute ${scriptPath}: ${r.error.message}`)
    return 1
  }
  return r.status ?? 1
}

export async function main (argv = process.argv.slice(2), io = {}) {
  const stdoutStream = io.stdout || process.stdout
  const stderrStream = io.stderr || process.stderr
  const env = io.env || process.env

  let opts
  try {
    opts = parseArgv(argv)
  } catch (e) {
    stderrStream.write(`hermes-p2p: ${e.message}\n`)
    return 2
  }

  if (opts.version || opts.cmd === 'version') {
    if (opts.asJson) {
      console.log(JSON.stringify({ schema_version: SCHEMA_VERSION, name: 'hermes-p2p', version: PKG_VERSION, node: process.version }, null, 2))
    } else {
      console.log(`hermes-p2p ${PKG_VERSION}`)
    }
    return 0
  }

  if (opts.help || !opts.cmd) {
    printHelp()
    return opts.help ? 0 : 2
  }

  // D5: Privileges drop by exec, never in process — when invoked as root for a state-touching command,
  // re-exec as the configured KEYHOLDER_USER from the root-owned instance config BEFORE opening any state file.
  // Production guard: ignore HERMES_P2P_TEST_FORCE_ROOT whenever real euid === 0 or running from an installed release dir.
  const realEuid = typeof process.geteuid === 'function' ? process.geteuid() : null
  const hooksAllowed = allowTestHooks({ euid: realEuid, baseDir: REPO })
  const forceRootTest = hooksAllowed && process.env.HERMES_P2P_TEST_FORCE_ROOT === '1'
  const isRootMode = realEuid === 0 || forceRootTest
  const requireRootConfig = realEuid === 0 ? true : !forceRootTest

  if (isRootMode && opts.cmd === 'doctor' && !opts.cmdFlags['keyholder-only']) {
    const instName = opts.instance || 'default'
    try {
      return await cmdRootDoctor(opts, {
        realEuid,
        requireRootConfig,
        instName,
        scriptPath: fileURLToPath(import.meta.url)
      })
    } catch (e) {
      console.error(`hermes-p2p: ${e.message}`)
      return e instanceof UsageError ? 2 : 1
    }
  }

  if (isRootMode && (KEYHOLDER_COMMANDS.has(opts.cmd) || (opts.cmd === 'doctor' && opts.cmdFlags['keyholder-only']))) {
    const instName = opts.instance || 'default'
    if (opts.cmd === 'backup' || opts.cmd === 'restore') {
      try {
        return handleRootStreamingBackupRestore(opts, {
          realEuid,
          requireRootConfig,
          instName,
          scriptPath: fileURLToPath(import.meta.url)
        })
      } catch (e) {
        console.error(`hermes-p2p: ${e.message}`)
        return e instanceof UsageError ? 2 : 1
      }
    }
    try {
      const reexecArgs = opts.cmd === 'invite'
        ? buildForwardedQrArgs(argv, {
            isStdoutTty: Boolean(stdoutStream.isTTY),
            isStderrTty: Boolean(stderrStream.isTTY),
            stderrStream,
            env,
            valueFlags: INVITE_VALUE_FLAGS
          })
        : argv
      const reexec = maybeReexecAsKeyHolder({
        euid: 0,
        instanceName: instName,
        configDir: opts.configDir,
        scriptPath: fileURLToPath(import.meta.url),
        rawArgs: reexecArgs,
        requireRootConfig
      })
      if (reexec.reexeced) return reexec.status
    } catch (e) {
      stderrStream.write(`hermes-p2p: privilege drop refused: ${e.message}\n`)
      return 1
    }
  }

  const ctx = resolveStateContext(opts, { requireRootConfig: realEuid === 0 })

  // Central D5 Hermes-home exclusion before EVERY state-touching or capability command (reads AND writes).
  const HOME_GUARDED_COMMANDS = new Set(['key', 'pair', 'unpair', 'list', 'status', 'probe', 'invite', 'invite-revoke', 'backup', 'restore'])
  const JOURNAL_GUARDED_COMMANDS = new Set(['key', 'pair', 'unpair', 'list', 'status', 'invite', 'invite-revoke', 'backup'])
  try {
    if (HOME_GUARDED_COMMANDS.has(opts.cmd)) {
      assertStateOutsideHomes(ctx.stateDir, ctx.forbiddenHomes)
    }
    if (JOURNAL_GUARDED_COMMANDS.has(opts.cmd)) {
      assertNoRestoreJournal(ctx.stateDir)
    }

    switch (opts.cmd) {
      case 'key': {
        const { publicKey, created } = createOrReadKey(ctx.stateDir, { forbiddenHomes: ctx.forbiddenHomes })
        if (opts.asJson) {
          console.log(JSON.stringify({
            schema_version: SCHEMA_VERSION,
            instance: ctx.instanceName,
            public_key: publicKey,
            created
          }, null, 2))
        } else {
          console.log(publicKey)
        }
        return 0
      }

      case 'pair': {
        if (opts.cmdArgs.length < 1 || opts.cmdArgs.length > 2) {
          throw new UsageError('usage: hermes-p2p pair <64-hex-pubkey> [label]')
        }
        const [pubkey, label = ''] = opts.cmdArgs
        const res = pairDevice(ctx.stateDir, pubkey, label, { forbiddenHomes: ctx.forbiddenHomes })
        if (opts.asJson) {
          console.log(JSON.stringify({ schema_version: SCHEMA_VERSION, ...res }, null, 2))
          return 0
        }
        const prefix = res.key.slice(0, 8)
        const lbl = res.label ? ` (${res.label})` : ''
        if (res.action === 'already_paired') {
          console.log(`already paired: ${prefix}...${lbl}`)
        } else if (res.action === 'updated') {
          console.log(`updated label: ${prefix}...${lbl}`)
        } else if (res.unrevoked) {
          console.log(`paired (unrevoked): ${prefix}...${lbl} (sidecar reloads within ~2 s)`)
        } else {
          console.log(`paired: ${prefix}...${lbl} (sidecar reloads allow.txt within ~2 s)`)
        }
        return 0
      }

      case 'unpair': {
        if (opts.cmdArgs.length !== 1) {
          throw new UsageError('usage: hermes-p2p unpair <64-hex-pubkey|label> [--wait SECS]')
        }
        const waitSecs = parseWaitSecs(opts.cmdFlags.wait, 5.0)
        const res = unpairDevice(ctx.stateDir, opts.cmdArgs[0], { waitSecs, forbiddenHomes: ctx.forbiddenHomes })
        if (opts.asJson) {
          console.log(JSON.stringify({ schema_version: SCHEMA_VERSION, ...res }, null, 2))
          return 0
        }
        const prefix = res.key.slice(0, 8)
        const lbl = res.label ? ` (${res.label})` : ''
        if (res.acked) {
          console.log(`unpaired: ${prefix}...${lbl} — revoked (sidecar reloaded allowlist; active streams closed)`)
        } else {
          console.log(`unpaired: ${prefix}...${lbl} — pending (sidecar not running / not yet reloaded)`)
        }
        return 0
      }

      case 'invite': {
        if (opts.cmdArgs.length > 0) {
          throw new UsageError('usage: hermes-p2p invite [--label L] [--ttl 10m] [--bootstrap LIST] [--name-hint NAME] [--qr[=auto|unicode|ascii] | --no-qr]')
        }
        let bootList = null
        if (ctx.bootstrapRaw && ctx.bootstrapRaw.trim()) {
          bootList = parseBootstrapList(ctx.bootstrapRaw)
        }
        const ttlRaw = opts.cmdFlags.ttl !== undefined ? opts.cmdFlags.ttl : '10m'
        const ttlSecs = parseTtlSecs(ttlRaw)
        const nameHintRaw = opts.cmdFlags['name-hint'] !== undefined
          ? opts.cmdFlags['name-hint']
          : (ctx.explicitInstance ? ctx.instanceName : null)
        const nameHint = nameHintRaw ? sanitizeNameHint(nameHintRaw) : null

        const res = createInvite(ctx.stateDir, {
          label: opts.cmdFlags.label !== undefined ? opts.cmdFlags.label : null,
          ttlSecs,
          nameHint,
          bootstrap: bootList,
          forbiddenHomes: ctx.forbiddenHomes
        })

        const warnings = []
        const { state: stState, doc: stDoc } = readStatusJson(ctx.stateDir)
        if (stState !== 'ok' || !stDoc) {
          warnings.push('P2P sidecar does not appear to be running (status.json is missing/invalid).')
        } else {
          const ts = parseIsoTs(stDoc.ts)
          if (ts === null || ((Date.now() / 1000) - ts) > STATUS_FRESH_SECS) {
            warnings.push('P2P sidecar status.json is stale (sidecar may not be running).')
          } else if (stDoc.dht !== 'ok' || stDoc.announced !== true) {
            warnings.push(
              `P2P sidecar DHT is ${stDoc.dht || '?'} (announced=${stDoc.announced}); clients may not be able to reach this server (outbound UDP blocked?).`
            )
          }
        }

        if (opts.asJson) {
          stdoutStream.write(JSON.stringify({ schema_version: SCHEMA_VERSION, ...res, warnings }, null, 2) + '\n')
          return 0
        }

        // D3/D5: Invite code goes to stdout ONLY; all metadata, warnings, and optional QR go to stderr.
        for (const w of warnings) stderrStream.write(`WARNING: ${w}\n`)
        const expIso = new Date(res.expires_at * 1000).toISOString().replace(/\.\d{3}Z$/, 'Z')
        const instFlag = ctx.explicitInstance ? `--instance ${ctx.instanceName} ` : ''
        stderrStream.write(`Invite created: id=${res.id} label=${res.label} expires=${expIso} (in ${formatTtlHuman(res.ttl_secs)})\n`)
        stderrStream.write('Security: an unused code is a live bearer capability until it expires or is revoked;\n')
        stderrStream.write('a redeemed code grants persistent owner access until unpaired.\n')
        stderrStream.write(`Revoke: hermes-p2p ${instFlag}invite-revoke ${res.id}\n`)

        // D5: QR encode/render failures never fail invite creation (exit 0, code printed to stdout).
        try {
          const qrMode = opts.cmdFlags['no-qr'] ? 'off' : (opts.cmdFlags.qr || 'auto')
          const qrCols = opts.cmdFlags['qr-columns'] !== undefined
            ? opts.cmdFlags['qr-columns']
            : (opts.cmdFlags['qr-too-narrow'] !== undefined
                ? opts.cmdFlags['qr-too-narrow']
                : detectTerminalColumns({ stderrStream, env }))
          const qrNoColor = Boolean(opts.cmdFlags['qr-no-color']) || isNoColor(env)
          const hostAutoNoColor = Boolean(opts.cmdFlags['qr-no-color']) && qrMode === 'auto'
          const link = encodePairingLink(res.code)
          const qrRes = formatInviteQr(link, {
            mode: qrMode,
            isStdoutTty: Boolean(stdoutStream.isTTY),
            isStderrTty: Boolean(stderrStream.isTTY),
            columns: qrCols,
            noColor: qrNoColor,
            hostAutoNoColor,
            env,
            ...(io.encodeQrFn ? { encodeFn: io.encodeQrFn } : {})
          })
          if (qrRes.output) {
            stderrStream.write(qrRes.output)
          }
        } catch {
          try { stderrStream.write('Note: could not render QR code; use the invite code.\n') } catch {}
        }

        stdoutStream.write(`${res.code}\n`)
        return 0
      }

      case 'invite-revoke': {
        if (opts.cmdArgs.length !== 1) {
          throw new UsageError('usage: hermes-p2p invite-revoke <32-hex-invite-id> [--wait SECS]')
        }
        const waitSecs = parseWaitSecs(opts.cmdFlags.wait, 5.0)
        const res = revokeInvite(ctx.stateDir, opts.cmdArgs[0], { waitSecs, forbiddenHomes: ctx.forbiddenHomes })
        if (opts.asJson) {
          console.log(JSON.stringify({ schema_version: SCHEMA_VERSION, ...res }, null, 2))
          return 0
        }
        if (res.was_redeemed) {
          const prefix = res.device_key.slice(0, 8)
          const lbl = res.device_label ? ` (${res.device_label})` : ''
          if (res.already_revoked) {
            console.log(`invite ${res.id}: already redeemed by ${prefix}...${lbl} (device was already revoked)`)
          } else if (res.device_acked) {
            console.log(`invite ${res.id}: already redeemed by ${prefix}...${lbl} — revoked device key (sidecar reloaded; active streams closed)`)
          } else {
            console.log(`invite ${res.id}: already redeemed by ${prefix}...${lbl} — device key revocation pending (sidecar not running / not yet reloaded)`)
          }
          return 0
        }
        if (res.invite_acked) {
          console.log(`invite revoked: ${res.id} — listener closed`)
        } else {
          console.log(
            `invite revoked: ${res.id} — deleted (sidecar not running / not yet reloaded; ` +
            `re-run invite-revoke ${res.id} once the sidecar is up to catch any concurrent redemption)`
          )
        }
        return 0
      }

      case 'list': {
        const seed = inspectSeed(ctx.stateDir)
        const eff = readEffectiveDevices(ctx.stateDir, { serverPk: seed.public_key })
        if (!eff.ok) {
          for (const err of eff.errors) console.error(`hermes-p2p: ${err}`)
          return 1
        }
        const al = eff.allow
        const red = eff.redeemed
        const rev = eff.revoked
        const { state: stState, doc: stDoc } = readStatusJson(ctx.stateDir)
        const lmap = listeningMap(stState, stDoc)
        const inv = readInvites(ctx.stateDir, { redeemedIds: new Set(Object.keys(red.records)) })

        const pairedOut = eff.entries.map(e => {
          const item = { key: e.key, label: e.label, source: e.source }
          if (e.invite_id !== undefined) item.invite_id = e.invite_id
          if (e.redeemed_at !== undefined) item.redeemed_at = e.redeemed_at
          return item
        })
        const pendingOut = formatPendingInvites(inv.pending, lmap)
        const expiredOut = formatExpiredInvites(inv.expired)

        if (opts.asJson) {
          console.log(JSON.stringify({
            schema_version: SCHEMA_VERSION,
            paired: pairedOut,
            pending_invites: pendingOut,
            expired_invites: expiredOut,
            revoked_count: rev.keys.size,
            bad_lines: al.bad_lines,
            allow_sha: al.sha256,
            redeemed_sha: red.sha256,
            revoked_sha: rev.sha256
          }, null, 2))
          return 0
        }

        if (pairedOut.length === 0) {
          console.log('No paired devices.')
        } else {
          for (const e of pairedOut) {
            if (e.label) console.log(`${e.key}  # ${e.label} [${e.source}]`)
            else console.log(`${e.key}  # [${e.source}]`)
          }
        }
        if (pendingOut.length > 0) {
          console.log('Pending invites:')
          for (const p of pendingOut) {
            if (p.ignored_reason) {
              console.log(`  ${p.id}  label=${p.label}  remaining=${formatTtlHuman(p.remaining_s)}  listening=no  [IGNORED: ${p.ignored_reason}]`)
            } else {
              console.log(`  ${p.id}  label=${p.label}  remaining=${formatTtlHuman(p.remaining_s)}  listening=${p.listening ? 'yes' : 'no'}`)
            }
          }
        }
        if (expiredOut.length > 0) {
          console.log('Expired invites:')
          for (const p of expiredOut) {
            console.log(`  ${p.id}  label=${p.label}  (expired)`)
          }
        }
        if (al.bad_lines > 0) {
          console.error(`WARNING: allow.txt has ${al.bad_lines} invalid line(s)`)
        }
        return 0
      }

      case 'status': {
        let bootList = []
        let wantCfgSha = null
        let bootError = null
        try {
          bootList = parseBootstrapList(ctx.bootstrapRaw)
          wantCfgSha = configSha(bootList)
        } catch (e) {
          bootError = e.message
        }

        const seed = inspectSeed(ctx.stateDir)
        const eff = readEffectiveDevices(ctx.stateDir, { serverPk: seed.public_key })
        const al = eff.allow
        const red = eff.redeemed
        const rev = eff.revoked
        const { state: stState, doc: stDoc } = readStatusJson(ctx.stateDir)
        const lmap = listeningMap(stState, stDoc)
        const inv = readInvites(ctx.stateDir, { redeemedIds: new Set(Object.keys(red.records)) })

        let ageS = null
        let fresh = false
        if (stState === 'ok' && stDoc) {
          const ts = parseIsoTs(stDoc.ts)
          if (ts !== null) {
            ageS = Math.round(Math.max(0, (Date.now() / 1000) - ts) * 10) / 10
            fresh = ageS <= STATUS_FRESH_SECS
          }
        }

        const pendingOut = formatPendingInvites(inv.pending, lmap)
        const expiredOut = formatExpiredInvites(inv.expired)

        const doc = {
          schema_version: SCHEMA_VERSION,
          version: PKG_VERSION,
          instance: ctx.instanceName,
          public_key: seed.public_key,
          seed_state: seed.state,
          effective_ok: eff.ok,
          auth_errors: eff.errors,
          paired: eff.entries.length,
          revoked: rev.keys.size,
          bad_lines: al.bad_lines,
          allow_sha: al.sha256,
          redeemed_sha: red.sha256,
          revoked_sha: rev.sha256,
          pending_invites: pendingOut,
          expired_invites: expiredOut,
          bootstrap: bootList,
          bootstrap_error: bootError,
          config_sha: wantCfgSha,
          status_file: stState,
          status_age_s: ageS,
          status_fresh: fresh,
          sidecar: stDoc
        }

        if (opts.asJson) {
          console.log(JSON.stringify(doc, null, 2))
          return 0
        }

        console.log(`instance:     ${ctx.instanceName}`)
        console.log(`public_key:   ${seed.public_key || '(not generated: run hermes-p2p key)'}`)
        if (!['ok', 'missing', 'dir_missing'].includes(seed.state)) {
          console.log(`seed_state:   ${seed.state} (${seed.error})`)
        }
        if (!eff.ok) {
          console.log(`auth_state:   FAIL-CLOSED (${eff.errors.join('; ')})`)
        }
        const revTxt = rev.keys.size ? `, ${rev.keys.size} revoked` : ''
        const badTxt = al.bad_lines ? `, ${al.bad_lines} bad line(s)` : ''
        console.log(`paired:       ${eff.entries.length}${revTxt}${badTxt}`)
        if (pendingOut.length > 0 || expiredOut.length > 0) {
          console.log(`invites:      ${pendingOut.length} pending, ${expiredOut.length} expired`)
          for (const p of pendingOut) {
            if (p.ignored_reason) {
              console.log(`              ${p.id}  label=${p.label}  remaining=${formatTtlHuman(p.remaining_s)}  listening=no  [IGNORED: ${p.ignored_reason}]`)
            } else {
              console.log(`              ${p.id}  label=${p.label}  remaining=${formatTtlHuman(p.remaining_s)}  listening=${p.listening ? 'yes' : 'no'}`)
            }
          }
          for (const p of expiredOut) {
            console.log(`              ${p.id}  label=${p.label}  (expired)`)
          }
        }
        if (bootError) console.log(`bootstrap:    INVALID (${bootError})`)
        else console.log(`bootstrap:    ${bootList.join(', ')}`)

        if (stState !== 'ok' || !stDoc) {
          console.log(`sidecar:      no status (${stState})`)
          return 0
        }
        const ageTxt = ageS !== null ? `${ageS}s ago` : 'unknown age'
        const staleTxt = fresh ? '' : ' [STALE]'
        const nodes = Array.isArray(stDoc.nodes) ? stDoc.nodes : []
        const okNodes = nodes.filter(n => n && typeof n === 'object' && n.ok).length
        const nat = normalizeStatusNat(stDoc)
        const keepalives = normalizeStatusKeepalives(stDoc)
        const fwd = normalizeStatusForward(stDoc)
        console.log(`status_ts:    ${stDoc.ts || '?'} (${ageTxt}${staleTxt})`)
        console.log(`dht:          ${stDoc.dht || '?'} (announced=${stDoc.announced}, bootstrap ${okNodes}/${nodes.length})`)
        if (nat.nat_type !== null || nat.firewalled !== null) {
          const natTxt = nat.nat_type || 'unknown'
          const fwTxt = nat.firewalled !== null ? ` (firewalled=${nat.firewalled})` : ''
          console.log(`nat:          ${natTxt}${fwTxt}`)
        }
        console.log(`tickets:      ${stDoc.tickets || '?'} (api_port=${stDoc.api_port})`)
        console.log(`connections:  ${stDoc.connections ?? 0}`)
        if (keepalives !== null) {
          console.log(`keepalives:   ${keepalives}`)
        }
        if (fwd.enabled !== null || fwd.count !== null) {
          const stateTxt = fwd.enabled === true ? 'on' : (fwd.enabled === false ? 'off' : 'unknown')
          const parts = []
          if (fwd.count !== null) parts.push(`active=${fwd.count}`)
          if (fwd.enabled === true && fwd.ports) parts.push(`ports=${fwd.ports}`)
          console.log(`forward:      ${stateTxt}${parts.length ? ` (${parts.join(', ')})` : ''}`)
        }
        if (wantCfgSha && stDoc.config_sha !== wantCfgSha) {
          console.log('config_sync:  MISMATCH (restart instance to apply bootstrap changes)')
        }
        const syncPending = []
        if (al.sha256 !== null && stDoc.allow_sha !== al.sha256) syncPending.push('allow')
        if ('redeemed_sha' in stDoc && red.sha256 !== null && stDoc.redeemed_sha !== red.sha256) syncPending.push('redeemed')
        if ('revoked_sha' in stDoc && rev.sha256 !== null && stDoc.revoked_sha !== rev.sha256) syncPending.push('revoked')
        if (syncPending.length > 0) console.log(`allow_sync:   pending reload (${syncPending.join(', ')})`)
        if (stDoc.last_error) console.log(`last_error:   ${stDoc.last_error}`)
        return 0
      }

      case 'probe':
        return cmdProbe(opts, ctx)

      case 'doctor':
        return await cmdDoctor(opts, ctx)

      case 'backup': {
        if (!ctx.explicitState && ctx.instanceCfg && ctx.instanceCfg.MODE === 'systemd') {
          assertSystemdUnitInactive(ctx.instanceName, ctx.instanceCfg, realEuid)
        }
        const toStdout = Boolean(opts.cmdFlags.stdout) || (opts.cmdArgs.length === 1 && opts.cmdArgs[0] === '-')
        if (toStdout) {
          if (opts.cmdArgs.length > 1) throw new UsageError('usage: hermes-p2p backup <archive.tar|->')
          const bk = createStateBackupBuffer(ctx.stateDir, {
            instanceName: ctx.instanceName,
            forbiddenHomes: ctx.forbiddenHomes
          })
          try {
            process.stdout.write(bk.tarBuffer)
          } finally {
            bk.tarBuffer.fill(0)
          }
          return 0
        }
        if (opts.cmdArgs.length !== 1) {
          throw new UsageError('usage: hermes-p2p backup <archive.tar>')
        }
        const res = createStateBackup(ctx.stateDir, opts.cmdArgs[0], {
          instanceName: ctx.instanceName,
          forbiddenHomes: ctx.forbiddenHomes
        })
        if (opts.asJson) {
          console.log(JSON.stringify({ schema_version: SCHEMA_VERSION, ...res }, null, 2))
        } else {
          console.log(`Backup written: ${res.archive} (mode 0600, OWNER-EQUIVALENT SECRET)`)
          console.error('WARNING: This archive contains server.seed (owner-equivalent secret). Store encrypted and never run the same identity on two hosts.')
        }
        return 0
      }

      case 'restore': {
        if (!ctx.explicitState && ctx.instanceCfg && ctx.instanceCfg.MODE === 'systemd') {
          assertSystemdUnitInactive(ctx.instanceName, ctx.instanceCfg, realEuid)
        }
        if (opts.cmdFlags.rollback) {
          if (opts.cmdArgs.length > 0 || opts.cmdFlags.stdin) {
            throw new UsageError('usage: hermes-p2p restore --rollback')
          }
          const res = rollbackStateRestore(ctx.stateDir, {
            forbiddenHomes: ctx.forbiddenHomes
          })
          if (opts.asJson) {
            console.log(JSON.stringify({ schema_version: SCHEMA_VERSION, ...res }, null, 2))
          } else {
            console.log(`Rolled back interrupted restore (identity: ${res.public_key || 'empty state'})`)
            if (res.recovery_dir) console.log(`Restored from recovery copy: ${res.recovery_dir}`)
          }
          return 0
        }
        const fromStdin = Boolean(opts.cmdFlags.stdin) || (opts.cmdArgs.length === 1 && opts.cmdArgs[0] === '-')
        let res
        if (fromStdin) {
          if (opts.cmdArgs.length > 1) throw new UsageError('usage: hermes-p2p restore <archive.tar|-> [--force]')
          const buf = readStdinBounded(16 * 1024 * 1024)
          try {
            res = restoreStateBackup(ctx.stateDir, buf, {
              force: Boolean(opts.cmdFlags.force),
              forbiddenHomes: ctx.forbiddenHomes,
              fromBuffer: true
            })
          } finally {
            buf.fill(0)
          }
        } else {
          if (opts.cmdArgs.length !== 1) {
            throw new UsageError('usage: hermes-p2p restore <archive.tar> [--force]')
          }
          res = restoreStateBackup(ctx.stateDir, opts.cmdArgs[0], {
            force: Boolean(opts.cmdFlags.force),
            forbiddenHomes: ctx.forbiddenHomes
          })
        }
        if (opts.asJson) {
          console.log(JSON.stringify({ schema_version: SCHEMA_VERSION, ...res }, null, 2))
        } else {
          console.log(`Restored identity ${res.public_key} (${res.paired_allow} allow, ${res.redeemed_count} redeemed, ${res.revoked_count} revoked)`)
          if (res.recovery_dir) console.log(`Previous state preserved at: ${res.recovery_dir}`)
          console.error(`WARNING: ${res.warning}`)
        }
        return 0
      }

      case 'reconcile':
      case 'upgrade':
      case 'rollback':
      case 'uninstall':
        return runHostLifecycleScript(opts.cmd, opts, ctx, argv)

      default:
        throw new UsageError(`unknown command: ${opts.cmd} (run --help)`)
    }
  } catch (e) {
    console.error(`hermes-p2p: ${e.message}`)
    if (e instanceof UsageError) return 2
    return 1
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
  main().then(code => process.exit(code))
}
