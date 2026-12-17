// Structured diagnostics for hermes-p2p (D14).
//
// Checks are split by execution vantage point:
//   - host:           p2p.install
//   - key-holder:     p2p.state, p2p.state.isolation, p2p.config, p2p.runtime, p2p.dht, p2p.devices
//   - relay-reported: p2p.ticketer, p2p.gateway
//
// Never prints secrets (server.seed, invite codes, auth tokens, raw env files).

import fs from 'node:fs'
import net from 'node:net'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { spawnSync } from 'node:child_process'
import {
  RESTORE_JOURNAL_EXIT_CODE,
  STATUS_FRESH_SECS,
  allowTestHooks,
  configSha,
  detectHermesHomeAncestor,
  discoverForbiddenHomes,
  inspectRestoreJournal,
  inspectSeed,
  isPathInsideDir,
  isRootUidAccount,
  normalizeStatusNat,
  openRegularReadSafe,
  parseBootstrapList,
  parseIsoTs,
  readEffectiveDevices,
  readInvites,
  readRootInstanceConfig,
  readStatusJson
} from './state.mjs'

const HERE = path.dirname(fileURLToPath(import.meta.url))
const PROBE_MJS = path.join(HERE, 'probe.mjs')
const SCHEMA_VERSION = 1

const RANK = { SKIP: 0, OK: 1, INFO: 2, WARN: 3, FAIL: 4 }
const UDP_CAVEAT_HINT =
  'outbound UDP blocked? Bootstrap reachability is necessary but not sufficient — ' +
  'HyperDHT holepunch/relay traffic needs outbound UDP to arbitrary ports (run: hermes-p2p probe)'
const RANDOM_NAT_HINT = 'server behind a randomizing NAT: mobile clients may fail to connect'

function makeAgg () {
  const parts = []
  return {
    add (status, message, hint = '') {
      parts.push({ status, message, hint })
    },
    emit (id, group, okSummary, details = {}) {
      if (parts.length === 0) {
        return { id, group, status: 'OK', summary: okSummary, hint: '', details }
      }
      let worst = parts[0].status
      for (const p of parts) {
        if (RANK[p.status] > RANK[worst]) worst = p.status
      }
      const summary = parts.map(p => p.message).filter(Boolean).join('; ')
      const hints = []
      for (const p of parts) {
        if (p.status === worst && p.hint && !hints.includes(p.hint)) hints.push(p.hint)
      }
      return { id, group, status: worst, summary, hint: hints.join(' | '), details }
    }
  }
}

// Execute a child command with an unescapable timeout:
// - Captures stdout/stderr via 0700 temp files (never pipes, so descendants holding stdout open cannot hang spawnSync).
// - When launching a `setsid -w` child, records the session/pgrp leader PID before exec and SIGKILLs the entire
//   process group (`-pgid`) in finally so no forked child can survive timeout or exit (D11 / TIOCSTI + DoS defense).
export function execBounded (cmd, argv, { timeoutMs = 5000, env = undefined } = {}) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hermes-p2p-exec-'))
  fs.chmodSync(tmpDir, 0o700)
  const outPath = path.join(tmpDir, 'stdout')
  const errPath = path.join(tmpDir, 'stderr')
  const pgidPath = path.join(tmpDir, 'pgid')
  let outFd
  let errFd
  const isSetsidW = (cmd === 'setsid' || cmd.endsWith('/setsid')) && Array.isArray(argv) && argv[0] === '-w'
  const finalArgv = isSetsidW
    ? ['-w', '/bin/sh', '-c', 'printf "%s\\n" "$$" > "$1"; shift; exec "$@"', '_', pgidPath, ...argv.slice(1)]
    : argv
  try {
    outFd = fs.openSync(outPath, fs.constants.O_RDWR | fs.constants.O_CREAT | fs.constants.O_EXCL, 0o600)
    errFd = fs.openSync(errPath, fs.constants.O_RDWR | fs.constants.O_CREAT | fs.constants.O_EXCL, 0o600)
    const opts = {
      timeout: timeoutMs,
      killSignal: 'SIGKILL',
      stdio: ['ignore', outFd, errFd]
    }
    if (env !== undefined) opts.env = env
    const r = spawnSync(cmd, finalArgv, opts)
    if (isSetsidW) {
      try {
        const pg = Number(fs.readFileSync(pgidPath, 'utf8').trim())
        if (Number.isInteger(pg) && pg > 1) {
          try { process.kill(-pg, 'SIGKILL') } catch {}
        }
      } catch {}
    }
    const readBounded = (fd) => {
      try {
        const st = fs.fstatSync(fd)
        const n = Math.min(st.size, 1024 * 1024)
        if (n <= 0) return ''
        const buf = Buffer.allocUnsafe(n)
        const got = fs.readSync(fd, buf, 0, n, 0)
        return buf.subarray(0, got).toString('utf8')
      } catch {
        return ''
      }
    }
    return {
      status: r.status ?? 1,
      stdout: readBounded(outFd),
      stderr: readBounded(errFd),
      error: r.error ? (r.error.code || r.error.message) : null
    }
  } finally {
    if (outFd !== undefined) { try { fs.closeSync(outFd) } catch {} }
    if (errFd !== undefined) { try { fs.closeSync(errFd) } catch {} }
    if (isSetsidW) {
      try {
        const pg = Number(fs.readFileSync(pgidPath, 'utf8').trim())
        if (Number.isInteger(pg) && pg > 1) {
          try { process.kill(-pg, 'SIGKILL') } catch {}
        }
      } catch {}
    }
    try { fs.rmSync(tmpDir, { recursive: true, force: true }) } catch {}
  }
}

function defaultExec (cmd, argv) {
  return execBounded(cmd, argv, { timeoutMs: 5000 })
}

function sanitizeTerminalText (str, maxLen = 120) {
  return String(str || '').replace(/[\x00-\x1f\x7f-\x9f]/g, '?').slice(0, maxLen)
}

export function parseMountinfo (text) {
  const mounts = []
  for (const rawLine of String(text || '').split('\n')) {
    const line = rawLine.trim()
    if (!line) continue
    const sep = line.indexOf(' - ')
    if (sep === -1) continue
    const left = line.slice(0, sep).split(' ')
    const right = line.slice(sep + 3).split(' ')
    if (left.length < 5 || right.length < 2) continue
    const mountRoot = left[3].replace(/\\040/g, ' ').replace(/\\011/g, '\t')
    const mountPoint = left[4].replace(/\\040/g, ' ').replace(/\\011/g, '\t')
    const fsType = right[0]
    const mountSource = right[1]
    mounts.push({ mountRoot, mountPoint, fsType, mountSource })
  }
  return mounts
}

const VALID_DOCTOR_STATUSES = new Set(['OK', 'WARN', 'INFO', 'FAIL', 'SKIP'])

export function parseHostDoctorCheckEnv (raw) {
  if (!raw || typeof raw !== 'string') return null
  try {
    const doc = JSON.parse(raw)
    if (!doc || typeof doc !== 'object' || Array.isArray(doc)) return null
    if (!VALID_DOCTOR_STATUSES.has(doc.status)) return null
    const summary = typeof doc.summary === 'string' ? doc.summary.slice(0, 512) : ''
    const hint = typeof doc.hint === 'string' ? doc.hint.slice(0, 512) : ''
    const details = (doc.details && typeof doc.details === 'object' && !Array.isArray(doc.details)) ? doc.details : {}
    return { status: doc.status, summary, hint, details }
  } catch {
    return null
  }
}

function defaultProbeDht (bootstrapList, timeoutMs = 2500) {
  const argv = [PROBE_MJS, '--timeout', String(timeoutMs)]
  if (bootstrapList && bootstrapList.length > 0) {
    argv.push('--bootstrap', bootstrapList.join(','))
  }
  const r = spawnSync(process.execPath, argv, { encoding: 'utf8', timeout: timeoutMs + 3000 })
  try {
    return JSON.parse(r.stdout)
  } catch {
    return { ok: false, reachable: 0, total: bootstrapList ? bootstrapList.length : 0, error: 'probe_failed', nodes: [] }
  }
}

function tcpConnectCheck (host, port, timeoutMs = 1500) {
  return new Promise(resolve => {
    const sock = net.connect({ host, port })
    let settled = false
    const finish = (ok, err = null) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      try { sock.destroy() } catch {}
      resolve({ ok, error: err })
    }
    const timer = setTimeout(() => finish(false, 'timeout'), timeoutMs)
    if (timer.unref) timer.unref()
    sock.once('connect', () => finish(true))
    sock.once('error', e => finish(false, e.code || 'error'))
  })
}

function scanSiblingConfigs (configDir, currentInstance) {
  const siblings = []
  if (!configDir) return siblings
  let names
  try {
    names = fs.readdirSync(configDir).sort()
  } catch {
    return siblings
  }
  for (const fname of names) {
    if (!fname.endsWith('.env')) continue
    const inst = fname.slice(0, -4)
    if (!inst || inst === currentInstance) continue
    try {
      const cfg = readRootInstanceConfig(inst, { configDir, requireRootOwned: false })
      siblings.push({ instance: inst, values: cfg.values })
    } catch {}
  }
  return siblings
}

export function checkHostInstall ({ instanceName, instanceCfg, execFn = defaultExec, keyholderOnly = false, hostCheck = null, restoreJournalPresent = null } = {}) {
  if (keyholderOnly) {
    if (hostCheck) {
      return {
        id: 'p2p.install',
        group: 'host',
        status: hostCheck.status,
        summary: hostCheck.summary,
        hint: hostCheck.hint || '',
        details: hostCheck.details || {}
      }
    }
    return { id: 'p2p.install', group: 'host', status: 'SKIP', summary: 'skipped in --keyholder-only mode', hint: '', details: {} }
  }
  if (!instanceCfg || !instanceCfg.MODE) {
    return {
      id: 'p2p.install',
      group: 'host',
      status: 'SKIP',
      summary: 'standalone --state mode (no host instance config found)',
      hint: '',
      details: { mode: null }
    }
  }

  const mode = instanceCfg.MODE
  const agg = makeAgg()
  const details = { mode }

  if (mode === 'systemd') {
    if (instanceCfg.GATEWAY_USER && isRootUidAccount(instanceCfg.GATEWAY_USER)) {
      if (instanceCfg.ALLOW_ROOT_GATEWAY === '1') {
        agg.add('WARN', 'gateway runs as root (--allow-root-gateway enabled; key-holder isolation I2 is void)', 'run Hermes gateway as a dedicated non-root user')
      } else {
        agg.add('FAIL', 'gateway runs as root (refused without --allow-root-gateway)', 'run Hermes gateway as a non-root user')
      }
    }

    for (const unit of [`hermes-p2p@${instanceName}.service`, `hermes-p2p-ticketer@${instanceName}.service`]) {
      const active = execFn('systemctl', ['is-active', unit])
      const state = active.stdout.trim() || 'unknown'
      details[unit] = state
      if (active.error) {
        agg.add('INFO', `systemctl unavailable (${active.error})`)
        break
      }
      if (state === 'failed') {
        let isJournalExit = false
        if (unit === `hermes-p2p@${instanceName}.service`) {
          const ex = execFn('systemctl', ['show', unit, '-p', 'ExecMainStatus', '--value'])
          if (!ex.error && ex.stdout.trim() === String(RESTORE_JOURNAL_EXIT_CODE)) {
            isJournalExit = true
            details.keyholder_exit_status = RESTORE_JOURNAL_EXIT_CODE
          }
        }
        if (isJournalExit) {
          if (restoreJournalPresent === false) {
            details.keyholder_exit_resolved = true
            agg.add(
              'WARN',
              `${unit} last exited ${RESTORE_JOURNAL_EXIT_CODE} (previous restore journal resolved; start unit to resume)`,
              `systemctl start ${unit}`
            )
          } else {
            details.keyholder_exit_resolved = false
            const jPhrase = restoreJournalPresent === true ? 'interrupted restore journal present' : 'interrupted restore journal'
            agg.add(
              'FAIL',
              `${unit} refused startup (exit ${RESTORE_JOURNAL_EXIT_CODE}: ${jPhrase}; restart prevented)`,
              'run `hermes-p2p restore --rollback` or re-run `hermes-p2p restore <archive.tar> --force`'
            )
          }
        } else {
          agg.add('FAIL', `${unit} is failed`, `journalctl -u ${unit} -n 100`)
        }
      } else if (state !== 'active') {
        let isJournalExit = false
        if (unit === `hermes-p2p@${instanceName}.service`) {
          const ex = execFn('systemctl', ['show', unit, '-p', 'ExecMainStatus', '--value'])
          if (!ex.error && ex.stdout.trim() === String(RESTORE_JOURNAL_EXIT_CODE)) {
            isJournalExit = true
            details.keyholder_exit_status = RESTORE_JOURNAL_EXIT_CODE
          }
        }
        if (isJournalExit) {
          if (restoreJournalPresent === false) {
            details.keyholder_exit_resolved = true
            agg.add(
              'WARN',
              `${unit} last exited ${RESTORE_JOURNAL_EXIT_CODE} (previous restore journal resolved; start unit to resume)`,
              `systemctl start ${unit}`
            )
          } else {
            details.keyholder_exit_resolved = false
            const jPhrase = restoreJournalPresent === true ? 'interrupted restore journal present' : 'interrupted restore journal'
            agg.add(
              'FAIL',
              `${unit} refused startup (exit ${RESTORE_JOURNAL_EXIT_CODE}: ${jPhrase}; restart prevented)`,
              'run `hermes-p2p restore --rollback` or re-run `hermes-p2p restore <archive.tar> --force`'
            )
          }
        } else {
          agg.add('WARN', `${unit} is ${state}`, `systemctl start ${unit}`)
        }
      }
    }

    if (instanceCfg.GATEWAY_SCOPE === 'user' && instanceCfg.GATEWAY_USER) {
      const lg = execFn('loginctl', ['show-user', instanceCfg.GATEWAY_USER, '-p', 'Linger', '--value'])
      const linger = lg.stdout.trim().toLowerCase()
      details.linger = linger || 'unknown'
      if (!lg.error && linger && linger !== 'yes') {
        agg.add(
          'WARN',
          `gateway user '${instanceCfg.GATEWAY_USER}' has systemd linger disabled (gateway stops on logout)`,
          `sudo loginctl enable-linger ${instanceCfg.GATEWAY_USER}`
        )
      }
    }

    return agg.emit('p2p.install', 'host', `systemd units active for instance '${instanceName}'`, details)
  }

  if (mode === 'docker') {
    const targetName = instanceCfg.TARGET_CONTAINER_NAME || ''
    const pinnedId = instanceCfg.TARGET_CONTAINER_ID || ''
    const netMode = instanceCfg.NETWORK_MODE || 'bridge'
    details.target_container_name = targetName
    details.pinned_container_id = pinnedId
    details.network_mode = netMode

    if (targetName) {
      const insp = execFn('docker', ['inspect', '--format', '{{.Id}}', targetName])
      if (insp.error) {
        agg.add('INFO', `docker unavailable (${insp.error})`)
      } else if (insp.status !== 0) {
        agg.add('WARN', `target Hermes container '${targetName}' not found`, 'start the Hermes container, then run: hermes-p2p reconcile')
      } else {
        const liveId = insp.stdout.trim()
        details.live_container_id = liveId
        if (netMode !== 'host' && pinnedId && liveId && liveId !== pinnedId) {
          agg.add(
            'FAIL',
            `Hermes container '${targetName}' was recreated (pinned ${pinnedId.slice(0, 12)} != live ${liveId.slice(0, 12)}); key-holder network namespace is stale`,
            `hermes-p2p --instance ${instanceName} reconcile`
          )
        }
      }
    }

    const projectName = `hermes-p2p-${instanceName}`
    for (const role of ['keyholder', 'ticketer']) {
      const ps = execFn('docker', [
        'ps', '-a',
        '--filter', `label=com.hermes-p2p.managed=true`,
        '--filter', `label=com.hermes-p2p.instance=${instanceName}`,
        '--filter', `label=com.hermes-p2p.role=${role}`,
        '--format', '{{.State}}'
      ])
      if (ps.error) break
      const state = ps.stdout.trim().split('\n')[0] || 'missing'
      details[`container_${role}`] = state
      if (state === 'restarting' || (role === 'keyholder' && state === 'exited')) {
        let isJournalExit = false
        if (role === 'keyholder') {
          const idRes = execFn('docker', [
            'ps', '-a',
            '--filter', 'label=com.hermes-p2p.managed=true',
            '--filter', `label=com.hermes-p2p.instance=${instanceName}`,
            '--filter', 'label=com.hermes-p2p.role=keyholder',
            '--format', '{{.ID}}'
          ])
          const khId = !idRes.error ? idRes.stdout.trim().split('\n')[0] : ''
          if (khId) {
            const exRes = execFn('docker', ['inspect', '--format', '{{.State.ExitCode}}', khId])
            if (!exRes.error && exRes.stdout.trim() === String(RESTORE_JOURNAL_EXIT_CODE)) {
              isJournalExit = true
              details.keyholder_exit_status = RESTORE_JOURNAL_EXIT_CODE
            }
          }
        }
        if (isJournalExit) {
          if (restoreJournalPresent === false) {
            details.keyholder_exit_resolved = true
            agg.add(
              'WARN',
              `Docker keyholder container in project ${projectName} last exited ${RESTORE_JOURNAL_EXIT_CODE} (previous restore journal resolved; start container to resume)`,
              `hermes-p2p --instance ${instanceName} start`
            )
          } else {
            details.keyholder_exit_resolved = false
            const jPhrase = restoreJournalPresent === true ? 'interrupted restore journal present' : 'interrupted restore journal'
            agg.add(
              'FAIL',
              `Docker keyholder container in project ${projectName} refused startup (exit ${RESTORE_JOURNAL_EXIT_CODE}: ${jPhrase})`,
              `hermes-p2p --instance ${instanceName} restore --rollback (or re-run restore <archive.tar> --force)`
            )
          }
        } else if (state === 'restarting') {
          agg.add('FAIL', `Docker ${role} container in project ${projectName} is in a restart loop`, `docker compose -p ${projectName} logs --tail=100`)
        } else {
          agg.add('WARN', `Docker ${role} container in project ${projectName} is ${state}`, `hermes-p2p --instance ${instanceName} reconcile`)
        }
      } else if (state !== 'running') {
        agg.add('WARN', `Docker ${role} container in project ${projectName} is ${state}`, `hermes-p2p --instance ${instanceName} reconcile`)
      }
    }

    return agg.emit('p2p.install', 'host', `Docker project ${projectName} healthy`, details)
  }

  agg.add('WARN', `unknown install mode ${JSON.stringify(mode)}`)
  return agg.emit('p2p.install', 'host', 'install ok', details)
}

function checkState ({ stateDir, seed, eff, inv, journal = null }) {
  const agg = makeAgg()
  const resolvedJournal = journal || inspectRestoreJournal(stateDir)
  const details = {
    state_dir: stateDir,
    seed_state: seed.state,
    restore_journal_present: resolvedJournal.exists,
    allow_state: eff.allow.state,
    redeemed_state: eff.redeemed.state,
    revoked_state: eff.revoked.state,
    invites_state: inv.state
  }

  if (resolvedJournal.exists) {
    agg.add(
      'FAIL',
      `interrupted restore journal present (${resolvedJournal.path}); key holder refuses startup until resolved`,
      'run `hermes-p2p restore --rollback` to restore the recovery copy, or re-run `hermes-p2p restore <archive.tar> --force`'
    )
  } else if (seed.state === 'dir_missing' || seed.state === 'missing') {
    agg.add('FAIL', `no server.seed yet (${seed.error})`, 'hermes-p2p key')
  } else if (seed.state === 'bad_perms') {
    agg.add('FAIL', seed.error, `chmod 0600 ${path.join(stateDir, 'server.seed')}`)
  } else if (seed.state !== 'ok') {
    agg.add('FAIL', seed.error || `server.seed is ${seed.state}`, 'fix server.seed (never regenerated automatically)')
  }

  if (seed.dir_mode !== null && seed.dir_mode !== 0o700) {
    agg.add('FAIL', `${stateDir} has mode ${seed.dir_mode.toString(8).padStart(4, '0')} (expected 0700)`, `chmod 0700 ${stateDir}`)
  }

  const al = eff.allow
  if (al.state === 'missing') {
    agg.add('FAIL', 'allow.txt is missing (sidecar fails closed and denies all peers)', 'hermes-p2p key')
  } else if (al.state !== 'ok') {
    agg.add('FAIL', `allow.txt is ${al.state} (sidecar fails closed and denies all peers)`, `chmod 0600 ${path.join(stateDir, 'allow.txt')}`)
  } else {
    if ((al.mode & 0o077) !== 0) {
      agg.add('WARN', `allow.txt has loose permissions (${al.mode.toString(8).padStart(4, '0')}, expected 0600)`, `chmod 0600 ${path.join(stateDir, 'allow.txt')}`)
    }
    if (al.bad_lines > 0) {
      agg.add('WARN', `allow.txt has ${al.bad_lines} invalid line(s) (ignored)`, `clean up ${path.join(stateDir, 'allow.txt')}`)
    }
  }

  const rev = eff.revoked
  if (!rev.ok) {
    agg.add('FAIL', `revoked.txt is ${rev.state} (${rev.error}; sidecar fails closed)`, `fix ${path.join(stateDir, 'revoked.txt')} (mode 0600, 64-hex keys only)`)
  } else if (rev.mode !== null && (rev.mode & 0o077) !== 0) {
    agg.add('WARN', `revoked.txt has loose permissions (${rev.mode.toString(8).padStart(4, '0')}, expected 0600)`, `chmod 0600 ${path.join(stateDir, 'revoked.txt')}`)
  }

  const red = eff.redeemed
  if (!red.ok) {
    agg.add('FAIL', `redeemed/ is ${red.state} (${red.error}; sidecar fails closed)`, `fix ${path.join(stateDir, 'redeemed')}`)
  } else {
    if (red.dir_mode !== null && red.dir_mode !== 0o700) {
      agg.add('WARN', `redeemed/ has mode ${red.dir_mode.toString(8).padStart(4, '0')} (expected 0700)`, `chmod 0700 ${path.join(stateDir, 'redeemed')}`)
    }
    if (red.bad_perms_files.length > 0) {
      agg.add('WARN', `redeemed/ has ${red.bad_perms_files.length} file(s) with loose permissions`, `chmod 0600 ${path.join(stateDir, 'redeemed')}/*.json`)
    }
    const partnered = red.nlink2_partnered_files || []
    const unpartnered = red.nlink2_unpartnered_files || []
    if (partnered.length > 0) {
      agg.add('INFO', `redeemed/ has ${partnered.length} crash-interrupted link(s) (nlink=2 with .tmp.* partner; accepted and auto-recovered on next write)`)
    }
    if (unpartnered.length > 0) {
      agg.add('WARN', `redeemed/ has ${unpartnered.length} external hard-link(s) (nlink=2 without a matching .tmp.* partner)`, `inspect hard-links in ${path.join(stateDir, 'redeemed')}`)
    }
  }

  if (inv.state === 'symlink' || inv.state === 'not_dir' || inv.state === 'unreadable') {
    agg.add('FAIL', `invites/ is ${inv.state} (${inv.error}; sidecar refuses invite listeners)`, `fix ${path.join(stateDir, 'invites')} (must be a real 0700 directory)`)
  } else if (inv.state === 'ok') {
    if (inv.dir_mode !== null && inv.dir_mode !== 0o700) {
      agg.add('FAIL', `invites/ has mode ${inv.dir_mode.toString(8).padStart(4, '0')} (expected 0700)`, `chmod 0700 ${path.join(stateDir, 'invites')}`)
    }
    if (inv.symlink_files.length > 0) {
      agg.add('FAIL', `invites/ contains ${inv.symlink_files.length} symlink(s)`, `remove symlinks from ${path.join(stateDir, 'invites')}`)
    }
    if (inv.bad_perms_files.length > 0) {
      agg.add('FAIL', `invites/ has ${inv.bad_perms_files.length} file(s) with mode != 0600`, `chmod 0600 ${path.join(stateDir, 'invites')}/*.json`)
    }
    if (inv.bad_files.length > 0) {
      agg.add('WARN', `invites/ has ${inv.bad_files.length} invalid file(s) (ignored)`, `inspect ${path.join(stateDir, 'invites')}`)
    }
  }

  return agg.emit('p2p.state', 'key-holder', `state dir 0700 and seed 0600 ok (key ${seed.public_key ? seed.public_key.slice(0, 8) + '...' : 'none'})`, details)
}

function checkStateIsolation ({
  instanceName,
  stateDir,
  seed,
  instanceCfg,
  configDir,
  mountinfoText,
  isContainer,
  keyholderOnly,
  forbiddenHomes,
  env = process.env,
  existsSyncFn = fs.existsSync,
  readdirSyncFn = fs.readdirSync,
  probeMountArtifacts = undefined
}) {
  const agg = makeAgg()
  const homes = new Set(forbiddenHomes || [])
  for (const h of discoverForbiddenHomes({ instanceCfg, configDir, env })) {
    homes.add(h)
  }

  const siblings = scanSiblingConfigs(configDir, instanceName)
  for (const sib of siblings) {
    if (sib.values.HERMES_HOME) homes.add(sib.values.HERMES_HOME)
  }

  const details = {
    checked_homes: [...homes],
    duplicate_seed_instances: [],
    unreadable_sibling_instances: [],
    visible_hermes_mounts: []
  }

  // 1. State dir must live outside every Hermes home (configured, ~/.hermes, or detected by artifacts)
  for (const home of homes) {
    if (isPathInsideDir(stateDir, home) || isPathInsideDir(home, stateDir)) {
      agg.add(
        'FAIL',
        `state directory (${stateDir}) overlaps Hermes home (${home}) — violates key-holder isolation (I2)`,
        'move P2P state directory outside every Hermes home (e.g. /var/lib/hermes-p2p/<instance>)'
      )
    }
  }
  const detectedHome = detectHermesHomeAncestor(stateDir)
  if (detectedHome && !homes.has(detectedHome)) {
    details.checked_homes.push(detectedHome)
    agg.add(
      'FAIL',
      `state directory (${stateDir}) overlaps detected Hermes home (${detectedHome}) — violates key-holder isolation (I2)`,
      'move P2P state directory outside every Hermes home (e.g. /var/lib/hermes-p2p/<instance>)'
    )
  }

  // 2. Duplicate seed check across local instances (compares seed_sha256 only; never prints seed).
  //    On VPS hosts with per-instance 0700 users, sibling dirs are unreadable by design; disclose them transparently.
  if (seed.seed_sha256) {
    for (const sib of siblings) {
      const sibState = sib.values.STATE_DIR
      if (!sibState || path.resolve(sibState) === path.resolve(stateDir)) continue
      try {
        const sibSeed = inspectSeed(sibState, { expectedUid: null })
        if (sibSeed.seed_sha256 && sibSeed.seed_sha256 === seed.seed_sha256) {
          details.duplicate_seed_instances.push(sib.instance)
          agg.add(
            'FAIL',
            `shares server.seed with local instance '${sib.instance}' (two instances must never share one DHT identity)`,
            'remove the duplicate server.seed on one instance and run: hermes-p2p key'
          )
        } else if (sibSeed.state === 'unreadable') {
          details.unreadable_sibling_instances.push(sib.instance)
        }
      } catch {
        details.unreadable_sibling_instances.push(sib.instance)
      }
    }
  }

  // 3. Container /proc/self/mountinfo check: verify NO Hermes home is visible to the key holder (D14).
  // Only run in key-holder container environments (HERMES_P2P_CONTAINER=1 set in Dockerfile/compose/shim),
  // never in a VPS host shell's mount namespace where systemd InaccessiblePaths is only active inside the unit.
  const containerEnv = isContainer !== undefined
    ? isContainer
    : (env.HERMES_P2P_CONTAINER === '1')
  let mText = mountinfoText
  if (mText === undefined && containerEnv) {
    try { mText = fs.readFileSync('/proc/self/mountinfo', 'utf8') } catch {}
  }
  const doArtifactProbe = probeMountArtifacts !== undefined ? probeMountArtifacts : (mountinfoText === undefined)
  const hasHermesArtifactsAt = (dirPath) => {
    try {
      return (
        existsSyncFn(path.join(dirPath, 'gateway.sock')) ||
        existsSyncFn(path.join(dirPath, 'gateway.sock.path')) ||
        (existsSyncFn(path.join(dirPath, 'config.yaml')) && existsSyncFn(path.join(dirPath, '.env')))
      )
    } catch {
      return false
    }
  }
  if (mText) {
    const mounts = parseMountinfo(mText)
    const normState = path.resolve(stateDir)
    const isSystemMount = (p) => (
      p === '/' ||
      p === normState ||
      p === '/tmp' ||
      p === '/opt/hermes-p2p' ||
      p === '/proc' || p.startsWith('/proc/') ||
      p === '/sys' || p.startsWith('/sys/') ||
      p === '/dev' || p.startsWith('/dev/') ||
      p === '/run' || p.startsWith('/run/') ||
      p === '/etc' || p.startsWith('/etc/')
    )
    for (const m of mounts) {
      const mp = path.resolve(m.mountPoint)
      if (isSystemMount(mp)) continue
      let suspicious = false
      for (const h of homes) {
        const nh = path.resolve(h)
        if (isPathInsideDir(nh, mp) || isPathInsideDir(mp, nh)) {
          suspicious = true
          break
        }
        if (m.mountRoot && m.mountRoot !== '/' && path.isAbsolute(m.mountRoot)) {
          const mr = path.resolve(m.mountRoot)
          if (isPathInsideDir(nh, mr) || isPathInsideDir(mr, nh)) {
            suspicious = true
            break
          }
        }
      }
      if (!suspicious && doArtifactProbe) {
        // Live/injected heuristic: inspect mount root AND immediate subdirectories (e.g. /data/.hermes under /data).
        if (hasHermesArtifactsAt(mp)) {
          suspicious = true
        } else {
          try {
            const subEntries = readdirSyncFn(mp).slice(0, 64)
            for (const sub of subEntries) {
              if (hasHermesArtifactsAt(path.join(mp, sub))) {
                suspicious = true
                break
              }
            }
          } catch {}
        }
      }
      if (suspicious) {
        if (!details.visible_hermes_mounts.includes(mp)) details.visible_hermes_mounts.push(mp)
        agg.add(
          'FAIL',
          `key holder mount namespace exposes Hermes home mount ${mp} (violates I2)`,
          'remove Hermes data volume mount from the key-holder container'
        )
      }
    }
  }

  const okSummary = details.unreadable_sibling_instances.length > 0
    ? `state dir isolated outside Hermes home (${details.unreadable_sibling_instances.length} sibling instance dir(s) isolated/unreadable by design)`
    : 'state dir isolated outside Hermes home; no duplicate local seeds'
  return agg.emit('p2p.state.isolation', 'key-holder', okSummary, details)
}

function checkConfig ({ bootstrapRaw, stState, stDoc, fresh }) {
  const agg = makeAgg()
  let bootList = []
  let wantSha = null
  try {
    bootList = parseBootstrapList(bootstrapRaw)
    wantSha = configSha(bootList)
  } catch (e) {
    agg.add('FAIL', `malformed bootstrap configuration (${e.message})`, 'fix HERMES_P2P_BOOTSTRAP (comma-separated host:port)')
    return { check: agg.emit('p2p.config', 'key-holder', 'config ok', { bootstrap_error: e.message }), bootList: [], wantSha: null }
  }

  if (fresh && stState === 'ok' && stDoc && wantSha && stDoc.config_sha !== wantSha) {
    agg.add('WARN', 'status.json config_sha does not match configured bootstrap list', 'restart the hermes-p2p sidecar to apply bootstrap changes')
  }
  return {
    check: agg.emit('p2p.config', 'key-holder', `bootstrap config valid (${bootList.length} node(s))`, { bootstrap: bootList, config_sha: wantSha }),
    bootList,
    wantSha
  }
}

function checkRuntime ({ stState, stDoc, ageS, fresh }) {
  const agg = makeAgg()
  const details = { status_file: stState, status_age_s: ageS, status_fresh: fresh, pid: stDoc?.pid ?? null, connections: stDoc?.connections ?? 0 }

  if (stState !== 'ok' || !stDoc) {
    agg.add('WARN', `status.json is ${stState} (sidecar may not be running)`, 'start the hermes-p2p sidecar')
    return agg.emit('p2p.runtime', 'key-holder', 'runtime ok', details)
  }
  if (!fresh) {
    agg.add('WARN', `status.json is stale (${ageS !== null ? `${ageS}s old` : 'invalid timestamp'})`, 'inspect hermes-p2p sidecar logs')
  } else {
    const nullShas = ['allow_sha', 'redeemed_sha', 'revoked_sha'].filter(k => k in stDoc && stDoc[k] === null)
    if (nullShas.length > 0) {
      agg.add('FAIL', `sidecar status.json reports ${nullShas.join(', ')}=null (failing closed and denying all peers)`, 'check p2p.state and sidecar logs')
    }
  }
  return agg.emit('p2p.runtime', 'key-holder', `sidecar running (pid ${stDoc.pid}, status ${ageS}s old, ${stDoc.connections ?? 0} connection(s))`, details)
}

function checkDht ({ bootList, wantSha, stState, stDoc, fresh, noNet, probeFn }) {
  if (bootList.length === 0) {
    return { id: 'p2p.dht', group: 'key-holder', status: 'FAIL', summary: 'cannot probe DHT: bootstrap config invalid', hint: 'fix HERMES_P2P_BOOTSTRAP', details: {} }
  }

  const statusUsable = fresh && stState === 'ok' && stDoc && stDoc.config_sha === wantSha && Array.isArray(stDoc.nodes) && stDoc.nodes.length > 0
  const sNodes = statusUsable ? stDoc.nodes : []
  const sOk = sNodes.filter(n => n && n.ok).length
  const sTot = sNodes.length
  const rtts = sNodes.filter(n => n && n.ok && typeof n.rtt_ms === 'number').map(n => n.rtt_ms)
  const avgRtt = rtts.length > 0 ? Math.round(rtts.reduce((a, b) => a + b, 0) / rtts.length) : null

  const probe = noNet ? null : probeFn(bootList)
  const pOk = probe ? (probe.reachable || 0) : null
  const pTot = probe ? (probe.total || bootList.length) : null
  const probeLabel = probe ? `active probe: ${pOk}/${pTot} answered` : 'active probe skipped (--no-net)'

  const nat = normalizeStatusNat(stDoc)
  const natSummaryTxt = nat.nat_type !== null
    ? `, nat=${nat.nat_type}${nat.firewalled !== null ? ` (firewalled=${nat.firewalled})` : ''}`
    : ''

  const details = {
    status_fresh: statusUsable,
    sidecar_dht: stDoc?.dht ?? null,
    announced: stDoc?.announced ?? null,
    firewalled: nat.firewalled,
    nat_type: nat.nat_type,
    sidecar_reachable: statusUsable ? sOk : null,
    sidecar_total: statusUsable ? sTot : null,
    avg_rtt_ms: avgRtt,
    probe_skipped: noNet,
    probe_reachable: pOk,
    probe_total: pTot,
    holepunch_caveat: 'Bootstrap reachability is necessary but not sufficient — HyperDHT holepunch/relay traffic also needs outbound UDP to arbitrary ports.'
  }

  if (statusUsable) {
    const allPending = sNodes.every(n => n && n.error === 'pending')
    if ((stDoc.dht === 'starting' && sOk === 0) || allPending) {
      return { id: 'p2p.dht', group: 'key-holder', status: 'WARN', summary: `sidecar still starting (initial DHT probe pending; ${probeLabel})`, hint: 're-run hermes-p2p doctor in a few seconds, or run: hermes-p2p probe', details }
    }
    if (sOk === 0) {
      const msg = (pOk !== null && pOk > 0)
        ? `sidecar reached 0/${sTot} bootstrap nodes, but ${probeLabel} (container/sandbox UDP block?)`
        : `0/${sTot} bootstrap nodes answered (sidecar and ${probeLabel})`
      return { id: 'p2p.dht', group: 'key-holder', status: 'FAIL', summary: msg, hint: UDP_CAVEAT_HINT, details }
    }
    const rttTxt = avgRtt !== null ? `, avg ${avgRtt}ms` : ''
    if (stDoc.dht === 'ok' && stDoc.announced === true) {
      if (nat.nat_type === 'random') {
        return {
          id: 'p2p.dht',
          group: 'key-holder',
          status: 'WARN',
          summary: `${sOk}/${sTot} bootstrap nodes answered${rttTxt} (announced=true${natSummaryTxt}; ${probeLabel})`,
          hint: RANDOM_NAT_HINT,
          details
        }
      }
      return { id: 'p2p.dht', group: 'key-holder', status: 'OK', summary: `${sOk}/${sTot} bootstrap nodes answered${rttTxt} (announced=true${natSummaryTxt}; ${probeLabel})`, hint: '', details }
    }
    const notAnnHint = nat.nat_type === 'random' ? `${UDP_CAVEAT_HINT}; ${RANDOM_NAT_HINT}` : UDP_CAVEAT_HINT
    return {
      id: 'p2p.dht',
      group: 'key-holder',
      status: 'WARN',
      summary: `sidecar DHT not announced (dht=${stDoc.dht}, announced=${stDoc.announced}${natSummaryTxt}; ${sOk}/${sTot} answered${rttTxt}; ${probeLabel})`,
      hint: notAnnHint,
      details
    }
  }

  if (noNet) {
    return { id: 'p2p.dht', group: 'key-holder', status: 'SKIP', summary: 'no fresh sidecar status and active probe skipped (--no-net)', hint: '', details }
  }
  if (pOk === 0) {
    return { id: 'p2p.dht', group: 'key-holder', status: 'FAIL', summary: `no fresh sidecar status; ${probeLabel}`, hint: UDP_CAVEAT_HINT, details }
  }
  return { id: 'p2p.dht', group: 'key-holder', status: 'WARN', summary: `no fresh sidecar status (sidecar stopped or stale); ${probeLabel}`, hint: 'start the hermes-p2p sidecar', details }
}

function checkDevices ({ eff, inv, stState, stDoc, fresh }) {
  const agg = makeAgg()
  const details = {
    effective_ok: eff.ok,
    paired: eff.entries.length,
    revoked: eff.revoked.keys.size,
    pending_invites: inv.pending.length,
    expired_invites: inv.expired.length
  }

  if (!eff.ok) {
    agg.add('FAIL', `authorization failing closed (${eff.errors.join('; ')})`, 'fix authorization files reported by p2p.state')
  } else if (eff.entries.length === 0) {
    agg.add('WARN', 'no paired device keys yet', 'hermes-p2p invite (or: hermes-p2p pair <64-hex-pubkey> [label])')
  }

  if (fresh && stState === 'ok' && stDoc && eff.ok) {
    const pendingSync = []
    if (eff.allow.sha256 && stDoc.allow_sha !== eff.allow.sha256) pendingSync.push('allow')
    if ('redeemed_sha' in stDoc && eff.redeemed.sha256 && stDoc.redeemed_sha !== eff.redeemed.sha256) pendingSync.push('redeemed')
    if ('revoked_sha' in stDoc && eff.revoked.sha256 && stDoc.revoked_sha !== eff.revoked.sha256) pendingSync.push('revoked')
    if (pendingSync.length > 0) {
      details.pending_sync = pendingSync
      agg.add('WARN', `sidecar has not yet reloaded ${pendingSync.join(', ')} changes`, 'wait ~2s and re-run doctor')
    }
  }

  const invTxt = inv.pending.length > 0 ? `, ${inv.pending.length} pending invite(s)` : ''
  return agg.emit('p2p.devices', 'key-holder', `${eff.entries.length} paired device(s), ${eff.revoked.keys.size} revoked${invTxt}`, details)
}

// Inspect HERMES_HOME safely without opening agent-controlled files as root:
// when invoked as root with a non-root GATEWAY_USER, drop to GATEWAY_USER via runuser
// to inspect HERMES_HOME mode and gateway.sock.path.
export function inspectHermesHomeHost ({ instanceCfg, execFn = defaultExec, euid = typeof process.geteuid === 'function' ? process.geteuid() : null } = {}) {
  const findings = []
  const details = {}
  const hermesHome = (instanceCfg && instanceCfg.HERMES_HOME) ? instanceCfg.HERMES_HOME : null
  if (!hermesHome) return { findings, details }

  const gwUser = instanceCfg.GATEWAY_USER || ''
  const useRunuser = euid === 0 && gwUser && !isRootUidAccount(gwUser) && /^[a-z_][a-z0-9_-]{0,31}$/.test(gwUser)

  let hmode = null
  let pointer = null
  if (useRunuser) {
    const runuserBin = (allowTestHooks() && process.env.HERMES_P2P_RUNUSER_BIN)
      ? process.env.HERMES_P2P_RUNUSER_BIN
      : '/usr/sbin/runuser'
    const setsidBin = fs.existsSync('/usr/bin/setsid') ? '/usr/bin/setsid' : 'setsid'
    const envBin = fs.existsSync('/usr/bin/env') ? '/usr/bin/env' : 'env'
    const script = [
      'import fs from "node:fs"; import path from "node:path";',
      'const h = process.argv[1];',
      'const out = { mode: null, pointer: null };',
      'try {',
      '  const st = fs.lstatSync(h);',
      '  if (st.isDirectory() && !st.isSymbolicLink()) {',
      '    out.mode = st.mode & 0o777;',
      '    const p = path.join(h, "gateway.sock.path");',
      '    try {',
      '      const pst = fs.lstatSync(p);',
      '      if (pst.isFile() && !pst.isSymbolicLink() && pst.nlink <= 1 && pst.size <= 4096) {',
      '        const fd = fs.openSync(p, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0) | (fs.constants.O_NONBLOCK || 0));',
      '        try { out.pointer = fs.readFileSync(fd, "utf8").trim() || null } finally { fs.closeSync(fd) }',
      '      }',
      '    } catch {}',
      '  }',
      '} catch {}',
      'console.log(JSON.stringify(out));'
    ].join(' ')
    // Always detach controlling terminal (setsid -w) and clear environment (env -i) before
    // dropping to the untrusted gateway user (TIOCSTI / ptrace defense).
    const r = execFn(setsidBin, [
      '-w', runuserBin, '-u', gwUser, '--',
      envBin, '-i', 'PATH=/usr/local/bin:/usr/bin:/bin', 'HOME=/tmp',
      process.execPath, '--input-type=module', '-e', script, hermesHome
    ])
    if (!r.error && r.status === 0) {
      try {
        const doc = JSON.parse(r.stdout.trim())
        if (typeof doc.mode === 'number') hmode = doc.mode
        if (typeof doc.pointer === 'string') pointer = doc.pointer
      } catch {}
    }
  } else {
    try {
      const hst = fs.lstatSync(hermesHome)
      if (hst.isDirectory() && !hst.isSymbolicLink()) {
        hmode = hst.mode & 0o777
        const ptrPath = path.join(hermesHome, 'gateway.sock.path')
        try {
          const { data } = openRegularReadSafe(ptrPath, { label: ptrPath, expectedUid: null, maxBytes: 4096, maxNlink: 1 })
          pointer = data.toString('utf8').trim() || null
        } catch {}
      }
    } catch {}
  }

  if (hmode !== null) {
    details.hermes_home_mode = hmode.toString(8).padStart(4, '0')
    if ((hmode & 0o022) !== 0) {
      findings.push({
        status: 'FAIL',
        message: `HERMES_HOME (${sanitizeTerminalText(hermesHome, 160)}) has mode ${hmode.toString(8).padStart(4, '0')} (group/world-writable; upstream ticket broker refuses it)`,
        hint: `chmod go-w ${sanitizeTerminalText(hermesHome, 160)}`
      })
    }
  }
  if (pointer) {
    const safePtr = sanitizeTerminalText(pointer, 80)
    details.gateway_sock_pointer = safePtr
    const normHome = path.resolve(hermesHome)
    const normTarget = path.resolve(pointer)
    if (normTarget !== normHome && !normTarget.startsWith(normHome + '/')) {
      const modeHint = instanceCfg.MODE === 'docker'
        ? 'Docker ticketer only mounts HERMES_HOME; move Hermes home to a shorter path on a Linux filesystem supporting Unix sockets (do not broaden mounts to /tmp)'
        : 'verify the gateway control socket directory is readable by the gateway user (and ticketer unit does not enable PrivateTmp)'
      findings.push({
        status: 'FAIL',
        message: `gateway.sock.path points outside HERMES_HOME (${safePtr}): control socket unreachable from ticketer`,
        hint: modeHint
      })
    }
  }
  return { findings, details }
}

function checkTicketer ({ instanceCfg, stState, stDoc, keyholderOnly, execFn }) {
  const agg = makeAgg()
  const details = {
    tickets_state: stDoc?.tickets ?? null,
    last_error: stDoc?.last_error ?? null
  }

  // Host-visible Hermes home checks (home mode go-w & gateway.sock.path pointer outside mount)
  if (!keyholderOnly && instanceCfg && instanceCfg.HERMES_HOME) {
    const hostHome = inspectHermesHomeHost({ instanceCfg, execFn })
    Object.assign(details, hostHome.details)
    for (const f of hostHome.findings) {
      agg.add(f.status, f.message, f.hint)
    }
  }

  if (stState !== 'ok' || !stDoc) {
    agg.add('WARN', 'cannot verify ticketer relay state (status.json missing/invalid)', 'start the hermes-p2p and hermes-p2p-ticketer services')
    return agg.emit('p2p.ticketer', 'relay-reported', 'ticketer ok', details)
  }

  const tState = stDoc.tickets
  const lastErr = String(stDoc.last_error || '')
  if (tState === 'unsupported') {
    agg.add('FAIL', 'upstream Hermes does not support `hermes gateway tickets` protocol v1', 'upgrade Hermes to a version supporting gateway tickets protocol v1')
  } else if (tState === 'error') {
    let hint = 'inspect hermes-p2p-ticketer logs and verify Hermes gateway is running'
    if (/unsafe_control_permissions|home_mode_unsafe/.test(lastErr)) {
      hint = 'HERMES_HOME is group/world-writable — fix with: chmod go-w <HERMES_HOME>'
    } else if (/unsafe_control_peer|uid_mismatch/.test(lastErr)) {
      hint = 'ticketer UID does not match the running Hermes gateway UID (SO_PEERCRED refusal)'
    } else if (/unsafe_control_pointer|invalid_control_pointer|socket_unreachable/.test(lastErr)) {
      hint = 'gateway control socket pointer is unreachable from the ticketer (check gateway.sock.path)'
    }
    agg.add('WARN', `ticketer relay error (${lastErr || 'unreachable'})`, hint)
  } else if (tState !== 'ok') {
    agg.add('WARN', `ticketer relay state is ${tState || 'unknown'} (not ready yet)`, 'wait a few seconds or inspect ticketer logs')
  }

  return agg.emit('p2p.ticketer', 'relay-reported', `ticket relay protocol 1 ready (api_port=${stDoc.api_port})`, details)
}

async function checkGateway ({ instanceCfg, stState, stDoc, fresh, noNet, tcpCheckFn }) {
  const agg = makeAgg()
  const apiPort = stDoc?.api_port ?? null
  const details = { api_port: apiPort }

  if (stState !== 'ok' || !stDoc) {
    agg.add('WARN', 'gateway loopback port unknown (status.json unavailable)', 'ensure Hermes gateway and hermes-p2p services are running')
    return agg.emit('p2p.gateway', 'relay-reported', 'gateway ok', details)
  }

  if (String(stDoc.last_error || '').includes('loopback watchdog')) {
    const hint = instanceCfg?.MODE === 'docker'
      ? 'Hermes container was likely recreated; run: hermes-p2p reconcile'
      : 'verify the Hermes gateway is listening on loopback'
    agg.add('FAIL', 'loopback watchdog tripped (gateway loopback unreachable)', hint)
  }

  if (!Number.isInteger(apiPort) || apiPort < 1 || apiPort > 65535) {
    if (stDoc.tickets === 'ok') {
      agg.add('FAIL', `invalid gateway api_port reported (${apiPort})`, 'inspect hermes-p2p logs')
    } else {
      agg.add('WARN', 'gateway api_port not reported yet (waiting for ticketer hello)', 'verify Hermes gateway is running')
    }
    return agg.emit('p2p.gateway', 'relay-reported', 'gateway ok', details)
  }

  if (!noNet && fresh && stDoc.tickets === 'ok') {
    const conn = await tcpCheckFn('127.0.0.1', apiPort)
    details.loopback_reachable = conn.ok
    if (!conn.ok) {
      const hint = instanceCfg?.MODE === 'docker'
        ? 'if Hermes container was recreated, run: hermes-p2p reconcile'
        : 'verify the Hermes gateway is listening on 127.0.0.1:' + apiPort
      agg.add('WARN', `127.0.0.1:${apiPort} not reachable from this process (${conn.error})`, hint)
    }
  }

  return agg.emit('p2p.gateway', 'relay-reported', `gateway loopback port ${apiPort} reported ok`, details)
}

function refreshResolvedExit78HostCheck (hostCheck, instanceName, restoreJournalPresent) {
  if (!hostCheck || restoreJournalPresent !== false) return hostCheck
  const details = { ...(hostCheck.details || {}) }
  if (details.keyholder_exit_status !== RESTORE_JOURNAL_EXIT_CODE || details.keyholder_exit_resolved === true) {
    return hostCheck
  }
  const next = { ...hostCheck, details: { ...details, keyholder_exit_resolved: true } }
  const mode = details.mode
  if (mode === 'systemd') {
    const unit = `hermes-p2p@${instanceName}.service`
    const re = new RegExp(`hermes-p2p@[^\\s;]+\\.service refused startup \\(exit ${RESTORE_JOURNAL_EXIT_CODE}: interrupted restore journal[^)]*\\)`)
    if (re.test(next.summary)) {
      const onlyFinding = !next.summary.replace(re, '').replace(/;\s*/g, '').trim()
      next.summary = next.summary.replace(re, `${unit} last exited ${RESTORE_JOURNAL_EXIT_CODE} (previous restore journal resolved; start unit to resume)`)
      if (onlyFinding) {
        next.status = 'WARN'
        next.hint = `systemctl start ${unit}`
      }
    }
  } else if (mode === 'docker') {
    const projectName = `hermes-p2p-${instanceName}`
    const re = new RegExp(`Docker keyholder container in project [^\\s;]+ refused startup \\(exit ${RESTORE_JOURNAL_EXIT_CODE}: interrupted restore journal[^)]*\\)`)
    if (re.test(next.summary)) {
      const onlyFinding = !next.summary.replace(re, '').replace(/;\s*/g, '').trim()
      next.summary = next.summary.replace(re, `Docker keyholder container in project ${projectName} last exited ${RESTORE_JOURNAL_EXIT_CODE} (previous restore journal resolved; start container to resume)`)
      if (onlyFinding) {
        next.status = 'WARN'
        next.hint = `hermes-p2p --instance ${instanceName} start`
      }
    }
  }
  return next
}

export function mergeDoctorReports ({ instanceName = 'default', hostCheck = null, hostHome = null, keyholderReport = null } = {}) {
  const baseChecks = Array.isArray(keyholderReport?.checks) ? keyholderReport.checks.map(c => ({ ...c, details: { ...(c.details || {}) } })) : []
  const stateCheck = baseChecks.find(c => c.id === 'p2p.state')
  const restoreJournalPresent = typeof stateCheck?.details?.restore_journal_present === 'boolean'
    ? stateCheck.details.restore_journal_present
    : null
  const effectiveHostCheck = refreshResolvedExit78HostCheck(hostCheck, instanceName, restoreJournalPresent)
  const checks = []
  let replacedInstall = false

  for (const c of baseChecks) {
    if (c.id === 'p2p.install' && effectiveHostCheck) {
      checks.push(effectiveHostCheck)
      replacedInstall = true
      continue
    }
    if (c.id === 'p2p.ticketer' && hostHome && (hostHome.findings.length > 0 || Object.keys(hostHome.details).length > 0)) {
      Object.assign(c.details, hostHome.details)
      if (hostHome.findings.length > 0) {
        const agg = makeAgg()
        for (const f of hostHome.findings) agg.add(f.status, f.message, f.hint)
        if (c.status !== 'OK') agg.add(c.status, c.summary, c.hint)
        const merged = agg.emit('p2p.ticketer', 'relay-reported', c.summary, c.details)
        checks.push(merged)
        continue
      }
    }
    checks.push(c)
  }

  if (effectiveHostCheck && !replacedInstall) {
    checks.unshift(effectiveHostCheck)
  }

  const summary = { ok: 0, warn: 0, fail: 0, skip: 0, info: 0 }
  for (const c of checks) {
    const key = String(c.status || '').toLowerCase()
    if (key in summary) summary[key]++
  }

  return {
    schema_version: SCHEMA_VERSION,
    instance: instanceName,
    ok: summary.fail === 0,
    summary,
    checks
  }
}

export async function runDoctor ({
  instanceName = 'default',
  stateDir,
  configDir = process.env.HERMES_P2P_CONFIG_DIR || '/etc/hermes-p2p',
  instanceCfg = null,
  bootstrapRaw = '',
  noNet = false,
  keyholderOnly = false,
  hostCheck = undefined,
  forbiddenHomes = [],
  mountinfoText = undefined,
  isContainer = undefined,
  env = process.env,
  existsSyncFn = fs.existsSync,
  readdirSyncFn = fs.readdirSync,
  probeMountArtifacts = undefined,
  execFn = defaultExec,
  probeFn = defaultProbeDht,
  tcpCheckFn = tcpConnectCheck
} = {}) {
  const seed = inspectSeed(stateDir)
  const eff = readEffectiveDevices(stateDir, { serverPk: seed.public_key })
  const inv = readInvites(stateDir, { redeemedIds: new Set(Object.keys(eff.redeemed.records)) })
  const { state: stState, doc: stDoc } = readStatusJson(stateDir)

  let ageS = null
  let fresh = false
  if (stState === 'ok' && stDoc) {
    const ts = parseIsoTs(stDoc.ts)
    if (ts !== null) {
      ageS = Math.round(Math.max(0, (Date.now() / 1000) - ts) * 10) / 10
      fresh = ageS <= STATUS_FRESH_SECS
    }
  }

  const resolvedHostCheck = hostCheck !== undefined
    ? hostCheck
    : (keyholderOnly ? parseHostDoctorCheckEnv(env?.HERMES_P2P_HOST_DOCTOR_CHECK) : null)
  const restoreJournal = inspectRestoreJournal(stateDir)

  const checks = []
  checks.push(checkHostInstall({ instanceName, instanceCfg, execFn, keyholderOnly, hostCheck: resolvedHostCheck, restoreJournalPresent: restoreJournal.exists }))
  checks.push(checkState({ stateDir, seed, eff, inv, journal: restoreJournal }))
  checks.push(checkStateIsolation({
    instanceName,
    stateDir,
    seed,
    instanceCfg,
    configDir,
    mountinfoText,
    isContainer,
    keyholderOnly,
    forbiddenHomes,
    env,
    existsSyncFn,
    readdirSyncFn,
    probeMountArtifacts
  }))
  const cfgRes = checkConfig({ bootstrapRaw, stState, stDoc, fresh })
  checks.push(cfgRes.check)
  checks.push(checkRuntime({ stState, stDoc, ageS, fresh }))
  checks.push(checkDht({ bootList: cfgRes.bootList, wantSha: cfgRes.wantSha, stState, stDoc, fresh, noNet, probeFn }))
  checks.push(checkDevices({ eff, inv, stState, stDoc, fresh }))
  checks.push(checkTicketer({ instanceCfg, stState, stDoc, keyholderOnly, execFn }))
  checks.push(await checkGateway({ instanceCfg, stState, stDoc, fresh, noNet, tcpCheckFn }))

  const summary = { ok: 0, warn: 0, fail: 0, skip: 0, info: 0 }
  for (const c of checks) {
    const key = c.status.toLowerCase()
    if (key in summary) summary[key]++
  }

  return {
    schema_version: SCHEMA_VERSION,
    instance: instanceName,
    ok: summary.fail === 0,
    summary,
    checks
  }
}

export function formatDoctorHuman (report) {
  const lines = [`hermes-p2p doctor (instance: ${report.instance})`]
  const groups = ['host', 'key-holder', 'relay-reported']
  for (const g of groups) {
    const items = report.checks.filter(c => c.group === g)
    if (items.length === 0) continue
    lines.push(`\n[${g}]`)
    for (const c of items) {
      lines.push(`  ${c.status.padEnd(4)}  ${c.id.padEnd(20)}  ${c.summary}`)
      if (c.hint) lines.push(`        hint: ${c.hint}`)
    }
  }
  const s = report.summary
  lines.push(`\nSummary: ${s.ok} ok, ${s.warn} warn, ${s.fail} fail, ${s.skip} skip, ${s.info} info`)
  return lines.join('\n')
}
