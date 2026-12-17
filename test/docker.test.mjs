import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { runDockerInit } from '../src/init-docker.mjs'
import { acquireServerQuiescenceLock, configSha, createOrReadKey, inspectSeed, pairDevice, parseBootstrapList, readEffectiveDevices, restoreStateBackup } from '../src/state.mjs'
import { QR_CAPTION, QR_CAPTION_ASCII, QR_NO_COLOR_AUTO_NOTE, QR_SGR_BLACK_ON_WHITE } from '../src/qr-render.mjs'
import { cleanTestEnv, mkTempDir, runWithPty } from './helpers.mjs'

const HERE = path.dirname(fileURLToPath(import.meta.url))
const REPO = path.resolve(HERE, '..')
const INSTALL_SH = path.join(REPO, 'install.sh')
const STATIC_COMPOSE = path.join(REPO, 'deploy', 'docker', 'compose.p2p.yml')
const DOCKERFILE = path.join(REPO, 'Dockerfile')
const RELAY_SRC = path.join(REPO, 'src', 'ticket-relay.mjs')
const CLI_MJS = path.join(REPO, 'src', 'cli.mjs')

function findPythonWithYaml () {
  const explicit = process.env.HERMES_P2P_PYTHON_YAML
  if (explicit) {
    const r = spawnSync(explicit, ['-c', 'import yaml'], { encoding: 'utf8' })
    if (!r.error && r.status === 0) return explicit
    throw new Error(`HERMES_P2P_PYTHON_YAML=${explicit} cannot import yaml (status=${r.status ?? r.error?.code})`)
  }
  for (const cand of ['python3', '/usr/bin/python3']) {
    const r = spawnSync(cand, ['-c', 'import yaml'], { encoding: 'utf8' })
    if (!r.error && r.status === 0) return cand
  }
  return null
}

function parseComposeServiceVolumes (svcBlock) {
  const lines = svcBlock.split('\n')
  const mounts = []
  let inVolumes = false
  let current = null
  let inVolOpts = false
  for (const rawLine of lines) {
    if (!inVolumes) {
      if (/^    volumes:\s*$/.test(rawLine)) inVolumes = true
      continue
    }
    if (/^    [A-Za-z0-9_-]+:/.test(rawLine)) break
    if (/^\s*(#.*)?$/.test(rawLine)) continue
    const itemMatch = /^      -\s+(.*)$/.exec(rawLine)
    if (itemMatch) {
      if (current) mounts.push(current)
      inVolOpts = false
      const rest = itemMatch[1].trim()
      const kv = /^([a-z_]+):\s*(.*)$/.exec(rest)
      if (kv && (kv[1] === 'type' || kv[1] === 'source' || kv[1] === 'target')) {
        current = { long: true, readOnly: false, nocopy: false }
        current[kv[1]] = kv[2].replace(/^"|"$/g, '')
      } else {
        const cleaned = rest.replace(/^"|"$/g, '')
        const parts = cleaned.split(':')
        const opts = (parts[2] || '').split(',').filter(Boolean)
        current = {
          long: false,
          type: parts[0].startsWith('/') ? 'bind' : 'volume',
          source: parts[0],
          target: parts[1] || '',
          readOnly: opts.includes('ro'),
          nocopy: opts.includes('nocopy')
        }
      }
      continue
    }
    if (current && current.long) {
      if (/^        volume:\s*$/.test(rawLine)) {
        inVolOpts = true
        continue
      }
      if (inVolOpts) {
        const optKv = /^          ([a-z_]+):\s*(.*)$/.exec(rawLine)
        if (optKv) {
          if (optKv[1] === 'nocopy') current.nocopy = optKv[2].trim() === 'true'
          continue
        }
        inVolOpts = false
      }
      const fieldKv = /^        ([a-z_]+):\s*(.*)$/.exec(rawLine)
      if (fieldKv) {
        const val = fieldKv[2].trim().replace(/^"|"$/g, '')
        if (fieldKv[1] === 'read_only') current.readOnly = val === 'true'
        else current[fieldKv[1]] = val
      }
    }
  }
  if (current) mounts.push(current)
  return mounts
}

function parseComposeTopVolumes (composeText, projectName = 'default') {
  const volumesIdx = composeText.indexOf('\nvolumes:')
  if (volumesIdx < 0) return {}
  const lines = composeText.slice(volumesIdx + '\nvolumes:'.length).split('\n')
  const out = {}
  let cur = null
  for (const rawLine of lines) {
    if (/^[A-Za-z0-9_-]+:/.test(rawLine)) break
    if (/^\s*(#.*)?$/.test(rawLine)) continue
    const keyM = /^  ([A-Za-z0-9_-]+):\s*$/.exec(rawLine)
    if (keyM) {
      cur = keyM[1]
      out[cur] = { name: `${projectName}_${cur}`, explicitName: false, external: false }
      continue
    }
    if (cur) {
      const propM = /^    ([a-z_]+):\s*(.*)$/.exec(rawLine)
      if (propM) {
        const val = propM[2].trim().replace(/^"|"$/g, '')
        if (propM[1] === 'name') {
          out[cur].name = val
          out[cur].explicitName = true
        } else if (propM[1] === 'external') {
          out[cur].external = val === 'true'
        }
      }
    }
  }
  return out
}

// Static isolation audit of a generated or static docker-compose.yml (D7, D8, D9).
function auditDockerCompose (composeText, { expectedHermesHome = null, expectHostNet = false, expectContainerId = null } = {}) {
  const issues = []
  if (/docker\.sock/.test(composeText)) issues.push('compose references docker.sock')
  if (/\benv_file\s*:/.test(composeText)) issues.push('compose uses env_file')
  if (/\bprivileged\s*:\s*true/i.test(composeText)) issues.push('compose uses privileged: true')
  if (/\bvolumes_from\s*:/.test(composeText)) issues.push('compose uses volumes_from')

  const servicesIdx = composeText.indexOf('\nservices:')
  assert.ok(servicesIdx >= 0, 'compose missing services: section')
  const volumesIdx = composeText.indexOf('\nvolumes:', servicesIdx)
  const svcSection = composeText.slice(servicesIdx, volumesIdx > 0 ? volumesIdx : composeText.length)

  function extractService (name) {
    const re = new RegExp(`\\n  ${name}:\\n([\\s\\S]*?)(?=\\n  [a-z0-9-]+:|\\n?$)`)
    const m = re.exec(svcSection)
    return m ? m[1] : null
  }

  const initBlock = extractService('hermes-p2p-init')
  const tickBlock = extractService('hermes-p2p-ticketer')
  const khBlock = extractService('hermes-p2p')
  const topVols = parseComposeTopVolumes(composeText)

  if (!initBlock) issues.push('missing hermes-p2p-init service')
  if (!tickBlock) issues.push('missing hermes-p2p-ticketer service')
  if (!khBlock) issues.push('missing hermes-p2p key-holder service')

  for (const key of ['p2p_state', 'p2p_ipc', 'p2p_relay']) {
    if (!topVols[key] || !topVols[key].explicitName) {
      issues.push(`top-level volume ${key} must declare an explicit name:`)
    }
  }

  if (initBlock) {
    const initVols = parseComposeServiceVolumes(initBlock)
    if (!/network_mode:\s*none/.test(initBlock)) issues.push('init must set network_mode: none')
    if (!/CHOWN/.test(initBlock) || !/FOWNER/.test(initBlock) || !/DAC_OVERRIDE/.test(initBlock)) {
      issues.push('init missing expected narrow capabilities')
    }
    if (expectedHermesHome && initBlock.includes(expectedHermesHome)) {
      issues.push('init must NEVER mount Hermes home')
    }
    if (!initVols.some(v => v.source === 'p2p_state' && v.target === '/p2p-state' && v.nocopy)) {
      issues.push('init must mount p2p_state at /p2p-state with nocopy: true')
    }
    if (!initVols.some(v => v.source === 'p2p_ipc' && v.target === '/run/hermes-p2p' && v.nocopy)) {
      issues.push('init must mount p2p_ipc at /run/hermes-p2p with nocopy: true')
    }
    if (!initVols.some(v => v.source === 'p2p_relay' && v.target === '/relay' && v.nocopy)) {
      issues.push('init must mount p2p_relay at /relay with nocopy: true')
    }
  }

  if (tickBlock) {
    const tickVols = parseComposeServiceVolumes(tickBlock)
    if (!/cap_drop:[\s\S]*?- ALL/.test(tickBlock)) issues.push('ticketer missing cap_drop ALL')
    if (!/no-new-privileges:true/.test(tickBlock)) issues.push('ticketer missing no-new-privileges')
    if (!/\/usr\/local\/bin\/node/.test(tickBlock)) issues.push('ticketer must use absolute /usr/local/bin/node entrypoint')
    if (/p2p_state/.test(tickBlock)) issues.push('ticketer must NEVER mount p2p_state')
    if (!tickVols.some(v => v.source === 'p2p_relay' && v.target === '/opt/hermes-p2p-relay' && v.readOnly && v.nocopy)) {
      issues.push('ticketer must mount relay volume read_only with nocopy: true')
    }
    if (!tickVols.some(v => v.source === 'p2p_ipc' && v.target === '/run/hermes-p2p' && !v.readOnly && v.nocopy)) {
      issues.push('ticketer must mount ipc volume rw with nocopy: true')
    }
    if (!/image:\s*".*@sha256:/.test(tickBlock) && !/image:\s*".*sha256:/.test(tickBlock) && !/HERMES_IMAGE_DIGEST/.test(tickBlock)) {
      issues.push('ticketer image must be pinned by sha256 digest')
    }
  }

  if (khBlock) {
    const khVols = parseComposeServiceVolumes(khBlock)
    if (!/read_only:\s*true/.test(khBlock)) issues.push('key holder missing read_only: true')
    if (!/cap_drop:[\s\S]*?- ALL/.test(khBlock)) issues.push('key holder missing cap_drop ALL')
    if (!/no-new-privileges:true/.test(khBlock)) issues.push('key holder missing no-new-privileges')
    if (expectedHermesHome && khBlock.includes(expectedHermesHome)) {
      issues.push('key holder must NEVER mount Hermes home')
    }
    if (/hermes_home/.test(khBlock)) issues.push('key holder must NEVER reference hermes_home volume')
    if (!khVols.some(v => v.source === 'p2p_state' && v.target === '/p2p-state' && !v.readOnly && v.nocopy)) {
      issues.push('key holder must mount p2p_state at /p2p-state rw with nocopy: true')
    }
    if (!khVols.some(v => v.source === 'p2p_ipc' && v.target === '/run/hermes-p2p' && v.readOnly && v.nocopy)) {
      issues.push('key holder must mount ipc volume read_only with nocopy: true')
    }
    if (expectHostNet) {
      if (!/network_mode:\s*"?host"?/.test(khBlock)) issues.push('key holder expected network_mode: host')
    }
    if (expectContainerId) {
      if (!khBlock.includes(`container:${expectContainerId}`)) {
        issues.push(`key holder network_mode must be pinned by ID container:${expectContainerId}`)
      }
    }
  }

  return issues
}

// Strict stub `docker` binary backed by a JSON state file.
// Explicitly rejects invalid Docker CLI flags like `docker compose run --network`,
// tracks named volumes + ownership across compose/run invocations, and simulates
// Moby's empty-volume copy-up (`populateVolumes` / `copyExistingContents`) whenever
// a named volume is mounted without `nocopy` over an existing image directory!
function makeStubDocker (binDir, stateFile, logFile) {
  const dockerPath = path.join(binDir, 'docker')
  const script = `#!/usr/bin/env node
import fs from 'node:fs'
import { spawnSync } from 'node:child_process'

const stateFile = ${JSON.stringify(stateFile)}
const logFile = ${JSON.stringify(logFile)}
const realCliMjs = ${JSON.stringify(CLI_MJS)}
const args = process.argv.slice(2)

fs.appendFileSync(logFile, JSON.stringify(args) + '\\n')
const state = JSON.parse(fs.readFileSync(stateFile, 'utf8'))
if (!state.volumes || typeof state.volumes !== 'object') state.volumes = {}
const defaultImageDirs = {
  '/p2p-state': { uid: 10000, gid: 10000, mode: 0o700 },
  '/run/hermes-p2p': { uid: 10000, gid: 10000, mode: 0o700 },
  '/relay': { uid: 0, gid: 0, mode: 0o755 }
}
const imageDirs = state.imageDirs || defaultImageDirs

function saveState () {
  fs.writeFileSync(stateFile, JSON.stringify(state, null, 2))
}

function findContainer (ref) {
  return state.containers.find(c => c.Name === '/' + ref || c.Name === ref || c.Id === ref || c.Id.startsWith(ref)) ||
    (state.managed || []).find(c => c.Id === ref || c.Id.startsWith(ref))
}

function extractEnvFromArgs (argv) {
  const out = {}
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '-e' && i + 1 < argv.length) {
      const kv = argv[++i]
      const eq = kv.indexOf('=')
      if (eq > 0) out[kv.slice(0, eq)] = kv.slice(eq + 1)
    }
  }
  return out
}

function parseUserFlag (argv) {
  for (let i = 0; i < argv.length; i++) {
    if ((argv[i] === '--user' || argv[i] === '-u') && i + 1 < argv.length) {
      const raw = argv[i + 1]
      const [uStr, gStr] = raw.split(':')
      const uid = Number(uStr)
      const gid = gStr !== undefined ? Number(gStr) : uid
      if (Number.isInteger(uid) && Number.isInteger(gid)) return { uid, gid }
    }
  }
  return null
}

function parseDockerRunMounts (argv) {
  const mounts = []
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    if ((a === '-v' || a === '--volume') && i + 1 < argv.length) {
      const spec = argv[++i]
      const parts = spec.split(':')
      const opts = (parts[2] || '').split(',').filter(Boolean)
      mounts.push({
        flag: '-v',
        type: parts[0].startsWith('/') ? 'bind' : 'volume',
        source: parts[0],
        target: parts[1] || '',
        readOnly: opts.includes('ro'),
        // Docker Engine's -v syntax does not disable copy-up; --mount ...,volume-nocopy is required.
        nocopy: false
      })
    } else if (a === '--mount' && i + 1 < argv.length) {
      const spec = argv[++i]
      const m = { flag: '--mount', type: 'volume', source: '', target: '', readOnly: false, nocopy: false }
      for (const tok of spec.split(',')) {
        const eq = tok.indexOf('=')
        if (eq < 0) {
          if (tok === 'readonly' || tok === 'ro') m.readOnly = true
          else if (tok === 'volume-nocopy') m.nocopy = true
        } else {
          const k = tok.slice(0, eq)
          const v = tok.slice(eq + 1)
          if (k === 'type') m.type = v
          else if (k === 'source' || k === 'src') m.source = v
          else if (k === 'target' || k === 'dst' || k === 'destination') m.target = v
          else if (k === 'readonly' || k === 'ro') m.readOnly = v !== 'false' && v !== '0'
          else if (k === 'volume-nocopy') m.nocopy = v !== 'false' && v !== '0'
        }
      }
      mounts.push(m)
    }
  }
  return mounts
}

function parseComposeText (composeText, projectName) {
  const servicesIdx = composeText.indexOf('\\nservices:')
  const volumesIdx = composeText.indexOf('\\nvolumes:', servicesIdx >= 0 ? servicesIdx : 0)
  const svcSection = servicesIdx >= 0
    ? composeText.slice(servicesIdx, volumesIdx > 0 ? volumesIdx : composeText.length)
    : ''
  const topVols = {}
  if (volumesIdx >= 0) {
    let cur = null
    for (const rawLine of composeText.slice(volumesIdx + '\\nvolumes:'.length).split('\\n')) {
      if (/^[A-Za-z0-9_-]+:/.test(rawLine)) break
      if (/^\\s*(#.*)?$/.test(rawLine)) continue
      const km = /^  ([A-Za-z0-9_-]+):\\s*$/.exec(rawLine)
      if (km) {
        cur = km[1]
        topVols[cur] = { name: projectName + '_' + cur, external: false }
        continue
      }
      if (cur) {
        const pm = /^    ([a-z_]+):\\s*(.*)$/.exec(rawLine)
        if (pm) {
          const val = pm[2].trim().replace(/^"|"$/g, '')
          if (pm[1] === 'name') topVols[cur].name = val
          else if (pm[1] === 'external') topVols[cur].external = val === 'true'
        }
      }
    }
  }
  function parseService (svcName) {
    const re = new RegExp('\\\\n  ' + svcName + ':\\\\n([\\\\s\\\\S]*?)(?=\\\\n  [a-z0-9-]+:|\\\\n?$)')
    const m = re.exec(svcSection)
    if (!m) return null
    const blk = m[1]
    const env = {}
    const envM = /\\n    environment:\\n([\\s\\S]*?)(?=\\n    [a-z_]+:|\\n?$)/.exec('\\n' + blk)
    if (envM) {
      for (const ln of envM[1].split('\\n')) {
        const kv = /^      ([A-Za-z0-9_]+):\\s*(.*)$/.exec(ln)
        if (kv) env[kv[1]] = kv[2].trim().replace(/^"|"$/g, '')
      }
    }
    const userM = /^    user:\\s*"?([^"\\n]+)"?/m.exec(blk)
    const user = userM ? userM[1].trim() : null
    const mounts = []
    let inVol = false
    let cur = null
    let inOpts = false
    for (const rawLine of blk.split('\\n')) {
      if (!inVol) {
        if (/^    volumes:\\s*$/.test(rawLine)) inVol = true
        continue
      }
      if (/^    [A-Za-z0-9_-]+:/.test(rawLine)) break
      if (/^\\s*(#.*)?$/.test(rawLine)) continue
      const im = /^      -\\s+(.*)$/.exec(rawLine)
      if (im) {
        if (cur) mounts.push(cur)
        inOpts = false
        const rest = im[1].trim()
        const kv = /^([a-z_]+):\\s*(.*)$/.exec(rest)
        if (kv && (kv[1] === 'type' || kv[1] === 'source' || kv[1] === 'target')) {
          cur = { long: true, readOnly: false, nocopy: false }
          cur[kv[1]] = kv[2].replace(/^"|"$/g, '')
        } else {
          const cleaned = rest.replace(/^"|"$/g, '')
          const parts = cleaned.split(':')
          const opts = (parts[2] || '').split(',').filter(Boolean)
          cur = {
            long: false,
            type: parts[0].startsWith('/') ? 'bind' : 'volume',
            source: parts[0],
            target: parts[1] || '',
            readOnly: opts.includes('ro'),
            nocopy: opts.includes('nocopy')
          }
        }
        continue
      }
      if (cur && cur.long) {
        if (/^        volume:\\s*$/.test(rawLine)) { inOpts = true; continue }
        if (inOpts) {
          const okv = /^          ([a-z_]+):\\s*(.*)$/.exec(rawLine)
          if (okv) {
            if (okv[1] === 'nocopy') cur.nocopy = okv[2].trim() === 'true'
            continue
          }
          inOpts = false
        }
        const fkv = /^        ([a-z_]+):\\s*(.*)$/.exec(rawLine)
        if (fkv) {
          const val = fkv[2].trim().replace(/^"|"$/g, '')
          if (fkv[1] === 'read_only') cur.readOnly = val === 'true'
          else cur[fkv[1]] = val
        }
      }
    }
    if (cur) mounts.push(cur)
    const resolvedMounts = mounts.map(mt => {
      if (mt.type === 'volume' && topVols[mt.source]) {
        return { ...mt, volumeKey: mt.source, source: topVols[mt.source].name }
      }
      return mt
    })
    return { env, user, mounts: resolvedMounts }
  }
  return {
    topVols,
    services: {
      'hermes-p2p-init': parseService('hermes-p2p-init'),
      'hermes-p2p-ticketer': parseService('hermes-p2p-ticketer'),
      'hermes-p2p': parseService('hermes-p2p')
    }
  }
}

function isVolumeEmpty (volName, target) {
  const vol = state.volumes[volName]
  if (target === '/p2p-state' && state.realStateDir && vol && vol.usesRealStateDir) {
    if (!fs.existsSync(state.realStateDir)) return true
    return fs.readdirSync(state.realStateDir).filter(n => n !== 'lost+found').length === 0
  }
  return vol ? vol.empty !== false : true
}

function mountNamedVolume (volName, target, { nocopy = false, dirs = imageDirs, isStateVol = false } = {}) {
  if (!state.volumes[volName]) {
    state.volumes[volName] = {
      uid: 0,
      gid: 0,
      mode: 0o755,
      empty: true,
      usesRealStateDir: isStateVol && Boolean(state.realStateDir) && !Object.values(state.volumes).some(v => v.usesRealStateDir)
    }
  }
  const vol = state.volumes[volName]
  // Simulate Moby populateVolumes -> copyExistingContents:
  // When a named volume is mounted without nocopy onto a path present in the image,
  // and the volume directory is empty (os.ReadDir == []), Docker copies the image
  // directory's uid/gid/mode onto the volume root — overwriting any earlier chown!
  if (!nocopy && isVolumeEmpty(volName, target) && dirs && dirs[target]) {
    vol.uid = dirs[target].uid
    vol.gid = dirs[target].gid
    vol.mode = dirs[target].mode
  }
  return vol
}

function simulateInitService (initSvc) {
  if (!initSvc) return
  const targetUid = Number(initSvc.env.HERMES_P2P_UID || '10000')
  const targetGid = Number(initSvc.env.HERMES_P2P_GID || '10000')
  let stateVol = null
  let ipcVol = null
  let relayVol = null
  for (const m of initSvc.mounts) {
    if (m.type !== 'volume') continue
    const vol = mountNamedVolume(m.source, m.target, {
      nocopy: m.nocopy,
      dirs: imageDirs,
      isStateVol: m.target === '/p2p-state'
    })
    if (m.target === '/p2p-state') stateVol = { name: m.source, vol }
    else if (m.target === '/run/hermes-p2p') ipcVol = { name: m.source, vol }
    else if (m.target === '/relay') relayVol = { name: m.source, vol }
  }
  if (stateVol) {
    const empty = isVolumeEmpty(stateVol.name, '/p2p-state')
    if (empty && stateVol.vol.uid === 0) {
      stateVol.vol.uid = targetUid
      stateVol.vol.gid = targetGid
      stateVol.vol.mode = 0o700
    } else if (stateVol.vol.uid === targetUid) {
      if (empty && stateVol.vol.gid !== targetGid) stateVol.vol.gid = targetGid
      stateVol.vol.mode = 0o700
    } else if (stateVol.vol.uid === 0 && !empty) {
      console.error('hermes-p2p init FAILED: state volume (/p2p-state) is root-owned but non-empty; refusing recursive chown')
      saveState()
      process.exit(1)
    } else {
      console.error(\`hermes-p2p init FAILED: state volume (/p2p-state) is owned by uid \${stateVol.vol.uid}, expected \${targetUid}; refusing chown\`)
      saveState()
      process.exit(1)
    }
  }
  if (ipcVol) {
    ipcVol.vol.uid = targetUid
    ipcVol.vol.gid = targetGid
    ipcVol.vol.mode = 0o700
  }
  if (relayVol) {
    relayVol.vol.uid = 0
    relayVol.vol.gid = 0
    relayVol.vol.mode = 0o755
    relayVol.vol.empty = false
  }
  saveState()
}

if (args[0] === 'info') {
  console.log('Server Version: 27.0.0')
  process.exit(0)
}

if (args[0] === 'pull') {
  if (state.failPull) process.exit(1)
  process.exit(0)
}

if (args[0] === 'ps') {
  const fmtIdx = args.indexOf('--format')
  const fmt = fmtIdx >= 0 ? args[fmtIdx + 1] : ''
  const filters = []
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--filter' && args[i + 1]) filters.push(args[i + 1])
  }
  let list = state.containers
  if (filters.length > 0) {
    list = (state.managed || []).filter(c => filters.every(f => {
      if (f.startsWith('label=')) {
        const kv = f.slice(6)
        const eq = kv.indexOf('=')
        return c.Labels && c.Labels[kv.slice(0, eq)] === kv.slice(eq + 1)
      }
      return true
    }))
  }
  for (const c of list) {
    if (fmt.includes('{{.Names}}|{{.Image}}|{{.Labels}}|{{.Command}}')) {
      const lbls = Object.entries(c.Config?.Labels || {}).map(([k, v]) => k + '=' + v).join(',')
      const cmd = Array.isArray(c.Config?.Cmd) ? c.Config.Cmd.join(' ') : (c.Command || '')
      console.log(c.Name.replace(/^\\//, '') + '|' + c.Config.Image + '|' + lbls + '|' + cmd)
    } else if (fmt.includes('{{.Names}}|{{.Image}}|{{.Labels}}')) {
      const lbls = Object.entries(c.Config?.Labels || {}).map(([k, v]) => k + '=' + v).join(',')
      console.log(c.Name.replace(/^\\//, '') + '|' + c.Config.Image + '|' + lbls)
    } else if (fmt.includes('{{.ID}}|{{.State}}')) {
      console.log(c.Id + '|' + c.State)
    }
  }
  if (state.failPs && filters.length > 0) process.exit(1)
  process.exit(0)
}

if (args[0] === 'inspect') {
  const fmtIdx = args.indexOf('--format')
  const fmt = fmtIdx >= 0 ? args[fmtIdx + 1] : ''
  const target = args[args.length - 1]
  const c = findContainer(target)
  if (!c) { console.error('No such object: ' + target); process.exit(1) }
  if (fmt === '{{.Id}}') console.log(c.Id)
  else if (fmt === '{{.Name}}') console.log(c.Name)
  else if (fmt === '{{.Config.Image}}') console.log(c.Config.Image)
  else if (fmt === '{{.Config.User}}') console.log(c.Config.User || '')
  else if (fmt === '{{.Image}}') console.log(c.Image)
  else if (fmt === '{{.State.ExitCode}}') console.log(String(c.ExitCode ?? 0))
  else if (fmt === '{{.HostConfig.NetworkMode}}') console.log(c.HostConfig.NetworkMode)
  else if (fmt.includes('.Config.Env')) {
    for (const e of (c.Config.Env || [])) console.log(e)
  } else if (fmt.includes('.Mounts')) {
    for (const m of (c.Mounts || [])) {
      console.log([m.Type, m.Name || '', m.Source || '', m.Destination || '', String(Boolean(m.RW))].join('|'))
    }
  }
  process.exit(0)
}

if (args[0] === 'image' && args[1] === 'inspect') {
  const target = args[args.length - 1]
  if (args.includes('--format')) {
    const digest = (state.imageDigests && state.imageDigests[target]) || ''
    console.log(digest)
  }
  process.exit(0)
}

function maybeRunRealCli (argv) {
  if (!state.realStateDir) return false
  const cliIdx = argv.indexOf('/opt/hermes-p2p/src/cli.mjs')
  if (cliIdx < 0) return false
  const cliArgs = argv.slice(cliIdx + 1).map(a => a === '/p2p-state' ? state.realStateDir : a)
  const extraEnv = extractEnvFromArgs(argv)
  // Avoid leaking host HERMES_HOME or docker container mountinfo into stubbed CLI
  const childEnv = {
    PATH: process.env.PATH || '/usr/local/bin:/usr/bin:/bin',
    HOME: state.realHome || '/tmp',
    TMPDIR: process.env.TMPDIR || '/tmp',
    LANG: 'C.UTF-8',
    ...extraEnv,
    HERMES_P2P_CONTAINER: '0'
  }
  const r = spawnSync(process.execPath, [realCliMjs, ...cliArgs], {
    stdio: 'inherit',
    env: childEnv
  })
  process.exit(r.status ?? 1)
}

if (args[0] === 'run') {
  // Handle socket/pointer RO-mount probe vs mountless image privilege-drop probe
  if (args.includes('--entrypoint') && args[args.indexOf('--entrypoint') + 1] === '/bin/sh') {
    if (args.includes('-v')) {
      if (state.failUidProbe) process.exit(1)
      if (state.socketPtrOutside) console.log('SOCK_PTR_OUTSIDE=' + state.socketPtrOutside)
      if (state.sockUidGid) console.log('SOCK_UID_GID=' + state.sockUidGid)
      process.exit(0)
    }
    if (state.failDropProbe) process.exit(1)
    if (state.dropUidGid) console.log('DROP_UID_GID=' + state.dropUidGid)
    process.exit(0)
  }

  const runMounts = parseDockerRunMounts(args)
  const runUser = parseUserFlag(args)
  let mountedStateVol = null
  for (const m of runMounts) {
    if (m.type === 'volume' && m.source && m.target) {
      const vol = mountNamedVolume(m.source, m.target, {
        nocopy: m.nocopy,
        dirs: imageDirs,
        isStateVol: m.target === '/p2p-state'
      })
      if (m.target === '/p2p-state') mountedStateVol = { name: m.source, vol }
    }
  }
  saveState()

  // Handle restore-journal probe inside state volume (fail-closed token protocol!)
  if (args.includes('-e') && args.some(a => typeof a === 'string' && a.includes('.restore.journal') && a.includes('lstatSync'))) {
    if (state.failJournalProbe) process.exit(125)
    if (state.realStateDir && fs.existsSync(state.realStateDir + '/.restore.journal')) {
      console.log('PRESENT')
    } else {
      console.log('ABSENT')
    }
    process.exit(0)
  }
  // Handle relay-version cat
  if (args.includes('/relay/.relay-version')) {
    console.log(state.relayVersion || 'version=1.0.0-rc.1\\nsha256=aaa\\n')
    process.exit(0)
  }
  if (args.includes('/opt/hermes-p2p/src/cli.mjs')) {
    if (mountedStateVol && runUser) {
      if (mountedStateVol.vol.uid !== runUser.uid) {
        console.error(\`hermes-p2p: /p2p-state has unexpected owner uid \${mountedStateVol.vol.uid} (expected \${runUser.uid})\`)
        process.exit(1)
      }
      if ((mountedStateVol.vol.mode & 0o077) !== 0) {
        console.error(\`hermes-p2p: /p2p-state has loose permissions (\${mountedStateVol.vol.mode.toString(8).padStart(4, '0')}); tighten it with: chmod 0700 /p2p-state\`)
        process.exit(1)
      }
    }
    if (maybeRunRealCli(args)) process.exit(0)
    if (args[args.length - 1] === 'key') {
      if (mountedStateVol) {
        mountedStateVol.vol.empty = false
        saveState()
      }
      console.log('aa'.repeat(32))
      process.exit(0)
    }
  }
  console.log('ONE_SHOT_OK ' + args.slice(-3).join(' '))
  process.exit(0)
}

if (args[0] === 'exec') {
  if (maybeRunRealCli(args)) process.exit(0)
  console.log('EXEC_OK ' + args.slice(-3).join(' '))
  process.exit(0)
}

if (args[0] === 'compose') {
  // Real Docker Compose v2 rejects \`docker compose run --network\`!
  if (args.includes('run') && args.includes('--network')) {
    console.error('unknown flag: --network')
    process.exit(1)
  }
  const fIdx = args.indexOf('-f')
  const composeFile = fIdx >= 0 && fIdx + 1 < args.length ? args[fIdx + 1] : null
  const pIdx = args.indexOf('-p')
  const projectName = pIdx >= 0 && pIdx + 1 < args.length ? args[pIdx + 1] : 'default'
  const parsedCompose = composeFile && fs.existsSync(composeFile)
    ? parseComposeText(fs.readFileSync(composeFile, 'utf8'), projectName)
    : null

  if (args.includes('stop')) {
    if (state.failStop) { console.error('stop failed'); process.exit(1) }
    if (state.managed) {
      for (const m of state.managed) {
        if (m.Labels && m.Labels['com.hermes-p2p.role'] === 'keyholder') m.State = 'exited'
      }
      saveState()
    }
    process.exit(0)
  }
  if (args.includes('start')) {
    if (state.managed) {
      for (const m of state.managed) {
        if (m.Labels && m.Labels['com.hermes-p2p.role'] === 'keyholder') m.State = 'running'
      }
      saveState()
    }
    process.exit(0)
  }
  if (args.includes('run') && args.includes('hermes-p2p-init')) {
    if (parsedCompose) simulateInitService(parsedCompose.services['hermes-p2p-init'])
    if (state.nextRelayVersion) {
      state.relayVersion = state.nextRelayVersion
      saveState()
    }
    process.exit(0)
  }
  if (args.includes('up')) {
    if (parsedCompose) {
      simulateInitService(parsedCompose.services['hermes-p2p-init'])
      const khSvc = parsedCompose.services['hermes-p2p']
      if (khSvc) {
        const khUid = khSvc.user ? Number(khSvc.user.split(':')[0]) : 10000
        for (const m of khSvc.mounts) {
          if (m.type !== 'volume') continue
          const vol = mountNamedVolume(m.source, m.target, {
            nocopy: m.nocopy,
            dirs: imageDirs,
            isStateVol: m.target === '/p2p-state'
          })
          if (m.target === '/p2p-state' || m.target === '/run/hermes-p2p') {
            if (vol.uid !== khUid) {
              console.error(\`hermes-p2p: \${m.target} has unexpected owner uid \${vol.uid} (expected \${khUid})\`)
              saveState()
              process.exit(1)
            }
            if ((vol.mode & 0o077) !== 0) {
              console.error(\`hermes-p2p: \${m.target} has loose permissions (\${vol.mode.toString(8).padStart(4, '0')})\`)
              saveState()
              process.exit(1)
            }
          }
        }
      }
      const tickSvc = parsedCompose.services['hermes-p2p-ticketer']
      if (tickSvc) {
        const tickUid = tickSvc.user ? Number(tickSvc.user.split(':')[0]) : 10000
        for (const m of tickSvc.mounts) {
          if (m.type !== 'volume' || m.volumeKey === 'hermes_home') continue
          // Stock Hermes image has no /run/hermes-p2p or /opt/hermes-p2p-relay directory.
          const vol = mountNamedVolume(m.source, m.target, { nocopy: m.nocopy, dirs: {} })
          if (m.target === '/run/hermes-p2p' && vol.uid !== tickUid) {
            console.error(\`ticket-relay: \${m.target} has unexpected owner uid \${vol.uid} (expected \${tickUid})\`)
            saveState()
            process.exit(1)
          }
        }
      }
      saveState()
    }
    process.exit(0)
  }
  if (args.includes('hermes-p2p-init') && state.nextRelayVersion) {
    state.relayVersion = state.nextRelayVersion
    saveState()
  }
  process.exit(0)
}

if (args[0] === 'volume') {
  if (args[1] === 'rm') {
    if (state.failVolumeRm && args.some(a => a.endsWith('-state'))) {
      console.error('Error response from daemon: volume is in use')
      process.exit(1)
    }
    for (const v of args.slice(2)) delete state.volumes[v]
    saveState()
  }
  process.exit(0)
}

process.exit(0)
`
  fs.writeFileSync(dockerPath, script, { mode: 0o755 })
  fs.chmodSync(dockerPath, 0o755)
}

test('init-docker.mjs: validates volumes, refuses unexpected contents/symlinks/root-uid, allows .recovery.*, publishes relay atomically', () => {
  const tmp = mkTempDir('p2p-init-docker-')
  try {
    const stateDir = path.join(tmp, 'state')
    const ipcDir = path.join(tmp, 'ipc')
    const relayDir = path.join(tmp, 'relay')
    for (const d of [stateDir, ipcDir, relayDir]) {
      fs.mkdirSync(d, { mode: 0o755 })
    }

    const chownCalls = []
    const res1 = runDockerInit({
      stateDir,
      ipcDir,
      relayDir,
      relaySrc: RELAY_SRC,
      version: '1.0.0-rc.1',
      uid: '10000',
      gid: '10000',
      euid: process.geteuid(),
      chownFn: (p, u, g) => chownCalls.push({ p, u, g })
    })
    assert.equal(res1.ok, true)
    assert.equal(res1.relayChanged, true)
    assert.equal(fs.lstatSync(path.join(relayDir, 'ticket-relay.mjs')).mode & 0o777, 0o644)
    assert.match(fs.readFileSync(path.join(relayDir, '.relay-version'), 'utf8'), /^version=1\.0\.0-rc\.1\nsha256=[0-9a-f]{64}\n$/)

    // .recovery.* inside state volume MUST be allowed
    fs.mkdirSync(path.join(stateDir, '.recovery.2026-12-05'), { mode: 0o700 })
    const res2 = runDockerInit({
      stateDir,
      ipcDir,
      relayDir,
      relaySrc: RELAY_SRC,
      version: '1.0.0-rc.1',
      uid: '10000',
      gid: '10000',
      euid: process.geteuid(),
      chownFn: () => {}
    })
    assert.equal(res2.relayChanged, false)

    // Refuses UID 0 (root), unexpected file, symlink, non-socket in IPC
    assert.throws(() => runDockerInit({ stateDir, ipcDir, relayDir, relaySrc: RELAY_SRC, uid: '0', gid: '10000' }), /range 1..65534/)
    fs.writeFileSync(path.join(stateDir, 'unexpected.txt'), 'nope')
    assert.throws(() => runDockerInit({ stateDir, ipcDir, relayDir, relaySrc: RELAY_SRC, uid: '10000', gid: '10000' }), /unexpected entry/)
    fs.unlinkSync(path.join(stateDir, 'unexpected.txt'))
    fs.symlinkSync('/etc/passwd', path.join(relayDir, 'evil'))
    assert.throws(() => runDockerInit({ stateDir, ipcDir, relayDir, relaySrc: RELAY_SRC, uid: '10000', gid: '10000' }), /symlink/)
    fs.unlinkSync(path.join(relayDir, 'evil'))
    fs.writeFileSync(path.join(ipcDir, 'tickets.sock'), 'not-a-socket')
    assert.throws(() => runDockerInit({ stateDir, ipcDir, relayDir, relaySrc: RELAY_SRC, uid: '10000', gid: '10000' }), /not a Unix socket/)
    fs.unlinkSync(path.join(ipcDir, 'tickets.sock'))
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})

test('static deploy/docker/compose.p2p.yml passes static isolation audit and carries @@IMAGE@@ placeholder', () => {
  const txt = fs.readFileSync(STATIC_COMPOSE, 'utf8')
  assert.ok(txt.includes('@@IMAGE@@'), 'static compose must use @@IMAGE@@ placeholder (D18)')
  const issues = auditDockerCompose(txt)
  assert.deepEqual(issues, [], `static compose isolation audit issues: ${issues.join('; ')}`)
})

test('Docker install & host shim: docker run seed, doctor JSON aggregation, streaming backup/restore, quiesce abort, reconcile image+ID, upgrade --version, purge ordering', () => {
  const tmp = mkTempDir('p2p-docker-bridge-')
  try {
    const stubBin = path.join(tmp, 'bin')
    const fakeRoot = path.join(tmp, 'root')
    const realStateDir = path.join(tmp, 'p2p-vol-state')
    const userHome = path.join(tmp, 'userhome')
    fs.mkdirSync(stubBin, { mode: 0o755 })
    fs.mkdirSync(fakeRoot, { mode: 0o755 })
    fs.mkdirSync(userHome, { mode: 0o700 })

    const oldId = '1111111111111111111111111111111111111111111111111111111111111111'
    const newId = '2222222222222222222222222222222222222222222222222222222222222222'
    const imgId = 'sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
    const imgId2 = 'sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee'
    const digest = 'nousresearch/hermes-agent@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'

    const stateFile = path.join(tmp, 'docker-state.json')
    const logFile = path.join(tmp, 'docker-calls.jsonl')
    fs.writeFileSync(stateFile, JSON.stringify({
      realStateDir,
      realHome: userHome,
      containers: [{
        Id: oldId,
        Name: '/my-hermes',
        Image: imgId,
        Config: {
          Image: 'nousresearch/hermes-agent:latest',
          User: '',
          Env: ['HERMES_HOME=/var/lib/hermes', 'HERMES_UID=10500', 'SECRET_API_KEY=DO_NOT_PRINT_SECRET_999'],
          Labels: { 'com.docker.compose.project': 'user-hermes', 'com.docker.compose.service': 'gateway' }
        },
        HostConfig: { NetworkMode: 'user-hermes_default' },
        Mounts: [{ Type: 'volume', Name: 'hermes_vol_data', Source: '/var/lib/docker/volumes/hermes_vol_data/_data', Destination: '/var/lib/hermes', RW: true }]
      }],
      managed: [
        {
          Id: '3333333333333333333333333333333333333333333333333333333333333333',
          State: 'running',
          Labels: { 'com.hermes-p2p.managed': 'true', 'com.hermes-p2p.instance': 'alpha', 'com.hermes-p2p.role': 'keyholder' }
        },
        {
          Id: '4444444444444444444444444444444444444444444444444444444444444444',
          State: 'running',
          Labels: { 'com.hermes-p2p.managed': 'true', 'com.hermes-p2p.instance': 'alpha', 'com.hermes-p2p.role': 'ticketer' }
        }
      ],
      imageDigests: { [imgId]: digest },
      sockUidGid: '10500:10500',
      dropUidGid: '10500:10500',
      relayVersion: 'version=1.0.0-rc.1\nsha256=111\n'
    }, null, 2))
    makeStubDocker(stubBin, stateFile, logFile)

    const env = cleanTestEnv({
      PATH: `${stubBin}:/usr/local/bin:/usr/bin:/bin`,
      HOME: userHome,
      HERMES_P2P_TEST_EUID: '0'
    })

    // 1. Install succeeds using `docker run --rm --network none` (stub rejects `docker compose run --network`!)
    const rInst = spawnSync('sh', [
      INSTALL_SH, '--mode', 'docker', '--instance', 'alpha', '--root', fakeRoot,
      '--image', 'registry.example.invalid/hermes-p2p:1.0.0-rc.1', '--bootstrap', '127.0.0.1:49800', '--yes'
    ], { encoding: 'utf8', env })
    assert.equal(rInst.status, 0, rInst.stdout + rInst.stderr)
    assert.ok(!rInst.stdout.includes('DO_NOT_PRINT_SECRET_999') && !rInst.stderr.includes('DO_NOT_PRINT_SECRET_999'))
    assert.ok(fs.existsSync(path.join(realStateDir, 'server.seed')), 'one-shot docker run must create server.seed')

    const composePath = path.join(fakeRoot, 'opt', 'hermes-p2p', 'docker', 'alpha', 'docker-compose.yml')
    const shimPath = path.join(fakeRoot, 'usr', 'local', 'bin', 'hermes-p2p')
    assert.equal(spawnSync('sh', ['-n', shimPath]).status, 0)

    const composeTxt = fs.readFileSync(composePath, 'utf8')
    const issues = auditDockerCompose(composeTxt, { expectedHermesHome: '/var/lib/hermes', expectContainerId: oldId })
    assert.deepEqual(issues, [], `generated compose audit failed: ${issues.join('; ')}`)

    // Pair a device inside the real state volume AND write a REALISTIC Docker container status.json (pid: 1!)
    // exactly as server.mjs writes it inside a container.
    const devKey = 'cd'.repeat(32)
    const pairInfo = pairDevice(realStateDir, devKey, 'tablet')
    const srvPub = inspectSeed(realStateDir).public_key
    const bootList = parseBootstrapList('127.0.0.1:49800')
    fs.writeFileSync(path.join(realStateDir, 'status.json'), JSON.stringify({
      version: 1,
      ts: new Date().toISOString(),
      pid: 1,
      config_sha: configSha(bootList),
      public_key: srvPub,
      bootstrap: bootList,
      nodes: [{ node: '127.0.0.1:49800', host: '127.0.0.1', port: 49800, ok: true, rtt_ms: 3 }],
      dht: 'ok',
      announced: true,
      tickets: 'ok',
      api_port: 8642,
      paired: 1,
      allow_sha: pairInfo.allow_sha,
      redeemed_sha: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      revoked_sha: pairInfo.revoked_sha,
      pending_invites: [],
      bad_lines: 0,
      connections: 0,
      last_error: null
    }, null, 2) + '\n', { mode: 0o600 })

    // 2. Docker shim `doctor --json`: healthy -> exit 0 + one valid JSON with p2p.install OK
    const rDocOk = spawnSync(shimPath, ['--instance', 'alpha', 'doctor', '--json', '--no-net'], { encoding: 'utf8', env })
    assert.equal(rDocOk.status, 0, rDocOk.stdout + rDocOk.stderr)
    const docOk = JSON.parse(rDocOk.stdout)
    assert.equal(docOk.ok, true)
    assert.equal(docOk.checks.find(c => c.id === 'p2p.install').status, 'OK')

    // Stale Hermes container ID -> MUST exit 1 AND emit ONE valid JSON with ok:false and p2p.install FAIL!
    const st = JSON.parse(fs.readFileSync(stateFile, 'utf8'))
    st.containers[0].Id = newId
    st.containers[0].Image = imgId2 // also simulate local rebuilt image with no RepoDigest
    fs.writeFileSync(stateFile, JSON.stringify(st, null, 2))

    const rDocStale = spawnSync(shimPath, ['--instance', 'alpha', 'doctor', '--json', '--no-net'], { encoding: 'utf8', env })
    assert.equal(rDocStale.status, 1, 'stale container ID MUST make doctor exit 1')
    const docStale = JSON.parse(rDocStale.stdout)
    assert.equal(docStale.ok, false)
    assert.equal(docStale.checks.find(c => c.id === 'p2p.install').status, 'FAIL')
    assert.match(docStale.checks.find(c => c.id === 'p2p.install').hint, /reconcile/)

    // 3. Reconcile updates BOTH container ID AND local rebuilt Hermes image ID (with warning)!
    const rRec = spawnSync(shimPath, ['--instance', 'alpha', 'reconcile'], { encoding: 'utf8', env })
    assert.equal(rRec.status, 0, rRec.stdout + rRec.stderr)
    assert.match(rRec.stderr, /no RepoDigest/)
    const composeAfterRec = fs.readFileSync(composePath, 'utf8')
    assert.ok(composeAfterRec.includes(`container:${newId}`))
    assert.ok(composeAfterRec.includes(`image: "${imgId2}"`), 'reconcile must update Hermes image pin too')

    // 4. Streaming backup & restore via Docker shim:
    //    - option parsing handles `backup <file> --instance alpha --json` properly (never writes ./alpha!)
    //    - failed stop ABORTS backup!
    //    - streams over stdout/stdin (NO /backup-out or /backup-in bind mount!)
    const bkFile = path.join(tmp, 'docker-bk.tar')
    st.failStop = true
    fs.writeFileSync(stateFile, JSON.stringify(st, null, 2))
    const rBkFailStop = spawnSync(shimPath, ['backup', bkFile, '--instance', 'alpha', '--json'], { encoding: 'utf8', env })
    assert.equal(rBkFailStop.status, 1, 'failed stop must abort Docker backup')
    assert.equal(fs.existsSync(bkFile), false)

    st.failStop = false
    fs.writeFileSync(stateFile, JSON.stringify(st, null, 2))
    const rBk = spawnSync(shimPath, ['backup', bkFile, '--instance', 'alpha', '--json'], { encoding: 'utf8', env, cwd: tmp })
    assert.equal(rBk.status, 0, rBk.stdout + rBk.stderr)
    assert.equal(fs.existsSync(path.join(tmp, 'alpha')), false, 'must NEVER mistake --instance value for backup filename')
    assert.equal(fs.existsSync(bkFile), true)
    assert.equal(fs.lstatSync(bkFile).mode & 0o777, 0o600)
    const bkJson = JSON.parse(rBk.stdout)
    assert.equal(bkJson.archive, bkFile)

    // Verify NO /backup-out bind mount was passed to docker run!
    const allCalls = fs.readFileSync(logFile, 'utf8')
    assert.ok(!allCalls.includes('/backup-out'), 'Docker backup must stream over stdout, not mount /backup-out')

    // Restore from bkFile via stdin streaming (with realistic pid: 1 status.json!)
    const rRs = spawnSync(shimPath, ['restore', bkFile, '--instance', 'alpha', '--force', '--json'], { encoding: 'utf8', env })
    assert.equal(rRs.status, 0, rRs.stdout + rRs.stderr)
    assert.ok(readEffectiveDevices(realStateDir).keys.has(devKey))
    assert.ok(!fs.readFileSync(logFile, 'utf8').includes('/backup-in'), 'Docker restore must stream over stdin, not mount /backup-in')

    // Also verify `restore --rollback` succeeds via Docker shim when status.json has pid: 1!
    assert.throws(() => {
      restoreStateBackup(realStateDir, bkFile, {
        force: true,
        onStage: (stage) => { if (stage === 'after_journal') throw new Error('stop for docker rollback test') }
      })
    }, /stop for docker rollback test/)
    fs.writeFileSync(path.join(realStateDir, 'status.json'), JSON.stringify({ version: 1, ts: new Date().toISOString(), pid: 1 }), { mode: 0o600 })
    const rRbDocker = spawnSync(shimPath, ['--instance', 'alpha', 'restore', '--rollback', '--json'], { encoding: 'utf8', env })
    assert.equal(rRbDocker.status, 0, rRbDocker.stdout + rRbDocker.stderr)
    assert.equal(JSON.parse(rRbDocker.stdout).rolled_back, true)

    // 5. Stopped keyholder: `probe` does NOT use --network none, and `list` passes HERMES_P2P_BOOTSTRAP
    st.managed[0].State = 'exited'
    fs.writeFileSync(stateFile, JSON.stringify(st, null, 2))
    fs.writeFileSync(logFile, '')
    const rStopList = spawnSync(shimPath, ['--instance', 'alpha', 'list', '--json'], { encoding: 'utf8', env })
    assert.equal(rStopList.status, 0, rStopList.stderr)
    const stopListCall = fs.readFileSync(logFile, 'utf8')
    assert.ok(stopListCall.includes('HERMES_P2P_BOOTSTRAP=127.0.0.1:49800'), 'one-shot must forward HERMES_P2P_BOOTSTRAP')
    assert.ok(stopListCall.includes('"--network","none"'))

    fs.writeFileSync(logFile, '')
    spawnSync(shimPath, ['--instance', 'alpha', 'probe', '--timeout', '100'], { encoding: 'utf8', env })
    const probeCall = fs.readFileSync(logFile, 'utf8')
    assert.ok(!probeCall.includes('"--network","none"'), 'stopped probe must allow network access')

    // 6. `install.sh --mode docker --upgrade --version 1.2.3` dispatches upgrade and updates image + recreates ticketer
    st.nextRelayVersion = 'version=1.2.3\nsha256=222\n'
    fs.writeFileSync(stateFile, JSON.stringify(st, null, 2))
    const rUpg = spawnSync('sh', [
      INSTALL_SH, '--mode', 'docker', '--instance', 'alpha', '--root', fakeRoot, '--upgrade', '--version', '1.2.3'
    ], { encoding: 'utf8', env })
    assert.equal(rUpg.status, 0, rUpg.stdout + rUpg.stderr)
    assert.match(rUpg.stdout, /relay version changed — recreating ticketer/)
    assert.ok(fs.readFileSync(composePath, 'utf8').includes('registry.example.invalid/hermes-p2p:1.2.3'))

    // 7. Uninstall: --purge-state without --confirm-instance fails BEFORE calling `docker compose down`!
    fs.writeFileSync(logFile, '')
    const rUnBad = spawnSync(shimPath, ['--instance', 'alpha', 'uninstall', '--purge-state'], { encoding: 'utf8', env })
    assert.equal(rUnBad.status, 2)
    assert.ok(!fs.readFileSync(logFile, 'utf8').includes('"down"'), 'must NOT tear down containers before purge confirmation')

    // Failed `docker volume rm` must fail instead of claiming "purged"!
    st.failVolumeRm = true
    fs.writeFileSync(stateFile, JSON.stringify(st, null, 2))
    const rVolFail = spawnSync(shimPath, ['--instance', 'alpha', 'uninstall', '--purge-state', '--confirm-instance', 'alpha'], { encoding: 'utf8', env })
    assert.equal(rVolFail.status, 1)
    assert.ok(!rVolFail.stdout.includes('purged state volume'))
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})

test('Docker install: never guesses UID 10000, supports --gateway-uid, handles prefix mounts, warns on local-only image, refuses uncovered HERMES_HOME', () => {
  const tmp = mkTempDir('p2p-docker-strict-')
  try {
    const stubBin = path.join(tmp, 'bin')
    const userHome = path.join(tmp, 'home')
    fs.mkdirSync(stubBin, { mode: 0o755 })
    fs.mkdirSync(userHome, { mode: 0o700 })

    const cid = '4444444444444444444444444444444444444444444444444444444444444444'
    const imgId = 'sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc'
    const stateFile = path.join(tmp, 'docker-state.json')
    const logFile = path.join(tmp, 'docker-calls.jsonl')
    makeStubDocker(stubBin, stateFile, logFile)

    const env = cleanTestEnv({
      PATH: `${stubBin}:/usr/local/bin:/usr/bin:/bin`,
      HOME: userHome,
      HERMES_P2P_TEST_EUID: '1000'
    })

    // 1. Undetermined UID (no HERMES_UID/PUID, probe returns nothing) MUST FAIL instead of guessing 10000!
    fs.writeFileSync(stateFile, JSON.stringify({
      containers: [{
        Id: cid,
        Name: '/hermes',
        Image: imgId,
        Config: { Image: 'local-hermes:dev', Env: ['HERMES_HOME=/srv/data/hermes'], Labels: {} },
        HostConfig: { NetworkMode: 'host' },
        Mounts: [{ Type: 'bind', Name: '', Source: '/srv/host-data', Destination: '/srv/data', RW: true }]
      }],
      imageDigests: {}
    }, null, 2))

    const rNoUid = spawnSync('sh', [
      INSTALL_SH, '--mode', 'docker', '--instance', 'default',
      '--image', 'registry.example.invalid/hermes-p2p:1.0.0-rc.1', '--yes'
    ], { encoding: 'utf8', env })
    assert.equal(rNoUid.status, 1, 'must FAIL when gateway UID cannot be determined')
    assert.match(rNoUid.stderr, /--gateway-uid/)

    // 2. With --gateway-uid 10420 + prefix mount (/srv/data covers /srv/data/hermes) + local-only image -> succeeds with local-image warning!
    const rWithUid = spawnSync('sh', [
      INSTALL_SH, '--mode', 'docker', '--instance', 'default', '--gateway-uid', '10420', '--ticketer-network', 'container',
      '--image', 'registry.example.invalid/hermes-p2p:1.0.0-rc.1', '--yes'
    ], { encoding: 'utf8', env })
    assert.equal(rWithUid.status, 0, rWithUid.stdout + rWithUid.stderr)
    assert.match(rWithUid.stderr, /no RepoDigest.*local image ID/)

    const composePath = path.join(userHome, '.config', 'hermes-p2p', 'docker', 'default', 'docker-compose.yml')
    const composeTxt = fs.readFileSync(composePath, 'utf8')
    assert.match(composeTxt, /user:\s*"10420:10420"/)
    assert.ok(composeTxt.includes('/srv/host-data:/srv/data'), 'prefix mount must mount at its real container destination /srv/data')
    assert.ok(composeTxt.includes('HERMES_HOME: "/srv/data/hermes"'))
    const issues = auditDockerCompose(composeTxt, { expectedHermesHome: '/srv/data/hermes', expectHostNet: true })
    assert.deepEqual(issues, [], `host-net compose audit failed: ${issues.join('; ')}`)

    // 3. Uncovered HERMES_HOME MUST FAIL (never grab an unrelated writable mount!)
    fs.writeFileSync(stateFile, JSON.stringify({
      containers: [{
        Id: cid,
        Name: '/hermes',
        Image: imgId,
        Config: { Image: 'local-hermes:dev', Env: ['HERMES_HOME=/unmounted/hermes'], Labels: {} },
        HostConfig: { NetworkMode: 'host' },
        Mounts: [{ Type: 'bind', Name: '', Source: '/srv/workspace', Destination: '/workspace', RW: true }]
      }],
      imageDigests: {}
    }, null, 2))
    const rUncovered = spawnSync('sh', [
      INSTALL_SH, '--mode', 'docker', '--instance', 'bad', '--gateway-uid', '10000',
      '--image', 'registry.example.invalid/hermes-p2p:1.0.0-rc.1', '--yes'
    ], { encoding: 'utf8', env })
    assert.equal(rUncovered.status, 1)
    assert.match(rUncovered.stderr, /no container mount covers HERMES_HOME/)
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})

test('Docker stock compose discovery (hermes + hermes-dashboard), verified UID mismatch/refusal, backup/restore -, registry:port digest upgrade, and quiesce EXIT trap', () => {
  const tmp = mkTempDir('p2p-docker-r2-')
  try {
    const stubBin = path.join(tmp, 'bin')
    const fakeRoot = path.join(tmp, 'root')
    const realStateDir = path.join(tmp, 'vol-state')
    const userHome = path.join(tmp, 'userhome')
    fs.mkdirSync(stubBin, { mode: 0o755 })
    fs.mkdirSync(fakeRoot, { mode: 0o755 })
    fs.mkdirSync(userHome, { mode: 0o700 })

    const gwId = '1111111111111111111111111111111111111111111111111111111111111111'
    const dashId = '2222222222222222222222222222222222222222222222222222222222222222'
    const imgId = 'sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
    const imgIdNew = 'sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd'
    const hermesDigest = 'nousresearch/hermes-agent@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'
    const hermesDigestNew = 'nousresearch/hermes-agent@sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc'
    const p2pOrig = 'registry.local:5000/team/hermes-p2p@sha256:' + '1'.repeat(64)
    const p2pUpgTag = 'registry.local:5000/team/hermes-p2p:1.2.3'
    const p2pUpgDigest = 'registry.local:5000/team/hermes-p2p@sha256:' + '2'.repeat(64)

    const stateFile = path.join(tmp, 'docker-state.json')
    const logFile = path.join(tmp, 'docker-calls.jsonl')
    makeStubDocker(stubBin, stateFile, logFile)

    // Canned-inspect fixture modeled on upstream stock docker-compose.yml:
    // creates BOTH `hermes` (service=gateway, cmd=["gateway","run"]) AND `hermes-dashboard`
    // (service=dashboard, cmd=["dashboard","--host","127.0.0.1","--no-open"]), network_mode=host,
    // ~/.hermes:<container-data-dir> bind mount, HERMES_UID=10000, HERMES_GID=10000.
    const containerDataDir = '/var/lib/hermes-data'
    const makeUpstreamComposeState = (extra = {}) => ({
      realStateDir,
      realHome: userHome,
      containers: [
        {
          Id: gwId,
          Name: '/hermes',
          Image: imgId,
          Config: {
            Image: 'hermes-agent',
            User: '',
            Cmd: ['gateway', 'run'],
            Env: ['HERMES_UID=10000', 'HERMES_GID=10000', `HERMES_HOME=${containerDataDir}`],
            Labels: { 'com.docker.compose.project': 'hermes', 'com.docker.compose.service': 'gateway' }
          },
          HostConfig: { NetworkMode: 'host' },
          Mounts: [{ Type: 'bind', Name: '', Source: `${userHome}/.hermes`, Destination: containerDataDir, RW: true }]
        },
        {
          Id: dashId,
          Name: '/hermes-dashboard',
          Image: imgId,
          Config: {
            Image: 'hermes-agent',
            User: '',
            Cmd: ['dashboard', '--host', '127.0.0.1', '--no-open'],
            Env: ['HERMES_UID=10000', 'HERMES_GID=10000', `HERMES_HOME=${containerDataDir}`],
            Labels: { 'com.docker.compose.project': 'hermes', 'com.docker.compose.service': 'dashboard' }
          },
          HostConfig: { NetworkMode: 'host' },
          Mounts: [{ Type: 'bind', Name: '', Source: `${userHome}/.hermes`, Destination: containerDataDir, RW: true }]
        }
      ],
      managed: [
        {
          Id: '3333333333333333333333333333333333333333333333333333333333333333',
          State: 'running',
          Labels: { 'com.hermes-p2p.managed': 'true', 'com.hermes-p2p.instance': 'default', 'com.hermes-p2p.role': 'keyholder' }
        },
        {
          Id: '4444444444444444444444444444444444444444444444444444444444444444',
          State: 'running',
          Labels: { 'com.hermes-p2p.managed': 'true', 'com.hermes-p2p.instance': 'default', 'com.hermes-p2p.role': 'ticketer' }
        }
      ],
      imageDigests: {
        [imgId]: hermesDigest,
        [imgIdNew]: hermesDigestNew,
        [p2pUpgTag]: p2pUpgDigest
      },
      ...extra
    })

    const env = cleanTestEnv({
      PATH: `${stubBin}:/usr/local/bin:/usr/bin:/bin`,
      HOME: userHome,
      HERMES_P2P_TEST_EUID: '0'
    })

    // 1. Unverified UID (even with HERMES_UID=10000 in env, if neither live gateway.sock nor image drop probe verifies UID) MUST FAIL!
    fs.writeFileSync(stateFile, JSON.stringify(makeUpstreamComposeState({ sockUidGid: '', dropUidGid: '' }), null, 2))
    const rUnverified = spawnSync('sh', [
      INSTALL_SH, '--mode', 'docker', '--root', fakeRoot, '--image', p2pOrig, '--yes'
    ], { encoding: 'utf8', env })
    assert.equal(rUnverified.status, 1, 'unverified UID must FAIL unless --gateway-uid')
    assert.match(rUnverified.stderr, /could not verify non-root gateway UID/)

    // 2. Mismatch between live gateway.sock UID (10500) and image drop UID (10000) MUST FAIL!
    fs.writeFileSync(stateFile, JSON.stringify(makeUpstreamComposeState({ sockUidGid: '10500:10500', dropUidGid: '10000:10000' }), null, 2))
    const rMismatch = spawnSync('sh', [
      INSTALL_SH, '--mode', 'docker', '--root', fakeRoot, '--image', p2pOrig, '--yes'
    ], { encoding: 'utf8', env })
    assert.equal(rMismatch.status, 1)
    assert.match(rMismatch.stderr, /verified gateway UID:GID mismatch/)

    // 3. Upstream stock compose one-liner (non-TTY, --mode docker, both `hermes` and `hermes-dashboard` present,
    //    verified dropUidGid=10000:10000) MUST select `hermes` cleanly and succeed!
    fs.writeFileSync(stateFile, JSON.stringify(makeUpstreamComposeState({ dropUidGid: '10000:10000' }), null, 2))
    const rStock = spawnSync('sh', [
      INSTALL_SH, '--mode', 'docker', '--root', fakeRoot, '--image', p2pOrig, '--yes'
    ], { encoding: 'utf8', env })
    assert.equal(rStock.status, 0, rStock.stdout + rStock.stderr)
    const composePath = path.join(fakeRoot, 'opt', 'hermes-p2p', 'docker', 'default', 'docker-compose.yml')
    const shimPath = path.join(fakeRoot, 'usr', 'local', 'bin', 'hermes-p2p')
    const composeTxt = fs.readFileSync(composePath, 'utf8')
    assert.ok(composeTxt.includes('network_mode: "host"'))
    assert.ok(composeTxt.includes(`HERMES_HOME: "${containerDataDir}"`))
    assert.ok(composeTxt.includes('user: "10000:10000"'))
    assert.deepEqual(auditDockerCompose(composeTxt, { expectedHermesHome: containerDataDir, expectHostNet: true }), [])

    // 4. Host-networked Hermes image change is caught by Docker shim `doctor`!
    const st = JSON.parse(fs.readFileSync(stateFile, 'utf8'))
    st.containers[0].Image = imgIdNew
    fs.writeFileSync(stateFile, JSON.stringify(st, null, 2))
    const rDocDrift = spawnSync(shimPath, ['doctor', '--json', '--no-net'], { encoding: 'utf8', env })
    assert.equal(rDocDrift.status, 1, 'host-net Hermes image drift must fail doctor')
    const docDrift = JSON.parse(rDocDrift.stdout)
    assert.equal(docDrift.checks.find(c => c.id === 'p2p.install').status, 'FAIL')
    assert.match(docDrift.checks.find(c => c.id === 'p2p.install').summary, /image changed/)

    // 5. Docker shim `backup -` and `restore - --force` MUST accept bare `-`!
    const devKey = 'ef'.repeat(32)
    pairDevice(realStateDir, devKey, 'stream-dev')
    const rBkDash = spawnSync(shimPath, ['backup', '-'], { env, maxBuffer: 20 * 1024 * 1024 })
    assert.equal(rBkDash.status, 0, Buffer.from(rBkDash.stderr || '').toString('utf8'))
    assert.ok(rBkDash.stdout.length > 0, 'backup - must stream tar bytes to stdout')

    const rRsDash = spawnSync(shimPath, ['restore', '-', '--force', '--json'], {
      env,
      input: rBkDash.stdout,
      encoding: 'utf8'
    })
    assert.equal(rRsDash.status, 0, rRsDash.stdout + rRsDash.stderr)
    assert.ok(readEffectiveDevices(realStateDir).keys.has(devKey))

    // 6. Docker shim `upgrade --version 1.2.3` on registry-with-port `registry.local:5000/team/hermes-p2p@sha256:...`
    //    MUST preserve `:5000` AND re-pin to immutable RepoDigest `@sha256:...`!
    fs.writeFileSync(logFile, '')
    const rUpgPort = spawnSync(shimPath, ['upgrade', '--version', '1.2.3'], { encoding: 'utf8', env })
    assert.equal(rUpgPort.status, 0, rUpgPort.stdout + rUpgPort.stderr)
    const callsUpg = fs.readFileSync(logFile, 'utf8')
    assert.ok(callsUpg.includes(`"pull","${p2pUpgTag}"`), 'must preserve registry:5000 port in pull ref')
    assert.ok(fs.readFileSync(composePath, 'utf8').includes(`image: "${p2pUpgDigest}"`), 'must re-pin upgraded image by @sha256 digest')

    // 7. Quiescence fail-closed on `docker ps` error + EXIT trap restarts container on post-stop mktemp failure!
    st.failPs = true
    fs.writeFileSync(stateFile, JSON.stringify(st, null, 2))
    const rPsFail = spawnSync(shimPath, ['backup', path.join(tmp, 'nope.tar')], { encoding: 'utf8', env })
    assert.equal(rPsFail.status, 1, 'docker ps failure must abort backup')
    assert.match(rPsFail.stderr, /failed to query key-holder container state/)

    st.failPs = false
    st.managed[0].State = 'running'
    fs.writeFileSync(stateFile, JSON.stringify(st, null, 2))
    const failMktempDir = path.join(tmp, 'fail-mktemp-bin')
    fs.mkdirSync(failMktempDir, { mode: 0o755 })
    fs.writeFileSync(path.join(failMktempDir, 'mktemp'), '#!/bin/sh\necho "mktemp ENOSPC" >&2\nexit 1\n', { mode: 0o755 })
    fs.chmodSync(path.join(failMktempDir, 'mktemp'), 0o755)
    fs.writeFileSync(logFile, '')
    const rTrap = spawnSync(shimPath, ['backup', path.join(tmp, 'trap.tar')], {
      encoding: 'utf8',
      env: cleanTestEnv({
        PATH: `${failMktempDir}:${stubBin}:/usr/local/bin:/usr/bin:/bin`,
        HOME: userHome,
        HERMES_P2P_TEST_EUID: '0'
      })
    })
    assert.notEqual(rTrap.status, 0)
    const trapCalls = fs.readFileSync(logFile, 'utf8')
    assert.ok(trapCalls.includes('"stop","hermes-p2p"'), 'must have stopped key holder')
    assert.ok(trapCalls.includes('"start","hermes-p2p"'), 'EXIT trap must restart key holder even if mktemp fails after stop')
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})

test('Docker hardening: exact probe capabilities & no swallowed errors, fail-closed restore-journal probe, exit-78 doctor/start reporting, backup parent symlinks, and runtime lock enforcement', () => {
  // Static check: install.sh DROP_PROBE must NEVER swallow groupmod errors with || true!
  const installSrc = fs.readFileSync(INSTALL_SH, 'utf8')
  assert.ok(!/groupmod[^\n]*\|\|\s*true/.test(installSrc), 'DROP_PROBE must never swallow groupmod errors with || true')

  const tmp = mkTempDir('p2p-docker-r3-')
  try {
    const stubBin = path.join(tmp, 'bin')
    const fakeRoot = path.join(tmp, 'root')
    const realStateDir = path.join(tmp, 'vol-state')
    const userHome = path.join(tmp, 'userhome')
    fs.mkdirSync(stubBin, { mode: 0o755 })
    fs.mkdirSync(fakeRoot, { mode: 0o755 })
    fs.mkdirSync(userHome, { mode: 0o700 })

    const cid = '5555555555555555555555555555555555555555555555555555555555555555'
    const imgId = 'sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
    const digest = 'nousresearch/hermes-agent@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'
    const p2pImg = 'registry.example.invalid/hermes-p2p@sha256:' + '3'.repeat(64)

    const stateFile = path.join(tmp, 'docker-state.json')
    const logFile = path.join(tmp, 'docker-calls.jsonl')
    makeStubDocker(stubBin, stateFile, logFile)

    const baseState = (extra = {}) => ({
      realStateDir,
      realHome: userHome,
      containers: [{
        Id: cid,
        Name: '/hermes',
        Image: imgId,
        Config: {
          Image: 'nousresearch/hermes-agent:latest',
          User: '',
          Cmd: ['gateway', 'run'],
          Env: ['HERMES_HOME=/var/lib/hermes', 'HERMES_UID=10500', 'HERMES_GID=10500'],
          Labels: { 'com.docker.compose.project': 'hermes', 'com.docker.compose.service': 'gateway' }
        },
        HostConfig: { NetworkMode: 'bridge' },
        Mounts: [{ Type: 'volume', Name: 'hermes_vol', Source: '/var/lib/docker/volumes/hermes_vol/_data', Destination: '/var/lib/hermes', RW: true }]
      }],
      managed: [
        {
          Id: '6666666666666666666666666666666666666666666666666666666666666666',
          State: 'running',
          ExitCode: 0,
          Labels: { 'com.hermes-p2p.managed': 'true', 'com.hermes-p2p.instance': 'r3', 'com.hermes-p2p.role': 'keyholder' }
        },
        {
          Id: '7777777777777777777777777777777777777777777777777777777777777777',
          State: 'running',
          ExitCode: 0,
          Labels: { 'com.hermes-p2p.managed': 'true', 'com.hermes-p2p.instance': 'r3', 'com.hermes-p2p.role': 'ticketer' }
        }
      ],
      imageDigests: { [imgId]: digest },
      sockUidGid: '10500:10500',
      dropUidGid: '10500:10500',
      ...extra
    })

    const env = cleanTestEnv({
      PATH: `${stubBin}:/usr/local/bin:/usr/bin:/bin`,
      HOME: userHome,
      HERMES_P2P_TEST_EUID: '0'
    })

    // 1. DROP_PROBE failure MUST fail closed explicitly even when sockUidGid succeeded!
    fs.writeFileSync(stateFile, JSON.stringify(baseState({ failDropProbe: true }), null, 2))
    const rDropFail = spawnSync('sh', [
      INSTALL_SH, '--mode', 'docker', '--instance', 'r3', '--root', fakeRoot, '--image', p2pImg, '--yes'
    ], { encoding: 'utf8', env })
    assert.equal(rDropFail.status, 1, 'DROP_PROBE failure must abort install loudly')
    assert.match(rDropFail.stderr, /privilege-drop probe.*failed/)

    // 2. GID mismatch between SOCK_PROBE and DROP_PROBE MUST fail closed!
    fs.writeFileSync(stateFile, JSON.stringify(baseState({ sockUidGid: '10500:10501', dropUidGid: '10500:10500' }), null, 2))
    const rGidMis = spawnSync('sh', [
      INSTALL_SH, '--mode', 'docker', '--instance', 'r3', '--root', fakeRoot, '--image', p2pImg, '--yes'
    ], { encoding: 'utf8', env })
    assert.equal(rGidMis.status, 1, 'GID mismatch must fail closed')
    assert.match(rGidMis.stderr, /UID:GID mismatch/)

    // 3. Clean install -> verify exact capabilities granted to SOCK_PROBE and DROP_PROBE!
    fs.writeFileSync(logFile, '')
    fs.writeFileSync(stateFile, JSON.stringify(baseState(), null, 2))
    const rOk = spawnSync('sh', [
      INSTALL_SH, '--mode', 'docker', '--instance', 'r3', '--root', fakeRoot, '--image', p2pImg, '--yes'
    ], { encoding: 'utf8', env })
    assert.equal(rOk.status, 0, rOk.stdout + rOk.stderr)

    const calls = fs.readFileSync(logFile, 'utf8').trim().split('\n').map(l => JSON.parse(l))
    const sockProbeCall = calls.find(a => a[0] === 'run' && a.includes('--entrypoint') && a.includes('/bin/sh') && a.includes('-v'))
    const dropProbeCall = calls.find(a => a[0] === 'run' && a.includes('--entrypoint') && a.includes('/bin/sh') && !a.includes('-v'))
    assert.ok(sockProbeCall, 'SOCK_PROBE must be invoked')
    assert.ok(dropProbeCall, 'DROP_PROBE must be invoked')
    const capsOf = (argv) => argv.flatMap((v, idx) => (v === '--cap-add' && argv[idx + 1] ? [argv[idx + 1]] : []))
    assert.deepEqual(capsOf(sockProbeCall), ['DAC_READ_SEARCH'], 'SOCK_PROBE must grant exactly DAC_READ_SEARCH')
    assert.deepEqual(capsOf(dropProbeCall).sort(), ['CHOWN', 'DAC_OVERRIDE', 'FOWNER', 'SETGID', 'SETUID'], 'DROP_PROBE must grant exact required caps')

    const shimPath = path.join(fakeRoot, 'usr', 'local', 'bin', 'hermes-p2p')

    // 4. Docker shim backup MUST refuse symlink parent AND symlink grandparent directories!
    const realOutDir = path.join(tmp, 'real-out')
    fs.mkdirSync(path.join(realOutDir, 'sub'), { recursive: true, mode: 0o700 })
    const symParent = path.join(tmp, 'sym-parent')
    fs.symlinkSync(realOutDir, symParent)
    const rSymParent = spawnSync(shimPath, ['--instance', 'r3', 'backup', path.join(symParent, 'out.tar')], { encoding: 'utf8', env })
    assert.equal(rSymParent.status, 1, 'backup must refuse direct symlink parent dir')
    assert.match(rSymParent.stderr, /refusing symlink/)
    const rSymGrand = spawnSync(shimPath, ['--instance', 'r3', 'backup', path.join(symParent, 'sub', 'out.tar')], { encoding: 'utf8', env })
    assert.equal(rSymGrand.status, 1, 'backup must refuse symlink component in parent ancestry')
    assert.match(rSymGrand.stderr, /refusing symlink/)
    assert.equal(fs.existsSync(path.join(realOutDir, 'out.tar')), false)
    assert.equal(fs.existsSync(path.join(realOutDir, 'sub', 'out.tar')), false)

    // 5. Runtime lock enforcement inside Docker one-shot: if .server.lock is held, backup FAILS CLOSED even if docker says stopped!
    const bkOkFile = path.join(realOutDir, 'ok.tar')
    const holdLock = acquireServerQuiescenceLock(realStateDir)
    try {
      const rLocked = spawnSync(shimPath, ['--instance', 'r3', 'backup', bkOkFile], { encoding: 'utf8', env })
      assert.equal(rLocked.status, 1, 'backup must fail closed when .server.lock is held')
      assert.match(rLocked.stderr, /\.server\.lock|currently running/)
    } finally {
      holdLock.release()
    }
    assert.equal(spawnSync(shimPath, ['--instance', 'r3', 'backup', bkOkFile], { encoding: 'utf8', env }).status, 0)

    // 6. Fail-closed state_volume_has_restore_journal:
    //    When restore fails (no --force on existing seed) AND journal probe errors (exit 125), shim MUST NOT restart keyholder!
    const st = JSON.parse(fs.readFileSync(stateFile, 'utf8'))
    st.managed[0].State = 'running'
    st.failJournalProbe = true
    fs.writeFileSync(stateFile, JSON.stringify(st, null, 2))
    fs.writeFileSync(logFile, '')
    const rProbeFail = spawnSync(shimPath, ['--instance', 'r3', 'restore', bkOkFile], { encoding: 'utf8', env })
    assert.equal(rProbeFail.status, 1)
    assert.match(rProbeFail.stderr, /NOT restarting/)
    assert.ok(!fs.readFileSync(logFile, 'utf8').includes('"start","hermes-p2p"'), 'failed journal probe (exit 125) must fail closed and suppress restart')

    // Conversely, when journal probe cleanly returns ABSENT on a pre-activation failure (no --force), shim DOES restart!
    st.managed[0].State = 'running'
    st.failJournalProbe = false
    fs.writeFileSync(stateFile, JSON.stringify(st, null, 2))
    fs.writeFileSync(logFile, '')
    const rPreFail = spawnSync(shimPath, ['--instance', 'r3', 'restore', bkOkFile], { encoding: 'utf8', env })
    assert.equal(rPreFail.status, 1)
    assert.ok(fs.readFileSync(logFile, 'utf8').includes('"start","hermes-p2p"'), 'clean ABSENT journal probe allows restart after pre-activation failure')

    // 7. Docker shim doctor + start report exit-78 journal refusal cleanly!
    assert.throws(() => {
      restoreStateBackup(realStateDir, bkOkFile, {
        force: true,
        onStage: (s) => { if (s === 'after_journal') throw new Error('keep journal for doctor test') }
      })
    }, /keep journal/)
    st.managed[0].State = 'restarting'
    st.managed[0].ExitCode = 78
    fs.writeFileSync(stateFile, JSON.stringify(st, null, 2))
    fs.writeFileSync(logFile, '')

    const rDoc78 = spawnSync(shimPath, ['--instance', 'r3', 'doctor', '--json', '--no-net'], { encoding: 'utf8', env })
    assert.equal(rDoc78.status, 1)
    const doc78 = JSON.parse(rDoc78.stdout)
    assert.equal(doc78.ok, false)
    assert.equal(doc78.checks.find(c => c.id === 'p2p.install').status, 'FAIL')
    assert.match(doc78.checks.find(c => c.id === 'p2p.install').summary, /exit 78.*restore\.journal/)
    assert.equal(doc78.checks.find(c => c.id === 'p2p.state').status, 'FAIL')

    // `hermes-p2p start` refuses to start while .restore.journal exists!
    fs.writeFileSync(logFile, '')
    const rStartBlocked = spawnSync(shimPath, ['--instance', 'r3', 'start'], { encoding: 'utf8', env })
    assert.equal(rStartBlocked.status, 1)
    assert.match(rStartBlocked.stderr, /\.restore\.journal/)
    assert.ok(!fs.readFileSync(logFile, 'utf8').includes('"up"'), 'start must not launch compose up while journal exists')

    // 8. AGY 3: After rollback clears .restore.journal (before restarting the container, while ExitCode is still 78),
    //    Docker shim doctor refreshes p2p.install from FAIL ("present") to WARN ("resolved; start container to resume")!
    const rRbDocker = spawnSync(shimPath, ['--instance', 'r3', 'restore', '--rollback'], { encoding: 'utf8', env })
    assert.equal(rRbDocker.status, 0, rRbDocker.stdout + rRbDocker.stderr)
    const stAfterRb = JSON.parse(fs.readFileSync(stateFile, 'utf8'))
    stAfterRb.managed[0].State = 'exited'
    stAfterRb.managed[0].ExitCode = 78
    fs.writeFileSync(stateFile, JSON.stringify(stAfterRb, null, 2))

    const rDocResolved = spawnSync(shimPath, ['--instance', 'r3', 'doctor', '--json', '--no-net'], { encoding: 'utf8', env })
    assert.equal(rDocResolved.status, 0, rDocResolved.stdout + rDocResolved.stderr)
    const docResolved = JSON.parse(rDocResolved.stdout)
    assert.equal(docResolved.ok, true)
    assert.equal(docResolved.checks.find(c => c.id === 'p2p.state').status, 'OK')
    const instResolved = docResolved.checks.find(c => c.id === 'p2p.install')
    assert.equal(instResolved.status, 'WARN')
    assert.match(instResolved.summary, /last exited 78.*resolved/)
    assert.ok(!instResolved.summary.includes('present'), 'doctor must not claim .restore.journal is present after rollback')
    assert.match(instResolved.hint, /hermes-p2p --instance r3 start/)
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})

test('D6 Docker host shim QR argv forwarding (running + stopped paths), scanner handling of --qr=ascii invite, never -t, no widened -e', () => {
  const tmp = mkTempDir('p2p-docker-qr-')
  try {
    const stubBin = path.join(tmp, 'bin')
    const fakeRoot = path.join(tmp, 'root')
    const realStateDir = path.join(tmp, 'p2p-vol-state')
    const userHome = path.join(tmp, 'userhome')
    fs.mkdirSync(stubBin, { mode: 0o755 })
    fs.mkdirSync(fakeRoot, { mode: 0o755 })
    fs.mkdirSync(userHome, { mode: 0o700 })

    const cid = '5555555555555555555555555555555555555555555555555555555555555555'
    const imgId = 'sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd'
    const digest = 'nousresearch/hermes-agent@sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee'
    const stateFile = path.join(tmp, 'docker-state.json')
    const logFile = path.join(tmp, 'docker-calls.jsonl')

    fs.writeFileSync(stateFile, JSON.stringify({
      realStateDir,
      realHome: userHome,
      containers: [{
        Id: cid,
        Name: '/hermes-qr',
        Image: imgId,
        Config: {
          Image: 'nousresearch/hermes-agent:latest',
          User: '',
          Env: ['HERMES_HOME=/var/lib/hermes', 'HERMES_UID=10500'],
          Labels: { 'com.docker.compose.project': 'user-hermes', 'com.docker.compose.service': 'gateway' }
        },
        HostConfig: { NetworkMode: 'user-hermes_default' },
        Mounts: [{ Type: 'volume', Name: 'hermes_vol_qr', Source: '/var/lib/docker/volumes/hermes_vol_qr/_data', Destination: '/var/lib/hermes', RW: true }]
      }],
      managed: [
        {
          Id: '6666666666666666666666666666666666666666666666666666666666666666',
          State: 'running',
          Labels: { 'com.hermes-p2p.managed': 'true', 'com.hermes-p2p.instance': 'qrd', 'com.hermes-p2p.role': 'keyholder' }
        },
        {
          Id: '7777777777777777777777777777777777777777777777777777777777777777',
          State: 'running',
          Labels: { 'com.hermes-p2p.managed': 'true', 'com.hermes-p2p.instance': 'qrd', 'com.hermes-p2p.role': 'ticketer' }
        }
      ],
      imageDigests: { [imgId]: digest },
      sockUidGid: '10500:10500',
      dropUidGid: '10500:10500',
      relayVersion: 'version=1.0.0-rc.1\nsha256=111\n'
    }, null, 2))
    makeStubDocker(stubBin, stateFile, logFile)

    const baseEnv = {
      PATH: `${stubBin}:/usr/local/bin:/usr/bin:/bin`,
      HOME: userHome,
      HERMES_P2P_TEST_EUID: '0'
    }
    const rInst = spawnSync('sh', [
      INSTALL_SH, '--mode', 'docker', '--instance', 'qrd', '--root', fakeRoot,
      '--image', 'registry.example.invalid/hermes-p2p:1.0.0-rc.1', '--yes'
    ], { encoding: 'utf8', env: cleanTestEnv(baseEnv) })
    assert.equal(rInst.status, 0, rInst.stdout + rInst.stderr)
    const shimPath = path.join(fakeRoot, 'usr', 'local', 'bin', 'hermes-p2p')

    const readDockerCalls = () => fs.readFileSync(logFile, 'utf8').trim().split('\n').filter(Boolean).map(l => JSON.parse(l))

    const assertNoTtyOrWidenedEnv = (dockerArgv, label) => {
      assert.equal(dockerArgv.includes('-t'), false, `${label}: must NEVER pass -t to docker`)
      assert.equal(dockerArgv.includes('--tty'), false, `${label}: must NEVER pass --tty to docker`)
      assert.equal(dockerArgv.includes('-it'), false, `${label}: must NEVER pass -it to docker`)
      for (let i = 0; i < dockerArgv.length; i++) {
        if (dockerArgv[i] === '-e' && i + 1 < dockerArgv.length) {
          const k = dockerArgv[i + 1].split('=')[0]
          assert.equal(
            ['NO_COLOR', 'TERM', 'COLUMNS', 'LANG', 'LC_ALL', 'LC_CTYPE'].includes(k),
            false,
            `${label}: must NEVER widen docker -e with ${k}`
          )
        }
      }
    }

    // Exercise BOTH running keyholder (docker exec -i) AND stopped one-shot (docker run --rm -i)!
    for (const khState of ['running', 'exited']) {
      fs.rmSync(path.join(realStateDir, 'invites'), { recursive: true, force: true })
      const st = JSON.parse(fs.readFileSync(stateFile, 'utf8'))
      st.managed[0].State = khState
      fs.writeFileSync(stateFile, JSON.stringify(st, null, 2))
      const wantDockerSub = khState === 'running' ? 'exec' : 'run'

      // A. Both TTY + UTF-8 + TIOCSWINSZ 96 cols -> forwards --qr=unicode + --qr-columns=96, renders Unicode QR!
      fs.writeFileSync(logFile, '')
      const rBoth = runWithPty(shimPath, ['--instance', 'qrd', 'invite', '--label', `both-${khState}`], {
        env: cleanTestEnv({ ...baseEnv, TERM: 'xterm-256color', LANG: 'en_US.UTF-8', COLUMNS: '60' }),
        stdoutTty: true,
        stderrTty: true,
        cols: 96
      })
      assert.equal(rBoth.status, 0, `${khState} both-TTY failed: ${rBoth.stderr}`)
      assert.match(rBoth.stdout, /^hermes-p2p-v1:[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{6}\n$/)
      assert.ok(rBoth.stderr.includes(QR_SGR_BLACK_ON_WHITE), `${khState}: expected coloured QR on stderr`)
      assert.ok(rBoth.stderr.includes(QR_CAPTION), `${khState}: expected QR caption on stderr`)
      const callA = readDockerCalls().find(c => c[0] === wantDockerSub)
      assert.ok(callA, `${khState}: expected docker ${wantDockerSub} call`)
      assertNoTtyOrWidenedEnv(callA, `${khState}-both`)
      assert.ok(callA.includes('--qr=unicode'), `${khState}: expected --qr=unicode in ${JSON.stringify(callA)}`)
      assert.ok(callA.includes('--qr-columns=96'), `${khState}: expected stty width --qr-columns=96 in ${JSON.stringify(callA)}`)

      // B. Non-TTY stdout + TTY stderr -> forwards --no-qr (no QR splashed!)
      fs.writeFileSync(logFile, '')
      const rPipe = runWithPty(shimPath, ['--instance', 'qrd', 'invite', '--label', `pipe-${khState}`], {
        env: cleanTestEnv({ ...baseEnv, TERM: 'xterm-256color', LANG: 'en_US.UTF-8' }),
        stdoutTty: false,
        stderrTty: true,
        cols: 96
      })
      assert.equal(rPipe.status, 0, rPipe.stderr)
      assert.equal(rPipe.stderr.includes(QR_CAPTION), false)
      const callB = readDockerCalls().find(c => c[0] === wantDockerSub)
      assertNoTtyOrWidenedEnv(callB, `${khState}-pipe`)
      assert.ok(callB.includes('--no-qr'))

      // C. Both TTY + NO_COLOR=1 -> forwards --qr-no-color, prints suppression note
      fs.writeFileSync(logFile, '')
      const rNoCol = runWithPty(shimPath, ['--instance', 'qrd', 'invite', '--label', `nocol-${khState}`], {
        env: cleanTestEnv({ ...baseEnv, TERM: 'xterm-256color', LANG: 'en_US.UTF-8', NO_COLOR: '1' }),
        stdoutTty: true,
        stderrTty: true,
        cols: 96
      })
      assert.equal(rNoCol.status, 0, rNoCol.stderr)
      assert.ok(rNoCol.stderr.includes(QR_NO_COLOR_AUTO_NOTE))
      const callC = readDockerCalls().find(c => c[0] === wantDockerSub)
      assertNoTtyOrWidenedEnv(callC, `${khState}-nocolor`)
      assert.ok(callC.includes('--qr-no-color'))

      // D. Pre-subcommand flag (`hermes-p2p --qr=ascii invite`) through Docker shim find_subcmd + explicit flag wins + $COLUMNS fallback!
      fs.writeFileSync(logFile, '')
      const rPre = spawnSync(shimPath, ['--qr=ascii', '--instance', 'qrd', 'invite', '--label', `pre-${khState}`], {
        encoding: 'utf8',
        env: cleanTestEnv({ ...baseEnv, COLUMNS: '150' })
      })
      assert.equal(rPre.status, 0, rPre.stderr)
      assert.match(rPre.stdout, /^hermes-p2p-v1:[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{6}\n$/)
      assert.ok(rPre.stderr.includes('##'), `${khState}: --qr=ascii invite must render ASCII QR`)
      const callD = readDockerCalls().find(c => c[0] === wantDockerSub)
      assertNoTtyOrWidenedEnv(callD, `${khState}-pre-ascii`)
      assert.ok(callD.includes('--qr=ascii'))
      assert.ok(callD.includes('--qr-columns=150'))
      assert.equal(callD.includes('--no-qr'), false, 'explicit --qr=ascii must win over non-TTY')

      // E. Explicit --no-qr ALWAYS wins even on TTY
      fs.writeFileSync(logFile, '')
      const rExpNoQr = runWithPty(shimPath, ['--no-qr', '--instance', 'qrd', 'invite', '--label', `noqr-${khState}`], {
        env: cleanTestEnv({ ...baseEnv, TERM: 'xterm-256color', LANG: 'en_US.UTF-8' }),
        stdoutTty: true,
        stderrTty: true,
        cols: 96
      })
      assert.equal(rExpNoQr.status, 0, rExpNoQr.stderr)
      assert.equal(rExpNoQr.stderr.includes(QR_CAPTION), false)
      const callE = readDockerCalls().find(c => c[0] === wantDockerSub)
      assertNoTtyOrWidenedEnv(callE, `${khState}-explicit-noqr`)
      assert.equal(callE.some(a => a.startsWith('--qr=')), false)

      // F. Both TTY + TERM=dumb -> forwards --qr=ascii with pure ASCII caption
      fs.writeFileSync(logFile, '')
      const rDumb = runWithPty(shimPath, ['--instance', 'qrd', 'invite', '--label', `dumb-${khState}`], {
        env: cleanTestEnv({ ...baseEnv, TERM: 'dumb', LANG: 'en_US.UTF-8' }),
        stdoutTty: true,
        stderrTty: true,
        cols: 150
      })
      assert.equal(rDumb.status, 0, rDumb.stderr)
      assert.ok(rDumb.stderr.includes('##'))
      assert.ok(rDumb.stderr.includes(QR_CAPTION_ASCII))
      assert.equal(/^[\x00-\x7f]*$/.test(rDumb.stderr), true, `${khState}: TERM=dumb ASCII output must be pure 7-bit ASCII`)
      const callF = readDockerCalls().find(c => c[0] === wantDockerSub)
      assertNoTtyOrWidenedEnv(callF, `${khState}-dumb`)
      assert.ok(callF.includes('--qr=ascii'))

      // G. Flag-shaped option values (`--label --qr=auto`, `--name-hint --no-qr`, `--label --json`) stay intact!
      fs.writeFileSync(logFile, '')
      const rFlagLabel = spawnSync(shimPath, ['--instance', 'qrd', 'invite', '--label', '--qr=auto'], {
        encoding: 'utf8',
        env: cleanTestEnv(baseEnv)
      })
      assert.equal(rFlagLabel.status, 0, rFlagLabel.stderr)
      assert.ok(rFlagLabel.stderr.includes('label=--qr=auto'), `${khState}: --label --qr=auto must stay intact`)
      const callG1 = readDockerCalls().find(c => c[0] === wantDockerSub)
      assertNoTtyOrWidenedEnv(callG1, `${khState}-flag-label`)
      const lblIdx = callG1.indexOf('--label')
      assert.equal(callG1[lblIdx + 1], '--qr=auto', `${khState}: forwarder must never rewrite --label operand`)

      fs.writeFileSync(logFile, '')
      const rFlagHint = runWithPty(shimPath, ['--instance', 'qrd', 'invite', '--name-hint', '--no-qr', '--label', `hint-${khState}`], {
        env: cleanTestEnv({ ...baseEnv, TERM: 'xterm-256color', LANG: 'en_US.UTF-8' }),
        stdoutTty: true,
        stderrTty: true,
        cols: 100
      })
      assert.equal(rFlagHint.status, 0, rFlagHint.stderr)
      assert.ok(rFlagHint.stderr.includes(QR_CAPTION), `${khState}: --name-hint --no-qr must not suppress host TTY QR`)
      const callG2 = readDockerCalls().find(c => c[0] === wantDockerSub)
      assertNoTtyOrWidenedEnv(callG2, `${khState}-flag-hint`)
      const hintIdx = callG2.indexOf('--name-hint')
      assert.equal(callG2[hintIdx + 1], '--no-qr', `${khState}: --name-hint operand must stay intact`)

      // H. Repeated --qr flags (`--qr=ascii --qr=auto`) follow last-flag-wins identically to direct CLI
      fs.writeFileSync(logFile, '')
      const rRepPipe = spawnSync(shimPath, ['--instance', 'qrd', 'invite', '--qr=ascii', '--qr=auto', '--label', `rep-pipe-${khState}`], {
        encoding: 'utf8',
        env: cleanTestEnv({ ...baseEnv, NO_COLOR: '1' })
      })
      assert.equal(rRepPipe.status, 0, rRepPipe.stderr)
      assert.equal(rRepPipe.stderr.includes(QR_NO_COLOR_AUTO_NOTE), false, `${khState}: non-TTY --qr=ascii --qr=auto + NO_COLOR must stay silent`)
      assert.equal(rRepPipe.stderr.includes('##'), false)
      const callH1 = readDockerCalls().find(c => c[0] === wantDockerSub)
      assertNoTtyOrWidenedEnv(callH1, `${khState}-repeat-pipe`)
      assert.ok(callH1.includes('--no-qr'))
      assert.equal(callH1.includes('--qr-no-color'), false)

      fs.writeFileSync(logFile, '')
      const rRepTty = runWithPty(shimPath, ['--instance', 'qrd', 'invite', '--qr=ascii', '--qr=auto', '--label', `rep-tty-${khState}`], {
        env: cleanTestEnv({ ...baseEnv, TERM: 'xterm-256color', LANG: 'en_US.UTF-8' }),
        stdoutTty: true,
        stderrTty: true,
        cols: 100
      })
      assert.equal(rRepTty.status, 0, rRepTty.stderr)
      assert.ok(rRepTty.stderr.includes(QR_CAPTION))
      const callH2 = readDockerCalls().find(c => c[0] === wantDockerSub)
      assertNoTtyOrWidenedEnv(callH2, `${khState}-repeat-tty`)
      assert.ok(callH2.includes('--qr=unicode'))
      assert.equal(callH2.includes('--qr=ascii'), false)

      // I. Narrow 15-col TTY forwards --qr-too-narrow=15 and reports exact width (15 cols, not 20 cols)
      fs.writeFileSync(logFile, '')
      const rNarrow15 = runWithPty(shimPath, ['--instance', 'qrd', 'invite', '--label', `narrow15-${khState}`], {
        env: cleanTestEnv({ ...baseEnv, TERM: 'xterm-256color', LANG: 'en_US.UTF-8' }),
        stdoutTty: true,
        stderrTty: true,
        cols: 15
      })
      assert.equal(rNarrow15.status, 0, rNarrow15.stderr)
      assert.match(rNarrow15.stderr, /15 cols.*too narrow/i)
      assert.equal(rNarrow15.stderr.includes('20 cols'), false)
      const callI = readDockerCalls().find(c => c[0] === wantDockerSub)
      assertNoTtyOrWidenedEnv(callI, `${khState}-narrow15`)
      assert.ok(callI.includes('--qr-too-narrow=15'))

      // J. Empty NO_COLOR='' on both TTY renders coloured QR (per no-color.org)
      fs.writeFileSync(logFile, '')
      const rEmptyNoCol = runWithPty(shimPath, ['--instance', 'qrd', 'invite', '--label', `emptynocol-${khState}`], {
        env: cleanTestEnv({ ...baseEnv, TERM: 'xterm-256color', LANG: 'en_US.UTF-8', NO_COLOR: '' }),
        stdoutTty: true,
        stderrTty: true,
        cols: 96
      })
      assert.equal(rEmptyNoCol.status, 0, rEmptyNoCol.stderr)
      assert.ok(rEmptyNoCol.stderr.includes(QR_SGR_BLACK_ON_WHITE))
      assert.equal(rEmptyNoCol.stderr.includes(QR_NO_COLOR_AUTO_NOTE), false)
      const callJ = readDockerCalls().find(c => c[0] === wantDockerSub)
      assertNoTtyOrWidenedEnv(callJ, `${khState}-empty-nocolor`)
      assert.ok(callJ.includes('--qr=unicode'))
      assert.equal(callJ.includes('--qr-no-color'), false)
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})

test('Docker install volume & ownership consistency: nocopy defeats empty-volume copy-up for stock (10000) and custom UIDs, every docker call uses the exact same state volume, and Dockerfile/Compose YAML verify cleanly', () => {
  // 1. Static Dockerfile check: /p2p-state and /run/hermes-p2p pre-created with 10000:10000 0700 matching USER 10000:10000, plus /relay 0755
  const df = fs.readFileSync(DOCKERFILE, 'utf8')
  assert.match(df, /mkdir -p[^\n]*\/p2p-state[^\n]*\/run\/hermes-p2p[^\n]*\/relay/)
  assert.match(df, /chown 10000:10000 \/p2p-state \/run\/hermes-p2p/)
  assert.match(df, /chmod 0700 \/p2p-state \/run\/hermes-p2p/)

  const tmp = mkTempDir('p2p-docker-vol-owner-')
  try {
    const stubBin = path.join(tmp, 'bin')
    const fakeRoot = path.join(tmp, 'root')
    const userHome = path.join(tmp, 'userhome')
    fs.mkdirSync(stubBin, { mode: 0o755 })
    fs.mkdirSync(fakeRoot, { mode: 0o755 })
    fs.mkdirSync(userHome, { mode: 0o700 })

    const stateFile = path.join(tmp, 'docker-state.json')
    const logFile = path.join(tmp, 'docker-calls.jsonl')
    makeStubDocker(stubBin, stateFile, logFile)

    const env = cleanTestEnv({
      PATH: `${stubBin}:/usr/local/bin:/usr/bin:/bin`,
      HOME: userHome,
      HERMES_P2P_TEST_EUID: '0'
    })

    const cid = '8888888888888888888888888888888888888888888888888888888888888888'
    const imgId = 'sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
    const hermesDigest = 'nousresearch/hermes-agent@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'

    const extractRunStateMounts = (calls) => {
      const found = []
      for (const argv of calls) {
        if (argv[0] !== 'run') continue
        for (let i = 0; i < argv.length; i++) {
          if (argv[i] === '--mount' && i + 1 < argv.length) {
            const spec = argv[++i]
            if (spec.includes('target=/p2p-state') || spec.includes('dst=/p2p-state')) {
              const fields = Object.fromEntries(spec.split(',').map(t => {
                const eq = t.indexOf('=')
                return eq < 0 ? [t, true] : [t.slice(0, eq), t.slice(eq + 1)]
              }))
              found.push({ flag: '--mount', source: fields.source || fields.src || '', nocopy: Boolean(fields['volume-nocopy']), argv })
            }
          } else if ((argv[i] === '-v' || argv[i] === '--volume') && i + 1 < argv.length) {
            const spec = argv[++i]
            const parts = spec.split(':')
            if (parts[1] === '/p2p-state') {
              found.push({ flag: '-v', source: parts[0], nocopy: false, argv })
            }
          }
        }
      }
      return found
    }

    const assertComposeYamlWithPyYaml = (composePath, { substitutePlaceholder = false, expectedStateVol, expectedIpcVol, expectedRelayVol }) => {
      const py = findPythonWithYaml()
      if (!py) return
      const script = [
        'import json, sys, yaml',
        'txt = open(sys.argv[1], encoding="utf-8").read()',
        'if sys.argv[2] == "1": txt = txt.replace("@@IMAGE@@", "ghcr.io/example/hermes-p2p@sha256:" + "a"*64)',
        'print(json.dumps(yaml.safe_load(txt)))'
      ].join('\n')
      const r = spawnSync(py, ['-c', script, composePath, substitutePlaceholder ? '1' : '0'], { encoding: 'utf8' })
      assert.equal(r.status, 0, `PyYAML parse failed for ${composePath}: ${r.stderr}`)
      const doc = JSON.parse(r.stdout)
      assert.equal(doc.volumes.p2p_state.name, expectedStateVol)
      assert.equal(doc.volumes.p2p_ipc.name, expectedIpcVol)
      assert.equal(doc.volumes.p2p_relay.name, expectedRelayVol)

      const checkSvcMount = (svcName, srcKey, target, { readOnly = false } = {}) => {
        const vols = doc.services[svcName].volumes || []
        const m = vols.find(v => typeof v === 'object' && v.source === srcKey && v.target === target)
        assert.ok(m, `${svcName} missing long-syntax volume mount ${srcKey}:${target}`)
        assert.equal(m.type, 'volume', `${svcName} ${srcKey} must be type: volume`)
        assert.equal(Boolean(m.read_only), readOnly, `${svcName} ${srcKey} read_only mismatch`)
        assert.equal(m.volume?.nocopy, true, `${svcName} ${srcKey} must set volume.nocopy: true`)
      }
      checkSvcMount('hermes-p2p-init', 'p2p_state', '/p2p-state', { readOnly: false })
      checkSvcMount('hermes-p2p-init', 'p2p_ipc', '/run/hermes-p2p', { readOnly: false })
      checkSvcMount('hermes-p2p-init', 'p2p_relay', '/relay', { readOnly: false })
      checkSvcMount('hermes-p2p-ticketer', 'p2p_relay', '/opt/hermes-p2p-relay', { readOnly: true })
      checkSvcMount('hermes-p2p-ticketer', 'p2p_ipc', '/run/hermes-p2p', { readOnly: false })
      checkSvcMount('hermes-p2p', 'p2p_state', '/p2p-state', { readOnly: false })
      checkSvcMount('hermes-p2p', 'p2p_ipc', '/run/hermes-p2p', { readOnly: true })
    }

    // Verify static deploy/docker/compose.p2p.yml with real PyYAML
    assertComposeYamlWithPyYaml(STATIC_COMPOSE, {
      substitutePlaceholder: true,
      expectedStateVol: 'hermes-p2p-${HERMES_P2P_INSTANCE:-default}-state',
      expectedIpcVol: 'hermes-p2p-${HERMES_P2P_INSTANCE:-default}-ipc',
      expectedRelayVol: 'hermes-p2p-${HERMES_P2P_INSTANCE:-default}-relay'
    })

    // 2. Regression A (exact CI e2e failure scenario):
    //    Stock Hermes UID 10000:10000 against an image whose /p2p-state and /run/hermes-p2p are 0:0 (root) 0755.
    //    Without volume-nocopy, docker run ... key would copy-up 0:0 over the empty volume and fail with
    //    `hermes-p2p: /p2p-state has unexpected owner uid 0 (expected 10000)`.
    const stateDirE2e = path.join(tmp, 'state-e2e')
    fs.writeFileSync(logFile, '')
    fs.writeFileSync(stateFile, JSON.stringify({
      realStateDir: stateDirE2e,
      realHome: userHome,
      imageDirs: {
        '/p2p-state': { uid: 0, gid: 0, mode: 0o755 },
        '/run/hermes-p2p': { uid: 0, gid: 0, mode: 0o755 },
        '/relay': { uid: 0, gid: 0, mode: 0o755 }
      },
      containers: [{
        Id: cid,
        Name: '/e2e-hermes',
        Image: imgId,
        Config: {
          Image: 'nousresearch/hermes-agent:latest',
          User: '',
          Cmd: ['gateway', 'run'],
          Env: ['HERMES_HOME=/var/lib/hermes'],
          Labels: {}
        },
        HostConfig: { NetworkMode: 'p2p-e2e-net' },
        Mounts: [{ Type: 'volume', Name: 'e2e-hermes-home', Source: '/var/lib/docker/volumes/e2e-hermes-home/_data', Destination: '/var/lib/hermes', RW: true }]
      }],
      imageDigests: { [imgId]: hermesDigest },
      dropUidGid: '10000:10000'
    }, null, 2))

    const rE2e = spawnSync('sh', [
      INSTALL_SH, '--mode', 'docker', '--instance', 'e2e', '--container', 'e2e-hermes',
      '--root', fakeRoot, '--image', 'hermes-p2p:ci', '--bootstrap', '127.0.0.1:49800', '--yes'
    ], { encoding: 'utf8', env })
    assert.equal(rE2e.status, 0, rE2e.stdout + rE2e.stderr)

    const e2eCalls = fs.readFileSync(logFile, 'utf8').trim().split('\n').filter(Boolean).map(l => JSON.parse(l))
    const e2eComposePath = path.join(fakeRoot, 'opt', 'hermes-p2p', 'docker', 'e2e', 'docker-compose.yml')
    const e2eMetaPath = path.join(fakeRoot, 'opt', 'hermes-p2p', 'docker', 'e2e', 'instance.env')
    assertComposeYamlWithPyYaml(e2eComposePath, {
      expectedStateVol: 'hermes-p2p-e2e-state',
      expectedIpcVol: 'hermes-p2p-e2e-ipc',
      expectedRelayVol: 'hermes-p2p-e2e-relay'
    })
    assert.match(fs.readFileSync(e2eMetaPath, 'utf8'), /^STATE_VOLUME=hermes-p2p-e2e-state$/m)

    // Every docker run targeting /p2p-state in the install flow MUST reference `hermes-p2p-e2e-state` with volume-nocopy
    const e2eStateMounts = extractRunStateMounts(e2eCalls)
    assert.ok(e2eStateMounts.length >= 1, 'install flow must run at least one docker run against /p2p-state')
    for (const m of e2eStateMounts) {
      assert.equal(m.source, 'hermes-p2p-e2e-state', `mismatched state volume in docker run: ${JSON.stringify(m.argv)}`)
      assert.equal(m.nocopy, true, `docker run against /p2p-state must set volume-nocopy: ${JSON.stringify(m.argv)}`)
    }
    const e2eStateAfter = JSON.parse(fs.readFileSync(stateFile, 'utf8'))
    assert.deepEqual(
      Object.keys(e2eStateAfter.volumes).sort(),
      ['hermes-p2p-e2e-ipc', 'hermes-p2p-e2e-relay', 'hermes-p2p-e2e-state'],
      'install must create ONLY the 3 named instance volumes (no accidental mismatched auto-created volume)'
    )
    assert.deepEqual(
      { uid: e2eStateAfter.volumes['hermes-p2p-e2e-state'].uid, gid: e2eStateAfter.volumes['hermes-p2p-e2e-state'].gid, mode: e2eStateAfter.volumes['hermes-p2p-e2e-state'].mode },
      { uid: 10000, gid: 10000, mode: 0o700 }
    )
    assert.deepEqual(
      { uid: e2eStateAfter.volumes['hermes-p2p-e2e-ipc'].uid, gid: e2eStateAfter.volumes['hermes-p2p-e2e-ipc'].gid, mode: e2eStateAfter.volumes['hermes-p2p-e2e-ipc'].mode },
      { uid: 10000, gid: 10000, mode: 0o700 }
    )

    // 3. Regression B (custom non-10000 gateway UID against updated Dockerfile owning /p2p-state 10000:10000):
    //    Proves nocopy prevents image's 10000:10000 from poisoning EITHER hermes-p2p-init OR docker run key OR empty p2p_ipc!
    const stateDirCustom = path.join(tmp, 'state-custom')
    fs.writeFileSync(logFile, '')
    fs.writeFileSync(stateFile, JSON.stringify({
      realStateDir: stateDirCustom,
      realHome: userHome,
      imageDirs: {
        '/p2p-state': { uid: 10000, gid: 10000, mode: 0o700 },
        '/run/hermes-p2p': { uid: 10000, gid: 10000, mode: 0o700 },
        '/relay': { uid: 0, gid: 0, mode: 0o755 }
      },
      containers: [{
        Id: cid,
        Name: '/custom-hermes',
        Image: imgId,
        Config: {
          Image: 'nousresearch/hermes-agent:latest',
          User: '',
          Cmd: ['gateway', 'run'],
          Env: ['HERMES_HOME=/var/lib/hermes', 'HERMES_UID=10500', 'HERMES_GID=10500'],
          Labels: {}
        },
        HostConfig: { NetworkMode: 'bridge' },
        Mounts: [{ Type: 'volume', Name: 'custom-hermes-home', Source: '/var/lib/docker/volumes/custom-hermes-home/_data', Destination: '/var/lib/hermes', RW: true }]
      }],
      managed: [
        {
          Id: '9999999999999999999999999999999999999999999999999999999999999999',
          State: 'exited',
          ExitCode: 78,
          Labels: { 'com.hermes-p2p.managed': 'true', 'com.hermes-p2p.instance': 'custom', 'com.hermes-p2p.role': 'keyholder' }
        }
      ],
      imageDigests: { [imgId]: hermesDigest },
      sockUidGid: '10500:10500',
      dropUidGid: '10500:10500'
    }, null, 2))

    const rCustom = spawnSync('sh', [
      INSTALL_SH, '--mode', 'docker', '--instance', 'custom', '--container', 'custom-hermes',
      '--root', fakeRoot, '--image', 'hermes-p2p:ci', '--bootstrap', '127.0.0.1:49800', '--yes'
    ], { encoding: 'utf8', env })
    assert.equal(rCustom.status, 0, rCustom.stdout + rCustom.stderr)

    const customShim = path.join(fakeRoot, 'usr', 'local', 'bin', 'hermes-p2p')
    const bkCustom = path.join(tmp, 'custom-bk.tar')
    assert.equal(spawnSync(customShim, ['--instance', 'custom', 'list', '--json'], { encoding: 'utf8', env }).status, 0)
    assert.equal(spawnSync(customShim, ['--instance', 'custom', 'backup', bkCustom, '--json'], { encoding: 'utf8', env }).status, 0)
    assert.equal(spawnSync(customShim, ['--instance', 'custom', 'restore', bkCustom, '--force', '--json'], { encoding: 'utf8', env }).status, 0)
    assert.equal(spawnSync(customShim, ['--instance', 'custom', 'doctor', '--json', '--no-net'], { encoding: 'utf8', env }).status, 0)

    const customCalls = fs.readFileSync(logFile, 'utf8').trim().split('\n').filter(Boolean).map(l => JSON.parse(l))
    const customStateMounts = extractRunStateMounts(customCalls)
    assert.ok(customStateMounts.length >= 5, `expected state mounts across install + shim commands, got ${customStateMounts.length}`)
    for (const m of customStateMounts) {
      assert.equal(m.source, 'hermes-p2p-custom-state', `mismatched state volume: ${JSON.stringify(m.argv)}`)
      assert.equal(m.nocopy, true, `state mount missing volume-nocopy: ${JSON.stringify(m.argv)}`)
    }
    const customStateAfter = JSON.parse(fs.readFileSync(stateFile, 'utf8'))
    assert.deepEqual(
      Object.keys(customStateAfter.volumes).sort(),
      ['hermes-p2p-custom-ipc', 'hermes-p2p-custom-relay', 'hermes-p2p-custom-state']
    )
    assert.deepEqual(
      { uid: customStateAfter.volumes['hermes-p2p-custom-state'].uid, gid: customStateAfter.volumes['hermes-p2p-custom-state'].gid, mode: customStateAfter.volumes['hermes-p2p-custom-state'].mode },
      { uid: 10500, gid: 10500, mode: 0o700 }
    )
    assert.deepEqual(
      { uid: customStateAfter.volumes['hermes-p2p-custom-ipc'].uid, gid: customStateAfter.volumes['hermes-p2p-custom-ipc'].gid, mode: customStateAfter.volumes['hermes-p2p-custom-ipc'].mode },
      { uid: 10500, gid: 10500, mode: 0o700 }
    )

    // 4. Negative proof that this fake-docker harness WOULD HAVE CAUGHT the bug:
    //    (a) Omitting volume-nocopy on an empty chowned volume with root-owned image /p2p-state resets uid to 0 -> fails identically to CI!
    const fakeDockerBin = path.join(stubBin, 'docker')
    fs.writeFileSync(stateFile, JSON.stringify({
      imageDirs: { '/p2p-state': { uid: 0, gid: 0, mode: 0o755 } },
      containers: [],
      volumes: { 'hermes-p2p-neg-state': { uid: 10000, gid: 10000, mode: 0o700, empty: true } }
    }, null, 2))
    const rBugOld = spawnSync(fakeDockerBin, [
      'run', '--rm', '--user', '10000:10000', '-v', 'hermes-p2p-neg-state:/p2p-state',
      '--entrypoint', '/usr/local/bin/node', 'hermes-p2p:ci', '/opt/hermes-p2p/src/cli.mjs', '--state', '/p2p-state', 'key'
    ], { encoding: 'utf8', env })
    assert.equal(rBugOld.status, 1)
    assert.match(rBugOld.stderr, /\/p2p-state has unexpected owner uid 0 \(expected 10000\)/)

    //    (b) Omitting volume-nocopy on an empty chowned custom-UID (10500) volume with 10000-owned image /p2p-state resets uid to 10000!
    fs.writeFileSync(stateFile, JSON.stringify({
      imageDirs: { '/p2p-state': { uid: 10000, gid: 10000, mode: 0o700 } },
      containers: [],
      volumes: { 'hermes-p2p-neg-state': { uid: 10500, gid: 10500, mode: 0o700, empty: true } }
    }, null, 2))
    const rBugCustom = spawnSync(fakeDockerBin, [
      'run', '--rm', '--user', '10500:10500', '-v', 'hermes-p2p-neg-state:/p2p-state',
      '--entrypoint', '/usr/local/bin/node', 'hermes-p2p:ci', '/opt/hermes-p2p/src/cli.mjs', '--state', '/p2p-state', 'key'
    ], { encoding: 'utf8', env })
    assert.equal(rBugCustom.status, 1)
    assert.match(rBugCustom.stderr, /\/p2p-state has unexpected owner uid 10000 \(expected 10500\)/)

    //    (c) Mounting a mismatched volume name auto-creates a fresh root-owned volume -> fails with uid 0!
    const rBugMismatch = spawnSync(fakeDockerBin, [
      'run', '--rm', '--user', '10500:10500',
      '--mount', 'type=volume,source=wrong-state-vol,target=/p2p-state,volume-nocopy',
      '--entrypoint', '/usr/local/bin/node', 'hermes-p2p:ci', '/opt/hermes-p2p/src/cli.mjs', '--state', '/p2p-state', 'key'
    ], { encoding: 'utf8', env })
    assert.equal(rBugMismatch.status, 1)
    assert.match(rBugMismatch.stderr, /\/p2p-state has unexpected owner uid 0 \(expected 10500\)/)
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})
