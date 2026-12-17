#!/usr/bin/env node
// Wrapper around scripts/check-route-drift.py (Python AST parser for upstream native_http.py).
//
// Usage:
//   node scripts/check-route-drift.mjs --upstream-file /path/to/native_http.py

import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'

const HERE = path.dirname(fileURLToPath(import.meta.url))
const REPO = path.resolve(HERE, '..')
const SERVER_MJS = path.join(REPO, 'src', 'server.mjs')
const PY_SCRIPT = path.join(HERE, 'check-route-drift.py')

function resolvePythonBin () {
  if (fs.existsSync('/usr/bin/python3')) return '/usr/bin/python3'
  return 'python3'
}

export function extractServerRoutes (serverSource) {
  const collectionBlock = /const\s+PROFILE_COLLECTION_ROUTES\s*=\s*\{([\s\S]*?)\n\}/.exec(serverSource)
  const wsBlock = /const\s+INTERACTIVE_WS_PATHS\s*=\s*new\s+Set\(\[([\s\S]*?)\]\)/.exec(serverSource)
  const skipBlock = /const\s+SKIP_JSON_BODY_INSPECT_PATHS\s*=\s*new\s+Set\(\[([\s\S]*?)\]\)/.exec(serverSource)

  const collectionMethods = {}
  if (collectionBlock) {
    const entryRe = /(?:['"]([^'"]+)['"]|([A-Za-z0-9_-]+))\s*:\s*new\s+Set\(\[([^\]]*)\]\)/g
    for (const m of collectionBlock[1].matchAll(entryRe)) {
      const key = m[1] || m[2]
      const methods = [...m[3].matchAll(/['"]([A-Za-z]+)['"]/g)].map(mm => mm[1].toUpperCase()).sort()
      collectionMethods[key] = [...new Set(methods)]
    }
  }
  const interactiveWs = []
  if (wsBlock) {
    for (const m of wsBlock[1].matchAll(/['"]([^'"]+)['"]/g)) interactiveWs.push(m[1])
  }
  const skipBodyInspect = []
  if (skipBlock) {
    for (const m of skipBlock[1].matchAll(/['"]([^'"]+)['"]/g)) skipBodyInspect.push(m[1])
  }
  return {
    collectionRoutes: Object.keys(collectionMethods).sort(),
    collectionMethods,
    interactiveWs: [...new Set(interactiveWs)].sort(),
    skipBodyInspect: [...new Set(skipBodyInspect)].sort()
  }
}

export function checkRouteDrift (upstreamSource, serverSource = null) {
  let tmpServer = null
  const argv = [PY_SCRIPT, '--upstream-stdin']
  try {
    if (serverSource !== null) {
      const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'p2p-drift-'))
      tmpServer = tmpDir
      const srvPath = path.join(tmpDir, 'server.mjs')
      fs.writeFileSync(srvPath, serverSource, 'utf8')
      argv.push('--server-file', srvPath)
    } else {
      argv.push('--server-file', SERVER_MJS)
    }
    const r = spawnSync(resolvePythonBin(), argv, {
      input: upstreamSource,
      encoding: 'utf8',
      timeout: 10000
    })
    if (r.error) throw r.error
    const out = String(r.stdout || '').trim()
    if (!out) {
      throw new Error(`check-route-drift.py produced no output (status=${r.status}): ${r.stderr || ''}`)
    }
    return JSON.parse(out)
  } finally {
    if (tmpServer) fs.rmSync(tmpServer, { recursive: true, force: true })
  }
}

const isEntrypoint = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))
if (isEntrypoint) {
  const idx = process.argv.indexOf('--upstream-file')
  if (idx < 0 || idx + 1 >= process.argv.length) {
    console.error('Usage: node scripts/check-route-drift.mjs --upstream-file /path/to/native_http.py')
    process.exit(2)
  }
  const upPath = process.argv[idx + 1]
  const res = checkRouteDrift(fs.readFileSync(upPath, 'utf8'))
  console.log(JSON.stringify(res, null, 2))
  process.exit(res.ok ? 0 : 1)
}
