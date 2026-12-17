import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import net from 'node:net'
import path from 'node:path'
import { spawn, spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { cleanTestEnv, mkTempDir } from './helpers.mjs'

const HERE = path.dirname(fileURLToPath(import.meta.url))
const REPO = path.resolve(HERE, '..')
const RELAY_MJS = path.join(REPO, 'src', 'ticket-relay.mjs')

function sleep (ms) {
  return new Promise(r => setTimeout(r, ms))
}

async function waitFor (fn, timeoutMs = 5000, stepMs = 40) {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    const v = await fn()
    if (v) return v
    await sleep(stepMs)
  }
  return false
}

function makeFakeHermes (scriptPath, body) {
  fs.writeFileSync(scriptPath, `#!/usr/bin/env node\n${body}\n`, { mode: 0o700 })
  fs.chmodSync(scriptPath, 0o700)
}

function startProc (cmd, argv, env = {}) {
  const proc = spawn(cmd, argv, {
    env: cleanTestEnv(env),
    stdio: ['ignore', 'pipe', 'pipe']
  })
  let out = ''
  let err = ''
  proc.stdout.on('data', d => { out += String(d) })
  proc.stderr.on('data', d => { err += String(d) })
  return {
    proc,
    stdout: () => out,
    stderr: () => err,
    logs: () => out + '\n' + err,
    async stop () {
      if (proc.exitCode === null && proc.signalCode === null) {
        try { proc.kill('SIGTERM') } catch {}
        await waitFor(() => proc.exitCode !== null || proc.signalCode !== null, 2000, 20)
        if (proc.exitCode === null && proc.signalCode === null) {
          try { proc.kill('SIGKILL') } catch {}
        }
      }
    }
  }
}

test('ticket-relay rejects invalid --socket-mode values with exit 2', () => {
  const tmp = mkTempDir('p2p-relay-mode-')
  try {
    const sock = path.join(tmp, 'tickets.sock')
    for (const bad of ['0644', '0777', '0666', '600', '660', 'abc', '0700', '']) {
      const r = spawnSync(process.execPath, [RELAY_MJS, '--socket', sock, '--socket-mode', bad], {
        encoding: 'utf8',
        env: cleanTestEnv()
      })
      assert.equal(r.status, 2, `expected exit 2 for --socket-mode=${JSON.stringify(bad)}, got ${r.status}`)
      assert.match(r.stderr, /invalid --socket-mode/)
    }
    const rMissing = spawnSync(process.execPath, [RELAY_MJS, '--socket', sock, '--socket-mode'], {
      encoding: 'utf8',
      env: cleanTestEnv()
    })
    assert.equal(rMissing.status, 2)
    const rFlagNext = spawnSync(process.execPath, [RELAY_MJS, '--socket-mode', '--socket', sock], {
      encoding: 'utf8',
      env: cleanTestEnv()
    })
    assert.equal(rFlagNext.status, 2)
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})

test('ticket-relay supports default 0600, empty env fallback, explicit 0600, and 0660 socket modes', async () => {
  const tmp = mkTempDir('p2p-relay-ok-')
  try {
    const fakeHermes = path.join(tmp, 'fake-hermes.mjs')
    makeFakeHermes(fakeHermes, `
      process.stdout.write(JSON.stringify({ type: 'hello', protocol: 1, endpoint: { api_origin: 'http://127.0.0.1:19999' } }) + '\\n')
      process.stdin.resume()
    `)

    for (const [label, extraArgs, env, wantMode] of [
      ['default', [], {}, 0o600],
      ['empty-env', [], { HERMES_P2P_SOCKET_MODE: '' }, 0o600],
      ['explicit-0600', ['--socket-mode', '0600'], {}, 0o600],
      ['explicit-0660', ['--socket-mode', '0660'], {}, 0o660],
      ['env-0660', [], { HERMES_P2P_SOCKET_MODE: '0660' }, 0o660]
    ]) {
      const sock = path.join(tmp, `${label}.sock`)
      const relay = startProc(process.execPath, [RELAY_MJS, '--socket', sock, '--hermes-bin', fakeHermes, ...extraArgs], env)
      try {
        const ready = await waitFor(() => fs.existsSync(sock) && relay.stdout().includes('listening on'), 4000)
        assert.ok(ready, `${label}: relay failed to listen: ${relay.logs()}`)
        const st = fs.lstatSync(sock)
        assert.ok(st.isSocket(), `${label}: not a Unix socket`)
        assert.equal(st.mode & 0o777, wantMode, `${label}: expected mode ${wantMode.toString(8)}, got ${(st.mode & 0o777).toString(8)}`)
        assert.equal(st.mode & 0o007, 0, `${label}: world permissions must be 0`)
      } finally {
        await relay.stop()
      }
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})

test('ticket-relay refuses symlink socket dir and non-socket existing path', () => {
  const tmp = mkTempDir('p2p-relay-safe-')
  try {
    const realDir = path.join(tmp, 'real')
    const linkDir = path.join(tmp, 'link')
    fs.mkdirSync(realDir, { mode: 0o700 })
    fs.symlinkSync(realDir, linkDir)

    const rSym = spawnSync(process.execPath, [RELAY_MJS, '--socket', path.join(linkDir, 'tickets.sock')], {
      encoding: 'utf8',
      env: cleanTestEnv()
    })
    assert.equal(rSym.status, 1)
    assert.match(rSym.stderr, /must be a real directory/)

    const regPath = path.join(realDir, 'not-a-sock')
    fs.writeFileSync(regPath, 'hello')
    const rReg = spawnSync(process.execPath, [RELAY_MJS, '--socket', regPath], {
      encoding: 'utf8',
      env: cleanTestEnv()
    })
    assert.equal(rReg.status, 1)
    assert.match(rReg.stderr, /refusing to remove non-socket/)
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})

test('ticket-relay sanitizes child stderr to allow-listed diagnostic codes (D14)', async () => {
  const tmp = mkTempDir('p2p-relay-stderr-')
  try {
    const secretToken = 'SECRET_ENV_DUMP_9f8e7d6c5b4a'
    const ansiJunk = '\x1b[31mFAKE_LOG_INJECTION\nSECOND_LINE'
    const fakeHermes = path.join(tmp, 'fake-hermes.mjs')
    makeFakeHermes(fakeHermes, `
      process.stderr.write('unsafe_control_permissions: chmod go-w /secret/home ' + ${JSON.stringify(secretToken)} + '\\n')
      process.stderr.write(${JSON.stringify(ansiJunk)} + '\\n')
      process.exit(7)
    `)

    const sock = path.join(tmp, 'tickets.sock')
    const relay = startProc(process.execPath, [RELAY_MJS, '--socket', sock, '--hermes-bin', fakeHermes])
    try {
      const ready = await waitFor(() => fs.existsSync(sock) && relay.stdout().includes('listening on'), 4000)
      assert.ok(ready)

      await new Promise((resolve) => {
        const c = net.connect({ path: sock })
        c.on('close', resolve)
        c.on('error', resolve)
      })
      await waitFor(() => relay.stdout().includes('ticketer exited'), 3000)

      const logs = relay.logs()
      assert.ok(logs.includes('diagnostic: home_mode_unsafe'), `expected home_mode_unsafe in logs: ${logs}`)
      assert.ok(!logs.includes(secretToken), 'raw stderr secret must NEVER be logged')
      assert.ok(!logs.includes('FAKE_LOG_INJECTION'), 'raw stderr injection must NEVER be logged')
      assert.ok(!logs.includes('/secret/home'), 'raw stderr path must NEVER be logged')
    } finally {
      await relay.stop()
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})
