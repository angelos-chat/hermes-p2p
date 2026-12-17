import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { spawnSync } from 'node:child_process'
import { detectHermesHomeAncestor, isPathInsideDir } from '../src/state.mjs'

function isInsideAmbientOrDetectedHome (dirPath) {
  const abs = path.resolve(dirPath)
  if (detectHermesHomeAncestor(abs)) return true
  const ambientHome = process.env.HERMES_HOME
  if (ambientHome && path.isAbsolute(ambientHome) && isPathInsideDir(abs, ambientHome)) {
    return true
  }
  return false
}

// Resolve a temporary directory outside any detected or ambient Hermes home so
// disposable test fixtures never place state inside a real Hermes home even
// when a caller sets TMPDIR inside HERMES_HOME.
export function safeTestTmpRoot () {
  const candidates = [os.tmpdir(), '/tmp', '/var/tmp']
  for (const cand of candidates) {
    try {
      if (!cand || !fs.existsSync(cand)) continue
      fs.accessSync(cand, fs.constants.W_OK | fs.constants.X_OK)
      if (!isInsideAmbientOrDetectedHome(cand)) return cand
    } catch {}
  }
  throw new Error(`cannot find writable temp root outside HERMES_HOME=${process.env.HERMES_HOME || '(unset)'}`)
}

// Minimal explicit child environment (never spreads process.env, so host HERMES_HOME
// or other deployment variables can never leak into disposable test fixtures).
export function cleanTestEnv (extra = {}) {
  const tmpRoot = safeTestTmpRoot()
  const base = {
    PATH: process.env.PATH || '/usr/local/bin:/usr/bin:/bin',
    HOME: extra.HOME || tmpRoot,
    TMPDIR: extra.TMPDIR || tmpRoot,
    LANG: 'C.UTF-8'
  }
  for (const [k, v] of Object.entries(extra)) {
    if (v === undefined || v === null) {
      delete base[k]
    } else {
      base[k] = String(v)
    }
  }
  return base
}

export function mkTempDir (prefix) {
  const d = fs.mkdtempSync(path.join(safeTestTmpRoot(), prefix))
  fs.chmodSync(d, 0o700)
  return d
}

// Run a command with independent real PTY / pipe control for stdout and stderr
// (including exact TIOCSWINSZ columns on stderr PTY) via stdlib Python3.
export function runWithPty (cmd, args, {
  env = cleanTestEnv(),
  stdoutTty = false,
  stderrTty = false,
  rows = 40,
  cols = 100,
  timeoutMs = 15000
} = {}) {
  const py = fs.existsSync('/usr/bin/python3') ? '/usr/bin/python3' : 'python3'
  const helperPy = `
import fcntl, json, os, pty, select, struct, subprocess, sys, termios
cfg = json.loads(sys.argv[1])
def make_pair(is_tty):
    if is_tty:
        m, s = pty.openpty()
        attrs = termios.tcgetattr(s)
        attrs[1] &= ~termios.ONLCR
        termios.tcsetattr(s, termios.TCSANOW, attrs)
        fcntl.ioctl(s, termios.TIOCSWINSZ, struct.pack("HHHH", cfg["rows"], cfg["cols"], 0, 0))
        return m, s
    r, w = os.pipe()
    return r, w
om, os_ = make_pair(cfg["stdoutTty"])
em, es = make_pair(cfg["stderrTty"])
p = subprocess.Popen(
    [cfg["cmd"]] + cfg["args"],
    stdin=subprocess.DEVNULL,
    stdout=os_,
    stderr=es,
    close_fds=True,
    env=cfg["env"],
)
os.close(os_)
os.close(es)
out, err = bytearray(), bytearray()
fds = {om: out, em: err}
while fds:
    ready, _, _ = select.select(list(fds.keys()), [], [], 10.0)
    if not ready:
        break
    for fd in ready:
        try:
            chunk = os.read(fd, 8192)
        except OSError:
            chunk = b""
        if not chunk:
            os.close(fd)
            del fds[fd]
        else:
            fds[fd].extend(chunk)
for fd in list(fds.keys()):
    try:
        os.close(fd)
    except OSError:
        pass
p.wait(timeout=10)
sys.stdout.write(json.dumps({
    "status": p.returncode,
    "stdout": out.decode("utf-8", errors="replace"),
    "stderr": err.decode("utf-8", errors="replace"),
}))
`
  const payload = JSON.stringify({ cmd, args, env, stdoutTty, stderrTty, rows, cols })
  const r = spawnSync(py, ['-I', '-c', helperPy, payload], {
    encoding: 'utf8',
    timeout: timeoutMs
  })
  if (r.error || r.status !== 0) {
    throw new Error(`runWithPty helper failed (status=${r.status}, err=${r.error?.message}): ${r.stderr}`)
  }
  return JSON.parse(r.stdout)
}
