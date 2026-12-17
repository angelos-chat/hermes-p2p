// Relay-local TCP port forwarding for localhost dev servers (additive v1 extension).
// Never contacts the ticketer for mints or proxies through the Hermes API;
// authorization is paired peer admission + host policy + non-overridable hard denylist.

import net from 'node:net'

export const FORWARD_PATH_PREFIX = '/_hermes-p2p/v1/tcp'
export const FORWARD_POLICY_PATH = '/_hermes-p2p/v1/forward/policy'
export const FORWARD_UPGRADE_PROTOCOL = 'hermes-p2p-tcp'
export const FORWARD_MARKER_HEADER = 'X-Hermes-P2P-Forward'

// Single-line owner override defaults:
export const DEFAULT_FORWARD_ENABLED = true
export const DEFAULT_FORWARD_PORTS = '1313,3000-3299,4000-4999,5000-5199,5500-5599,6006,7860,8000-8099,8501,8888-8890'

export const FORWARD_MAX_PER_PEER_DEFAULT = 12
export const FORWARD_MAX_GLOBAL_DEFAULT = 64
export const FORWARD_CONNECT_TIMEOUT_DEFAULT_MS = 5000
export const FORWARD_IDLE_TIMEOUT_DEFAULT_MS = 15 * 60 * 1000

const PORT_RE = /^[1-9][0-9]{0,4}$/
const PORT_RANGE_RE = /^([1-9][0-9]{0,4})(?:-([1-9][0-9]{0,4}))?$/
const CTL_RE = /[\x00-\x1f\x7f]/

// Non-overridable static hard denylist (always wins over DEFAULT_FORWARD_PORTS and P2P_FORWARD_PORTS).
// Dynamic checks also block <1024, current ticketer api_port (503 unavailable when null), and own DHT port(s).
// X11 displays 6000-6009 exclude 6006 so Storybook (in DEFAULT_FORWARD_PORTS) works.
export const HARD_DENY_RANGES = Object.freeze([
  [1, 1023], [1080, 1080], [2375, 2376], [2379, 2380], [3306, 3306], [3389, 3389], [5432, 5432],
  [5900, 5909], [6000, 6005], [6007, 6009], [6379, 6379], [6443, 6443],
  [8642, 8646], [9119, 9120], [18434, 18434], // Hermes API/webhooks/key-proxy, dashboard/webapp, local runtime
  [9200, 9200], [9222, 9229], [9300, 9300], [10250, 10250], [11211, 11211], [11434, 11434], // ES, CDP/inspector, kubelet, Memcached, Ollama
  [27017, 27017], [49737, 49737] // MongoDB, HyperDHT default port
])

const STATUS_TEXT = {
  200: 'OK',
  400: 'Bad Request', 403: 'Forbidden', 405: 'Method Not Allowed', 426: 'Upgrade Required',
  429: 'Too Many Requests', 502: 'Bad Gateway', 503: 'Service Unavailable', 504: 'Gateway Timeout'
}
const FORWARD_101_RESPONSE =
  `HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: ${FORWARD_UPGRADE_PROTOCOL}\r\n${FORWARD_MARKER_HEADER}: 1\r\n\r\n`

function parseClampedInt (raw, fallback, min, max) {
  const safe = Math.min(max, Math.max(min, fallback))
  if (raw === undefined || raw === '') return safe
  const n = Number(raw)
  return Number.isFinite(n) && Math.floor(n) >= 1 ? Math.min(max, Math.max(min, Math.floor(n))) : safe
}

export function isForwardPath (pathname) {
  return pathname === FORWARD_PATH_PREFIX || pathname.startsWith(FORWARD_PATH_PREFIX + '/')
}

export function parseForwardPortPath (rawUrl) {
  if (typeof rawUrl !== 'string' || rawUrl.includes('?') || !rawUrl.startsWith(FORWARD_PATH_PREFIX + '/')) return null
  const portStr = rawUrl.slice(FORWARD_PATH_PREFIX.length + 1)
  if (!PORT_RE.test(portStr)) return null
  const port = Number(portStr)
  return port >= 1 && port <= 65535 ? port : null
}

export function parsePortList (raw) {
  if (typeof raw !== 'string' || raw.length === 0 || raw.length > 4096 || CTL_RE.test(raw)) {
    return { ok: false, error: 'invalid characters or length' }
  }
  const trimmed = raw.trim()
  if (!trimmed) return { ok: false, error: 'empty port list' }
  const parts = trimmed.split(',')
  if (parts.length > 256) return { ok: false, error: 'too many entries' }
  const ranges = []
  for (const part of parts) {
    const m = PORT_RANGE_RE.exec(part.trim())
    if (!m) return { ok: false, error: 'invalid port or range' }
    const lo = Number(m[1])
    const hi = m[2] !== undefined ? Number(m[2]) : lo
    if (lo < 1 || hi > 65535 || lo > hi) return { ok: false, error: 'port out of range' }
    ranges.push([lo, hi])
  }
  return { ok: true, ranges, spec: ranges.map(([lo, hi]) => (lo === hi ? `${lo}` : `${lo}-${hi}`)).join(',') }
}

const inRanges = (port, ranges) => ranges.some(([lo, hi]) => port >= lo && port <= hi)

export function isHardDeniedPort (port, { apiPort = null, ownPorts = null } = {}) {
  if (!Number.isInteger(port) || port < 1024 || port > 65535) return true
  if (apiPort !== null && apiPort !== undefined && port === apiPort) return true
  if (ownPorts) { for (const p of ownPorts) if (port === p) return true }
  return inRanges(port, HARD_DENY_RANGES)
}

export function resolveForwardConfig (env = process.env, { maxStreamsPerPeer = 32, warn = null } = {}) {
  const base = {
    maxPerPeer: parseClampedInt(env?.P2P_FORWARD_MAX_PER_PEER, FORWARD_MAX_PER_PEER_DEFAULT, 1, Math.max(1, maxStreamsPerPeer - 4)),
    maxGlobal: parseClampedInt(env?.P2P_FORWARD_MAX_GLOBAL, FORWARD_MAX_GLOBAL_DEFAULT, 1, 1024),
    connectTimeoutMs: parseClampedInt(env?.P2P_FORWARD_CONNECT_TIMEOUT_MS, FORWARD_CONNECT_TIMEOUT_DEFAULT_MS, 100, 30000),
    idleTimeoutMs: parseClampedInt(env?.P2P_FORWARD_IDLE_TIMEOUT_MS, FORWARD_IDLE_TIMEOUT_DEFAULT_MS, 100, 86400000)
  }
  let enabled = DEFAULT_FORWARD_ENABLED
  let configError = null
  const rawToggle = env?.P2P_FORWARD
  if (rawToggle !== undefined && rawToggle !== '') {
    const norm = String(rawToggle).trim().toLowerCase()
    if (norm === 'on' || norm === '1' || norm === 'true' || norm === 'yes') enabled = true
    else if (norm === 'off' || norm === '0' || norm === 'false' || norm === 'no') enabled = false
    else { enabled = false; configError = 'invalid P2P_FORWARD'; warn?.('invalid P2P_FORWARD value; dev-server forwarding disabled') }
  }
  if (!enabled) return { enabled: false, allowRanges: [], portsSpec: null, configError, ...base }

  const rawPorts = env?.P2P_FORWARD_PORTS
  const parsed = parsePortList((rawPorts === undefined || rawPorts === '') ? DEFAULT_FORWARD_PORTS : String(rawPorts))
  if (!parsed.ok) {
    warn?.(`invalid P2P_FORWARD_PORTS (${parsed.error}); dev-server forwarding disabled`)
    return { enabled: false, allowRanges: [], portsSpec: null, configError: 'invalid P2P_FORWARD_PORTS', ...base }
  }
  return { enabled: true, allowRanges: parsed.ranges, portsSpec: parsed.spec, configError: null, ...base }
}

export function checkForwardPolicy (cfg, port, { apiPort = null, ownPorts = null } = {}) {
  if (!cfg || !cfg.enabled) return { ok: false, status: 403, code: 'disabled' }
  if (apiPort === null || apiPort === undefined) return { ok: false, status: 503, code: 'unavailable' }
  if (isHardDeniedPort(port, { apiPort, ownPorts }) || !inRanges(port, cfg.allowRanges)) {
    return { ok: false, status: 403, code: 'port_not_allowed' }
  }
  return { ok: true }
}

export function formatForwardJsonResponse (status, bodyObj, extraHeaders = null) {
  const body = JSON.stringify(bodyObj) + '\n'
  let head =
    `HTTP/1.1 ${status} ${STATUS_TEXT[status] || 'Error'}\r\n` +
    `${FORWARD_MARKER_HEADER}: 1\r\nContent-Type: application/json; charset=utf-8\r\n` +
    `Cache-Control: no-store\r\nContent-Length: ${Buffer.byteLength(body)}\r\nConnection: close\r\n`
  if (extraHeaders) for (const [k, v] of Object.entries(extraHeaders)) head += `${k}: ${v}\r\n`
  return head + '\r\n' + body
}
export const formatForwardErrorResponse = (status, code, extraHeaders = null) =>
  formatForwardJsonResponse(status, { code }, extraHeaders)

function connectSingleLoopback (host, family, port, timeoutMs, setCancel) {
  return new Promise(resolve => {
    let done = false
    const sock = net.connect({ host, port, family, autoSelectFamily: false, allowHalfOpen: true })
    const earlyErr = () => { try { sock.destroy() } catch {} }
    const finish = (res) => {
      if (done) return
      done = true
      clearTimeout(timer)
      setCancel(null)
      sock.removeListener('connect', onConnect)
      sock.removeListener('error', onError)
      sock.removeListener('close', onClose)
      if (res.ok) {
        sock.on('error', earlyErr)
        res.detachEarlyError = () => sock.removeListener('error', earlyErr)
      } else {
        sock.on('error', () => {})
        try { sock.destroy() } catch {}
      }
      resolve(res)
    }
    const onConnect = () => { try { sock.pause() } catch {}; finish({ ok: true, socket: sock }) }
    const onError = (err) => finish({ ok: false, errCode: err?.code || 'ECONNREFUSED' })
    const onClose = () => finish({ ok: false, errCode: 'ECONNREFUSED' })

    setCancel(() => finish({ ok: false, aborted: true }))
    const timer = setTimeout(() => finish({ ok: false, timedOut: true }), Math.max(1, timeoutMs))
    timer.unref?.()
    sock.once('connect', onConnect)
    sock.once('error', onError)
    sock.once('close', onClose)
  })
}

// Connect to literal 127.0.0.1:<port>, falling back once to literal ::1:<port> on ECONNREFUSED.
// Never performs DNS lookup and never feeds the Hermes gateway loopback watchdog.
export async function connectLoopback (port, { timeoutMs = FORWARD_CONNECT_TIMEOUT_DEFAULT_MS, onCancel = null } = {}) {
  const deadline = Date.now() + Math.max(1, timeoutMs)
  let aborted = false
  let activeCancel = null
  const setCancel = (fn) => { activeCancel = fn }
  onCancel?.(() => { aborted = true; const fn = activeCancel; activeCancel = null; fn?.() })

  const v4 = await connectSingleLoopback('127.0.0.1', 4, port, deadline - Date.now(), setCancel)
  if (v4.ok || v4.aborted || aborted) {
    if (v4.ok && aborted) { try { v4.socket.destroy() } catch {}; return { ok: false, aborted: true } }
    return v4
  }
  if (v4.timedOut) return { ok: false, status: 504, code: 'connect_timeout' }
  if (v4.errCode !== 'ECONNREFUSED') return { ok: false, status: 502, code: 'connect_refused' }

  const rem = deadline - Date.now()
  if (rem <= 0) return { ok: false, status: 504, code: 'connect_timeout' }
  const v6 = await connectSingleLoopback('::1', 6, port, rem, setCancel)
  if (v6.ok || v6.aborted || aborted) {
    if (v6.ok && aborted) { try { v6.socket.destroy() } catch {}; return { ok: false, aborted: true } }
    return v6
  }
  return v6.timedOut ? { ok: false, status: 504, code: 'connect_timeout' } : { ok: false, status: 502, code: 'connect_refused' }
}

const hasConnUpgrade = (rawConn) => rawConn !== undefined &&
  (Array.isArray(rawConn) ? rawConn.join(',') : String(rawConn)).split(',').some(p => p.trim().toLowerCase() === 'upgrade')

export function createForwardRegistry ({
  config, isPeerAllowed, isShuttingDown, getApiPort, getOwnPorts, onStatusChange,
  pumpBidirectional, detachSrvSockForClose, abortStreamSym, stopReqForwardSym, connClosingSym, upgradedSym,
  connectFn = connectLoopback
}) {
  const byPeer = new Map()
  const all = new Set()

  function sendUpgradeJsonError (socket, status, code, extraHeaders = null) {
    if (!socket) return
    socket[connClosingSym] = true
    socket[stopReqForwardSym]?.()
    socket.removeAllListeners('data')
    socket.on('data', () => {})
    try { socket.resume() } catch {}
    if (socket.destroyed || !socket.writable) { try { socket.destroy() } catch {}; return }
    try {
      socket.end(formatForwardErrorResponse(status, code, extraHeaders), () => { try { socket.destroy() } catch {} })
      setTimeout(() => { try { socket.destroy() } catch {} }, 500).unref?.()
    } catch { try { socket.destroy() } catch {} }
  }

  function sendHttpJson (req, res, srvSock, decInFlight, status, bodyObj, extraHeaders = null) {
    if (srvSock) { srvSock[connClosingSym] = true; srvSock[stopReqForwardSym]?.() }
    if (res.destroyed || res.writableEnded) { decInFlight(); return }
    if (!res.headersSent && req && !req.complete && srvSock && !srvSock.destroyed && srvSock.writable) {
      try {
        detachSrvSockForClose(req, res, srvSock)
        decInFlight()
        srvSock.end(formatForwardJsonResponse(status, bodyObj, extraHeaders))
        return
      } catch { decInFlight(); try { srvSock.destroy() } catch {}; return }
    }
    const body = JSON.stringify(bodyObj) + '\n'
    try {
      if (!res.headersSent) {
        const lowerExtra = {}
        if (extraHeaders) for (const [k, v] of Object.entries(extraHeaders)) lowerExtra[k.toLowerCase()] = v
        res.writeHead(status, {
          [FORWARD_MARKER_HEADER.toLowerCase()]: '1', 'content-type': 'application/json; charset=utf-8',
          'cache-control': 'no-store', 'content-length': Buffer.byteLength(body), connection: 'close',
          ...lowerExtra
        })
      }
      res.end(body)
    } catch { try { res.destroy() } catch {} } finally { decInFlight() }
  }

  function handleNonUpgradeRequest (req, res, srvSock, peerHex, decInFlight) {
    const status = (!peerHex || !isPeerAllowed(peerHex)) ? 403 : (isShuttingDown() ? 503 : 426)
    const code = status === 403 ? 'forbidden' : (status === 503 ? 'unavailable' : 'upgrade_required')
    const extra = status === 426 ? { Upgrade: FORWARD_UPGRADE_PROTOCOL } : null
    sendHttpJson(req, res, srvSock, decInFlight, status, { code }, extra)
  }

  function handlePolicyRequest (req, res, srvSock, peerHex, decInFlight, hdrStatus = 0) {
    if (!peerHex || !isPeerAllowed(peerHex)) return sendHttpJson(req, res, srvSock, decInFlight, 403, { code: 'forbidden' })
    if (isShuttingDown()) return sendHttpJson(req, res, srvSock, decInFlight, 503, { code: 'unavailable' })
    const hdrs = req.headers || {}
    if (hdrStatus === 403 || 'origin' in hdrs || 'sec-fetch-site' in hdrs || 'upgrade' in hdrs) {
      return sendHttpJson(req, res, srvSock, decInFlight, 403, { code: 'forbidden' })
    }
    if (hdrStatus === 400) return sendHttpJson(req, res, srvSock, decInFlight, 400, { code: 'bad_request' })
    if ((req.method || '').toUpperCase() !== 'GET') {
      return sendHttpJson(req, res, srvSock, decInFlight, 405, { code: 'method_not_allowed' }, { Allow: 'GET' })
    }
    const clRaw = hdrs['content-length']
    if (
      req.url !== FORWARD_POLICY_PATH ||
      'transfer-encoding' in hdrs ||
      (clRaw !== undefined && (Array.isArray(clRaw) || !/^0+$/.test(String(clRaw).trim())))
    ) {
      return sendHttpJson(req, res, srvSock, decInFlight, 400, { code: 'bad_request' })
    }
    return sendHttpJson(req, res, srvSock, decInFlight, 200, {
      enabled: Boolean(config?.enabled),
      allow_ranges: config?.enabled ? config.allowRanges : [],
      ports_spec: config?.enabled ? config.portsSpec : null,
      hard_deny_ranges: HARD_DENY_RANGES
    })
  }

  async function handleUpgrade (req, socket, head, peerHex, cancelSet, rawUrl) {
    if (!socket || socket.destroyed || !socket.writable) return
    if (!peerHex || !isPeerAllowed(peerHex)) return sendUpgradeJsonError(socket, 403, 'forbidden')
    if (isShuttingDown()) return sendUpgradeJsonError(socket, 503, 'unavailable')
    if (rawUrl?.split('?', 1)[0] === FORWARD_POLICY_PATH) return sendUpgradeJsonError(socket, 403, 'forbidden')
    if ((req.method || '').toUpperCase() !== 'GET') return sendUpgradeJsonError(socket, 405, 'method_not_allowed', { Allow: 'GET' })
    if (!hasConnUpgrade(req.headers?.connection)) return sendUpgradeJsonError(socket, 426, 'upgrade_required', { Upgrade: FORWARD_UPGRADE_PROTOCOL })
    if (
      String(req.headers?.upgrade || '').trim().toLowerCase() !== FORWARD_UPGRADE_PROTOCOL ||
      'content-length' in (req.headers || {}) || 'transfer-encoding' in (req.headers || {})
    ) return sendUpgradeJsonError(socket, 400, 'bad_request')
    const port = parseForwardPortPath(rawUrl)
    // Request-smuggling guard: reject malformed port/path or any bytes pipelined after upgrade head before 101.
    if (port === null || (head && head.length > 0) || (socket.readableLength || 0) > 0) {
      return sendUpgradeJsonError(socket, 400, 'bad_request')
    }

    const policyRes = checkForwardPolicy(config, port, { apiPort: getApiPort(), ownPorts: getOwnPorts?.() })
    if (!policyRes.ok) return sendUpgradeJsonError(socket, policyRes.status, policyRes.code)

    const existingPeer = byPeer.get(peerHex)
    if ((existingPeer && existingPeer.size >= config.maxPerPeer) || all.size >= config.maxGlobal) {
      return sendUpgradeJsonError(socket, 429, 'busy')
    }

    let settled = false
    let tracked = false
    let upgraded = false
    let smuggled = false
    let pump = null
    let up = null
    let cancelConnect = null
    let idleTimer = null

    const clearIdle = () => { if (idleTimer) { clearTimeout(idleTimer); idleTimer = null } }
    const detachPre = () => {
      socket.removeListener('data', onPreUpgradeData)
      socket.removeListener('error', onEarlyGone)
      socket.removeListener('close', onEarlyGone)
    }
    const finalize = () => {
      clearIdle()
      detachPre()
      if (up) up.removeListener('data', touchIdle)
      socket.removeListener('data', touchIdle)
      if (cancelSet) cancelSet.delete(abort)
      if (tracked) {
        tracked = false
        all.delete(entry)
        const set = byPeer.get(peerHex)
        if (set && set.delete(entry) && set.size === 0) byPeer.delete(peerHex)
        onStatusChange()
      }
    }
    const teardown = ({ destroySocket = false, abortStream = false, err = null } = {}) => {
      if (settled) return
      settled = true
      if (cancelConnect) { const fn = cancelConnect; cancelConnect = null; try { fn() } catch {} }
      finalize()
      if (err) {
        if (up) { try { up.destroy() } catch {}; up = null }
        sendUpgradeJsonError(socket, err[0], err[1], err[2] || null)
        return
      }
      if (pump) pump.abort()
      else {
        if (up) { try { up.destroy() } catch {}; up = null }
        if (destroySocket) try { socket.destroy() } catch {}
      }
      if (abortStream) try { socket[abortStreamSym]?.() } catch {}
    }
    const abort = () => teardown({ destroySocket: true, abortStream: true })
    const onEarlyGone = () => teardown()
    const rejectWith = (status, code, extra = null) => teardown({ err: [status, code, extra] })
    const onPreUpgradeData = (chunk) => {
      if (upgraded || settled || !chunk || chunk.length === 0) return
      smuggled = true
      rejectWith(400, 'bad_request')
    }
    const touchIdle = () => {
      if (settled) return
      clearIdle()
      idleTimer = setTimeout(() => { idleTimer = null; abort() }, config.idleTimeoutMs)
      idleTimer.unref?.()
    }

    // Reserve slot immediately so pending opens count toward per-peer and global caps.
    const entry = { peerHex, port, abort }
    let peerSet = byPeer.get(peerHex)
    if (!peerSet) byPeer.set(peerHex, (peerSet = new Set()))
    peerSet.add(entry)
    all.add(entry)
    tracked = true
    onStatusChange()

    if (cancelSet) cancelSet.add(abort)
    socket.on('error', onEarlyGone)
    socket.on('close', onEarlyGone)
    socket.on('data', onPreUpgradeData)

    let conn
    try {
      conn = await connectFn(port, { timeoutMs: config.connectTimeoutMs, onCancel: fn => { cancelConnect = fn } })
    } catch { conn = { ok: false, status: 502, code: 'connect_refused' } }
    cancelConnect = null

    if (settled || smuggled) {
      if (conn?.ok && conn.socket) try { conn.socket.destroy() } catch {}
      return
    }
    if (!conn?.ok) return conn?.aborted ? onEarlyGone() : rejectWith(conn?.status || 502, conn?.code || 'connect_refused')

    up = conn.socket
    if ((socket.readableLength || 0) > 0) return rejectWith(400, 'bad_request')
    if (!isPeerAllowed(peerHex)) return abort()
    if (isShuttingDown()) return rejectWith(503, 'unavailable')
    const recheck = checkForwardPolicy(config, port, { apiPort: getApiPort(), ownPorts: getOwnPorts?.() })
    if (!recheck.ok) return rejectWith(recheck.status, recheck.code)
    if (up.destroyed || !up.writable || socket.destroyed || !socket.writable) return rejectWith(502, 'connect_refused')

    try { socket.pause() } catch {}
    detachPre()
    upgraded = true
    socket[upgradedSym] = true
    try { socket.write(FORWARD_101_RESPONSE) } catch { return abort() }

    const onPumpSettled = () => { if (!settled) { settled = true; finalize() } }
    pump = pumpBidirectional(socket, up, { onDone: onPumpSettled, onAbort: onPumpSettled })
    conn.detachEarlyError?.()
    socket.on('data', touchIdle)
    up.on('data', touchIdle)
    touchIdle()
    onStatusChange()
    try { up.resume() } catch {}
    if (pump.canResumeA && !socket.readableEnded) try { socket.resume() } catch {}
  }

  function abortPort (port) {
    if (!Number.isInteger(port)) return 0
    let aborted = 0
    for (const entry of [...all]) {
      if (entry.port === port) { aborted++; try { entry.abort() } catch {} }
    }
    return aborted
  }

  function closeAll () {
    for (const entry of [...all]) try { entry.abort() } catch {}
    all.clear()
    byPeer.clear()
  }

  return {
    get count () { return all.size },
    peerCount (peerHex) { return byPeer.get(peerHex)?.size || 0 },
    handleNonUpgradeRequest,
    handlePolicyRequest,
    handleUpgrade,
    abortPort,
    closeAll
  }
}
