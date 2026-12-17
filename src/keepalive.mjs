// Relay-local keepalive endpoint (additive v1 extension; never touches ticketer or upstream).

export const KEEPALIVE_PATH = '/_hermes-p2p/v1/keepalive'
export const KEEPALIVE_LINE = 'ok\n'
export const KEEPALIVE_INTERVAL_MIN_MS = 100
export const KEEPALIVE_INTERVAL_MAX_MS = 60000
export const KEEPALIVE_INTERVAL_DEFAULT_MS = 15000

function parseClampedInt (raw, fallback, min, max) {
  const safe = Math.min(max, Math.max(min, fallback))
  if (raw === undefined || raw === '') return safe
  const n = Number(raw)
  return Number.isFinite(n) && Math.floor(n) >= 1 ? Math.min(max, Math.max(min, Math.floor(n))) : safe
}

export function resolveKeepaliveConfig (env = process.env, { halfCloseIdleMs = 30000, lingerCloseMs = 8000 } = {}) {
  const maxIntervalMs = Math.min(KEEPALIVE_INTERVAL_MAX_MS, Math.max(KEEPALIVE_INTERVAL_MIN_MS, halfCloseIdleMs - 1000))
  return {
    intervalMs: parseClampedInt(env?.P2P_KEEPALIVE_INTERVAL_MS, KEEPALIVE_INTERVAL_DEFAULT_MS, KEEPALIVE_INTERVAL_MIN_MS, maxIntervalMs),
    maxPerPeer: parseClampedInt(env?.P2P_KEEPALIVE_MAX_PER_PEER, 2, 1, 2),
    replaceLingerMs: Math.min(lingerCloseMs, 2000)
  }
}

export function createKeepaliveRegistry ({
  intervalMs, maxPerPeer, replaceLingerMs,
  isPeerAllowed, isShuttingDown, onStatusChange, sendHttpError,
  abortStreamSym, stopReqForwardSym, connClosingSym
}) {
  // Map<peerHex, Set<ka>> in FIFO insertion order so oldest keepalive is always first.
  const active = new Map()
  let total = 0

  function handleRequest (req, res, srvSock, peerHex, cancelSet, decInFlight) {
    const rejectWith = (code) => { sendHttpError(req, res, code, decInFlight); decInFlight() }
    if (!peerHex || isShuttingDown() || !isPeerAllowed(peerHex) || !srvSock || srvSock.destroyed || !srvSock.writable) {
      return rejectWith(isShuttingDown() ? 503 : 403)
    }
    if ((req.method || '').toUpperCase() !== 'GET') return rejectWith(405)
    const clRaw = req.headers['content-length']
    if ('transfer-encoding' in req.headers || (clRaw !== undefined && (Array.isArray(clRaw) || !/^0+$/.test(String(clRaw).trim())))) {
      return rejectWith(400)
    }

    const isWritable = () => !res.destroyed && !res.writableEnded && !srvSock.destroyed && srvSock.writable
    // Commit to Connection: close and stop forwarding further inbound bytes BEFORE
    // resuming or writing so pipelined requests on the same stream are discarded.
    srvSock[connClosingSym] = true
    srvSock[stopReqForwardSym]?.()
    req.resume()
    if (!isWritable()) { decInFlight(); return }

    const existing = active.get(peerHex)
    while (existing && existing.size >= maxPerPeer) {
      const oldest = existing.values().next().value
      if (!oldest) break
      oldest.replace()
    }

    let closed = false
    let tracked = false
    let intervalTimer = null
    let replaceTimer = null

    const untrack = () => {
      if (!tracked) return
      tracked = false
      const set = active.get(peerHex)
      if (set && set.delete(ka)) {
        total = Math.max(0, total - 1)
        if (set.size === 0) active.delete(peerHex)
        onStatusChange()
      }
    }

    const finalize = () => {
      if (intervalTimer) { clearInterval(intervalTimer); intervalTimer = null }
      if (replaceTimer) { clearTimeout(replaceTimer); replaceTimer = null }
      req.removeListener('aborted', abort)
      req.removeListener('error', abort)
      res.removeListener('error', abort)
      res.removeListener('close', onGone)
      srvSock.removeListener('close', onGone)
      if (cancelSet) cancelSet.delete(abort)
      decInFlight()
    }

    const close = (destroy) => {
      if (closed) {
        if (destroy) finalize()
        return
      }
      closed = true
      untrack()
      finalize()
      if (destroy) {
        try { if (!res.destroyed) res.destroy() } catch {}
        try { srvSock[abortStreamSym]?.() } catch {}
      }
    }
    const onGone = () => close(false)
    const abort = () => close(true)

    const replace = () => {
      if (closed) return
      closed = true
      if (intervalTimer) { clearInterval(intervalTimer); intervalTimer = null }
      untrack()
      decInFlight()
      // End gracefully with chunked EOF + Connection: close so live reusableSocket clients
      // do not get ECONNRESET and evict their cached SocketRoutes entry. Keep cancelSet
      // armed with a bounded fallback abort to tear down dead/zombie peers promptly.
      try {
        if (!res.destroyed && !res.writableEnded) res.end()
      } catch {
        finalize()
        try { srvSock[abortStreamSym]?.() } catch {}
        return
      }
      replaceTimer = setTimeout(() => {
        replaceTimer = null
        finalize()
        try { srvSock[abortStreamSym]?.() } catch {}
        onStatusChange()
      }, replaceLingerMs)
      if (replaceTimer.unref) replaceTimer.unref()
    }

    const ka = { replace, abort }
    let peerSet = active.get(peerHex)
    if (!peerSet) active.set(peerHex, (peerSet = new Set()))
    peerSet.add(ka)
    tracked = true
    total++

    if (cancelSet) cancelSet.add(abort)
    req.once('aborted', abort)
    req.once('error', abort)
    res.once('error', abort)
    res.once('close', onGone)
    srvSock.once('close', onGone)

    try {
      res.writeHead(200, { 'content-type': 'text/plain', 'cache-control': 'no-store', connection: 'close' })
      res.write(KEEPALIVE_LINE)
    } catch { abort(); return }

    onStatusChange()
    intervalTimer = setInterval(() => {
      if (closed || isShuttingDown() || !isPeerAllowed(peerHex) || !isWritable()) return abort()
      try { res.write(KEEPALIVE_LINE) } catch { abort() }
    }, intervalMs)
    if (intervalTimer.unref) intervalTimer.unref()
  }

  function closeAll () {
    for (const set of active.values()) for (const ka of [...set]) { try { ka.abort() } catch {} }
    active.clear()
    total = 0
  }

  return { get count () { return total }, handleRequest, closeAll }
}
