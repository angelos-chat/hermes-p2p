#!/usr/bin/env node
// One-shot active HyperDHT bootstrap probe using the pinned hyperdht library.
// Never reads server.seed, never announces an identity, never mints tickets, never writes state.
//
// Usage: node probe.mjs [--bootstrap host:port,...] [--timeout MS]

import dns from 'node:dns/promises'
import DHT from 'hyperdht'

const DEFAULT_BOOTSTRAP = [
  '88.99.3.86@node1.hyperdht.org:49737',
  '142.93.90.113@node2.hyperdht.org:49737',
  '138.68.147.8@node3.hyperdht.org:49737'
]

const IPV4_RE = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/
const HOST_RE = /^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$/

const args = process.argv.slice(2)
if (args.includes('-h') || args.includes('--help')) {
  console.log('Usage: node probe.mjs [--bootstrap host:port,...] [--timeout MS]')
  console.log('One-shot active HyperDHT bootstrap ping (exits 0 if >=1 node answers, 1 otherwise).')
  process.exit(0)
}
function argValue (name) {
  const i = args.indexOf(name)
  return i >= 0 && i + 1 < args.length ? args[i + 1] : null
}

function parseBootstrapSpec (spec) {
  if (!spec || /[\s\x00-\x1f\x7f]/.test(spec)) {
    throw new Error(`invalid bootstrap node: ${JSON.stringify(spec)}`)
  }
  const colon = spec.lastIndexOf(':')
  if (colon <= 0 || colon === spec.length - 1) {
    throw new Error(`bootstrap node must be host:port (got ${JSON.stringify(spec)})`)
  }
  const hostPart = spec.slice(0, colon)
  const portStr = spec.slice(colon + 1)
  if (!/^\d{1,5}$/.test(portStr)) {
    throw new Error(`invalid bootstrap port in ${JSON.stringify(spec)}`)
  }
  const port = Number(portStr)
  if (port < 1 || port > 65535) {
    throw new Error(`bootstrap port out of range in ${JSON.stringify(spec)}`)
  }
  if (hostPart.includes('@')) {
    const parts = hostPart.split('@')
    if (parts.length !== 2 || !IPV4_RE.test(parts[0]) || !HOST_RE.test(parts[1])) {
      throw new Error(`invalid ip@host bootstrap node: ${JSON.stringify(spec)}`)
    }
    return { spec, suggestedIp: parts[0], host: parts[1], port }
  }
  if (!IPV4_RE.test(hostPart) && !HOST_RE.test(hostPart)) {
    throw new Error(`invalid bootstrap host in ${JSON.stringify(spec)}`)
  }
  return { spec, suggestedIp: null, host: hostPart, port }
}

const rawBootstrap = argValue('--bootstrap') ?? process.env.HERMES_P2P_BOOTSTRAP ?? ''
const explicit = rawBootstrap.trim()
const timeoutRaw = argValue('--timeout')
const timeoutMs = timeoutRaw ? Number(timeoutRaw) : 2500
if (!Number.isFinite(timeoutMs) || timeoutMs < 100) {
  console.error(JSON.stringify({ ok: false, error: 'invalid --timeout value' }))
  process.exit(2)
}

let entries
try {
  if (/[\x00-\x1f\x7f]/.test(rawBootstrap)) throw new Error('control character in bootstrap list')
  if (explicit.length > 0) {
    const items = explicit.split(',').map(s => s.trim())
    if (items.some(s => !s)) throw new Error('empty entry in bootstrap list')
    entries = items.map(parseBootstrapSpec)
  } else {
    entries = DEFAULT_BOOTSTRAP.map(parseBootstrapSpec)
  }
} catch (e) {
  console.error(JSON.stringify({ ok: false, error: e.message }))
  process.exit(2)
}

async function lookupIpv4Bounded (host, remainingMs) {
  if (remainingMs <= 0) {
    throw Object.assign(new Error('dns timeout'), { code: 'dns timeout' })
  }
  let timer
  try {
    const looked = await Promise.race([
      dns.lookup(host, { family: 4 }),
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(Object.assign(new Error('dns timeout'), { code: 'dns timeout' })), remainingMs)
        if (timer.unref) timer.unref()
      })
    ])
    clearTimeout(timer)
    return looked.address
  } catch (e) {
    clearTimeout(timer)
    throw e
  }
}

async function pingIp (dht, ip, port, budgetMs) {
  if (budgetMs <= 0) {
    return { ok: false, rtt_ms: null, error: 'timeout' }
  }
  const t0 = Date.now()
  let timer
  try {
    const res = await Promise.race([
      dht.ping({ host: ip, port }, { retry: false }),
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error('timeout')), budgetMs)
        if (timer.unref) timer.unref()
      })
    ])
    clearTimeout(timer)
    if (!res || typeof res !== 'object') {
      return { ok: false, rtt_ms: null, error: 'invalid reply' }
    }
    return { ok: true, rtt_ms: typeof res.rtt === 'number' ? res.rtt : (Date.now() - t0), error: null }
  } catch (e) {
    clearTimeout(timer)
    return { ok: false, rtt_ms: null, error: e?.code || e?.message || 'timeout' }
  }
}

async function pingEntry (dht, entry) {
  const deadline = Date.now() + timeoutMs
  if (entry.suggestedIp) {
    const firstBudget = Math.max(100, Math.floor((deadline - Date.now()) * 0.6))
    const first = await pingIp(dht, entry.suggestedIp, entry.port, firstBudget)
    if (first.ok) {
      return { node: entry.spec, host: entry.suggestedIp, port: entry.port, ok: true, rtt_ms: first.rtt_ms }
    }
    const remDns = deadline - Date.now()
    if (remDns > 0) {
      try {
        const fbIp = await lookupIpv4Bounded(entry.host, remDns)
        if (fbIp && fbIp !== entry.suggestedIp) {
          const remPing = deadline - Date.now()
          if (remPing > 0) {
            const second = await pingIp(dht, fbIp, entry.port, remPing)
            return {
              node: entry.spec,
              host: fbIp,
              port: entry.port,
              ok: second.ok,
              rtt_ms: second.rtt_ms,
              ...(second.ok ? {} : { error: second.error })
            }
          }
        }
      } catch {}
    }
    return { node: entry.spec, host: entry.suggestedIp, port: entry.port, ok: false, rtt_ms: null, error: first.error }
  }
  let ip = entry.host
  if (!IPV4_RE.test(ip)) {
    try {
      ip = await lookupIpv4Bounded(entry.host, deadline - Date.now())
    } catch (e) {
      return { node: entry.spec, host: null, port: entry.port, ok: false, rtt_ms: null, error: e?.code || 'dns error' }
    }
  }
  const r = await pingIp(dht, ip, entry.port, deadline - Date.now())
  return {
    node: entry.spec,
    host: ip,
    port: entry.port,
    ok: r.ok,
    rtt_ms: r.rtt_ms,
    ...(r.ok ? {} : { error: r.error })
  }
}

const dht = new DHT({ bootstrap: [], port: 0, firewalled: true, ephemeral: true })
let nodes
try {
  await dht.bind()
  nodes = await Promise.all(entries.map(e => pingEntry(dht, e)))
} finally {
  try { await dht.destroy() } catch {}
}

const reachable = nodes.filter(n => n.ok).length
const total = nodes.length
const ok = reachable > 0
const verdict = ok
  ? `ok: ${reachable}/${total} bootstrap node(s) answered (note: holepunch/relay traffic also needs outbound UDP to arbitrary ports)`
  : `fail: 0/${total} bootstrap nodes answered (outbound UDP blocked?)`

console.log(JSON.stringify({ ok, reachable, total, verdict, nodes }, null, 2))
process.exit(ok ? 0 : 1)
