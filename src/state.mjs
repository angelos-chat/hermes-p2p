// Safe filesystem, Ed25519 identity, invite v1 codec, flock-by-fd locking,
// state operations, and backup/restore primitives for hermes-p2p (D3, D4, D5, D12).
//
// Zero external dependencies (node stdlib only; never loads native addons).
// Never returns or logs server.seed, invite secret t, plaintext auth, or listener_seed.

import fs from 'node:fs'
import path from 'node:path'
import crypto from 'node:crypto'
import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'

const STATE_HERE = path.dirname(fileURLToPath(import.meta.url))
const STATE_REPO = path.resolve(STATE_HERE, '..')

export const DEFAULT_BOOTSTRAP = Object.freeze([
  '88.99.3.86@node1.hyperdht.org:49737',
  '142.93.90.113@node2.hyperdht.org:49737',
  '138.68.147.8@node3.hyperdht.org:49737'
])

export const STATUS_FRESH_SECS = 180.0
export const INVITE_PREFIX = 'hermes-p2p-v1:'
export const INVITE_HKDF_SALT = 'hermes-p2p-invite-v1'
export const INVITE_MAX_CODE_LEN = 4096
export const INVITE_DEFAULT_TTL_SECS = 600
export const INVITE_MAX_TTL_SECS = 86400
export const INVITE_MAX_PENDING = 16
export const INVITE_MAX_FILES = 256
export const INVITE_MAX_BOOTSTRAP = 8
export const INVITE_MAX_NAME_LEN = 64
export const EMPTY_SHA256 = crypto.createHash('sha256').update('').digest('hex')
export const INSTANCE_NAME_RE = /^[a-z0-9][a-z0-9-]{0,31}$/

const HEX32_LOWER_RE = /^[0-9a-f]{32}$/
const HEX32_ANY_RE = /^[0-9a-fA-F]{32}$/
const HEX64_LOWER_RE = /^[0-9a-f]{64}$/
const HEX64_ANY_RE = /^[0-9a-fA-F]{64}$/
const B64URL_NOPAD_RE = /^[A-Za-z0-9_-]+$/
const IPV4_RE = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/
const HOST_RE = /^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$/
const ASCII_PORT_RE = /^[0-9]{1,5}$/
const ASCII_DIGITS_RE = /^[0-9]+$/
const TTL_TOKEN_RE = /([0-9]+)([smhdSMHD])/g
const JSON_NUM_RE = /^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/
const JSON_INT_RE = /^-?(?:0|[1-9]\d*)$/
const ALLOW_REV_RE = /^#[ \t]*rev[ \t]+([0-9]+)[ \t]*$/
const FORBIDDEN_TEXT_CHAR_RE = /[\p{C}\p{Zl}\p{Zp}]|(?! )\p{Zs}/u

const UTF8_STRICT = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true })

// RFC 8410 Ed25519 PKCS#8 private key DER header (16 bytes) for a 32-byte raw seed.
const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex')
// RFC 8410 Ed25519 SPKI public key DER header (12 bytes).
const ED25519_SPKI_PREFIX_LEN = 12

const MAX_ALLOW_BYTES = 2 * 1024 * 1024
const MAX_STATUS_BYTES = 1024 * 1024
const MAX_RECORD_BYTES = 4096
const MAX_SEED_BYTES = 128

const O_NOFOLLOW = fs.constants.O_NOFOLLOW || 0
const O_NONBLOCK = fs.constants.O_NONBLOCK || 0
const O_CLOEXEC = fs.constants.O_CLOEXEC || 0

export class SafeFsError extends Error {
  constructor (message, code = 'SAFE_FS_ERROR') {
    super(message)
    this.name = 'SafeFsError'
    this.code = code
  }
}

export class LockError extends Error {
  constructor (message, code = 'LOCK_ERROR') {
    super(message)
    this.name = 'LockError'
    this.code = code
  }
}

export class UsageError extends Error {
  constructor (message, code = 'USAGE_ERROR') {
    super(message)
    this.name = 'UsageError'
    this.code = code
  }
}

export class InviteError extends Error {
  constructor (code, message) {
    super(message)
    this.name = 'InviteError'
    this.code = code
  }
}

// ---------- Ed25519 (node:crypto, cross-checked against RFC 8032 & DHT.keyPair) ----------

export function ed25519PublicKey (seedBuf) {
  if (!Buffer.isBuffer(seedBuf) && !(seedBuf instanceof Uint8Array)) {
    throw new TypeError('Ed25519 seed must be a Buffer/Uint8Array')
  }
  if (seedBuf.length !== 32) {
    throw new RangeError('Ed25519 seed must be 32 bytes')
  }
  const der = Buffer.concat([ED25519_PKCS8_PREFIX, Buffer.from(seedBuf)])
  try {
    const priv = crypto.createPrivateKey({ key: der, format: 'der', type: 'pkcs8' })
    const spki = crypto.createPublicKey(priv).export({ format: 'der', type: 'spki' })
    if (spki.length !== ED25519_SPKI_PREFIX_LEN + 32) {
      throw new Error('unexpected Ed25519 SPKI length')
    }
    return Buffer.from(spki.subarray(ED25519_SPKI_PREFIX_LEN))
  } finally {
    der.fill(0)
  }
}

// ---------- Strict text, JSON, bootstrap, TTL & invite codec (state format v1) ----------

export function decodeUtf8StrictNoBom (buf) {
  return UTF8_STRICT.decode(buf)
}

export function splitLfLines (text) {
  if (!text) return []
  const endsNl = text.endsWith('\n')
  const parts = text.split('\n')
  if (endsNl) parts.pop()
  const last = parts.length - 1
  return parts.map((p, i) => ((i < last || endsNl) && p.endsWith('\r') ? p.slice(0, -1) : p))
}

function hasLoneSurrogate (str) {
  for (let k = 0; k < str.length; k++) {
    const cu = str.charCodeAt(k)
    if (cu >= 0xd800 && cu <= 0xdbff) {
      if (k + 1 >= str.length) return true
      const next = str.charCodeAt(k + 1)
      if (next < 0xdc00 || next > 0xdfff) return true
      k++
    } else if (cu >= 0xdc00 && cu <= 0xdfff) {
      return true
    }
  }
  return false
}

function hasControlOrNonPrintable (str) {
  return hasLoneSurrogate(str) || FORBIDDEN_TEXT_CHAR_RE.test(str)
}

export function validateLabel (label) {
  if (typeof label !== 'string') {
    throw new UsageError('label must be a string')
  }
  if (hasControlOrNonPrintable(label)) {
    throw new UsageError('label must contain only printable non-control characters')
  }
  const cleaned = label.replace(/^ +| +$/g, '')
  if ([...cleaned].length > 128) {
    throw new UsageError('label is too long (max 128 characters)')
  }
  return cleaned
}

export function validateNameHint (name) {
  if (typeof name !== 'string') {
    throw new InviteError('bad_field', 'name hint must be a string')
  }
  if (hasControlOrNonPrintable(name)) {
    throw new InviteError('bad_field', 'name hint must contain only printable non-control characters')
  }
  const charLen = [...name].length
  if (charLen < 1 || charLen > INVITE_MAX_NAME_LEN || name.replace(/^ +| +$/g, '').length === 0) {
    throw new InviteError('bad_field', `name hint must be 1-${INVITE_MAX_NAME_LEN} non-empty characters`)
  }
  return name
}

export function sanitizeNameHint (raw) {
  if (!raw || typeof raw !== 'string') return null
  const kept = []
  for (const ch of raw) {
    if (!hasControlOrNonPrintable(ch)) kept.push(ch)
  }
  const cleaned = kept.join('').replace(/^ +| +$/g, '')
  if (!cleaned) return null
  return [...cleaned].slice(0, INVITE_MAX_NAME_LEN).join('')
}

export function parseBootstrapSpec (spec) {
  if (typeof spec !== 'string' || !spec || /[\s\x00-\x1f\x7f]/.test(spec)) {
    throw new UsageError(`invalid bootstrap entry: ${JSON.stringify(spec)}`)
  }
  const colon = spec.lastIndexOf(':')
  if (colon <= 0 || colon === spec.length - 1) {
    throw new UsageError(`bootstrap entry must be host:port (got ${JSON.stringify(spec)})`)
  }
  const hostPart = spec.slice(0, colon)
  const portStr = spec.slice(colon + 1)
  if (!ASCII_PORT_RE.test(portStr)) {
    throw new UsageError(`invalid bootstrap port in ${JSON.stringify(spec)}`)
  }
  const port = Number(portStr)
  if (port < 1 || port > 65535) {
    throw new UsageError(`bootstrap port out of range in ${JSON.stringify(spec)}`)
  }
  if (hostPart.includes('@')) {
    const parts = hostPart.split('@')
    if (parts.length !== 2 || !IPV4_RE.test(parts[0]) || !HOST_RE.test(parts[1])) {
      throw new UsageError(`invalid suggested-ip@host bootstrap entry: ${JSON.stringify(spec)}`)
    }
    return { spec, suggestedIp: parts[0], host: parts[1], port }
  }
  if (!IPV4_RE.test(hostPart) && !HOST_RE.test(hostPart)) {
    throw new UsageError(`invalid bootstrap host in ${JSON.stringify(spec)}`)
  }
  return { spec, suggestedIp: null, host: hostPart, port }
}

export function parseBootstrapList (raw) {
  if (raw && /[\x00-\x1f\x7f]/.test(raw)) {
    throw new UsageError('control character in bootstrap list')
  }
  const s = (raw || '').trim()
  if (!s) return [...DEFAULT_BOOTSTRAP]
  const items = s.split(',').map(p => p.trim())
  if (items.some(item => !item)) {
    throw new UsageError('empty entry in bootstrap list')
  }
  return items.map(item => parseBootstrapSpec(item).spec)
}

export function configSha (bootstrapList) {
  return crypto.createHash('sha256').update('bootstrap=' + bootstrapList.join(','), 'utf8').digest('hex')
}

export function parseTtlSecs (raw) {
  let secs
  if (typeof raw === 'number' && Number.isSafeInteger(raw)) {
    secs = raw
  } else if (typeof raw === 'string') {
    const s = raw.trim()
    if (!s) throw new UsageError('empty TTL')
    if (ASCII_DIGITS_RE.test(s)) {
      secs = Number(s)
    } else {
      let pos = 0
      secs = 0
      const mults = { s: 1, m: 60, h: 3600, d: 86400 }
      TTL_TOKEN_RE.lastIndex = 0
      let m
      while ((m = TTL_TOKEN_RE.exec(s)) !== null) {
        if (m.index !== pos) {
          throw new UsageError(`invalid TTL ${JSON.stringify(raw)} (examples: 10m, 1h, 90s, 24h)`)
        }
        secs += Number(m[1]) * mults[m[2].toLowerCase()]
        pos = TTL_TOKEN_RE.lastIndex
      }
      if (pos !== s.length || pos === 0) {
        throw new UsageError(`invalid TTL ${JSON.stringify(raw)} (examples: 10m, 1h, 90s, 24h)`)
      }
    }
  } else {
    throw new UsageError('invalid TTL type')
  }
  if (!Number.isSafeInteger(secs) || secs < 1 || secs > INVITE_MAX_TTL_SECS) {
    throw new UsageError(`TTL must be between 1s and 24h (${INVITE_MAX_TTL_SECS}s), got ${secs}s`)
  }
  return secs
}

export function b64urlEncodeNoPad (buf) {
  return Buffer.from(buf).toString('base64url')
}

export function b64urlDecodeNoPad (str, expectedLen = null) {
  if (typeof str !== 'string' || !str || !B64URL_NOPAD_RE.test(str)) {
    throw new Error('invalid base64url characters')
  }
  if (str.length % 4 === 1) {
    throw new Error('invalid base64url length')
  }
  const buf = Buffer.from(str, 'base64url')
  if (buf.toString('base64url') !== str) {
    throw new Error('non-canonical base64url encoding')
  }
  if (expectedLen !== null && buf.length !== expectedLen) {
    throw new Error(`expected ${expectedLen} decoded bytes, got ${buf.length}`)
  }
  return buf
}

export function parseStrictJson (text, strictIntKeys = null, bigIntKeys = null, outBadIntKeys = null) {
  let i = 0
  const n = text.length
  let dupKey = null
  const badIntKeys = outBadIntKeys || new Set()

  function skipWs () {
    while (i < n) {
      const c = text.charCodeAt(i)
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) i++
      else break
    }
  }

  function parseString () {
    if (text.charCodeAt(i) !== 0x22) throw new InviteError('bad_json', 'expected string')
    const start = i
    i++
    while (i < n) {
      const c = text.charCodeAt(i)
      if (c < 0x20) throw new InviteError('bad_json', 'unescaped control character in JSON string')
      if (c === 0x5c) {
        i++
        if (i >= n) throw new InviteError('bad_json', 'unterminated escape in JSON string')
        const esc = text[i]
        if (esc === 'u') {
          const hex = text.slice(i + 1, i + 5)
          if (!/^[0-9a-fA-F]{4}$/.test(hex)) throw new InviteError('bad_json', 'invalid unicode escape')
          i += 5
        } else if ('"\\/bfnrt'.includes(esc)) {
          i++
        } else {
          throw new InviteError('bad_json', 'invalid escape sequence')
        }
      } else if (c === 0x22) {
        i++
        let val
        try {
          val = JSON.parse(text.slice(start, i))
        } catch {
          throw new InviteError('bad_json', 'invalid JSON string')
        }
        if (hasLoneSurrogate(val)) {
          throw new InviteError('bad_json', 'lone surrogate in JSON string')
        }
        return val
      } else {
        i++
      }
    }
    throw new InviteError('bad_json', 'unterminated JSON string')
  }

  function parseNumber (intFieldKey, allowBigInt) {
    const slice = text.slice(i)
    const m = JSON_NUM_RE.exec(slice)
    if (!m) throw new InviteError('bad_json', 'invalid JSON number')
    const raw = m[0]
    i += raw.length
    const isIntLit = JSON_INT_RE.test(raw)
    if (allowBigInt && isIntLit) {
      const num = Number(raw)
      if (Number.isSafeInteger(num)) return num
      try {
        return BigInt(raw)
      } catch {
        throw new InviteError('bad_json', 'invalid integer literal')
      }
    }
    const val = Number(raw)
    if (!Number.isFinite(val)) throw new InviteError('bad_json', 'non-finite JSON number')
    if (intFieldKey !== null && !isIntLit) {
      badIntKeys.add(intFieldKey)
    }
    return val
  }

  function parseArray (depth) {
    if (depth > 32) throw new InviteError('bad_json', 'JSON nesting too deep')
    i++
    skipWs()
    const arr = []
    if (i < n && text[i] === ']') {
      i++
      return arr
    }
    while (true) {
      skipWs()
      arr.push(parseValue(depth + 1, null, false))
      skipWs()
      if (i >= n) throw new InviteError('bad_json', 'unterminated JSON array')
      if (text[i] === ']') {
        i++
        return arr
      }
      if (text[i] !== ',') throw new InviteError('bad_json', 'expected comma in JSON array')
      i++
    }
  }

  function parseObject (depth) {
    if (depth > 32) throw new InviteError('bad_json', 'JSON nesting too deep')
    i++
    skipWs()
    const obj = Object.create(null)
    const seen = new Set()
    if (i < n && text[i] === '}') {
      i++
      return obj
    }
    while (true) {
      skipWs()
      if (i >= n || text[i] !== '"') throw new InviteError('bad_json', 'expected object key string')
      const key = parseString()
      if (seen.has(key) && dupKey === null) dupKey = key
      seen.add(key)
      skipWs()
      if (i >= n || text[i] !== ':') throw new InviteError('bad_json', 'expected colon after object key')
      i++
      skipWs()
      const intFieldKey = (depth === 0 && strictIntKeys && strictIntKeys.has(key)) ? key : null
      const wantBigInt = Boolean(depth === 0 && bigIntKeys && bigIntKeys.has(key))
      obj[key] = parseValue(depth + 1, intFieldKey, wantBigInt)
      skipWs()
      if (i >= n) throw new InviteError('bad_json', 'unterminated JSON object')
      if (text[i] === '}') {
        i++
        return obj
      }
      if (text[i] !== ',') throw new InviteError('bad_json', 'expected comma in JSON object')
      i++
    }
  }

  function parseValue (depth, intFieldKey, allowBigInt) {
    if (i >= n) throw new InviteError('bad_json', 'unexpected end of JSON')
    const ch = text[i]
    if (ch === '{') return parseObject(depth)
    if (ch === '[') return parseArray(depth)
    if (ch === '"') return parseString()
    if (ch === 't' && text.startsWith('true', i)) { i += 4; return true }
    if (ch === 'f' && text.startsWith('false', i)) { i += 5; return false }
    if (ch === 'n' && text.startsWith('null', i)) { i += 4; return null }
    if (ch === '-' || (ch >= '0' && ch <= '9')) return parseNumber(intFieldKey, allowBigInt)
    throw new InviteError('bad_json', 'unexpected token in JSON')
  }

  skipWs()
  const val = parseValue(0, null, false)
  skipWs()
  if (i !== n) throw new InviteError('bad_json', 'trailing data after JSON value')
  if (dupKey !== null) throw new InviteError('duplicate_key', `duplicate JSON key: ${JSON.stringify(dupKey)}`)
  if (!outBadIntKeys && badIntKeys.size > 0) throw new InviteError('bad_field', 'expected integer literal')
  return val
}

export function deriveInviteMaterial (tBuf) {
  if (!Buffer.isBuffer(tBuf) && !(tBuf instanceof Uint8Array)) {
    throw new TypeError('invite secret t must be a Buffer/Uint8Array')
  }
  if (tBuf.length !== 32) {
    throw new RangeError('invite secret t must be 32 bytes')
  }
  const listenerSeed = Buffer.from(crypto.hkdfSync('sha256', tBuf, INVITE_HKDF_SALT, 'keypair', 32))
  const listenerPublicKey = ed25519PublicKey(listenerSeed)
  const auth = Buffer.from(crypto.hkdfSync('sha256', tBuf, INVITE_HKDF_SALT, 'auth', 32))
  const authSha256 = crypto.createHash('sha256').update(auth).digest('hex')
  const id = Buffer.from(crypto.hkdfSync('sha256', tBuf, INVITE_HKDF_SALT, 'id', 16)).toString('hex')
  return {
    listenerSeed,
    listenerSeedHex: listenerSeed.toString('hex'),
    listenerPublicKey,
    listenerPublicKeyHex: listenerPublicKey.toString('hex'),
    auth,
    authHex: auth.toString('hex'),
    authB64u: b64urlEncodeNoPad(auth),
    authSha256,
    id
  }
}

export function encodeInvite (serverPk, tBuf, expiresAt, { nameHint = null, bootstrap = null } = {}) {
  if (typeof serverPk !== 'string' || !HEX64_LOWER_RE.test(serverPk)) {
    throw new InviteError('bad_field', 'server public key must be 64 lowercase hex characters')
  }
  if (!Buffer.isBuffer(tBuf) && !(tBuf instanceof Uint8Array)) {
    throw new InviteError('bad_field', 'invite secret t must be bytes')
  }
  if (tBuf.length !== 32) {
    throw new InviteError('bad_field', 'invite secret t must be 32 bytes')
  }
  if (!Number.isSafeInteger(expiresAt) || expiresAt < 1) {
    throw new InviteError('bad_field', 'expiry must be a positive integer unix timestamp')
  }

  const payload = {
    v: 1,
    s: serverPk,
    t: b64urlEncodeNoPad(tBuf),
    e: expiresAt
  }
  if (nameHint !== null && nameHint !== undefined) {
    payload.n = validateNameHint(nameHint)
  }
  if (bootstrap !== null && bootstrap !== undefined) {
    if (!Array.isArray(bootstrap) || bootstrap.length < 1 || bootstrap.length > INVITE_MAX_BOOTSTRAP) {
      throw new InviteError('bad_field', `bootstrap must have 1-${INVITE_MAX_BOOTSTRAP} entries`)
    }
    payload.b = bootstrap.map(entry => {
      try {
        return parseBootstrapSpec(entry).spec
      } catch (e) {
        throw new InviteError('bad_field', e.message)
      }
    })
  }

  const payloadJson = JSON.stringify(payload)
  const body = b64urlEncodeNoPad(Buffer.from(payloadJson, 'utf8'))
  const chk = b64urlEncodeNoPad(crypto.createHash('sha256').update(INVITE_PREFIX + body, 'ascii').digest().subarray(0, 4))
  const code = `${INVITE_PREFIX}${body}.${chk}`
  if (code.length > INVITE_MAX_CODE_LEN) {
    throw new InviteError('too_long', `invite code exceeds ${INVITE_MAX_CODE_LEN} characters`)
  }
  return code
}

export function decodeInvite (rawCode) {
  if (typeof rawCode !== 'string') {
    throw new InviteError('bad_format', 'invite code must be a string')
  }
  for (let i = 0; i < rawCode.length; i++) {
    if (rawCode.charCodeAt(i) > 0x7f) {
      throw new InviteError('bad_encoding', 'invite code contains non-ASCII characters')
    }
  }
  if (rawCode.length > INVITE_MAX_CODE_LEN) {
    throw new InviteError('too_long', `invite code exceeds ${INVITE_MAX_CODE_LEN} characters`)
  }
  const cleaned = rawCode.replace(/[ \t\r\n\v\f]+/g, '')
  if (cleaned.length > INVITE_MAX_CODE_LEN) {
    throw new InviteError('too_long', `invite code exceeds ${INVITE_MAX_CODE_LEN} characters`)
  }
  if (!cleaned.startsWith(INVITE_PREFIX)) {
    throw new InviteError('bad_prefix', `invite code must start with ${INVITE_PREFIX}`)
  }

  const rest = cleaned.slice(INVITE_PREFIX.length)
  const dot = rest.lastIndexOf('.')
  if (dot <= 0) {
    throw new InviteError('bad_format', 'invite code is missing checksum separator')
  }
  const body = rest.slice(0, dot)
  const chk = rest.slice(dot + 1)
  if (chk.length !== 6 || !B64URL_NOPAD_RE.test(chk)) {
    throw new InviteError('bad_format', 'invite checksum must be 6 base64url characters')
  }

  const wantChk = b64urlEncodeNoPad(crypto.createHash('sha256').update(INVITE_PREFIX + body, 'ascii').digest().subarray(0, 4))
  const chkBuf = Buffer.from(chk, 'ascii')
  const wantBuf = Buffer.from(wantChk, 'ascii')
  if (chkBuf.length !== wantBuf.length || !crypto.timingSafeEqual(chkBuf, wantBuf)) {
    throw new InviteError('bad_checksum', 'invite checksum mismatch')
  }

  let rawBytes
  try {
    rawBytes = b64urlDecodeNoPad(body)
  } catch (e) {
    throw new InviteError('bad_encoding', `invalid base64url payload: ${e.message}`)
  }

  let jsonText
  try {
    jsonText = decodeUtf8StrictNoBom(rawBytes)
  } catch {
    throw new InviteError('bad_encoding', 'invite payload is not valid UTF-8')
  }

  const badIntKeys = new Set()
  const obj = parseStrictJson(jsonText, new Set(['v', 'e']), new Set(['v', 'e']), badIntKeys)
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
    throw new InviteError('bad_json', 'invite payload must be a JSON object')
  }
  if (
    !Object.prototype.hasOwnProperty.call(obj, 'v') ||
    badIntKeys.has('v') ||
    (typeof obj.v !== 'number' && typeof obj.v !== 'bigint') ||
    (typeof obj.v === 'number' && !Number.isSafeInteger(obj.v))
  ) {
    throw new InviteError('bad_field', 'missing or invalid invite version v')
  }
  if (obj.v !== 1) {
    throw new InviteError('unsupported_version', `unsupported invite version: ${String(obj.v)}`)
  }
  if (typeof obj.s !== 'string' || !HEX64_LOWER_RE.test(obj.s)) {
    throw new InviteError('bad_field', 'invalid server public key s')
  }
  if (typeof obj.t !== 'string' || obj.t.length !== 43) {
    throw new InviteError('bad_field', 'invalid invite secret t')
  }
  let tBuf
  try {
    tBuf = b64urlDecodeNoPad(obj.t, 32)
  } catch (e) {
    throw new InviteError('bad_field', `invalid invite secret t: ${e.message}`)
  }
  if (badIntKeys.has('e') || typeof obj.e !== 'number' || !Number.isSafeInteger(obj.e) || obj.e < 1) {
    throw new InviteError('bad_field', 'invalid expiry e')
  }

  let nVal = null
  if (Object.prototype.hasOwnProperty.call(obj, 'n')) {
    nVal = validateNameHint(obj.n)
  }
  let bVal = null
  if (Object.prototype.hasOwnProperty.call(obj, 'b')) {
    if (!Array.isArray(obj.b) || obj.b.length < 1 || obj.b.length > INVITE_MAX_BOOTSTRAP) {
      throw new InviteError('bad_field', `bootstrap b must have 1-${INVITE_MAX_BOOTSTRAP} entries`)
    }
    bVal = obj.b.map(entry => {
      try {
        return parseBootstrapSpec(entry).spec
      } catch (e) {
        throw new InviteError('bad_field', `invalid bootstrap entry: ${e.message}`)
      }
    })
  }

  const mat = deriveInviteMaterial(tBuf)
  return {
    v: 1,
    s: obj.s,
    t: tBuf,
    tB64u: obj.t,
    e: obj.e,
    n: nVal,
    b: bVal,
    ...mat
  }
}

// ---------- D5 Safe filesystem layer (trusted ancestry, O_NOFOLLOW, nlink, atomic writes) ----------

function currentUid () {
  return typeof process.geteuid === 'function' ? process.geteuid() : null
}

// Production guard (D5 / test hooks): test override env vars MUST be ignored whenever
// real euid === 0 or when running from an installed release directory.
export function isInstalledReleaseDir (baseDir = STATE_REPO) {
  let abs
  try {
    abs = fs.realpathSync(baseDir)
  } catch {
    abs = path.resolve(baseDir)
  }
  if (
    abs === '/opt/hermes-p2p' ||
    abs.startsWith('/opt/hermes-p2p/') ||
    abs.startsWith('/usr/local/') ||
    abs.startsWith('/usr/') ||
    /(?:^|\/)releases\/[^/]+(?:\/|$)/.test(abs)
  ) {
    return true
  }
  try {
    if (fs.existsSync(path.join(abs, 'node', 'bin', 'node'))) return true
  } catch {}
  return false
}

export function allowTestHooks ({ euid = currentUid(), baseDir = STATE_REPO } = {}) {
  if (euid === 0) return false
  if (isInstalledReleaseDir(baseDir)) return false
  return true
}

export function isRootUidAccount (username) {
  if (username === 'root') return true
  try {
    const passwd = fs.readFileSync('/etc/passwd', 'utf8')
    for (const line of passwd.split('\n')) {
      if (!line || line.startsWith('#')) continue
      const parts = line.split(':')
      if (parts.length >= 3 && parts[0] === username) {
        return parts[2] === '0'
      }
    }
  } catch {}
  return false
}

const HERMES_ANCESTOR_SKIP = new Set(['/', '/tmp', '/var', '/var/tmp', '/var/lib', '/etc', '/home', '/root', '/opt', '/usr'])

export function detectHermesHomeAncestor (stateDir) {
  const abs = normalizeLexicalAbsolute(stateDir)
  const parts = abs.split('/').filter(Boolean)
  let cur = ''
  for (const part of parts) {
    cur += '/' + part
    if (HERMES_ANCESTOR_SKIP.has(cur)) continue
    let st
    try {
      st = fs.lstatSync(cur)
    } catch {
      break
    }
    if (st.isSymbolicLink() || !st.isDirectory()) break
    try {
      const hasSock = (() => {
        try { const s = fs.lstatSync(path.join(cur, 'gateway.sock')); return !s.isSymbolicLink() && s.isSocket() } catch { return false }
      })()
      const hasPtr = (() => {
        try { const s = fs.lstatSync(path.join(cur, 'gateway.sock.path')); return !s.isSymbolicLink() && s.isFile() } catch { return false }
      })()
      const hasConfigAndEnv = (() => {
        try {
          const c = fs.lstatSync(path.join(cur, 'config.yaml'))
          const e = fs.lstatSync(path.join(cur, '.env'))
          return !c.isSymbolicLink() && c.isFile() && !e.isSymbolicLink() && e.isFile()
        } catch {
          return false
        }
      })()
      if (hasSock || hasPtr || hasConfigAndEnv) return cur
    } catch {}
  }
  return null
}

export function discoverForbiddenHomes ({ instanceCfg = null, configDir = null, env = process.env } = {}) {
  const homes = new Set()
  if (instanceCfg && instanceCfg.HERMES_HOME) homes.add(instanceCfg.HERMES_HOME)
  if (env && env.HERMES_HOME) homes.add(env.HERMES_HOME)
  if (env && env.HOME && path.isAbsolute(env.HOME)) {
    const normHome = path.resolve(env.HOME)
    if (normHome !== '/' && normHome !== '/tmp' && normHome !== '/var/tmp' && normHome !== '/nonexistent') {
      homes.add(path.join(normHome, '.hermes'))
    }
  }
  if (configDir) {
    try {
      for (const fname of fs.readdirSync(configDir).sort()) {
        if (!fname.endsWith('.env')) continue
        const inst = fname.slice(0, -4)
        if (!INSTANCE_NAME_RE.test(inst)) continue
        try {
          const cfg = readRootInstanceConfig(inst, { configDir, requireRootOwned: false })
          if (cfg.values.HERMES_HOME) homes.add(cfg.values.HERMES_HOME)
        } catch {}
      }
    } catch {}
  }
  return [...homes]
}

export function assertStateOutsideHomes (stateDir, forbiddenHomes = []) {
  const abs = normalizeLexicalAbsolute(stateDir)
  for (const h of (forbiddenHomes || [])) {
    if (!h) continue
    if (isPathInsideDir(abs, h) || isPathInsideDir(h, abs)) {
      throw new SafeFsError(`state directory ${abs} must not overlap Hermes home ${h}`, 'STATE_INSIDE_HOME')
    }
  }
  const detected = detectHermesHomeAncestor(abs)
  if (detected) {
    throw new SafeFsError(`state directory ${abs} resides inside detected Hermes home ${detected}`, 'STATE_INSIDE_HOME')
  }
  return abs
}

function normalizeLexicalAbsolute (p) {
  if (typeof p !== 'string' || !p || p.includes('\0') || p.includes('\n') || p.includes('\r')) {
    throw new SafeFsError('path is empty or contains invalid control characters', 'UNSAFE_PATH')
  }
  const abs = path.resolve(p)
  if (abs === '/') {
    throw new SafeFsError('state path must not be /', 'UNSAFE_PATH')
  }
  return abs
}

// Validate every existing ancestor of targetPath from '/' down to targetPath (inclusive if it exists).
// Each ancestor must be a real directory (not a symlink), owned by root or expectedUid,
// and not group- or world-writable (except root-owned sticky /tmp or /var/tmp).
export function validateTrustedAncestry (targetPath, { expectedUid = currentUid(), allowMissingLeaf = false, allowMissingAncestors = false } = {}) {
  const abs = normalizeLexicalAbsolute(targetPath)
  const parts = abs.split('/').filter(Boolean)

  // Check '/' itself
  const rootSt = fs.lstatSync('/')
  if (!rootSt.isDirectory() || rootSt.isSymbolicLink()) {
    throw new SafeFsError('filesystem root / is invalid', 'UNTRUSTED_ANCESTOR')
  }

  let cur = ''
  for (let idx = 0; idx < parts.length; idx++) {
    cur += '/' + parts[idx]
    const isLeaf = idx === parts.length - 1
    let st
    try {
      st = fs.lstatSync(cur)
    } catch (e) {
      if (e.code === 'ENOENT') {
        if (isLeaf && allowMissingLeaf) return { abs, leafExists: false }
        if (allowMissingAncestors) return { abs, leafExists: false }
        throw e
      }
      throw new SafeFsError(`cannot stat ancestor ${cur}: ${e.code || e.message}`, 'UNTRUSTED_ANCESTOR')
    }
    if (st.isSymbolicLink()) {
      throw new SafeFsError(`path component ${cur} must not be a symlink`, 'SYMLINK')
    }
    if (!st.isDirectory()) {
      throw new SafeFsError(`path component ${cur} is not a directory`, 'NOT_DIR')
    }
    if (expectedUid !== null && st.uid !== 0 && st.uid !== expectedUid) {
      throw new SafeFsError(`ancestor directory ${cur} has untrusted owner uid ${st.uid}`, 'UNTRUSTED_OWNER')
    }
    const mode = st.mode & 0o7777
    const isSystemStickyTmp = (cur === '/tmp' || cur === '/var/tmp') && st.uid === 0 && (mode & 0o1000) !== 0
    if ((mode & 0o022) !== 0 && !isSystemStickyTmp) {
      throw new SafeFsError(
        `ancestor directory ${cur} is group/world-writable (mode ${(mode & 0o777).toString(8).padStart(4, '0')})`,
        'UNTRUSTED_MODE'
      )
    }
  }
  return { abs, leafExists: true }
}

export function isPathInsideDir (childPath, parentDir) {
  if (!childPath || !parentDir) return false
  const normChild = path.resolve(childPath)
  const normParent = path.resolve(parentDir)
  if (normChild === normParent) return true
  const rel = path.relative(normParent, normChild)
  if (rel && !rel.startsWith('..') && !path.isAbsolute(rel)) return true
  try {
    let rChild
    try {
      rChild = fs.realpathSync(normChild)
    } catch (e) {
      if (e.code === 'ENOENT') {
        rChild = path.join(fs.realpathSync(path.dirname(normChild)), path.basename(normChild))
      } else {
        throw e
      }
    }
    const rParent = fs.realpathSync(normParent)
    if (rChild === rParent) return true
    const rRel = path.relative(rParent, rChild)
    return Boolean(rRel && !rRel.startsWith('..') && !path.isAbsolute(rRel))
  } catch {
    return false
  }
}

function fsyncDirBestEffort (dirPath) {
  let dfd
  try {
    dfd = fs.openSync(dirPath, fs.constants.O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
    fs.fsyncSync(dfd)
  } catch {} finally {
    if (dfd !== undefined) {
      try { fs.closeSync(dfd) } catch {}
    }
  }
}

function readFdBounded (fd, maxBytes) {
  const chunks = []
  let total = 0
  const limit = maxBytes + 1
  const bufSize = Math.min(65536, limit)
  while (total < limit) {
    const want = Math.min(bufSize, limit - total)
    const buf = Buffer.allocUnsafe(want)
    const n = fs.readSync(fd, buf, 0, want, null)
    if (n === 0) break
    chunks.push(n === want ? buf : buf.subarray(0, n))
    total += n
  }
  const data = Buffer.concat(chunks, total)
  return { data, exceeded: total > maxBytes }
}

function writeAllSync (fd, buf) {
  let off = 0
  while (off < buf.length) {
    const n = fs.writeSync(fd, buf, off, buf.length - off)
    if (n <= 0) throw new Error('short write')
    off += n
  }
}

export function openRegularReadSafe (filePath, { label = path.basename(filePath), expectedUid = currentUid(), maxBytes = MAX_ALLOW_BYTES, maxNlink = 1 } = {}) {
  let lst
  try {
    lst = fs.lstatSync(filePath)
  } catch (e) {
    throw e
  }
  if (lst.isSymbolicLink()) {
    throw new SafeFsError(`${label} must not be a symlink`, 'SYMLINK')
  }
  if (!lst.isFile()) {
    throw new SafeFsError(`${label} is not a regular file`, 'NOT_REGULAR')
  }

  let fd
  try {
    fd = fs.openSync(filePath, fs.constants.O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
  } catch (e) {
    if (e.code === 'ELOOP') throw new SafeFsError(`${label} must not be a symlink`, 'SYMLINK')
    if (e.code === 'EISDIR' || e.code === 'ENXIO' || e.code === 'EOPNOTSUPP') {
      throw new SafeFsError(`${label} is not a regular file`, 'NOT_REGULAR')
    }
    throw e
  }
  try {
    const fst = fs.fstatSync(fd)
    if (!fst.isFile()) {
      throw new SafeFsError(`${label} is not a regular file`, 'NOT_REGULAR')
    }
    if (expectedUid !== null && fst.uid !== expectedUid) {
      throw new SafeFsError(`${label} has unexpected owner uid ${fst.uid} (expected ${expectedUid})`, 'BAD_OWNER')
    }
    if (fst.nlink > maxNlink) {
      throw new SafeFsError(`${label} is hard-linked (nlink=${fst.nlink}, max ${maxNlink})`, 'HARDLINK')
    }
    const { data, exceeded } = readFdBounded(fd, maxBytes)
    if (exceeded) {
      throw new SafeFsError(`${label} exceeds ${maxBytes} byte limit`, 'TOO_LARGE')
    }
    return { stat: fst, data }
  } finally {
    try { fs.closeSync(fd) } catch {}
  }
}

export function atomicWriteFileSafe (dirPath, filename, contentBuf, { expectedUid = currentUid(), mode = 0o600, prefix = null, maxExistingNlink = 1 } = {}) {
  const targetPath = path.join(dirPath, filename)
  try {
    const st = fs.lstatSync(targetPath)
    if (st.isSymbolicLink()) throw new SafeFsError(`${filename} must not be a symlink`, 'SYMLINK')
    if (!st.isFile()) throw new SafeFsError(`${filename} must be a regular file`, 'NOT_REGULAR')
    if (expectedUid !== null && st.uid !== expectedUid) {
      throw new SafeFsError(`${filename} has unexpected owner uid ${st.uid}`, 'BAD_OWNER')
    }
    if (st.nlink > maxExistingNlink) {
      throw new SafeFsError(`${filename} is hard-linked (nlink=${st.nlink})`, 'HARDLINK')
    }
  } catch (e) {
    if (e.code !== 'ENOENT') throw e
  }

  const tmpPrefix = prefix || `.${filename}.tmp.`
  let tmpPath = null
  let fd
  for (let attempt = 0; attempt < 16; attempt++) {
    const cand = path.join(dirPath, `${tmpPrefix}${process.pid}.${crypto.randomBytes(6).toString('hex')}`)
    try {
      fd = fs.openSync(cand, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode)
      tmpPath = cand
      break
    } catch (e) {
      if (e.code === 'EEXIST') continue
      throw e
    }
  }
  if (fd === undefined || tmpPath === null) {
    throw new Error(`could not create temporary file for ${filename}`)
  }

  try {
    try {
      fs.fchmodSync(fd, mode)
      writeAllSync(fd, contentBuf)
      fs.fsyncSync(fd)
    } finally {
      fs.closeSync(fd)
    }
    try {
      const st2 = fs.lstatSync(targetPath)
      if (st2.isSymbolicLink()) throw new SafeFsError(`${filename} must not be a symlink`, 'SYMLINK')
      if (!st2.isFile()) throw new SafeFsError(`${filename} must be a regular file`, 'NOT_REGULAR')
      if (st2.nlink > maxExistingNlink) throw new SafeFsError(`${filename} is hard-linked (nlink=${st2.nlink})`, 'HARDLINK')
    } catch (e) {
      if (e.code !== 'ENOENT') throw e
    }
    fs.renameSync(tmpPath, targetPath)
    tmpPath = null
    fsyncDirBestEffort(dirPath)
  } finally {
    if (tmpPath) {
      try { fs.unlinkSync(tmpPath) } catch {}
    }
  }
}

export function ensureStateDir (stateDir, { expectedUid = currentUid(), forbiddenHomes = [] } = {}) {
  const { abs } = validateTrustedAncestry(stateDir, { expectedUid, allowMissingAncestors: true })
  assertStateOutsideHomes(abs, forbiddenHomes)

  // Create missing components safely (never following symlinks, final dir 0700)
  const parts = abs.split('/').filter(Boolean)
  let cur = ''
  let createdLeaf = false
  for (let i = 0; i < parts.length; i++) {
    cur += '/' + parts[i]
    const isLeaf = i === parts.length - 1
    let st = null
    try {
      st = fs.lstatSync(cur)
    } catch (e) {
      if (e.code !== 'ENOENT') throw e
    }
    if (st === null) {
      try {
        fs.mkdirSync(cur, { mode: isLeaf ? 0o700 : 0o755 })
        if (isLeaf) createdLeaf = true
      } catch (e) {
        if (e.code !== 'EEXIST') throw e
      }
      st = fs.lstatSync(cur)
      if (isLeaf && createdLeaf) {
        fs.chmodSync(cur, 0o700)
        fsyncDirBestEffort(path.dirname(cur))
      }
    }
    if (st.isSymbolicLink()) {
      throw new SafeFsError(`${cur} must be a real directory (not a symlink)`, 'SYMLINK')
    }
    if (!st.isDirectory()) {
      throw new SafeFsError(`${cur} is not a directory`, 'NOT_DIR')
    }
  }

  validateTrustedAncestry(abs, { expectedUid })
  const st = fs.lstatSync(abs)
  const mode = st.mode & 0o777
  if (expectedUid !== null && st.uid !== expectedUid) {
    throw new SafeFsError(`${abs} has unexpected owner uid ${st.uid} (expected ${expectedUid})`, 'BAD_OWNER')
  }
  if ((mode & 0o077) !== 0) {
    throw new SafeFsError(`${abs} has loose permissions (${mode.toString(8).padStart(4, '0')}); tighten it with: chmod 0700 ${abs}`, 'BAD_PERMS')
  }
  return abs
}

export function validateExistingStateDir (stateDir, { expectedUid = currentUid(), requireMode0700 = false, forbiddenHomes = [] } = {}) {
  const { abs } = validateTrustedAncestry(stateDir, { expectedUid })
  assertStateOutsideHomes(abs, forbiddenHomes)
  const st = fs.lstatSync(abs)
  if (st.isSymbolicLink()) throw new SafeFsError(`${abs} must not be a symlink`, 'SYMLINK')
  if (!st.isDirectory()) throw new SafeFsError(`${abs} is not a directory`, 'NOT_DIR')
  if (expectedUid !== null && st.uid !== expectedUid) {
    throw new SafeFsError(`${abs} has unexpected owner uid ${st.uid} (expected ${expectedUid})`, 'BAD_OWNER')
  }
  const mode = st.mode & 0o777
  if (requireMode0700 ? mode !== 0o700 : (mode & 0o077) !== 0) {
    throw new SafeFsError(
      `${abs} has loose permissions (${mode.toString(8).padStart(4, '0')}); tighten it with: chmod 0700 ${abs}`,
      'BAD_PERMS'
    )
  }
  return { abs, mode, stat: st }
}

// ---------- D4 Locking: flock(2) by inherited FD on .allow.lock ----------

export function acquireAllowLock (stateDir, { timeoutSec = 10, flockBin = undefined, expectedUid = currentUid(), forbiddenHomes = [] } = {}) {
  const resolvedFlockBin = flockBin !== undefined
    ? flockBin
    : (allowTestHooks() && process.env.HERMES_P2P_FLOCK_BIN ? process.env.HERMES_P2P_FLOCK_BIN : '/usr/bin/flock')
  const { abs } = validateExistingStateDir(stateDir, { expectedUid, forbiddenHomes })
  const lockPath = path.join(abs, '.allow.lock')

  let fd
  try {
    fd = fs.openSync(lockPath, fs.constants.O_RDWR | fs.constants.O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0o600)
  } catch (e) {
    if (e.code === 'ELOOP' || e.code === 'EISDIR' || e.code === 'ENXIO' || e.code === 'EOPNOTSUPP') {
      throw new SafeFsError('.allow.lock is not a regular file', 'NOT_REGULAR')
    }
    throw e
  }

  try {
    const st = fs.fstatSync(fd)
    if (!st.isFile()) {
      throw new SafeFsError('.allow.lock is not a regular file', 'NOT_REGULAR')
    }
    if (expectedUid !== null && st.uid !== expectedUid) {
      throw new SafeFsError(`.allow.lock has unexpected owner uid ${st.uid}`, 'BAD_OWNER')
    }
    if (st.nlink > 1) {
      throw new SafeFsError(`.allow.lock is hard-linked (nlink=${st.nlink})`, 'HARDLINK')
    }
    fs.fchmodSync(fd, 0o600)

    const flockArgs = ['-x', '-w', String(timeoutSec), '3']
    const r = spawnSync(resolvedFlockBin, flockArgs, {
      stdio: ['ignore', 'ignore', 'pipe', fd],
      encoding: 'utf8'
    })
    if (r.error) {
      throw new LockError(`failed to execute ${resolvedFlockBin}: ${r.error.code || r.error.message}`, 'FLOCK_MISSING')
    }
    if (r.status !== 0) {
      throw new LockError(`could not acquire .allow.lock within ${timeoutSec}s (exit ${r.status})`, 'LOCK_TIMEOUT')
    }
  } catch (e) {
    try { fs.closeSync(fd) } catch {}
    throw e
  }

  let released = false
  return {
    fd,
    release () {
      if (released) return
      released = true
      try { fs.closeSync(fd) } catch {}
    }
  }
}

export function withAllowLock (stateDir, fn, opts = {}) {
  const lock = acquireAllowLock(stateDir, opts)
  try {
    return fn()
  } finally {
    lock.release()
  }
}

// ---------- Seed inspection & creation (O_EXCL, never regenerates) ----------

export const RESTORE_JOURNAL_NAME = '.restore.journal'
export const RESTORE_JOURNAL_LOG_MARKER = '.tmp.restore-journal.log'
export const RESTORE_JOURNAL_EXIT_CODE = 78
export const SERVER_RUNTIME_LOCK_NAME = '.server.lock'
const RECOVERY_DIR_BASENAME_RE = /^\.recovery\.[A-Za-z0-9._-]+$/
const RESTORE_STAGE_BASENAME_RE = /^\.tmp\.restore\.[A-Za-z0-9_-]{6,}$/
const RECOVERY_META_NAME = '.recovery.json'

function lstatNoSymlinkOrNull (filePath, expectedKind, { label = path.basename(filePath), expectedUid = currentUid() } = {}) {
  let st
  try {
    st = fs.lstatSync(filePath)
  } catch (e) {
    if (e.code === 'ENOENT') return null
    throw new SafeFsError(`cannot inspect ${label}: ${e.code || e.message}`, 'UNSAFE_PATH')
  }
  if (st.isSymbolicLink()) {
    throw new SafeFsError(`${label} must not be a symlink`, 'SYMLINK')
  }
  if (expectedKind === 'file' && !st.isFile()) {
    throw new SafeFsError(`${label} is not a regular file`, 'NOT_REGULAR')
  }
  if (expectedKind === 'dir' && !st.isDirectory()) {
    throw new SafeFsError(`${label} is not a real directory`, 'NOT_DIR')
  }
  if (expectedUid !== null && st.uid !== expectedUid) {
    throw new SafeFsError(`${label} has unexpected owner uid ${st.uid}`, 'BAD_OWNER')
  }
  return st
}

export function acquireServerQuiescenceLock (stateDir, { flockBin = undefined, expectedUid = currentUid(), forbiddenHomes = [] } = {}) {
  const resolvedFlockBin = flockBin !== undefined
    ? flockBin
    : (allowTestHooks() && process.env.HERMES_P2P_FLOCK_BIN ? process.env.HERMES_P2P_FLOCK_BIN : '/usr/bin/flock')
  const { abs } = validateExistingStateDir(stateDir, { expectedUid, forbiddenHomes })
  const lockPath = path.join(abs, SERVER_RUNTIME_LOCK_NAME)

  let fd
  try {
    fd = fs.openSync(lockPath, fs.constants.O_RDWR | fs.constants.O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0o600)
  } catch (e) {
    if (e.code === 'ELOOP' || e.code === 'EISDIR' || e.code === 'ENXIO' || e.code === 'EOPNOTSUPP') {
      throw new SafeFsError(`${SERVER_RUNTIME_LOCK_NAME} is not a regular file`, 'NOT_REGULAR')
    }
    throw new LockError(`cannot verify key-holder sidecar is stopped (failed to open ${SERVER_RUNTIME_LOCK_NAME}: ${e.code || e.message})`, 'LOCK_ERROR')
  }

  try {
    const st = fs.fstatSync(fd)
    if (!st.isFile()) {
      throw new SafeFsError(`${SERVER_RUNTIME_LOCK_NAME} is not a regular file`, 'NOT_REGULAR')
    }
    if (expectedUid !== null && st.uid !== expectedUid) {
      throw new SafeFsError(`${SERVER_RUNTIME_LOCK_NAME} has unexpected owner uid ${st.uid}`, 'BAD_OWNER')
    }
    if (st.nlink > 1) {
      throw new SafeFsError(`${SERVER_RUNTIME_LOCK_NAME} is hard-linked (nlink=${st.nlink})`, 'HARDLINK')
    }
    fs.fchmodSync(fd, 0o600)

    const r = spawnSync(resolvedFlockBin, ['-x', '-n', '3'], {
      stdio: ['ignore', 'ignore', 'pipe', fd],
      encoding: 'utf8'
    })
    if (r.error) {
      throw new LockError(`cannot verify key-holder sidecar is stopped (failed to execute ${resolvedFlockBin}: ${r.error.code || r.error.message})`, 'FLOCK_MISSING')
    }
    if (r.signal) {
      throw new LockError(`cannot verify key-holder sidecar is stopped (${resolvedFlockBin} terminated by ${r.signal})`, 'LOCK_ERROR')
    }
    if (r.status === 1) {
      throw new LockError(
        `key-holder sidecar is currently running (runtime lock ${SERVER_RUNTIME_LOCK_NAME} is held); stop it before backup/restore (or run via sudo/host shim to quiesce)`,
        'SIDECAR_RUNNING'
      )
    }
    if (r.status !== 0) {
      throw new LockError(`cannot verify key-holder sidecar is stopped (${resolvedFlockBin} exited ${r.status})`, 'LOCK_ERROR')
    }
  } catch (e) {
    try { fs.closeSync(fd) } catch {}
    throw e
  }

  let released = false
  return {
    fd,
    release () {
      if (released) return
      released = true
      try { fs.closeSync(fd) } catch {}
    }
  }
}

export function withServerQuiescenceLock (stateDir, fn, opts = {}) {
  const lock = acquireServerQuiescenceLock(stateDir, opts)
  try {
    return fn()
  } finally {
    lock.release()
  }
}

export function inspectRestoreJournal (stateDir, { expectedUid = currentUid() } = {}) {
  const abs = path.resolve(stateDir)
  const journalPath = path.join(abs, RESTORE_JOURNAL_NAME)
  let st
  try {
    st = fs.lstatSync(journalPath)
  } catch (e) {
    if (e.code === 'ENOENT') return { exists: false, valid: false, path: journalPath, journal: null, error: null }
    return { exists: true, valid: false, path: journalPath, journal: null, error: `cannot inspect ${RESTORE_JOURNAL_NAME}: ${e.code || e.message}` }
  }
  if (st.isSymbolicLink() || !st.isFile()) {
    return { exists: true, valid: false, path: journalPath, journal: null, error: `${RESTORE_JOURNAL_NAME} is not a regular file` }
  }
  try {
    const { stat, data } = openRegularReadSafe(journalPath, { label: RESTORE_JOURNAL_NAME, expectedUid, maxBytes: 16384, maxNlink: 1 })
    if ((stat.mode & 0o077) !== 0) {
      return { exists: true, valid: false, path: journalPath, journal: null, error: `${RESTORE_JOURNAL_NAME} has unsafe mode ${(stat.mode & 0o777).toString(8).padStart(4, '0')}` }
    }
    const doc = JSON.parse(decodeUtf8StrictNoBom(data))
    if (!doc || typeof doc !== 'object' || Array.isArray(doc) || doc.version !== 1 || doc.op !== 'restore') {
      return { exists: true, valid: false, path: journalPath, journal: null, error: `${RESTORE_JOURNAL_NAME} is corrupt or unsupported` }
    }
    if (typeof doc.target_public_key !== 'string' || !HEX64_LOWER_RE.test(doc.target_public_key)) {
      return { exists: true, valid: false, path: journalPath, journal: null, error: `${RESTORE_JOURNAL_NAME} is missing a valid target_public_key` }
    }
    if (doc.previous_public_key !== null && (typeof doc.previous_public_key !== 'string' || !HEX64_LOWER_RE.test(doc.previous_public_key))) {
      return { exists: true, valid: false, path: journalPath, journal: null, error: `${RESTORE_JOURNAL_NAME} has invalid previous_public_key` }
    }
    const expectedSame = Boolean(doc.previous_public_key && doc.previous_public_key === doc.target_public_key)
    if (typeof doc.same_identity !== 'boolean' || doc.same_identity !== expectedSame) {
      return { exists: true, valid: false, path: journalPath, journal: null, error: `${RESTORE_JOURNAL_NAME} has inconsistent same_identity binding` }
    }
    if (doc.recovery_dir === null) {
      if (doc.previous_public_key !== null || doc.recovery_meta_sha256 !== null) {
        return { exists: true, valid: false, path: journalPath, journal: null, error: `${RESTORE_JOURNAL_NAME} is missing recovery_dir for prior identity` }
      }
    } else {
      if (typeof doc.recovery_dir !== 'string' || !RECOVERY_DIR_BASENAME_RE.test(doc.recovery_dir)) {
        return { exists: true, valid: false, path: journalPath, journal: null, error: `${RESTORE_JOURNAL_NAME} has invalid recovery_dir` }
      }
      if (typeof doc.recovery_meta_sha256 !== 'string' || !HEX64_LOWER_RE.test(doc.recovery_meta_sha256)) {
        return { exists: true, valid: false, path: journalPath, journal: null, error: `${RESTORE_JOURNAL_NAME} is missing valid recovery_meta_sha256` }
      }
    }
    if (doc.stage_dir !== undefined && doc.stage_dir !== null) {
      if (typeof doc.stage_dir !== 'string' || !RESTORE_STAGE_BASENAME_RE.test(doc.stage_dir)) {
        return { exists: true, valid: false, path: journalPath, journal: null, error: `${RESTORE_JOURNAL_NAME} has invalid stage_dir` }
      }
    }
    return { exists: true, valid: true, path: journalPath, journal: doc, error: null }
  } catch (e) {
    return { exists: true, valid: false, path: journalPath, journal: null, error: `${RESTORE_JOURNAL_NAME} unreadable: ${e.message}` }
  }
}

export function assertNoRestoreJournal (stateDir) {
  const abs = path.resolve(stateDir)
  const journalPath = path.join(abs, RESTORE_JOURNAL_NAME)
  let exists = false
  try {
    fs.lstatSync(journalPath)
    exists = true
  } catch (e) {
    if (e.code === 'ENOENT' || e.code === 'ENOTDIR') return
    throw new SafeFsError(`cannot inspect restore journal ${journalPath}: ${e.code || e.message}`, 'RESTORE_IN_PROGRESS')
  }
  if (exists) {
    throw new SafeFsError(
      `interrupted restore in progress (${journalPath} exists); complete with \`hermes-p2p restore <archive.tar> --force\` or roll back with \`hermes-p2p restore --rollback\``,
      'RESTORE_IN_PROGRESS'
    )
  }
}

export function inspectSeed (stateDir, { expectedUid = currentUid(), allowDuringRestore = false } = {}) {
  const out = {
    state: 'missing',
    dir_mode: null,
    seed_mode: null,
    public_key: null,
    seed_sha256: null,
    error: null
  }
  let abs
  try {
    const res = validateTrustedAncestry(stateDir, { expectedUid, allowMissingLeaf: true })
    abs = res.abs
    if (!res.leafExists) {
      out.state = 'dir_missing'
      out.error = `${stateDir} does not exist`
      return out
    }
  } catch (e) {
    if (e.code === 'ENOENT') {
      out.state = 'dir_missing'
      out.error = `${stateDir} does not exist`
      return out
    }
    if (e instanceof SafeFsError && e.code === 'SYMLINK') {
      out.state = 'dir_symlink'
      out.error = e.message
      return out
    }
    if (e instanceof SafeFsError && e.code === 'NOT_DIR') {
      out.state = 'dir_not_dir'
      out.error = e.message
      return out
    }
    out.state = 'unreadable'
    out.error = e.message
    return out
  }

  const dirSt = fs.lstatSync(abs)
  out.dir_mode = dirSt.mode & 0o777

  if (!allowDuringRestore) {
    const j = inspectRestoreJournal(abs, { expectedUid })
    if (j.exists) {
      out.state = 'restore_in_progress'
      out.error = `interrupted restore in progress (${j.path} exists); run \`hermes-p2p restore --rollback\` or re-run \`hermes-p2p restore <archive.tar> --force\``
      return out
    }
  }

  const seedPath = path.join(abs, 'server.seed')
  let res
  try {
    res = openRegularReadSafe(seedPath, { label: 'server.seed', expectedUid, maxBytes: MAX_SEED_BYTES, maxNlink: 1 })
  } catch (e) {
    if (e.code === 'ENOENT') {
      out.state = 'missing'
      out.error = 'server.seed does not exist'
      return out
    }
    if (e instanceof SafeFsError && e.code === 'SYMLINK') {
      out.state = 'symlink'
      out.error = 'server.seed must not be a symlink'
      return out
    }
    if (e instanceof SafeFsError && (e.code === 'NOT_REGULAR' || e.code === 'TOO_LARGE' || e.code === 'HARDLINK')) {
      out.state = 'corrupt'
      out.error = e.message
      return out
    }
    out.state = 'unreadable'
    out.error = e.message
    return out
  }

  const seedMode = res.stat.mode & 0o777
  out.seed_mode = seedMode

  for (let i = 0; i < res.data.length; i++) {
    if (res.data[i] > 0x7f) {
      out.state = 'corrupt'
      out.error = 'server.seed is malformed (non-ASCII)'
      return out
    }
  }
  const text = res.data.toString('ascii')
  if (!/^[0-9a-f]{64}\n?$/.test(text)) {
    out.state = 'corrupt'
    out.error = 'server.seed is corrupt (expected 64 lowercase hex characters)'
    return out
  }

  const seedBytes = Buffer.from(text.slice(0, 64), 'hex')
  try {
    out.seed_sha256 = crypto.createHash('sha256').update(seedBytes).digest('hex')
    out.public_key = ed25519PublicKey(seedBytes).toString('hex')
  } finally {
    seedBytes.fill(0)
  }

  if (seedMode !== 0o600) {
    out.state = 'bad_perms'
    out.error = `server.seed has mode ${seedMode.toString(8).padStart(4, '0')}, expected 0600`
    return out
  }
  out.state = 'ok'
  return out
}

export function createOrReadKey (stateDir, { expectedUid = currentUid(), forbiddenHomes = [] } = {}) {
  const abs = ensureStateDir(stateDir, { expectedUid, forbiddenHomes })
  assertNoRestoreJournal(abs)
  const seedPath = path.join(abs, 'server.seed')
  let created = false

  let fd
  try {
    fd = fs.openSync(seedPath, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
  } catch (e) {
    if (e.code !== 'EEXIST') throw e
  }
  if (fd !== undefined) {
    const seedBytes = crypto.randomBytes(32)
    const payload = Buffer.from(seedBytes.toString('hex') + '\n', 'ascii')
    try {
      fs.fchmodSync(fd, 0o600)
      writeAllSync(fd, payload)
      fs.fsyncSync(fd)
      created = true
    } finally {
      seedBytes.fill(0)
      payload.fill(0)
      fs.closeSync(fd)
    }
    fsyncDirBestEffort(abs)
  }

  const info = inspectSeed(abs, { expectedUid })
  if (info.state !== 'ok') {
    throw new Error(`${info.error} — refusing to regenerate server.seed (fix permissions or remove damaged file deliberately)`)
  }

  // Always create empty allow.txt (0600, O_EXCL) when absent, even if server.seed existed.
  const allowPath = path.join(abs, 'allow.txt')
  let afd
  try {
    afd = fs.openSync(allowPath, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
  } catch (e) {
    if (e.code !== 'EEXIST') throw e
  }
  if (afd !== undefined) {
    try {
      fs.fchmodSync(afd, 0o600)
      writeAllSync(afd, Buffer.from('# One paired device public key (64 hex chars) per line\n', 'utf8'))
      fs.fsyncSync(afd)
    } finally {
      fs.closeSync(afd)
    }
    fsyncDirBestEffort(abs)
  }

  return { publicKey: info.public_key, created }
}

// ---------- Allowlist, revoked.txt, redeemed/, invites/ readers (state format v1) ----------

export function parseAllowlistBytes (rawBuf) {
  const sha256 = crypto.createHash('sha256').update(rawBuf).digest('hex')
  const text = rawBuf.toString('utf8')
  const entries = []
  const seen = new Set()
  let badLines = 0
  let duplicates = 0

  for (const line of splitLfLines(text)) {
    let before
    let label
    const idx = line.indexOf('#')
    if (idx >= 0) {
      before = line.slice(0, idx)
      label = line.slice(idx + 1).replace(/^[ \t]+|[ \t]+$/g, '')
    } else {
      before = line
      label = ''
    }
    const tok = before.replace(/^[ \t]+|[ \t]+$/g, '')
    if (!tok) continue
    if (HEX64_ANY_RE.test(tok)) {
      const key = tok.toLowerCase()
      if (seen.has(key)) {
        duplicates++
        continue
      }
      seen.add(key)
      entries.push({ key, label })
    } else {
      badLines++
    }
  }
  return { entries, keys: seen, sha256, bad_lines: badLines, duplicates }
}

export function readAllowlist (stateDir, { expectedUid = currentUid() } = {}) {
  const empty = { state: 'missing', mode: null, entries: [], keys: new Set(), sha256: null, bad_lines: 0, duplicates: 0 }
  let abs
  try {
    const r = validateTrustedAncestry(stateDir, { expectedUid, allowMissingLeaf: true })
    if (!r.leafExists) return empty
    abs = r.abs
  } catch (e) {
    if (e.code === 'ENOENT') return empty
    if (e instanceof SafeFsError && e.code === 'SYMLINK') return { ...empty, state: 'symlink' }
    return { ...empty, state: 'unreadable' }
  }

  const allowPath = path.join(abs, 'allow.txt')
  let res
  try {
    res = openRegularReadSafe(allowPath, { label: 'allow.txt', expectedUid, maxBytes: MAX_ALLOW_BYTES, maxNlink: 1 })
  } catch (e) {
    if (e.code === 'ENOENT') return empty
    if (e instanceof SafeFsError && e.code === 'SYMLINK') return { ...empty, state: 'symlink' }
    return { ...empty, state: 'unreadable' }
  }

  const parsed = parseAllowlistBytes(res.data)
  return { ...parsed, state: 'ok', mode: res.stat.mode & 0o777 }
}

export function parseRevokedBytes (rawBuf) {
  if (rawBuf.includes(0)) {
    return { ok: false, keys: new Set(), sha256: null, error: 'NUL byte in revoked.txt' }
  }
  let text
  try {
    text = decodeUtf8StrictNoBom(rawBuf)
  } catch {
    return { ok: false, keys: new Set(), sha256: null, error: 'invalid UTF-8 in revoked.txt' }
  }
  const sha256 = crypto.createHash('sha256').update(rawBuf).digest('hex')
  const keys = new Set()
  const lines = splitLfLines(text)
  for (let i = 0; i < lines.length; i++) {
    const idx = lines[i].indexOf('#')
    const before = (idx >= 0 ? lines[i].slice(0, idx) : lines[i]).replace(/^[ \t]+|[ \t]+$/g, '')
    if (!before) continue
    if (!HEX64_ANY_RE.test(before)) {
      return { ok: false, keys: new Set(), sha256: null, error: `malformed line ${i + 1} in revoked.txt` }
    }
    keys.add(before.toLowerCase())
  }
  return { ok: true, keys, sha256, error: null }
}

export function readRevoked (stateDir, { expectedUid = currentUid() } = {}) {
  const absent = { state: 'absent', ok: true, mode: null, keys: new Set(), sha256: EMPTY_SHA256, error: null }
  let abs
  try {
    const r = validateTrustedAncestry(stateDir, { expectedUid, allowMissingLeaf: true })
    if (!r.leafExists) return absent
    abs = r.abs
  } catch (e) {
    if (e.code === 'ENOENT') return absent
    if (e instanceof SafeFsError && e.code === 'SYMLINK') {
      return { state: 'symlink', ok: false, mode: null, keys: new Set(), sha256: null, error: e.message }
    }
    return { state: 'unreadable', ok: false, mode: null, keys: new Set(), sha256: null, error: e.message }
  }

  const revPath = path.join(abs, 'revoked.txt')
  let res
  try {
    res = openRegularReadSafe(revPath, { label: 'revoked.txt', expectedUid, maxBytes: MAX_ALLOW_BYTES, maxNlink: 1 })
  } catch (e) {
    if (e.code === 'ENOENT') return absent
    if (e instanceof SafeFsError && e.code === 'SYMLINK') {
      return { state: 'symlink', ok: false, mode: null, keys: new Set(), sha256: null, error: 'revoked.txt must not be a symlink' }
    }
    if (e instanceof SafeFsError && e.code === 'TOO_LARGE') {
      return { state: 'corrupt', ok: false, mode: null, keys: new Set(), sha256: null, error: 'revoked.txt exceeds 2 MiB limit' }
    }
    return { state: 'unreadable', ok: false, mode: null, keys: new Set(), sha256: null, error: e.message }
  }

  const mode = res.stat.mode & 0o777
  const parsed = parseRevokedBytes(res.data)
  if (!parsed.ok) {
    return { state: 'corrupt', ok: false, mode, keys: new Set(), sha256: null, error: parsed.error }
  }
  return { state: 'ok', ok: true, mode, keys: parsed.keys, sha256: parsed.sha256, error: null }
}

// D5 confined nlink==2 recovery for crash between link(tmp, final) and unlink(tmp) inside redeemed/.
export function recoverRedeemedTempLinks (stateDir, { expectedUid = currentUid() } = {}) {
  const redDir = path.join(path.resolve(stateDir), 'redeemed')
  let dst
  try {
    dst = fs.lstatSync(redDir)
  } catch (e) {
    if (e.code === 'ENOENT') return { recovered: [] }
    throw e
  }
  if (dst.isSymbolicLink() || !dst.isDirectory()) {
    throw new SafeFsError('redeemed/ must be a real directory', 'NOT_DIR')
  }
  const names = fs.readdirSync(redDir).sort()
  const finalInodes = new Map() // `${dev}:${ino}` -> fname
  for (const fname of names) {
    if (!fname.endsWith('.json') || !HEX32_LOWER_RE.test(fname.slice(0, -5))) continue
    const fpath = path.join(redDir, fname)
    let st
    try { st = fs.lstatSync(fpath) } catch { continue }
    if (st.isFile() && !st.isSymbolicLink() && st.nlink === 2 && (expectedUid === null || st.uid === expectedUid)) {
      finalInodes.set(`${st.dev}:${st.ino}`, fname)
    }
  }
  const recovered = []
  if (finalInodes.size > 0) {
    for (const fname of names) {
      if (!fname.startsWith('.tmp.')) continue
      const tpath = path.join(redDir, fname)
      let tst
      try { tst = fs.lstatSync(tpath) } catch { continue }
      if (!tst.isFile() || tst.isSymbolicLink()) continue
      if (expectedUid !== null && tst.uid !== expectedUid) continue
      const key = `${tst.dev}:${tst.ino}`
      if (finalInodes.has(key)) {
        try {
          fs.unlinkSync(tpath)
          recovered.push({ temp: fname, record: finalInodes.get(key) })
        } catch {}
      }
    }
    if (recovered.length > 0) fsyncDirBestEffort(redDir)
  }
  return { recovered }
}

export function readRedeemed (stateDir, { serverPk = null, expectedUid = currentUid(), recover = false, maxNlink = 2 } = {}) {
  const empty = {
    state: 'absent',
    ok: true,
    dir_mode: null,
    records: {},
    entries: [],
    keys: new Set(),
    sha256: EMPTY_SHA256,
    bad_perms_files: [],
    nlink2_files: [],
    nlink2_partnered_files: [],
    nlink2_unpartnered_files: [],
    error: null
  }
  let abs
  try {
    const r = validateTrustedAncestry(stateDir, { expectedUid, allowMissingLeaf: true })
    if (!r.leafExists) return empty
    abs = r.abs
  } catch (e) {
    if (e.code === 'ENOENT') return empty
    if (e instanceof SafeFsError && e.code === 'SYMLINK') {
      return { ...empty, state: 'symlink', ok: false, sha256: null, error: e.message }
    }
    return { ...empty, state: 'unreadable', ok: false, sha256: null, error: e.message }
  }

  const redDir = path.join(abs, 'redeemed')
  let dst
  try {
    dst = fs.lstatSync(redDir)
  } catch (e) {
    if (e.code === 'ENOENT') return empty
    return { ...empty, state: 'unreadable', ok: false, sha256: null, error: `cannot stat redeemed/: ${e.code || e.message}` }
  }
  if (dst.isSymbolicLink()) {
    return { ...empty, state: 'symlink', ok: false, sha256: null, error: 'redeemed/ must not be a symlink' }
  }
  if (!dst.isDirectory()) {
    return { ...empty, state: 'not_dir', ok: false, sha256: null, error: 'redeemed/ is not a directory' }
  }
  if (expectedUid !== null && dst.uid !== expectedUid) {
    return { ...empty, state: 'unreadable', ok: false, sha256: null, error: `redeemed/ has unexpected owner uid ${dst.uid}` }
  }

  if (recover) {
    try { recoverRedeemedTempLinks(abs, { expectedUid }) } catch {}
  }

  const dirMode = dst.mode & 0o777
  let names
  try {
    names = fs.readdirSync(redDir).sort()
  } catch (e) {
    return { ...empty, state: 'unreadable', ok: false, dir_mode: dirMode, sha256: null, error: `cannot list redeemed/: ${e.code || e.message}` }
  }

  // Record inodes of regular .tmp.* entries inside redeemed/ to distinguish crash-interrupted links from external hardlinks.
  const tmpInodes = new Set()
  for (const fname of names) {
    if (!fname.startsWith('.tmp.')) continue
    try {
      const tst = fs.lstatSync(path.join(redDir, fname))
      if (tst.isFile() && !tst.isSymbolicLink() && (expectedUid === null || tst.uid === expectedUid)) {
        tmpInodes.add(`${tst.dev}:${tst.ino}`)
      }
    } catch {}
  }

  const hasher = crypto.createHash('sha256')
  const records = {}
  const entries = []
  const keys = new Set()
  const badPermsFiles = []
  const nlink2Files = []
  const nlink2PartneredFiles = []
  const nlink2UnpartneredFiles = []

  for (const fname of names) {
    const fpath = path.join(redDir, fname)
    if (fname.startsWith('.tmp.')) {
      let tst
      try {
        tst = fs.lstatSync(fpath)
      } catch (e) {
        if (e.code === 'ENOENT') continue
        return { ...empty, state: 'unreadable', ok: false, dir_mode: dirMode, sha256: null, error: `cannot stat redeemed/${fname}` }
      }
      if (tst.isSymbolicLink()) {
        return { ...empty, state: 'corrupt', ok: false, dir_mode: dirMode, sha256: null, error: `redeemed/${fname} must not be a symlink` }
      }
      if (tst.isFile()) continue
      return { ...empty, state: 'corrupt', ok: false, dir_mode: dirMode, sha256: null, error: `redeemed/${fname} is not a regular file` }
    }

    if (!fname.endsWith('.json') || !HEX32_LOWER_RE.test(fname.slice(0, -5))) {
      try {
        const ust = fs.lstatSync(fpath)
        if (ust.isSymbolicLink()) {
          return { ...empty, state: 'corrupt', ok: false, dir_mode: dirMode, sha256: null, error: `redeemed/${fname} must not be a symlink` }
        }
      } catch {}
      return { ...empty, state: 'corrupt', ok: false, dir_mode: dirMode, sha256: null, error: `unexpected entry in redeemed/: ${fname}` }
    }

    const invId = fname.slice(0, -5)
    let res
    try {
      // D5: allow nlink <= 2 on redeemed/<id>.json (crash between link and unlink); reject nlink > 2 by default
      res = openRegularReadSafe(fpath, { label: `redeemed/${fname}`, expectedUid, maxBytes: MAX_RECORD_BYTES, maxNlink })
    } catch (e) {
      if (e instanceof SafeFsError && (e.code === 'SYMLINK' || e.code === 'NOT_REGULAR' || e.code === 'TOO_LARGE' || e.code === 'HARDLINK')) {
        return { ...empty, state: 'corrupt', ok: false, dir_mode: dirMode, sha256: null, error: e.message, error_code: e.code }
      }
      return { ...empty, state: 'unreadable', ok: false, dir_mode: dirMode, sha256: null, error: e.message }
    }

    const fmode = res.stat.mode & 0o777
    if ((fmode & 0o077) !== 0) badPermsFiles.push([fname, fmode])
    if (res.stat.nlink === 2) {
      nlink2Files.push(fname)
      if (tmpInodes.has(`${res.stat.dev}:${res.stat.ino}`)) {
        nlink2PartneredFiles.push(fname)
      } else {
        nlink2UnpartneredFiles.push(fname)
      }
    }

    let doc
    try {
      const text = decodeUtf8StrictNoBom(res.data)
      doc = parseStrictJson(text, new Set(['version', 'redeemed_at', 'invite_created_at', 'invite_expires_at']))
    } catch (e) {
      return { ...empty, state: 'corrupt', ok: false, dir_mode: dirMode, sha256: null, error: `corrupt redeemed/${fname}: ${e.message}` }
    }
    if (!doc || typeof doc !== 'object' || Array.isArray(doc)) {
      return { ...empty, state: 'corrupt', ok: false, dir_mode: dirMode, sha256: null, error: `corrupt redeemed/${fname}: expected JSON object` }
    }

    if (
      doc.version !== 1 ||
      doc.id !== invId ||
      typeof doc.device_public_key !== 'string' ||
      !HEX64_LOWER_RE.test(doc.device_public_key) ||
      (serverPk && doc.device_public_key === serverPk) ||
      typeof doc.label !== 'string' ||
      !Number.isSafeInteger(doc.redeemed_at) || doc.redeemed_at < 1 ||
      (Object.prototype.hasOwnProperty.call(doc, 'invite_created_at') && (!Number.isSafeInteger(doc.invite_created_at) || doc.invite_created_at < 1)) ||
      (Object.prototype.hasOwnProperty.call(doc, 'invite_expires_at') && (!Number.isSafeInteger(doc.invite_expires_at) || doc.invite_expires_at < 1))
    ) {
      return { ...empty, state: 'corrupt', ok: false, dir_mode: dirMode, sha256: null, error: `corrupt redeemed/${fname}: invalid record fields` }
    }

    let cleanLabel = ''
    try {
      cleanLabel = validateLabel(doc.label)
    } catch {
      cleanLabel = ''
    }

    hasher.update(Buffer.from(fname, 'ascii'))
    hasher.update(Buffer.from([0]))
    hasher.update(res.data)
    hasher.update(Buffer.from([0]))

    const rec = {
      id: invId,
      device_public_key: doc.device_public_key,
      label: cleanLabel,
      redeemed_at: doc.redeemed_at
    }
    records[invId] = rec
    entries.push(rec)
    keys.add(doc.device_public_key)
  }

  entries.sort((a, b) => (a.redeemed_at - b.redeemed_at) || a.id.localeCompare(b.id))
  return {
    state: 'ok',
    ok: true,
    dir_mode: dirMode,
    records,
    entries,
    keys,
    sha256: hasher.digest('hex'),
    bad_perms_files: badPermsFiles,
    nlink2_files: nlink2Files,
    nlink2_partnered_files: nlink2PartneredFiles,
    nlink2_unpartnered_files: nlink2UnpartneredFiles,
    error: null
  }
}

export function readInvites (stateDir, { redeemedIds = null, now = null, expectedUid = currentUid() } = {}) {
  const nowSec = now === null ? Date.now() / 1000 : Number(now)
  const redIds = redeemedIds || new Set()
  const empty = {
    state: 'absent',
    dir_mode: null,
    pending: [],
    expired: [],
    bad_files: [],
    bad_perms_files: [],
    symlink_files: [],
    total_files: 0,
    error: null
  }

  let abs
  try {
    const r = validateTrustedAncestry(stateDir, { expectedUid, allowMissingLeaf: true })
    if (!r.leafExists) return empty
    abs = r.abs
  } catch (e) {
    if (e.code === 'ENOENT') return empty
    if (e instanceof SafeFsError && e.code === 'SYMLINK') return { ...empty, state: 'symlink', error: e.message }
    return { ...empty, state: 'unreadable', error: e.message }
  }

  const invDir = path.join(abs, 'invites')
  let dst
  try {
    dst = fs.lstatSync(invDir)
  } catch (e) {
    if (e.code === 'ENOENT') return empty
    return { ...empty, state: 'unreadable', error: `cannot open invites/: ${e.code || e.message}` }
  }
  if (dst.isSymbolicLink()) return { ...empty, state: 'symlink', error: 'invites/ must not be a symlink' }
  if (!dst.isDirectory()) return { ...empty, state: 'not_dir', error: 'invites/ is not a directory' }
  if (expectedUid !== null && dst.uid !== expectedUid) {
    return { ...empty, state: 'unreadable', error: `invites/ has unexpected owner uid ${dst.uid}` }
  }

  const dirMode = dst.mode & 0o777
  let names
  try {
    names = fs.readdirSync(invDir).sort()
  } catch (e) {
    return { ...empty, state: 'unreadable', dir_mode: dirMode, error: `cannot list invites/: ${e.code || e.message}` }
  }

  const pending = []
  const expired = []
  const badFiles = []
  const badPermsFiles = []
  const symlinkFiles = []

  for (const fname of names) {
    const fpath = path.join(invDir, fname)
    if (!fname.endsWith('.json') || !HEX32_LOWER_RE.test(fname.slice(0, -5))) {
      try {
        const ust = fs.lstatSync(fpath)
        if (ust.isSymbolicLink()) {
          symlinkFiles.push(fname)
          continue
        }
      } catch (e) {
        if (e.code === 'ENOENT') continue
      }
      badFiles.push(fname)
      continue
    }

    const invId = fname.slice(0, -5)
    let res
    try {
      res = openRegularReadSafe(fpath, { label: `invites/${fname}`, expectedUid, maxBytes: MAX_RECORD_BYTES, maxNlink: 1 })
    } catch (e) {
      if (e.code === 'ENOENT') continue
      if (e instanceof SafeFsError && e.code === 'SYMLINK') {
        symlinkFiles.push(fname)
        continue
      }
      if (!redIds.has(invId)) badFiles.push(fname)
      continue
    }

    const fmode = res.stat.mode & 0o777
    if (fmode !== 0o600) badPermsFiles.push([fname, fmode])
    if (redIds.has(invId)) continue

    let doc
    try {
      const text = decodeUtf8StrictNoBom(res.data)
      doc = parseStrictJson(text, new Set(['version', 'created_at', 'expires_at']))
    } catch {
      badFiles.push(fname)
      continue
    }
    if (!doc || typeof doc !== 'object' || Array.isArray(doc)) {
      badFiles.push(fname)
      continue
    }
    if (
      doc.version !== 1 ||
      doc.id !== invId ||
      typeof doc.listener_seed !== 'string' || !HEX64_LOWER_RE.test(doc.listener_seed) ||
      typeof doc.auth_sha256 !== 'string' || !HEX64_LOWER_RE.test(doc.auth_sha256) ||
      typeof doc.label !== 'string' ||
      !Number.isSafeInteger(doc.created_at) || doc.created_at < 1 ||
      !Number.isSafeInteger(doc.expires_at) || doc.expires_at < 1
    ) {
      badFiles.push(fname)
      continue
    }
    let cleanLabel
    try {
      cleanLabel = validateLabel(doc.label)
    } catch {
      badFiles.push(fname)
      continue
    }

    const item = {
      id: invId,
      label: cleanLabel,
      created_at: doc.created_at,
      expires_at: doc.expires_at,
      remaining_s: Math.max(0, Math.trunc(doc.expires_at - nowSec)),
      mode: fmode
    }
    if (fmode !== 0o600) {
      item.ignored_reason = `bad mode ${fmode.toString(8).padStart(4, '0')}`
    }
    if (doc.expires_at > nowSec) pending.push(item)
    else expired.push(item)
  }

  pending.sort((a, b) => (a.created_at - b.created_at) || a.id.localeCompare(b.id))
  expired.sort((a, b) => (a.created_at - b.created_at) || a.id.localeCompare(b.id))
  return {
    state: 'ok',
    dir_mode: dirMode,
    pending,
    expired,
    bad_files: badFiles,
    bad_perms_files: badPermsFiles,
    symlink_files: symlinkFiles,
    total_files: names.length,
    error: null
  }
}

export function readEffectiveDevices (stateDir, { serverPk = null, expectedUid = currentUid(), redeemedMaxNlink = 2, allowDuringRestore = false } = {}) {
  const al = readAllowlist(stateDir, { expectedUid })
  const red = readRedeemed(stateDir, { serverPk, expectedUid, maxNlink: redeemedMaxNlink })
  const rev = readRevoked(stateDir, { expectedUid })

  if (!allowDuringRestore) {
    const j = inspectRestoreJournal(stateDir, { expectedUid })
    if (j.exists) {
      const msg = `interrupted restore in progress (${j.path} exists); run \`hermes-p2p restore --rollback\` or re-run \`hermes-p2p restore <archive.tar> --force\``
      return {
        ok: false,
        entries: [],
        keys: new Set(),
        allow: al,
        redeemed: red,
        revoked: rev,
        errors: [msg]
      }
    }
  }

  let hasSeed = false
  try {
    const abs = path.resolve(stateDir)
    fs.lstatSync(path.join(abs, 'server.seed'))
    hasSeed = true
  } catch {}

  const hasSeedOrRedeemed = hasSeed || red.entries.length > 0
  const allowMissingFailClosed = al.state === 'missing' && hasSeedOrRedeemed
  const allowOk = al.state === 'ok' || (al.state === 'missing' && !hasSeedOrRedeemed)
  const ok = allowOk && red.ok && rev.ok

  const errors = []
  if (allowMissingFailClosed) {
    errors.push('allow.txt is missing (sidecar fails closed and denies all peers; recreate with: hermes-p2p key)')
  } else if (al.state !== 'ok' && al.state !== 'missing') {
    errors.push(`allow.txt is ${al.state}`)
  }
  if (!red.ok) errors.push(red.error || `redeemed/ is ${red.state}`)
  if (!rev.ok) errors.push(rev.error || `revoked.txt is ${rev.state}`)

  const merged = new Map()
  if (ok) {
    for (const e of al.entries) {
      if (rev.keys.has(e.key)) continue
      merged.set(e.key, {
        key: e.key,
        label: e.label,
        source: 'allow',
        in_allow: true,
        in_redeemed: false
      })
    }
    for (const r of red.entries) {
      const k = r.device_public_key
      if (rev.keys.has(k)) continue
      if (merged.has(k)) {
        const cur = merged.get(k)
        cur.in_redeemed = true
        cur.source = cur.in_allow ? 'allow+invite' : 'invite'
        if ((!cur.in_allow && r.label) || (!cur.label && r.label)) cur.label = r.label
        cur.invite_id = r.id
        cur.redeemed_at = r.redeemed_at
      } else {
        merged.set(k, {
          key: k,
          label: r.label,
          source: 'invite',
          invite_id: r.id,
          redeemed_at: r.redeemed_at,
          in_allow: false,
          in_redeemed: true
        })
      }
    }
  }

  return {
    ok,
    errors,
    entries: [...merged.values()],
    keys: new Set(merged.keys()),
    allow: al,
    redeemed: red,
    revoked: rev
  }
}

export function parseIsoTs (value) {
  if (typeof value === 'number' && Number.isFinite(value)) return value
  if (typeof value !== 'string' || !value) return null
  const ms = Date.parse(value.trim())
  return Number.isFinite(ms) ? ms / 1000 : null
}

export function readStatusJson (stateDir, { expectedUid = currentUid() } = {}) {
  let abs
  try {
    const r = validateTrustedAncestry(stateDir, { expectedUid, allowMissingLeaf: true })
    if (!r.leafExists) return { state: 'missing', doc: null }
    abs = r.abs
  } catch (e) {
    if (e.code === 'ENOENT') return { state: 'missing', doc: null }
    if (e instanceof SafeFsError) return { state: 'invalid', doc: null }
    return { state: 'unreadable', doc: null }
  }

  let res
  try {
    res = openRegularReadSafe(path.join(abs, 'status.json'), { label: 'status.json', expectedUid, maxBytes: MAX_STATUS_BYTES, maxNlink: 1 })
  } catch (e) {
    if (e.code === 'ENOENT') return { state: 'missing', doc: null }
    if (e instanceof SafeFsError) return { state: 'invalid', doc: null }
    return { state: 'unreadable', doc: null }
  }

  let doc
  try {
    doc = JSON.parse(decodeUtf8StrictNoBom(res.data))
  } catch {
    return { state: 'invalid', doc: null }
  }
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) {
    return { state: 'invalid', doc: null }
  }
  return { state: 'ok', doc }
}

export const VALID_NAT_TYPES = Object.freeze(new Set(['open', 'consistent', 'random', 'unknown']))

// Derive a non-sensitive NAT view ({ firewalled, nat_type }) from a HyperDHT / dht-rpc node.
// Never exposes external IPs, ports, keys, or secrets.
export function classifyDhtNat (dht) {
  if (!dht || typeof dht !== 'object') {
    return { firewalled: true, nat_type: 'unknown' }
  }
  const firewalled = dht.firewalled !== false
  const host = typeof dht.host === 'string' && dht.host.length > 0 ? dht.host : null
  const port = typeof dht.port === 'number' && Number.isInteger(dht.port) && dht.port >= 0 && dht.port <= 65535
    ? dht.port
    : null
  const randomized = dht.randomized === true || (dht.randomized === undefined && host !== null && port === 0)

  if (randomized) {
    return { firewalled, nat_type: 'random' }
  }
  if (!firewalled) {
    return { firewalled: false, nat_type: 'open' }
  }
  // A single NatSampler observation trivially reports host+port without proving port consistency.
  const samplerSize = (dht._nat && typeof dht._nat.size === 'number') ? dht._nat.size : null
  if (samplerSize !== null && samplerSize < 2) {
    return { firewalled: true, nat_type: 'unknown' }
  }
  if (host !== null && port !== null && port > 0) {
    return { firewalled: true, nat_type: 'consistent' }
  }
  return { firewalled: true, nat_type: 'unknown' }
}

export function normalizeStatusNat (stDoc) {
  if (!stDoc || typeof stDoc !== 'object') {
    return { firewalled: null, nat_type: null }
  }
  const firewalled = typeof stDoc.firewalled === 'boolean' ? stDoc.firewalled : null
  const natType = typeof stDoc.nat_type === 'string' && VALID_NAT_TYPES.has(stDoc.nat_type)
    ? stDoc.nat_type
    : null
  return { firewalled, nat_type: natType }
}

export function normalizeStatusKeepalives (stDoc) {
  if (!stDoc || typeof stDoc !== 'object') return null
  const k = stDoc.keepalives
  return typeof k === 'number' && Number.isInteger(k) && k >= 0 ? k : null
}

export function normalizeStatusForward (stDoc) {
  if (!stDoc || typeof stDoc !== 'object') {
    return { enabled: null, count: null, ports: null }
  }
  const enabled = typeof stDoc.forward_enabled === 'boolean' ? stDoc.forward_enabled : null
  const f = stDoc.forwards
  const count = typeof f === 'number' && Number.isInteger(f) && f >= 0 ? f : null
  const p = stDoc.forward_ports
  const ports = typeof p === 'string' && /^[0-9,-]{1,1024}$/.test(p) ? p : null
  return { enabled, count, ports }
}

// ---------- Allowlist / revoked mutations (under .allow.lock) ----------

export function bumpAllowRev (lines) {
  let rev = 0
  let revIdx = null
  for (let i = 0; i < lines.length; i++) {
    const m = ALLOW_REV_RE.exec(lines[i].replace(/^[ \t]+|[ \t]+$/g, ''))
    if (m) {
      rev = Math.max(rev, Number(m[1]))
      if (revIdx === null) revIdx = i
    }
  }
  const newLine = `# rev ${rev + 1}`
  const out = [...lines]
  if (revIdx !== null) {
    out[revIdx] = newLine
  } else if (out.length > 0 && out[0].replace(/^[ \t]+/, '').startsWith('#')) {
    out.splice(1, 0, newLine)
  } else {
    out.unshift(newLine)
  }
  return out
}

export function formatAllowLine (key, label) {
  return label ? `${key}  # ${label}` : key
}

function validateRevokedLocked (abs, expectedUid) {
  const revPath = path.join(abs, 'revoked.txt')
  let res
  try {
    res = openRegularReadSafe(revPath, { label: 'revoked.txt', expectedUid, maxBytes: MAX_ALLOW_BYTES, maxNlink: 1 })
  } catch (e) {
    if (e.code === 'ENOENT') {
      return { exists: false, raw: null, parsed: { ok: true, keys: new Set(), sha256: EMPTY_SHA256, error: null } }
    }
    throw e
  }
  const parsed = parseRevokedBytes(res.data)
  if (!parsed.ok) throw new Error(parsed.error || 'revoked.txt is corrupt')
  return { exists: true, raw: res.data, parsed }
}

function removeKeyFromRevokedLocked (abs, key, expectedUid) {
  const { exists, raw, parsed } = validateRevokedLocked(abs, expectedUid)
  if (!exists || raw === null || !parsed.keys.has(key)) {
    return { removed: false, sha256: parsed.sha256 }
  }
  const kept = []
  for (const line of splitLfLines(raw.toString('utf8'))) {
    const idx = line.indexOf('#')
    const before = (idx >= 0 ? line.slice(0, idx) : line).replace(/^[ \t]+|[ \t]+$/g, '')
    if (HEX64_ANY_RE.test(before) && before.toLowerCase() === key) continue
    kept.push(line)
  }
  const outBytes = Buffer.from(bumpAllowRev(kept).join('\n') + '\n', 'utf8')
  atomicWriteFileSafe(abs, 'revoked.txt', outBytes, { expectedUid, prefix: '.revoked.tmp.' })
  return { removed: true, sha256: crypto.createHash('sha256').update(outBytes).digest('hex') }
}

function appendKeyToRevokedLocked (abs, key, label, expectedUid) {
  const { exists, raw, parsed } = validateRevokedLocked(abs, expectedUid)
  let lines
  if (exists && raw !== null) {
    if (parsed.keys.has(key)) {
      return { changed: false, sha256: parsed.sha256 }
    }
    lines = splitLfLines(raw.toString('utf8'))
  } else {
    lines = ['# Revoked P2P device public keys (64 hex chars) per line']
  }
  lines.push(formatAllowLine(key, label))
  const outBytes = Buffer.from(bumpAllowRev(lines).join('\n') + '\n', 'utf8')
  atomicWriteFileSafe(abs, 'revoked.txt', outBytes, { expectedUid, prefix: '.revoked.tmp.' })
  return { changed: true, sha256: crypto.createHash('sha256').update(outBytes).digest('hex') }
}

export function pairDevice (stateDir, pubkey, label = '', { expectedUid = currentUid(), forbiddenHomes = [], lockOpts = {} } = {}) {
  if (typeof pubkey !== 'string' || !HEX64_ANY_RE.test(pubkey)) {
    throw new UsageError('pubkey must be 64 hexadecimal characters')
  }
  const key = pubkey.toLowerCase()
  const lbl = validateLabel(label || '')

  const abs = ensureStateDir(stateDir, { expectedUid, forbiddenHomes })
  assertNoRestoreJournal(abs)
  const seedInfo = inspectSeed(abs, { expectedUid })
  if (seedInfo.public_key && key === seedInfo.public_key) {
    throw new UsageError('refusing to pair the server\'s own public key')
  }

  return withAllowLock(abs, () => {
    let rawAllow = null
    let existingLines
    try {
      rawAllow = openRegularReadSafe(path.join(abs, 'allow.txt'), { label: 'allow.txt', expectedUid, maxBytes: MAX_ALLOW_BYTES, maxNlink: 1 }).data
      existingLines = splitLfLines(rawAllow.toString('utf8'))
    } catch (e) {
      if (e.code === 'ENOENT') {
        existingLines = ['# One paired device public key (64 hex chars) per line']
      } else {
        throw e
      }
    }

    validateRevokedLocked(abs, expectedUid)

    let foundIdx = null
    let existingLabel = ''
    for (let i = 0; i < existingLines.length; i++) {
      const line = existingLines[i]
      const idx = line.indexOf('#')
      const before = idx >= 0 ? line.slice(0, idx) : line
      const comment = idx >= 0 ? line.slice(idx + 1) : ''
      const tok = before.replace(/^[ \t]+|[ \t]+$/g, '')
      if (HEX64_ANY_RE.test(tok) && tok.toLowerCase() === key) {
        foundIdx = i
        existingLabel = idx >= 0 ? comment.replace(/^[ \t]+|[ \t]+$/g, '') : ''
        break
      }
    }

    if (foundIdx !== null) {
      if (lbl && lbl !== existingLabel) {
        existingLines[foundIdx] = formatAllowLine(key, lbl)
        const outBytes = Buffer.from(bumpAllowRev(existingLines).join('\n') + '\n', 'utf8')
        atomicWriteFileSafe(abs, 'allow.txt', outBytes, { expectedUid, prefix: '.allow.tmp.' })
        const allowSha = crypto.createHash('sha256').update(outBytes).digest('hex')
        const { removed: unrevoked, sha256: revSha } = removeKeyFromRevokedLocked(abs, key, expectedUid)
        return {
          action: unrevoked ? 'paired' : 'updated',
          unrevoked,
          key,
          label: lbl,
          allow_sha: allowSha,
          revoked_sha: revSha
        }
      }
      const allowSha = crypto.createHash('sha256').update(rawAllow || Buffer.alloc(0)).digest('hex')
      const { removed: unrevoked, sha256: revSha } = removeKeyFromRevokedLocked(abs, key, expectedUid)
      return {
        action: unrevoked ? 'paired' : 'already_paired',
        unrevoked,
        key,
        label: existingLabel,
        allow_sha: allowSha,
        revoked_sha: revSha
      }
    }

    existingLines.push(formatAllowLine(key, lbl))
    const outBytes = Buffer.from(bumpAllowRev(existingLines).join('\n') + '\n', 'utf8')
    atomicWriteFileSafe(abs, 'allow.txt', outBytes, { expectedUid, prefix: '.allow.tmp.' })
    const allowSha = crypto.createHash('sha256').update(outBytes).digest('hex')
    const { removed: unrevoked, sha256: revSha } = removeKeyFromRevokedLocked(abs, key, expectedUid)
    return {
      action: 'paired',
      unrevoked,
      key,
      label: lbl,
      allow_sha: allowSha,
      revoked_sha: revSha
    }
  }, { expectedUid, ...lockOpts })
}

function sleepSync (ms) {
  if (ms <= 0) return
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms)
}

function waitForStatusAck (stateDir, writtenAtSec, waitSecs, predicate, { expectedUid = currentUid() } = {}) {
  const freshAndMatches = (doc) => {
    if (!doc) return false
    const ts = parseIsoTs(doc.ts)
    if (ts === null) return false
    const now = Date.now() / 1000
    if ((now - ts) > STATUS_FRESH_SECS || ts < (writtenAtSec - 0.002)) return false
    return Boolean(predicate(doc))
  }

  const first = readStatusJson(stateDir, { expectedUid })
  if (first.state !== 'ok' || !first.doc) return false
  if (freshAndMatches(first.doc)) return true
  const ts = parseIsoTs(first.doc.ts)
  if (waitSecs <= 0 || ts === null || ((Date.now() / 1000) - ts) >= STATUS_FRESH_SECS) return false

  const deadline = Date.now() + waitSecs * 1000
  while (Date.now() < deadline) {
    sleepSync(Math.min(200, Math.max(10, deadline - Date.now())))
    const next = readStatusJson(stateDir, { expectedUid })
    if (next.state === 'ok' && freshAndMatches(next.doc)) return true
  }
  return false
}

export function unpairDevice (stateDir, target, { waitSecs = 5.0, expectedUid = currentUid(), forbiddenHomes = [], lockOpts = {} } = {}) {
  const q = typeof target === 'string' ? target.trim() : ''
  if (!q) throw new UsageError('missing key or label to unpair')

  let abs
  try {
    abs = validateExistingStateDir(stateDir, { expectedUid, forbiddenHomes }).abs
  } catch (e) {
    if (e.code === 'ENOENT') {
      throw new Error(`no paired device matching ${JSON.stringify(q)} (allow.txt does not exist)`)
    }
    throw e
  }
  assertNoRestoreJournal(abs)

  let ast = null
  let rst = null
  try { ast = fs.lstatSync(path.join(abs, 'allow.txt')) } catch (e) { if (e.code !== 'ENOENT') throw e }
  try { rst = fs.lstatSync(path.join(abs, 'redeemed')) } catch (e) { if (e.code !== 'ENOENT') throw e }
  if (!ast && !rst) {
    throw new Error(`no paired device matching ${JSON.stringify(q)} (allow.txt does not exist)`)
  }
  if (ast && (ast.isSymbolicLink() || !ast.isFile())) {
    throw new SafeFsError('allow.txt must be a regular file (not a symlink)', 'NOT_REGULAR')
  }
  if (rst && (rst.isSymbolicLink() || !rst.isDirectory())) {
    throw new SafeFsError('redeemed/ must be a real directory (not a symlink)', 'NOT_DIR')
  }

  const seedInfo = inspectSeed(abs, { expectedUid })
  let res
  withAllowLock(abs, () => {
    try { recoverRedeemedTempLinks(abs, { expectedUid }) } catch {}
    let eff = readEffectiveDevices(abs, { serverPk: seedInfo.public_key, expectedUid })
    // If redeemed/ failed ONLY due to nlink >= 3 (which server.mjs still authorizes), fall back
    // to reading redeemed/ with relaxed maxNlink so operators can still revoke that device key.
    if (!eff.ok && eff.redeemed && eff.redeemed.error_code === 'HARDLINK') {
      eff = readEffectiveDevices(abs, { serverPk: seedInfo.public_key, expectedUid, redeemedMaxNlink: Number.POSITIVE_INFINITY })
    }
    if (!eff.ok) throw new Error(eff.errors.join('; '))

    const matches = HEX64_ANY_RE.test(q)
      ? eff.entries.filter(e => e.key === q.toLowerCase())
      : eff.entries.filter(e => e.label === q)

    if (matches.length === 0) throw new Error(`no paired device matching ${JSON.stringify(q)}`)
    if (matches.length > 1) {
      const prefixes = matches.map(e => e.key.slice(0, 8)).join(', ')
      throw new UsageError(`ambiguous label ${JSON.stringify(q)} matches ${matches.length} keys (${prefixes}); unpair by full 64-hex key`)
    }

    const matched = matches[0]
    const targetKey = matched.key
    const targetLabel = matched.label
    const writtenAt = Date.now() / 1000

    let newAllowSha = eff.allow.sha256
    let allowModified = false
    if (matched.in_allow) {
      const raw = openRegularReadSafe(path.join(abs, 'allow.txt'), { label: 'allow.txt', expectedUid, maxBytes: MAX_ALLOW_BYTES, maxNlink: 1 }).data
      const kept = []
      for (const line of splitLfLines(raw.toString('utf8'))) {
        const idx = line.indexOf('#')
        const before = (idx >= 0 ? line.slice(0, idx) : line).replace(/^[ \t]+|[ \t]+$/g, '')
        if (HEX64_ANY_RE.test(before) && before.toLowerCase() === targetKey) continue
        kept.push(line)
      }
      const outBytes = Buffer.from(bumpAllowRev(kept).join('\n') + '\n', 'utf8')
      atomicWriteFileSafe(abs, 'allow.txt', outBytes, { expectedUid, prefix: '.allow.tmp.' })
      newAllowSha = crypto.createHash('sha256').update(outBytes).digest('hex')
      allowModified = true
    }

    // Always write a durable revocation tombstone to revoked.txt (for both manual allow.txt
    // and redeemed/ keys) so restoring an older same-identity backup can never reauthorize an
    // unpaired device. Re-pairing via `hermes-p2p pair <key>` removes it from revoked.txt.
    const r = appendKeyToRevokedLocked(abs, targetKey, targetLabel, expectedUid)
    const revModified = r.changed
    const newRevSha = r.sha256

    res = {
      key: targetKey,
      label: targetLabel,
      source: matched.source,
      allow_sha: newAllowSha,
      revoked_sha: newRevSha,
      redeemed_sha: eff.redeemed.sha256,
      writtenAt,
      allowModified,
      revModified
    }
  }, { expectedUid, forbiddenHomes, ...lockOpts })

  const acked = waitForStatusAck(abs, res.writtenAt, waitSecs, doc => {
    if (res.allowModified && doc.allow_sha !== res.allow_sha) return false
    if (res.revModified && doc.revoked_sha !== res.revoked_sha) return false
    return true
  }, { expectedUid })

  return {
    key: res.key,
    label: res.label,
    source: res.source,
    allow_sha: res.allow_sha,
    revoked_sha: res.revoked_sha,
    redeemed_sha: res.redeemed_sha,
    acked
  }
}

export function createInvite (stateDir, {
  label = null,
  ttlSecs = INVITE_DEFAULT_TTL_SECS,
  nameHint = null,
  bootstrap = null,
  now = null,
  secretBytes = null,
  expectedUid = currentUid(),
  forbiddenHomes = [],
  lockOpts = {}
} = {}) {
  const ttl = parseTtlSecs(ttlSecs)
  let abs
  try {
    abs = validateExistingStateDir(stateDir, { expectedUid, requireMode0700: true, forbiddenHomes }).abs
  } catch (e) {
    if (e.code === 'ENOENT') throw new Error('no server.seed exists — run `hermes-p2p key` first')
    throw e
  }
  assertNoRestoreJournal(abs)

  const seedInfo = inspectSeed(abs, { expectedUid })
  if (seedInfo.state === 'dir_missing' || seedInfo.state === 'missing') {
    throw new Error('no server.seed exists — run `hermes-p2p key` first')
  }
  if (seedInfo.state !== 'ok') {
    throw new Error(`server.seed is unusable (${seedInfo.error})`)
  }
  if (seedInfo.dir_mode !== 0o700) {
    throw new SafeFsError(`${abs} has mode ${seedInfo.dir_mode.toString(8).padStart(4, '0')}, expected 0700; tighten it with: chmod 0700 ${abs}`, 'BAD_PERMS')
  }
  const serverPk = seedInfo.public_key

  let cleanLabel = null
  if (label !== null && label !== undefined) {
    cleanLabel = validateLabel(label)
    if (!cleanLabel) throw new UsageError('label must not be empty (omit --label to use an automatic label)')
  }
  const cleanHint = nameHint !== null && nameHint !== undefined ? sanitizeNameHint(nameHint) : null

  let normBoot = null
  if (bootstrap !== null && bootstrap !== undefined) {
    if (bootstrap.length === 0) {
      normBoot = null
    } else if (bootstrap.length > INVITE_MAX_BOOTSTRAP) {
      throw new UsageError(`bootstrap has ${bootstrap.length} entries (invite max is ${INVITE_MAX_BOOTSTRAP})`)
    } else {
      normBoot = bootstrap.map(b => parseBootstrapSpec(b).spec)
    }
  }

  return withAllowLock(abs, () => {
    const al = readAllowlist(abs, { expectedUid })
    if (al.state === 'missing') {
      throw new Error('allow.txt is missing (sidecar fails closed and denies all peers — recreate it with: hermes-p2p key)')
    }
    if (al.state !== 'ok') throw new Error(`allow.txt is unusable (${al.state})`)
    const red = readRedeemed(abs, { serverPk, expectedUid, recover: true })
    if (!red.ok) throw new Error(`redeemed/ is unusable (${red.error})`)
    const rev = readRevoked(abs, { expectedUid })
    if (!rev.ok) throw new Error(`revoked.txt is unusable (${rev.error})`)

    const createdAt = now === null ? Math.floor(Date.now() / 1000) : Math.trunc(now)
    const expiresAt = createdAt + ttl
    const redeemedIds = new Set(Object.keys(red.records))
    let existing = readInvites(abs, { redeemedIds, now: createdAt, expectedUid })
    if (existing.state !== 'ok' && existing.state !== 'absent') {
      throw new Error(existing.error || `invites/ is ${existing.state}`)
    }
    if (existing.state === 'ok' && existing.dir_mode !== 0o700) {
      throw new SafeFsError(
        `${path.join(abs, 'invites')} has mode ${existing.dir_mode.toString(8).padStart(4, '0')}, expected 0700; tighten it with: chmod 0700 ${path.join(abs, 'invites')}`,
        'BAD_PERMS'
      )
    }

    const invDir = path.join(abs, 'invites')
    if (existing.state === 'ok' && existing.expired.length > 0) {
      let pruned = false
      for (const expItem of existing.expired) {
        const expPath = path.join(invDir, `${expItem.id}.json`)
        try {
          const est = fs.lstatSync(expPath)
          if (!est.isSymbolicLink() && est.isFile()) {
            fs.unlinkSync(expPath)
            pruned = true
          }
        } catch {}
      }
      if (pruned) {
        fsyncDirBestEffort(invDir)
        existing = readInvites(abs, { redeemedIds, now: createdAt, expectedUid })
      }
    }

    if (existing.pending.length >= INVITE_MAX_PENDING) {
      throw new Error(`too many pending invites (${existing.pending.length}/${INVITE_MAX_PENDING}); revoke one with invite-revoke <id> or wait for expiry`)
    }
    if (existing.total_files >= INVITE_MAX_FILES) {
      throw new Error(`too many invite files in ${invDir} (${existing.total_files}); clean up unexpected files in invites/`)
    }

    // Ensure invites/ exists with 0700
    let createdInvDir = false
    try {
      fs.mkdirSync(invDir, { mode: 0o700 })
      createdInvDir = true
    } catch (e) {
      if (e.code !== 'EEXIST') throw e
    }
    const ist = fs.lstatSync(invDir)
    if (ist.isSymbolicLink() || !ist.isDirectory()) {
      throw new SafeFsError(`${invDir} must be a real directory (not a symlink)`, 'NOT_DIR')
    }
    if (createdInvDir) {
      fs.chmodSync(invDir, 0o700)
      fsyncDirBestEffort(abs)
    } else if ((ist.mode & 0o777) !== 0o700) {
      throw new SafeFsError(`${invDir} has mode ${(ist.mode & 0o777).toString(8).padStart(4, '0')}, expected 0700`, 'BAD_PERMS')
    }

    const tBytes = secretBytes ? Buffer.from(secretBytes) : crypto.randomBytes(32)
    const mat = deriveInviteMaterial(tBytes)
    const invId = mat.id
    const finalLabel = cleanLabel !== null ? cleanLabel : `invite-${invId.slice(0, 8)}`

    const code = encodeInvite(serverPk, tBytes, expiresAt, {
      nameHint: cleanHint,
      bootstrap: normBoot
    })

    // Plaintext t and auth NEVER touch disk — only listener_seed and sha256(auth).
    const record = {
      version: 1,
      id: invId,
      listener_seed: mat.listenerSeedHex,
      listener_public_key: mat.listenerPublicKeyHex,
      auth_sha256: mat.authSha256,
      label: finalLabel,
      created_at: createdAt,
      expires_at: expiresAt
    }
    const payloadBytes = Buffer.from(JSON.stringify(record, null, 2) + '\n', 'utf8')
    const recPath = path.join(invDir, `${invId}.json`)
    const fd = fs.openSync(recPath, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
    try {
      fs.fchmodSync(fd, 0o600)
      writeAllSync(fd, payloadBytes)
      fs.fsyncSync(fd)
    } finally {
      fs.closeSync(fd)
      tBytes.fill(0)
      mat.listenerSeed.fill(0)
      mat.auth.fill(0)
    }
    fsyncDirBestEffort(invDir)

    return {
      id: invId,
      label: finalLabel,
      created_at: createdAt,
      expires_at: expiresAt,
      ttl_secs: ttl,
      name_hint: cleanHint,
      bootstrap: normBoot,
      code
    }
  }, { expectedUid, forbiddenHomes, ...lockOpts })
}

export function revokeInvite (stateDir, inviteId, { waitSecs = 5.0, expectedUid = currentUid(), forbiddenHomes = [], lockOpts = {} } = {}) {
  const rawId = typeof inviteId === 'string' ? inviteId.trim() : ''
  if (!HEX32_ANY_RE.test(rawId)) {
    throw new UsageError('invite id must be 32 hexadecimal characters')
  }
  const invId = rawId.toLowerCase()

  let abs
  try {
    abs = validateExistingStateDir(stateDir, { expectedUid, forbiddenHomes }).abs
  } catch (e) {
    if (e.code === 'ENOENT') throw new Error(`no invite found with id ${JSON.stringify(invId)}`)
    throw e
  }
  assertNoRestoreJournal(abs)

  let deletedInvite = false
  let deletedAt = null
  const invDir = path.join(abs, 'invites')
  let invDirSt = null
  try { invDirSt = fs.lstatSync(invDir) } catch (e) { if (e.code !== 'ENOENT') throw e }
  if (invDirSt) {
    if (invDirSt.isSymbolicLink() || !invDirSt.isDirectory()) {
      throw new SafeFsError('invites/ must be a real directory (not a symlink)', 'NOT_DIR')
    }
    const invPath = path.join(invDir, `${invId}.json`)
    let fst = null
    try { fst = fs.lstatSync(invPath) } catch (e) { if (e.code !== 'ENOENT') throw e }
    if (fst) {
      if (fst.isSymbolicLink() || !fst.isFile()) {
        throw new SafeFsError(`invites/${invId}.json must be a regular file (not a symlink)`, 'NOT_REGULAR')
      }
      deletedAt = Date.now() / 1000
      try {
        fs.unlinkSync(invPath)
        deletedInvite = true
        fsyncDirBestEffort(invDir)
      } catch (e) {
        if (e.code !== 'ENOENT') throw e
      }
    }
  }

  let inviteAcked = false
  if (deletedInvite && deletedAt !== null) {
    inviteAcked = waitForStatusAck(abs, deletedAt, waitSecs, doc => {
      if (!Array.isArray(doc.pending_invites)) return false
      return doc.pending_invites.every(p => !(p && typeof p === 'object' && p.id === invId))
    }, { expectedUid })
  }

  // Check redeemed/<id>.json AFTER waiting for sidecar ack (closes revoke-vs-redeem race).
  const seedInfo = inspectSeed(abs, { expectedUid })
  const redDir = path.join(abs, 'redeemed')
  let redDirSt = null
  try { redDirSt = fs.lstatSync(redDir) } catch (e) { if (e.code !== 'ENOENT') throw e }
  if (redDirSt && (redDirSt.isSymbolicLink() || !redDirSt.isDirectory())) {
    throw new SafeFsError('redeemed/ must be a real directory (not a symlink)', 'NOT_DIR')
  }

  let redExists = false
  if (redDirSt) {
    try {
      fs.lstatSync(path.join(redDir, `${invId}.json`))
      redExists = true
    } catch {}
  }

  if (redExists) {
    let red = readRedeemed(abs, { serverPk: seedInfo.public_key, expectedUid, recover: true })
    // Mirror unpairDevice fallback: if redeemed/ failed ONLY due to nlink >= 3 (which server.mjs still authorizes),
    // relax maxNlink so operators can still revoke the redeemed device key.
    if (!red.ok && red.error_code === 'HARDLINK') {
      red = readRedeemed(abs, { serverPk: seedInfo.public_key, expectedUid, recover: true, maxNlink: Number.POSITIVE_INFINITY })
    }
    if (!red.ok) throw new Error(`redeemed/ is unusable (${red.error})`)
    const rec = red.records[invId]
    if (!rec) throw new Error(`redeemed/${invId}.json could not be loaded`)
    const devKey = rec.device_public_key
    const devLabel = rec.label

    let mut
    withAllowLock(abs, () => {
      const al = readAllowlist(abs, { expectedUid })
      if (al.state === 'symlink' || al.state === 'unreadable') {
        throw new Error(`allow.txt is ${al.state}`)
      }
      const writtenAt = Date.now() / 1000
      let newAllowSha = al.sha256
      let removedFromAllow = false
      if (al.state === 'ok' && al.keys.has(devKey)) {
        const raw = openRegularReadSafe(path.join(abs, 'allow.txt'), { label: 'allow.txt', expectedUid, maxBytes: MAX_ALLOW_BYTES, maxNlink: 1 }).data
        const kept = []
        for (const line of splitLfLines(raw.toString('utf8'))) {
          const idx = line.indexOf('#')
          const before = (idx >= 0 ? line.slice(0, idx) : line).replace(/^[ \t]+|[ \t]+$/g, '')
          if (HEX64_ANY_RE.test(before) && before.toLowerCase() === devKey) continue
          kept.push(line)
        }
        const outBytes = Buffer.from(bumpAllowRev(kept).join('\n') + '\n', 'utf8')
        atomicWriteFileSafe(abs, 'allow.txt', outBytes, { expectedUid, prefix: '.allow.tmp.' })
        newAllowSha = crypto.createHash('sha256').update(outBytes).digest('hex')
        removedFromAllow = true
      }

      const { changed: revChanged, sha256: newRevSha } = appendKeyToRevokedLocked(abs, devKey, devLabel, expectedUid)
      const alreadyRevoked = !revChanged && !removedFromAllow
      mut = { writtenAt, newAllowSha, removedFromAllow, revChanged, newRevSha, alreadyRevoked }
    }, { expectedUid, forbiddenHomes, ...lockOpts })

    const devAcked = mut.alreadyRevoked
      ? true
      : waitForStatusAck(abs, mut.writtenAt, waitSecs, doc => {
        if (mut.removedFromAllow && doc.allow_sha !== mut.newAllowSha) return false
        if (mut.revChanged && doc.revoked_sha !== mut.newRevSha) return false
        return true
      }, { expectedUid })

    return {
      id: invId,
      deleted_invite: deletedInvite,
      invite_acked: inviteAcked,
      was_redeemed: true,
      device_key: devKey,
      device_label: devLabel,
      already_revoked: mut.alreadyRevoked,
      device_acked: devAcked
    }
  }

  if (!deletedInvite) {
    throw new Error(`no invite found with id ${JSON.stringify(invId)}`)
  }

  return {
    id: invId,
    deleted_invite: true,
    invite_acked: inviteAcked,
    was_redeemed: false,
    device_key: null,
    device_label: null,
    already_revoked: false,
    device_acked: false
  }
}

// ---------- Instance config parsing & D5 root runuser re-exec ----------

export function validateInstanceName (name) {
  if (typeof name !== 'string' || !INSTANCE_NAME_RE.test(name)) {
    throw new UsageError(`invalid instance name ${JSON.stringify(name)} (expected lowercase [a-z0-9][a-z0-9-]{0,31})`)
  }
  return name
}

export function readRootInstanceConfig (instanceName, { configDir = process.env.HERMES_P2P_CONFIG_DIR || '/etc/hermes-p2p', requireRootOwned = true } = {}) {
  const inst = validateInstanceName(instanceName)
  const cfgPath = path.join(configDir, `${inst}.env`)
  if (requireRootOwned) {
    validateTrustedAncestry(configDir, { expectedUid: 0 })
  }
  const expectedUid = requireRootOwned ? 0 : null
  const { stat, data } = openRegularReadSafe(cfgPath, { label: cfgPath, expectedUid, maxBytes: 65536, maxNlink: 1 })
  if ((stat.mode & 0o022) !== 0) {
    throw new SafeFsError(`${cfgPath} must not be group/world-writable`, 'BAD_PERMS')
  }
  const values = {}
  for (const line of splitLfLines(decodeUtf8StrictNoBom(data))) {
    const trimmed = line.trim()
    if (!trimmed || trimmed.startsWith('#')) continue
    const m = /^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/.exec(trimmed)
    if (!m) continue
    let val = m[2].trim()
    if (val.length >= 2 && ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'")))) {
      val = val.slice(1, -1)
    }
    values[m[1]] = val
  }
  return { path: cfgPath, values }
}

const SAFE_USERNAME_RE = /^[a-z_][a-z0-9_-]{0,31}$/

export function maybeReexecAsKeyHolder ({
  euid = currentUid(),
  instanceName = 'default',
  configDir = process.env.HERMES_P2P_CONFIG_DIR || '/etc/hermes-p2p',
  runuserBin = undefined,
  nodeBin = process.execPath,
  scriptPath,
  rawArgs = [],
  requireRootConfig = true,
  stdio = 'inherit',
  input = undefined,
  encoding = undefined,
  spawnFn = spawnSync
} = {}) {
  if (euid !== 0) return { reexeced: false }

  const realEuid = currentUid()
  const hooksAllowed = allowTestHooks({ euid: realEuid })
  const effectiveRequireRoot = realEuid === 0 ? true : requireRootConfig
  const resolvedRunuserBin = runuserBin !== undefined
    ? runuserBin
    : (hooksAllowed && process.env.HERMES_P2P_RUNUSER_BIN ? process.env.HERMES_P2P_RUNUSER_BIN : '/usr/sbin/runuser')

  const cfg = readRootInstanceConfig(instanceName, { configDir, requireRootOwned: effectiveRequireRoot })
  const user = cfg.values.KEYHOLDER_USER
  if (!user || !SAFE_USERNAME_RE.test(user) || isRootUidAccount(user)) {
    throw new SafeFsError(`instance config ${cfg.path} is missing a valid non-root KEYHOLDER_USER`, 'BAD_CONFIG')
  }

  const cleanEnv = {
    PATH: '/usr/local/bin:/usr/bin:/bin',
    LANG: process.env.LANG || 'C.UTF-8',
    HOME: '/tmp'
  }
  // Never pass test-hook env vars (HERMES_P2P_FLOCK_BIN, _RUNUSER_BIN, _TEST_FORCE_ROOT, _NODE) through cleanEnv!
  for (const k of ['HERMES_P2P_CONFIG_DIR', 'HERMES_P2P_STATE', 'HERMES_P2P_BOOTSTRAP']) {
    if (process.env[k]) cleanEnv[k] = process.env[k]
  }

  const spawnOpts = { stdio, env: cleanEnv }
  if (input !== undefined) spawnOpts.input = input
  if (encoding !== undefined) spawnOpts.encoding = encoding
  if (stdio !== 'inherit') spawnOpts.maxBuffer = 20 * 1024 * 1024

  const r = spawnFn(resolvedRunuserBin, ['-u', user, '--', nodeBin, scriptPath, ...rawArgs], spawnOpts)
  if (r.error) {
    throw new Error(`failed to drop privileges via ${resolvedRunuserBin}: ${r.error.code || r.error.message}`)
  }
  return { reexeced: true, status: r.status ?? 1, stdout: r.stdout, stderr: r.stderr, user }
}

// ---------- D12 Backup & Restore (safe tar, owner-equivalent 0600, full validation) ----------

const BACKUP_ALLOWED_EXACT = new Set(['server.seed', 'allow.txt', 'revoked.txt'])
const BACKUP_MANIFEST_NAME = 'manifest.json'
const MAX_BACKUP_ARCHIVE_BYTES = 16 * 1024 * 1024

function isAllowedBackupEntry (entryPath) {
  if (!entryPath || entryPath.includes('\0') || entryPath.startsWith('/')) return false
  const norm = entryPath.replace(/^\.\//, '')
  if (norm === '' || norm === '.' || norm === 'redeemed' || norm === 'redeemed/') return true
  const parts = norm.split('/')
  if (parts.some(p => p === '..' || p === '.' || p === '')) return false
  if (parts.length === 1) {
    return BACKUP_ALLOWED_EXACT.has(parts[0]) || parts[0] === BACKUP_MANIFEST_NAME
  }
  if (parts.length === 2 && parts[0] === 'redeemed') {
    return parts[1].endsWith('.json') && HEX32_LOWER_RE.test(parts[1].slice(0, -5))
  }
  return false
}

function writeNewFileSafe (dirPath, filename, dataBuf, mode = 0o600) {
  const dst = path.join(dirPath, filename)
  const fd = fs.openSync(dst, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode)
  try {
    fs.fchmodSync(fd, mode)
    writeAllSync(fd, dataBuf)
    fs.fsyncSync(fd)
  } finally {
    fs.closeSync(fd)
  }
  return dst
}

function copyRegularFileSafe (srcPath, dstDir, dstName, { expectedUid = currentUid(), maxBytes = MAX_ALLOW_BYTES, maxNlink = 1, zeroAfter = false } = {}) {
  const { data } = openRegularReadSafe(srcPath, { label: dstName, expectedUid, maxBytes, maxNlink })
  try {
    const sha256 = crypto.createHash('sha256').update(data).digest('hex')
    writeNewFileSafe(dstDir, dstName, data, 0o600)
    return { sha256 }
  } finally {
    if (zeroAfter) data.fill(0)
  }
}

function resolveRealOrLexical (p) {
  try {
    return fs.realpathSync(p)
  } catch {
    return path.resolve(p)
  }
}

export function assertSidecarNotRunning (abs, { expectedUid = currentUid(), forbiddenHomes = [], lockOpts = {} } = {}) {
  const lock = acquireServerQuiescenceLock(abs, { expectedUid, forbiddenHomes, ...lockOpts })
  lock.release()
}

const STALE_STAGE_DIR_PATTERNS = [
  /^\.tmp\.backup\.[A-Za-z0-9_-]{6,}$/,
  RESTORE_STAGE_BASENAME_RE,
  /^\.tmp\.redeemed-old\.[0-9]+\.[0-9a-f]{8}$/,
  /^\.tmp\.redeemed-new\.[0-9]+\.[0-9a-f]{8}$/,
  /^\.tmp\.rollback-red-old\.[0-9]+\.[0-9a-f]{8}$/,
  /^\.tmp\.rollback-red-new\.[0-9]+\.[0-9a-f]{8}$/
]
const STALE_TEMP_FILE_PATTERNS = [
  /^\.tmp\.restore-journal\.log\.[0-9]+\.[0-9a-f]{8}$/
]
const STAGE_WIPE_REL_PATHS = new Set(['server.seed', 'input.tar', 'extracted/server.seed'])

function matchesStageDirPattern (name, { allowRecovery = false } = {}) {
  if (typeof name !== 'string' || !name) return false
  if (STALE_STAGE_DIR_PATTERNS.some(re => re.test(name))) return true
  if (allowRecovery && RECOVERY_DIR_BASENAME_RE.test(name)) return true
  return false
}

function resolveConfinedStateRoot (stateRoot, { expectedUid = currentUid() } = {}) {
  const rootAbs = path.resolve(stateRoot)
  let rootSt
  try {
    rootSt = fs.lstatSync(rootAbs)
  } catch {
    return null
  }
  if (rootSt.isSymbolicLink() || !rootSt.isDirectory()) return null
  if (expectedUid !== null && rootSt.uid !== expectedUid) return null
  let realRoot
  try {
    realRoot = fs.realpathSync(rootAbs)
  } catch {
    return null
  }
  if (realRoot !== rootAbs) return null
  return { rootAbs: realRoot, rootSt }
}

function verifyConfinedDirChain (rootAbs, rootSt, dirPath, { expectedUid = currentUid() } = {}) {
  const resolved = path.resolve(dirPath)
  if (resolved === rootAbs || !isPathInsideDir(resolved, rootAbs)) return null
  const rel = path.relative(rootAbs, resolved)
  if (!rel || rel.startsWith('..') || path.isAbsolute(rel)) return null
  const parts = rel.split(path.sep)
  let cur = rootAbs
  let lastSt = rootSt
  for (const part of parts) {
    if (!part || part === '.' || part === '..' || part.includes('\0')) return null
    cur = path.join(cur, part)
    let st
    try {
      st = fs.lstatSync(cur)
    } catch {
      return null
    }
    if (st.isSymbolicLink() || !st.isDirectory()) return null
    if (st.dev !== rootSt.dev) return null
    if (expectedUid !== null && st.uid !== expectedUid) return null
    lastSt = st
  }
  let realCur
  try {
    realCur = fs.realpathSync(cur)
  } catch {
    return null
  }
  if (realCur !== cur || !isPathInsideDir(realCur, rootAbs)) return null
  return { dirPath: cur, dirSt: lastSt }
}

function wipeConfinedRegularFileBestEffort (rootAbs, rootSt, parentDir, fileName, { expectedUid = currentUid() } = {}) {
  if (!fileName || fileName === '.' || fileName === '..' || fileName.includes('/') || fileName.includes('\\') || fileName.includes('\0')) return
  let fd
  try {
    const parentInfo = verifyConfinedDirChain(rootAbs, rootSt, parentDir, { expectedUid })
    if (!parentInfo) return
    const filePath = path.join(parentInfo.dirPath, fileName)
    const st = fs.lstatSync(filePath)
    if (st.isSymbolicLink() || !st.isFile()) return
    if (st.dev !== rootSt.dev) return
    if (expectedUid !== null && st.uid !== expectedUid) return
    if (st.nlink !== 1) return
    if (st.size <= 0 || st.size > MAX_BACKUP_ARCHIVE_BYTES) return
    const realFile = fs.realpathSync(filePath)
    if (realFile !== filePath || !isPathInsideDir(realFile, rootAbs)) return

    fd = fs.openSync(filePath, fs.constants.O_RDWR | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
    const fst = fs.fstatSync(fd)
    if (!fst.isFile() || fst.dev !== st.dev || fst.ino !== st.ino || fst.dev !== rootSt.dev) return
    if (expectedUid !== null && fst.uid !== expectedUid) return
    if (fst.nlink !== 1 || fst.size !== st.size || fst.size <= 0 || fst.size > MAX_BACKUP_ARCHIVE_BYTES) return

    // Re-verify parent chain and leaf identity immediately before overwriting a single byte.
    const parentAgain = verifyConfinedDirChain(rootAbs, rootSt, parentDir, { expectedUid })
    if (!parentAgain || parentAgain.dirSt.dev !== parentInfo.dirSt.dev || parentAgain.dirSt.ino !== parentInfo.dirSt.ino) return
    const stAgain = fs.lstatSync(filePath)
    if (stAgain.isSymbolicLink() || !stAgain.isFile() || stAgain.dev !== fst.dev || stAgain.ino !== fst.ino || stAgain.nlink !== 1) return

    const zeros = Buffer.alloc(Math.min(65536, fst.size))
    let rem = fst.size
    let pos = 0
    while (rem > 0) {
      const chunk = rem >= zeros.length ? zeros : zeros.subarray(0, rem)
      const n = fs.writeSync(fd, chunk, 0, chunk.length, pos)
      if (n <= 0) break
      pos += n
      rem -= n
    }
    try { fs.fsyncSync(fd) } catch {}
  } catch {} finally {
    if (fd !== undefined) {
      try { fs.closeSync(fd) } catch {}
    }
  }
}

function safeRemoveConfinedDir (rootAbs, rootSt, dirPath, { expectedUid = currentUid(), wipeRelPaths = null, relPrefix = '', depth = 0 } = {}) {
  if (depth > 8) return false
  const verified = verifyConfinedDirChain(rootAbs, rootSt, dirPath, { expectedUid })
  if (!verified) return false

  let names
  try {
    names = fs.readdirSync(verified.dirPath)
  } catch {
    return false
  }

  let allRemoved = true
  for (const name of names) {
    if (!name || name === '.' || name === '..' || name.includes('/') || name.includes('\0')) {
      allRemoved = false
      continue
    }
    const childPath = path.join(verified.dirPath, name)
    const childRel = relPrefix ? `${relPrefix}/${name}` : name
    let cst
    try {
      cst = fs.lstatSync(childPath)
    } catch {
      continue
    }
    if (cst.isSymbolicLink()) {
      // Never follow or write through a symlink; only unlink the link entry inside the verified dir.
      const recheck = verifyConfinedDirChain(rootAbs, rootSt, verified.dirPath, { expectedUid })
      if (!recheck || recheck.dirSt.dev !== verified.dirSt.dev || recheck.dirSt.ino !== verified.dirSt.ino) return false
      try { fs.unlinkSync(childPath) } catch { allRemoved = false }
      continue
    }
    if (cst.isDirectory()) {
      if (cst.dev !== rootSt.dev || (expectedUid !== null && cst.uid !== expectedUid)) {
        allRemoved = false
        continue
      }
      if (!safeRemoveConfinedDir(rootAbs, rootSt, childPath, { expectedUid, wipeRelPaths, relPrefix: childRel, depth: depth + 1 })) {
        allRemoved = false
      }
      continue
    }
    if (cst.isFile()) {
      if (wipeRelPaths && wipeRelPaths.has(childRel)) {
        wipeConfinedRegularFileBestEffort(rootAbs, rootSt, verified.dirPath, name, { expectedUid })
      }
      const recheck = verifyConfinedDirChain(rootAbs, rootSt, verified.dirPath, { expectedUid })
      if (!recheck || recheck.dirSt.dev !== verified.dirSt.dev || recheck.dirSt.ino !== verified.dirSt.ino) return false
      try { fs.unlinkSync(childPath) } catch { allRemoved = false }
      continue
    }
    const recheck = verifyConfinedDirChain(rootAbs, rootSt, verified.dirPath, { expectedUid })
    if (!recheck || recheck.dirSt.dev !== verified.dirSt.dev || recheck.dirSt.ino !== verified.dirSt.ino) return false
    try { fs.unlinkSync(childPath) } catch { allRemoved = false }
  }

  if (allRemoved) {
    const recheck = verifyConfinedDirChain(rootAbs, rootSt, verified.dirPath, { expectedUid })
    if (!recheck || recheck.dirSt.dev !== verified.dirSt.dev || recheck.dirSt.ino !== verified.dirSt.ino) return false
    try { fs.rmdirSync(verified.dirPath) } catch { allRemoved = false }
  }
  return allRemoved
}

function secureRemoveStageDir (stateRoot, dirPath, { expectedUid = currentUid(), allowRecovery = false } = {}) {
  try {
    const root = resolveConfinedStateRoot(stateRoot, { expectedUid })
    if (!root) return
    const targetAbs = path.resolve(dirPath)
    if (path.dirname(targetAbs) !== root.rootAbs) return
    const base = path.basename(targetAbs)
    if (!matchesStageDirPattern(base, { allowRecovery })) return
    const st = fs.lstatSync(targetAbs)
    if (st.isSymbolicLink() || !st.isDirectory()) return
    if (st.dev !== root.rootSt.dev) return
    if (expectedUid !== null && st.uid !== expectedUid) return
    safeRemoveConfinedDir(root.rootAbs, root.rootSt, targetAbs, { expectedUid, wipeRelPaths: STAGE_WIPE_REL_PATHS })
  } catch {}
}

export function cleanupStaleStageTemps (abs, { expectedUid = currentUid(), excludeName = null, excludeNames = null, lockHeld = false } = {}) {
  if (!lockHeld) {
    throw new LockError('stale-temp cleanup requires holding the exclusive state lock', 'LOCK_REQUIRED')
  }
  try {
    const root = resolveConfinedStateRoot(abs, { expectedUid })
    if (!root) return

    const journalInfo = inspectRestoreJournal(root.rootAbs, { expectedUid })
    if (journalInfo.exists && !journalInfo.valid) {
      // Corrupt or unreadable restore journal: fail closed and never sweep temp entries.
      return
    }
    const protectedNames = new Set()
    if (excludeName) protectedNames.add(excludeName)
    if (excludeNames) {
      for (const n of excludeNames) {
        if (n) protectedNames.add(n)
      }
    }
    if (journalInfo.exists && journalInfo.valid && journalInfo.journal) {
      if (journalInfo.journal.stage_dir) protectedNames.add(journalInfo.journal.stage_dir)
      if (journalInfo.journal.recovery_dir) protectedNames.add(journalInfo.journal.recovery_dir)
    }

    for (const name of fs.readdirSync(root.rootAbs)) {
      if (protectedNames.has(name)) continue
      const p = path.join(root.rootAbs, name)
      if (STALE_STAGE_DIR_PATTERNS.some(re => re.test(name))) {
        try {
          const st = fs.lstatSync(p)
          if (!st.isSymbolicLink() && st.isDirectory() && st.dev === root.rootSt.dev && (expectedUid === null || st.uid === expectedUid)) {
            secureRemoveStageDir(root.rootAbs, p, { expectedUid })
          }
        } catch {}
        continue
      }
      if (STALE_TEMP_FILE_PATTERNS.some(re => re.test(name))) {
        try {
          const st = fs.lstatSync(p)
          if (!st.isSymbolicLink() && st.isFile() && st.dev === root.rootSt.dev && (expectedUid === null || st.uid === expectedUid)) {
            const realFile = fs.realpathSync(p)
            if (realFile === p && isPathInsideDir(realFile, root.rootAbs)) {
              fs.unlinkSync(p)
            }
          }
        } catch {}
      }
    }
  } catch {}
}

export function createStateBackupBuffer (stateDir, { expectedUid = currentUid(), instanceName = 'default', forbiddenHomes = [], tarBin = 'tar', lockOpts = {}, checkNotRunning = true } = {}) {
  const { abs } = validateExistingStateDir(stateDir, { expectedUid, requireMode0700: true, forbiddenHomes })

  return withAllowLock(abs, () => {
    const runBody = () => {
      assertNoRestoreJournal(abs)
      cleanupStaleStageTemps(abs, { expectedUid, lockHeld: true })

      const seed = inspectSeed(abs, { expectedUid })
      if (seed.state !== 'ok') throw new Error(`cannot backup state: ${seed.error}`)
      const al = readAllowlist(abs, { expectedUid })
      if (al.state !== 'ok') throw new Error(`cannot backup state: allow.txt is ${al.state}`)
      const red = readRedeemed(abs, { serverPk: seed.public_key, expectedUid, recover: true })
      if (!red.ok) throw new Error(`cannot backup state: redeemed/ is ${red.error}`)
      const rev = readRevoked(abs, { expectedUid })
      if (!rev.ok) throw new Error(`cannot backup state: revoked.txt is ${rev.error}`)

      // Stage inside stateDir (0700 owned by key holder) so backup works even when parent dir
      // is root-owned 0711 (/var/lib/hermes-p2p) or read-only rootfs (/).
      const stageDir = fs.mkdtempSync(path.join(abs, '.tmp.backup.'))
      fs.chmodSync(stageDir, 0o700)
      try {
        const files = ['server.seed', 'allow.txt']
        copyRegularFileSafe(path.join(abs, 'server.seed'), stageDir, 'server.seed', { expectedUid, maxBytes: MAX_SEED_BYTES, maxNlink: 1, zeroAfter: true })
        copyRegularFileSafe(path.join(abs, 'allow.txt'), stageDir, 'allow.txt', { expectedUid, maxBytes: MAX_ALLOW_BYTES, maxNlink: 1 })
        if (rev.state === 'ok') {
          copyRegularFileSafe(path.join(abs, 'revoked.txt'), stageDir, 'revoked.txt', { expectedUid, maxBytes: MAX_ALLOW_BYTES, maxNlink: 1 })
          files.push('revoked.txt')
        }
        if (red.state === 'ok' && red.entries.length > 0) {
          const stageRed = path.join(stageDir, 'redeemed')
          fs.mkdirSync(stageRed, { mode: 0o700 })
          fs.chmodSync(stageRed, 0o700)
          for (const rec of red.entries) {
            const rf = `${rec.id}.json`
            copyRegularFileSafe(path.join(abs, 'redeemed', rf), stageRed, rf, { expectedUid, maxBytes: MAX_RECORD_BYTES, maxNlink: 2 })
            files.push(`redeemed/${rf}`)
          }
        }
        const manifest = {
          schema_version: 1,
          classification: 'OWNER-EQUIVALENT-SECRET',
          warning: 'Contains server.seed. Never run the same P2P identity on two hosts simultaneously.',
          instance: instanceName,
          public_key: seed.public_key,
          created_at: new Date().toISOString(),
          includes: files
        }
        writeNewFileSafe(stageDir, BACKUP_MANIFEST_NAME, Buffer.from(JSON.stringify(manifest, null, 2) + '\n', 'utf8'), 0o600)
        files.push(BACKUP_MANIFEST_NAME)

        const r = spawnSync(tarBin, ['--owner=0', '--group=0', '--numeric-owner', '-cf', '-', '-C', stageDir, ...files], {
          maxBuffer: MAX_BACKUP_ARCHIVE_BYTES
        })
        if (r.error) {
          if (Buffer.isBuffer(r.stdout)) r.stdout.fill(0)
          throw new Error(`tar failed: ${r.error.message}`)
        }
        if (r.status !== 0) {
          if (Buffer.isBuffer(r.stdout)) r.stdout.fill(0)
          throw new Error(`tar create failed (exit ${r.status}): ${Buffer.from(r.stderr || '').toString('utf8').trim()}`)
        }

        // Return the stdout Buffer directly without creating an extra unzeroed heap copy of server.seed.
        const tarBuffer = Buffer.isBuffer(r.stdout) ? r.stdout : Buffer.from(r.stdout || '')
        return {
          tarBuffer,
          public_key: seed.public_key,
          files,
          classification: 'OWNER-EQUIVALENT-SECRET'
        }
      } finally {
        secureRemoveStageDir(abs, stageDir, { expectedUid })
      }
    }
    return checkNotRunning
      ? withServerQuiescenceLock(abs, runBody, { expectedUid, forbiddenHomes, ...lockOpts })
      : runBody()
  }, { expectedUid, forbiddenHomes, ...lockOpts })
}

export function validateBackupOutputPath (outputFile, { stateDir = null, ownerUid = null } = {}) {
  const outAbs = path.resolve(outputFile)
  if (!outAbs || outAbs.includes('\0')) throw new UsageError('invalid backup output path')
  const outDir = path.dirname(outAbs)
  let dirSt
  try {
    dirSt = fs.lstatSync(outDir)
  } catch (e) {
    throw new SafeFsError(`backup output directory unavailable: ${e.code || e.message}`, 'UNSAFE_PATH')
  }
  if (dirSt.isSymbolicLink() || !dirSt.isDirectory()) {
    throw new SafeFsError('backup output directory must be a real directory', 'NOT_DIR')
  }
  // Verify trusted ancestry of output directory (no symlinks, no group/world-writable non-sticky ancestors).
  const expectedDirUid = ownerUid !== null ? ownerUid : currentUid()
  validateTrustedAncestry(outDir, { expectedUid: expectedDirUid })
  const realOutDir = fs.realpathSync(outDir)
  const realOutAbs = path.join(realOutDir, path.basename(outAbs))
  if (stateDir) {
    const stateAbs = path.resolve(stateDir)
    const realStateDir = resolveRealOrLexical(stateAbs)
    if (
      isPathInsideDir(outAbs, stateAbs) ||
      isPathInsideDir(realOutAbs, stateAbs) ||
      isPathInsideDir(realOutAbs, realStateDir)
    ) {
      throw new SafeFsError(`refusing to write backup archive inside state directory (${outAbs})`, 'UNSAFE_PATH')
    }
  }
  try {
    const existingSt = fs.lstatSync(outAbs)
    if (existingSt.isSymbolicLink()) {
      throw new SafeFsError(`backup output path ${outAbs} must not be a symlink`, 'SYMLINK')
    }
    if (!existingSt.isFile()) {
      throw new SafeFsError(`backup output path ${outAbs} is not a regular file`, 'NOT_REGULAR')
    }
  } catch (e) {
    if (e.code !== 'ENOENT') throw e
  }
  return { outAbs, outDir: realOutDir }
}

export function writeArchiveFileSafe (outputFile, tarBuffer, { stateDir = null, ownerUid = null, ownerGid = null } = {}) {
  const { outAbs, outDir } = validateBackupOutputPath(outputFile, { stateDir, ownerUid })

  const tmpArchive = path.join(outDir, `.hermes-p2p-backup.tmp.${process.pid}.${crypto.randomBytes(6).toString('hex')}`)
  const fd = fs.openSync(tmpArchive, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
  try {
    try {
      fs.fchmodSync(fd, 0o600)
      writeAllSync(fd, tarBuffer)
      fs.fsyncSync(fd)
      if (ownerUid !== null && ownerGid !== null && currentUid() === 0) {
        fs.fchownSync(fd, ownerUid, ownerGid)
        fs.fchmodSync(fd, 0o600)
      }
    } finally {
      fs.closeSync(fd)
    }
    try {
      const st2 = fs.lstatSync(outAbs)
      if (st2.isSymbolicLink() || !st2.isFile()) {
        throw new SafeFsError(`backup output path ${outAbs} changed to non-regular file`, 'UNSAFE_PATH')
      }
    } catch (e) {
      if (e.code !== 'ENOENT') throw e
    }
    fs.renameSync(tmpArchive, outAbs)
    fsyncDirBestEffort(outDir)
    return outAbs
  } catch (e) {
    try { fs.unlinkSync(tmpArchive) } catch {}
    throw e
  }
}

export function createStateBackup (stateDir, outputFile, { expectedUid = currentUid(), instanceName = 'default', forbiddenHomes = [], tarBin = 'tar', lockOpts = {}, checkNotRunning = true } = {}) {
  const stateAbs = path.resolve(stateDir)
  const { outAbs } = validateBackupOutputPath(outputFile, { stateDir: stateAbs })
  const bk = createStateBackupBuffer(stateDir, { expectedUid, instanceName, forbiddenHomes, tarBin, lockOpts, checkNotRunning })
  try {
    writeArchiveFileSafe(outAbs, bk.tarBuffer, { stateDir: stateAbs })
    return {
      archive: outAbs,
      public_key: bk.public_key,
      files: bk.files,
      classification: bk.classification
    }
  } finally {
    bk.tarBuffer.fill(0)
  }
}

function validateDestinationStateBeforeRestore (abs, { expectedUid }) {
  // Refuse symlinks or non-regular files at every destination entry before any copy or write.
  for (const fname of ['server.seed', 'allow.txt', 'revoked.txt', 'status.json']) {
    const fp = path.join(abs, fname)
    let st = null
    try { st = fs.lstatSync(fp) } catch (e) { if (e.code !== 'ENOENT') throw e }
    if (st) {
      if (st.isSymbolicLink()) throw new SafeFsError(`destination ${fname} must not be a symlink`, 'SYMLINK')
      if (!st.isFile()) throw new SafeFsError(`destination ${fname} is not a regular file`, 'NOT_REGULAR')
      if (expectedUid !== null && st.uid !== expectedUid) {
        throw new SafeFsError(`destination ${fname} has unexpected owner uid ${st.uid}`, 'BAD_OWNER')
      }
    }
  }
  for (const dname of ['redeemed', 'invites']) {
    const dp = path.join(abs, dname)
    let dst = null
    try { dst = fs.lstatSync(dp) } catch (e) { if (e.code !== 'ENOENT') throw e }
    if (dst) {
      if (dst.isSymbolicLink()) throw new SafeFsError(`destination ${dname}/ must not be a symlink`, 'SYMLINK')
      if (!dst.isDirectory()) throw new SafeFsError(`destination ${dname}/ is not a directory`, 'NOT_DIR')
      if (expectedUid !== null && dst.uid !== expectedUid) {
        throw new SafeFsError(`destination ${dname}/ has unexpected owner uid ${dst.uid}`, 'BAD_OWNER')
      }
      for (const child of fs.readdirSync(dp)) {
        const cp = path.join(dp, child)
        const cst = fs.lstatSync(cp)
        if (cst.isSymbolicLink()) throw new SafeFsError(`destination ${dname}/${child} must not be a symlink`, 'SYMLINK')
        if (!cst.isFile()) throw new SafeFsError(`destination ${dname}/${child} is not a regular file`, 'NOT_REGULAR')
        if (expectedUid !== null && cst.uid !== expectedUid) {
          throw new SafeFsError(`destination ${dname}/${child} has unexpected owner uid ${cst.uid}`, 'BAD_OWNER')
        }
      }
    }
  }
}

function writeRestoreJournalLocked (abs, journalObj, { expectedUid }) {
  const buf = Buffer.from(JSON.stringify(journalObj, null, 2) + '\n', 'utf8')
  atomicWriteFileSafe(abs, RESTORE_JOURNAL_NAME, buf, { expectedUid, mode: 0o600, prefix: '.restore.journal.tmp.' })
  fsyncDirBestEffort(abs)
}

function clearRestoreJournalLocked (abs) {
  const jp = path.join(abs, RESTORE_JOURNAL_NAME)
  try {
    fs.unlinkSync(jp)
  } catch (e) {
    if (e.code !== 'ENOENT') throw e
  }
  const mp = path.join(abs, RESTORE_JOURNAL_LOG_MARKER)
  try {
    const mst = fs.lstatSync(mp)
    if (!mst.isSymbolicLink() && mst.isFile()) fs.unlinkSync(mp)
  } catch {}
  fsyncDirBestEffort(abs)
}

const ALLOWED_RECOVERY_ENTRIES = new Set([RECOVERY_META_NAME, 'server.seed', 'allow.txt', 'revoked.txt', 'redeemed'])

function createRecoverySnapshotLocked (abs, { expectedUid, seedInfo }) {
  const stamp = new Date().toISOString().replace(/[:.]/g, '-')
  const rand = crypto.randomBytes(3).toString('hex')
  const recoveryBasename = `.recovery.${stamp}.${rand}`
  const recoveryDir = path.join(abs, recoveryBasename)
  fs.mkdirSync(recoveryDir, { mode: 0o700 })
  fs.chmodSync(recoveryDir, 0o700)

  try {
    const filesMeta = {
      'server.seed': false,
      'allow.txt': null,
      'revoked.txt': null,
      redeemed: null
    }

    const seedSt = lstatNoSymlinkOrNull(path.join(abs, 'server.seed'), 'file', { label: 'server.seed', expectedUid })
    if (seedSt) {
      if (!seedInfo || seedInfo.state !== 'ok' || !seedInfo.public_key || !seedInfo.seed_sha256) {
        throw new Error(`cannot snapshot existing server.seed: ${seedInfo?.error || seedInfo?.state || 'invalid'}`)
      }
      copyRegularFileSafe(path.join(abs, 'server.seed'), recoveryDir, 'server.seed', { expectedUid, maxBytes: MAX_SEED_BYTES, maxNlink: 1, zeroAfter: true })
      filesMeta['server.seed'] = true
    }

    const allowSt = lstatNoSymlinkOrNull(path.join(abs, 'allow.txt'), 'file', { label: 'allow.txt', expectedUid })
    if (allowSt) {
      const { sha256 } = copyRegularFileSafe(path.join(abs, 'allow.txt'), recoveryDir, 'allow.txt', { expectedUid, maxBytes: MAX_ALLOW_BYTES, maxNlink: 1 })
      filesMeta['allow.txt'] = sha256
    }

    const revSt = lstatNoSymlinkOrNull(path.join(abs, 'revoked.txt'), 'file', { label: 'revoked.txt', expectedUid })
    if (revSt) {
      const { sha256 } = copyRegularFileSafe(path.join(abs, 'revoked.txt'), recoveryDir, 'revoked.txt', { expectedUid, maxBytes: MAX_ALLOW_BYTES, maxNlink: 1 })
      filesMeta['revoked.txt'] = sha256
    }

    const curRed = path.join(abs, 'redeemed')
    const redSt = lstatNoSymlinkOrNull(curRed, 'dir', { label: 'redeemed/', expectedUid })
    if (redSt) {
      const recRed = path.join(recoveryDir, 'redeemed')
      fs.mkdirSync(recRed, { mode: 0o700 })
      fs.chmodSync(recRed, 0o700)
      const redMap = {}
      for (const rf of fs.readdirSync(curRed).sort()) {
        if (!rf.endsWith('.json')) continue
        if (!HEX32_LOWER_RE.test(rf.slice(0, -5))) {
          throw new SafeFsError(`unexpected record filename in redeemed/: ${rf}`, 'UNSAFE_PATH')
        }
        const { sha256 } = copyRegularFileSafe(path.join(curRed, rf), recRed, rf, { expectedUid, maxBytes: MAX_RECORD_BYTES, maxNlink: 2 })
        redMap[rf] = sha256
      }
      fsyncDirBestEffort(recRed)
      filesMeta.redeemed = redMap
    }

    const meta = {
      version: 1,
      public_key: seedSt ? seedInfo.public_key : null,
      seed_sha256: seedSt ? seedInfo.seed_sha256 : null,
      files: filesMeta
    }
    const metaBuf = Buffer.from(JSON.stringify(meta, null, 2) + '\n', 'utf8')
    const metaSha256 = crypto.createHash('sha256').update(metaBuf).digest('hex')
    writeNewFileSafe(recoveryDir, RECOVERY_META_NAME, metaBuf, 0o600)
    fsyncDirBestEffort(recoveryDir)
    fsyncDirBestEffort(abs)
    return { recoveryBasename, recoveryDir, metaSha256 }
  } catch (e) {
    secureRemoveStageDir(abs, recoveryDir, { expectedUid, allowRecovery: true })
    throw e
  }
}

function validateRecoverySnapshot (abs, journalDoc, { expectedUid = currentUid() } = {}) {
  const recBase = journalDoc.recovery_dir
  if (recBase === null) {
    if (journalDoc.previous_public_key !== null || journalDoc.recovery_meta_sha256 !== null) {
      throw new SafeFsError('restore journal is inconsistent: null recovery_dir with non-null prior identity', 'RECOVERY_CORRUPT')
    }
    return {
      hasRecovery: false,
      recDir: null,
      publicKey: null,
      seedSha256: null,
      hasSeed: false,
      hasAllow: false,
      allowSha256: null,
      hasRevoked: false,
      revokedSha256: null,
      revokedKeys: new Set(),
      hasRedeemed: false,
      redeemedFiles: null
    }
  }

  const recDir = path.join(abs, recBase)
  const recSt = lstatNoSymlinkOrNull(recDir, 'dir', { label: `recovery directory ${recDir}`, expectedUid })
  if (!recSt) {
    throw new SafeFsError(`recovery directory ${recDir} is missing`, 'RECOVERY_CORRUPT')
  }
  if ((recSt.mode & 0o077) !== 0) {
    throw new SafeFsError(`recovery directory ${recDir} has unsafe mode ${(recSt.mode & 0o777).toString(8).padStart(4, '0')}`, 'BAD_PERMS')
  }

  // Refuse any unexpected file or symlink inside the recovery directory.
  for (const name of fs.readdirSync(recDir)) {
    if (!ALLOWED_RECOVERY_ENTRIES.has(name)) {
      throw new SafeFsError(`recovery directory ${recDir} contains unexpected entry ${name}`, 'RECOVERY_CORRUPT')
    }
  }

  const metaPath = path.join(recDir, RECOVERY_META_NAME)
  const metaSt = lstatNoSymlinkOrNull(metaPath, 'file', { label: `recovery ${RECOVERY_META_NAME}`, expectedUid })
  if (!metaSt) {
    throw new SafeFsError(`recovery metadata ${RECOVERY_META_NAME} is missing`, 'RECOVERY_CORRUPT')
  }
  const metaRead = openRegularReadSafe(metaPath, { label: `recovery ${RECOVERY_META_NAME}`, expectedUid, maxBytes: 256 * 1024, maxNlink: 1 })
  if ((metaRead.stat.mode & 0o077) !== 0) {
    throw new SafeFsError(`recovery ${RECOVERY_META_NAME} has unsafe mode`, 'BAD_PERMS')
  }
  const gotMetaSha = crypto.createHash('sha256').update(metaRead.data).digest('hex')
  if (gotMetaSha !== journalDoc.recovery_meta_sha256) {
    throw new SafeFsError(`recovery metadata digest mismatch (expected ${journalDoc.recovery_meta_sha256}, got ${gotMetaSha})`, 'RECOVERY_CORRUPT')
  }

  let meta
  try {
    meta = JSON.parse(decodeUtf8StrictNoBom(metaRead.data))
  } catch (e) {
    throw new SafeFsError(`recovery metadata JSON invalid: ${e.message}`, 'RECOVERY_CORRUPT')
  }
  if (!meta || typeof meta !== 'object' || Array.isArray(meta) || meta.version !== 1 || !meta.files || typeof meta.files !== 'object') {
    throw new SafeFsError('recovery metadata has unsupported schema', 'RECOVERY_CORRUPT')
  }
  if (meta.public_key !== journalDoc.previous_public_key) {
    throw new SafeFsError(
      `recovery identity mismatch: journal previous_public_key=${journalDoc.previous_public_key} != recovery public_key=${meta.public_key}`,
      'IDENTITY_MISMATCH'
    )
  }
  const expectSeed = Boolean(meta.files['server.seed'])
  if (expectSeed !== (meta.public_key !== null)) {
    throw new SafeFsError('recovery metadata server.seed presence disagrees with public_key', 'RECOVERY_CORRUPT')
  }

  // Validate server.seed via lstat (NEVER existsSync, so broken symlinks ALWAYS throw SYMLINK!)
  const recSeedPath = path.join(recDir, 'server.seed')
  const recSeedSt = lstatNoSymlinkOrNull(recSeedPath, 'file', { label: 'recovery server.seed', expectedUid })
  if (Boolean(recSeedSt) !== expectSeed) {
    throw new SafeFsError(`recovery server.seed presence mismatch (expected=${expectSeed})`, 'RECOVERY_CORRUPT')
  }
  if (expectSeed) {
    const recSeedInfo = inspectSeed(recDir, { expectedUid, allowDuringRestore: true })
    if (recSeedInfo.state !== 'ok') {
      throw new SafeFsError(`recovery server.seed is invalid: ${recSeedInfo.error}`, 'RECOVERY_CORRUPT')
    }
    if (recSeedInfo.public_key !== meta.public_key || recSeedInfo.seed_sha256 !== meta.seed_sha256) {
      throw new SafeFsError('recovery server.seed does not match bound identity digest', 'IDENTITY_MISMATCH')
    }
  }

  // Validate allow.txt
  const recAllowPath = path.join(recDir, 'allow.txt')
  const recAllowSt = lstatNoSymlinkOrNull(recAllowPath, 'file', { label: 'recovery allow.txt', expectedUid })
  const wantAllowSha = meta.files['allow.txt']
  if (Boolean(recAllowSt) !== (wantAllowSha !== null)) {
    throw new SafeFsError('recovery allow.txt presence mismatch', 'RECOVERY_CORRUPT')
  }
  if (recAllowSt) {
    if (typeof wantAllowSha !== 'string' || !HEX64_LOWER_RE.test(wantAllowSha)) {
      throw new SafeFsError('recovery metadata has invalid allow.txt digest', 'RECOVERY_CORRUPT')
    }
    const { data } = openRegularReadSafe(recAllowPath, { label: 'recovery allow.txt', expectedUid, maxBytes: MAX_ALLOW_BYTES, maxNlink: 1 })
    const gotSha = crypto.createHash('sha256').update(data).digest('hex')
    if (gotSha !== wantAllowSha) {
      throw new SafeFsError('recovery allow.txt digest mismatch', 'RECOVERY_CORRUPT')
    }
  }

  // Validate revoked.txt
  const recRevPath = path.join(recDir, 'revoked.txt')
  const recRevSt = lstatNoSymlinkOrNull(recRevPath, 'file', { label: 'recovery revoked.txt', expectedUid })
  const wantRevSha = meta.files['revoked.txt']
  if (Boolean(recRevSt) !== (wantRevSha !== null)) {
    throw new SafeFsError('recovery revoked.txt presence mismatch', 'RECOVERY_CORRUPT')
  }
  const revokedKeys = new Set()
  if (recRevSt) {
    if (typeof wantRevSha !== 'string' || !HEX64_LOWER_RE.test(wantRevSha)) {
      throw new SafeFsError('recovery metadata has invalid revoked.txt digest', 'RECOVERY_CORRUPT')
    }
    const { data } = openRegularReadSafe(recRevPath, { label: 'recovery revoked.txt', expectedUid, maxBytes: MAX_ALLOW_BYTES, maxNlink: 1 })
    const gotSha = crypto.createHash('sha256').update(data).digest('hex')
    if (gotSha !== wantRevSha) {
      throw new SafeFsError('recovery revoked.txt digest mismatch', 'RECOVERY_CORRUPT')
    }
    const parsedRev = readRevoked(recDir, { expectedUid })
    if (!parsedRev.ok) {
      throw new SafeFsError(`recovery revoked.txt is invalid: ${parsedRev.error}`, 'RECOVERY_CORRUPT')
    }
    for (const k of parsedRev.keys) revokedKeys.add(k)
  }

  // Validate redeemed/
  const recRedDir = path.join(recDir, 'redeemed')
  const recRedSt = lstatNoSymlinkOrNull(recRedDir, 'dir', { label: 'recovery redeemed/', expectedUid })
  const wantRedMap = meta.files.redeemed
  if (Boolean(recRedSt) !== (wantRedMap !== null)) {
    throw new SafeFsError('recovery redeemed/ presence mismatch', 'RECOVERY_CORRUPT')
  }
  let redeemedFiles = null
  if (recRedSt) {
    if (!wantRedMap || typeof wantRedMap !== 'object' || Array.isArray(wantRedMap)) {
      throw new SafeFsError('recovery metadata has invalid redeemed map', 'RECOVERY_CORRUPT')
    }
    const actualNames = fs.readdirSync(recRedDir).sort()
    const expectedNames = Object.keys(wantRedMap).sort()
    if (actualNames.length !== expectedNames.length || actualNames.some((n, idx) => n !== expectedNames[idx])) {
      throw new SafeFsError('recovery redeemed/ file list does not match bound metadata', 'RECOVERY_CORRUPT')
    }
    redeemedFiles = {}
    for (const rf of actualNames) {
      if (!rf.endsWith('.json') || !HEX32_LOWER_RE.test(rf.slice(0, -5))) {
        throw new SafeFsError(`recovery redeemed/${rf} has invalid filename`, 'RECOVERY_CORRUPT')
      }
      const wantSha = wantRedMap[rf]
      if (typeof wantSha !== 'string' || !HEX64_LOWER_RE.test(wantSha)) {
        throw new SafeFsError(`recovery metadata has invalid digest for redeemed/${rf}`, 'RECOVERY_CORRUPT')
      }
      const { data } = openRegularReadSafe(path.join(recRedDir, rf), { label: `recovery redeemed/${rf}`, expectedUid, maxBytes: MAX_RECORD_BYTES, maxNlink: 1 })
      const gotSha = crypto.createHash('sha256').update(data).digest('hex')
      if (gotSha !== wantSha) {
        throw new SafeFsError(`recovery redeemed/${rf} digest mismatch`, 'RECOVERY_CORRUPT')
      }
      redeemedFiles[rf] = gotSha
    }
    if (meta.public_key !== null) {
      const parsedRed = readRedeemed(recDir, { serverPk: meta.public_key, expectedUid })
      if (!parsedRed.ok) {
        throw new SafeFsError(`recovery redeemed/ failed identity validation: ${parsedRed.error}`, 'RECOVERY_CORRUPT')
      }
    }
  }

  return {
    hasRecovery: true,
    recDir,
    publicKey: meta.public_key,
    seedSha256: meta.seed_sha256,
    hasSeed: expectSeed,
    hasAllow: Boolean(recAllowSt),
    allowSha256: wantAllowSha,
    hasRevoked: Boolean(recRevSt),
    revokedSha256: wantRevSha,
    revokedKeys,
    hasRedeemed: Boolean(recRedSt),
    redeemedFiles
  }
}

export function restoreStateBackup (stateDir, archiveSource, { force = false, expectedUid = currentUid(), forbiddenHomes = [], tarBin = 'tar', lockOpts = {}, fromBuffer = false, checkNotRunning = true, onStage = null } = {}) {
  const abs = ensureStateDir(stateDir, { expectedUid, forbiddenHomes })

  let prevalidatedArchAbs = null
  if (fromBuffer) {
    if (!Buffer.isBuffer(archiveSource) || archiveSource.length === 0) {
      throw new SafeFsError('empty backup archive stream', 'BAD_ARCHIVE')
    }
    if (archiveSource.length > MAX_BACKUP_ARCHIVE_BYTES) {
      throw new SafeFsError(`backup archive exceeds ${MAX_BACKUP_ARCHIVE_BYTES} byte limit`, 'TOO_LARGE')
    }
  } else {
    prevalidatedArchAbs = path.resolve(archiveSource)
    // Validate archive itself is a regular file (not symlink/FIFO/device) before locking.
    openRegularReadSafe(prevalidatedArchAbs, { label: prevalidatedArchAbs, expectedUid: null, maxBytes: MAX_BACKUP_ARCHIVE_BYTES, maxNlink: 1 })
  }

  return withAllowLock(abs, () => {
    const runRestoreLocked = () => {
      // Stage inside stateDir ONLY while holding the exclusive restore/backup lock so no
      // concurrent backup or restore can ever sweep an active restore's staging directory.
      const stageDir = fs.mkdtempSync(path.join(abs, '.tmp.restore.'))
      fs.chmodSync(stageDir, 0o700)
      const stageBasename = path.basename(stageDir)
      const extractDir = path.join(stageDir, 'extracted')
      fs.mkdirSync(extractDir, { mode: 0o700 })
      fs.chmodSync(extractDir, 0o700)

      let seedData = null
      try {
        let archPath
        if (fromBuffer) {
          archPath = writeNewFileSafe(stageDir, 'input.tar', archiveSource, 0o600)
        } else {
          openRegularReadSafe(prevalidatedArchAbs, { label: prevalidatedArchAbs, expectedUid: null, maxBytes: MAX_BACKUP_ARCHIVE_BYTES, maxNlink: 1 })
          archPath = prevalidatedArchAbs
        }

        // Inspect every tar entry BEFORE extracting anything (D12: reject abs paths, .., symlinks, hardlinks, devices, unexpected entries)
        const listRes = spawnSync(tarBin, ['-tvf', archPath], { encoding: 'utf8' })
        if (listRes.error) throw new Error(`tar failed: ${listRes.error.message}`)
        if (listRes.status !== 0) throw new Error(`invalid tar archive (exit ${listRes.status})`)

        const listNamesRes = spawnSync(tarBin, ['-tf', archPath], { encoding: 'utf8' })
        if (listNamesRes.status !== 0) throw new Error('could not list tar archive entries')

        const verboseLines = splitLfLines(listRes.stdout).filter(Boolean)
        const nameLines = splitLfLines(listNamesRes.stdout).filter(Boolean)
        if (verboseLines.length === 0 || verboseLines.length !== nameLines.length) {
          throw new SafeFsError('archive is empty or malformed', 'BAD_ARCHIVE')
        }

        for (let i = 0; i < verboseLines.length; i++) {
          const typeChar = verboseLines[i][0]
          const entryName = nameLines[i]
          // Only '-' (regular file) and 'd' (directory, for redeemed/) allowed; refuse l (symlink), h (hardlink), c/b (device), p (FIFO)
          if (typeChar !== '-' && typeChar !== 'd') {
            throw new SafeFsError(`refusing unsafe tar entry type '${typeChar}' for ${entryName}`, 'UNSAFE_ARCHIVE_ENTRY')
          }
          // BusyBox tar prints hardlinks with leading '-' and ' -> target'; GNU tar prints 'link to'
          if (verboseLines[i].includes(' -> ') || verboseLines[i].includes(' link to ')) {
            throw new SafeFsError(`refusing hardlink/link tar entry: ${entryName}`, 'UNSAFE_ARCHIVE_ENTRY')
          }
          if (typeChar === 'd' && !/^(?:\.\/)?redeemed\/?$/.test(entryName)) {
            throw new SafeFsError(`refusing unexpected directory in archive: ${entryName}`, 'UNSAFE_ARCHIVE_ENTRY')
          }
          if (!isAllowedBackupEntry(entryName)) {
            throw new SafeFsError(`refusing unsafe or unexpected archive entry: ${entryName}`, 'UNSAFE_ARCHIVE_ENTRY')
          }
        }

        const extRes = spawnSync(tarBin, ['-xf', archPath, '-C', extractDir, '--no-same-owner', '--no-same-permissions'], { encoding: 'utf8' })
        if (extRes.status !== 0) throw new Error(`tar extract failed (exit ${extRes.status})`)

        // Normalize modes inside staging dir before validating content
        for (const fname of ['server.seed', 'allow.txt', 'revoked.txt']) {
          const p = path.join(extractDir, fname)
          let st = null
          try { st = fs.lstatSync(p) } catch (e) { if (e.code !== 'ENOENT') throw e }
          if (st) {
            if (st.isSymbolicLink() || !st.isFile() || st.nlink > 1) throw new SafeFsError(`extracted ${fname} is not an unlinked regular file`, 'UNSAFE_ARCHIVE_ENTRY')
            fs.chmodSync(p, 0o600)
          }
        }
        const stageRed = path.join(extractDir, 'redeemed')
        let stageRedSt = null
        try { stageRedSt = fs.lstatSync(stageRed) } catch (e) { if (e.code !== 'ENOENT') throw e }
        if (stageRedSt) {
          if (stageRedSt.isSymbolicLink() || !stageRedSt.isDirectory()) throw new SafeFsError('extracted redeemed/ is not a directory', 'UNSAFE_ARCHIVE_ENTRY')
          fs.chmodSync(stageRed, 0o700)
          for (const rf of fs.readdirSync(stageRed)) {
            const rp = path.join(stageRed, rf)
            const st = fs.lstatSync(rp)
            if (st.isSymbolicLink() || !st.isFile() || st.nlink > 1) throw new SafeFsError(`extracted redeemed/${rf} is not an unlinked regular file`, 'UNSAFE_ARCHIVE_ENTRY')
            fs.chmodSync(rp, 0o600)
          }
        }

        // Validate full staged state AND load seed/allow into memory BEFORE writing .restore.journal!
        const stagedSeed = inspectSeed(extractDir, { expectedUid, allowDuringRestore: true })
        if (stagedSeed.state !== 'ok') {
          throw new Error(`archive contains invalid server.seed: ${stagedSeed.error}`)
        }
        const stagedAllow = readAllowlist(extractDir, { expectedUid })
        if (stagedAllow.state !== 'ok') {
          throw new Error(`archive contains invalid or missing allow.txt (${stagedAllow.state})`)
        }
        const stagedRed = readRedeemed(extractDir, { serverPk: stagedSeed.public_key, expectedUid })
        if (!stagedRed.ok) {
          throw new Error(`archive contains invalid redeemed/: ${stagedRed.error}`)
        }
        const stagedRev = readRevoked(extractDir, { expectedUid })
        if (!stagedRev.ok) {
          throw new Error(`archive contains invalid revoked.txt: ${stagedRev.error}`)
        }

        seedData = openRegularReadSafe(path.join(extractDir, 'server.seed'), { label: 'staged server.seed', expectedUid, maxBytes: MAX_SEED_BYTES, maxNlink: 1 }).data
        const allowData = openRegularReadSafe(path.join(extractDir, 'allow.txt'), { label: 'staged allow.txt', expectedUid, maxBytes: MAX_ALLOW_BYTES, maxNlink: 1 }).data

        if (onStage) onStage('after_stage')

        cleanupStaleStageTemps(abs, { expectedUid, excludeName: stageBasename, lockHeld: true })

        // Validate ALL destination paths (no symlinks, no wrong owners, no non-regular entries)
        // BEFORE touching anything or creating recovery copies!
        validateDestinationStateBeforeRestore(abs, { expectedUid })

        const existingJournal = inspectRestoreJournal(abs, { expectedUid })
        if (existingJournal.exists && !existingJournal.valid) {
          throw new SafeFsError(`cannot proceed with corrupt restore journal: ${existingJournal.error}`, 'RESTORE_IN_PROGRESS')
        }

        let recoveryDir = null
        let recoveryBasename = null
        let recoveryMetaSha256 = null
        let existingPubKey = null
        let hadPriorSeed = false
        let sameIdentity = false
        let validatedRec = null
        let existingRevKeys = new Set()

        if (existingJournal.exists && existingJournal.valid) {
          const jdoc = existingJournal.journal
          // Bind roll-forward strictly to the journal's target identity (NEVER mix identities across recovery!).
          if (jdoc.target_public_key !== stagedSeed.public_key) {
            throw new SafeFsError(
              `interrupted restore journal is bound to target identity ${jdoc.target_public_key}, refusing archive for different identity ${stagedSeed.public_key}; complete with the matching archive or roll back first with \`hermes-p2p restore --rollback\``,
              'IDENTITY_MISMATCH'
            )
          }
          if (jdoc.previous_public_key && !force) {
            throw new Error('interrupted restore journal exists for a prior identity; re-run with --force to roll forward or run `hermes-p2p restore --rollback`')
          }
          // Validate the recovery snapshot against the journal BEFORE mutating any live files!
          validatedRec = validateRecoverySnapshot(abs, jdoc, { expectedUid })
          existingPubKey = jdoc.previous_public_key
          hadPriorSeed = Boolean(existingPubKey)
          sameIdentity = jdoc.same_identity
          recoveryBasename = jdoc.recovery_dir
          recoveryDir = validatedRec.recDir
          recoveryMetaSha256 = jdoc.recovery_meta_sha256
          existingRevKeys = new Set(validatedRec.revokedKeys)
        } else {
          // Fresh restore (no active journal): validate current revoked.txt — a corrupt current
          // revoked.txt MUST FAIL restore and NEVER be silently treated as empty!
          const curRev = readRevoked(abs, { expectedUid })
          if (!curRev.ok) {
            throw new Error(`refusing restore: current revoked.txt is ${curRev.state} (${curRev.error})`)
          }
          existingRevKeys = new Set(curRev.keys)

          const curSeedSt = lstatNoSymlinkOrNull(path.join(abs, 'server.seed'), 'file', { label: 'server.seed', expectedUid })
          const hasExistingSeed = Boolean(curSeedSt)
          if (hasExistingSeed && !force) {
            throw new Error('server.seed already exists in state directory; re-run with --force to replace (existing state will be saved as a recovery copy)')
          }
          let curSeedInfo = null
          if (hasExistingSeed) {
            curSeedInfo = inspectSeed(abs, { expectedUid, allowDuringRestore: true })
            if (curSeedInfo.state !== 'ok') {
              throw new Error(`refusing restore: current server.seed is ${curSeedInfo.state} (${curSeedInfo.error})`)
            }
            existingPubKey = curSeedInfo.public_key
          }
          hadPriorSeed = hasExistingSeed
          sameIdentity = Boolean(hadPriorSeed && existingPubKey && existingPubKey === stagedSeed.public_key)

          if (sameIdentity) {
            const curRed = readRedeemed(abs, { serverPk: existingPubKey, expectedUid, recover: true })
            if (!curRed.ok) {
              throw new Error(`refusing same-identity restore: current redeemed/ is ${curRed.state} (${curRed.error})`)
            }
          }

          const hasExistingAllow = Boolean(lstatNoSymlinkOrNull(path.join(abs, 'allow.txt'), 'file', { label: 'allow.txt', expectedUid }))
          const hasExistingRed = Boolean(lstatNoSymlinkOrNull(path.join(abs, 'redeemed'), 'dir', { label: 'redeemed/', expectedUid }))
          const hasExistingAuth = hasExistingSeed || hasExistingAllow || curRev.state === 'ok' || hasExistingRed

          if (hasExistingAuth) {
            const snap = createRecoverySnapshotLocked(abs, { expectedUid, seedInfo: curSeedInfo })
            recoveryBasename = snap.recoveryBasename
            recoveryDir = snap.recoveryDir
            recoveryMetaSha256 = snap.metaSha256
          }

          const newJournal = {
            version: 1,
            op: 'restore',
            started_at: new Date().toISOString(),
            same_identity: sameIdentity,
            target_public_key: stagedSeed.public_key,
            previous_public_key: existingPubKey,
            recovery_dir: recoveryBasename,
            recovery_meta_sha256: recoveryMetaSha256,
            stage_dir: stageBasename
          }
          validatedRec = validateRecoverySnapshot(abs, newJournal, { expectedUid })

          // Journaled restore: write & fsync .restore.journal BEFORE ANY live-state mutation!
          // While .restore.journal exists, server.mjs refuses startup (exit 78) and every CLI command fails closed.
          writeRestoreJournalLocked(abs, newJournal, { expectedUid })
        }
        if (onStage) onStage('after_journal')

        // Remove stale status.json and pending invites from previous state (never backed up).
        try {
          const stStat = fs.lstatSync(path.join(abs, 'status.json'))
          if (stStat.isFile() && !stStat.isSymbolicLink()) fs.unlinkSync(path.join(abs, 'status.json'))
        } catch {}
        const curInvDir = path.join(abs, 'invites')
        try {
          const iStat = fs.lstatSync(curInvDir)
          if (iStat.isDirectory() && !iStat.isSymbolicLink()) {
            for (const f of fs.readdirSync(curInvDir)) {
              if (f.endsWith('.json')) {
                try { fs.unlinkSync(path.join(curInvDir, f)) } catch {}
              }
            }
            fsyncDirBestEffort(curInvDir)
          }
        } catch {}

        let finalRevCount = stagedRev.keys.size
        let finalRedeemedCount = stagedRed.entries.length

        if (sameIdentity) {
          // Same-identity restore (fresh OR roll-forward): always rebuild deterministically from the
          // validated identity-bound recovery snapshot + incoming archive — NEVER trust partially
          // mutated live files!
          if (stagedRev.state === 'ok') {
            const revLines = splitLfLines(fs.readFileSync(path.join(extractDir, 'revoked.txt'), 'utf8'))
            let extraAdded = false
            for (const k of existingRevKeys) {
              if (!stagedRev.keys.has(k)) {
                revLines.push(k)
                finalRevCount++
                extraAdded = true
              }
            }
            const revBuf = extraAdded
              ? Buffer.from(bumpAllowRev(revLines).join('\n') + '\n', 'utf8')
              : openRegularReadSafe(path.join(extractDir, 'revoked.txt'), { label: 'staged revoked.txt', expectedUid, maxBytes: MAX_ALLOW_BYTES, maxNlink: 1 }).data
            atomicWriteFileSafe(abs, 'revoked.txt', revBuf, { expectedUid, mode: 0o600, prefix: '.revoked.tmp.' })
          } else if (validatedRec && validatedRec.hasRevoked) {
            const recRevBuf = openRegularReadSafe(path.join(validatedRec.recDir, 'revoked.txt'), { label: 'recovery revoked.txt', expectedUid, maxBytes: MAX_ALLOW_BYTES, maxNlink: 1 }).data
            atomicWriteFileSafe(abs, 'revoked.txt', recRevBuf, { expectedUid, mode: 0o600, prefix: '.revoked.tmp.' })
            finalRevCount = existingRevKeys.size
          } else {
            finalRevCount = 0
          }
          if (onStage) onStage('after_revoked')

          atomicWriteFileSafe(abs, 'allow.txt', allowData, { expectedUid, mode: 0o600, prefix: '.allow.tmp.' })
          if (onStage) onStage('after_allow')

          // Rebuild redeemed/ atomically from validated same-identity recovery snapshot + archive records.
          const targetRed = path.join(abs, 'redeemed')
          const hasRecRed = Boolean(validatedRec && validatedRec.hasRedeemed && Object.keys(validatedRec.redeemedFiles || {}).length > 0)
          const hasStagedRed = stagedRed.state === 'ok' && stagedRed.entries.length > 0
          let oldRedMoved = null
          let newRedStaged = null
          try {
            if (hasRecRed || hasStagedRed) {
              newRedStaged = path.join(abs, `.tmp.redeemed-new.${process.pid}.${crypto.randomBytes(4).toString('hex')}`)
              fs.mkdirSync(newRedStaged, { mode: 0o700 })
              fs.chmodSync(newRedStaged, 0o700)
              const writtenIds = new Set()
              if (hasStagedRed) {
                for (const rec of stagedRed.entries) {
                  const rf = `${rec.id}.json`
                  copyRegularFileSafe(path.join(stageRed, rf), newRedStaged, rf, { expectedUid, maxBytes: MAX_RECORD_BYTES, maxNlink: 1 })
                  writtenIds.add(rf)
                }
              }
              if (hasRecRed) {
                const recRedDir = path.join(validatedRec.recDir, 'redeemed')
                for (const rf of Object.keys(validatedRec.redeemedFiles).sort()) {
                  if (writtenIds.has(rf)) continue
                  copyRegularFileSafe(path.join(recRedDir, rf), newRedStaged, rf, { expectedUid, maxBytes: MAX_RECORD_BYTES, maxNlink: 1 })
                  writtenIds.add(rf)
                }
              }
              fsyncDirBestEffort(newRedStaged)
            }
            const curRedSt = lstatNoSymlinkOrNull(targetRed, 'dir', { label: 'redeemed/', expectedUid })
            if (curRedSt) {
              oldRedMoved = path.join(abs, `.tmp.redeemed-old.${process.pid}.${crypto.randomBytes(4).toString('hex')}`)
              fs.renameSync(targetRed, oldRedMoved)
              fsyncDirBestEffort(abs)
            }
            if (newRedStaged) {
              fs.renameSync(newRedStaged, targetRed)
              newRedStaged = null
              fsyncDirBestEffort(abs)
            }
          } finally {
            if (oldRedMoved) secureRemoveStageDir(abs, oldRedMoved, { expectedUid })
            if (newRedStaged) secureRemoveStageDir(abs, newRedStaged, { expectedUid })
          }
          if (onStage) onStage('after_redeemed_install')
          const postRed = readRedeemed(abs, { serverPk: stagedSeed.public_key, expectedUid })
          if (postRed.ok) finalRedeemedCount = postRed.entries.length

          atomicWriteFileSafe(abs, 'server.seed', seedData, { expectedUid, mode: 0o600, prefix: '.seed.tmp.' })
        } else {
          // Different-identity (or fresh) restore: REPLACE the entire authorization state
          // (seed, allow, redeemed/, revoked). Never merge old redeemed devices into a new identity!
          const targetRed = path.join(abs, 'redeemed')
          let oldRedMoved = null
          let newRedStaged = null
          try {
            // 1. Move any existing redeemed/ out of the live path FIRST (crash-safe: zero old devices leaked).
            const curRedSt = lstatNoSymlinkOrNull(targetRed, 'dir', { label: 'redeemed/', expectedUid })
            if (curRedSt) {
              oldRedMoved = path.join(abs, `.tmp.redeemed-old.${process.pid}.${crypto.randomBytes(4).toString('hex')}`)
              fs.renameSync(targetRed, oldRedMoved)
              fsyncDirBestEffort(abs)
            }
            if (onStage) onStage('after_redeemed_move')

            // 2. Stage the new redeemed/ directory completely before swapping it in.
            if (stagedRed.state === 'ok' && stagedRed.entries.length > 0) {
              newRedStaged = path.join(abs, `.tmp.redeemed-new.${process.pid}.${crypto.randomBytes(4).toString('hex')}`)
              fs.mkdirSync(newRedStaged, { mode: 0o700 })
              fs.chmodSync(newRedStaged, 0o700)
              for (const rec of stagedRed.entries) {
                const rf = `${rec.id}.json`
                copyRegularFileSafe(path.join(stageRed, rf), newRedStaged, rf, { expectedUid, maxBytes: MAX_RECORD_BYTES, maxNlink: 1 })
              }
              fsyncDirBestEffort(newRedStaged)
            }

            // 3. Replace revoked.txt cleanly (preserve existing revocations ONLY if there was NO prior identity seed).
            const preserveSeedlessRev = !hadPriorSeed && existingRevKeys.size > 0
            if (stagedRev.state === 'ok') {
              let revBuf
              if (preserveSeedlessRev) {
                const revLines = splitLfLines(fs.readFileSync(path.join(extractDir, 'revoked.txt'), 'utf8'))
                let extraAdded = false
                for (const k of existingRevKeys) {
                  if (!stagedRev.keys.has(k)) {
                    revLines.push(k)
                    finalRevCount++
                    extraAdded = true
                  }
                }
                revBuf = extraAdded
                  ? Buffer.from(bumpAllowRev(revLines).join('\n') + '\n', 'utf8')
                  : openRegularReadSafe(path.join(extractDir, 'revoked.txt'), { label: 'staged revoked.txt', expectedUid, maxBytes: MAX_ALLOW_BYTES, maxNlink: 1 }).data
              } else {
                revBuf = openRegularReadSafe(path.join(extractDir, 'revoked.txt'), { label: 'staged revoked.txt', expectedUid, maxBytes: MAX_ALLOW_BYTES, maxNlink: 1 }).data
              }
              atomicWriteFileSafe(abs, 'revoked.txt', revBuf, { expectedUid, mode: 0o600, prefix: '.revoked.tmp.' })
            } else if (preserveSeedlessRev && validatedRec && validatedRec.hasRevoked) {
              const recRevBuf = openRegularReadSafe(path.join(validatedRec.recDir, 'revoked.txt'), { label: 'recovery revoked.txt', expectedUid, maxBytes: MAX_ALLOW_BYTES, maxNlink: 1 }).data
              atomicWriteFileSafe(abs, 'revoked.txt', recRevBuf, { expectedUid, mode: 0o600, prefix: '.revoked.tmp.' })
              finalRevCount = existingRevKeys.size
            } else if (preserveSeedlessRev) {
              finalRevCount = existingRevKeys.size
            } else {
              // Archive has no revoked.txt and we are replacing an old identity -> remove old identity's revoked.txt
              try {
                fs.unlinkSync(path.join(abs, 'revoked.txt'))
                fsyncDirBestEffort(abs)
              } catch (e) {
                if (e.code !== 'ENOENT') throw e
              }
              finalRevCount = 0
            }
            if (onStage) onStage('after_revoked')

            // 4. Install new allow.txt, swap new redeemed/ atomically, then install new server.seed.
            atomicWriteFileSafe(abs, 'allow.txt', allowData, { expectedUid, mode: 0o600, prefix: '.allow.tmp.' })
            if (onStage) onStage('after_allow')

            if (newRedStaged) {
              fs.renameSync(newRedStaged, targetRed)
              newRedStaged = null
              fsyncDirBestEffort(abs)
            }
            if (onStage) onStage('after_redeemed_install')

            atomicWriteFileSafe(abs, 'server.seed', seedData, { expectedUid, mode: 0o600, prefix: '.seed.tmp.' })
          } finally {
            if (oldRedMoved) secureRemoveStageDir(abs, oldRedMoved, { expectedUid })
            if (newRedStaged) secureRemoveStageDir(abs, newRedStaged, { expectedUid })
          }
        }

        // Verify post-restore identity & authorization consistency BEFORE clearing .restore.journal!
        const postSeed = inspectSeed(abs, { expectedUid, allowDuringRestore: true })
        if (postSeed.state !== 'ok' || postSeed.public_key !== stagedSeed.public_key || postSeed.seed_sha256 !== stagedSeed.seed_sha256) {
          throw new Error(`post-restore verification failed: server.seed inconsistent (${postSeed.error || postSeed.state})`)
        }
        const postEff = readEffectiveDevices(abs, { serverPk: postSeed.public_key, expectedUid, allowDuringRestore: true })
        if (!postEff.ok) {
          throw new Error(`post-restore verification failed: ${postEff.errors.join('; ')}`)
        }
        fsyncDirBestEffort(abs)
        if (onStage) onStage('before_journal_clear')

        // Commit point: remove .restore.journal ONLY after complete, verified consistency!
        clearRestoreJournalLocked(abs)
        // Sweep any abandoned stage dirs that were previously protected by the cleared journal.
        cleanupStaleStageTemps(abs, { expectedUid, excludeName: stageBasename, lockHeld: true })

        return {
          public_key: stagedSeed.public_key,
          recovery_dir: recoveryDir,
          paired_allow: stagedAllow.entries.length,
          redeemed_count: finalRedeemedCount,
          revoked_count: finalRevCount,
          warning: 'Never run the same P2P identity (server.seed) on two hosts simultaneously.'
        }
      } finally {
        if (seedData) seedData.fill(0)
        secureRemoveStageDir(abs, stageDir, { expectedUid })
      }
    }
    return checkNotRunning
      ? withServerQuiescenceLock(abs, runRestoreLocked, { expectedUid, forbiddenHomes, ...lockOpts })
      : runRestoreLocked()
  }, { expectedUid, forbiddenHomes, ...lockOpts })
}

export function rollbackStateRestore (stateDir, { expectedUid = currentUid(), forbiddenHomes = [], lockOpts = {}, checkNotRunning = true, onStage = null } = {}) {
  const { abs } = validateExistingStateDir(stateDir, { expectedUid, requireMode0700: true, forbiddenHomes })

  return withAllowLock(abs, () => {
    const runRollbackLocked = () => {
      const j = inspectRestoreJournal(abs, { expectedUid })
      if (!j.exists) {
        throw new Error('no interrupted restore journal (.restore.journal) found; nothing to roll back')
      }
      if (!j.valid) {
        throw new SafeFsError(`cannot roll back: ${j.error}`, 'RESTORE_IN_PROGRESS')
      }

      const doc = j.journal
      validateDestinationStateBeforeRestore(abs, { expectedUid })

      // Validate the entire recovery snapshot (identity public key, digests, NO symlinks including broken symlinks!)
      // BEFORE modifying a single live file!
      const snap = validateRecoverySnapshot(abs, doc, { expectedUid })
      const targetRed = path.join(abs, 'redeemed')

      if (!snap.hasRecovery) {
        // Interrupted restore was into a previously empty state directory -> remove partial artifacts cleanly.
        for (const fname of ['server.seed', 'allow.txt', 'revoked.txt', 'status.json']) {
          const fp = path.join(abs, fname)
          const st = lstatNoSymlinkOrNull(fp, 'file', { label: fname, expectedUid })
          if (st) fs.unlinkSync(fp)
        }
        const rst = lstatNoSymlinkOrNull(targetRed, 'dir', { label: 'redeemed/', expectedUid })
        if (rst) fs.rmSync(targetRed, { recursive: true, force: true })
        fsyncDirBestEffort(abs)
        if (onStage) onStage('before_journal_clear')
        clearRestoreJournalLocked(abs)
        cleanupStaleStageTemps(abs, { expectedUid, lockHeld: true })
        return {
          rolled_back: true,
          public_key: null,
          recovery_dir: null
        }
      }

      const recDir = snap.recDir
      const recSeedPath = path.join(recDir, 'server.seed')
      const recAllowPath = path.join(recDir, 'allow.txt')
      const recRevPath = path.join(recDir, 'revoked.txt')
      const recRedDir = path.join(recDir, 'redeemed')

      let oldRedMoved = null
      let newRedStaged = null
      let seedBuf = null
      try {
        // 1. Replace redeemed/ from validated recovery copy (or remove if absent in recovery)
        const curRedSt = lstatNoSymlinkOrNull(targetRed, 'dir', { label: 'redeemed/', expectedUid })
        if (curRedSt) {
          oldRedMoved = path.join(abs, `.tmp.rollback-red-old.${process.pid}.${crypto.randomBytes(4).toString('hex')}`)
          fs.renameSync(targetRed, oldRedMoved)
          fsyncDirBestEffort(abs)
        }
        if (snap.hasRedeemed) {
          newRedStaged = path.join(abs, `.tmp.rollback-red-new.${process.pid}.${crypto.randomBytes(4).toString('hex')}`)
          fs.mkdirSync(newRedStaged, { mode: 0o700 })
          fs.chmodSync(newRedStaged, 0o700)
          for (const rf of Object.keys(snap.redeemedFiles).sort()) {
            copyRegularFileSafe(path.join(recRedDir, rf), newRedStaged, rf, { expectedUid, maxBytes: MAX_RECORD_BYTES, maxNlink: 1 })
          }
          fsyncDirBestEffort(newRedStaged)
          fs.renameSync(newRedStaged, targetRed)
          newRedStaged = null
          fsyncDirBestEffort(abs)
        }
        if (onStage) onStage('after_redeemed_replace')

        // 2. Replace revoked.txt
        if (snap.hasRevoked) {
          const revBuf = openRegularReadSafe(recRevPath, { label: 'recovery revoked.txt', expectedUid, maxBytes: MAX_ALLOW_BYTES, maxNlink: 1 }).data
          atomicWriteFileSafe(abs, 'revoked.txt', revBuf, { expectedUid, mode: 0o600, prefix: '.revoked.tmp.' })
        } else {
          try { fs.unlinkSync(path.join(abs, 'revoked.txt')); fsyncDirBestEffort(abs) } catch (e) { if (e.code !== 'ENOENT') throw e }
        }
        if (onStage) onStage('after_revoked_replace')

        // 3. Replace allow.txt
        if (snap.hasAllow) {
          const allowBuf = openRegularReadSafe(recAllowPath, { label: 'recovery allow.txt', expectedUid, maxBytes: MAX_ALLOW_BYTES, maxNlink: 1 }).data
          atomicWriteFileSafe(abs, 'allow.txt', allowBuf, { expectedUid, mode: 0o600, prefix: '.allow.tmp.' })
        } else {
          try { fs.unlinkSync(path.join(abs, 'allow.txt')); fsyncDirBestEffort(abs) } catch (e) { if (e.code !== 'ENOENT') throw e }
        }
        if (onStage) onStage('after_allow_replace')

        // 4. Replace server.seed
        if (snap.hasSeed) {
          seedBuf = openRegularReadSafe(recSeedPath, { label: 'recovery server.seed', expectedUid, maxBytes: MAX_SEED_BYTES, maxNlink: 1 }).data
          atomicWriteFileSafe(abs, 'server.seed', seedBuf, { expectedUid, mode: 0o600, prefix: '.seed.tmp.' })
        } else {
          try { fs.unlinkSync(path.join(abs, 'server.seed')); fsyncDirBestEffort(abs) } catch (e) { if (e.code !== 'ENOENT') throw e }
        }
        if (onStage) onStage('after_seed_replace')
      } finally {
        if (seedBuf) seedBuf.fill(0)
        if (oldRedMoved) secureRemoveStageDir(abs, oldRedMoved, { expectedUid })
        if (newRedStaged) secureRemoveStageDir(abs, newRedStaged, { expectedUid })
      }

      // Verify rolled-back identity & file digests match recovery snapshot BEFORE removing .restore.journal!
      if (snap.hasSeed) {
        const postSeed = inspectSeed(abs, { expectedUid, allowDuringRestore: true })
        if (postSeed.state !== 'ok' || postSeed.public_key !== snap.publicKey || postSeed.seed_sha256 !== snap.seedSha256) {
          throw new Error(`rollback verification failed: server.seed inconsistent (${postSeed.error || postSeed.state})`)
        }
        const postEff = readEffectiveDevices(abs, { serverPk: postSeed.public_key, expectedUid, allowDuringRestore: true })
        if (!postEff.ok) {
          throw new Error(`rollback verification failed: ${postEff.errors.join('; ')}`)
        }
      }
      if (snap.hasAllow) {
        const { data } = openRegularReadSafe(path.join(abs, 'allow.txt'), { label: 'allow.txt', expectedUid, maxBytes: MAX_ALLOW_BYTES, maxNlink: 1 })
        if (crypto.createHash('sha256').update(data).digest('hex') !== snap.allowSha256) {
          throw new Error('rollback verification failed: allow.txt digest mismatch')
        }
      }
      if (snap.hasRevoked) {
        const { data } = openRegularReadSafe(path.join(abs, 'revoked.txt'), { label: 'revoked.txt', expectedUid, maxBytes: MAX_ALLOW_BYTES, maxNlink: 1 })
        if (crypto.createHash('sha256').update(data).digest('hex') !== snap.revokedSha256) {
          throw new Error('rollback verification failed: revoked.txt digest mismatch')
        }
      }
      if (snap.hasRedeemed) {
        for (const [rf, wantSha] of Object.entries(snap.redeemedFiles)) {
          const { data } = openRegularReadSafe(path.join(targetRed, rf), { label: `redeemed/${rf}`, expectedUid, maxBytes: MAX_RECORD_BYTES, maxNlink: 1 })
          if (crypto.createHash('sha256').update(data).digest('hex') !== wantSha) {
            throw new Error(`rollback verification failed: redeemed/${rf} digest mismatch`)
          }
        }
      }
      fsyncDirBestEffort(abs)
      if (onStage) onStage('before_journal_clear')

      clearRestoreJournalLocked(abs)
      cleanupStaleStageTemps(abs, { expectedUid, lockHeld: true })
      return {
        rolled_back: true,
        public_key: snap.publicKey,
        recovery_dir: recDir
      }
    }
    return checkNotRunning
      ? withServerQuiescenceLock(abs, runRollbackLocked, { expectedUid, forbiddenHomes, ...lockOpts })
      : runRollbackLocked()
  }, { expectedUid, forbiddenHomes, ...lockOpts })
}
