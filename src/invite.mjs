// Hermes P2P invite protocol v1 (normative Appendix A) + host-shared authorization readers.
//
// Shared between server.mjs (runtime + --smoke-test) and selftest.mjs.
// Zero extra npm dependencies: uses only node stdlib + pinned hyperdht/b4a.

import fs from 'node:fs'
import path from 'node:path'
import crypto from 'node:crypto'
import { fileURLToPath } from 'node:url'
import DHT from 'hyperdht'
import b4a from 'b4a'

export const INVITE_PREFIX = 'hermes-p2p-v1:'
export const INVITE_HKDF_SALT = 'hermes-p2p-invite-v1'
export const INVITE_MAX_CODE_LEN = 4096
export const INVITE_MAX_REQ_BYTES = 1024
export const INVITE_MAX_PENDING = 16
export const INVITE_MAX_BOOTSTRAP = 8
export const INVITE_MAX_NAME_LEN = 64
export const EMPTY_SHA256 = crypto.createHash('sha256').update('').digest('hex')

const HERE = path.dirname(fileURLToPath(import.meta.url))
const DEFAULT_VECTORS_PATH = path.resolve(HERE, '..', 'test', 'p2p-invite-vectors.json')

const HEX32_LOWER_RE = /^[0-9a-f]{32}$/
const HEX64_LOWER_RE = /^[0-9a-f]{64}$/
const HEX64_ANY_RE = /^[0-9a-fA-F]{64}$/
const B64URL_NOPAD_RE = /^[A-Za-z0-9_-]+$/
const IPV4_RE = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/
const HOST_RE = /^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$/
const JSON_NUM_RE = /^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/
const JSON_INT_RE = /^-?(?:0|[1-9]\d*)$/
// Shared Appendix A printable rule: reject Unicode Cc, Cf, Cs, Co, Cn (\p{C}), Zl, Zp, and non-ASCII Zs.
const FORBIDDEN_TEXT_CHAR_RE = /[\p{C}\p{Zl}\p{Zp}]|(?! )\p{Zs}/u

const UTF8_STRICT = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true })

export function decodeUtf8StrictNoBom (buf) {
  return UTF8_STRICT.decode(buf)
}

export function stripHashComment (line) {
  const idx = line.indexOf('#')
  return idx >= 0 ? line.slice(0, idx) : line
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

export class InviteError extends Error {
  constructor (code, message) {
    super(message)
    this.name = 'InviteError'
    this.code = code
  }
}

export function parseBootstrapSpec (spec) {
  if (typeof spec !== 'string' || !spec || /[\s\x00-\x1f\x7f]/.test(spec)) {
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

// Strict RFC 8259 recursive-descent JSON parser rejecting lone surrogates, non-finite numbers,
// nesting > 32, and duplicate keys (with bad_json taking precedence over duplicate_key, and
// duplicate_key taking precedence over bad_field).
// For keys in strictIntKeys (depth 0), records non-integer number literals (e.g. 1.0) in
// outBadIntKeys (or throws bad_field after full parse when outBadIntKeys is null).
// For keys in bigIntKeys (depth 0), preserves arbitrarily large integer literals as BigInt.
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
      if (c === 0x5c) { // backslash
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
    i++ // '['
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
    i++ // '{'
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
      if (seen.has(key) && dupKey === null) {
        dupKey = key
      }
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
  if (dupKey !== null) {
    throw new InviteError('duplicate_key', `duplicate JSON key: ${JSON.stringify(dupKey)}`)
  }
  if (!outBadIntKeys && badIntKeys.size > 0) {
    throw new InviteError('bad_field', 'expected integer literal')
  }
  return val
}

function hasControlOrNonPrintable (str) {
  return hasLoneSurrogate(str) || FORBIDDEN_TEXT_CHAR_RE.test(str)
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

export function validateLabel (label) {
  if (typeof label !== 'string') {
    throw new Error('label must be a string')
  }
  if (hasControlOrNonPrintable(label)) {
    throw new Error('label must contain only printable non-control characters')
  }
  const cleaned = label.replace(/^ +| +$/g, '')
  if ([...cleaned].length > 128) {
    throw new Error('label is too long')
  }
  return cleaned
}

export function deriveInviteMaterial (tBuf) {
  if (!Buffer.isBuffer(tBuf) && !(tBuf instanceof Uint8Array)) {
    throw new Error('invite secret t must be a Buffer/Uint8Array')
  }
  if (tBuf.length !== 32) {
    throw new Error('invite secret t must be 32 bytes')
  }
  const listenerSeed = Buffer.from(crypto.hkdfSync('sha256', tBuf, INVITE_HKDF_SALT, 'keypair', 32))
  const kp = DHT.keyPair(listenerSeed)
  const listenerPublicKey = Buffer.from(kp.publicKey)
  const auth = Buffer.from(crypto.hkdfSync('sha256', tBuf, INVITE_HKDF_SALT, 'auth', 32))
  const authSha256 = crypto.createHash('sha256').update(auth).digest('hex')
  const id = Buffer.from(crypto.hkdfSync('sha256', tBuf, INVITE_HKDF_SALT, 'id', 16)).toString('hex')
  return {
    listenerSeed,
    listenerSeedHex: listenerSeed.toString('hex'),
    listenerPublicKey,
    listenerPublicKeyHex: b4a.toString(listenerPublicKey, 'hex'),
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

  for (let i = 0; i < body.length; i++) {
    if (body.charCodeAt(i) > 0x7f) {
      throw new InviteError('bad_encoding', 'invite payload contains non-ASCII characters')
    }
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

export function verifyInviteVectors (vectorsPath = DEFAULT_VECTORS_PATH) {
  const doc = JSON.parse(fs.readFileSync(vectorsPath, 'utf8'))
  if (!doc || doc.version !== 1 || !Array.isArray(doc.valid) || !Array.isArray(doc.invalid)) {
    throw new Error('invalid invite vectors file format')
  }
  for (const vec of doc.valid) {
    const tBuf = Buffer.from(vec.input.t_hex, 'hex')
    const mat = deriveInviteMaterial(tBuf)
    if (mat.listenerSeedHex !== vec.expected.listener_seed_hex) {
      throw new Error(`vector ${vec.name}: listener_seed mismatch`)
    }
    if (mat.listenerPublicKeyHex !== vec.expected.listener_public_key_hex) {
      throw new Error(`vector ${vec.name}: listener_public_key mismatch`)
    }
    if (mat.authHex !== vec.expected.auth_hex) {
      throw new Error(`vector ${vec.name}: auth mismatch`)
    }
    if (mat.authB64u !== vec.expected.auth_b64u) {
      throw new Error(`vector ${vec.name}: auth_b64u mismatch`)
    }
    if (mat.authSha256 !== vec.expected.auth_sha256_hex) {
      throw new Error(`vector ${vec.name}: auth_sha256 mismatch`)
    }
    if (mat.id !== vec.expected.id) {
      throw new Error(`vector ${vec.name}: id mismatch`)
    }
    const code = encodeInvite(vec.input.s, tBuf, vec.input.e, {
      nameHint: vec.input.n ?? null,
      bootstrap: vec.input.b ?? null
    })
    if (code !== vec.expected.code) {
      throw new Error(`vector ${vec.name}: encoded code mismatch`)
    }
    const dec = decodeInvite(code)
    if (
      dec.s !== vec.input.s ||
      dec.tB64u !== vec.input.t_b64u ||
      dec.e !== vec.input.e ||
      dec.n !== (vec.input.n ?? null) ||
      JSON.stringify(dec.b) !== JSON.stringify(vec.input.b ?? null) ||
      dec.id !== vec.expected.id ||
      dec.listenerPublicKeyHex !== vec.expected.listener_public_key_hex ||
      dec.authSha256 !== vec.expected.auth_sha256_hex
    ) {
      throw new Error(`vector ${vec.name}: decoded fields mismatch`)
    }
  }
  for (const vec of (doc.decode_only_valid || [])) {
    const dec = decodeInvite(vec.code)
    const exp = vec.expected
    if (
      dec.v !== exp.v ||
      dec.s !== exp.s ||
      dec.tB64u !== exp.t_b64u ||
      dec.e !== exp.e ||
      dec.n !== exp.n ||
      JSON.stringify(dec.b) !== JSON.stringify(exp.b) ||
      dec.id !== exp.id ||
      dec.listenerPublicKeyHex !== exp.listener_public_key_hex ||
      dec.authSha256 !== exp.auth_sha256_hex
    ) {
      throw new Error(`decode_only_valid vector ${vec.name}: mismatch`)
    }
  }
  for (const vec of doc.invalid) {
    let threw = null
    try {
      decodeInvite(vec.code)
    } catch (e) {
      threw = e
    }
    if (!(threw instanceof InviteError)) {
      throw new Error(`invalid vector ${vec.name}: expected InviteError(${vec.error}), got ${threw}`)
    }
    if (threw.code !== vec.error) {
      throw new Error(`invalid vector ${vec.name}: expected error ${vec.error}, got ${threw.code}`)
    }
  }
  return {
    valid: doc.valid.length,
    decodeOnlyValid: (doc.decode_only_valid || []).length,
    invalid: doc.invalid.length
  }
}

// ---------- Host-shared authorization & invite file readers (state format v1) ----------

function fsyncDirBestEffort (dirPath) {
  let dfd
  try {
    dfd = fs.openSync(dirPath, fs.constants.O_RDONLY)
    fs.fsyncSync(dfd)
  } catch {} finally {
    if (dfd !== undefined) {
      try { fs.closeSync(dfd) } catch {}
    }
  }
}

export function readRevoked (stateDir) {
  const revFile = path.join(stateDir, 'revoked.txt')
  let st
  try {
    st = fs.lstatSync(revFile)
  } catch (e) {
    if (e.code === 'ENOENT') {
      return { ok: true, keys: new Set(), sha: EMPTY_SHA256, error: null }
    }
    return { ok: false, keys: new Set(), sha: null, error: 'revoked.txt unreadable' }
  }
  if (st.isSymbolicLink() || !st.isFile()) {
    return { ok: false, keys: new Set(), sha: null, error: 'revoked.txt is not a regular file' }
  }
  if (st.size > 2 * 1024 * 1024) {
    return { ok: false, keys: new Set(), sha: null, error: 'revoked.txt exceeds 2 MiB limit' }
  }

  let fd
  let buf
  try {
    fd = fs.openSync(revFile, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW)
    const fst = fs.fstatSync(fd)
    if (!fst.isFile() || fst.size > 2 * 1024 * 1024) {
      return { ok: false, keys: new Set(), sha: null, error: 'revoked.txt failed post-open check' }
    }
    buf = fs.readFileSync(fd)
  } catch {
    return { ok: false, keys: new Set(), sha: null, error: 'revoked.txt unreadable' }
  } finally {
    if (fd !== undefined) {
      try { fs.closeSync(fd) } catch {}
    }
  }

  if (buf.includes(0)) {
    return { ok: false, keys: new Set(), sha: null, error: 'NUL byte in revoked.txt' }
  }
  let text
  try {
    text = decodeUtf8StrictNoBom(buf)
  } catch {
    return { ok: false, keys: new Set(), sha: null, error: 'invalid UTF-8 in revoked.txt' }
  }

  const sha = crypto.createHash('sha256').update(buf).digest('hex')
  const keys = new Set()
  const lines = text.split(/\r?\n/)
  for (let idx = 0; idx < lines.length; idx++) {
    const clean = stripHashComment(lines[idx]).replace(/^[ \t]+|[ \t]+$/g, '')
    if (!clean) continue
    if (!HEX64_ANY_RE.test(clean)) {
      return { ok: false, keys: new Set(), sha: null, error: `malformed line ${idx + 1} in revoked.txt` }
    }
    keys.add(clean.toLowerCase())
  }
  return { ok: true, keys, sha, error: null }
}

export function readRedeemed (stateDir, serverPkHex) {
  const redDir = path.join(stateDir, 'redeemed')
  let st
  try {
    st = fs.lstatSync(redDir)
  } catch (e) {
    if (e.code === 'ENOENT') {
      return { ok: true, keys: new Set(), records: new Map(), sha: EMPTY_SHA256, error: null }
    }
    return { ok: false, keys: new Set(), records: new Map(), sha: null, error: 'redeemed/ unreadable' }
  }
  if (st.isSymbolicLink() || !st.isDirectory()) {
    return { ok: false, keys: new Set(), records: new Map(), sha: null, error: 'redeemed/ is not a real directory' }
  }

  let names
  try {
    names = fs.readdirSync(redDir).sort()
  } catch {
    return { ok: false, keys: new Set(), records: new Map(), sha: null, error: 'cannot list redeemed/' }
  }

  const hasher = crypto.createHash('sha256')
  const keys = new Set()
  const records = new Map()

  for (const fname of names) {
    const fpath = path.join(redDir, fname)
    let lst
    try {
      lst = fs.lstatSync(fpath)
    } catch (e) {
      if (e.code === 'ENOENT' && fname.startsWith('.tmp.')) continue
      return { ok: false, keys: new Set(), records: new Map(), sha: null, error: `cannot stat redeemed/${fname}` }
    }
    if (lst.isSymbolicLink()) {
      return { ok: false, keys: new Set(), records: new Map(), sha: null, error: `redeemed/${fname} must not be a symlink` }
    }
    if (fname.startsWith('.tmp.')) {
      if (lst.isFile()) continue
      return { ok: false, keys: new Set(), records: new Map(), sha: null, error: `redeemed/${fname} is not a regular file` }
    }
    if (!fname.endsWith('.json') || !HEX32_LOWER_RE.test(fname.slice(0, -5))) {
      return { ok: false, keys: new Set(), records: new Map(), sha: null, error: `unexpected entry in redeemed/: ${fname}` }
    }
    if (!lst.isFile()) {
      return { ok: false, keys: new Set(), records: new Map(), sha: null, error: `redeemed/${fname} is not a regular file` }
    }

    const invId = fname.slice(0, -5)
    let fd
    let raw
    try {
      fd = fs.openSync(fpath, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW)
      const fst = fs.fstatSync(fd)
      if (!fst.isFile() || fst.size > 4096) {
        return { ok: false, keys: new Set(), records: new Map(), sha: null, error: `redeemed/${fname} invalid file/size` }
      }
      raw = fs.readFileSync(fd)
    } catch {
      return { ok: false, keys: new Set(), records: new Map(), sha: null, error: `cannot read redeemed/${fname}` }
    } finally {
      if (fd !== undefined) {
        try { fs.closeSync(fd) } catch {}
      }
    }

    if (raw.length > 4096) {
      return { ok: false, keys: new Set(), records: new Map(), sha: null, error: `redeemed/${fname} exceeds 4096 bytes` }
    }
    let text
    let doc
    try {
      text = decodeUtf8StrictNoBom(raw)
      doc = parseStrictJson(text, new Set(['version', 'redeemed_at', 'invite_created_at', 'invite_expires_at']))
    } catch {
      return { ok: false, keys: new Set(), records: new Map(), sha: null, error: `corrupt JSON in redeemed/${fname}` }
    }
    if (!doc || typeof doc !== 'object' || Array.isArray(doc)) {
      return { ok: false, keys: new Set(), records: new Map(), sha: null, error: `invalid record in redeemed/${fname}` }
    }
    if (
      doc.version !== 1 ||
      doc.id !== invId ||
      typeof doc.device_public_key !== 'string' ||
      !HEX64_LOWER_RE.test(doc.device_public_key) ||
      (serverPkHex && doc.device_public_key === serverPkHex) ||
      typeof doc.label !== 'string' ||
      !Number.isSafeInteger(doc.redeemed_at) ||
      doc.redeemed_at < 1 ||
      (Object.prototype.hasOwnProperty.call(doc, 'invite_created_at') &&
        (!Number.isSafeInteger(doc.invite_created_at) || doc.invite_created_at < 1)) ||
      (Object.prototype.hasOwnProperty.call(doc, 'invite_expires_at') &&
        (!Number.isSafeInteger(doc.invite_expires_at) || doc.invite_expires_at < 1))
    ) {
      return { ok: false, keys: new Set(), records: new Map(), sha: null, error: `invalid fields in redeemed/${fname}` }
    }
    // Tolerate labels rejected due to cross-runtime Unicode Cn table drift; key validation stays strict.
    let cleanLabel = ''
    try {
      cleanLabel = validateLabel(doc.label)
    } catch {
      cleanLabel = ''
    }

    hasher.update(Buffer.from(fname, 'ascii'))
    hasher.update(Buffer.from([0]))
    hasher.update(raw)
    hasher.update(Buffer.from([0]))

    records.set(invId, {
      id: invId,
      devicePublicKey: doc.device_public_key,
      label: cleanLabel,
      redeemedAt: doc.redeemed_at
    })
    keys.add(doc.device_public_key)
  }

  return { ok: true, keys, records, sha: hasher.digest('hex'), error: null }
}

export function readPendingInvites (stateDir, redeemedIds, nowSec = Math.floor(Date.now() / 1000)) {
  const invDir = path.join(stateDir, 'invites')
  let st
  try {
    st = fs.lstatSync(invDir)
  } catch (e) {
    if (e.code === 'ENOENT') {
      return { ok: true, dirMtimeMs: null, pending: new Map(), staleRedeemedFiles: [], error: null }
    }
    return { ok: false, dirMtimeMs: null, pending: new Map(), staleRedeemedFiles: [], error: 'invites/ unreadable' }
  }
  if (st.isSymbolicLink() || !st.isDirectory()) {
    return { ok: false, dirMtimeMs: null, pending: new Map(), staleRedeemedFiles: [], error: 'invites/ must be a real directory' }
  }
  if ((st.mode & 0o777) !== 0o700) {
    return {
      ok: false,
      dirMtimeMs: st.mtimeMs,
      pending: new Map(),
      staleRedeemedFiles: [],
      error: `invites/ has mode ${(st.mode & 0o777).toString(8).padStart(4, '0')}, expected 0700`
    }
  }

  let names
  try {
    names = fs.readdirSync(invDir).sort()
  } catch {
    return { ok: false, dirMtimeMs: st.mtimeMs, pending: new Map(), staleRedeemedFiles: [], error: 'cannot list invites/' }
  }

  const valid = []
  const staleRedeemedFiles = []

  for (const fname of names) {
    if (!fname.endsWith('.json') || !HEX32_LOWER_RE.test(fname.slice(0, -5))) continue
    const invId = fname.slice(0, -5)
    const fpath = path.join(invDir, fname)

    if (redeemedIds && redeemedIds.has(invId)) {
      staleRedeemedFiles.push(fpath)
      continue
    }

    let lst
    try {
      lst = fs.lstatSync(fpath)
    } catch { continue }
    if (lst.isSymbolicLink() || !lst.isFile()) continue
    if ((lst.mode & 0o777) !== 0o600 || lst.size > 4096) continue

    let fd
    let raw
    try {
      fd = fs.openSync(fpath, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW)
      const fst = fs.fstatSync(fd)
      if (!fst.isFile() || (fst.mode & 0o777) !== 0o600 || fst.size > 4096) continue
      raw = fs.readFileSync(fd)
    } catch { continue } finally {
      if (fd !== undefined) {
        try { fs.closeSync(fd) } catch {}
      }
    }

    let doc
    try {
      const text = decodeUtf8StrictNoBom(raw)
      doc = parseStrictJson(text, new Set(['version', 'created_at', 'expires_at']))
    } catch { continue }
    if (!doc || typeof doc !== 'object' || Array.isArray(doc)) continue
    if (
      doc.version !== 1 ||
      doc.id !== invId ||
      typeof doc.listener_seed !== 'string' || !HEX64_LOWER_RE.test(doc.listener_seed) ||
      typeof doc.auth_sha256 !== 'string' || !HEX64_LOWER_RE.test(doc.auth_sha256) ||
      typeof doc.label !== 'string' ||
      !Number.isSafeInteger(doc.created_at) || doc.created_at < 1 ||
      !Number.isSafeInteger(doc.expires_at) || doc.expires_at < 1
    ) {
      continue
    }
    let cleanLabel
    try {
      cleanLabel = validateLabel(doc.label)
    } catch { continue }
    if (doc.expires_at <= nowSec) continue

    valid.push({
      id: invId,
      listenerSeedHex: doc.listener_seed,
      listenerPublicKeyHex: typeof doc.listener_public_key === 'string' ? doc.listener_public_key : null,
      authSha256: doc.auth_sha256,
      label: cleanLabel,
      createdAt: doc.created_at,
      expiresAt: doc.expires_at
    })
  }

  valid.sort((a, b) => (a.createdAt - b.createdAt) || a.id.localeCompare(b.id))
  const pending = new Map()
  for (const item of valid.slice(0, INVITE_MAX_PENDING)) {
    pending.set(item.id, item)
  }
  return { ok: true, dirMtimeMs: st.mtimeMs, pending, staleRedeemedFiles, error: null }
}

export function commitRedemption (stateDir, inviteEntry, peerHex, nowSec = Math.floor(Date.now() / 1000)) {
  if (nowSec >= inviteEntry.expiresAt) {
    return { ok: false, error: 'expired' }
  }

  const invDir = path.join(stateDir, 'invites')
  const invPath = path.join(invDir, `${inviteEntry.id}.json`)
  const redDir = path.join(stateDir, 'redeemed')
  const finalPath = path.join(redDir, `${inviteEntry.id}.json`)

  // Re-check invites/ is still a real 0700 directory (not a symlink) before traversing it.
  try {
    const dst = fs.lstatSync(invDir)
    if (dst.isSymbolicLink() || !dst.isDirectory() || (dst.mode & 0o777) !== 0o700) {
      return { ok: false, error: 'bad_mode' }
    }
  } catch (e) {
    if (e.code === 'ENOENT') {
      try {
        if (fs.lstatSync(finalPath).isFile()) return { ok: false, error: 'used' }
      } catch {}
      return { ok: false, error: 'revoked' }
    }
    return { ok: false, error: 'io_error' }
  }

  // Re-check invites/<id>.json STILL exists (0600 regular file) before committing (closes revoke-vs-redeem race).
  try {
    const ist = fs.lstatSync(invPath)
    if (ist.isSymbolicLink() || !ist.isFile()) {
      return { ok: false, error: 'revoked' }
    }
    if ((ist.mode & 0o777) !== 0o600) {
      return { ok: false, error: 'bad_mode' }
    }
  } catch (e) {
    if (e.code === 'ENOENT') {
      // Distinguish already-used vs revoked.
      try {
        if (fs.lstatSync(finalPath).isFile()) return { ok: false, error: 'used' }
      } catch {}
      return { ok: false, error: 'revoked' }
    }
    return { ok: false, error: 'io_error' }
  }

  // Ensure redeemed/ directory exists with mode 0700 (not symlink).
  try {
    const rst = fs.lstatSync(redDir)
    if (rst.isSymbolicLink() || !rst.isDirectory()) {
      return { ok: false, error: 'io_error' }
    }
  } catch (e) {
    if (e.code !== 'ENOENT') return { ok: false, error: 'io_error' }
    try {
      fs.mkdirSync(redDir, { mode: 0o700 })
      fs.chmodSync(redDir, 0o700)
      fsyncDirBestEffort(stateDir)
    } catch (mkErr) {
      if (mkErr.code !== 'EEXIST') return { ok: false, error: 'io_error' }
    }
  }

  const record = {
    version: 1,
    id: inviteEntry.id,
    device_public_key: peerHex,
    label: inviteEntry.label,
    redeemed_at: nowSec,
    invite_created_at: inviteEntry.createdAt,
    invite_expires_at: inviteEntry.expiresAt
  }
  const payloadBytes = Buffer.from(JSON.stringify(record, null, 2) + '\n', 'utf8')
  const tmpPath = path.join(redDir, `.tmp.${inviteEntry.id}.${process.pid}.${crypto.randomBytes(6).toString('hex')}`)

  let fd
  try {
    fd = fs.openSync(tmpPath, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600)
    fs.fchmodSync(fd, 0o600)
    fs.writeFileSync(fd, payloadBytes)
    fs.fsyncSync(fd)
    fs.closeSync(fd)
    fd = undefined
  } catch {
    if (fd !== undefined) {
      try { fs.closeSync(fd) } catch {}
    }
    try { fs.unlinkSync(tmpPath) } catch {}
    return { ok: false, error: 'io_error' }
  }

  try {
    fs.linkSync(tmpPath, finalPath)
  } catch (e) {
    try { fs.unlinkSync(tmpPath) } catch {}
    if (e.code === 'EEXIST') {
      return { ok: false, error: 'used' }
    }
    return { ok: false, error: 'io_error' }
  }

  try { fs.unlinkSync(tmpPath) } catch {}
  fsyncDirBestEffort(redDir)

  // Best-effort cleanup of invites/<id>.json so listener_seed doesn't linger on disk.
  try {
    fs.unlinkSync(invPath)
    fsyncDirBestEffort(path.join(stateDir, 'invites'))
  } catch {}

  return { ok: true, record }
}
