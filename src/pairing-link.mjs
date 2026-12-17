// Hermes P2P pairing link encoder & parser (normative D1/D2).
//
// Single Node.js home for `hermes-p2p://pair?code=<invite>` encoding and parsing.
// Zero network imports and zero native addons: validates inner invites with
// state.mjs's pure Invite Protocol v1 decoder.
// Error messages are fixed strings and never echo untrusted input or invite secrets.

import { InviteError, decodeInvite } from './state.mjs'

export const PAIRING_LINK_SCHEME = 'hermes-p2p'
export const PAIRING_LINK_HOST = 'pair'
export const PAIRING_LINK_PREFIX = 'hermes-p2p://pair?code='
export const PAIRING_INPUT_MAX_BYTES = 16384

const SCHEME_PREFIX_RE = /^[Hh][Ee][Rr][Mm][Ee][Ss]-[Pp]2[Pp]:/
const RAW_INVITE_PREFIX = 'hermes-p2p-v1:'
const HOST_LABEL_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$/

function isValidHost (authority) {
  if (!authority || authority.length > 253) return false
  if (authority.includes('@') || authority.includes(':')) return false
  const labels = authority.split('.')
  for (const label of labels) {
    // RFC 1035 label length: 1-63 bytes (what Swift/Kotlin/Rust hostname validators enforce).
    if (label.length > 63 || !HOST_LABEL_RE.test(label)) return false
  }
  return true
}

export class PairingLinkError extends Error {
  constructor (code, message, { inviteErrorCode = null } = {}) {
    super(message)
    this.name = 'PairingLinkError'
    this.code = code
    this.inviteErrorCode = inviteErrorCode
  }
}

function isAsciiWs (code) {
  return (
    code === 0x20 ||
    code === 0x09 ||
    code === 0x0a ||
    code === 0x0b ||
    code === 0x0c ||
    code === 0x0d
  )
}

function trimOuterAsciiWs (str) {
  let start = 0
  let end = str.length
  while (start < end && isAsciiWs(str.charCodeAt(start))) start++
  while (end > start && isAsciiWs(str.charCodeAt(end - 1))) end--
  return str.slice(start, end)
}

function asciiLower (str) {
  let out = ''
  for (let i = 0; i < str.length; i++) {
    const c = str.charCodeAt(i)
    out += (c >= 0x41 && c <= 0x5a) ? String.fromCharCode(c + 32) : str[i]
  }
  return out
}

function isPrintableNonSpaceAscii (code) {
  return code >= 0x21 && code <= 0x7e
}

function hexNibble (code) {
  if (code >= 0x30 && code <= 0x39) return code - 0x30
  if (code >= 0x41 && code <= 0x46) return code - 0x41 + 10
  if (code >= 0x61 && code <= 0x66) return code - 0x61 + 10
  return -1
}

// Percent-decode a query component once. Rejects literal '+' and malformed '%' escapes.
// When requirePrintableAscii is true, also rejects any decoded byte outside 0x21..0x7E
// (controls, whitespace, and non-ASCII).
function percentDecodeQueryPart (raw, { requirePrintableAscii = false } = {}) {
  const bytes = []
  for (let i = 0; i < raw.length; i++) {
    const c = raw.charCodeAt(i)
    if (c === 0x2b) { // '+'
      throw new PairingLinkError('malformed_link', 'pairing link contains disallowed plus sign')
    }
    if (c === 0x25) { // '%'
      if (i + 2 >= raw.length) {
        throw new PairingLinkError('malformed_link', 'pairing link contains truncated percent-escape')
      }
      const hi = hexNibble(raw.charCodeAt(i + 1))
      const lo = hexNibble(raw.charCodeAt(i + 2))
      if (hi < 0 || lo < 0) {
        throw new PairingLinkError('malformed_link', 'pairing link contains invalid percent-escape')
      }
      const b = (hi << 4) | lo
      if (requirePrintableAscii && !isPrintableNonSpaceAscii(b)) {
        throw new PairingLinkError('malformed_link', 'pairing link code contains disallowed character')
      }
      bytes.push(b)
      i += 2
    } else {
      if (requirePrintableAscii && !isPrintableNonSpaceAscii(c)) {
        throw new PairingLinkError('malformed_link', 'pairing link code contains disallowed character')
      }
      bytes.push(c)
    }
  }
  return bytes
}

function bytesEqualAscii (bytes, asciiStr) {
  if (bytes.length !== asciiStr.length) return false
  for (let i = 0; i < bytes.length; i++) {
    if (bytes[i] !== asciiStr.charCodeAt(i)) return false
  }
  return true
}

function bytesToAsciiString (bytes) {
  let out = ''
  for (let i = 0; i < bytes.length; i++) {
    out += String.fromCharCode(bytes[i])
  }
  return out
}

function validateInnerInvite (codeStr, fromLink) {
  let decoded
  try {
    decoded = decodeInvite(codeStr)
  } catch (e) {
    if (e instanceof InviteError) {
      throw new PairingLinkError(
        `invite:${e.code}`,
        `invalid invite code (${e.code})`,
        { inviteErrorCode: e.code }
      )
    }
    throw new PairingLinkError('invite:bad_format', 'invalid invite code', { inviteErrorCode: 'bad_format' })
  }
  const canonicalCode = fromLink ? codeStr : codeStr.replace(/[ \t\r\n\v\f]+/g, '')
  return {
    canonical_code: canonicalCode,
    from_link: fromLink,
    invite: decoded
  }
}

function parseLinkTrimmed (trimmed) {
  // Every character in a link must be printable non-space ASCII (0x21..0x7E).
  // Rejects non-ASCII, control characters, and embedded whitespace.
  for (let i = 0; i < trimmed.length; i++) {
    const c = trimmed.charCodeAt(i)
    if (!isPrintableNonSpaceAscii(c)) {
      throw new PairingLinkError('malformed_link', 'pairing link contains disallowed character')
    }
  }

  // Reject any fragment, including an empty trailing '#'.
  if (trimmed.includes('#')) {
    throw new PairingLinkError('malformed_link', 'pairing link must not contain a fragment')
  }

  // After "hermes-p2p:" (11 ASCII chars), authority delimiter "//" is mandatory
  // (rejects opaque forms like "hermes-p2p:pair" and single-slash forms).
  const afterScheme = trimmed.slice(11)
  if (!afterScheme.startsWith('//')) {
    throw new PairingLinkError('malformed_link', 'pairing link must use // authority syntax')
  }

  const afterSlashes = afterScheme.slice(2)
  const qIdx = afterSlashes.indexOf('?')
  const authorityAndPath = qIdx === -1 ? afterSlashes : afterSlashes.slice(0, qIdx)
  const query = qIdx === -1 ? null : afterSlashes.slice(qIdx + 1)

  const slashIdx = authorityAndPath.indexOf('/')
  const authority = slashIdx === -1 ? authorityAndPath : authorityAndPath.slice(0, slashIdx)
  const pathPart = slashIdx === -1 ? '' : authorityAndPath.slice(slashIdx)

  // Authority must be a bare host: non-empty, no userinfo ('@'), no port (':'), valid hostname labels.
  if (!isValidHost(authority)) {
    throw new PairingLinkError('malformed_link', 'pairing link has invalid authority')
  }

  // Path must be empty or a single '/'.
  if (pathPart !== '' && pathPart !== '/') {
    throw new PairingLinkError('malformed_link', 'pairing link has unsupported path')
  }

  // Query syntax & code parameter checks run BEFORE host dispatch so that
  // malformed_link always takes precedence over unsupported_link (D1/D2).
  // Query must be present and non-empty.
  if (query === null || query.length === 0) {
    throw new PairingLinkError('malformed_link', 'pairing link is missing code parameter')
  }

  const segments = query.split('&')
  let foundCode = null

  for (const seg of segments) {
    if (seg.length === 0) {
      throw new PairingLinkError('malformed_link', 'pairing link contains empty query parameter')
    }
    const eqIdx = seg.indexOf('=')
    const rawKey = eqIdx === -1 ? seg : seg.slice(0, eqIdx)
    const rawVal = eqIdx === -1 ? null : seg.slice(eqIdx + 1)

    if (rawKey.length === 0) {
      throw new PairingLinkError('malformed_link', 'pairing link contains empty parameter key')
    }

    // Validate percent-escapes and disallow '+' in every parameter key.
    const keyBytes = percentDecodeQueryPart(rawKey, { requirePrintableAscii: false })

    if (rawKey === 'code') {
      if (rawVal === null || rawVal.length === 0) {
        throw new PairingLinkError('malformed_link', 'pairing link has empty code parameter')
      }
      if (foundCode !== null) {
        throw new PairingLinkError('malformed_link', 'pairing link has duplicate code parameter')
      }
      const valBytes = percentDecodeQueryPart(rawVal, { requirePrintableAscii: true })
      foundCode = bytesToAsciiString(valBytes)
    } else {
      // Reject percent-encoded 'code' key smuggling (e.g. %63ode) whether sole or alongside 'code'.
      if (bytesEqualAscii(keyBytes, 'code')) {
        throw new PairingLinkError('malformed_link', 'pairing link code key must not be percent-encoded')
      }
      // Unknown parameters are syntactically validated (no '+', valid %XX) as raw bytes and ignored.
      if (rawVal !== null) {
        percentDecodeQueryPart(rawVal, { requirePrintableAscii: false })
      }
    }
  }

  if (foundCode === null) {
    throw new PairingLinkError('malformed_link', 'pairing link is missing code parameter')
  }

  // Host dispatch (ASCII case-insensitive): only an otherwise well-formed link with an
  // unknown host yields unsupported_link (runs before inner Invite Protocol v1 validation).
  const host = asciiLower(authority)
  if (host !== PAIRING_LINK_HOST) {
    throw new PairingLinkError('unsupported_link', 'unsupported pairing link action; update Angelos')
  }

  return validateInnerInvite(foundCode, true)
}

function parseInternal (text, { allowRaw }) {
  if (typeof text !== 'string') {
    throw new PairingLinkError('not_hermes', 'input is not a Hermes pairing link or invite code')
  }
  const trimmed = trimOuterAsciiWs(text)
  if (trimmed.length === 0) {
    throw new PairingLinkError('not_hermes', 'input is empty')
  }
  if (Buffer.byteLength(trimmed, 'utf8') > PAIRING_INPUT_MAX_BYTES) {
    throw new PairingLinkError('too_long', 'pairing input exceeds maximum length')
  }

  if (SCHEME_PREFIX_RE.test(trimmed)) {
    return parseLinkTrimmed(trimmed)
  }

  if (allowRaw && trimmed.startsWith(RAW_INVITE_PREFIX)) {
    return validateInnerInvite(trimmed, false)
  }

  throw new PairingLinkError('not_hermes', 'input is not a Hermes pairing link')
}

export function parsePairingInput (text) {
  return parseInternal(text, { allowRaw: true })
}

export function parsePairingLink (text) {
  return parseInternal(text, { allowRaw: false })
}

export function encodePairingLink (code) {
  if (typeof code !== 'string') {
    throw new PairingLinkError('invite:bad_format', 'invite code must be a string', { inviteErrorCode: 'bad_format' })
  }
  const { canonical_code: canonical } = validateInnerInvite(code, false)
  return `${PAIRING_LINK_PREFIX}${canonical}`
}
