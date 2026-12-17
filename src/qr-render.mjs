// Terminal and image QR code renderer for Hermes P2P pairing links (D4, D5, D6).
//
// Uses vendored Nayuki QR-Code-generator (src/qrcodegen.mjs) with zero external
// npm dependencies and zero network imports.
// Policy: Byte mode, smallest version at ECC-L, boostEcl within that version,
// 4-module quiet zone. Rendering failures never fail invite creation.

import fs from 'node:fs'
import zlib from 'node:zlib'
import { QrCode, QrSegment } from './qrcodegen.mjs'

export const QR_QUIET_ZONE = 4
export const QR_MAX_BYTE_CAPACITY = 2953
export const QR_COLUMNS_MIN = 20
export const QR_COLUMNS_MAX = 1000

export const QR_SGR_BLACK_ON_WHITE = '\x1b[30;107m'
export const QR_SGR_BLACK_ON_WHITE_BASIC = '\x1b[30;47m'
export const QR_SGR_RESET = '\x1b[0m'

export const QR_CAPTION =
  'This QR is your invite — a live credential until used or expired. ' +
  'Scan it with Angelos → Add gateway → Scan QR (preferred) or your camera app; ' +
  'clear the screen after pairing.'

export const QR_CAPTION_ASCII =
  'This QR is your invite - a live credential until used or expired. ' +
  'Scan it with Angelos -> Add gateway -> Scan QR (preferred) or your camera app; ' +
  'clear the screen after pairing.'

export const QR_NO_COLOR_AUTO_NOTE = 'QR suppressed by NO_COLOR; use --qr=ascii'
export const QR_NO_COLOR_FORCED_NOTE =
  'Note: NO_COLOR is set; QR rendered uncoloured (dark modules = filled cells; meant for light backgrounds).'

// Value-taking CLI options valid on or before `invite` (kept in sync with parseArgv's CLI_VALUE_FLAGS
// minus `--version`, which is boolean outside `upgrade`).
export const QR_FORWARD_VALUE_FLAGS = new Set([
  '--instance', '-i', '--state', '--config-dir',
  '--label', '--ttl', '--bootstrap', '--name-hint', '--wait', '--timeout',
  '--confirm-instance', '--tarball', '--sha256sums', '--root', '--prefix', '--image',
  '--gateway-uid', '--gateway-gid'
])

// Per https://no-color.org/, NO_COLOR applies only when present and non-empty.
export function isNoColor (env = process.env) {
  return Boolean(env && typeof env.NO_COLOR === 'string' && env.NO_COLOR.length > 0)
}

export function detectQrSgr (env = process.env) {
  const term = env && typeof env.TERM === 'string' ? env.TERM.trim().toLowerCase() : ''
  if (term && /^(?:dumb|linux|ansi|vt[0-9]+|cons25)$/.test(term)) {
    return QR_SGR_BLACK_ON_WHITE_BASIC
  }
  return QR_SGR_BLACK_ON_WHITE
}

export function isUtf8Locale (env = process.env) {
  if (!env || typeof env !== 'object') return false
  const loc = env.LC_ALL || env.LC_CTYPE || env.LANG || ''
  return /utf-?8/i.test(String(loc))
}

export function detectTerminalStyle (env = process.env) {
  if (env && env.TERM === 'dumb') return 'ascii'
  if (!isUtf8Locale(env)) return 'ascii'
  return 'unicode'
}

export function parseQrColumns (raw) {
  if (typeof raw === 'number') {
    if (!Number.isSafeInteger(raw) || raw < QR_COLUMNS_MIN || raw > QR_COLUMNS_MAX) return null
    return raw
  }
  if (typeof raw !== 'string') return null
  if (!/^[0-9]+$/.test(raw)) return null
  const n = Number(raw)
  if (!Number.isSafeInteger(n) || n < QR_COLUMNS_MIN || n > QR_COLUMNS_MAX) return null
  return n
}

export function parseQrTooNarrow (raw) {
  if (typeof raw === 'number') {
    if (!Number.isSafeInteger(raw) || raw < 1 || raw >= QR_COLUMNS_MIN) return null
    return raw
  }
  if (typeof raw !== 'string') return null
  if (!/^[0-9]+$/.test(raw)) return null
  const n = Number(raw)
  if (!Number.isSafeInteger(n) || n < 1 || n >= QR_COLUMNS_MIN) return null
  return n
}

export function clampForwardedColumns (rawCols) {
  let n = null
  if (typeof rawCols === 'number' && Number.isSafeInteger(rawCols) && rawCols > 0) {
    n = rawCols
  } else if (typeof rawCols === 'string' && /^[0-9]+$/.test(rawCols.trim())) {
    const parsed = Number(rawCols.trim())
    if (Number.isSafeInteger(parsed) && parsed > 0) n = parsed
  }
  if (n === null) return null
  if (n < QR_COLUMNS_MIN) return QR_COLUMNS_MIN
  if (n > QR_COLUMNS_MAX) return QR_COLUMNS_MAX
  return n
}

// Format a host-detected terminal width as a bounded internal argv flag without
// falsifying widths narrower than QR_COLUMNS_MIN (1..19 -> --qr-too-narrow=N,
// 20..1000 -> --qr-columns=N, >1000 -> --qr-columns=1000).
export function formatForwardedColumnsFlag (rawCols) {
  let n = null
  if (typeof rawCols === 'number' && Number.isSafeInteger(rawCols) && rawCols > 0) {
    n = rawCols
  } else if (typeof rawCols === 'string' && /^[0-9]+$/.test(rawCols.trim())) {
    const parsed = Number(rawCols.trim())
    if (Number.isSafeInteger(parsed) && parsed > 0) n = parsed
  }
  if (n === null) return null
  if (n < QR_COLUMNS_MIN) return `--qr-too-narrow=${n}`
  if (n > QR_COLUMNS_MAX) return `--qr-columns=${QR_COLUMNS_MAX}`
  return `--qr-columns=${n}`
}

export function detectTerminalColumns ({
  stderrStream = process.stderr,
  env = process.env
} = {}) {
  if (stderrStream && stderrStream.isTTY && Number.isInteger(stderrStream.columns) && stderrStream.columns > 0) {
    return stderrStream.columns
  }
  if (env && typeof env.COLUMNS === 'string' && /^[0-9]+$/.test(env.COLUMNS.trim())) {
    const n = Number(env.COLUMNS.trim())
    if (Number.isSafeInteger(n) && n > 0) return n
  }
  return null
}

// Encode payload in Byte mode at ECC-L, smallest version 1..40, then boostEcl within that version.
export function encodeQr (payload) {
  const bytes = Buffer.isBuffer(payload) || payload instanceof Uint8Array
    ? payload
    : Buffer.from(String(payload), 'utf8')
  if (bytes.length > QR_MAX_BYTE_CAPACITY) {
    const err = new RangeError(`QR payload exceeds ${QR_MAX_BYTE_CAPACITY}-byte capacity`)
    err.code = 'QR_TOO_LARGE'
    throw err
  }
  const seg = QrSegment.makeBytes(Array.from(bytes))
  return QrCode.encodeSegments([seg], QrCode.Ecc.LOW, 1, 40, -1, true)
}

function getPaddedModule (qr, x, y, quietZone) {
  const qx = x - quietZone
  const qy = y - quietZone
  if (qx < 0 || qy < 0 || qx >= qr.size || qy >= qr.size) return false
  return qr.getModule(qx, qy)
}

// Render QR matrix with Unicode half-blocks (2 module rows per terminal line).
// Dark modules are drawn with foreground (filled); light modules with background (space).
// When color=true, each line uses explicit black-on-white ANSI SGR and resets before newline.
export function renderQrUnicode (qr, {
  quietZone = QR_QUIET_ZONE,
  color = true,
  sgr = QR_SGR_BLACK_ON_WHITE
} = {}) {
  const total = qr.size + 2 * quietZone
  const lines = []
  for (let y = 0; y < total; y += 2) {
    let row = ''
    for (let x = 0; x < total; x++) {
      const top = getPaddedModule(qr, x, y, quietZone)
      const bottom = (y + 1 < total) ? getPaddedModule(qr, x, y + 1, quietZone) : false
      if (top && bottom) row += '\u2588' // █
      else if (top && !bottom) row += '\u2580' // ▀
      else if (!top && bottom) row += '\u2584' // ▄
      else row += ' '
    }
    lines.push(color ? `${sgr}${row}${QR_SGR_RESET}` : row)
  }
  return {
    text: lines.join('\n') + '\n',
    columns: total,
    rows: lines.length,
    totalModules: total
  }
}

// Render QR matrix with ASCII double-width cells ('##' dark, '  ' light).
// When color=true, each line uses explicit black-on-white ANSI SGR and resets before newline.
export function renderQrAscii (qr, {
  quietZone = QR_QUIET_ZONE,
  color = true,
  sgr = QR_SGR_BLACK_ON_WHITE
} = {}) {
  const total = qr.size + 2 * quietZone
  const lines = []
  for (let y = 0; y < total; y++) {
    let row = ''
    for (let x = 0; x < total; x++) {
      row += getPaddedModule(qr, x, y, quietZone) ? '##' : '  '
    }
    lines.push(color ? `${sgr}${row}${QR_SGR_RESET}` : row)
  }
  return {
    text: lines.join('\n') + '\n',
    columns: total * 2,
    rows: lines.length,
    totalModules: total
  }
}

// Decide whether and how to render a pairing QR code on stderr for `hermes-p2p invite`.
// Never throws: any encoding or rendering failure returns a safe fallback note.
export function formatInviteQr (link, {
  mode = 'auto',
  isStdoutTty = false,
  isStderrTty = false,
  columns = null,
  noColor = false,
  hostAutoNoColor = false,
  env = process.env,
  encodeFn = encodeQr
} = {}) {
  try {
    if (mode === 'off') {
      return { rendered: false, output: '', reason: 'disabled', style: null, qr: null }
    }

    const bothTty = Boolean(isStdoutTty && isStderrTty)
    let style

    if (mode === 'auto') {
      if (hostAutoNoColor || (bothTty && noColor)) {
        return {
          rendered: false,
          output: `${QR_NO_COLOR_AUTO_NOTE}\n`,
          reason: 'no_color',
          style: null,
          qr: null
        }
      }
      if (!bothTty) {
        return { rendered: false, output: '', reason: 'non_tty', style: null, qr: null }
      }
      style = detectTerminalStyle(env)
    } else if (mode === 'unicode' || mode === 'ascii') {
      style = mode
    } else {
      return {
        rendered: false,
        output: 'Note: could not render QR code; use the invite code.\n',
        reason: 'error',
        style: null,
        qr: null
      }
    }

    const byteLen = Buffer.byteLength(String(link), 'utf8')
    if (byteLen > QR_MAX_BYTE_CAPACITY) {
      return {
        rendered: false,
        output: `Note: pairing link (${byteLen} bytes) exceeds QR capacity (${QR_MAX_BYTE_CAPACITY} bytes); paste the invite code instead.\n`,
        reason: 'too_large',
        style,
        qr: null
      }
    }

    let qr
    try {
      qr = encodeFn(link)
    } catch (e) {
      if (e && (e.code === 'QR_TOO_LARGE' || /Data too long/i.test(String(e.message)))) {
        return {
          rendered: false,
          output: `Note: pairing link exceeds QR capacity (${QR_MAX_BYTE_CAPACITY} bytes); paste the invite code instead.\n`,
          reason: 'too_large',
          style,
          qr: null
        }
      }
      return {
        rendered: false,
        output: 'Note: could not render QR code; use the invite code.\n',
        reason: 'error',
        style,
        qr: null
      }
    }

    const totalModules = qr.size + 2 * QR_QUIET_ZONE
    const requiredCols = style === 'ascii' ? totalModules * 2 : totalModules
    if (columns !== null && columns !== undefined && columns < requiredCols) {
      return {
        rendered: false,
        output: `Note: terminal width (${columns} cols) is too narrow for QR (${requiredCols} cols required); widen the terminal or use the invite code.\n`,
        reason: 'too_narrow',
        style,
        qr
      }
    }

    const color = !noColor
    const sgr = detectQrSgr(env)
    const rendered = style === 'ascii'
      ? renderQrAscii(qr, { quietZone: QR_QUIET_ZONE, color, sgr })
      : renderQrUnicode(qr, { quietZone: QR_QUIET_ZONE, color, sgr })

    let output = '\n' + rendered.text
    if (noColor) {
      output += `${QR_NO_COLOR_FORCED_NOTE}\n`
    }
    output += `${style === 'ascii' ? QR_CAPTION_ASCII : QR_CAPTION}\n`

    return {
      rendered: true,
      output,
      reason: 'ok',
      style,
      qr,
      columns: rendered.columns,
      rows: rendered.rows
    }
  } catch {
    return {
      rendered: false,
      output: 'Note: could not render QR code; use the invite code.\n',
      reason: 'error',
      style: null,
      qr: null
    }
  }
}

// Compute bounded presentation argv flags on the host before root -> key-holder re-exec (D6).
// Never modifies environment allowlists; skips values of value-taking options (never rewrites
// option operands); follows parseArgv's last-flag-wins semantics for repeated --qr flags.
export function buildForwardedQrArgs (rawArgs, {
  isStdoutTty = Boolean(process.stdout.isTTY),
  isStderrTty = Boolean(process.stderr.isTTY),
  stderrStream = process.stderr,
  env = process.env,
  valueFlags = QR_FORWARD_VALUE_FLAGS
} = {}) {
  const args = Array.from(rawArgs)
  let hasJson = false
  let hasHelp = false
  let hasVersion = false
  let hasNoQr = false
  let hasInvalidQr = false
  let lastQrMode = 'none' // 'none' | 'forced' | 'auto'
  let hasQrCols = false
  let hasQrNoColor = false
  let skipNext = false

  for (const a of args) {
    if (skipNext) {
      skipNext = false
      continue
    }
    if (a === '--') break
    if (a === '--json') hasJson = true
    else if (a === '-h' || a === '--help') hasHelp = true
    else if (a === '-V' || a === '--version') hasVersion = true
    else if (a === '--no-qr') hasNoQr = true
    else if (a === '--qr' || a === '--qr=unicode' || a === '--qr=ascii') lastQrMode = 'forced'
    else if (a === '--qr=auto') lastQrMode = 'auto'
    else if (a.startsWith('--qr=')) hasInvalidQr = true // preserve for child UsageError
    else if (a.startsWith('--qr-columns=') || a.startsWith('--qr-too-narrow=')) hasQrCols = true
    else if (a === '--qr-no-color') hasQrNoColor = true
    else if (valueFlags.has(a)) skipNext = true
  }

  if (hasJson || hasHelp || hasVersion || hasNoQr || hasInvalidQr) {
    return args
  }

  const hostNoColor = isNoColor(env)
  const rawCols = detectTerminalColumns({ stderrStream, env })
  const fwdColsFlag = formatForwardedColumnsFlag(rawCols)

  function insertBeforeDashDash (list, extras) {
    if (extras.length === 0) return list
    let ddIdx = -1
    let skip = false
    for (let i = 0; i < list.length; i++) {
      if (skip) {
        skip = false
        continue
      }
      if (list[i] === '--') {
        ddIdx = i
        break
      }
      if (valueFlags.has(list[i])) skip = true
    }
    if (ddIdx === -1) return [...list, ...extras]
    return [...list.slice(0, ddIdx), ...extras, ...list.slice(ddIdx)]
  }

  if (lastQrMode === 'forced') {
    const extras = []
    if (fwdColsFlag !== null && !hasQrCols) extras.push(fwdColsFlag)
    if (hostNoColor && !hasQrNoColor) extras.push('--qr-no-color')
    return insertBeforeDashDash(args, extras)
  }

  const bothTty = Boolean(isStdoutTty && isStderrTty)
  let resolvedFlag
  let willRender = false

  if (!bothTty) {
    resolvedFlag = '--no-qr'
  } else if (hostNoColor) {
    resolvedFlag = '--qr-no-color'
  } else {
    resolvedFlag = `--qr=${detectTerminalStyle(env)}`
    willRender = true
  }

  // When the user passed repeated --qr flags ending in --qr=auto (e.g. --qr=ascii --qr=auto),
  // strip all real --qr / --qr=* flags (never touching option values or tokens after --)
  // so the single resolved host flag never conflicts with an earlier --qr=<style>.
  const out = []
  let pastDashDash = false
  let rewriteSkip = false
  for (const a of args) {
    if (rewriteSkip) {
      rewriteSkip = false
      out.push(a)
      continue
    }
    if (!pastDashDash && a === '--') {
      pastDashDash = true
      out.push(a)
      continue
    }
    if (!pastDashDash && lastQrMode === 'auto' && (a === '--qr' || a === '--qr=unicode' || a === '--qr=ascii' || a === '--qr=auto')) {
      continue
    }
    if (!pastDashDash && valueFlags.has(a)) {
      rewriteSkip = true
    }
    out.push(a)
  }

  const extras = []
  if (resolvedFlag !== '--qr-no-color' || !hasQrNoColor) {
    extras.push(resolvedFlag)
  }
  if (willRender && fwdColsFlag !== null && !hasQrCols) {
    extras.push(fwdColsFlag)
  }
  return insertBeforeDashDash(out, extras)
}

// ---------- Image export helpers for cross-repo rqrr / ZXing tests ----------

export function renderQrPgm (qr, { scale = 8, quietZone = QR_QUIET_ZONE, invert = false } = {}) {
  if (!Number.isSafeInteger(scale) || scale < 1 || scale > 64) {
    throw new RangeError('scale must be an integer 1..64')
  }
  const total = qr.size + 2 * quietZone
  const width = total * scale
  const height = total * scale
  const header = Buffer.from(`P5\n${width} ${height}\n255\n`, 'ascii')
  const pixels = Buffer.allocUnsafe(width * height)
  const darkVal = invert ? 0xff : 0x00
  const lightVal = invert ? 0x00 : 0xff

  for (let my = 0; my < total; my++) {
    for (let mx = 0; mx < total; mx++) {
      const val = getPaddedModule(qr, mx, my, quietZone) ? darkVal : lightVal
      const y0 = my * scale
      const x0 = mx * scale
      for (let dy = 0; dy < scale; dy++) {
        pixels.fill(val, (y0 + dy) * width + x0, (y0 + dy) * width + x0 + scale)
      }
    }
  }
  return Buffer.concat([header, pixels])
}

const CRC32_TABLE = (() => {
  const tbl = new Uint32Array(256)
  for (let n = 0; n < 256; n++) {
    let c = n
    for (let k = 0; k < 8; k++) {
      c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1)
    }
    tbl[n] = c >>> 0
  }
  return tbl
})()

function crc32 (buf) {
  let c = 0xffffffff
  for (let i = 0; i < buf.length; i++) {
    c = CRC32_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8)
  }
  return (c ^ 0xffffffff) >>> 0
}

function pngChunk (type, data) {
  const typeBuf = Buffer.from(type, 'ascii')
  const lenBuf = Buffer.alloc(4)
  lenBuf.writeUInt32BE(data.length, 0)
  const body = Buffer.concat([typeBuf, data])
  const crcBuf = Buffer.alloc(4)
  crcBuf.writeUInt32BE(crc32(body), 0)
  return Buffer.concat([lenBuf, body, crcBuf])
}

// Encode QR matrix as a valid 8-bit grayscale PNG (zero external dependencies).
export function renderQrPng (qr, { scale = 8, quietZone = QR_QUIET_ZONE, invert = false } = {}) {
  if (!Number.isSafeInteger(scale) || scale < 1 || scale > 64) {
    throw new RangeError('scale must be an integer 1..64')
  }
  const total = qr.size + 2 * quietZone
  const width = total * scale
  const height = total * scale
  const stride = 1 + width
  const raw = Buffer.allocUnsafe(stride * height)
  const darkVal = invert ? 0xff : 0x00
  const lightVal = invert ? 0x00 : 0xff

  for (let my = 0; my < total; my++) {
    const rowBuf = Buffer.allocUnsafe(stride)
    rowBuf[0] = 0 // PNG filter type 0 (None)
    for (let mx = 0; mx < total; mx++) {
      const val = getPaddedModule(qr, mx, my, quietZone) ? darkVal : lightVal
      rowBuf.fill(val, 1 + mx * scale, 1 + (mx + 1) * scale)
    }
    for (let dy = 0; dy < scale; dy++) {
      rowBuf.copy(raw, (my * scale + dy) * stride)
    }
  }

  const ihdr = Buffer.alloc(13)
  ihdr.writeUInt32BE(width, 0)
  ihdr.writeUInt32BE(height, 4)
  ihdr[8] = 8 // bit depth: 8
  ihdr[9] = 0 // color type: 0 (grayscale)
  ihdr[10] = 0 // compression: deflate
  ihdr[11] = 0 // filter: adaptive
  ihdr[12] = 0 // interlace: none

  const idat = zlib.deflateSync(raw, { level: 9 })
  const sig = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])
  return Buffer.concat([
    sig,
    pngChunk('IHDR', ihdr),
    pngChunk('IDAT', idat),
    pngChunk('IEND', Buffer.alloc(0))
  ])
}

export function writeQrPgmFile (filePath, qr, opts = {}) {
  fs.writeFileSync(filePath, renderQrPgm(qr, opts))
}

export function writeQrPngFile (filePath, qr, opts = {}) {
  fs.writeFileSync(filePath, renderQrPng(qr, opts))
}
