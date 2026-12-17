import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import zlib from 'node:zlib'
import crypto from 'node:crypto'
import { fileURLToPath } from 'node:url'
import { QrCode, QrSegment } from '../src/qrcodegen.mjs'
import {
  QR_CAPTION,
  QR_CAPTION_ASCII,
  QR_MAX_BYTE_CAPACITY,
  QR_NO_COLOR_AUTO_NOTE,
  QR_NO_COLOR_FORCED_NOTE,
  QR_QUIET_ZONE,
  QR_SGR_BLACK_ON_WHITE,
  QR_SGR_BLACK_ON_WHITE_BASIC,
  QR_SGR_RESET,
  buildForwardedQrArgs,
  detectQrSgr,
  detectTerminalColumns,
  detectTerminalStyle,
  encodeQr,
  formatForwardedColumnsFlag,
  formatInviteQr,
  isNoColor,
  parseQrColumns,
  parseQrTooNarrow,
  renderQrAscii,
  renderQrPgm,
  renderQrPng,
  renderQrUnicode,
  writeQrPgmFile,
  writeQrPngFile
} from '../src/qr-render.mjs'
import { parsePairingLink } from '../src/pairing-link.mjs'
import { mkTempDir } from './helpers.mjs'

const HERE = path.dirname(fileURLToPath(import.meta.url))
const FIXTURES_DIR = path.join(HERE, 'qr-fixtures')
const MANIFEST_PATH = path.join(FIXTURES_DIR, 'manifest.json')
const GRID_FIXTURES_PATH = path.join(FIXTURES_DIR, 'grid-fixtures.json')
const ECC_NAMES = ['L', 'M', 'Q', 'H']

function qrToGrid (qr) {
  const rows = []
  for (let y = 0; y < qr.size; y++) {
    let r = ''
    for (let x = 0; x < qr.size; x++) r += qr.getModule(x, y) ? '#' : '.'
    rows.push(r)
  }
  return rows
}

function qrToPaddedGrid (qr, quietZone = QR_QUIET_ZONE) {
  const total = qr.size + 2 * quietZone
  const rows = []
  for (let y = 0; y < total; y++) {
    let r = ''
    for (let x = 0; x < total; x++) {
      const qx = x - quietZone
      const qy = y - quietZone
      const dark = qx >= 0 && qy >= 0 && qx < qr.size && qy < qr.size && qr.getModule(qx, qy)
      r += dark ? '#' : '.'
    }
    rows.push(r)
  }
  return rows
}

// Parse Unicode half-block terminal output back into an exact padded module grid.
// Verifies explicit SGR framing when expectColor=true and absence of ANSI escapes when expectColor=false.
function parseUnicodeHalfBlockOutput (text, expectedTotalModules, { expectColor }) {
  assert.ok(text.endsWith('\n'), 'rendered QR must terminate with newline')
  const rawLines = text.slice(0, -1).split('\n')
  assert.equal(rawLines.length, Math.ceil(expectedTotalModules / 2), 'unexpected half-block row count')

  const grid = []
  for (let rowIdx = 0; rowIdx < rawLines.length; rowIdx++) {
    let line = rawLines[rowIdx]
    if (expectColor) {
      assert.ok(line.startsWith(QR_SGR_BLACK_ON_WHITE), `row ${rowIdx} missing black-on-white SGR prefix`)
      assert.ok(line.endsWith(QR_SGR_RESET), `row ${rowIdx} missing SGR reset suffix`)
      line = line.slice(QR_SGR_BLACK_ON_WHITE.length, line.length - QR_SGR_RESET.length)
      assert.equal(line.includes('\x1b'), false, `row ${rowIdx} has unexpected inner ANSI escape`)
    } else {
      assert.equal(line.includes('\x1b'), false, `uncoloured row ${rowIdx} must contain zero ANSI escapes`)
    }

    const chars = [...line]
    assert.equal(chars.length, expectedTotalModules, `row ${rowIdx} column width mismatch`)
    let topRow = ''
    let botRow = ''
    for (const ch of chars) {
      if (ch === '\u2588') { topRow += '#'; botRow += '#' }
      else if (ch === '\u2580') { topRow += '#'; botRow += '.' }
      else if (ch === '\u2584') { topRow += '.'; botRow += '#' }
      else if (ch === ' ') { topRow += '.'; botRow += '.' }
      else assert.fail(`unexpected character ${JSON.stringify(ch)} in Unicode half-block output`)
    }
    grid.push(topRow)
    if (grid.length < expectedTotalModules) {
      grid.push(botRow)
    } else {
      // Odd totalModules: bottom half of final terminal row MUST be all light padding.
      assert.equal(botRow, '.'.repeat(expectedTotalModules), 'odd-row bottom padding must be light')
    }
  }
  assert.equal(grid.length, expectedTotalModules)
  return grid
}

// Parse ASCII ('##' / '  ') terminal output back into an exact padded module grid.
function parseAsciiOutput (text, expectedTotalModules, { expectColor }) {
  assert.ok(text.endsWith('\n'), 'rendered ASCII QR must terminate with newline')
  const rawLines = text.slice(0, -1).split('\n')
  assert.equal(rawLines.length, expectedTotalModules, 'unexpected ASCII row count')

  const grid = []
  for (let rowIdx = 0; rowIdx < rawLines.length; rowIdx++) {
    let line = rawLines[rowIdx]
    if (expectColor) {
      assert.ok(line.startsWith(QR_SGR_BLACK_ON_WHITE), `ASCII row ${rowIdx} missing black-on-white SGR prefix`)
      assert.ok(line.endsWith(QR_SGR_RESET), `ASCII row ${rowIdx} missing SGR reset suffix`)
      line = line.slice(QR_SGR_BLACK_ON_WHITE.length, line.length - QR_SGR_RESET.length)
      assert.equal(line.includes('\x1b'), false, `ASCII row ${rowIdx} has unexpected inner ANSI escape`)
    } else {
      assert.equal(line.includes('\x1b'), false, `uncoloured ASCII row ${rowIdx} must contain zero ANSI escapes`)
    }
    assert.equal(line.length, expectedTotalModules * 2, `ASCII row ${rowIdx} column width mismatch`)
    let row = ''
    for (let x = 0; x < expectedTotalModules; x++) {
      const cell = line.slice(x * 2, x * 2 + 2)
      if (cell === '##') row += '#'
      else if (cell === '  ') row += '.'
      else assert.fail(`unexpected ASCII cell ${JSON.stringify(cell)}`)
    }
    grid.push(row)
  }
  return grid
}

// Independent ISO/IEC 18004 single-block Version 1 reader (format BCH + unmask + zigzag bitstream)
// to cross-check Nayuki's output independently of the encoder.
function decodeVersion1SingleBlockGrid (grid) {
  assert.equal(grid.length, 21)
  const bit = (x, y) => (grid[y][x] === '#' ? 1 : 0)

  // Read primary 15-bit format string around top-left finder
  const coords = [
    [0, 8], [1, 8], [2, 8], [3, 8], [4, 8], [5, 8], [7, 8], [8, 8],
    [8, 7], [8, 5], [8, 4], [8, 3], [8, 2], [8, 1], [8, 0]
  ]
  let fmt = 0
  for (const [x, y] of coords) fmt = (fmt << 1) | bit(x, y)
  const unmaskedFmt = fmt ^ 0x5412
  const dataBits5 = unmaskedFmt >>> 10
  // Verify BCH(15,5) generator 0x537 produces zero remainder
  let rem = unmaskedFmt
  for (let shift = 14; shift >= 10; shift--) {
    if ((rem >>> shift) & 1) rem ^= (0x537 << (shift - 10))
  }
  assert.equal(rem, 0, 'format info failed ISO/IEC 18004 BCH(15,5) check')

  const eccFormatBits = (dataBits5 >>> 3) & 3 // 01=L, 00=M, 11=Q, 10=H
  const maskId = dataBits5 & 7
  const eccName = ({ 1: 'L', 0: 'M', 3: 'Q', 2: 'H' })[eccFormatBits]

  // Verify fixed dark module at (8, 4*1+9) = (8, 13)
  assert.equal(bit(8, 13), 1, 'dark module at (8,13) missing')

  const isFunc = (x, y) => {
    if (x <= 8 && y <= 8) return true
    if (x >= 13 && y <= 8) return true
    if (x <= 8 && y >= 13) return true
    if (x === 6 || y === 6) return true
    return false
  }
  const maskBit = (x, y) => {
    switch (maskId) {
      case 0: return ((x + y) % 2) === 0 ? 1 : 0
      case 1: return (y % 2) === 0 ? 1 : 0
      case 2: return (x % 3) === 0 ? 1 : 0
      case 3: return ((x + y) % 3) === 0 ? 1 : 0
      case 4: return ((Math.floor(x / 3) + Math.floor(y / 2)) % 2) === 0 ? 1 : 0
      case 5: return (((x * y) % 2) + ((x * y) % 3)) === 0 ? 1 : 0
      case 6: return ((((x * y) % 2) + ((x * y) % 3)) % 2) === 0 ? 1 : 0
      case 7: return ((((x + y) % 2) + ((x * y) % 3)) % 2) === 0 ? 1 : 0
      default: throw new Error('invalid mask')
    }
  }

  const bits = []
  let upward = true
  for (let right = 20; right >= 1; right -= 2) {
    if (right === 6) right = 5
    for (let vert = 0; vert < 21; vert++) {
      const y = upward ? 20 - vert : vert
      for (let j = 0; j < 2; j++) {
        const x = right - j
        if (!isFunc(x, y)) {
          bits.push(bit(x, y) ^ maskBit(x, y))
        }
      }
    }
    upward = !upward
  }
  const readBits = (pos, len) => {
    let v = 0
    for (let i = 0; i < len; i++) v = (v << 1) | bits[pos + i]
    return v
  }
  const mode = readBits(0, 4)
  if (mode === 0b0001) { // Numeric
    const count = readBits(4, 10)
    let p = 14
    let digits = ''
    let remDigits = count
    while (remDigits >= 3) {
      digits += String(readBits(p, 10)).padStart(3, '0')
      p += 10
      remDigits -= 3
    }
    if (remDigits === 2) {
      digits += String(readBits(p, 7)).padStart(2, '0')
    } else if (remDigits === 1) {
      digits += String(readBits(p, 4))
    }
    return { eccName, maskId, mode: 'numeric', text: digits }
  }
  if (mode === 0b0100) { // Byte
    const count = readBits(4, 8)
    const out = Buffer.alloc(count)
    for (let i = 0; i < count; i++) out[i] = readBits(12 + i * 8, 8)
    return { eccName, maskId, mode: 'byte', text: out.toString('utf8') }
  }
  throw new Error(`unexpected QR mode ${mode}`)
}

// Parse an 8-bit grayscale PNG emitted by renderQrPng back into module grid (verifying CRC32 + IHDR + IDAT).
function parsePngToGrid (pngBuf, scale) {
  const sig = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])
  assert.deepEqual(pngBuf.subarray(0, 8), sig, 'invalid PNG signature')

  let offset = 8
  let width = 0
  let height = 0
  const idatParts = []
  let sawIend = false
  while (offset < pngBuf.length) {
    const len = pngBuf.readUInt32BE(offset)
    const type = pngBuf.subarray(offset + 4, offset + 8).toString('ascii')
    const data = pngBuf.subarray(offset + 8, offset + 8 + len)
    offset += 12 + len
    if (type === 'IHDR') {
      width = data.readUInt32BE(0)
      height = data.readUInt32BE(4)
      assert.equal(data[8], 8, 'expected 8-bit PNG')
      assert.equal(data[9], 0, 'expected grayscale PNG')
    } else if (type === 'IDAT') {
      idatParts.push(data)
    } else if (type === 'IEND') {
      sawIend = true
      break
    }
  }
  assert.equal(sawIend, true, 'PNG missing IEND')
  assert.equal(width, height, 'QR PNG must be square')
  assert.equal(width % scale, 0)

  const raw = zlib.inflateSync(Buffer.concat(idatParts))
  const stride = 1 + width
  assert.equal(raw.length, stride * height)
  const modules = width / scale
  const grid = []
  for (let my = 0; my < modules; my++) {
    let row = ''
    for (let mx = 0; mx < modules; mx++) {
      const px = raw[my * scale * stride + 1 + mx * scale]
      assert.ok(px === 0x00 || px === 0xff, `expected binary black/white pixel, got ${px}`)
      row += px === 0x00 ? '#' : '.'
    }
    grid.push(row)
  }
  return { width, height, grid }
}

test('encoder matches committed grid fixtures across sizes/ECC levels and passes independent ISO/IEC 18004 verification', () => {
  const doc = JSON.parse(fs.readFileSync(GRID_FIXTURES_PATH, 'utf8'))
  assert.equal(doc.version, 1)
  assert.ok(doc.fixtures.length >= 10)

  // Hand-verified ISO/IEC 18004:2015 Annex I matrix ("01234567", Numeric V1-M Mask 2)
  const ISO_ANNEX_I_01234567 = [
    '#######..#.##.#######',
    '#.....#..####.#.....#',
    '#.###.#.#.....#.###.#',
    '#.###.#.##....#.###.#',
    '#.###.#.#.###.#.###.#',
    '#.....#.#...#.#.....#',
    '#######.#.#.#.#######',
    '........#..##........',
    '#.#####..#..#.#####..',
    '...#.#.##.#.#..#.##..',
    '..#...##.#.#.#..#####',
    '....#....#.....####..',
    '...######..#.#..#....',
    '........#.#####..##..',
    '#######..##.#.##.....',
    '#.....#.#.#####...#.#',
    '#.###.#.#...#..#.##..',
    '#.###.#.##..#..#.....',
    '#.###.#.#.##.#..#.#..',
    '#.....#........##.##.',
    '#######.####.#..#.#..'
  ]

  for (const fx of doc.fixtures) {
    let qr
    if (fx.mode === 'numeric_fixed') {
      qr = QrCode.encodeSegments([QrSegment.makeNumeric(fx.input)], QrCode.Ecc.MEDIUM, 1, 1, 2, false)
    } else if (fx.mode === 'byte_explicit_H') {
      qr = QrCode.encodeBinary(Array.from(Buffer.from(fx.input, 'utf8')), QrCode.Ecc.HIGH)
    } else {
      qr = encodeQr(fx.input)
    }

    assert.equal(qr.version, fx.version, `${fx.name}: version mismatch`)
    assert.equal(qr.size, fx.size, `${fx.name}: size mismatch`)
    assert.equal(ECC_NAMES[qr.errorCorrectionLevel.ordinal], fx.ecc, `${fx.name}: ecc mismatch`)
    assert.equal(qr.mask, fx.mask, `${fx.name}: mask mismatch`)
    const gotGrid = qrToGrid(qr)
    assert.deepEqual(gotGrid, fx.grid, `${fx.name}: module grid mismatch`)

    if (fx.name === 'iso18004_annex_i_01234567_v1_M_mask2') {
      assert.deepEqual(gotGrid, ISO_ANNEX_I_01234567, 'must match ISO/IEC 18004 Annex I reference exactly')
    }

    // Independent ISO/IEC 18004 single-block decoder cross-check for every Version 1 fixture!
    if (qr.version === 1) {
      const dec = decodeVersion1SingleBlockGrid(gotGrid)
      assert.equal(dec.eccName, fx.ecc, `${fx.name}: decoded format ECC mismatch`)
      assert.equal(dec.maskId, fx.mask, `${fx.name}: decoded format mask mismatch`)
      assert.equal(dec.text, fx.input, `${fx.name}: independently decoded payload mismatch`)
    }
  }
})

test('capacity boundary: 2953 bytes encodes as Version 40 ECC-L; 2954 bytes fails cleanly and emits capacity note', () => {
  const maxBytes = 'a'.repeat(QR_MAX_BYTE_CAPACITY)
  const qrMax = encodeQr(maxBytes)
  assert.equal(qrMax.version, 40)
  assert.equal(qrMax.size, 177)
  assert.equal(ECC_NAMES[qrMax.errorCorrectionLevel.ordinal], 'L')

  const overBytes = 'a'.repeat(QR_MAX_BYTE_CAPACITY + 1)
  assert.throws(
    () => encodeQr(overBytes),
    err => err instanceof RangeError && err.code === 'QR_TOO_LARGE'
  )

  const res = formatInviteQr(overBytes, { mode: 'unicode', columns: 400 })
  assert.equal(res.rendered, false)
  assert.equal(res.reason, 'too_large')
  assert.match(res.output, /2953/)
  assert.match(res.output, /paste the invite code/i)
})

test('Unicode half-block and ASCII renderers round-trip back to exact padded module grid (including 4-module quiet zone & odd row count)', () => {
  const manifest = JSON.parse(fs.readFileSync(MANIFEST_PATH, 'utf8'))
  for (const fx of manifest.fixtures) {
    const qr = encodeQr(fx.link)
    const total = qr.size + 2 * QR_QUIET_ZONE
    assert.equal(total % 2, 1, `${fx.name}: padded QR height must be odd (verifying odd-row half-block padding)`)
    const wantPadded = qrToPaddedGrid(qr, QR_QUIET_ZONE)

    // Verify 4-module quiet zone is strictly all light
    for (let i = 0; i < QR_QUIET_ZONE; i++) {
      assert.equal(wantPadded[i], '.'.repeat(total), 'top quiet zone must be light')
      assert.equal(wantPadded[total - 1 - i], '.'.repeat(total), 'bottom quiet zone must be light')
    }
    for (let y = 0; y < total; y++) {
      assert.equal(wantPadded[y].slice(0, QR_QUIET_ZONE), '.'.repeat(QR_QUIET_ZONE), 'left quiet zone must be light')
      assert.equal(wantPadded[y].slice(total - QR_QUIET_ZONE), '.'.repeat(QR_QUIET_ZONE), 'right quiet zone must be light')
    }

    // 1. Unicode half-block WITH black-on-white SGR
    const uniColor = renderQrUnicode(qr, { quietZone: QR_QUIET_ZONE, color: true })
    assert.equal(uniColor.columns, total)
    assert.equal(uniColor.rows, (total + 1) / 2)
    assert.deepEqual(
      parseUnicodeHalfBlockOutput(uniColor.text, total, { expectColor: true }),
      wantPadded,
      `${fx.name}: coloured Unicode half-block round-trip mismatch`
    )

    // 2. Unicode half-block WITHOUT color (NO_COLOR forced polarity)
    const uniMono = renderQrUnicode(qr, { quietZone: QR_QUIET_ZONE, color: false })
    assert.deepEqual(
      parseUnicodeHalfBlockOutput(uniMono.text, total, { expectColor: false }),
      wantPadded,
      `${fx.name}: uncoloured Unicode half-block round-trip mismatch`
    )

    // 3. ASCII WITH black-on-white SGR
    const ascColor = renderQrAscii(qr, { quietZone: QR_QUIET_ZONE, color: true })
    assert.equal(ascColor.columns, total * 2)
    assert.equal(ascColor.rows, total)
    assert.deepEqual(
      parseAsciiOutput(ascColor.text, total, { expectColor: true }),
      wantPadded,
      `${fx.name}: coloured ASCII round-trip mismatch`
    )

    // 4. ASCII WITHOUT color (NO_COLOR forced polarity)
    const ascMono = renderQrAscii(qr, { quietZone: QR_QUIET_ZONE, color: false })
    assert.deepEqual(
      parseAsciiOutput(ascMono.text, total, { expectColor: false }),
      wantPadded,
      `${fx.name}: uncoloured ASCII round-trip mismatch`
    )
  }
})

test('formatInviteQr handles NO_COLOR, TERM=dumb, non-UTF-8 locale, narrow width, non-TTY, and non-fatal encoder errors', () => {
  const manifest = JSON.parse(fs.readFileSync(MANIFEST_PATH, 'utf8'))
  const minimalLink = manifest.fixtures.find(f => f.name === 'minimal').link // V10: size 57 -> 65 cols unicode, 130 cols ascii

  // 1. Auto mode requires BOTH stdout and stderr to be TTYs
  assert.equal(formatInviteQr(minimalLink, { mode: 'auto', isStdoutTty: false, isStderrTty: true }).rendered, false)
  assert.equal(formatInviteQr(minimalLink, { mode: 'auto', isStdoutTty: false, isStderrTty: true }).output, '')
  assert.equal(formatInviteQr(minimalLink, { mode: 'auto', isStdoutTty: true, isStderrTty: false }).rendered, false)
  assert.equal(formatInviteQr(minimalLink, { mode: 'auto', isStdoutTty: false, isStderrTty: false }).rendered, false)

  // 2. Auto mode + both TTY + UTF-8 -> coloured Unicode + exact caption
  const autoUni = formatInviteQr(minimalLink, {
    mode: 'auto',
    isStdoutTty: true,
    isStderrTty: true,
    columns: 80,
    env: { TERM: 'xterm-256color', LANG: 'en_US.UTF-8' }
  })
  assert.equal(autoUni.rendered, true)
  assert.equal(autoUni.style, 'unicode')
  assert.ok(autoUni.output.includes(QR_SGR_BLACK_ON_WHITE))
  assert.ok(autoUni.output.includes(QR_CAPTION))

  // 3. TERM=dumb -> ascii style, basic 30;47 fallback SGR, and pure ASCII caption/output (no — / →)
  const dumb = formatInviteQr(minimalLink, {
    mode: 'auto',
    isStdoutTty: true,
    isStderrTty: true,
    columns: 140,
    env: { TERM: 'dumb', LANG: 'en_US.UTF-8' }
  })
  assert.equal(dumb.rendered, true)
  assert.equal(dumb.style, 'ascii')
  assert.ok(dumb.output.includes('##'))
  assert.ok(dumb.output.includes(QR_SGR_BLACK_ON_WHITE_BASIC))
  assert.ok(dumb.output.includes(QR_CAPTION_ASCII))
  assert.equal(/^[\x00-\x7f]*$/.test(dumb.output), true, 'ASCII-mode QR + caption must be pure 7-bit ASCII')

  // 3b. SGR bright-white default (30;107) and limited-color fallback (30;47)
  assert.equal(QR_SGR_BLACK_ON_WHITE, '\x1b[30;107m')
  assert.equal(QR_SGR_BLACK_ON_WHITE_BASIC, '\x1b[30;47m')
  assert.equal(detectQrSgr({ TERM: 'xterm-256color' }), QR_SGR_BLACK_ON_WHITE)
  assert.equal(detectQrSgr({}), QR_SGR_BLACK_ON_WHITE)
  assert.equal(detectQrSgr({ TERM: 'linux' }), QR_SGR_BLACK_ON_WHITE_BASIC)
  assert.equal(detectQrSgr({ TERM: 'dumb' }), QR_SGR_BLACK_ON_WHITE_BASIC)
  assert.equal(detectQrSgr({ TERM: 'vt100' }), QR_SGR_BLACK_ON_WHITE_BASIC)
  assert.equal(detectQrSgr({ TERM: 'ansi' }), QR_SGR_BLACK_ON_WHITE_BASIC)

  // 4. Non-UTF-8 locale (C / POSIX / ISO-8859-1) -> ascii style with bright-white SGR and ASCII-only caption
  assert.equal(detectTerminalStyle({ TERM: 'xterm', LANG: 'C' }), 'ascii')
  assert.equal(detectTerminalStyle({ TERM: 'xterm', LC_ALL: 'POSIX', LANG: 'en_US.UTF-8' }), 'ascii')
  assert.equal(detectTerminalStyle({ TERM: 'xterm', LC_CTYPE: 'C.utf8', LANG: 'C' }), 'unicode')
  const nonUtf8 = formatInviteQr(minimalLink, {
    mode: 'auto',
    isStdoutTty: true,
    isStderrTty: true,
    columns: 140,
    env: { TERM: 'xterm-256color', LANG: 'C' }
  })
  assert.equal(nonUtf8.rendered, true)
  assert.equal(nonUtf8.style, 'ascii')
  assert.ok(nonUtf8.output.includes(QR_SGR_BLACK_ON_WHITE))
  assert.ok(nonUtf8.output.includes(QR_CAPTION_ASCII))
  assert.equal(/^[\x00-\x7f]*$/.test(nonUtf8.output), true, 'non-UTF-8 ASCII fallback must be pure 7-bit ASCII')

  // 5. NO_COLOR semantics per no-color.org (present AND non-empty only!)
  assert.equal(isNoColor({}), false)
  assert.equal(isNoColor({ NO_COLOR: '' }), false)
  assert.equal(isNoColor({ NO_COLOR: '1' }), true)
  assert.equal(isNoColor({ NO_COLOR: '0' }), true)
  const noColorAuto = formatInviteQr(minimalLink, {
    mode: 'auto',
    isStdoutTty: true,
    isStderrTty: true,
    columns: 140,
    noColor: true,
    env: { TERM: 'xterm', LANG: 'en_US.UTF-8', NO_COLOR: '1' }
  })
  assert.equal(noColorAuto.rendered, false)
  assert.equal(noColorAuto.reason, 'no_color')
  assert.equal(noColorAuto.output, `${QR_NO_COLOR_AUTO_NOTE}\n`)

  // 6. NO_COLOR with forced --qr=ascii -> uncoloured ASCII + polarity note + ASCII caption (zero ANSI escapes, pure ASCII!)
  const noColorForced = formatInviteQr(minimalLink, {
    mode: 'ascii',
    isStdoutTty: false,
    isStderrTty: false,
    columns: 140,
    noColor: true,
    env: { NO_COLOR: '1' }
  })
  assert.equal(noColorForced.rendered, true)
  assert.equal(noColorForced.style, 'ascii')
  assert.equal(noColorForced.output.includes('\x1b'), false, 'forced NO_COLOR output must contain zero ANSI escapes')
  assert.ok(noColorForced.output.includes('##'))
  assert.ok(noColorForced.output.includes(QR_NO_COLOR_FORCED_NOTE))
  assert.ok(noColorForced.output.includes(QR_CAPTION_ASCII))
  assert.equal(/^[\x00-\x7f]*$/.test(noColorForced.output), true, 'forced ASCII mode output must be pure 7-bit ASCII')

  // 7. Narrow terminal width -> NO QR (never wraps or crops), prints note with exact real width
  const narrow = formatInviteQr(minimalLink, {
    mode: 'unicode',
    columns: 64 // needs 65 cols
  })
  assert.equal(narrow.rendered, false)
  assert.equal(narrow.reason, 'too_narrow')
  assert.match(narrow.output, /64 cols.*65 cols/)
  assert.equal(narrow.output.includes('\u2588'), false)

  const veryNarrow = formatInviteQr(minimalLink, {
    mode: 'unicode',
    columns: 15
  })
  assert.equal(veryNarrow.rendered, false)
  assert.equal(veryNarrow.reason, 'too_narrow')
  assert.match(veryNarrow.output, /15 cols.*65 cols/)

  // Exact fit (65 cols) succeeds!
  const exactFit = formatInviteQr(minimalLink, { mode: 'unicode', columns: 65 })
  assert.equal(exactFit.rendered, true)

  // 8. Unexpected encoder exception -> non-fatal fallback note, never throws!
  const encFail = formatInviteQr(minimalLink, {
    mode: 'unicode',
    encodeFn: () => { throw new Error('simulated encoder bug') }
  })
  assert.equal(encFail.rendered, false)
  assert.equal(encFail.reason, 'error')
  assert.match(encFail.output, /could not render QR/i)

  // 9. parseQrColumns (20..1000), parseQrTooNarrow (1..19), formatForwardedColumnsFlag, and stderr-only detectTerminalColumns
  assert.equal(parseQrColumns('20'), 20)
  assert.equal(parseQrColumns('1000'), 1000)
  assert.equal(parseQrColumns('19'), null)
  assert.equal(parseQrColumns('1001'), null)
  assert.equal(parseQrColumns('80px'), null)
  assert.equal(parseQrColumns('-10'), null)
  assert.equal(parseQrTooNarrow('1'), 1)
  assert.equal(parseQrTooNarrow('15'), 15)
  assert.equal(parseQrTooNarrow('19'), 19)
  assert.equal(parseQrTooNarrow('0'), null)
  assert.equal(parseQrTooNarrow('20'), null)
  assert.equal(parseQrTooNarrow('abc'), null)
  assert.equal(formatForwardedColumnsFlag(15), '--qr-too-narrow=15')
  assert.equal(formatForwardedColumnsFlag(20), '--qr-columns=20')
  assert.equal(formatForwardedColumnsFlag(1200), '--qr-columns=1000')
  assert.equal(formatForwardedColumnsFlag(0), null)

  // detectTerminalColumns checks stderr ONLY (never falls back to stdout.columns)
  assert.equal(
    detectTerminalColumns({ stderrStream: { isTTY: false }, stdoutStream: { isTTY: true, columns: 60 }, env: {} }),
    null
  )
  assert.equal(
    detectTerminalColumns({ stderrStream: { isTTY: false }, stdoutStream: { isTTY: true, columns: 60 }, env: { COLUMNS: '140' } }),
    140
  )
  assert.equal(
    detectTerminalColumns({ stderrStream: { isTTY: true, columns: 92 }, env: { COLUMNS: '60' } }),
    92
  )
})

test('committed test/qr-fixtures PNGs + links match fresh encoder, parse cleanly, and verify PGM/PNG file writers', () => {
  const manifest = JSON.parse(fs.readFileSync(MANIFEST_PATH, 'utf8'))
  assert.equal(manifest.version, 1)
  assert.deepEqual(
    manifest.fixtures.map(f => f.name),
    ['minimal', 'unicode-name', 'bootstrap', 'version-15']
  )

  const tmp = mkTempDir('p2p-qr-img-')
  try {
    for (const fx of manifest.fixtures) {
      const linkText = fs.readFileSync(path.join(FIXTURES_DIR, fx.link_file), 'utf8').trim()
      assert.equal(linkText, fx.link)
      const parsed = parsePairingLink(linkText)
      assert.equal(parsed.canonical_code, fx.canonical_code)

      const qr = encodeQr(linkText)
      assert.equal(qr.version, fx.qr_version)
      assert.equal(qr.size, fx.qr_size)

      // Committed PNG matches freshly generated PNG byte-for-byte
      const diskPng = fs.readFileSync(path.join(FIXTURES_DIR, fx.png))
      const freshPng = renderQrPng(qr, { scale: manifest.scale, quietZone: manifest.quiet_zone })
      assert.deepEqual(diskPng, freshPng, `${fx.name}: committed PNG drifted from encoder`)
      assert.equal(crypto.createHash('sha256').update(diskPng).digest('hex'), fx.png_sha256)

      // Parse PNG back into module grid and verify exact match including quiet zone
      const decodedPng = parsePngToGrid(diskPng, manifest.scale)
      assert.deepEqual(decodedPng.grid, qrToPaddedGrid(qr, manifest.quiet_zone), `${fx.name}: PNG pixels mismatch`)

      // Verify file export helpers (PNG & PGM, plain + inverted)
      const pngOut = path.join(tmp, `${fx.name}.png`)
      const pgmOut = path.join(tmp, `${fx.name}.pgm`)
      writeQrPngFile(pngOut, qr, { scale: 4 })
      writeQrPgmFile(pgmOut, qr, { scale: 4, invert: true })
      const pgmBuf = fs.readFileSync(pgmOut)
      const total = qr.size + 2 * QR_QUIET_ZONE
      const expectedHeader = `P5\n${total * 4} ${total * 4}\n255\n`
      assert.equal(pgmBuf.subarray(0, expectedHeader.length).toString('ascii'), expectedHeader)
      assert.equal(pgmBuf.length, expectedHeader.length + (total * 4) * (total * 4))
      // Top-left pixel is quiet zone: inverted -> 0x00 (black)
      assert.equal(pgmBuf[expectedHeader.length], 0x00)
      assert.deepEqual(renderQrPgm(qr, { scale: 4, invert: true }), pgmBuf)
      assert.equal(parsePngToGrid(fs.readFileSync(pngOut), 4).grid.length, total)
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})

test('buildForwardedQrArgs respects explicit user flags, host TTY/NO_COLOR/TERM/locale/columns, and -- separator', () => {
  // Non-TTY auto -> appends --no-qr
  assert.deepEqual(
    buildForwardedQrArgs(['invite'], { isStdoutTty: false, isStderrTty: true, env: { LANG: 'en_US.UTF-8' } }),
    ['invite', '--no-qr']
  )

  // Both TTY + UTF-8 -> appends --qr=unicode + --qr-columns=N
  assert.deepEqual(
    buildForwardedQrArgs(['invite'], {
      isStdoutTty: true,
      isStderrTty: true,
      stderrStream: { isTTY: true, columns: 92 },
      env: { TERM: 'xterm-256color', LANG: 'en_US.UTF-8' }
    }),
    ['invite', '--qr=unicode', '--qr-columns=92']
  )

  // Both TTY + TERM=dumb -> appends --qr=ascii + --qr-columns=N
  assert.deepEqual(
    buildForwardedQrArgs(['invite'], {
      isStdoutTty: true,
      isStderrTty: true,
      stderrStream: { isTTY: true, columns: 140 },
      env: { TERM: 'dumb', LANG: 'en_US.UTF-8' }
    }),
    ['invite', '--qr=ascii', '--qr-columns=140']
  )

  // Both TTY + NO_COLOR=1 -> appends --qr-no-color (auto suppression note)
  assert.deepEqual(
    buildForwardedQrArgs(['invite'], {
      isStdoutTty: true,
      isStderrTty: true,
      stderrStream: { isTTY: true, columns: 100 },
      env: { TERM: 'xterm', LANG: 'en_US.UTF-8', NO_COLOR: '1' }
    }),
    ['invite', '--qr-no-color']
  )

  // Explicit --no-qr ALWAYS wins even on TTY
  assert.deepEqual(
    buildForwardedQrArgs(['invite', '--no-qr'], {
      isStdoutTty: true,
      isStderrTty: true,
      stderrStream: { isTTY: true, columns: 100 },
      env: { LANG: 'en_US.UTF-8' }
    }),
    ['invite', '--no-qr']
  )

  // Explicit --qr=ascii wins even when non-TTY, and forwards host NO_COLOR + columns
  assert.deepEqual(
    buildForwardedQrArgs(['--qr=ascii', 'invite'], {
      isStdoutTty: false,
      isStderrTty: false,
      stderrStream: { isTTY: false },
      stdoutStream: { isTTY: false },
      env: { COLUMNS: '132', NO_COLOR: '1' }
    }),
    ['--qr=ascii', 'invite', '--qr-columns=132', '--qr-no-color']
  )

  // Explicit --qr=auto is resolved on host
  assert.deepEqual(
    buildForwardedQrArgs(['invite', '--qr=auto'], {
      isStdoutTty: true,
      isStderrTty: true,
      stderrStream: { isTTY: true, columns: 88 },
      env: { LANG: 'en_US.UTF-8' }
    }),
    ['invite', '--qr=unicode', '--qr-columns=88']
  )

  // --json leaves argv untouched
  assert.deepEqual(
    buildForwardedQrArgs(['invite', '--json'], {
      isStdoutTty: true,
      isStderrTty: true,
      stderrStream: { isTTY: true, columns: 88 },
      env: { LANG: 'en_US.UTF-8' }
    }),
    ['invite', '--json']
  )

  // Inserts forwarded flags before '--'
  assert.deepEqual(
    buildForwardedQrArgs(['invite', '--', 'extra'], {
      isStdoutTty: false,
      isStderrTty: false,
      env: {}
    }),
    ['invite', '--no-qr', '--', 'extra']
  )

  // Value-taking option operands are NEVER mistaken for flags or rewritten
  assert.deepEqual(
    buildForwardedQrArgs(['invite', '--label', '--qr=auto'], {
      isStdoutTty: false,
      isStderrTty: false,
      stderrStream: { isTTY: false },
      env: {}
    }),
    ['invite', '--label', '--qr=auto', '--no-qr']
  )
  assert.deepEqual(
    buildForwardedQrArgs(['invite', '--name-hint', '--no-qr'], {
      isStdoutTty: true,
      isStderrTty: true,
      stderrStream: { isTTY: true, columns: 100 },
      env: { LANG: 'en_US.UTF-8' }
    }),
    ['invite', '--name-hint', '--no-qr', '--qr=unicode', '--qr-columns=100']
  )
  assert.deepEqual(
    buildForwardedQrArgs(['invite', '--label', '--json'], {
      isStdoutTty: true,
      isStderrTty: true,
      stderrStream: { isTTY: true, columns: 100 },
      env: { LANG: 'en_US.UTF-8' }
    }),
    ['invite', '--label', '--json', '--qr=unicode', '--qr-columns=100']
  )
  assert.deepEqual(
    buildForwardedQrArgs(['invite', '--label', '--'], {
      isStdoutTty: false,
      isStderrTty: false,
      stderrStream: { isTTY: false },
      env: {}
    }),
    ['invite', '--label', '--', '--no-qr']
  )
  assert.deepEqual(
    buildForwardedQrArgs(['invite', '--qr=auto', '--label', '--qr=auto'], {
      isStdoutTty: true,
      isStderrTty: true,
      stderrStream: { isTTY: true, columns: 90 },
      env: { LANG: 'en_US.UTF-8' }
    }),
    ['invite', '--label', '--qr=auto', '--qr=unicode', '--qr-columns=90']
  )

  // Repeated --qr flags follow parseArgv last-flag-wins semantics
  assert.deepEqual(
    buildForwardedQrArgs(['invite', '--qr=ascii', '--qr=auto'], {
      isStdoutTty: true,
      isStderrTty: true,
      stderrStream: { isTTY: true, columns: 100 },
      env: { LANG: 'en_US.UTF-8' }
    }),
    ['invite', '--qr=unicode', '--qr-columns=100']
  )
  assert.deepEqual(
    buildForwardedQrArgs(['invite', '--qr=ascii', '--qr=auto'], {
      isStdoutTty: false,
      isStderrTty: false,
      stderrStream: { isTTY: false },
      env: { NO_COLOR: '1' }
    }),
    ['invite', '--no-qr']
  )
  assert.deepEqual(
    buildForwardedQrArgs(['invite', '--qr=ascii', '--qr=auto'], {
      isStdoutTty: true,
      isStderrTty: true,
      stderrStream: { isTTY: true, columns: 100 },
      env: { LANG: 'en_US.UTF-8', NO_COLOR: '1' }
    }),
    ['invite', '--qr-no-color']
  )
  assert.deepEqual(
    buildForwardedQrArgs(['invite', '--qr=auto', '--qr=ascii'], {
      isStdoutTty: false,
      isStderrTty: false,
      stderrStream: { isTTY: false },
      env: { COLUMNS: '140', NO_COLOR: '1' }
    }),
    ['invite', '--qr=auto', '--qr=ascii', '--qr-columns=140', '--qr-no-color']
  )
  // Invalid --qr value is preserved unmodified so child raises UsageError (exit 2)
  assert.deepEqual(
    buildForwardedQrArgs(['invite', '--qr=bogus', '--qr=auto'], {
      isStdoutTty: true,
      isStderrTty: true,
      stderrStream: { isTTY: true, columns: 100 },
      env: { LANG: 'en_US.UTF-8' }
    }),
    ['invite', '--qr=bogus', '--qr=auto']
  )

  // Narrow width (< 20 cols) forwards real width via --qr-too-narrow=N (never clamps up to 20)
  assert.deepEqual(
    buildForwardedQrArgs(['invite'], {
      isStdoutTty: true,
      isStderrTty: true,
      stderrStream: { isTTY: true, columns: 15 },
      env: { LANG: 'en_US.UTF-8' }
    }),
    ['invite', '--qr=unicode', '--qr-too-narrow=15']
  )

  // Empty NO_COLOR='' is ignored per no-color.org (only present AND non-empty disables colour)
  assert.deepEqual(
    buildForwardedQrArgs(['invite'], {
      isStdoutTty: true,
      isStderrTty: true,
      stderrStream: { isTTY: true, columns: 100 },
      env: { TERM: 'xterm-256color', LANG: 'en_US.UTF-8', NO_COLOR: '' }
    }),
    ['invite', '--qr=unicode', '--qr-columns=100']
  )

  // Width comes from stderr only (never stdout.columns)
  assert.deepEqual(
    buildForwardedQrArgs(['invite', '--qr=ascii'], {
      isStdoutTty: true,
      isStderrTty: false,
      stderrStream: { isTTY: false },
      stdoutStream: { isTTY: true, columns: 60 },
      env: {}
    }),
    ['invite', '--qr=ascii']
  )
})
