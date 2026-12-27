// JPEG (ITU-T T.81) disassembler: marker segments + baseline entropy-coded bitstream.
// Shares src/core/huffman.js canonical code construction with DEFLATE (both MSB-first).

import {
  asciiPreview,
  formatBitAddress,
  formatDecimal,
  formatHex,
  hex2,
  hex4,
  hex8,
  hexPreview,
} from '../../core/bytes.js';
import { HuffmanError, HuffmanTree } from '../../core/huffman.js';

export class JpegFormatError extends Error {
  constructor(message, offset = 0) {
    super(message);
    this.name = 'JpegFormatError';
    this.offset = offset;
  }
}

const MARKER_NAMES = {
  0x01: 'TEM',
  0xc0: 'SOF0',
  0xc1: 'SOF1',
  0xc2: 'SOF2',
  0xc3: 'SOF3',
  0xc4: 'DHT',
  0xc5: 'SOF5',
  0xc6: 'SOF6',
  0xc7: 'SOF7',
  0xc8: 'JPG',
  0xc9: 'SOF9',
  0xca: 'SOF10',
  0xcb: 'SOF11',
  0xcc: 'DAC',
  0xcd: 'SOF13',
  0xce: 'SOF14',
  0xcf: 'SOF15',
  0xd0: 'RST0',
  0xd1: 'RST1',
  0xd2: 'RST2',
  0xd3: 'RST3',
  0xd4: 'RST4',
  0xd5: 'RST5',
  0xd6: 'RST6',
  0xd7: 'RST7',
  0xd8: 'SOI',
  0xd9: 'EOI',
  0xda: 'SOS',
  0xdb: 'DQT',
  0xdc: 'DNL',
  0xdd: 'DRI',
  0xde: 'DHP',
  0xdf: 'EXP',
  0xfe: 'COM',
};

const STANDALONE = new Set([0x01, 0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9]);
const SOF_MARKERS = new Set([0xc0, 0xc1, 0xc2, 0xc3, 0xc5, 0xc6, 0xc7, 0xc9, 0xca, 0xcb]);
const SCAN_KINDS = {
  0xc0: 'BASELINE',
  0xc1: 'EXTENDED',
  0xc2: 'PROGRESSIVE',
};

const ZIGZAG = [
  0, 1, 8, 16, 9, 2, 3, 10,
  17, 24, 32, 25, 18, 11, 4, 5,
  12, 19, 26, 33, 40, 48, 41, 34,
  27, 20, 13, 6, 7, 14, 21, 28,
  35, 42, 49, 56, 57, 50, 43, 36,
  29, 22, 15, 23, 30, 37, 44, 51,
  58, 59, 52, 45, 38, 31, 39, 46,
  53, 60, 61, 54, 47, 55, 62, 63,
];

function be16(bytes, offset) {
  return (bytes[offset] << 8) | bytes[offset + 1];
}

function markerName(code) {
  if (MARKER_NAMES[code]) return MARKER_NAMES[code];
  if (code >= 0xe0 && code <= 0xef) return `APP${code - 0xe0}`;
  if (code >= 0xf0 && code <= 0xfd) return `JPG${code - 0xf0}`;
  return `0x${formatHex(code, 2)}`;
}

function markerKind(code) {
  if (STANDALONE.has(code)) {
    if (code === 0xd8 || code === 0xd9) return markerName(code);
    return 'RST';
  }
  if (code >= 0xe0 && code <= 0xef) return 'APP';
  if (SOF_MARKERS.has(code)) return 'SOF';
  if (code === 0xda) return 'SOS';
  return markerName(code);
}

function makeRecord(kind, offset, size, mnemonic, operands, title, fields, comment = '') {
  return { index: -1, offset, size, kind, mnemonic, operands, title, fields, comment };
}

function addWarning(warnings, offset, message) {
  warnings.push({ offset, message });
}

function latin1(bytes) {
  let out = '';
  for (const b of bytes) out += String.fromCharCode(b);
  return out;
}

function cleanText(text) {
  return text.replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, '.').trim();
}

function parseAppSegment(code, data) {
  const name = markerName(code);
  const fields = [];
  let title = `${name} marker segment`;
  const text = latin1(data);
  if (code === 0xe0 && text.startsWith('JFIF\0') && data.length >= 14) {
    const units = data[7];
    const unitName = units === 0 ? 'no units' : units === 1 ? 'dots/inch' : units === 2 ? 'dots/cm' : `reserved (${units})`;
    title = `JFIF ${data[5]}.${data[6]}`;
    fields.push(
      { name: 'Identifier', value: 'JFIF\\0' },
      { name: 'Version', value: `${data[5]}.${data[6]}` },
      { name: 'Units', value: unitName },
      { name: 'X density', value: String(be16(data, 8)) },
      { name: 'Y density', value: String(be16(data, 10)) },
      { name: 'Thumbnail', value: `${data[12]} × ${data[13]}` },
    );
  } else if (code === 0xe1 && text.startsWith('Exif\0\0')) {
    title = 'Exif metadata';
    const endian = data.length >= 12 && data[6] === 0x49 && data[7] === 0x49 ? 'little-endian (II)' : data[6] === 0x4d && data[7] === 0x4d ? 'big-endian (MM)' : 'unknown';
    fields.push({ name: 'Identifier', value: 'Exif\\0\\0' }, { name: 'TIFF byte order', value: endian });
  } else if (code === 0xee && text.startsWith('Adobe') && data.length >= 12) {
    title = 'Adobe APP14';
    fields.push(
      { name: 'Identifier', value: 'Adobe' },
      { name: 'Version', value: String(be16(data, 7)) },
      { name: 'Flags0/1', value: `0x${formatHex(be16(data, 9), 4)} / 0x${formatHex(be16(data, 11), 4)}` },
      { name: 'Transform', value: String(data[13]) },
    );
  } else {
    fields.push({ name: 'Identifier', value: cleanText(latin1(data.subarray(0, Math.min(24, data.length)))) || '(binary)' });
  }
  return { title, fields, preview: cleanText(latin1(data.subarray(0, Math.min(80, data.length)))) };
}

function parseDqt(segment, offset, warnings) {
  const tables = [];
  const fields = [];
  let p = 0;
  while (p < segment.length) {
    const spec = segment[p++];
    const precision = spec >>> 4;
    const id = spec & 0x0f;
    if (precision > 1 || id > 3) {
      addWarning(warnings, offset + p - 1, `Invalid DQT table spec ${hex2(spec)} (Pq=${precision}, Tq=${id})`);
      break;
    }
    const need = precision === 0 ? 64 : 128;
    if (p + need > segment.length) {
      addWarning(warnings, offset + p, `Truncated DQT table ${id} (need ${need} B, have ${segment.length - p})`);
      break;
    }
    const values = new Uint16Array(64);
    for (let k = 0; k < 64; k++) {
      values[k] = precision === 0 ? segment[p + k] : be16(segment, p + k * 2);
    }
    p += need;
    tables.push({ id, precision, values });
    fields.push(
      { name: `Table ${id} precision`, value: precision === 0 ? '8-bit' : '16-bit' },
      { name: `Table ${id} zigzag`, value: Array.from(values.slice(0, 16)).join(', ') + (precision ? ' …' : ' …') },
    );
  }
  return { tables, fields, title: `Quantization tables (${tables.map((t) => `#${t.id}`).join(', ') || 'none'})` };
}

function parseDht(segment, offset, warnings) {
  const tables = [];
  const fields = [];
  let p = 0;
  while (p < segment.length) {
    const spec = segment[p++];
    const tc = spec >>> 4;
    const th = spec & 0x0f;
    if (tc > 1 || th > 3) {
      addWarning(warnings, offset + p - 1, `Invalid DHT table spec ${hex2(spec)} (Tc=${tc}, Th=${th})`);
      break;
    }
    if (p + 16 > segment.length) {
      addWarning(warnings, offset + p, `Truncated DHT code-length counts at ${hex8(offset + p)}`);
      break;
    }
    const counts = Array.from(segment.subarray(p, p + 16));
    p += 16;
    const total = counts.reduce((a, b) => a + b, 0);
    if (p + total > segment.length) {
      addWarning(warnings, offset + p, `Truncated DHT symbols (need ${total}, have ${segment.length - p})`);
      break;
    }
    const symbols = Array.from(segment.subarray(p, p + total));
    p += total;
    const lengths = new Uint8Array(256);
    let symIndex = 0;
    for (let length = 1; length <= 16; length++) {
      for (let i = 0; i < counts[length - 1]; i++) {
        lengths[symbols[symIndex++]] = length;
      }
    }
    let tree;
    const codes = new Map();
    try {
      tree = new HuffmanTree(lengths, 16, `DHT ${tc === 0 ? 'DC' : 'AC'}#${th}`);
      for (let sym = 0; sym < 256; sym++) {
        const c = tree.codeFor(sym);
        if (c) codes.set((c.bits << 16) | c.code, sym);
      }
    } catch (e) {
      if (e instanceof HuffmanError) {
        addWarning(warnings, offset, `DHT ${tc === 0 ? 'DC' : 'AC'}#${th}: ${e.message}`);
      } else {
        throw e;
      }
    }
    const table = { tc, th, counts, symbols, tree, codes };
    tables.push(table);
    fields.push(
      { name: `Table ${tc === 0 ? 'DC' : 'AC'}#${th}`, value: `${total} symbols · max ${counts.reduce((m, c, i) => (c ? i + 1 : m), 0)} bits` },
    );
  }
  return { tables, fields, title: `Huffman tables (${tables.map((t) => `${t.tc === 0 ? 'DC' : 'AC'}#${t.th}`).join(', ') || 'none'})` };
}

function parseSof(code, segment, offset, warnings) {
  if (segment.length < 6) {
    addWarning(warnings, offset, `Truncated SOF segment (${segment.length} B)`);
    return null;
  }
  const precision = segment[0];
  const height = be16(segment, 1);
  const width = be16(segment, 3);
  const count = segment[5];
  if (segment.length < 6 + count * 3) {
    addWarning(warnings, offset, `Truncated SOF component list (need ${6 + count * 3} B, have ${segment.length})`);
    return null;
  }
  const components = [];
  for (let i = 0; i < count; i++) {
    const p = 6 + i * 3;
    const sampling = segment[p + 1];
    components.push({
      id: segment[p],
      h: sampling >>> 4,
      v: sampling & 0x0f,
      q: segment[p + 2],
    });
    if (!components[components.length - 1].h || !components[components.length - 1].v) {
      addWarning(warnings, offset + p + 1, `Invalid sampling factors 0x${formatHex(sampling, 2)} for component ${segment[p]}`);
    }
  }
  let maxH = 1;
  let maxV = 1;
  for (const c of components) { if (c.h > maxH) maxH = c.h; if (c.v > maxV) maxV = c.v; }
  return {
    marker: markerName(code),
    precision,
    width,
    height,
    components,
    maxH,
    maxV,
    progressive: code === 0xc2 || code === 0xca,
    fields: [
      { name: 'Sample precision', value: `${precision} bits` },
      { name: 'Width × Height', value: `${width} × ${height}` },
      { name: 'Components', value: String(count) },
    ].concat(components.map((c) => ({
        name: `Component ${c.id}`,
        value: `H=${c.h} V=${c.v} · quant #${c.q}`,
      }))),
    title: `${markerName(code)} ${width} × ${height} · ${count} component${count === 1 ? '' : 's'}`,
  };
}

function parseSos(segment, offset, frame, warnings) {
  if (segment.length < 1) {
    addWarning(warnings, offset, 'Truncated SOS segment');
    return null;
  }
  const count = segment[0];
  if (segment.length < 1 + count * 2 + 3) {
    addWarning(warnings, offset, `Truncated SOS component list (need ${1 + count * 2 + 3} B, have ${segment.length})`);
    return null;
  }
  const components = [];
  for (let i = 0; i < count; i++) {
    const p = 1 + i * 2;
    const tableSpec = segment[p + 1];
    const id = segment[p];
    const frameComp = frame?.components.find((c) => c.id === id);
    components.push({
      id,
      dc: tableSpec >>> 4,
      ac: tableSpec & 0x0f,
      h: frameComp?.h ?? 1,
      v: frameComp?.v ?? 1,
      q: frameComp?.q,
    });
  }
  const p = 1 + count * 2;
  return {
    components,
    ss: segment[p],
    se: segment[p + 1],
    ah: segment[p + 2] >>> 4,
    al: segment[p + 2] & 0x0f,
    fields: [
      { name: 'Scan components', value: components.map((c) => `C${c.id} (DC#${c.dc}, AC#${c.ac})`).join(' · ') },
      { name: 'Spectral selection', value: `Ss=${segment[p]} Se=${segment[p + 1]}` },
      { name: 'Successive approximation', value: `Ah=${segment[p + 2] >>> 4} Al=${segment[p + 2] & 0x0f}` },
    ],
  };
}

// Scan entropy-coded bytes until the next real marker (0xFF00 is byte stuffing).
function scanEntropy(bytes, pos) {
  let p = pos;
  const start = pos;
  const raw = [];
  const payload = [];
  let stuffed = 0;
  while (p < bytes.length) {
    if (bytes[p] !== 0xff) {
      raw.push(p);
      payload.push(bytes[p]);
      p += 1;
      continue;
    }
    let q = p + 1;
    while (q < bytes.length && bytes[q] === 0xff) q += 1;
    if (q >= bytes.length) {
      // Trailing 0xFF fill at EOF.
      p = bytes.length;
      break;
    }
    if (bytes[q] === 0x00) {
      raw.push(p);
      payload.push(0xff);
      stuffed += 1;
      p = q + 1;
      continue;
    }
    return {
      start,
      end: p,
      markerOffset: p,
      codeOffset: q,
      code: bytes[q],
      rawOffsets: raw,
      payload: Uint8Array.from(payload),
      stuffed,
      truncated: false,
    };
  }
  return {
    start,
    end: p,
    markerOffset: bytes.length,
    codeOffset: -1,
    code: null,
    rawOffsets: raw,
    payload: Uint8Array.from(payload),
    stuffed,
    truncated: true,
  };
}

class MsbBitReader {
  constructor(bytes, startBit = 0) {
    this.bytes = bytes;
    this.bitPos = startBit;
  }

  bit() {
    const index = this.bitPos >>> 3;
    if (index >= this.bytes.length) throw new Error('End of entropy-coded data');
    const shift = 7 - (this.bitPos & 7);
    this.bitPos += 1;
    return (this.bytes[index] >>> shift) & 1;
  }

  bits(n) {
    let value = 0;
    for (let i = 0; i < n; i++) value = (value << 1) | this.bit();
    return value;
  }

  align() {
    const rem = this.bitPos & 7;
    if (rem) this.bitPos += 8 - rem;
  }
}

function huffmanSymbol(reader, table, label) {
  if (!table || !table.codes.size) throw new Error(`Missing ${label} Huffman table`);
  let code = 0;
  for (let length = 1; length <= 16; length++) {
    code = (code << 1) | reader.bit();
    const symbol = table.codes.get((length << 16) | code);
    if (symbol !== undefined) return { symbol, code, length };
  }
  throw new Error(`Invalid ${label} Huffman code at bit ${reader.bitPos}`);
}

function extendJpeg(value, size) {
  if (size === 0) return 0;
  return value < (1 << (size - 1)) ? value - ((1 << size) - 1) : value;
}

function scanGrid(frame, sos) {
  const fMaxH = frame?.maxH ?? 1;
  const fMaxV = frame?.maxV ?? 1;
  if (sos.components.length === 1) {
    const c = sos.components[0];
    const cw = Math.ceil(((frame?.width ?? 8) * c.h) / fMaxH);
    const ch = Math.ceil(((frame?.height ?? 8) * c.v) / fMaxV);
    return { cols: Math.ceil(cw / 8), rows: Math.ceil(ch / 8), interleaved: false };
  }
  let hMax = 0;
  let vMax = 0;
  for (const c of sos.components) { if (c.h > hMax) hMax = c.h; if (c.v > vMax) vMax = c.v; }
  return {
    cols: Math.ceil((frame?.width ?? 8) / (8 * hMax)),
    rows: Math.ceil((frame?.height ?? 8) / (8 * vMax)),
    interleaved: true,
  };
}

class InstructionLimit extends Error {
  constructor(limit) {
    super(`Instruction limit ${limit} reached`);
    this.name = 'InstructionLimit';
  }
}

// Disassemble a baseline sequential entropy-coded scan into DC/AC/EOB/ZRL/RST instructions.
export function disassembleJpegScan(scan, context, options = {}) {
  const maxInstructions = options.maxInstructions ?? Infinity;
  const maxMCUs = options.maxMCUs ?? 100000;
  const { payload, rawOffsets, restartPositions = [], sos, frame, dqt, dht, restartInterval = 0 } = context;
  const instructions = [];
  const warnings = [];
  const grid = scanGrid(frame, sos);
  const expectedMCUs = Math.max(0, grid.cols * grid.rows);
  const predictors = new Map(sos.components.map((c) => [c.id, 0]));
  const reader = new MsbBitReader(payload);
  let truncated = false;
  let error = null;
  let mcuCount = 0;
  let blockCount = 0;
  let dcChecksum = 0;
  let nextRestart = restartInterval > 0 ? restartInterval : Infinity;
  let restartIndex = 0;

  function emit(row) {
    if (instructions.length >= maxInstructions) {
      throw new InstructionLimit(maxInstructions);
    }
    const byteStart = Math.min(Math.floor(row.bitOffset / 8), Math.max(0, payload.length - 1));
    const byteEnd = Math.min(Math.ceil((row.bitOffset + row.bitLength) / 8), payload.length);
    const full = Object.assign({
      id: instructions.length,
      kind: 'entropy',
      byteStart,
      byteEnd,
      fileOffset: rawOffsets[byteStart] ?? null,
    }, row);
    instructions.push(full);
    return full;
  }

  function restart() {
    const before = reader.bitPos;
    reader.align();
    const padding = reader.bitPos - before;
    const atByte = restartPositions[restartIndex] ?? reader.bitPos >>> 3;
    restartIndex += 1;
    for (const id of predictors.keys()) predictors.set(id, 0);
    emit({
      kind: 'rst',
      mnemonic: 'RST',
      operands: `restart #${restartIndex}${padding ? ` · ${padding} pad bit${padding > 1 ? 's' : ''}` : ''}`,
      comment: 'DC predictors reset, byte-aligned',
      summary: 'Restart marker boundary: discard padding bits and reset all DC predictors to zero.',
      bitOffset: before,
      bitLength: padding,
      detail: [
        { label: 'Restart #', value: String(restartIndex) },
        { label: 'Padding bits', value: String(padding) },
        { label: 'Payload byte', value: String(atByte) },
        { label: 'DC predictors', value: 'reset to 0' },
      ],
    });
  }

  try {
    while (mcuCount < expectedMCUs && mcuCount < maxMCUs) {
      const components = grid.interleaved ? sos.components : [sos.components[0]];
      for (const comp of components) {
        const blocksX = grid.interleaved ? comp.h : 1;
        const blocksY = grid.interleaved ? comp.v : 1;
        for (let by = 0; by < blocksY; by++) {
          for (let bx = 0; bx < blocksX; bx++) {
            if (!dqt[comp.q]) {
              throw new Error(`Quantization table #${comp.q} not defined`);
            }
            const dcTable = dht.dc[comp.dc];
            const acTable = dht.ac[comp.ac];
            const dcStart = reader.bitPos;
            const dcSym = huffmanSymbol(reader, dcTable, `DC#${comp.dc}`);
            const delta = extendJpeg(reader.bits(dcSym.symbol), dcSym.symbol);
            const dcBits = reader.bitPos - dcStart;
            const prev = predictors.get(comp.id) ?? 0;
            const value = prev + delta;
            predictors.set(comp.id, value);
            dcChecksum = (dcChecksum + value) | 0;
            emit({
              kind: 'dc',
              mnemonic: 'DC',
              operands: `C${comp.id} Δ=${delta >= 0 ? '+' : ''}${delta} → ${value}`,
              comment: `cat=${dcSym.symbol} code ${'0'.repeat(Math.max(0, dcSym.length - dcSym.code.toString(2).length))}${dcSym.code.toString(2)}`,
              summary: `DC coefficient for component ${comp.id}: category ${dcSym.symbol}, delta ${delta}, running value ${value}.`,
              bitOffset: dcStart,
              bitLength: dcBits,
              detail: [
                { label: 'Component', value: `C${comp.id}` },
                { label: 'DC table', value: `DC#${comp.dc}` },
                { label: 'Huffman code', value: `${dcSym.code.toString(2).padStart(dcSym.length, '0')} (${dcSym.length} bits)` },
                { label: 'Category', value: String(dcSym.symbol) },
                { label: 'Delta', value: String(delta) },
                { label: 'DC predictor', value: `${prev} → ${value}` },
                { label: 'MCU / block', value: `#${mcuCount} · (${bx},${by})` },
              ],
            });

            let k = 1;
            while (k <= 63) {
              const acStart = reader.bitPos;
              const acSym = huffmanSymbol(reader, acTable, `AC#${comp.ac}`);
              if (acSym.symbol === 0x00) {
                emit({
                  kind: 'eob',
                  mnemonic: 'EOB',
                  operands: `C${comp.id} k=${k}..63 = 0`,
                  comment: `code ${acSym.code.toString(2).padStart(acSym.length, '0')}`,
                  summary: 'End of block: remaining AC coefficients are zero.',
                  bitOffset: acStart,
                  bitLength: acSym.length,
                  detail: [
                    { label: 'Huffman code', value: `${acSym.code.toString(2).padStart(acSym.length, '0')} (${acSym.length} bits)` },
                    { label: 'Remaining zeros', value: String(64 - k) },
                  ],
                });
                break;
              }
              if (acSym.symbol === 0xf0) {
                emit({
                  kind: 'zrl',
                  mnemonic: 'ZRL',
                  operands: `C${comp.id} k=${k}..${Math.min(k + 15, 63)} = 0`,
                  comment: '16 zero coefficients',
                  summary: 'Zero run length: skip 16 zero AC coefficients.',
                  bitOffset: acStart,
                  bitLength: acSym.length,
                  detail: [
                    { label: 'Huffman code', value: `${acSym.code.toString(2).padStart(acSym.length, '0')} (${acSym.length} bits)` },
                    { label: 'Zeros skipped', value: String(Math.min(16, 64 - k)) },
                  ],
                });
                k += 16;
                continue;
              }
              const run = acSym.symbol >>> 4;
              const size = acSym.symbol & 0x0f;
              if (size === 0 || k + run > 63) {
                throw new Error(`Invalid AC symbol ${hex2(acSym.symbol)} at coefficient ${k}`);
              }
              const amplitude = extendJpeg(reader.bits(size), size);
              const zz = ZIGZAG[k + run];
              emit({
                kind: 'ac',
                mnemonic: 'AC',
                operands: `C${comp.id} k=${k + run} (zz=${zz}) Δ=${amplitude >= 0 ? '+' : ''}${amplitude}`,
                comment: `run=${run} cat=${size}`,
                summary: `AC coefficient at zigzag index ${zz}: ${run} zeros then amplitude ${amplitude}.`,
                bitOffset: acStart,
                bitLength: reader.bitPos - acStart,
                detail: [
                  { label: 'Component', value: `C${comp.id}` },
                  { label: 'AC table', value: `AC#${comp.ac}` },
                  { label: 'Huffman code', value: `${acSym.code.toString(2).padStart(acSym.length, '0')} (${acSym.length} bits)` },
                  { label: 'Zero run', value: String(run) },
                  { label: 'Category', value: String(size) },
                  { label: 'Amplitude', value: String(amplitude) },
                  { label: 'Zigzag index', value: String(zz) },
                ],
              });
              k += run + 1;
            }
            blockCount += 1;
          }
        }
      }
      mcuCount += 1;
      if (mcuCount >= expectedMCUs) break;
      if (mcuCount >= nextRestart) {
        restart();
        nextRestart += restartInterval;
      }
    }
    if (mcuCount < expectedMCUs) truncated = true;
  } catch (e) {
    if (e instanceof InstructionLimit) {
      truncated = true;
    } else {
      error = { message: e.message, bitOffset: reader.bitPos };
      truncated = true;
      emit({
        kind: 'error',
        mnemonic: 'ERR',
        operands: e.message,
        comment: `at bit ${reader.bitPos}`,
        summary: `Entropy decode stopped: ${e.message}`,
        bitOffset: reader.bitPos,
        bitLength: 1,
      });
    }
  }

  const usedBits = reader.bitPos;
  return {
    instructions,
    warnings,
    truncated,
    error,
    mcuCount,
    blockCount,
    expectedMCUs,
    dcChecksum,
    usedBits,
    totalBits: payload.length * 8,
    grid,
  };
}

export function jpegDisassemblyToText(jpeg, entry = null) {
  if (entry) {
    const result = entry.disassembly || entry.scan?.disassembly;
    if (result) {
      const lines = [
        `; fisa JPEG scan disassembly — ${jpeg.fileName || 'image.jpg'}`,
        `; SOS #${entry.scanNumber ?? entry.scan?.number ?? 1} · ${(entry.sos || entry.scan?.sos)?.components.length ?? 0} component(s) · ${result.mcuCount}/${result.expectedMCUs} MCUs`,
      ];
      for (const insn of result.instructions) {
        lines.push(
          `${formatBitAddress(insn.bitOffset).padEnd(10)} ${String(insn.bitLength).padStart(3)}b  ${insn.mnemonic.padEnd(5)} ${insn.operands}`,
        );
      }
      return lines.join('\n') + '\n';
    }
    if (entry.fields?.length) {
      const out = [`; fisa JPEG segment — ${entry.name}`];
      for (const f of entry.fields) out.push(`${f.name.padEnd(24)} ${f.value}`);
      out.push('');
      return out.join('\n');
    }
  }
  const out = [`; fisa JPEG marker stream — ${jpeg.fileName || 'image.jpg'}`];
  for (const r of jpeg.records) out.push(`${hex8(r.offset)} ${r.size.toString().padStart(7)} B  ${r.mnemonic.padEnd(8)} ${r.operands || ''}`);
  out.push('');
  return out.join('\n');
}

export function looksLikeJpeg(bytes) {
  return bytes.length >= 2 && bytes[0] === 0xff && bytes[1] === 0xd8;
}

export function parseJpeg(bytes, options = {}) {
  if (!(bytes instanceof Uint8Array)) bytes = Uint8Array.from(bytes);
  if (!looksLikeJpeg(bytes)) {
    throw new JpegFormatError('Not a JPEG image: missing SOI marker (FF D8)', 0);
  }

  const warnings = [];
  const records = [];
  const entries = [];
  const dqt = {};
  const dht = { dc: {}, ac: {} };
  let frame = null;
  let restartInterval = 0;
  let scanNumber = 0;
  let eoiOffset = null;
  let pos = 2;

  records.push(makeRecord('SOI', 0, 2, 'SOI', '0xFFD8', 'Start of image', [
    { name: 'Marker', value: '0xFFD8 (SOI)' },
  ], 'JPEG 图像起始标记'));
  entries.push({
    index: 0,
    name: 'SOI · Start of image',
    badge: 'SOI',
    meta: '0xFFD8 · 图像开始',
    kind: 'marker',
    methodName: 'HEADER',
    recordIndex: 0,
    fields: records[0].fields,
    dataOffset: 0,
    dataEnd: 2,
  });

  function addSegmentRecord(code, offset, size, kind, mnemonic, operands, title, fields, comment = '', extra = {}) {
    const rec = makeRecord(kind, offset, size, mnemonic, operands, title, fields, comment);
    rec.index = records.length;
    records.push(rec);
    const entry = Object.assign({
      index: entries.length,
      name: mnemonic === 'SOS' ? `SOS #${scanNumber + 1} · ${extra.scan?.sos.components.map((c) => `C${c.id}`).join(' ') || ''}` : `${mnemonic} · ${title}`,
      badge: mnemonic,
      meta: extra.meta || `${formatDecimal(size)} B · ${title}`,
      kind: extra.entryKind || 'marker',
      methodName: extra.methodName || 'SEGMENT',
      recordIndex: rec.index,
      fields: extra.fields || fields,
      dataOffset: offset,
      dataEnd: offset + size,
    }, extra || {});
    entries.push(entry);
    return { rec, entry };
  }

  while (pos < bytes.length) {
    if (bytes[pos] !== 0xff) {
      const start = pos;
      while (pos < bytes.length && bytes[pos] !== 0xff) pos += 1;
      addWarning(warnings, start, `Unexpected non-marker byte at ${hex8(start)} (expected 0xFF)`);
      const rec = makeRecord('PAD', start, pos - start, 'PAD', `len=${pos - start}`, 'Unexpected bytes between markers', [
        { name: 'Offset', value: hex8(start) },
        { name: 'Length', value: `${pos - start} B` },
        { name: 'Bytes', value: hexPreview(bytes, 24, start, pos - start) },
      ]);
      rec.index = records.length;
      records.push(rec);
      continue;
    }
    let codeOffset = pos + 1;
    while (codeOffset < bytes.length && bytes[codeOffset] === 0xff) codeOffset += 1;
    if (codeOffset >= bytes.length) {
      addWarning(warnings, pos, 'Trailing 0xFF fill bytes at end of file (missing EOI)');
      const rec = makeRecord('PAD', pos, bytes.length - pos, 'PAD', `len=${bytes.length - pos}`, 'Trailing fill', []);
      rec.index = records.length;
      records.push(rec);
      break;
    }
    const fillLen = codeOffset - pos - 1;
    if (fillLen) {
      const rec = makeRecord('PAD', pos, fillLen, 'PAD', `fill=${fillLen}`, '0xFF fill bytes', []);
      rec.index = records.length;
      records.push(rec);
      pos = codeOffset;
    }
    const markerOffset = codeOffset - 1;
    const code = bytes[codeOffset];
    const name = markerName(code);
    pos = codeOffset + 1;

    if (code === 0x00) {
      addWarning(warnings, markerOffset, 'Unexpected stuffed byte 0xFF00 outside entropy-coded data');
      continue;
    }
    if (code === 0xd9) {
      eoiOffset = markerOffset;
      const rec = makeRecord('EOI', markerOffset, 2, 'EOI', '0xFFD9', 'End of image', [
        { name: 'Marker', value: '0xFFD9 (EOI)' },
      ], 'JPEG 图像结束标记');
      rec.index = records.length;
      records.push(rec);
      entries.push({
        index: entries.length,
        name: 'EOI · End of image',
        badge: 'EOI',
        meta: hex8(markerOffset),
        kind: 'marker',
        methodName: 'END',
        recordIndex: rec.index,
        fields: rec.fields,
        dataOffset: markerOffset,
        dataEnd: markerOffset + 2,
      });
      pos += 0;
      break;
    }
    if (STANDALONE.has(code)) {
      const kind = markerKind(code);
      const rec = makeRecord(kind, markerOffset, 2, name, hex2(code), `${name} standalone marker`, [
        { name: 'Marker', value: `${hex2(code)} (${name})` },
      ]);
      rec.index = records.length;
      records.push(rec);
      addWarning(warnings, markerOffset, `Unexpected ${name} marker outside entropy-coded data`);
      continue;
    }

    if (pos + 2 > bytes.length) {
      addWarning(warnings, markerOffset, `Truncated segment length for ${name}`);
      pos = bytes.length;
      break;
    }
    const length = be16(bytes, pos);
    const segStart = pos + 2;
    const segEnd = segStart + length - 2;
    if (length < 2 || segEnd > bytes.length) {
      addWarning(warnings, pos, `${name} segment length ${length} is invalid or exceeds the file`);
      const rec = makeRecord('PAD', markerOffset, bytes.length - markerOffset, 'PAD', `bad ${name}`, 'Invalid segment', []);
      rec.index = records.length;
      records.push(rec);
      pos = bytes.length;
      break;
    }
    const segment = bytes.subarray(segStart, segEnd);
    const totalSize = segEnd - markerOffset;
    pos = segEnd;

    if (code >= 0xe0 && code <= 0xfe) {
      const parsed = code === 0xfe
        ? { title: `Comment: "${cleanText(latin1(segment)).slice(0, 40)}"`, fields: [{ name: 'Text', value: cleanText(latin1(segment)) }], preview: cleanText(latin1(segment)) }
        : parseAppSegment(code, segment);
      addSegmentRecord(code, markerOffset, totalSize, code === 0xfe ? 'COM' : 'APP', name, `${formatDecimal(segment.length)} B`, parsed.title, parsed.fields, parsed.preview, {
        methodName: code === 0xfe ? 'COMMENT' : 'METADATA',
        meta: parsed.title,
      });
      continue;
    }

    if (code === 0xdb) {
      const parsed = parseDqt(segment, segStart, warnings);
      addSegmentRecord(code, markerOffset, totalSize, 'DQT', name, parsed.tables.map((t) => `#${t.id}`).join(' ') || '—', parsed.title, parsed.fields, '', {
        methodName: 'QUANT',
        meta: `${parsed.tables.length} 表 · ${formatDecimal(totalSize)} B`,
        tables: parsed.tables,
      });
      for (const t of parsed.tables) dqt[t.id] = t;
      continue;
    }

    if (code === 0xc4) {
      const parsed = parseDht(segment, segStart, warnings);
      addSegmentRecord(code, markerOffset, totalSize, 'DHT', name, parsed.tables.map((t) => `${t.tc === 0 ? 'DC' : 'AC'}#${t.th}`).join(' ') || '—', parsed.title, parsed.fields, '', {
        methodName: 'HUFFMAN',
        meta: `${parsed.tables.length} 表 · ${formatDecimal(totalSize)} B`,
        tables: parsed.tables,
      });
      for (const t of parsed.tables) {
        if (t.tc === 0) dht.dc[t.th] = t;
        else dht.ac[t.th] = t;
      }
      continue;
    }

    if (SOF_MARKERS.has(code)) {
      const parsed = parseSof(code, segment, segStart, warnings);
      if (parsed) {
        frame = Object.assign({}, parsed, { offset: markerOffset, markerCode: code });
        addSegmentRecord(code, markerOffset, totalSize, 'SOF', name, `${frame.width}×${frame.height} · ${frame.components.length}C`, parsed.title, parsed.fields, '', {
          methodName: frame.progressive ? 'PROGRESSIVE' : 'BASELINE',
          meta: `${frame.width}×${frame.height} · ${frame.components.length} 分量 · ${frame.precision} bit`,
        });
      } else {
        addSegmentRecord(code, markerOffset, totalSize, 'SOF', name, 'malformed', 'Malformed frame header', []);
      }
      continue;
    }

    if (code === 0xdd) {
      if (segment.length < 2) {
        addWarning(warnings, segStart, 'Truncated DRI segment');
      } else {
        restartInterval = be16(segment, 0);
        addSegmentRecord(code, markerOffset, totalSize, 'DRI', name, `interval=${restartInterval}`, `Restart interval: ${restartInterval} MCUs`, [
          { name: 'Restart interval', value: `${restartInterval} MCU${restartInterval === 1 ? '' : 's'}` },
        ], '', { methodName: 'RESTART', meta: `每 ${restartInterval} MCU 重置` });
      }
      continue;
    }

    if (code === 0xda) {
      const sos = parseSos(segment, segStart, frame, warnings);
      if (!sos) {
        addSegmentRecord(code, markerOffset, totalSize, 'SOS', name, 'malformed', 'Malformed scan header', []);
        continue;
      }
      scanNumber += 1;
      const scanHeaderSize = segEnd - markerOffset;
      const entropyStart = segEnd;
      const baseline = frame && !frame.progressive && !sos.ss && sos.se === 63 && !sos.ah && !sos.al;
      const maxScanBytes = options.maxScanBytes ?? 48 * 1024 * 1024;
      const chunks = [];
      const rawOffsetParts = [];
      const payloadParts = [];
      const restartPositions = [];
      let payloadLength = 0;
      let stuffedTotal = 0;
      let entropyEnd = entropyStart;
      let current = scanEntropy(bytes, entropyStart);
      let truncatedEntropy = false;

      for (;;) {
        const remaining = maxScanBytes - payloadLength;
        if (!truncatedEntropy && current.payload.length > remaining) {
          addWarning(warnings, current.start, `Scan #${scanNumber} exceeds ${formatDecimal(maxScanBytes)} B limit; entropy disassembly truncated`);
          const keep = Math.max(0, remaining);
          if (keep > 0) {
            const partial = current.payload.subarray(0, keep);
            const partialOffsets = current.rawOffsets.slice(0, keep);
            chunks.push({ start: current.start, end: current.start + keep, size: keep, bytes: partial });
            rawOffsetParts.push(partialOffsets);
            payloadParts.push(partial);
            payloadLength += keep;
          }
          truncatedEntropy = true;
          // keep scanning to find the real end marker, but don't store more payload
        }
        if (!truncatedEntropy) {
          chunks.push({ start: current.start, end: current.end, size: current.payload.length, bytes: current.payload });
          rawOffsetParts.push(current.rawOffsets instanceof Uint32Array ? current.rawOffsets : Uint32Array.from(current.rawOffsets));
          payloadParts.push(current.payload);
          payloadLength += current.payload.length;
          stuffedTotal += current.stuffed;
        }
        entropyEnd = current.end;
        if (current.truncated) {
          if (!truncatedEntropy) addWarning(warnings, current.start, `Scan #${scanNumber} entropy data reaches EOF without an EOI marker`);
          truncatedEntropy = true;
          break;
        }
        if (current.code >= 0xd0 && current.code <= 0xd7) {
          const rstOffset = current.markerOffset;
          const rstName = markerName(current.code);
          const rstRec = makeRecord('RST', rstOffset, 2, rstName, hex2(current.code), `${rstName} restart marker`, [
            { name: 'Marker', value: `${hex2(current.code)} (${rstName})` },
            { name: 'Restart #', value: String(restartPositions.length + 1) },
          ], '熵码流重启点：DC 预测器归零');
          rstRec.index = records.length;
          rstRec.scanNumber = scanNumber;
          records.push(rstRec);
          if (!truncatedEntropy) restartPositions.push(payloadLength);
          pos = current.codeOffset + 1;
          current = scanEntropy(bytes, pos);
          continue;
        }
        break;
      }

      const payload = concatBytes(payloadParts, payloadLength);
      const rawOffsets = concatU32(rawOffsetParts, payloadLength);
      const sosFields = sos.fields.concat([
        { name: 'Entropy bytes', value: `${formatDecimal(payloadLength)} B (${stuffedTotal} stuffed 0xFF00)` },
        { name: 'Restart markers', value: String(restartPositions.length) },
      ]);
      const { rec } = addSegmentRecord(code, markerOffset, scanHeaderSize, 'SOS', name, `scan #${scanNumber} · ${sos.components.map((c) => `C${c.id}`).join(' ')}`, `Start of scan #${scanNumber}`, sosFields, '', {
        name: `SOS #${scanNumber} · ${sos.components.map((c) => `C${c.id}`).join(' ')}`,
        methodName: frame ? (SCAN_KINDS[frame.markerCode] || 'SCAN') : 'SCAN',
        meta: `SOS #${scanNumber} · 熵码 ${formatDecimal(payloadLength)} B`,
        entryKind: 'marker',
        sos,
      });

      let disassembly = null;
      const grid = frame ? scanGrid(frame, sos) : null;
      const meta = `C${sos.components.map((c) => c.id).join(' C')} · ${formatDecimal(payloadLength)} B · ${grid ? `${grid.cols}×${grid.rows} MCU` : 'scan'}`;
      const scanEntry = {
        index: entries.length,
        name: `SCAN #${scanNumber} · C${sos.components.map((c) => c.id).join(' C')}`,
        badge: 'SCAN',
        meta,
        kind: 'scan',
        methodName: baseline ? 'BASELINE' : frame?.progressive ? 'PROGRESSIVE' : 'SCAN',
        recordIndex: rec.index,
        fields: sosFields,
        dataOffset: chunks.length ? chunks[0].start : entropyStart,
        dataEnd: entropyEnd,
        payload,
        rawOffsets,
        stuffed: stuffedTotal,
        truncatedEntropy,
        sos,
        scanNumber,
        disassembly: null,
      };
      entries.push(scanEntry);

      if (baseline && !truncatedEntropy) {
        disassembly = disassembleJpegScan(scanEntry, {
          payload,
          rawOffsets,
          restartPositions,
          sos,
          frame,
          dqt,
          dht,
          restartInterval,
        }, options);
        scanEntry.disassembly = disassembly;
        if (Array.isArray(disassembly.warnings)) {
          for (const w of disassembly.warnings) addWarning(warnings, scanEntry.dataOffset, typeof w === 'string' ? w : w.message);
        }
      } else if (truncatedEntropy) {
        addWarning(warnings, entropyStart, `Scan #${scanNumber} 熵码 ${formatDecimal(payloadLength)} B 超过反汇编上限 ${formatDecimal(maxScanBytes)} B；已完整解析标记结构，已跳过逐指令反汇编（可用十六进制查看原始熵码）。`);
        disassembly = { instructions: [], warnings: [], truncated: true, error: null, mcuCount: 0, blockCount: 0, expectedMCUs: grid?.count ?? 0, dcChecksum: 0, usedBits: 0, totalBits: payload.length * 8, grid };
        scanEntry.disassembly = disassembly;
      } else {
        addWarning(warnings, entropyStart, `Scan #${scanNumber} uses progressive/extended coding; only marker headers and raw entropy bytes are disassembled`);
      }

      if (!chunks.length) {
        const empty = makeRecord('SCAN', entropyStart, 0, 'SCAN', 'len=0', 'Empty entropy-coded scan', []);
        empty.index = records.length;
        empty.scanNumber = scanNumber;
        records.push(empty);
      } else {
        for (const chunk of chunks) {
          if (!chunk.size && chunk === chunks[chunks.length - 1]) continue;
          const chunkRec = makeRecord('SCAN', chunk.start, chunk.size, 'SCAN', `scan #${scanNumber} · ${formatDecimal(chunk.size)} B`, `Entropy-coded data — scan #${scanNumber}`, [
            { name: 'Scan', value: `#${scanNumber}` },
            { name: 'Offset', value: hex8(chunk.start) },
            { name: 'Length', value: `${formatDecimal(chunk.size)} B` },
            { name: 'First bytes', value: hexPreview(chunk.bytes, 24, 0, chunk.size) },
          ], 'Huffman 熵编码位流');
          chunkRec.index = records.length;
          chunkRec.scanNumber = scanNumber;
          records.push(chunkRec);
        }
      }

      // Continue marker parsing at the marker that ended the entropy stream.
      if (current.code === null) {
        pos = bytes.length;
        break;
      }
      pos = current.markerOffset;
      continue;
    }

    // Remaining known/unknown markers with length.
    const fields = [{ name: 'Length', value: `${length} B` }];
    if (segment.length) fields.push({ name: 'Bytes', value: hexPreview(segment, 24) });
    let title = `${name} marker segment`;
    if (code === 0xdc && segment.length >= 2) {
      title = `Number of lines: ${be16(segment, 0)}`;
      fields.push({ name: 'Lines', value: String(be16(segment, 0)) });
    }
    if (!MARKER_NAMES[code] && !(code >= 0xe0 && code <= 0xef)) {
      addWarning(warnings, markerOffset, `Unrecognized marker ${hex2(code)}`);
    }
    addSegmentRecord(code, markerOffset, totalSize, markerKind(code), name, `${formatDecimal(segment.length)} B`, title, fields, '', {
      methodName: 'SEGMENT',
    });
  }

  if (eoiOffset === null) {
    addWarning(warnings, bytes.length, 'Missing EOI marker (FF D9)');
  }
  if (pos < bytes.length) {
    const rest = bytes.length - pos;
    addWarning(warnings, pos, `${formatDecimal(rest)} trailing byte${rest === 1 ? '' : 's'} after EOI`);
    const rec = makeRecord('PAD', pos, rest, 'PAD', `len=${rest}`, 'Trailing data', [
      { name: 'Offset', value: hex8(pos) },
      { name: 'Length', value: `${rest} B` },
      { name: 'Bytes', value: hexPreview(bytes, 24, pos, rest) },
    ]);
    rec.index = records.length;
    records.push(rec);
  }

  const oldToNew = new Map();
  const sorted = records.slice().sort((a, b) => a.offset - b.offset);
  for (let i = 0; i < sorted.length; i++) {
    oldToNew.set(sorted[i].index, i);
    sorted[i].index = i;
  }
  records.length = 0;
  for (let i = 0; i < sorted.length; i++) records.push(sorted[i]);
  for (const e of entries) {
    if (e.recordIndex != null && oldToNew.has(e.recordIndex)) e.recordIndex = oldToNew.get(e.recordIndex);
  }

  const scanEntries = entries.filter((e) => e.kind === 'scan');
  const completeScan = scanEntries.find((e) => e.disassembly && !e.disassembly.error && !e.disassembly.truncated);
  const status = warnings.length
    ? { tone: 'warn', icon: '!', title: warnings.length === 1 ? '1 条结构警告' : `${warnings.length} 条结构警告`, detail: '标记流存在不一致或不支持的编码，请查看警告视图。' }
    : completeScan
      ? { tone: 'ok', icon: '✓', title: 'JPEG 标记与基线熵码流校验通过', detail: `${completeScan.disassembly.mcuCount} MCU · ${completeScan.disassembly.blockCount} 块 · DC 校验 ${completeScan.disassembly.dcChecksum}` }
      : { tone: 'ok', icon: '✓', title: 'JPEG 标记流结构完整', detail: `${frame ? `${frame.width}×${frame.height} · ` : ''}${records.length} 条记录` };

  return {
    format: 'jpeg',
    bytes,
    size: bytes.length,
    fileName: options.fileName || '',
    entries,
    records,
    warnings,
    dqt,
    dht,
    frame,
    restartInterval,
    scanNumber,
    eoiOffset,
    status,
    stats: { segments: records.length, scans: scanEntries.length },
  };
}

function concatBytes(parts, length) {
  const out = new Uint8Array(length);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

function concatU32(parts, length) {
  const out = new Uint32Array(length);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}


