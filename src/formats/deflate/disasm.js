// RFC 1951 DEFLATE disassembler.
//
// The output is a flat list of "instructions" (block headers, dynamic Huffman
// table setup, literals, LZ77 matches and end-of-block markers). We also
// reconstruct the compressed output so the caller can verify CRC-32 and sizes
// and show context for each literal/match.

import { BitReader, bitsOfNumber } from '../../core/bitreader.js';
import { crc32 } from '../../core/crc32.js';
import {
  CODE_LENGTH_ORDER,
  HuffmanError,
  HuffmanTree,
  fixedDistanceTree,
  fixedLiteralLengthTree,
} from '../../core/huffman.js';
import {
  asciiPreview,
  charLiteral,
  formatHex,
  hex2,
  hex8,
  quoteText,
} from '../../core/bytes.js';

export const LENGTH_BASE = [
  3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99,
  115, 131, 163, 195, 227, 258,
];
export const LENGTH_EXTRA = [
  0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
export const DIST_BASE = [
  1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025,
  1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
export const DIST_EXTRA = [
  0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11,
  12, 12, 13, 13,
];

export const BLOCK_TYPES = {
  0: 'STORED',
  1: 'FIXED',
  2: 'DYNAMIC',
  3: 'RESERVED',
};

export class DeflateStreamError extends Error {
  constructor(message, bitPos) {
    super(message);
    this.name = 'DeflateStreamError';
    this.bitPos = bitPos;
  }
}

class StopLimit extends Error {}

let fixedLitLen = null;
let fixedDist = null;

function getFixedTrees() {
  if (!fixedLitLen) {
    fixedLitLen = fixedLiteralLengthTree();
    fixedDist = fixedDistanceTree();
  }
  return { litLen: fixedLitLen, dist: fixedDist };
}

function codeString(dec) {
  return `${dec.code.toString(2).padStart(dec.bits, '0')} (${dec.bits} bits)`;
}

function outputAddr(offset) {
  return `0x${formatHex(offset, 4)}`;
}

function bytesPreview(bytes, start, length, max = 16) {
  const end = Math.min(bytes.length, start + length);
  const hex = [];
  let ascii = '';
  for (let i = start; i < end && i < start + max; i++) {
    hex.push(formatHex(bytes[i], 2));
    const c = bytes[i];
    ascii += c >= 0x20 && c <= 0x7e ? String.fromCharCode(c) : '.';
  }
  let out = hex.join(' ');
  if (start + length > end || length > max) out += ' …';
  if (ascii) out += `  |${ascii}|`;
  return out;
}

/**
 * Disassemble a raw DEFLATE stream (RFC 1951, no zlib/gzip wrapper).
 *
 * @param {Uint8Array} bytes
 * @param {object} [options]
 * @param {number} [options.maxInstructions] stop after this many rows
 * @param {number} [options.maxOutput] reconstructed-output limit in bytes
 */
export function disassembleDeflate(bytes, options = {}) {
  const maxInstructions = options.maxInstructions ?? Infinity;
  const maxOutput = options.maxOutput ?? 64 * 1024 * 1024;

  const reader = new BitReader(bytes, 0);
  const instructions = [];
  const blocks = [];
  let nextId = 0;
  let out = new Uint8Array(Math.min(Math.max(256, bytes.length * 4), 65536, maxOutput));
  let outLen = 0;
  let finalSeen = false;
  let truncated = false;
  let error = null;
  let currentBlock = null;

  function emit(row) {
    if (instructions.length >= maxInstructions) throw new StopLimit();
    const full = {
      id: nextId++,
      blockIndex: currentBlock ? currentBlock.index : null,
      bitLength: 0,
      detail: [],
      ...row,
    };
    full.byteStart = full.bitOffset >>> 3;
    full.byteEnd = Math.ceil((full.bitOffset + full.bitLength) / 8);
    instructions.push(full);
    return full;
  }

  function ensureOutput(extra, atBit) {
    const needed = outLen + extra;
    if (needed > maxOutput) {
      throw new DeflateStreamError(
        `Reconstructed output exceeds the ${maxOutput.toLocaleString('en-US')} byte limit`,
        atBit,
      );
    }
    if (needed <= out.length) return;
    let capacity = out.length || 256;
    while (capacity < needed) {
      capacity = Math.min(maxOutput, Math.max(capacity * 2, needed));
    }
    const next = new Uint8Array(capacity);
    next.set(out.subarray(0, outLen));
    out = next;
  }

  function readHuffman(tree, atBit) {
    try {
      return reader.readSymbol(tree);
    } catch (e) {
      if (e && typeof e.bitPos === 'number') {
        throw new DeflateStreamError(e.message, e.bitPos);
      }
      throw new DeflateStreamError(e.message, atBit);
    }
  }

  function buildTree(lengths, maxBits, label, atBit) {
    try {
      return new HuffmanTree(lengths, maxBits, label);
    } catch (e) {
      const message = e instanceof HuffmanError ? e.message : String(e);
      throw new DeflateStreamError(message, atBit);
    }
  }

  function startBlock(final, type, typeCode) {
    const index = blocks.length;
    const block = {
      index,
      type: BLOCK_TYPES[typeCode] ?? 'UNKNOWN',
      typeCode,
      final: final === 1,
      startBit: reader.bitPos - 3,
      endBit: null,
      outputStart: outLen,
      outputEnd: null,
      instructions: 0,
      literals: 0,
      matches: 0,
      storedBytes: 0,
    };
    blocks.push(block);
    currentBlock = block;
    emit({
      kind: 'block',
      mnemonic: 'BLOCK',
      operands: `final=${final} type=${block.type}`,
      comment: `block #${index}`,
      bitOffset: block.startBit,
      bitLength: 3,
      summary: `Begin ${block.final ? 'final' : 'non-final'} ${block.type} block`,
      detail: [
        { label: 'BFINAL', value: `${final} (1 bit)` },
        { label: 'BTYPE', value: `${type}${type === 2 ? '10₂' : type === 1 ? '01₂' : type === 0 ? '00₂' : '11₂'} → ${block.type} (2 bits)` },
      ],
    });
    return block;
  }

  function finishBlock(block) {
    block.endBit = reader.bitPos;
    block.outputEnd = outLen;
    block.instructions = instructions.filter((row) => row.blockIndex === block.index).length;
    currentBlock = null;
  }

  function decodeStoredBlock(block) {
    const padStart = reader.bitPos;
    const padding = reader.alignToByte();
    if (padding > 0) {
      emit({
        kind: 'setup',
        mnemonic: 'ALIGN',
        operands: `padding=${padding} bit${padding === 1 ? '' : 's'}`,
        comment: 'skip to byte boundary',
        bitOffset: padStart,
        bitLength: padding,
        summary: 'Stored blocks begin on a byte boundary',
        detail: [{ label: 'Padding bits', value: `${padding} (ignored)` }],
      });
    }

    const headerStart = reader.bitPos;
    let len;
    let nlen;
    try {
      len = reader.readBits(16);
      nlen = reader.readBits(16);
    } catch (e) {
      throw new DeflateStreamError('Truncated stored block header', headerStart);
    }
    if ((len ^ 0xffff) !== nlen) {
      throw new DeflateStreamError(
        `Stored block LEN/NLEN mismatch: LEN=0x${formatHex(len, 4)} NLEN=0x${formatHex(nlen, 4)}`,
        headerStart + 16,
      );
    }
    emit({
      kind: 'stored',
      mnemonic: 'STORED.LEN',
      operands: `len=${len} nlen=0x${formatHex(nlen, 4)}`,
      comment: len === 0 ? 'empty stored block' : `${len} raw byte${len === 1 ? '' : 's'} follow`,
      bitOffset: headerStart,
      bitLength: 32,
      summary: 'Length of an uncompressed stored block',
      detail: [
        { label: 'LEN', value: `${len} (0x${formatHex(len, 4)})` },
        { label: 'NLEN', value: `0x${formatHex(nlen, 4)} (one’s complement of LEN)` },
      ],
    });

    const dataStart = reader.bitPos;
    const byteStart = dataStart >>> 3;
    if (byteStart + len > bytes.length) {
      throw new DeflateStreamError(
        `Stored block needs ${len} bytes but only ${bytes.length - byteStart} remain`,
        dataStart,
      );
    }
    ensureOutput(len, dataStart);
    const outStart = outLen;
    out.set(bytes.subarray(byteStart, byteStart + len), outLen);
    outLen += len;
    reader.bitPos += len * 8;
    emit({
      kind: 'stored',
      mnemonic: 'STORED.DATA',
      operands: `len=${len}`,
      comment: `out=${outputAddr(outStart)} ${quoteText(asciiPreview(bytes, 20, byteStart, len), 24)}`,
      bitOffset: dataStart,
      bitLength: len * 8,
      outputOffset: outStart,
      outputLength: len,
      summary: 'Raw uncompressed bytes copied to the output',
      detail: [
        { label: 'Length', value: `${len} bytes` },
        { label: 'Output offset', value: outputAddr(outStart) },
        { label: 'Bytes', value: len ? bytesPreview(bytes, byteStart, len, 24) : '(empty)' },
      ],
    });
    block.storedBytes = len;
  }

  function decodeDynamicBlock(block) {
    const paramsStart = reader.bitPos;
    let hlitRaw;
    let hdistRaw;
    let hclenRaw;
    try {
      hlitRaw = reader.readBits(5);
      hdistRaw = reader.readBits(5);
      hclenRaw = reader.readBits(4);
    } catch {
      throw new DeflateStreamError('Truncated dynamic block header', paramsStart);
    }
    const hlit = hlitRaw + 257;
    const hdist = hdistRaw + 1;
    const hclen = hclenRaw + 4;
    if (hlit > 286) {
      throw new DeflateStreamError(`HLIT+257=${hlit} exceeds the maximum of 286`, paramsStart);
    }
    if (hdist > 32) {
      throw new DeflateStreamError(`HDIST+1=${hdist} exceeds the maximum of 32`, paramsStart);
    }
    emit({
      kind: 'setup',
      mnemonic: 'DYN.PARAMS',
      operands: `hlit=${hlit} hdist=${hdist} hclen=${hclen}`,
      comment: 'dynamic Huffman tables',
      bitOffset: paramsStart,
      bitLength: 14,
      summary: 'Declares the sizes of the three Huffman tables that follow',
      detail: [
        { label: 'HLIT', value: `${hlitRaw} + 257 = ${hlit} literal/length codes` },
        { label: 'HDIST', value: `${hdistRaw} + 1 = ${hdist} distance codes` },
        { label: 'HCLEN', value: `${hclenRaw} + 4 = ${hclen} code-length codes` },
      ],
    });

    const clLengths = new Array(19).fill(0);
    for (let i = 0; i < hclen; i++) {
      const start = reader.bitPos;
      let value;
      try {
        value = reader.readBits(3);
      } catch {
        throw new DeflateStreamError('Truncated code-length alphabet', start);
      }
      const symbol = CODE_LENGTH_ORDER[i];
      clLengths[symbol] = value;
      emit({
        kind: 'setup',
        mnemonic: 'CL.LEN',
        operands: `code[${symbol}]=${value}`,
        comment: 'code-length alphabet',
        bitOffset: start,
        bitLength: 3,
        summary: 'Code length of one symbol in the code-length Huffman alphabet',
        detail: [
          { label: 'Code-length symbol', value: `${symbol}` },
          { label: 'Code length', value: `${value} bits` },
          { label: 'Order index', value: `${i} of ${hclen}` },
        ],
      });
    }

    const clTree = buildTree(clLengths, 7, 'code-length alphabet', paramsStart);
    if (clTree.symbols.length === 0) {
      throw new DeflateStreamError('Code-length alphabet has no codes', paramsStart);
    }

    const total = hlit + hdist;
    const lengths = [];
    while (lengths.length < total) {
      const symStart = reader.bitPos;
      const dec = readHuffman(clTree, symStart);
      const symbol = dec.symbol;
      if (symbol <= 15) {
        lengths.push(symbol);
        emit({
          kind: 'setup',
          mnemonic: 'CL.SYM',
          operands: `len=${symbol}`,
          comment: `length[${lengths.length - 1}] = ${symbol}`,
          bitOffset: symStart,
          bitLength: dec.bits,
          huffman: dec,
          summary: 'A literal code length value (0–15)',
          detail: [
            { label: 'Huffman code', value: codeString(dec) },
            { label: 'Code length value', value: `${symbol} bits` },
            { label: 'Assigned index', value: `${lengths.length - 1}` },
          ],
        });
      } else if (symbol === 16) {
        if (lengths.length === 0) {
          throw new DeflateStreamError('Repeat code 16 appears before any code length', symStart);
        }
        let extra;
        try {
          extra = reader.readBits(2);
        } catch {
          throw new DeflateStreamError('Truncated repeat count for code 16', symStart);
        }
        const repeat = extra + 3;
        const previous = lengths[lengths.length - 1];
        if (lengths.length + repeat > total) {
          throw new DeflateStreamError('Code-length repeat overflows the table', symStart);
        }
        const firstIndex = lengths.length;
        for (let i = 0; i < repeat; i++) lengths.push(previous);
        emit({
          kind: 'setup',
          mnemonic: 'CL.SYM',
          operands: `sym=16 repeat=${repeat}`,
          comment: `repeat length ${previous} × ${repeat}`,
          bitOffset: symStart,
          bitLength: dec.bits + 2,
          huffman: dec,
          summary: 'Repeat the previous code length 3–6 times',
          detail: [
            { label: 'Huffman code', value: codeString(dec) },
            { label: 'Extra bits', value: `${bitsOfNumber(extra, 2)}₂ = ${extra}` },
            { label: 'Repeat count', value: `${extra} + 3 = ${repeat}` },
            { label: 'Repeated length', value: `${previous}` },
            { label: 'Indices', value: `${firstIndex}..${lengths.length - 1}` },
          ],
        });
      } else if (symbol === 17) {
        let extra;
        try {
          extra = reader.readBits(3);
        } catch {
          throw new DeflateStreamError('Truncated repeat count for code 17', symStart);
        }
        const repeat = extra + 3;
        if (lengths.length + repeat > total) {
          throw new DeflateStreamError('Zero-length repeat overflows the table', symStart);
        }
        const firstIndex = lengths.length;
        for (let i = 0; i < repeat; i++) lengths.push(0);
        emit({
          kind: 'setup',
          mnemonic: 'CL.SYM',
          operands: `sym=17 zeros=${repeat}`,
          comment: `zero × ${repeat}`,
          bitOffset: symStart,
          bitLength: dec.bits + 3,
          huffman: dec,
          summary: 'Emit 3–10 zero code lengths',
          detail: [
            { label: 'Huffman code', value: codeString(dec) },
            { label: 'Extra bits', value: `${bitsOfNumber(extra, 3)}₂ = ${extra}` },
            { label: 'Zero count', value: `${extra} + 3 = ${repeat}` },
            { label: 'Indices', value: `${firstIndex}..${lengths.length - 1}` },
          ],
        });
      } else if (symbol === 18) {
        let extra;
        try {
          extra = reader.readBits(7);
        } catch {
          throw new DeflateStreamError('Truncated repeat count for code 18', symStart);
        }
        const repeat = extra + 11;
        if (lengths.length + repeat > total) {
          throw new DeflateStreamError('Zero-length repeat overflows the table', symStart);
        }
        const firstIndex = lengths.length;
        for (let i = 0; i < repeat; i++) lengths.push(0);
        emit({
          kind: 'setup',
          mnemonic: 'CL.SYM',
          operands: `sym=18 zeros=${repeat}`,
          comment: `zero × ${repeat}`,
          bitOffset: symStart,
          bitLength: dec.bits + 7,
          huffman: dec,
          summary: 'Emit 11–138 zero code lengths',
          detail: [
            { label: 'Huffman code', value: codeString(dec) },
            { label: 'Extra bits', value: `${bitsOfNumber(extra, 7)}₂ = ${extra}` },
            { label: 'Zero count', value: `${extra} + 11 = ${repeat}` },
            { label: 'Indices', value: `${firstIndex}..${lengths.length - 1}` },
          ],
        });
      } else {
        throw new DeflateStreamError(`Invalid code-length symbol ${symbol}`, symStart);
      }
    }

    const litLengths = lengths.slice(0, hlit);
    const distLengths = lengths.slice(hlit);
    if (litLengths[256] === 0) {
      throw new DeflateStreamError('Literal/length table has no end-of-block code (256)', paramsStart);
    }
    const litTree = buildTree(litLengths, 15, 'literal/length', paramsStart);
    const distTree = buildTree(distLengths, 15, 'distance', paramsStart);
    if (distTree.symbols.length === 0) {
      // RFC allows a distance tree with no codes only if no matches occur.
      distTree.maxBits = 0;
    }

    emit({
      kind: 'table',
      mnemonic: 'DYN.TABLE',
      operands: `litlen=${hlit} dist=${hdist}`,
      comment: 'Huffman tables constructed',
      bitOffset: reader.bitPos,
      bitLength: 0,
      summary: 'Synthetic directive: the decoded canonical Huffman tables used below',
      detail: [
        { label: 'Literal/length codes', value: `${hlit} (${litTree.symbols.length} with non-zero length)` },
        { label: 'Distance codes', value: `${hdist} (${distTree.symbols.length} with non-zero length)` },
        { label: 'Literal/length complete', value: litTree.complete ? 'yes' : 'no (incomplete allowed by decoder)' },
        { label: 'Distance complete', value: distTree.complete ? 'yes' : 'no' },
      ],
      litlenTree: litTree,
      distTree,
    });

    block.trees = { litlen: litTree, dist: distTree };
    decodeCompressedData(block, litTree, distTree);
  }

  function decodeCompressedData(block, litTree, distTree) {
    for (;;) {
      const symStart = reader.bitPos;
      const dec = readHuffman(litTree, symStart);
      const symbol = dec.symbol;
      if (symbol <= 255) {
        const outStart = outLen;
        ensureOutput(1, symStart);
        out[outLen++] = symbol;
        block.literals += 1;
        emit({
          kind: 'literal',
          mnemonic: 'LIT',
          operands: `0x${formatHex(symbol, 2)}`,
          comment: `out=${outputAddr(outStart)} ${charLiteral(symbol)}`,
          bitOffset: symStart,
          bitLength: dec.bits,
          huffman: dec,
          outputOffset: outStart,
          outputLength: 1,
          summary: `Literal byte 0x${formatHex(symbol, 2)} (${charLiteral(symbol)}) appended to the output`,
          detail: [
            { label: 'Huffman code', value: codeString(dec) },
            { label: 'Symbol', value: `${symbol} (0x${formatHex(symbol, 2)}) ${charLiteral(symbol)}` },
            { label: 'Output offset', value: `${outputAddr(outStart)} (+1 byte)` },
          ],
        });
        continue;
      }
      if (symbol === 256) {
        emit({
          kind: 'end',
          mnemonic: 'ENDBLOCK',
          operands: 'sym=256',
          comment: `out=${outputAddr(outLen)}`,
          bitOffset: symStart,
          bitLength: dec.bits,
          huffman: dec,
          summary: 'End of the compressed block (symbol 256)',
          detail: [
            { label: 'Huffman code', value: codeString(dec) },
            { label: 'Output offset', value: outputAddr(outLen) },
            { label: 'Block final', value: block.final ? 'yes' : 'no' },
          ],
        });
        return;
      }
      if (symbol > 285) {
        throw new DeflateStreamError(`Invalid literal/length symbol ${symbol}`, symStart);
      }

      const lengthIndex = symbol - 257;
      const lengthBase = LENGTH_BASE[lengthIndex];
      const lengthExtraCount = LENGTH_EXTRA[lengthIndex];
      let lengthExtra = 0;
      if (lengthExtraCount > 0) {
        try {
          lengthExtra = reader.readBits(lengthExtraCount);
        } catch {
          throw new DeflateStreamError('Truncated length extra bits', reader.bitPos);
        }
      }
      const length = lengthBase + lengthExtra;

      const distStart = reader.bitPos;
      const distDec = readHuffman(distTree, distStart);
      if (distDec.symbol > 29) {
        throw new DeflateStreamError(`Invalid distance symbol ${distDec.symbol}`, distStart);
      }
      const distBase = DIST_BASE[distDec.symbol];
      const distExtraCount = DIST_EXTRA[distDec.symbol];
      let distExtra = 0;
      if (distExtraCount > 0) {
        try {
          distExtra = reader.readBits(distExtraCount);
        } catch {
          throw new DeflateStreamError('Truncated distance extra bits', distStart);
        }
      }
      const distance = distBase + distExtra;
      if (distance > outLen) {
        throw new DeflateStreamError(
          `Match distance ${distance} exceeds the ${outLen} byte(s) already output`,
          distStart,
        );
      }

      const outStart = outLen;
      const sourceStart = outStart - distance;
      const sourcePreview = bytesPreview(out, Math.max(0, sourceStart), Math.min(distance, 16), 16);
      ensureOutput(length, symStart);
      for (let i = 0; i < length; i++) {
        out[outLen] = out[outLen - distance];
        outLen += 1;
      }
      const outputPreview = bytesPreview(out, outStart, length, 16);
      block.matches += 1;

      emit({
        kind: 'match',
        mnemonic: 'MATCH',
        operands: `len=${length} dist=${distance}`,
        comment: `out=${outputAddr(outStart)} <- -${distance} × ${length}`,
        bitOffset: symStart,
        bitLength: reader.bitPos - symStart,
        huffman: dec,
        outputOffset: outStart,
        outputLength: length,
        distance,
        summary: `Copy ${length} byte(s) from ${distance} byte(s) back in the output (LZ77)`,
        detail: [
          { label: 'Huffman code', value: codeString(dec) },
          { label: 'Length symbol', value: `${symbol} → base ${lengthBase} + extra ${lengthExtraCount ? `${lengthExtra} (${lengthExtraCount} bits)` : '0'} = ${length}` },
          { label: 'Distance symbol', value: `${distDec.symbol} → base ${distBase} + extra ${distExtraCount ? `${distExtra} (${distExtraCount} bits)` : '0'} = ${distance}` },
          { label: 'Distance code', value: codeString(distDec) },
          { label: 'Output offset', value: `${outputAddr(outStart)} .. ${outputAddr(outStart + length)}` },
          { label: 'Copy source', value: `${outputAddr(sourceStart)} (${distance} back)` },
          { label: 'Source bytes', value: sourcePreview || '(empty)' },
          { label: 'Output bytes', value: outputPreview },
        ],
      });
    }
  }

  let block = null;
  let loopGuard = 0;
  try {
    while (!finalSeen) {
      loopGuard += 1;
      if (loopGuard > 10_000_000) {
        throw new DeflateStreamError('Too many blocks', reader.bitPos);
      }
      const headerStart = reader.bitPos;
      let final;
      let type;
      try {
        final = reader.readBit();
        type = reader.readBits(2);
      } catch {
        throw new DeflateStreamError('Unexpected end of stream while reading block header', headerStart);
      }
      if (type === 3) {
        throw new DeflateStreamError('Reserved block type (BTYPE=11)', headerStart);
      }
      block = startBlock(final, type, type);
      if (type === 0) {
        decodeStoredBlock(block);
      } else if (type === 1) {
        const trees = getFixedTrees();
        block.trees = { litlen: trees.litLen, dist: trees.dist };
        decodeCompressedData(block, trees.litLen, trees.dist);
      } else {
        decodeDynamicBlock(block);
      }
      finishBlock(block);
      finalSeen = final === 1;
    }
  } catch (e) {
    if (e instanceof StopLimit) {
      truncated = true;
    } else {
      const bitOffset = typeof e.bitPos === 'number' ? e.bitPos : reader.bitPos;
      const message = e && e.message ? e.message : String(e);
      error = { message, bitOffset };
      if (currentBlock) {
        currentBlock.endBit = reader.bitPos;
        currentBlock.outputEnd = outLen;
      }
      try {
        emit({
          kind: 'error',
          mnemonic: 'ERROR',
          operands: '',
          comment: message,
          bitOffset,
          bitLength: 0,
          summary: `Decoder stopped: ${message}`,
          detail: [
            { label: 'Error', value: message },
            { label: 'Bit offset', value: `${bitOffset} (0x${formatHex(bitOffset, 6)})` },
          ],
        });
      } catch {
        // The instruction cap may already be reached; keep the original error.
      }
    }
    currentBlock = null;
  }

  const remainingBits = reader.bitLength - reader.bitPos;
  let paddingBits = 0;
  let leftoverBytes = 0;
  if (finalSeen && !error && !truncated) {
    paddingBits = (8 - (reader.bitPos & 7)) & 7;
    const afterPadded = reader.bitPos + paddingBits;
    leftoverBytes = Math.max(0, (reader.bitLength - afterPadded) >>> 3);
  }

  const complete = finalSeen && !error && !truncated;
  const output = out.subarray(0, outLen);
  return {
    bytes,
    instructions,
    blocks,
    output,
    outputSize: outLen,
    crc32: complete ? crc32(output) : null,
    complete,
    finalSeen,
    truncated,
    error,
    bitsConsumed: reader.bitPos,
    streamBits: reader.bitLength,
    remainingBits,
    paddingBits,
    leftoverBytes,
    fixedTree: getFixedTrees(),
    dynamic: instructions.some((row) => row.kind === 'table'),
    literalCount: instructions.filter((row) => row.kind === 'literal').length,
    matchCount: instructions.filter((row) => row.kind === 'match').length,
    stored: instructions.some((row) => row.mnemonic === 'STORED.DATA'),
  };
}

export function disassemblyToText(result, name = 'stream') {
  const lines = [];
  lines.push(`; fisa DEFLATE disassembly — ${name}`);
  lines.push(`; ${result.bytes.length} compressed bytes, ${result.outputSize} output bytes`);
  if (result.complete) {
    lines.push(`; CRC-32 0x${formatHex(result.crc32, 8)}, output verified by reconstruction`);
  } else if (result.error) {
    lines.push(`; ERROR at bit ${result.error.bitOffset}: ${result.error.message}`);
  }
  lines.push('');
  for (const row of result.instructions) {
    const addr = `${formatHex(row.bitOffset >>> 3, 6)}.${row.bitOffset & 7}`;
    const bits = String(row.bitLength).padStart(3, ' ');
    const mnem = row.mnemonic.padEnd(11, ' ');
    const ops = (row.operands || '').padEnd(28, ' ');
    lines.push(`${addr}  ${bits}  ${mnem} ${ops} ; ${row.comment || ''}`.trimEnd());
  }
  return `${lines.join('\n')}\n`;
}

export { hex2, hex8 };
