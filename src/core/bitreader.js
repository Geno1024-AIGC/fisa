// LSB-first bit reader used by DEFLATE and other bit-packed formats.

export class BitReader {
  constructor(bytes, bitPos = 0) {
    this.bytes = bytes;
    this.bitPos = bitPos;
    this.bitLength = bytes.length * 8;
  }

  remainingBits() {
    return this.bitLength - this.bitPos;
  }

  readBit() {
    if (this.bitPos >= this.bitLength) {
      throw new BitReaderError('Unexpected end of bitstream', this.bitPos);
    }
    const byte = this.bytes[this.bitPos >>> 3];
    const bit = (byte >>> (this.bitPos & 7)) & 1;
    this.bitPos += 1;
    return bit;
  }

  // Reads `count` bits into the low bits of the result (first bit = LSB),
  // matching RFC 1951's "bits are packed starting with the LSB" rule.
  readBits(count) {
    let value = 0;
    for (let i = 0; i < count; i++) {
      value |= this.readBit() << i;
    }
    return value;
  }

  alignToByte() {
    const skipped = (8 - (this.bitPos & 7)) & 7;
    if (this.bitPos + skipped > this.bitLength) {
      throw new BitReaderError('Unexpected end of bitstream while aligning', this.bitPos);
    }
    this.bitPos += skipped;
    return skipped;
  }

  // Huffman codes are packed MSB-first of the canonical code, even though
  // bits inside bytes are packed LSB-first. Reads one bit at a time.
  readSymbol(tree) {
    const start = this.bitPos;
    if (!tree || tree.maxBits === 0 || tree.symbols.length === 0) {
      throw new BitReaderError('Empty Huffman code', start);
    }
    let code = 0;
    let first = 0;
    let index = 0;
    for (let length = 1; length <= tree.maxBits; length++) {
      code |= this.readBit();
      const count = tree.counts[length];
      if (code - count < first) {
        const symbol = tree.symbols[index + (code - first)];
        return { symbol, code, bits: length, start, end: this.bitPos };
      }
      index += count;
      first = (first + count) << 1;
      code <<= 1;
    }
    throw new BitReaderError('Invalid Huffman code', start);
  }
}

export class BitReaderError extends Error {
  constructor(message, bitPos) {
    super(message);
    this.name = 'BitReaderError';
    this.bitPos = bitPos;
  }
}

// Returns the raw bits of [startBit, startBit+length) as a "0101..." string in
// stream order, independent of byte boundaries.
export function bitsOfRange(bytes, startBit, length, maxBits = Infinity) {
  const count = Math.min(length, maxBits);
  let out = '';
  for (let i = 0; i < count; i++) {
    const pos = startBit + i;
    const bit = (bytes[pos >>> 3] >>> (pos & 7)) & 1;
    out += bit ? '1' : '0';
  }
  if (length > count) out += '…';
  return out;
}

export function bitsOfNumber(value, length) {
  return (value >>> 0).toString(2).padStart(length, '0').slice(-length);
}
