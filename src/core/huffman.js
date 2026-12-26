// Canonical Huffman trees for DEFLATE (RFC 1951 §3.2.2).

export class HuffmanTree {
  constructor(lengths, maxBits, label = 'tree') {
    this.label = label;
    this.lengths = Array.from(lengths);
    this.maxBits = maxBits;
    this.counts = new Int32Array(maxBits + 1);
    this.symbols = new Int32Array(lengths.length);
    this.codes = new Array(lengths.length).fill(null);

    let total = 0;
    for (let symbol = 0; symbol < lengths.length; symbol++) {
      const length = lengths[symbol];
      if (!Number.isInteger(length) || length < 0 || length > maxBits) {
        throw new HuffmanError(
          `${label}: code ${symbol} has invalid length ${length} (max ${maxBits})`,
        );
      }
      if (length > 0) {
        this.counts[length] += 1;
        total += 1;
      }
    }

    let left = 1;
    for (let length = 1; length <= maxBits; length++) {
      left <<= 1;
      left -= this.counts[length];
      if (left < 0) {
        throw new HuffmanError(`${label}: code lengths are oversubscribed`);
      }
    }
    this.complete = left === 0;

    const offsets = new Int32Array(maxBits + 1);
    for (let length = 1; length <= maxBits; length++) {
      offsets[length] = offsets[length - 1] + this.counts[length - 1];
    }
    for (let symbol = 0; symbol < lengths.length; symbol++) {
      const length = lengths[symbol];
      if (length > 0) {
        this.symbols[offsets[length]++] = symbol;
      }
    }

    const nextCode = new Int32Array(maxBits + 1);
    let code = 0;
    for (let length = 1; length <= maxBits; length++) {
      code = (code + this.counts[length - 1]) << 1;
      nextCode[length] = code;
    }
    for (let symbol = 0; symbol < lengths.length; symbol++) {
      const length = lengths[symbol];
      if (length > 0) {
        const value = nextCode[length]++;
        this.codes[symbol] = { bits: length, code: value };
      }
    }

    if (total === 0) this.maxBits = 0;
  }

  codeFor(symbol) {
    return this.codes[symbol] ?? null;
  }
}

export class HuffmanError extends Error {
  constructor(message) {
    super(message);
    this.name = 'HuffmanError';
  }
}

// RFC 1951 §3.2.6 code-length alphabet order.
export const CODE_LENGTH_ORDER = new Uint8Array([
  16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
]);

export function fixedLiteralLengthTree() {
  const lengths = new Uint8Array(288);
  lengths.fill(8, 0, 144);
  lengths.fill(9, 144, 256);
  lengths.fill(7, 256, 280);
  lengths.fill(8, 280, 288);
  return new HuffmanTree(lengths, 9, 'fixed literal/length');
}

export function fixedDistanceTree() {
  const lengths = new Uint8Array(32).fill(5);
  return new HuffmanTree(lengths, 5, 'fixed distance');
}
