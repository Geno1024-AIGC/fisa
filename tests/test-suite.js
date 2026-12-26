export async function runTestSuite() {
  const { FIXTURES } = await import('./fixtures.js');
  const { disassembleDeflate, disassemblyToText } = await import('../src/formats/deflate/disasm.js');
  const { parseZip, ZipFormatError } = await import('../src/formats/zip/parser.js');
  const { crc32 } = await import('../src/core/crc32.js');
  const { BitReader } = await import('../src/core/bitreader.js');
  const { fixedDistanceTree, fixedLiteralLengthTree } = await import('../src/core/huffman.js');
  const { base64ToBytes, decodeCp437, encodeUtf8, formatFiletime, formatHex, quoteText, u64, u64Big } = await import('../src/core/bytes.js');
  const { decodeExtra, parseExtraFields } = await import('../src/formats/zip/extras.js');
  const { jpegDisassemblyToText, looksLikeJpeg, parseJpeg, JpegFormatError } = await import('../src/formats/jpeg/parser.js');

  const results = [];

  const assert = (condition, message) => {
    if (!condition) throw new Error(message || 'assertion failed');
  };
  const assertEqual = (actual, expected, message) => {
    if (actual !== expected) {
      throw new Error(`${message || 'value mismatch'}: expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`);
    }
  };
  const assertBytes = (actual, expected, message) => {
    if (actual.length !== expected.length) {
      throw new Error(`${message || 'bytes mismatch'}: length ${actual.length} !== ${expected.length}`);
    }
    for (let i = 0; i < actual.length; i++) {
      if (actual[i] !== expected[i]) {
        throw new Error(`${message || 'bytes mismatch'}: byte ${i} is ${actual[i]}, expected ${expected[i]}`);
      }
    }
  };

  const addTest = (name, fn) => results.push({ name, fn });

  addTest('CRC-32 standard check value', () => {
    assertEqual(crc32(encodeUtf8('123456789')), 0xcbf43926);
  });

  addTest('CP437 table has 128 high characters and decodes names', () => {
    assertEqual(decodeCp437(new Uint8Array([0x80, 0x41, 0xff])), 'ÇA\u00a0');
  });

  addTest('byte text helpers escape control characters', () => {
    assertEqual(quoteText('a"b\n'), '"a\\"b\\n"');
    assertEqual(formatHex(0xab, 4), '00AB');
  });

  addTest('u64Big and formatFiletime handle values beyond safe integers', () => {
    const filetime = 133485408000000000n;
    const bytes = new Uint8Array(8);
    for (let i = 0; i < 8; i++) bytes[i] = Number((filetime >> BigInt(i * 8)) & 0xffn);
    assertEqual(u64Big(bytes, 0).toString(), filetime.toString());
    let threw = false;
    try {
      u64(bytes, 0);
    } catch (e) {
      threw = e instanceof RangeError;
    }
    assert(threw, 'safe-number reader should reject values beyond 2^53');
    assertEqual(formatFiletime(filetime), '2024-01-01 00:00:00 UTC');
    assertEqual(formatFiletime(0xffffffffffffffffn), '+060056-05-28 05:36:10 UTC');
    assert(formatFiletime(10n ** 30n).includes('0x'), 'out-of-range FILETIME stays displayable');
  });

  addTest('NTFS timestamp extra field accepts full 64-bit FILETIME values', () => {
    const filetime = 134427708000000000n; // 2026-12-26 15:00:00 UTC
    const payload = new Uint8Array(4 + 4 + 24);
    const view = new DataView(payload.buffer);
    view.setUint16(4, 0x0001, true);
    view.setUint16(6, 24, true);
    const writeU64 = (offset, value) => {
      for (let i = 0; i < 8; i++) payload[offset + i] = Number((value >> BigInt(i * 8)) & 0xffn);
    };
    writeU64(8, filetime);
    writeU64(16, filetime);
    writeU64(24, filetime);
    const decoded = decodeExtra(0x000a, payload);
    assertEqual(decoded.parseError, undefined, decoded.parseError);
    assertEqual(decoded.fields.find((f) => f.name === 'Modification time').value, '2026-12-26 15:00:00 UTC');

    const field = new Uint8Array(4 + payload.length);
    const fieldView = new DataView(field.buffer);
    fieldView.setUint16(0, 0x000a, true);
    fieldView.setUint16(2, payload.length, true);
    field.set(payload, 4);
    const parsed = parseExtraFields(field, 0, field.length);
    assertEqual(parsed.fields.length, 1);
    assertEqual(parsed.warnings.length, 0, parsed.warnings.map((w) => w.message).join(' | '));
    assertEqual(parsed.fields[0].parseError, null);
    assertEqual(parsed.fields[0].fields.find((f) => f.name === 'Access time').value, '2026-12-26 15:00:00 UTC');
  });

  addTest('BitReader reads LSB-first fields across bytes', () => {
    const reader = new BitReader(new Uint8Array([0b10110101, 0b00000011]));
    assertEqual(reader.readBits(3), 5);
    assertEqual(reader.readBits(5), 22);
    assertEqual(reader.readBits(4), 3);
    assertEqual(reader.remainingBits(), 4);
  });

  addTest('fixed Huffman trees produce canonical codes', () => {
    const lit = fixedLiteralLengthTree();
    assertEqual(lit.lengths[0], 8);
    assertEqual(lit.lengths[256], 7);
    assertEqual(lit.codes[0].code, 0x30);
    assertEqual(lit.codes[65].code, 0x71);
    assertEqual(lit.codes[65].bits, 8);
    const dist = fixedDistanceTree();
    assertEqual(dist.codes[0].code, 0);
    assertEqual(dist.codes[0].bits, 5);
    assertEqual(dist.codes[29].code, 29);
  });

  for (const vector of FIXTURES.deflateVectors) {
    addTest(`DEFLATE vector "${vector.name}" round-trips through the disassembler`, () => {
      const raw = new Uint8Array(vector.raw);
      const result = disassembleDeflate(raw);
      assertEqual(result.error, null, `error: ${result.error ? result.error.message : ''}`);
      assert(result.complete, 'stream should be complete');
      assert(result.finalSeen, 'final block should be seen');
      assertBytes(result.output, vector.output, 'decompressed output');
      assertEqual(result.outputSize, vector.length);
      assertEqual(result.crc32, vector.crc32);
      assert(result.instructions.length > 0);
      result.instructions.forEach((row, index) => assertEqual(row.id, index));
      assert(result.instructions.some((row) => row.mnemonic === 'ENDBLOCK' || row.mnemonic === 'STORED.DATA'));
      const text = disassemblyToText(result, vector.name);
      assert(text.includes('fisa DEFLATE disassembly'));
      if (vector.name === 'stored') assert(result.stored);
      if (vector.name === 'fixed') assertEqual(result.blocks[0].type, 'FIXED');
      if (vector.name === 'dynamic') {
        assert(result.blocks.some((b) => b.type === 'DYNAMIC'));
        assert(result.instructions.some((row) => row.kind === 'table'));
      }
      if (vector.name === 'dynamic-small') {
        assert(result.blocks.some((b) => b.type === 'DYNAMIC' || b.type === 'FIXED'));
      }
      if (vector.name === 'multi-block') assert(result.blocks.length >= 2);
    });
  }

  addTest('DEFLATE disassembly reports reserved block type as an error', () => {
    const result = disassembleDeflate(new Uint8Array([0b00000111]));
    assert(!result.complete);
    assert(result.error);
    assert(result.instructions.some((row) => row.kind === 'error'));
    assertEqual(result.finalSeen, false);
  });

  addTest('DEFLATE disassembly stops cleanly at maxInstructions', () => {
    const raw = new Uint8Array(FIXTURES.deflateVectors.find((v) => v.name === 'dynamic').raw);
    const result = disassembleDeflate(raw, { maxInstructions: 5 });
    assert(result.truncated);
    assertEqual(result.complete, false);
    assertEqual(result.error, null);
    assertEqual(result.instructions.length, 5);
  });

  addTest('DEFLATE disassembly enforces maxOutput', () => {
    const raw = new Uint8Array(FIXTURES.deflateVectors.find((v) => v.name === 'dynamic').raw);
    const result = disassembleDeflate(raw, { maxOutput: 16 });
    assert(result.error);
    assert(result.error.message.includes('limit'));
  });

  addTest('DEFLATE disassembly catches truncated streams', () => {
    const raw = new Uint8Array(FIXTURES.deflateVectors.find((v) => v.name === 'dynamic').raw).subarray(0, 10);
    const result = disassembleDeflate(raw);
    assert(!result.complete);
    assert(result.error);
  });

  addTest('parseZip parses the demo archive and all extra fields', () => {
    const archive = parseZip(base64ToBytes(FIXTURES.zipFixtures.demo.base64));
    assertEqual(archive.entries.length, 4);
    assertEqual(archive.warnings.length, 0, `warnings: ${archive.warnings.map((w) => w.message).join(' | ')}`);
    const names = archive.entries.map((e) => e.name);
    assertEqual(names.join(','), 'lorem.txt,hello.txt,manifest.json,说明.txt');
    const lorem = archive.entries[0];
    assertEqual(lorem.method, 8);
    assertEqual(lorem.flagInfo.active.length, 0);
    const ts = lorem.extraLfh.find((f) => f.id === 0x5455);
    assert(ts, 'extended timestamp extra field should exist');
    assertEqual(ts.values.mtime, 1798286400);
    const unicodeEntry = archive.entries[3];
    assert(unicodeEntry.flags & 0x800, 'UTF-8 flag should be set');
    assertEqual(unicodeEntry.name, '说明.txt');
    assertEqual(archive.archiveComment, 'fisa demo archive — generated by scripts/gen_samples.py');
    assertEqual(archive.stats.entries, 4);
    assertEqual(archive.records[0].offset, 0);
    const last = archive.records[archive.records.length - 1];
    assertEqual(last.offset + last.size, archive.size, 'records should cover the whole archive');
    for (let i = 1; i < archive.records.length; i++) {
      const prev = archive.records[i - 1];
      const cur = archive.records[i];
      assertEqual(prev.offset + prev.size, cur.offset, `gap before ${cur.mnemonic} at ${cur.offset}`);
    }
    assert(archive.records.some((r) => r.mnemonic === 'LFH'));
    assert(archive.records.some((r) => r.mnemonic === 'CDFH'));
    assert(archive.records.some((r) => r.mnemonic === 'EXTRA'));
    assert(archive.records.some((r) => r.mnemonic === 'DATA'));
    assert(archive.records.some((r) => r.mnemonic === 'EOCD'));
  });

  addTest('demo archive entries verify through DEFLATE reconstruction', () => {
    const bytes = base64ToBytes(FIXTURES.zipFixtures.demo.base64);
    const archive = parseZip(bytes);
    for (const entry of archive.entries) {
      const payload = bytes.subarray(entry.dataOffset, entry.dataOffset + entry.compressedSize);
      assertEqual(payload.length, entry.compressedSize);
      if (entry.method === 8) {
        const result = disassembleDeflate(payload);
        assert(result.complete, `${entry.name}: ${result.error?.message}`);
        assertEqual(result.outputSize, entry.uncompressedSize, `${entry.name} size`);
        assertEqual(result.crc32, entry.crc32, `${entry.name} CRC`);
      } else {
        assertEqual(entry.method, 0);
        assertEqual(payload.length, entry.uncompressedSize);
        assertEqual(crc32(payload), entry.crc32);
      }
    }
  });

  addTest('parseZip resolves ZIP64 sizes, offsets and end records', () => {
    const archive = parseZip(base64ToBytes(FIXTURES.zipFixtures.zip64.base64));
    assert(archive.zip64, 'zip64 metadata should exist');
    assert(archive.locator, 'zip64 locator should exist');
    assertEqual(archive.entries.length, 1);
    const entry = archive.entries[0];
    assertEqual(entry.name, 'z64.txt');
    assert(entry.compressedSize < 0xffffffff);
    assertEqual(entry.localHeaderOffset, 0);
    assertEqual(entry.uncompressedSize, 486);
    const records = archive.records.map((r) => r.mnemonic);
    assert(records.includes('ZIP64.EOCD'));
    assert(records.includes('ZIP64.LOC'));
    assert(records.includes('EOCD'));
    const payload = archive.bytes.subarray(entry.dataOffset, entry.dataOffset + entry.compressedSize);
    const result = disassembleDeflate(payload);
    assert(result.complete, result.error?.message);
    assertEqual(result.crc32, entry.crc32);
    assertEqual(result.outputSize, entry.uncompressedSize);
  });

  addTest('parseZip reads data descriptor records', () => {
    const archive = parseZip(base64ToBytes(FIXTURES.zipFixtures.dataDescriptor.base64));
    assertEqual(archive.entries.length, 1);
    const entry = archive.entries[0];
    assertEqual(entry.name, 'dd.txt');
    assert(entry.hasDataDescriptor);
    assert(entry.ddRecord, 'data descriptor record should be present');
    assertEqual(entry.ddRecord.mnemonic, 'DD');
    assertEqual(entry.ddRecord.fields.find((f) => f.name === 'CRC-32').value, `0x${formatHex(entry.crc32, 8)}`);
    const payload = archive.bytes.subarray(entry.dataOffset, entry.dataOffset + entry.compressedSize);
    const result = disassembleDeflate(payload);
    assert(result.complete, result.error?.message);
    assertEqual(result.crc32, entry.crc32);
  });

  addTest('parseZip adjusts offsets for prepended data', () => {
    const original = base64ToBytes(FIXTURES.zipFixtures.demo.base64);
    const prefix = encodeUtf8('SELF-EXTRACTING!');
    const combined = new Uint8Array(prefix.length + original.length);
    combined.set(prefix, 0);
    combined.set(original, prefix.length);
    const archive = parseZip(combined);
    assertEqual(archive.entries.length, 4);
    assertEqual(archive.baseOffset, prefix.length);
    assert(archive.warnings.some((w) => w.message.includes('adjusted')));
    assert(archive.records[0].mnemonic === 'PAD');
    assertEqual(archive.records[0].offset, 0);
    assertEqual(archive.records[0].size, prefix.length);
    const hello = archive.entries[1];
    assertEqual(archive.bytes.subarray(hello.dataOffset, hello.dataOffset + hello.compressedSize).length, 74);
    assertEqual(archive.bytes[hello.dataOffset], 'H'.charCodeAt(0));
  });

  addTest('parseZip rejects non-ZIP input', () => {
    let threw = false;
    try {
      parseZip(encodeUtf8('not a zip file'));
    } catch (e) {
      threw = e instanceof ZipFormatError;
    }
    assert(threw, 'expected ZipFormatError');
  });

  addTest('parseJpeg reads marker segments and baseline entropy-coded scan', () => {
    const bytes = base64ToBytes(FIXTURES.jpegFixtures.demo.base64);
    assert(looksLikeJpeg(bytes), 'demo fixture should start with SOI');
    const jpeg = parseJpeg(bytes, { fileName: 'demo.jpg' });
    assertEqual(jpeg.format, 'jpeg');
    assertEqual(jpeg.frame.width, 32);
    assertEqual(jpeg.frame.height, 32);
    assertEqual(jpeg.frame.components.length, 3);
    assertEqual(jpeg.restartInterval, 4);
    assertEqual(jpeg.eoiOffset, bytes.length - 2);
    assertEqual(jpeg.warnings.length, 0, jpeg.warnings.map((w) => w.message).join(' | '));
    assertEqual(jpeg.status.tone, 'ok');
    assert(jpeg.status.title.includes('校验通过'));
    assertEqual(jpeg.records[0].mnemonic, 'SOI');
    assertEqual(jpeg.records[jpeg.records.length - 1].mnemonic, 'EOI');
    assertEqual(jpeg.records.filter((r) => r.kind === 'RST').length, 3);
    assertEqual(Object.keys(jpeg.dqt).length, 2);
    assertEqual(Object.keys(jpeg.dht.dc).length, 2);
    assertEqual(Object.keys(jpeg.dht.ac).length, 2);
    const app0 = jpeg.entries.find((e) => e.badge === 'APP0');
    assertEqual(app0.fields.find((f) => f.name === 'Version').value, '1.1');
    const scan = jpeg.entries.find((e) => e.kind === 'scan');
    assert(scan.payload.length > 0);
    assert(scan.stuffed > 0, 'demo scan should exercise 0xFF00 byte stuffing');
    const d = scan.disassembly;
    assert(d, 'baseline scan should be disassembled');
    assert(!d.error, d.error?.message);
    assert(!d.truncated, 'scan should decode completely');
    assertEqual(d.mcuCount, 16);
    assertEqual(d.expectedMCUs, 16);
    assertEqual(d.blockCount, 48);
    const kinds = new Set(d.instructions.map((i) => i.mnemonic));
    for (const expected of ['DC', 'AC', 'EOB', 'ZRL', 'RST']) {
      assert(kinds.has(expected), `missing ${expected} instruction`);
    }
    assert(d.instructions.every((i) => Number.isInteger(i.bitOffset) && i.bitLength >= 0));
    assert(d.instructions.some((i) => i.fileOffset != null), 'instructions map back to file offsets');
  });

  addTest('jpegDisassemblyToText exports marker, segment and scan listings', () => {
    const jpeg = parseJpeg(base64ToBytes(FIXTURES.jpegFixtures.demo.base64));
    const stream = jpegDisassemblyToText(jpeg);
    assert(stream.includes('SOI') && stream.includes('EOI') && stream.includes('DHT'));
    const scan = jpeg.entries.find((e) => e.kind === 'scan');
    const text = jpegDisassemblyToText(jpeg, scan);
    assert(text.includes('fisa JPEG scan disassembly'));
    assert(text.includes('DC') && text.includes('EOB') && text.includes('RST'));
    const marker = jpegDisassemblyToText(jpeg, jpeg.entries.find((e) => e.badge === 'SOF0'));
    assert(marker.includes('Width × Height') && marker.includes('32 × 32'));
  });

  addTest('parseJpeg rejects non-JPEG and handles truncated files', () => {
    let threw = false;
    try {
      parseJpeg(encodeUtf8('not a jpeg'));
    } catch (e) {
      threw = e instanceof JpegFormatError;
    }
    assert(threw, 'expected JpegFormatError');
    const bytes = base64ToBytes(FIXTURES.jpegFixtures.demo.base64);
    const cut = bytes.subarray(0, bytes.length - 5);
    const jpeg = parseJpeg(cut);
    assert(jpeg.warnings.some((w) => w.message.includes('EOI')), 'missing EOI should warn');
    assertEqual(jpeg.eoiOffset, null);
  });

  addTest('disassembleJpegScan enforces instruction limit', () => {
    const jpeg = parseJpeg(base64ToBytes(FIXTURES.jpegFixtures.demo.base64));
    const scan = jpeg.entries.find((e) => e.kind === 'scan');
    const limited = parseJpeg(jpeg.bytes, { maxInstructions: 12 });
    const limitedScan = limited.entries.find((e) => e.kind === 'scan');
    assert(limitedScan.disassembly.instructions.length <= 13);
    assert(limitedScan.disassembly.truncated);
    assert(scan.disassembly.instructions.length > 100);
  });

  return results;
}
