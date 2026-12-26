// ZIP container parser. Produces an ordered record stream (like disassembling
// ZIP headers, extra fields, payload regions and end records) plus entry
// metadata for nested DEFLATE disassembly.

import {
  asciiPreview,
  decodeCp437,
  decodeUtf8,
  decodeZipString,
  formatDosDateTime,
  formatHex,
  formatPercent,
  hex4,
  hex8,
  hexPreview,
  quoteText,
  u16,
  u32,
  u64,
} from '../../core/bytes.js';
import { parseExtraFields } from './extras.js';

export const SIG_LFH = 0x04034b50;
export const SIG_CDFH = 0x02014b50;
export const SIG_EOCD = 0x06054b50;
export const SIG_DD = 0x08074b50;
export const SIG_ZIP64_EOCD = 0x06064b50;
export const SIG_ZIP64_LOC = 0x07064b50;

export const METHOD_NAMES = {
  0: 'STORED',
  1: 'SHRUNK',
  6: 'IMPLODED',
  8: 'DEFLATE',
  9: 'DEFLATE64',
  12: 'BZIP2',
  14: 'LZMA',
  93: 'ZSTD',
  95: 'XZ',
  98: 'PPMD',
  99: 'AES',
};

export class ZipFormatError extends Error {
  constructor(message, offset = null) {
    super(message);
    this.name = 'ZipFormatError';
    this.offset = offset;
  }
}

function flagNames(flags, method) {
  const names = [];
  if (flags & 0x0001) names.push('ENCRYPTED');
  const option = (flags >>> 1) & 0x3;
  if (method === 8 || method === 0) {
    if (option === 1) names.push('COMPRESS_OPT_MAX');
    else if (option === 2) names.push('COMPRESS_OPT_FAST');
    else if (option === 3) names.push('COMPRESS_OPT_SUPERFAST');
  }
  if (flags & 0x0008) names.push('DATA_DESCRIPTOR');
  if (flags & 0x0010) names.push('ENHANCED_DEFLATE');
  if (flags & 0x0020) names.push('PATCHED_DATA');
  if (flags & 0x0040) names.push('STRONG_ENCRYPTION');
  if (flags & 0x0800) names.push('UTF8');
  if (flags & 0x2000) names.push('MASKED_HEADERS');
  return names;
}

function flagFields(flags, method) {
  const active = flagNames(flags, method);
  const fields = [{ name: 'Raw flags', value: `0x${formatHex(flags, 4)}` }];
  if (flags & 0x0001) fields.push({ name: 'Bit 0', value: 'encrypted' });
  const option = (flags >>> 1) & 0x3;
  if (option && (method === 8 || method === 0)) {
    fields.push({
      name: 'Bits 1–2',
      value: `compression option ${option} (${option === 1 ? 'maximum' : option === 2 ? 'fast' : 'super fast'})`,
    });
  }
  if (flags & 0x0008) fields.push({ name: 'Bit 3', value: 'data descriptor follows the payload' });
  if (flags & 0x0010) fields.push({ name: 'Bit 4', value: 'enhanced deflating (reserved)' });
  if (flags & 0x0020) fields.push({ name: 'Bit 5', value: 'compressed patched data' });
  if (flags & 0x0040) fields.push({ name: 'Bit 6', value: 'strong encryption' });
  if (flags & 0x0800) fields.push({ name: 'Bit 11', value: 'file name and comment are UTF-8' });
  if (flags & 0x2000) fields.push({ name: 'Bit 13', value: 'central directory encrypted / masked headers' });
  if (active.length === 0) fields.push({ name: 'Meaning', value: 'none' });
  return { active, fields };
}

function methodName(method) {
  return METHOD_NAMES[method] || `UNKNOWN(${method})`;
}

function versionText(value) {
  const major = Math.floor(value / 10);
  const minor = value % 10;
  return `${major}.${minor} (0x${formatHex(value, 2)})`;
}

function hostOsName(host) {
  return (
    {
      0: 'MS-DOS/FAT',
      1: 'Amiga',
      2: 'OpenVMS',
      3: 'Unix',
      4: 'VM/CMS',
      5: 'Atari',
      6: 'HPFS',
      7: 'Macintosh',
      8: 'Z-System',
      9: 'CP/M',
      10: 'Windows NTFS',
      11: 'MVS',
      12: 'VSE',
      13: 'Acorn RISC OS',
      14: 'VFAT',
      15: 'MVS',
      16: 'BeOS',
      17: 'Tandem',
      19: 'OS X (Darwin)',
    }[host] || `Unknown (${host})`
  );
}

function unixModeText(mode) {
  const type = mode & 0o170000;
  const typeChar =
    { 0o040000: 'd', 0o100000: '-', 0o120000: 'l', 0o020000: 'c', 0o060000: 'b', 0o010000: 'p', 0o140000: 's' }[type] ||
    '?';
  const bits = mode & 0o7777;
  let perms = '';
  const rwx = (shift, special, specialSet, specialClear) => {
    const v = (bits >>> shift) & 7;
    perms += v & 4 ? 'r' : '-';
    perms += v & 2 ? 'w' : '-';
    if (v & 1) perms += special && bits & specialSet ? specialClear : 'x';
    else perms += special && bits & specialSet ? special : '-';
  };
  rwx(6, 's', 0o4000, 's');
  rwx(3, 's', 0o2000, 's');
  rwx(0, 't', 0o1000, 't');
  return `${typeChar}${perms} (0${bits.toString(8).padStart(4, '0')})`;
}

function externalAttrsText(attrs, madeByHost) {
  const highWord = (attrs >>> 16) & 0xffff;
  const lowByte = attrs & 0xff;
  const dosFlags = {
    0x01: 'read-only',
    0x02: 'hidden',
    0x04: 'system',
    0x08: 'volume-label',
    0x10: 'directory',
    0x20: 'archive',
  };
  const dos = Object.entries(dosFlags)
    .filter(([bit]) => lowByte & Number(bit))
    .map(([, name]) => name);
  const parts = [`0x${formatHex(attrs, 8)}`];
  if (madeByHost === 3 && highWord) parts.push(`Unix ${unixModeText(highWord)}`);
  if (dos.length) parts.push(`DOS ${dos.join('|')}`);
  return parts.join(' · ');
}

function addWarning(warnings, offset, message) {
  warnings.push({ offset, message });
}

function makeRecord(type, offset, size, mnemonic, operands, comment, fields, extra = {}) {
  return {
    type,
    offset,
    size,
    mnemonic,
    operands,
    comment,
    fields,
    entryIndex: extra.entryIndex ?? null,
    title: extra.title || mnemonic,
    kind: extra.kind || 'record',
    ...extra,
  };
}

function extraRecords(descriptors, entryIndex, headerLabel) {
  return descriptors.map((field) => {
    const title = `${headerLabel} extra field: ${field.type}`;
    if (field.kind === 'raw') {
      return makeRecord(
        'EXTRA_RAW',
        field.offset,
        field.size,
        'EXTRA',
        `raw len=${field.size}`,
        field.summary,
        field.fields,
        { entryIndex, title },
      );
    }
    const warnSuffix = field.truncated ? ' (truncated)' : '';
    return makeRecord(
      'EXTRA',
      field.offset,
      field.size,
      'EXTRA',
      `id=0x${formatHex(field.id, 4)} len=${field.declaredSize}`,
      `${field.type}: ${field.summary}${warnSuffix}`,
      [
        { name: 'Header ID', value: `0x${formatHex(field.id, 4)} (${field.type})` },
        { name: 'Data size', value: `${field.declaredSize} byte${field.declaredSize === 1 ? '' : 's'}` },
        ...field.fields,
      ],
      {
        entryIndex,
        title,
        extraId: field.id,
        extraType: field.type,
      },
    );
  });
}

function findEocd(bytes) {
  if (bytes.length < 22) {
    throw new ZipFormatError('Not a ZIP archive: file is shorter than an EOCD record');
  }
  const min = Math.max(0, bytes.length - 22 - 0xffff);
  let fallback = -1;
  for (let i = bytes.length - 22; i >= min; i--) {
    if (u32(bytes, i) === SIG_EOCD) {
      const commentLen = u16(bytes, i + 20);
      if (i + 22 + commentLen === bytes.length) return { offset: i, exact: true };
      if (fallback === -1 && i + 22 + commentLen <= bytes.length) fallback = i;
    }
  }
  if (fallback !== -1) return { offset: fallback, exact: false };
  throw new ZipFormatError('Not a ZIP archive: End of Central Directory record not found');
}

function parseZip64(bytes, eocdOffset, warnings) {
  let locator = null;
  let zip64 = null;
  const locOffset = eocdOffset - 20;
  if (locOffset < 0 || u32(bytes, locOffset) !== SIG_ZIP64_LOC) return { locator, zip64 };

  const locEocdOffset64 = u64(bytes, locOffset + 8);
  const locFields = [
    { name: 'Signature', value: `0x${formatHex(SIG_ZIP64_LOC, 8)} (ZIP64 EOCD locator)` },
    { name: 'Disk with ZIP64 EOCD', value: `${u32(bytes, locOffset + 4)}` },
    { name: 'ZIP64 EOCD offset', value: `0x${formatHex(locEocdOffset64, 8)} (${locEocdOffset64})` },
    { name: 'Total disks', value: `${u32(bytes, locOffset + 16)}` },
  ];
  let recOffset = locEocdOffset64;
  const declared = recOffset;
  if (recOffset + 56 > bytes.length || u32(bytes, recOffset) !== SIG_ZIP64_EOCD) {
    const candidate = locOffset - 56;
    if (candidate >= 0 && u32(bytes, candidate) === SIG_ZIP64_EOCD) {
      addWarning(
        warnings,
        locOffset,
        `ZIP64 locator points to 0x${formatHex(declared, 8)}, but the ZIP64 EOCD record is at 0x${formatHex(candidate, 8)}`,
      );
      recOffset = candidate;
    } else {
      addWarning(warnings, locOffset, `ZIP64 locator points to missing ZIP64 EOCD record 0x${formatHex(declared, 8)}`);
    }
  }

  locator = {
    offset: locOffset,
    size: 20,
    fields: locFields,
    pointerInvalid: recOffset === locOffset,
    title: 'ZIP64 End of Central Directory Locator',
    recordType: 'ZIP64_LOC',
    mnemonic: 'ZIP64.LOC',
    operands: `eocd64=0x${formatHex(declared, 8)}`,
    comment: 'locator for ZIP64 archive metadata',
  };

  if (recOffset + 56 <= bytes.length && u32(bytes, recOffset) === SIG_ZIP64_EOCD) {
    const recordSize = u64(bytes, recOffset + 4);
    const totalSize = 12 + recordSize;
    if (recordSize < 44) {
      addWarning(warnings, recOffset, `ZIP64 EOCD record size ${recordSize} is smaller than the required 44 bytes`);
    }
    let size = totalSize;
    if (recOffset + size > bytes.length) {
      addWarning(warnings, recOffset, 'ZIP64 EOCD record is truncated');
      size = bytes.length - recOffset;
    }
    const versionMadeBy = u16(bytes, recOffset + 12);
    const versionNeeded = u16(bytes, recOffset + 14);
    const diskNo = u32(bytes, recOffset + 16);
    const cdDisk = u32(bytes, recOffset + 20);
    const entriesDisk = u64(bytes, recOffset + 24);
    const entriesTotal = u64(bytes, recOffset + 32);
    const cdSize = u64(bytes, recOffset + 40);
    const cdOffset = u64(bytes, recOffset + 48);
    const fields = [
      { name: 'Signature', value: `0x${formatHex(SIG_ZIP64_EOCD, 8)} (ZIP64 EOCD)` },
      { name: 'Record size', value: `${recordSize} (total ${totalSize} bytes)` },
      {
        name: 'Version made by',
        value: `${versionText(versionMadeBy & 0xff)} on ${hostOsName(versionMadeBy >>> 8)}`,
      },
      { name: 'Version needed', value: versionText(versionNeeded) },
      { name: 'Number of this disk', value: `${diskNo}` },
      { name: 'Disk with central directory', value: `${cdDisk}` },
      { name: 'Entries on this disk', value: `${entriesDisk}` },
      { name: 'Total entries', value: `${entriesTotal}` },
      { name: 'Central directory size', value: `${cdSize} bytes` },
      { name: 'Central directory offset', value: `0x${formatHex(cdOffset, 8)} (${cdOffset})` },
    ];
    if (size > 56) fields.push({ name: 'Extensible data sector', value: `${size - 56} bytes` });
    zip64 = {
      offset: recOffset,
      size,
      entriesDisk,
      entriesTotal,
      cdSize,
      cdOffset,
      diskNo,
      cdDisk,
      fields,
      recordType: 'ZIP64_EOCD',
      mnemonic: 'ZIP64.EOCD',
      operands: `entries=${entriesTotal} cdSize=${cdSize} cdOffset=0x${formatHex(cdOffset, 8)}`,
      comment: '64-bit archive directory metadata',
      title: 'ZIP64 End of Central Directory Record',
    };
  }
  return { locator, zip64 };
}

function zip64ExtraValues(descriptors) {
  for (const field of descriptors) {
    if (field.kind === 'field' && field.id === 0x0001 && field.values) return field.values;
  }
  return {};
}

function unicodeNameValue(descriptors, comments = false) {
  const id = comments ? 0x6375 : 0x7075;
  for (const field of descriptors) {
    if (field.kind === 'field' && field.id === id && field.values) {
      return comments ? field.values.unicodeComment : field.values.unicodeName;
    }
  }
  return null;
}

function parseCdfh(bytes, offset, warnings) {
  if (offset + 46 > bytes.length) {
    throw new ZipFormatError('Central directory header is truncated', offset);
  }
  if (u32(bytes, offset) !== SIG_CDFH) {
    throw new ZipFormatError(
      `Expected central directory header at 0x${formatHex(offset, 8)}, found 0x${formatHex(u32(bytes, offset), 8)}`,
      offset,
    );
  }
  const versionMadeBy = u16(bytes, offset + 4);
  const versionNeeded = u16(bytes, offset + 6);
  const flags = u16(bytes, offset + 8);
  const method = u16(bytes, offset + 10);
  const modTime = u16(bytes, offset + 12);
  const modDate = u16(bytes, offset + 14);
  const crc = u32(bytes, offset + 16);
  const compRaw = u32(bytes, offset + 20);
  const uncompRaw = u32(bytes, offset + 24);
  const nameLen = u16(bytes, offset + 28);
  const extraLen = u16(bytes, offset + 30);
  const commentLen = u16(bytes, offset + 32);
  const diskStartRaw = u16(bytes, offset + 34);
  const internalAttrs = u16(bytes, offset + 36);
  const externalAttrs = u32(bytes, offset + 38);
  const lfhOffsetRaw = u32(bytes, offset + 42);
  const totalSize = 46 + nameLen + extraLen + commentLen;
  if (offset + totalSize > bytes.length) {
    addWarning(warnings, offset, `Central directory header for entry ${offset} is truncated`);
  }
  const nameOff = offset + 46;
  const extraOff = nameOff + nameLen;
  const commentOff = extraOff + extraLen;
  const rawName = bytes.subarray(nameOff, Math.min(bytes.length, nameOff + nameLen));
  const rawComment = bytes.subarray(commentOff, Math.min(bytes.length, commentOff + commentLen));

  const need = {
    uncompressed: uncompRaw === 0xffffffff,
    compressed: compRaw === 0xffffffff,
    localHeaderOffset: lfhOffsetRaw === 0xffffffff,
    diskStart: diskStartRaw === 0xffff,
  };
  const extra = parseExtraFields(bytes, extraOff, Math.min(extraLen, Math.max(0, bytes.length - extraOff)), {
    headerType: 'CDFH',
    need,
    rawName,
    rawComment,
  });
  for (const w of extra.warnings) warnings.push(w);

  const z64 = zip64ExtraValues(extra.fields);
  let uncompressedSize = uncompRaw;
  let compressedSize = compRaw;
  let localHeaderOffset = lfhOffsetRaw;
  let diskStart = diskStartRaw;
  if (need.uncompressed && z64.uncompressed != null) uncompressedSize = z64.uncompressed;
  if (need.compressed && z64.compressed != null) compressedSize = z64.compressed;
  if (need.localHeaderOffset && z64.localHeaderOffset != null) localHeaderOffset = z64.localHeaderOffset;
  if (need.diskStart && z64.diskStart != null) diskStart = z64.diskStart;
  const hasZip64Extra = extra.fields.some((f) => f.kind === 'field' && f.id === 0x0001);

  const utf8 = Boolean(flags & 0x0800);
  const decodedName = decodeZipString(rawName, utf8);
  const unicodeName = unicodeNameValue(extra.fields, false);
  const displayName = unicodeName || decodedName;
  const decodedComment = decodeZipString(rawComment, utf8);
  const unicodeComment = unicodeNameValue(extra.fields, true);
  const displayComment = unicodeComment || decodedComment;
  const flagInfo = flagFields(flags, method);

  const fields = [
    { name: 'Signature', value: `0x${formatHex(SIG_CDFH, 8)} (Central Directory File Header)` },
    { name: 'Version made by', value: `${versionText(versionMadeBy & 0xff)} on ${hostOsName(versionMadeBy >>> 8)}` },
    { name: 'Version needed', value: versionText(versionNeeded) },
    { name: 'General purpose flags', value: `0x${formatHex(flags, 4)} (${flagInfo.active.join(' | ') || 'none'})` },
    { name: 'Compression method', value: `${method} (${methodName(method)})` },
    { name: 'Modification time/date', value: `${modTime} / ${modDate} → ${formatDosDateTime(modTime, modDate)}` },
    { name: 'CRC-32', value: `0x${formatHex(crc, 8)}` },
    {
      name: 'Compressed size',
      value: `${compressedSize} bytes (0x${formatHex(compressedSize, 8)})${need.compressed && z64.compressed != null ? ' [ZIP64]' : ''}`,
    },
    {
      name: 'Uncompressed size',
      value: `${uncompressedSize} bytes (0x${formatHex(uncompressedSize, 8)})${need.uncompressed && z64.uncompressed != null ? ' [ZIP64]' : ''}`,
    },
    { name: 'File name length', value: `${nameLen} bytes` },
    { name: 'Extra field length', value: `${extraLen} bytes` },
    { name: 'File comment length', value: `${commentLen} bytes` },
    { name: 'Disk number start', value: `${diskStart}` },
    { name: 'Internal attributes', value: `0x${formatHex(internalAttrs, 4)}${internalAttrs & 1 ? ' (text)' : ''}` },
    { name: 'External attributes', value: externalAttrsText(externalAttrs, versionMadeBy >>> 8) },
    {
      name: 'Local header offset',
      value: `0x${formatHex(localHeaderOffset, 8)} (${localHeaderOffset})${need.localHeaderOffset && z64.localHeaderOffset != null ? ' [ZIP64]' : ''}`,
    },
    { name: 'File name', value: quoteText(displayName, 96) },
  ];
  if (unicodeName && unicodeName !== decodedName) {
    fields.push({ name: 'File name (raw decode)', value: quoteText(decodedName, 96) });
  }
  if (commentLen > 0) {
    fields.push({ name: 'File comment', value: quoteText(displayComment, 96) });
  }
  if (extra.fields.length > 0) {
    fields.push({
      name: 'Extra fields',
      value: `${extra.fields.length} field(s): ${extra.fields.map((f) => (f.kind === 'raw' ? 'raw' : `0x${formatHex(f.id, 4)} ${f.type}`)).join(', ')}`,
    });
  }

  return {
    offset,
    size: Math.min(totalSize, bytes.length - offset),
    declaredSize: totalSize,
    versionMadeBy,
    versionNeeded,
    flags,
    flagInfo,
    method,
    modTime,
    modDate,
    crc,
    compressedSize,
    uncompressedSize,
    compressedRaw: compRaw,
    uncompressedRaw: uncompRaw,
    nameLen,
    extraLen,
    commentLen,
    diskStart,
    internalAttrs,
    externalAttrs,
    localHeaderOffset,
    localHeaderOffsetRaw: lfhOffsetRaw,
    hasZip64Extra,
    rawName,
    rawComment,
    decodedName,
    unicodeName,
    displayName,
    decodedComment,
    unicodeComment,
    displayComment,
    extra,
    fields,
    extraOff,
    commentOff,
    nameOff,
  };
}

function parseLfh(bytes, offset, warnings) {
  if (offset + 30 > bytes.length) {
    throw new ZipFormatError('Local file header is truncated', offset);
  }
  if (u32(bytes, offset) !== SIG_LFH) {
    throw new ZipFormatError(
      `Expected local file header at 0x${formatHex(offset, 8)}, found 0x${formatHex(u32(bytes, offset), 8)}`,
      offset,
    );
  }
  const versionNeeded = u16(bytes, offset + 4);
  const flags = u16(bytes, offset + 6);
  const method = u16(bytes, offset + 8);
  const modTime = u16(bytes, offset + 10);
  const modDate = u16(bytes, offset + 12);
  const crc = u32(bytes, offset + 14);
  const compRaw = u32(bytes, offset + 18);
  const uncompRaw = u32(bytes, offset + 22);
  const nameLen = u16(bytes, offset + 26);
  const extraLen = u16(bytes, offset + 28);
  const nameOff = offset + 30;
  const extraOff = nameOff + nameLen;
  const dataOff = extraOff + extraLen;
  if (dataOff > bytes.length) {
    addWarning(warnings, offset, `Local file header at 0x${formatHex(offset, 8)} is truncated`);
  }
  const rawName = bytes.subarray(nameOff, Math.min(bytes.length, nameOff + nameLen));
  const need = {
    uncompressed: uncompRaw === 0xffffffff,
    compressed: compRaw === 0xffffffff,
  };
  const extra = parseExtraFields(
    bytes,
    extraOff,
    Math.min(extraLen, Math.max(0, bytes.length - extraOff)),
    { headerType: 'LFH', need, rawName },
  );
  for (const w of extra.warnings) warnings.push(w);
  const z64 = zip64ExtraValues(extra.fields);
  const compressedSize = need.compressed && z64.compressed != null ? z64.compressed : compRaw;
  const uncompressedSize = need.uncompressed && z64.uncompressed != null ? z64.uncompressed : uncompRaw;
  const utf8 = Boolean(flags & 0x0800);
  const decodedName = decodeZipString(rawName, utf8);
  const unicodeName = unicodeNameValue(extra.fields, false);
  const displayName = unicodeName || decodedName;
  const flagInfo = flagFields(flags, method);
  const hasDataDescriptor = Boolean(flags & 0x0008);

  const fields = [
    { name: 'Signature', value: `0x${formatHex(SIG_LFH, 8)} (Local File Header)` },
    { name: 'Version needed', value: versionText(versionNeeded) },
    { name: 'General purpose flags', value: `0x${formatHex(flags, 4)} (${flagInfo.active.join(' | ') || 'none'})` },
    { name: 'Compression method', value: `${method} (${methodName(method)})` },
    { name: 'Modification time/date', value: `${modTime} / ${modDate} → ${formatDosDateTime(modTime, modDate)}` },
    {
      name: 'CRC-32',
      value: `0x${formatHex(crc, 8)}${hasDataDescriptor && crc === 0 ? ' (deferred to data descriptor)' : ''}`,
    },
    {
      name: 'Compressed size',
      value: `${compressedSize} bytes (0x${formatHex(compressedSize, 8)})${hasDataDescriptor && compressedSize === 0 ? ' (deferred)' : ''}${need.compressed && z64.compressed != null ? ' [ZIP64]' : ''}`,
    },
    {
      name: 'Uncompressed size',
      value: `${uncompressedSize} bytes (0x${formatHex(uncompressedSize, 8)})${hasDataDescriptor && uncompressedSize === 0 ? ' (deferred)' : ''}${need.uncompressed && z64.uncompressed != null ? ' [ZIP64]' : ''}`,
    },
    { name: 'File name length', value: `${nameLen} bytes` },
    { name: 'Extra field length', value: `${extraLen} bytes` },
    { name: 'File name', value: quoteText(displayName, 96) },
  ];
  if (unicodeName && unicodeName !== decodedName) {
    fields.push({ name: 'File name (raw decode)', value: quoteText(decodedName, 96) });
  }
  if (extra.fields.length > 0) {
    fields.push({
      name: 'Extra fields',
      value: `${extra.fields.length} field(s): ${extra.fields.map((f) => (f.kind === 'raw' ? 'raw' : `0x${formatHex(f.id, 4)} ${f.type}`)).join(', ')}`,
    });
  }

  return {
    offset,
    versionNeeded,
    flags,
    method,
    modTime,
    modDate,
    crc,
    compressedSize,
    uncompressedSize,
    compressedRaw: compRaw,
    uncompressedRaw: uncompRaw,
    nameLen,
    extraLen,
    nameOff,
    extraOff,
    dataOff,
    hasZip64Extra: extra.fields.some((f) => f.kind === 'field' && f.id === 0x0001),
    rawName,
    decodedName,
    unicodeName,
    displayName,
    extra,
    fields,
  };
}

function parseDataDescriptor(bytes, offset, entry, usesZip64, warnings) {
  if (offset >= bytes.length) {
    addWarning(warnings, offset, `Entry "${entry.name}" expects a data descriptor but the file ends`);
    return null;
  }
  let pos = offset;
  let signaturePresent = false;
  if (pos + 4 <= bytes.length && u32(bytes, pos) === SIG_DD) {
    signaturePresent = true;
    pos += 4;
  }
  const sizeBytes = usesZip64 ? 8 : 4;
  const need = 4 + 2 * sizeBytes;
  if (pos + need > bytes.length) {
    addWarning(warnings, offset, `Data descriptor for "${entry.name}" is truncated`);
    return null;
  }
  const crc = u32(bytes, pos);
  const compressed = sizeBytes === 8 ? u64(bytes, pos + 4) : u32(bytes, pos + 4);
  const uncompressed = sizeBytes === 8 ? u64(bytes, pos + 4 + 8) : u32(bytes, pos + 4 + 4);
  const total = pos + need - offset;
  const fields = [
    { name: 'Offset', value: `0x${formatHex(offset, 8)}` },
    { name: 'Signature', value: signaturePresent ? `0x${formatHex(SIG_DD, 8)} (present)` : '(absent — allowed by spec)' },
    { name: 'CRC-32', value: `0x${formatHex(crc, 8)}` },
    { name: 'Compressed size', value: `${compressed} bytes (0x${formatHex(compressed, 8)})` },
    { name: 'Uncompressed size', value: `${uncompressed} bytes (0x${formatHex(uncompressed, 8)})` },
    { name: 'Field width', value: `${sizeBytes}-byte sizes (${usesZip64 ? 'ZIP64' : '32-bit'})` },
  ];
  if (crc !== entry.crc32) {
    addWarning(warnings, offset, `Data descriptor CRC 0x${formatHex(crc, 8)} differs from central directory 0x${formatHex(entry.crc32, 8)}`);
    fields.push({ name: 'CRC matches central directory', value: 'NO' });
  }
  if (compressed !== entry.compressedSize) {
    addWarning(
      warnings,
      offset,
      `Data descriptor compressed size ${compressed} differs from central directory ${entry.compressedSize}`,
    );
    fields.push({ name: 'Compressed size matches', value: 'NO' });
  }
  if (uncompressed !== entry.uncompressedSize) {
    addWarning(
      warnings,
      offset,
      `Data descriptor uncompressed size ${uncompressed} differs from central directory ${entry.uncompressedSize}`,
    );
    fields.push({ name: 'Uncompressed size matches', value: 'NO' });
  }
  return {
    type: 'DD',
    offset,
    size: total,
    crc,
    compressedSize: compressed,
    uncompressedSize: uncompressed,
    signaturePresent,
    fields,
    title: `Data Descriptor — "${entry.name}"`,
    mnemonic: 'DD',
    operands: `crc=0x${formatHex(crc, 8)} csize=${compressed} usize=${uncompressed}`,
    comment: signaturePresent ? 'optional signature present' : 'signature omitted',
  };
}

function makeGapRecord(bytes, offset, size, note) {
  const preview = hexPreview(bytes, 24, offset, size);
  return makeRecord(
    'GAP',
    offset,
    size,
    'PAD',
    `len=${size}`,
    note,
    [
      { name: 'Offset', value: `0x${formatHex(offset, 8)}` },
      { name: 'Length', value: `${size} bytes` },
      { name: 'Bytes', value: preview || '(none)' },
      { name: 'ASCII', value: asciiPreview(bytes, 32, offset, size) || '(none)' },
    ],
    { kind: 'gap', title: 'Unparsed region' },
  );
}

export function looksLikeZip(bytes) {
  return bytes.length >= 4 && u32(bytes, 0) === SIG_LFH;
}

export function parseZip(bytes, options = {}) {
  const warnings = [];
  const records = [];
  const { offset: eocdOffset, exact: eocdExact } = findEocd(bytes);
  if (!eocdExact) {
    const commentLen = u16(bytes, eocdOffset + 20);
    if (eocdOffset + 22 + commentLen < bytes.length) {
      addWarning(
        warnings,
        eocdOffset + 22 + commentLen,
        `${bytes.length - (eocdOffset + 22 + commentLen)} byte(s) follow the declared EOCD comment`,
      );
    }
  }
  const diskNo = u16(bytes, eocdOffset + 4);
  const cdDisk = u16(bytes, eocdOffset + 6);
  const entriesDiskRaw = u16(bytes, eocdOffset + 8);
  const entriesTotalRaw = u16(bytes, eocdOffset + 10);
  const cdSizeRaw = u32(bytes, eocdOffset + 12);
  const cdOffsetRaw = u32(bytes, eocdOffset + 16);
  const commentLen = u16(bytes, eocdOffset + 20);
  const commentBytes = bytes.subarray(
    eocdOffset + 22,
    Math.min(bytes.length, eocdOffset + 22 + commentLen),
  );
  const archiveComment = decodeUtf8(commentBytes, false);

  const needsZip64 =
    entriesDiskRaw === 0xffff ||
    entriesTotalRaw === 0xffff ||
    cdSizeRaw === 0xffffffff ||
    cdOffsetRaw === 0xffffffff ||
    (eocdOffset >= 20 && u32(bytes, eocdOffset - 20) === SIG_ZIP64_LOC);
  const z64 = needsZip64 ? parseZip64(bytes, eocdOffset, warnings) : { locator: null, zip64: null };
  const { locator, zip64 } = z64;

  let entriesTotal = entriesTotalRaw;
  let entriesDisk = entriesDiskRaw;
  let cdSize = cdSizeRaw;
  let cdOffset = cdOffsetRaw;
  if (zip64) {
    entriesTotal = zip64.entriesTotal;
    entriesDisk = zip64.entriesDisk;
    cdSize = zip64.cdSize;
    cdOffset = zip64.cdOffset;
  } else if (needsZip64) {
    addWarning(warnings, eocdOffset, 'EOCD uses ZIP64 sentinel values but no ZIP64 EOCD record was parsed');
  }
  if (diskNo !== 0 || cdDisk !== 0 || (zip64 && (zip64.diskNo !== 0 || zip64.cdDisk !== 0))) {
    addWarning(warnings, eocdOffset, 'Archive spans multiple disks; only the current disk can be parsed');
  }
  if (entriesDisk !== entriesTotal) {
    addWarning(warnings, eocdOffset, `Entry count on this disk (${entriesDisk}) differs from total (${entriesTotal})`);
  }
  if (entriesTotal > 1_000_000) {
    addWarning(warnings, eocdOffset, `Entry count ${entriesTotal} is implausibly large; parsing was capped at 1,000,000`);
  }
  const entryCap = Math.min(entriesTotal, 1_000_000);

  // Locate the central directory. Self-extracting / prepended archives
  // sometimes keep offsets relative to the ZIP payload rather than the file.
  let cdStart = cdOffset;
  let baseOffset = 0;
  let cdAdjusted = false;
  const cdEndLimit = zip64 ? zip64.offset : eocdOffset;
  if (cdSize === 0) {
    cdStart = Math.min(cdOffset, bytes.length);
  } else if (cdOffset + 46 <= bytes.length && u32(bytes, cdOffset) === SIG_CDFH) {
    cdStart = cdOffset;
  } else {
    const candidate = cdEndLimit - cdSize;
    if (candidate >= 0 && candidate + 46 <= bytes.length && u32(bytes, candidate) === SIG_CDFH) {
      cdStart = candidate;
      baseOffset = candidate - cdOffset;
      cdAdjusted = true;
      addWarning(
        warnings,
        cdOffset,
        `Central directory offset 0x${formatHex(cdOffset, 8)} adjusted by ${baseOffset} to 0x${formatHex(candidate, 8)} (prepended data?)`,
      );
    } else if (cdOffset + 4 <= bytes.length && u32(bytes, cdOffset) === SIG_CDFH) {
      cdStart = cdOffset;
      addWarning(warnings, cdOffset, 'Central directory is truncated');
    } else {
      addWarning(
        warnings,
        cdOffset,
        `Central directory not found at 0x${formatHex(cdOffset, 8)} (or 0x${formatHex(candidate >= 0 ? candidate : 0, 8)})`,
      );
    }
  }

  const eocdFields = [
    { name: 'Signature', value: `0x${formatHex(SIG_EOCD, 8)} (End of Central Directory)` },
    { name: 'Number of this disk', value: `${diskNo}` },
    { name: 'Disk with central directory', value: `${cdDisk}` },
    { name: 'Entries on this disk', value: `${entriesDiskRaw}${zip64 && entriesDiskRaw === 0xffff ? ` → ${entriesDisk} [ZIP64]` : ''}` },
    { name: 'Total entries', value: `${entriesTotalRaw}${zip64 && entriesTotalRaw === 0xffff ? ` → ${entriesTotal} [ZIP64]` : ''}` },
    { name: 'Central directory size', value: `${cdSizeRaw} bytes${zip64 && cdSizeRaw === 0xffffffff ? ` → ${cdSize} [ZIP64]` : ''}` },
    { name: 'Central directory offset', value: `0x${formatHex(cdOffsetRaw, 8)}${zip64 && cdOffsetRaw === 0xffffffff ? ` → 0x${formatHex(cdOffset, 8)} [ZIP64]` : ''}` },
    { name: 'Comment length', value: `${commentLen} bytes` },
  ];
  if (archiveComment) eocdFields.push({ name: 'Archive comment', value: quoteText(archiveComment, 128) });
  if (cdAdjusted) {
    eocdFields.push({ name: 'Adjusted directory start', value: `0x${formatHex(cdStart, 8)} (base +${baseOffset})` });
  }
  if (!eocdExact) eocdFields.push({ name: 'Trailing data', value: 'bytes follow the declared EOCD comment' });

  const eocdRecord = makeRecord(
    'EOCD',
    eocdOffset,
    22 + Math.min(commentLen, bytes.length - eocdOffset - 22),
    'EOCD',
    `entries=${entriesTotal} cdSize=${cdSize} cdOffset=0x${formatHex(cdOffset, 8)}`,
    archiveComment ? `comment: ${quoteText(archiveComment, 40)}` : 'end of central directory',
    eocdFields,
    { title: 'End of Central Directory Record' },
  );

  if (locator) {
    const rec = makeRecord(
      tarType(locator.recordType),
      locator.offset,
      locator.size,
      locator.mnemonic,
      locator.operands,
      locator.comment,
      locator.fields,
      { title: locator.title },
    );
    records.push(rec);
  }
  if (zip64) {
    records.push(
      makeRecord(
        'ZIP64_EOCD',
        zip64.offset,
        zip64.size,
        zip64.mnemonic,
        zip64.operands,
        zip64.comment,
        zip64.fields,
        { title: zip64.title },
      ),
    );
  }
  records.push(eocdRecord);

  // Central directory entries.
  const entries = [];
  const cdfhInfos = [];
  let cdPos = cdStart;
  let parsedCd = 0;
  if (cdStart < bytes.length && cdSize > 0) {
    const cdLimit = Math.min(bytes.length, cdStart + cdSize);
    while (parsedCd < entryCap && cdPos < cdLimit) {
      if (cdPos + 4 > cdLimit || u32(bytes, cdPos) !== SIG_CDFH) {
        addWarning(
          warnings,
          cdPos,
          parsedCd < entriesTotal
            ? `Central directory ended early at 0x${formatHex(cdPos, 8)} after ${parsedCd} of ${entriesTotal} entries`
            : `Unexpected bytes in central directory at 0x${formatHex(cdPos, 8)}`,
        );
        break;
      }
      let info;
      try {
        info = parseCdfh(bytes, cdPos, warnings);
      } catch (e) {
        addWarning(warnings, cdPos, e instanceof Error ? e.message : String(e));
        break;
      }
      cdfhInfos.push(info);
      parsedCd += 1;
      cdPos += info.declaredSize;
    }
    if (parsedCd < entriesTotal && parsedCd >= entryCap) {
      addWarning(warnings, cdPos, `Stopped after ${parsedCd} central directory entries`);
    }
    if (parsedCd === entriesTotal && cdPos < cdLimit) {
      addWarning(warnings, cdPos, `${cdLimit - cdPos} unparsed byte(s) remain inside the declared central directory`);
    }
  } else if (entriesTotal > 0) {
    addWarning(warnings, cdStart, `Archive declares ${entriesTotal} entries but central directory data is unavailable`);
  }

  for (let i = 0; i < cdfhInfos.length; i++) {
    const cd = cdfhInfos[i];
    const cdfhRecord = makeRecord(
      'CDFH',
      cd.offset,
      Math.min(46 + cd.nameLen, bytes.length - cd.offset),
      'CDFH',
      `"${cd.displayName}"`,
      `method=${methodName(cd.method)} csize=${cd.compressedSize} usize=${cd.uncompressedSize} offset=0x${formatHex(cd.localHeaderOffset, 8)}`,
      cd.fields,
      { entryIndex: i, title: `Central Directory File Header — "${cd.displayName}"` },
    );
    const cdRecords = [cdfhRecord];
    cdRecords.push(...extraRecords(cd.extra.fields, i, 'Central'));
    if (cd.commentLen > 0) {
      const size = Math.min(cd.commentLen, Math.max(0, bytes.length - cd.commentOff));
      cdRecords.push(
        makeRecord(
          'CDFH_COMMENT',
          cd.commentOff,
          size,
          'CDFH.COMMENT',
          `len=${cd.commentLen}`,
          quoteText(cd.displayComment, 64),
          [
            { name: 'Length', value: `${cd.commentLen} bytes` },
            { name: 'Comment', value: quoteText(cd.displayComment, 256) },
          ],
          { entryIndex: i, title: `File comment — "${cd.displayName}"` },
        ),
      );
    }
    records.push(...cdRecords);

    const entry = {
      index: i,
      name: cd.displayName,
      decodedName: cd.decodedName,
      unicodeName: cd.unicodeName,
      flags: cd.flags,
      flagInfo: cd.flagInfo,
      method: cd.method,
      methodName: methodName(cd.method),
      encrypted: Boolean(cd.flags & 0x0001),
      hasDataDescriptor: Boolean(cd.flags & 0x0008),
      crc32: cd.crc,
      compressedSize: cd.compressedSize,
      uncompressedSize: cd.uncompressedSize,
      localHeaderOffset: cd.localHeaderOffset,
      centralHeaderOffset: cd.offset,
      modTime: cd.modTime,
      modDate: cd.modDate,
      ratio: formatPercent(cd.compressedSize, cd.uncompressedSize),
      diskStart: cd.diskStart,
      internalAttrs: cd.internalAttrs,
      externalAttrs: cd.externalAttrs,
      versionMadeBy: cd.versionMadeBy,
      versionNeeded: cd.versionNeeded,
      hasZip64Extra: cd.hasZip64Extra,
      cdfh: cd,
      cdfhRecord,
      lfhRecord: null,
      ddRecord: null,
      dataRecord: null,
      lfh: null,
      dataOffset: null,
      dataEnd: null,
      extraLfh: [],
      extraCdfh: cd.extra.fields,
    };

    const lfhOffset = cd.localHeaderOffset + baseOffset;
    if (lfhOffset < 0 || lfhOffset + 30 > bytes.length) {
      addWarning(warnings, cd.offset, `Local header for "${cd.displayName}" is outside the file (offset ${lfhOffset})`);
      entries.push(entry);
      continue;
    }
    let lfh;
    try {
      lfh = parseLfh(bytes, lfhOffset, warnings);
    } catch (e) {
      addWarning(warnings, cd.offset, `Cannot parse local header for "${cd.displayName}": ${e.message}`);
      entries.push(entry);
      continue;
    }
    entry.lfh = lfh;

    if (lfh.rawName.length !== cd.rawName.length || !lfh.rawName.every((b, k) => b === cd.rawName[k])) {
      addWarning(warnings, lfh.offset, `Local header name differs from central directory name for entry #${i}`);
    }
    if (lfh.method !== cd.method) {
      addWarning(
        warnings,
        lfh.offset,
        `Local header method ${lfh.method} differs from central directory method ${cd.method} for "${cd.displayName}"`,
      );
    }
    if (lfh.flags !== cd.flags) {
      addWarning(
        warnings,
        lfh.offset,
        `Local header flags 0x${formatHex(lfh.flags, 4)} differ from central directory flags 0x${formatHex(cd.flags, 4)} for "${cd.displayName}"`,
      );
    }
    if (!entry.hasDataDescriptor) {
      if (lfh.crc !== cd.crc) {
        addWarning(warnings, lfh.offset, `Local header CRC differs from central directory CRC for "${cd.displayName}"`);
      }
      if (lfh.compressedSize !== cd.compressedSize) {
        addWarning(
          warnings,
          lfh.offset,
          `Local header compressed size ${lfh.compressedSize} differs from central directory ${cd.compressedSize} for "${cd.displayName}"`,
        );
      }
      if (lfh.uncompressedSize !== cd.uncompressedSize) {
        addWarning(
          warnings,
          lfh.offset,
          `Local header uncompressed size ${lfh.uncompressedSize} differs from central directory ${cd.uncompressedSize} for "${cd.displayName}"`,
        );
      }
    }

    entry.lfhRecord = makeRecord(
      'LFH',
      lfh.offset,
      Math.min(30 + lfh.nameLen, bytes.length - lfh.offset),
      'LFH',
      `"${lfh.displayName}"`,
      `v${versionText(lfh.versionNeeded)} flags=0x${formatHex(lfh.flags, 4)} method=${methodName(lfh.method)}`,
      lfh.fields,
      { entryIndex: i, title: `Local File Header — "${lfh.displayName}"` },
    );
    records.push(entry.lfhRecord);
    const lfhExtras = extraRecords(lfh.extra.fields, i, 'Local');
    entry.extraLfh = lfh.extra.fields;
    records.push(...lfhExtras);

    const dataOffset = lfh.dataOff;
    if (dataOffset > bytes.length) {
      addWarning(warnings, lfh.offset, `Payload of "${cd.displayName}" starts past the end of the file`);
      entry.dataOffset = dataOffset;
      entry.dataEnd = dataOffset;
    } else {
      const effective = Math.min(cd.compressedSize, bytes.length - dataOffset);
      entry.dataOffset = dataOffset;
      entry.dataEnd = dataOffset + effective;
      if (effective < cd.compressedSize) {
        addWarning(
          warnings,
          dataOffset,
          `Payload of "${cd.displayName}" is truncated: expected ${cd.compressedSize} bytes, found ${effective}`,
        );
      }
      const method = methodName(cd.method);
      const dataRecord = makeRecord(
        'DATA',
        dataOffset,
        effective,
        'DATA',
        `"${cd.displayName}" len=${cd.compressedSize}`,
        cd.flags & 1 ? `${method} payload — encrypted, stream not decoded` : method === 'DEFLATE' ? 'DEFLATE stream (open entry to disassemble)' : `${method} payload`,
        [
          { name: 'Entry', value: `#${i} ${quoteText(cd.displayName, 80)}` },
          { name: 'Compression method', value: `${cd.method} (${method})` },
          { name: 'Compressed size', value: `${cd.compressedSize} bytes` },
          { name: 'Uncompressed size', value: `${cd.uncompressedSize} bytes` },
          { name: 'Payload offset', value: `0x${formatHex(dataOffset, 8)}` },
          { name: 'CRC-32', value: `0x${formatHex(cd.crc, 8)}` },
          { name: 'Encrypted', value: cd.flags & 1 ? 'yes' : 'no' },
        ],
        { entryIndex: i, title: `Payload data — "${cd.displayName}"` },
      );
      entry.dataRecord = dataRecord;
      records.push(dataRecord);

      if (entry.hasDataDescriptor) {
        const usesZip64 =
          cd.hasZip64Extra ||
          lfh.hasZip64Extra ||
          cd.compressedSize > 0xffffffff ||
          cd.uncompressedSize > 0xffffffff;
        const dd = parseDataDescriptor(bytes, dataOffset + cd.compressedSize, entry, usesZip64, warnings);
        if (dd) {
          const ddRecord = makeRecord(
            'DD',
            dd.offset,
            dd.size,
            dd.mnemonic,
            dd.operands,
            dd.comment,
            dd.fields,
            { entryIndex: i, title: dd.title },
          );
          entry.ddRecord = ddRecord;
          records.push(ddRecord);
        }
      }
    }

    entries.push(entry);
  }

  // Fill coverage gaps (prepended data, alignment padding, trailing junk).
  const sorted = [...records].sort((a, b) => a.offset - b.offset);
  const finalRecords = [];
  let cursor = 0;
  for (const rec of sorted) {
    if (rec.offset > cursor) {
      const size = rec.offset - cursor;
      const isPrefix = cursor === 0;
      const note = isPrefix
        ? `${size} byte(s) before the first ZIP record (prepended data?)`
        : `${size} unparsed byte(s) between records`;
      if (!isPrefix) addWarning(warnings, cursor, `${size} unparsed byte(s) between ZIP records`);
      finalRecords.push(makeGapRecord(bytes, cursor, size, note));
    } else if (rec.offset < cursor) {
      addWarning(
        warnings,
        rec.offset,
        `Record ${rec.mnemonic} at 0x${formatHex(rec.offset, 8)} overlaps the previous region by ${cursor - rec.offset} byte(s)`,
      );
    }
    if (rec.offset >= cursor) {
      finalRecords.push(rec);
      cursor = rec.offset + rec.size;
    } else {
      // Still keep the record visible; sorted order is preserved.
      finalRecords.push(rec);
    }
  }
  if (cursor < bytes.length) {
    const size = bytes.length - cursor;
    addWarning(warnings, cursor, `${size} trailing byte(s) after the last ZIP record`);
    finalRecords.push(makeGapRecord(bytes, cursor, size, `${size} trailing byte(s)`));
  }
  for (let i = 0; i < finalRecords.length; i++) finalRecords[i].index = i;

  const methodCounts = {};
  const extCounts = {};
  for (const e of entries) {
    methodCounts[e.methodName] = (methodCounts[e.methodName] || 0) + 1;
    for (const f of cdNameExtras(e)) {
      extCounts[f] = (extCounts[f] || 0) + 1;
    }
  }
  function cdNameExtras(entry) {
    return (entry.cdfh.extra?.fields || [])
      .filter((f) => f.kind === 'field')
      .map((f) => f.type || `0x${formatHex(f.id, 4)}`);
  }

  const totalCompressed = entries.reduce((sum, e) => sum + e.compressedSize, 0);
  const totalUncompressed = entries.reduce((sum, e) => sum + e.uncompressedSize, 0);

  return {
    format: 'zip',
    bytes,
    size: bytes.length,
    entries,
    records: finalRecords,
    warnings,
    eocdOffset,
    eocdRecord,
    locator,
    zip64,
    baseOffset,
    cdOffset: cdStart,
    cdSize,
    archiveComment,
    stats: {
      entries: entries.length,
      declaredEntries: entriesTotal,
      compressedBytes: totalCompressed,
      uncompressedBytes: totalUncompressed,
      ratio: formatPercent(totalCompressed, totalUncompressed),
      methods: methodCounts,
      extraFields: extCounts,
      records: finalRecords.length,
      warnings: warnings.length,
    },
  };
}

function tarType(type) {
  return type || 'ZIP64_LOC';
}

export { decodeCp437, hex4, hex8 };
