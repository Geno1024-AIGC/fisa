// ZIP extra-field parser (APPNOTE.TXT §4.5) with decoders for common IDs.

import { crc32 } from '../../core/crc32.js';
import {
  decodeUtf8,
  formatFiletime,
  formatHex,
  formatUnixTime,
  hex4,
  hex8,
  hexPreview,
  quoteText,
  u16,
  u32,
  u64,
  u64Big,
} from '../../core/bytes.js';

export const EXTRA_NAMES = {
  0x0001: 'Zip64 Extended Information',
  0x000a: 'NTFS Timestamps',
  0x5455: 'Extended Timestamp',
  0x6375: 'Info-ZIP Unicode Comment',
  0x7075: 'Info-ZIP Unicode Path',
  0x7875: 'Info-ZIP New Unix',
  0x9901: 'WinZip AES',
  0xd935: 'Android Gradle Alignment',
};

function decodeZip64(data, context) {
  const fields = [];
  const values = {};
  let pos = 0;
  const read = (name, key) => {
    if (pos + 8 > data.length) {
      fields.push({ name: `${name}`, value: '(missing — truncated extra field)' });
      return;
    }
    const value = u64(data, pos);
    pos += 8;
    fields.push({ name, value: `${value} (0x${formatHex(value >>> 0, 8)}${value > 0xffffffff ? '…' : ''})`, note: `8 bytes at extra+${pos - 8}` });
    values[key] = value;
  };

  if (context.headerType === 'LFH') {
    read('Original Size (uncompressed)', 'uncompressed');
    if (pos < data.length) read('Compressed Size', 'compressed');
  } else {
    const need = context.need || {};
    if (need.uncompressed) read('Original Size (uncompressed)', 'uncompressed');
    if (need.compressed) read('Compressed Size', 'compressed');
    if (need.localHeaderOffset) read('Relative Header Offset', 'localHeaderOffset');
    if (need.diskStart) read('Disk Start Number', 'diskStart');
    if (fields.length === 0) {
      // Some writers include Zip64 data without saturating the 32-bit fields.
      while (pos + 8 <= data.length) {
        const value = u64(data, pos);
        fields.push({ name: `Value[${fields.length}]`, value: `${value}`, note: `8 bytes at extra+${pos}` });
        pos += 8;
      }
    }
  }
  if (pos < data.length) {
    fields.push({ name: 'Trailing bytes', value: hexPreview(data, 16, pos) });
  }
  if (fields.length === 0) fields.push({ name: 'Data', value: '(empty)' });
  return {
    type: EXTRA_NAMES[0x0001],
    summary: fields[0] ? `${fields[0].name}=${fields[0].value}` : 'empty',
    fields,
    values,
  };
}

function readUnix32(data, pos, label, key, fields, values) {
  if (pos + 4 > data.length) {
    fields.push({ name: label, value: '(missing — truncated)' });
    return pos;
  }
  const seconds = u32(data, pos);
  values[key] = seconds;
  fields.push({
    name: label,
    value: `${seconds} → ${formatUnixTime(seconds)}`,
    note: `4 bytes at extra+${pos}`,
  });
  return pos + 4;
}

function decodeExtendedTimestamp(data, context) {
  const fields = [];
  const values = {};
  if (data.length === 0) {
    return { type: EXTRA_NAMES[0x5455], summary: 'empty', fields: [{ name: 'Flags', value: '(missing)' }] };
  }
  const flags = data[0];
  fields.push({
    name: 'Flags',
    value: `0x${formatHex(flags, 2)}${flags & 1 ? ' mtime' : ''}${flags & 2 ? ' atime' : ''}${flags & 4 ? ' ctime' : ''}`,
  });
  let pos = 1;
  if (flags & 1) pos = readUnix32(data, pos, 'Modification time', 'mtime', fields, values);
  if (flags & 2) pos = readUnix32(data, pos, 'Access time', 'atime', fields, values);
  if (flags & 4) pos = readUnix32(data, pos, 'Creation time', 'ctime', fields, values);
  if (pos < data.length) {
    fields.push({ name: 'Trailing bytes', value: hexPreview(data, 16, pos) });
  }
  return {
    type: EXTRA_NAMES[0x5455],
    summary: fields.slice(1).map((f) => `${f.name.replace(' time', '')}=${String(f.value).split(' → ')[0]}`).join(' ') || 'flags only',
    fields,
    values,
  };
}

function decodeNewUnix(data) {
  const fields = [];
  const values = {};
  if (data.length === 0) {
    return { type: EXTRA_NAMES[0x7875], summary: 'empty', fields: [{ name: 'Data', value: '(empty)' }] };
  }
  const version = data[0];
  fields.push({ name: 'Version', value: `${version}` });
  let pos = 1;
  const readId = (label, key) => {
    if (pos >= data.length) {
      fields.push({ name: label, value: '(missing)' });
      return;
    }
    const size = data[pos];
    pos += 1;
    if (pos + size > data.length) {
      fields.push({ name: label, value: `(truncated: needs ${size} bytes)` });
      pos = data.length;
      return;
    }
    let value = 0;
    for (let i = 0; i < size; i++) value += data[pos + i] * 2 ** (8 * i);
    values[key] = value;
    fields.push({
      name: label,
      value: `${value} (${size} byte${size === 1 ? '' : 's'}, LE)`,
      note: `extra+${pos}..${pos + size}`,
    });
    pos += size;
  };
  readId('User ID', 'uid');
  readId('Group ID', 'gid');
  return {
    type: EXTRA_NAMES[0x7875],
    summary: `uid=${values.uid ?? '?'} gid=${values.gid ?? '?'}`,
    fields,
    values,
  };
}

function decodeUnicodeField(data, context, isComment) {
  const id = isComment ? 0x6375 : 0x7075;
  const label = isComment ? 'Comment' : 'Path';
  const fields = [];
  const values = {};
  if (data.length < 5) {
    return {
      type: EXTRA_NAMES[id],
      summary: '(truncated)',
      fields: [{ name: 'Data', value: hexPreview(data, 16) }],
    };
  }
  const version = data[0];
  const nameCrc = u32(data, 1);
  let name = '';
  try {
    name = decodeUtf8(data.subarray(5), true);
  } catch {
    name = decodeUtf8(data.subarray(5), false);
  }
  const raw = isComment ? context.rawComment : context.rawName;
  const matches = raw ? crc32(raw) === nameCrc : null;
  values.unicodeName = name;
  if (isComment) values.unicodeComment = name;
  fields.push({ name: 'Version', value: `${version}` });
  fields.push({ name: 'CRC-32 of original name', value: `0x${formatHex(nameCrc, 8)}` });
  fields.push({
    name: `Unicode ${label.toLowerCase()}`,
    value: quoteText(name, 80),
  });
  if (matches !== null) {
    fields.push({
      name: 'CRC check',
      value: matches ? 'matches the header field' : 'does NOT match the header field (ignored by some tools)',
    });
  }
  return {
    type: EXTRA_NAMES[id],
    summary: quoteText(name, 40),
    fields,
    values: matches === false ? {} : values,
  };
}

function decodeAes(data) {
  const fields = [];
  if (data.length < 7) {
    return { type: EXTRA_NAMES[0x9901], summary: '(truncated)', fields: [{ name: 'Data', value: hexPreview(data, 16) }] };
  }
  const version = u16(data, 0);
  const vendor = String.fromCharCode(data[2], data[3]);
  const strength = data[4];
  const actualMethod = u16(data, 5);
  const strengthName = { 1: 'AES-128', 2: 'AES-192', 3: 'AES-256' }[strength] || `unknown (${strength})`;
  fields.push({ name: 'Version', value: `${version}` });
  fields.push({ name: 'Vendor ID', value: quoteText(vendor) });
  fields.push({ name: 'Encryption strength', value: `${strength} → ${strengthName}` });
  fields.push({ name: 'Actual compression method', value: `${actualMethod}` });
  return {
    type: EXTRA_NAMES[0x9901],
    summary: `${strengthName}, method ${actualMethod}`,
    fields,
    values: { aes: true, aesStrength: strength, actualMethod },
  };
}

function decodeNtfs(data) {
  const fields = [];
  if (data.length < 4) {
    return { type: EXTRA_NAMES[0x000a], summary: '(truncated)', fields: [{ name: 'Data', value: hexPreview(data, 16) }] };
  }
  fields.push({ name: 'Reserved', value: `0x${formatHex(u32(data, 0), 8)}` });
  let pos = 4;
  while (pos + 4 <= data.length) {
    const tag = u16(data, pos);
    const size = u16(data, pos + 2);
    const start = pos + 4;
    if (start + size > data.length) {
      fields.push({ name: `Tag 0x${formatHex(tag, 4)}`, value: `(truncated: needs ${size} bytes)` });
      break;
    }
    if (tag === 0x0001 && size >= 24) {
      const mtime = u64Big(data, start);
      const atime = u64Big(data, start + 8);
      const ctime = u64Big(data, start + 16);
      fields.push({ name: 'Modification time', value: formatFiletime(mtime) });
      fields.push({ name: 'Access time', value: formatFiletime(atime) });
      fields.push({ name: 'Creation time', value: formatFiletime(ctime) });
    } else {
      fields.push({ name: `Tag 0x${formatHex(tag, 4)} (${size} bytes)`, value: hexPreview(data, 16, start, size) });
    }
    pos = start + size;
  }
  return {
    type: EXTRA_NAMES[0x000a],
    summary: fields[1] ? fields[1].value : `${fields.length} field(s)`,
    fields,
  };
}

function decodeAndroidAlignment(data) {
  const fields = [];
  if (data.length < 2) {
    return { type: EXTRA_NAMES[0xd935], summary: '(truncated)', fields: [{ name: 'Data', value: hexPreview(data, 16) }] };
  }
  const alignment = u16(data, 0);
  fields.push({ name: 'Alignment', value: `${alignment} bytes` });
  fields.push({ name: 'Padding', value: `${Math.max(0, data.length - 2)} bytes` });
  return {
    type: EXTRA_NAMES[0xd935],
    summary: `alignment=${alignment}`,
    fields,
  };
}

export function decodeExtra(id, data, context = {}) {
  try {
    switch (id) {
      case 0x0001:
        return decodeZip64(data, context);
      case 0x000a:
        return decodeNtfs(data);
      case 0x5455:
        return decodeExtendedTimestamp(data, context);
      case 0x6375:
        return decodeUnicodeField(data, context, true);
      case 0x7075:
        return decodeUnicodeField(data, context, false);
      case 0x7875:
        return decodeNewUnix(data);
      case 0x9901:
        return decodeAes(data);
      case 0xd935:
        return decodeAndroidAlignment(data);
      default:
        return {
          type: EXTRA_NAMES[id] || `Unknown (0x${formatHex(id, 4)})`,
          summary: `${data.length} byte${data.length === 1 ? '' : 's'}${data.length ? `: ${hexPreview(data, 12)}` : ''}`,
          fields: [{ name: 'Raw data', value: data.length ? hexPreview(data, 32) : '(empty)' }],
        };
    }
  } catch (e) {
    return {
      type: EXTRA_NAMES[id] || `Unknown (0x${formatHex(id, 4)})`,
      summary: `malformed (${e.message})`,
      fields: [{ name: 'Raw data', value: hexPreview(data, 32) }],
      parseError: e.message,
    };
  }
}

/**
 * Split an extra-field area into descriptors covering the entire byte range.
 * Returns per-field records plus warnings for malformed trailing fragments.
 */
export function parseExtraFields(bytes, start, length, context = {}) {
  const fields = [];
  const warnings = [];
  let pos = 0;
  while (pos < length) {
    const abs = start + pos;
    if (pos + 4 > length) {
      const rest = length - pos;
      warnings.push({
        offset: abs,
        message: `Extra field has ${rest} trailing byte${rest === 1 ? '' : 's'} without a complete header`,
      });
      fields.push({
        kind: 'raw',
        offset: abs,
        size: rest,
        type: 'Trailing bytes',
        summary: hexPreview(bytes, 16, abs, rest),
        fields: [{ name: 'Raw bytes', value: hexPreview(bytes, 32, abs, rest) }],
        warnings: [`${rest} trailing byte(s)`],
      });
      pos = length;
      break;
    }
    const id = u16(bytes, abs);
    const declaredSize = u16(bytes, abs + 2);
    if (pos + 4 + declaredSize > length) {
      const usable = length - pos - 4;
      const data = bytes.subarray(abs + 4, abs + 4 + usable);
      const decoded = decodeExtra(id, data, context);
      warnings.push({
        offset: abs,
        message: `Extra field 0x${formatHex(id, 4)} declares ${declaredSize} bytes but only ${usable} remain`,
      });
      fields.push({
        kind: 'field',
        offset: abs,
        size: length - pos,
        declaredSize,
        truncated: true,
        id,
        idHex: hex4(id),
        type: decoded.type,
        summary: decoded.summary,
        fields: [
          ...decoded.fields,
          { name: 'Declared size', value: `${declaredSize} bytes (truncated to ${usable})` },
        ],
        values: decoded.values || null,
        parseError: `truncated extra field (declared ${declaredSize}, usable ${usable})`,
      });
      pos = length;
      break;
    }
    const size = declaredSize;
    const data = bytes.subarray(abs + 4, abs + 4 + size);
    const decoded = decodeExtra(id, data, context);
    fields.push({
      kind: 'field',
      offset: abs,
      size: 4 + size,
      declaredSize: size,
      id,
      idHex: hex4(id),
      type: decoded.type,
      summary: decoded.summary,
      fields: decoded.fields,
      values: decoded.values || null,
      parseError: decoded.parseError || null,
    });
    if (decoded.parseError) {
      warnings.push({
        offset: abs,
        message: `Extra field 0x${formatHex(id, 4)} is malformed: ${decoded.parseError}`,
      });
    }
    pos += 4 + size;
  }
  return { fields, warnings };
}

export { hex8 };
