// Byte-level helpers shared by every format module.

export function u16(bytes, offset) {
  return (bytes[offset] | (bytes[offset + 1] << 8)) >>> 0;
}

export function u32(bytes, offset) {
  return (
    (bytes[offset] |
      (bytes[offset + 1] << 8) |
      (bytes[offset + 2] << 16) |
      (bytes[offset + 3] << 24)) >>>
    0
  );
}

export function u64(bytes, offset) {
  const low = u32(bytes, offset);
  const high = u32(bytes, offset + 4);
  if (high > 0x1fffff) {
    throw new RangeError(`64-bit value at 0x${formatHex(offset, 8)} exceeds JavaScript safe integers`);
  }
  return high * 0x100000000 + low;
}

export function u64Big(bytes, offset) {
  return (BigInt(u32(bytes, offset + 4)) << 32n) | BigInt(u32(bytes, offset));
}

export function formatHex(value, width = 2) {
  if (typeof value === 'bigint') {
    return value.toString(16).toUpperCase().padStart(width, '0');
  }
  return (value >>> 0).toString(16).toUpperCase().padStart(width, '0');
}

export function hex2(value) {
  return `0x${formatHex(value, 2)}`;
}

export function hex4(value) {
  return `0x${formatHex(value, 4)}`;
}

export function hex8(value) {
  return `0x${formatHex(value, 8)}`;
}

export function formatDecimal(value) {
  return Number(value).toLocaleString('en-US');
}

export function quoteText(text, max = 56) {
  let out = '"';
  let count = 0;
  for (const ch of String(text)) {
    if (count >= max) {
      out += '…';
      break;
    }
    const code = ch.codePointAt(0);
    if (ch === '"') out += '\\"';
    else if (ch === '\\') out += '\\\\';
    else if (ch === '\n') out += '\\n';
    else if (ch === '\r') out += '\\r';
    else if (ch === '\t') out += '\\t';
    else if (code < 0x20 || code === 0x7f) out += `\\x${formatHex(code, 2)}`;
    else out += ch;
    count += 1;
  }
  return `${out}"`;
}

export function printableChar(code) {
  if (code >= 0x20 && code <= 0x7e) return String.fromCharCode(code);
  if (code === 0x09) return '\\t';
  if (code === 0x0a) return '\\n';
  if (code === 0x0d) return '\\r';
  return '.';
}

export function charLiteral(code) {
  if (code >= 0x20 && code <= 0x7e) {
    const ch = String.fromCharCode(code);
    return `'${ch === "'" ? "\\'" : ch === '\\' ? '\\\\' : ch}'`;
  }
  return `<${hex2(code)}>`;
}

export function asciiPreview(bytes, max = 32, start = 0, length = bytes.length - start) {
  const end = Math.min(bytes.length, start + Math.min(length, max));
  let out = '';
  for (let i = start; i < end; i++) out += printableChar(bytes[i]);
  if (start + length > end) out += '…';
  return out;
}

export function hexPreview(bytes, max = 16, start = 0, length = bytes.length - start) {
  const end = Math.min(bytes.length, start + Math.min(length, max));
  const parts = [];
  for (let i = start; i < end; i++) parts.push(formatHex(bytes[i], 2));
  if (start + length > end) parts.push('…');
  return parts.join(' ');
}

export function bytesToBase64(bytes) {
  let binary = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    const slice = bytes.subarray(i, i + chunk);
    let part = '';
    for (let j = 0; j < slice.length; j++) part += String.fromCharCode(slice[j]);
    binary += part;
  }
  return btoa(binary);
}

export function base64ToBytes(text) {
  const binary = atob(text);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

export function decodeUtf8(bytes, fatal = false) {
  return new TextDecoder('utf-8', { fatal }).decode(bytes);
}

export function encodeUtf8(text) {
  return new TextEncoder().encode(text);
}

// Code page 437, bytes 0x80..0xFF. ZIP names without the UTF-8 flag use it.
const CP437_HIGH =
  'ÇüéâäàåçêëèïîìÄÅÉæÆôöòûùÿÖÜ¢£¥₧ƒ' +
  'áíóúñÑªº¿⌐¬½¼¡«»' +
  '░▒▓│┤╡╢╖╕╣║╗╝╜╛┐' +
  '└┴┬├─┼╞╟╚╔╩╦╠═╬╧' +
  '╨╤╥╙╘╒╓╫╪┘┌█▄▌▐▀' +
  'αßΓπΣσµτΦΘΩδ∞φε∩' +
  '≡±≥≤⌠⌡÷≈°∙·√ⁿ²■\u00a0';

export function decodeCp437(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    if (b < 0x80) out += String.fromCharCode(b);
    else out += CP437_HIGH[b - 0x80] ?? '?';
  }
  return out;
}

export function decodeZipString(bytes, utf8Flag) {
  if (utf8Flag) {
    try {
      return decodeUtf8(bytes, true);
    } catch {
      return decodeUtf8(bytes, false);
    }
  }
  return decodeCp437(bytes);
}

export function formatDosDateTime(time, date) {
  const year = 1980 + ((date >>> 9) & 0x7f);
  const month = (date >>> 5) & 0x0f;
  const day = date & 0x1f;
  const hour = (time >>> 11) & 0x1f;
  const minute = (time >>> 5) & 0x3f;
  const second = (time & 0x1f) * 2;
  const pad = (v, n = 2) => String(v).padStart(n, '0');
  return `${pad(year, 4)}-${pad(month)}-${pad(day)} ${pad(hour)}:${pad(minute)}:${pad(second)}`;
}

export function formatUnixTime(seconds) {
  if (!Number.isFinite(seconds)) return String(seconds);
  const d = new Date(seconds * 1000);
  if (Number.isNaN(d.getTime())) return `${seconds}`;
  return `${d.toISOString().slice(0, 19).replace('T', ' ')} UTC`;
}

const FILETIME_EPOCH_DIFF_MS = 11644473600000n;
const MAX_DATE_MS = 8640000000000000n;

export function formatFiletime(value) {
  // Windows FILETIME: 100 ns ticks since 1601-01-01 UTC.
  let ticks;
  try {
    ticks = typeof value === 'bigint' ? value : BigInt(Math.trunc(Number(value)));
  } catch {
    return String(value);
  }
  const millis = ticks / 10000n - FILETIME_EPOCH_DIFF_MS;
  if (millis < -MAX_DATE_MS || millis > MAX_DATE_MS) {
    return `${ticks} (0x${formatHex(ticks, 16)})`;
  }
  const d = new Date(Number(millis));
  if (Number.isNaN(d.getTime())) return `${ticks}`;
  const match = /^([+-]\d{6}-\d{2}-\d{2}|\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})/.exec(d.toISOString());
  if (!match) return `${ticks}`;
  return `${match[1]} ${match[2]} UTC`;
}

export function formatPercent(compressed, uncompressed) {
  if (!uncompressed) return '—';
  const saved = (1 - compressed / uncompressed) * 100;
  return `${saved.toFixed(1)}%`;
}

export function formatBitAddress(bitOffset) {
  const byte = Math.floor(bitOffset / 8);
  const bit = bitOffset % 8;
  return `${formatHex(byte, 6)}.${bit}`;
}

export function clamp(value, min, max) {
  return Math.max(min, Math.min(max, value));
}

export function safeNumber(value, fallback = 0) {
  return Number.isSafeInteger(value) && value >= 0 ? value : fallback;
}
