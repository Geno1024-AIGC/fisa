// fisa lab — alternate UI. Reuses the same core/format modules as src/app.js.

import {
  asciiPreview,
  base64ToBytes,
  formatBitAddress,
  formatDecimal,
  formatHex,
  formatPercent,
  hex2,
  hex8,
  hexPreview,
  quoteText,
} from './core/bytes.js';
import { crc32 } from './core/crc32.js';
import { disassembleDeflate, disassemblyToText } from './formats/deflate/disasm.js';
import { jpegDisassemblyToText, looksLikeJpeg, parseJpeg } from './formats/jpeg/parser.js';
import { parseZip } from './formats/zip/parser.js';
import { DEMO_ZIP_BASE64 } from './demo-data.js';
import { DEMO_JPEG_BASE64 } from './demo-jpeg.js';

const $ = (selector) => document.querySelector(selector);
const esc = (value) =>
  String(value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');

const MAX_INSTRUCTION_ROWS = 6000;
const RENDER_STEP = 4000;
const OUTPUT_LIMIT = 64 * 1024 * 1024;
const SIDEBAR_CAP = 400;

const KIND_COLORS = {
  LFH: 'var(--k-lfh)',
  DATA: 'var(--k-data)',
  CDFH: 'var(--k-cdfh)',
  EOCD: 'var(--k-eocd)',
  EXTRA: 'var(--k-extra)',
  DD: 'var(--k-dd)',
  GAP: 'var(--k-gap)',
  PAD: 'var(--k-gap)',
  SOI: 'var(--k-soi)',
  APP: 'var(--k-app)',
  COM: 'var(--k-com)',
  DQT: 'var(--k-dqt)',
  DHT: 'var(--k-dht)',
  SOF: 'var(--k-sof)',
  DRI: 'var(--k-dri)',
  SOS: 'var(--k-sos)',
  SCAN: 'var(--k-scan)',
  RST: 'var(--k-rst)',
  EOI: 'var(--k-eoi)',
};

const state = {
  archive: null,
  format: null, // zip | jpeg
  fileName: '',
  error: null,
  view: 'entry', // entry | container | warnings
  tab: 'stream', // stream | headers | hex
  entryIndex: null,
  recordIndex: null,
  instructionId: null,
  showSetup: true,
  rowLimit: MAX_INSTRUCTION_ROWS,
  recordRenderLimit: SIDEBAR_CAP,
  entryFilter: '',
  hexStart: 0,
  hexRows: 256,
  disasm: new Map(),
  verify: new Map(),
};

let APP_VERSION = null;
try {
  const versionModule = await import('./version.js');
  APP_VERSION = versionModule.VERSION || null;
} catch {
  APP_VERSION = null;
}

let toastTimer = 0;
function toast(message, isError = false) {
  const el = $('#toast');
  if (!el) return;
  el.textContent = message;
  el.classList.toggle('error', isError);
  el.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.remove('show'), 3400);
}

function formatSize(size) {
  if (size < 1024) return `${formatDecimal(size)} B`;
  if (size < 1024 * 1024) return `${(size / 1024).toFixed(1)} KB`;
  return `${(size / 1024 / 1024).toFixed(2)} MB`;
}

function isJpeg() {
  return state.archive?.format === 'jpeg';
}

function currentEntry() {
  return state.archive && state.entryIndex != null
    ? state.archive.entries[state.entryIndex] ?? null
    : null;
}

function payloadOf(entry) {
  if (!state.archive) return new Uint8Array(0);
  if (isJpeg() && entry.payload) return entry.payload;
  if (entry.dataOffset == null || entry.dataEnd == null) return new Uint8Array(0);
  return state.archive.bytes.subarray(entry.dataOffset, entry.dataEnd);
}

function getDisasm(entry, limit = state.rowLimit) {
  if (isJpeg()) {
    return entry.disassembly || { instructions: [], truncated: false, error: null };
  }
  const cached = state.disasm.get(entry.index);
  if (cached && (cached.limit >= limit || cached.result.complete || cached.result.error)) {
    return cached.result;
  }
  const result = disassembleDeflate(payloadOf(entry), {
    maxInstructions: limit,
    maxOutput: OUTPUT_LIMIT,
  });
  state.disasm.set(entry.index, { limit, result });
  state.verify.delete(entry.index);
  return result;
}

function getVerify(entry) {
  if (isJpeg()) {
    if (entry.disassembly) {
      const d = entry.disassembly;
      const tone = d.error ? 'bad' : d.truncated ? 'warn' : 'ok';
      return {
        status: d.error ? 'error' : d.truncated ? 'truncated' : 'verified',
        tone,
        icon: d.error ? '✕' : d.truncated ? '!' : '✓',
        title: d.error ? 'JPEG 熵码流解码失败' : d.truncated ? '熵码流未完整解码' : '基线熵码流校验通过',
        detail: d.error
          ? `bit ${d.error.bitOffset} · ${d.error.message}`
          : `${d.mcuCount} / ${d.expectedMCUs} MCU · ${d.blockCount} 块 · ${formatDecimal(d.instructions.length)} 条指令`,
        checks: [
          { label: 'MCU 覆盖', tone: !d.error && !d.truncated ? 'ok' : 'warn', value: `${d.mcuCount} / ${d.expectedMCUs}` },
          { label: '熵码长度', tone: 'ok', value: `${formatDecimal(d.totalBits / 8)} B · 已用 ${formatDecimal(d.usedBits)} bit` },
          { label: 'DC 校验', tone: 'ok', value: String(d.dcChecksum) },
        ],
        result: d,
      };
    }
    const fields = entry.fields || [];
    return {
      status: 'marker',
      tone: state.archive.warnings.length ? 'warn' : 'ok',
      icon: state.archive.warnings.length ? '!' : '✓',
      title: `${entry.badge} 标记段`,
      detail: `${formatDecimal(entry.dataEnd - entry.dataOffset)} B · ${fields.length} 个字段`,
      checks: [],
      result: null,
    };
  }
  if (entry.encrypted) {
    return { status: 'encrypted', tone: 'warn', icon: '!', title: '条目已加密', detail: '通用标志位 bit 0 置位；加密载荷不在当前 ZIP ISA 支持范围内。', checks: [] };
  }
  if (entry.method === 8) {
    const result = getDisasm(entry);
    if (result.truncated) {
      return { status: 'truncated', tone: 'warn', icon: '…', title: '尚未完整解码', detail: `达到 ${formatDecimal(result.instructions.length)} 条显示上限；继续解码后可校验 CRC-32。`, checks: [], result };
    }
    if (result.error) {
      return { status: 'error', tone: 'bad', icon: '✕', title: 'DEFLATE 解码失败', detail: `bit ${result.error.bitOffset} · ${result.error.message}`, checks: [], result };
    }
    const sizeOk = result.outputSize === entry.uncompressedSize;
    const crcOk = result.crc32 === entry.crc32;
    const checks = [
      { label: '解压大小', tone: sizeOk ? 'ok' : 'bad', value: `实际 ${formatDecimal(result.outputSize)} B · 期望 ${formatDecimal(entry.uncompressedSize)} B` },
      { label: 'CRC-32', tone: crcOk ? 'ok' : 'bad', value: `0x${formatHex(result.crc32, 8)} · 期望 0x${formatHex(entry.crc32, 8)}` },
    ];
    if (result.leftoverBytes) checks.push({ label: '尾部字节', tone: 'warn', value: `${result.leftoverBytes} B 未参与解码` });
    return {
      status: sizeOk && crcOk ? (result.leftoverBytes ? 'verified-warn' : 'verified') : 'mismatch',
      tone: sizeOk && crcOk && !result.leftoverBytes ? 'ok' : result.leftoverBytes ? 'warn' : 'bad',
      icon: sizeOk && crcOk ? (result.leftoverBytes ? '!' : '✓') : '✕',
      title: sizeOk && crcOk ? 'CRC-32 与解压大小一致' : '校验失败：解压结果与目录记录不一致',
      detail: `输出 ${formatDecimal(result.outputSize)} B · ${formatDecimal(result.instructions.length)} 条指令 · CRC 0x${formatHex(result.crc32 ?? 0, 8)}`,
      checks,
      result,
    };
  }
  if (entry.method === 0) {
    const payload = payloadOf(entry);
    const actualCrc = payload.length <= 128 * 1024 * 1024 ? crc32(payload) : null;
    const sizeOk = payload.length === entry.uncompressedSize;
    const crcOk = actualCrc == null ? null : actualCrc === entry.crc32;
    const checks = [
      { label: '原始大小', tone: sizeOk ? 'ok' : 'bad', value: `${formatDecimal(payload.length)} B · 期望 ${formatDecimal(entry.uncompressedSize)} B` },
      { label: 'CRC-32', tone: crcOk == null ? 'warn' : crcOk ? 'ok' : 'bad', value: actualCrc == null ? '载荷过大，跳过' : `0x${formatHex(actualCrc, 8)} · 期望 0x${formatHex(entry.crc32, 8)}` },
    ];
    const ok = sizeOk && crcOk === true;
    return {
      status: ok ? 'verified' : actualCrc == null ? 'partial' : 'mismatch',
      tone: ok ? 'ok' : actualCrc == null ? 'warn' : 'bad',
      icon: ok ? '✓' : actualCrc == null ? '…' : '✕',
      title: ok ? 'STORED 原始数据校验通过' : actualCrc == null ? '仅校验大小' : '校验失败：STORED 数据不一致',
      detail: `原始数据 ${formatDecimal(payload.length)} B，按原样输出`,
      checks,
      result: null,
      output: payload,
    };
  }
  return {
    status: 'unsupported',
    tone: 'warn',
    icon: '—',
    title: `暂不支持的压缩方法 ${entry.method} (${entry.methodName})`,
    detail: '当前只反汇编 STORED 与 DEFLATE；容器视图仍保留原始载荷字节。',
    checks: [],
    result: null,
  };
}

/* ------------------------------ loaders ------------------------------ */

function loadBytes(bytes, name) {
  try {
    const archive = looksLikeJpeg(bytes)
      ? parseJpeg(bytes, { fileName: name, maxInstructions: MAX_INSTRUCTION_ROWS })
      : parseZip(bytes);
    state.archive = archive;
    state.format = archive.format;
    state.fileName = name;
    state.error = null;
    state.view = 'entry';
    state.tab = 'stream';
    state.entryIndex = archive.entries.length ? 0 : null;
    state.recordIndex = null;
    state.instructionId = null;
    state.rowLimit = MAX_INSTRUCTION_ROWS;
    state.recordRenderLimit = SIDEBAR_CAP;
    state.disasm.clear();
    state.verify.clear();
    state.hexStart = 0;
    if (archive.warnings.length) {
      toast(`已载入 ${name}，发现 ${archive.warnings.length} 条结构警告`);
    } else {
      toast(`已载入 ${name} · ${archive.entries.length} 个条目`);
    }
    renderAll();
  } catch (e) {
    state.archive = null;
    state.format = null;
    state.fileName = name;
    state.error = e;
    state.entryIndex = null;
    state.recordIndex = null;
    state.instructionId = null;
    renderAll();
    toast(`无法解析 ${name}：${e.message}`, true);
  }
}

function loadDemo() {
  loadBytes(base64ToBytes(DEMO_ZIP_BASE64), 'demo.zip');
}

function loadJpegDemo() {
  loadBytes(base64ToBytes(DEMO_JPEG_BASE64), 'demo.jpg');
}

/* ------------------------------ render ------------------------------ */

function renderAll() {
  renderMasthead();
  renderSummary();
  renderViewSwitch();
  renderByteMap();
  renderEntries();
  renderRecords();
  renderMain();
  renderInspector();
  renderStatus();
}

function renderViewSwitch() {
  const a = state.archive;
  const count = a ? a.warnings.length : 0;
  $('#warn-count').textContent = String(count);
  for (const btn of $('#view-switch').querySelectorAll('.view-btn')) {
    btn.classList.toggle('active', btn.dataset.view === state.view);
    btn.classList.toggle('has-warnings', btn.dataset.view === 'warnings' && count > 0);
    btn.disabled = !a && btn.dataset.view !== 'entry';
  }
}

function renderMasthead() {
  const archive = state.archive;
  $('#file-pill-name').textContent = state.fileName || '未载入';
  $('#file-pill-meta').textContent = archive ? formatSize(archive.size) : '';
  $('#file-pill-dot').classList.toggle('live', Boolean(archive));
}

function renderSummary() {
  const a = state.archive;
  $('#sum-archive').textContent = a
    ? `${a.entries.length} entries · ${formatSize(a.size)}`
    : state.error ? '解析失败' : '—';
  if (a) {
    if (isJpeg()) {
      const frame = a.frame;
      $('#sum-archive').innerHTML = frame
        ? `${frame.width}×${frame.height} <span class="dim">· ${frame.components.length}C · ${formatSize(a.size)}</span>`
        : `JPEG <span class="dim">· ${formatSize(a.size)}</span>`;
      $('#sum-structure').innerHTML = `${a.records.length} <span class="dim">records</span> · ${a.scanNumber} <span class="dim">scans</span> · ${a.warnings.length} <span class="dim">warnings</span>`;
    } else {
      $('#sum-archive').innerHTML = `${a.entries.length} <span class="dim">entries</span> · ${formatSize(a.size)}`;
      $('#sum-structure').innerHTML = `${a.records.length} <span class="dim">records</span> · ${a.warnings.length} <span class="dim">warnings</span>${a.zip64 ? ' · <span class="dim">ZIP64</span>' : ''}`;
    }
  } else {
    $('#sum-structure').textContent = '—';
  }

  const entry = currentEntry();
  const rec = a && state.recordIndex != null ? a.records[state.recordIndex] : null;
  const insn = entry && state.instructionId != null
    ? getDisasm(entry).instructions.find((r) => r.id === state.instructionId)
    : null;
  if (insn) {
    $('#sum-selection').innerHTML = `${esc(insn.mnemonic)} <span class="dim">@ ${formatBitAddress(insn.bitOffset)}</span>`;
  } else if (rec) {
    $('#sum-selection').innerHTML = `${esc(rec.mnemonic)} <span class="dim">@ ${hex8(rec.offset)}</span>`;
  } else if (entry) {
    $('#sum-selection').innerHTML = `#${entry.index} <span class="dim">${esc(entry.name)}</span> · ${esc(entry.methodName)}`;
  } else {
    $('#sum-selection').textContent = state.view === 'container' ? '容器记录流' : state.view === 'warnings' ? '解析警告' : '—';
  }

  const tag = $('#sum-verify');
  if (!a) {
    tag.innerHTML = '<span class="verify-tag neutral">等待载入</span>';
  } else if (a.warnings.length && state.view === 'warnings') {
    tag.innerHTML = `<span class="verify-tag warn">! ${a.warnings.length} 条结构警告</span>`;
  } else {
    const verify = isJpeg() ? a.status : entry ? getVerify(entry) : a.status;
    tag.innerHTML = `<span class="verify-tag ${verify.tone}">${esc(verify.icon)} ${esc(verify.title)}</span>`;
  }
}

function renderByteMap() {
  const map = $('#byte-map');
  const legend = $('#map-legend');
  const readout = $('#map-readout');
  const a = state.archive;
  if (!a) {
    map.innerHTML = '<div class="empty-note" style="padding:18px 0">载入 ZIP / JPEG 后在此显示文件字节布局</div>';
    legend.innerHTML = '';
    readout.textContent = '将鼠标移到色块上查看区域。';
    return;
  }
  const kinds = [...new Set(a.records.map((r) => r.kind || r.mnemonic))].slice(0, 12);
  legend.innerHTML = kinds
    .map((k) => {
      const color = KIND_COLORS[k] || KIND_COLORS[k.replace('ZIP64_', '')] || 'var(--k-gap)';
      return `<span class="legend-item"><span class="legend-swatch" style="background:${color}"></span>${esc(k)}</span>`;
    })
    .join('');

  const shown = a.records.slice(0, 180);
  map.innerHTML = shown
    .map((rec, idx) => {
      const color = KIND_COLORS[rec.kind] || KIND_COLORS[rec.mnemonic.replace('ZIP64.', 'EXTRA')] || 'var(--k-gap)';
      const selected = state.recordIndex === rec.index ? ' selected' : '';
      const tiny = rec.size < a.size / 90 ? ' tiny' : '';
      return `<button type="button" class="map-block${selected}${tiny}" data-record="${rec.index}" style="flex-grow:${Math.max(1, rec.size)};background:${color}" title="${esc(rec.mnemonic)} @ ${hex8(rec.offset)} · ${formatDecimal(rec.size)} B" data-label="${esc(rec.mnemonic)}"></button>`;
    })
    .join('');
  if (a.records.length > 180) {
    readout.textContent = `显示前 180 / ${a.records.length} 条记录；点击色块查看字段。`;
  } else {
    readout.textContent = `${formatDecimal(a.size)} B · ${a.records.length} 个区域 · 点击色块查看记录字段。`;
  }
  const selected = state.recordIndex != null ? a.records[state.recordIndex] : null;
  if (selected) {
    readout.textContent = `${selected.mnemonic} · ${hex8(selected.offset)}..${hex8(selected.offset + selected.size - 1)} · ${formatDecimal(selected.size)} B · ${selected.title}`;
  }
}

function renderEntries() {
  const a = state.archive;
  $('#entry-count').textContent = a ? String(a.entries.length) : '0';
  const list = $('#entry-list');
  if (!a) {
    list.innerHTML = `<div class="empty-note">${state.error ? '无法反汇编这个文件' : '未载入归档'}</div>`;
    return;
  }
  const q = state.entryFilter.trim().toLowerCase();
  const filtered = a.entries.filter((e) =>
    !q || e.name.toLowerCase().includes(q) || e.methodName.toLowerCase().includes(q) || (e.badge && e.badge.toLowerCase().includes(q)) || String(e.index) === q,
  );
  if (!filtered.length) {
    list.innerHTML = '<div class="empty-note">没有匹配的条目</div>';
    return;
  }
  list.innerHTML = filtered
    .slice(0, SIDEBAR_CAP)
    .map((e) => {
      const active = state.view === 'entry' && state.entryIndex === e.index;
      if (isJpeg()) {
        const cls = e.kind === 'scan' ? 'scan' : 'marker';
        return `<button type="button" class="entry-item${active ? ' active' : ''}" data-entry="${e.index}">
          <span class="entry-idx">${String(e.index).padStart(2, '0')}</span>
          <span class="entry-name-wrap">
            <span class="entry-name" title="${esc(e.name)}">${esc(e.name)}</span>
            <span class="entry-meta">${esc(e.meta || '')} · ${hex8(e.dataOffset)}</span>
          </span>
          <span class="entry-method ${cls}">${esc(e.badge || e.methodName)}</span>
        </button>`;
      }
      const cls = e.method === 8 ? 'deflate' : e.method === 0 ? 'stored' : 'other';
      const label = e.method === 8 ? 'DEF' : e.method === 0 ? 'STO' : String(e.method);
      return `<button type="button" class="entry-item${active ? ' active' : ''}" data-entry="${e.index}">
        <span class="entry-idx">${String(e.index).padStart(2, '0')}</span>
        <span class="entry-name-wrap">
          <span class="entry-name" title="${esc(e.name)}">${esc(e.name)}</span>
          <span class="entry-meta">${formatDecimal(e.uncompressedSize)} B → ${formatDecimal(e.compressedSize)} B · ${formatPercent(e.compressedSize, e.uncompressedSize)}</span>
        </span>
        <span class="entry-method ${cls}">${esc(label)}</span>
      </button>`;
    })
    .join('');
}

function renderRecords() {
  const a = state.archive;
  $('#record-count').textContent = a ? String(a.records.length) : '0';
  const list = $('#record-list');
  if (!a) {
    list.innerHTML = '<div class="empty-note">—</div>';
    return;
  }
  const shown = a.records.slice(0, state.recordRenderLimit);
  list.innerHTML = shown
    .map((rec) => {
      const color = KIND_COLORS[rec.kind] || KIND_COLORS[rec.mnemonic.replace('ZIP64.', 'EXTRA')] || 'var(--k-gap)';
      const active = state.view === 'container' && state.recordIndex === rec.index;
      return `<button type="button" class="rec-item${active ? ' active' : ''}" data-record="${rec.index}" title="${esc(rec.title)} · ${esc(rec.comment || '')}">
        <span class="rec-off">${hex8(rec.offset)}</span>
        <span class="rec-mnem"><span class="rec-dot" style="background:${color}"></span>${esc(rec.mnemonic)}</span>
        <span class="rec-oper">${esc(rec.operands || '')}</span>
        <span class="rec-size">${formatDecimal(rec.size)} B</span>
      </button>`;
    })
    .join('') + (a.records.length > shown.length
      ? `<button type="button" class="empty-note" data-action="more-records" style="border:0;background:#f6f1e8;width:100%;text-align:left">显示更多记录（${shown.length} / ${a.records.length}）</button>`
      : '');
}

function kvRows(fields) {
  if (!fields || !fields.length) return '<div class="empty-note">（无字段）</div>';
  return `<div class="kv-grid">${fields
    .map((f) => `<div class="kv-row"><span class="kv-k">${esc(f.name)}</span><span class="kv-v">${esc(f.value)}</span></div>`)
    .join('')}</div>`;
}

function card(title, offset, bodyHtml) {
  return `<div class="card"><div class="card-head">${esc(title)}${offset != null ? `<span class="card-off">${hex8(offset)}</span>` : ''}</div><div class="card-body">${bodyHtml}</div></div>`;
}

function renderMain() {
  const tabs = $('#main-tabs');
  const toolbar = $('#main-toolbar');
  const listingWrap = $('#listing-wrap');
  const detailCards = $('#detail-cards');
  const listing = $('#listing');
  const head = $('#listing-head');
  const title = $('#main-title');
  const desc = $('#main-desc');
  tabs.hidden = state.view !== 'entry';
  toolbar.hidden = state.view !== 'entry';
  detailCards.hidden = true;
  listingWrap.hidden = false;

  if (state.error) {
    title.textContent = 'ERROR';
    desc.textContent = state.fileName;
    tabs.hidden = true;
    toolbar.hidden = true;
    head.hidden = true;
    listing.innerHTML = `<div class="error-panel"><h2>无法反汇编这个文件</h2><p>${esc(state.error.message)}${state.error.offset != null ? ` @ ${hex8(state.error.offset)}` : ''}</p><button class="tool-btn" id="demo-btn-err" type="button">重新载入 ZIP 示例</button> <button class="tool-btn" id="demo-jpeg-btn-err" type="button">重新载入 JPEG 示例</button></div>`;
    return;
  }
  if (!state.archive) {
    title.textContent = 'DISASSEMBLY';
    desc.textContent = '点击「打开文件」或拖入 ZIP / JPEG';
    head.hidden = true;
    listing.innerHTML = '<div class="empty-note">尚无反汇编内容。</div>';
    return;
  }

  if (state.view === 'container') {
    title.textContent = 'CONTAINER RECORDS';
    desc.textContent = `${state.archive.records.length} 条有序记录 · 按文件偏移排列`;
    head.hidden = false;
    head.innerHTML = '<span class="c-off">OFFSET</span><span class="c-bits">SIZE</span><span class="c-size">KIND</span><span class="c-mnem">MNEMONIC</span><span class="c-oper">OPERANDS</span><span class="c-note">COMMENT</span>';
    const rows = state.archive.records.slice(0, state.recordRenderLimit);
    listing.innerHTML = rows
      .map((rec) => {
        const active = state.recordIndex === rec.index ? ' active' : '';
        return `<button type="button" class="insn-row${active}" data-record="${rec.index}">
          <span class="c-off">${hex8(rec.offset)}</span>
          <span class="c-bits">${formatDecimal(rec.size)} B</span>
          <span class="c-size">${esc(rec.kind || rec.mnemonic)}</span>
          <span class="c-mnem">${esc(rec.mnemonic)}</span>
          <span class="c-oper">${esc(rec.operands || '')}</span>
          <span class="c-note">${esc(rec.comment || '')}</span>
        </button>`;
      })
      .join('') + (state.archive.records.length > rows.length
        ? `<button type="button" class="empty-note" data-action="more-records" style="border:0;background:transparent;width:100%;text-align:left">继续显示（${rows.length} / ${state.archive.records.length}）</button>`
        : '');
    return;
  }

  if (state.view === 'warnings') {
    title.textContent = 'PARSE WARNINGS';
    desc.textContent = `${state.archive.warnings.length} 条结构警告`;
    head.hidden = true;
    listing.innerHTML = state.archive.warnings.length
      ? state.archive.warnings
          .map((w, idx) => `<div class="warn-item" data-warn="${idx}"><span class="warn-off">${hex8(w.offset ?? 0)}</span> · ${esc(w.message)}</div>`)
          .join('')
      : '<div class="empty-note">没有发现结构警告，容器记录与偏移一致。</div>';
    return;
  }

  const entry = currentEntry();
  if (!entry) {
    title.textContent = 'DISASSEMBLY';
    desc.textContent = '选择左侧条目';
    head.hidden = true;
    listing.innerHTML = '<div class="empty-note">选择一个条目查看指令流。</div>';
    return;
  }

  const verify = getVerify(entry);
  title.textContent = entry.name;
  desc.textContent = isJpeg()
    ? `#${entry.index} · ${entry.methodName} · ${hex8(entry.dataOffset)}..${hex8(Math.max(entry.dataOffset, entry.dataEnd - 1))} · ${formatDecimal(entry.dataEnd - entry.dataOffset)} B`
    : `#${entry.index} · ${entry.methodName} · ${formatDecimal(entry.compressedSize)} → ${formatDecimal(entry.uncompressedSize)} B`;
  for (const tab of tabs.querySelectorAll('.tab')) {
    tab.classList.toggle('active', tab.dataset.tab === state.tab);
  }

  if (state.tab === 'headers') {
    head.hidden = true;
    listing.hidden = true;
    detailCards.hidden = false;
    let html = `<div class="verify-box ${verify.tone}"><span class="verify-title">${esc(verify.icon)} ${esc(verify.title)}</span><span class="verify-detail">${esc(verify.detail)}</span></div>`;
    if (isJpeg()) {
      html += card(`${entry.badge || 'SEGMENT'} — ${entry.name}`, entry.dataOffset, kvRows(entry.fields));
      if (entry.tables?.length) {
        html += entry.tables.map((t) => {
          const label = t.tc == null ? `Quantization #${t.id}` : `${t.tc === 0 ? 'DC' : 'AC'} Huffman #${t.th}`;
          const rows = t.values
            ? [{ name: 'Values (zigzag)', value: Array.from(t.values).join(', ') }]
            : [
                { name: 'Code lengths', value: t.counts.join(', ') },
                { name: 'Symbols', value: t.symbols.map((s) => formatHex(s, 2)).join(' ') },
              ];
          return card(`${label} · ${entry.dataOffset}`, entry.dataOffset, kvRows(rows));
        }).join('');
      }
      if (entry.recordIndex != null && state.archive.records[entry.recordIndex]) {
        const rec = state.archive.records[entry.recordIndex];
        if (rec.comment) html += card('Segment note', null, `<div class="preview-block">${esc(rec.comment)}</div>`);
      }
      detailCards.innerHTML = html;
      return;
    }
    if (entry.lfhRecord) html += card(`Local File Header — ${entry.name}`, entry.lfhRecord.offset, kvRows(entry.lfh.fields));
    if (entry.extraLfh?.length) {
      html += card('Local Extra Fields', null, entry.extraLfh.map((f) => card(f.type || `0x${formatHex(f.id, 4)}`, f.offset, kvRows(f.fields))).join(''));
    }
    if (entry.cdfhRecord) html += card(`Central Directory Header — ${entry.name}`, entry.cdfhRecord.offset, kvRows(entry.cdfh.fields));
    if (entry.extraCdfh?.length) {
      html += card('Central Extra Fields', null, entry.extraCdfh.map((f) => card(f.type || `0x${formatHex(f.id, 4)}`, f.offset, kvRows(f.fields))).join(''));
    }
    if (entry.comment) html += card('File Comment', null, `<div class="preview-block">${esc(entry.comment)}</div>`);
    if (state.archive.archiveComment) html += card('Archive Comment', state.archive.eocdOffset, `<div class="preview-block">${esc(state.archive.archiveComment)}</div>`);
    detailCards.innerHTML = html;
    return;
  }

  if (state.tab === 'hex') {
    head.hidden = true;
    listing.hidden = true;
    detailCards.hidden = false;
    const payload = payloadOf(entry);
    const dis = (isJpeg() || entry.method === 8) ? getDisasm(entry) : null;
    const insn = dis?.instructions.find((r) => r.id === state.instructionId) || null;
    const start = state.hexStart;
    const lines = [];
    for (let off = start; off < Math.min(payload.length, start + state.hexRows * 16); off += 16) {
      const bytes = [];
      let ascii = '';
      for (let i = off; i < Math.min(off + 16, payload.length); i++) {
        const hl = insn && i >= insn.byteStart && i < insn.byteEnd;
        bytes.push(`<span class="hex-byte${hl ? ' hl' : ''}">${formatHex(payload[i], 2)}</span>`);
        ascii += payload[i] >= 0x20 && payload[i] <= 0x7e ? String.fromCharCode(payload[i]) : '.';
      }
      const addr = isJpeg() && entry.kind === 'scan' ? `+${formatHex(off, 6)}` : hex8(entry.dataOffset + off);
      lines.push(`<div class="hex-line"><span class="hex-addr">${addr}</span><span class="hex-bytes">${bytes.join('')}</span><span class="hex-ascii">${esc(ascii)}</span></div>`);
    }
    const baseNote = isJpeg() && entry.kind === 'scan'
      ? `base ${hex8(entry.dataOffset)} · 已还原 ${formatDecimal(entry.stuffed)} 个 0xFF00`
      : `base ${hex8(entry.dataOffset)}`;
    detailCards.innerHTML = `
      <div class="verify-box ${verify.tone}"><span class="verify-title">${esc(verify.icon)} ${esc(verify.title)}</span><span class="verify-detail">${esc(verify.detail)}</span></div>
      <div class="card"><div class="card-head">PAYLOAD BYTES <span class="card-off">${baseNote} · ${formatDecimal(payload.length)} B</span></div>
      <div class="card-body"><div class="hex-tools" style="display:flex;gap:8px;align-items:center;margin-bottom:8px">
        <span class="tool-toggle">载荷偏移 <input class="tool-input" id="hex-offset" type="number" min="0" max="${Math.max(0, payload.length - 1)}" value="${start}" style="width:96px;padding:3px 6px;border:1px solid var(--line-strong);background:#fffdf9;font-family:var(--mono);font-size:11px"></span>
        <button class="tool-btn" type="button" data-action="hex-prev">◀ 上一页</button>
        <button class="tool-btn" type="button" data-action="hex-next">下一页 ▶</button>
        ${insn ? `<button class="tool-btn" type="button" data-action="hex-jump-insn">跳转到指令 ${hex8(insn.byteStart)}</button>` : ''}
      </div><div class="hex-grid">${lines.join('') || '<div class="empty-note">（空载荷）</div>'}</div></div></div>`;
    return;
  }

  // Stream tab.
  listing.hidden = false;
  head.hidden = false;
  head.innerHTML = '<span class="c-off">OFFSET</span><span class="c-bits">BITS</span><span class="c-size">BYTES</span><span class="c-mnem">MNEMONIC</span><span class="c-oper">OPERANDS</span><span class="c-note">NOTE</span>';
  toolbar.innerHTML = `<span class="verify-tag ${verify.tone}">${esc(verify.icon)} ${esc(verify.title)}</span>
    <span class="tool-sep"></span>
    ${isJpeg()
      ? `<span>${entry.kind === 'scan' ? `基线扫描 · ${formatDecimal(entry.payload.length)} B 熵码 · ${entry.stuffed} 个 0xFF00` : '标记段 · 字段见「头部字段」'}</span>`
      : `<label class="tool-toggle"><input type="checkbox" id="setup-toggle" ${state.showSetup ? 'checked' : ''}> Huffman 建表指令</label>`}
    <span class="tool-sep"></span>
    <span>${esc(verify.detail)}</span>`;

  if (!isJpeg() && entry.method !== 8) {
    listing.innerHTML = `<div class="empty-note">${entry.method === 0 ? 'STORED 条目没有 DEFLATE 位流；原始载荷请查看「十六进制」或「头部字段」。' : '该压缩方法未支持反汇编；原始载荷请查看「十六进制」。'}</div>`;
    return;
  }
  const dis = verify.result;
  if (isJpeg() && !dis) {
    listing.innerHTML = entry.badge === 'SCAN'
      ? '<div class="empty-note">渐进 / 扩展扫描暂不反汇编熵码位流；原始熵码字节请查看「十六进制」。</div>'
      : '<div class="empty-note">标记段没有 Huffman 熵码位流；字段见「头部字段」或「十六进制」。</div>';
    return;
  }
  const rows = dis ? dis.instructions.filter((r) => isJpeg() || state.showSetup || (r.kind !== 'setup' && r.kind !== 'table')) : [];
  const shown = rows.slice(0, state.rowLimit);
  listing.innerHTML = shown
    .map((r) => {
      const active = state.instructionId === r.id ? ' active' : '';
      return `<button type="button" class="insn-row kind-${esc(r.kind)}${active}" data-instr="${r.id}" title="${esc(r.summary || r.comment || '')}">
        <span class="c-off">${formatBitAddress(r.bitOffset)}</span>
        <span class="c-bits">${String(r.bitLength).padStart(3, ' ')} b</span>
        <span class="c-size">${r.byteEnd - r.byteStart} B</span>
        <span class="c-mnem">${esc(r.mnemonic)}</span>
        <span class="c-oper">${esc(r.operands || '')}</span>
        <span class="c-note">${esc(r.comment || '')}</span>
      </button>`;
    })
    .join('');
  if (rows.length > shown.length) {
    listing.innerHTML += `<button type="button" class="empty-note" data-action="more-instr" style="border:0;background:transparent;width:100%;text-align:left">继续显示（${formatDecimal(shown.length)} / ${formatDecimal(rows.length)} 条指令）</button>`;
  }
}

function renderInspector() {
  const box = $('#inspector');
  const tag = $('#inspector-tag');
  const a = state.archive;
  if (state.error) {
    tag.textContent = 'ERROR';
    box.innerHTML = `<div class="empty-note">${esc(state.error.message)}</div>`;
    return;
  }
  if (!a) {
    tag.textContent = '—';
    box.innerHTML = '<div class="empty-note">选择一条指令或记录。</div>';
    return;
  }

  if (state.view === 'warnings') {
    tag.textContent = `${a.warnings.length} WARN`;
    box.innerHTML = a.warnings.length
      ? a.warnings.map((w) => `<div class="warn-item"><span class="warn-off">${hex8(w.offset ?? 0)}</span> ${esc(w.message)}</div>`).join('')
      : '<div class="empty-note">没有结构警告。</div>';
    return;
  }

  if (state.instructionId != null && state.view === 'entry' && state.tab === 'stream') {
    const entry = currentEntry();
    const dis = entry && getDisasm(entry);
    const insn = dis?.instructions.find((r) => r.id === state.instructionId);
    if (insn) {
      tag.textContent = formatBitAddress(insn.bitOffset);
      const bits = [];
      const payload = payloadOf(entry);
      const totalBits = Math.min(insn.bitLength, 64);
      for (let i = 0; i < totalBits; i++) {
        const bitPos = insn.bitOffset + i;
        const byte = payload[bitPos >>> 3] ?? 0;
        const bit = (byte >>> (7 - (bitPos & 7))) & 1;
        bits.push(`<span class="bit-cell on">${bit}</span>`);
      }
      const raw = hexPreview(payload, 24, insn.byteStart, insn.byteEnd - insn.byteStart);
      const fileRange = insn.fileOffset != null && entry.rawOffsets
        ? `${hex8(insn.fileOffset)} (${formatDecimal(insn.fileOffset)})`
        : `${hex8(insn.byteStart)}..${hex8(Math.max(insn.byteStart, insn.byteEnd - 1))}`;
      box.innerHTML = `<div class="insp-section">
          <div class="insp-label">INSTRUCTION</div>
          <div class="insp-title">${esc(insn.mnemonic)}</div>
          <div class="insp-subtitle">${esc(insn.summary || insn.comment || '')}</div>
          ${kvRows([
            { name: 'Bit offset', value: formatBitAddress(insn.bitOffset) },
            { name: 'Bit length', value: `${insn.bitLength} bits` },
            { name: 'Byte range', value: fileRange },
            { name: 'Operands', value: insn.operands || '—' },
            { name: 'Block', value: insn.blockIndex == null ? '—' : `#${insn.blockIndex}` },
            ...(insn.detail || []).map((d) => ({ name: d.label, value: d.value })),
          ])}
        </div>
        <div class="insp-section">
          <div class="insp-label">BITS (bit 7 → bit 0)</div>
          <div class="bits-strip">${bits.join('')}</div>
          <div class="raw-block">${esc(raw || '(no bytes)')}</div>
        </div>
        <button class="tool-btn" type="button" data-action="show-hex-insn">在十六进制视图中高亮 ▶</button>`;
      return;
    }
  }

  const rec = state.recordIndex != null ? a.records[state.recordIndex] : null;
  if (rec && (state.view === 'container' || state.recordIndex != null)) {
    tag.textContent = rec.mnemonic;
    const preview = hexPreview(a.bytes, 32, rec.offset, Math.min(rec.size, 32));
    box.innerHTML = `<div class="insp-section">
        <div class="insp-label">CONTAINER RECORD #${rec.index}</div>
        <div class="insp-title">${esc(rec.mnemonic)}</div>
        <div class="insp-subtitle">${esc(rec.title)}</div>
        ${kvRows([
          { name: 'Offset', value: `${hex8(rec.offset)} (${formatDecimal(rec.offset)})` },
          { name: 'Size', value: `${formatDecimal(rec.size)} B` },
          { name: 'Operands', value: rec.operands || '—' },
          { name: 'Comment', value: rec.comment || '—' },
          ...(rec.fields || []),
        ])}
      </div>
      <div class="insp-section">
        <div class="insp-label">FIRST BYTES</div>
        <div class="raw-block">${esc(preview || '(empty)')}</div>
      </div>
      ${rec.entryIndex != null || (isJpeg() && rec.scanNumber) ? `<button class="tool-btn" type="button" data-action="open-entry" data-entry="${rec.entryIndex ?? a.entries.find((e) => e.kind === 'scan' && e.scanNumber === rec.scanNumber)?.index}">打开条目 ▶</button>` : ''}`;
    return;
  }

  const entry = currentEntry();
  if (entry) {
    const verify = getVerify(entry);
    tag.textContent = entry.methodName;
    if (isJpeg()) {
      const output = entry.disassembly || null;
      box.innerHTML = `<div class="insp-section">
          <div class="insp-label">${entry.kind === 'scan' ? 'SCAN' : 'MARKER'} #${entry.index}</div>
          <div class="insp-title">${esc(entry.name)}</div>
          <div class="insp-subtitle">${esc(entry.methodName)} · ${formatDecimal(entry.dataEnd - entry.dataOffset)} B · ${hex8(entry.dataOffset)}</div>
          ${kvRows([
            ...(entry.fields || []),
            ...(output ? [
              { name: 'MCU', value: `${output.mcuCount} / ${output.expectedMCUs}` },
              { name: 'Blocks', value: String(output.blockCount) },
              { name: 'Instructions', value: formatDecimal(output.instructions.length) },
              { name: 'DC checksum', value: String(output.dcChecksum) },
              ...(output.error ? [{ name: 'Error', value: output.error.message }] : []),
            ] : []),
          ])}
        </div>
        ${output ? `<div class="insp-section"><div class="insp-label">ENTROPY BITS</div><div class="raw-block">${formatDecimal(output.usedBits)} / ${formatDecimal(output.totalBits)} bits · ${formatDecimal(entry.stuffed)} stuffed 0xFF00</div></div>` : ''}`;
      return;
    }
    const output = verify.result?.output || verify.output || null;
    const previewText = output
      ? new TextDecoder('utf-8', { fatal: false }).decode(output.subarray(0, 600))
      : '';
    box.innerHTML = `<div class="insp-section">
        <div class="insp-label">ENTRY #${entry.index}</div>
        <div class="insp-title">${esc(entry.name)}</div>
        <div class="insp-subtitle">${esc(entry.methodName)} · ${formatDecimal(entry.compressedSize)} → ${formatDecimal(entry.uncompressedSize)} B</div>
        ${kvRows([
          { name: 'CRC-32', value: `0x${formatHex(entry.crc32, 8)}` },
          { name: 'Flags', value: `0x${formatHex(entry.flags, 4)}${entry.flagInfo?.active?.length ? ` · ${entry.flagInfo.active.join(', ')}` : ''}` },
          { name: 'Data offset', value: hex8(entry.dataOffset ?? 0) },
          { name: 'Version needed', value: String(entry.versionNeeded) },
          ...(verify.checks || []).map((c) => ({ name: c.label, value: c.value })),
        ])}
      </div>
      ${previewText ? `<div class="insp-section"><div class="insp-label">DECODED PREVIEW</div><div class="preview-block">${esc(previewText)}</div></div>` : ''}`;
    return;
  }

  tag.textContent = '—';
  box.innerHTML = '<div class="empty-note">选择左侧条目或字节图谱中的记录。</div>';
}

function renderStatus() {
  const v = APP_VERSION || 'fisa dev';
  $('#status-left').textContent = state.archive
    ? isJpeg()
      ? `${state.fileName} · JPEG · ${formatSize(state.archive.size)} · ${state.archive.entries.length} entries`
      : `${state.fileName} · ${formatSize(state.archive.size)} · ${state.archive.entries.length} entries`
    : state.error ? `无法解析 ${state.fileName}` : '就绪';
  const entry = currentEntry();
  const insn = entry && getDisasm(entry).instructions.find((r) => r.id === state.instructionId);
  $('#status-mid').textContent = insn
    ? `${insn.mnemonic} @ ${formatBitAddress(insn.bitOffset)}`
    : state.recordIndex != null && state.archive
      ? `${state.archive.records[state.recordIndex]?.mnemonic} @ ${hex8(state.archive.records[state.recordIndex].offset)}`
      : state.view === 'warnings' ? `warnings: ${state.archive?.warnings.length ?? 0}` : 'fisa lab';
  $('#status-right').textContent = v;
}

/* ---------------------------- interactions ---------------------------- */

function selectEntry(index, tab = 'stream') {
  if (!state.archive || !state.archive.entries[index]) return;
  state.view = 'entry';
  state.entryIndex = index;
  state.tab = tab;
  state.recordIndex = null;
  state.instructionId = null;
  state.hexStart = 0;
  renderAll();
}

function selectRecord(index, open = false) {
  if (!state.archive || !state.archive.records[index]) return;
  state.recordIndex = index;
  if (open) {
    const rec = state.archive.records[index];
    if (rec.entryIndex != null) {
      selectEntry(rec.entryIndex, rec.mnemonic === 'LFH' || rec.mnemonic === 'CDFH' ? 'headers' : 'stream');
      return;
    }
    if (isJpeg() && rec.scanNumber) {
      const entry = state.archive.entries.find((e) => e.kind === 'scan' && e.scanNumber === rec.scanNumber);
      if (entry) return selectEntry(entry.index, 'stream');
    }
    state.view = 'container';
  }
  renderAll();
}

function moveSelection(delta) {
  if (state.view === 'entry' && state.tab === 'stream') {
    const entry = currentEntry();
    if (!entry || (!isJpeg() && entry.method !== 8)) return;
    const dis = getDisasm(entry);
    const rows = dis.instructions.filter((r) => isJpeg() || state.showSetup || (r.kind !== 'setup' && r.kind !== 'table')).slice(0, state.rowLimit);
    if (!rows.length) return;
    const cur = rows.findIndex((r) => r.id === state.instructionId);
    const next = cur < 0 ? 0 : Math.max(0, Math.min(rows.length - 1, cur + delta));
    state.instructionId = rows[next].id;
    renderMain();
    renderInspector();
    renderSummary();
    renderStatus();
    $(`.insn-row[data-instr="${state.instructionId}"]`)?.scrollIntoView({ block: 'nearest' });
  } else if (state.view === 'container' || state.recordIndex != null) {
    const a = state.archive;
    if (!a) return;
    const cur = state.recordIndex ?? 0;
    state.recordIndex = Math.max(0, Math.min(a.records.length - 1, cur + delta));
    renderMain();
    renderInspector();
    renderSummary();
    renderStatus();
    renderByteMap();
    $(`.rec-item[data-record="${state.recordIndex}"]`)?.scrollIntoView({ block: 'nearest' });
  }
}

function bindEvents() {
  $('#open-btn').addEventListener('click', () => $('#file-input').click());
  $('#file-input').addEventListener('change', (e) => {
    const file = e.target.files?.[0];
    if (file) file.arrayBuffer().then((buf) => loadBytes(new Uint8Array(buf), file.name));
    e.target.value = '';
  });
  $('#demo-select').addEventListener('change', (e) => {
    if (e.target.value === 'zip') loadDemo();
    else if (e.target.value === 'jpeg') loadJpegDemo();
    e.target.value = '';
  });
  $('#export-btn').addEventListener('click', () => {
    let text = '';
    const entry = currentEntry();
    if (state.view === 'entry' && entry) {
      if (isJpeg()) {
        text = jpegDisassemblyToText(state.archive, entry);
      } else {
        const verify = getVerify(entry);
        if (verify.result) text = disassemblyToText(verify.result, entry.name);
        else text = `; fisa container view — ${entry.name}\n; method ${entry.method} (${entry.methodName}), ${entry.compressedSize} compressed bytes\n`;
      }
    } else if (state.archive) {
      text = isJpeg()
        ? jpegDisassemblyToText(state.archive)
        : `fisa container records — ${state.fileName}\n` + state.archive.records.map((r) => `${hex8(r.offset)} ${r.mnemonic.padEnd(10)} ${r.operands || ''}`).join('\n') + '\n';
    }
    if (!text) return toast('当前没有可导出的反汇编内容', true);
    const blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${(state.fileName || 'fisa').replace(/\.[^.]+$/, '')}.fisa.txt`;
    a.click();
    URL.revokeObjectURL(url);
    toast('已导出反汇编文本');
  });

  $('#entry-filter').addEventListener('input', (e) => {
    state.entryFilter = e.target.value;
    renderEntries();
  });

  $('#main-tabs').addEventListener('click', (e) => {
    const tab = e.target.closest('.tab');
    if (!tab) return;
    state.tab = tab.dataset.tab;
    renderMain();
    renderInspector();
  });

  $('#view-switch').addEventListener('click', (e) => {
    const btn = e.target.closest('.view-btn');
    if (!btn || !state.archive || btn.disabled) return;
    state.view = btn.dataset.view;
    state.instructionId = null;
    state.recordIndex = null;
    renderAll();
  });

  $('#entry-list').addEventListener('click', (e) => {
    const btn = e.target.closest('[data-entry]');
    if (btn) selectEntry(Number(btn.dataset.entry));
  });

  $('#record-list').addEventListener('click', (e) => {
    const btn = e.target.closest('[data-action="more-records"]');
    if (btn) {
      state.recordRenderLimit += SIDEBAR_CAP;
      renderRecords();
      renderMain();
      return;
    }
    const rec = e.target.closest('[data-record]');
    if (rec) selectRecord(Number(rec.dataset.record), e.detail >= 2);
  });

  $('#byte-map').addEventListener('click', (e) => {
    const btn = e.target.closest('[data-record]');
    if (btn) selectRecord(Number(btn.dataset.record));
  });
  $('#byte-map').addEventListener('mouseover', (e) => {
    const btn = e.target.closest('[data-record]');
    if (!btn || !state.archive) return;
    const rec = state.archive.records[Number(btn.dataset.record)];
    if (rec) $('#map-readout').textContent = `${rec.mnemonic} · ${hex8(rec.offset)}..${hex8(rec.offset + rec.size - 1)} · ${formatDecimal(rec.size)} B · ${rec.title}`;
  });

  $('#listing').addEventListener('click', (e) => {
    const more = e.target.closest('[data-action="more-instr"], [data-action="more-records"]');
    if (more) {
      if (more.dataset.action === 'more-instr') state.rowLimit += RENDER_STEP;
      else state.recordRenderLimit += SIDEBAR_CAP;
      renderMain();
      renderRecords();
      return;
    }
    const errDemo = e.target.closest('#demo-btn-err');
    if (errDemo) return loadDemo();
    const errJpeg = e.target.closest('#demo-jpeg-btn-err');
    if (errJpeg) return loadJpegDemo();
    const insn = e.target.closest('[data-instr]');
    if (insn) {
      state.instructionId = Number(insn.dataset.instr);
      renderMain();
      renderInspector();
      renderSummary();
      renderStatus();
      return;
    }
    const rec = e.target.closest('[data-record]');
    if (rec) selectRecord(Number(rec.dataset.record), e.detail >= 2);
    const warn = e.target.closest('[data-warn]');
    if (warn && state.archive) {
      const w = state.archive.warnings[Number(warn.dataset.warn)];
      const recIndex = w ? state.archive.records.findIndex((r) => r.offset >= (w.offset ?? 0)) : -1;
      if (recIndex >= 0) selectRecord(recIndex);
    }
  });

  $('#detail-cards').addEventListener('click', (e) => {
    const btn = e.target.closest('[data-action]');
    if (!btn) return;
    if (btn.dataset.action === 'hex-prev') state.hexStart = Math.max(0, state.hexStart - state.hexRows * 16);
    if (btn.dataset.action === 'hex-next') state.hexStart += state.hexRows * 16;
    if (btn.dataset.action === 'hex-jump-insn') {
      const entry = currentEntry();
      const insn = entry && getDisasm(entry).instructions.find((r) => r.id === state.instructionId);
      if (insn) state.hexStart = Math.max(0, insn.byteStart - 16);
    }
    if (btn.dataset.action === 'open-entry') return selectEntry(Number(btn.dataset.entry));
    renderMain();
  });
  $('#detail-cards').addEventListener('change', (e) => {
    if (e.target.id === 'hex-offset') {
      state.hexStart = Math.max(0, Number(e.target.value) || 0);
      renderMain();
    }
  });

  $('#inspector').addEventListener('click', (e) => {
    const btn = e.target.closest('[data-action]');
    if (!btn) return;
    if (btn.dataset.action === 'show-hex-insn') {
      const entry = currentEntry();
      const insn = entry && getDisasm(entry).instructions.find((r) => r.id === state.instructionId);
      if (insn) state.hexStart = Math.max(0, insn.byteStart - 16);
      state.tab = 'hex';
      renderMain();
      renderInspector();
    }
    if (btn.dataset.action === 'open-entry') selectEntry(Number(btn.dataset.entry));
  });

  window.addEventListener('keydown', (e) => {
    const tag = document.activeElement?.tagName;
    if (tag === 'INPUT' || tag === 'TEXTAREA') {
      if (e.key === 'Escape') document.activeElement.blur();
      return;
    }
    if (e.key === '/') {
      e.preventDefault();
      $('#entry-filter').focus();
      return;
    }
    const step = e.key === 'PageDown' || e.key === 'PageUp' ? 25 : 1;
    if (e.key === 'ArrowDown' || e.key === 'PageDown') {
      e.preventDefault();
      moveSelection(step);
    } else if (e.key === 'ArrowUp' || e.key === 'PageUp') {
      e.preventDefault();
      moveSelection(-step);
    } else if (e.key === 'Home') {
      e.preventDefault();
      moveSelection(-1e9);
    } else if (e.key === 'End') {
      e.preventDefault();
      moveSelection(1e9);
    } else if (e.key === 'Escape') {
      state.instructionId = null;
      state.recordIndex = null;
      renderMain();
      renderInspector();
      renderSummary();
      renderStatus();
      renderByteMap();
    }
  });

  document.addEventListener('change', (e) => {
    if (e.target.id === 'setup-toggle') {
      state.showSetup = e.target.checked;
      renderMain();
    }
  });

  let dragDepth = 0;
  window.addEventListener('dragenter', (e) => {
    e.preventDefault();
    dragDepth += 1;
    $('#drop-overlay').classList.add('show');
  });
  window.addEventListener('dragover', (e) => e.preventDefault());
  window.addEventListener('dragleave', () => {
    dragDepth = Math.max(0, dragDepth - 1);
    if (!dragDepth) $('#drop-overlay').classList.remove('show');
  });
  window.addEventListener('drop', (e) => {
    e.preventDefault();
    dragDepth = 0;
    $('#drop-overlay').classList.remove('show');
    const file = e.dataTransfer?.files?.[0];
    if (file) file.arrayBuffer().then((buf) => loadBytes(new Uint8Array(buf), file.name));
  });
}

bindEvents();
loadDemo();
