import {
  asciiPreview,
  base64ToBytes,
  charLiteral,
  decodeUtf8,
  formatBitAddress,
  formatDecimal,
  formatHex,
  formatPercent,
  hex2,
  hex8,
  quoteText,
} from './core/bytes.js';
import { crc32 } from './core/crc32.js';
import {
  DIST_BASE,
  DIST_EXTRA,
  LENGTH_BASE,
  LENGTH_EXTRA,
  disassembleDeflate,
  disassemblyToText,
} from './formats/deflate/disasm.js';
import { parseZip } from './formats/zip/parser.js';
import { DEMO_ZIP_BASE64 } from './demo-data.js';

const STREAM_LIMIT_INITIAL = 40000;
const STREAM_LIMIT_MAX = 2_000_000;
const OUTPUT_LIMIT = 64 * 1024 * 1024;
const RENDER_CHUNK = 2000;
const SIDEBAR_ENTRY_CAP = 400;

let APP_VERSION = null;
try {
  const versionModule = await import('./version.js');
  APP_VERSION = versionModule.VERSION || null;
} catch {
  APP_VERSION = null;
}

const state = {
  archive: null,
  fileName: '',
  error: null,
  view: 'entry',
  entryIndex: null,
  tab: 'stream',
  recordIndex: null,
  instructionId: null,
  showSetup: true,
  streamLimit: STREAM_LIMIT_INITIAL,
  renderLimit: RENDER_CHUNK,
  recordRenderLimit: RENDER_CHUNK,
  entryFilter: '',
  hexStart: 0,
  hexBytes: 4096,
  disasm: new Map(),
  verify: new Map(),
  streamView: null,
};

const $ = (selector) => document.querySelector(selector);
const esc = (value) =>
  String(value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');

let toastTimer = 0;
function showToast(message, isError = false) {
  const el = $('#toast');
  if (!el) return;
  el.textContent = message;
  el.classList.toggle('error', isError);
  el.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.remove('show'), 3200);
}

function currentEntry() {
  const archive = state.archive;
  if (!archive || state.entryIndex == null) return null;
  return archive.entries[state.entryIndex] ?? null;
}

function payloadOf(entry) {
  const archive = state.archive;
  if (!archive || entry.dataOffset == null || entry.dataEnd == null) return new Uint8Array(0);
  return archive.bytes.subarray(entry.dataOffset, entry.dataEnd);
}

function getDisasm(entry, limit = state.streamLimit) {
  const cached = state.disasm.get(entry.index);
  if (cached && (cached.limit >= limit || cached.result.complete || cached.result.error)) {
    return cached.result;
  }
  const payload = payloadOf(entry);
  const result = disassembleDeflate(payload, {
    maxInstructions: limit,
    maxOutput: OUTPUT_LIMIT,
  });
  state.disasm.set(entry.index, { limit, result });
  // A new disassembly invalidates this entry's cached verification.
  state.verify.delete(entry.index);
  return result;
}

function buildDeflateVerification(entry, result) {
  const checks = [];
  if (result.truncated) {
    checks.push({
      tone: 'info',
      label: '达到指令显示上限',
      detail: `当前上限 ${formatDecimal(result.instructions.length)} 条指令；尚未读到 final block 末尾`,
    });
    return {
      status: 'truncated',
      tone: 'warn',
      icon: '…',
      title: '尚未完整解码',
      detail: '流尚未读到 final block 末尾；继续解码后可校验 CRC-32 与解压大小。',
      checks,
      result,
    };
  }
  if (result.error) {
    checks.push({
      tone: 'bad',
      label: 'DEFLATE 解码失败',
      detail: `bit ${result.error.bitOffset}: ${result.error.message}`,
    });
    return {
      status: 'error',
      tone: 'bad',
      icon: '✕',
      title: 'DEFLATE 解码失败',
      detail: `bit ${result.error.bitOffset} · ${result.error.message}`,
      checks,
      result,
    };
  }
  const sizeOk = result.outputSize === entry.uncompressedSize;
  const crcOk = result.crc32 === entry.crc32;
  checks.push({
    tone: sizeOk ? 'ok' : 'bad',
    label: '解压大小',
    detail: `实际 ${formatDecimal(result.outputSize)} B · 期望 ${formatDecimal(entry.uncompressedSize)} B`,
  });
  checks.push({
    tone: crcOk ? 'ok' : 'bad',
    label: 'CRC-32',
    detail: `实际 0x${formatHex(result.crc32, 8)} · 期望 0x${formatHex(entry.crc32, 8)}`,
  });
  if (result.leftoverBytes > 0) {
    checks.push({
      tone: 'warn',
      label: '尾部有多余字节',
      detail: `final block 之后还有 ${result.leftoverBytes} 字节未参与解码`,
    });
  }
  if (result.paddingBits > 0) {
    checks.push({
      tone: 'ok',
      label: '末尾填充位',
      detail: `最后一个字节有 ${result.paddingBits} 个未使用位`,
    });
  }
  if (!sizeOk || !crcOk) {
    return {
      status: 'mismatch',
      tone: 'bad',
      icon: '✕',
      title: '校验失败：解压结果与目录记录不一致',
      detail: `CRC-32 ${crcOk ? '一致' : '不一致'} · 大小 ${sizeOk ? '一致' : '不一致'}`,
      checks,
      result,
    };
  }
  if (result.leftoverBytes > 0) {
    return {
      status: 'verified-warn',
      tone: 'warn',
      icon: '!',
      title: 'CRC-32 与大小一致，但压缩流尾部有多余字节',
      detail: `输出 ${formatDecimal(result.outputSize)} B · ${formatDecimal(result.instructions.length)} 条指令 · 尾部 ${result.leftoverBytes} 字节未使用`,
      checks,
      result,
    };
  }
  return {
    status: 'verified',
    tone: 'ok',
    icon: '✓',
    title: 'CRC-32 与解压大小一致',
    detail: `输出 ${formatDecimal(result.outputSize)} B · ${formatDecimal(result.instructions.length)} 条指令 · CRC 0x${formatHex(result.crc32, 8)}`,
    checks,
    result,
  };
}

function getStoredVerification(entry) {
  const cached = state.verify.get(entry.index);
  if (cached) return cached;
  const checks = [];
  const payload = payloadOf(entry);
  if (payload.length < entry.compressedSize) {
    checks.push({
      tone: 'bad',
      label: '载荷被截断',
      detail: `实际 ${formatDecimal(payload.length)} B · 声明 ${formatDecimal(entry.compressedSize)} B`,
    });
    const v = {
      status: 'error',
      tone: 'bad',
      icon: '✕',
      title: 'STORED 载荷不完整',
      detail: '文件末尾截断了未压缩数据。',
      checks,
      result: null,
      output: payload,
    };
    state.verify.set(entry.index, v);
    return v;
  }
  let actualCrc = null;
  if (payload.length <= 128 * 1024 * 1024) {
    actualCrc = crc32(payload);
  }
  const sizeOk = payload.length === entry.uncompressedSize;
  const crcOk = actualCrc == null ? null : actualCrc === entry.crc32;
  checks.push({
    tone: sizeOk ? 'ok' : 'bad',
    label: '未压缩大小',
    detail: `实际 ${formatDecimal(payload.length)} B · 期望 ${formatDecimal(entry.uncompressedSize)} B`,
  });
  checks.push({
    tone: crcOk == null ? 'info' : crcOk ? 'ok' : 'bad',
    label: 'CRC-32',
    detail:
      actualCrc == null
        ? '载荷超过 128 MiB，未计算校验'
        : `实际 0x${formatHex(actualCrc, 8)} · 期望 0x${formatHex(entry.crc32, 8)}`,
  });
  const ok = sizeOk && crcOk === true;
  const v = {
    status: actualCrc == null ? 'partial' : ok ? 'verified' : 'mismatch',
    tone: ok || actualCrc == null ? (actualCrc == null ? 'warn' : 'ok') : 'bad',
    icon: ok || actualCrc == null ? (actualCrc == null ? '…' : '✓') : '✕',
    title: ok ? 'STORED 原始数据校验通过' : actualCrc == null ? 'STORED 载荷过大，仅校验大小' : '校验失败：STORED 数据与目录记录不一致',
    detail: `原始数据 ${formatDecimal(payload.length)} B · 未压缩${crcOk === false || !sizeOk ? '大小或 CRC 不一致' : '内容按原样输出'}`,
    checks,
    result: null,
    output: payload,
  };
  state.verify.set(entry.index, v);
  return v;
}

function getVerification(entry, allowDecode = true) {
  if (entry.encrypted) {
    return {
      status: 'encrypted',
      tone: 'warn',
      icon: '!',
      title: '条目已加密',
      detail: '通用标志位 bit 0 置位；加密头/载荷不在当前 ZIP ISA 支持范围内。',
      checks: [{ tone: 'warn', label: 'ENCRYPTED', detail: '无法解码压缩流或校验明文' }],
      result: null,
    };
  }
  if (entry.method === 8) {
    const cached = state.verify.get(entry.index);
    const dis = state.disasm.get(entry.index);
    if (cached && dis && cached.result === dis.result) return cached;
    if (!allowDecode) return null;
    const result = getDisasm(entry);
    const v = buildDeflateVerification(entry, result);
    state.verify.set(entry.index, v);
    return v;
  }
  if (entry.method === 0) return getStoredVerification(entry);
  return {
    status: 'unsupported',
    tone: 'warn',
    icon: '—',
    title: `暂不支持的压缩方法 ${entry.method} (${entry.methodName})`,
    detail: '当前只反汇编 STORED 与 DEFLATE 载荷；其余方法在容器视图中保留原始字节。',
    checks: [{ tone: 'warn', label: entry.methodName, detail: '压缩流未解码' }],
    result: null,
  };
}

function verificationChip(verify) {
  if (!verify) return '<span class="chip">未校验</span>';
  const label = {
    verified: '✓ CRC 校验通过',
    'verified-warn': '! 尾部有多余字节',
    mismatch: '✕ 校验失败',
    error: '✕ 解码失败',
    truncated: '… 尚未完整解码',
    partial: '… 仅校验大小',
    encrypted: '! 已加密',
    unsupported: '— 方法未支持',
  }[verify.status] || verify.title;
  return `<span class="chip ${verify.tone}" title="${esc(verify.title)}">${esc(label)}</span>`;
}

/* ------------------------------- rendering ------------------------------- */

function renderAll() {
  renderSidebar();
  renderMain();
  renderInspector();
  renderStatusbar();
}

function renderSidebar() {
  const archive = state.archive;
  $('#doc-label').textContent = archive ? state.fileName : '未载入文件';
  const recordCount = archive ? archive.records.length : 0;
  const warningCount = archive ? archive.warnings.length : 0;
  const entryCount = archive ? archive.entries.length : 0;
  $('#count-records').textContent = String(recordCount);
  $('#count-warnings').textContent = String(warningCount);
  $('#count-entries').textContent = String(entryCount);
  $('#nav-container').classList.toggle('active', Boolean(archive) && state.view === 'container');
  $('#nav-warnings').classList.toggle('active', Boolean(archive) && state.view === 'warnings');
  $('#nav-warnings').classList.toggle('warn-active', warningCount > 0);
  renderEntryList();
  renderSideSummary();
}

function renderEntryList() {
  const list = $('#entry-list');
  if (!list) return;
  const archive = state.archive;
  if (!archive) {
    list.innerHTML = '<div class="entry-list-empty">未载入归档</div>';
    return;
  }
  const query = state.entryFilter.trim().toLowerCase();
  const filtered = archive.entries.filter((entry) => {
    if (!query) return true;
    return (
      entry.name.toLowerCase().includes(query) ||
      entry.methodName.toLowerCase().includes(query) ||
      String(entry.index) === query
    );
  });
  const shown = filtered.slice(0, SIDEBAR_ENTRY_CAP);
  const parts = shown.map((entry) => {
    const active = state.view === 'entry' && state.entryIndex === entry.index;
    const methodClass = entry.method === 8 ? '' : entry.method === 0 ? 'stored' : 'other';
    const methodLabel = entry.method === 8 ? 'DEF' : entry.method === 0 ? 'STO' : String(entry.method);
    const verify = state.verify.get(entry.index);
    let status = '';
    if (verify) {
      const map = {
        verified: ['ok', '✓'],
        'verified-warn': ['warn', '!'],
        mismatch: ['bad', '✕'],
        error: ['bad', '✕'],
        truncated: ['warn', '…'],
        partial: ['warn', '…'],
        encrypted: ['warn', 'ENC'],
        unsupported: ['warn', 'N/A'],
      };
      const [cls, mark] = map[verify.status] || ['', ''];
      if (mark) status = `<span class="entry-status ${cls}" title="${esc(verify.title)}">${mark}</span>`;
    }
    const flag = entry.encrypted ? ' · 加密' : '';
    return `<button class="entry-item ${active ? 'active' : ''}" type="button" data-action="select-entry" data-entry="${entry.index}" title="${esc(entry.name)}">
      <span class="entry-method ${methodClass}">${esc(methodLabel)}</span>
      <span class="entry-main">
        <span class="entry-name">${esc(entry.name)}</span>
        <span class="entry-meta">${formatDecimal(entry.compressedSize)} B → ${formatDecimal(entry.uncompressedSize)} B · ${esc(entry.ratio)}${flag}</span>
      </span>
      ${status}
    </button>`;
  });
  if (filtered.length === 0) {
    parts.push('<div class="entry-list-empty">没有匹配的条目</div>');
  } else if (filtered.length > shown.length) {
    parts.push(`<div class="entry-list-empty">还有 ${filtered.length - shown.length} 个条目，请用筛选缩小范围</div>`);
  }
  list.innerHTML = parts.join('');
}

function renderSideSummary() {
  const el = $('#side-summary');
  const archive = state.archive;
  if (!archive) {
    el.innerHTML = '';
    return;
  }
  const st = archive.stats;
  el.innerHTML = `
    <span class="k">文件大小</span><span class="v">${formatDecimal(archive.size)} B</span>
    <span class="k">条目 / 记录</span><span class="v">${st.entries} / ${st.records}</span>
    <span class="k">压缩 / 原始</span><span class="v">${formatDecimal(st.compressedBytes)} / ${formatDecimal(st.uncompressedBytes)} B</span>
    <span class="k">空间节省</span><span class="v">${esc(st.ratio)}</span>
    <span class="k">警告</span><span class="v" ${archive.warnings.length ? 'style="color:var(--yellow)"' : ''}>${archive.warnings.length}</span>
  `;
}

function renderMain() {
  const header = $('#view-header');
  const body = $('#view-body');
  if (!state.archive) {
    header.innerHTML = '';
    body.innerHTML = state.error ? renderErrorState(state.error) : renderEmptyState();
    return;
  }
  if (state.view === 'container') {
    header.innerHTML = renderContainerHeader();
    body.innerHTML = renderContainerBody();
  } else if (state.view === 'warnings') {
    header.innerHTML = renderWarningsHeader();
    body.innerHTML = renderWarningsBody();
  } else {
    const entry = currentEntry();
    if (!entry) {
      header.innerHTML = '';
      body.innerHTML = renderEmptyState();
      return;
    }
    header.innerHTML = renderEntryHeader(entry);
    body.innerHTML = renderTabBody(entry);
  }
}

function renderMainPreservingScroll() {
  const body = $('#view-body');
  const scroll = body ? body.scrollTop : 0;
  renderMain();
  if (body) body.scrollTop = scroll;
}

function renderEmptyState() {
  return `<div class="empty-state">
    <div class="empty-logo">fisa</div>
    <h2>把文件格式当成指令集来反汇编</h2>
    <p>fisa = <strong>file instruction set architecture</strong>。像反汇编器拆解机器码一样，逐字段、逐比特查看文件格式：记录、位域、Huffman 建表、字面量与 LZ77 回溯引用。</p>
    <p>当前版本已支持 <strong>ZIP 容器 + DEFLATE 位流</strong>。它不是一个图灵完备的虚拟机，只是一套可读、可校验的文件语法解码器。</p>
    <div class="actions">
      <button class="btn btn-primary" type="button" data-action="pick-file">打开 ZIP 文件</button>
      <button class="btn" type="button" data-action="load-demo">载入内置示例</button>
    </div>
    <div class="empty-grid">
      <div><strong>ZIP container</strong>LFH、EXTRA、DATA、DD、CDFH、ZIP64、EOCD 等记录流</div>
      <div><strong>DEFLATE bitstream</strong>块头、动态 Huffman 码表、LIT、MATCH、ENDBLOCK</div>
      <div><strong>Verify</strong>重建解压输出，核对 CRC-32 与大小</div>
      <div><strong>Local only</strong>纯静态页面，文件只在浏览器内存里解析</div>
    </div>
  </div>`;
}

function renderErrorState(error) {
  return `<div class="error-box">
    <h2>无法反汇编这个文件</h2>
    <p class="small muted">${esc(state.fileName || '未知文件')}</p>
    <pre>${esc(error && error.message ? error.message : String(error))}</pre>
    <div class="actions" style="margin-top:12px;display:flex;gap:8px;">
      <button class="btn btn-primary" type="button" data-action="pick-file">换一个文件</button>
      <button class="btn" type="button" data-action="load-demo">载入内置示例</button>
    </div>
  </div>`;
}

function renderEntryHeader(entry) {
  const verify = getVerification(entry);
  return `<div class="view-title-row">
    <div class="view-title-wrap">
      <h1 class="view-title">${esc(entry.name)}</h1>
      <div class="view-sub">entry #${entry.index} · LFH 0x${formatHex(entry.localHeaderOffset, 8)} · CD 0x${formatHex(entry.centralHeaderOffset, 8)} · payload 0x${formatHex(entry.dataOffset ?? 0, 8)}</div>
    </div>
    <button class="btn btn-small" type="button" data-action="back-container">容器记录</button>
  </div>
  <div class="chips">
    ${verificationChip(verify)}
    <span class="chip">${entry.method} ${esc(entry.methodName)}</span>
    <span class="chip">comp ${formatDecimal(entry.compressedSize)} B</span>
    <span class="chip">uncomp ${formatDecimal(entry.uncompressedSize)} B</span>
    <span class="chip">${esc(entry.ratio)} saved</span>
    ${entry.hasDataDescriptor ? '<span class="chip info">DATA_DESCRIPTOR</span>' : ''}
    ${entry.flags & 0x0800 ? '<span class="chip info">UTF-8</span>' : ''}
    ${entry.encrypted ? '<span class="chip bad">ENCRYPTED</span>' : ''}
  </div>
  <div class="tabs" role="tablist">
    ${tabButton('stream', '反汇编', entry)}
    ${tabButton('headers', '头部字段', entry)}
    ${tabButton('hex', '十六进制', entry)}
  </div>`;
}

function tabButton(tab, label, entry) {
  const extra =
    tab === 'stream' && entry.method === 8 && state.disasm.has(entry.index)
      ? ` <span class="muted">${formatDecimal(state.disasm.get(entry.index).result.instructions.length)}</span>`
      : '';
  return `<button class="tab ${state.tab === tab ? 'active' : ''}" type="button" role="tab" aria-selected="${state.tab === tab}" data-action="select-tab" data-tab="${tab}">${label}${extra}</button>`;
}

function renderTabBody(entry) {
  if (state.tab === 'headers') return renderHeadersTab(entry);
  if (state.tab === 'hex') return renderHexTab(entry);
  return renderStreamTab(entry);
}

function renderVerifyBanner(verify) {
  if (!verify) return '';
  return `<div class="verify-banner ${verify.tone}">
    <span class="vb-icon">${esc(verify.icon)}</span>
    <div class="vb-text">
      <div class="vb-title">${esc(verify.title)}</div>
      <div class="vb-detail">${esc(verify.detail)}</div>
    </div>
  </div>`;
}

function renderStreamTab(entry) {
  if (entry.encrypted) {
    return `${renderVerifyBanner(getVerification(entry))}
      <div class="empty-note">条目已加密（flags bit 0 = 1）。当前 ZIP ISA 只覆盖明文容器结构与 STORED / DEFLATE 载荷；下方为原始密文字节。</div>
      ${renderHexPanel(payloadOf(entry), { limit: 512, offsetBase: entry.dataOffset ?? 0, note: '加密载荷（前 512 字节）' })}`;
  }
  if (entry.method !== 8) {
    const verify = getVerification(entry);
    const payload = payloadOf(entry);
    const title =
      entry.method === 0
        ? 'STORED 条目没有 DEFLATE 指令流：载荷本身就是未压缩数据。'
        : `压缩方法 ${entry.method} (${entry.methodName}) 暂未提供 ISA 反汇编，仅显示原始载荷。`;
    return `${renderVerifyBanner(verify)}
      <div class="empty-note">${esc(title)}</div>
      ${entry.method === 0 && payload.length ? renderDecodedPreviewCard(payload, '解码输出') : ''}
      ${renderHexPanel(payload, { limit: 2048, offsetBase: entry.dataOffset ?? 0, note: '原始载荷' })}`;
  }

  const result = getDisasm(entry);
  const verify = getVerification(entry);
  state.streamView = { result, entry, rows: [] };
  const rows = state.showSetup
    ? result.instructions
    : result.instructions.filter((row) => row.kind !== 'setup' && row.kind !== 'table' && row.kind !== 'padding');
  state.streamView.rows = rows;

  const rendered = Math.min(rows.length, state.renderLimit);
  const rowHtml = [];
  for (let i = 0; i < rendered; i++) {
    const row = rows[i];
    const selected = state.instructionId === row.id ? 'selected' : '';
    rowHtml.push(`<tr class="instr-row kind-${esc(row.kind)} ${selected}" data-instr="${row.id}">
      <td class="col-addr">${formatBitAddress(row.bitOffset)}</td>
      <td class="col-bits">${row.bitLength || '·'}</td>
      <td class="col-bytes">${rowBytesHex(result.bytes, row)}</td>
      <td class="col-mnem"><span class="mnem">${esc(row.mnemonic)}</span></td>
      <td class="col-ops">${esc(row.operands)}</td>
      <td class="col-comment">${esc(row.comment)}</td>
    </tr>`);
  }

  const hiddenSetup = state.showSetup ? 0 : result.instructions.filter((row) => row.kind === 'setup' || row.kind === 'table').length;
  const tools = `<div class="stream-tools">
    <label class="toggle-label"><input type="checkbox" id="setup-toggle" ${state.showSetup ? 'checked' : ''}> Huffman 建表指令</label>
    <span>${formatDecimal(rows.length)} 条指令 · ${formatDecimal(result.blocks.length)} 个块${hiddenSetup ? ` · 已隐藏 ${formatDecimal(hiddenSetup)} 条建表指令` : ''}</span>
    <span class="spacer"></span>
    ${result.truncated ? `<button class="btn btn-small btn-primary" type="button" data-action="decode-more">继续解码（上限 ${formatDecimal(result.instructions.length)}）</button>` : ''}
    <button class="btn btn-small" type="button" data-action="export-stream">导出反汇编</button>
  </div>`;

  let table;
  if (rows.length === 0) {
    table = '<div class="empty-note">当前筛选下没有可显示的指令。</div>';
  } else {
    table = `<div class="table-wrap">
      <table class="data-table instr-table">
        <thead><tr>
          <th>Address</th><th style="text-align:right">Bits</th><th>Bytes</th><th>Mnemonic</th><th>Operands</th><th>Comment</th>
        </tr></thead>
        <tbody>${rowHtml.join('')}</tbody>
      </table>
    </div>`;
    if (rendered < rows.length) {
      table += `<div class="table-footer">
        <span>已渲染 ${formatDecimal(rendered)} / ${formatDecimal(rows.length)} 条指令</span>
        <button class="btn btn-small" type="button" data-action="show-more-instr">再显示 ${formatDecimal(Math.min(RENDER_CHUNK, rows.length - rendered))} 条</button>
      </div>`;
    } else if (state.renderLimit > RENDER_CHUNK && rows.length > RENDER_CHUNK) {
      table += `<div class="table-footer"><span>已显示全部 ${formatDecimal(rows.length)} 条指令</span></div>`;
    }
  }

  return `${renderVerifyBanner(verify)}${tools}${table}`;
}

function rowBytesHex(bytes, row) {
  if (!row.bitLength) return '--';
  const start = row.byteStart;
  const end = row.byteEnd;
  const length = end - start;
  const parts = [];
  const show = Math.min(length, 6);
  for (let i = 0; i < show; i++) parts.push(formatHex(bytes[start + i], 2));
  if (length > show) parts.push('…');
  return parts.join(' ');
}

function renderHeadersTab(entry) {
  const verify = getVerification(entry);
  let html = '';
  html += `<section class="card">
    <div class="card-head">${esc(verify.title)}<span class="meta">${esc(verify.detail)}</span></div>
    <div class="card-body">${renderChecks(verify.checks)}</div>
  </section>`;

  const localCard = entry.lfhRecord
    ? renderFieldCard('Local File Header', entry.lfhRecord.fields, `0x${formatHex(entry.lfhRecord.offset, 8)} · ${entry.lfhRecord.size} B`)
    : `<section class="card"><div class="card-head">Local File Header</div><div class="card-body"><div class="muted small">本地文件头缺失或无法解析，详见容器记录与解析警告。</div></div></section>`;
  const centralCard = renderFieldCard('Central Directory Header', entry.cdfhRecord.fields, `0x${formatHex(entry.cdfhRecord.offset, 8)} · ${entry.cdfhRecord.size} B`);
  html += `<div class="two-col">${localCard}${centralCard}</div>`;

  const archive = state.archive;
  const extraRecords = archive.records.filter(
    (rec) => rec.entryIndex === entry.index && (rec.type === 'EXTRA' || rec.type === 'EXTRA_RAW'),
  );
  if (extraRecords.length > 0) {
    const body = extraRecords
      .map((rec) => {
        const tag = rec.type === 'EXTRA_RAW' ? 'raw' : `0x${formatHex(rec.extraId ?? 0, 4)}`;
        return `<div class="insp-section" style="margin-top:${rec === extraRecords[0] ? '0' : '14px'}">
          <h3>${esc(tag)} · ${esc(rec.title || rec.operands)}<span class="meta">@ 0x${formatHex(rec.offset, 8)} · ${rec.size} B</span></h3>
          ${renderFieldsTable(rec.fields)}
        </div>`;
      })
      .join('');
    html += `<section class="card"><div class="card-head">Extra fields<span class="meta">${extraRecords.length} field(s)</span></div><div class="card-body">${body}</div></section>`;
  }

  if (entry.ddRecord) {
    html += renderFieldCard('Data Descriptor', entry.ddRecord.fields, `0x${formatHex(entry.ddRecord.offset, 8)} · ${entry.ddRecord.size} B`);
  }

  html += `<section class="card">
    <div class="card-head">General Purpose Bit Flags<span class="meta">0x${formatHex(entry.flags, 4)}</span></div>
    <div class="card-body">${renderFieldsTable(entry.flagInfo.fields)}</div>
  </section>`;

  const output = verify.result ? verify.result.output : verify.output;
  if (output) {
    html += renderDecodedPreviewCard(output, '解压输出预览');
  }
  return html;
}

function renderFieldCard(title, fields, meta = '') {
  return `<section class="card">
    <div class="card-head">${esc(title)}${meta ? `<span class="meta">${esc(meta)}</span>` : ''}</div>
    <div class="card-body">${renderFieldsTable(fields)}</div>
  </section>`;
}

function renderChecks(checks) {
  if (!checks || checks.length === 0) return '<div class="muted small">—</div>';
  const mark = { ok: '✓', bad: '✕', warn: '!', info: 'i' };
  return `<div class="check-list">${checks
    .map(
      (check) => `<div class="check-item ${esc(check.tone)}">
        <span class="check-mark">${mark[check.tone] || '·'}</span>
        <span>${esc(check.label)}${check.detail ? `<span class="check-detail">${esc(check.detail)}</span>` : ''}</span>
      </div>`,
    )
    .join('')}</div>`;
}

function renderDecodedPreviewCard(bytes, title) {
  const view = renderDecodedPreview(bytes, 2048);
  return `<section class="card">
    <div class="card-head">${esc(title)}<span class="meta">${esc(view.meta)}</span></div>
    <div class="card-body">${view.html}</div>
  </section>`;
}

function renderDecodedPreview(bytes, maxBytes) {
  const shown = bytes.length > maxBytes ? bytes.subarray(0, maxBytes) : bytes;
  let text = new TextDecoder('utf-8', { fatal: false }).decode(shown);
  let replacements = 0;
  let controls = 0;
  for (const ch of text) {
    const code = ch.codePointAt(0);
    if (ch === '\uFFFD') replacements += 1;
    else if (code < 0x20 && code !== 0x09 && code !== 0x0a && code !== 0x0d) controls += 1;
  }
  const binary = text.length > 0 && (replacements + controls) / text.length > 0.05;
  const truncated = bytes.length > maxBytes ? `前 ${formatDecimal(maxBytes)} / ${formatDecimal(bytes.length)} B` : `${formatDecimal(bytes.length)} B`;
  if (binary) {
    return {
      meta: `二进制 · ${truncated}`,
      html: `<div class="hex-dump">${renderHexRows(shown, { offsetBase: 0, maxRows: 12 })}</div>`,
    };
  }
  return {
    meta: `${truncated}`,
    html: `<pre class="pre-block">${esc(text)}${bytes.length > maxBytes ? '\n…（已截断预览）' : ''}</pre>`,
  };
}

function renderHexTab(entry) {
  const payload = payloadOf(entry);
  if (payload.length === 0) {
    return '<div class="empty-note">这个条目没有可显示的载荷字节。</div>';
  }
  let highlightStart = null;
  let highlightEnd = null;
  let highlightRow = null;
  const dis = state.disasm.get(entry.index);
  if (dis && state.instructionId != null) {
    highlightRow = dis.result.instructions.find((row) => row.id === state.instructionId) || null;
    if (highlightRow && highlightRow.bitLength > 0) {
      highlightStart = highlightRow.byteStart;
      highlightEnd = highlightRow.byteEnd;
    }
  }
  const start = state.hexStart;
  const end = Math.min(payload.length, start + state.hexBytes);
  const tools = `<div class="hex-tools">
    <span class="hex-meta">载荷偏移 0x${formatHex(entry.dataOffset ?? 0, 8)} · ${formatDecimal(payload.length)} B（相对偏移从 0 开始）</span>
    ${highlightRow ? `<span class="hex-meta" style="color:var(--accent)">已高亮 ${esc(highlightRow.mnemonic)} ${esc(highlightRow.operands)} @ ${formatBitAddress(highlightRow.bitOffset)}</span>` : ''}
    <span class="spacer" style="flex:1"></span>
    ${highlightRow ? '<button class="btn btn-small" type="button" data-action="jump-hex-insn">跳到所选指令</button>' : ''}
  </div>`;
  let html = tools + `<div class="hex-wrap">${renderHexDump(payload, {
    offsetBase: 0,
    start,
    maxBytes: end - start,
    highlightStart,
    highlightEnd,
  })}`;
  if (end < payload.length) {
    html += `<div class="table-footer" style="padding-left:0;padding-right:0">
      <span>已显示 ${formatDecimal(end)} / ${formatDecimal(payload.length)} 字节</span>
      <button class="btn btn-small" type="button" data-action="hex-more">再看 ${formatDecimal(Math.min(4096, payload.length - end))} 字节</button>
    </div>`;
  }
  html += '</div>';
  return html;
}

function renderHexPanel(bytes, { limit = 512, offsetBase = 0, note = '' } = {}) {
  const shownLength = Math.min(bytes.length, limit);
  const more = bytes.length > shownLength;
  return `<section class="card">
    <div class="card-head">${esc(note || 'Hex')}<span class="meta">${formatDecimal(shownLength)} / ${formatDecimal(bytes.length)} B</span></div>
    <div class="card-body">${renderHexDump(bytes, { offsetBase, start: 0, maxBytes: shownLength })}</div>
  </section>`;
}

function renderHexDump(bytes, { offsetBase = 0, start = 0, maxBytes = bytes.length, highlightStart = null, highlightEnd = null } = {}) {
  const end = Math.min(bytes.length, start + maxBytes);
  if (end <= start) return '<div class="empty-note" style="margin:0">没有字节可显示。</div>';
  const firstRow = Math.floor(start / 16) * 16;
  const rows = [];
  for (let rowStart = firstRow; rowStart < end; rowStart += 16) {
    let bytesHtml = '';
    let ascii = '';
    for (let i = 0; i < 16; i++) {
      const idx = rowStart + i;
      if (idx < bytes.length) {
        const b = bytes[idx];
        const hl = highlightStart != null && idx >= highlightStart && idx < highlightEnd;
        bytesHtml += `<span class="hex-byte ${hl ? 'hl' : ''} ${b === 0 ? 'zero' : ''}">${formatHex(b, 2)}</span>`;
        const ch = b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : '.';
        ascii += hl ? `<span class="hl">${esc(ch)}</span>` : esc(ch);
      } else {
        bytesHtml += '<span class="hex-byte">  </span>';
        ascii += ' ';
      }
    }
    rows.push(`<div class="hex-row"><span class="hex-addr">${formatHex(offsetBase + rowStart, 8)}</span><span class="hex-bytes">${bytesHtml}</span><span class="hex-ascii">${ascii}</span></div>`);
  }
  return `<div class="hex-dump">${rows.join('')}</div>`;
}

function renderHexRows(bytes, { offsetBase = 0, maxRows = 16 } = {}) {
  const rows = [];
  const limit = Math.min(bytes.length, maxRows * 16);
  for (let rowStart = 0; rowStart < limit; rowStart += 16) {
    let hex = '';
    let ascii = '';
    for (let i = 0; i < 16 && rowStart + i < limit; i++) {
      const b = bytes[rowStart + i];
      hex += `${formatHex(b, 2)} `;
      ascii += b >= 0x20 && b <= 0x7e ? esc(String.fromCharCode(b)) : '.';
    }
    rows.push(`<div class="hex-row"><span class="hex-addr">${formatHex(offsetBase + rowStart, 8)}</span><span class="hex-bytes">${hex.trimEnd()}</span><span class="hex-ascii">${ascii}</span></div>`);
  }
  if (bytes.length > limit) rows.push(`<div class="hex-row"><span class="hex-addr">…</span><span class="hex-bytes">${formatDecimal(bytes.length - limit)} more bytes</span></div>`);
  return rows.join('');
}

function renderContainerHeader() {
  const archive = state.archive;
  return `<div class="view-title-row">
    <div class="view-title-wrap">
      <h1 class="view-title">ZIP 容器记录</h1>
      <div class="view-sub">${esc(state.fileName)} · ${formatDecimal(archive.size)} B · EOCD @ 0x${formatHex(archive.eocdOffset, 8)}${archive.baseOffset ? ` · offset base +${archive.baseOffset}` : ''}</div>
    </div>
  </div>
  <div class="chips">
    <span class="chip">${archive.records.length} records</span>
    <span class="chip">${archive.entries.length} entries</span>
    <span class="chip ${archive.warnings.length ? 'warn' : 'ok'}">${archive.warnings.length} warning${archive.warnings.length === 1 ? '' : 's'}</span>
    <span class="chip">CD 0x${formatHex(archive.cdOffset, 8)} · ${formatDecimal(archive.cdSize)} B</span>
    ${archive.zip64 ? '<span class="chip info">ZIP64</span>' : ''}
    ${archive.archiveComment ? '<span class="chip info">archive comment</span>' : ''}
  </div>`;
}

function recordClass(record) {
  const map = {
    LFH: 'rec-lfh',
    CDFH: 'rec-cdfh',
    EXTRA: 'rec-extra',
    EXTRA_RAW: 'rec-extra',
    DATA: 'rec-data',
    DD: 'rec-dd',
    EOCD: 'rec-eocd',
    ZIP64_EOCD: 'rec-eocd',
    ZIP64_LOC: 'rec-eocd',
    GAP: 'rec-gap',
  };
  return map[record.type] || '';
}

function renderContainerBody() {
  const archive = state.archive;
  const records = archive.records;
  const rendered = Math.min(records.length, state.recordRenderLimit);
  const rows = [];
  for (let i = 0; i < rendered; i++) {
    const rec = records[i];
    const selected = state.recordIndex === rec.index ? 'selected' : '';
    rows.push(`<tr class="rec-row ${recordClass(rec)} ${selected}" data-record="${rec.index}">
      <td class="col-addr">0x${formatHex(rec.offset, 8)}</td>
      <td class="col-size">${formatDecimal(rec.size)}</td>
      <td class="col-mnem"><span class="mnem">${esc(rec.mnemonic)}</span></td>
      <td class="col-ops">${esc(rec.operands)}</td>
      <td class="col-comment">${esc(rec.comment)}</td>
    </tr>`);
  }
  let html = `<div class="stream-tools">
    <span>按文件偏移顺序列出容器记录；点击记录在右侧查看字段与原始字节，双击 DATA 记录可直接打开条目。</span>
  </div>
  <div class="table-wrap">
    <table class="data-table rec-table">
      <thead><tr>
        <th>Address</th><th style="text-align:right">Size</th><th>Mnemonic</th><th>Operands</th><th>Comment</th>
      </tr></thead>
      <tbody>${rows.join('')}</tbody>
    </table>
  </div>`;
  if (rendered < records.length) {
    html += `<div class="table-footer">
      <span>已渲染 ${formatDecimal(rendered)} / ${formatDecimal(records.length)} 条记录</span>
      <button class="btn btn-small" type="button" data-action="show-more-records">再显示 ${formatDecimal(Math.min(RENDER_CHUNK, records.length - rendered))} 条</button>
    </div>`;
  }
  return html;
}

function renderWarningsHeader() {
  const count = state.archive.warnings.length;
  return `<div class="view-title-row">
    <div class="view-title-wrap">
      <h1 class="view-title">解析警告</h1>
      <div class="view-sub">结构不一致、截断、偏移修正与未解析区域</div>
    </div>
  </div>
  <div class="chips">
    <span class="chip ${count ? 'warn' : 'ok'}">${count} warning${count === 1 ? '' : 's'}</span>
  </div>`;
}

function renderWarningsBody() {
  const warnings = state.archive.warnings;
  if (warnings.length === 0) {
    return '<div class="empty-note">没有发现结构警告：所有记录都按预期解析，且没有未解析的间隙。</div>';
  }
  return `<div class="warning-list">${warnings
    .map(
      (w) => `<button class="warning-item" type="button" data-action="jump-offset" data-offset="${w.offset}">
        <span class="warning-offset">0x${formatHex(w.offset, 8)}</span>
        <span class="warning-msg">${esc(w.message)}</span>
      </button>`,
    )
    .join('')}</div>`;
}

/* ------------------------------- inspector ------------------------------- */

function renderInspector() {
  const body = $('#inspector-body');
  const sub = $('#inspector-sub');
  if (!state.archive) {
    sub.textContent = '';
    body.innerHTML = '<div class="muted small">载入 ZIP 后，这里会显示所选指令、记录字段、位域与原始字节。</div>';
    return;
  }
  if (state.view === 'container' && state.recordIndex != null) {
    const rec = state.archive.records[state.recordIndex];
    if (rec) {
      sub.textContent = `record #${rec.index} · ${rec.mnemonic}`;
      body.innerHTML = renderRecordInspector(rec);
      return;
    }
  }
  if (state.view === 'entry') {
    const entry = currentEntry();
    if (entry && state.instructionId != null) {
      const cached = state.disasm.get(entry.index);
      const row = cached ? cached.result.instructions.find((r) => r.id === state.instructionId) : null;
      if (row) {
        sub.textContent = `bit ${row.bitOffset}`;
        body.innerHTML = renderInstructionInspector(entry, cached.result, row);
        return;
      }
    }
    if (entry) {
      sub.textContent = `entry #${entry.index}`;
      body.innerHTML = renderEntrySummaryInspector(entry);
      return;
    }
  }
  sub.textContent = '';
  body.innerHTML = renderArchiveSummaryInspector();
}

function renderArchiveSummaryInspector() {
  const archive = state.archive;
  if (!archive) return '';
  const st = archive.stats;
  const methodRows = Object.entries(st.methods)
    .map(([name, count]) => ({ name, value: `${count} entr${count === 1 ? 'y' : 'ies'}` }))
    .map(renderFieldRow)
    .join('');
  return `<div class="insp-section" style="margin-top:0">
      <h3>Archive</h3>
      ${renderFieldsTable([
        { name: 'File', value: quoteText(state.fileName, 64) },
        { name: 'Format', value: 'ZIP container + optional DEFLATE' },
        { name: 'Size', value: `${formatDecimal(archive.size)} bytes` },
        { name: 'Entries', value: `${archive.entries.length} (declared ${st.declaredEntries})` },
        { name: 'Records', value: `${archive.records.length}` },
        { name: 'Warnings', value: `${archive.warnings.length}` },
        { name: 'EOCD offset', value: `0x${formatHex(archive.eocdOffset, 8)}` },
        { name: 'CD offset / size', value: `0x${formatHex(archive.cdOffset, 8)} / ${formatDecimal(archive.cdSize)} B` },
        ...(archive.baseOffset ? [{ name: 'Offset base', value: `+${archive.baseOffset} bytes (prepended data)` }] : []),
        ...(archive.archiveComment ? [{ name: 'Comment', value: quoteText(archive.archiveComment, 96) }] : []),
      ])}
    </div>
    <div class="insp-section">
      <h3>Compression methods</h3>
      <table class="kv-table"><tbody>${methodRows || '<tr><td class="v muted">—</td></tr>'}</tbody></table>
    </div>
    <div class="insp-section">
      <h3>Tips</h3>
      <div class="muted small" style="line-height:1.6">
        在左侧选择条目查看其 DEFLATE 指令流；在“容器记录”中选择行查看 ZIP 记录字段。
        反汇编列表支持方向键 / PageUp / PageDown / Home / End 跳转指令。
      </div>
    </div>`;
}

function renderFieldRow(row) {
  return `<tr><td class="k">${esc(row.name)}</td><td class="v">${esc(row.value)}${row.note ? `<span class="kv-note">${esc(row.note)}</span>` : ''}</td></tr>`;
}

function renderFieldsTable(fields) {
  if (!fields || fields.length === 0) return '<div class="muted small">—</div>';
  return `<table class="kv-table"><tbody>${fields.map(renderFieldRow).join('')}</tbody></table>`;
}

function renderEntrySummaryInspector(entry) {
  const verify = getVerification(entry);
  return `<div class="insp-head">
      <div class="insp-mnem-line">
        <span class="insp-mnem" style="font-size:12.5px;word-break:break-all">${esc(entry.name)}</span>
      </div>
      <div class="insp-addr">entry #${entry.index} · ${esc(entry.methodName)} · flags 0x${formatHex(entry.flags, 4)}</div>
    </div>
    ${renderVerifyBanner(verify)}
    <div class="insp-section">
      <h3>Summary</h3>
      ${renderFieldsTable([
        { name: 'Compression', value: `${entry.method} (${entry.methodName})` },
        { name: 'Compressed size', value: `${formatDecimal(entry.compressedSize)} B` },
        { name: 'Uncompressed size', value: `${formatDecimal(entry.uncompressedSize)} B` },
        { name: 'Space saved', value: entry.ratio },
        { name: 'CRC-32', value: `0x${formatHex(entry.crc32, 8)}` },
        { name: 'LFH offset', value: `0x${formatHex(entry.localHeaderOffset, 8)}` },
        { name: 'Central header', value: `0x${formatHex(entry.centralHeaderOffset, 8)}` },
        { name: 'Payload', value: entry.dataOffset == null ? '—' : `0x${formatHex(entry.dataOffset, 8)} .. 0x${formatHex(entry.dataEnd, 8)}` },
        { name: 'Data descriptor', value: entry.hasDataDescriptor ? (entry.ddRecord ? `yes @ 0x${formatHex(entry.ddRecord.offset, 8)}` : 'yes (missing)') : 'no' },
        { name: 'DOS time/date', value: `${entry.modTime} / ${entry.modDate}` },
        { name: 'Extra fields', value: `${entry.extraLfh.length + entry.extraCdfh.length} field(s)` },
      ])}
      <div class="insp-actions">
        ${entry.lfhRecord ? `<button class="btn btn-small" type="button" data-action="jump-record-offset" data-offset="${entry.lfhRecord.offset}">查看 LFH</button>` : ''}
        ${entry.cdfhRecord ? `<button class="btn btn-small" type="button" data-action="jump-record-offset" data-offset="${entry.cdfhRecord.offset}">查看 CDFH</button>` : ''}
        ${entry.dataRecord && entry.method === 8 && !entry.encrypted ? `<button class="btn btn-small" type="button" data-action="select-tab" data-tab="stream">反汇编流</button>` : ''}
      </div>
    </div>
    <div class="insp-section">
      <h3>Verification</h3>
      ${renderChecks(verify.checks)}
    </div>
    <div class="insp-section">
      <h3>Tips</h3>
      <div class="muted small" style="line-height:1.6">点击左侧反汇编列表中的任意指令，查看它占用的比特、Huffman 码与输出字节。</div>
    </div>`;
}

function renderRecordInspector(record) {
  const archive = state.archive;
  const bytes = archive.bytes.subarray(record.offset, Math.min(archive.bytes.length, record.offset + record.size));
  const limit = record.type === 'DATA' ? 256 : 512;
  const shown = Math.min(bytes.length, limit);
  let html = `<div class="insp-head">
    <div class="insp-mnem-line">
      <span class="insp-mnem">${esc(record.mnemonic)}</span>
      <span class="insp-ops">${esc(record.operands)}</span>
      <span class="insp-kind">${esc(record.type)}</span>
    </div>
    <div class="insp-addr">offset 0x${formatHex(record.offset, 8)} · ${formatDecimal(record.size)} bytes${record.title ? ` · ${esc(record.title)}` : ''}</div>
    ${record.comment ? `<div class="insp-summary">${esc(record.comment)}</div>` : ''}
  </div>`;
  if (record.entryIndex != null) {
    html += `<div class="insp-actions"><button class="btn btn-small btn-primary" type="button" data-action="open-entry" data-entry="${record.entryIndex}">打开条目 #${record.entryIndex}</button></div>`;
  }
  html += `<div class="insp-section"><h3>Fields</h3>${renderFieldsTable(record.fields)}</div>`;
  if (bytes.length > 0) {
    html += `<div class="insp-section">
      <h3>Raw bytes<span class="meta">${shown < bytes.length ? `前 ${formatDecimal(shown)} / ${formatDecimal(bytes.length)} B` : `${formatDecimal(bytes.length)} B`}</span></h3>
      ${renderHexDump(bytes, { offsetBase: record.offset, start: 0, maxBytes: shown })}
    </div>`;
  }
  return html;
}

function renderInstructionInspector(entry, result, row) {
  let html = `<div class="insp-head">
    <div class="insp-mnem-line">
      <span class="insp-mnem">${esc(row.mnemonic)}</span>
      <span class="insp-ops">${esc(row.operands)}</span>
      <span class="insp-kind">${esc(row.kind)}</span>
    </div>
    <div class="insp-addr">bit ${row.bitOffset}${row.bitLength ? ` .. ${row.bitOffset + row.bitLength}` : ''} · ${row.bitLength} bit${row.bitLength === 1 ? '' : 's'} · byte 0x${formatHex(row.byteStart, 6)}${row.bitLength ? ` .. 0x${formatHex(row.byteEnd, 6)}` : ''}</div>
    ${row.summary ? `<div class="insp-summary">${esc(row.summary)}</div>` : ''}
  </div>
  <div class="insp-actions">
    <button class="btn btn-small" type="button" data-action="clear-instruction">← 条目摘要</button>
    <button class="btn btn-small" type="button" data-action="show-hex-insn">在 Hex 中查看</button>
  </div>
  <div class="insp-section">
    <h3>Bit field</h3>
    ${renderBitGrid(result.bytes, row.bitOffset, row.bitOffset + row.bitLength)}
  </div>
  <div class="insp-section">
    <h3>Fields</h3>
    ${renderFieldsTable(row.detail)}
  </div>`;

  if (row.outputOffset != null && result.output && result.output.length > 0) {
    const outStart = Math.max(0, Math.min(result.output.length, row.outputOffset));
    const outLength = Math.min(row.outputLength ?? 0, result.output.length - outStart);
    const slice = result.output.subarray(outStart, outStart + Math.min(outLength, 96));
    html += `<div class="insp-section">
      <h3>Output bytes<span class="meta">out[0x${formatHex(outStart, 4)}..0x${formatHex(outStart + outLength, 4)})</span></h3>
      <div class="output-preview">${esc(asciiPreview(slice, 96))}</div>
      ${renderHexDump(slice, { offsetBase: outStart, start: 0, maxBytes: slice.length })}
      ${outLength > slice.length ? `<div class="bit-note">仅显示前 ${slice.length} / ${formatDecimal(outLength)} 字节。</div>` : ''}
    </div>`;
  }

  if (row.litlenTree) {
    html += `<div class="insp-section">
      <h3>Literal / Length Huffman 表<span class="meta">${row.litlenTree.symbols.length} codes</span></h3>
      ${renderHuffmanTable(row.litlenTree, 'litlen')}
    </div>`;
    html += `<div class="insp-section">
      <h3>Distance Huffman 表<span class="meta">${row.distTree.symbols.length} codes</span></h3>
      ${renderHuffmanTable(row.distTree, 'dist')}
    </div>`;
  }
  return html;
}

function renderBitGrid(bytes, startBit, endBit) {
  const totalBits = endBit - startBit;
  if (totalBits <= 0) {
    return '<div class="bit-note">这条伪指令本身不占用比特；它是对前面已读取字段的汇总或解压器动作。</div>';
  }
  const startByte = startBit >>> 3;
  const endByte = Math.ceil(endBit / 8);
  const totalBytes = Math.max(0, endByte - startByte);
  const shownBytes = Math.min(totalBytes, 16);
  const labelCells = [7, 6, 5, 4, 3, 2, 1, 0]
    .map((bit) => `<span class="bit-cell bit-label">${bit}</span>`)
    .join('');
  const rows = [`<div class="bit-grid-row"><span class="bit-byte"></span><span class="bit-cells">${labelCells}</span></div>`];
  for (let i = 0; i < shownBytes; i++) {
    const byteIndex = startByte + i;
    const value = bytes[byteIndex] ?? 0;
    let cells = '';
    for (let bit = 7; bit >= 0; bit--) {
      const pos = byteIndex * 8 + bit;
      const on = pos >= startBit && pos < endBit;
      cells += `<span class="bit-cell ${on ? 'on' : ''}" title="bit ${pos}">${(value >>> bit) & 1}</span>`;
    }
    rows.push(`<div class="bit-grid-row"><span class="bit-byte" title="byte ${byteIndex}">0x${formatHex(value, 2)}</span><span class="bit-cells">${cells}</span></div>`);
  }
  const note =
    totalBytes > shownBytes
      ? `仅显示前 ${shownBytes} / ${formatDecimal(totalBytes)} 字节；高亮比特为该指令读取的位。`
      : '高亮比特为该指令实际占用的位（字节内按 bit 7 → bit 0 展示；DEFLATE 读取顺序为 LSB-first，Huffman 码本身按 MSB-first 进入解码器）。';
  return `<div class="bit-grid">${rows.join('')}</div><div class="bit-note">${note}</div>`;
}

function huffmanMeaning(symbol, type) {
  if (type === 'litlen') {
    if (symbol < 256) return `LIT 0x${formatHex(symbol, 2)} ${charLiteral(symbol)}`;
    if (symbol === 256) return 'ENDBLOCK';
    if (symbol <= 285) {
      const idx = symbol - 257;
      const extra = LENGTH_EXTRA[idx];
      return `LEN[${idx}] base ${LENGTH_BASE[idx]}${extra ? ` + ${extra} extra` : ''}`;
    }
    return '无效符号';
  }
  if (symbol <= 29) {
    const extra = DIST_EXTRA[symbol];
    return `DIST[${symbol}] base ${DIST_BASE[symbol]}${extra ? ` + ${extra} extra` : ''}`;
  }
  return '无效距离符号';
}

function renderHuffmanTable(tree, type) {
  const rows = [];
  for (let symbol = 0; symbol < tree.lengths.length; symbol++) {
    const length = tree.lengths[symbol];
    if (!length) continue;
    const code = tree.codes[symbol];
    const bitsString = code ? code.code.toString(2).padStart(code.bits, '0') : '';
    rows.push(`<tr>
      <td>${symbol}</td>
      <td class="meaning">${esc(huffmanMeaning(symbol, type))}</td>
      <td>${length}</td>
      <td class="code-bits">${esc(bitsString)}</td>
    </tr>`);
  }
  if (rows.length === 0) return '<div class="muted small">空表（没有非零码长的符号）。</div>';
  return `<div class="huff-scroll"><table class="huff-table">
    <thead><tr><th>Symbol</th><th>Meaning</th><th>Len</th><th>Code (MSB→LSB)</th></tr></thead>
    <tbody>${rows.join('')}</tbody>
  </table></div>`;
}

function renderStatusbar() {
  const left = $('#status-left');
  const mid = $('#status-mid');
  const right = $('#status-right');
  const archive = state.archive;
  const versionLabel = APP_VERSION ? `fisa ${APP_VERSION}` : 'fisa dev';
  if (!archive) {
    left.textContent = state.error ? `错误：${state.fileName || '无法打开文件'}` : '就绪';
    mid.textContent = '';
    right.textContent = versionLabel;
    return;
  }
  left.textContent = `${state.fileName} · ${formatDecimal(archive.size)} B · ${archive.entries.length} entries`;
  if (state.view === 'container' && state.recordIndex != null) {
    const rec = archive.records[state.recordIndex];
    mid.textContent = rec
      ? `${rec.mnemonic} ${rec.operands} · 0x${formatHex(rec.offset, 8)} · ${formatDecimal(rec.size)} B`
      : '';
  } else if (state.view === 'entry') {
    const entry = currentEntry();
    if (entry && state.instructionId != null && state.disasm.has(entry.index)) {
      const result = state.disasm.get(entry.index).result;
      const row = result.instructions.find((r) => r.id === state.instructionId);
      mid.textContent = row
        ? `bit ${row.bitOffset} · byte 0x${formatHex(row.byteStart, 6)} · ${row.mnemonic} ${row.operands}`
        : '';
    } else if (entry) {
      mid.textContent = `entry #${entry.index} · ${entry.methodName} · payload 0x${formatHex(entry.dataOffset ?? 0, 8)}`;
    } else {
      mid.textContent = '';
    }
  } else if (state.view === 'warnings') {
    mid.textContent = `${archive.warnings.length} warning${archive.warnings.length === 1 ? '' : 's'}`;
  } else {
    mid.textContent = '';
  }
  const warn = archive.warnings.length ? `${archive.warnings.length} warning${archive.warnings.length === 1 ? '' : 's'} · ` : '';
  right.textContent = `${warn}${versionLabel}`;
}

/* ------------------------------- actions ------------------------------- */

function resetForArchive(archive) {
  state.archive = archive;
  state.error = null;
  state.view = 'entry';
  state.entryIndex = null;
  state.tab = 'stream';
  state.recordIndex = null;
  state.instructionId = null;
  state.showSetup = true;
  state.streamLimit = STREAM_LIMIT_INITIAL;
  state.renderLimit = RENDER_CHUNK;
  state.recordRenderLimit = RENDER_CHUNK;
  state.entryFilter = '';
  state.hexStart = 0;
  state.hexBytes = 4096;
  state.disasm = new Map();
  state.verify = new Map();
  state.streamView = null;
  const filter = $('#entry-filter');
  if (filter) filter.value = '';
  const preferred =
    archive.entries.find((e) => e.method === 8 && !e.encrypted && e.dataOffset != null) ||
    archive.entries[0] ||
    null;
  if (preferred) {
    state.entryIndex = preferred.index;
    state.view = 'entry';
  } else {
    state.view = 'container';
  }
}

function openBytes(bytes, name) {
  try {
    const archive = parseZip(bytes);
    state.fileName = name || 'archive.zip';
    resetForArchive(archive);
    renderAll();
    showToast(`已载入 ${state.fileName} · ${archive.entries.length} 个条目 · ${archive.records.length} 条记录`);
  } catch (e) {
    state.archive = null;
    state.error = e instanceof Error ? e : new Error(String(e));
    state.fileName = name || '';
    renderAll();
    showToast(`无法解析 ${name || '文件'}：${state.error.message}`, true);
  }
}

function loadDemo(silent = false) {
  const bytes = base64ToBytes(DEMO_ZIP_BASE64);
  try {
    const archive = parseZip(bytes);
    state.fileName = 'demo.zip';
    resetForArchive(archive);
    renderAll();
    if (!silent) showToast('已载入内置示例 demo.zip');
  } catch (e) {
    state.archive = null;
    state.error = e instanceof Error ? e : new Error(String(e));
    state.fileName = 'demo.zip';
    renderAll();
    showToast(`内置示例解析失败：${state.error.message}`, true);
  }
}

async function loadFile(file) {
  if (!file) return;
  showToast(`正在读取 ${file.name}…`);
  try {
    const buffer = await file.arrayBuffer();
    // Let the toast paint before the synchronous parser starts.
    await new Promise((resolve) => requestAnimationFrame(() => resolve()));
    openBytes(new Uint8Array(buffer), file.name);
  } catch (e) {
    state.archive = null;
    state.error = e instanceof Error ? e : new Error(String(e));
    state.fileName = file.name;
    renderAll();
    showToast(`读取 ${file.name} 失败：${state.error.message}`, true);
  }
}

function selectEntry(entryIndex, tab = 'stream') {
  const archive = state.archive;
  if (!archive || !archive.entries[entryIndex]) return;
  state.view = 'entry';
  state.entryIndex = entryIndex;
  state.tab = tab;
  state.instructionId = null;
  state.renderLimit = RENDER_CHUNK;
  state.hexStart = 0;
  state.hexBytes = 4096;
  renderAll();
  const body = $('#view-body');
  if (body) body.scrollTop = 0;
}

function selectRecord(recordIndex) {
  const archive = state.archive;
  if (!archive || !archive.records[recordIndex]) return;
  state.view = 'container';
  state.recordIndex = recordIndex;
  state.instructionId = null;
  for (const el of document.querySelectorAll('.rec-row.selected')) el.classList.remove('selected');
  const rowEl = document.querySelector(`.rec-row[data-record="${recordIndex}"]`);
  if (rowEl) {
    rowEl.classList.add('selected');
    rowEl.scrollIntoView({ block: 'nearest' });
  }
  renderSidebar();
  renderMainHeaderOnly();
  renderInspector();
  renderStatusbar();
}

function renderMainHeaderOnly() {
  if (state.view === 'container') {
    $('#view-header').innerHTML = renderContainerHeader();
  } else if (state.view === 'warnings') {
    $('#view-header').innerHTML = renderWarningsHeader();
  }
}

function selectInstruction(instructionId) {
  const entry = currentEntry();
  if (!entry) return;
  const cached = state.disasm.get(entry.index);
  if (!cached || !cached.result.instructions.some((row) => row.id === instructionId)) return;
  state.instructionId = instructionId;
  for (const el of document.querySelectorAll('.instr-row.selected')) el.classList.remove('selected');
  const rowEl = document.querySelector(`.instr-row[data-instr="${instructionId}"]`);
  if (rowEl) {
    rowEl.classList.add('selected');
    rowEl.scrollIntoView({ block: 'nearest' });
  }
  renderInspector();
  renderStatusbar();
}

function clearInstructionSelection() {
  state.instructionId = null;
  for (const el of document.querySelectorAll('.instr-row.selected')) el.classList.remove('selected');
  renderInspector();
  renderStatusbar();
}

function moveInstruction(delta) {
  if (state.view !== 'entry' || state.tab !== 'stream') return;
  const view = state.streamView;
  if (!view || !view.rows || view.rows.length === 0) return;
  const rows = view.rows;
  let index = rows.findIndex((row) => row.id === state.instructionId);
  if (index === -1) index = delta > 0 ? 0 : rows.length - 1;
  else index = Math.max(0, Math.min(rows.length - 1, index + delta));
  const target = rows[index];
  state.instructionId = target.id;
  if (index >= state.renderLimit) {
    state.renderLimit = Math.min(rows.length, index + 1 + RENDER_CHUNK);
    const scroll = $('#view-body').scrollTop;
    renderMain();
    $('#view-body').scrollTop = scroll;
  } else {
    for (const el of document.querySelectorAll('.instr-row.selected')) el.classList.remove('selected');
    const rowEl = document.querySelector(`.instr-row[data-instr="${target.id}"]`);
    if (rowEl) rowEl.classList.add('selected');
  }
  const rowEl = document.querySelector(`.instr-row[data-instr="${target.id}"]`);
  if (rowEl) rowEl.scrollIntoView({ block: 'nearest' });
  renderInspector();
  renderStatusbar();
}

function moveRecord(delta) {
  if (state.view !== 'container') return;
  const records = state.archive?.records || [];
  if (records.length === 0) return;
  let index = state.recordIndex == null ? (delta > 0 ? 0 : records.length - 1) : state.recordIndex;
  if (state.recordIndex != null) index = Math.max(0, Math.min(records.length - 1, index + delta));
  if (index >= state.recordRenderLimit) {
    state.recordRenderLimit = Math.min(records.length, index + 1 + RENDER_CHUNK);
    renderMainPreservingScroll();
  }
  selectRecord(index);
  const rowEl = document.querySelector(`.rec-row[data-record="${index}"]`);
  if (rowEl) rowEl.scrollIntoView({ block: 'nearest' });
}

function findRecordAtOffset(offset) {
  const records = state.archive?.records || [];
  if (records.length === 0) return null;
  const overlap = records.find((rec) => offset >= rec.offset && offset < rec.offset + rec.size);
  if (overlap) return overlap;
  let nearest = records[0];
  for (const rec of records) {
    if (rec.offset <= offset) nearest = rec;
    else break;
  }
  return nearest;
}

function jumpToRecordOffset(offset, { exact = false } = {}) {
  const archive = state.archive;
  if (!archive) return;
  let rec = null;
  if (exact) {
    rec = archive.records.find((r) => r.offset === offset) || null;
    if (!rec) rec = archive.records.find((r) => r.offset === offset && r.type === 'LFH') || null;
  }
  if (!rec) rec = findRecordAtOffset(offset);
  if (!rec) return;
  if (rec.index >= state.recordRenderLimit) {
    state.recordRenderLimit = Math.min(archive.records.length, rec.index + RENDER_CHUNK);
  }
  state.view = 'container';
  state.recordIndex = rec.index;
  state.instructionId = null;
  renderAll();
  const rowEl = document.querySelector(`.rec-row[data-record="${rec.index}"]`);
  if (rowEl) {
    rowEl.scrollIntoView({ block: 'center' });
  }
}

function handleAction(action, el) {
  switch (action) {
    case 'pick-file':
      $('#file-input')?.click();
      break;
    case 'load-demo':
      loadDemo();
      break;
    case 'view-container': {
      if (!state.archive) return;
      state.view = 'container';
      state.instructionId = null;
      if (state.recordIndex == null && state.archive.records.length > 0) state.recordIndex = 0;
      renderAll();
      break;
    }
    case 'view-warnings':
      if (!state.archive) return;
      state.view = 'warnings';
      state.instructionId = null;
      renderAll();
      break;
    case 'select-entry':
      selectEntry(Number(el.dataset.entry));
      break;
    case 'select-tab': {
      const entry = currentEntry();
      if (!entry) return;
      state.tab = el.dataset.tab || 'stream';
      if (state.tab === 'hex') {
        const cached = state.disasm.get(entry.index);
        if (cached && state.instructionId != null) {
          const row = cached.result.instructions.find((r) => r.id === state.instructionId);
          if (row && row.bitLength > 0) {
            state.hexStart = Math.max(0, Math.floor(row.byteStart / 16) * 16);
            state.hexBytes = 4096;
          }
        }
      }
      renderAll();
      break;
    }
    case 'decode-more': {
      const entry = currentEntry();
      if (!entry) return;
      state.streamLimit = Math.min(STREAM_LIMIT_MAX, Math.max(STREAM_LIMIT_INITIAL, state.streamLimit * 2));
      getDisasm(entry, state.streamLimit);
      getVerification(entry);
      renderAll();
      showToast(`指令上限提高到 ${formatDecimal(state.streamLimit)}`);
      break;
    }
    case 'export-stream': {
      const entry = currentEntry();
      if (!entry) return;
      const cached = state.disasm.get(entry.index);
      if (!cached) return;
      const text = disassemblyToText(cached.result, entry.name);
      const blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `${entry.name.replace(/[\\/:*?"<>|]/g, '_')}.fisa.asm.txt`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 2000);
      showToast(`已导出 ${a.download}`);
      break;
    }
    case 'show-more-instr':
      state.renderLimit += RENDER_CHUNK;
      renderMainPreservingScroll();
      break;
    case 'show-more-records':
      state.recordRenderLimit += RENDER_CHUNK;
      renderMainPreservingScroll();
      break;
    case 'clear-instruction':
      clearInstructionSelection();
      break;
    case 'show-hex-insn': {
      const entry = currentEntry();
      if (!entry) return;
      state.tab = 'hex';
      const cached = state.disasm.get(entry.index);
      if (cached && state.instructionId != null) {
        const row = cached.result.instructions.find((r) => r.id === state.instructionId);
        if (row && row.bitLength > 0) {
          state.hexStart = Math.max(0, Math.floor(row.byteStart / 16) * 16);
          state.hexBytes = 4096;
        }
      }
      renderAll();
      break;
    }
    case 'jump-hex-insn': {
      const entry = currentEntry();
      if (!entry) return;
      const cached = state.disasm.get(entry.index);
      if (cached && state.instructionId != null) {
        const row = cached.result.instructions.find((r) => r.id === state.instructionId);
        if (row && row.bitLength > 0) {
          state.hexStart = Math.max(0, Math.floor(row.byteStart / 16) * 16);
          state.hexBytes = 4096;
          renderMainPreservingScroll();
        }
      }
      break;
    }
    case 'hex-more':
      state.hexBytes += 4096;
      renderMainPreservingScroll();
      break;
    case 'back-container': {
      const entry = currentEntry();
      if (!entry) return;
      const offset = entry.lfhRecord?.offset ?? entry.centralHeaderOffset;
      jumpToRecordOffset(offset, { exact: true });
      break;
    }
    case 'open-entry': {
      const index = Number(el.dataset.entry);
      if (state.archive && state.archive.entries[index]) {
        selectEntry(index, 'stream');
      }
      break;
    }
    case 'jump-record-offset':
      jumpToRecordOffset(Number(el.dataset.offset), { exact: true });
      break;
    case 'jump-offset':
      jumpToRecordOffset(Number(el.dataset.offset));
      break;
    default:
      break;
  }
}

/* ------------------------------- events ------------------------------- */

function isTypingTarget(target) {
  if (!(target instanceof Element)) return false;
  return Boolean(target.closest('input, textarea, select, [contenteditable="true"]'));
}

document.addEventListener('click', (event) => {
  const actionEl = event.target.closest('[data-action]');
  if (actionEl) {
    handleAction(actionEl.dataset.action, actionEl);
    return;
  }
  const instrEl = event.target.closest('[data-instr]');
  if (instrEl) {
    selectInstruction(Number(instrEl.dataset.instr));
    return;
  }
  const recEl = event.target.closest('[data-record]');
  if (recEl) {
    selectRecord(Number(recEl.dataset.record));
  }
});

document.addEventListener('dblclick', (event) => {
  const recEl = event.target.closest('[data-record]');
  if (!recEl || !state.archive) return;
  const rec = state.archive.records[Number(recEl.dataset.record)];
  if (rec && rec.entryIndex != null && (rec.type === 'DATA' || rec.type === 'LFH' || rec.type === 'CDFH')) {
    selectEntry(rec.entryIndex, rec.type === 'DATA' ? 'stream' : 'headers');
  }
});

document.addEventListener('change', (event) => {
  const target = event.target;
  if (!(target instanceof HTMLElement)) return;
  if (target.id === 'setup-toggle') {
    state.showSetup = target.checked;
    const entry = currentEntry();
    if (entry && state.instructionId != null) {
      const cached = state.disasm.get(entry.index);
      const row = cached?.result.instructions.find((r) => r.id === state.instructionId);
      if (row && !state.showSetup && (row.kind === 'setup' || row.kind === 'table')) {
        state.instructionId = null;
      }
    }
    renderMainPreservingScroll();
    renderInspector();
    renderStatusbar();
  } else if (target.id === 'file-input') {
    const file = target.files && target.files[0];
    if (file) loadFile(file);
    target.value = '';
  }
});

const entryFilter = $('#entry-filter');
entryFilter?.addEventListener('input', () => {
  state.entryFilter = entryFilter.value;
  renderEntryList();
});

$('#open-btn')?.addEventListener('click', () => $('#file-input')?.click());
$('#demo-btn')?.addEventListener('click', () => loadDemo());
$('#theme-btn')?.addEventListener('click', () => {
  const next = document.documentElement.dataset.theme === 'light' ? 'dark' : 'light';
  applyTheme(next);
  try {
    localStorage.setItem('fisa-theme', next);
  } catch {
    // localStorage can be unavailable in private contexts; theming still works.
  }
});

function applyTheme(theme) {
  document.documentElement.dataset.theme = theme;
  const btn = $('#theme-btn');
  if (btn) {
    btn.textContent = theme === 'light' ? '☀' : '☾';
    btn.title = theme === 'light' ? '切换到深色主题' : '切换到浅色主题';
  }
  const meta = document.querySelector('meta[name="theme-color"]');
  if (meta) meta.setAttribute('content', theme === 'light' ? '#f5f8fb' : '#0b1016');
}

function initTheme() {
  let theme = null;
  try {
    theme = localStorage.getItem('fisa-theme');
  } catch {
    theme = null;
  }
  if (theme !== 'light' && theme !== 'dark') {
    theme = window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
  }
  applyTheme(theme);
}

window.addEventListener('keydown', (event) => {
  if (event.defaultPrevented || event.ctrlKey || event.metaKey || event.altKey) return;
  if (isTypingTarget(event.target)) {
    if (event.key === 'Escape' && event.target instanceof HTMLElement && event.target.id === 'entry-filter') {
      event.target.blur();
    }
    return;
  }
  if (event.key === '/') {
    event.preventDefault();
    const filter = $('#entry-filter');
    filter?.focus();
    filter?.select();
    return;
  }
  if (event.key === 'Escape') {
    if (state.instructionId != null) {
      clearInstructionSelection();
      return;
    }
  }
  if (state.view === 'entry' && state.tab === 'stream') {
    if (event.key === 'ArrowDown') {
      event.preventDefault();
      moveInstruction(1);
    } else if (event.key === 'ArrowUp') {
      event.preventDefault();
      moveInstruction(-1);
    } else if (event.key === 'PageDown') {
      event.preventDefault();
      moveInstruction(25);
    } else if (event.key === 'PageUp') {
      event.preventDefault();
      moveInstruction(-25);
    } else if (event.key === 'Home') {
      event.preventDefault();
      moveInstruction(-Infinity);
    } else if (event.key === 'End') {
      event.preventDefault();
      moveInstruction(Infinity);
    }
  } else if (state.view === 'container') {
    if (event.key === 'ArrowDown') {
      event.preventDefault();
      moveRecord(1);
    } else if (event.key === 'ArrowUp') {
      event.preventDefault();
      moveRecord(-1);
    } else if (event.key === 'PageDown') {
      event.preventDefault();
      moveRecord(25);
    } else if (event.key === 'PageUp') {
      event.preventDefault();
      moveRecord(-25);
    } else if (event.key === 'Home') {
      event.preventDefault();
      state.recordIndex = null;
      moveRecord(1);
    } else if (event.key === 'End') {
      event.preventDefault();
      state.recordIndex = null;
      moveRecord(-1);
    }
  }
});

let dragDepth = 0;
window.addEventListener('dragenter', (event) => {
  if (!event.dataTransfer || !Array.from(event.dataTransfer.types || []).includes('Files')) return;
  event.preventDefault();
  dragDepth += 1;
  document.body.classList.add('dragging');
});
window.addEventListener('dragover', (event) => {
  if (!event.dataTransfer || !Array.from(event.dataTransfer.types || []).includes('Files')) return;
  event.preventDefault();
  event.dataTransfer.dropEffect = 'copy';
});
window.addEventListener('dragleave', (event) => {
  if (!event.dataTransfer) return;
  dragDepth = Math.max(0, dragDepth - 1);
  if (dragDepth === 0) document.body.classList.remove('dragging');
});
window.addEventListener('drop', (event) => {
  if (!event.dataTransfer || !event.dataTransfer.files || event.dataTransfer.files.length === 0) return;
  event.preventDefault();
  dragDepth = 0;
  document.body.classList.remove('dragging');
  loadFile(event.dataTransfer.files[0]);
});

initTheme();
loadDemo(true);
if (APP_VERSION) renderStatusbar();
