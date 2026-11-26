let fullLog = [];
let activeVerdict = '';

const TYPE_ICONS = {
  ip: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="2" width="20" height="8" rx="2"/><rect x="2" y="14" width="20" height="8" rx="2"/><line x1="6" y1="6" x2="6.01" y2="6"/><line x1="6" y1="18" x2="6.01" y2="18"/></svg>',
  domain: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg>',
  url: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/></svg>',
  hash: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="4" y1="9" x2="20" y2="9"/><line x1="4" y1="15" x2="20" y2="15"/><line x1="10" y1="3" x2="8" y2="21"/><line x1="16" y1="3" x2="14" y2="21"/></svg>',
  cve: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3-8 3v7c0 6 8 10 8 10z"/></svg>',
  email: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 4h16c1.1 0 2 .9 2 2v12c0 1.1-.9 2-2 2H4c-1.1 0-2-.9-2-2V6c0-1.1.9-2 2-2z"/><polyline points="22,6 12,13 2,6"/></svg>',
};
const COPY_SVG = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>';
const DOC_SVG = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="8" y1="13" x2="16" y2="13"/><line x1="8" y1="17" x2="13" y2="17"/></svg>';
const LINK_SVG = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/><polyline points="15 3 21 3 21 9"/><line x1="10" y1="14" x2="21" y2="3"/></svg>';

function escapeHtml(s) {
  return String(s == null ? '' : s).replace(/[&<>"']/g, (ch) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch]));
}

function relTime(ts) {
  const diff = Date.now() - ts;
  if (diff < 60000) return 'just now';
  if (diff < 3600000) return `${Math.floor(diff / 60000)}m ago`;
  if (diff < 86400000) return `${Math.floor(diff / 3600000)}h ago`;
  return new Date(ts).toLocaleString();
}

function dayLabel(ts) {
  const d = new Date(ts), now = new Date();
  const startOf = (x) => new Date(x.getFullYear(), x.getMonth(), x.getDate()).getTime();
  if (startOf(d) === startOf(now)) return 'Today';
  if (startOf(d) === startOf(now) - 86400000) return 'Yesterday';
  return d.toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' });
}

function verdictClass(v) {
  return ['malicious', 'suspicious', 'clean', 'pending'].includes(v) ? `c-${v}` : 'c-other';
}
function entryClass(v) {
  return ['malicious', 'suspicious', 'clean', 'pending'].includes(v) ? `v-${v}` : '';
}

function getFiltered() {
  const search = document.getElementById('search').value.trim().toLowerCase();
  const type = document.getElementById('typeFilter').value;
  return fullLog
    .slice()
    .reverse()
    .filter((e) => {
      if (type && e.type !== type) return false;
      if (activeVerdict && e.verdict !== activeVerdict) return false;
      if (search) {
        const hay = `${e.value} ${e.pageUrl || ''} ${e.pageTitle || ''} ${e.provider || ''} ${e.summary || ''}`.toLowerCase();
        if (!hay.includes(search)) return false;
      }
      return true;
    });
}

function renderStats() {
  const order = ['malicious', 'suspicious', 'clean', 'pending', 'info', 'unknown'];
  const counts = {};
  for (const e of fullLog) counts[e.verdict] = (counts[e.verdict] || 0) + 1;
  const box = document.getElementById('stats');
  box.innerHTML = '';
  for (const v of order) {
    if (!counts[v]) continue;
    const el = document.createElement('span');
    el.className = 'stat' + (activeVerdict === v ? ' active' : '');
    el.dataset.v = v;
    el.innerHTML = `<span class="dot"></span>${v} <span class="n">${counts[v]}</span>`;
    el.title = `Filter: ${v}`;
    el.addEventListener('click', () => {
      activeVerdict = activeVerdict === v ? '' : v;
      renderStats();
      render();
    });
    box.appendChild(el);
  }
  if (!box.children.length) box.innerHTML = '<span style="color:#8b949e;font-size:11px">No verdicts yet</span>';
}

function render() {
  const filtered = getFiltered();
  document.getElementById('count').textContent = String(fullLog.length);

  const list = document.getElementById('list');
  if (!filtered.length) {
    list.innerHTML = '<div class="empty">No matching checks. Detected IOCs get a badge on any page — click one to run a check.</div>';
    return;
  }

  let html = '';
  let lastDay = null;
  for (const e of filtered) {
    const day = dayLabel(e.timestamp);
    if (day !== lastDay) {
      html += `<div class="day">${escapeHtml(day)}</div>`;
      lastDay = day;
    }
    const scoreStr = e.score !== null && e.score !== undefined && e.score !== '' ? ` — score ${escapeHtml(e.score)}` : '';
    const icon = TYPE_ICONS[e.type] || TYPE_ICONS.domain;
    const srcTitle = e.pageTitle || e.pageUrl || '';
    const canOpen = e.pageUrl && /^https?:\/\//i.test(e.pageUrl);
    html += `<div class="entry ${entryClass(e.verdict)}" data-value="${escapeHtml(e.value)}" data-type="${escapeHtml(e.type)}" data-page="${canOpen ? escapeHtml(e.pageUrl) : ''}">
      <div class="e-top">
        <span class="ticon" title="${escapeHtml(e.type)}">${icon}</span>
        <span class="e-val"><span class="e-type">${escapeHtml(e.type.toUpperCase())}</span> ${escapeHtml(e.value)}</span>
        <span class="e-time">${relTime(e.timestamp)}</span>
      </div>
      <div class="e-mid">
        <span class="e-prov-line"><span class="e-prov">${escapeHtml(e.provider || '')}</span>${scoreStr}${e.summary ? ' — ' + escapeHtml(e.summary) : ''}${e.cached ? ' <span class="e-cached">· cached</span>' : ''}</span>
        <span class="vpill ${verdictClass(e.verdict)}">${escapeHtml(e.verdict)}</span>
      </div>
      <div class="e-src">
        <span class="docicon">${DOC_SVG}</span>
        <span class="src" title="${escapeHtml(srcTitle)}">${escapeHtml(srcTitle)}</span>
        <span class="acts">
          <button class="act-copy" title="Copy · Alt+click for opposite form">${COPY_SVG}</button>
          ${canOpen ? `<button class="act-open" title="Open source page">${LINK_SVG}</button>` : ''}
        </span>
      </div>
    </div>`;
  }
  list.innerHTML = html;

  list.querySelectorAll('.act-copy').forEach((btn) => {
    btn.addEventListener('click', (ev) => {
      const entry = ev.target.closest('.entry');
      navigator.clipboard.writeText(window.IOCDefang.copyForm(entry.dataset.value, entry.dataset.type, popupSettings, ev.altKey));
      btn.style.color = '#3fb950';
      setTimeout(() => { btn.style.color = ''; }, 900);
    });
  });
  list.querySelectorAll('.act-open').forEach((btn) => {
    btn.addEventListener('click', (ev) => {
      const entry = ev.target.closest('.entry');
      if (entry.dataset.page) chrome.tabs.create({ url: entry.dataset.page });
    });
  });
}

let popupSettings = {};
chrome.runtime.sendMessage({ cmd: 'GET_PUBLIC_SETTINGS' }, (r2) => {
  popupSettings = (r2 && r2.settings) || {};
  document.documentElement.dataset.theme = popupSettings.theme || 'auto';
});

function loadLog() {
  chrome.runtime.sendMessage({ cmd: 'GET_LOG' }, (resp) => {
    fullLog = (resp && resp.log) || [];
    renderStats();
    render();
  });
}

function toCsv(rows) {
  const headers = ['timestamp', 'type', 'value', 'provider', 'verdict', 'score', 'summary', 'pageUrl', 'pageTitle', 'cached'];
  const esc = (v) => `"${String(v === undefined || v === null ? '' : v).replace(/"/g, '""')}"`;
  const lines = [headers.join(',')];
  rows.forEach((r) => lines.push(headers.map((h) => esc(r[h])).join(',')));
  return lines.join('\n');
}

function toCaseNotes(rows) {
  const ordered = rows.slice().sort((a, b) => a.timestamp - b.timestamp);
  const lines = [
    '# IOC Triage Case Notes',
    `Generated: ${new Date().toLocaleString()}`,
    `Total checks: ${rows.length}`,
    '',
  ];
  let lastDay = null;
  for (const e of ordered) {
    const day = dayLabel(e.timestamp);
    if (day !== lastDay) { lines.push(`## ${day}`, ''); lastDay = day; }
    const scoreStr = e.score !== null && e.score !== undefined && e.score !== '' ? `, score ${e.score}` : '';
    lines.push(`- **${window.IOCDefang.defang(e.value)}** (${e.type}) — ${e.verdict.toUpperCase()} via ${e.provider || 'unknown'}${scoreStr}`);
    if (e.summary) lines.push(`  - ${e.summary}`);
    if (e.pageUrl) lines.push(`  - Source: ${e.pageTitle ? `${e.pageTitle} — ` : ''}${e.pageUrl}`);
    lines.push(`  - ${new Date(e.timestamp).toLocaleTimeString()}`);
    lines.push('');
  }
  return lines.join('\n');
}

function download(filename, content, mime) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}

document.addEventListener('DOMContentLoaded', () => {
  loadLog();
  document.getElementById('search').addEventListener('input', render);
  document.getElementById('typeFilter').addEventListener('change', render);
  document.getElementById('openOptions').addEventListener('click', () => chrome.runtime.openOptionsPage());

  document.getElementById('exportMd').addEventListener('click', () => {
    download(`ioc-case-notes-${Date.now()}.md`, toCaseNotes(getFiltered().slice().reverse()), 'text/markdown');
  });
  document.getElementById('exportJson').addEventListener('click', () => {
    download(`ioc-log-${Date.now()}.json`, JSON.stringify(fullLog, null, 2), 'application/json');
  });
  document.getElementById('exportCsv').addEventListener('click', () => {
    download(`ioc-log-${Date.now()}.csv`, toCsv(fullLog), 'text/csv');
  });
  document.getElementById('clearLog').addEventListener('click', () => {
    if (!confirm('Clear the entire case log? This cannot be undone.')) return;
    chrome.runtime.sendMessage({ cmd: 'CLEAR_LOG' }, () => loadLog());
  });
});
