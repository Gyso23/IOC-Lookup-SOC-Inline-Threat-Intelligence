const KEY_DEFS = [
  { key: 'virustotal', name: 'VirusTotal', required: true, icon: 'virustotal', hint: 'Free public API key — 4 req/min, 500/day.', link: 'https://www.virustotal.com/gui/my-apikey', linkText: 'get key' },
  { key: 'shodan', name: 'Shodan', required: false, icon: 'shodan', hint: 'InternetDB works keyless; full host lookups may require a paid plan.' },
  { key: 'greynoise', name: 'GreyNoise', required: false, icon: 'greynoise', hint: 'Limited community lookups work keyless.' },
  { key: 'urlscan', name: 'urlscan.io', required: false, icon: 'urlscan', hint: 'Improves archived-search quota. Never submits new scans.', link: 'https://urlscan.io/user/signup', linkText: 'get key' },
  { key: 'abuseipdb', name: 'AbuseIPDB', required: true, icon: 'abuseipdb', hint: 'Free key — 1,000 checks/day.', link: 'https://www.abuseipdb.com/account/api', linkText: 'get key' },
  { key: 'abusech', name: 'abuse.ch Auth-Key', required: true, icon: 'threatfox', hint: 'One free key enables ThreatFox + URLhaus + MalwareBazaar.', link: 'https://auth.abuse.ch/', linkText: 'get key' },
  { key: 'otx', name: 'AlienVault OTX', required: true, icon: 'otx', hint: 'From OTX account settings after subscribing to a pulse.' },
  { key: 'ipinfo', name: 'ipinfo.io', required: false, icon: 'ipinfo', hint: 'Works without a token at a lower rate limit.', link: 'https://ipinfo.io/signup', linkText: 'get key' },
  { key: 'nvd', name: 'NVD', required: false, icon: 'nvd', hint: 'Raises rate limits (keyless: 5 req per rolling 30s).', link: 'https://nvd.nist.gov/developers/request-an-api-key', linkText: 'get key' },
];
const KEY_FIELDS = Object.fromEntries(KEY_DEFS.map((d) => [d.key, `key-${d.key}`]));

const PROVIDER_IMG = {
  virustotal: 'virustotal.png',
  abuseipdb: 'abuseipdb.ico',
  greynoise: 'greynoise.png',
  threatfox: 'threatfox.png',
  otx: 'otx.ico',
  urlscan: 'urlscan.png',
  ipinfo: 'ipinfo.png',
  shodan: 'shodan.jpg',
  nvd: 'nvd.png',
};
const ICONS = Object.fromEntries(Object.entries(PROVIDER_IMG).map(([k, f]) => [
  k,
  `<img src="${(window.PROVIDER_ICON_DATA || {})[f.split(".")[0]] || ''}" width="16" height="16" style="display:block;border-radius:2px" alt="" />`
]));
const EYE_OPEN = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>';
const PENCIL = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M17 3a2.85 2.83 0 1 1 4 4L7.5 20.5 2 22l1.5-5.5z"/></svg>';
const TRASH = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 6h18"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6"/><path d="M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/></svg>';

function escapeHtml(s) {
  return String(s == null ? '' : s).replace(/[&<>"']/g, (ch) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch]));
}

// ---------------- API keys table ----------------
function buildKeyRows(savedKeys) {
  const tbody = document.getElementById('keyRows');
  tbody.innerHTML = '';
  let configured = 0;
  for (const def of KEY_DEFS) {
    const isConfigured = !!(savedKeys && savedKeys[def.key]);
    if (isConfigured) configured++;
    const tr = document.createElement('tr');
    const badge = isConfigured
      ? '<span class="status-badge configured">Configured</span>'
      : def.required
        ? '<span class="status-badge missing">Missing</span>'
        : '<span class="status-badge optional">Optional</span>';
    tr.innerHTML = `
      <td><div class="prov-cell">${ICONS[def.icon] || ''}
        <div><span class="pname">${escapeHtml(def.name)}</span>${def.link ? `<a class="plink" href="${def.link}" target="_blank" rel="noopener">${escapeHtml(def.linkText || 'get key')}</a>` : ''}</div>
      </div></td>
      <td data-badge>${badge}</td>
      <td>
        <input class="key-input" type="password" id="key-${def.key}" placeholder="${isConfigured ? '••••••••••••' : 'Enter API key' + (def.required ? '' : ' (optional)')}" autocomplete="off" title="${escapeHtml(def.hint)}" />
        <div class="kc-result" id="res-${def.key}"></div>
      </td>
      <td><button class="test-btn kc-test" data-key="${def.key}">Test</button></td>
      <td class="actions"><button class="icon-btn kc-eye" data-key="${def.key}" title="Show / hide key">${EYE_OPEN}</button></td>`;
    tbody.appendChild(tr);
  }
  document.getElementById('provCount').textContent = `${KEY_DEFS.length} providers`;

  tbody.querySelectorAll('.kc-eye').forEach((btn) => {
    btn.addEventListener('click', () => {
      const input = document.getElementById(`key-${btn.dataset.key}`);
      input.type = input.type === 'password' ? 'text' : 'password';
    });
  });

  tbody.querySelectorAll('.kc-test').forEach((btn) => {
    btn.addEventListener('click', () => {
      const input = document.getElementById(`key-${btn.dataset.key}`);
      const res = document.getElementById(`res-${btn.dataset.key}`);
      const apiKey = input.value.trim();
      if (!apiKey) {
        res.className = 'kc-result warn';
        res.textContent = 'Enter a key first — testing validates the typed value.';
        return;
      }
      btn.classList.add('testing');
      btn.textContent = '…';
      res.className = 'kc-result';
      res.style.display = 'none';
      chrome.runtime.sendMessage({ cmd: 'TEST_KEY', provider: btn.dataset.key, apiKey }, (resp) => {
        btn.classList.remove('testing');
        btn.textContent = 'Test';
        res.style.display = '';
        const r = resp && resp.result;
        if (!resp || !resp.ok || !r) {
          res.className = 'kc-result bad';
          res.textContent = (resp && resp.error) || 'Test failed to run';
          return;
        }
        res.className = 'kc-result ' + (r.status === 'valid' ? 'ok' : r.status === 'invalid' ? 'bad' : 'warn');
        res.textContent = r.message;
      });
    });
  });
}

function refreshKeyBadges(apiKeys) {
  for (const def of KEY_DEFS) {
    const configured = !!(apiKeys && apiKeys[def.key]);
    const row = document.getElementById(`key-${def.key}`).closest('tr');
    const cell = row.querySelector('[data-badge]');
    cell.innerHTML = configured
      ? '<span class="status-badge configured">Configured</span>'
      : def.required
        ? '<span class="status-badge missing">Missing</span>'
        : '<span class="status-badge optional">Optional</span>';
    if (configured) document.getElementById(`key-${def.key}`).placeholder = '••••••••••••';
  }
}

// ---------------- detection config ----------------
function formatPatterns(patterns) {
  return (patterns || []).map((p) => `${p.name || 'custom'} | ${p.type || 'custom'} | ${p.pattern}`).join('\n');
}
function parsePatterns(text) {
  const rows = [];
  for (const line of text.split('\n')) {
    if (!line.trim()) continue;
    const parts = line.split('|');
    if (parts.length < 3) continue;
    rows.push({
      name: parts[0].trim() || 'custom',
      type: parts[1].trim().toLowerCase() || 'custom',
      pattern: parts.slice(2).join('|').trim()
    });
  }
  return rows.filter((r) => r.pattern);
}
function validateLive() {
  const patternsText = document.getElementById('customPatterns').value;
  const exceptionsText = document.getElementById('exceptions').value;
  const settings = {
    customPatterns: parsePatterns(patternsText),
    exceptions: exceptionsText.split('\n').map((x) => x.trim()).filter(Boolean)
  };
  const { errors } = window.IOCDetectors.buildScanConfig(settings);
  const pErr = errors.filter((e) => !e.toLowerCase().includes('exception'));
  const eErr = errors.filter((e) => e.toLowerCase().includes('exception'));
  const pl = document.getElementById('patternsLive');
  const el = document.getElementById('exceptionsLive');
  pl.className = errors.length && pErr.length ? 'live-err' : 'live-ok';
  pl.textContent = pErr.length ? pErr.join(' ') : (patternsText.trim() ? 'Patterns valid ✓' : '');
  el.className = eErr.length ? 'live-err' : 'live-ok';
  el.textContent = eErr.length ? eErr.join(' ') : (exceptionsText.trim() ? 'Exceptions valid ✓' : '');
  document.getElementById('customPatterns').classList.toggle('invalid', pErr.length > 0);
  document.getElementById('exceptions').classList.toggle('invalid', eErr.length > 0);
  const malformed = patternsText.split('\n').filter((l) => l.trim() && l.split('|').length < 3);
  if (malformed.length) {
    pl.className = 'live-err';
    pl.textContent = `${malformed.length} line(s) missing the "name | type | regex" format will be dropped. ` + pl.textContent;
  }
}

// ---------------- load / save ----------------
let currentCustomApis = [];

function loadSettings() {
  chrome.runtime.sendMessage({ cmd: 'GET_SETTINGS' }, (resp) => {
    const s = (resp && resp.settings) || {};
    buildKeyRows(s.apiKeys || {});
    Object.entries(KEY_FIELDS).forEach(([key, id]) => {
      document.getElementById(id).value = s.apiKeys?.[key] || '';
    });
    document.getElementById('allowlist').value = (s.allowlist || []).join('\n');
    document.getElementById('defangDefault').checked = s.defangDefault !== false;
    const dts = s.defangTypes || {};
    document.getElementById('dtIp').checked = dts.ip !== false;
    document.getElementById('dtDomain').checked = dts.domain !== false;
    document.getElementById('dtUrl').checked = dts.url !== false;
    document.getElementById('dtEmail').checked = dts.email !== false;
    const syncDtRow = () => { document.getElementById('defangTypesRow').style.opacity = s && document.getElementById('defangDefault').checked ? '1' : '0.45'; };
    document.getElementById('defangDefault').addEventListener('change', syncDtRow);
    syncDtRow();
    document.getElementById('autoLookup').checked = !!s.autoLookup;
    document.getElementById('showCaseLog').checked = !!s.showCaseLog;
    document.getElementById('defaultProviders').value = s.defaultProviders || 'configured';
    document.getElementById('themeSel').value = s.theme || 'auto';
    document.getElementById('siteMode').value = s.siteMode || 'everywhere';
    document.getElementById('sitePatterns').value = (s.sitePatterns || []).join('\n');
    const syncSiteRows = () => {
      const show = document.getElementById('siteMode').value !== 'everywhere';
      document.getElementById('sitePatternsRow').style.display = show ? '' : 'none';
      document.getElementById('sitePatternsRow2').style.display = show ? '' : 'none';
    };
    document.getElementById('siteMode').addEventListener('change', syncSiteRows);
    syncSiteRows();
    document.documentElement.dataset.theme = s.theme || 'auto';
    document.querySelectorAll('.det-type').forEach((cb) => {
      cb.checked = !s.detectors || s.detectors[cb.dataset.type] !== false;
    });
    document.getElementById('customPatterns').value = formatPatterns(s.customPatterns);
    document.getElementById('exceptions').value = (s.exceptions || []).join('\n');
    currentCustomApis = s.customApis || [];
    renderCustomApis();
    validateLive();
  });
}

function saveSettings() {
  const settings = {
    apiKeys: Object.fromEntries(
      Object.entries(KEY_FIELDS).map(([key, id]) => [key, document.getElementById(id).value.trim()])
    ),
    allowlist: document.getElementById('allowlist').value.split('\n').map((x) => x.trim()).filter(Boolean),
    theme: document.getElementById('themeSel').value,
    siteMode: document.getElementById('siteMode').value,
    sitePatterns: document.getElementById('sitePatterns').value.split('\n').map((x) => x.trim()).filter(Boolean),
    defangDefault: document.getElementById('defangDefault').checked,
    defangTypes: {
      ip: document.getElementById('dtIp').checked,
      domain: document.getElementById('dtDomain').checked,
      url: document.getElementById('dtUrl').checked,
      email: document.getElementById('dtEmail').checked
    },
    autoLookup: document.getElementById('autoLookup').checked,
    showCaseLog: document.getElementById('showCaseLog').checked,
    defaultProviders: document.getElementById('defaultProviders').value,
    detectors: Object.fromEntries(
      [...document.querySelectorAll('.det-type')].map((cb) => [cb.dataset.type, cb.checked])
    ),
    customPatterns: parsePatterns(document.getElementById('customPatterns').value),
    exceptions: document.getElementById('exceptions').value.split('\n').map((x) => x.trim()).filter(Boolean)
  };
  settings.customApis = currentCustomApis;

  const { errors } = window.IOCDetectors.buildScanConfig(settings);
  document.getElementById('patternErrors').textContent = errors.join(' ');

  chrome.runtime.sendMessage({ cmd: 'SAVE_SETTINGS', settings }, () => {
    const status = document.getElementById('status');
    status.className = errors.length ? 'warn' : 'ok';
    status.textContent = errors.length ? 'Saved with regex warnings' : 'Saved ✓';
    setTimeout(() => { status.textContent = ''; }, 4000);
    refreshKeyBadges(settings.apiKeys);
    document.documentElement.dataset.theme = settings.theme;
  });
}

document.getElementById('save').addEventListener('click', saveSettings);

document.getElementById('resetBtn').addEventListener('click', () => {
  if (!confirm('Reset all settings to defaults? API keys, detection config, custom APIs and behavior will be cleared. (CMDB entries are kept.)')) return;
  chrome.runtime.sendMessage({
    cmd: 'SAVE_SETTINGS',
    settings: { apiKeys: {}, allowlist: [], theme: 'auto', defangDefault: true, autoLookup: false, showCaseLog: false, defaultProviders: 'configured', detectors: {}, customPatterns: [], exceptions: [], customApis: [] }
  }, () => {
    currentCustomApis = [];
    loadSettings();
    document.getElementById('status').textContent = 'Reset to defaults';
    setTimeout(() => { document.getElementById('status').textContent = ''; }, 4000);
  });
});

document.getElementById('customPatterns').addEventListener('input', () => {
  clearTimeout(window._pvT);
  window._pvT = setTimeout(validateLive, 350);
});
document.getElementById('exceptions').addEventListener('input', () => {
  clearTimeout(window._evT);
  window._evT = setTimeout(validateLive, 350);
});

// dropdown menus
for (const ddId of ['impDd', 'expDd']) {
  const dd = document.getElementById(ddId);
  dd.querySelector('.btn').addEventListener('click', (e) => {
    e.stopPropagation();
    document.querySelectorAll('.dd.open').forEach((x) => { if (x !== dd) x.classList.remove('open'); });
    dd.classList.toggle('open');
  });
}
document.addEventListener('click', () => document.querySelectorAll('.dd.open').forEach((x) => x.classList.remove('open')));

// ---------------- CMDB manager ----------------
(function cmdbManager() {
  const rowsEl = document.getElementById('cmdbRows');
  if (!rowsEl) return;
  const search = document.getElementById('cmdbSearch');
  const status = document.getElementById('cmdbStatus');
  const form = document.getElementById('cmdbForm');
  const err = document.getElementById('cf-err');
  let entries = [];
  let editingId = null;

  const send = (msg) => new Promise((res) => chrome.runtime.sendMessage(msg, (r) => res(r || {})));

  function setStatus(text, bad) {
    status.textContent = text;
    status.style.color = bad ? '#f85149' : '#3fb950';
    if (text) setTimeout(() => { if (status.textContent === text) status.textContent = ''; }, 5000);
  }

  async function reload() {
    const resp = await send({ cmd: 'GET_CMDB' });
    entries = resp.entries || [];
    render();
  }

  function render() {
    const q = search.value.trim().toLowerCase();
    const shown = entries.filter((e) => !q || [e.name, e.value, e.category, e.notes].join(' ').toLowerCase().includes(q));
    document.getElementById('cmdbCount').textContent = `${entries.length} asset${entries.length === 1 ? '' : 's'}`;
    document.getElementById('cmdbEmpty').style.display = entries.length ? 'none' : 'block';
    rowsEl.innerHTML = '';
    for (const e of shown) {
      const tr = document.createElement('tr');
      const valTd = document.createElement('td');
      valTd.className = 'mono-cell';
      valTd.textContent = e.value;
      valTd.title = `${e.category || 'Other'}${e.criticality ? ' · ' + e.criticality : ''}${e.notes ? '\n' + e.notes : ''}`;
      const nameTd = document.createElement('td');
      nameTd.textContent = e.name;
      const typeTd = document.createElement('td');
      const chip = document.createElement('span');
      chip.className = 'type-chip';
      chip.textContent = e.type;
      typeTd.appendChild(chip);
      const actTd = document.createElement('td');
      actTd.className = 'actions';
      const editBtn = document.createElement('button');
      editBtn.className = 'icon-btn';
      editBtn.title = 'Edit';
      editBtn.innerHTML = PENCIL;
      editBtn.addEventListener('click', () => openForm(e));
      const delBtn = document.createElement('button');
      delBtn.className = 'icon-btn danger';
      delBtn.title = 'Delete';
      delBtn.innerHTML = TRASH;
      delBtn.addEventListener('click', async () => {
        if (!confirm(`Remove "${e.name}" from the CMDB?`)) return;
        await send({ cmd: 'DELETE_CMDB_ENTRY', id: e.id });
        setStatus('Deleted.');
        reload();
      });
      actTd.append(editBtn, delBtn);
      tr.append(valTd, nameTd, typeTd, actTd);
      rowsEl.appendChild(tr);
    }
  }

  function openForm(entry) {
    editingId = (entry && entry.id) || null;
    document.getElementById('cf-name').value = (entry && entry.name) || '';
    document.getElementById('cf-value').value = (entry && entry.value) || '';
    document.getElementById('cf-type').value = (entry && entry.type) || 'custom';
    document.getElementById('cf-category').value = (entry && entry.category) || 'Server';
    document.getElementById('cf-criticality').value = (entry && entry.criticality) || '';
    document.getElementById('cf-notes').value = (entry && entry.notes) || '';
    err.textContent = '';
    form.style.display = 'block';
    document.getElementById('cf-name').focus();
  }

  document.getElementById('cmdbAdd').addEventListener('click', () => openForm(null));
  document.getElementById('cf-cancel').addEventListener('click', () => { form.style.display = 'none'; });
  search.addEventListener('input', render);

  document.getElementById('cf-save').addEventListener('click', async () => {
    const name = document.getElementById('cf-name').value.trim();
    const value = document.getElementById('cf-value').value.trim();
    if (!name || !value) {
      err.textContent = 'Name and value are both required.';
      return;
    }
    err.textContent = '';
    const resp = await send({
      cmd: 'SAVE_CMDB_ENTRY',
      entry: {
        id: editingId,
        type: document.getElementById('cf-type').value,
        value,
        name,
        category: document.getElementById('cf-category').value,
        criticality: document.getElementById('cf-criticality').value,
        notes: document.getElementById('cf-notes').value.trim()
      }
    });
    if (resp.ok) {
      form.style.display = 'none';
      setStatus('Saved.');
      reload();
    } else {
      err.textContent = 'Could not save.';
    }
  });

  function download(filename, text, mime) {
    const blob = new Blob([text], { type: mime || 'text/plain' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = filename;
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 3000);
  }
  const EXPORT_FIELDS = ['value', 'type', 'name', 'category', 'criticality', 'notes'];
  function exportable() {
    return entries.map((e) => Object.fromEntries(EXPORT_FIELDS.map((f) => [f, e[f] == null ? '' : e[f]])));
  }
  function csvCell(v) {
    const str = String(v == null ? '' : v);
    return /[",\n]/.test(str) ? '"' + str.replace(/"/g, '""') + '"' : str;
  }
  document.getElementById('cmdbExportJson').addEventListener('click', () => {
    download('ioc-cmdb-export.json', JSON.stringify(exportable(), null, 2), 'application/json');
  });
  document.getElementById('cmdbExportCsv').addEventListener('click', () => {
    const rows = exportable();
    const csv = [EXPORT_FIELDS.join(',')].concat(rows.map((r) => EXPORT_FIELDS.map((f) => csvCell(r[f])).join(','))).join('\r\n');
    download('ioc-cmdb-export.csv', csv, 'text/csv');
  });

  function parseCsv(text) {
    const rows = [];
    let row = [], cell = '', inQ = false;
    for (let i = 0; i < text.length; i++) {
      const c = text[i];
      if (inQ) {
        if (c === '"') {
          if (text[i + 1] === '"') { cell += '"'; i++; }
          else inQ = false;
        } else cell += c;
      } else if (c === '"') inQ = true;
      else if (c === ',') { row.push(cell); cell = ''; }
      else if (c === '\n' || c === '\r') {
        if (c === '\r' && text[i + 1] === '\n') i++;
        row.push(cell); cell = '';
        if (row.some((x) => x !== '')) rows.push(row);
        row = [];
      } else cell += c;
    }
    row.push(cell);
    if (row.some((x) => x !== '')) rows.push(row);
    if (!rows.length) return [];
    const header = rows[0].map((h) => h.trim().toLowerCase());
    const idx = (name) => header.indexOf(name);
    if (idx('value') === -1 || idx('name') === -1) throw new Error('CSV needs a header row with at least "value" and "name" columns.');
    return rows.slice(1).map((r) => ({
      value: (r[idx('value')] || '').trim(),
      type: (r[idx('type')] || 'custom').trim() || 'custom',
      name: (r[idx('name')] || '').trim(),
      category: (r[idx('category')] || 'Other').trim() || 'Other',
      criticality: (r[idx('criticality')] || '').trim(),
      notes: (r[idx('notes')] || '').trim()
    })).filter((r) => r.value && r.name);
  }

  const VALID_TYPES = ['ip', 'domain', 'url', 'hash', 'cve', 'email', 'custom'];

  async function importRows(rows) {
    if (!rows.length) {
      setStatus('No valid rows found — each needs at least value and name.', true);
      return;
    }
    let okCount = 0, failCount = 0;
    for (const r of rows) {
      if (!VALID_TYPES.includes(r.type)) r.type = 'custom';
      const resp = await send({ cmd: 'SAVE_CMDB_ENTRY', entry: r });
      if (resp.ok) okCount++; else failCount++;
    }
    setStatus(`Imported ${okCount} asset${okCount === 1 ? '' : 's'}${failCount ? ` — ${failCount} failed` : ''}.`, failCount > 0);
    reload();
  }

  document.getElementById('cmdbImportBtn').addEventListener('click', () => document.getElementById('cmdbFile').click());
  document.getElementById('cmdbFile').addEventListener('change', async (ev) => {
    const file = ev.target.files[0];
    ev.target.value = '';
    if (!file) return;
    const text = await file.text();
    try {
      let rows;
      if (/\.json$/i.test(file.name) || text.trim().startsWith('[')) {
        const parsed = JSON.parse(text);
        if (!Array.isArray(parsed)) throw new Error('JSON must be an array of objects.');
        rows = parsed.filter((r) => r && r.value && r.name).map((r) => ({
          value: String(r.value).trim(),
          type: String(r.type || 'custom').trim(),
          name: String(r.name).trim(),
          category: String(r.category || 'Other'),
          criticality: String(r.criticality || ''),
          notes: String(r.notes || '')
        }));
      } else {
        rows = parseCsv(text);
      }
      await importRows(rows);
    } catch (err2) {
      setStatus('Import failed: ' + err2.message, true);
    }
  });

  reload();
})();

// ---------------- custom API lookups ----------------
let capEditingId = null;

function renderCustomApis() {
  const rowsEl = document.getElementById('capRows');
  if (!rowsEl) return;
  rowsEl.innerHTML = '';
  document.getElementById('capEmpty').style.display = currentCustomApis.length ? 'none' : 'block';
  currentCustomApis.forEach((a, i) => {
    const tr = document.createElement('tr');
    const nameTd = document.createElement('td');
    nameTd.innerHTML = `<span class="pname">${escapeHtml(a.name)}</span>`;
    nameTd.title = a.urlTemplate + (a.auth && a.auth.type !== 'none' ? `\nAuth: ${a.auth.type}` : '');
    const typesTd = document.createElement('td');
    for (const t of (a.types || [])) {
      const chip = document.createElement('span');
      chip.className = 'type-chip';
      chip.textContent = t;
      typesTd.appendChild(chip);
    }
    const methodTd = document.createElement('td');
    methodTd.className = 'method-cell';
    methodTd.textContent = a.method || 'GET';
    const actTd = document.createElement('td');
    actTd.className = 'actions';
    const editBtn = document.createElement('button');
    editBtn.className = 'icon-btn';
    editBtn.title = 'Edit';
    editBtn.innerHTML = PENCIL;
    editBtn.addEventListener('click', () => openCapForm(a));
    const delBtn = document.createElement('button');
    delBtn.className = 'icon-btn danger';
    delBtn.title = 'Delete';
    delBtn.innerHTML = TRASH;
    delBtn.addEventListener('click', () => {
      if (!confirm(`Remove custom API "${a.name}"?`)) return;
      currentCustomApis.splice(i, 1);
      saveSettings();
      renderCustomApis();
    });
    actTd.append(editBtn, delBtn);
    tr.append(nameTd, typesTd, methodTd, actTd);
    rowsEl.appendChild(tr);
  });
}

function openCapForm(api) {
  capEditingId = (api && api.id) || null;
  document.getElementById('cap-name').value = (api && api.name) || '';
  document.getElementById('cap-url').value = (api && api.urlTemplate) || '';
  document.getElementById('cap-types').value = api ? (api.types || []).join(',') : 'ip,domain,url';
  document.getElementById('cap-method').value = (api && api.method) || 'GET';
  document.getElementById('cap-authtype').value = (api && api.auth && api.auth.type) || 'none';
  document.getElementById('cap-authkey').value = (api && api.auth && api.auth.key) || '';
  document.getElementById('cap-authval').value = '';
  document.getElementById('cap-authval').placeholder = api && api.auth && api.auth.type !== 'none' ? 'keep existing — or enter new secret' : 'token or user:password';
  document.getElementById('cap-err').textContent = '';
  document.getElementById('capForm').style.display = 'block';
  document.getElementById('cap-name').focus();
}

document.getElementById('capAddBtn').addEventListener('click', () => openCapForm(null));
document.getElementById('cap-cancel').addEventListener('click', () => { document.getElementById('capForm').style.display = 'none'; });

document.getElementById('cap-save').addEventListener('click', () => {
  const err = document.getElementById('cap-err');
  const name = document.getElementById('cap-name').value.trim();
  const urlTemplate = document.getElementById('cap-url').value.trim();
  const types = document.getElementById('cap-types').value.split(',').map((x) => x.trim()).filter(Boolean);
  const valid = ['ip', 'domain', 'url', 'hash', 'cve', 'email', 'custom'];
  if (!name || !urlTemplate) { err.textContent = 'Name and URL template are required.'; return; }
  if (!urlTemplate.includes('{value}') && !urlTemplate.includes('{ioc}')) { err.textContent = 'URL template must contain the {value} placeholder.'; return; }
  if (!/^https?:\/\//i.test(urlTemplate)) { err.textContent = 'URL must start with http:// or https://'; return; }
  if (!types.length || types.some((t) => !valid.includes(t))) { err.textContent = 'Types must be comma-separated: ' + valid.join(', '); return; }
  err.textContent = '';
  const authVal = document.getElementById('cap-authval').value.trim();
  const existing = capEditingId ? currentCustomApis.find((x) => x.id === capEditingId) : null;
  const entry = {
    id: capEditingId || 'cap-' + Date.now().toString(36) + Math.random().toString(36).slice(2, 6),
    name,
    urlTemplate,
    types,
    method: document.getElementById('cap-method').value,
    enabled: true,
    auth: {
      type: document.getElementById('cap-authtype').value,
      key: document.getElementById('cap-authkey').value.trim(),
      value: authVal || (existing && existing.auth ? existing.auth.value : '')
    }
  };
  const persist = () => {
    if (existing) {
      const idx = currentCustomApis.findIndex((x) => x.id === capEditingId);
      currentCustomApis[idx] = entry;
    } else {
      currentCustomApis.push(entry);
    }
    saveSettings();
    renderCustomApis();
    document.getElementById('capForm').style.display = 'none';
  };
  // Custom endpoints can live on any host — the broad host permission is optional
  // and must be requested in a user gesture (this click).
  chrome.permissions.request({ origins: ['<all_urls>'] }, (granted) => {
    if (granted) {
      persist();
    } else {
      err.textContent = 'Custom APIs need the "access any site" permission to reach internal endpoints — it was not granted.';
    }
  });
});

loadSettings();
