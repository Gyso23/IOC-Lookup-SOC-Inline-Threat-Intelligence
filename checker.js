(function () {
  'use strict';
  const { PROVIDERS_BY_TYPE, PROVIDER_LABEL, PROVIDER_KEY, PROVIDER_CATEGORY } = window.IOCProviders;
  const params = new URLSearchParams(location.search);

  const valueInput = document.getElementById('valueInput');
  const typeSel = document.getElementById('typeSel');
  const typeChip = document.getElementById('typeChip');
  const actions = document.getElementById('actions');
  const results = document.getElementById('results');

  let keysConfigured = {};
  let detectionConfig = null;

  valueInput.value = params.get('value') || '';
  typeSel.value = params.get('type') || 'custom';

  // ---- CMDB mode: ?cmdb=1 renders the asset editor instead of threat-intel actions ----
  if (params.get('cmdb') === '1') {
    document.title = 'Add to CMDB — IOC Lookup';
    const wrap = document.createElement('div');
    wrap.className = 'ioc-box';
    wrap.style.marginBottom = '12px';
    wrap.innerHTML = `
      <style>#cmdbName,#cmdbCat,#cmdbCrit,#cmdbNotes{background:var(--bg);border:1px solid var(--border);color:var(--text);border-radius:6px;padding:5px 8px;font-size:12px;font-family:inherit;} .lbl{display:block;font-size:10px;font-weight:700;text-transform:uppercase;letter-spacing:.5px;color:var(--muted);margin-bottom:3px;}</style>
      <h2 style="margin:0 0 10px;font-size:15px;">Add to CMDB</h2>
      <label class="lbl" for="cmdbName">Asset name</label>
      <input id="cmdbName" type="text" placeholder="e.g. Finance file server" style="width:100%;box-sizing:border-box;">
      <div style="display:flex;gap:8px;margin-top:8px;">
        <div style="flex:1;">
          <label class="lbl" for="cmdbCat">Category</label>
          <select id="cmdbCat" style="width:100%;box-sizing:border-box;">
            <option>Server</option><option>Workstation</option><option>Network device</option>
            <option>Application</option><option>Service</option><option>Account</option>
            <option>Person</option><option>Location</option><option>Other</option>
          </select>
        </div>
        <div style="flex:1;">
          <label class="lbl" for="cmdbCrit">Criticality</label>
          <select id="cmdbCrit" style="width:100%;box-sizing:border-box;">
            <option value="">—</option><option>Low</option><option>Medium</option><option>High</option><option>Critical</option>
          </select>
        </div>
      </div>
      <label class="lbl" for="cmdbNotes" style="margin-top:8px;">Notes</label>
      <textarea id="cmdbNotes" rows="3" placeholder="Owner, location, purpose…" style="width:100%;box-sizing:border-box;"></textarea>
      <div id="cmdbErr" style="color:#f87171;font-size:12px;margin-top:6px;display:none;"></div>
      <button id="cmdbSave" class="util" style="margin-top:10px;background:var(--accent);color:#fff;border-color:var(--accent);font-weight:700;">Add asset</button>
      <div id="cmdbDone" style="color:#4ade80;font-size:12px;margin-top:8px;display:none;"></div>`;
    const first = document.body.querySelector('.ioc-box');
    document.body.insertBefore(wrap, first);
    document.getElementById('cmdbSave').addEventListener('click', () => {
      const name = document.getElementById('cmdbName').value.trim();
      const err = document.getElementById('cmdbErr');
      if (!name) {
        err.textContent = 'Give the asset a name.';
        err.style.display = 'block';
        return;
      }
      chrome.runtime.sendMessage({
        cmd: 'SAVE_CMDB_ENTRY',
        entry: {
          type: params.get('type') || 'custom',
          value: params.get('value') || '',
          name,
          category: document.getElementById('cmdbCat').value,
          criticality: document.getElementById('cmdbCrit').value,
          notes: document.getElementById('cmdbNotes').value.trim()
        }
      }, (resp) => {
        if (resp && resp.ok) {
          document.getElementById('cmdbSave').disabled = true;
          const done = document.getElementById('cmdbDone');
          done.textContent = `Saved “${name}” — it will be underlined green on pages. You can close this tab.`;
          done.style.display = 'block';
        }
      });
    });
  }

  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, (ch) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch]));
  }
  function safeUrl(url) {
    try {
      const u = new URL(String(url || ''));
      return ['https:', 'http:'].includes(u.protocol) ? u.href : null;
    } catch (_) { return null; }
  }
  function verdictClass(v) {
    return { malicious: 'v-malicious', suspicious: 'v-suspicious', clean: 'v-clean', pending: 'v-pending' }[v] || '';
  }
  function chipClass(v) {
    return ['malicious', 'suspicious', 'clean', 'pending'].includes(v) ? `c-${v}` : 'c-other';
  }

  function currentValue() {
    // re-fang defanged input so pasted indicators resolve correctly
    return window.IOCDefang.fang(valueInput.value.trim());
  }
  function currentType() {
    return typeSel.value;
  }

  function updateTypeChip() {
    typeChip.textContent = typeSel.value;
  }

  function providerReady(provider) {
    const meta = PROVIDER_KEY[provider] || { key: null, required: false };
    if (!meta.key) return { ready: true, keyless: true };
    if (keysConfigured[meta.key]) return { ready: true, keyless: false };
    return { ready: !meta.required, keyless: false };
  }

  function renderActions() {
    actions.innerHTML = '';
    const type = currentType();
    const providers = PROVIDERS_BY_TYPE[type] || [];
    if (!providers.length) {
      actions.innerHTML = '<div class="empty-note">No providers support this IOC type — copy-only.</div>';
      return;
    }
    for (const [category, members] of PROVIDER_CATEGORY) {
      const present = members.filter((p) => providers.includes(p));
      if (!present.length) continue;
      const label = document.createElement('div');
      label.className = 'cat-label';
      label.textContent = category;
      actions.appendChild(label);
      const grid = document.createElement('div');
      grid.className = 'prov-grid';
      for (const provider of present) {
        const { ready, keyless } = providerReady(provider);
        const btn = document.createElement('button');
        btn.className = 'prov' + (ready ? '' : ' needs-key');
        btn.innerHTML = `<span class="dot"></span><span>${esc(PROVIDER_LABEL[provider])}</span>` +
          (!ready ? '<span class="keytag">KEY</span>' : '');
        btn.title = ready
          ? keyless ? 'Keyless — works without configuration' : 'Key configured'
          : 'Needs an API key — add one in extension Options';
        btn.addEventListener('click', () => runCheck(provider, btn));
        grid.appendChild(btn);
      }
      actions.appendChild(grid);
    }
  }

  function runCheck(provider, btn) {
    const type = currentType();
    const value = currentValue();
    if (!value) return;
    btn.disabled = true;
    const loading = document.createElement('div');
    loading.className = 'result';
    loading.textContent = `Checking ${PROVIDER_LABEL[provider]}…`;
    results.prepend(loading);
    chrome.runtime.sendMessage(
      { cmd: 'CHECK', provider, type, value, pageUrl: location.href, pageTitle: 'context-menu checker' },
      (resp) => {
        btn.disabled = false;
        loading.remove();
        const box = document.createElement('div');
        if (!resp || !resp.ok) {
          box.className = 'result';
          box.textContent = (resp && resp.error) || 'Request failed.';
        } else {
          const r = resp.result;
          box.className = `result ${verdictClass(r.verdict)}`;
          const scoreStr = r.score !== null && r.score !== undefined && r.score !== '' ? `score ${r.score}` : '';
          const link = safeUrl(r.link);
          let detailsHtml = '';
          const entries = Object.entries(r.details || {}).filter(([, v]) => v !== null && v !== undefined && v !== '' && (!Array.isArray(v) || v.length));
          if (entries.length) {
            const rows = entries.slice(0, 14).map(([k, v]) =>
              `<span class="k">${esc(k)}</span><span class="v">${esc(Array.isArray(v) ? v.join(', ') : typeof v === 'object' ? JSON.stringify(v) : String(v))}</span>`
            ).join('');
            detailsHtml = `<details><summary>Details (${entries.length})</summary><div class="kv">${rows}</div></details>`;
          }
          box.innerHTML = `<div class="r-head"><span class="vchip ${chipClass(r.verdict)}">${esc(r.verdict)}</span><span class="rprov">${esc(PROVIDER_LABEL[provider])}</span><span class="rscore">${esc(scoreStr)}</span></div>` +
            `<div class="rsum">${esc(r.summary || '')}</div>` + detailsHtml +
            (link ? `<a class="rlink" href="${esc(link)}" target="_blank" rel="noopener">View full report ↗</a>` : '');
        }
        results.prepend(box);
      }
    );
  }

  // re-detect type when the value is edited (unless the user manually overrode it)
  let typeOverridden = false;
  typeSel.addEventListener('change', () => {
    typeOverridden = true;
    updateTypeChip();
    renderActions();
  });
  valueInput.addEventListener('input', () => {
    if (typeOverridden || !detectionConfig) return;
    const matches = window.IOCDetectors.scanText(currentValue(), detectionConfig);
    if (matches.length) {
      typeSel.value = matches[0].type in PROVIDERS_BY_TYPE ? matches[0].type : 'custom';
      if (!PROVIDERS_BY_TYPE[typeSel.value]) typeSel.value = 'custom';
      updateTypeChip();
      renderActions();
    }
  });

  document.getElementById('copyDefanged').addEventListener('click', (ev) => {
    navigator.clipboard.writeText(window.IOCDefang.defang(currentValue())).then(() => {
      ev.target.textContent = 'Copied!';
      setTimeout(() => (ev.target.textContent = 'Copy defanged'), 1200);
    });
  });
  document.getElementById('copyRaw').addEventListener('click', (ev) => {
    navigator.clipboard.writeText(currentValue()).then(() => {
      ev.target.textContent = 'Copied!';
      setTimeout(() => (ev.target.textContent = 'Copy raw'), 1200);
    });
  });

  // load key readiness + detector config, then render
  chrome.runtime.sendMessage({ cmd: 'GET_PUBLIC_SETTINGS' }, (resp) => {
    const s = (resp && resp.settings) || {};
    document.documentElement.dataset.theme = s.theme || 'auto';
    keysConfigured = s.keysConfigured || {};
    detectionConfig = window.IOCDetectors.buildScanConfig(s);
    updateTypeChip();
    renderActions();
  });
})();
