/**
 * IOC Lookup — content.js
 * Scans the rendered page for IOCs, tags them inline with a small badge,
 * and shows a shadow-DOM popover with provider check actions + results.
 * Also exposes a floating toggle + sidebar listing everything found on page.
 */
(function () {
  'use strict';

  const SKIP_TAGS = new Set(['SCRIPT', 'STYLE', 'NOSCRIPT', 'TEXTAREA', 'INPUT', 'SELECT', 'OPTION']);
  const processedNodes = new WeakSet();
  const pageIOCs = new Map(); // key: type:value -> { type, value, count, lastVerdict }
  let badgesVisible = true;
  let scanConfig = null; // compiled detector config (types, custom patterns, exceptions)
  let customApis = []; // user-defined lookup providers (secrets stripped)
  let autoLookupEnabled = false;
  let showCaseLogToast = false;
  let defaultProvidersPref = 'configured';
  const autoCheckedKeys = new Set(); // provider:iocKey — one auto-check per provider+IOC per page
  let cmdbEntries = []; // user-mapped internal assets
  let cmdbByValue = new Map(); // lowercase value -> entry

  // ---- extension-context lifecycle guard ----
  // When the extension is reloaded/updated, this already-injected script's runtime
  // context is invalidated: every chrome.* call throws "Extension context invalidated".
  // extAlive() detects that state; sendMsg() never throws and reports dead context as null.
  let contextDead = false;
  function extAlive() {
    if (contextDead) return false;
    try {
      return typeof chrome !== 'undefined' && !!chrome.runtime && !!chrome.runtime.id;
    } catch (_) {
      return false;
    }
  }
  function markContextDead() {
    if (contextDead) return;
    contextDead = true;
    // go quiet: stop scanning and tear down UI listeners that would keep throwing
    try { closePopover(); } catch (_) {}
    // one-time notice so users understand why badges went inert
    try {
      if (!document.getElementById('ioc-ext-dead-toast')) {
        const toast = document.createElement('div');
        toast.id = 'ioc-ext-dead-toast';
        toast.className = 'ioc-ext-ignore';
        toast.style.cssText = 'position:fixed;bottom:14px;left:14px;z-index:2147483647;background:#161b22;color:#e6edf3;border:1px solid #30363d;border-left:3px solid #1c7ed6;border-radius:9px;padding:10px 12px;font:12.5px -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;box-shadow:0 8px 24px rgba(0,0,0,.35);display:flex;align-items:center;gap:10px;max-width:320px';
        const txt = document.createElement('span');
        txt.textContent = 'IOC Lookup was updated — refresh this page for the new version.';
        txt.style.lineHeight = '1.4';
        const btn = document.createElement('button');
        btn.textContent = 'Refresh';
        btn.style.cssText = 'flex:none;background:#1c7ed6;color:#fff;border:none;border-radius:6px;padding:5px 12px;font-size:11.5px;font-weight:600;cursor:pointer';
        btn.addEventListener('click', () => location.reload());
        const x = document.createElement('button');
        x.textContent = '✕';
        x.style.cssText = 'flex:none;background:none;border:none;color:#8b949e;cursor:pointer;font-size:12px;padding:2px';
        x.addEventListener('click', () => toast.remove());
        toast.append(txt, btn, x);
        (document.body || document.documentElement).appendChild(toast);
      }
    } catch (_) {}
  }
  // ---- per-site activation control ----
  // settings.siteMode: 'everywhere' (default) | 'include' (only listed) | 'exclude' (all but listed)
  // settings.sitePatterns: one domain per line — "example.com" matches it and all subdomains;
  // a leading "*." is accepted and equivalent.
  function hostMatchesPatterns(host, patterns) {
    host = String(host || '').toLowerCase();
    for (const raw of patterns || []) {
      const p = String(raw || '').trim().toLowerCase().replace(/^\*\./, '');
      if (!p) continue;
      if (host === p || host.endsWith('.' + p)) return true;
    }
    return false;
  }
  function siteActiveFor(host, settings) {
    const mode = (settings && settings.siteMode) || 'everywhere';
    if (mode === 'everywhere') return true;
    const match = hostMatchesPatterns(host, (settings && settings.sitePatterns) || []);
    return mode === 'include' ? match : !match;
  }
  let siteActive = null; // tri-state: unknown until settings arrive
  let featuresBooted = false;

  function sendMsg(msg, cb) {
    if (!extAlive()) { if (cb) cb(null); return; }
    try {
      chrome.runtime.sendMessage(msg, (resp) => {
        // accessing lastError is required to suppress unchecked-error warnings
        const err = chrome.runtime.lastError;
        if (err && /invalidated/i.test(String(err.message || ''))) markContextDead();
        if (cb) cb(err ? null : resp);
      });
    } catch (e) {
      if (/invalidated/i.test(String(e && e.message || e))) markContextDead();
      if (cb) cb(null);
    }
  }

  let lastSettings = null;

  function escapeRegExp(str) {
    return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  }

  function cmdbPatternRows(entries) {
    return (entries || []).map((e) => ({
      name: 'cmdb:' + e.name,
      type: 'cmdb',
      pattern: '(?<![A-Za-z0-9])' + escapeRegExp(e.value) + '(?![A-Za-z0-9])'
    }));
  }

  function rebuildScanConfig() {
    const base = Object.assign({}, lastSettings || {});
    base.customPatterns = cmdbPatternRows(cmdbEntries).concat((lastSettings && lastSettings.customPatterns) || []);
    scanConfig = window.IOCDetectors.buildScanConfig(base).config;
    cmdbByValue = new Map(cmdbEntries.map((e) => [String(e.value).toLowerCase(), e]));
  }

  const cmdbReady = new Promise((resolve) => {
    sendMsg({ cmd: 'GET_CMDB' }, (resp) => {
      if (resp && resp.ok) {
        cmdbEntries = resp.entries || [];
        rebuildScanConfig();
      }
      resolve();
    });
  });
  function loadCmdb() {} // superseded by cmdbReady; kept for call-site compatibility

  let currentTheme = 'auto'; // 'auto' | 'dark' | 'light' — 'auto' resolves via prefers-color-scheme
  let keysConfigured = {}; // provider key name -> boolean (values never leave the service worker)
  const resultCache = new Map(); // "type:value" -> Map(provider -> result) for popover reopens
  let uiRoot = null; // shadow host for popover + panel
  let shadow = null;
  let panelOpen = false;

  const { PROVIDERS_BY_TYPE, PROVIDER_LABEL, PROVIDER_KEY, PROVIDER_CATEGORY } = window.IOCProviders;
  function providerLabel(provider) {
    if (provider && provider.startsWith('customapi:')) {
      const api = customApis.find((a) => a.id === provider.slice(10));
      return api ? api.name : 'Custom API';
    }
    return PROVIDER_LABEL[provider] || provider;
  }

  const VERDICT_COLORS = {
    malicious: '#d1242f',
    suspicious: '#bf8700',
    clean: '#1a7f37',
    pending: '#8250df',
    unknown: '#57606a',
    info: '#57606a',
    allowlisted: '#57606a'
  };

  const BADGE_HOST_CSS = [
    'all: initial !important',
    'display: inline-flex !important',
    'align-items: center !important',
    'justify-content: center !important',
    'width: 16px !important',
    'height: 16px !important',
    'min-width: 16px !important',
    'min-height: 16px !important',
    'box-sizing: border-box !important',
    'margin: 0 3px !important',
    'padding: 0 !important',
    'border: 0 !important',
    'border-radius: 4px !important',
    'background: var(--ioc-badge-bg, #57606a) !important',
    'overflow: hidden !important',
    'vertical-align: middle !important',
    'float: none !important',
    'clear: none !important',
    'position: static !important',
    'transform: none !important',
    'cursor: pointer !important',
    'pointer-events: auto !important',
    'user-select: none !important',
    'visibility: visible !important',
    'opacity: 1 !important',
    'filter: none !important'
  ].join(';');

  const BADGE_SHADOW_CSS = `
    .badge {
      width: 100%; height: 100%; display: flex; align-items: center; justify-content: center;
      box-sizing: border-box; border-radius: 4px; background: var(--ioc-badge-bg, #57606a); color: #fff;
      box-shadow: 0 1px 2px rgba(0, 0, 0, 0.35), inset 0 0 0 1px rgba(255, 255, 255, 0.22);
      transition: filter 120ms ease, transform 120ms ease;
    }
    :host(:hover) .badge { filter: brightness(1.16); transform: translateY(-0.5px); }
    :host(:active) .badge { transform: translateY(0); }
    :host(:focus-visible) .badge { outline: 2px solid var(--accent); outline-offset: 1px; }
    svg { width: 12px; height: 12px; display: block; }
  `;

  // Feather-style stroke icons (24 viewBox scaled to badge size) — one per IOC type
  // so analysts can tell them apart at a glance without hovering.
  function typeIcon(inner) {
    return `<svg viewBox="0 0 24 24" width="12" height="12" aria-hidden="true" focusable="false"
      fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round">${inner}</svg>`;
  }

  const BADGE_TYPE_ICONS = {
    ip: typeIcon('<rect x="2" y="2" width="20" height="8" rx="2"/><rect x="2" y="14" width="20" height="8" rx="2"/><line x1="6" y1="6" x2="6.01" y2="6"/><line x1="6" y1="18" x2="6.01" y2="18"/>'),
    domain: typeIcon('<circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/>'),
    url: typeIcon('<path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/>'),
        eventid: typeIcon('<rect x="8" y="2" width="8" height="4" rx="1"/><path d="M16 4h2a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h2"/><line x1="9" y1="12" x2="15" y2="12"/><line x1="9" y1="16" x2="13" y2="16"/>'),
hash: typeIcon('<line x1="4" y1="9" x2="20" y2="9"/><line x1="4" y1="15" x2="20" y2="15"/><line x1="10" y1="3" x2="8" y2="21"/><line x1="16" y1="3" x2="14" y2="21"/>'),
    cve: typeIcon('<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>'),
    email: typeIcon('<path d="M4 4h16c1.1 0 2 .9 2 2v12c0 1.1-.9 2-2 2H4c-1.1 0-2-.9-2-2V6c0-1.1.9-2 2-2z"/><polyline points="22,6 12,13 2,6"/>'),
    custom: typeIcon('<path d="M20.59 13.41l-7.17 7.17a2 2 0 0 1-2.83 0L2 12V2h10l8.59 8.59a2 2 0 0 1 0 2.82z"/><line x1="7" y1="7" x2="7.01" y2="7"/>'),
    cmdb: typeIcon('<ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M21 12c0 1.66-4 3-9 3s-9-1.34-9-3"/><path d="M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5"/>')
  };

  const BADGE_ICON_FALLBACK = typeIcon('<circle cx="11" cy="11" r="7"/><line x1="16.2" y1="16.2" x2="21" y2="21"/>');

  function badgeIcon(type) {
    return BADGE_TYPE_ICONS[type] || BADGE_ICON_FALLBACK;
  }

  // ---------- scanning & badge injection ----------

  function shouldSkipElement(el) {
    if (!el) return true;
    if (SKIP_TAGS.has(el.tagName)) return true;
    if (el.isContentEditable) return true;
    if (el.closest && el.closest('.ioc-ext-ignore')) return true;
    return false;
  }

  function collectTextNodes(root) {
    const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT, {
      acceptNode(node) {
        if (processedNodes.has(node)) return NodeFilter.FILTER_REJECT;
        if (!node.nodeValue) return NodeFilter.FILTER_REJECT;
        const trimmedLen = node.nodeValue.trim().length;
        if (trimmedLen < 4 && !/^\d{1,5}$/.test(node.nodeValue.trim())) return NodeFilter.FILTER_REJECT;
        if (shouldSkipElement(node.parentElement)) return NodeFilter.FILTER_REJECT;
        return NodeFilter.FILTER_ACCEPT;
      }
    });
    const nodes = [];
    let n;
    while ((n = walker.nextNode())) nodes.push(n);
    return nodes;
  }

  function recordIOC(type, value) {
    const key = `${type}:${value.toLowerCase()}`;
    const entry = pageIOCs.get(key) || { type, value, count: 0, lastVerdict: null };
    entry.count += 1;
    pageIOCs.set(key, entry);
    return key;
  }

  function applyBadgeVisibility(badge) {
    badge.style.setProperty('display', badgesVisible ? 'inline-flex' : 'none', 'important');
  }

  function makeBadge(type, value, key) {
    const badge = document.createElement('span');
    badge.className = `ioc-badge ioc-verdict-unknown ioc-ext-ignore`;
    badge.textContent = '🔍'; // fallback if shadow DOM is unavailable
    badge.title = `${type.toUpperCase()}: ${value}\nClick to check · Alt+click copies`;
    badge.dataset.iocType = type;
    badge.dataset.iocValue = value;
    badge.dataset.iocKey = key;
    badge.style.cssText = BADGE_HOST_CSS;
    applyBadgeVisibility(badge);
    badge.style.setProperty('--ioc-badge-bg', VERDICT_COLORS.unknown);
    badge.tabIndex = 0;
    badge.setAttribute('role', 'button');
    badge.setAttribute('aria-label', `${type.toUpperCase()} ${value}. Activate to check threat intelligence.`);

    try {
      const badgeShadow = badge.attachShadow({ mode: 'open' });
      const style = document.createElement('style');
      style.textContent = BADGE_SHADOW_CSS;
      const inner = document.createElement('span');
      inner.className = 'badge';
      inner.innerHTML = badgeIcon(type);
      badgeShadow.append(style, inner);
    } catch (_) {
      // Older or heavily sandboxed browsers still get the styled emoji fallback.
    }

    const activate = (e) => {
      e.preventDefault();
      e.stopPropagation();
      if (e.altKey) {
        navigator.clipboard.writeText(window.IOCDefang.copyForm(value, type, lastSettings, true));
        const prev = badge.title;
        badge.title = 'Value copied';
        setTimeout(() => { badge.title = prev; }, 1200);
        return;
      }
      if (type === 'cmdb') {
        const entry = cmdbByValue.get(String(value).toLowerCase());
        if (entry) { openCmdbPopover(badge, entry); return; }
      }
      openPopover(badge, type, value);
    };
    badge.addEventListener('click', activate);
    badge.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' || e.key === ' ') activate(e);
    });
    return badge;
  }

  // Rolling tail of recently scanned text. Event-ID anchors and their digits often
  // sit in separate elements (<dt>event.code:</dt><dd>4625</dd>), so the eventid
  // pass rescans with this carryover prepended and keeps matches whose digits fall
  // inside the current node.
  let scanCarry = '';
  let eidCfgCache = { base: null, config: null };
  function eidOnlyScanConfig() {
    if (!scanConfig) return null;
    if (eidCfgCache.base === scanConfig) return eidCfgCache.config;
    if (scanConfig.enabledTypes && scanConfig.enabledTypes.eventid === false) {
      eidCfgCache = { base: scanConfig, config: null };
      return null;
    }
    const enabledTypes = {};
    for (const t of window.IOCDetectors.BUILTIN_TYPES) enabledTypes[t] = t === 'eventid';
    const config = { enabledTypes, customPatterns: [], exceptions: scanConfig.exceptions || [] };
    eidCfgCache = { base: scanConfig, config };
    return config;
  }

  function processTextNode(node) {
    const text = node.nodeValue;
    const matches = window.IOCDetectors.scanText(text, scanConfig);
    if (scanCarry) {
      const cfg = eidOnlyScanConfig();
      if (cfg) {
        const combined = scanCarry + text;
        const off = scanCarry.length;
        for (const m of window.IOCDetectors.scanText(combined, cfg)) {
          const s = m.start - off;
          const e = m.end - off;
          if (s < 0 || e > text.length) continue; // digits must live fully inside this node
          if (matches.some((x) => s < x.end && e > x.start)) continue; // overlap already badged
          matches.push({ type: 'eventid', value: m.value, start: s, end: e });
        }
        matches.sort((a, b) => a.start - b.start || b.end - a.end);
      }
    }
    scanCarry = (scanCarry + text).slice(-80);
    if (!matches.length) {
      processedNodes.add(node);
      return;
    }

    // Duplicate-injection guard: when an IOC is badged, the text node is split so
    // the IOC text sits in its own node directly before the badge. If another copy
    // of the extension (e.g. a stale unpacked version still enabled) already badged
    // this exact value, don't stack a second badge next to it.
    const next = node.nextSibling;
    if (
      next &&
      next.nodeType === 1 &&
      next.classList &&
      next.classList.contains('ioc-badge') &&
      next.dataset.iocValue === text.trim() &&
      matches.length === 1 &&
      matches[0].start === 0 &&
      matches[0].end === text.length
    ) {
      processedNodes.add(node);
      return;
    }

    const frag = document.createDocumentFragment();
    const addText = (str) => {
      const t = document.createTextNode(str);
      processedNodes.add(t); // prevent the MutationObserver from rescanning our own output
      frag.appendChild(t);
    };
    let cursor = 0;
    for (const m of matches) {
      if (m.start > cursor) addText(text.slice(cursor, m.start));
      if (m.type === 'cmdb') {
        const entry = cmdbByValue.get(m.value.toLowerCase());
        const mark = document.createElement('span');
        mark.className = 'ioc-cmdb-mark ioc-ext-ignore';
        mark.textContent = text.slice(m.start, m.end);
        mark.style.cssText = 'text-decoration: underline #22c55e 2px !important; text-underline-offset: 3px !important; cursor: pointer !important; background: none !important; color: inherit !important;';
        mark.title = entry ? `CMDB: ${entry.name}` : 'CMDB asset';
        mark.addEventListener('click', (e) => {
          e.preventDefault();
          e.stopPropagation();
          if (entry) openCmdbPopover(mark, entry);
        });
        processedNodes.add(mark);
        frag.appendChild(mark);
      } else {
        addText(text.slice(m.start, m.end));
      }
      const key = recordIOC(m.type, m.value);
      frag.appendChild(makeBadge(m.type, m.value, key));
      cursor = m.end;
    }
    if (cursor < text.length) addText(text.slice(cursor));

    if (!node.parentNode) return; // node was detached by another mutation in this batch
    node.parentNode.replaceChild(frag, node);
    updateFloatingCount();
    scheduleAutoLookups();
  }

  const ric = window.requestIdleCallback || ((fn) => setTimeout(() => fn({ timeRemaining: () => 10 }), 50));

  function scan(root) {
    const nodes = collectTextNodes(root || document.body);
    if (!nodes.length) return;
    let i = 0;
    const CHUNK = 300;
    function step(deadline) {
      let processed = 0;
      while (i < nodes.length && processed < CHUNK && (!deadline || deadline.timeRemaining() > 0 || processed === 0)) {
        try {
          processTextNode(nodes[i]);
        } catch (_) {
          /* ignore malformed node */
        }
        i++;
        processed++;
      }
      if (i < nodes.length) ric(step);
    }
    ric(step);
  }

  let scanTimer = null;
  const pendingScanRoots = new Set();
  function scheduleScan(root) {
    if (root) pendingScanRoots.add(root);
    clearTimeout(scanTimer);
    scanTimer = setTimeout(() => {
      const roots = [...pendingScanRoots];
      pendingScanRoots.clear();
      roots.forEach(scan);
    }, 400);
  }

  const observer = new MutationObserver((mutations) => {
    for (const m of mutations) {
      if (m.type === 'characterData') {
        const target = m.target;
        if (target.nodeType === Node.TEXT_NODE) {
          processedNodes.delete(target);
          scheduleScan(target.parentElement || document.body);
        }
        continue;
      }
      for (const added of m.addedNodes) {
        if (added.nodeType === Node.ELEMENT_NODE && !shouldSkipElement(added)) {
          scheduleScan(added);
        } else if (added.nodeType === Node.TEXT_NODE) {
          scheduleScan(added.parentElement || document.body);
        }
      }
    }
  });

  // ---------- shadow UI root ----------

  function ensureUiRoot() {
    if (uiRoot) return;
    uiRoot = document.createElement('div');
    uiRoot.id = 'ioc-ext-ui-root';
    uiRoot.style.cssText = 'all: initial; position: fixed; z-index: 2147483647;';
    if (currentTheme) uiRoot.dataset.theme = currentTheme;
    document.documentElement.appendChild(uiRoot);
    shadow = uiRoot.attachShadow({ mode: 'open' });
    const style = document.createElement('style');
    style.textContent = SHADOW_CSS;
    shadow.appendChild(style);
  }

  const SHADOW_CSS = `
    :host { all: initial;
      --bg: #0d1117; --panel: #161b22; --border: #30363d; --btn: #21262d;
      --text: #e6edf3; --text2: #c9d1d9; --muted: #8b949e; --accent: #58a6ff;
      --scroll-thumb: #3d444d; --scroll-thumb-hover: #4b525b;
    }
    @media (prefers-color-scheme: light) {
      :host(:not([data-theme="dark"])) {
        --bg: #ffffff; --panel: #f6f8fa; --border: #d0d7de; --btn: #eaeef2;
        --text: #1f2328; --text2: #444c56; --muted: #57606a; --accent: #0969da; --scroll-thumb: #c1c9d2; --scroll-thumb-hover: #a5b1bd;
      }
    }
    :host([data-theme="light"]) {
      --bg: #ffffff; --panel: #f6f8fa; --border: #d0d7de; --btn: #eaeef2;
      --text: #1f2328; --text2: #444c56; --muted: #57606a; --accent: #0969da; --scroll-thumb: #c1c9d2; --scroll-thumb-hover: #a5b1bd;
    }
    * { box-sizing: border-box; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; }
    * { scrollbar-width: thin; scrollbar-color: var(--scroll-thumb, #666) transparent; }
    ::-webkit-scrollbar { width: 8px; height: 8px; }
    ::-webkit-scrollbar-track { background: transparent; }
    ::-webkit-scrollbar-thumb { background: var(--scroll-thumb, #666); border-radius: 8px; border: 2px solid transparent; background-clip: content-box; }
    ::-webkit-scrollbar-thumb:hover { background: var(--scroll-thumb-hover, #888); border: 2px solid transparent; background-clip: content-box; }
    .popover {
      position: fixed; width: 344px; max-height: calc(100vh - 16px); overflow-y: auto;
      background: var(--bg); color: var(--text); border: 1px solid var(--border); border-radius: 10px;
      font-size: 12.5px; box-shadow: 0 8px 28px rgba(0,0,0,0.55); z-index: 2147483647;
    }
    .pop-head { display: flex; align-items: flex-start; gap: 8px; padding: 10px 10px 9px; border-bottom: 1px solid var(--btn); }
    .type-chip { flex: none; text-transform: uppercase; font-size: 9.5px; font-weight: 700; letter-spacing: 0.5px; padding: 2.5px 7px; border-radius: 4px; background: var(--border); color: var(--text2); margin-top: 1px; }
    .pop-value { flex: 1; font-family: ui-monospace, SFMono-Regular, monospace; font-size: 12px; word-break: break-all; line-height: 1.45; padding-top: 1px; }
    .icon-btn { flex: none; display: inline-flex; align-items: center; justify-content: center; background: none; border: none; color: var(--muted); cursor: pointer; padding: 3px; border-radius: 5px; width: auto; margin: 0; }
    .icon-btn:hover { background: var(--btn); color: var(--text); }
    .icon-btn svg { display: block; }
    .pop-section { padding: 8px 10px 0; }
    .cat-label { color: var(--muted); text-transform: uppercase; font-size: 9.5px; font-weight: 700; letter-spacing: 0.5px; margin-bottom: 5px; }
    .prov-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 5px; margin-bottom: 4px; }
    .prov-btn { display: flex; align-items: center; gap: 6px; width: 100%; text-align: left; background: var(--panel); color: var(--text); border: 1px solid var(--border); border-radius: 6px; padding: 5px 7px; cursor: pointer; font-size: 11.5px; margin: 0; font-family: inherit; }
    .prov-btn:hover { background: var(--btn); border-color: #6e7681; }
    .prov-btn .dot { flex: none; width: 7px; height: 7px; border-radius: 50%; background: #3fb950; }
    .prov-btn.no-key { color: var(--muted); }
    .prov-btn.no-key .dot { background: #484f58; }
    .prov-btn .key-hint { margin-left: auto; font-size: 9px; color: #6e7681; text-transform: uppercase; }
    .results { padding: 2px 10px 10px; }
    .checking { padding: 8px 2px 2px; color: var(--muted); font-size: 11.5px; }
    .result-card { border: 1px solid var(--border); border-left: 3px solid #57606a; border-radius: 8px; background: var(--panel); margin-top: 8px; }
    .result-card.v-malicious { border-left-color: #f85149; }
    .result-card.v-suspicious { border-left-color: #d29922; }
    .result-card.v-clean { border-left-color: #3fb950; }
    .result-card.v-pending { border-left-color: #a371f7; }
    .rc-head { display: flex; align-items: center; gap: 7px; padding: 7px 9px 3px; }
    .verdict-chip { flex: none; text-transform: uppercase; font-size: 9px; font-weight: 700; letter-spacing: 0.4px; padding: 2px 6px; border-radius: 4px; background: #57606a; color: #fff; }
    .verdict-chip.v-malicious { background: #f85149; }
    .verdict-chip.v-suspicious { background: #d29922; color: var(--bg); }
    .verdict-chip.v-clean { background: #3fb950; color: var(--bg); }
    .verdict-chip.v-pending { background: #a371f7; }
    .rc-provider { font-weight: 600; font-size: 12px; }
    .rc-score { margin-left: auto; color: var(--muted); font-size: 10.5px; white-space: nowrap; }
    .rc-summary { padding: 2px 9px 7px; line-height: 1.45; color: var(--text2); font-size: 12px; }
    .rc-details { padding: 0 9px 6px; }
    .rc-details summary { cursor: pointer; color: var(--accent); font-size: 11px; user-select: none; }
    .kv { display: flex; gap: 6px; font-size: 11px; padding: 2px 0; }
    .kv .k { flex: none; min-width: 88px; color: var(--muted); }
    .kv .v { word-break: break-all; color: var(--text2); font-family: ui-monospace, monospace; font-size: 10.5px; }
    .rc-link { display: inline-block; margin: 0 9px 8px; color: var(--accent); font-size: 11.5px; text-decoration: none; }
    .rc-link:hover { text-decoration: underline; }
    .result-err { margin-top: 8px; padding: 7px 9px; border-radius: 8px; background: var(--panel); border-left: 3px solid #f85149; font-size: 11.5px; color: var(--text2); }
    .pop-note { padding: 8px 10px; color: var(--muted); font-size: 11.5px; }
    .pop-foot { display: flex; gap: 6px; padding: 0 10px 10px; }
    .pop-foot button { flex: 1; background: var(--btn); color: var(--text); border: 1px solid var(--border); border-radius: 6px; padding: 5px 8px; cursor: pointer; font-size: 11.5px; margin: 0; }
    .pop-foot button:hover { background: var(--border); }

    /* ---- popover v3: hero + collapsible sections + brand icons + verdict cards ---- */
    .popover { width: 344px; border-radius: 14px; padding: 0 0 10px; }
    .pop-top { display: flex; align-items: center; gap: 8px; padding: 12px 14px 4px; }
    .pop-top .t-icon { flex: none; display: inline-flex; }
    .pop-top .t-icon svg { width: 17px; height: 17px; }
    .pop-top .t-title { flex: 1; font-size: 15.5px; font-weight: 700; letter-spacing: .1px; color: var(--text); }
    .pop-top .pop-close { flex: none; display: inline-flex; align-items: center; justify-content: center; width: 26px; height: 26px; background: none; border: none; border-radius: 7px; color: var(--muted); cursor: pointer; padding: 0; margin: 0; }
    .pop-top .pop-close:hover { background: var(--btn); color: var(--text); }
    .pop-top .pop-close svg { width: 14px; height: 14px; }

    .pop-hero { display: flex; align-items: center; gap: 12px; padding: 8px 14px 12px; }
    .hero-icon { flex: none; width: 46px; height: 46px; border-radius: 12px; background: rgba(28,126,214,.12); display: flex; align-items: center; justify-content: center; }
    .hero-icon svg { width: 24px; height: 24px; color: #1c7ed6; }
    .hero-main { flex: 1; min-width: 0; }
    .hero-value { font-size: 19px; font-weight: 800; letter-spacing: .2px; word-break: break-all; line-height: 1.2; color: var(--text); font-family: ui-monospace, SFMono-Regular, Consolas, monospace; }
    .hero-meta { display: flex; align-items: center; gap: 12px; margin-top: 3px; color: var(--muted); font-size: 11.5px; }
    .hero-meta:empty { display: none; }
    .hero-meta span { display: inline-flex; align-items: center; gap: 4px; }
    .hero-meta svg { width: 12px; height: 12px; }

    .pop-section { padding: 2px 10px 0; }
    .sec-head { display: flex; align-items: center; gap: 8px; padding: 7px 6px; cursor: pointer; border-radius: 8px; user-select: none; }
    .sec-head:hover { background: var(--btn); }
    .sec-head .sec-icon { flex: none; display: inline-flex; }
    .sec-head .sec-title { flex: 1; font-size: 13px; font-weight: 700; color: var(--text); }
    .sec-head .chev { flex: none; display: inline-flex; color: var(--muted); transition: transform .15s ease; transform: rotate(180deg); }
    .pop-section.collapsed .chev { transform: rotate(0deg); }
    .pop-section .sec-body { padding: 2px 2px 6px; }
    .pop-section.collapsed .sec-body { display: none; }

    .prov-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 6px; }
    .prov-grid.cols3 { gap: 5px; }
    .prov-grid.cols3 { grid-template-columns: 1fr 1fr 1fr; }
    .prov-grid.cols3 .prov-btn { padding: 6px 4px; gap: 3px; font-size: 9.5px; letter-spacing: -0.1px; }
    .prov-grid.cols3 .key-hint { display: none; }
    .prov-grid.cols3 .prov-btn.no-key { opacity: .45; }
    .prov-grid.cols1 { grid-template-columns: 1fr; }
    .prov-btn { display: flex; align-items: center; gap: 6px; min-width: 0; text-align: left; background: var(--panel); color: var(--text); border: 1px solid var(--border); border-radius: 8px; padding: 7px 8px; cursor: pointer; font-size: 11px; font-weight: 600; margin: 0; font-family: inherit; }
    .prov-btn:hover { background: var(--btn); border-color: #6e7681; }
    .prov-btn .bicon { flex: none; display: inline-flex; align-items: center; }
    .prov-btn .bname { flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .prov-btn.no-key { opacity: .55; }
    .prov-btn .key-hint { flex: none; font-size: 8.5px; color: var(--muted); text-transform: uppercase; border: 1px solid var(--border); border-radius: 4px; padding: 0 3px; }
    .prov-btn .ext-ic { flex: none; display: inline-flex; color: var(--muted); }

    .results { padding: 4px 10px 0; }
    .result-card { border-radius: 12px; border: 1px solid var(--border); border-left-width: 1px; padding: 10px 12px; margin-top: 8px; background: var(--panel); }
    .result-card.v-malicious { background: rgba(248,81,73,.09); border-color: rgba(248,81,73,.35); }
    .result-card.v-suspicious { background: rgba(210,153,34,.09); border-color: rgba(210,153,34,.4); }
    .result-card.v-clean { background: rgba(63,185,80,.07); border-color: rgba(63,185,80,.35); }
    .result-card.v-pending { background: rgba(163,113,247,.09); border-color: rgba(163,113,247,.35); }
    .rc-head { display: flex; align-items: center; gap: 8px; padding: 0 0 2px; }
    .rc-head .bicon { flex: none; display: inline-flex; align-items: center; }
    .rc-provider { flex: 1; font-weight: 700; font-size: 13px; color: var(--text); }
    .verdict-chip { flex: none; text-transform: uppercase; font-size: 9px; font-weight: 800; letter-spacing: .5px; padding: 3px 9px; border-radius: 6px; background: #57606a; color: #fff; }
    .verdict-chip.v-malicious { background: #e03131; }
    .verdict-chip.v-suspicious { background: #f08c00; color: #fff; }
    .verdict-chip.v-clean { background: #2f9e44; color: #fff; }
    .verdict-chip.v-pending { background: #a371f7; }
    .rc-bigscore { display: flex; align-items: baseline; gap: 10px; margin: 6px 0 2px; }
    .rc-bigscore .big { font-size: 21px; font-weight: 800; color: #e03131; font-family: ui-monospace, monospace; }
    .rc-bigscore .cap { color: var(--text2); font-size: 11.5px; }
    .rc-facts { display: flex; align-items: center; flex-wrap: wrap; gap: 5px 10px; margin: 5px 0 2px; color: var(--text2); font-size: 11.5px; }
    .rc-facts .sep { color: var(--muted); }
    .rc-tags { display: inline-flex; gap: 4px; margin-left: 2px; }
    .rc-tag { font-size: 9.5px; font-weight: 700; padding: 1px 7px; border-radius: 20px; background: rgba(28,126,214,.12); color: #1c7ed6; }
    .rc-summary { padding: 2px 0 4px; line-height: 1.45; color: var(--text2); font-size: 12px; }
    .rc-details { padding: 2px 0 0; border: none; }
    .rc-details summary { cursor: pointer; color: var(--text); font-size: 12px; font-weight: 700; user-select: none; list-style: none; display: flex; align-items: center; padding: 4px 0; }
    .rc-details summary::-webkit-details-marker { display: none; }
    .rc-details summary::after { content: ''; margin-left: auto; width: 14px; height: 14px; background: currentColor; opacity: .55; -webkit-mask: url('data:image/svg+xml;utf8,<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="black" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><path d="m6 9 6 6 6-6"/></svg>') center/contain no-repeat; mask: url('data:image/svg+xml;utf8,<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="black" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><path d="m6 9 6 6 6-6"/></svg>') center/contain no-repeat; transition: transform .15s; }
    .rc-details:not([open]) summary::after { transform: rotate(-90deg); }
    .rc-dots { display: flex; flex-wrap: wrap; gap: 5px 14px; padding: 2px 0 4px; font-size: 11.5px; color: var(--text2); }
    .rc-dots span { display: inline-flex; align-items: center; gap: 5px; }
    .rc-dots i { width: 8px; height: 8px; border-radius: 50%; display: inline-block; }
    .kv { display: flex; gap: 8px; font-size: 11.5px; padding: 2.5px 0; }
    .kv .k { flex: none; min-width: 96px; color: var(--text); font-weight: 700; }
    .kv .v { word-break: break-all; color: var(--text2); font-family: ui-monospace, monospace; font-size: 11px; }
    .rc-link { display: inline-flex; align-items: center; gap: 4px; margin: 6px 0 0; color: var(--accent); font-size: 11.5px; text-decoration: none; }


    .panel {
      position: fixed; top: 0; right: 0; height: 100vh; width: 360px; background: var(--bg); color: var(--text);
      border-left: 1px solid var(--border); box-shadow: -4px 0 16px rgba(0,0,0,0.4); z-index: 2147483646;
      display: flex; flex-direction: column; font-size: 12.5px;
    }
    .panel header { padding: 10px 12px; border-bottom: 1px solid var(--border); display: flex; justify-content: space-between; align-items: center; }
    .panel header strong { font-size: 13px; }
    .panel header .icon-btn { font-size: 14px; }
    .panel .p-toolbar { padding: 8px 12px; border-bottom: 1px solid var(--btn); display: flex; gap: 6px; }
    .panel .p-search { flex: 1; background: var(--panel); border: 1px solid var(--border); color: var(--text); border-radius: 6px; padding: 5px 8px; font-size: 12px; font-family: inherit; }
    .panel .p-search:focus { outline: none; border-color: var(--accent); }
    .panel .legend { display: flex; gap: 8px; padding: 6px 12px; border-bottom: 1px solid var(--btn); font-size: 10px; color: var(--muted); flex-wrap: wrap; }
    .panel .legend span { display: inline-flex; align-items: center; gap: 4px; }
    .panel .legend i { width: 7px; height: 7px; border-radius: 50%; display: inline-block; }
    .panel .list { overflow-y: auto; flex: 1; padding: 6px 8px; }
    .panel .row { display: flex; align-items: center; gap: 8px; padding: 6px 8px; border-radius: 6px; margin-bottom: 4px; background: var(--panel); border-left: 3px solid #484f58; cursor: pointer; }
    .panel .row:hover { background: var(--btn); }
    .panel .row.v-malicious { border-left-color: #f85149; }
    .panel .row.v-suspicious { border-left-color: #d29922; }
    .panel .row.v-clean { border-left-color: #3fb950; }
    .panel .row.v-pending { border-left-color: #a371f7; }
    .panel .row .r-icon { flex: none; width: 14px; height: 14px; color: var(--muted); display: inline-flex; }
    .panel .row .r-icon svg { width: 14px; height: 14px; }
    .panel .row .r-body { flex: 1; min-width: 0; }
    .panel .row .v { font-weight: 600; word-break: break-all; font-size: 12px; font-family: ui-monospace, monospace; }
    .panel .row .t { color: var(--muted); text-transform: uppercase; font-size: 9.5px; letter-spacing: 0.4px; }
    .panel .row .t .vd { margin-left: 5px; font-weight: 700; }
    .panel .row .t .vd.v-malicious { color: #f85149; }
    .panel .row .t .vd.v-suspicious { color: #d29922; }
    .panel .row .t .vd.v-clean { color: #3fb950; }
    .panel .row .t .vd.v-pending { color: #a371f7; }
    .panel .row .r-copy { flex: none; background: none; border: none; color: #6e7681; cursor: pointer; padding: 3px; border-radius: 4px; width: auto; margin: 0; }
    .panel .row .r-copy:hover { background: var(--border); color: var(--text); }
    .panel .empty { padding: 22px 12px; text-align: center; color: var(--muted); font-size: 12px; }
    .panel footer { padding: 8px 12px; border-top: 1px solid var(--border); }
    .panel footer button { width: 100%; padding: 7px; background: var(--btn); color: var(--text); border: 1px solid var(--border); border-radius: 6px; cursor: pointer; font-size: 12px; margin: 0; }
    .panel footer button:hover { background: var(--border); }

    .fab {
      position: fixed; bottom: 18px; right: 18px; background: #1f6feb; color: #fff; border: none;
      border-radius: 20px; padding: 8px 13px; font-size: 12.5px; font-weight: 600; cursor: pointer;
      box-shadow: 0 4px 14px rgba(0,0,0,0.4); z-index: 2147483645; display: flex; align-items: center; gap: 7px;
      font-family: inherit; user-select: none; touch-action: none;
    }
    .fab:hover { filter: brightness(1.1); }
    .fab.dragging { opacity: 0.85; cursor: grabbing; filter: none; }
    .fab svg { width: 14px; height: 14px; display: block; }
    .fab .count { background: rgba(255,255,255,0.22); border-radius: 9px; padding: 1px 7px; font-size: 11px; font-weight: 700; min-width: 10px; text-align: center; }

    /* ---- CMDB asset popover ---- */
    .cmdb-hero { display: flex; align-items: center; gap: 10px; padding: 10px 12px; }
    .cmdb-tile { width: 36px; height: 36px; border-radius: 9px; background: #14532d; display: flex; align-items: center; justify-content: center; flex: none; }
    .cmdb-tile svg { width: 20px; height: 20px; stroke: #4ade80; }
    .cmdb-names { min-width: 0; flex: 1; }
    .cmdb-name { font-size: 14px; font-weight: 700; color: var(--text); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .cmdb-value { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 11px; color: var(--muted); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .cmdb-chips { display: flex; gap: 6px; flex-wrap: wrap; padding: 0 12px 8px; }
    .cmdb-chip { font-size: 10px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.4px; padding: 2px 8px; border-radius: 9px; background: rgba(34,197,94,0.14); color: #4ade80; border: 1px solid rgba(34,197,94,0.3); }
    .cmdb-chip.crit-high, .cmdb-chip.crit-critical { background: rgba(239,68,68,0.12); color: #f87171; border-color: rgba(239,68,68,0.3); }
    .cmdb-chip.crit-medium { background: rgba(245,158,11,0.12); color: #fbbf24; border-color: rgba(245,158,11,0.3); }
    .cmdb-notes { margin: 0 12px 8px; padding: 8px 10px; background: var(--panel); border: 1px solid var(--border); border-radius: 8px; font-size: 12px; color: var(--text2); white-space: pre-wrap; word-break: break-word; max-height: 120px; overflow-y: auto; }
    .cmdb-meta { padding: 0 12px 8px; font-size: 10px; color: var(--muted); }
    .cmdb-actions { display: flex; gap: 6px; padding: 8px 12px 12px; flex-wrap: wrap; }
    .cmdb-btn { flex: 1; min-width: 70px; padding: 6px 8px; border-radius: 7px; border: 1px solid var(--border); background: var(--btn); color: var(--text); font-size: 11px; font-weight: 600; cursor: pointer; text-align: center; }
    .cmdb-btn:hover { filter: brightness(1.15); }
    .cmdb-btn.primary { background: #1d4ed8; border-color: #1d4ed8; color: #fff; }
    .cmdb-btn.danger { color: #f87171; }
    [data-theme="light"] .cmdb-tile, :host([data-theme="light"]) .cmdb-tile { background: #dcfce7; }
    [data-theme="light"] .cmdb-tile svg, :host([data-theme="light"]) .cmdb-tile svg { stroke: #15803d; }

    /* ---- CMDB editor modal ---- */
    .cmdb-overlay { position: fixed; inset: 0; background: rgba(0,0,0,0.5); z-index: 2147483647; display: flex; align-items: center; justify-content: center; }
    .cmdb-modal { width: 340px; max-width: calc(100vw - 32px); background: var(--bg); border: 1px solid var(--border); border-radius: 12px; box-shadow: 0 12px 40px rgba(0,0,0,0.5); padding: 14px; color: var(--text); font-family: inherit; }
    .cmdb-modal h3 { margin: 0 0 10px; font-size: 14px; display: flex; align-items: center; gap: 8px; }
    .cmdb-modal h3 svg { width: 16px; height: 16px; stroke: #4ade80; }
    .cmdb-modal .f-value { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 11px; background: var(--panel); border: 1px solid var(--border); border-radius: 7px; padding: 6px 8px; margin-bottom: 10px; word-break: break-all; color: var(--text2); }
    .cmdb-modal label { display: block; font-size: 10px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.5px; color: var(--muted); margin: 8px 0 3px; }
    .cmdb-modal input, .cmdb-modal select, .cmdb-modal textarea { width: 100%; box-sizing: border-box; background: var(--panel); border: 1px solid var(--border); border-radius: 7px; color: var(--text); font-size: 12px; padding: 6px 8px; font-family: inherit; }
    .cmdb-modal input:focus, .cmdb-modal select:focus, .cmdb-modal textarea:focus { outline: 2px solid var(--accent); outline-offset: -1px; }
    .cmdb-modal textarea { resize: vertical; min-height: 56px; }
    .cmdb-modal .row2 { display: flex; gap: 8px; }
    .cmdb-modal .row2 > div { flex: 1; }
    .cmdb-modal .m-actions { display: flex; gap: 8px; margin-top: 12px; }
    .cmdb-modal .m-actions .cmdb-btn { padding: 7px 8px; }
    .cmdb-err { color: #f87171; font-size: 11px; margin-top: 6px; display: none; }
      .evt-ref { padding: 10px 12px 12px; }
    .evt-cat { display: inline-block; font-size: 9.5px; font-weight: 800; text-transform: uppercase; letter-spacing: .6px; background: rgba(88,166,255,.14); color: var(--accent); border-radius: 5px; padding: 3px 8px; margin-bottom: 7px; }
    .evt-title { font-size: 13px; font-weight: 800; color: var(--text); margin-bottom: 6px; line-height: 1.35; }
    .evt-desc { font-size: 12px; color: var(--text2); line-height: 1.55; }
    .evt-foot { display: flex; align-items: center; gap: 12px; margin-top: 10px; padding-top: 9px; border-top: 1px solid var(--btn); }
    .evt-link { color: var(--accent); font-size: 11.5px; font-weight: 600; text-decoration: none; }
    .evt-link:hover { text-decoration: underline; }
    .evt-copy { margin-left: auto; background: var(--btn); color: var(--text2); border: 1px solid var(--border); border-radius: 6px; font-size: 11px; font-weight: 600; padding: 4px 10px; cursor: pointer; }
    .evt-copy:hover { border-color: var(--accent); color: var(--text); }
    .sec-lbl { font-size: 10px; font-weight: 800; text-transform: uppercase; letter-spacing: .7px; color: var(--muted); padding: 10px 6px 4px; }
    .evt-inline { font-size: 11.5px; color: var(--text2); line-height: 1.5; padding: 7px 10px 9px 38px; border-bottom: 1px solid var(--btn); }
    .cmdb-row .cmdb-ic { color: #2f9e44; }

    /* ---- CMDB popover redesign: clean, compact, consistent with intel popover ---- */
    .cmdb-pop { width: 328px; }
    .cmdb-hero { display: flex; align-items: center; gap: 10px; padding: 11px 12px 10px; border-bottom: 1px solid var(--btn); }
    .cmdb-tile { width: 32px; height: 32px; border-radius: 8px; background: rgba(47,158,68,.15); color: #3fb950; display: flex; align-items: center; justify-content: center; flex: none; }
    .cmdb-tile svg { width: 16px; height: 16px; }
    .cmdb-names { min-width: 0; flex: 1; }
    .cmdb-name { font-size: 13.5px; font-weight: 700; color: var(--text); line-height: 1.3; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .cmdb-value { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 11px; color: var(--muted); margin-top: 2px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .cmdb-hero .pop-close { flex: none; }
    .cmdb-chips { display: flex; gap: 5px; flex-wrap: wrap; padding: 9px 12px 0; }
    .cmdb-chip { font-size: 9.5px; font-weight: 700; text-transform: uppercase; letter-spacing: .5px; padding: 3px 8px; border-radius: 5px; background: var(--btn); color: var(--text2); }
    .cmdb-chip.crit-critical { background: rgba(224,49,49,.14); color: #e03131; }
    .cmdb-chip.crit-high { background: rgba(240,140,0,.15); color: #f08c00; }
    .cmdb-chip.crit-medium { background: rgba(245,200,60,.16); color: #b58900; }
    .cmdb-chip.crit-low { background: var(--btn); color: var(--muted); }
    .cmdb-notes { margin: 9px 12px 0; padding: 8px 10px; background: var(--panel); border: none; border-radius: 7px; font-size: 11.5px; color: var(--text2); line-height: 1.55; max-height: 110px; overflow-y: auto; white-space: pre-wrap; }
    .cmdb-meta { padding: 7px 13px 0; font-size: 10px; color: var(--muted); }
    .cmdb-actions { display: flex; gap: 6px; padding: 10px 12px 12px; }
    .cmdb-btn { flex: none; padding: 6px 11px; height: 28px; border-radius: 7px; border: 1px solid var(--border); background: transparent; color: var(--text2); font-size: 11.5px; font-weight: 600; cursor: pointer; display: inline-flex; align-items: center; justify-content: center; gap: 5px; }
    .cmdb-btn:hover { border-color: var(--accent); color: var(--text); }
    .cmdb-btn.primary { background: #1c7ed6; border-color: #1c7ed6; color: #fff; flex: 1; }
    .cmdb-btn.primary:hover { background: #1971c2; border-color: #1971c2; }
    .cmdb-btn.danger { color: #e03131; margin-left: auto; }
    .cmdb-btn.danger:hover { border-color: #e03131; background: rgba(224,49,49,.08); }
    :host([data-theme="light"]) .cmdb-tile, :host(:not([data-theme="dark"])) .cmdb-tile { background: rgba(47,158,68,.12); color: #2f9e44; }
    .cmdb-btn { white-space: nowrap; }
    .cmdb-pop .pop-close { border: none; background: none; color: var(--muted); width: 22px; height: 22px; padding: 0; display: inline-flex; align-items: center; justify-content: center; border-radius: 6px; cursor: pointer; }
    .cmdb-pop .pop-close:hover { background: var(--btn); color: var(--text); }
    .cmdb-pop .pop-close svg { width: 13px; height: 13px; display: block; }
`;

  // ---------- popover ----------

  function closePopover() {
    activeHeroEnricher = null;
    const existing = shadow && shadow.querySelector('.popover');
    if (existing) existing.remove();
    document.removeEventListener('click', onDocClickClosePopover, true);
  }

  function onDocClickClosePopover(e) {
    if (uiRoot && e.composedPath().includes(uiRoot)) return;
    closePopover();
  }

  function verdictClass(verdict) {
    return { malicious: 'v-malicious', suspicious: 'v-suspicious', clean: 'v-clean', pending: 'v-pending' }[verdict] || '';
  }

  function updateBadgeVerdict(key, verdict) {
    const rank = { malicious: 4, suspicious: 3, pending: 2, clean: 1, unknown: 0, info: 0, allowlisted: 0 };
    document.querySelectorAll(`.ioc-badge[data-ioc-key="${CSS.escape(key)}"]`).forEach((b) => {
      const current = b.dataset.verdictRank ? Number(b.dataset.verdictRank) : 0;
      if ((rank[verdict] || 0) >= current) {
        b.className = `ioc-badge ioc-ext-ignore ioc-verdict-${verdict}`;
        b.style.setProperty('--ioc-badge-bg', VERDICT_COLORS[verdict] || VERDICT_COLORS.unknown);
        b.dataset.verdictRank = String(rank[verdict] || 0);
        b.title = `${b.dataset.iocType.toUpperCase()}: ${b.dataset.iocValue}\nVerdict: ${verdict} · click to re-check`;
      }
    });
    const entry = pageIOCs.get(key);
    if (entry) entry.lastVerdict = verdict;
  }

  function formatDetailValue(v) {
    if (v === null || v === undefined || v === '') return null;
    if (Array.isArray(v)) {
      if (!v.length) return null;
      if (v.every((x) => x === null || typeof x !== 'object')) {
        const flat = v.filter((x) => x !== null && x !== '');
        if (!flat.length) return null;
        return flat.slice(0, 8).join(', ') + (flat.length > 8 ? ` (+${flat.length - 8} more)` : '');
      }
      return `${v.length} item${v.length === 1 ? '' : 's'}`;
    }
    if (typeof v === 'object') {
      const keys = Object.keys(v);
      if (!keys.length) return null;
      if (keys.length <= 4 && keys.every((k) => v[k] === null || typeof v[k] !== 'object')) {
        return keys.map((k) => `${k}: ${v[k]}`).join(', ');
      }
      return `${keys.length} fields`;
    }
    const str = String(v);
    return str.length > 140 ? str.slice(0, 137) + '…' : str;
  }

  function prettifyKey(k) {
    return k.replace(/([A-Z])/g, ' $1').replace(/[_-]+/g, ' ').trim().toLowerCase();
  }

  function renderDetails(details) {
    const rows = [];
    for (const [k, v] of Object.entries(details || {})) {
      if (k === 'stats') continue; // already visualized as the dot breakdown
      const formatted = formatDetailValue(v);
      if (formatted !== null) rows.push([prettifyKey(k), formatted]);
      if (rows.length >= 14) break;
    }
    if (!rows.length) return null;
    const det = document.createElement('details');
    det.className = 'rc-details';
    const sum = document.createElement('summary');
    sum.textContent = 'Details';
    det.appendChild(sum);
    for (const [k, v] of rows) {
      const row = document.createElement('div');
      row.className = 'kv';
      const kk = document.createElement('span');
      kk.className = 'k';
      kk.textContent = k;
      const vv = document.createElement('span');
      vv.className = 'v';
      vv.textContent = v;
      row.append(kk, vv);
      det.appendChild(row);
    }
    return det;
  }

  function renderResultCard(provider, result) {
    const card = document.createElement('div');
    card.className = `result-card ${verdictClass(result.verdict)}`;

    // header: brand icon + provider name + verdict pill
    const head = document.createElement('div');
    head.className = 'rc-head';
    const bic = document.createElement('span');
    bic.className = 'bicon';
    bic.innerHTML = BRAND_ICONS[provider] || SECTION_ICONS.target;
    const prov = document.createElement('span');
    prov.className = 'rc-provider';
    prov.textContent = providerLabel(provider);
    const chip = document.createElement('span');
    chip.className = `verdict-chip ${verdictClass(result.verdict)}`;
    chip.textContent = result.verdict;
    head.append(bic, prov, chip);
    card.appendChild(head);

    const details = result.details || {};
    const stats = details.stats;
    const hasVtBreakdown = stats && typeof stats === 'object' && ('malicious' in stats || 'harmless' in stats);

    if (hasVtBreakdown) {
      // VirusTotal-style: big detection ratio + colored dot breakdown
      const total = (stats.malicious || 0) + (stats.suspicious || 0) + (stats.harmless || 0) + (stats.undetected || 0);
      const big = document.createElement('div');
      big.className = 'rc-bigscore';
      const bigNum = document.createElement('span');
      bigNum.className = 'big';
      bigNum.textContent = `${stats.malicious || 0} / ${total}`;
      const cap = document.createElement('span');
      cap.className = 'cap';
      cap.textContent = `${stats.malicious || 0} / ${total} security vendors flagged`;
      big.append(bigNum, cap);
      card.appendChild(big);

      const dots = document.createElement('div');
      dots.className = 'rc-dots';
      const dotRows = [
        ['Malicious', stats.malicious || 0, '#e03131'],
        ['Suspicious', stats.suspicious || 0, '#f08c00'],
        ['Harmless', stats.harmless || 0, '#2f9e44'],
      ];
      for (const [label, n, color] of dotRows) {
        const el = document.createElement('span');
        el.innerHTML = `<i style="background:${color}"></i>${label}: <b>${n}</b>`;
        dots.appendChild(el);
      }
      card.appendChild(dots);
    } else {
      // generic facts line: score + summary + tag chips
      const facts = document.createElement('div');
      facts.className = 'rc-facts';
      const parts = [];
      if (result.score !== null && result.score !== undefined && result.score !== '') parts.push(`Score: ${result.score}`);
      if (result.summary) parts.push(result.summary);
      parts.forEach((part, i) => {
        if (i) {
          const sep = document.createElement('span');
          sep.className = 'sep';
          sep.textContent = '·';
          facts.appendChild(sep);
        }
        const el = document.createElement('span');
        el.textContent = part;
        facts.appendChild(el);
      });
      if (Array.isArray(details.tags) && details.tags.length) {
        const tags = document.createElement('span');
        tags.className = 'rc-tags';
        for (const t of details.tags.slice(0, 6)) {
          const chip2 = document.createElement('span');
          chip2.className = 'rc-tag';
          chip2.textContent = String(t);
          tags.appendChild(chip2);
        }
        facts.appendChild(tags);
      }
      card.appendChild(facts);
    }

    const det = renderDetails(result.details);
    if (det) card.appendChild(det);

    const link = safeExternalUrl(result.link);
    if (link) {
      const a = document.createElement('a');
      a.className = 'rc-link';
      a.href = link;
      a.target = '_blank';
      a.rel = 'noopener';
      a.innerHTML = 'View full report ' + SECTION_ICONS.ext;
      card.appendChild(a);
    }
    return card;
  }

  function cacheKey(type, value) {
    return `${type}:${value.toLowerCase()}`;
  }

  function storeResult(type, value, provider, result) {
    const key = cacheKey(type, value);
    if (!resultCache.has(key)) resultCache.set(key, new Map());
    resultCache.get(key).set(provider, result);
  }

  function runCheck(provider, type, value, key, resultsBox) {
    const loading = document.createElement('div');
    loading.className = 'checking';
    loading.textContent = `Checking ${providerLabel(provider)}…`;
    resultsBox.appendChild(loading);

    sendMsg(
      { cmd: 'CHECK', provider, type, value, pageUrl: location.href, pageTitle: document.title },
      (resp) => {
        loading.remove();
        if (!resp || !resp.ok) {
          const err = document.createElement('div');
          err.className = 'result-err';
          err.textContent = (resp && resp.error) || 'Request failed.';
          resultsBox.appendChild(err);
          return;
        }
        const card = renderResultCard(provider, resp.result);
        resultsBox.appendChild(card);
        storeResult(type, value, provider, resp.result);
        if (activeHeroEnricher) activeHeroEnricher(resp.result);
        updateBadgeVerdict(key, resp.result.verdict);
        if (showCaseLogToast) showToast(`${value} → ${resp.result.verdict} — saved to case log`);
      }
    );
  }

  function escapeHtml(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, (ch) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch]));
  }

  function escapeAttr(s) {
    return String(s).replace(/[&<>"']/g, (ch) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch]));
  }

  function safeExternalUrl(url) {
    try {
      const parsed = new URL(String(url || ''));
      return ['https:', 'http:'].includes(parsed.protocol) ? parsed.href : null;
    } catch (_) {
      return null;
    }
  }

  function providerReady(provider) {
    const meta = PROVIDER_KEY[provider] || { key: null, required: false };
    if (!meta.key) return { ready: true, hint: null };
    if (!meta.required) return { ready: true, hint: null };
    return keysConfigured[meta.key]
      ? { ready: true, hint: null }
      : { ready: false, hint: 'key' };
  }


  // ---------- brand + section vector icons (simplified approximations) ----------
  const PROVIDER_ICON_KEY = {
    virustotal: 'virustotal', abuseipdb: 'abuseipdb', greynoise: 'greynoise',
    threatfox: 'threatfox', urlhaus: 'urlhaus', malwarebazaar: 'malwarebazaar',
    otx: 'otx', urlscan: 'urlscan', ipinfo: 'ipinfo', internetdb: 'shodan',
    shodan: 'shodan', crtsh: 'crtsh', nvd: 'nvd'
  };
  const BRAND_ICONS = Object.fromEntries(Object.entries(PROVIDER_ICON_KEY).map(([k, f]) => [
    k,
    `<img src="${(window.PROVIDER_ICON_DATA || {})[f] || ''}" width="15" height="15" style="display:block;border-radius:2px" alt="" />`
  ]));
  // rdap has no brand favicon — vector book icon
  BRAND_ICONS.rdap = '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="#1c7ed6" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20"/><path d="M6.5 2H20v20H6.5A2.5 2.5 0 0 1 4 19.5v-15A2.5 2.5 0 0 1 6.5 2z"/></svg>';

  const SECTION_ICONS = {
    target: '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="#1c7ed6" stroke-width="2"><circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="5"/><circle cx="12" cy="12" r="1.4" fill="#1c7ed6" stroke="none"/></svg>',
    layers: '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="#1c7ed6" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m12 2 9 4.9-9 4.9-9-4.9z"/><path d="m3 11.9 9 4.9 9-4.9"/><path d="m3 16.8 9 4.9 9-4.9"/></svg>',
    link: '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="#1c7ed6" stroke-width="2" stroke-linecap="round"><path d="M10 13.5a4.5 4.5 0 0 0 6.4.4l2.6-2.6a4.5 4.5 0 0 0-6.4-6.4l-1.4 1.4"/><path d="M14 10.5a4.5 4.5 0 0 0-6.4-.4l-2.6 2.6a4.5 4.5 0 0 0 6.4 6.4l1.4-1.4"/></svg>',
    shield: '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="#1c7ed6" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>',
    pin: '<svg viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M20 10c0 6-8 12-8 12s-8-6-8-12a8 8 0 0 1 16 0z"/><circle cx="12" cy="10" r="3"/></svg>',
    box: '<svg viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m12 2 9 4.9v9.9L12 22l-9-5.1V6.9z"/><path d="M12 22V12"/><path d="m3.3 7 8.7 5 8.7-5"/></svg>',
    chevron: '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><path d="m6 9 6 6 6-6"/></svg>',
    ext: '<svg viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/><polyline points="15 3 21 3 21 9"/><line x1="10" y1="14" x2="21" y2="3"/></svg>',
  };

  const TYPE_TITLES = { ip: 'IP Intelligence', domain: 'Domain Intelligence', url: 'URL Intelligence', hash: 'Hash Intelligence', cve: 'Vulnerability Intelligence', email: 'Email Intelligence', custom: 'Custom Indicator' };
  const SECTION_ICON_FOR = { 'Threat intelligence': 'target', 'Infrastructure & ownership': 'layers', 'URL analysis': 'link', 'Vulnerability': 'shield' };

  const COPY_ICON = '<svg viewBox="0 0 16 16" width="12" height="12" aria-hidden="true"><path fill="currentColor" d="M5.5 1.5h8v10h-8z M4 3H2.5v11.5h8V13h-6.5z" fill-rule="evenodd"/></svg>';

  let activeHeroEnricher = null;

  function openPopover(anchorEl, type, value) {
    ensureUiRoot();
    closePopover();

    const key = cacheKey(type, value);
    const pop = document.createElement('div');
    pop.className = 'popover';

    const rect = anchorEl.getBoundingClientRect();
    const left = Math.max(8, Math.min(rect.left, window.innerWidth - 356));
    pop.style.left = `${left}px`;
    // Flip above the anchor when there is more room above than below. Using
    // bottom-anchored positioning for the flipped case means the popover grows
    // upward and can never extend past the viewport bottom — the content
    // height varies a lot once results arrive, so a fixed estimate is unsafe.
    const spaceBelow = window.innerHeight - rect.bottom - 8;
    const spaceAbove = rect.top - 8;
    const flip = spaceBelow < 280 && spaceAbove > spaceBelow;
    if (flip) {
      pop.style.top = 'auto';
      pop.style.bottom = `${window.innerHeight - rect.top + 6}px`;
      pop.style.maxHeight = `${Math.max(160, spaceAbove - 6)}px`;
    } else {
      pop.style.bottom = 'auto';
      pop.style.top = `${rect.bottom + 6}px`;
      pop.style.maxHeight = `${Math.max(160, spaceBelow - 6)}px`;
    }

    // v3 header: title row + hero (type icon, big value, enrichment meta)
    const top = document.createElement('div');
    top.className = 'pop-top';
    const tIcon = document.createElement('span');
    tIcon.className = 't-icon';
    tIcon.innerHTML = SECTION_ICONS.shield;
    const tTitle = document.createElement('span');
    tTitle.className = 't-title';
    tTitle.textContent = TYPE_TITLES[type] || 'IOC Intelligence';
    const closeBtn = document.createElement('button');
    closeBtn.className = 'pop-close';
    closeBtn.title = 'Close';
    closeBtn.innerHTML = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>';
    closeBtn.addEventListener('click', closePopover);
    const cmdbBtn = document.createElement('button');
    cmdbBtn.className = 'pop-close';
    cmdbBtn.title = 'Add to CMDB — map this as an internal asset';
    cmdbBtn.innerHTML = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M21 12c0 1.66-4 3-9 3s-9-1.34-9-3"/><path d="M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5"/><line x1="19" y1="16" x2="19" y2="22" stroke-width="2.6"/><line x1="16" y1="19" x2="22" y2="19" stroke-width="2.6"/></svg>';
    cmdbBtn.addEventListener('click', () => openCmdbEditor({ type, value }));
    top.append(tIcon, tTitle, cmdbBtn, closeBtn);
    pop.appendChild(top);

    const hero = document.createElement('div');
    hero.className = 'pop-hero';
    const heroIcon = document.createElement('span');
    heroIcon.className = 'hero-icon';
    heroIcon.innerHTML = badgeIcon(type);
    const heroMain = document.createElement('div');
    heroMain.className = 'hero-main';
    const heroValue = document.createElement('div');
    heroValue.className = 'hero-value';
    heroValue.textContent = value;
    heroValue.title = 'Click to copy · Alt+click for opposite form';
    heroValue.style.cursor = 'copy';
    heroValue.addEventListener('click', (ev) => {
      navigator.clipboard.writeText(window.IOCDefang.copyForm(value, type, lastSettings, ev.altKey));
    });
    const heroMeta = document.createElement('div');
    heroMeta.className = 'hero-meta';
    heroMain.append(heroValue, heroMeta);
    hero.append(heroIcon, heroMain);
    pop.appendChild(hero);

    if (type === 'eventid') {
      // Reference popover: offline Windows Event ID knowledge — no external providers apply.
      const ref = window.WinEvents && (WinEvents.lookup(value) || WinEvents.lookup('sys' + value));
      const card = document.createElement('div');
      card.className = 'evt-ref';
      const cat = document.createElement('span');
      cat.className = 'evt-cat';
      if (ref) {
        cat.textContent = ref.cat + (ref.cat === 'Sysmon' ? ' (Sysmon)' : '');
        const t = document.createElement('div');
        t.className = 'evt-title';
        t.textContent = ref.title;
        const d = document.createElement('div');
        d.className = 'evt-desc';
        d.textContent = ref.desc;
        card.append(cat, t, d);
      } else {
        cat.textContent = 'Windows Event';
        const d = document.createElement('div');
        d.className = 'evt-desc';
        d.textContent = 'No reference entry for this ID in the built-in database (covers Security, Sysmon, RDP and PowerShell auditing). Check Microsoft documentation.';
        card.append(cat, d);
      }
      const foot = document.createElement('div');
      foot.className = 'evt-foot';
      const docs = document.createElement('a');
      docs.className = 'evt-link';
      docs.textContent = 'Microsoft docs';
      docs.href = 'https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-' + encodeURIComponent(value);
      docs.target = '_blank';
      docs.rel = 'noopener';
      const msft = document.createElement('a');
      msft.className = 'evt-link';
      msft.textContent = 'Search UltimateITSecurity';
      msft.href = 'https://www.ultimatewindowssecurity.com/securitylog/encyclopedia/event.aspx?eventid=' + encodeURIComponent(value);
      msft.target = '_blank';
      msft.rel = 'noopener';
      const copyBtn2 = document.createElement('button');
      copyBtn2.className = 'evt-copy';
      copyBtn2.textContent = 'Copy ID';
      copyBtn2.addEventListener('click', () => navigator.clipboard.writeText(value));
      foot.append(docs, msft, copyBtn2);
      card.appendChild(foot);
      pop.appendChild(card);

      shadow.appendChild(pop);
      setTimeout(() => document.addEventListener('click', onDocClickClosePopover, true), 0);
      return;
    }

    // hero enrichment: fill country / org once infrastructure results arrive
    activeHeroEnricher = (result) => {
      if (!result || !result.details) return;
      const d = result.details;
      const country = d.country || d.country_code || d.countryCode;
      const org = d.as_owner || d.org || d.asn_org || d.isp || d.registrant || d.orgName;
      if (country && !heroMeta.querySelector('.hm-country')) {
        const el = document.createElement('span');
        el.className = 'hm-country';
        el.innerHTML = SECTION_ICONS.pin + ' ' + escapeHtml(String(country));
        heroMeta.appendChild(el);
      }
      if (org && !heroMeta.querySelector('.hm-org')) {
        const el = document.createElement('span');
        el.className = 'hm-org';
        el.innerHTML = SECTION_ICONS.box + ' AS: ' + escapeHtml(String(org));
        heroMeta.appendChild(el);
      }
    };

    // provider sections grouped by category
    const providers = PROVIDERS_BY_TYPE[type] || [];
    const resultsBox = document.createElement('div');
    resultsBox.className = 'results';

    if (!providers.length) {
      const note = document.createElement('div');
      note.className = 'pop-note';
      note.textContent = type === 'custom'
        ? 'Custom pattern match — copy the value or check it manually. Map the pattern to a built-in type in Options to enable provider actions.'
        : 'No providers support this IOC type.';
      pop.appendChild(note);
    }

    for (const [catName, catProviders] of PROVIDER_CATEGORY) {
      const relevant = providers.filter((p) => catProviders.includes(p));
      if (!relevant.length) continue;
      const section = document.createElement('div');
      section.className = 'pop-section';
      const secHead = document.createElement('div');
      secHead.className = 'sec-head';
      const secIcon = document.createElement('span');
      secIcon.className = 'sec-icon';
      secIcon.innerHTML = SECTION_ICONS[SECTION_ICON_FOR[catName] || 'target'];
      const secTitle = document.createElement('span');
      secTitle.className = 'sec-title';
      secTitle.textContent = catName === 'Threat intelligence' ? 'Threat Intelligence Sources' : catName === 'Infrastructure & ownership' ? 'Infrastructure & Ownership' : catName === 'URL analysis' ? 'URL Analysis' : catName;
      const chev = document.createElement('span');
      chev.className = 'chev';
      chev.innerHTML = SECTION_ICONS.chevron;
      secHead.append(secIcon, secTitle, chev);
      secHead.addEventListener('click', () => section.classList.toggle('collapsed'));
      const body = document.createElement('div');
      body.className = 'sec-body';
      const grid = document.createElement('div');
      grid.className = 'prov-grid' + (relevant.length >= 5 ? ' cols3' : relevant.length === 1 ? ' cols1' : '');
      for (const provider of relevant) {
        const state = providerReady(provider);
        const fallbackUrlPre = !state.ready && window.IOCProviders.guiUrl ? window.IOCProviders.guiUrl(provider, type, value) : null;
        const btn = document.createElement('button');
        btn.className = `prov-btn${state.ready || fallbackUrlPre ? '' : ' no-key'}`;
        const bic = document.createElement('span');
        bic.className = 'bicon';
        bic.innerHTML = BRAND_ICONS[provider] || SECTION_ICONS.target;
        const name = document.createElement('span');
        name.className = 'bname';
        name.textContent = providerLabel(provider);
        btn.append(bic, name);
        const fallbackUrl = fallbackUrlPre;
        if (!state.ready && fallbackUrl) {
          const ext = document.createElement('span');
          ext.className = 'ext-ic';
          ext.innerHTML = SECTION_ICONS.ext;
          btn.title = `No API key — opens the ${PROVIDER_LABEL[provider]} web interface`;
          btn.appendChild(ext);
        } else if (!state.ready) {
          const hint = document.createElement('span');
          hint.className = 'key-hint';
          hint.textContent = 'key';
          btn.title = `${PROVIDER_LABEL[provider]} requires an API key — add it in Options`;
          btn.appendChild(hint);
        } else if (catName === 'URL analysis') {
          const ext = document.createElement('span');
          ext.className = 'ext-ic';
          ext.innerHTML = SECTION_ICONS.ext;
          btn.appendChild(ext);
        }
        btn.addEventListener('click', () => {
          if (fallbackUrl) { window.open(fallbackUrl, '_blank', 'noopener'); return; }
          runCheck(provider, type, value, key, resultsBox);
        });
        grid.appendChild(btn);
      }
      body.appendChild(grid);
      section.append(secHead, body);
      pop.appendChild(section);
    }

    // user-defined custom API lookups (internal resources)
    const customRelevant = customApis.filter((a) => a.enabled !== false && (a.types || []).includes(type));
    if (customRelevant.length) {
      const section = document.createElement('div');
      section.className = 'pop-section';
      const secHead = document.createElement('div');
      secHead.className = 'sec-head';
      const secIcon = document.createElement('span');
      secIcon.className = 'sec-icon';
      secIcon.innerHTML = SECTION_ICONS.target;
      const secTitle = document.createElement('span');
      secTitle.className = 'sec-title';
      secTitle.textContent = 'Custom / Internal';
      const chev = document.createElement('span');
      chev.className = 'chev';
      chev.innerHTML = SECTION_ICONS.chevron;
      secHead.append(secIcon, secTitle, chev);
      secHead.addEventListener('click', () => section.classList.toggle('collapsed'));
      const body = document.createElement('div');
      body.className = 'sec-body';
      const grid = document.createElement('div');
      grid.className = 'prov-grid' + (customRelevant.length >= 3 ? ' cols3' : customRelevant.length === 1 ? ' cols1' : '');
      for (const api of customRelevant) {
        const btn = document.createElement('button');
        btn.className = 'prov-btn';
        const bic = document.createElement('span');
        bic.className = 'bicon';
        bic.innerHTML = SECTION_ICONS.target;
        const name = document.createElement('span');
        name.className = 'pname';
        name.textContent = api.name;
        btn.append(bic, name);
        btn.addEventListener('click', () => runCheck(`customapi:${api.id}`, type, value, key, resultsBox));
        grid.appendChild(btn);
      }
      body.appendChild(grid);
      section.append(secHead, body);
      pop.appendChild(section);
    }

    // restore previously fetched results for this IOC
    const cached = resultCache.get(key);
    if (cached) {
      for (const [provider, result] of cached) {
        resultsBox.appendChild(renderResultCard(provider, result));
      }
    }

    pop.appendChild(resultsBox);

    if (type === 'cve') {
      const foot = document.createElement('div');
      foot.className = 'pop-foot';
      const nvdBtn = document.createElement('button');
      nvdBtn.textContent = 'View on NVD ↗';
      nvdBtn.addEventListener('click', () => window.open(`https://nvd.nist.gov/vuln/detail/${value.toUpperCase()}`, '_blank'));
      foot.appendChild(nvdBtn);
      pop.appendChild(foot);
    }

    shadow.appendChild(pop);
    setTimeout(() => document.addEventListener('click', onDocClickClosePopover, true), 0);
  }

  // ---------- floating toggle + side panel ----------

  function updateFloatingCount() {
    const fab = shadow && shadow.querySelector('.fab');
    if (fab) fab.querySelector('.count').textContent = String(pageIOCs.size);
  }

  function rowVerdictClass(verdict) {
    return { malicious: 'v-malicious', suspicious: 'v-suspicious', clean: 'v-clean', pending: 'v-pending' }[verdict] || '';
  }

  const VERDICT_SORT_RANK = { malicious: 5, suspicious: 4, pending: 3, clean: 2, info: 1, unknown: 1, allowlisted: 1 };

  let panelFilter = '';

  function renderPanel() {
    let panel = shadow.querySelector('.panel');
    if (panel) panel.remove();
    if (!panelOpen) return;

    panel = document.createElement('div');
    panel.className = 'panel';

    const entries = [...pageIOCs.values()];
    const verdictCounts = {};
    for (const e of entries) {
      if (e.lastVerdict) verdictCounts[e.lastVerdict] = (verdictCounts[e.lastVerdict] || 0) + 1;
    }

    const header = document.createElement('header');
    const title = document.createElement('strong');
    title.textContent = `Page intel (${entries.length} IOCs)`;
    const closeBtn = document.createElement('button');
    closeBtn.className = 'icon-btn';
    closeBtn.textContent = '✕';
    closeBtn.addEventListener('click', () => {
      panelOpen = false;
      renderPanel();
    });
    header.append(title, closeBtn);
    panel.appendChild(header);

    const toolbar = document.createElement('div');
    toolbar.className = 'p-toolbar';
    const search = document.createElement('input');
    search.className = 'p-search';
    search.placeholder = 'Search IOCs, CMDB, event IDs…';
    search.value = panelFilter;
    search.addEventListener('input', () => {
      panelFilter = search.value;
      renderRows();
    });
    toolbar.appendChild(search);
    panel.appendChild(toolbar);

    if (Object.keys(verdictCounts).length) {
      const legend = document.createElement('div');
      legend.className = 'legend';
      for (const [verdict, count] of Object.entries(verdictCounts).sort((a, b) => (VERDICT_SORT_RANK[b[0]] || 0) - (VERDICT_SORT_RANK[a[0]] || 0))) {
        const item = document.createElement('span');
        const dot = document.createElement('i');
        dot.style.background = VERDICT_COLORS[verdict] || VERDICT_COLORS.unknown;
        item.appendChild(dot);
        item.appendChild(document.createTextNode(`${count} ${verdict}`));
        legend.appendChild(item);
      }
      panel.appendChild(legend);
    }

    const list = document.createElement('div');
    list.className = 'list';
    panel.appendChild(list);

    function renderRows() {
      list.innerHTML = '';
      const needle = panelFilter.trim().toLowerCase();
      const visible = entries
        .filter((e) => !needle || e.value.toLowerCase().includes(needle))
        .sort((a, b) => {
          const ra = VERDICT_SORT_RANK[a.lastVerdict] || 0;
          const rb = VERDICT_SORT_RANK[b.lastVerdict] || 0;
          return rb - ra || a.type.localeCompare(b.type) || a.value.localeCompare(b.value);
        });

      for (const entry of visible) {
        const row = document.createElement('div');
        row.className = `row ${rowVerdictClass(entry.lastVerdict)}`;

        const icon = document.createElement('span');
        icon.className = 'r-icon';
        icon.innerHTML = badgeIcon(entry.type);

        const body = document.createElement('div');
        body.className = 'r-body';
        const typeLine = document.createElement('div');
        typeLine.className = 't';
        typeLine.textContent = entry.type + (entry.count > 1 ? ` · ×${entry.count}` : '');
        if (entry.lastVerdict) {
          const vd = document.createElement('span');
          vd.className = `vd ${rowVerdictClass(entry.lastVerdict)}`;
          vd.textContent = entry.lastVerdict;
          typeLine.appendChild(vd);
        }
        const valueLine = document.createElement('div');
        valueLine.className = 'v';
        valueLine.textContent = entry.value;
        body.append(typeLine, valueLine);

        const copyBtn = document.createElement('button');
        copyBtn.className = 'r-copy';
        copyBtn.title = 'Copy · Alt+click for opposite form';
        copyBtn.innerHTML = COPY_ICON;
        copyBtn.addEventListener('click', (e) => {
          e.stopPropagation();
          navigator.clipboard.writeText(window.IOCDefang.copyForm(entry.value, entry.type, lastSettings, e.altKey));
        });

        row.append(icon, body, copyBtn);
        row.addEventListener('click', () => {
          const badge = document.querySelector(`.ioc-badge[data-ioc-key="${CSS.escape(`${entry.type}:${entry.value.toLowerCase()}`)}"]`);
          if (badge) {
            badge.scrollIntoView({ behavior: 'smooth', block: 'center' });
            openPopover(badge, entry.type, entry.value);
          } else {
            openPopover(row, entry.type, entry.value);
          }
        });
        list.appendChild(row);
      }

      // unified search: CMDB assets + Windows event reference join the results when filtering
      if (needle) {
        // CMDB section
        const seen = new Set();
        const cmdbHits = [];
        for (const entry of cmdbByValue.values()) {
          if (!entry || seen.has(entry.id || entry.value)) continue;
          seen.add(entry.id || entry.value);
          const hay = [entry.value, entry.name, entry.category, entry.criticality, entry.notes].filter(Boolean).join(' ').toLowerCase();
          if (hay.includes(needle)) cmdbHits.push(entry);
        }
        if (cmdbHits.length) {
          const lbl = document.createElement('div');
          lbl.className = 'sec-lbl';
          lbl.textContent = 'CMDB assets';
          list.appendChild(lbl);
          for (const entry of cmdbHits.slice(0, 8)) {
            const row = document.createElement('div');
            row.className = 'row cmdb-row';
            const icon = document.createElement('span');
            icon.className = 'r-icon cmdb-ic';
            icon.innerHTML = badgeIcon('cmdb');
            const body = document.createElement('div');
            body.className = 'r-body';
            const typeLine = document.createElement('div');
            typeLine.className = 't';
            typeLine.textContent = (entry.category || 'asset') + (entry.criticality ? ' · ' + entry.criticality : '');
            const valueLine = document.createElement('div');
            valueLine.className = 'v';
            valueLine.textContent = (entry.name ? entry.name + ' — ' : '') + entry.value;
            body.append(typeLine, valueLine);
            row.append(icon, body);
            row.addEventListener('click', () => openCmdbPopover(row, entry));
            list.appendChild(row);
          }
        }

        // Windows event reference section
        const evHits = window.WinEvents ? WinEvents.search(needle.replace(/^event\s*/i, ''), 8) : [];
        if (evHits.length) {
          const lbl = document.createElement('div');
          lbl.className = 'sec-lbl';
          lbl.textContent = 'Windows event reference';
          list.appendChild(lbl);
          for (const ev of evHits) {
            const row = document.createElement('div');
            row.className = 'row evt-row';
            const icon = document.createElement('span');
            icon.className = 'r-icon';
            icon.innerHTML = badgeIcon('eventid');
            const body = document.createElement('div');
            body.className = 'r-body';
            const typeLine = document.createElement('div');
            typeLine.className = 't';
            typeLine.textContent = 'Event ' + ev.id.replace(/^sys/, 'Sysmon ') + ' · ' + ev.cat;
            const valueLine = document.createElement('div');
            valueLine.className = 'v';
            valueLine.textContent = ev.title;
            body.append(typeLine, valueLine);
            row.append(icon, body);
            const detail = document.createElement('div');
            detail.className = 'evt-inline';
            detail.textContent = ev.desc;
            detail.style.display = 'none';
            row.addEventListener('click', () => {
              detail.style.display = detail.style.display === 'none' ? 'block' : 'none';
            });
            list.appendChild(row);
            list.appendChild(detail);
          }
        }
      }

      if (!list.children.length) {
        const empty = document.createElement('div');
        empty.className = 'empty';
        empty.textContent = entries.length ? 'No IOCs match this filter.' : 'No IOCs detected on this page yet.';
        list.appendChild(empty);
      }
    }
    renderRows();

    const footer = document.createElement('footer');
    const toggleBtn = document.createElement('button');
    toggleBtn.className = 'toggle-badges';
    toggleBtn.textContent = badgesVisible ? 'Hide inline badges' : 'Show inline badges';
    toggleBtn.addEventListener('click', () => {
      badgesVisible = !badgesVisible;
      document.documentElement.classList.toggle('ioc-badges-hidden', !badgesVisible);
      document.querySelectorAll('.ioc-badge').forEach(applyBadgeVisibility);
      renderPanel();
    });
    footer.appendChild(toggleBtn);
    panel.appendChild(footer);

    shadow.appendChild(panel);
  }

  const FAB_ICON = '<svg viewBox="0 0 24 24" width="14" height="14" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round"><circle cx="11" cy="11" r="7"/><line x1="16.2" y1="16.2" x2="21" y2="21"/></svg>';

  function applyFabPosition(fab, pos) {
    if (pos && typeof pos.x === 'number' && typeof pos.y === 'number') {
      fab.style.left = `${pos.x}px`;
      fab.style.top = `${pos.y}px`;
      fab.style.right = 'auto';
      fab.style.bottom = 'auto';
    }
  }

  function ensureFab() {
    ensureUiRoot();
    if (shadow.querySelector('.fab')) return;
    const fab = document.createElement('button');
    fab.className = 'fab';
    const icon = document.createElement('span');
    icon.innerHTML = FAB_ICON;
    icon.style.display = 'inline-flex';
    const label = document.createElement('span');
    label.textContent = 'IOC';
    const count = document.createElement('span');
    count.className = 'count';
    count.textContent = '0';
    fab.append(icon, label, count);
    fab.title = 'IOC panel — click to open, drag to reposition';

    chrome.storage.local.get('fabPos', (res) => applyFabPosition(fab, res.fabPos));

    let drag = null;
    fab.addEventListener('pointerdown', (e) => {
      drag = { startX: e.clientX, startY: e.clientY, x: fab.offsetLeft, y: fab.offsetTop, moved: false };
      fab.setPointerCapture(e.pointerId);
    });
    fab.addEventListener('pointermove', (e) => {
      if (!drag) return;
      const dx = e.clientX - drag.startX;
      const dy = e.clientY - drag.startY;
      if (!drag.moved && Math.hypot(dx, dy) < 5) return;
      if (!drag.moved) {
        // first real movement — switch from bottom/right anchoring to left/top
        const rect = fab.getBoundingClientRect();
        drag.x = rect.left;
        drag.y = rect.top;
        drag.moved = true;
        fab.classList.add('dragging');
      }
      const x = Math.min(Math.max(0, drag.x + dx), window.innerWidth - 40);
      const y = Math.min(Math.max(0, drag.y + dy), window.innerHeight - 30);
      applyFabPosition(fab, { x, y });
    });
    fab.addEventListener('pointerup', () => {
      if (drag && drag.moved) {
        const rect = fab.getBoundingClientRect();
        chrome.storage.local.set({ fabPos: { x: Math.round(rect.left), y: Math.round(rect.top) } });
      }
      const wasDrag = drag && drag.moved;
      drag = null;
      fab.classList.remove('dragging');
      fab.dataset.wasDrag = wasDrag ? '1' : '';
      setTimeout(() => { fab.dataset.wasDrag = ''; }, 0);
    });
    fab.addEventListener('click', () => {
      if (fab.dataset.wasDrag) return;
      panelOpen = !panelOpen;
      renderPanel();
    });
    shadow.appendChild(fab);
  }

  // ---------- context-menu / external trigger support ----------

  function makeVirtualAnchor() {
    const a = document.createElement('span');
    a.style.cssText = 'position:fixed;width:2px;height:2px;pointer-events:none;z-index:0;';
    let rect = null;
    try {
      const sel = window.getSelection();
      if (sel && sel.rangeCount) rect = sel.getRangeAt(0).getBoundingClientRect();
    } catch (_) { /* no selection */ }
    const x = rect && (rect.width || rect.height) ? rect.left : window.innerWidth / 2;
    const y = rect && (rect.width || rect.height) ? rect.bottom : window.innerHeight / 3;
    a.style.left = `${x}px`;
    a.style.top = `${y}px`;
    document.body.appendChild(a);
    return a;
  }

  function showToast(text) {
    ensureUiRoot();
    const toast = document.createElement('div');
    toast.className = 'popover';
    toast.style.left = '50%';
    toast.style.top = '24px';
    toast.style.transform = 'translateX(-50%)';
    toast.style.minWidth = '0';
    toast.textContent = text;
    shadow.appendChild(toast);
    setTimeout(() => toast.remove(), 3500);
  }

  // ---------- CMDB asset popover & editor ----------

  function positionNearAnchor(pop, anchor) {
    const rect = anchor.getBoundingClientRect();
    const spaceBelow = window.innerHeight - rect.bottom - 8;
    const spaceAbove = rect.top - 8;
    const flip = spaceBelow < 280 && spaceAbove > spaceBelow;
    pop.style.left = `${Math.max(8, Math.min(rect.left, window.innerWidth - 370))}px`;
    if (flip) {
      pop.style.top = 'auto';
      pop.style.bottom = `${window.innerHeight - rect.top + 6}px`;
      pop.style.maxHeight = `${Math.max(160, spaceAbove - 6)}px`;
    } else {
      pop.style.bottom = 'auto';
      pop.style.top = `${rect.bottom + 6}px`;
      pop.style.maxHeight = `${Math.max(160, spaceBelow - 6)}px`;
    }
  }

  const CMDB_DB_ICON = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M21 12c0 1.66-4 3-9 3s-9-1.34-9-3"/><path d="M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5"/></svg>';

  function openCmdbPopover(anchorEl, entry) {
    ensureUiRoot();
    closePopover();
    const pop = document.createElement('div');
    pop.className = 'popover ioc-ext-ignore cmdb-pop';

    const hero = document.createElement('div');
    hero.className = 'cmdb-hero';
    const tile = document.createElement('span');
    tile.className = 'cmdb-tile';
    tile.innerHTML = CMDB_DB_ICON;
    const names = document.createElement('div');
    names.className = 'cmdb-names';
    const nm = document.createElement('div');
    nm.className = 'cmdb-name';
    nm.textContent = entry.name;
    const val = document.createElement('div');
    val.className = 'cmdb-value';
    val.textContent = `${entry.type} · ${entry.value}`;
    names.append(nm, val);
    const closeBtn = document.createElement('button');
    closeBtn.className = 'pop-close';
    closeBtn.title = 'Close';
    closeBtn.innerHTML = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>';
    closeBtn.addEventListener('click', closePopover);
    hero.append(tile, names, closeBtn);
    pop.appendChild(hero);

    const chips = document.createElement('div');
    chips.className = 'cmdb-chips';
    const catChip = document.createElement('span');
    catChip.className = 'cmdb-chip';
    catChip.textContent = entry.category || 'Other';
    chips.appendChild(catChip);
    if (entry.criticality) {
      const crit = document.createElement('span');
      crit.className = `cmdb-chip crit-${entry.criticality.toLowerCase()}`;
      crit.textContent = entry.criticality;
      chips.appendChild(crit);
    }
    pop.appendChild(chips);

    if (entry.notes) {
      const notes = document.createElement('div');
      notes.className = 'cmdb-notes';
      notes.textContent = entry.notes;
      pop.appendChild(notes);
    }

    const meta = document.createElement('div');
    meta.className = 'cmdb-meta';
    const added = entry.created ? new Date(entry.created).toLocaleDateString() : '?';
    meta.textContent = `CMDB asset · added ${added}`;
    pop.appendChild(meta);

    const actions = document.createElement('div');
    actions.className = 'cmdb-actions';

    const intelBtn = document.createElement('button');
    intelBtn.className = 'cmdb-btn primary';
    intelBtn.textContent = 'Threat intel';
    intelBtn.classList.add('primary');
    if (!BUILTIN_TYPES_LIST.includes(entry.type)) {
      intelBtn.disabled = true;
      intelBtn.title = 'Threat intel is available for IPs, domains, URLs, hashes, CVEs and emails';
      intelBtn.style.opacity = '0.5';
    }
    intelBtn.addEventListener('click', () => openPopover(anchorEl, entry.type, entry.value));

    const copyBtn = document.createElement('button');
    copyBtn.className = 'cmdb-btn';
    copyBtn.textContent = 'Copy';
    copyBtn.title = 'Copy · Alt+click for opposite form';
    copyBtn.addEventListener('click', (ev) => {
      navigator.clipboard.writeText(window.IOCDefang.copyForm(entry.value, entry.type, lastSettings, ev.altKey));
      copyBtn.textContent = 'Copied';
      setTimeout(() => { copyBtn.textContent = 'Copy'; }, 1200);
    });

    const editBtn = document.createElement('button');
    editBtn.className = 'cmdb-btn';
    editBtn.textContent = 'Edit';
    editBtn.addEventListener('click', () => { closePopover(); openCmdbEditor(entry); });

    const removeBtn = document.createElement('button');
    removeBtn.className = 'cmdb-btn danger';
    removeBtn.textContent = 'Remove';
    removeBtn.addEventListener('click', () => {
      sendMsg({ cmd: 'DELETE_CMDB_ENTRY', id: entry.id }, (resp) => {
        if (resp && resp.ok) {
          closePopover();
          showToast('Removed from CMDB — refresh the page to update markings.');
        }
      });
    });

    actions.append(intelBtn, copyBtn, editBtn, removeBtn);
    pop.appendChild(actions);

    shadow.appendChild(pop);
    positionNearAnchor(pop, anchorEl);
    document.addEventListener('click', onDocClickClosePopover, true);
  }

  const CMDB_CATEGORIES = ['Server', 'Workstation', 'Network device', 'Application', 'Service', 'Account', 'Person', 'Location', 'Other'];
  const CMDB_CRITICALITY = ['', 'Low', 'Medium', 'High', 'Critical'];
  const BUILTIN_TYPES_LIST = ['ip', 'domain', 'url', 'hash', 'cve', 'email'];

  function openCmdbEditor(entry) {
    ensureUiRoot();
    closePopover();
    const existing = shadow.querySelector('.cmdb-overlay');
    if (existing) existing.remove();
    const isNew = !entry.id;
    entry = Object.assign({ type: 'custom', value: '', name: '', category: 'Server', criticality: '', notes: '' }, entry);

    const overlay = document.createElement('div');
    overlay.className = 'cmdb-overlay ioc-ext-ignore';
    const modal = document.createElement('div');
    modal.className = 'cmdb-modal';

    const h = document.createElement('h3');
    h.innerHTML = CMDB_DB_ICON;
    const ht = document.createElement('span');
    ht.textContent = isNew ? 'Add to CMDB' : 'Edit CMDB entry';
    h.appendChild(ht);
    modal.appendChild(h);

    const fv = document.createElement('div');
    fv.className = 'f-value';
    fv.textContent = `${entry.type} · ${entry.value}`;
    modal.appendChild(fv);

    const mkField = (label, input) => {
      const l = document.createElement('label');
      l.textContent = label;
      modal.appendChild(l);
      modal.appendChild(input);
      return input;
    };

    const nameInput = document.createElement('input');
    nameInput.type = 'text';
    nameInput.placeholder = 'e.g. Finance file server';
    nameInput.value = entry.name;
    mkField('Asset name', nameInput);

    const row2 = document.createElement('div');
    row2.className = 'row2';
    const catWrap = document.createElement('div');
    const catSel = document.createElement('select');
    for (const c of CMDB_CATEGORIES) {
      const o = document.createElement('option');
      o.value = c; o.textContent = c;
      catSel.appendChild(o);
    }
    catSel.value = entry.category;
    const catLabel = document.createElement('label');
    catLabel.textContent = 'Category';
    catWrap.append(catLabel, catSel);
    const critWrap = document.createElement('div');
    const critSel = document.createElement('select');
    for (const c of CMDB_CRITICALITY) {
      const o = document.createElement('option');
      o.value = c; o.textContent = c || '—';
      critSel.appendChild(o);
    }
    critSel.value = entry.criticality;
    const critLabel = document.createElement('label');
    critLabel.textContent = 'Criticality';
    critWrap.append(critLabel, critSel);
    row2.append(catWrap, critWrap);
    modal.appendChild(row2);

    const notesInput = document.createElement('textarea');
    notesInput.placeholder = 'Owner, location, purpose, IPAM/CMDB references…';
    notesInput.value = entry.notes;
    mkField('Notes', notesInput);

    const err = document.createElement('div');
    err.className = 'cmdb-err';
    modal.appendChild(err);

    const actions = document.createElement('div');
    actions.className = 'm-actions';
    const saveBtn = document.createElement('button');
    saveBtn.className = 'cmdb-btn primary';
    saveBtn.textContent = isNew ? 'Add asset' : 'Save';
    const cancelBtn = document.createElement('button');
    cancelBtn.className = 'cmdb-btn';
    cancelBtn.textContent = 'Cancel';
    actions.append(saveBtn, cancelBtn);
    modal.appendChild(actions);

    const closeEditor = () => overlay.remove();
    cancelBtn.addEventListener('click', closeEditor);
    overlay.addEventListener('click', (e) => { if (e.target === overlay) closeEditor(); });

    saveBtn.addEventListener('click', () => {
      const name = nameInput.value.trim();
      if (!name) {
        err.textContent = 'Give the asset a name.';
        err.style.display = 'block';
        nameInput.focus();
        return;
      }
      saveBtn.disabled = true;
      sendMsg({
        cmd: 'SAVE_CMDB_ENTRY',
        entry: {
          id: entry.id,
          type: entry.type,
          value: entry.value,
          name,
          category: catSel.value,
          criticality: critSel.value,
          notes: notesInput.value.trim()
        }
      }, (resp) => {
        if (resp && resp.ok) {
          closeEditor();
          showToast(`Saved “${name}” to CMDB — underlined green on new page loads.`);
        } else {
          err.textContent = 'Could not save the entry.';
          err.style.display = 'block';
          saveBtn.disabled = false;
        }
      });
    });

    overlay.appendChild(modal);
    shadow.appendChild(overlay);
    nameInput.focus();
  }

  chrome.runtime.onMessage.addListener((msg) => {
    if (msg.cmd === 'SHOW_CMDB_EDITOR') {
      openCmdbEditor({ type: msg.type || 'custom', value: msg.value });
    }
  });

  chrome.runtime.onMessage.addListener((msg) => {
    if (msg.cmd === 'SHOW_IOC_POPOVER') {
      const anchor = makeVirtualAnchor();
      openPopover(anchor, msg.type, msg.value);
      setTimeout(() => anchor.remove(), 0);
    } else if (msg.cmd === 'SHOW_IOC_TOAST') {
      showToast(msg.text || 'No recognizable IOC found in the selected text.');
    }
  });

  // ---------- automatic lookups ----------

  function autoLookupProviders(type) {
    if (defaultProvidersPref === 'none') return [];
    return (PROVIDERS_BY_TYPE[type] || []).filter((p) => {
      const meta = PROVIDER_KEY[p] || {};
      if (!meta.key) return true; // keyless providers always eligible
      if (defaultProvidersPref === 'keyless') return false;
      return !!keysConfigured[meta.key]; // 'configured': only providers with keys present
    });
  }

  // Runs one automatic check per unique IOC using the first eligible provider.
  // CMDB-mapped values are skipped deliberately — internal assets must not be
  // shipped to external APIs without an explicit click.
  function runAutoLookups() {
    if (!autoLookupEnabled) return;
    let started = 0;
    for (const [key, entry] of pageIOCs) {
      if (started >= 15) break; // per-page cap — busy pages shouldn't burn quotas
      if (entry.type === 'cmdb' || entry.type === 'custom') continue;
      const provider = autoLookupProviders(entry.type)[0];
      if (!provider) continue;
      const dedupe = `${provider}:${key}`;
      if (autoCheckedKeys.has(dedupe)) continue;
      autoCheckedKeys.add(dedupe);
      started++;
      sendMsg(
        { cmd: 'CHECK', provider, type: entry.type, value: entry.value, pageUrl: location.href, pageTitle: document.title },
        (resp) => {
          if (resp && resp.ok && resp.result) updateBadgeVerdict(key, resp.result.verdict);
        }
      );
    }
  }

  let autoLookupTimer = null;
  function scheduleAutoLookups() {
    if (!autoLookupEnabled) return;
    clearTimeout(autoLookupTimer);
    autoLookupTimer = setTimeout(runAutoLookups, 1200); // let scan batches settle first
  }

  // ---------- boot ----------

  function teardownFeatures() {
    try { observer.disconnect(); } catch (_) {}
    try { closePopover(); } catch (_) {}
    // remove badges and unwrap cmdb marks — restore the page to its original rendering
    document.querySelectorAll('.ioc-badge').forEach((b) => b.remove());
    document.querySelectorAll('.ioc-cmdb-mark').forEach((mark) => {
      const t = document.createTextNode(mark.textContent);
      processedNodes.add(t);
      mark.replaceWith(t);
    });
    if (uiRoot) { try { uiRoot.remove(); } catch (_) {} uiRoot = null; shadow = null; }
    featuresBooted = false;
  }

  function activateFeatures() {
    if (featuresBooted) return;
    featuresBooted = true;
    if (window.top === window) ensureFab();
    scan(document.body);
    scheduleAutoLookups();
    try { observer.observe(document.body, { childList: true, subtree: true, characterData: true }); } catch (_) {}
  }

  function refreshScanConfig(settings) {
    const wasActive = siteActive;
    siteActive = siteActiveFor(location.hostname, settings);
    if (wasActive === false && siteActive) activateFeatures();
    if (wasActive === true && !siteActive) teardownFeatures();
    customApis = (settings && settings.customApis) || [];
    autoLookupEnabled = !!(settings && settings.autoLookup);
    showCaseLogToast = !!(settings && settings.showCaseLog);
    defaultProvidersPref = (settings && settings.defaultProviders) || 'configured';
    lastSettings = settings || {};
    rebuildScanConfig();
    keysConfigured = (settings && settings.keysConfigured) || keysConfigured;
    currentTheme = (settings && settings.theme) || 'auto';
    if (uiRoot) uiRoot.dataset.theme = currentTheme;
  }

  const settingsReady = new Promise((resolve) => {
    sendMsg({ cmd: 'GET_PUBLIC_SETTINGS' }, (resp) => {
      refreshScanConfig(resp && resp.settings);
      resolve();
    });
  });
  try { chrome.storage.onChanged.addListener((changes, area) => {
    if (!extAlive()) return;
    if (area === 'local' && changes.settings) refreshScanConfig(changes.settings.newValue);
    if (area === 'local' && changes.cmdb) {
      cmdbEntries = changes.cmdb.newValue || [];
      rebuildScanConfig();
    }
  }); } catch (_) { /* dead context: listener never registered */ }

  function boot() {
    // FAB creation is deferred into activateFeatures so inactive sites stay untouched
    // Wait for the user's detector config before the initial scan so disabled
    // types / exceptions are honored from the very first pass.
    Promise.all([settingsReady, cmdbReady]).then(() => {
      if (siteActive) activateFeatures();
    });
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') closePopover();
    });
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', boot);
  } else {
    boot();
  }
})();
