importScripts('lib/detectors.js', 'lib/defang.js');

/**
 * IOC Lookup — background.js (MV3 service worker)
 * Owns all outbound API calls (keeps keys out of page context, dodges CORS
 * issues content scripts would hit), rate-limits per provider, caches
 * results, enforces the allowlist, and maintains the local "data bucket"
 * (case log) in chrome.storage.local.
 */

const CACHE_TTL_MS = {
  ip: 30 * 60 * 1000,
  domain: 30 * 60 * 1000,
  url: 30 * 60 * 1000,
  hash: 24 * 60 * 60 * 1000, // hashes don't change meaning over time
  cve: 24 * 60 * 60 * 1000,
  email: 6 * 60 * 60 * 1000
};

const MIN_INTERVAL_MS = {
  virustotal: 15500, // public API: 4 req/min
  abuseipdb: 1200,   // generous free tier, just be polite
  ipinfo: 1000,
  rdap: 1500,
  internetdb: 1000,
  greynoise: 3000,
  otx: 1000,
  threatfox: 1000,
  urlhaus: 1000,
  malwarebazaar: 1000,
  urlscan: 2000,
  crtsh: 2000,
  nvd: 6100, // public tier is 5 requests per rolling 30 seconds
  shodan: 1000
};

const MAX_LOG_ENTRIES = 2000;

// --- simple sequential queue per provider so we never burst past limits ---
const providerQueues = {};
function queued(provider, fn) {
  const prev = providerQueues[provider] || Promise.resolve(0);
  const next = prev.then(async (lastCallAt) => {
    const wait = Math.max(0, (lastCallAt + (MIN_INTERVAL_MS[provider] || 0)) - Date.now());
    if (wait > 0) await new Promise((r) => setTimeout(r, wait));
    try {
      return { result: await fn(), at: Date.now() };
    } catch (err) {
      return { error: err, at: Date.now() };
    }
  });
  providerQueues[provider] = next.then((r) => r.at);
  return next.then((r) => {
    if (r.error) throw r.error;
    return r.result;
  });
}

// --- storage helpers ---
function getLocal(keys) {
  return new Promise((resolve) => chrome.storage.local.get(keys, resolve));
}
function setLocal(obj) {
  return new Promise((resolve) => chrome.storage.local.set(obj, resolve));
}

async function getSettings() {
  const { settings } = await getLocal('settings');
  const defaults = {
    apiKeys: {
      virustotal: '',
      abuseipdb: '',
      ipinfo: '',
      abusech: '',
      greynoise: '',
      otx: '',
      urlscan: '',
      nvd: '',
      shodan: ''
    },
    allowlist: [],
    theme: 'auto',
    defangDefault: true,
    defangTypes: { ip: true, domain: true, url: true, email: true },
    siteMode: 'everywhere',
    sitePatterns: [],
    detectors: { ip: true, domain: true, url: true, hash: true, cve: true, email: true, eventid: true },
    customPatterns: [],
    // Seed FP filter for log-schema dotted field paths (agent.id, host.ip…) — users can delete.
    exceptions: ['^(?:agent|winlog|event|ecs|host|log|process|file|dns|url|user|source|destination|rule|data|network|observer|vulnerability)\\.[a-z]']
  };
  return Object.assign({}, defaults, settings || {}, {
    apiKeys: Object.assign({}, defaults.apiKeys, (settings && settings.apiKeys) || {})
  });
}

async function saveSettings(settings) {
  await setLocal({ settings });
  return settings;
}

function isAllowlisted(value, allowlist) {
  const v = value.toLowerCase();
  return (allowlist || []).some((entry) => {
    const e = entry.trim().toLowerCase();
    if (!e) return false;
    return v === e || v.endsWith('.' + e);
  });
}

async function cacheGet(cacheKey, type) {
  const { iocCache } = await getLocal('iocCache');
  const entry = iocCache && iocCache[cacheKey];
  if (!entry) return null;
  const ttl = CACHE_TTL_MS[type] || CACHE_TTL_MS.ip;
  if (Date.now() - entry.timestamp > ttl) return null;
  return entry.result;
}

async function cacheSet(cacheKey, result) {
  const { iocCache } = await getLocal('iocCache');
  const next = iocCache || {};
  next[cacheKey] = { result, timestamp: Date.now() };
  // keep cache from growing unbounded
  const keys = Object.keys(next);
  if (keys.length > 5000) {
    keys
      .sort((a, b) => next[a].timestamp - next[b].timestamp)
      .slice(0, keys.length - 5000)
      .forEach((k) => delete next[k]);
  }
  await setLocal({ iocCache: next });
}

async function appendLog(entry) {
  const { iocLog } = await getLocal('iocLog');
  const log = iocLog || [];
  log.push(entry);
  if (log.length > MAX_LOG_ENTRIES) log.splice(0, log.length - MAX_LOG_ENTRIES);
  await setLocal({ iocLog: log });
  return entry;
}


// --- lightweight key validation for the Options page ---
// Each probe uses the cheapest possible request and distinguishes auth failure
// from a working key. Where a provider has no true validation endpoint, a
// minimal real request is used and reachability is treated as success.
async function testProviderKey(provider, apiKey) {
  if (!apiKey) return { status: 'missing', message: 'No key entered' };
  const probe = async (url, init, okTest) => {
    try {
      const res = await fetch(url, init);
      if (res.status === 401 || res.status === 403) return { status: 'invalid', message: `Key rejected (HTTP ${res.status})` };
      if (okTest) {
        const verdict = await okTest(res);
        if (verdict) return verdict;
      }
      if (res.ok || res.status === 404) return { status: 'valid', message: `Key accepted (HTTP ${res.status})` };
      return { status: 'error', message: `Unexpected response (HTTP ${res.status})` };
    } catch (err) {
      return { status: 'error', message: `Network error: ${err.message}` };
    }
  };

  switch (provider) {
    case 'virustotal':
      return probe('https://www.virustotal.com/api/v3/ip_addresses/1.1.1.1', { headers: { 'x-apikey': apiKey } });
    case 'abuseipdb':
      return probe('https://api.abuseipdb.com/api/v2/check?ipAddress=1.1.1.1&maxAgeInDays=1', { headers: { Key: apiKey, Accept: 'application/json' } });
    case 'ipinfo':
      return probe(`https://ipinfo.io/1.1.1.1?token=${encodeURIComponent(apiKey)}`);
    case 'abusech':
      return probe('https://threatfox-api.abuse.ch/api/v1/', {
        method: 'POST', headers: { 'Auth-Key': apiKey, 'Content-Type': 'application/json' },
        body: JSON.stringify({ query: 'search_ioc', search_term: '1.1.1.1', exact: true })
      }, async (res) => {
        if (!res.ok) return { status: 'error', message: `Unexpected response (HTTP ${res.status})` };
        const j = await res.json().catch(() => null);
        if (j && (j.query_status === 'no_result' || j.query_status === 'ok')) return { status: 'valid', message: 'Key accepted' };
        return null;
      });
    case 'greynoise':
      // The Community endpoint serves limited lookups even without a key, so a
      // successful lookup cannot confirm the key. Only an explicit rejection is definitive.
      return probe(`https://api.greynoise.io/v3/community/1.1.1.1`, { headers: { key: apiKey } }, async (res) => {
        if (res.ok || res.status === 404) return { status: 'indeterminate', message: 'Community lookups also work keyless — key validity cannot be confirmed, but it was not rejected' };
        return null;
      });
    case 'otx':
      return probe('https://otx.alienvault.com/api/v1/user/me', { headers: { 'X-OTX-API-KEY': apiKey } });
    case 'urlscan':
      return probe('https://urlscan.io/api/v1/search/?q=ip%3A1.1.1.1&size=1', { headers: { 'API-Key': apiKey } });
    case 'nvd':
      return probe('https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2021-44228', { headers: { apiKey } });
    case 'shodan':
      return probe(`https://api.shodan.io/api-info?key=${encodeURIComponent(apiKey)}`);
    default:
      return { status: 'error', message: `Unknown provider "${provider}"` };
  }
}

// --- provider calls ---
async function callAbuseIPDB(ip, apiKey) {
  if (!apiKey) throw new Error('No AbuseIPDB API key configured. Add one in extension Options.');
  const res = await fetch(
    `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(ip)}&maxAgeInDays=90`,
    { headers: { Key: apiKey, Accept: 'application/json' } }
  );
  if (res.status === 401 || res.status === 403) throw new Error('AbuseIPDB rejected the API key (check it in Options).');
  if (res.status === 429) throw new Error('AbuseIPDB rate limit hit — wait a bit and try again.');
  if (!res.ok) throw new Error(`AbuseIPDB error (${res.status})`);
  const json = await res.json();
  const d = json.data || {};
  const score = d.abuseConfidenceScore ?? 0;
  let verdict = 'unknown';
  if (d.totalReports === 0) verdict = 'clean';
  else if (score >= 75) verdict = 'malicious';
  else if (score >= 25) verdict = 'suspicious';
  else verdict = 'clean';
  return {
    provider: 'abuseipdb',
    verdict,
    score,
    summary: `${score}% abuse confidence · ${d.totalReports ?? 0} reports · ${d.countryCode ?? '??'}`,
    details: {
      isp: d.isp, usageType: d.usageType, domain: d.domain,
      totalReports: d.totalReports, lastReportedAt: d.lastReportedAt,
      countryCode: d.countryCode
    },
    link: `https://www.abuseipdb.com/check/${encodeURIComponent(ip)}`
  };
}

function vtVerdictFromStats(stats) {
  if (!stats) return { verdict: 'unknown', score: null };
  const malicious = stats.malicious || 0;
  const suspicious = stats.suspicious || 0;
  let verdict = 'clean';
  if (malicious >= 3) verdict = 'malicious';
  else if (malicious > 0 || suspicious > 0) verdict = 'suspicious';
  return { verdict, score: malicious };
}

async function vtFetch(url, apiKey) {
  const res = await fetch(url, { headers: { 'x-apikey': apiKey } });
  return res;
}

async function callVirusTotal(type, value, apiKey) {
  if (!apiKey) throw new Error('No VirusTotal API key configured. Add one in extension Options.');
  let endpoint, link;

  if (type === 'ip') {
    endpoint = `https://www.virustotal.com/api/v3/ip_addresses/${encodeURIComponent(value)}`;
    link = `https://www.virustotal.com/gui/ip-address/${encodeURIComponent(value)}`;
  } else if (type === 'domain') {
    endpoint = `https://www.virustotal.com/api/v3/domains/${encodeURIComponent(value)}`;
    link = `https://www.virustotal.com/gui/domain/${encodeURIComponent(value)}`;
  } else if (type === 'hash') {
    endpoint = `https://www.virustotal.com/api/v3/files/${encodeURIComponent(value)}`;
    link = `https://www.virustotal.com/gui/file/${encodeURIComponent(value)}`;
  } else if (type === 'url') {
    const id = btoa(value).replace(/=+$/, '').replace(/\+/g, '-').replace(/\//g, '_');
    endpoint = `https://www.virustotal.com/api/v3/urls/${id}`;
    link = `https://www.virustotal.com/gui/url/${id}`;
  } else {
    throw new Error(`VirusTotal does not support IOC type "${type}" in this extension.`);
  }

  let res = await vtFetch(endpoint, apiKey);

  if (res.status === 404 && type === 'url') {
    // Not seen before — submit it for analysis.
    const submit = await fetch('https://www.virustotal.com/api/v3/urls', {
      method: 'POST',
      headers: { 'x-apikey': apiKey, 'Content-Type': 'application/x-www-form-urlencoded' },
      body: `url=${encodeURIComponent(value)}`
    });
    if (!submit.ok) throw new Error(`VirusTotal submit error (${submit.status})`);
    return {
      provider: 'virustotal',
      verdict: 'pending',
      score: null,
      summary: 'Submitted to VirusTotal for first-time analysis — check again shortly.',
      details: {},
      link
    };
  }

  if (res.status === 404) {
    return {
      provider: 'virustotal',
      verdict: 'unknown',
      score: null,
      summary: 'No data on file for this IOC yet — VirusTotal has not seen it before.',
      details: {},
      link
    };
  }
  if (res.status === 401 || res.status === 403) {
    throw new Error('VirusTotal rejected the API key (check it in Options).');
  }
  if (res.status === 429) {
    throw new Error('VirusTotal rate limit hit — wait a bit and try again.');
  }
  if (!res.ok) throw new Error(`VirusTotal error (${res.status})`);
  const json = await res.json();
  const stats = json.data && json.data.attributes && json.data.attributes.last_analysis_stats;
  const { verdict, score } = vtVerdictFromStats(stats);
  return {
    provider: 'virustotal',
    verdict,
    score,
    summary: stats
      ? `${stats.malicious || 0} malicious / ${stats.suspicious || 0} suspicious / ${stats.harmless || 0} harmless (of ${
          (stats.malicious || 0) + (stats.suspicious || 0) + (stats.harmless || 0) + (stats.undetected || 0)
        } engines)`
      : 'No analysis stats available yet.',
    details: { stats, reputation: json.data?.attributes?.reputation },
    link
  };
}

async function callIpinfo(ip, token) {
  const url = `https://ipinfo.io/${encodeURIComponent(ip)}/json${token ? `?token=${encodeURIComponent(token)}` : ''}`;
  const res = await fetch(url);
  if (!res.ok) throw new Error(`ipinfo error (${res.status})`);
  const d = await res.json();
  return {
    provider: 'ipinfo',
    verdict: 'info',
    score: null,
    summary: `${d.city || '?'}, ${d.region || '?'}, ${d.country || '?'} · ${d.org || 'unknown org'}`,
    details: { city: d.city, region: d.region, country: d.country, org: d.org, hostname: d.hostname, loc: d.loc },
    link: `https://ipinfo.io/${encodeURIComponent(ip)}`
  };
}

function joinParts(parts) {
  return parts.filter((p) => p !== null && p !== undefined && String(p).trim() !== '').join(' · ');
}

function shortList(values, max = 4) {
  const unique = [...new Set((values || []).filter(Boolean).map(String))];
  if (!unique.length) return 'none';
  const shown = unique.slice(0, max).join(', ');
  return unique.length > max ? `${shown} +${unique.length - max} more` : shown;
}

function clip(text, max = 150) {
  const s = String(text || '').replace(/\s+/g, ' ').trim();
  return s.length > max ? `${s.slice(0, max - 1)}…` : s;
}

function formBody(fields) {
  return new URLSearchParams(fields).toString();
}

function requireKey(key, providerLabel) {
  if (!key) throw new Error(`No ${providerLabel} API key configured. Add one in extension Options.`);
}

async function fetchJsonOrThrow(res, label) {
  if (res.status === 401 || res.status === 403) throw new Error(`${label} rejected the API key or this API plan does not permit the lookup.`);
  if (res.status === 429) throw new Error(`${label} rate limit hit — wait a bit and try again.`);
  if (!res.ok) throw new Error(`${label} error (${res.status})`);
  return res.json();
}

// --- RDAP (modern WHOIS) ---
const MULTIPART_TLDS = new Set([
  'co.za', 'ac.za', 'gov.za', 'org.za', 'co.uk', 'org.uk', 'gov.uk', 'ac.uk',
  'com.au', 'edu.au', 'net.au', 'org.au', 'co.nz', 'org.nz', 'com.br', 'com.mx',
  'co.jp', 'or.jp', 'com.sg', 'com.hk', 'co.in', 'com.cn', 'com.tw'
]);

function rdapDomainCandidates(value) {
  const parts = value.toLowerCase().split('.').filter(Boolean);
  if (parts.length <= 2) return [parts.join('.')];
  const tld2 = parts.slice(-2).join('.');
  const minimum = MULTIPART_TLDS.has(tld2) ? 3 : 2;
  const candidates = [];
  for (let start = parts.length - minimum; start >= 0; start--) {
    candidates.push(parts.slice(start).join('.'));
  }
  return candidates;
}

function rdapEntityName(entity) {
  const cards = entity && entity.vcardArray && entity.vcardArray[1];
  if (!Array.isArray(cards)) return null;
  const fn = cards.find((row) => Array.isArray(row) && row[0] === 'fn');
  return fn && fn[3] ? String(fn[3]) : null;
}

function rdapEntities(data, role) {
  return (data.entities || [])
    .filter((entity) => !role || (entity.roles || []).includes(role))
    .map(rdapEntityName)
    .filter(Boolean);
}

function rdapEvent(data, names) {
  const event = (data.events || []).find((e) => names.includes(String(e.eventAction || '').toLowerCase()));
  return event && event.eventDate ? String(event.eventDate).slice(0, 10) : null;
}

async function callRdap(type, value) {
  if (type !== 'ip' && type !== 'domain') throw new Error('RDAP supports only IP and domain lookups.');
  const kind = type === 'ip' ? 'ip' : 'domain';
  const candidates = type === 'domain' ? rdapDomainCandidates(value) : [value];

  for (const candidate of candidates) {
    const endpoint = `https://rdap.org/${kind}/${encodeURIComponent(candidate)}`;
    const res = await fetch(endpoint);
    if (res.status === 404) continue;
    const d = await fetchJsonOrThrow(res, 'RDAP');
    const entities = rdapEntities(d);
    const registrar = rdapEntities(d, 'registrar')[0];
    const created = rdapEvent(d, ['registration', 'registered']);
    const changed = rdapEvent(d, ['last changed', 'last update', 'last updated']);
    const expires = rdapEvent(d, ['expiration', 'expire']);
    const nameservers = (d.nameservers || []).map((ns) => ns.ldhName || ns.unicodeName).filter(Boolean);
    const range = joinParts([d.startAddress && d.endAddress ? `${d.startAddress}–${d.endAddress}` : null, d.country]);

    return {
      provider: 'rdap',
      verdict: 'info',
      score: null,
      summary: type === 'domain'
        ? joinParts([d.ldhName || candidate, registrar && `registrar: ${registrar}`, created && `created: ${created}`, expires && `expires: ${expires}`]) || 'RDAP registration record found.'
        : joinParts([d.name || d.handle || candidate, range, entities[0] || null]) || 'RDAP network registration record found.',
      details: {
        queried: value, matched: candidate, handle: d.handle, name: d.name, country: d.country,
        entities, registrar, created, changed, expires,
        status: d.status || [], nameservers: nameservers.slice(0, 10),
        startAddress: d.startAddress, endAddress: d.endAddress, type: d.type
      },
      link: endpoint
    };
  }
  return {
    provider: 'rdap',
    verdict: 'unknown',
    score: null,
    summary: 'No RDAP registration record found for this value.',
    details: { queried: value },
    link: `https://rdap.org/${kind}/${encodeURIComponent(value)}`
  };
}

// --- keyless / community network context ---
async function callInternetDB(ip) {
  const endpoint = `https://internetdb.shodan.io/${encodeURIComponent(ip)}`;
  const res = await fetch(endpoint);
  if (res.status === 404) {
    return {
      provider: 'internetdb',
      verdict: 'unknown',
      score: null,
      summary: 'No InternetDB data — Shodan has no recent indexed exposure for this IP.',
      details: {},
      link: endpoint
    };
  }
  const d = await fetchJsonOrThrow(res, 'Shodan InternetDB');
  const vulns = d.vulns || [];
  return {
    provider: 'internetdb',
    verdict: vulns.length ? 'suspicious' : 'info',
    score: vulns.length,
    summary: joinParts([
      `${(d.ports || []).length} open ports`,
      vulns.length ? `${vulns.length} linked CVEs` : 'no linked CVEs',
      d.hostnames && d.hostnames.length ? `hostnames: ${shortList(d.hostnames, 2)}` : null,
      d.tags && d.tags.length ? `tags: ${shortList(d.tags, 3)}` : null
    ]),
    details: { ports: d.ports || [], cpes: d.cpes || [], hostnames: d.hostnames || [], tags: d.tags || [], vulns },
    link: endpoint
  };
}

async function callGreyNoise(ip, apiKey) {
  const endpoint = `https://api.greynoise.io/v3/community/${encodeURIComponent(ip)}`;
  const headers = apiKey ? { key: apiKey } : {};
  const res = await fetch(endpoint, { headers });
  if (res.status === 404) {
    return {
      provider: 'greynoise',
      verdict: 'unknown',
      score: null,
      summary: 'Not observed by GreyNoise in the last 90 days.',
      details: {},
      link: `https://viz.greynoise.io/ip/${encodeURIComponent(ip)}`
    };
  }
  const d = await fetchJsonOrThrow(res, 'GreyNoise');
  const classification = d.classification || 'unknown';
  let verdict = 'unknown';
  if (classification === 'malicious') verdict = 'malicious';
  else if (d.riot || classification === 'benign') verdict = 'clean';
  else if (!d.noise) verdict = 'info';
  return {
    provider: 'greynoise',
    verdict,
    score: null,
    summary: joinParts([
      classification,
      `noise: ${d.noise ? 'yes' : 'no'}`,
      `RIOT: ${d.riot ? 'yes' : 'no'}`,
      d.name && d.name !== 'unknown' ? d.name : null,
      d.last_seen ? `last seen: ${d.last_seen}` : null
    ]),
    details: { noise: d.noise, riot: d.riot, classification, name: d.name, lastSeen: d.last_seen, message: d.message },
    link: d.link || `https://viz.greynoise.io/ip/${encodeURIComponent(ip)}`
  };
}

async function callShodan(ip, apiKey) {
  requireKey(apiKey, 'Shodan');
  const endpoint = `https://api.shodan.io/shodan/host/${encodeURIComponent(ip)}?minify=true&key=${encodeURIComponent(apiKey)}`;
  const res = await fetch(endpoint);
  if (res.status === 404) {
    return {
      provider: 'shodan',
      verdict: 'unknown',
      score: null,
      summary: 'No Shodan host record found for this IP.',
      details: {},
      link: `https://www.shodan.io/host/${encodeURIComponent(ip)}`
    };
  }
  const d = await fetchJsonOrThrow(res, 'Shodan');
  const ports = d.ports || [];
  const vulns = Array.isArray(d.vulns) ? d.vulns : Object.keys(d.vulns || {});
  return {
    provider: 'shodan',
    verdict: vulns.length ? 'suspicious' : 'info',
    score: vulns.length,
    summary: joinParts([
      d.org || d.isp || null,
      `${ports.length} open ports`,
      vulns.length ? `${vulns.length} CVEs` : 'no CVEs listed',
      d.hostnames && d.hostnames.length ? `hostnames: ${shortList(d.hostnames, 2)}` : null
    ]),
    details: { org: d.org, isp: d.isp, asn: d.asn, ports, hostnames: d.hostnames || [], vulns, tags: d.tags || [], lastUpdate: d.last_update },
    link: `https://www.shodan.io/host/${encodeURIComponent(ip)}`
  };
}

// --- community threat intelligence ---
function abuseChHeaders(apiKey) {
  requireKey(apiKey, 'abuse.ch');
  return { 'Auth-Key': apiKey };
}

async function callThreatFox(type, value, apiKey) {
  requireKey(apiKey, 'abuse.ch');
  if (type === 'hash' && value.length === 40) {
    throw new Error('ThreatFox hash lookup supports MD5 and SHA256; use MalwareBazaar, OTX or VirusTotal for SHA1.');
  }
  const payload = type === 'hash'
    ? { query: 'search_hash', hash: value }
    : { query: 'search_ioc', search_term: value, exact_match: true };
  const res = await fetch('https://threatfox-api.abuse.ch/api/v1/', {
    method: 'POST',
    headers: abuseChHeaders(apiKey),
    body: JSON.stringify(payload)
  });
  const json = await fetchJsonOrThrow(res, 'ThreatFox');
  let rows = Array.isArray(json.data) ? json.data : [];
  if (type === 'ip') rows = rows.filter((row) => row.ioc === value || String(row.ioc || '').startsWith(`${value}:`));

  if (!rows.length || json.query_status === 'no_results') {
    return {
      provider: 'threatfox',
      verdict: 'unknown',
      score: null,
      summary: 'No active ThreatFox IOC record (records older than six months are expired from the API).',
      details: { queryStatus: json.query_status },
      link: 'https://threatfox.abuse.ch/browse/'
    };
  }

  const confidence = Math.max(...rows.map((row) => Number(row.confidence_level) || 0));
  const malware = rows.map((row) => row.malware_printable || row.malware).filter(Boolean);
  return {
    provider: 'threatfox',
    verdict: 'malicious',
    score: confidence,
    summary: joinParts([
      `${rows.length} active IOC record${rows.length === 1 ? '' : 's'}`,
      `confidence: ${confidence}%`,
      malware.length ? `malware: ${shortList(malware, 3)}` : null,
      rows[0].threat_type_desc || rows[0].threat_type || null
    ]),
    details: {
      count: rows.length,
      confidence,
      malware,
      threatTypes: rows.map((row) => row.threat_type).filter(Boolean),
      tags: [...new Set(rows.flatMap((row) => row.tags || []))].slice(0, 20),
      firstSeen: rows[0].first_seen,
      reference: rows[0].reference
    },
    link: rows[0].id ? `https://threatfox.abuse.ch/ioc/${rows[0].id}/` : 'https://threatfox.abuse.ch/browse/'
  };
}

async function callUrlhaus(type, value, apiKey) {
  requireKey(apiKey, 'abuse.ch');
  let endpoint;
  let fields;
  if (type === 'url') {
    endpoint = 'https://urlhaus-api.abuse.ch/v1/url/';
    fields = { url: value };
  } else if (type === 'ip' || type === 'domain') {
    endpoint = 'https://urlhaus-api.abuse.ch/v1/host/';
    fields = { host: value };
  } else if (type === 'hash') {
    endpoint = 'https://urlhaus-api.abuse.ch/v1/payload/';
    if (value.length === 32) fields = { md5_hash: value };
    else if (value.length === 64) fields = { sha256_hash: value };
    else throw new Error('URLhaus payload lookup supports MD5 and SHA256 hashes; use ThreatFox or VirusTotal for SHA1.');
  } else {
    throw new Error('URLhaus supports IP, domain, URL, MD5 and SHA256 lookups.');
  }

  const res = await fetch(endpoint, {
    method: 'POST',
    headers: Object.assign({ 'Content-Type': 'application/x-www-form-urlencoded' }, abuseChHeaders(apiKey)),
    body: formBody(fields)
  });
  const json = await fetchJsonOrThrow(res, 'URLhaus');
  if (!json || json.query_status === 'no_results') {
    return {
      provider: 'urlhaus',
      verdict: 'unknown',
      score: null,
      summary: 'No URLhaus record found.',
      details: { queryStatus: json && json.query_status },
      link: 'https://urlhaus.abuse.ch/browse/'
    };
  }

  if (type === 'url') {
    const tags = json.tags || [];
    return {
      provider: 'urlhaus',
      verdict: 'malicious',
      score: null,
      summary: joinParts([
        `${json.url_status || 'unknown-status'} malware-download URL`,
        json.threat || null,
        tags.length ? `tags: ${shortList(tags, 4)}` : null,
        json.date_added ? `added: ${String(json.date_added).slice(0, 10)}` : null
      ]),
      details: {
        status: json.url_status, host: json.host, threat: json.threat, blacklists: json.blacklists,
        tags, payloads: (json.payloads || []).slice(0, 5).map((p) => ({
          filename: p.filename, fileType: p.file_type || p.magika, signature: p.signature,
          sha256: p.response_sha256, firstSeen: p.firstseen, virustotal: p.virustotal
        }))
      },
      link: json.urlhaus_reference || 'https://urlhaus.abuse.ch/browse/'
    };
  }

  if (type === 'hash') {
    return {
      provider: 'urlhaus',
      verdict: 'malicious',
      score: null,
      summary: joinParts([
        'payload seen at URLhaus',
        json.signature || json.file_type || json.magika || null,
        json.firstseen ? `first seen: ${json.firstseen}` : null,
        json.virustotal && json.virustotal.result ? `VT: ${json.virustotal.result}` : null
      ]),
      details: json,
      link: json.urlhaus_download || 'https://urlhaus.abuse.ch/browse/'
    };
  }

  const urls = json.urls || [];
  const online = urls.filter((u) => u.url_status === 'online').length;
  const tags = [...new Set(urls.flatMap((u) => u.tags || []))];
  return {
    provider: 'urlhaus',
    verdict: urls.length ? 'suspicious' : 'unknown',
    score: urls.length,
    summary: urls.length
      ? joinParts([`${urls.length} malware URL record${urls.length === 1 ? '' : 's'}`, `${online} online`, tags.length ? `tags: ${shortList(tags, 4)}` : null])
      : 'No URLhaus record found.',
    details: {
      count: urls.length, online,
      urls: urls.slice(0, 10).map((u) => ({ url: u.url, status: u.url_status, dateAdded: u.date_added, threat: u.threat, tags: u.tags || [] }))
    },
    link: json.urlhaus_reference || `https://urlhaus.abuse.ch/browse.php?search=${encodeURIComponent(value)}`
  };
}

async function callMalwareBazaar(value, apiKey) {
  requireKey(apiKey, 'abuse.ch');
  const res = await fetch('https://mb-api.abuse.ch/api/v1/', {
    method: 'POST',
    headers: Object.assign({ 'Content-Type': 'application/x-www-form-urlencoded' }, abuseChHeaders(apiKey)),
    body: formBody({ query: 'get_info', hash: value })
  });
  const json = await fetchJsonOrThrow(res, 'MalwareBazaar');
  const row = Array.isArray(json.data) ? json.data[0] : null;
  if (!row || json.query_status === 'hash_not_found') {
    return {
      provider: 'malwarebazaar',
      verdict: 'unknown',
      score: null,
      summary: 'No malware sample with this hash is known to MalwareBazaar.',
      details: { queryStatus: json.query_status },
      link: 'https://bazaar.abuse.ch/browse/'
    };
  }
  return {
    provider: 'malwarebazaar',
    verdict: 'malicious',
    score: null,
    summary: joinParts([
      row.signature || 'known malware sample',
      row.file_type || null,
      row.first_seen ? `first seen: ${String(row.first_seen).slice(0, 10)}` : null,
      row.origin_country ? `origin: ${row.origin_country}` : null
    ]),
    details: {
      signature: row.signature, fileType: row.file_type, fileSize: row.file_size,
      firstSeen: row.first_seen, lastSeen: row.last_seen, originCountry: row.origin_country,
      imphash: row.imphash, tlsh: row.tlsh, ssdeep: row.ssdeep, tags: row.tags || [],
      deliveryMethod: row.delivery_method, intelligence: row.intelligence || null
    },
    link: row.sha256_hash ? `https://bazaar.abuse.ch/sample/${row.sha256_hash}/` : 'https://bazaar.abuse.ch/browse/'
  };
}

function otxIndicatorType(type, value) {
  if (type === 'ip') return value.includes(':') ? 'IPv6' : 'IPv4';
  if (type === 'domain') return 'domain';
  if (type === 'url') return 'url';
  if (type === 'email') return 'email';
  if (type === 'hash') {
    if (value.length === 32) return 'FileHash-MD5';
    if (value.length === 40) return 'FileHash-SHA1';
    if (value.length === 64) return 'FileHash-SHA256';
  }
  throw new Error(`OTX does not support IOC type "${type}" in this extension.`);
}

async function callOtx(type, value, apiKey) {
  requireKey(apiKey, 'AlienVault OTX');
  const indicatorType = otxIndicatorType(type, value);
  const endpoint = `https://otx.alienvault.com/api/v1/indicators/${encodeURIComponent(indicatorType)}/${encodeURIComponent(value)}/general`;
  const res = await fetch(endpoint, { headers: { 'X-OTX-API-KEY': apiKey } });
  if (res.status === 404) {
    return {
      provider: 'otx',
      verdict: 'unknown',
      score: null,
      summary: 'No OTX pulse information found for this indicator.',
      details: {},
      link: 'https://otx.alienvault.com/'
    };
  }
  const d = await fetchJsonOrThrow(res, 'AlienVault OTX');
  const pulses = (d.pulse_info && d.pulse_info.pulses) || [];
  const pulseCount = (d.pulse_info && d.pulse_info.count) ?? pulses.length;
  const pulseNames = pulses.map((p) => p.name).filter(Boolean);
  const tags = [...new Set(pulses.flatMap((p) => p.tags || []))];
  const malware = [...new Set(pulses.flatMap((p) => (p.malware_families || []).map((m) => m.display_name || m.name || m)))].filter(Boolean);
  return {
    provider: 'otx',
    verdict: pulseCount ? 'suspicious' : 'unknown',
    score: pulseCount,
    summary: pulseCount
      ? joinParts([`${pulseCount} OTX pulse${pulseCount === 1 ? '' : 's'}`, malware.length ? `malware: ${shortList(malware, 3)}` : null, tags.length ? `tags: ${shortList(tags, 4)}` : null])
      : 'No OTX pulses reference this indicator.',
    details: { pulseCount, pulseNames: pulseNames.slice(0, 10), tags: tags.slice(0, 20), malware, indicatorType },
    link: `https://otx.alienvault.com/indicator/${type === 'hash' ? 'file' : type}/${encodeURIComponent(value)}`
  };
}

// --- URL / certificate / vulnerability enrichment ---
function escapeUrlscanString(value) {
  return String(value).replace(/\\/g, '\\\\').replace(/"/g, '\\"');
}

async function callUrlscan(type, value, apiKey) {
  if (!['ip', 'domain', 'url'].includes(type)) throw new Error('urlscan supports only IP, domain and URL lookups.');
  const escaped = escapeUrlscanString(value);
  const query = type === 'url' ? `page.url:"${escaped}"` : type === 'ip' ? `ip:"${escaped}"` : `domain:"${escaped}"`;
  const endpoint = `https://urlscan.io/api/v1/search/?q=${encodeURIComponent(query)}&size=5`;
  const headers = apiKey ? { 'API-Key': apiKey } : {};
  const res = await fetch(endpoint, { headers });
  const json = await fetchJsonOrThrow(res, 'urlscan.io');
  const results = json.results || [];
  const malicious = results.filter((r) => r.verdicts && r.verdicts.overall && r.verdicts.overall.malicious).length;
  const total = json.total ?? results.length;
  const first = results[0] || {};
  return {
    provider: 'urlscan',
    verdict: malicious ? 'malicious' : total ? 'info' : 'unknown',
    score: total,
    summary: total
      ? joinParts([`${total} archived scan${total === 1 ? '' : 's'}`, malicious ? `${malicious} malicious` : 'none of the latest results are flagged malicious', first.task && first.task.time ? `latest: ${String(first.task.time).slice(0, 10)}` : null])
      : 'No archived urlscan.io scans found.',
    details: {
      total, malicious,
      searchOnly: true,
      note: 'Historical search only — this action does not submit the URL for a new scan.',
      results: results.slice(0, 5).map((r) => ({
        url: r.page && r.page.url, domain: r.page && r.page.domain, ip: r.page && r.page.ip,
        time: r.task && r.task.time, malicious: !!(r.verdicts && r.verdicts.overall && r.verdicts.overall.malicious),
        report: r.result || (r.task && r.task.reportURL)
      }))
    },
    link: first.result || (first.task && first.task.reportURL) || `https://urlscan.io/search/#${encodeURIComponent(query)}`
  };
}

async function callCrtsh(domain) {
  const endpoint = `https://crt.sh/?q=${encodeURIComponent(domain)}&output=json`;
  const res = await fetch(endpoint);
  const json = await fetchJsonOrThrow(res, 'crt.sh');
  const rows = Array.isArray(json) ? json : [json];
  const names = [...new Set(rows.flatMap((row) => String(row.name_value || '').split('\n')).map((s) => s.trim().toLowerCase()).filter(Boolean))];
  const issuers = [...new Set(rows.map((row) => row.issuer_name).filter(Boolean))];
  return {
    provider: 'crtsh',
    verdict: 'info',
    score: rows.length,
    summary: joinParts([
      `${rows.length} certificate entr${rows.length === 1 ? 'y' : 'ies'}`,
      `${names.length} unique names`,
      names.length ? `names: ${shortList(names, 3)}` : null
    ]),
    details: {
      count: rows.length,
      uniqueNames: names.slice(0, 100),
      issuers: issuers.slice(0, 10),
      latest: rows[0] || null
    },
    link: `https://crt.sh/?q=${encodeURIComponent(domain)}`
  };
}

function nvdMetric(cve) {
  const metrics = cve.metrics || {};
  const keys = ['cvssMetricV40', 'cvssMetricV31', 'cvssMetricV30', 'cvssMetricV2'];
  for (const key of keys) {
    if (Array.isArray(metrics[key]) && metrics[key].length) return metrics[key][0];
  }
  return null;
}

async function callNvd(cveId, apiKey) {
  const normalized = cveId.toUpperCase();
  const endpoint = `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${encodeURIComponent(normalized)}`;
  const headers = apiKey ? { apiKey } : {};
  const res = await fetch(endpoint, { headers });
  const json = await fetchJsonOrThrow(res, 'NVD');
  const item = (json.vulnerabilities || [])[0];
  const cve = item && item.cve;
  if (!cve) {
    return {
      provider: 'nvd',
      verdict: 'unknown',
      score: null,
      summary: 'No NVD record found for this CVE identifier.',
      details: {},
      link: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(normalized)}`
    };
  }
  const metric = nvdMetric(cve);
  const cvss = metric && metric.cvssData;
  const score = cvss && typeof cvss.baseScore === 'number' ? cvss.baseScore : null;
  const severity = (metric && (metric.baseSeverity || (cvss && cvss.baseSeverity))) || null;
  const description = ((cve.descriptions || []).find((d) => d.lang === 'en') || {}).value || '';
  const weaknesses = (cve.weaknesses || []).flatMap((w) => (w.description || []).filter((d) => d.lang === 'en').map((d) => d.value));
  return {
    provider: 'nvd',
    verdict: score !== null && score >= 7 ? 'suspicious' : 'info',
    score,
    summary: joinParts([
      severity && score !== null ? `${severity} ${score}` : score !== null ? `CVSS ${score}` : 'CVSS unavailable',
      weaknesses.length ? shortList(weaknesses, 2) : null,
      clip(description, 110)
    ]),
    details: {
      id: cve.id, description, score, severity,
      published: cve.published, lastModified: cve.lastModified,
      weaknesses, references: (cve.references || []).slice(0, 10), metrics: cve.metrics || {}
    },
    link: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(normalized)}`
  };
}

async function performCheck({ provider, type, value, pageUrl, pageTitle }) {
  const settings = await getSettings();

  // ---- user-defined custom API lookups (internal resources) ----
  if (provider && provider.startsWith('customapi:')) {
    const api = ((settings.customApis) || []).find((a) => a.id === provider.slice(10));
    if (!api) throw new Error('Custom API not found — it may have been removed in Options.');
    const enc = encodeURIComponent(value);
    const url = String(api.urlTemplate || '')
      .replace(/\{value\}|\{ioc\}/gi, enc)
      .replace(/\{type\}/gi, encodeURIComponent(type));
    const headers = { 'Accept': 'application/json, text/plain, */*' };
    const auth = api.auth || {};
    if (auth.type === 'header' && auth.key && auth.value) headers[auth.key] = auth.value;
    else if (auth.type === 'bearer' && auth.value) headers['Authorization'] = `Bearer ${auth.value}`;
    else if (auth.type === 'basic' && auth.value) headers['Authorization'] = `Basic ${btoa(auth.value)}`;
    let finalUrl = url;
    if (auth.type === 'query' && auth.key && auth.value) {
      finalUrl += (url.includes('?') ? '&' : '?') + encodeURIComponent(auth.key) + '=' + encodeURIComponent(auth.value);
    }
    const opts = { method: api.method === 'POST' ? 'POST' : 'GET', headers };
    if (opts.method === 'POST') {
      headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify({ value, type, indicator: value });
    }
    const granted = await chrome.permissions.contains({ origins: ['<all_urls>'] }).catch(() => false);
    if (!granted && !/^(https?:\/\/)(www\.)?(virustotal|abuseipdb|ipinfo|rdap|internetdb|greynoise|shodan|abuse|otx|urlscan|crt|nvd)/i.test(finalUrl)) {
      throw new Error('Host access not granted — re-save this custom API in Options to grant access to internal endpoints.');
    }
    const resp = await fetch(finalUrl, opts);
    const text = await resp.text();
    let bodyOut = text.length > 1500 ? text.slice(0, 1500) + '… (truncated)' : text;
    let summary;
    try {
      const j = JSON.parse(text);
      summary = `HTTP ${resp.status} — JSON response (${Object.keys(j).length} top-level fields)`;
      bodyOut = JSON.stringify(j, null, 2).slice(0, 2000);
    } catch (_) {
      summary = `HTTP ${resp.status} — ${text.slice(0, 140).replace(/\s+/g, ' ').trim() || 'empty response'}`;
    }
    const result = {
      provider,
      verdict: resp.ok ? 'info' : 'pending',
      score: null,
      summary: resp.ok ? summary : `HTTP ${resp.status} — request failed: ${text.slice(0, 120).replace(/\s+/g,' ')}`,
      details: { 'Endpoint': finalUrl.replace(/([?&][^=]+=)[^&]+/, '$1…'), 'Status': `${resp.status} ${resp.statusText}`, 'Response': bodyOut },
      link: null
    };
    await appendLog({
      id: crypto.randomUUID(), timestamp: Date.now(), type, value, provider,
      verdict: result.verdict, score: null, summary: result.summary,
      pageUrl, pageTitle, cached: false
    });
    return result;
  }

  if (isAllowlisted(value, settings.allowlist)) {
    const result = {
      provider,
      verdict: 'allowlisted',
      score: null,
      summary: 'Matches your allowlist — not sent to any API.',
      details: {},
      link: null
    };
    await appendLog({
      id: crypto.randomUUID(), timestamp: Date.now(), type, value, provider,
      verdict: result.verdict, score: result.score, summary: result.summary,
      pageUrl, pageTitle, cached: false, allowlisted: true
    });
    return result;
  }

  const cacheKey = `${provider}:${type}:${value.toLowerCase()}`;
  const cached = await cacheGet(cacheKey, type);
  if (cached) {
    await appendLog({
      id: crypto.randomUUID(), timestamp: Date.now(), type, value, provider,
      verdict: cached.verdict, score: cached.score, summary: cached.summary,
      pageUrl, pageTitle, cached: true
    });
    return cached;
  }

  const result = await queued(provider, async () => {
    if (provider === 'abuseipdb') return callAbuseIPDB(value, settings.apiKeys.abuseipdb);
    if (provider === 'virustotal') return callVirusTotal(type, value, settings.apiKeys.virustotal);
    if (provider === 'ipinfo') return callIpinfo(value, settings.apiKeys.ipinfo);
    if (provider === 'rdap') return callRdap(type, value);
    if (provider === 'internetdb') return callInternetDB(value);
    if (provider === 'greynoise') return callGreyNoise(value, settings.apiKeys.greynoise);
    if (provider === 'shodan') return callShodan(value, settings.apiKeys.shodan);
    if (provider === 'threatfox') return callThreatFox(type, value, settings.apiKeys.abusech);
    if (provider === 'urlhaus') return callUrlhaus(type, value, settings.apiKeys.abusech);
    if (provider === 'malwarebazaar') return callMalwareBazaar(value, settings.apiKeys.abusech);
    if (provider === 'otx') return callOtx(type, value, settings.apiKeys.otx);
    if (provider === 'urlscan') return callUrlscan(type, value, settings.apiKeys.urlscan);
    if (provider === 'crtsh') return callCrtsh(value);
    if (provider === 'nvd') return callNvd(value, settings.apiKeys.nvd);
    throw new Error(`Unknown provider "${provider}"`);
  });

  if (result.verdict !== 'pending') await cacheSet(cacheKey, result);

  await appendLog({
    id: crypto.randomUUID(), timestamp: Date.now(), type, value, provider,
    verdict: result.verdict, score: result.score, summary: result.summary,
    pageUrl, pageTitle, cached: false
  });

  return result;
}

// --- context menu: right-click selected text → check as IOC ---
const CONTEXT_MENU_ID = 'ioc-check-selection';

function setupContextMenus() {
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({
      id: 'ioc-cmdb-add',
      title: 'Add to CMDB: "%s"',
      contexts: ['selection']
    });
    chrome.contextMenus.create({
      id: CONTEXT_MENU_ID,
      title: 'Check IOC: "%s"',
      contexts: ['selection']
    });
  });
}
chrome.runtime.onInstalled.addListener(setupContextMenus);
chrome.runtime.onStartup.addListener(setupContextMenus);

async function detectIocInSelection(rawText) {
  const fanged = IOCDefang.fang(String(rawText || '').trim());
  if (!fanged) return null;
  const settings = await getSettings();
  const { config } = IOCDetectors.buildScanConfig(settings);
  let matches = IOCDetectors.scanText(fanged, config);
  if (!matches.length) {
    // Selection with internal whitespace/newlines won't match — retry collapsed.
    matches = IOCDetectors.scanText(fanged.replace(/\s+/g, ''), config);
  }
  return matches[0] || null;
}

async function handleSelectionCheck(rawText, tab) {
  const ioc = await detectIocInSelection(rawText);
  if (!ioc) {
    if (tab && tab.id) {
      try {
        await chrome.tabs.sendMessage(tab.id, { cmd: 'SHOW_IOC_TOAST', text: 'No recognizable IOC in the selected text.' });
      } catch (_) { /* no content script on this page */ }
    }
    return;
  }
  try {
    await chrome.tabs.sendMessage(tab.id, { cmd: 'SHOW_IOC_POPOVER', type: ioc.type, value: ioc.value });
  } catch (_) {
    // Content scripts can't run here (PDF viewer, chrome://, Web Store) —
    // fall back to the standalone checker page.
    const params = new URLSearchParams({ type: ioc.type, value: ioc.value });
    chrome.tabs.create({ url: chrome.runtime.getURL(`checker.html?${params}`) });
  }
}

chrome.contextMenus.onClicked.addListener((info, tab) => {
  if (info.menuItemId === CONTEXT_MENU_ID) handleSelectionCheck(info.selectionText, tab);
  if (info.menuItemId === 'ioc-cmdb-add') handleCmdbAdd(info.selectionText, tab);
});

async function handleCmdbAdd(selectionText, tab) {
  const value = IOCDefang.fang((selectionText || '').trim());
  if (!value) return;
  const settings = await getSettings();
  const scanConfig = IOCDetectors.buildScanConfig(settings).config;
  const matches = IOCDetectors.scanText(value, scanConfig);
  const type = matches.length ? matches[0].type : 'custom';
  try {
    await chrome.tabs.sendMessage(tab.id, { cmd: 'SHOW_CMDB_EDITOR', type, value });
  } catch (_) {
    const params = new URLSearchParams({ type, value });
    chrome.tabs.create({ url: chrome.runtime.getURL(`checker.html?${params}&cmdb=1`) });
  }
}

function publicSettings(settings) {
  const keysConfigured = {};
  for (const [k, v] of Object.entries((settings && settings.apiKeys) || {})) keysConfigured[k] = !!v;
  const copy = Object.assign({}, settings);
  delete copy.apiKeys;
  copy.keysConfigured = keysConfigured;
  copy.customApis = ((settings && settings.customApis) || []).map((a) => {
    const c = Object.assign({}, a);
    if (c.auth) c.auth = Object.assign({}, c.auth, { value: '' });
    return c;
  });
  return copy;
}

// --- message router ---
// ---- inbound message validation: defense-in-depth against malformed or hostile input ----
function validStr(v, max) {
  return typeof v === 'string' && v.length <= max;
}
function validateMessage(msg) {
  if (!msg || typeof msg !== 'object' || typeof msg.cmd !== 'string') return 'malformed message';
  switch (msg.cmd) {
    case 'CHECK': {
      if (!validStr(msg.provider, 120) || !/^[a-z0-9:-]+$/i.test(msg.provider)) return 'bad provider id';
      if (!validStr(msg.type, 20)) return 'bad type';
      if (!validStr(msg.value, 2048) || !msg.value.trim()) return 'bad value';
      if (msg.pageUrl !== undefined && !validStr(msg.pageUrl, 2048)) return 'bad pageUrl';
      if (msg.pageTitle !== undefined && !validStr(msg.pageTitle, 512)) return 'bad pageTitle';
      return null;
    }
    case 'SAVE_CMDB_ENTRY': {
      const e = msg.entry;
      if (!e || typeof e !== 'object') return 'bad entry';
      if (!validStr(e.value, 512) || !validStr(e.name, 256)) return 'entry fields too long';
      if (!validStr(e.notes || '', 4096)) return 'notes too long';
      if (e.type && !['ip','domain','url','hash','cve','email','custom'].includes(e.type)) return 'bad entry type';
      return null;
    }
    case 'DELETE_CMDB_ENTRY':
      return validStr(msg.id, 64) ? null : 'bad id';
    case 'TEST_KEY':
      return validStr(msg.provider, 40) && validStr(msg.apiKey, 512) ? null : 'bad key test input';
    case 'SAVE_SETTINGS': {
      if (!msg.settings || typeof msg.settings !== 'object') return 'bad settings';
      const apis = msg.settings.customApis;
      if (apis !== undefined) {
        if (!Array.isArray(apis) || apis.length > 50) return 'too many custom apis';
        for (const a of apis) {
          if (!a || !validStr(a.name || '', 120) || !validStr(a.urlTemplate || '', 1024)) return 'bad custom api';
          if (!/^https?:\/\//i.test(a.urlTemplate || '')) return 'custom api url must be http(s)';
          if (!String(a.urlTemplate).includes('{value}') && !String(a.urlTemplate).includes('{ioc}')) return 'custom api missing {value} placeholder';
        }
      }
      return null;
    }
    default:
      return null; // read-only commands carry no user-controlled side effects
  }
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  (async () => {
    try {
      if (sender.id !== chrome.runtime.id) throw new Error('Rejected external message.');
      const invalid = validateMessage(msg);
      if (invalid) throw new Error('Invalid message: ' + invalid);
      switch (msg.cmd) {
        case 'CHECK': {
          const result = await performCheck(msg);
          sendResponse({ ok: true, result });
          break;
        }
        case 'GET_LOG': {
          const { iocLog } = await getLocal('iocLog');
          sendResponse({ ok: true, log: iocLog || [] });
          break;
        }
        case 'CLEAR_LOG': {
          await setLocal({ iocLog: [] });
          sendResponse({ ok: true });
          break;
        }
        case 'GET_SETTINGS': {
          sendResponse({ ok: true, settings: await getSettings() });
          break;
        }
        case 'GET_PUBLIC_SETTINGS': {
          sendResponse({ ok: true, settings: publicSettings(await getSettings()) });
          break;
        }
        case 'SAVE_SETTINGS': {
          sendResponse({ ok: true, settings: await saveSettings(msg.settings) });
          break;
        }
        case 'TEST_KEY': {
          sendResponse({ ok: true, result: await testProviderKey(msg.provider, msg.apiKey) });
          break;
        }
        case 'GET_CMDB': {
          const { cmdb } = await getLocal('cmdb');
          sendResponse({ ok: true, entries: cmdb || [] });
          break;
        }
        case 'SAVE_CMDB_ENTRY': {
          const { cmdb } = await getLocal('cmdb');
          const entries = cmdb || [];
          const e = msg.entry || {};
          if (!e.value || !e.name) throw new Error('CMDB entries need at least a value and a name.');
          const key = `${e.type || 'custom'}:${String(e.value).toLowerCase()}`;
          const idx = entries.findIndex((x) => x.id === e.id || `${x.type}:${x.value.toLowerCase()}` === key);
          const clean = {
            id: e.id || crypto.randomUUID(),
            type: e.type || 'custom',
            value: String(e.value).trim(),
            name: String(e.name).trim(),
            category: e.category || 'Other',
            criticality: e.criticality || '',
            notes: e.notes || '',
            created: idx >= 0 ? entries[idx].created : Date.now(),
            updated: Date.now()
          };
          if (idx >= 0) entries[idx] = Object.assign({}, entries[idx], clean);
          else entries.push(clean);
          if (entries.length > 2000) throw new Error('CMDB is full (2000 entries).');
          await setLocal({ cmdb: entries });
          sendResponse({ ok: true, entry: clean });
          break;
        }
        case 'DELETE_CMDB_ENTRY': {
          const { cmdb } = await getLocal('cmdb');
          const entries = (cmdb || []).filter((x) => x.id !== msg.id);
          await setLocal({ cmdb: entries });
          sendResponse({ ok: true });
          break;
        }
        default:
          sendResponse({ ok: false, error: `Unknown command "${msg.cmd}"` });
      }
    } catch (err) {
      sendResponse({ ok: false, error: err.message || String(err) });
    }
  })();
  return true; // keep the message channel open for the async response
});
