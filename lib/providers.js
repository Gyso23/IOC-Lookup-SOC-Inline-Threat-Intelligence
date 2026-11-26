/**
 * IOC Lookup — providers.js
 * Shared provider/type compatibility map and display labels.
 * Loaded as a plain script so it attaches to window/globalThis.
 */
(function (global) {
  'use strict';

  const PROVIDERS_BY_TYPE = {
    ip: ['virustotal', 'abuseipdb', 'greynoise', 'threatfox', 'urlhaus', 'otx', 'urlscan', 'ipinfo', 'rdap', 'internetdb', 'shodan'],
    domain: ['virustotal', 'threatfox', 'urlhaus', 'otx', 'urlscan', 'rdap', 'crtsh'],
    url: ['virustotal', 'threatfox', 'urlhaus', 'otx', 'urlscan'],
    hash: ['virustotal', 'malwarebazaar', 'threatfox', 'urlhaus', 'otx'],
    cve: ['nvd'],
    email: ['threatfox', 'otx']
  };

  const PROVIDER_LABEL = {
    virustotal: 'VirusTotal',
    abuseipdb: 'AbuseIPDB',
    ipinfo: 'ipinfo.io',
    rdap: 'RDAP WHOIS',
    internetdb: 'Shodan InternetDB',
    greynoise: 'GreyNoise',
    shodan: 'Shodan',
    threatfox: 'ThreatFox',
    urlhaus: 'URLhaus',
    malwarebazaar: 'MalwareBazaar',
    otx: 'AlienVault OTX',
    urlscan: 'urlscan.io search',
    crtsh: 'crt.sh',
    nvd: 'NVD'
  };

  // key requirement metadata: key=null means fully keyless
  const PROVIDER_KEY = {
    virustotal: { key: 'virustotal', required: true },
    abuseipdb: { key: 'abuseipdb', required: true },
    threatfox: { key: 'abusech', required: true },
    urlhaus: { key: 'abusech', required: true },
    malwarebazaar: { key: 'abusech', required: true },
    otx: { key: 'otx', required: true },
    shodan: { key: 'shodan', required: true },
    greynoise: { key: 'greynoise', required: false },
    ipinfo: { key: 'ipinfo', required: false },
    urlscan: { key: 'urlscan', required: false },
    nvd: { key: 'nvd', required: false },
    rdap: { key: null, required: false },
    internetdb: { key: null, required: false },
    crtsh: { key: null, required: false }
  };

  // display grouping for the popover, in display order
  const PROVIDER_CATEGORY = [
    ['Threat intelligence', ['virustotal', 'abuseipdb', 'threatfox', 'urlhaus', 'malwarebazaar', 'otx', 'greynoise']],
    ['Infrastructure & ownership', ['ipinfo', 'rdap', 'internetdb', 'shodan', 'crtsh']],
    ['URL analysis', ['urlscan']],
    ['Vulnerability', ['nvd']]
  ];


  // Web-GUI fallback URLs — used when no API key is configured so the action still
  // takes the analyst somewhere useful. {value} raw substitution, {enc} URL-encoded.
  const PROVIDER_GUI = {
    virustotal: {
      ip: 'https://www.virustotal.com/gui/ip-address/{value}',
      domain: 'https://www.virustotal.com/gui/domain/{value}',
      url: 'https://www.virustotal.com/gui/search/{enc}',
      hash: 'https://www.virustotal.com/gui/file/{value}'
    },
    abuseipdb: { ip: 'https://www.abuseipdb.com/check/{value}' },
    threatfox: { '*': 'https://threatfox.abuse.ch/browse.php?search={enc}' },
    urlhaus: { '*': 'https://urlhaus.abuse.ch/browse.php?search={enc}' },
    malwarebazaar: { hash: 'https://bazaar.abuse.ch/browse.php?search={value}' },
    otx: {
      ip: 'https://otx.alienvault.com/indicator/ip/{value}',
      domain: 'https://otx.alienvault.com/indicator/domain/{value}',
      url: 'https://otx.alienvault.com/indicator/url/{value}',
      hash: 'https://otx.alienvault.com/indicator/file/{value}'
    },
    shodan: { ip: 'https://www.shodan.io/host/{value}' },
    greynoise: { ip: 'https://viz.greynoise.io/ip/{value}' },
    ipinfo: { ip: 'https://ipinfo.io/{value}' },
    urlscan: {
      url: 'https://urlscan.io/livescan/?url={enc}',
      ip: 'https://urlscan.io/search/#{enc}',
      domain: 'https://urlscan.io/search/#{enc}'
    },
    nvd: { cve: 'https://nvd.nist.gov/vuln/detail/{value}' },
    crtsh: { domain: 'https://crt.sh/?q={enc}' }
  };

  // Resolve a provider web-GUI URL for an indicator, or null when none exists.
  function guiUrl(provider, type, value) {
    const table = PROVIDER_GUI[provider];
    if (!table) return null;
    const tpl = table[type] || table['*'];
    if (!tpl) return null;
    return tpl.replace('{enc}', encodeURIComponent(value)).replace('{value}', value);
  }

  global.IOCProviders = { PROVIDERS_BY_TYPE, PROVIDER_LABEL, PROVIDER_KEY, PROVIDER_CATEGORY, PROVIDER_GUI, guiUrl };
})(typeof window !== 'undefined' ? window : globalThis);
