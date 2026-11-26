# IOC Lookup — SOC Inline Threat Intelligence

**Turns any web page into a threat-intelligence surface.** IOC Lookup scans the pages you already work in — SIEM dashboards, log viewers, ticketing systems, emails, paste sites — detects indicators inline, and enriches them in one click without ever leaving the page.

Manifest V3 · Chrome & Edge · No backend · Keys never leave your browser

![IOC Lookup working on a Kibana Discover dashboard](screenshots/01-hero.png)

---

## Why

Analysts live in browser tabs full of IPs, hashes, domains and event IDs. The workflow for each one is the same tedious dance: copy → open new tab → paste into VirusTotal → repeat for AbuseIPDB → repeat for Shodan… IOC Lookup collapses that into a single click, directly where the indicator appears, across **15+ intelligence providers** — plus your own internal asset data.

## Features

### Inline detection, right where you work

Indicators are detected in any rendered page — including dynamically updating dashboards — and tagged with a compact badge. No copying, no context switching.

- **IPs** (v4 & v6) · **domains** (validated against the full IANA root-zone database — all 1,400+ TLDs, so `exfil.pw` and `legacy-domain.su` are caught while `event.code` and `host.ip` are not) · **URLs** · **hashes** (MD5/SHA1/SHA256) · **CVEs** · **emails** · **Windows Event IDs**
- Defang-aware: `[.]`, `hxxp`, `[at]` and friends are refanged automatically
- Click a badge → intelligence popover. Alt+click → copy.

### One-click enrichment across 15+ providers

![IP intelligence popover](screenshots/03-popover-closeup.png)

| Category | Providers |
|---|---|
| Threat intelligence | VirusTotal, AbuseIPDB, GreyNoise, ThreatFox, URLhaus, AlienVault OTX |
| Infrastructure & ownership | ipinfo.io, RDAP WHOIS, Shodan InternetDB, Shodan |
| URL analysis | urlscan.io, crt.sh |
| Vulnerabilities | NVD |
| Malware | MalwareBazaar |

**No API key? No dead ends.** Providers without a configured key fall back to opening the provider's web interface pre-filled with the indicator — the small ↗ glyph marks web navigation. Several providers (RDAP, InternetDB, crt.sh, NVD…) work keyless out of the box.

**Custom internal lookups** — point the extension at your internal asset inventory, IPAM, case management or any REST endpoint with `{value}`/`{type}` placeholders and header/bearer/basic/query auth. Internal APIs appear in the popover alongside the public providers.

### Windows Event ID intelligence — offline

Event IDs are detected in context (`Event ID 4625`, `event.code: 4625`, `<EventID>4688</EventID>` — but never bare numbers). Clicking one opens an instant explanation written for analysts, covering what the event means, what attackers do with it, and what to hunt — no internet needed, no lookup latency.

![Event ID reference card](screenshots/05-eventid-card.png)

87 events covered: Security log, Sysmon 1–26, RDP/Terminal Services, PowerShell auditing. Written for the SOC: 4688 mentions LOLBins, 4662 explains the DCSync GUIDs, Sysmon 10 explains LSASS access masks.

### CMDB — your internal context, inline

Your environment's knowledge, layered onto every page. Map indicators and hostnames to internal assets once; they appear **underlined in green** everywhere they occur, forever after. Click for the full asset card — criticality, owner, notes — and pivot straight into threat intel.

![CMDB asset popover](screenshots/04-cmdb-popover.png)

Bulk-import your existing asset inventory via JSON/CSV, export anytime. Assets sync across the team by file — no server required.

### Page intel — unified search

The floating panel indexes everything on the current page and searches across three knowledge sources at once: **page IOCs**, your **CMDB**, and the **Windows event reference**. Looking for authentication events? Type it. Want to know if that host is a known asset? Type it.

![Page intel search](screenshots/06-panel-search.png)

### Case log — your investigation trail

Every lookup is logged locally with verdict, score, provider, source page and timestamp. Search it, filter by verdict/type, export to JSON/CSV for case notes or handover.

![Case log popup](screenshots/08-caselog-popup.png)

### Built for real workflows

- **Defang control** — copy defanged by default, per-type toggles (IPs/domains/URLs/emails), Alt+click inverts whatever the default would do
- **Site activation control** — active everywhere, only on listed sites, or everywhere except your exclusions
- **Dark & light themes** — matches your SOC, not just your OS

| Light | Dark |
|---|---|
| ![Light theme](screenshots/09-theme-light.png) | ![Dark theme](screenshots/10-theme-dark.png) |

- **Extension-update awareness** — after an update, open tabs tell you once to refresh instead of dying silently
- **Context-menu capture** — highlight anything → right-click → add to CMDB or look it up

### Configurable where it matters

![Options dashboard](screenshots/07-options.png)

Per-provider API keys with live validation, per-type detector toggles, custom regex detection patterns (internal hostnames, ticket IDs), exception patterns for noisy fields, defang preferences, site activation rules.

## Privacy & security — read this before installing anywhere

- **Everything is local.** API keys live in `chrome.storage.local`, are never written into pages, and content scripts only ever receive a boolean "key configured" — never the key itself.
- Lookups go **directly from your browser to the provider**. There is no backend, no telemetry, no analytics, no phoning home. The entire network surface is visible in `background.js`.
- Hardened against hostile pages: inbound message validation, strict input length caps, dangerous-protocol stripping in rendered data, GUI URLs built with proper encoding.
- Indicators you look up are inherently shared with the provider you query — same as pasting them into the provider's website. Use the site activation controls and per-provider choice to govern that exposure deliberately.

## Install

1. Download or clone this repository
2. Open `chrome://extensions` (or `edge://extensions`)
3. Enable **Developer mode**
4. **Load unpacked** → select the cloned repo folder (the one containing `manifest.json`)
5. Open the extension **Options** → add API keys for the providers you use (or don't — keyless providers and web fallbacks work immediately)


## Architecture

```
┌─ content.js ──────── scans rendered DOM, badges IOCs, shadow-DOM UI
├─ background.js ───── service worker: provider APIs, cache, validation, CMDB, case log
├─ lib/detectors.js ── pattern engine + full IANA TLD validation
├─ lib/winevents.js ── offline Windows event knowledge base
├─ lib/providers.js ── provider compatibility, API metadata, GUI fallback URLs
├─ popup.* ─────────── case log
└─ options.* ───────── configuration dashboard
```

## License

MIT
