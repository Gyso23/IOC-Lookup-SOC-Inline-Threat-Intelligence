/**
 * IOC Lookup — defang.js
 * Defang/fang helpers for safely copying IOCs into tickets/reports.
 */
(function (global) {
  'use strict';

  function defang(value) {
    return value
      .replace(/\./g, '[.]')
      .replace(/^http:\/\//i, 'hxxp://')
      .replace(/^https:\/\//i, 'hxxps://')
      .replace(/@/g, '[at]');
  }

  function fang(value) {
    return value
      .replace(/\[\.\]/g, '.')
      .replace(/^hxxp:\/\//i, 'http://')
      .replace(/^hxxps:\/\//i, 'https://')
      .replace(/\[at\]/g, '@');
  }

  
  // Types that meaningfully defang (dots / protocol / @). Hashes and CVEs are inert.
  const DEFANGABLE_TYPES = ['ip', 'domain', 'url', 'email'];

  /**
   * Resolve what a copy action should produce for a value, honoring user config:
   *   settings.defangDefault (master switch, default true)
   *   settings.defangTypes   { ip, domain, url, email } per-type opt-out
   * invert=true flips the outcome (used by Alt+click power-copy).
   */
  function copyForm(value, type, settings, invert) {
    const master = !settings || settings.defangDefault !== false;
    const types = (settings && settings.defangTypes) || {};
    const typeOn = !DEFANGABLE_TYPES.includes(type) || types[type] !== false;
    let defanged = master && typeOn && DEFANGABLE_TYPES.includes(type);
    if (invert) defanged = !defanged;
    return defanged ? defang(value) : value;
  }

  global.IOCDefang = { defang, fang, copyForm, DEFANGABLE_TYPES };
})(typeof window !== 'undefined' ? window : globalThis);
