'use strict';
/* Privacy report: counts what each tab really sends. Only host names and sizes are kept, never full URLs, bodies or cookie values. */
const policy = require('./policy');

class Traffic {
  constructor() { this.hosts = new Map(); this.since = Date.now(); }
  record(e) {
    const host = String(e.host || '').toLowerCase(); if (!host) return;
    let r = this.hosts.get(host);
    if (!r) { r = { host, party: 'third', tracker: false, local: false, requests: 0, blocked: 0, sent: 0, cookies: 0, referer: 0, insecure: 0, types: {} }; this.hosts.set(host, r); }
    r.party = e.thirdParty ? 'third' : 'first'; r.tracker = r.tracker || !!e.tracker; r.local = !!e.local;
    if (e.blocked) { r.blocked++; return; }
    r.requests++; r.sent += e.sent || 0; if (e.cookie) r.cookies++; if (e.referer) r.referer++; if (e.insecure) r.insecure++;
    if (e.type) r.types[e.type] = (r.types[e.type] || 0) + 1;
  }
  rows() { return [...this.hosts.values()].sort((a, b) => (b.party === 'third') - (a.party === 'third') || b.sent - a.sent || b.requests - a.requests); }
  totals() {
    const rows = this.rows(); const t = { hosts: rows.length, thirdPartyHosts: 0, trackerHosts: 0, requests: 0, blocked: 0, sent: 0, cookiesSent: 0, insecure: 0 };
    for (const r of rows) { if (r.party === 'third') t.thirdPartyHosts++; if (r.tracker) t.trackerHosts++; t.requests += r.requests; t.blocked += r.blocked; t.sent += r.sent; t.cookiesSent += r.cookies; t.insecure += r.insecure; }
    return t;
  }
}

function merge(list) { const all = new Traffic(); for (const t of list) for (const r of t.hosts.values()) { const x = all.hosts.get(r.host); if (!x) all.hosts.set(r.host, JSON.parse(JSON.stringify(r))); else { x.requests += r.requests; x.blocked += r.blocked; x.sent += r.sent; x.cookies += r.cookies; x.referer += r.referer; x.insecure += r.insecure; x.tracker = x.tracker || r.tracker; if (r.party === 'third') x.party = 'third'; } } return all; }

/* Size of what leaves for one request: request line plus headers plus any uploaded body. */
function requestBytes(url, headers, uploadBytes) {
  let n = String(url).length + 12;
  for (const [k, v] of Object.entries(headers || {})) n += k.length + String(v).length + 4;
  return n + (uploadBytes || 0);
}
function uploadSize(uploadData) { let n = 0; for (const p of uploadData || []) if (p && p.bytes) n += p.bytes.length; return n; }

function fmt(n) { return n > 1048576 ? (n / 1048576).toFixed(1) + ' MB' : n > 1024 ? (n / 1024).toFixed(1) + ' KB' : n + ' B'; }

const NOT_COVERED = [
  'DNS lookups: your resolver (or the encrypted-DNS provider you chose) sees every host name you visit.',
  'If the proxy/VPN is on: the proxy operator sees all traffic metadata, and the content of any page that is not https.',
  'Anything the operating system or other programs send: this report covers only pages in this browser.',
  'The destination server also sees your IP address, the browser version string and the time of each request.'
];
const BROWSER_ITSELF = [
  'Silos by nesiam.com has no account, no sync, no telemetry and no crash upload.',
  'Background Chromium services (update checks, component updates, domain-reliability pings, sync) are switched off at startup.',
  'Bookmarks, settings and containers are stored only in a file on this computer (permissions 0600).',
  'Proxy passwords are encrypted with the operating system keychain.'
];

function toText(title, traffic) {
  const t = traffic.totals(); const L = [];
  L.push('Silos by nesiam.com privacy report: ' + title, 'Generated ' + new Date().toISOString(), '');
  L.push('Pages talked to ' + t.hosts + ' hosts (' + t.thirdPartyHosts + ' third-party, ' + t.trackerHosts + ' known trackers).');
  L.push(t.requests + ' requests sent, about ' + fmt(t.sent) + ' leaving this computer; ' + t.cookiesSent + ' carried cookies; ' + t.blocked + ' blocked; ' + t.insecure + ' not encrypted.', '');
  L.push('HOST | PARTY | REQUESTS | SENT | COOKIE REQS | BLOCKED');
  for (const r of traffic.rows()) L.push([r.host + (r.tracker ? ' [tracker]' : '') + (r.local ? ' [local]' : ''), r.party, r.requests, fmt(r.sent), r.cookies, r.blocked].join(' | '));
  L.push('', 'What this browser does by itself:', ...BROWSER_ITSELF.map(x => '- ' + x), '', 'Not covered by this report:', ...NOT_COVERED.map(x => '- ' + x));
  L.push('', 'Sizes count the request line, headers and uploaded body as sent by the page; network overhead is not included. URLs paths, query strings and cookie values are never recorded.');
  return L.join('\n');
}

module.exports = { Traffic, merge, requestBytes, uploadSize, fmt, toText, NOT_COVERED, BROWSER_ITSELF };
