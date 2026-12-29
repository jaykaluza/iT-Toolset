'use strict';
const fs = require('fs'), path = require('path');
/* Published lists of bad addresses. Downloaded whole and checked on this computer, so the sites you visit are never sent anywhere. */
const SOURCES = [
  { id: 'OpenPhish', url: 'https://openphish.com/feed.txt', kind: 'urls' },
  { id: 'URLhaus', url: 'https://urlhaus.abuse.ch/downloads/hostfile/', kind: 'hosts' }
];
function parseUrls(text) { return String(text).split(/\r?\n/).map(s => s.trim()).filter(s => /^https?:\/\//i.test(s)).slice(0, 200000); }
function parseHosts(text) { const out = []; for (const l of String(text).split(/\r?\n/)) { if (!l || l[0] === '#') continue; const m = l.trim().split(/\s+/); const h = (m[1] || m[0] || '').toLowerCase(); if (/^[a-z0-9.-]+$/.test(h) && h.includes('.')) out.push(h); } return out.slice(0, 300000); }
const keyOf = u => { try { const x = new URL(u); return (x.hostname + x.pathname).replace(/\/+$/, '').toLowerCase(); } catch (e) { return ''; } };
class Feeds {
  constructor(dir) { this.file = path.join(dir, 'silo-threats.json'); this.d = { updated: 0, lists: {} }; this.sets = {}; try { this.d = JSON.parse(fs.readFileSync(this.file, 'utf8')); } catch (e) { /* none yet */ } this.build(); }
  build() { this.sets = {}; for (const [id, l] of Object.entries(this.d.lists || {})) this.sets[id] = { kind: l.kind, urls: new Set((l.urls || []).map(keyOf)), hosts: new Set(l.hosts || []), n: (l.urls || l.hosts || []).length }; }
  status() { return { updated: this.d.updated || 0, lists: Object.entries(this.sets).map(([id, s]) => ({ id, count: s.n })) }; }
  async update(fetchText) {
    const lists = {}; let ok = 0, err = '';
    for (const s of SOURCES) { try { const t = await fetchText(s.url); if (s.kind === 'urls') { lists[s.id] = { kind: 'urls', urls: parseUrls(t), hosts: [] }; lists[s.id].hosts = [...new Set(lists[s.id].urls.map(u => { try { return new URL(u).hostname.toLowerCase(); } catch (e) { return ''; } }).filter(Boolean))]; } else lists[s.id] = { kind: 'hosts', hosts: parseHosts(t) }; if (!lists[s.id].hosts.length && !(lists[s.id].urls || []).length) throw new Error(s.id + " sent no list"); ok++; } catch (e) { err = String(e.message || e); if (this.d.lists && this.d.lists[s.id]) lists[s.id] = this.d.lists[s.id]; } }
    if (ok) { this.d = { updated: Date.now(), lists }; this.build(); try { fs.writeFileSync(this.file, JSON.stringify(this.d), { mode: 0o600 }); } catch (e) { /* ignore */ } }
    return { ok, error: ok ? '' : err || 'no list could be downloaded', ...this.status() };
  }
  check(url) {
    let u; try { u = new URL(url); } catch (e) { return { hit: false }; } const host = u.hostname.toLowerCase(); const k = keyOf(url);
    for (const [id, s] of Object.entries(this.sets)) {
      if (s.kind === 'urls') { if (k && s.urls.has(k)) return { hit: true, exact: true, list: id, host }; if (s.hosts.has(host) && !/^(www\.)?(google|microsoft|github|dropbox)\./.test(host)) return { hit: true, exact: false, list: id, host }; }
      else if (s.hosts.has(host)) return { hit: true, exact: true, list: id, host };
    }
    return { hit: false };
  }
}
module.exports = { Feeds, parseUrls, parseHosts, SOURCES };
