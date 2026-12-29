'use strict';
const fs = require('fs'), path = require('path'), net = require('net');
/* Published lists of bad addresses. Downloaded whole and checked on this computer, so the sites you visit are never sent anywhere. */
const SOURCES = [
  { id: 'OpenPhish', url: 'https://openphish.com/feed.txt', kind: 'urls' },
  /* The malware-filter project's copies (CC0 / MIT), which need no key: URLhaus malware sites, and phishing sites from several sources. */
  { id: 'URLhaus', url: 'https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts.txt', kind: 'hosts' },
  { id: 'Phishing filter', url: 'https://malware-filter.gitlab.io/malware-filter/phishing-filter-hosts.txt', kind: 'hosts' },
  /* Server addresses: whole networks run by criminals, which Spamhaus publishes for everyone to block ("Don't Route Or Peer"). */
  { id: 'Spamhaus DROP', url: 'https://www.spamhaus.org/drop/drop_v4.json', kind: 'nets' },
  { id: 'Spamhaus DROP IPv6', url: 'https://www.spamhaus.org/drop/drop_v6.json', kind: 'nets' }
];
function parseUrls(text) { return String(text).split(/\r?\n/).map(s => s.trim()).filter(s => /^https?:\/\//i.test(s)).slice(0, 200000); }
function parseHosts(text) { const out = []; for (const l of String(text).split(/\r?\n/)) { if (!l || l[0] === '#') continue; const m = l.trim().split(/\s+/); const h = (m[1] || m[0] || '').toLowerCase(); if (/^[a-z0-9.-]+$/.test(h) && h.includes('.')) out.push(h); } return out.slice(0, 300000); }
/* one {"cidr": "1.2.3.0/24"} object per line; anything else (notes, an error page) is skipped */
function parseNets(text) { const out = []; for (const l of String(text).split(/\r?\n/)) { const m = /"cidr"\s*:\s*"([0-9a-f.:]+)\/(\d{1,3})"/i.exec(l); if (m && net.isIP(m[1]) && +m[2] >= 8 && +m[2] <= (net.isIP(m[1]) === 4 ? 32 : 128)) out.push(m[1] + '/' + m[2]); } return out.slice(0, 50000); }
function blockList(nets) { const b = new net.BlockList(); for (const c of nets) { const [a, p] = c.split('/'); b.addSubnet(a, +p, net.isIP(a) === 6 ? 'ipv6' : 'ipv4'); } return b; }
/* abuse.ch's export, one "id","date","url",... per line. These files are around 100 MB, so they are read a piece at a time and the browser stays responsive. */
async function parseCsv(text) {
  const out = new Set(), lines = String(text).split('\n');
  for (let i = 0; i < lines.length; i++) {
    const m = /^"\d+","[^"]*","(https?:\/\/[^"]+)"/i.exec(lines[i]); if (m) { const k = keyOf(m[1]); if (k) out.add(k); }
    if (i % 4000 === 3999) await new Promise(r => setImmediate(r));
  }
  return [...out];
}
const keyOf = u => { try { const x = new URL(u); return (x.hostname + x.pathname).replace(/\/+$/, '').toLowerCase(); } catch (e) { return ''; } };
class Feeds {
  constructor(dir) { this.file = path.join(dir, 'silo-threats.json'); this.d = { updated: 0, lists: {} }; this.sets = {}; this.note = ''; this.mine = {}; this.mineFile = path.join(dir, 'silo-threats-mine.json'); try { this.d = JSON.parse(fs.readFileSync(this.file, 'utf8')); } catch (e) { /* none yet */ } this.build(); }
  /* Lists fetched with your own key are large: kept in their own file, read after start so the window is not held up. */
  loadMine() { return this.loading || (this.loading = fs.promises.readFile(this.mineFile, 'utf8').then(t => { this.mine = Object.assign(JSON.parse(t), this.mine); this.build(); }).catch(() => { /* none yet */ })); }
  age(id) { const m = this.mine[id]; return m ? Date.now() - m.at : Infinity; }
  async add(fetchText, s) {
    const keys = await parseCsv(await fetchText(s.url)); if (!keys.length) throw new Error(s.id + ' sent no list');
    this.mine[s.id] = { at: Date.now(), keys }; this.build(); await this.saveMine(); return keys.length;
  }
  async drop() { if (!Object.keys(this.mine).length) return; this.mine = {}; this.build(); await this.saveMine(); }
  saveMine() { return fs.promises.writeFile(this.mineFile, JSON.stringify(this.mine), { mode: 0o600 }).catch(() => { /* ignore */ }); }
  build() { this.sets = {}; for (const [id, l] of Object.entries(this.d.lists || {})) this.sets[id] = { kind: l.kind, urls: new Set((l.urls || []).map(keyOf)), hosts: new Set(l.hosts || []), nets: l.nets ? blockList(l.nets) : null, n: (l.urls || l.hosts || l.nets || []).length }; this.mineSets(); }
  /* a list this version knows about that has never been downloaded */
  /* exact addresses only: many of these files sit on shared sites */
  mineSets() { this.cache = this.cache || new WeakMap(); for (const [id, m] of Object.entries(this.mine || {})) { if (!this.cache.has(m)) this.cache.set(m, new Set(m.keys)); this.sets[id] = { kind: 'urls', urls: this.cache.get(m), hosts: new Set(), n: m.keys.length }; } }
  missing() { return SOURCES.some(s => !((this.d.lists || {})[s.id])); }
  status() { return { note: this.note, updated: this.d.updated || 0, lists: Object.entries(this.sets).map(([id, s]) => ({ id, count: s.n })) }; }
  async update(fetchText) {
    const lists = {}, failed = {}; let ok = 0, err = '';
    for (const s of SOURCES) { try { const t = await fetchText(s.url); if (s.kind === 'nets') lists[s.id] = { kind: 'nets', nets: parseNets(t) }; else if (s.kind === 'urls') { lists[s.id] = { kind: 'urls', urls: parseUrls(t), hosts: [] }; lists[s.id].hosts = [...new Set(lists[s.id].urls.map(u => { try { return new URL(u).hostname.toLowerCase(); } catch (e) { return ''; } }).filter(Boolean))]; } else lists[s.id] = { kind: 'hosts', hosts: parseHosts(t) }; if (![lists[s.id].hosts, lists[s.id].urls, lists[s.id].nets].some(a => a && a.length)) throw new Error(s.id + " sent no list"); ok++; } catch (e) { err = String(e.message || e); failed[s.id] = err; if (this.d.lists && this.d.lists[s.id]) lists[s.id] = this.d.lists[s.id]; } }
    if (ok) { this.d = { updated: Date.now(), lists }; this.build(); try { fs.writeFileSync(this.file, JSON.stringify(this.d), { mode: 0o600 }); } catch (e) { /* ignore */ } }
    return { ok, failed, error: ok ? '' : err || 'no list could be downloaded', ...this.status() };
  }
  /* the name of the list this server address is on, or '' */
  checkIp(ip) { const v = net.isIP(ip); if (!v) return ''; for (const [id, x] of Object.entries(this.sets)) if (x.nets && x.nets.check(ip, v === 6 ? 'ipv6' : 'ipv4')) return id; return ''; }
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
