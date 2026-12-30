'use strict';
/* Basic browsing history and a per-day privacy report, kept in one small file on this computer (permissions 0600).
   Only page addresses, titles and host-level traffic counts are kept. Never page content, form data or cookie values. */
const fs = require('fs'), path = require('path');
const { Traffic } = require('./report');

const DAY = 864e5;
const pad = n => String(n).padStart(2, '0');
const dayKey = t => { const d = new Date(t); return d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate()); };

class History {
  constructor(dir, now) {
    this.file = path.join(dir, 'silo-history.json'); this.now = now || Date.now;
    this.pages = []; this.days = new Map(); this.seq = 0; this.timer = null; this.load();
  }
  load() {
    try {
      const j = JSON.parse(fs.readFileSync(this.file, 'utf8'));
      this.pages = (Array.isArray(j.pages) ? j.pages : []).filter(p => p && typeof p.u === 'string' && typeof p.t === 'number');
      for (const [d, rows] of Object.entries(j.reports || {})) { const t = new Traffic(); for (const r of rows) if (r && r.host) t.hosts.set(r.host, r); this.days.set(d, t); }
      this.seq = this.pages.reduce((m, p) => Math.max(m, p.id || 0), 0);
    } catch (e) { /* first run or unreadable: start empty */ }
  }
  data() { const reports = {}; for (const [d, t] of this.days) reports[d] = [...t.hosts.values()]; return { pages: this.pages, reports }; }
  flush() { clearTimeout(this.timer); this.timer = null; try { fs.mkdirSync(path.dirname(this.file), { recursive: true }); fs.writeFileSync(this.file, JSON.stringify(this.data()), { mode: 0o600 }); } catch (e) { /* ignore */ } }
  save() { if (this.timer) return; this.timer = setTimeout(() => this.flush(), 4000); if (this.timer.unref) this.timer.unref(); }

  addPage(p) {
    const t = this.now(), last = this.pages[this.pages.length - 1];
    if (last && last.u === p.url && t - last.t < 20000) { if (p.title) last.title = p.title; this.save(); return; }
    this.pages.push({ id: ++this.seq, t, u: String(p.url).slice(0, 2000), title: String(p.title || '').slice(0, 200) }); this.save();
  }
  setTitle(url, title) { for (let i = this.pages.length - 1; i >= Math.max(0, this.pages.length - 15); i--) if (this.pages[i].u === url) { this.pages[i].title = String(title || '').slice(0, 200); this.save(); return; } }
  prune(keepDays, maxPages) {
    const cutoff = this.now() - (keepDays || 90) * DAY, cutKey = dayKey(cutoff);
    this.pages = this.pages.filter(p => p.t >= cutoff); if (this.pages.length > (maxPages || 5000)) this.pages = this.pages.slice(-(maxPages || 5000));
    for (const d of [...this.days.keys()]) if (d < cutKey) this.days.delete(d);
    this.save();
  }
  /* history, newest first, grouped by day. query filters by title or address. */
  listDays(query, limit) {
    const q = String(query || '').trim().toLowerCase(), by = new Map(); let n = 0;
    for (let i = this.pages.length - 1; i >= 0 && n < (limit || 800); i--) {
      const p = this.pages[i]; if (q && !(p.u.toLowerCase().includes(q) || (p.title || '').toLowerCase().includes(q))) continue;
      const k = dayKey(p.t); if (!by.has(k)) by.set(k, []); by.get(k).push({ id: p.id, t: p.t, url: p.u, title: p.title }); n++;
    }
    return [...by.entries()].sort((x, y) => (x[0] < y[0] ? 1 : -1)).map(([day, entries]) => ({ day, entries: entries.sort((x, y) => y.t - x.t) }));
  }
  /* most visited sites (by address origin), for the new-tab speed dial */
  mostVisited(limit, skipOrigins) {
    const by = new Map(); const skip = new Set(skipOrigins || []);
    for (const p of this.pages) { let o; try { const u = new URL(p.u); if (!/^https?:$/.test(u.protocol)) continue; o = u.origin; } catch (e) { continue; } if (skip.has(o)) continue;
      const r = by.get(o) || { origin: o, count: 0, last: 0, title: '' }; r.count++; if (p.t >= r.last) { r.last = p.t; if (p.title) r.title = p.title; } by.set(o, r); }
    return [...by.values()].sort((a, b) => b.count - a.count || b.last - a.last).slice(0, limit || 12).map(r => ({ url: r.origin + '/', title: r.title, count: r.count }));
  }
  removePage(id) { const n = this.pages.length; this.pages = this.pages.filter(p => p.id !== id); if (this.pages.length !== n) this.save(); }
  clearPagesDay(day) { const n = this.pages.length; this.pages = this.pages.filter(p => dayKey(p.t) !== day); this.save(); return n - this.pages.length; }
  clearPages() { this.pages = []; this.save(); }
  clearPagesSince(ms) { const cutoff = this.now() - ms; const n = this.pages.length; this.pages = this.pages.filter(p => p.t < cutoff); if (this.pages.length !== n) this.save(); return n - this.pages.length; }

  trafficToday() { const k = dayKey(this.now()); let t = this.days.get(k); if (!t) { t = new Traffic(); this.days.set(k, t); } return t; }
  record(e) { this.trafficToday().record(e); this.save(); }
  reportDays() { return [...this.days.entries()].sort((a, b) => (a[0] < b[0] ? 1 : -1)).map(([day, t]) => ({ day, totals: t.totals(), rows: t.rows().slice(0, 150) })); }
  clearReportDay(day) { this.days.delete(day); this.save(); }
  clearReport() { this.days.clear(); this.save(); }
  allTraffic() { return require('./report').merge([...this.days.values()]); }
}

module.exports = { History, dayKey };
