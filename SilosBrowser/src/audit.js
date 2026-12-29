'use strict';
const fs = require('fs'), path = require('path'), crypto = require('crypto');
/* The activity log: who did what, when, and with what result. One JSON line each, kept only on this computer.
   Every line carries a keyed fingerprint of itself and the one before, so a changed, removed or added line shows up
   when the log is checked. It cannot stop someone who controls this Windows account from deleting or rebuilding it. */
const MAX = 2 * 1024 * 1024, KEEP = 5;
/* no full addresses (path and query can hold secrets or private things), no long tokens, one line */
const clean = v => String(v == null ? '' : v).replace(/\b(https?:\/\/)(?:[^\/\s@]*@)?([^\/\s?#"']+)[^\s"']*/gi, '$1$2').replace(/[A-Za-z0-9_\-+=]{32,}/g, '\u2026').replace(/[\u0000-\u001f\u007f\u200b-\u200f\u202a-\u202e\u2066-\u2069]+/g, ' ').slice(0, 300);
class Audit {
  constructor(dir, key, who) {
    this.dir = dir; this.key = key; this.who = who; this.file = path.join(dir, 'silo-audit.log'); this.head = path.join(dir, 'silo-audit.head');
    const last = this.all().pop(); this.seq = last ? last.seq : 0; this.mac = last ? last.mac : '';
    /* never carry on from an older point than the one noted beside the log: a shortened log stays detectable */
    const h = this.readHead(); if (h && h.seq > this.seq) { this.seq = h.seq; this.mac = h.mac; }
  }
  sign(e) { return crypto.createHmac('sha256', this.key).update(JSON.stringify([e.seq, e.time, e.user, e.computer, e.action, e.target, e.result, e.prev])).digest('hex'); }
  readHead() { try { const h = JSON.parse(fs.readFileSync(this.head, 'utf8')); return h && this.hmac(h.seq + ':' + h.mac) === h.check ? h : null; } catch (e) { return null; } }
  hmac(t) { return crypto.createHmac('sha256', this.key).update(t).digest('hex'); }
  files() { const out = []; for (let i = KEEP - 1; i >= 1; i--) out.push(path.join(this.dir, 'silo-audit-' + i + '.log')); out.push(this.file); return out.filter(f => fs.existsSync(f)); }
  all() { const out = []; for (const f of this.files()) for (const l of fs.readFileSync(f, 'utf8').split('\n')) { if (!l.trim()) continue; try { out.push(JSON.parse(l)); } catch (e) { out.push({ seq: 0, bad: true }); } } return out; }
  rotate() {
    try { if (fs.statSync(this.file).size < MAX) return; } catch (e) { return; }
    for (let i = KEEP - 1; i >= 1; i--) { const to = path.join(this.dir, 'silo-audit-' + i + '.log'), from = i === 1 ? this.file : path.join(this.dir, 'silo-audit-' + (i - 1) + '.log'); if (fs.existsSync(from)) fs.renameSync(from, to); }
  }
  add(action, target, result) {
    try {
      this.rotate();
      const e = { seq: this.seq + 1, time: new Date().toISOString(), user: this.who.user, computer: this.who.computer, action: clean(action), target: clean(target), result: clean(result), prev: this.mac };
      e.mac = this.sign(e); fs.appendFileSync(this.file, JSON.stringify(e) + '\n', { mode: 0o600 }); this.seq = e.seq; this.mac = e.mac;
      fs.writeFileSync(this.head, JSON.stringify({ seq: e.seq, mac: e.mac, check: this.hmac(e.seq + ':' + e.mac) }), { mode: 0o600 });
      return e;
    } catch (err) { return null; }   // logging must never break the browser
  }
  /* The oldest kept line is taken on trust for what came before it (older files are dropped). */
  verify() {
    const list = this.all(); let prev = null;
    for (const e of list) {
      if (e.bad || e.mac !== this.sign(e)) return { ok: false, entries: list.length, problem: 'entry ' + (e.seq || (prev ? prev.seq + 1 : 1)) + ' was changed' };
      if (prev && (e.seq !== prev.seq + 1 || e.prev !== prev.mac)) return { ok: false, entries: list.length, problem: 'entries are missing or were added after entry ' + prev.seq };
      prev = e;
    }
    const h = this.readHead();
    if (this.seq && (!h || !prev || h.seq !== prev.seq || h.mac !== prev.mac)) return { ok: false, entries: list.length, problem: 'the end of the log was cut off or its marker was changed' };
    return { ok: true, entries: list.length, problem: '' };
  }
  recent(n) { return this.all().filter(e => !e.bad).slice(-(n || 200)).reverse(); }
}
module.exports = { Audit, clean };
