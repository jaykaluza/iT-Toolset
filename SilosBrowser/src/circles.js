'use strict';
/* Sensitivity labels and an encrypted per-container vault. Items can only be read back for the container they were stored in. */
const crypto = require('crypto');
const LABELS = {
  public: { name: 'Public', ttl: 60, wipeOnClose: false, safeCookies: false, color: '#7c8798', rule: 'Shared items kept for 60 minutes.' },
  internal: { name: 'Internal', ttl: 30, wipeOnClose: false, safeCookies: false, color: '#2f6fed', rule: 'Shared items kept for 30 minutes.' },
  confidential: { name: 'Confidential', ttl: 10, wipeOnClose: true, safeCookies: false, color: '#f5a524', rule: 'Items kept 10 minutes and erased when the last tab of the container closes. Item text is hidden in lists.' },
  restricted: { name: 'Restricted', ttl: 2, wipeOnClose: true, safeCookies: true, color: '#e5484d', rule: 'Items kept 2 minutes, erased when the last tab closes, hidden in lists, third-party cookies always blocked, and no tab may be opened by a page.' }
};
const labelOf = l => LABELS[l] ? l : 'internal';
class Vault {
  constructor() { this.keys = new Map(); this.items = new Map(); this.seq = 0; }
  key(c) { if (!this.keys.has(c)) this.keys.set(c, crypto.randomBytes(32)); return this.keys.get(c); }
  put(container, label, text, meta, now) {
    now = now || Date.now(); label = labelOf(label); const id = ++this.seq; const iv = crypto.randomBytes(12);
    const c = crypto.createCipheriv('aes-256-gcm', this.key(container), iv); c.setAAD(Buffer.from(container + ':' + id)); const data = Buffer.concat([c.update(String(text).slice(0, 20000), 'utf8'), c.final()]);
    this.items.set(id, { id, container, label, iv, tag: c.getAuthTag(), data, t: now, exp: now + LABELS[label].ttl * 60000, meta: meta || {}, size: Buffer.byteLength(String(text).slice(0, 20000)) });
    if (this.items.size > 60) this.items.delete(this.items.keys().next().value); return id;
  }
  sweep(now) { now = now || Date.now(); for (const [id, it] of this.items) if (it.exp <= now) this.items.delete(id); }
  open(it) { try { const d = crypto.createDecipheriv('aes-256-gcm', this.key(it.container), it.iv); d.setAAD(Buffer.from(it.container + ':' + it.id)); d.setAuthTag(it.tag); return Buffer.concat([d.update(it.data), d.final()]).toString('utf8'); } catch (e) { return null; } }
  list(container, now) {
    this.sweep(now); const out = [];
    for (const it of this.items.values()) if (it.container === container) { const hide = LABELS[it.label].wipeOnClose; const t = hide ? null : this.open(it); out.push({ id: it.id, label: it.label, size: it.size, t: it.t, expiresAt: it.exp, from: it.meta.from || '', preview: hide ? '•••• (' + it.size + ' characters)' : String(t || '').replace(/\s+/g, ' ').slice(0, 60) }); }
    return out.reverse();
  }
  get(container, id, now) { this.sweep(now); const it = this.items.get(id); if (!it || it.container !== container) return null; return this.open(it); }
  remove(container, id) { const it = this.items.get(id); if (it && it.container === container) this.items.delete(id); }
  /* Renaming a container: its stored items are re-encrypted under the new name (the name is part of what protects each item). */
  rename(from, to) {
    const mine = [...this.items.values()].filter(i => i.container === from);
    for (const it of mine) { const text = this.open(it); this.items.delete(it.id); if (text != null) { const id = this.put(to, it.label, text, it.meta, it.t); this.items.get(id).exp = it.exp; } }
    this.keys.delete(from);
  }
  wipe(container) { for (const [id, it] of this.items) if (it.container === container) this.items.delete(id); this.keys.delete(container); }
}
const GUARD_TEXT = {
  popup: 'A page opened a new tab without you clicking. It was blocked, so it could not join this container.',
  'popup-restricted': 'A page tried to open a tab from a Restricted container. Blocked.',
  'popup-trusted': 'A page of a well-known sign-in provider opened a window of that provider. Let through.',
  broadcast: 'A page opened a channel to talk to its other tabs (BroadcastChannel). It can only reach tabs of the same site inside this same container.',
  sharedworker: 'A page started a background worker shared between tabs (SharedWorker).',
  clipboard: 'A page tried to read your clipboard.',
  screen: 'A page asked to capture your screen.',
  'window.open': 'A page script called window.open without a click.'
};
/* Tab-to-tab attempts: what the page tried and what could go wrong (shown in Containers & guard). */
const CROSS_RISK = {
  popup: 'Pages that open tabs without a click are often ads, scams or fake sign-in pages. A tab opened like this can be made to look like a site you trust, to phish you or track you.',
  'popup-restricted': 'This tab is in a Restricted container, which never opens other tabs by itself. A page doing it anyway is behaving suspiciously: it may be trying to lead you to a lookalike page.',
  'popup-trusted': 'Low. Both the page and the page it opened belong to a well-known sign-in provider (Microsoft, Google or Salesforce), over https. Sign-in and single sign-on flows open windows like this all the time.',
  broadcast: 'Low. Sites use this to keep their own tabs in step (for example to sign you out everywhere at once). It only reaches tabs of the same site inside this same container, never your other containers or isolated tabs.',
  sharedworker: 'Low. A shared worker lets tabs of the same site share a background task. It only reaches tabs of the same site inside this same container, never your other containers or isolated tabs.'
};
module.exports = { LABELS, labelOf, Vault, GUARD_TEXT, CROSS_RISK };
