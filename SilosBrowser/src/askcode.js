'use strict';
/* "Is this you?": the rules behind the code window (ui/ask.html). The code is shown in a window that is left out of screenshots, so a program that works from screenshots cannot answer.
   Digits only, so it can be typed on any keyboard layout. Codes are never logged. */
const crypto = require('crypto');
const TRIES = 3, LIFE = 90000, LOCK = 60000;
class AskCode {
  constructor() { this.cur = null; this.lockedTill = 0; this.passes = new Map(); }
  locked(now) { return now < this.lockedTill; }
  start(now) { if (this.locked(now) || this.cur) return ''; const code = String(crypto.randomInt(0, 100000)).padStart(5, '0'); this.cur = { code, left: TRIES, until: now + LIFE }; return code; }
  /* ok | wrong | locked (too many wrong codes: no new question for a minute) | expired */
  answer(text, now) {
    const c = this.cur; if (!c) return 'expired'; if (now > c.until) { this.cur = null; return 'expired'; }
    if (String(text).replace(/\s/g, '') === c.code) { this.cur = null; return 'ok'; }
    if (--c.left > 0) return 'wrong'; this.cur = null; this.lockedTill = now + LOCK; return 'locked';
  }
  stop() { this.cur = null; }
  grant(key, ms, now) { this.passes.set(key, now + ms); for (const [k, t] of this.passes) if (t < now) this.passes.delete(k); }
  has(key, now) { return (this.passes.get(key) || 0) > now; }
}

/* Settings that protect you: which part of a change makes Silos weaker or could send your traffic elsewhere or run another program. '' = nothing to ask about. */
const PROTECT = { httpsOnly: 'secure connections only', blockTrackers: 'the tracker blocker', warnRiskyLinks: 'risky link warnings', linkScan: 'link checking', linkResolve: 'link checking', threatCheck: 'the threat check', threatFeeds: 'the threat lists', protectM365: 'Microsoft 365 protection', protectGoogle: 'Google protection', auditLog: 'the activity log', typedCheck: 'the check for text you did not type', pcCheckStart: 'the PC check at start', pwNewSite: 'the first-password question', updateNotify: 'update messages', askMe: 'this question' };
function weaker(cur, p) {
  if (!p || typeof p !== 'object') return ''; const out = [];
  for (const k in PROTECT) if (p[k] === false && cur[k] !== false) out.push('turn off ' + PROTECT[k]);
  if (p.cookieMode === 'all' && cur.cookieMode !== 'all') out.push('allow all cookies');
  if (p.proxy && typeof p.proxy === 'object') { const q = cur.proxy || {}; if (typeof p.proxy.rule === 'string' && p.proxy.rule.trim() && p.proxy.rule.trim() !== q.rule) out.push('send your browsing through another server'); if (p.proxy.killSwitch === false && q.killSwitch !== false) out.push('turn off the VPN safety stop'); }
  for (const k of ['ytdlpPath', 'ffmpegPath']) if (typeof p[k] === 'string' && p[k].trim() !== cur[k]) out.push('change which program Silos runs for video');
  if (Array.isArray(p.askSites) && (cur.askSites || []).some(s => !p.askSites.includes(s))) out.push('stop asking before sign-in on a site');
  return [...new Set(out)].join(', and ');
}
module.exports = { AskCode, weaker, LIFE };
