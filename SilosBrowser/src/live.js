'use strict';
/* Every connection the pages of a tab open, while they are open, plus what those connections add up to. In memory only. */
const MAX = 600; let seq = 0;
class Live {
  constructor() { this.tabs = new Map(); }
  reset(tabId, now) { this.tabs.set(tabId, { since: now || Date.now(), list: [], ids: new Map() }); }
  /* the page changed: forget what the page before it did, from the request that brought this page */
  page(tabId) { const T = this.of(tabId); let i = T.list.length - 1; while (i >= 0 && T.list[i].type !== 'mainFrame') i--; if (i < 0) return; while (i > 0 && T.list[i - 1].type === 'mainFrame' && T.list[i - 1].id === T.list[i].id) i--; for (const x of T.list.splice(0, i)) if (T.ids.get(x.id) === x) T.ids.delete(x.id); T.since = T.list[0].t; }
  drop(tabId) { this.tabs.delete(tabId); }
  of(tabId) { if (!this.tabs.has(tabId)) this.reset(tabId); return this.tabs.get(tabId); }
  /* c: { url, type, method, by: 'page'|'worker'|'window', bg, up, blocked } */
  open(tabId, id, c, now) {
    const T = this.of(tabId); let old = T.ids.get(id); if (old && !c.blocked) { let h = ''; try { h = new URL(c.url).hostname.toLowerCase().replace(/^\[|\]$/g, ''); } catch (e) { /* keep */ } if (h && h !== old.host) { old.state = 'done'; old.end = now || Date.now(); old = null; } }   // redirected to another server: a new line
    if (old) { if (c.up) old.up = c.up; if (c.blocked) { old.state = 'blocked'; old.why = c.blocked; old.end = now || Date.now(); } return old; }
    let u; try { u = new URL(c.url); } catch (e) { return null; }
    const e = { id, seq: ++seq, url: String(c.url).slice(0, 4000), t: now || Date.now(), end: 0, host: u.hostname.toLowerCase().replace(/^\[|\]$/g, ''), port: u.port, scheme: u.protocol.slice(0, -1), path: u.pathname.slice(0, 200), type: c.type || 'other', method: c.method || 'GET', by: c.by || 'page', bg: !!c.bg, up: c.up || 0, state: c.blocked ? 'blocked' : 'open', why: c.blocked || '', ip: '', status: 0, sent: 0, got: 0, bytesOut: 0, bytesIn: 0 };
    if (c.blocked) e.end = e.t; T.list.push(e); T.ids.set(id, e);
    if (T.list.length > MAX) { const i = T.list.findIndex(x => x.state !== 'open'); const x = T.list.splice(i < 0 ? 0 : i, 1)[0]; T.ids.delete(x.id); }
    return e;
  }
  answer(tabId, id, ip, status) { const e = this.of(tabId).ids.get(id); if (e) { if (ip) e.ip = ip; if (status) e.status = status; } }
  /* a WebSocket reports "done" when it is CONNECTED; it stays open until close() or the page goes away */
  done(tabId, id, ok, now) { const e = this.of(tabId).ids.get(id); if (!e || e.state !== 'open') return; if (e.type === 'webSocket' && ok) { e.status = 101; return; } e.state = ok ? 'done' : 'failed'; e.end = now || Date.now(); }
  sockets(tabId) { return this.of(tabId).list.filter(x => x.type === 'webSocket' && x.state === 'open'); }
}
const isIp = h => /^\d{1,3}(\.\d{1,3}){3}$/.test(h) || h.includes(':');
const MINER = /coin-?hive|crypto-?loot|coinimp|minero\.|webminepool|monerominer|\bxmr\b|xmrig|stratum|cryptonight|deepminer|jsecoin/i;
const TYPE = { webSocket: 'live two-way channel', xhr: 'background request', ping: 'tracking ping', subFrame: 'frame', mainFrame: 'the page', script: 'script', image: 'picture', stylesheet: 'style', font: 'font', media: 'video or sound', webTransport: 'live two-way channel', other: 'other' };
/* same address asked again and again at an even pace */
function beacons(list) {
  const by = new Map(); for (const e of list) { if (!/^(xhr|ping|image|other)$/.test(e.type) || e.state === 'blocked') continue; const k = e.host + e.path; (by.get(k) || by.set(k, []).get(k)).push(e.t); }
  const out = [];
  for (const [k, ts] of by) { if (ts.length < 5) continue; const d = ts.slice(1).map((t, i) => t - ts[i]), avg = d.reduce((a, b) => a + b, 0) / d.length; if (avg < 800 || avg > 180000) continue; const dev = Math.sqrt(d.reduce((a, b) => a + (b - avg) * (b - avg), 0) / d.length); if (dev / avg < 0.25) out.push({ host: k.split('/')[0], every: avg, n: ts.length }); }
  return out;
}
/* ctx: { pageHost, reg, listed(url), tracker(host), local(host), cpu (share of one core, or null), media, name(host), seen: {signals of the test}, leaks: [], tried: [] } -> { verdict, findings, doing } */
function judge(list, ctx) {
  const F = [], add = (level, code, title, text) => { if (!F.some(x => x.code === code && x.text === text)) F.push({ level, code, title, text }); }, doing = [];
  const own = h => ctx.reg(h) === ctx.reg(ctx.pageHost), nm = h => { const n = ctx.name && ctx.name(h); return h + (n ? ' (' + n + ')' : ''); }, hosts = a => [...new Set(a.map(x => x.host))];
  const reached = list.filter(e => e.state !== 'blocked'), third = reached.filter(e => !own(e.host));
  const listed = hosts(reached.filter(e => e.type !== 'mainFrame' && ctx.listed(e.scheme.replace(/^ws/, 'http') + '://' + e.host + e.path))); if (listed.length) add('high', 'listed', 'Connects to a site known to be harmful', listed.slice(0, 5).join(', '));
  const lan = hosts(list.filter(e => ctx.local(e.host) && !ctx.local(ctx.pageHost) && e.type !== 'mainFrame')); if (lan.length) add('warn', 'lan', 'Tried to reach your own computer or home network', lan.slice(0, 6).join(', ') + '. Silos blocks this. A few banks and shops do it to spot remote-control software; attackers do it to find devices.');
  // an address about mining (an article, a project page) is not a miner, so the path counts only for scripts and live channels
  const mine = list.filter(e => e.type !== 'mainFrame' && (MINER.test(e.host) || (/^(script|webSocket)$/.test(e.type) && MINER.test(e.path)))); if (mine.length) add('high', 'miner', 'Looks like a coin miner', 'It uses ' + [...new Set(mine.map(e => e.host + e.path))].slice(0, 3).join(', ') + ', a pattern used by scripts that use your processor to earn money for someone else.');
  const bare = hosts(third.filter(e => isIp(e.host) && !ctx.local(e.host))); if (bare.length) add('warn', 'bareip', 'Talks to a server that has no name', bare.slice(0, 5).join(', ') + '. Ordinary sites use names; a bare number is common for throw-away servers.');
  const ws = reached.filter(e => e.type === 'webSocket'), odd = ws.filter(e => !own(e.host) && e.port && !/^(80|443|8080|8443)$/.test(e.port)); if (odd.length) add('warn', 'wsport', 'Live channel on an unusual port', [...new Set(odd.map(e => e.host + ':' + e.port))].slice(0, 3).join(', '));
  const up = new Map(); for (const e of third) if (e.up > 0 || e.bytesOut > 0) up.set(e.host, (up.get(e.host) || 0) + e.up + e.bytesOut); const big = [...up].filter(x => x[1] > 200000); if (big.length) add('warn', 'upload', 'Sends a lot of data to another company', big.slice(0, 4).map(x => nm(x[0]) + ': ' + Math.round(x[1] / 1024) + ' KB').join(', '));
  for (const b of beacons(reached).slice(0, 4)) add('info', 'beacon', 'Reports back at a steady pace', nm(b.host) + ' every ' + (b.every / 1000).toFixed(b.every < 10000 ? 1 : 0) + ' seconds, ' + b.n + ' times so far. Normal for chat, live scores and statistics.');
  const wk = reached.filter(e => e.by === 'worker'); if (wk.length) add('info', 'worker', 'A background helper of the site makes requests', wk.length + ' request' + (wk.length > 1 ? 's' : '') + ' to ' + hosts(wk).slice(0, 4).join(', ') + '. It can run when no page of the site is in front.');
  const bg = reached.filter(e => e.bg); if (bg.length > 20) add('info', 'bg', 'Busy while you were looking at another tab', bg.length + ' requests to ' + hosts(bg).slice(0, 4).join(', ') + '.');
  const s = ctx.seen || {};
  if (ctx.cpu != null && ctx.cpu > 0.7 && ctx.steady !== false) add(!ctx.media && (s.wasm || ctx.workers || ws.length) ? 'warn' : 'info', 'cpu', 'Keeps your processor busy', 'About ' + Math.round(ctx.cpu * 100) + '% of one processor core' + (s.wasm ? ', running compiled code' : ctx.workers ? ', with work done out of sight in the background' : '') + (ctx.media ? '. A video or sound is playing, which can explain it.' : ', with no video playing.') + ' Games and editors do this too; on an ordinary page it can mean mining.');
  for (const l of ctx.leaks || []) {
    const o = own(l.host);
    if (l.what === 'password') add(o ? 'warn' : 'high', 'leakpw', 'Sent the test password before any button was pressed', 'Silos typed a made-up password. It went to ' + nm(l.host) + (o ? ', the site itself' : ', another company') + '. A sign-in page should wait until you press the button.');
    if (l.what === 'email') add(o ? 'info' : 'warn', 'leakmail', 'Sent the test email address before any button was pressed', 'Silos typed a made-up address. It went to ' + nm(l.host) + '.');
    if (l.what === 'keys') add('warn', 'leakkeys', 'Sends something with every key you press', 'While Silos typed, ' + nm(l.host) + ' received a request for almost every key.');
  }
  if (s.command) add('high', 'clickfix', 'Tried to put a computer command on your clipboard', 'Pages that do this then tell you to paste it into Windows. That installs malware. Never paste it.');
  else if (s.clip) add('warn', 'clip', 'Tried to change your clipboard', 'It did so without anyone pressing a copy button. Nothing was changed.');
  for (const t of ctx.tried || []) {
    if (t.kind === 'download') add('high', 'download', 'Tried to download a file by itself', String(t.text).slice(0, 120) + '. Nothing was saved.');
    if (t.kind === 'app') add('warn', 'app', 'Tried to open another program', String(t.text).slice(0, 120));
    if (t.kind === 'popup') add('warn', 'popup', 'Tried to open a window by itself', String(t.text).slice(0, 160));
    if (t.kind === 'perm') add('info', 'perm', 'Asked for a permission straight away', String(t.text).slice(0, 80) + '. Refused.');
    if (t.kind === 'moved') add('info', 'moved', 'Moved on to another address by itself', String(t.text).slice(0, 200));
  }
  if (s.trap) add('warn', 'trap', 'Fills your Back button history', 'It added ' + s.trap + ' entries by itself, which stops you from leaving with Back.');
  if (s.alert) add('warn', 'alert', 'Shows pop-up messages by itself', 'Scare pages use these to keep you from leaving.');
  if (s.fp >= 2) add('info', 'fp', 'Takes a fingerprint of your browser', 'It reads small differences in how your PC draws or sounds, so it can recognise you without cookies.');
  if (s.keys) add('info', 'keys', 'Listens to the keys you press on the whole page', 'Needed for shortcuts, but also how key loggers work. See above whether anything was sent.');
  if (s.evals > 5) add('info', 'eval', 'Builds and runs code from text', s.evals + ' times. Some advert scripts do this; so does malware that hides itself.');
  /* what it is doing, in plain sentences */
  doing.push('Made ' + list.length + ' connection' + (list.length === 1 ? '' : 's') + ' to ' + hosts(list).length + ' server' + (hosts(list).length === 1 ? '' : 's') + '; ' + hosts(third).length + ' of them belong to other sites.');
  const open = reached.filter(e => e.state === 'open'); if (open.length) doing.push(open.length + ' still open: ' + [...new Set(open.map(e => e.host + ' (' + (TYPE[e.type] || 'other') + ')'))].slice(0, 5).join(', ') + '.');
  const tr = hosts(list.filter(e => ctx.tracker(e.host))); if (tr.length) doing.push('Known advert or tracking servers: ' + tr.slice(0, 6).join(', ') + '.');
  const bl = list.filter(e => e.state === 'blocked').length; if (bl) doing.push('Silos stopped ' + bl + ' of its connections.');
  return Object.assign({ doing }, sum(F));
}
function sum(F) { const o = { high: 0, warn: 1, info: 2 }; F.sort((a, b) => o[a.level] - o[b.level]); return { findings: F, verdict: F.some(x => x.level === 'high') ? 'danger' : F.some(x => x.level === 'warn') ? 'suspicious' : 'ok' }; }
/* Does a request carry the made-up text, plainly or lightly disguised? */
function carries(text, secret) {
  if (!text || !secret) return false; const b = Buffer.from(secret), rev = [...secret].reverse().join(''), t = String(text); let d = t; try { d = decodeURIComponent(t.replace(/\+/g, ' ')); } catch (e) { /* keep */ }
  const forms = [secret, rev, encodeURIComponent(secret), b.toString('hex')];
  for (let i = 0; i < 3; i++) { const x = Buffer.concat([Buffer.alloc(i), b]).toString('base64').replace(/=+$/, ''); forms.push(x.slice(i ? i + 1 : 0, -2)); }
  const lo = (t + '\n' + d).toLowerCase(), url = t.replace(/-/g, '+').replace(/_/g, '/');
  return forms.some((f, i) => i < 4 ? lo.includes(f.toLowerCase()) : t.includes(f) || d.includes(f) || url.includes(f));
}
function reportText(r) { return ['Silos site test', 'Address: ' + r.url, r.final && r.final !== r.url ? 'Ended at: ' + r.final : '', 'Result: ' + ({ ok: 'nothing harmful seen', suspicious: 'be careful', danger: 'dangerous' }[r.verdict] || r.verdict), '', ...r.findings.map(f => '[' + f.level + '] ' + f.title + ': ' + f.text), '', ...r.doing, '', 'A test can miss things. It is not a guarantee.'].filter((x, i, a) => x || a[i - 1]).join('\n'); }
/* Which code asked for a connection. The engine reports it separately from the request itself, so the two are matched by address and time. */
const bare = u => String(u).split('#')[0];
function matchInit(list, e) { let best = null; for (const x of list) { if (x.used && x.used !== e.seq) continue; if (x.url !== bare(e.url)) continue; const d = Math.abs(x.t - e.t); if (d < 5000 && (!best || d < Math.abs(best.t - e.t))) best = x; } if (best) best.used = e.seq; return best; }
/* the functions that led to it, the nearest first, across timers and promises */
function frames(init) { const out = []; for (let s = init && init.stack, n = 0; s && n < 8; s = s.parent, n++) for (const f of s.callFrames || []) if (out.length < 12) out.push({ fn: f.functionName || '', url: f.url || '', line: f.lineNumber || 0, col: f.columnNumber || 0, scriptId: f.scriptId || '' }); return out; }
const fileOf = u => { if (!u) return 'code built from text'; try { const x = new URL(u); return x.protocol === 'data:' || x.protocol === 'blob:' ? x.protocol + ' script' : x.hostname + (x.pathname.length > 80 ? '/…' + x.pathname.slice(-70) : x.pathname); } catch (e) { return String(u).slice(0, 80); } };
/* a readable piece of the source around one spot; scripts squeezed onto one line are cut around the spot. line and col count from 0 */
function excerpt(src, line, col) {
  const L = String(src).split(/\r\n|\n|\r/); if (line < 0 || line >= L.length) return null; const cut = s => s.length > 300 ? s.slice(0, 300) + ' …' : s, at = L[line];
  if (at.length > 400) { const c = Math.max(0, Math.min(col || 0, at.length)), a = Math.max(0, c - 250), b = Math.min(at.length, c + 350); return { before: (a ? '… ' : '') + at.slice(a, c), hit: at.slice(c, Math.min(b, c + 120)), after: at.slice(Math.min(b, c + 120), b) + (b < at.length ? ' …' : '') }; }
  return { before: L.slice(Math.max(0, line - 5), line).map(x => cut(x) + '\n').join(''), hit: at, after: L.slice(line + 1, line + 6).map(x => '\n' + cut(x)).join('') };
}
module.exports = { matchInit, frames, fileOf, excerpt, bare, Live, judge, sum, beacons, carries, reportText, TYPE, isIp };
