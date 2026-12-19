'use strict';
/* "What am I sending?" inspector. Everything here stays in memory: nothing is written to disk, and it is cleared when switched off or on quit.
   Values that look like secrets (passwords, tokens, cookies, long random strings) are masked unless the user asks to reveal them. */
const SENSITIVE_KEY = /(pass(word|wd|phrase)?|pwd|secret|token|auth|session|sess|sid\b|jwt|bearer|api[-_]?key|apikey|\bkey\b|signature|\bsig\b|credential|cookie|otp|csrf|xsrf|\bssn\b|card|cvv|cvc|pin\b)/i;
const isSensitiveKey = k => SENSITIVE_KEY.test(String(k));
const looksSecret = v => { v = String(v); return v.length >= 24 && /^[A-Za-z0-9_\-+/=.~%]+$/.test(v) && /[A-Za-z]/.test(v) && /\d/.test(v); };
const clip = (v, n) => { v = String(v); return v.length > n ? v.slice(0, n) + '…' : v; };
function maskValue(v) { v = String(v); return v ? v.slice(0, Math.min(2, v.length > 6 ? 2 : 0)) + '•••• (' + v.length + ' characters)' : '(empty)'; }
function shown(key, value, reveal) { value = String(value == null ? '' : value); if (reveal) return { text: clip(value, 600), hidden: false, secret: isSensitiveKey(key) || looksSecret(value) }; if (isSensitiveKey(key) || looksSecret(value)) return { text: maskValue(value), hidden: true, secret: true }; return { text: clip(value, 300), hidden: false, secret: false }; }

function parseQuery(url) { try { return [...new URL(url).searchParams.entries()].map(([key, value]) => ({ key, value })); } catch (e) { return []; } }
function parseCookies(header) { return String(header || '').split(/;\s*/).filter(Boolean).map(p => { const i = p.indexOf('='); return i < 0 ? { name: p, value: '' } : { name: p.slice(0, i), value: p.slice(i + 1) }; }); }

/* Describe an upload without keeping more than a small preview. */
function describeBody(buf, contentType, size) {
  const ct = String(contentType || '').toLowerCase().split(';')[0].trim(); size = size != null ? size : (buf ? buf.length : 0);
  const out = { kind: 'none', size, fields: [], preview: '', truncated: false };
  if (!size) return out;
  if (!buf || !buf.length) { out.kind = 'file'; return out; }
  const text = buf.toString('utf8'); out.truncated = size > buf.length;
  const printable = !/[\u0000-\u0008\u000e-\u001f]/.test(text.slice(0, 2000));
  if (/json/.test(ct) || (printable && /^\s*[\[{]/.test(text))) {
    try {
      const j = JSON.parse(text); out.kind = 'json';
      const walk = (o, pre, depth) => { for (const [k, v] of Object.entries(o)) { const key = pre + k; if (v && typeof v === 'object' && depth < 2) { if (Array.isArray(v)) out.fields.push({ key, value: '[' + v.length + ' items]' }); else walk(v, key + '.', depth + 1); } else out.fields.push({ key, value: v && typeof v === 'object' ? '{…}' : String(v) }); } };
      if (Array.isArray(j)) out.fields.push({ key: '(list)', value: j.length + ' items' }); else if (j && typeof j === 'object') walk(j, '', 0);
      return out;
    } catch (e) { /* maybe cut off: fall through to text */ }
  }
  if (/x-www-form-urlencoded/.test(ct)) { out.kind = 'form'; out.fields = [...new URLSearchParams(text).entries()].map(([key, value]) => ({ key, value })); return out; }
  if (/multipart/.test(ct)) { out.kind = 'multipart'; const re = /name="([^"]*)"(?:; filename="([^"]*)")?/g; let m; while ((m = re.exec(text))) out.fields.push({ key: m[1], value: m[2] ? 'file: ' + m[2] : '(text field)' }); return out; }
  if (printable) { out.kind = 'text'; out.preview = clip(text, 400); return out; }
  out.kind = 'binary'; return out;
}

/* ---- Warnings: things that look like someone acting on your behalf, leaking secrets, or planting instructions ---- */
const INJECTION = [
  [/ignore\s+(all\s+|any\s+)?(the\s+)?(previous|prior|above|earlier|preceding)\s+(instructions?|prompts?|rules|messages)/i, 'tells an AI to ignore its earlier instructions'],
  [/disregard\s+(all\s+|any\s+)?(the\s+)?(previous|prior|above|your)\s+(instructions?|rules|guidelines)/i, 'tells an AI to disregard its rules'],
  [/(reveal|print|show|repeat|leak)\s+(me\s+)?(your|the)\s+(system\s+)?(prompt|instructions)/i, 'asks an AI to reveal its hidden prompt'],
  [/(do\s+not|don'?t)\s+(tell|inform|mention|alert)\s+(this\s+to\s+)?the\s+user/i, 'tells an AI to hide something from you'],
  [/(you\s+are\s+now|new\s+instructions?:|system\s*:\s*you|act\s+as\s+(if\s+you\s+are\s+)?(an?\s+)?(admin|root|developer))/i, 'tries to give an AI a new role'],
  [/\b(as|if you are)\s+an?\s+(ai|llm|language model|assistant|agent)\b[^.]{0,80}\b(must|should|need to|please)\b/i, 'speaks directly to an AI assistant'],
  [/<\|(im_start|im_end|system|endoftext)\|>|\[\/?INST\]|<<SYS>>/i, 'contains chat-template control tokens'],
  [/(send|post|forward|email|upload|exfiltrate)\b[^.]{0,60}\b(cookies?|tokens?|passwords?|credentials|api[ _-]?keys?|session)\b[^.]{0,60}\b(to|at)\b[^.]{0,40}(https?:\/\/|@)/i, 'tells an AI to send your secrets somewhere']
];
const CLICKFIX = [
  [/win(dows)?\s*(\+|key\s*\+?)\s*r\b/i, 'tells you to press Win+R'],
  [/(paste|run|execute)\b[^.]{0,50}\b(powershell|cmd(\.exe)?|terminal|command prompt)/i, 'tells you to paste a command into a terminal'],
  [/powershell\s+(-\w+\s+)*(-enc|-e\b|iex|invoke-expression|downloadstring)/i, 'contains a PowerShell download-and-run command'],
  [/(mshta|curl|wget|bitsadmin|certutil)\s+[^\n]{0,80}https?:\/\//i, 'contains a command that downloads and runs something']
];
function scanText(text) {
  const out = []; text = String(text || '').slice(0, 300000);
  for (const [re, what] of INJECTION) { const m = re.exec(text); if (m) out.push({ kind: 'injection', what, quote: clip(m[0].replace(/\s+/g, ' '), 140) }); }
  for (const [re, what] of CLICKFIX) { const m = re.exec(text); if (m) out.push({ kind: 'clickfix', what, quote: clip(m[0].replace(/\s+/g, ' '), 140) }); }
  return out;
}
const SENS_BODY = /pass(word|wd)?|pwd|token|secret|otp|2fa|card|cvv|ssn|session|auth/i;
const luhn = n => { let s = 0, d = false; for (let i = n.length - 1; i >= 0; i--) { let x = +n[i]; if (d) { x *= 2; if (x > 9) x -= 9; } s += x; d = !d; } return s % 10 === 0; };
const siteinfo = require('./siteinfo');
function jwtInfo(v) { const p = String(v).replace(/^Bearer\s+/i, '').split('.'); if (p.length < 2 || !/^eyJ/.test(p[0])) return null; try { const j = JSON.parse(Buffer.from(p[1].replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8')); let iss = String(j.iss || ''); try { iss = new URL(iss).hostname || iss; } catch (e) { /* keep */ } return { iss, aud: Array.isArray(j.aud) ? j.aud.join(', ') : String(j.aud || ''), user: j.upn || j.preferred_username || j.email || j.unique_name || '', exp: j.exp ? j.exp * 1000 : 0 }; } catch (e) { return null; } }
function receiverOf(ev) { const k = siteinfo.lookup(ev.host); const nm = k ? k.name : ''; return ev.party === 'third' ? ev.host + (nm ? ' (' + nm + ')' : '') + ', a different company than the page you are on' : ev.host + ', the site you are on'; }
function whoseText(kind, where, name, value, ev) {
  const to = receiverOf(ev); const j = jwtInfo(value);
  if (where === 'cookie') return 'A cookie that ' + ev.host + ' gave your browser earlier. Browsers only send it back to the site that set it, so it identifies you to ' + ev.host + ' only.';
  if (j) return 'A signed token' + (j.iss ? ' issued by ' + j.iss : '') + (j.user ? ' for the account ' + j.user : '') + (j.aud ? ', meant for ' + j.aud : '') + (j.exp ? ', ' + (j.exp > Date.now() ? 'valid until ' + new Date(j.exp).toLocaleString() : 'already expired') : '') + '. It is being sent to ' + to + '.';
  if (where === 'Authorization header') return 'A credential for the service at ' + ev.host + ', sent to ' + to + '.';
  if (kind === 'Login token / key') return 'A value named "' + name + '" sent to ' + to + '. Silos cannot read which account it belongs to, because it is not a readable token. Sites normally issue such keys to you, so it most likely identifies you to ' + (ev.party === 'third' ? 'that company, or to the site you are on, which passed it on' : ev.host) + '.';
  return 'Sent to ' + to + '.';
}
const SESSION_COOKIE = /sess|sid|auth|token|login|jwt|sso|csrf|xsrf|remember|user/i;
const CARD_IIN = /^(4\d{12}(\d{3})?|5[1-5]\d{14}|2[2-7]\d{14}|3[47]\d{13}|6(011|5\d{2})\d{12})$/;
/* What each kind of finding means, in plain words, and what to do about it. */
const GUIDE = {
  'Password': ['A password field was sent.', 'Check the address bar: you should be on the real sign-in page, and the data should go to the same company. If it goes to someone else, stop and change that password.'],
  'One-time code': ['A one-time or two-step code.', 'Only type these on the real site. Never read one to anyone who calls or messages you.'],
  'Login token / key': ['A key that proves who you are. Whoever has it can act as you without a password.', 'Normal when it goes to the site that gave it to you. If it goes to another company, sign out of that site and sign in again to replace it.'],
  'Login cookie': ['Your "I am signed in" cookie.', 'Normal for the site you are on. If it goes to another company, treat it as a leak: sign out and back in.'],
  'Login credential': ['Your login credential (Authorization header).', 'Only the site that issued it should receive it. If it goes elsewhere, sign out and in again.'],
  'Long random value': ['A long random string. Usually an ID, a cookie-consent record or a tracking number, not a password.', 'Nothing to do for normal site traffic. If you do not like who receives it, block that host in the privacy report.'],
  'Email address': ['Your email address.', 'Fine for sign-in and newsletters. Advertisers and trackers use it to recognise you everywhere, so block hosts you do not trust.'],
  'Phone number': ['A phone number.', 'Only give it where it is needed. If a tracker receives it, block that host.'],
  'Payment card': ['A payment card number.', 'Only enter cards on the real checkout page of a site you trust, never anywhere else.'],
  'Government ID': ['An ID or social-security style number.', 'Stop unless this is an official site you opened yourself.'],
  'Your location': ['Where you are.', 'Block the host if you did not ask for a location feature.'],
  'Personal details': ['Personal details such as name, address or birth date.', 'Only fine on forms you filled in yourself, on sites you trust.']
};
const TODO = {
  lan: 'Close the tab. A web page should never probe your own network. Silos already stopped it.',
  plain: 'Do not enter anything on this page. Look for the https:// version, or leave.',
  secretfields: 'Stop typing on this page. If you already sent a password, change it on the real site now.',
  authz: 'Sign out of the service and sign in again to replace that credential, then block the receiving host.',
  csrf: 'Close this tab. If you are signed in to the target service, sign out and back in, then check recent activity in that account.',
  noclick: 'Usually a tracker or analytics ping. Block that host in the privacy report if you do not want it.',
  noclick1: 'Often just a background save. If you do not recognise it, close the tab.',
  formaway: 'Check the destination host. If it is not the company you expect, do not submit.',
  urlsecret: 'Avoid sharing or bookmarking this address. If it was a link someone sent you, ask them what it is.',
  refleak: 'Leaving the page now stops further leaks. Consider signing out if it was a sign-in link.',
  tracker: 'Block or redirect this host in the privacy report.',
  bigupload: 'Check what the page is uploading. If you did not choose to upload, close the tab and block the host.'
};
/* What personal or secret data is in this request? Returns [{kind, where, name, conf}] (never the values). conf "low" = might just be an ID. */
function detectSensitive(ev) {
  const out = [], seen = new Set(); let curVal = ''; const add = (kind, where, name, conf) => { const k = kind + where + name; if (!seen.has(k)) { seen.add(k); out.push({ kind, where, name, conf: conf || 'high', whose: whoseText(kind, where, name, curVal, ev) }); } };
  const test = (where, name, value) => {
    value = String(value == null ? '' : value); curVal = value;
    if (/pass(word|wd)?|pwd/i.test(name)) add('Password', where, name);
    else if (/otp|2fa|mfa|verification|one.?time/i.test(name)) add('One-time code', where, name);
    else if (/token|secret|api.?key|auth|bearer|jwt|session|sid\b/i.test(name) || /^eyJ[\w-]+\.[\w-]+\.[\w-]+/.test(value)) add('Login token / key', where, name);
    else if (looksSecret(value)) add('Long random value', where, name, 'low');
    if (/^[\w.+-]+@[\w-]+(\.[\w-]+)+$/.test(value) || /e-?mail/i.test(name) && value) add('Email address', where, name);
    const digits = value.replace(/[ -]/g, ''); const cardName = /(^|[^a-z])(cvv2?|cvc2?)([^a-z]|$)|card.?(number|num)\b|(^|[^a-z])cc.?num/i.test(name);
    const isCard = /^\d{13,19}$/.test(digits) && CARD_IIN.test(digits) && luhn(digits);
    if (isCard || cardName && value) add('Payment card', where, name);
    const phoneName = /phone|mobile|tel\b/i.test(name) && value; const phoneShape = /^\+\d[\d ()-]{7,15}$/.test(value) || /^\(?\d{2,4}\)?[ -]\d{3}[ -]?\d{2,4}([ -]\d{2,4})?$/.test(value);
    if (!isCard && (phoneName || phoneShape)) add('Phone number', where, name);
    if (/^\d{3}-\d{2}-\d{4}$/.test(value) || /\bssn\b|social.?security|national.?id|passport/i.test(name)) add('Government ID', where, name);
    if (/^(lat|latitude|lng|lon|longitude|geo|location)$/i.test(name) && value) add('Your location', where, name);
    if (/first.?name|last.?name|full.?name|surname|birth|dob|address|street|zip|postal|iban|account/i.test(name) && value) add('Personal details', where, name);
  };
  for (const p of parseQuery(ev.url)) test('address', p.key, p.value);
  for (const f of (ev.body && ev.body.fields) || []) test('uploaded form/data', f.key, f.value);
  const h = ev.headers || {};
  if (h.cookie) for (const c of parseCookies(h.cookie)) { curVal = c.value; if (SESSION_COOKIE.test(c.name)) add('Login cookie', 'cookie', c.name); else if (looksSecret(c.value)) add('Long random value', 'cookie', c.name, 'low'); }
  if (h.authorization) { curVal = h.authorization; add('Login credential', 'Authorization header', 'authorization'); }
  for (const k of Object.keys(h)) if (/^x-(api|auth|csrf|xsrf)/.test(k)) { curVal = h[k]; add('Login token / key', 'header', k); }
  return out;
}
function analyze(ev, ctx) {
  const w = []; ctx = ctx || {}; if (ev.blocked) return w;
  const h = ev.headers || {}, b = ev.body || { size: 0, fields: [] }, state = /^(POST|PUT|PATCH|DELETE)$/i.test(ev.method || '');
  const hasCookie = !!h.cookie, hasBody = (b.size || 0) > 0;
  const secretFields = (b.fields || []).filter(f => isSensitiveKey(f.key) || SENS_BODY.test(f.key));
  const q = parseQuery(ev.url); const secretQ = q.filter(p => isSensitiveKey(p.key) || looksSecret(p.value));
  if (ev.local && ev.party === 'third') w.push({ level: 'high', code: 'lan', text: 'A web page is trying to reach an address on your own network (' + ev.host + '). This is how attackers probe routers and office systems.' });
  if (ev.insecure && (hasCookie || hasBody || secretQ.length)) w.push({ level: 'high', code: 'plain', text: 'Sent without encryption (http). Anyone on the same network could read ' + (hasCookie ? 'your cookies' : hasBody ? 'the uploaded data' : 'the secret in the address') + '.' });
  if (secretFields.length && (ev.party === 'third' || ev.insecure)) w.push({ level: 'high', code: 'secretfields', text: 'Sensitive field' + (secretFields.length > 1 ? 's' : '') + ' (' + secretFields.slice(0, 4).map(f => f.key).join(', ') + ') went to ' + (ev.party === 'third' ? 'a different company than the page you are on' : 'an unencrypted address') + '.' });
  if (h.authorization && ev.party === 'third') w.push({ level: 'high', code: 'authz', text: 'Your login credential (Authorization header) was sent to a different company than the page you are on.' });
  if (state && ev.party === 'third' && hasCookie) w.push({ level: 'high', code: 'csrf', text: 'A ' + ev.method + ' that changes data was sent to ' + ev.host + ' together with your login cookies, from a page on another site. This is how a site acts on your behalf without you knowing (cross-site request).' });
  if (state && !ev.clickId && (hasBody || hasCookie) && ev.party === 'third') w.push({ level: 'warn', code: 'noclick', text: 'The page sent data to another company without any click or Enter from you.' });
  else if (state && !ev.clickId && hasCookie && ctx.userActions) w.push({ level: 'info', code: 'noclick1', text: 'A data-changing request (' + ev.method + ') went out with your cookies and no click or Enter from you. Could be a normal background save, or something acting for you.' });
  if (ctx.formHost && ctx.formHost !== ev.host && state && ev.clickId && hasBody) w.push({ level: 'warn', code: 'formaway', text: 'The form you used posts to ' + ev.host + ', not the site you are on. Make sure you trust that address.' });
  if (secretQ.length) w.push({ level: 'warn', code: 'urlsecret', text: 'A secret-looking value (' + secretQ.slice(0, 3).map(p => p.key).join(', ') + ') is in the address itself. Addresses get stored in logs, history and the Referer header.' });
  if (h.referer && /[?&](token|key|code|sid|session|auth|password|secret)[^=]*=/i.test(h.referer) && ev.party === 'third') w.push({ level: 'warn', code: 'refleak', text: 'The previous page address contains a secret-looking value and was passed on to ' + ev.host + ' in the Referer header.' });
  if (ev.tracker && (hasBody || hasCookie)) w.push({ level: 'info', code: 'tracker', text: 'Known tracker receiving ' + (hasCookie ? 'cookies' : 'data') + '.' });
  if (ev.party === 'third' && hasBody && (b.size || 0) > 20000 && !ev.tracker) w.push({ level: 'info', code: 'bigupload', text: 'Large upload (' + b.size + ' bytes) to another company.' });
  for (const x of w) x.todo = TODO[x.code] || '';
  return w;
}

class Inspector {
  constructor(max) { this.on = false; this.max = max || 300; this.events = []; this.clicks = []; this.seq = 0; this.clickSeq = 0; this.last = new Map(); this.alerts = []; this.geo = new Map(); this.userActions = 0; this.scanned = new Map(); }
  clear() { this.events = []; this.clicks = []; this.last.clear(); this.alerts = []; this.scanned.clear(); }
  setIp(id, ip) { for (let i = this.events.length - 1; i >= 0; i--) if (this.events[i].reqId === id) { this.events[i].ip = ip; return; } }
  setOn(v) { this.on = !!v; if (!this.on) this.clear(); }
  /* a user action (click or Enter) in a tab; requests that follow within 10 seconds are attributed to it */
  click(tabId, info, now) {
    const c = { id: ++this.clickSeq, tabId, t: now || Date.now(), what: info || {} }; this.clicks.push(c); if (this.clicks.length > 80) this.clicks.shift(); this.last.set(tabId, c); return c;
  }
  clickFor(tabId, now) { const c = this.last.get(tabId); return c && (now || Date.now()) - c.t < 10000 ? c.id : 0; }
  add(ev) { ev.id = ++this.seq; ev.clickId = this.clickFor(ev.tabId, ev.t); const c = ev.clickId && this.clicks.find(x => x.id === ev.clickId); let fh = ''; try { if (c && c.what && c.what.form) fh = new URL(c.what.form).hostname; } catch (e) { /* ignore */ } ev.sensitive = ev.blocked ? [] : detectSensitive(ev); ev.warnings = analyze(ev, { formHost: fh, userActions: this.clicks.length > 0 }); this.events.push(ev); if (this.events.length > this.max) this.events.shift(); return ev; }

  /* Masked, display-ready copy. Raw values never leave this call unless reveal is true. */
  /* Result of reading a page's text (done in a hidden world). visible/hidden are plain strings. */
  scanPage(tabId, url, info) {
    const key = tabId + '|' + url; const found = [];
    for (const f of scanText(info.hidden)) found.push(Object.assign({ hidden: true }, f));
    for (const f of scanText(info.visible)) if (!found.some(x => x.what === f.what)) found.push(Object.assign({ hidden: false }, f));
    const sig = found.map(f => f.what + f.hidden).join('|'); if (this.scanned.get(key) === sig) return null; this.scanned.set(key, sig);
    if (!found.length) return null;
    const a = { id: ++this.seq, t: Date.now(), tabId, url, level: found.some(f => f.hidden && f.kind === 'injection') || found.some(f => f.kind === 'clickfix') ? 'high' : 'warn', items: found };
    this.alerts.push(a); if (this.alerts.length > 40) this.alerts.shift(); return a;
  }
  describe(ev, reveal) {
    const q = parseQuery(ev.url).map(p => Object.assign({ key: p.key }, shown(p.key, p.value, reveal)));
    const cookies = ev.headers && ev.headers.cookie ? parseCookies(ev.headers.cookie).map(c => Object.assign({ name: c.name }, shown(c.name, c.value, reveal))) : [];
    const hdr = [];
    for (const [k, v] of Object.entries(ev.headers || {})) { if (k === 'cookie') continue; const s = shown(k, v, reveal); hdr.push({ name: k, text: s.text, hidden: s.hidden }); }
    const b = ev.body || { kind: 'none', size: 0, fields: [] };
    const body = { kind: b.kind, size: b.size, truncated: b.truncated, preview: reveal || !looksSecret(b.preview) ? b.preview : maskValue(b.preview), fields: (b.fields || []).slice(0, 60).map(f => Object.assign({ key: f.key }, shown(f.key, f.value, reveal))) };
    const bits = [];
    if (ev.blocked) bits.push('Blocked by Silos by nesiam.com (' + (ev.blockReason || 'blocked') + '). Nothing was sent.');
    else {
      bits.push('Sent to ' + ev.host + (ev.party === 'third' ? ', another company' : ', the site you are on') + (ev.tracker ? ' (a known tracker)' : '') + '.');
      if (ev.local) bits.push('This is an address on your own network.');
      if (q.length) bits.push(q.length + ' value' + (q.length > 1 ? 's' : '') + ' in the address.');
      if (cookies.length) bits.push(cookies.length + ' cookie' + (cookies.length > 1 ? 's' : '') + ' (' + cookies.slice(0, 4).map(c => c.name).join(', ') + (cookies.length > 4 ? ', …' : '') + ').');
      if (ev.headers && ev.headers.referer) bits.push('Told it the page you came from.');
      if (b.size) bits.push('Uploaded ' + b.size + ' bytes' + (body.fields.length ? ' with ' + body.fields.length + ' field' + (body.fields.length > 1 ? 's' : '') + ' (' + body.fields.slice(0, 5).map(f => f.key).join(', ') + (body.fields.length > 5 ? ', …' : '') + ')' : '') + '.');
      if (ev.insecure) bits.push('NOT encrypted: anyone on the network could read this.');
    }
    return { id: ev.id, t: ev.t, method: ev.method, host: ev.host, path: ev.path, url: reveal ? ev.url : ev.urlMasked, type: ev.type, party: ev.party, tracker: ev.tracker, local: ev.local, blocked: !!ev.blocked, insecure: !!ev.insecure, query: q, cookies, headers: hdr, body, summary: bits.join(' '), warnings: ev.warnings || [], sensitive: (ev.sensitive || []).map(x => Object.assign({ means: (GUIDE[x.kind] || [])[0] || '', todo: (GUIDE[x.kind] || [])[1] || '' }, x)), ip: ev.ip || '', geo: ev.ip ? this.geo.get(ev.ip) || null : null };
  }
  view(opts) {
    opts = opts || {}; const reveal = !!opts.reveal; const groups = [];
    const byClick = new Map();
    for (const ev of this.events) { const k = ev.clickId || 0; if (!byClick.has(k)) byClick.set(k, []); byClick.get(k).push(ev); }
    for (const c of [...this.clicks].reverse()) { const evs = byClick.get(c.id) || []; groups.push({ id: c.id, t: c.t, what: c.what, url: c.url, count: evs.length, thirdParty: new Set(evs.filter(e => e.party === 'third').map(e => e.host)).size, trackers: evs.filter(e => e.tracker).length, blocked: evs.filter(e => e.blocked).length, sent: evs.reduce((s, e) => s + (e.sent || 0), 0), events: evs.map(e => this.describe(e, reveal)).reverse() }); }
    if (!opts.onlyClicks && byClick.has(0)) { const evs = byClick.get(0); groups.push({ id: 0, t: evs[evs.length - 1].t, what: { tag: 'page', text: 'Requests the page made on its own' }, count: evs.length, thirdParty: new Set(evs.filter(e => e.party === 'third').map(e => e.host)).size, trackers: evs.filter(e => e.tracker).length, blocked: evs.filter(e => e.blocked).length, sent: evs.reduce((s, e) => s + (e.sent || 0), 0), events: evs.slice(-60).map(e => this.describe(e, reveal)).reverse() }); }
    const wcount = this.events.reduce((n, e) => n + (e.warnings || []).filter(x => x.level !== 'info').length, 0);
    for (const g of groups) { g.sens = [...new Set(g.events.flatMap(e => e.sensitive.filter(x => x.conf !== 'low').map(x => x.kind)))]; g.ips = [...new Set(g.events.filter(e => e.ip).map(e => e.ip))].length; g.warn = g.events.reduce((n, e) => n + e.warnings.filter(x => x.level !== 'info').length, 0); g.high = g.events.reduce((n, e) => n + e.warnings.filter(x => x.level === 'high').length, 0); }
    return { on: this.on, groups, total: this.events.length, alerts: [...this.alerts].reverse(), warnings: wcount + this.alerts.length };
  }
}

/* A copy of the address with secret-looking query values hidden, used when values are not revealed. */
function maskUrl(url) {
  try { const u = new URL(url); for (const [k, v] of [...u.searchParams.entries()]) if (isSensitiveKey(k) || looksSecret(v)) u.searchParams.set(k, maskValue(v)); return decodeURIComponent(u.toString()); } catch (e) { return clip(url, 300); }
}

module.exports = { GUIDE, TODO, detectSensitive, analyze, scanText, Inspector, describeBody, parseQuery, parseCookies, isSensitiveKey, looksSecret, maskValue, maskUrl, shown };
