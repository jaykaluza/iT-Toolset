'use strict';
/* Checks for an email address you pressed and held on a page. Pure logic only (no network): the browser does the lookups and hands the answers here.
   Only the domain part is ever looked up; the part before the @ never leaves the computer. */
const EMAIL_RE = /[A-Za-z0-9._%+'À-￿-]{1,64}@(?:[A-Za-z0-9¡-￿](?:[A-Za-z0-9¡-￿-]{0,61}[A-Za-z0-9¡-￿])?\.)+[A-Za-z¡-￿][A-Za-z0-9¡-￿-]{1,62}/g;
const FREE = new Set(['gmail.com', 'googlemail.com', 'yahoo.com', 'ymail.com', 'outlook.com', 'hotmail.com', 'live.com', 'msn.com', 'aol.com', 'icloud.com', 'me.com', 'mac.com', 'proton.me', 'protonmail.com', 'pm.me', 'gmx.com', 'gmx.net', 'mail.com', 'zoho.com', 'yandex.com', 'yandex.ru', 'mail.ru', 'qq.com', '163.com', '126.com', 'web.de', 'tutanota.com', 'tuta.io', 'fastmail.com']);
const DISPOSABLE = new Set(['mailinator.com', 'guerrillamail.com', 'guerrillamail.net', 'guerrillamail.org', 'sharklasers.com', 'grr.la', '10minutemail.com', '10minutemail.net', 'tempmail.com', 'temp-mail.org', 'temp-mail.io', 'throwawaymail.com', 'yopmail.com', 'yopmail.net', 'trashmail.com', 'getnada.com', 'nada.email', 'maildrop.cc', 'dispostable.com', 'fakeinbox.com', 'mailnesia.com', 'mintemail.com', 'emailondeck.com', 'tempail.com', 'moakt.com', 'burnermail.io', 'mohmal.com', 'spam4.me', 'tmpmail.org', 'tmpmail.net', 'discard.email', 'mailcatch.com', 'inboxkitten.com', 'tempr.email']);
const ROLE = /^(admin|administrator|info|support|help|helpdesk|service|sales|billing|accounts?|payments?|security|noreply|no-reply|donotreply|postmaster|webmaster|abuse|hr|careers|office|contact|hello|team|it|ceo|finance)$/i;
const BRANDS = /(microsoft|office ?365|outlook|paypal|amazon|apple|google|netflix|dhl|fedex|ups|usps|dropbox|docusign|adobe|linkedin|facebook|instagram|whatsapp|bank|wells fargo|chase|hsbc|barclays|santander|citi)/i;

function findEmail(text) { const m = String(text || '').match(EMAIL_RE); return m ? m[0] : ''; }
/* "mailto:Name <a@b.com>?subject=x" or "a@b.com" -> the first address. */
function fromMailto(href) {
  let s = String(href || '').replace(/^mailto:/i, ''); const q = s.indexOf('?'); if (q >= 0) s = s.slice(0, q);
  try { s = decodeURIComponent(s); } catch (e) { /* keep raw */ }
  return findEmail(s.split(/[,;]/)[0]);
}
function parseAddress(raw) {
  const s = String(raw || '').trim(); const at = s.lastIndexOf('@');
  if (at < 1 || at === s.length - 1 || s.length > 254) return { ok: false, reason: 'This does not look like a valid email address.' };
  const local = s.slice(0, at), domain = s.slice(at + 1).toLowerCase().replace(/\.$/, '');
  if (local.length > 64 || /\.\./.test(local) || /^\.|\.$/.test(local) || !/^[^\s@]+$/.test(domain) || !domain.includes('.')) return { ok: false, reason: 'This does not look like a valid email address.' };
  let ascii = domain; try { ascii = require('url').domainToASCII(domain) || domain; } catch (e) { /* keep */ }
  return { ok: true, local, domain, ascii: ascii.toLowerCase(), unicode: /[^\x00-\x7f]/.test(domain) || /(^|\.)xn--/.test(domain), localUnicode: /[^\x00-\x7f]/.test(local) };
}
/* Does what the page SHOWS match where the link really goes? */
function compareShown(shown, p) {
  const notes = []; const t = String(shown || '').replace(/\s+/g, ' ').trim(); if (!t || !p.ok) return { match: null, notes };
  const e = findEmail(t);
  if (e) {
    const pe = parseAddress(e);
    if (pe.ok && (pe.ascii !== p.ascii || pe.local.toLowerCase() !== p.local.toLowerCase())) {
      const sameDomain = pe.ascii === p.ascii;
      notes.push({ level: sameDomain ? 'warn' : 'high', text: 'The page shows "' + e + '" but the link really uses "' + p.local + '@' + p.domain + '". ' + (sameDomain ? 'Same site, different mailbox.' : 'A different site: this is a common trick to send you to someone else.') });
      return { match: false, notes };
    }
    return { match: true, notes };
  }
  const d = (t.match(/\b([a-z0-9-]+(?:\.[a-z0-9-]+)+)\b/i) || [])[1];
  if (d && d.toLowerCase().replace(/^www\./, '') !== p.ascii && !p.ascii.endsWith('.' + d.toLowerCase().replace(/^www\./, ''))) {
    notes.push({ level: 'warn', text: 'The page shows the site "' + d + '" but the address is at "' + p.domain + '".' }); return { match: false, notes };
  }
  const b = t.match(BRANDS);
  if (b) { const key = b[1].toLowerCase().replace(/[^a-z]/g, ''); const dom = p.ascii.replace(/[^a-z]/g, ''); if (!dom.includes(key)) { notes.push({ level: FREE.has(p.ascii) ? 'high' : 'warn', text: 'The link text mentions "' + b[1] + '" but the address is at "' + p.domain + '"' + (FREE.has(p.ascii) ? ', a free mailbox anyone can open. Real companies do not write from those.' : ', which does not look like that company.') }); return { match: false, notes }; } }
  return { match: null, notes };
}
/* Facts that need no network. */
function staticChecks(p) {
  const notes = []; let provider = '';
  if (!p.ok) return { notes: [{ level: 'warn', text: p.reason }], provider };
  if (DISPOSABLE.has(p.ascii)) { provider = 'disposable'; notes.push({ level: 'warn', text: p.domain + ' is a throw-away mailbox service. Real organisations do not use it; scammers and spammers do.' }); }
  else if (FREE.has(p.ascii)) { provider = 'free'; notes.push({ level: 'info', text: p.domain + ' is a free public mailbox service, so the address does not prove who is behind it.' }); }
  if (p.unicode) notes.push({ level: 'warn', text: 'The site name uses non-English or special letters (' + p.domain + ' = ' + p.ascii + '). Look-alike letters are used to imitate real sites.' });
  if (p.localUnicode) notes.push({ level: 'warn', text: 'The name before the @ uses unusual letters that can imitate a normal one.' });
  if (ROLE.test(p.local)) notes.push({ level: 'info', text: '"' + p.local + '" is a shared role mailbox, not a named person.' });
  return { notes, provider };
}
/* RDAP (the public registration record of a domain) -> a short summary. Owner details are usually hidden by privacy rules. */
function parseRdap(j) {
  if (!j || typeof j !== 'object') return null;
  const ev = a => { const e = (j.events || []).find(x => x.eventAction === a); return e && e.eventDate ? e.eventDate : ''; };
  const vc = en => { const v = (en.vcardArray && en.vcardArray[1]) || []; const get = k => { const r = v.find(x => x[0] === k); return r ? (Array.isArray(r[3]) ? r[3].filter(Boolean).join(', ') : String(r[3] || '')) : ''; }; return { name: get('fn'), org: get('org'), country: get('adr') && (v.find(x => x[0] === 'adr') || [])[3] ? [].concat((v.find(x => x[0] === 'adr') || [])[3]).filter(Boolean).slice(-1)[0] || '' : '', email: get('email') }; };
  const role = r => (j.entities || []).find(e => (e.roles || []).includes(r));
  const reg = role('registrar'), own = role('registrant'), abuse = (reg && (reg.entities || []).find(e => (e.roles || []).includes('abuse'))) || null;
  const rv = reg ? vc(reg) : {}, ov = own ? vc(own) : {};
  const redacted = !own || (!ov.name && !ov.org) || /redact|privacy|withheld|not disclosed|data protected|whois ?guard/i.test([ov.name, ov.org].join(' '));
  const ianaId = reg && (reg.publicIds || []).find(x => /iana/i.test(x.type || ''));
  return {
    domain: String(j.ldhName || '').toLowerCase(), registrar: rv.name || '', registrarId: ianaId ? ianaId.identifier : '', abuse: abuse ? vc(abuse).email : '',
    registered: ev('registration'), updated: ev('last changed'), expires: ev('expiration'),
    owner: redacted ? '' : [ov.name, ov.org].filter(Boolean).join(' · '), ownerCountry: redacted ? '' : ov.country || '', ownerHidden: redacted,
    nameservers: (j.nameservers || []).map(n => String(n.ldhName || '').toLowerCase()).filter(Boolean).slice(0, 6), status: (j.status || []).slice(0, 6), dnssec: !!(j.secureDNS && j.secureDNS.delegationSigned)
  };
}
function ageDays(iso, now) { const t = Date.parse(iso); return isFinite(t) ? Math.floor(((now || Date.now()) - t) / 86400e3) : null; }
function ageNotes(rd, now) {
  const notes = []; if (!rd) return notes;
  const d = ageDays(rd.registered, now);
  if (d !== null) {
    if (d < 0) notes.push({ level: 'info', text: 'The registration date looks wrong (in the future).' });
    else if (d < 30) notes.push({ level: 'high', text: 'This domain was registered only ' + d + ' day' + (d === 1 ? '' : 's') + ' ago. Brand-new domains are a classic sign of a scam or phishing sender.' });
    else if (d < 180) notes.push({ level: 'warn', text: 'This domain is young: registered ' + Math.floor(d / 30) + ' months ago. Scam domains are usually used within their first months.' });
  }
  if (rd.expires) { const left = -ageDays(rd.expires, now); if (left >= 0 && left < 30) notes.push({ level: 'info', text: 'The registration runs out in ' + left + ' day' + (left === 1 ? '' : 's') + '.' }); }
  if (rd.status.some(s => /hold|pendingdelete|redemption/i.test(s))) notes.push({ level: 'warn', text: 'The registry marks this domain as on hold or being deleted (' + rd.status.join(', ') + ').' });
  return notes;
}
const rank = { ok: 0, info: 0, warn: 1, suspicious: 1, high: 2, danger: 2 };
function worst(verdict, notes) { let w = rank[verdict] || 0; for (const n of notes || []) w = Math.max(w, rank[n.level] || 0); return w === 2 ? 'danger' : w === 1 ? 'suspicious' : 'ok'; }
module.exports = { findEmail, fromMailto, parseAddress, compareShown, staticChecks, parseRdap, ageDays, ageNotes, worst, FREE, DISPOSABLE };
