'use strict';
/* Check a saved email (.eml, or the headers+body from "Show original") for phishing, with DocuSign impersonation in mind:
   who really sent it, whether the sending server belongs to DocuSign, where every link and button really goes (including
   hidden ones and ones wrapped by mail scanners), what the attachments are, and which pictures need a QR-code scan.
   Pure functions: no network, no Electron. The browser supplies DNS answers and link verdicts through `ctx`. */
const net = require('net');
const policy = require('./policy');
const phish = require('./phish');

const DOCUSIGN = ['docusign.com', 'docusign.net'];          // the only domains DocuSign sends from and signs on
const isDocusignHost = h => DOCUSIGN.some(d => h === d || h.endsWith('.' + d));
const DS_WORDS = /docu\s*sign/i;
const MAX_BYTES = 30e6, MAX_PARTS = 80, MAX_LINKS = 400;

/* ---------- reading the message ---------- */
function unfold(h) { return h.replace(/\r?\n[ \t]+/g, ' '); }
function parseHeaders(block) {
  const m = {}; for (const line of unfold(block).split(/\r?\n/)) { const i = line.indexOf(':'); if (i < 1 || /\s/.test(line.slice(0, i))) continue; const k = line.slice(0, i).toLowerCase(); (m[k] = m[k] || []).push(line.slice(i + 1).trim()); }
  return m;
}
function decodeWords(s) {
  return String(s || '').replace(/=\?([\w-]+)\?([bq])\?([^?]*)\?=/gi, (x, cs, enc, t) => {
    try { const buf = enc.toLowerCase() === 'b' ? Buffer.from(t, 'base64') : qpBuf(t.replace(/_/g, ' ')); return new TextDecoder(cs.toLowerCase(), { fatal: false }).decode(buf); } catch (e) { return t; }
  }).replace(/\?=\s+=\?/g, '');
}
function qpBuf(s) { const out = []; for (let i = 0; i < s.length; i++) { if (s[i] === '=' && /^[0-9A-Fa-f]{2}$/.test(s.substr(i + 1, 2))) { out.push(parseInt(s.substr(i + 1, 2), 16)); i += 2; } else if (s[i] === '=' && /^\r?\n/.test(s.substr(i + 1, 2))) { i += s[i + 1] === '\r' ? 2 : 1; } else out.push(s.charCodeAt(i) & 255); } return Buffer.from(out); }
function param(h, name) {
  const s = String(h || ''); let m = new RegExp(name + '\\*?=\\s*"([^"]*)"', 'i').exec(s) || new RegExp(name + '\\*?=\\s*([^;\\s]+)', 'i').exec(s); if (!m) return '';
  let v = m[1]; const r = /^([\w-]*)'[\w-]*'(.*)$/.exec(v); if (r) { try { v = decodeURIComponent(r[2]); } catch (e) { v = r[2]; } } return decodeWords(v);
}
function decodeBody(buf, enc, charset) {
  enc = String(enc || '').toLowerCase().trim(); let b = buf;
  if (enc === 'base64') b = Buffer.from(buf.toString('latin1').replace(/[^A-Za-z0-9+/=]/g, ''), 'base64'); else if (enc === 'quoted-printable') b = qpBuf(buf.toString('latin1'));
  return b;
}
function toText(b, charset) { try { return new TextDecoder((charset || 'utf-8').toLowerCase(), { fatal: false }).decode(b); } catch (e) { return b.toString('utf8'); } }
function splitPart(buf) {
  const s = buf.toString('latin1'); const m = /\r?\n\r?\n/.exec(s); if (!m) return { head: s, body: Buffer.alloc(0) };
  return { head: s.slice(0, m.index), body: buf.subarray(m.index + m[0].length) };
}
function parseMime(buf, depth, out) {
  if (depth > 8 || out.parts.length > MAX_PARTS) return;
  const { head, body } = splitPart(buf); const h = parseHeaders(head); const ct = (h['content-type'] || ['text/plain'])[0], type = ct.split(';')[0].trim().toLowerCase();
  if (depth === 0) out.headers = h;
  if (/^multipart\//.test(type)) {
    const bd = param(ct, 'boundary'); if (!bd) return; const text = body.toString('latin1'); const marks = []; const re = new RegExp('(?:^|\\r?\\n)--' + bd.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '(--)?[ \\t]*(?=\\r?\\n|$)', 'g'); let m;
    while ((m = re.exec(text))) { marks.push({ at: m.index + m[0].length, start: m.index, end: !!m[1] }); if (m[1]) break; }
    for (let i = 0; i < marks.length - 1; i++) parseMime(body.subarray(marks[i].at + (text[marks[i].at] === '\r' ? 2 : 1), marks[i + 1].start), depth + 1, out);
    return;
  }
  const disp = (h['content-disposition'] || [''])[0], name = param(disp, 'filename') || param(ct, 'name'), cid = ((h['content-id'] || [''])[0] || '').replace(/[<>]/g, '');
  const data = decodeBody(body, (h['content-transfer-encoding'] || [''])[0]);
  const isAtt = !!name || /^attachment/i.test(disp) || (!/^text\/(plain|html)$/.test(type) && !/^message\/rfc822$/.test(type));
  out.parts.push({ type, name, cid, inline: /^inline/i.test(disp), data, charset: param(ct, 'charset'), isAtt });
}
function parseEml(buf) {
  buf = Buffer.isBuffer(buf) ? buf : Buffer.from(String(buf), 'utf8'); if (buf.length > MAX_BYTES) throw new Error('That email is too large to check.');
  const out = { headers: {}, parts: [], html: '', text: '', attachments: [], images: [] }; parseMime(buf, 0, out);
  for (const p of out.parts) {
    if (!p.isAtt && p.type === 'text/html') out.html += toText(p.data, p.charset) + '\n';
    else if (!p.isAtt && p.type === 'text/plain') out.text += toText(p.data, p.charset) + '\n';
    else out.attachments.push(p);
  }
  return out;
}
function looksLikeEml(text) { const t = String(text || ''); return t.length > 120 && /^(received|return-path|from|delivered-to|x-[\w-]+|mime-version|message-id|authentication-results|dkim-signature):/im.test(t.slice(0, 600)) && (t.match(/^[A-Za-z][A-Za-z0-9-]{1,40}:[ \t]/gm) || []).length >= 4; }

/* ---------- addresses and servers ---------- */
function addrOf(v) { v = decodeWords(v || ''); const m = /<([^<>\s]+@[^<>\s]+)>/.exec(v) || /([^\s<>"',;]+@[^\s<>"',;]+)/.exec(v); const addr = m ? m[1].toLowerCase() : ''; const name = v.replace(/<[^>]*>/, '').replace(/^["'\s]+|["'\s]+$/g, '').trim(); return { addr, domain: addr.split('@')[1] || '', name, raw: v }; }
function ipsFromReceived(h) {
  const recv = h.received || []; const res = [];
  for (const line of recv) { const found = line.match(/(?:\[|\(|\s)((?:\d{1,3}\.){3}\d{1,3}|[0-9a-f:]{3,39})(?:\]|\)|\s|;)/gi) || []; const ips = found.map(f => f.replace(/^[\[\(\s]|[\]\)\s;]$/g, '')).filter(x => net.isIP(x) && !policy.isPrivateHost(x)); res.push(ips); }
  return res;   // index 0 = newest hop, last = the hop closest to the sender
}
function authResults(h) {
  const s = (h['authentication-results'] || []).join(' ; ') + ' ; ' + (h['received-spf'] || []).join(' ; ');
  const pick = k => { const m = new RegExp('\\b' + k + '\\s*=\\s*(pass|fail|softfail|neutral|none|temperror|permerror|policy|bestguesspass)', 'i').exec(s); return m ? m[1].toLowerCase() : ''; };
  const spf = pick('spf') || ((h['received-spf'] || [''])[0].split(/\s/)[0] || '').toLowerCase().replace(/[^a-z]/g, '');
  const dkimD = (/dkim\s*=\s*pass[^;]*header\.(?:d|i)=@?([\w.-]+)/i.exec(s) || [])[1] || (/d=([\w.-]+)/i.exec((h['dkim-signature'] || [''])[0]) || [])[1] || '';
  return { spf, dkim: pick('dkim'), dmarc: pick('dmarc'), dkimDomain: String(dkimD).toLowerCase(), present: /\b(spf|dkim|dmarc)\s*=/.test(s) };
}
/* Is this IP allowed to send for `domain` according to its published SPF record? `txt(name)` returns the TXT strings. Follows include/redirect, ip4 and ip6, with the normal 10-lookup limit. */
async function spfAllows(ip, domain, txt) {
  let lookups = 0; const bl = new net.BlockList(); const seen = new Set(); let unresolved = 0;
  async function walk(d) {
    if (seen.has(d) || lookups >= 10) return; seen.add(d); lookups++; let recs = []; try { recs = (await txt(d)).map(a => Array.isArray(a) ? a.join('') : String(a)); } catch (e) { return; }
    const rec = recs.find(r => /^v=spf1\b/i.test(r)); if (!rec) return;
    for (const tok of rec.split(/\s+/).slice(1)) {
      const t = tok.replace(/^[+]/, ''); let m;
      if ((m = /^ip4:([\d.]+)(?:\/(\d+))?$/i.exec(t))) { try { bl.addSubnet(m[1], m[2] ? +m[2] : 32, 'ipv4'); } catch (e) { /* bad record */ } }
      else if ((m = /^ip6:([0-9a-f:]+)(?:\/(\d+))?$/i.exec(t))) { try { bl.addSubnet(m[1], m[2] ? +m[2] : 128, 'ipv6'); } catch (e) { /* bad record */ } }
      else if ((m = /^include:(.+)$/i.exec(t))) await walk(m[1].toLowerCase());
      else if ((m = /^redirect=(.+)$/i.exec(t))) await walk(m[1].toLowerCase());
      else if (/^(a|mx|exists|ptr)\b/i.test(t)) unresolved++;
    }
  }
  await walk(domain.toLowerCase());
  const v = net.isIP(ip); if (!v) return { ok: false, listed: false, unresolved };
  return { ok: bl.check(ip, v === 6 ? 'ipv6' : 'ipv4'), listed: true, unresolved, lookups };
}

/* ---------- the HTML body ---------- */
const HIDE = /display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?![.\d])|font-size\s*:\s*0(?:px|pt|em|%)?(?![.\d])|font-size\s*:\s*1px|max-height\s*:\s*0|max-width\s*:\s*0|mso-hide\s*:\s*all|height\s*:\s*0(?:px)?(?![.\d])|width\s*:\s*0(?:px)?(?![.\d])|line-height\s*:\s*0|text-indent\s*:\s*-\d{3,}|left\s*:\s*-\d{3,}|position\s*:\s*absolute[^"]*(?:left|top)\s*:\s*-\d{3,}/i;
const BUTTONY = /(background(-color)?\s*:|border-radius|display\s*:\s*inline-block|padding\s*:\s*\d{1,2}px\s+\d{2,}|role\s*=\s*"?button|class\s*=\s*"[^"]*(btn|button|cta))/i;
const CTA = /^(review|view|open|sign|access|download|complete|verify|confirm|validate|update|keep|secure|read|continue|get started|go to)\b|\b(review|view|sign|open) (the |this |your )?(document|envelope|invoice|agreement|file|now)|\bkeep (the )?same password|\bupdate (your )?(password|account)/i;
const attr = (s, n) => { const m = new RegExp('\\b' + n + '\\s*=\\s*(?:"([^"]*)"|\'([^\']*)\'|([^\\s>]+))', 'i').exec(s); return m ? (m[1] !== undefined ? m[1] : m[2] !== undefined ? m[2] : m[3]) : ''; };
const unent = s => String(s || '').replace(/&(amp|#38);/g, '&').replace(/&(quot|#34);/g, '"').replace(/&#x27;|&#39;|&apos;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&nbsp;/g, ' ').replace(/&#(\d+);/g, (x, n) => String.fromCharCode(+n)).replace(/&#x([0-9a-f]+);/gi, (x, n) => String.fromCharCode(parseInt(n, 16)));
const stripTags = s => unent(String(s).replace(/<[^>]*>/g, ' ')).replace(/[\u200b-\u200f\u2060\ufeff\u00ad]/g, '').replace(/\s+/g, ' ').trim();

function readHtml(html) {
  const links = [], images = [], notes = [], hiddenText = []; const stack = []; let hiddenDepth = 0;
  const tagRe = /<(\/?)([a-z][a-z0-9]*)\b([^>]*)>/gi; let m, last = 0, curA = null, base = '';
  const hiddenNow = () => hiddenDepth > 0;
  while ((m = tagRe.exec(html)) && links.length < MAX_LINKS) {
    const close = !!m[1], tag = m[2].toLowerCase(), a = m[3] || '';
    if (!close) {
      const style = attr(a, 'style') + ' ' + (attr(a, 'hidden') !== '' || /\shidden(\s|$)/i.test(' ' + a) ? 'display:none' : '') + ' ' + attr(a, 'class');
      const isHid = HIDE.test(style) || /^(true|1)$/i.test(attr(a, 'aria-hidden')) && false;
      if (!/^(br|img|hr|meta|link|input|area|base|wbr)$/.test(tag)) { stack.push({ tag, hid: isHid }); if (isHid) hiddenDepth++; }
      if (tag === 'base') base = attr(a, 'href') || base;
      if (tag === 'a' || tag === 'area') {
        const href = unent(attr(a, 'href')).trim(); const hid = hiddenNow() || isHid;
        curA = { href, style, attrs: a, text: '', at: m.index + m[0].length, hidden: hid, tag };
        if (tag === 'area') { if (href) links.push({ href, text: attr(a, 'alt') || attr(a, 'title'), hidden: hid, button: false, tag }); curA = null; }
      } else if (tag === 'img') {
        const src = unent(attr(a, 'src')), w = attr(a, 'width'), hh = attr(a, 'height'), st = attr(a, 'style');
        images.push({ src, alt: unent(attr(a, 'alt')), pixel: (/^[01]$/.test(w) || /^[01]$/.test(hh) || /(width|height)\s*:\s*[01]px/i.test(st)), hidden: hiddenNow() || HIDE.test(st), inLink: !!curA });
        if (curA) curA.hasImg = true, curA.alt = unent(attr(a, 'alt'));
      } else if (tag === 'form') { const act = unent(attr(a, 'action')); if (act) links.push({ href: act, text: '(form)', hidden: hiddenNow(), button: false, tag: 'form' }); notes.push({ code: 'form', action: act }); }
      else if (tag === 'input' && /^password$/i.test(attr(a, 'type'))) notes.push({ code: 'password' });
      else if (tag === 'meta' && /refresh/i.test(attr(a, 'http-equiv'))) { const u = (/url\s*=\s*['"]?([^'";]+)/i.exec(attr(a, 'content')) || [])[1]; if (u) links.push({ href: u.trim(), text: '(automatic redirect)', hidden: true, button: false, tag: 'meta' }); }
      else if (tag === 'iframe' || tag === 'embed' || tag === 'object') { const s = unent(attr(a, 'src') || attr(a, 'data')); if (s) links.push({ href: s, text: '(embedded ' + tag + ')', hidden: true, button: false, tag }); }
      else if (tag === 'script') notes.push({ code: 'script' });
    } else {
      if (tag === 'a' && curA) {
        const inner = html.slice(curA.at, m.index); curA.text = stripTags(inner) || curA.alt || ''; const own = curA;
        const sty = own.style + ' ' + own.attrs; const td = stack.slice().reverse().find(s => s.tag === 'td'); void td;
        links.push({ href: own.href, text: own.text, hidden: own.hidden, button: BUTTONY.test(sty) || (CTA.test(own.text) && own.text.length < 60), image: !!own.hasImg && !own.text, tag: 'a', styleHidden: HIDE.test(own.style) });
        curA = null;
      }
      for (let i = stack.length - 1; i >= 0; i--) { if (stack[i].tag === tag) { if (stack[i].hid) hiddenDepth--; stack.length = i; break; } }
    }
    if (hiddenNow() && !close) { const nxt = html.indexOf('<', m.index + m[0].length); const t = stripTags(html.slice(m.index + m[0].length, nxt < 0 ? undefined : nxt)); if (t.length > 3) hiddenText.push(t.slice(0, 200)); }
  }
  return { links, images, notes, hiddenText: hiddenText.slice(0, 20), base, text: stripTags(html.replace(/<(style|script|head)[\s\S]*?<\/\1>/gi, ' ')) };
}
/* Mail scanners wrap links so they can check them later; the real destination is inside. */
function unwrap(href) {
  let u; try { u = new URL(href); } catch (e) { return { url: href, wrapper: '' }; }
  const w = require('./mailwrap').unwrap(href); if (w && w.url) return { url: w.url, wrapper: w.vendor === 'Microsoft Safe Links' ? w.vendor : w.vendor === 'Proofpoint' ? 'Proofpoint URL Defense' : w.vendor + ' email security' };
  const h = u.hostname.toLowerCase();
  if (/(^|\.)protection\.outlook\.com$/.test(h)) { const t = u.searchParams.get('url'); if (t) return { url: t, wrapper: 'Microsoft Safe Links' }; }
  if (/(^|\.)urldefense\.(com|proofpoint\.com)$/.test(h)) { const m = /\/v[23]\/__(.+?)__/.exec(u.pathname + u.search); if (m) return { url: m[1], wrapper: 'Proofpoint URL Defense' }; const t = u.searchParams.get('u'); if (t) return { url: t.replace(/-/g, '%').replace(/_/g, '/'), wrapper: 'Proofpoint URL Defense' }; }
  if (/(^|\.)google\.[a-z.]+$/.test(h) && u.pathname === '/url') { const t = u.searchParams.get('q') || u.searchParams.get('url'); if (t) return { url: t, wrapper: 'a Google redirect' }; }
  if (/(^|\.)(mimecast|barracudanetworks|sophos|trendmicro|ironscales)\.com$/.test(h)) { const t = u.searchParams.get('url') || u.searchParams.get('u') || u.searchParams.get('domain'); if (t && /^https?:/i.test(t)) return { url: t, wrapper: 'a mail-security scanner' }; }
  return { url: href, wrapper: '' };
}

/* ---------- attachments ---------- */
const EXT_HIGH = new Set(['exe', 'scr', 'com', 'pif', 'js', 'jse', 'vbs', 'vbe', 'wsf', 'wsh', 'hta', 'lnk', 'iso', 'img', 'vhd', 'vhdx', 'msi', 'msp', 'bat', 'cmd', 'ps1', 'jar', 'dll', 'cpl', 'reg', 'url', 'appx', 'msix', 'one', 'chm', 'xll', 'wll', 'gadget', 'application', 'settingcontent-ms']);
const EXT_PAGE = new Set(['html', 'htm', 'xhtml', 'shtml', 'xht', 'mht', 'mhtml', 'svg', 'hta']);
const EXT_MACRO = new Set(['docm', 'xlsm', 'pptm', 'dotm', 'xltm', 'xlam', 'ppam', 'xlsb', 'slk', 'iqy']);
const EXT_ARCHIVE = new Set(['zip', 'rar', '7z', 'gz', 'tgz', 'tar', 'cab', 'z', 'arj', 'ace', 'bz2', 'xz', 'img']);
function pdfFacts(buf) {
  const s = buf.subarray(0, 4e6).toString('latin1'); const uris = [];
  for (const m of s.matchAll(/\/URI\s*\(((?:\\.|[^)\\]){1,2000})\)/g)) { const u = m[1].replace(/\\([()\\])/g, '$1'); if (/^[a-z][a-z0-9+.-]*:/i.test(u) && uris.length < 40) uris.push(u); }
  return { uris, js: /\/JavaScript\b|\/JS\b/.test(s), launch: /\/Launch\b/.test(s), openAction: /\/OpenAction\b/.test(s), embedded: /\/EmbeddedFile\b/.test(s), encrypted: /\/Encrypt\b/.test(s), pages: (s.match(/\/Type\s*\/Page\b/g) || []).length };
}
function assessAttachment(p) {
  const name = p.name || '(no name)', parts = name.toLowerCase().split('.'), ext = parts.length > 1 ? parts.pop() : '', notes = []; const add = (level, text) => notes.push({ level, text });
  if (/[\u202e\u202d\u200e\u200f]/.test(name)) add('high', 'The file name contains a hidden "reverse text" character, a trick that makes ".exe" look like ".pdf".');
  if (parts.length >= 2 && /^(pdf|docx?|xlsx?|pptx?|jpe?g|png|txt|rtf)$/.test(parts[parts.length - 1]) && (EXT_HIGH.has(ext) || EXT_PAGE.has(ext) || EXT_MACRO.has(ext))) add('high', '"' + name + '" has two endings. Only the last one counts: this is really a ".' + ext + '" file dressed up as a document.');
  if (/ {6,}/.test(name)) add('warn', 'The file name is padded with spaces to hide its real ending.');
  if (EXT_HIGH.has(ext)) add('high', 'A ".' + ext + '" file can run programs on your PC. DocuSign never sends these.');
  else if (EXT_PAGE.has(ext)) add('high', 'A web-page file (".' + ext + '") attached to an email opens on your own PC, where mail scanners cannot see where it sends your password. It is the most common fake-DocuSign attachment.');
  else if (EXT_MACRO.has(ext)) add('high', 'An Office file that can contain macros (".' + ext + '"). DocuSign does not send these.');
  else if (EXT_ARCHIVE.has(ext)) add('warn', 'An archive (".' + ext + '"). Archives are used to carry programs past mail scanners, sometimes with a password in the email body.');
  else if (/^(doc|xls|ppt|rtf)$/.test(ext)) add('warn', 'An older Office format (".' + ext + '") that can hide macros or exploits.');
  const facts = /^%PDF/.test(p.data.subarray(0, 1024).toString('latin1')) ? pdfFacts(p.data) : null;
  if (facts) {
    if (facts.js) add('high', 'The PDF contains JavaScript.'); if (facts.launch) add('high', 'The PDF can launch a program.'); if (facts.embedded) add('warn', 'The PDF carries another file inside it.');
    if (facts.encrypted) add('info', 'The PDF is encrypted, so its links could not be read. Scammers do this to hide links from scanners.');
    if (facts.uris.length) add('info', 'The PDF contains ' + facts.uris.length + ' link' + (facts.uris.length === 1 ? '' : 's') + ' (checked below).');
    if (!facts.uris.length && !facts.encrypted && facts.pages <= 2) add('info', 'A short PDF with no readable links. Open links inside a PDF only after checking the sender.');
  }
  if (/^image\//.test(p.type) || /^(png|jpe?g|gif|bmp|webp)$/.test(ext)) add('info', 'A picture. It is scanned for QR codes.');
  if (p.data.length > 15e6) add('info', 'A large file (' + Math.round(p.data.length / 1048576) + ' MB).');
  return { name, type: p.type, size: p.data.length, ext, notes, uris: facts ? facts.uris : [], isImage: /^image\//.test(p.type) || /^(png|jpe?g|gif|bmp|webp)$/.test(ext), data: p.data };
}

/* ---------- putting it together ---------- */
async function analyze(msg, ctx) {
  ctx = ctx || {}; const h = msg.headers || {}; const R = []; const add = (level, code, text) => R.push({ level, code, text });
  const from = addrOf((h.from || [''])[0]), reply = addrOf((h['reply-to'] || [''])[0]), rpath = addrOf((h['return-path'] || [''])[0]), sender = addrOf((h.sender || [''])[0]);
  const subject = decodeWords((h.subject || [''])[0]); const auth = authResults(h); const hops = ipsFromReceived(h);
  const body = readHtml(msg.html || ''); const plain = (msg.text || '') + ' ' + body.text;
  const claimsDS = DS_WORDS.test(from.name + ' ' + subject + ' ' + plain.slice(0, 6000)) || body.links.some(l => DS_WORDS.test(l.text));
  const fromDS = isDocusignHost(from.domain);
  const out = { from: from.addr, fromName: from.name, replyTo: reply.addr, returnPath: rpath.addr, subject, date: (h.date || [''])[0], auth, claimsDocusign: claimsDS, senderIsDocusign: fromDS, ips: [], links: [], attachments: [], images: [], hiddenText: body.hiddenText };

  /* who sent it */
  if (!from.addr) add('warn', 'nofrom', 'The message has no readable sender address.');
  if (claimsDS && from.addr && !fromDS) add('high', 'dsfrom', 'It talks about DocuSign but was sent from ' + from.domain + (from.name ? ' (shown as "' + from.name + '")' : '') + ', which is not a DocuSign domain. Real DocuSign email comes from docusign.net or docusign.com.');
  const nameAddr = (from.name.match(/[\w.+-]+@[\w.-]+\.\w+/) || [])[0]; if (nameAddr && from.addr && nameAddr.toLowerCase() !== from.addr) add('high', 'namemismatch', 'The name shown ("' + from.name + '") contains a different address than the real sender (' + from.addr + ').');
  if (DS_WORDS.test(from.name) && !fromDS) add('high', 'dsname', 'The sender name says "' + from.name + '" but the real address is ' + from.addr + '.');
  if (reply.addr && reply.domain !== from.domain && !(isDocusignHost(reply.domain) && fromDS)) add(claimsDS && !isDocusignHost(reply.domain) ? 'high' : 'warn', 'replyto', 'Replies go to ' + reply.addr + ', a different place than the sender (' + from.addr + ').');
  if (rpath.domain && from.domain && policy.registrable(rpath.domain) !== policy.registrable(from.domain) && !/bounce|mailgun|sendgrid|amazonses|mandrill|mcsv|sparkpost|postmarkapp|mailchimp|salesforce|exacttarget|rsgsv|sendinblue|hubspot/i.test(rpath.domain)) add(claimsDS ? 'warn' : 'info', 'returnpath', 'The hidden "return path" (' + rpath.addr + ') belongs to a different site than the sender.');
  if (sender.addr && sender.domain !== from.domain && !isDocusignHost(sender.domain)) add('info', 'sender', 'The "Sender" header names ' + sender.addr + ', different from "From".');
  if (from.domain) { const a = phish.assessUrl('https://' + from.domain + '/'); if (!fromDS && a.reasons.some(r => r.code === 'lookalike' || r.code === 'puny' || r.code === 'unicode' || r.code === 'brandhost')) add('high', 'lookalikedomain', 'The sender domain looks like an imitation: ' + (a.reasons[0] ? a.reasons[0].text : from.domain)); else if (!fromDS && a.reasons.some(r => r.level !== 'info') && a.verdict !== 'ok') add('warn', 'sendersite', 'The sender domain has warning signs: ' + a.reasons[0].text); }
  if (ctx.senderListed) add('high', 'senderlisted', from.domain + ' is on a published threat list.');
  if (ctx.senderAgeDays !== undefined && ctx.senderAgeDays !== null && ctx.senderAgeDays < 30 && !fromDS) add('high', 'senderage', from.domain + ' was registered only ' + ctx.senderAgeDays + ' day' + (ctx.senderAgeDays === 1 ? '' : 's') + ' ago.');

  /* did the message pass its checks, and did it come from a server DocuSign owns? */
  if (!auth.present) add(claimsDS ? 'warn' : 'info', 'noauth', 'The message carries no SPF / DKIM / DMARC results, so nothing proves who sent it.');
  else {
    if (['fail', 'softfail', 'permerror', 'temperror'].includes(auth.spf) || ['fail', 'permerror'].includes(auth.dkim) || ['fail'].includes(auth.dmarc)) add(claimsDS || fromDS ? 'high' : 'warn', 'authfail', 'The sender checks failed (' + ['spf', 'dkim', 'dmarc'].filter(k => ['fail', 'softfail', 'permerror', 'temperror'].includes(auth[k])).map(k => k.toUpperCase() + ' ' + auth[k]).join(', ') + '). The message was not sent by who it claims.');
    else if (fromDS && auth.dmarc !== 'pass' && auth.dkim !== 'pass') add('high', 'dsunsigned', 'It claims to come from DocuSign but is not signed by DocuSign (no passing DKIM or DMARC).');
    else if (auth.spf === 'pass' || auth.dkim === 'pass') { if (auth.dkim === 'pass' && auth.dkimDomain && policy.registrable(auth.dkimDomain) !== policy.registrable(from.domain)) add(claimsDS && !fromDS ? 'info' : 'info', 'dkimother', 'It is signed by ' + auth.dkimDomain + ', not by the sender domain, so the signature does not vouch for "' + from.domain + '".'); }
  }
  const origin = hops.filter(x => x.length).pop() || []; const ip = origin[origin.length - 1] || origin[0] || '';
  out.ips = hops.flat().filter((x, i, a) => a.indexOf(x) === i).slice(0, 8); out.originIp = ip;
  if (ctx.spf) {
    out.spf = ctx.spf;   // { ip, domain, ok, listed } results of the DNS check supplied by the browser
    for (const s of ctx.spf) {
      if (s.domainChecked === 'docusign') {
        if (s.ok) { if (claimsDS && !fromDS) add('warn', 'ipds', 'The sending server (' + s.ip + ') belongs to DocuSign, but the message does not come from a DocuSign address. A real DocuSign user can send you documents; check who they are.'); else add('info', 'ipmatch', 'The sending server ' + s.ip + ' is on DocuSign\u2019s published list of mail servers.'); }
        else if (s.listed && (claimsDS || fromDS)) add('high', 'ipnotds', 'The sending server ' + s.ip + ' is NOT on DocuSign\u2019s published list of mail servers, so this message did not come from DocuSign.');
      }
    }
  } else if (claimsDS && ip) add('info', 'ipunchecked', 'The sending server is ' + ip + '. Its owner could not be compared with DocuSign\u2019s list.');

  /* the words */
  const lt = plain.slice(0, 4000);
  if (phish.LURE.expiry.test(lt)) add('high', 'expirylure', 'The text warns that a password or account is about to expire or be suspended. That is the standard credential-theft lure.');
  if (phish.LURE.docusign.test(lt) && (claimsDS || /sign|review/i.test(subject))) add(fromDS ? 'info' : 'warn', 'dslure', 'A "review and sign this document" message.' + (fromDS ? '' : ' It is not from DocuSign.'));
  if (/(urgent|immediately|within\s+\d+\s*(hours?|days?)|final notice|last warning|expires? (today|in))/i.test(lt) && claimsDS) add('warn', 'urgent', 'It pressures you to act quickly. Real DocuSign requests do not threaten you.');
  if (body.hiddenText.length) { const dsHid = body.hiddenText.some(t => DS_WORDS.test(t) || /https?:\/\//.test(t)); add(dsHid || claimsDS ? 'warn' : 'info', 'hiddentext', 'The message contains ' + body.hiddenText.length + ' piece' + (body.hiddenText.length === 1 ? '' : 's') + ' of invisible text' + (dsHid ? ' that mentions DocuSign or a link' : '') + '. Scammers hide filler text from you to fool spam filters. Example: "' + body.hiddenText[0].slice(0, 80) + '".'); }
  if (body.notes.some(n => n.code === 'password')) add('high', 'pwform', 'The email itself contains a password box. Real companies never ask for a password inside an email.');
  if (body.notes.some(n => n.code === 'script')) add('warn', 'script', 'The email contains script code, which mail programs normally remove.');

  /* every link, button, hidden link, form and redirect */
  const seen = new Map();
  const addLink = (l, source) => {
    let href = String(l.href || '').trim(); if (!href || /^(mailto:|tel:|#)/i.test(href) && !/^javascript/i.test(href)) { if (/^mailto:/i.test(href)) out.links.push({ href, text: l.text, kind: 'mailto', hidden: l.hidden, button: l.button, reasons: [], verdict: 'ok' }); return; }
    if (body.base && !/^[a-z][a-z0-9+.-]*:/i.test(href)) { try { href = new URL(href, body.base).href; } catch (e) { /* keep */ } }
    const uw = unwrap(href); const final = uw.url; const key = final + '|' + (l.text || '') + '|' + l.hidden; if (seen.has(key)) return; seen.set(key, 1);
    const a = ctx.assess ? ctx.assess(final) : phish.assessUrl(final); const reasons = []; const ra = (level, text) => reasons.push({ level, text });
    let host = ''; try { host = new URL(final).hostname.toLowerCase(); } catch (e) { /* bad */ }
    const isDS = !!host && isDocusignHost(host); const label = l.text || '';
    if (uw.wrapper) ra('info', 'Wrapped by ' + uw.wrapper + '; the real destination is shown.');
    if (/^(javascript|data|vbscript|file):/i.test(final)) ra('high', 'This "link" runs code or opens local data instead of a website.');
    const shown = (/(?:https?:\/\/)?((?:[a-z0-9-]+\.)+[a-z]{2,})(?:[\/:?#]|\s|$)/i.exec(label) || [])[1];
    if (shown && host && policy.registrable(shown.toLowerCase()) !== policy.registrable(host) && !uw.wrapper) ra('high', 'The text shows "' + shown + '" but the link goes to ' + host + '.');
    else if (shown && host && policy.registrable(shown.toLowerCase()) !== policy.registrable(host) && uw.wrapper) ra('high', 'The text shows "' + shown + '" but the link really goes to ' + host + '.');
    if ((DS_WORDS.test(label) || (l.button && CTA.test(label) && claimsDS)) && host && !isDS) ra('high', (l.button ? 'The button "' + label.slice(0, 40) + '"' : 'The link "' + label.slice(0, 40) + '"') + ' looks like DocuSign but goes to ' + host + ', which is not DocuSign.');
    if (l.image && host && claimsDS && !isDS) ra('warn', 'A clickable picture (possibly a fake "Review document" button) goes to ' + host + '.');
    if (l.hidden) ra(host && !isDS ? 'high' : 'warn', 'This link is hidden in invisible content, so you cannot see where it points.');
    if (l.tag === 'form') ra('high', 'A form in the email that sends what you fill in to ' + (host || 'an unknown site') + '.');
    if (l.tag === 'meta') ra('high', 'The message tries to forward you automatically to ' + (host || 'another site') + '.');
    if (l.tag === 'iframe' || l.tag === 'embed' || l.tag === 'object') ra('high', 'The message embeds content from ' + (host || 'another site') + '.');
    for (const r of a.reasons) if (r.level !== 'info' && !reasons.some(x => x.text === r.text)) reasons.push(r);
    if (a.feed || (a.reasons || []).some(r => r.code === 'feed')) ra('high', 'This address is on a published threat list.');
    if (isDS && /^\/(Member\/)?(EmailStart|signing|Signing)\b/i.test(new URL(final).pathname) === false && false) void 0;
    const lvl = reasons.some(r => r.level === 'high') ? 'danger' : reasons.some(r => r.level === 'warn') || a.verdict !== 'ok' ? 'suspicious' : 'ok';
    out.links.push({ href: final, original: uw.wrapper ? href : '', text: label.slice(0, 120), kind: l.tag === 'form' ? 'form' : l.hidden ? 'hidden' : l.button ? 'button' : l.image ? 'image link' : source || 'link', hidden: !!l.hidden, button: !!l.button, host, docusign: isDS, reasons, verdict: lvl, assess: a });
  };
  for (const l of body.links) addLink(l, 'link');
  for (const m of (msg.text || '').matchAll(/https?:\/\/[^\s<>"')\]]+/gi)) { if (out.links.length < MAX_LINKS) addLink({ href: m[0].replace(/[.,;:!?]+$/, ''), text: '', hidden: false, button: false, tag: 'a' }, 'link in plain text'); }
  const att = (msg.attachments || []).map(assessAttachment);
  for (const a of att) for (const u of a.uris) addLink({ href: u, text: '', hidden: false, button: false, tag: 'a' }, 'link inside ' + a.name);
  out.attachments = att.map(a => ({ name: a.name, type: a.type, size: a.size, notes: a.notes, isImage: a.isImage }));
  out.imageBuffers = att.filter(a => a.isImage).map(a => ({ name: a.name, data: a.data }));
  const pix = body.images.filter(i => i.pixel && /^https?:/i.test(i.src)); if (pix.length) add('info', 'pixels', pix.length + ' tiny tracking picture' + (pix.length === 1 ? '' : 's') + ' (they tell the sender you opened the email).');
  const remoteImgs = body.images.filter(i => /^https?:/i.test(i.src) && !i.pixel); out.remoteImages = remoteImgs.length;
  for (const i of body.images) if (/^https?:/i.test(i.src) && /docusign/i.test(i.src) === false && claimsDS && /docu|sign|logo/i.test(i.alt + i.src)) { let h2 = ''; try { h2 = new URL(i.src).hostname; } catch (e) { /* bad */ } if (h2 && !isDocusignHost(h2) && !i.pixel) { add('info', 'borrowedlogo', 'Pictures that look like DocuSign branding load from ' + h2 + ', not from DocuSign.'); break; } }
  const bad = out.links.filter(l => l.verdict === 'danger'); const sus = out.links.filter(l => l.verdict === 'suspicious');
  if (bad.length) add('high', 'badlinks', bad.length + ' link' + (bad.length === 1 ? '' : 's') + ' or button' + (bad.length === 1 ? '' : 's') + ' in this message ' + (bad.length === 1 ? 'is' : 'are') + ' dangerous (see below).');
  else if (sus.length) add('warn', 'suslinks', sus.length + ' link' + (sus.length === 1 ? ' has' : 's have') + ' warning signs (see below).');
  if (claimsDS && fromDS && out.links.length && !out.links.some(l => l.docusign) && !out.links.every(l => l.kind === 'mailto')) add('high', 'dsnolink', 'It is signed as coming from DocuSign but none of its links go to DocuSign.');
  if (claimsDS && !bad.length && out.links.some(l => l.docusign) && !fromDS) add('warn', 'dsrealbutfake', 'A real DocuSign link can still lead to a document an attacker created in their own DocuSign account. Do not trust it because the web address is docusign.net: check who sent it and whether you expected it.');
  for (const a of att) for (const n of a.notes) R.push({ level: n.level, code: 'att', text: a.name + ': ' + n.text });
  if (claimsDS && att.some(a => EXT_PAGE.has(a.ext))) add('high', 'dsattach', 'DocuSign does not send web-page attachments. This is a fake.');
  const verdict = phish.verdictOf(R);
  out.reasons = R.sort((a, b) => ({ high: 0, warn: 1, info: 2 }[a.level] - { high: 0, warn: 1, info: 2 }[b.level])); out.verdict = verdict.verdict; out.score = verdict.score;
  return out;
}
module.exports = { parseEml, looksLikeEml, analyze, spfAllows, unwrap, readHtml, ipsFromReceived, authResults, addrOf, assessAttachment, pdfFacts, isDocusignHost, DOCUSIGN };
