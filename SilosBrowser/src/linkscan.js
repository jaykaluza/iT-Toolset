'use strict';
/* Link scanner. Three small parts:
   COLLECT  runs INSIDE the page (isolated world, read-only): lists the web links of the page with the text people see.
   analyze  looks at one link without any network request: does the text promise one site while the address goes to another, is the address itself risky.
   markCode runs inside the page again and only adds a coloured outline to links Silos judged risky. It never changes where a link goes. */

function collect() {
  const out = [], seen = new Map();
  const as = document.querySelectorAll('a[href]');
  for (let i = 0; i < as.length && out.length < 400; i++) {
    const a = as[i]; let h = '';
    try { const u = new URL(a.getAttribute('href'), location.href); if (!/^https?:$/.test(u.protocol)) continue; h = u.href; } catch (e) { continue; }
    if (h.length > 2000) h = h.slice(0, 2000);
    let text = (a.innerText || a.textContent || '').replace(/\s+/g, ' ').trim();
    if (!text) { const im = a.querySelector('img[alt]'); if (im) text = (im.alt || '').trim(); }
    text = text.slice(0, 200);
    const r = a.getBoundingClientRect(), cs = getComputedStyle(a);
    const hidden = r.width < 2 || r.height < 2 || cs.visibility === 'hidden' || cs.display === 'none' || cs.opacity === '0';
    const cover = cs.opacity === '0' && cs.pointerEvents !== 'none' && r.width * r.height > innerWidth * innerHeight / 2;   // an unseen link lying over the page
    const prev = seen.get(h);
    if (prev) { if (!prev.text && text) prev.text = text; if (!hidden) prev.hidden = false; if (cover) prev.cover = true; continue; }
    const rec = { href: h, text, hidden, cover, blank: a.target === '_blank' };
    seen.set(h, rec); out.push(rec);
  }
  return out;
}
const COLLECT = '(' + collect.toString() + ')()';

function mark(list) {
  let st = document.getElementById('silo-link-style');
  if (!st) {
    st = document.createElement('style'); st.id = 'silo-link-style';
    st.textContent = 'a[data-silo-link="danger"]{outline:2px solid #b3261e!important;outline-offset:1px!important;background:rgba(179,38,30,.14)!important;text-decoration:line-through!important;cursor:not-allowed!important}' +
      'a[data-silo-link="suspicious"]{outline:2px dashed #b36b00!important;outline-offset:1px!important;background:rgba(240,170,40,.18)!important}';
    (document.head || document.documentElement).appendChild(st);
  }
  const by = new Map(list.map(x => [x[0], x[1]]));
  document.querySelectorAll('a[href]').forEach(a => {
    let h = ''; try { h = new URL(a.getAttribute('href'), location.href).href; } catch (e) { return; }
    const v = by.get(h.length > 2000 ? h.slice(0, 2000) : h);
    if (v) a.setAttribute('data-silo-link', v); else if (a.hasAttribute('data-silo-link')) a.removeAttribute('data-silo-link');
  });
}
const markCode = list => '(' + mark.toString() + ')(' + JSON.stringify(list).replace(/\u2028/g, '\\u2028').replace(/\u2029/g, '\\u2029') + ')';

/* The text of a link that itself looks like an address or a domain name ("paypal.com/login", "https://www.bank.com"). */
const SHOWN_HOST = /^(?:https?:\/\/)?(?:www\.)?((?:[a-z0-9-]+\.)+[a-z]{2,24})(?::\d+)?(?:[\/?#]\S*)?$/i;
function shownHost(text) { const t = String(text || '').trim(); if (!t || t.length > 120 || /\s/.test(t)) return ''; const m = SHOWN_HOST.exec(t); return m ? m[1].toLowerCase() : ''; }

/* ctx: { reg(host) -> registrable domain, brandOf(host) -> brand or '', pageHost }
   Returns { level: 'ok'|'suspicious'|'danger', notes: [text] } for what the link says about itself, with no network request. */
function analyze(link, ctx) {
  const notes = []; let level = 'ok'; const up = l => { if (l === 'danger' || (l === 'suspicious' && level === 'ok')) level = l; };
  let to = ''; try { to = new URL(link.href).hostname.toLowerCase(); } catch (e) { return { level, notes }; }
  const shown = shownHost(link.text);
  const stays = ctx.reg(to) === ctx.reg(ctx.pageHost);   // a site's own page about another site: a list, an encyclopedia, search results
  if (shown && ctx.reg(shown) !== ctx.reg(to) && !(stays && (ctx.lists || !ctx.brandOf(shown)))) {
    const brand = ctx.brandOf(shown);
    if (brand && !ctx.brandOf(to)) { notes.push('The link says ' + shown + ' but goes to ' + to + '. It pretends to be ' + brand + '.'); up('danger'); }
    else { notes.push('The link says ' + shown + ' but goes to ' + to + '.'); up('suspicious'); }
  }
  if (/^xn--|\.xn--/.test(to)) { notes.push('The address uses disguised (punycode) letters: ' + to + '.'); up('suspicious'); }
  /* closed menus and picture rows are full of links nobody can see or click; only one laid over the page can catch a click */
  if (link.cover && !stays) { notes.push('An invisible link to another site lies over the page, so a click anywhere would open it.'); up('suspicious'); }
  return { level, notes };
}

/* Links that must never be requested automatically: opening them can DO something (use up a sign-in link, confirm, unsubscribe). */
const ONE_TIME = /unsub|opt-?_?out|confirm|verif|activat|magic|passwordless|one-?_?time|sign-?_?in|log-?_?in|log-?_?out|sign-?_?out|reset|invit|accept|approve|decline|delete|remove|cancel|subscri|checkout|[?&#;](token|otp|auth|key|sig|signature|ticket|nonce|jwt|oobcode|code|hash)=/i;
function looksOneTime(href) {
  let t = ''; try { const u = new URL(href); t = u.pathname + u.search + u.hash; } catch (e) { return false; }
  for (let i = 0; i < 2; i++) { try { const d = decodeURIComponent(t); if (d === t) break; t = d; } catch (e) { break; } }   // also look inside an address carried by the link
  return ONE_TIME.test(t);
}
/* Narrower, for "Test this site", which the user starts by hand: an ordinary sign-in page, search or article must not raise the question. True when the address carries a one-time value, or its path starts an action. */
const ONE_VALUE = /[?&#;](?:[a-z]+[_-])?(?:token|otp|auth|key|sig|signature|ticket|nonce|jwt|oobcode|code|hash)=[^&#;]{6,}/i, ACTION = /\/(?:(?:account|user|email|e-?mail|newsletter|password)[-_])?(?:unsub|opt-?_?out|confirm|verif|activat|magic|passwordless|one-?_?time|log-?_?out|sign-?_?out|reset|invit|accept|approve|decline|delete|remove|cancel)[a-z]*(?:[-_](?:e-?mail|account|user|link|password|subscription|address|login))?(?:[/?#.]|$)/i, LOGIN_CODE = /\/(?:sign-?_?in|log-?_?in|auth)[a-z-]*\/(?=[^/?#]*\d)[^/?#]{12,}/i;
function usesUp(href) {
  let t = ''; try { const u = new URL(href); t = u.pathname + u.search + u.hash; } catch (e) { return false; }
  const hit = x => ONE_VALUE.test(x) || ACTION.test(x) || LOGIN_CODE.test(x); if (hit(t)) return true; try { return ONE_VALUE.test(decodeURIComponent(t)); } catch (e) { return false; }
}
/* Web mail: links there are personal (opening one can confirm to the sender that you read the message). */
const MAIL_HOST = /^(mail\.google\.com|(www\.)?gmail\.com|outlook\.(live|office|office365)\.com|outlook\.cloud\.microsoft|mail\.yahoo\.[a-z.]+|mail\.aol\.com|mail\.(proton\.me|protonmail\.com)|app\.(fastmail\.com|tuta\.com)|mail\.tutanota\.com|www\.icloud\.com|mail\.zoho\.[a-z.]+|navigator[a-z-]*\.gmx\.[a-z.]+|((web)?mail|owa|roundcube|zimbra|exchange)\d*\..+)$/i;
function isWebmail(url) { try { const u = new URL(url); return MAIL_HOST.test(u.hostname) || /^\/(owa|roundcube|webmail|zimbra|mail|squirrelmail|rainloop|snappymail)(\/|$)/i.test(u.pathname); } catch (e) { return false; } }

const RANK = { ok: 0, suspicious: 1, danger: 2 };
const worse = (a, b) => (RANK[b] || 0) > (RANK[a] || 0) ? b : a;
module.exports = { usesUp, COLLECT, collect, markCode, shownHost, analyze, worse, RANK, looksOneTime, isWebmail };
