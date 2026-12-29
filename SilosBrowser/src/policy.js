'use strict';
/* Pure functions: no Electron here, so they can be unit tested. */

const MULTI = new Set(['co.uk','org.uk','ac.uk','gov.uk','com.au','net.au','org.au','co.nz','co.jp','ne.jp','or.jp','com.br','com.cn','com.mx','com.tr','com.ar','co.in','net.in','org.in','co.za','com.sg','com.hk','com.tw','co.kr','com.ua','com.pl','co.id','com.my','com.ph','com.vn']);

function registrable(host) {
  host = String(host || '').toLowerCase().replace(/\.$/, '');
  if (!host || /^\d+\.\d+\.\d+\.\d+$/.test(host) || host.includes(':')) return host;
  const p = host.split('.');
  if (p.length <= 2) return host;
  const l2 = p.slice(-2).join('.');
  return MULTI.has(l2) ? p.slice(-3).join('.') : l2;
}

function hostOf(url) { try { return new URL(url).hostname.toLowerCase(); } catch (e) { return ''; } }

function isLocalHost(h) {
  h = String(h || '').toLowerCase();
  return h === 'localhost' || h.endsWith('.localhost') || h === '::1' || h === '[::1]' ||
    /^127\./.test(h) || /^10\./.test(h) || /^192\.168\./.test(h) || /^172\.(1[6-9]|2\d|3[01])\./.test(h) || h.endsWith('.local');
}

/* Addresses that belong to your own computer or local network. */
function isPrivateHost(h) {
  h = String(h || '').toLowerCase().replace(/^\[|\]$/g, '');
  if (isLocalHost(h) || h.endsWith('.internal') || h.endsWith('.lan') || h.endsWith('.home.arpa')) return true;
  if (/^(0\.|169\.254\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)/.test(h)) return true;
  if (/^(fc|fd|fe[89ab])[0-9a-f]{0,2}:/.test(h) || h === '::' || /^::ffff:/.test(h)) return true;
  return false;
}

const SEARCH = {
  duckduckgo: 'https://duckduckgo.com/?q=',
  google: 'https://www.google.com/search?q=',
  bing: 'https://www.bing.com/search?q=',
  startpage: 'https://www.startpage.com/do/search?q='
};

/* Turn what the user typed into a URL to load. Returns null for schemes that must never be typed in. */
/* Tidy what people paste: wrapping <>, quotes or brackets, trailing punctuation, line breaks, and defanged links (hxxps://, [.]). */
function cleanPasted(text) {
  let s = String(text || '').replace(/[\u200b-\u200d\ufeff]/g, '').trim();
  if (/^\S*(https?|hxxps?|ftp)(:\/\/|\[:\]\/\/|:\\\\)/i.test(s.replace(/^[<(\["'\u201c\u2018]+/, ''))) {
    s = s.replace(/^[<(\["'\u201c\u2018]+/, '').replace(/[>)\]"'\u201d\u2019.,;:!?]+$/, '');
    s = s.replace(/^hxxp/i, 'http').replace(/\[:\]/g, ':').replace(/\[\.\]|\(\.\)|\[dot\]/gi, '.');
    s = s.replace(/\s*[\r\n]+\s*/g, '');
  }
  return s;
}

function normalizeInput(text, engine) {
  const t = cleanPasted(text);
  if (!t) return 'silo://newtab';
  if (/^silo:\/\/newtab$/i.test(t)) return 'silo://newtab';
  if (/^(https?|ftp):\/\//i.test(t)) return t;
  if (/^(javascript|data|file|vbscript|blob|about|chrome|view-source):/i.test(t)) return null;
  if (/^[^\s]+\.[a-z]{2,}(?::\d+)?(?:[\/?#]|$)/i.test(t) || /^localhost(?::\d+)?(?:[\/?#]|$)/i.test(t) || /^\d+\.\d+\.\d+\.\d+(?::\d+)?(?:[\/?#]|$)/.test(t)) {
    const h = t.split(/[\/?#]/)[0].replace(/:\d+$/, '');
    return (isLocalHost(h) ? 'http://' : 'https://') + t;
  }
  return (SEARCH[engine] || SEARCH.duckduckgo) + encodeURIComponent(t);
}

const TRACKERS = ['doubleclick.net','googlesyndication.com','googleadservices.com','google-analytics.com','googletagmanager.com','googletagservices.com','adservice.google.com','facebook.net','adnxs.com','criteo.com','criteo.net','taboola.com','outbrain.com','scorecardresearch.com','quantserve.com','hotjar.com','hotjar.io','mixpanel.com','segment.io','amplitude.com','adsrvr.org','rubiconproject.com','pubmatic.com','openx.net','casalemedia.com','moatads.com','2mdn.net','bluekai.com','krxd.net','demdex.net','everesttech.net','mathtag.com','tiqcdn.com','yieldmo.com','sharethrough.com'];

function hostMatches(host, list) {
  host = String(host || '').toLowerCase();
  for (const s of list) { if (host === s || host.endsWith('.' + s)) return s; }
  return null;
}

/* Cookie decision for one request or cookie. mode: all | third-party | none */
function cookieDecision(mode, siteRules, cookieHost, topHost) {
  const reg = registrable(cookieHost);
  const topReg = registrable(topHost);
  const rule = (siteRules || {})[topReg];
  if (rule === 'allow') return 'allow';
  if (rule === 'block') return 'block';
  if (mode === 'all') return 'allow';
  if (mode === 'none') return 'block';
  return (reg === topReg || !topReg) ? 'allow' : 'block';
}

function upgradeUrl(url) {
  let u; try { u = new URL(url); } catch (e) { return null; }
  if (isLocalHost(u.hostname)) return null;
  if (u.protocol === 'http:') { u.protocol = 'https:'; if (u.port === '80') u.port = ''; return u.toString(); }
  if (u.protocol === 'ws:') { u.protocol = 'wss:'; if (u.port === '80') u.port = ''; return u.toString(); }
  return null;
}

function trimReferrer(referer, reqUrl) {
  if (!referer) return referer;
  try {
    const r = new URL(referer), q = new URL(reqUrl);
    if (r.origin === q.origin) return referer;
    if (r.protocol === 'https:' && q.protocol === 'http:') return undefined;
    return r.origin + '/';
  } catch (e) { return undefined; }
}

const DANGEROUS_EXT = /\.(?:exe|msi|scr|com|pif|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|jar|lnk|dll|cpl|reg|iso|img|vhd|app|dmg|pkg|deb|rpm|apk|sh|command|appimage)$/i;
const dangerousFile = name => DANGEROUS_EXT.test(String(name || ''));

const SUSP_TLD = new Set(['zip','mov','top','xyz','click','link','gq','tk','ml','cf','ga','work','support','country','kim','loan','men','review','stream','download','racing','win','bid','party','trade','science','accountant','cricket','date','faith','cam','rest','icu','cyou','sbs','cfd','quest','lol','buzz','monster']);

/* Quick lexical warning before a top-level navigation. */
function urlRisk(url) {
  const reasons = [];
  let u; try { u = new URL(url); } catch (e) { return reasons; }
  if (!/^https?:$/.test(u.protocol)) return reasons;
  const h = u.hostname.toLowerCase();
  if (isLocalHost(h)) return reasons;
  if (u.username || u.password) reasons.push('The address has a username part before an @. Everything before the @ is decoration; the visit goes to ' + h + '.');
  if (/^\d+\.\d+\.\d+\.\d+$/.test(h) || h.includes(':') || /^0x[0-9a-f]+$/i.test(h) || /^\d{8,}$/.test(h)) reasons.push('The address is a raw IP number instead of a name.');
  if (/(^|\.)xn--/.test(h)) reasons.push('The name uses international characters (punycode), which can imitate a familiar site.');
  const tld = h.split('.').pop();
  if (SUSP_TLD.has(tld)) reasons.push('The .' + tld + ' ending is heavily used for spam and phishing.');
  if ((h.match(/-/g) || []).length >= 4) reasons.push('The name has many hyphens, a common sign of a lookalike.');
  if (/(?:login|signin|verify|secure|account|update)/i.test(h) && /(?:microsoft|office365|outlook|paypal|apple|google|amazon|bank)/i.test(h) && !/(^|\.)(microsoft|office|outlook|live|paypal|apple|google|amazon)\.(com|net)$/.test(h)) reasons.push('The name mixes a well-known brand with sign-in words but is not that brand’s site.');
  return reasons;
}

const MEDIA_EXT = /\.(mp4|m4v|webm|mkv|mov|mp3|m4a|aac|ogg|oga|opus|wav|flac|m3u8|mpd)(?:$|[?#])/i;
function classifyMedia(url, contentType, size) {
  const ct = String(contentType || '').toLowerCase().split(';')[0].trim();
  let kind = null;
  if (/mpegurl/.test(ct) || /\.m3u8(?:$|[?#])/i.test(url)) kind = 'hls';
  else if (/dash\+xml/.test(ct) || /\.mpd(?:$|[?#])/i.test(url)) kind = 'dash';
  else if (/^video\//.test(ct)) kind = 'video';
  else if (/^audio\//.test(ct)) kind = 'audio';
  else if (/^application\/(octet-stream|ogg)$/.test(ct) && MEDIA_EXT.test(url)) kind = /\.(mp3|m4a|aac|ogg|oga|opus|wav|flac)(?:$|[?#])/i.test(url) ? 'audio' : 'video';
  if (!kind) return null;
  if ((kind === 'video' || kind === 'audio') && size && size < 20000) return null;
  return kind;
}

/* Hosts where anyone can publish a page, although the name underneath belongs to a big company. Such a page is never that company's own. */
const SHARED_HOSTS = /(^|\.)(storage\.googleapis\.com|firebasestorage\.googleapis\.com|storage\.cloud\.google\.com|googleusercontent\.com|sites\.google\.com|script\.google\.com|amazonaws\.com|github\.io|githubusercontent\.com|dropboxusercontent\.com|cloudapp\.azure\.com)$/i;
const sharedHost = h => SHARED_HOSTS.test(String(h || '').replace(/\.$/, ''));

module.exports = { sharedHost, cleanPasted, isPrivateHost, registrable, hostOf, isLocalHost, normalizeInput, TRACKERS, hostMatches, cookieDecision, upgradeUrl, trimReferrer, dangerousFile, urlRisk, classifyMedia, SEARCH };
