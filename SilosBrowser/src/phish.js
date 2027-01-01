'use strict';
/* Look-alike and fake-login detection. Pure functions: no network, no Electron. */
const policy = require('./policy');

const BRANDS = [
  { id: 'microsoft', name: 'Microsoft 365 / Outlook', domains: ['microsoft.com', 'cloud.microsoft', 'azure.com', 'msauth.net', 'msftauth.net', 'microsoftonline.com', 'office.com', 'office365.com', 'live.com', 'outlook.com', 'microsoft365.com', 'sharepoint.com', 'onedrive.com', 'msn.com', 'azure.com', 'microsoftazuread-sso.com', 'windows.com', 'skype.com', 'bing.com'], names: ['microsoft', 'office365', 'office 365', 'microsoft 365', 'outlook', 'onedrive', 'sharepoint', 'azure'], cdn: /(msauth|msftauth|msauthimages|msftstatic|aadcdn)\.net|logincdn\.msauth|aadcdn/i, label: /microsoft|office\s*365|outlook|onedrive|sharepoint/i },
  { id: 'google', name: 'Google', domains: ['google.com', 'gmail.com', 'googleusercontent.com', 'gstatic.com', 'youtube.com', 'google.co.uk', 'googleapis.com', 'withgoogle.com', 'goo.gl', 'g.co'], names: ['google', 'gmail', 'google drive', 'google docs', 'google workspace'], cdn: /ssl\.gstatic\.com\/accounts/i, label: /google|gmail/i },
  { id: 'docusign', name: 'DocuSign', domains: ['docusign.com', 'docusign.net'], names: ['docusign', 'docu sign'], cdn: /docusign/i, label: /docusign/i },
  { id: 'apple', name: 'Apple / iCloud', domains: ['apple.com', 'icloud.com', 'me.com', 'mzstatic.com'], names: ['apple id', 'icloud', 'apple'], cdn: /appleid\.cdn-apple\.com/i, label: /apple id|icloud/i },
  { id: 'paypal', name: 'PayPal', domains: ['paypal.com', 'paypal.me', 'paypalobjects.com'], names: ['paypal'], cdn: /paypalobjects/i, label: /paypal/i },
  { id: 'amazon', name: 'Amazon', domains: ['amazon.com', 'amazon.co.uk', 'amazon.de', 'amazon.ca', 'amazonaws.com', 'ssl-images-amazon.com', 'media-amazon.com', 'amazon.in', 'amazon.fr', 'amazon.es', 'amazon.it', 'amazon.com.au'], names: ['amazon'], cdn: /images-na\.ssl-images-amazon/i, label: /amazon/i },
  { id: 'dropbox', name: 'Dropbox', domains: ['dropbox.com', 'dropboxusercontent.com', 'dropbox.tech'], names: ['dropbox'], cdn: /dropbox/i, label: /dropbox/i },
  { id: 'adobe', name: 'Adobe', domains: ['adobe.com', 'adobelogin.com', 'adobe.io', 'acrobat.com', 'adobeid-na1.services.adobe.com'], names: ['adobe', 'acrobat sign', 'adobe sign'], cdn: /adobe/i, label: /adobe|acrobat/i },
  { id: 'meta', name: 'Facebook / Meta', domains: ['facebook.com', 'fb.com', 'instagram.com', 'messenger.com', 'whatsapp.com', 'meta.com', 'fbcdn.net'], names: ['facebook', 'instagram', 'whatsapp'], cdn: /fbcdn/i, label: /facebook|instagram/i },
  { id: 'linkedin', name: 'LinkedIn', domains: ['linkedin.com', 'licdn.com'], names: ['linkedin'], cdn: /licdn/i, label: /linkedin/i },
  { id: 'netflix', name: 'Netflix', domains: ['netflix.com', 'nflxext.com', 'nflximg.net'], names: ['netflix'], cdn: /nflx/i, label: /netflix/i },
  { id: 'github', name: 'GitHub', domains: ['github.com', 'githubusercontent.com', 'github.io', 'githubassets.com'], names: ['github'], cdn: /githubassets/i, label: /github/i },
  { id: 'zoom', name: 'Zoom', domains: ['zoom.us', 'zoom.com', 'zoomgov.com'], names: ['zoom'], cdn: /zoom\.us/i, label: /\bzoom\b/i },
  { id: 'okta', name: 'Okta / SSO', domains: ['okta.com', 'oktapreview.com', 'okta-emea.com'], names: ['okta'], cdn: /okta/i, label: /\bokta\b/i },
  { id: 'wetransfer', name: 'WeTransfer', domains: ['wetransfer.com', 'we.tl'], names: ['wetransfer'], cdn: /wetransfer/i, label: /wetransfer/i }
];
/* More addresses that really belong to these companies. Without them the real site was called a fake of itself (google.pl, adobesign.com). */
const MORE = {
  google: ('google.dev googleblog.com googletagmanager.com googlesyndication.com googleadservices.com google-analytics.com googlevideo.com ' +
    'ad ae al am as at az ba be bf bg bi bj bs bt by ca cat cd cf cg ch ci cl cm cn cv cz de dj dk dm dz ee es fi fm fr ga ge gg gl gm gr gy hn hr ht hu ie im iq is it je jo kg ki kz la li lk lt lu lv md me mg mk ml mn mu mv mw ne nl no nr nu pl pn ps pt ro rs ru rw sc se sh si sk sm sn so sr st td tg tl tm tn to tt vu ws ' +
    'com.af com.ag com.ar com.au com.bd com.bh com.bn com.bo com.br com.bz com.co com.cu com.cy com.do com.ec com.eg com.et com.fj com.gh com.gi com.gt com.hk com.jm com.kh com.kw com.lb com.ly com.mm com.mt com.mx com.my com.na com.ng com.ni com.np com.om com.pa com.pe com.pg com.ph com.pk com.pr com.py com.qa com.sa com.sb com.sg com.sl com.sv com.tj com.tr com.tw com.ua com.uy com.vc com.vn ' +
    'co.ao co.bw co.ck co.cr co.id co.il co.in co.jp co.ke co.kr co.ls co.ma co.mz co.nz co.th co.tz co.ug co.uz co.ve co.vi co.za co.zm co.zw').split(' ').map(x => /^google/.test(x) ? x : 'google.' + x),
  amazon: 'pl nl se ie sg ae sa eg cn com.mx com.br com.tr com.be co.jp co.za'.split(' ').map(x => 'amazon.' + x).concat('aboutamazon.com', 'amazon.jobs'),
  adobe: ['adobesign.com', 'echosign.com'], apple: ['cdn-apple.com'], meta: ['facebook.net', 'fbsbx.com', 'threads.net'], okta: ['oktacdn.com'],
  dropbox: ['dropboxstatic.com', 'dropboxapi.com', 'dropboxforum.com'], github: ['github.blog', 'githubstatus.com', 'githubcopilot.com']
};
for (const b of BRANDS) if (MORE[b.id]) b.domains.push(...MORE[b.id]);
/* Well-known, unrelated companies whose own name happens to contain one of these names. */
const UNRELATED = new Set(['9to5google.com', 'appleinsider.com', 'applebees.com', 'snapple.com', 'applevacations.com', 'outlookindia.com', 'outlookbusiness.com']);
/* Companies that use several addresses: signing in on one leads back to the other. */
const FAMILIES = [['atlassian.com', 'atlassian.net', 'trello.com', 'bitbucket.org'], ['yahoo.com', 'aol.com']];
const family = (a, b) => FAMILIES.some(f => f.includes(a) && f.includes(b));
/* Search engines: their pages are made of other sites' names, icons and pictures. Exact addresses only. */
const SEARCH_HOST = /^((www|html|lite|noai|safe|start)\.)?duckduckgo\.com$|^((www|cn)\.)?bing\.com$|^search\.brave\.com$|^(www\.)?ecosia\.org$|^((www|eu|us)\.)?startpage\.com$|^([a-z]{2}\.)?(images\.|video\.|news\.)?search\.yahoo\.com$|^search\.aol\.com$|^(www\.|lite\.)?qwant\.com$|^kagi\.com$|^(www\.)?mojeek\.com$|^(www\.)?yandex\.(com|ru)$|^(www|image)\.baidu\.com$/;
const isSearch = host => { host = String(host || '').toLowerCase(); return SEARCH_HOST.test(host) || (/^(www|images|news)\.google\./.test(host) && (domainBrand(host) || {}).id === 'google'); };
/* Sites that list other sites by name ("github.com" as the label of their own page about it). */
const listsSites = host => isSearch(host) || /(^|\.)(wikipedia\.org|ycombinator\.com)$/.test(String(host || ''));
/* "Sign in with Google" buttons and the files behind them: thousands of honest sites have them. */
const BUTTONS = /(sign|log)\s*(in|up|on)\s*(with|using|via)[^\n]{0,40}|(continue|connect|register|join)\s*(with|using|via)[^\n]{0,40}/gi;
const BUTTON_FILES = /appleid\.cdn-apple\.com\/appleauth\/static\/jsapi|^alcdn\.msauth\.net|paypalobjects\.com\/(api|sdk)\//i;
/* Does the file really come from the brand's own servers? The brand's name in the rest of the address ("icons/stock.adobe.com.ico") says nothing about that. */
function fromBrand(b, file) { const host = String(file).replace(/^https?:\/\//i, '').split('/')[0].toLowerCase(); return !!host && b.cdn.test(file) && !BUTTON_FILES.test(String(file).replace(/^https?:\/\//i, '')) && (b.cdn.test(host) || domainBrand(host) === b); }
const SHORTENERS = new Set(['bit.ly', 't.co', 'tinyurl.com', 'is.gd', 'ow.ly', 'cutt.ly', 'rb.gy', 'buff.ly', 'goo.gl', 'shorturl.at', 't.ly', 'tiny.cc', 'qrco.de', 'qr.link', 'bl.ink', 'lnkd.in', 'rebrand.ly', 'soo.gd', 'v.gd', 'shorte.st', 'adf.ly', 'l.ead.me', 'urlz.fr', 'hyperurl.co', 'qrcodechimp.com', 'me-qr.com', 'qr-code-generator.com', 'bitly.com', 'shrtco.de']);
const CHEAP_TLDS = new Set(['zip', 'mov', 'top', 'xyz', 'click', 'link', 'work', 'support', 'rest', 'gq', 'ml', 'tk', 'cf', 'ga', 'icu', 'cyou', 'cfd', 'sbs', 'buzz', 'monster', 'quest', 'surf', 'live', 'vip', 'shop', 'online', 'site', 'fit', 'bond', 'lol']);
const FREE_HOSTS = /(\.|^)(pages\.dev|workers\.dev|web\.app|firebaseapp\.com|netlify\.app|vercel\.app|glitch\.me|herokuapp\.com|r2\.dev|weebly\.com|wixsite\.com|blogspot\.com|000webhostapp\.com|webflow\.io|godaddysites\.com|square\.site|ipfs\.io|ipfs\.dweb\.link|cloudfront\.net|blob\.core\.windows\.net|web\.core\.windows\.net|s3\.amazonaws\.com|storage\.googleapis\.com|typedream\.app|carrd\.co|framer\.website|sites\.google\.com|forms\.gle|notion\.site|surge\.sh|repl\.co|replit\.dev|trycloudflare\.com|ngrok\.io|ngrok-free\.app|loca\.lt|pythonanywhere\.com)$/i;
const W = { high: 40, warn: 15, info: 3 };
/* the wording of account-expiry and fake DocuSign lures; shared with the email checker */
const LURE = { expiry: /(password|passcode|account|mailbox|e-?mail|subscription|license).{0,50}(expire[sd]?|expiring|expiry|expiration|suspend(ed)?|deactivat(ed|ion)|disabled|locked|terminated|(will be )?(closed|deleted)|storage (is )?full)|(keep|retain|use)\s*(the\s*)?(same|current|existing)\s*password|(verify|confirm|validate|update|re-?activate)\s*(your\s*)?(account|password|identity|mailbox|e-?mail)\s*(now|today|immediately|within|to avoid|to keep)/i, docusign: /(docu\s*sign|completed document|review (and|&) sign|sign (the )?document|envelope).{0,80}(review|sign|view|complete|access|open)/i };

function norm(s) { return String(s).toLowerCase().replace(/rn/g, 'm').replace(/vv/g, 'w').replace(/[0]/g, 'o').replace(/[1|!]/g, 'l').replace(/5/g, 's').replace(/3/g, 'e').replace(/[-_.]/g, ''); }
function lev(a, b) { const m = a.length, n = b.length; if (Math.abs(m - n) > 2) return 9; const d = Array.from({ length: m + 1 }, (_, i) => [i]); for (let j = 1; j <= n; j++) d[0][j] = j; for (let i = 1; i <= m; i++) for (let j = 1; j <= n; j++) d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1)); return d[m][n]; }
const domainBrand = host => BRANDS.find(b => b.domains.some(d => host === d || host.endsWith('.' + d)));
const brandOfHost = host => policy.sharedHost(host) ? undefined : domainBrand(host);
function verdictOf(reasons) { const score = reasons.reduce((s, r) => s + (W[r.level] || 0), 0); return { score, verdict: reasons.some(r => r.level === 'high') || score >= 40 ? 'danger' : score >= 15 ? 'suspicious' : 'ok' }; }

/* Break an address into the parts a person should look at. */
function parts(url) {
  let u; try { u = new URL(url); } catch (e) { return null; }
  const host = u.hostname.replace(/\.$/, '').toLowerCase(); const reg = policy.registrable(host);
  return { url: u.href, scheme: u.protocol.replace(':', ''), host, reg, sub: host.length > reg.length ? host.slice(0, host.length - reg.length - 1) : '', path: u.pathname, search: u.search, hash: u.hash, user: u.username, port: u.port, u };
}
/* Where does an address really lead? Looks through ?url=, ?redirect=, base64 values, and nested links. */
function embeddedTargets(u) {
  const out = []; const tryAdd = (v, via) => { v = String(v || ''); for (let i = 0; i < 2; i++) { try { const d = decodeURIComponent(v); if (d === v) break; v = d; } catch (e) { break; } } if (/^https?:\/\/[^\s]+$/i.test(v)) out.push({ url: v, via }); else if (/^[A-Za-z0-9+/=_-]{16,}$/.test(v)) { try { const t = Buffer.from(v.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8'); if (/^https?:\/\/[\x21-\x7e]+$/i.test(t)) out.push({ url: t, via: via + ' (hidden in base64)' }); } catch (e) { /* ignore */ } } };
  for (const [k, v] of u.searchParams.entries()) tryAdd(v, 'the "' + k + '" value in the address');
  if (u.hash && u.hash.length > 8) tryAdd(u.hash.slice(1), 'the part after #');
  const m = u.pathname.match(/\/(https?:\/\/.+)$/i); if (m) tryAdd(m[1], 'the path');
  return out.slice(0, 4);
}

/* An address inside the address that is only shown, not gone to: the picture of an image search, a page kept by the web archive. */
const shownOnly = (p, t) => /^the "(iai|mediaurl|imgurl|imgrefurl|thumburl|image_?url)"/i.test(t.via) || /^(web\.)?archive\.org$/.test(p.host);
function assessUrl(url, ctx) {
  ctx = ctx || {}; const reasons = []; const add = (level, code, text) => reasons.push({ level, code, text });
  const p = parts(url);
  if (!p) { add('warn', 'bad', 'This is not a normal web address.'); return Object.assign({ url, host: '', reasons }, verdictOf(reasons)); }
  if (/^(javascript|data|vbscript|file|blob):/i.test(url)) add('high', 'scheme', 'This "link" runs code or opens local data instead of going to a website (' + p.scheme + ':).');
  if (!/^https?$/.test(p.scheme) && !reasons.length) add('warn', 'scheme', 'This is not a web address (' + p.scheme + ':). It will try to open another app.');
  if (p.user) add('high', 'userinfo', 'The address contains "@": everything before it is ignored, and the real site is ' + p.host + '. This trick makes a link look like it belongs to a different site.');
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(p.host) || /^\[.*\]$/.test(p.host) || /^0x[0-9a-f]+$/i.test(p.host) || /^\d{8,10}$/.test(p.host)) add(policy.isPrivateHost(p.host) ? 'info' : 'warn', 'ip', 'The site is a bare number (' + p.host + ') instead of a name. Real companies almost never ask you to log in at a raw IP address.');
  if (/xn--/.test(p.host)) { let shown = p.host; try { shown = new URL('http://' + p.host).hostname; } catch (e) { /* keep */ } add('high', 'puny', 'The name uses special look-alike characters (internationalised/punycode: ' + p.host + '). Letters from other alphabets can imitate real brands.'); }
  if (/[^\x00-\x7f]/.test(p.host)) add('high', 'unicode', 'The name contains non-English look-alike letters.');
  const brand = brandOfHost(p.host);
  const shared = policy.sharedHost(p.host), platform = shared ? domainBrand(p.host) : null;   // the company that runs the hosting: its name in the address is expected
  if (!brand && !UNRELATED.has(p.reg)) {
    const labels = p.host.split('.'); const flat = norm(p.host.replace(/\.[a-z0-9-]+$/, ''));
    for (const b of BRANDS) {
      if (b === platform) continue;
      const hit = b.names.find(n => { const nn = norm(n); return nn.length >= 5 && flat.includes(nn); });
      if (hit && !p.host.includes(hit.replace(/ /g, ''))) { add('high', 'lookalike', p.reg + ' is spelled to look like ' + b.name + ' (' + hit + ') but is a different, unrelated site.'); break; }
      if (hit) { add('high', 'brandhost', 'The address mentions "' + b.name + '" but the site is really ' + p.reg + ', which is not ' + b.name + '. Attackers put a brand name in the address to look real.'); break; }
      const l0 = norm(p.reg.split('.')[0]); const own = b.domains.map(d => norm(d.split('.')[0]));
      if (own.some(o => o.length >= 5 && l0 !== o && lev(l0, o) <= 1) || b.names.some(n => { const nn = norm(n); return nn.length >= 6 && lev(l0, nn) <= 1 && l0 !== nn; })) { add('high', 'lookalike', p.reg + ' is spelled almost like ' + b.name + ' but is a different, unrelated site.'); break; }
    }
    if (labels.length > 4 && !shared) add('warn', 'subs', 'Very many sub-parts in the name (' + p.host + '). Long names hide the real site at the end.');
    if ((p.host.replace(/xn--/g, '').match(/-/g) || []).length >= 3) add('warn', 'hyphens', 'The name has many hyphens, common in throw-away scam sites.');
    const tld = p.host.split('.').pop(); if (CHEAP_TLDS.has(tld)) add('info', 'tld', 'Ends in ".' + tld + '", a cheap ending used heavily by scam sites.');
    if ((FREE_HOSTS.test(p.host) || shared) && /login|sign|verify|secure|account|office|docu|share|invoice|pay|wallet|update|auth|mail/i.test(p.path + p.search.replace(/[?&]X-(Amz|Goog)-[^&]*/gi, '') + (shared ? '' : p.host))) add('warn', 'freehost', 'Hosted on a free website platform (' + p.reg + ') but talking about logins/documents. Attackers use these to build fake pages quickly.');
  }
  if (SHORTENERS.has(p.host) || SHORTENERS.has(p.reg)) add('warn', 'short', 'A link shortener or QR service (' + p.host + ') hides where this really goes. Use "Follow redirects" to see the final destination.');
  for (const t of embeddedTargets(p.u)) { const inner = parts(t.url); if (inner && inner.reg !== p.reg && !family(inner.reg, p.reg) && !shownOnly(p, t) && !(brand && brandOfHost(inner.host) === brand) && !(brand && brandOfHost(inner.host) && /^(redirect_uri|post_logout_redirect_uri|return_?url|returnTo|continue|service|wreply)/i.test(t.via.replace(/^the "/, '')))) add('warn', 'embedded', 'This address passes you on to another site hidden in ' + t.via + ': ' + inner.host + '. Open redirects are used to make bad links look like they come from a trusted site.'); }
  if (/#.*[\w.+-]+@[\w-]+\.[\w.-]+/.test(p.hash) || /[?&](email|e|user|username|login)=[^&]*@/i.test(p.search)) add('warn', 'prefill', 'Your email address appears inside the link. Phishing kits do this so the fake login page already shows your account name.');
  if (p.scheme === 'http' && !policy.isPrivateHost(p.host)) add('info', 'http', 'Not encrypted (http).');
  if (!brand && p.u.href.length > 300) add('info', 'long', 'Very long address, which is often used to hide the real destination.');
  if (ctx.feed && ctx.feed.hit) add(ctx.feed.exact ? 'high' : 'warn', 'feed', ctx.feed.exact ? 'This exact address is on a published list of ' + ctx.feed.list + ' threats.' : 'This site (' + ctx.feed.host + ') appears on a published list of ' + ctx.feed.list + ' threats.');
  return Object.assign({ url: p.url, host: p.host, reg: p.reg, sub: p.sub, scheme: p.scheme, brand: brand ? brand.name : '', reasons, targets: embeddedTargets(p.u).map(t => t.url) }, verdictOf(reasons));
}

/* info comes from reading the page in a hidden world: title, forms, scripts, resources. */
function assessPage(info, ctx) {
  const reasons = []; const add = (level, code, text) => reasons.push({ level, code, text });
  const p = parts(info.url); if (!p) return { verdict: 'ok', score: 0, reasons: [], claimed: [] };
  const own = brandOfHost(p.host);
  const hay = [info.title, info.siteName, info.appName, info.desc, info.ogTitle].filter(Boolean).join(' \n ');
  const body = String(info.text || '');
  const claimed = [];
  const login = !!(info.hasPassword || info.loginWords), lists = isSearch(p.host) && !info.hasPassword;
  /* Does the page call itself by its own name ("... - Wikipedia" on wikipedia.org)? A name made only of words like "secure login", or on free hosting, does not count. */
  const own_ = String(p.reg).split('.')[0], plain = own_.replace(/login|signin|secure|security|account|office|mail|portal|online|verify|support|service|document|docs?|web|auth|sso|cloud|share|file|home|page|site|update|help|view|team|user|app|my|[-_\d]/gi, '');
  const named = own_.length >= 3 && plain.length >= 3 && !policy.sharedHost(p.host) && !FREE_HOSTS.test(p.host) && !BRANDS.some(b => b.label.test(own_)) && hay.toLowerCase().includes(own_);
  const reads = named && !login;   // an article, a shop or a forum, with nothing to sign in to
  const said = body.slice(0, 4000).replace(BUTTONS, ' ');
  for (const b of lists || reads ? [] : BRANDS) {
    let strength = 0; const why = []; const titled = b.label.test(hay);
    /* A brand name in the title alone is weak: a video, a news story or a blog post about Facebook is not Facebook. It counts fully only on a page that asks for a password or talks about signing in. */
    if (titled) { strength += login && !named ? 2 : 1; why.push('page title / metadata'); }
    /* A page that calls itself by its own domain name ("Sophos" on sophos.com) and never shows this brand's name is not posing as it just because it loads a file from it: sign-in services, buttons and statistics scripts do that. */
    const ownName = own_.length >= 3 && [hay, ...(info.imgAlts || [])].join(' ').toLowerCase().includes(own_);
    const shows = b.label.test(hay) || (info.imgAlts || []).some(a => b.label.test(a)) || b.names.some(x => body.slice(0, 4000).toLowerCase().includes(x));
    const served = (info.resHosts || []).some(h => fromBrand(b, h)) || fromBrand(b, info.favicon || '');
    if ((shows || !ownName) && served) { strength += 2; why.push('its logo or sign-in files are loaded from ' + b.name + ' servers'); }
    else if (login && shows && !named && (info.resHosts || []).concat(info.favicon || '').some(h => b.cdn.test(h) && !BUTTON_FILES.test(h))) { strength += 2; why.push('it uses files named after ' + b.name); }   // a copied logo kept on the fake's own server
    if (new RegExp('(sign\\s*in|log\\s*in|login|continue|verify|account).{0,40}(' + b.names.map(n => n.replace(/ /g, '\\s*')).join('|') + ')|(' + b.names.map(n => n.replace(/ /g, '\\s*')).join('|') + ').{0,30}(account|password|sign\\s*in|login|document|sign)', 'i').test(said)) { strength += 1; why.push('page text'); }
    if (info.imgAlts && info.imgAlts.some(a => b.label.test(a))) { strength += 1; why.push('image labels'); }
    if (strength >= 2 && !(named && !titled && !served)) claimed.push({ brand: b, strength, why });
  }
  for (const c of claimed) {
    const b = c.brand; const legit = own === b;
    if (!legit) {
      const lvl = info.hasPassword || info.loginWords ? 'high' : 'warn';
      add(lvl, 'impersonation', 'This page presents itself as ' + b.name + ' (' + c.why.join(', ') + ') but it is hosted on ' + p.reg + ', which does not belong to ' + b.name + '.');
      if ((info.resHosts || []).some(h => fromBrand(b, h))) add(login ? 'high' : 'warn', 'hotlink', 'It borrows images and files straight from ' + b.name + ' to look authentic. Real ' + b.name + ' sign-in pages are only served from ' + b.name + ' addresses.');
    }
  }
  const claimsSomeone = claimed.some(c => c.brand !== own);
  if (info.hasPassword) {
    for (const a of info.formActions || []) { const ap = parts(a); if (ap && ap.reg !== p.reg) add(claimsSomeone || !brandOfHost(ap.host) ? 'high' : 'info', 'formaway', 'The password form sends what you type to ' + ap.host + ', a different site than the page you are on (' + p.host + ').'); }
    if (p.scheme === 'http' && !policy.isPrivateHost(p.host)) add('high', 'pwhttp', 'A password box on an unencrypted page. Anyone on the network can read what you type.');
    if (!own && !named && /(sign\s*in|log\s*in|password).{0,60}(microsoft|office|outlook|google|docusign|account|sharepoint|onedrive)/i.test(said.slice(0, 3000)) && !claimed.length) add('warn', 'genericlogin', 'A login page for an account of a well-known service that is not hosted by that service.');
    if (info.emailInUrl) add('warn', 'prefill', 'Your email is already filled in from the link. Real sites rarely do this; phishing kits do.');
    if (info.pwFields > 1 && !/new|confirm|sign\s*up|register|create/i.test(body.slice(0, 1500))) add('info', 'multipw', 'Several password fields on a page that is not a sign-up form.');
  }
  const quiet = lists || reads;   // these pages talk about such things; they do not ask for them
  if (!own && !quiet && /(document|file|invoice|voicemail|statement|payment|contract|agreement).{0,60}(shared|waiting|review|sign|view|download|access)/i.test(body.slice(0, 3000)) && (info.hasPassword || (info.inputs || []).some(n => /mail|user|login/i.test(n))))
    add(claimed.length ? 'warn' : 'warn', 'lure', 'Looks like a "document shared with you / review and sign" lure that asks you to log in to see it. A real shared document would not require a password on an unrelated site.');
  /* "Your password expires today", "keep the same password", "mailbox full / account suspended": the classic account-expiry lure, and the fake DocuSign "review and sign" one. */
  const lureText = body.slice(0, 3500);
  const expiry = !quiet && LURE.expiry.test(lureText);
  const dsLure = !quiet && LURE.docusign.test(lureText);
  if (!own && expiry && (info.hasPassword || (info.inputs || []).some(n => /mail|user|login|pass/i.test(n || '')))) add('high', 'expirylure', 'Warns that your password or account is about to expire or be suspended and asks you to log in to prevent it. Real services send you to their own site to change a password; this is the standard credential-theft lure.');
  else if (!own && expiry && claimsSomeone) add('warn', 'expirylure', 'Uses an "account expiring / action required" warning while presenting itself as another company.');
  if (!own && dsLure && (info.hasPassword || claimsSomeone || (info.inputs || []).some(n => /mail|user|login|pass/i.test(n || '')))) add(claimed.some(c => c.brand.id === 'docusign') ? 'high' : 'warn', 'docusignlure', 'A "document to review and sign" page that asks you to log in. Real DocuSign signing pages never ask for your email password or Microsoft/Google login, and they are only on docusign.com and docusign.net.');
  if (/(verify|confirm).{0,25}(you are|you.?re)\s*(human|not a robot)/i.test(body.slice(0, 3000)) && /(ctrl|win|paste|press|run)/i.test(body.slice(0, 3000))) add('high', 'fakecaptcha', 'A fake "verify you are human" check that asks you to press keys and paste something. This installs malware.');
  /* A small "verify you are human" gate that only moves you on. Scam links use one so that automatic checks never reach the next page. */
  const slider = /\b(slide|drag|swipe)\b.{0,20}\bto\s+(verify|confirm|unlock)/i.test(body);
  const gate = slider || /(verify|confirm|prove)\s+(that\s+)?(you\s+are|you['\u2019]?re)\s+(a\s+)?(human|not\s+a\s+(ro)?bot)|press\s+(and|&)\s+hold\s+to\s+(verify|confirm)/i.test(body);
  if (!own && gate && body.trim().length < 600) {
    const cfName = /cloudflare/i.test(body), cfFiles = (info.resHosts || []).some(h => /^([\w-]+\.)*cloudflare\.com(\/|$)|\/cdn-cgi\//i.test(h));
    if ((FREE_HOSTS.test(p.host) || policy.sharedHost(p.host)) && (slider || !cfFiles)) add('high', 'fakegate', 'A "verify you are human" box on ' + p.host + ', a place where anyone can publish a page. Scam links use this to hide what comes next from security checks. Do not slide or click it.');
    else if (cfName && slider) add('high', 'fakegate', 'This box uses Cloudflare\u2019s name with a slider. Cloudflare\u2019s own check has no slider, so this is a copy that sends you somewhere else.');
    else if (cfName && !cfFiles) add('warn', 'fakegate', 'This "verify you are human" box uses Cloudflare\u2019s name but loads nothing from Cloudflare, so it may be a copy.');
  }
  /* A real sign-in page of a known brand (accounts.google.com, login.microsoftonline.com) loads hidden frames from its own company's sites to keep you signed in. Only frames from OTHER sites are a red flag there. */
  const foreignFrames = (info.hiddenFrames || []).filter(u => { const fp = parts(u); return fp && fp.reg !== p.reg && !(own && brandOfHost(fp.host) === own); });
  if (info.hiddenIframes && !(own && !foreignFrames.length)) { const risky = claimsSomeone; add(risky ? 'warn' : 'info', 'iframe', info.hiddenIframes + ' invisible frame' + (info.hiddenIframes > 1 ? 's are' : ' is') + ' loading other sites inside this page. ' + (risky ? 'On a page that poses as another company this is a red flag.' : 'These are usually ad, measurement, robot-check and sign-in frames. They are listed below so you can block them.')); }
  if (info.obfuscated) add('warn', 'obfusc', 'The page runs scrambled code (' + info.obfuscated + '). Legitimate login pages rarely hide what their scripts do.');
  if (info.noRightClick || info.devtoolsTrap) add('info', 'antiinspect', 'The page tries to stop you from inspecting it (right-click or developer tools disabled).');
  if (info.metaRefresh && info.metaRefresh.host && info.metaRefresh.host !== p.host) add('warn', 'metarefresh', 'The page automatically forwards you to ' + info.metaRefresh.host + '.');
  if (info.title && /^(redirecting|please wait|loading|one moment|just a moment|checking)/i.test(info.title) && info.hasPassword) add('info', 'stall', 'A generic "please wait" page that turns into a login form.');
  const u = assessUrl(info.url, ctx); for (const r of u.reasons) reasons.push(r);
  const seen = new Set(); const dedup = reasons.filter(r => { const k = r.code + r.text; if (seen.has(k)) return false; seen.add(k); return true; });
  dedup.sort((a, b) => W[b.level] - W[a.level]);
  return Object.assign({ url: info.url, host: p.host, reg: p.reg, claimed: claimed.filter(c => c.brand !== own).map(c => c.brand.name), genuine: own ? own.name : '', reasons: dedup }, verdictOf(dedup));
}
const ADVICE = {
  impersonation: 'Close this tab. Do not type any password or code. If you think you have an account problem, open the real site by typing its address yourself.',
  formaway: 'If you already typed a password here, change it on the real site now and turn on two-step sign-in.',
  fakecaptcha: 'Do not press any keys or paste anything. If you already did, disconnect from the network and call your IT/security team.',
  fakegate: 'Close this tab. Do not slide or click the box, and do not type anything on the pages after it.',
  lookalike: 'Check the address letter by letter. This one is a copy with small changes.'
};
module.exports = { isSearch, listsSites, LURE, BRANDS, SHORTENERS, parts, assessUrl, assessPage, embeddedTargets, brandOfHost, verdictOf, lev, norm, ADVICE };
