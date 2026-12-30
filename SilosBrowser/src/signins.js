'use strict';
/* The list of sign-ins that are active in Silos right now. Cookies come from the cookie store of each silo, tokens from what pages keep in their storage and from requests to Microsoft.
   Pure functions. A value (what a thief would need) never gets in here: only names, dates and what the token says about itself. */
const m365 = require('./m365'), policy = require('./policy');
const on = (h, d) => h === d || h.endsWith('.' + d);
/* [site, cookie names, who issued it, what it is] */
const KNOWN = [
  ['google.com', /^(SID|__Secure-[13]PSID|HSID|SSID|LSID|__Host-[13]PLSID)$/, 'Google', 'Google account session'], ['youtube.com', /^(SID|__Secure-[13]PSID|LOGIN_INFO)$/, 'Google', 'YouTube session'],
  ['github.com', /^(user_session|__Host-user_session_same_site)$/, 'GitHub', 'GitHub session'], ['okta.com', /^(sid|idx)$/, 'Okta', 'Okta company sign-in session'], ['salesforce.com', /^sid$/, 'Salesforce', 'Salesforce session'], ['force.com', /^sid$/, 'Salesforce', 'Salesforce session'],
  ['slack.com', /^d$/, 'Slack', 'Slack session'], ['facebook.com', /^xs$/, 'Facebook', 'Facebook session'], ['instagram.com', /^sessionid$/, 'Instagram', 'Instagram session'], ['linkedin.com', /^li_at$/, 'LinkedIn', 'LinkedIn session'], ['x.com', /^auth_token$/, 'X', 'X session'],
  ['reddit.com', /^reddit_session$/, 'Reddit', 'Reddit session'], ['aws.amazon.com', /^aws-creds/, 'Amazon Web Services', 'AWS console session'], ['amazon.com', /^(at|sess-at)-main$/, 'Amazon', 'Amazon account session'], ['atlassian.com', /^(cloud|tenant)\.session\.token$/, 'Atlassian', 'Atlassian session'], ['atlassian.net', /^(cloud|tenant)\.session\.token$/, 'Atlassian', 'Atlassian session']];
const MAYBE = /(^|[-_.])(sess(ion)?(id)?|sid|auth|authtoken|token|jwt|login|sso|logged_in|phpsessid|jsessionid|connect\.sid|sessionid)([-_.]|$)|^\.AspNet(Core)?\./i, NOT = /csrf|xsrf|antiforgery|nonce|consent|captcha|analytics|visitor|state/i;
function classify(c) {
  const host = String(c.domain || '').replace(/^\./, '').toLowerCase(), name = String(c.name || ''); if (!host || String(c.value || '').length < 8) return null;
  if (m365.isMicrosoftHost(host)) { const i = m365.classifyCookie(name); if (i) return /^(critical|high)$/.test(i.power) ? { issuer: 'Microsoft', title: i.title, what: i.what, power: i.power, sure: true } : null; }
  for (const [d, re, issuer, title] of KNOWN) if (on(host, d) && re.test(name)) return { issuer, title, what: 'Keeps you signed in to ' + issuer + '.', power: 'critical', sure: true, group: issuer + '|' + title };
  if (MAYBE.test(name) && !NOT.test(name) && String(c.value).length >= 16) return { issuer: policy.registrable(host) || host, title: 'Possible sign-in cookie (' + name.slice(0, 60) + ')', what: 'The name looks like a sign-in, but many sites also give one to visitors who are not signed in.', power: 'medium', sure: false };
  return null;
}
/* Runs in the page's isolated world: finds tokens in the page's storage and returns what they say about themselves, never the token. */
function collect() {
  const out = [], pick = ['iss', 'aud', 'scp', 'roles', 'amr', 'exp', 'iat', 'upn', 'preferred_username', 'unique_name', 'email', 'name', 'tid', 'appid', 'azp', 'ver', 'deviceid', 'ipaddr', 'cnf', 'nonce', 'at_hash', 'idtyp', 'uti', 'jti'];
  const dec = t => { try { const p = t.split('.'); if (p.length < 3 || !/^eyJ/.test(t)) return null; const d = s => JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0)))); const h = d(p[0]), b = d(p[1]), o = {}; for (const k of pick) if (b[k] !== undefined) o[k] = b[k]; return { header: { typ: h.typ, alg: h.alg }, payload: o }; } catch (e) { return null; } };
  for (const [where, get] of [['local', () => localStorage], ['session', () => sessionStorage]]) {
    let s; try { s = get(); } catch (e) { continue; } if (!s) continue;
    for (let i = 0; i < s.length && i < 500 && out.length < 60; i++) {
      const key = s.key(i) || '', v = s.getItem(key) || ''; if (v.length < 20 || v.length > 20000) continue;
      let o = null; if (v[0] === '{') { try { o = JSON.parse(v); } catch (e) { /* not JSON */ } }
      const type = (/refresh_?token/i.exec((o && o.credentialType) || key) || /access_?token/i.exec((o && o.credentialType) || key) || /id_?token/i.exec((o && o.credentialType) || key) || [''])[0].toLowerCase().replace('_', '');
      if (o && typeof o.secret === 'string' && type) out.push({ where, type, jwt: dec(o.secret), target: String(o.target || '').slice(0, 600), clientId: String(o.clientId || '').slice(0, 80), expires: (+o.expiresOn || 0) * 1000, bound: /pop/i.test(o.tokenType || ''), enc: false });
      else if (o && o.id && o.nonce && o.data && type) out.push({ where, type, jwt: null, target: '', clientId: '', expires: 0, enc: true });
      else { const j = dec(v.replace(/^"|"$/g, '')); if (j) out.push({ where, type: type || 'jwt', jwt: j, target: '', clientId: '', expires: 0, enc: false }); }
    }
  }
  return out;
}
const COLLECT = '(' + collect.toString() + ')()';
/* How the person signed in, from the "amr" note Microsoft and others put in a token */
function method(amr) {
  const a = (amr || []).map(x => String(x).toLowerCase()); if (!a.length) return { level: 'unknown', text: 'Not shown by this token.' };
  if (a.includes('fido') || a.includes('hwk') || a.includes('phr') || a.includes('phrh')) return { level: 'yes', text: 'Yes. You signed in with a passkey, security key or a key held by the device. A fake sign-in page cannot use that.' };
  if (a.includes('rsa')) return { level: 'unknown', text: 'Cannot tell. The token says "rsa", which Microsoft uses both for sign-ins with a certificate or device key and for approvals in its Authenticator app.' };
  if (a.some(x => /^(mfa|otp|sms|ngcmfa)$/.test(x))) return { level: 'no', text: 'No. You used a second step, but not one that is shown here as a passkey or security key. A fake page can pass codes and approvals on while you type them.' };
  if (a.includes('pwd')) return { level: 'no', text: 'No. Only a password is shown. A fake page can take it.' };
  return { level: 'unknown', text: 'Cannot tell. The token only says: ' + a.join(', ').slice(0, 80) + '.' };
}
/* Can a copy be taken, and is a copy enough? x: { store: cookie|local|session|memory|url, httpOnly, enc, bound, disk } */
function theft(x) {
  const how = [];
  if (x.store === 'cookie') how.push(x.httpOnly ? 'Scripts on the page cannot read it.' : 'Scripts on the page can read it, so one bad script on that site is enough.');
  if (x.store === 'local' || x.store === 'session') how.push(x.enc ? 'It is stored scrambled, but a bad script on that site could still get the site to use or unlock it.' : 'It is stored where every script on that site can read it.');
  if (x.store === 'memory') how.push('It was seen in use and not found in the page\u2019s storage. A bad script on that site could still catch it.');
  if (x.store === 'url') how.push('It was in a web address, and addresses end up in history and logs.');
  if (x.store === 'cookie') how.push('A fake sign-in page that passes everything on to the real site can catch one like it while you sign in.');
  how.push(x.disk ? (x.store === 'cookie' ? 'It is saved on this computer in encrypted form, but malware running under your account might be able to unlock it.' : 'It is saved on this computer in the site\u2019s own storage, which Silos does not encrypt, so malware running under your account could copy it.') : 'It is not saved as a file by Silos, but malware on this computer could read it from memory.');
  if (x.bound) return { level: 'hard', short: 'Hard to misuse', how: ['It is tied to a secret key, so a copy alone does not work.', ...how] };
  const easy = (x.store === 'cookie' && !x.httpOnly) || x.store === 'url' || ((x.store === 'local' || x.store === 'session') && !x.enc);
  return { level: easy ? 'easy' : 'possible', short: easy ? 'Yes, more easily than most' : 'Yes, but not by an ordinary page', how: [...how, 'Nothing here shows that it is tied to this computer, so assume a copy would work elsewhere until it ends.'] };
}
const TYPE = { access: 'Access token', id: 'ID token', refresh: 'Refresh token', cookie: 'Session cookie', jwt: 'Token' };
const KIND = { access: 'Opens one service as you, usually for about an hour.', id: 'Tells an app who you are. It does not open your data by itself.', refresh: 'Gets new access tokens without asking you to sign in again. It lasts longer, so it is worth more to a thief.', cookie: 'Shows the site that you already signed in, so it does not ask again.', jwt: 'A signed note the site keeps in your browser. It may or may not be a sign-in.' };
/* Where each company lists your sessions and lets you end them */
const PERSONAL = '9188040d-6c67-4c5b-b112-36a304b66dad';   // the "company" id Microsoft uses for personal accounts
function securityPage(r) {
  if (r.issuer === 'Microsoft') return r.tenant === PERSONAL || /(^|\.)live\.com$/.test(r.host) ? { name: 'Microsoft account security', url: 'https://account.microsoft.com/security' } : { name: 'Microsoft security info', url: 'https://mysignins.microsoft.com/security-info' };
  if (r.issuer === 'Google') return { name: 'Google devices and sessions', url: 'https://myaccount.google.com/device-activity' };
  if (r.issuer === 'GitHub') return { name: 'GitHub sessions', url: 'https://github.com/settings/sessions' };
  return null;
}
/* How to look after this sign-in. r: a row of the list, with its theft and method answers. */
function advice(r) {
  const protect = [], stolen = [], admin = [], ms = r.issuer === 'Microsoft', page = securityPage(r), work = ms && page.url.includes('mysignins'), iso = r.container === 'iso';
  if (r.ended === 'expired') return { protect: ['Nothing to do. It has expired, so a copy is normally of no use.'], stolen, admin, page: null };
  if (!r.sure) protect.push('First find out if you are signed in to ' + r.host + '. If not, there is nothing to protect.');
  if (r.type === 'id') protect.push('Do not send it to anyone or paste it into a website that "decodes" tokens. It shows your name and account.');
  else if (r.type !== 'cookie') protect.push('Never paste it anywhere, and never paste code into the browser console because a page or a caller told you to. That is a common way to steal tokens.');
  if (r.type === 'cookie' && r.names.includes('ESTSAUTHPERSISTENT')) protect.push('Answer No to "Stay signed in?". Then you get a cookie that ends with the browser session instead of this long-lasting one.');
  protect.push(iso ? 'Close the tab when you are done. That erases the copy in Silos.' : 'Sign out on the site when you are done, above all on a shared computer. Closing the tab leaves it here.');
  if (r.theft.level === 'easy' && !r.bound) protect.push('Scripts on ' + r.host + ' can read it, and you cannot change that. Keep the visit short and sign out afterwards.');
  if (!iso) protect.push('Use the \u201c' + r.container + '\u201d silo only for sites that belong there, and open links from email in an Isolated tab.');
  if (r.method.level !== 'yes') protect.push('Sign in with a passkey or security key if ' + r.issuer + ' offers it. A fake sign-in page cannot use those.');
  protect.push('Keep Windows and your virus protection up to date, and do not run programs you are not sure of. Malware on the computer can take a sign-in whatever the browser does.');
  if (r.type === 'access') stolen.push('It stops working by itself' + (r.expires ? ' when it ends (see above)' : ', usually after about an hour') + '. Signing out may not cancel a copy before then, so also do the next steps.');
  stolen.push(page ? 'Open ' + page.name + (work ? ' and choose Sign out everywhere.' : ' and end the sessions you do not know.') : 'Look in the account or security settings of ' + r.host + ' for "sign out of all devices" and use it.');
  stolen.push('Change your password from a computer you trust.');
  if (ms || r.issuer === 'Google' || r.type === 'refresh') stolen.push('Check for things a thief leaves behind: new sign-in methods, connected apps' + (ms || r.issuer === 'Google' ? ', and mail forwarding or inbox rules' : '') + '.');
  if (work) { stolen.push('Tell your IT team at once. They can cancel all your sessions.');
    admin.push('Require phishing-resistant sign-in (passkeys, security keys, Windows Hello) with a Conditional Access authentication strength.', 'Require a compliant or company-joined device, so a copy used elsewhere cannot renew itself.', 'Shorten the sign-in frequency and turn off persistent browser sessions for sensitive apps.', 'Look at Token Protection in Conditional Access. It ties sign-ins to the device, but covers only some apps, so check that yours are included.', 'Block sign-in with device codes where nobody needs it.'); }
  return { protect, stolen, admin, page };
}
module.exports = { advice, classify, COLLECT, collect, method, theft, TYPE, KIND };
