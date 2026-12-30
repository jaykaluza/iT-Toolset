'use strict';
/* Microsoft 365 / Entra ID sign-in artefacts: recognise them, explain them, and spot attempts to send them somewhere else. Pure functions, no secrets stored. */
const AUTH = ['login.microsoftonline.com', 'login.microsoft.com', 'login.live.com', 'login.windows.net', 'login.microsoftonline.us', 'login.partner.microsoftonline.cn'];
const APP = ['cloud.microsoft', 'office.com', 'office365.com', 'microsoft365.com', 'sharepoint.com', 'microsoftonline.com', 'outlook.live.com', 'admin.microsoft.com', 'teams.microsoft.com', 'portal.azure.com', 'entra.microsoft.com', 'graph.microsoft.com', 'officeapps.live.com', 'cloud.microsoft', 'onedrive.com', 'onedrive.live.com', 'powerapps.com', 'powerbi.com', 'dynamics.com', 'management.azure.com', 'microsoftonline-p.com'];
const SUPPORT = ['msauth.net', 'msftauth.net', 'microsoft.com', 'live.com', 'office.net', 'sharepointonline.com', 'msidentity.com', 'msn.com', 'skype.com', 'windows.com', 'bing.com'];
const on = (h, list) => list.some(d => h === d || h.endsWith('.' + d));
const isAuthHost = h => on(String(h).toLowerCase(), AUTH);
const isM365Host = h => { h = String(h).toLowerCase(); return on(h, AUTH) || on(h, APP); };
/* where a Microsoft token may legitimately travel */
const isMicrosoftHost = h => { h = String(h).toLowerCase(); return on(h, AUTH) || on(h, APP) || on(h, SUPPORT); };
/* pages worth protecting before sign-in happens (not the whole of microsoft.com) */
function isEntryUrl(url) { try { const u = new URL(url); if (!/^https?:$/.test(u.protocol)) return false; const h = u.hostname.toLowerCase(); return isAuthHost(h) || (isM365Host(h) && !/^(graph|management)\./.test(h)); } catch (e) { return false; } }

/* A request that would sign you in to something that is not Microsoft's own: who is asking and where the sign-in is to be sent. null for everything else.
   Covers OAuth / OpenID authorize and admin consent, WS-Federation and SAML, with the values in the address or in a posted form. */
function appRequest(url, body) {
  let u; try { u = new URL(url); } catch (e) { return null; }
  if (!isAuthHost(u.hostname)) return null;
  const form = new URLSearchParams(/^[\w.%+-]+=/.test(body || '') ? body : '');
  const get = k => u.searchParams.get(k) || form.get(k) || '';
  const path = u.pathname.toLowerCase().replace(/\/+$/, '');
  const oauth = /(\/authorize|\/adminconsent|\/oauth20_authorize\.srf)$/.test(path), wsfed = /\/wsfed$/.test(path) || get('wa') === 'wsignin1.0', saml = /\/saml2$/.test(path) && !!get('SAMLRequest');
  if (!oauth && !wsfed && !saml) return null;
  let target = oauth ? get('redirect_uri') : wsfed ? get('wreply') || get('wtrealm') : '', app = oauth ? get('client_id') : wsfed ? get('wtrealm') : '';
  if (saml) try {
    const raw = Buffer.from(get('SAMLRequest'), 'base64'); let xml; try { xml = require('zlib').inflateRawSync(raw, { maxOutputLength: 200000 }).toString('utf8'); } catch (e) { xml = raw.toString('utf8'); }
    target = (/AssertionConsumerServiceURL=["']([^"']+)/.exec(xml) || [])[1] || ''; app = (/<(?:\w+:)?Issuer[^>]*>([^<]+)</.exec(xml) || [])[1] || '';
  } catch (e) { /* unreadable: ask anyway */ }
  let t = null; try { t = new URL(target); } catch (e) { /* none, or not an address */ }
  if (t && t.protocol === 'https:' && isMicrosoftHost(t.hostname)) return null;
  const origin = t && /^https?:$/.test(t.protocol) ? t.origin : '';
  const where = origin || (t ? t.protocol + ' (an app on this computer)' : '');
  return { key: (app || '?').slice(0, 200) + '|' + (where || '?'), app: app.slice(0, 120), origin, where, scopes: get('scope').split(/\s+/).filter(Boolean).slice(0, 12) };
}
/* Explaining a stopped leak: token values are taken out of anything shown; the goal and the method are said in plain words. */
function redact(text, secrets) {
  let s = String(text || '');
  for (const v of secrets || []) for (const x of [v, encodeURIComponent(v)]) s = s.split(x).join('[hidden]');
  return s.replace(/\b(code|access_token|id_token|refresh_token|client_secret|client_info|session_state|SAMLResponse|password)=([^&#\s"'<>]{6,})/gi, '$1=[hidden]');
}
function leakGoal(kind, scopes) {
  const asks = scopes && scopes.length ? ' The sign-in asked for: ' + scopes.join(', ') + '.' : '';
  if (kind === 'url-code') return 'Get the one-time sign-in code. Whoever holds it can try to trade it for tokens and act as you in the app that asked, without your password or two-step prompt.' + asks;
  if (/^url-/.test(kind || '') || kind === 'access' || kind === 'id') return 'Get a sign-in token. Whoever holds it can use it as you until it expires.' + asks;
  if (kind === 'cookie') return 'Get your Microsoft sign-in cookie. Whoever holds it can open your Microsoft 365 as you, with no password or two-step prompt.';
  return 'Get a piece of your Microsoft sign-in, to use it as you.' + asks;
}
const HOW = { mainFrame: 'It tried to take the whole tab to that address, with the sign-in inside it.', subFrame: 'It tried to load a frame inside the page from that address, with the sign-in inside it.', xhr: 'A script tried to send it in the background.', image: 'A picture address carried it: a common way to send data out unnoticed.', script: 'It tried to load a script from an address that carried it.', ping: 'It tried to send it as a tracking ping.', webSocket: 'It tried to send it over a live connection.' };
const leakHow = type => HOW[type] || 'It tried to send it in a request to that address.';
const COOKIES = {
  ESTSAUTH: { power: 'critical', title: 'Sign-in session cookie (ESTSAUTH)', what: 'Proves to Microsoft that you already signed in, for this browser session.', risk: 'Whoever holds a copy can open your Microsoft 365 as you, with no password or two-step prompt, until it expires. This is exactly what "adversary-in-the-middle" phishing sites steal.' },
  ESTSAUTHPERSISTENT: { power: 'critical', title: 'Stay-signed-in cookie (ESTSAUTHPERSISTENT)', what: 'Keeps you signed in after the browser closes ("Stay signed in?" = Yes).', risk: 'Same power as the session cookie, but it lasts days or weeks, so a stolen copy stays useful much longer.' },
  ESTSAUTHLIGHT: { power: 'high', title: 'Light sign-in cookie (ESTSAUTHLIGHT)', what: 'Lets Microsoft skip the password prompt on the next step of a sign-in.', risk: 'Weaker than the main cookie but still helps an attacker.' },
  FedAuth: { power: 'critical', title: 'SharePoint / OneDrive session (FedAuth)', what: 'Signs you in to your company’s SharePoint and OneDrive sites.', risk: 'A stolen copy gives access to your files and sites.' },
  rtFa: { power: 'critical', title: 'SharePoint refresh cookie (rtFa)', what: 'Keeps your SharePoint sign-in alive.', risk: 'A stolen copy gives access to your files and sites.' },
  OIDCAuthCookie: { power: 'high', title: 'Web app sign-in cookie (OIDCAuthCookie)', what: 'Session for Microsoft web apps that use OpenID sign-in.', risk: 'A stolen copy lets someone use that app as you.' },
  MSISAuth: { power: 'critical', title: 'Federated sign-in cookie (MSISAuth)', what: 'Session cookie from your company’s own sign-in server (AD FS).', risk: 'A stolen copy lets someone sign in as you.' },
  esctx: { power: 'low', title: 'Sign-in step state (esctx)', what: 'Remembers which step of the sign-in you are on.', risk: 'Not enough on its own to sign in.' },
  buid: { power: 'low', title: 'Browser ID (buid)', what: 'Identifies this browser to Microsoft for fraud checks.', risk: 'Not a login by itself; can be used to recognise you.' },
  fpc: { power: 'low', title: 'Browser ID (fpc)', what: 'Identifies this browser to Microsoft for fraud checks.', risk: 'Not a login by itself.' },
  SignInStateCookie: { power: 'medium', title: 'Sign-in state (SignInStateCookie)', what: 'Lets Microsoft remember which accounts are signed in on this browser.', risk: 'Reveals which accounts you use.' }
};
const COOKIE_NAMES = new RegExp('^(' + Object.keys(COOKIES).join('|') + ')$');
function parseSetCookie(line) {
  const parts = String(line).split(';').map(s => s.trim()); const i = parts[0].indexOf('='); if (i < 1) return null;
  const c = { name: parts[0].slice(0, i), value: parts[0].slice(i + 1), httpOnly: false, secure: false, sameSite: '', expires: 0, domain: '', path: '' };
  for (const p of parts.slice(1)) { const [k, v] = [p.split('=')[0].toLowerCase(), p.split('=').slice(1).join('=')]; if (k === 'httponly') c.httpOnly = true; else if (k === 'secure') c.secure = true; else if (k === 'samesite') c.sameSite = v.toLowerCase(); else if (k === 'expires') { const t = Date.parse(v); if (t) c.expires = t; } else if (k === 'max-age') { const n = parseInt(v, 10); if (!isNaN(n)) c.expires = Date.now() + n * 1000; } else if (k === 'domain') c.domain = v; else if (k === 'path') c.path = v; }
  return c;
}
function classifyCookie(name) { return COOKIE_NAMES.test(name) ? Object.assign({ name }, COOKIES[name]) : null; }

const AUD = { '00000003-0000-0000-c000-000000000000': 'Microsoft Graph (mail, files, calendar, Teams, users)', 'https://graph.microsoft.com': 'Microsoft Graph (mail, files, calendar, Teams, users)', '00000002-0000-0ff1-ce00-000000000000': 'Exchange Online (mailboxes)', 'https://outlook.office.com': 'Outlook on the web (mail)', 'https://outlook.office365.com': 'Exchange Online (mailboxes)', '00000003-0000-0ff1-ce00-000000000000': 'SharePoint Online (sites and files)', 'https://management.azure.com': 'Azure management (cloud resources)', '00000001-0000-0000-c000-000000000000': 'Azure Resource Manager', '797f4846-ba00-4fd7-ba43-dac1f8f63013': 'Azure Service Management', 'https://vault.azure.net': 'Azure Key Vault (secrets)', 'https://api.office.com/discovery': 'Office discovery', 'https://substrate.office.com': 'Office search and mail backend', 'https://api.spaces.skype.com': 'Teams chat' };
const APPS = { 'd3590ed6-52b3-4102-aeff-aad2292ab01c': 'Microsoft Office (desktop/web)', '1fec8e78-bce4-4aaf-ab1b-5451cc387264': 'Microsoft Teams', '4765445b-32c6-49b0-83e6-1d93765276ca': 'Office on the web', '00000002-0000-0ff1-ce00-000000000000': 'Outlook on the web', '1950a258-227b-4e31-a9cf-717495945fc2': 'Azure PowerShell (command-line sign-in)', '04b07795-8ddb-461a-bbee-02f9e1bf7b46': 'Azure CLI (command-line sign-in)', 'c44b4083-3bb0-49c1-b47d-974e53cbdf3c': 'Azure portal', '18fbca16-2224-45f6-85b0-f7bf2b39b3f3': 'Microsoft Docs / Learn' };
const SCOPES = {
  'offline_access': ['Keeps working after you close the app: the app gets a long-lived "refresh token".', 'high'],
  'openid': ['Lets the app know you signed in.', 'low'], 'profile': ['Your name and basic profile.', 'low'], 'email': ['Your email address.', 'low'],
  'user.read': ['Read your basic profile.', 'low'], 'user.readbasic.all': ['Read basic profiles of everyone in your organisation.', 'med'], 'user.read.all': ['Read the full profile of everyone in your organisation.', 'high'],
  'mail.read': ['Read ALL your email.', 'high'], 'mail.readwrite': ['Read, change and delete ALL your email.', 'high'], 'mail.send': ['Send email as you.', 'high'], 'mail.read.shared': ['Read email in shared mailboxes you can reach.', 'high'],
  'files.read': ['Read your OneDrive files.', 'high'], 'files.read.all': ['Read all files you can reach, including shared ones.', 'high'], 'files.readwrite': ['Read, change and delete your OneDrive files.', 'high'], 'files.readwrite.all': ['Read, change and delete every file you can reach.', 'high'],
  'sites.read.all': ['Read all SharePoint sites you can reach.', 'high'], 'sites.readwrite.all': ['Change all SharePoint sites you can reach.', 'high'],
  'calendars.read': ['Read your calendar.', 'med'], 'calendars.readwrite': ['Read and change your calendar.', 'med'], 'contacts.read': ['Read your contacts.', 'med'], 'contacts.readwrite': ['Read and change your contacts.', 'med'],
  'chat.read': ['Read your Teams chats.', 'high'], 'chat.readwrite': ['Read and send Teams chats as you.', 'high'], 'channelmessage.read.all': ['Read Teams channel messages.', 'high'],
  'directory.read.all': ['Read your whole company directory.', 'high'], 'directory.readwrite.all': ['Change your whole company directory.', 'high'], 'directory.accessasuser.all': ['Act as you against your company directory.', 'high'],
  'application.readwrite.all': ['Create and change apps in your company (a persistence trick).', 'high'], 'mailboxsettings.readwrite': ['Change mailbox rules (used to hide attacker mail).', 'high'], 'full_access_as_user': ['Full access to your mailbox as you.', 'high'], 'ews.accessasuser.all': ['Full access to your mailbox as you.', 'high'],
  'tasks.read': ['Read your tasks.', 'low'], 'notes.read': ['Read your OneNote notebooks.', 'med'], 'people.read': ['See who you work with most.', 'med']
};
function scopeInfo(s) { const k = String(s).toLowerCase().replace(/^https?:\/\/[^/]+\//, ''); const e = SCOPES[k] || (/\.all$|\.readwrite/.test(k) ? ['Broad access to your company data.', 'high'] : /\.read/.test(k) ? ['Reads some of your data.', 'med'] : ['Permission without a known description.', 'low']); return { name: s, text: e[0], risk: e[1] }; }

function b64json(s) { try { return JSON.parse(Buffer.from(s.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8')); } catch (e) { return null; } }
function decodeJwt(tok) { const p = String(tok).split('.'); if (p.length < 2 || !/^eyJ/.test(p[0])) return null; const header = b64json(p[0]), payload = b64json(p[1]); return header && payload ? { header, payload } : null; }
const ago = (ms) => { const m = Math.round(ms / 60000); return m < 1 ? 'just now' : m < 120 ? m + ' minutes' : Math.round(m / 60) + ' hours'; };
function summarizeJwt(j, now) {
  now = now || Date.now(); const p = j.payload; const aud = String(p.aud || ''); const scopes = (p.scp ? String(p.scp).split(' ') : []).filter(Boolean).map(scopeInfo); const roles = (p.roles || []).map(scopeInfo);
  const isId = !!(p.nonce || p.at_hash || (!p.scp && !p.roles && p.name && /^[0-9a-f-]{36}$/i.test(aud)) && !j.header.typ);
  const exp = p.exp ? p.exp * 1000 : 0, iat = p.iat ? p.iat * 1000 : 0; const amr = Array.isArray(p.amr) ? p.amr : [];
  const appid = p.appid || p.azp || '';
  return { type: isId ? 'id' : 'access', audience: aud, audienceName: AUD[aud] || AUD[aud.replace(/\/$/, '')] || '', tenant: p.tid || '', issuer: String(p.iss || '').replace(/https:\/\/[^/]+\//, '').split('/')[0] ? String(p.iss) : '', user: p.upn || p.preferred_username || p.unique_name || p.email || '', name: p.name || '', scopes, roles, app: appid, appName: APPS[appid] || '', issuedAt: iat, expires: exp, minutesLeft: exp ? Math.round((exp - now) / 60000) : null, ageText: iat ? ago(now - iat) : '', mfa: amr.includes('mfa'), amr, deviceBound: !!p.deviceid, bound: !!p.cnf, key: String(p.uti || p.jti || [aud, p.iat, p.exp, p.scp].join('|')).slice(0, 300), ipaddr: p.ipaddr || '', version: p.ver || '', idtyp: p.idtyp || '' };
}
function explainJwt(s) {
  const out = [];
  if (s.type === 'id') out.push('This is an ID token: it tells an app who you are. It does not open your mailbox or files by itself.');
  else out.push('This is an access token: a short-lived key that lets whoever holds it use ' + (s.audienceName || s.audience || 'a Microsoft service') + ' as you, with no password.');
  if (s.user) out.push('Signed in as ' + s.user + (s.name ? ' (' + s.name + ')' : '') + '.');
  if (s.appName || s.app) out.push('Issued to the app: ' + (s.appName || s.app) + '.');
  if (s.expires) out.push(s.minutesLeft > 0 ? 'Valid for about ' + s.minutesLeft + ' more minutes' + (s.ageText ? ' (issued ' + s.ageText + ' ago).' : '.') : 'Already expired.');
  if (s.mfa) out.push('Two-step sign-in was used to get it. A thief using a stolen copy skips that step.');
  if (s.deviceBound) out.push('You signed in from a device registered with your company. That alone does not stop a stolen copy from working.');
  return out;
}
function analyzeAuthorize(url) {
  let u; try { u = new URL(url); } catch (e) { return null; } if (!/oauth2.*\/authorize|\/authorize$/i.test(u.pathname) || !isAuthHost(u.hostname)) return null;
  const q = u.searchParams; const scopes = String(q.get('scope') || '').split(/[ +]/).filter(Boolean).map(scopeInfo); let rh = ''; try { rh = new URL(q.get('redirect_uri') || '').hostname; } catch (e) { /* none */ }
  const offline = scopes.some(s => s.name.toLowerCase() === 'offline_access'); const high = scopes.filter(s => s.risk === 'high' && s.name.toLowerCase() !== 'offline_access');
  const client = q.get('client_id') || ''; const known = APPS[client] || '';
  const risk = !known && high.length && offline ? 'high' : !known && high.length ? 'warn' : known ? 'info' : 'info';
  return { clientId: client, appName: known, redirectHost: rh, redirectOk: rh ? isMicrosoftHost(rh) : false, scopes, offline, responseType: q.get('response_type') || '', prompt: q.get('prompt') || '', risk,
    text: known ? known + ' is asking to sign you in.' : 'An app you may not know (id ' + (client || 'unknown') + ') is asking for access' + (high.length ? ' to: ' + high.slice(0, 3).map(s => s.text.replace(/\.$/, '')).join('; ') + '.' : '.') + (offline ? ' It also asks to stay connected after you leave, so it keeps access until you revoke it.' : '') };
}
function deviceCodeUrl(url) { try { const u = new URL(url); const h = u.hostname.toLowerCase(); return (h === 'microsoft.com' || h === 'www.microsoft.com' || h === 'login.microsoftonline.com' || h === 'login.microsoft.com') && /\/(devicelogin|device)(\/|$)/i.test(u.pathname); } catch (e) { return false; } }
/* Is any known secret value inside this text? */
function findLeak(text, secrets) { if (!text || !secrets.size) return null; for (const [v, id] of secrets) if (text.includes(v)) return id; return null; }
function tokenInUrl(url) { try { const u = new URL(url); const frag = new URLSearchParams(u.hash.replace(/^#/, '')); const out = []; for (const k of ['access_token', 'id_token', 'code', 'refresh_token']) { const v = frag.get(k) || u.searchParams.get(k); if (v && v.length > 20) out.push({ kind: k, value: v }); } return out; } catch (e) { return []; } }
const PASSWORD_FIELD = /(^|[&"{,])\s*"?(passwd|password|pwd|loginfmt_pw|pass)"?\s*[=:]/i;
module.exports = { redact, leakGoal, leakHow, appRequest, isAuthHost, isM365Host, isMicrosoftHost, isEntryUrl, COOKIES, classifyCookie, parseSetCookie, decodeJwt, summarizeJwt, explainJwt, analyzeAuthorize, deviceCodeUrl, findLeak, tokenInUrl, scopeInfo, knownApp: id => APPS[String(id || '').toLowerCase()] || '', PASSWORD_FIELD };
