'use strict';
/* OAuth consent-phishing check. An attacker's app asks you to click "Accept" on a real Microsoft/Google/GitHub consent page; no password is stolen,
   the app just gets lasting access to your mail and files. This reads the request out of the sign-in address (client, scopes, where the answer is sent)
   and says in plain words what is being asked and how suspicious it looks. Pure functions: no network, no Electron. */
const policy = require('./policy');
const phish = require('./phish');
const m365 = require('./m365');

const GOOGLE_AUTH = /(^|\.)accounts\.google\.com$/i;
const GOOGLE_SCOPES = {
  'gmail.readonly': ['Read ALL your Gmail.', 'high'], 'gmail.modify': ['Read, change and delete ALL your Gmail.', 'high'], 'gmail.compose': ['Create and send email as you.', 'high'],
  'gmail.send': ['Send email as you.', 'high'], 'gmail.insert': ['Add messages to your mailbox.', 'med'], 'gmail.settings.basic': ['Change mailbox settings and filters (used to hide attacker mail).', 'high'],
  'gmail.settings.sharing': ['Change who can read your mail (forwarding and delegation).', 'high'], 'mail.google.com': ['FULL access to your Gmail, including permanent delete.', 'high'],
  'drive': ['Read, change and delete ALL your Google Drive files.', 'high'], 'drive.readonly': ['Read ALL your Google Drive files.', 'high'], 'drive.file': ['Only files this app creates or you open with it.', 'low'],
  'drive.metadata.readonly': ['See the names and sharing of your Drive files.', 'med'], 'contacts': ['Read and change your contacts.', 'high'], 'contacts.readonly': ['Read your contacts.', 'med'],
  'calendar': ['Read and change your calendar.', 'high'], 'calendar.readonly': ['Read your calendar.', 'med'], 'admin.directory.user': ['Manage the users of your organisation.', 'high'],
  'admin.directory.user.readonly': ['Read the users of your organisation.', 'high'], 'cloud-platform': ['Full access to your Google Cloud.', 'high'], 'spreadsheets': ['Read and change your spreadsheets.', 'high'],
  'documents': ['Read and change your documents.', 'high'], 'userinfo.email': ['Your email address.', 'low'], 'userinfo.profile': ['Your name and picture.', 'low'], 'openid': ['Lets the app know you signed in.', 'low'],
  'email': ['Your email address.', 'low'], 'profile': ['Your name and picture.', 'low']
};
const GITHUB_SCOPES = {
  'repo': ['Read and write ALL your private code.', 'high'], 'admin:org': ['Manage your organisations.', 'high'], 'admin:repo_hook': ['Add hooks to your repositories.', 'high'], 'delete_repo': ['Delete your repositories.', 'high'],
  'workflow': ['Change your build pipelines (can run code with your secrets).', 'high'], 'write:packages': ['Publish packages as you.', 'high'], 'admin:public_key': ['Manage your SSH keys.', 'high'],
  'gist': ['Create and change your gists.', 'med'], 'read:org': ['Read your organisation membership.', 'med'], 'user': ['Read and change your profile.', 'med'], 'read:user': ['Read your profile.', 'low'], 'user:email': ['Your email addresses.', 'low']
};
const DOCUSIGN_SCOPES = { 'signature': ['Send and sign documents as you.', 'high'], 'impersonation': ['Act as you in DocuSign without asking again.', 'high'], 'extended': ['Keep access without asking again.', 'high'], 'openid': ['Lets the app know you signed in.', 'low'], 'user_read': ['Read your DocuSign profile.', 'low'], 'user_write': ['Change users in your DocuSign account.', 'high'], 'account_read': ['Read your account details.', 'med'], 'organization_read': ['Read your organisation.', 'med'], 'dtr.rooms.read': ['Read your document rooms.', 'med'], 'click.manage': ['Manage your agreements.', 'high'] };
const SLACK_HIGH = /^(admin|files:read|files:write|channels:history|groups:history|im:history|mpim:history|chat:write|users:read\.email|search:read)/i;
const PERSIST = /^(offline_access|access_type=offline|extended|impersonation)$/;

function scopesOf(provider, q) {
  const raw = String(q.get('scope') || q.get('user_scope') || '').split(/[\s,+]+/).filter(Boolean);
  if (provider === 'microsoft') return raw.map(m365.scopeInfo);
  const table = provider === 'google' ? GOOGLE_SCOPES : provider === 'github' ? GITHUB_SCOPES : provider === 'docusign' ? DOCUSIGN_SCOPES : null;
  return raw.map(s => {
    const name = provider === 'google' ? (/^https?:\/\/mail\.google\.com\/?$/i.test(s) ? 'mail.google.com' : s.replace(/^https?:\/\/[^/]+\/auth\//, '')) : s;
    const e = table && table[name] || (provider === 'slack' ? [SLACK_HIGH.test(name) ? 'Reads or posts in your workspace.' : 'Limited workspace access.', SLACK_HIGH.test(name) ? 'high' : 'low'] : ['Access the app did not describe.', 'med']);
    return { name, text: e[0], risk: e[1] };
  });
}
function providerOf(u) {
  const h = u.hostname.toLowerCase(), p = u.pathname.toLowerCase();
  if (m365.isAuthHost(h) && /\/(oauth2\/(v2\.0\/)?authorize|adminconsent|v2\.0\/adminconsent)$/.test(p.replace(/\/+$/, ''))) return 'microsoft';
  if (GOOGLE_AUTH.test(h) && /^\/o\/oauth2\/(v2\/)?auth/.test(p)) return 'google';
  if ((h === 'github.com' || h === 'www.github.com') && /^\/login\/oauth\/authorize$/.test(p)) return 'github';
  if (/(^|\.)docusign\.(com|net)$/.test(h) && /^\/oauth\/auth/.test(p)) return 'docusign';
  if ((h === 'slack.com' || h.endsWith('.slack.com')) && /\/oauth(\/v2)?\/authorize$/.test(p)) return 'slack';
  return '';
}
/* Where is the answer (the access code) being sent? */
function redirectReasons(provider, redirect, add) {
  if (!redirect) return;
  let r; try { r = new URL(redirect); } catch (e) { add('warn', 'The app did not give a valid place to send the result.'); return; }
  const host = r.hostname.toLowerCase();
  if (policy.isPrivateHost(host)) { add('info', 'The result goes back to your own computer (' + host + '). That is normal for developer tools and also for a "device" trick, so only continue if you started this.'); return; }
  if (r.protocol === 'http:') add('warn', 'The result is sent over an unencrypted address (' + host + ').');
  if (/\.(ngrok(-free)?\.(io|app|dev)|trycloudflare\.com|loca\.lt|serveo\.net|localhost\.run|lhr\.life|pagekite\.me|ngrok\.dev)$/.test(host)) add('high', host + ' is a temporary tunnel address, a common way to run a throw-away attacker app.');
  const a = phish.assessUrl(redirect);
  if (a.verdict === 'danger') add('high', 'The app lives on ' + a.reg + ', which looks like a scam site: ' + (a.reasons[0] ? a.reasons[0].text : 'it matches known warning signs.'));
  else if (a.verdict === 'suspicious') add('warn', 'The app lives on ' + a.reg + ', which has warning signs: ' + (a.reasons[0] ? a.reasons[0].text : 'see the site report.'));
}

function analyze(url, ctx) {
  ctx = ctx || {}; let u; try { u = new URL(url); } catch (e) { return null; }
  const provider = providerOf(u); if (!provider) return null;
  const q = u.searchParams; const reasons = []; const add = (level, text) => reasons.push({ level, text });
  const admin = /adminconsent/i.test(u.pathname);
  const client = q.get('client_id') || q.get('client') || '';
  const known = provider === 'microsoft' && !!m365.knownApp(client);
  const appName = provider === 'microsoft' ? m365.knownApp(client) : '';
  const scopes = admin ? [{ name: '(everything the app lists)', text: 'The app will get the permissions it chose for your WHOLE organisation, for every user.', risk: 'high' }] : scopesOf(provider, q);
  const high = scopes.filter(s => s.risk === 'high' && !PERSIST.test(s.name)), persistent = scopes.some(s => PERSIST.test(s.name)) || q.get('access_type') === 'offline';
  const redirect = q.get('redirect_uri') || q.get('redirect_url') || '';
  let redirectHost = ''; try { redirectHost = new URL(redirect).hostname.toLowerCase(); } catch (e) { /* none */ }

  if (admin) add('high', 'This asks an administrator to approve the app for the whole organisation. If a link or message sent you here, stop: attackers use this to reach every mailbox at once.');
  if (!known && high.length) add(persistent ? 'high' : 'warn', 'An app you may not know is asking for: ' + high.slice(0, 3).map(s => s.text.replace(/\.$/, '')).join('; ') + '.');
  if (persistent && !known) add(high.length ? 'warn' : 'info', 'It also asks to stay connected after you close it, so it keeps its access until you revoke it.');
  if (!known) redirectReasons(provider, redirect, add);
  if (!known && ctx.fromHost) {
    const fh = ctx.fromHost.toLowerCase(), webmail = /(^|\.)(mail\.google\.com|outlook\.(live|office|office365)\.com|mail\.yahoo\.com|proton\.me|mail\.proton\.me)$/.test(fh);
    if (phish.SHORTENERS.has(fh) || phish.SHORTENERS.has(policy.registrable(fh))) add('warn', 'You arrived through a link shortener (' + fh + ') which hides who sent you.');
    else if (webmail && high.length) add('warn', 'You came straight from your mailbox (' + fh + '). Consent phishing usually starts with an email link; only continue if you were expecting this app.');
    else if (!phish.brandOfHost(fh) && !policy.isPrivateHost(fh) && redirectHost && policy.registrable(fh) !== policy.registrable(redirectHost)) add('info', 'You came from ' + fh + ', a different site than the app that will receive your access (' + redirectHost + ').');
  }
  const order = { info: 0, warn: 1, high: 2 }; let risk = reasons.reduce((m, r) => order[r.level] > order[m] ? r.level : m, 'info');
  if (known) risk = 'info';                                      // a Microsoft first-party app
  else if (!high.length && !admin && risk === 'high') risk = 'warn';   // harmless scopes only: at most a caution, even if the destination looks bad
  const who = appName || (client ? 'an app (id ' + client.slice(0, 40) + ')' : 'an app');
  const text = (risk === 'info' ? who + ' is asking to sign you in' + (scopes.length ? ' with: ' + scopes.map(s => s.name).slice(0, 4).join(', ') + '.' : '.')
    : 'Consent request from ' + who + ': ' + reasons.filter(r => r.level !== 'info').map(r => r.text).join(' ')) + (risk !== 'info' ? ' Clicking Accept gives it access without needing your password. Revoke it later in your account\u2019s "apps with access" page if you did.' : '');
  return { provider, clientId: client, appName, known, admin, scopes, high: high.map(s => s.name), persistent, redirectHost, risk, reasons, text };
}
module.exports = { analyze, providerOf, GOOGLE_SCOPES, GITHUB_SCOPES };
