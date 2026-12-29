'use strict';
/* Well-known sign-in providers. Their own pages legitimately open sign-in windows and hand-offs between their own sites, so those are not treated as suspicious pop-ups.
   A host counts only if it IS the domain or a real sub-domain of it ("evilmicrosoft.com" and "microsoft.com.evil.example" do not match), and only over https. */
const policy = require('./policy');
const PROVIDERS = {
  Microsoft: ['microsoftonline.com', 'microsoftonline-p.com', 'microsoft.com', 'live.com', 'office.com', 'office365.com', 'microsoft365.com', 'sharepoint.com', 'outlook.com', 'msauth.net', 'msftauth.net', 'onmicrosoft.com'],
  Google: ['google.com', 'gstatic.com', 'googleapis.com'],
  Salesforce: ['salesforce.com', 'force.com', 'salesforce-setup.com']
};
function providerOf(host) {
  host = String(host || '').toLowerCase().replace(/\.$/, '');
  if (!host || policy.sharedHost(host)) return '';
  for (const name of Object.keys(PROVIDERS)) for (const d of PROVIDERS[name]) if (host === d || host.endsWith('.' + d)) return name;
  return '';
}
/* a page of one trusted provider opening a page of a trusted provider, over https */
function legitHandoff(fromHost, toUrl) {
  let u; try { u = new URL(toUrl); } catch (e) { return ''; }
  if (u.protocol !== 'https:') return '';
  const a = providerOf(fromHost), b = providerOf(u.hostname);
  return a && b ? a : '';
}
/* Google sign-in and Gmail: opened in their own "Google" container, like Microsoft 365. */
const GOOGLE_ENTRY = ['accounts.google.com', 'mail.google.com', 'gmail.com', 'www.gmail.com', 'myaccount.google.com'];
function isGoogleEntryUrl(url) {
  let u; try { u = new URL(url); } catch (e) { return false; }
  return u.protocol === 'https:' && GOOGLE_ENTRY.includes(u.hostname.toLowerCase());
}
module.exports = { PROVIDERS, providerOf, legitHandoff, isGoogleEntryUrl, GOOGLE_ENTRY };
