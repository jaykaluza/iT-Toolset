'use strict';
/* Reads what a site's TLS certificate says about WHO runs it, and compares that with the brand the page claims to be. Pure functions. */
const phish = require('./phish');
const BRAND_ORG = {
  microsoft: /microsoft/i, docusign: /docusign/i, apple: /apple/i, paypal: /paypal/i, amazon: /amazon/i, dropbox: /dropbox/i, adobe: /adobe/i,
  meta: /meta platforms|facebook|instagram|whatsapp/i, linkedin: /linkedin|microsoft/i, netflix: /netflix/i, github: /github/i, zoom: /zoom/i, okta: /okta/i, wetransfer: /wetransfer/i, google: /google/i
};
const FREE_CA = /let'?s encrypt|zerossl|buypass|ssl\.com free|cloudflare inc ecc|google trust services llc \(free\)/i;
const day = 86400000;
function assessCert(host, c, now) {
  now = now || Date.now(); if (!c) return null;
  const brand = phish.BRANDS.find(b => b.domains.some(d => host === d || host.endsWith('.' + d)));
  const start = c.validStart ? c.validStart * 1000 : 0, end = c.validExpiry ? c.validExpiry * 1000 : 0; const lines = [], reasons = [];
  const org = c.org || ''; const issuer = [c.issuerCn, c.issuerOrg].filter(Boolean).join(' / ');
  const out = { host, status: 'domain-only', title: '', org, issuer, validFrom: start, validTo: end, fingerprint: c.fingerprint || '', lines, reasons, brand: brand ? brand.name : '' };
  if (c.verification && c.verification !== 'net::OK') { out.status = 'invalid'; lines.push('The browser could not verify this certificate (' + c.verification + ').'); reasons.push({ level: 'high', code: 'certbad', text: 'The site’s certificate failed verification (' + c.verification + '). Someone may be intercepting the connection.' }); out.title = 'Certificate not valid'; return out; }
  if (end && end < now) { reasons.push({ level: 'high', code: 'certexp', text: 'The certificate expired on ' + new Date(end).toLocaleDateString() + '.' }); }
  const left = end ? Math.round((end - now) / day) : null; const age = start ? Math.round((now - start) / day) : null;
  if (org) lines.push('Certificate issued to: ' + org + ' (the company identity was checked by the issuer).');
  else lines.push('Certificate proves only the domain name, not the company behind it. This is normal for most sites, and is what free certificates give anyone, including scammers.');
  if (issuer) lines.push('Issued by: ' + issuer + '.');
  if (start && end) lines.push('Valid ' + new Date(start).toLocaleDateString() + ' to ' + new Date(end).toLocaleDateString() + (left != null ? ' (' + (left >= 0 ? left + ' days left' : 'expired') + ')' : '') + '.');
  if (brand) {
    const re = BRAND_ORG[brand.id];
    if (org && re && re.test(org)) { out.status = 'verified'; out.title = 'Identity verified: ' + org; lines.unshift('✔ The address belongs to ' + brand.name + ' and the certificate names the same company.'); }
    else if (org && re && !re.test(org)) { out.status = 'mismatch'; out.title = 'Certificate names a different company'; reasons.push({ level: 'high', code: 'certorg', text: 'This is a ' + brand.name + ' address, but its certificate names "' + org + '". That should not happen on the real site.' }); }
    else { out.status = 'domain-only'; out.title = 'Address belongs to ' + brand.name; lines.unshift('✔ The address belongs to ' + brand.name + '. Its certificate shows the domain only, which is normal for this company.'); }
  } else out.title = org ? 'Certificate names ' + org : 'Domain-validated certificate';
  if (!brand && age != null && age <= 14) reasons.push({ level: 'info', code: 'certyoung', text: 'The certificate was issued only ' + age + ' day' + (age === 1 ? '' : 's') + ' ago. Scam sites usually have brand-new certificates.' });
  if (!brand && FREE_CA.test(issuer) && !org) reasons.push({ level: 'info', code: 'certfree', text: 'Free domain-only certificate (' + issuer + '). A padlock does not mean the site is trustworthy.' });
  if (left != null && left >= 0 && left < 7) reasons.push({ level: 'info', code: 'certsoon', text: 'The certificate expires in ' + left + ' days.' });
  return out;
}
module.exports = { assessCert, BRAND_ORG };
