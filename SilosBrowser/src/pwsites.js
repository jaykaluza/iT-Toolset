'use strict';
/* Sites you have said it is all right to give a password to. Pure functions, no Electron.
   Only a scrambled fingerprint of each site is kept (salted SHA-256), so the settings file does not read as a list of where you have accounts. */
const crypto = require('crypto');
const policy = require('./policy');

/* What counts as "the same site": the scheme and host. On shared hosting one host serves many strangers, so the first folder counts as well. */
function keyOf(url) {
  let u; try { u = new URL(url); } catch (e) { return ''; }
  if (!/^https?:$/.test(u.protocol)) return '';
  return u.protocol + '//' + u.host.toLowerCase() + (policy.sharedHost(u.hostname) ? '/' + (u.pathname.split('/')[1] || '') : '');
}
const print = (salt, key) => crypto.createHash('sha256').update(salt + '\n' + key).digest('hex').slice(0, 32);
const known = (store, url) => { const k = keyOf(url), s = store.pwSites; return !!(k && s && Array.isArray(s.list) && s.list.includes(print(s.salt, k))); };
function remember(store, url) {
  const k = keyOf(url); if (!k) return false;
  const s = store.pwSites && store.pwSites.salt ? store.pwSites : (store.pwSites = { salt: crypto.randomBytes(16).toString('hex'), list: [] });
  const p = print(s.salt, k); if (!s.list.includes(p)) s.list = [...s.list, p].slice(-2000);
  return true;
}
module.exports = { keyOf, known, remember };
