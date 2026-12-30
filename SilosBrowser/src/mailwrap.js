'use strict';
/* Email security services replace the links in a message with their own address, so they can check the link when it is clicked. The real address is inside (some keep it to themselves).
   Only the services' own https addresses count: "protection.sophos.com.evil.example" or "sophos.evil.example" is not Sophos. */
const on = (h, d) => h === d || h.endsWith('.' + d);
const web = t => { try { const u = new URL(String(t || '').trim()); return /^https?:$/.test(u.protocol) ? u.href : ''; } catch (e) { return ''; } };
const b64 = t => { try { return Buffer.from(String(t || '').replace(/ /g, '+').replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8'); } catch (e) { return ''; } };
function one(href) {
  let u; try { u = new URL(href); } catch (e) { return null; } if (u.protocol !== 'https:' || u.username || u.password) return null;
  const h = u.hostname.toLowerCase(), q = k => u.searchParams.get(k) || '';
  if (on(h, 'protection.sophos.com')) return { vendor: 'Sophos', url: web(b64(q('u'))) };
  if (on(h, 'safelinks.protection.outlook.com') || on(h, 'safelinks.protection.office365.us')) return { vendor: 'Microsoft Safe Links', url: web(q('url')) };
  if (h === 'urldefense.com' || h === 'urldefense.proofpoint.com' || h === 'urldefense.us') {
    const m = /\/v3\/__(.+?)__;/.exec(u.pathname + u.search); if (m) return { vendor: 'Proofpoint', url: web(m[1].replace(/^(https?:)\/(?!\/)/i, '$1//')) };
    const t = q('u'); return { vendor: 'Proofpoint', url: /\/v2\//.test(u.pathname) ? (() => { try { return web(decodeURIComponent(t.replace(/-/g, '%').replace(/_/g, '/'))); } catch (e) { return ''; } })() : web(t) };
  }
  if (h === 'linkprotect.cudasvc.com') return { vendor: 'Barracuda', url: web(q('a')) };
  if (on(h, 'mimecastprotect.com')) return { vendor: 'Mimecast', url: '' };
  if (/^(protect|url)(-[a-z0-9]+)*\.mimecast\.com$/.test(h) || /^[a-z0-9-]+\.protect\.mimecast\.com$/.test(h)) return { vendor: 'Mimecast', url: /^[a-z0-9.-]+\.[a-z]{2,}$/i.test(q('domain')) ? web('https://' + q('domain') + '/') : '' };
  return null;
}
/* { vendor, url }: url is the real destination ('' when the service does not show it). Services can be stacked: Microsoft around Sophos, for example. null = not such a link. */
function unwrap(href) { let r = one(href); if (!r) return null; for (let i = 0; i < 3 && r.url; i++) { const n = one(r.url); if (!n) break; r = { vendor: r.vendor, url: n.url }; } return r; }
module.exports = { unwrap };
