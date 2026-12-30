'use strict';
/* Are the files of the installed Silos the ones that were released? Every release publishes a list with the SHA-256 fingerprint of each file (made by scripts/file-list.js while building);
   this compares the folder Silos runs from with that list. Changed, missing and added program files are reported. */
const path = require('path'), crypto = require('crypto');
const RUNS = /\.(dll|node|asar)$|^resources\//i;   // added files that Silos could load; anything else (a zip copy unpacked among other downloads) is ignored

/* inside Electron pass original-fs: the normal fs shows app.asar as a folder */
async function hashFile(fs, file) { const h = crypto.createHash('sha256'); await new Promise((ok, no) => { const s = fs.createReadStream(file, { highWaterMark: 1 << 20 }); s.on('data', d => h.update(d)); s.on('error', no); s.on('end', ok); }); return h.digest('hex'); }
async function walk(fs, dir, rel, out) {
  for (const n of (await fs.promises.readdir(path.join(dir, rel))).sort()) {
    const r = rel ? rel + '/' + n : n, st = await fs.promises.lstat(path.join(dir, r));
    if (st.isSymbolicLink()) out.push({ rel: r, link: true }); else if (st.isDirectory()) await walk(fs, dir, r, out); else out.push({ rel: r });
    if (out.length > 5000) throw new Error('too many files');
  }
  return out;
}
async function makeList(fs, dir) { const lines = []; for (const f of await walk(fs, dir, '', [])) if (!f.link) lines.push(await hashFile(fs, path.join(dir, f.rel)) + '  ' + f.rel); return lines.join('\n') + '\n'; }
/* the published list as a Map (lower-case path -> { rel, hash }), or null when it is not a proper list */
function parseList(text) {
  const m = new Map(); if (typeof text !== 'string' || text.length > 2e6) return null;
  for (const line of text.split(/\r?\n/)) {
    if (!line.trim()) continue; const x = /^([0-9a-f]{64}) {2}([^\\:*?"<>|\u0000-\u001f]+)$/i.exec(line); if (!x || x[2].startsWith('/') || x[2].split('/').some(p => p === '..' || p === '.' || !p)) return null;
    m.set(x[2].toLowerCase(), { rel: x[2], hash: x[1].toLowerCase() });
  }
  return m.size >= 5 && m.has('resources/app.asar') ? m : null;
}
/* returns { changed, missing, added, checked } with paths relative to dir */
async function compare(fs, dir, list) {
  const changed = [], added = [], seen = new Set(); let checked = 0;
  for (const f of await walk(fs, dir, '', [])) {
    const k = f.rel.toLowerCase(), want = list.get(k); seen.add(k);
    if (!want) { if ((f.link || RUNS.test(f.rel))) added.push(f.rel); continue; }
    if (f.link || await hashFile(fs, path.join(dir, f.rel)) !== want.hash) changed.push(f.rel); else checked++;
  }
  /* elevate.exe is a helper only the installer edition carries, not the portable one */
  return { changed, added, missing: [...list].filter(([k]) => !seen.has(k) && k !== 'resources/elevate.exe').map(([, v]) => v.rel), checked };
}
/* the result in the same form as the items of src/pccheck.js */
function items(r, version) {
  const some = l => l.slice(0, 5).join(', ') + (l.length > 5 ? ' and ' + (l.length - 5) + ' more' : ''), what = [];
  if (r.changed.length) what.push('Changed: ' + some(r.changed) + '.'); if (r.missing.length) what.push('Missing: ' + some(r.missing) + '.'); if (r.added.length) what.push('Added: ' + some(r.added) + '.');
  if (!what.length) return [{ id: 'files', level: 'ok', title: 'Silos files', text: 'All ' + r.checked + ' files match the fingerprints published for version ' + version + '.', path: '' }];
  return [{ id: 'files', level: 'bad', title: 'Silos files are not as released', text: what.join(' ') + ' Do not type passwords in this copy. Download Silos again from nesiam.com/browser and install it over this one. If this comes back, scan the PC.', path: '' }];
}
module.exports = { makeList, parseList, compare, items };
