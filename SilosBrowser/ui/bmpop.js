'use strict';
const listEl = document.getElementById('list'), sortEl = document.getElementById('sort'), nff = document.getElementById('nff'), nfi = document.getElementById('nfi');
const mk = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };
const openF = new Set(); let D = null;
const fit = () => window.bmApi.size(Math.ceil(document.body.getBoundingClientRect().height) + 2);
function mvSelect(b) {
  const s = mk('select', 'mv'); s.title = 'Move to a folder'; s.setAttribute('aria-label', 'Move ' + b.title + ' to a folder');
  s.append(new Option('\u{1F4C1}', ''), new Option('(no folder)', '-'), ...D.allFolders.map(f => new Option(f.name, f.id)));
  s.onchange = async () => { if (s.value) { await window.bmApi.move(b.url, s.value === '-' ? '' : s.value); draw(); } };
  return s;
}
function rowFor(b) {
  const r = mk('div', 'row'); r.setAttribute('role', 'listitem');
  const n = mk('button', 'name', b.title); n.type = 'button'; n.title = b.url + '\nClick: this tab. Ctrl-click: new tab.';
  n.onclick = e => { window.bmApi.open(b.url, e.ctrlKey || e.metaKey ? 'tab' : 'here'); if (!(e.ctrlKey || e.metaKey)) window.bmApi.close(); };
  n.onauxclick = e => { if (e.button === 1) window.bmApi.open(b.url, 'tab'); };
  const x = mk('button', 'x', '\u00d7'); x.type = 'button'; x.title = 'Remove this bookmark'; x.setAttribute('aria-label', 'Remove ' + b.title); x.onclick = async () => { await window.bmApi.remove(b.url); draw(); };
  r.append(n); if (b.where) r.append(mk('span', 'wh', b.where)); r.append(mvSelect(b), x); return r;
}
const sq = document.getElementById('sq');
async function draw() {
  D = await window.bmApi.data();
  if (D.col === 0) {   // search mode: all three columns and the folders
    document.getElementById('bar').hidden = true; sq.hidden = false; nff.hidden = true;
    const res = sq.value.trim() ? await window.bmApi.search(sq.value) : []; listEl.textContent = '';
    res.forEach(b => listEl.append(rowFor(b)));
    if (!res.length) listEl.append(mk('div', 'none', sq.value.trim() ? 'No bookmark matches.' : 'Type to search the title or address in all three columns.'));
    fit(); return;
  }
  document.getElementById('ttl').textContent = 'Column ' + D.col; document.getElementById('cnt').textContent = D.total + (D.col < 3 ? ' of 100' : '') + ' bookmarks';
  sortEl.value = D.sort; listEl.textContent = '';
  for (const f of D.folders) {
    const wrap = mk('div'); const r = mk('div', 'row fold'); const open = openF.has(f.id);
    const n = mk('button', 'name', (open ? '\u25be ' : '\u25b8 ') + '\u{1F4C1} ' + f.name + ' '); n.type = 'button'; n.append(mk('span', 'n', '(' + f.items.length + ')'));
    n.onclick = () => { open ? openF.delete(f.id) : openF.add(f.id); draw(); };
    const x = mk('button', 'x', '\u00d7'); x.type = 'button'; x.title = 'Delete this folder (its bookmarks go back to the columns)'; x.onclick = async () => { await window.bmApi.delFolder(f.id); draw(); };
    r.append(n, x); wrap.append(r);
    if (open) { const k = mk('div', 'kids'); f.items.forEach(b => k.append(rowFor(b))); if (!f.items.length) k.append(mk('div', 'none', 'Empty. Use the folder button on a bookmark to move it here.')); wrap.append(k); }
    listEl.append(wrap);
  }
  D.items.forEach(b => listEl.append(rowFor(b)));
  if (!D.items.length && !D.folders.length) listEl.append(mk('div', 'none', D.col === 1 ? 'No bookmarks yet. Press the star in the toolbar.' : 'Empty. Bookmarks move here when column ' + (D.col - 1) + ' is full.'));
  fit();
}
sortEl.onchange = async () => { await window.bmApi.sort(sortEl.value); draw(); };
document.getElementById('nf').onclick = () => { nff.hidden = !nff.hidden; if (!nff.hidden) nfi.focus(); fit(); };
nff.onsubmit = async e => { e.preventDefault(); const v = nfi.value.trim(); if (!v) return; await window.bmApi.addFolder(v); nfi.value = ''; nff.hidden = true; draw(); };
document.addEventListener('keydown', e => { if (e.key === 'Escape') window.bmApi.close(); });
sq.oninput = () => draw();
requestAnimationFrame(() => { draw().then(() => { if (!sq.hidden) sq.focus(); }); });
