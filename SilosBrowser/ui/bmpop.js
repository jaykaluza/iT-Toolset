'use strict';
const listEl = document.getElementById('list'), sortEl = document.getElementById('sort'), nff = document.getElementById('nff'), nfi = document.getElementById('nfi');
const mk = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };
const openF = new Set(); let D = null;
const isBm = e => e.dataTransfer && [...e.dataTransfer.types].includes('application/x-silo-bm');
const fit = () => { const m = document.querySelector('.ctx'); window.bmApi.size(Math.max(Math.ceil(document.body.getBoundingClientRect().height) + 2, m ? Math.ceil(m.getBoundingClientRect().bottom) + 8 : 0)); };
function closeCtx() { const m = document.querySelector('.ctx'); if (m) { m.remove(); fit(); } }
function ctxMenu(ev, b, row, nameBtn) {
  ev.preventDefault(); closeCtx();
  const m = mk('div', 'ctx'); m.setAttribute('role', 'menu');
  const it = (label, fn, cls) => { const x = mk('button', 'ci' + (cls ? ' ' + cls : ''), label); x.type = 'button'; x.setAttribute('role', 'menuitem'); x.onclick = e => { e.stopPropagation(); closeCtx(); fn(); }; m.append(x); };
  it('Open in new tab', () => window.bmApi.open(b.url, 'tab'));
  it('Rename', () => renameRow(b, row, nameBtn));
  it(b.pinned ? 'Unpin' : 'Pin to top', async () => { await window.bmApi.pin(b.url, !b.pinned); draw(); });
  it('Delete', async () => { await window.bmApi.remove(b.url); draw(); }, 'del');
  document.body.append(m);
  const W = document.body.clientWidth, H = document.body.clientHeight;
  m.style.left = Math.max(4, Math.min(ev.clientX, W - m.offsetWidth - 4)) + 'px'; m.style.top = Math.max(4, Math.min(ev.clientY, Math.max(4, H - m.offsetHeight - 4))) + 'px';
  m.firstChild.focus(); fit();
}
function renameRow(b, row, nameBtn) {
  const i = mk('input', 'ren'); i.value = b.title; i.maxLength = 80; i.setAttribute('aria-label', 'New name for ' + b.title);
  let done = false; const end = async ok => { if (done) return; done = true; const v = i.value.trim(); if (ok && v && v !== b.title) await window.bmApi.rename(b.url, v); draw(); };
  i.onkeydown = e => { e.stopPropagation(); if (e.key === 'Enter') end(true); else if (e.key === 'Escape') end(false); };
  i.onblur = () => end(true); i.onclick = e => e.stopPropagation();
  nameBtn.replaceWith(i); i.focus(); i.select();
}
function mvSelect(b) {
  const s = mk('select', 'mv'); s.title = 'Move to a folder'; s.setAttribute('aria-label', 'Move ' + b.title + ' to a folder');
  s.append(new Option('\u{1F4C1}', ''), new Option('(no folder)', '-'), ...D.allFolders.map(f => new Option(f.name, f.id)));
  s.onchange = async () => { if (s.value) { await window.bmApi.move(b.url, s.value === '-' ? '' : s.value); draw(); } };
  return s;
}
function rowFor(b) {
  const r = mk('div', 'row'); r.setAttribute('role', 'listitem'); r.draggable = true;
  r.ondragstart = e => { e.dataTransfer.effectAllowed = 'move'; e.dataTransfer.setData('application/x-silo-bm', b.url); e.dataTransfer.setData('text/plain', b.url); r.classList.add('drag'); };
  r.ondragend = () => { r.classList.remove('drag'); document.querySelectorAll('.dropok,.ins-a,.ins-b').forEach(x => x.classList.remove('dropok', 'ins-a', 'ins-b')); };
  const n = mk('button', 'name', (b.pinned ? '\u{1F4CC} ' : '') + b.title); n.type = 'button'; r.oncontextmenu = e => ctxMenu(e, b, r, n); n.title = b.url + '\nClick: this tab. Ctrl-click: new tab.';
  n.onclick = e => { window.bmApi.open(b.url, e.ctrlKey || e.metaKey ? 'tab' : 'here'); if (!(e.ctrlKey || e.metaKey)) window.bmApi.close(); };
  n.onauxclick = e => { if (e.button === 1) window.bmApi.open(b.url, 'tab'); };
  const x = mk('button', 'x', '\u00d7'); x.type = 'button'; x.title = 'Remove this bookmark'; x.setAttribute('aria-label', 'Remove ' + b.title); x.onclick = async () => { await window.bmApi.remove(b.url); draw(); };
  if (D && D.col !== 0) {   // drag a row above or below another to reorder
    const side = e => { const q = r.getBoundingClientRect(); return e.clientY < q.top + q.height / 2 ? 'before' : 'after'; };
    r.addEventListener('dragover', e => { if (!isBm(e) || r.classList.contains('drag')) return; e.preventDefault(); e.stopPropagation(); e.dataTransfer.dropEffect = 'move'; r.classList.toggle('ins-b', side(e) === 'before'); r.classList.toggle('ins-a', side(e) === 'after'); });
    r.addEventListener('dragleave', () => r.classList.remove('ins-b', 'ins-a'));
    r.addEventListener('drop', async e => { if (!isBm(e)) return; e.preventDefault(); e.stopPropagation(); const p = side(e); r.classList.remove('ins-b', 'ins-a'); const u = e.dataTransfer.getData('application/x-silo-bm'); if (u && u !== b.url) await window.bmApi.reorder(u, b.url, p); draw(); });
  }
  r.append(n); if (b.where) r.append(mk('span', 'wh', b.where)); r.append(mvSelect(b), x); return r;
}
const sq = document.getElementById('sq');
async function draw() {
  D = await window.bmApi.data();
  if (D.col === 0) {   // search mode: both columns and the folders
    document.getElementById('bar').hidden = true; sq.hidden = false; nff.hidden = true;
    const res = sq.value.trim() ? await window.bmApi.search(sq.value) : []; listEl.textContent = '';
    res.forEach(b => listEl.append(rowFor(b)));
    if (!res.length) listEl.append(mk('div', 'none', sq.value.trim() ? 'No bookmark matches.' : 'Type to search the title or address in all your bookmarks.'));
    fit(); return;
  }
  document.getElementById('cnt').textContent = D.total + (D.col < 2 ? ' of 100' : '') + ' bookmarks';
  /* The sort menu names the NEXT sort: pick A to Z and it sorts and offers Z to A; pick that and it sorts and offers A to Z again.
     A hidden first option is what the closed menu shows while a name sort is active, so picking the offered entry always counts as a change. */
  const named = D.sort !== 'date', nextV = D.sort === 'az' ? 'za' : 'az', nextT = nextV === 'za' ? 'Z to A' : 'A to Z';
  sortEl.textContent = '';
  const cur = new Option(nextT, 'cur'); cur.hidden = true;
  sortEl.append(cur, new Option('Date added', 'date'), new Option(nextT, nextV));
  sortEl.value = named ? 'cur' : 'date';
  listEl.textContent = '';
  for (const f of D.folders) {
    const wrap = mk('div'); const r = mk('div', 'row fold'); const open = openF.has(f.id);
    const n = mk('button', 'name', (open ? '\u25be ' : '\u25b8 ') + '\u{1F4C1} ' + f.name + ' '); n.type = 'button'; n.append(mk('span', 'n', '(' + f.items.length + ')'));
    n.onclick = () => { open ? openF.delete(f.id) : openF.add(f.id); draw(); };
    const x = mk('button', 'x', '\u00d7'); x.type = 'button'; x.title = 'Delete this folder (its bookmarks go back to the columns)'; x.onclick = async () => { await window.bmApi.delFolder(f.id); draw(); };
    r.append(n, x); wrap.append(r);
    r.ondragover = e => { if (!isBm(e)) return; e.preventDefault(); e.dataTransfer.dropEffect = 'move'; r.classList.add('dropok'); };
    r.ondragleave = () => r.classList.remove('dropok');
    r.ondrop = async e => { if (!isBm(e)) return; e.preventDefault(); e.stopPropagation(); r.classList.remove('dropok'); openF.add(f.id); await window.bmApi.move(e.dataTransfer.getData('application/x-silo-bm'), f.id); draw(); };
    if (open) { const k = mk('div', 'kids'); f.items.forEach(b => k.append(rowFor(b))); if (!f.items.length) k.append(mk('div', 'none', 'Empty. Use the folder button on a bookmark to move it here.')); wrap.append(k); }
    listEl.append(wrap);
  }
  D.items.forEach(b => listEl.append(rowFor(b)));
  if (!D.items.length && !D.folders.length) listEl.append(mk('div', 'none', D.col === 1 ? 'No bookmarks yet. Press the star in the toolbar.' : 'Empty. Bookmarks move here when the one before it is full.'));
  fit();
}
/* dropping on the plain list takes a bookmark back out of its folder */
listEl.ondragover = e => { if (isBm(e)) { e.preventDefault(); e.dataTransfer.dropEffect = 'move'; } };
listEl.ondrop = async e => { if (!isBm(e)) return; e.preventDefault(); await window.bmApi.move(e.dataTransfer.getData('application/x-silo-bm'), ''); draw(); };
sortEl.onchange = async () => { if (sortEl.value === 'cur') return; await window.bmApi.sort(sortEl.value); draw(); };
document.getElementById('nf').onclick = () => { nff.hidden = !nff.hidden; if (!nff.hidden) nfi.focus(); fit(); };
nff.onsubmit = async e => { e.preventDefault(); const v = nfi.value.trim(); if (!v) return; await window.bmApi.addFolder(v); nfi.value = ''; nff.hidden = true; draw(); };
document.addEventListener('keydown', e => { if (e.key === 'Escape') { if (document.querySelector('.ctx')) closeCtx(); else window.bmApi.close(); } });
document.addEventListener('click', e => { if (!e.target.closest('.ctx')) closeCtx(); });
listEl.addEventListener('scroll', closeCtx);
sq.oninput = () => draw();
requestAnimationFrame(() => { draw().then(() => { if (!sq.hidden) sq.focus(); }); });
