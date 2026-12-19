'use strict';
const rows = document.getElementById('rows');
const mk = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };
let sig = '', topId = null, recentOpen = false;
/* The newest download is the only one shown; earlier ones wait inside "Recent", closed until you open it. A new download replaces the one shown. */
function rowFor(d) {
  const r = mk('div', 'row'); r.setAttribute('role', 'listitem');
  const nm = mk('button', 'name'); nm.type = 'button'; nm.title = d.name; nm.append(d.name);
  if (d.state === 'completed' && d.exists) {
    nm.append(mk('span', 'sub', 'Click to open or install'));
    nm.onclick = async () => { const r = await window.dlApi.open(d.id); if (r && r.ok) window.dlApi.close(); };
    const f = mk('button', 'fold', '\u{1F4C1}'); f.type = 'button'; f.title = 'Show in folder'; f.setAttribute('aria-label', 'Show ' + d.name + ' in its folder');
    f.onclick = async () => { await window.dlApi.show(d.id); window.dlApi.close(); };
    r.append(nm, f);
  } else {
    r.classList.add('busy');
    nm.append(mk('span', 'sub', d.state === 'progressing' ? 'Downloading' + (d.pct ? ' ' + d.pct + '%' : '\u2026') : d.state === 'completed' ? 'The file is not there any more' : d.state === 'paused' ? 'Paused' : 'Did not finish'));
    r.append(nm);
  }
  return r;
}
async function draw() {
  const list = await window.dlApi.list(); const s = JSON.stringify(list); if (s === sig) return; sig = s;
  rows.replaceChildren();
  if (!list.length) { rows.append(mk('div', 'empty', 'No downloads yet.')); window.dlApi.size(Math.ceil(document.body.getBoundingClientRect().height) + 2); return; }
  if (list[0].id !== topId) { topId = list[0].id; recentOpen = false; }   // a new download replaces the one shown and folds "Recent" again
  rows.append(rowFor(list[0]));
  const older = list.slice(1);
  if (older.length) {
    const det = document.createElement('details'); det.className = 'recent'; det.open = recentOpen;
    det.append(mk('summary', '', 'Recent (' + older.length + ')'), ...older.map(rowFor));
    det.addEventListener('toggle', () => { recentOpen = det.open; window.dlApi.size(Math.ceil(document.body.getBoundingClientRect().height) + 2); });
    rows.append(det);
  }
  window.dlApi.size(Math.ceil(document.body.getBoundingClientRect().height) + 2);
}
document.getElementById('all').onclick = () => window.dlApi.all();
document.addEventListener('mouseenter', () => window.dlApi.keep());
document.addEventListener('mousemove', () => window.dlApi.keep());
window.addEventListener('keydown', e => { if (e.key === 'Escape') window.dlApi.close(); });
draw(); setInterval(draw, 700);
