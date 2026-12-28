'use strict';
const rows = document.getElementById('rows'), topEl = document.getElementById('top');
const mk = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };
let sig = '', open = false, topId = null;
const hdr = document.getElementById('hdr'), arr = document.getElementById('arr'), cnt = document.getElementById('cnt'), allBtn = document.getElementById('all');
/* Only the newest download shows. It stays until you close the popup or a newer download replaces it. Earlier ones wait inside "Recent", folded until you open it. */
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
    const why = d.error ? d.error.replace(/^Could not save it\.\s*/, '') : ''; nm.title = d.name + (why ? '\n' + why : '');
    nm.append(mk('span', 'sub', d.state === 'progressing' ? 'Downloading' + (d.pct ? ' ' + d.pct + '%' : '\u2026') : d.state === 'completed' ? 'The file is not there any more' : d.state === 'paused' ? 'Paused' : 'Did not finish' + (why ? ': ' + why : '')));
    r.append(nm);
    if ((d.state === 'progressing' || d.state === 'paused') && (d.kind === 'file' || d.kind === 'media')) {
      const c = mk('button', 'fold cancel', '\u2715'); c.type = 'button'; c.title = 'Cancel this download'; c.setAttribute('aria-label', 'Cancel downloading ' + d.name);
      c.onclick = async () => { c.disabled = true; await window.dlApi.cancel(d.id); sig = ''; draw(); };
      r.append(c);
    }
  }
  return r;
}
const fit = () => window.dlApi.size(Math.ceil(document.body.getBoundingClientRect().height) + 2);
async function draw() {
  const list = await window.dlApi.list(); const s = JSON.stringify([list, open]); if (s === sig) return; sig = s;
  if (list.length && list[0].id !== topId) { topId = list[0].id; if (open) { open = false; sig = ''; } }   // a newer download replaces the one shown and folds Recent again
  const older = list.slice(1);
  hdr.setAttribute('aria-expanded', String(open)); arr.textContent = open ? '\u25be' : '\u25b8'; allBtn.hidden = !open;
  hdr.hidden = !older.length; cnt.textContent = older.length ? '(' + older.length + ')' : '';
  topEl.replaceChildren(); rows.replaceChildren();
  if (!list.length) topEl.append(mk('div', 'empty', 'No downloads yet.'));
  else topEl.append(rowFor(list[0]));
  if (open) for (const d of older) rows.append(rowFor(d));
  fit();
}
allBtn.onclick = () => window.dlApi.all();
hdr.onclick = () => { open = !open; sig = ''; draw(); };
document.addEventListener('mouseenter', () => window.dlApi.keep());
document.addEventListener('mousemove', () => window.dlApi.keep());
document.addEventListener('mouseout', e => { if (!e.relatedTarget) window.dlApi.leave(); });   // the pointer left the pop-up: it may fade away again
document.documentElement.addEventListener('mouseleave', () => window.dlApi.leave());
window.addEventListener('keydown', e => { if (e.key === 'Escape') window.dlApi.close(); });
draw(); setInterval(draw, 700);
