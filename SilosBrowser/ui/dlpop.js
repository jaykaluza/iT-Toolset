'use strict';
const rows = document.getElementById('rows');
const mk = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };
let sig = '', open = false, lastList = [];
const hdr = document.getElementById('hdr'), arr = document.getElementById('arr'), cnt = document.getElementById('cnt'), allBtn = document.getElementById('all');
async function draw() {
  const list = await window.dlApi.list(); const s = JSON.stringify([list, open]); if (s === sig) return; sig = s; lastList = list;
  hdr.setAttribute('aria-expanded', String(open)); arr.textContent = open ? '\u25be' : '\u25b8'; allBtn.hidden = !open;
  const finished = list.filter(d => d.state !== 'progressing'); cnt.textContent = finished.length ? '(' + finished.length + ')' : '';
  rows.replaceChildren();
  if (open && !list.length) rows.append(mk('div', 'empty', 'No downloads yet.'));
  for (const d of list) {
    if (!open && d.state !== 'progressing') continue;   // folded: only a download that is still being saved shows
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
      nm.append(mk('span', 'sub', d.state === 'progressing' ? 'Downloading' + (d.pct ? ' ' + d.pct + '%' : '…') : d.state === 'completed' ? 'The file is not there any more' : d.state === 'paused' ? 'Paused' : 'Did not finish'));
      r.append(nm);
    }
    rows.append(r);
  }
  window.dlApi.size(Math.ceil(document.body.getBoundingClientRect().height) + 2);
}
allBtn.onclick = () => window.dlApi.all();
hdr.onclick = () => { open = !open; sig = ''; draw(); };
document.addEventListener('mouseenter', () => window.dlApi.keep());
document.addEventListener('mousemove', () => window.dlApi.keep());
window.addEventListener('keydown', e => { if (e.key === 'Escape') window.dlApi.close(); });
draw(); setInterval(draw, 700);
