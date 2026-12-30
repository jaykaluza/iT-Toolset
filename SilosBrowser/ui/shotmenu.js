'use strict';
/* The screenshot choices. Windows menus cannot show an explanation on hover, so this small window does: it explains the choice under the pointer (or the one reached with the arrow keys). */
const list = document.getElementById('list'), tip = document.getElementById('say'), pic = document.getElementById('pic'), START = 'Point at a choice to see what it does.';
const el = (t, c, x) => { const e = document.createElement(t); if (c) e.className = c; if (x) e.textContent = x; return e; };
/* a small page: the solid frame is the screen, the dashed part is below it, and the coloured part is what the picture will contain */
const HIT = { screen: [6, 4, 80, 44], page: [6, 4, 80, 100], part: [6, 4, 80, 70], area: [26, 14, 38, 22], panel: [36, 8, 47, 37] };
function draw(kind) {
  const svg = (t, c, a) => { const e = document.createElementNS('http://www.w3.org/2000/svg', t); if (c) e.setAttribute('class', c); for (const k in a) e.setAttribute(k, a[k]); return e; };
  const box = (c, r, rx) => svg('rect', c, { x: r[0], y: r[1], width: r[2], height: r[3], rx: rx || 2 });
  const s = svg('svg', '', { viewBox: '0 0 92 108', width: 92, height: 108 }); s.append(box('pg', [6, 4, 80, 100], 3));
  for (let y = 11; y < 100; y += 9) if (kind === 'panel' && y < 46) { s.append(box('ln', [11, y, 19, 3]), box('ln', [41, y, y % 2 ? 36 : 28, 3])); } else s.append(box('ln', [13, y, y % 2 ? 64 : 48, 3]));
  if (kind && HIT[kind]) s.append(box('hit', HIT[kind], 3)); s.append(box('sc', [6, 4, 80, 44], 3)); pic.replaceChildren(s);
}
function idle() { tip.textContent = START; draw(''); }
idle();
window.shotMenuApi.get().then(items => {
  for (const it of items || []) {
    const row = el('div', 'row'); const tell = () => { tip.textContent = it.tip; draw(it.pic); }; row.addEventListener('mouseenter', tell); row.addEventListener('focusin', tell);
    const btn = (cls, text, mode, name) => { const b = el('button', cls, text); b.type = 'button'; b.setAttribute('role', 'menuitem'); b.setAttribute('aria-label', name + '. ' + it.tip); b.onclick = () => window.shotMenuApi.pick(mode); return b; };
    if (it.lengths) { row.append(el('span', 'lab', it.label)); for (const l of it.lengths) row.append(btn('len', String(l.n), l.mode, 'First ' + l.n + ' screens')); }
    else { const b = btn('main', '', it.mode, it.label); b.append(el('span', '', it.label)); if (it.key) b.append(el('span', 'key', it.key)); row.append(b); }
    list.append(row);
  }
});
list.addEventListener('mouseleave', () => { if (!list.contains(document.activeElement)) idle(); });
window.addEventListener('keydown', e => {
  if (e.key === 'Escape') { window.shotMenuApi.close(); return; }
  const d = { ArrowDown: 1, ArrowRight: 1, ArrowUp: -1, ArrowLeft: -1 }[e.key]; if (!d) return; e.preventDefault();
  const all = [...list.querySelectorAll('button')], i = all.indexOf(document.activeElement); all[i < 0 ? (d > 0 ? 0 : all.length - 1) : (i + d + all.length) % all.length].focus();
});
