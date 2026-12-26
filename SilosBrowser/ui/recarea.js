'use strict';
const sel = document.getElementById('sel'), bar = document.getElementById('bar'), dim = document.getElementById('dim'), hint = document.getElementById('hint');
let a = null, r = null, done = false;
const fin = v => { if (done) return; done = true; window.recArea.done(v ? Object.assign({}, v, { vw: innerWidth, vh: innerHeight }) : null); };
/* keep the buttons and the size label on the screen: below the box when there is room, else inside its bottom edge; slid sideways if needed */
const place = () => {
  bar.style.cssText = ''; dim.style.cssText = '';
  if (r.y + r.h + 58 > innerHeight) { bar.style.top = 'auto'; bar.style.bottom = '10px'; bar.style.right = '10px'; }
  const b = bar.getBoundingClientRect(); let dx = 0; if (b.left < 6) dx = 6 - b.left; else if (b.right > innerWidth - 6) dx = innerWidth - 6 - b.right; if (dx) bar.style.transform = 'translateX(' + dx + 'px)';
  if (r.y < 32) { dim.style.top = '6px'; dim.style.left = '6px'; }
};
const upd = () => { sel.style.left = r.x + 'px'; sel.style.top = r.y + 'px'; sel.style.width = r.w + 'px'; sel.style.height = r.h + 'px'; dim.textContent = r.w + ' \u00d7 ' + r.h; sel.hidden = false; };
document.addEventListener('mousedown', e => { if (e.target.closest('#bar') || e.button !== 0) return; a = { x: e.clientX, y: e.clientY }; r = { x: a.x, y: a.y, w: 0, h: 0 }; bar.hidden = true; hint.hidden = true; upd(); });
document.addEventListener('mousemove', e => { if (!a) return; r = { x: Math.min(a.x, e.clientX), y: Math.min(a.y, e.clientY), w: Math.abs(e.clientX - a.x), h: Math.abs(e.clientY - a.y) }; upd(); });
document.addEventListener('mouseup', () => { if (!a) return; a = null; if (r.w < 64 || r.h < 64) { sel.hidden = true; hint.hidden = false; hint.textContent = 'That is too small. Drag a bigger area (at least 64 \u00d7 64). Press Esc to cancel.'; r = null; return; } bar.hidden = false; place(); });
document.getElementById('go').onclick = () => fin(r);
document.getElementById('no').onclick = () => fin(null);
window.addEventListener('keydown', e => { if (e.key === 'Escape') fin(null); else if (e.key === 'Enter' && r && !bar.hidden) fin(r); });
