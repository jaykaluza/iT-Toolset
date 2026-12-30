'use strict';
const $ = s => document.querySelector(s);
const img = $('#img'), wrap = $('#wrap'), selEl = $('#sel');
let original = null, current = null, url = '', sel = null, drag = null, fit = true, origW = 0, parts = 1, meta = { scale: 1, fullW: 0, fullH: 0 }, curScale = 1;
const isPreview = () => parts > 1 && current === original;
/* Fit width sizes the WHOLE page to the window once; a crop is shown at that same scale, so text keeps the same size instead of being blown up. */
function applyScale() { if (!img.naturalWidth) return; const k = fit ? Math.max(0.01, ($('#stage').clientWidth - 24) / (origW || img.naturalWidth)) : 1; img.style.width = Math.round(img.naturalWidth / curScale * k) + 'px'; }
window.addEventListener('resize', applyScale);
const say = t => { $('#status').textContent = t; };
const blobOf = c => new Promise(r => c.toBlob(r, 'image/png'));
function show(blob, sc) {
  if (url) URL.revokeObjectURL(url);
  current = blob; curScale = sc || 1; url = URL.createObjectURL(blob); img.src = url; clearSel(); copyLabel();
}
img.onload = () => { if (!origW) origW = img.naturalWidth; $('#info').textContent = isPreview() ? meta.fullW + ' × ' + meta.fullH + ' px' : img.naturalWidth + ' × ' + img.naturalHeight + ' px'; applyScale(); };
function clearSel() { sel = null; selEl.hidden = true; $('#crop').disabled = true; }
function pos(e) { const r = img.getBoundingClientRect(); return { x: Math.min(Math.max(e.clientX - r.left, 0), r.width), y: Math.min(Math.max(e.clientY - r.top, 0), r.height), r }; }
wrap.addEventListener('mousedown', e => { if (e.button !== 0) return; const p = pos(e); drag = { x: p.x, y: p.y }; sel = null; selEl.hidden = true; e.preventDefault(); });
window.addEventListener('mousemove', e => {
  if (!drag) return; const p = pos(e);
  const x = Math.min(drag.x, p.x), y = Math.min(drag.y, p.y), w = Math.abs(p.x - drag.x), h = Math.abs(p.y - drag.y);
  sel = { x, y, w, h, rw: p.r.width, rh: p.r.height }; Object.assign(selEl.style, { left: x + 'px', top: y + 'px', width: w + 'px', height: h + 'px' }); selEl.hidden = false;
  const k = img.naturalWidth / p.r.width * (isPreview() ? meta.scale : 1); say('Selection ' + Math.round(w * k) + ' × ' + Math.round(h * k) + ' px. Press “Crop to selection”.');
});
window.addEventListener('mouseup', () => { if (!drag) return; drag = null; if (sel && (sel.w < 8 || sel.h < 8)) { clearSel(); say(''); } else $('#crop').disabled = !sel; });
async function cropNow() {
  if (!sel) return;
  if (isPreview()) {   // a long page: cut the area out of the full-resolution slices in the app
    say('Cutting the area\u2026'); const r = await window.shotApi.crop(sel.x / sel.rw, sel.y / sel.rh, sel.w / sel.rw, sel.h / sel.rh);
    if (!r || !r.ok) { say((r && r.msg) || 'Could not crop.'); return; }
    show(new Blob([r.png], { type: 'image/png' }), meta.scale); $('#reset').disabled = false; say('Cropped at full size.'); return;
  }
  const k = img.naturalWidth / sel.rw;
  const sx = Math.round(sel.x * k), sy = Math.round(sel.y * k), sw = Math.max(1, Math.round(sel.w * k)), sh = Math.max(1, Math.round(sel.h * k));
  const c = document.createElement('canvas'); c.width = sw; c.height = sh; c.getContext('2d').drawImage(img, sx, sy, sw, sh, 0, 0, sw, sh);
  show(await blobOf(c), curScale); $('#reset').disabled = false; say('Cropped to ' + sw + ' × ' + sh + ' px.');
}
$('#crop').onclick = cropNow;
$('#reset').onclick = () => { show(original, 1); $('#reset').disabled = true; say('Crop undone.'); };
$('#fit').onclick = () => { fit = !fit; $('#fit').setAttribute('aria-pressed', String(fit)); $('#fit').textContent = fit ? 'Fit width' : 'Actual size'; clearSel(); applyScale(); };
const bytes = async () => current.arrayBuffer();
/* When the page is longer than one picture can be, Save writes the whole page (PDF) or one picture (PNG, JPG up to its height limit) or numbered parts (GIF) as long as the picture has not been cropped. */
$('#save').onclick = async () => { say('Saving\u2026'); const whole = parts > 1 && current === original; const r = await window.shotApi.save(whole ? new ArrayBuffer(0) : await bytes(), $('#fmt').value, whole); say(r && r.cancelled ? 'Not saved.' : r && r.ok ? (r.count > 1 ? 'Saved ' + r.count + ' files (' + r.name + ' \u2026) in ' + r.folder + '.' : 'Saved ' + r.name + ' in ' + r.folder + '.') : 'Could not save: ' + ((r && r.msg) || 'unknown error')); };
/* The button itself says what it copies and that it worked; the line at the bottom is easy to miss. */
let copyT = 0;
function copyLabel(t) { const b = $('#copy'); clearTimeout(copyT); b.classList.toggle('done', !!t); b.textContent = t || (isPreview() ? 'Copy preview' : 'Copy'); b.title = isPreview() ? 'Copies the reduced picture. For full size, select an area, crop it, then copy.' : 'Copies the picture, ready to paste'; if (t) copyT = setTimeout(copyLabel, 2000); }
$('#copy').onclick = async () => {
  const b = $('#copy'); if (b.disabled) return; b.disabled = true; let r = null; try { r = await window.shotApi.copy(await bytes()); } catch (e) { r = null; } b.disabled = false; const ok = !!(r && r.ok);
  copyLabel(ok ? 'Copied \u2713' : 'Not copied');
  say(ok ? (isPreview() ? 'Copied the reduced preview. Crop an area to copy it at full size.' : 'Copied to the clipboard.') : 'Could not copy: ' + ((r && r.msg) || 'unknown error'));
};
$('#close').onclick = () => window.shotApi.close();
window.addEventListener('keydown', e => { if (e.key === 'Escape') { if (sel) { clearSel(); say(''); } else window.shotApi.close(); } else if (e.key === 'Enter' && sel) cropNow(); else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'c' && !sel) $('#copy').click(); else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 's') { e.preventDefault(); $('#save').click(); } });
window.shotApi.get().then(d => {
  if (!d) { say('Nothing to show.'); return; }
  parts = d.parts || 1; meta = { scale: d.scale || 1, fullW: d.fullW, fullH: d.fullH }; original = new Blob([d.png], { type: 'image/png' }); show(original, 1);
  const n = $('#note');
  if (parts > 1) { n.hidden = false; n.textContent = 'Long page: this preview shows the whole page, reduced. PDF keeps it all at full size in one file; PNG is one file too, JPG is ' + (d.jpgs > 1 ? d.jpgs + ' files' : 'one file') + ' and GIF is ' + parts + ' numbered parts. Select an area and press Crop to copy or save it at full size.'; }
  if (d.cut) { n.hidden = false; n.textContent = (parts > 1 ? n.textContent + ' ' : '') + 'The page goes on below this point: the screenshot stopped at the length you chose or at the size limit.'; }
});
