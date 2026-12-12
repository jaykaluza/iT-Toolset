import * as pdfjs from '../node_modules/pdfjs-dist/build/pdf.min.mjs';
pdfjs.GlobalWorkerOptions.workerSrc = new URL('../node_modules/pdfjs-dist/build/pdf.worker.min.mjs', import.meta.url).href;
const lib = p => new URL('../node_modules/pdfjs-dist/' + p, import.meta.url).href;
const DOC_OPTS = { cMapUrl: lib('cmaps/'), cMapPacked: true, standardFontDataUrl: lib('standard_fonts/'), isEvalSupported: false, enableXfa: false };
const $ = s => document.querySelector(s);
const say = t => { $('#status').textContent = t; };

const MAX_PAGES = 5000;
const docs = new Map();            // id -> { id, name, pdf, count }
let pages = [];                    // the new file: { doc, page, rot } or { blank: true, w, h }
let sel = new Set(), anchor = -1, gen = 0, busy = false, cancelled = false;

/* ---------- loading documents ---------- */
async function addDocs(list) {
  for (const d of list || []) {
    try {
      const pdf = await pdfjs.getDocument(Object.assign({ data: new Uint8Array(d.bytes) }, DOC_OPTS)).promise;
      if (pdf.numPages > MAX_PAGES) { say(d.name + ' has ' + pdf.numPages + ' pages; Silos handles up to ' + MAX_PAGES + ' pages at a time.'); try { pdf.destroy(); } catch (e) { /* ignore */ } continue; }
      docs.set(d.id, { id: d.id, name: d.name, pdf, count: pdf.numPages });
      const at = insertAt();
      const add = Array.from({ length: pdf.numPages }, (_, i) => ({ doc: d.id, page: i, rot: 0 }));
      pages.splice(at, 0, ...add); sel = new Set(add.map((_, i) => at + i)); anchor = at;
    } catch (e) { say('Could not open ' + d.name + ': ' + (/password/i.test(String(e.message)) ? 'it is password-protected.' : 'it is not a PDF Silos can read.')); }
  }
  fillDocSel(); draw();
}
const insertAt = () => sel.size ? Math.max(...sel) + 1 : pages.length;
function fillDocSel() { const s = $('#docsel'), cur = s.value; s.textContent = ''; for (const d of docs.values()) { const o = document.createElement('option'); o.value = d.id; o.textContent = d.name; s.append(o); } if (cur && docs.has(+cur)) s.value = cur; }

/* ---------- the page grid ---------- */
const grid = $('#grid');
function draw() {
  const g = ++gen; queue.length = 0; lazy.disconnect(); grid.textContent = '';
  pages.forEach((p, i) => {
    const card = document.createElement('div'); card.className = 'pg' + (sel.has(i) ? ' sel' : ''); card.draggable = true; card.setAttribute('role', 'option'); card.setAttribute('aria-selected', String(sel.has(i))); card.tabIndex = 0; card.dataset.i = i;
    const no = document.createElement('span'); no.className = 'no'; no.textContent = String(i + 1);
    const box = document.createElement('div'); box.className = 'box';
    const lbl = document.createElement('div'); lbl.className = 'lbl'; lbl.textContent = p.blank ? 'Blank page' : docs.get(p.doc).name + ' · p' + (p.page + 1);
    card.append(no, box, lbl); grid.append(card);
    if (p.blank) { const c = document.createElement('canvas'); c.width = 100; c.height = Math.round(100 * (p.h / p.w)); box.append(c); }
    else { box.dataset.lazy = '1'; lazy.observe(box); box.__job = { p, g }; }
  });
  const n = pages.length; $('#count').textContent = n + (n === 1 ? ' page' : ' pages') + (sel.size ? ', ' + sel.size + ' selected' : '');
  const some = sel.size > 0; for (const id of ['left', 'right', 'rot', 'del', 'saveSel']) $('#' + id).disabled = !some; $('#saveAll').disabled = !n; $('#splitBtn').disabled = !n;
}
/* Thumbnails are drawn only for pages that scroll into view, so a very long PDF opens at once. */
const lazy = new IntersectionObserver(es => { for (const e of es) if (e.isIntersecting) { const b = e.target; lazy.unobserve(b); const j = b.__job; if (j && j.g === gen) thumb(j.p, b, j.g); } }, { root: null, rootMargin: '400px' });
const queue = []; let running = 0;
function thumb(p, box, g) { queue.push({ p, box, g }); pump(); }
function pump() {
  while (running < 3 && queue.length) {
    const j = queue.shift(); if (j.g !== gen) continue; running++;
    docs.get(j.p.doc).pdf.getPage(j.p.page + 1).then(async page => {
      const v0 = page.getViewport({ scale: 1 }), s = Math.min(136 / v0.width, 176 / v0.height) * (window.devicePixelRatio || 1), v = page.getViewport({ scale: s });
      const c = document.createElement('canvas'); c.width = Math.ceil(v.width); c.height = Math.ceil(v.height); c.style.aspectRatio = v0.width + '/' + v0.height;
      await page.render({ canvasContext: c.getContext('2d'), viewport: v }).promise;
      if (j.g === gen) { const rot = j.p.rot || 0; c.style.transform = rot ? 'rotate(' + rot + 'deg)' + (rot % 180 ? ' scale(' + Math.min(1, 136 / (v0.height * (176 / v0.height))) + ')' : '') : ''; j.box.textContent = ''; j.box.append(c); }
    }).catch(() => {}).finally(() => { running--; pump(); });
  }
}
grid.addEventListener('click', e => {
  const c = e.target.closest('.pg'); if (!c) { sel.clear(); draw(); return; } const i = +c.dataset.i;
  if (e.shiftKey && anchor >= 0) { sel = new Set(); for (let k = Math.min(anchor, i); k <= Math.max(anchor, i); k++) sel.add(k); }
  else if (e.ctrlKey || e.metaKey) { sel.has(i) ? sel.delete(i) : sel.add(i); anchor = i; } else { sel = new Set([i]); anchor = i; }
  draw();
});
let dragFrom = null;
grid.addEventListener('dragstart', e => { const c = e.target.closest('.pg'); if (!c) return; const i = +c.dataset.i; if (!sel.has(i)) { sel = new Set([i]); anchor = i; } dragFrom = [...sel].sort((a, b) => a - b); e.dataTransfer.effectAllowed = 'move'; e.dataTransfer.setData('text/plain', 'pages'); });
grid.addEventListener('dragover', e => { if (!dragFrom) return; e.preventDefault(); const c = e.target.closest('.pg'); grid.querySelectorAll('.drop').forEach(x => x.classList.remove('drop')); if (c) c.classList.add('drop'); });
grid.addEventListener('drop', e => {
  if (!dragFrom) return; e.preventDefault(); const c = e.target.closest('.pg'); let to = c ? +c.dataset.i : pages.length;
  const moving = dragFrom.map(i => pages[i]), before = dragFrom.filter(i => i < to).length;
  pages = pages.filter((_, i) => !dragFrom.includes(i)); to -= before; pages.splice(to, 0, ...moving); sel = new Set(moving.map((_, k) => to + k)); anchor = to; dragFrom = null; draw();
});
grid.addEventListener('dragend', () => { dragFrom = null; grid.querySelectorAll('.drop').forEach(x => x.classList.remove('drop')); });
function move(dir) {
  const idx = [...sel].sort((a, b) => a - b); if (!idx.length) return; const arr = pages.slice();
  if (dir < 0) { if (idx[0] === 0) return; for (const i of idx) [arr[i - 1], arr[i]] = [arr[i], arr[i - 1]]; sel = new Set(idx.map(i => i - 1)); }
  else { if (idx[idx.length - 1] === arr.length - 1) return; for (const i of idx.slice().reverse()) [arr[i + 1], arr[i]] = [arr[i], arr[i + 1]]; sel = new Set(idx.map(i => i + 1)); }
  pages = arr; draw();
}
$('#left').onclick = () => move(-1); $('#right').onclick = () => move(1);
$('#rot').onclick = () => { for (const i of sel) pages[i].rot = ((pages[i].rot || 0) + 90) % 360; draw(); };
$('#del').onclick = delSel; function delSel() { if (!sel.size) return; pages = pages.filter((_, i) => !sel.has(i)); sel.clear(); anchor = -1; draw(); say('Removed from the new file. The original PDF is not changed.'); }
$('#selall').onclick = () => { sel = new Set(pages.map((_, i) => i)); draw(); };
$('#blank').onclick = () => { const ref = pages.find(p => !p.blank), at = insertAt(); pages.splice(at, 0, { blank: true, w: 595, h: 842 }); sel = new Set([at]); anchor = at; draw(); };
$('#add').onclick = async () => { const d = await window.pdfApi.addDialog(); if (d && d.length) await addDocs(d); };
window.addEventListener('keydown', e => { if (e.target.matches('input,select')) return; if (e.key === 'Delete' || e.key === 'Backspace') { e.preventDefault(); delSel(); } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'a' && !$('#pages').hidden) { e.preventDefault(); $('#selall').click(); } else if (e.key === 'Escape') window.pdfApi.close(); });

/* ---------- saving ---------- */
const orderOf = list => list.map(p => p.blank ? { blank: true, w: p.w, h: p.h } : { doc: p.doc, page: p.page, rotate: p.rot || 0 });
const done = r => { if (r && r.ok) say(r.msg || 'Saved ' + r.path); else if (r && r.cancelled) say(''); else say('Could not save: ' + ((r && r.msg) || 'unknown error')); };
$('#saveAll').onclick = async () => { say('Saving…'); done(await window.pdfApi.compose(orderOf(pages), [...docs.values()][0] ? [...docs.values()][0].name : 'document.pdf')); };
$('#saveSel').onclick = async () => { const list = [...sel].sort((a, b) => a - b).map(i => pages[i]); say('Saving…'); done(await window.pdfApi.compose(orderOf(list), 'selected-pages.pdf')); };
$('#splitBtn').onclick = async () => {
  const n = Math.max(1, Math.floor(+$('#splitN').value) || 1), groups = []; for (let i = 0; i < pages.length; i += n) groups.push(orderOf(pages.slice(i, i + n)));
  say('Splitting into ' + groups.length + ' file(s)…'); done(await window.pdfApi.split(groups, [...docs.values()][0] ? [...docs.values()][0].name : 'document.pdf'));
};

/* ---------- convert: text, OCR, Word ---------- */
let ocr = { ok: false, langDir: '' }, worker = null;
async function ocrWorker() {
  if (worker) return worker; if (!ocr.ok) throw new Error('OCR language data is not installed.');
  const dist = new URL('../node_modules/tesseract.js/dist/worker.min.js', import.meta.url).href, core = new URL('../node_modules/tesseract.js-core', import.meta.url).href;
  worker = await window.Tesseract.createWorker('eng', 1, { workerPath: dist, corePath: core, langPath: ocr.langDir, gzip: true, workerBlobURL: false, cacheMethod: 'none' });
  return worker;
}
async function pageItems(page) {
  const tc = await page.getTextContent(), out = [];
  for (const it of tc.items) {
    if (typeof it.str !== 'string') continue; const t = it.transform; let name = ''; try { name = (page.commonObjs.has(it.fontName) && page.commonObjs.get(it.fontName).name) || (tc.styles[it.fontName] && tc.styles[it.fontName].fontFamily) || ''; } catch (e) { /* font not loaded */ }
    out.push({ str: it.str, x: t[4], y: t[5], w: it.width, h: Math.hypot(t[2], t[3]) || it.height, bold: /bold|black|heavy|demi|semibold/i.test(name), italic: /italic|oblique/i.test(name) });
  }
  return out;
}
async function ocrPage(page) {
  const v0 = page.getViewport({ scale: 1 }), want = Math.max(1.5, Math.min(3, 3000 / Math.max(v0.width, v0.height))), cap = Math.min(want, 6000 / Math.max(v0.width, v0.height), Math.sqrt(36e6 / (v0.width * v0.height))), v = page.getViewport({ scale: Math.max(0.05, cap) });   // never a canvas past 6000 px a side or ~36 million pixels
  const c = document.createElement('canvas'); c.width = Math.ceil(v.width); c.height = Math.ceil(v.height); const ctx = c.getContext('2d'); ctx.fillStyle = '#fff'; ctx.fillRect(0, 0, c.width, c.height);
  await page.render({ canvasContext: ctx, viewport: v }).promise; const w = await ocrWorker(); const r = await w.recognize(c); c.width = c.height = 0; return r.data.text || '';
}
async function collect() {
  const d = docs.get(+$('#docsel').value); if (!d) throw new Error('Open a PDF first.');
  const all = $('#ocrAll').checked, out = []; let ocrUsed = 0, scanned = 0;
  for (let i = 1; i <= d.count; i++) {
    if (cancelled) throw new Error('Cancelled.'); $('#prog').value = Math.round((i - 1) / d.count * 100); say('Reading page ' + i + ' of ' + d.count + '…');
    const page = await d.pdf.getPage(i), v = page.getViewport({ scale: 1 }), items = await pageItems(page), chars = items.reduce((s, x) => s + x.str.trim().length, 0);
    if (all || chars < 12) { scanned++; if (ocr.ok) { say('Reading page ' + i + ' of ' + d.count + ' with OCR…'); out.push({ ocr: await ocrPage(page), width: v.width, height: v.height }); ocrUsed++; continue; } }
    out.push({ width: v.width, height: v.height, items });
  }
  return { name: d.name, pages: out, ocrUsed, scanned };
}
async function run(kind) {
  if (busy) return; busy = true; cancelled = false; for (const b of ['toDocx', 'toTxt']) $('#' + b).disabled = true; $('#prog').hidden = false; $('#cancel').hidden = false; $('#prog').value = 0;
  try {
    const r = await collect(); say('Building the file…');
    const res = await window.pdfApi[kind === 'docx' ? 'docx' : 'text']({ name: r.name, pages: r.pages });
    if (res && res.ok) say((res.msg || ('Saved ' + res.path)) + (r.scanned && !ocr.ok ? ' (' + r.scanned + ' page(s) had no selectable text and OCR is not installed.)' : '') + (r.ocrUsed ? ' OCR read ' + r.ocrUsed + ' page(s).' : '')); else done(res);
  } catch (e) { say(String(e.message || e)); }
  finally { busy = false; $('#prog').hidden = true; $('#cancel').hidden = true; for (const b of ['toDocx', 'toTxt']) $('#' + b).disabled = false; }
}
$('#toDocx').onclick = () => run('docx'); $('#toTxt').onclick = () => run('txt'); $('#cancel').onclick = () => { cancelled = true; };

/* ---------- tabs and start ---------- */
function showTab(name) { for (const t of ['pages', 'convert']) { $('#' + t).hidden = t !== name; $('#tab-' + t).setAttribute('aria-selected', String(t === name)); } $('.docsel').style.visibility = name === 'convert' ? 'visible' : 'hidden'; say(''); }
$('#tab-pages').onclick = () => showTab('pages'); $('#tab-convert').onclick = () => showTab('convert'); $('#close').onclick = () => window.pdfApi.close();
window.pdfApi.onAdd(async d => { await addDocs(d.docs); if (d.mode) showTab(d.mode); });
(async () => {
  const init = await window.pdfApi.init(); ocr = await window.pdfApi.assets();
  $('#ocrNote').textContent = ocr.ok ? 'OCR (English) is available and runs on this computer; nothing is uploaded.' : 'OCR is not available in this copy of Silos, so pages that are only pictures cannot be read.';
  await addDocs(init.docs); showTab(init.mode || 'pages');
})();
