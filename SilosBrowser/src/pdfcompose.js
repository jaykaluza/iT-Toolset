'use strict';
/* Build a new PDF from pages of one or more PDFs (pdf-lib): this one routine covers merge, split, delete, reorder, rotate and insert-blank.
   sources: [Buffer|Uint8Array]. order: [{ src, page, rotate? }  or  { blank: true, w?, h? }], pages numbered from 0, rotate in degrees (multiples of 90). */
const { PDFDocument, degrees } = require('pdf-lib');
const MAX_PAGES = 5000;
async function loadDoc(bytes) {
  try { return await PDFDocument.load(bytes, { updateMetadata: false }); }
  catch (e) { throw new Error(/encrypt/i.test(String(e.message)) ? 'This PDF is password-protected, so its pages cannot be changed.' : 'This file is not a PDF Silos can read.'); }
}
const FRIENDLY = /password-protected|not a PDF|no pages|Too many|does not exist/;
/* pdf-lib can throw raw TypeErrors on malformed files; never show or leak those, always give a plain message. */
const wrap = fn => async (...a) => { try { return await fn(...a); } catch (e) { throw FRIENDLY.test(String(e && e.message)) ? e : new Error('This file is not a PDF Silos can read.'); } };
async function pageCount(bytes) { return (await loadDoc(bytes)).getPageCount(); }
async function composeRaw(sources, order) {
  if (!Array.isArray(order) || !order.length) throw new Error('There are no pages to save.');
  if (order.length > MAX_PAGES) throw new Error('Too many pages.');
  const docs = []; for (const s of sources) docs.push(await loadDoc(s));
  const out = await PDFDocument.create();
  for (const it of order) {
    if (it && it.blank) { out.addPage([Math.min(5000, Math.max(50, +it.w || 595)), Math.min(5000, Math.max(50, +it.h || 842))]); continue; }
    const d = docs[it && it.src]; if (!d || !Number.isInteger(it.page) || it.page < 0 || it.page >= d.getPageCount()) throw new Error('A page in the list does not exist.');
    const [p] = await out.copyPages(d, [it.page]);
    const r = ((Number(it.rotate) || 0) % 360 + 360) % 360; if (r) p.setRotation(degrees((p.getRotation().angle + r) % 360));
    out.addPage(p);
  }
  return Buffer.from(await out.save());
}
/* "Split every N pages": the ranges of a document with `count` pages, e.g. (7, 3) -> [[0,1,2],[3,4,5],[6]] */
function splitEvery(count, n) {
  n = Math.max(1, Math.floor(n) || 1); const out = [];
  for (let i = 0; i < count; i += n) out.push(Array.from({ length: Math.min(n, count - i) }, (_, k) => i + k));
  return out;
}
const compose = wrap(composeRaw), pageCountSafe = wrap(pageCount);
module.exports = { compose, pageCount: pageCountSafe, splitEvery, MAX_PAGES };
