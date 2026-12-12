'use strict';
/* A tiny PDF writer for screenshots: every page is one JPEG picture, A4 wide (595 pt), as tall as the picture needs.
   One PDF page may not be taller than 14400 pt, so a very tall page is cut into several PDF pages. */
const PAGE_W = 595, MAX_H = 14400;
function slices(w, h) {
  const maxPx = Math.floor(MAX_H * w / PAGE_W), out = [];
  for (let y = 0; y < h; y += maxPx) out.push({ y, h: Math.min(maxPx, h - y) });
  return out;
}
/* pages: [{ jpeg: Buffer, w, h }] (pixels of each JPEG). Returns the PDF as a Buffer. */
function buildImagePdf(pages) {
  const parts = [], offsets = []; let len = 0;
  const push = b => { b = Buffer.isBuffer(b) ? b : Buffer.from(b, 'latin1'); parts.push(b); len += b.length; };
  const obj = (n, body) => { offsets[n] = len; push(n + ' 0 obj\n'); push(body); push('\nendobj\n'); };
  const objStream = (n, dict, data) => { offsets[n] = len; push(n + ' 0 obj\n<< ' + dict + ' /Length ' + data.length + ' >>\nstream\n'); push(data); push('\nendstream\nendobj\n'); };
  push('%PDF-1.4\n%\xe2\xe3\xcf\xd3\n');
  const kids = [];
  pages.forEach((p, i) => { kids.push((3 + i * 3) + ' 0 R'); });
  obj(1, '<< /Type /Catalog /Pages 2 0 R >>');
  obj(2, '<< /Type /Pages /Kids [' + kids.join(' ') + '] /Count ' + pages.length + ' >>');
  pages.forEach((p, i) => {
    const pn = 3 + i * 3, cn = pn + 1, im = pn + 2, ph = Math.max(1, Math.round(p.h * PAGE_W / p.w * 100) / 100);
    obj(pn, '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ' + PAGE_W + ' ' + ph + '] /Resources << /XObject << /Im0 ' + im + ' 0 R >> >> /Contents ' + cn + ' 0 R >>');
    objStream(cn, '', Buffer.from('q ' + PAGE_W + ' 0 0 ' + ph + ' 0 0 cm /Im0 Do Q', 'latin1'));
    objStream(im, '/Type /XObject /Subtype /Image /Width ' + p.w + ' /Height ' + p.h + ' /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode', p.jpeg);
  });
  const count = 3 + pages.length * 3, xref = len;
  let x = 'xref\n0 ' + count + '\n0000000000 65535 f \n';
  for (let n = 1; n < count; n++) x += String(offsets[n]).padStart(10, '0') + ' 00000 n \n';
  push(x + 'trailer\n<< /Size ' + count + ' /Root 1 0 R >>\nstartxref\n' + xref + '\n%%EOF\n');
  return Buffer.concat(parts);
}
/* One single long PDF page made of stacked JPEG strips (all the same pixel width W). No page breaks: the page is as tall as the whole picture, and if that would pass the 14400 pt PDF limit the page is made narrower instead (readers zoom it).
   strips: [{ jpeg: Buffer, w, h }] top to bottom. */
function buildLongPdf(strips) {
  const W = strips[0].w, totalH = strips.reduce((a, s) => a + s.h, 0);
  const pw = Math.max(1, Math.min(PAGE_W, Math.floor(((MAX_H - 1) * W / totalH) * 100) / 100)), k = pw / W, ph = Math.round(totalH * k * 100) / 100;
  const parts = [], offsets = []; let len = 0;
  const push = b => { b = Buffer.isBuffer(b) ? b : Buffer.from(b, 'latin1'); parts.push(b); len += b.length; };
  const obj = (n, body) => { offsets[n] = len; push(n + ' 0 obj\n'); push(body); push('\nendobj\n'); };
  const objStream = (n, dict, data) => { offsets[n] = len; push(n + ' 0 obj\n<< ' + dict + ' /Length ' + data.length + ' >>\nstream\n'); push(data); push('\nendstream\nendobj\n'); };
  push('%PDF-1.4\n%\xe2\xe3\xcf\xd3\n');
  const imBase = 5, res = strips.map((s, i) => '/Im' + i + ' ' + (imBase + i) + ' 0 R').join(' ');
  obj(1, '<< /Type /Catalog /Pages 2 0 R >>');
  obj(2, '<< /Type /Pages /Kids [3 0 R] /Count 1 >>');
  obj(3, '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ' + pw + ' ' + ph + '] /Resources << /XObject << ' + res + ' >> >> /Contents 4 0 R >>');
  let top = 0, c = '';
  strips.forEach((s, i) => { const h = s.h * k, y = ph - top - h; c += 'q ' + pw + ' 0 0 ' + (h + 0.4).toFixed(3) + ' 0 ' + (y - 0.4).toFixed(3) + ' cm /Im' + i + ' Do Q\n'; top += h; });   // each strip overlaps the next by 0.4 pt so no hairline shows between them
  objStream(4, '', Buffer.from(c, 'latin1'));
  strips.forEach((s, i) => objStream(imBase + i, '/Type /XObject /Subtype /Image /Width ' + s.w + ' /Height ' + s.h + ' /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode', s.jpeg));
  const count = imBase + strips.length, xref = len;
  let x = 'xref\n0 ' + count + '\n0000000000 65535 f \n';
  for (let n = 1; n < count; n++) x += String(offsets[n]).padStart(10, '0') + ' 00000 n \n';
  push(x + 'trailer\n<< /Size ' + count + ' /Root 1 0 R >>\nstartxref\n' + xref + '\n%%EOF\n');
  return Buffer.concat(parts);
}
module.exports = { buildImagePdf, buildLongPdf, slices, PAGE_W, MAX_H };
