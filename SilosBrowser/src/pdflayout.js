'use strict';
/* Turn the text pieces PDF.js finds on a page into document blocks (headings, paragraphs, bullet lines, simple tables) for the Word export.
   Input page: { width, height, items: [{ str, x, y, w, h, bold, italic }] } with x, y in points and y measured from the bottom of the page.
   This is a reading-order reconstruction: it keeps text, bold/italic, headings and simple tables. Pictures and exact positions are not reproduced. */
const BULLET = /^([•●◦▪■‣⁃\-–\*]|\d{1,3}[.)]|[A-Za-z][.)])\s+/;
const median = a => { const s = a.slice().sort((x, y) => x - y); return s.length ? s[Math.floor(s.length / 2)] : 0; };

function toLines(items) {
  const its = items.filter(i => i.str && i.str.trim() !== '' || (i.str === ' ')).map(i => Object.assign({}, i, { h: i.h || 10 }));
  its.sort((a, b) => b.y - a.y || a.x - b.x);
  const lines = [];
  for (const it of its) {
    const l = lines.find(L => Math.abs(L.y - it.y) <= Math.max(2, 0.45 * Math.min(L.h, it.h)));
    if (l) { l.items.push(it); l.h = Math.max(l.h, it.h); } else lines.push({ y: it.y, h: it.h, items: [it] });
  }
  lines.sort((a, b) => b.y - a.y);
  for (const L of lines) {
    L.items.sort((a, b) => a.x - b.x);
    const cells = []; let cur = null, last = null, split = false;
    for (const it of L.items) {
      if (it.str.trim() === '' && it.w >= 0.75 * it.h) { split = true; continue; }   // a wide blank run: PDFs from browsers put one between table columns
      const gap = last ? it.x - (last.x + last.w) : 0, cw = (it.w / Math.max(1, it.str.length)) || it.h * 0.5;
      if (!cur || split || gap > Math.max(cw * 2.2, it.h * 0.75)) { split = false; cur = { x: it.x, runs: [] }; cells.push(cur); }
      else if (gap > cw * 0.25 && !/\s$/.test(last.str) && !/^\s/.test(it.str)) cur.runs.push({ text: ' ', bold: last.bold, italic: last.italic });
      const prev = cur.runs[cur.runs.length - 1];
      if (prev && prev.bold === !!it.bold && prev.italic === !!it.italic) prev.text += it.str; else cur.runs.push({ text: it.str, bold: !!it.bold, italic: !!it.italic });
      last = it;
    }
    if (!cells.length) { L.skip = true; L.text = ''; L.cells = []; continue; }   // a line made only of blank space
    L.cells = cells; L.x0 = cells[0].x;
    L.text = cells.map(c => c.runs.map(r => r.text).join('')).join(' ').trim();
    L.size = median(L.items.map(i => i.h));
    const chars = L.items.reduce((s, i) => s + i.str.length, 0), boldChars = L.items.filter(i => i.bold).reduce((s, i) => s + i.str.length, 0);
    L.bold = chars > 0 && boldChars / chars > 0.8;
    L.x1 = Math.max(...L.items.map(i => i.x + i.w));
  }
  return lines.filter(L => !L.skip && L.text !== '');
}

function pageBlocks(page, bodySize) {
  const lines = toLines(page.items || []); const blocks = [];
  const left = lines.length ? Math.min(...lines.map(L => L.x0)) : 0, right = lines.length ? Math.max(...lines.map(L => L.x1)) : 0, colW = Math.max(1, right - left);
  let i = 0;
  while (i < lines.length) {
    const L = lines[i];
    // table: consecutive lines with several cells that line up
    if (L.cells.length >= 2) {
      const rows = [L]; let j = i + 1;
      while (j < lines.length && lines[j].cells.length >= 2 && lines[j].cells.length === L.cells.length && (lines[rows.length ? j - 1 : j].y - lines[j].y) < 2.6 * Math.max(L.size, lines[j].size) && lines[j].cells.every((c, k) => Math.abs(c.x - L.cells[k].x) < Math.max(14, L.size * 1.6))) { rows.push(lines[j]); j++; }
      if (rows.length >= 2) { blocks.push({ type: 'table', rows: rows.map(r => r.cells.map(c => c.runs.map(x => x.text).join('').trim())) }); i = j; continue; }
    }
    const ratio = bodySize ? L.size / bodySize : 1;
    const level = ratio >= 1.5 ? 1 : ratio >= 1.25 ? 2 : (ratio >= 1.08 && L.bold && L.text.length < 90) || (L.bold && ratio >= 0.98 && L.text.length < 60 && L.cells.length === 1 && !/[.,;]$/.test(L.text)) ? 3 : 0;
    const flat = L.cells.flatMap(c => c.runs);
    if (level) {
      const next = lines[i + 1]; let text = L.text, k = i + 1;   // a heading that wraps onto the next line
      while (next && k < lines.length && lines[k].size && Math.abs(lines[k].size - L.size) < 0.5 && (lines[k - 1].y - lines[k].y) < 1.6 * L.size && lines[k].cells.length === 1 && text.length < 160) { text += ' ' + lines[k].text; k++; }
      blocks.push({ type: 'p', level, runs: [{ text }] }); i = k; continue;
    }
    const isList = BULLET.test(L.text);
    const para = { type: 'p', runs: flat.map(r => Object.assign({}, r)), list: isList }; let k = i + 1, prev = L;
    while (k < lines.length) {
      const N = lines[k];
      if (N.cells.length >= 2 || BULLET.test(N.text) || Math.abs(N.size - L.size) > L.size * 0.12) break;
      const gap = prev.y - N.y; if (gap > 1.75 * Math.max(prev.size, N.size) * 1.2 || gap < 0) break;
      if (isList && N.x0 <= L.x0 + 1) break;
      if (!isList && N.x0 > prev.x0 + 2.2 * L.size && prev.x1 < left + colW * 0.85) break;   // indented first line of a new paragraph
      if (!isList && prev.x1 < left + colW * 0.8) break;                                    // a line that stops short of the right edge ends the paragraph (a last line, or a list item)
      const nf = N.cells.flatMap(c => c.runs), tail = para.runs[para.runs.length - 1];
      if (tail && /[A-Za-zÀ-ɏ]-$/.test(tail.text) && /^[a-zß-ÿ]/.test(nf[0].text)) tail.text = tail.text.slice(0, -1);   // join a hyphenated word
      else if (tail && !/\s$/.test(tail.text) && !/^\s/.test(nf[0].text)) para.runs.push({ text: ' ', bold: tail.bold, italic: tail.italic });
      for (const r of nf) { const t = para.runs[para.runs.length - 1]; if (t && t.bold === r.bold && t.italic === r.italic) t.text += r.text; else para.runs.push(Object.assign({}, r)); }
      prev = N; k++;
    }
    para.runs = para.runs.filter(r => r.text !== ''); blocks.push(para); i = k;
  }
  return blocks;
}

/* pages -> blocks for buildDocx, one list per page (a page with { ocr: 'text' } becomes paragraphs of that text) */
function layoutPerPage(pages) {
  const sizes = []; for (const p of pages) for (const it of p.items || []) if (it.str && it.str.trim()) for (let n = 0; n < Math.min(it.str.length, 40); n++) sizes.push(Math.round((it.h || 10) * 2) / 2);
  const body = median(sizes) || 11;
  return { perPage: pages.map(p => typeof p.ocr === 'string' ? ocrBlocks(p.ocr) : pageBlocks(p, body)), bodySize: body };
}
function ocrBlocks(text) { return String(text).split(/\n\s*\n/).map(t => t.replace(/\s*\n\s*/g, ' ').trim()).filter(Boolean).map(t => ({ type: 'p', runs: [{ text: t }] })); }
function layoutDocument(pages) {
  const { perPage, bodySize } = layoutPerPage(pages), blocks = [];
  perPage.forEach((b, n) => { if (n > 0 && blocks.length && b.length) blocks.push({ type: 'pagebreak' }); blocks.push(...b); });
  return { blocks, perPage, hasText: blocks.some(b => b.type !== 'pagebreak'), bodySize };
}
/* the same blocks as plain text (tables as tab-separated rows) */
function blocksToText(blocks) { return blocks.map(b => b.type === 'table' ? b.rows.map(r => r.join('\t')).join('\n') : b.type === 'pagebreak' ? '\f' : b.runs.map(r => r.text).join('')).join('\n\n').replace(/\n\n\f\n\n/g, '\n\f\n'); }
module.exports = { layoutDocument, layoutPerPage, blocksToText, ocrBlocks, pageBlocks, toLines };
