'use strict';
/* Checks for screenshots made by scrolling. Pictures are raw bitmaps, 4 bytes a pixel. Nothing here changes a picture. */
const COLS = 96, NEAR = 24;   // points compared in each row, and how different a colour may be (moving parts and soft edges)
const cols = w => Array.from({ length: COLS }, (_, i) => Math.floor((i + 0.5) * w / COLS) * 4);

/* Strips across the whole width that still have the empty window colour: the browser had not drawn them yet. rgb: [r, g, b]. Returns [{ y, h }]. */
function undrawn(bmp, stride, w, h, rgb, minRows) {
  const out = [], xs = cols(w), R = rgb[0], G = rgb[1], B = rgb[2]; let run = 0;
  for (let y = 0; y <= h; y++) {
    let empty = y < h;
    for (let i = 0; empty && i < COLS; i++) { const o = y * stride + xs[i]; if (bmp[o] !== B || bmp[o + 1] !== G || bmp[o + 2] !== R) empty = false; }
    if (empty) run++; else { if (run >= (minRows || 4)) out.push({ y: y - run, h: run }); run = 0; }
  }
  return out;
}
/* the points of each row where the colour changes: text, edges, pictures. Plain background matches plain background anywhere, so only these points decide. */
function edges(p, stride, h, xs) {
  const act = new Uint8Array(h * COLS), busy = new Uint8Array(h);
  for (let y = 0; y < h; y++) { const o = y * stride; let n = 0; for (let i = 1; i < COLS; i++) { const q = o + xs[i], r = o + xs[i - 1]; if (Math.abs(p[q] - p[r]) + Math.abs(p[q + 1] - p[r + 1]) + Math.abs(p[q + 2] - p[r + 2]) > NEAR) { act[y * COLS + i] = 1; n++; } } busy[y] = n > 2 ? 1 : 0; }
  return { act, busy };
}
function rowSame(a, ay, ea, b, by, eb, stride, xs) {
  const ao = ay * stride, bo = by * stride, ka = ay * COLS, kb = by * COLS; let bad = 0, n = 0, badAt = 0;
  for (let i = 0; i < COLS; i++) {
    const x = xs[i], e = ea.act[ka + i] | eb.act[kb + i]; n += e;
    if (Math.abs(a[ao + x] - b[bo + x]) > NEAR || Math.abs(a[ao + x + 1] - b[bo + x + 1]) > NEAR || Math.abs(a[ao + x + 2] - b[bo + x + 2]) > NEAR) { badAt += e; if (++bad > COLS / 4) return false; }
  }
  return badAt <= n / 4;
}

/* Row ay of `a` and row by of `b` are the marker in two screens. Are the rows from there down the same picture (n rows at most)? Returns { off, ok }: off corrects rounding (2 rows at most). */
function agree(a, ay, b, by, n, stride, w, h) {
  n = Math.min(n, h - ay, h - by); const xs = cols(w); if (n < 8) return { off: 0, ok: true };
  const cut = (p, y) => p.subarray(Math.max(0, y) * stride, Math.min(h, y + n + 4) * stride), y0 = Math.max(0, by - 2), A = cut(a, ay), B = cut(b, y0), ea = edges(A, stride, A.length / stride, xs), eb = edges(B, stride, B.length / stride, xs);
  let best = 0, bs = -1, any = false;
  for (const off of [0, 1, -1, 2, -2]) {
    const s0 = by + off - y0; if (s0 < 0) continue; let telling = 0, good = 0;
    for (let y = 0; y < n && (s0 + y + 1) * stride <= B.length; y++) if (ea.busy[y] || eb.busy[s0 + y]) { telling++; if (rowSame(A, y, ea, B, s0 + y, eb, stride, xs)) good++; }
    if (telling < 4) continue; any = true; const v = good / telling; if (v > bs + 0.02) { bs = v; best = off; }
  }
  return any ? { off: bs >= 0.7 ? best : 0, ok: bs >= 0.7 } : { off: 0, ok: true };   // nothing but plain background: the marker decides
}
module.exports = { undrawn, agree };
