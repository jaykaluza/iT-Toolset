'use strict';
/* A small GIF writer for "Save image as... GIF": one still frame, a fixed 256-colour palette (a 6x6x6 colour cube, 39 greys and one transparent entry), no dithering.
   Input is raw pixels (BGRA, as Electron's nativeImage gives them). GIF itself is limited to 256 colours, so photos look flatter than as JPEG. */
const GREYS = 39, TRANSPARENT = 255;
function palette() {
  const p = Buffer.alloc(256 * 3);
  for (let i = 0; i < 216; i++) { p[i * 3] = Math.floor(i / 36) * 51; p[i * 3 + 1] = Math.floor((i % 36) / 6) * 51; p[i * 3 + 2] = (i % 6) * 51; }
  for (let g = 0; g < GREYS; g++) { const v = Math.round(g * 255 / (GREYS - 1)); p[(216 + g) * 3] = p[(216 + g) * 3 + 1] = p[(216 + g) * 3 + 2] = v; }
  return p;
}
function indexPixels(bgra, w, h) {
  const out = Buffer.alloc(w * h); let transparent = false;
  for (let i = 0, j = 0; i < w * h; i++, j += 4) {
    const b = bgra[j], g = bgra[j + 1], r = bgra[j + 2], a = bgra[j + 3];
    if (a < 128) { out[i] = TRANSPARENT; transparent = true; continue; }
    const mx = Math.max(r, g, b), mn = Math.min(r, g, b);
    out[i] = mx - mn < 10 ? 216 + Math.round(((r + g + b) / 3) * (GREYS - 1) / 255) : Math.round(r / 51) * 36 + Math.round(g / 51) * 6 + Math.round(b / 51);
  }
  return { idx: out, transparent };
}
function lzw(idx) {   // minimum code size 8
  const MIN = 8, CLEAR = 256, EOI = 257; const bytes = []; let cur = 0, nb = 0;
  const put = (code, size) => { cur |= code << nb; nb += size; while (nb >= 8) { bytes.push(cur & 255); cur >>>= 8; nb -= 8; } };
  let size = MIN + 1, next = 258, dict = new Map(); put(CLEAR, size);
  let prefix = idx[0];
  for (let i = 1; i < idx.length; i++) {
    const c = idx[i], key = prefix * 256 + c, hit = dict.get(key);
    if (hit !== undefined) { prefix = hit; continue; }
    put(prefix, size);
    if (next < 4096) { dict.set(key, next++); if (next > (1 << size) && size < 12) size++; }
    else { put(CLEAR, size); dict = new Map(); size = MIN + 1; next = 258; }
    prefix = c;
  }
  put(prefix, size); put(EOI, size); if (nb > 0) bytes.push(cur & 255);
  return Buffer.from(bytes);
}
function encodeGif(bgra, w, h) {
  if (!(w > 0 && h > 0 && w <= 65535 && h <= 65535) || bgra.length < w * h * 4) throw new Error('bad picture size');
  const { idx, transparent } = indexPixels(bgra, w, h), parts = [];
  const hd = Buffer.alloc(13); hd.write('GIF89a', 0, 'ascii'); hd.writeUInt16LE(w, 6); hd.writeUInt16LE(h, 8); hd[10] = 0xf7; hd[11] = 0; hd[12] = 0; parts.push(hd, palette());
  if (transparent) parts.push(Buffer.from([0x21, 0xf9, 4, 1, 0, 0, TRANSPARENT, 0]));
  const im = Buffer.alloc(10); im[0] = 0x2c; im.writeUInt16LE(w, 5); im.writeUInt16LE(h, 7); parts.push(im, Buffer.from([8]));
  const data = lzw(idx); for (let o = 0; o < data.length; o += 255) { const n = Math.min(255, data.length - o); parts.push(Buffer.from([n]), data.subarray(o, o + n)); }
  parts.push(Buffer.from([0, 0x3b]));
  return Buffer.concat(parts);
}
module.exports = { encodeGif };
