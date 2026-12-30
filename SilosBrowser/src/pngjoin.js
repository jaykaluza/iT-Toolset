'use strict';
/* Joins PNG pictures of the same width, top to bottom, into one PNG file on disk. The pictures are never unpacked into memory: their rows are
   streamed from one file to the next, so the height does not matter. Only the first row of each picture is rewritten, because a PNG row may be
   stored as the difference from the row above it, and for a first row that was "nothing". */
const fs = require('fs'), zlib = require('zlib');
const { once } = require('events');
const SIG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const CHANNELS = { 0: 1, 2: 3, 4: 2, 6: 4 };   // palette pictures (3) are refused: their palettes may differ
const COLOUR = new Set(['sRGB', 'iCCP', 'gAMA', 'cHRM', 'pHYs']);   // how the colours are meant; kept from the first picture

function parse(buf) {
  if (buf.length < 45 || !buf.subarray(0, 8).equals(SIG)) throw new Error('not a PNG picture');
  const idat = [], extra = []; let head = null;
  for (let p = 8; p + 12 <= buf.length;) {
    const len = buf.readUInt32BE(p), type = buf.toString('latin1', p + 4, p + 8); if (p + 12 + len > buf.length) throw new Error('a picture is incomplete');
    const data = buf.subarray(p + 8, p + 8 + len); p += 12 + len;
    if (type === 'IHDR') head = data; else if (type === 'IDAT') idat.push(data); else if (COLOUR.has(type)) extra.push([type, data]); else if (type === 'IEND') break;
  }
  if (!head || !idat.length) throw new Error('a picture is incomplete');
  const depth = head[8], colour = head[9];
  if (!CHANNELS[colour] || (depth !== 8 && depth !== 16) || head[12]) throw new Error('this kind of PNG cannot be joined');
  const bpp = CHANNELS[colour] * depth / 8, width = head.readUInt32BE(0);
  return { width, height: head.readUInt32BE(4), kind: depth + '/' + colour, tail: head.subarray(8, 13), bpp, row: 1 + width * bpp, idat, extra };
}
/* a first row, stored relative to nothing, written out as plain values */
function plainRow(row, bpp) {
  const f = row[0]; if (f > 4) throw new Error('a picture is damaged');
  if (f === 1 || f === 4) for (let i = 1 + bpp; i < row.length; i++) row[i] = (row[i] + row[i - bpp]) & 255;   // with nothing above, "Paeth" is the same as "left"
  else if (f === 3) for (let i = 1 + bpp; i < row.length; i++) row[i] = (row[i] + (row[i - bpp] >> 1)) & 255;
  row[0] = 0; return row;
}
function chunk(type, data) {
  const b = Buffer.allocUnsafe(12 + data.length); b.writeUInt32BE(data.length, 0); b.write(type, 4, 'latin1'); data.copy(b, 8);
  b.writeUInt32BE(zlib.crc32(b.subarray(4, 8 + data.length)) >>> 0, 8 + data.length); return b;
}
const peekKind = file => { const fd = fs.openSync(file, 'r'); try { const b = Buffer.alloc(33); fs.readSync(fd, b, 0, 33, 0); return b.readUInt32BE(16) + ' ' + b[24] + '/' + b[25]; } finally { fs.closeSync(fd); } };
const sameKind = files => new Set(files.map(peekKind)).size === 1;

/* files: PNG paths; heights: their heights; out: the file to write; onPart(i): progress. The file appears under its name only when complete. */
async function joinPngs(files, heights, out, onPart) {
  const tmp = out + '.part', ws = fs.createWriteStream(tmp), z = zlib.createDeflate({ level: 4 }); let bad = null, bytes = 0;
  const fail = e => { bad = bad || e; }; ws.on('error', fail); z.on('error', fail);
  const put = async b => { if (bad) throw bad; bytes += b.length; if (!ws.write(b)) await Promise.race([once(ws, 'drain'), once(ws, 'close')]); if (bad) throw bad; };
  try {
    const H = heights.reduce((a, b) => a + b, 0); let first = null, pump = null;
    for (let i = 0; i < files.length; i++) {
      if (onPart) onPart(i);
      const p = parse(await fs.promises.readFile(files[i])); if (p.height !== heights[i]) throw new Error('the slices do not line up');
      if (!first) {
        first = p; const head = Buffer.alloc(13); head.writeUInt32BE(p.width, 0); head.writeUInt32BE(H, 4); p.tail.copy(head, 8);
        await put(SIG); await put(chunk('IHDR', head)); for (const [t, d] of p.extra) await put(chunk(t, d));
        pump = (async () => { for await (const c of z) await put(chunk('IDAT', c)); })(); pump.catch(e => { fail(e); z.destroy(); });
      } else if (p.width !== first.width || p.kind !== first.kind) throw new Error('the slices do not line up');
      const inf = zlib.createInflate({ chunkSize: 262144 }); inf.on('error', fail);
      (async () => { for (const d of p.idat) if (!inf.write(d)) await once(inf, 'drain'); inf.end(); })().catch(fail);
      let start = [], have = 0, got = 0;   // the first row, until it is complete
      for await (let c of inf) {
        got += c.length;
        if (start) { start.push(c); have += c.length; if (have < p.row) continue; c = Buffer.concat(start); start = null; plainRow(c.subarray(0, p.row), p.bpp); }
        if (bad) throw bad; if (!z.write(c)) await Promise.race([once(z, 'drain'), once(z, 'close')]);
      }
      if (bad) throw bad; if (got !== p.row * p.height) throw new Error('a picture is incomplete');
    }
    z.end(); await pump; await put(chunk('IEND', Buffer.alloc(0)));
    ws.end(); await once(ws, 'close'); if (bad) throw bad;
    fs.renameSync(tmp, out); return bytes;
  } catch (e) { z.destroy(); ws.destroy(); if (!ws.closed) await once(ws, 'close').catch(() => {}); fs.rmSync(tmp, { force: true }); throw bad || e; }
}
module.exports = { joinPngs, sameKind, parse };
