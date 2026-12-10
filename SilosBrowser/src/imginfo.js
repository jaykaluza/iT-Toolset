'use strict';
/* Look inside an image file without running or rendering it. Returns plain facts. */
const u16 = (b, o, le) => le ? b.readUInt16LE(o) : b.readUInt16BE(o), u32 = (b, o, le) => le ? b.readUInt32LE(o) : b.readUInt32BE(o);
function sniffTrailing(buf, start) {
  const n = buf.length - start; if (n <= 0) return null; const t = buf.subarray(start, start + 16); let what = 'unknown data';
  const s = t.toString('latin1');
  if (s.startsWith('PK')) what = 'a ZIP archive'; else if (s.startsWith('MZ')) what = 'a Windows program (.exe)'; else if (s.startsWith('%PDF')) what = 'a PDF'; else if (/^<\?php|^<script|^<html|^#!/i.test(s)) what = 'a script or web page'; else if (s.startsWith('Rar!')) what = 'a RAR archive'; else if (s.startsWith('\x7fELF')) what = 'a Linux program';
  return { bytes: n, what };
}
function parseExif(b) {
  const out = { make: '', model: '', software: '', date: '', gps: false, owner: '' };
  const i = b.indexOf('Exif\0\0'); if (i < 0) return null; const t = i + 6; if (t + 8 > b.length) return null;
  const le = b.toString('latin1', t, t + 2) === 'II'; const rd = o => ({ tag: u16(b, o, le), type: u16(b, o + 2, le), cnt: u32(b, o + 4, le), val: o + 8 });
  const str = e => { let off = e.cnt > 4 ? t + u32(b, e.val, le) : e.val; return b.toString('latin1', off, Math.min(off + e.cnt - 1, off + 80, b.length)).replace(/\0.*/, '').trim(); };
  try {
    const ifd = o => { const n = u16(b, t + o, le); const es = []; for (let k = 0; k < Math.min(n, 60); k++) es.push(rd(t + o + 2 + k * 12)); return es; };
    for (const e of ifd(u32(b, t + 4, le))) { if (e.tag === 0x010f) out.make = str(e); else if (e.tag === 0x0110) out.model = str(e); else if (e.tag === 0x0131) out.software = str(e); else if (e.tag === 0x0132) out.date = str(e); else if (e.tag === 0x013b) out.owner = str(e); else if (e.tag === 0x8825) out.gps = true; }
  } catch (e) { /* damaged exif */ }
  return out;
}
function analyze(buf) {
  const r = { size: buf.length, format: 'unknown', width: 0, height: 0, notes: [], exif: null, trailing: null, textChunks: [] };
  const add = (level, text) => r.notes.push({ level, text });
  const h = buf.subarray(0, 12).toString('latin1');
  if (buf[0] === 0x89 && h.slice(1, 4) === 'PNG') {
    r.format = 'PNG'; r.width = buf.readUInt32BE(16); r.height = buf.readUInt32BE(20); let o = 8;
    while (o + 12 <= buf.length) { const len = buf.readUInt32BE(o), type = buf.toString('latin1', o + 4, o + 8); if (type === 'tEXt' || type === 'iTXt' || type === 'zTXt') r.textChunks.push(buf.toString('latin1', o + 8, o + 8 + Math.min(len, 40)).split('\0')[0]); if (type === 'IEND') { r.trailing = sniffTrailing(buf, o + 12 + len); break; } o += 12 + len; }
  } else if (buf[0] === 0xff && buf[1] === 0xd8) {
    r.format = 'JPEG'; let o = 2; let last = 0;
    while (o + 4 < buf.length) { if (buf[o] !== 0xff) { o++; continue; } const m = buf[o + 1]; if (m === 0xd9) { last = o + 2; break; } if (m >= 0xc0 && m <= 0xcf && ![0xc4, 0xc8, 0xcc].includes(m) && !r.width) { r.height = buf.readUInt16BE(o + 5); r.width = buf.readUInt16BE(o + 7); } if (m === 0xe1 && !r.exif) r.exif = parseExif(buf.subarray(o + 4, o + 2 + buf.readUInt16BE(o + 2))); if (m === 0xda) { const e = buf.lastIndexOf(Buffer.from([0xff, 0xd9])); last = e >= 0 ? e + 2 : 0; break; } if (m === 0xd8 || (m >= 0xd0 && m <= 0xd7) || m === 0x01) { o += 2; continue; } o += 2 + buf.readUInt16BE(o + 2); }
    if (last) r.trailing = sniffTrailing(buf, last);
  } else if (h.startsWith('GIF8')) { r.format = 'GIF'; r.width = buf.readUInt16LE(6); r.height = buf.readUInt16LE(8); const e = buf.lastIndexOf(0x3b); if (e > 0 && e < buf.length - 1) r.trailing = sniffTrailing(buf, e + 1); }
  else if (h.startsWith('RIFF') && h.slice(8, 12) === 'WEBP') { r.format = 'WebP'; }
  else if (/^\s*(<\?xml|<svg)/i.test(buf.subarray(0, 200).toString('utf8'))) {
    r.format = 'SVG'; const t = buf.toString('utf8', 0, 200000);
    if (/<script/i.test(t)) add('high', 'This SVG image contains a script. Images do not need scripts; it could run code if opened as a page.');
    if (/\son\w+\s*=/i.test(t)) add('high', 'This SVG image has event handlers (onload=…) that run code.');
    if (/<foreignObject/i.test(t)) add('warn', 'This SVG can embed a web page inside the image.');
    if (/(href|src)\s*=\s*["']\s*(javascript|data:text\/html)/i.test(t)) add('high', 'This SVG links to executable content.');
  }
  else if (h.startsWith('BM')) { r.format = 'BMP'; r.width = buf.readInt32LE(18); r.height = Math.abs(buf.readInt32LE(22)); }
  if (r.format === 'unknown') add('warn', 'This does not look like an image file, whatever it is called.');
  if (r.width && r.height && r.width * r.height <= 4) add('warn', 'A ' + r.width + '×' + r.height + ' pixel image is almost always a tracking pixel: loading it tells a server you opened this page or email.');
  if (r.trailing) add(r.trailing.what === 'unknown data' ? 'warn' : 'high', r.trailing.bytes + ' bytes are hidden after the end of the picture (' + r.trailing.what + '). Pictures sometimes carry a payload this way.');
  if (r.exif) { if (r.exif.gps) add('warn', 'This photo contains GPS coordinates: where it was taken.'); const who = [r.exif.make, r.exif.model].filter(Boolean).join(' '); if (who) add('info', 'Taken with: ' + who + (r.exif.date ? ' on ' + r.exif.date : '') + '.'); if (r.exif.owner) add('info', 'Owner name recorded: ' + r.exif.owner + '.'); if (r.exif.software) add('info', 'Edited with: ' + r.exif.software + '.'); }
  if (r.textChunks.length) add('info', 'Embedded text fields: ' + [...new Set(r.textChunks)].slice(0, 6).join(', ') + '.');
  return r;
}
module.exports = { analyze, parseExif };
