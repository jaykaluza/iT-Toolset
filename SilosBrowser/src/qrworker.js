/* Reads QR codes in a separate process, so a busy picture (a page full of small text) can take as long as it likes without freezing the browser. */
const qr = require('./qr');
process.parentPort.on('message', ev => {
  const m = ev.data || {}; let hits = [];
  try { hits = qr.scanRgba(Buffer.from(m.rgba.buffer, m.rgba.byteOffset, m.rgba.byteLength), m.w, m.h, 6); } catch (e) { /* unreadable */ }
  process.parentPort.postMessage({ id: m.id, hits });
});
