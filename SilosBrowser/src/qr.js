'use strict';
const jsQR = require('jsqr');
/* rgba: Uint8ClampedArray, w*h*4. Finds up to `max` QR codes by blanking each one after reading it. */
function scanRgba(rgba, w, h, max) {
  const out = []; max = max || 6; const data = new Uint8ClampedArray(rgba);
  for (let i = 0; i < max; i++) {
    const r = jsQR(data, w, h, { inversionAttempts: 'attemptBoth' }); if (!r) break;
    const L = r.location; const xs = [L.topLeftCorner, L.topRightCorner, L.bottomLeftCorner, L.bottomRightCorner].map(p => p.x), ys = [L.topLeftCorner, L.topRightCorner, L.bottomLeftCorner, L.bottomRightCorner].map(p => p.y);
    const x0 = Math.max(0, Math.floor(Math.min(...xs)) - 4), x1 = Math.min(w, Math.ceil(Math.max(...xs)) + 4), y0 = Math.max(0, Math.floor(Math.min(...ys)) - 4), y1 = Math.min(h, Math.ceil(Math.max(...ys)) + 4);
    out.push({ text: r.data, bytes: r.binaryData ? r.binaryData.length : 0, box: { x: x0, y: y0, w: x1 - x0, h: y1 - y0 } });
    for (let y = y0; y < y1; y++) for (let x = x0; x < x1; x++) { const k = (y * w + x) * 4; data[k] = data[k + 1] = data[k + 2] = 127; data[k + 3] = 255; }
  }
  return out;
}
/* Electron nativeImage.toBitmap() is BGRA; jsQR wants RGBA. */
function bgraToRgba(buf) { const o = new Uint8ClampedArray(buf.length); for (let i = 0; i < buf.length; i += 4) { o[i] = buf[i + 2]; o[i + 1] = buf[i + 1]; o[i + 2] = buf[i]; o[i + 3] = buf[i + 3]; } return o; }
/* What is inside the code? Never trust it: classify only. */
function classify(text) {
  const t = String(text || '').trim(); let kind = 'text', detail = {};
  if (/^https?:\/\//i.test(t)) kind = 'url';
  else if (/^(javascript|data|vbscript):/i.test(t)) kind = 'code';
  else if (/^otpauth:\/\//i.test(t)) kind = 'otp';
  else if (/^WIFI:/i.test(t)) { kind = 'wifi'; const g = k => (t.match(new RegExp('(?:^|;|:)' + k + ':((?:\\\\.|[^;])*)', 'i')) || [])[1] || ''; detail = { ssid: g('S'), security: g('T'), hidden: /H:true/i.test(t), hasPassword: !!g('P') }; }
  else if (/^(mailto|tel|sms|smsto|mms):/i.test(t)) kind = t.split(':')[0].toLowerCase();
  else if (/^BEGIN:VCARD/i.test(t)) kind = 'contact';
  else if (/^(bitcoin|ethereum|litecoin|monero|upi|bitcoincash):/i.test(t)) kind = 'payment';
  else if (/^(geo):/i.test(t)) kind = 'geo';
  else if (/^BEGIN:VEVENT|^BEGIN:VCALENDAR/i.test(t)) kind = 'event';
  else if (/^[\w.-]+\.[a-z]{2,}(\/\S*)?$/i.test(t)) { kind = 'url'; }
  return { kind, detail };
}
module.exports = { scanRgba, bgraToRgba, classify };
