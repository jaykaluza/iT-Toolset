'use strict';
/* Makes the app icons from Electron's own atom icon (build/electron-atom-256.png, taken from the Electron program file):
   the grey circle is recolored, blue for the standard edition (build/icon.ico) and red for the DRM edition (build/icon-drm.ico).
   Run from this folder:  node_modules/.bin/electron scripts/make-icons.js   The .ico files are committed; this only needs to run when the colors change. */
const { app, BrowserWindow } = require('electron');
const fs = require('fs'), path = require('path');
const SIZES = [16, 24, 32, 48, 64, 128, 256];
const EDITIONS = [['icon.ico', [0, 150, 214]], ['icon-drm.ico', [140, 21, 21]]];   // site blue #0096d6, site red #8c1515
const BG = [44, 46, 58];                                                           // the original circle color
function ico(pngs) {   // PNG-compressed ICO (Windows Vista and later)
  const head = Buffer.alloc(6); head.writeUInt16LE(0, 0); head.writeUInt16LE(1, 2); head.writeUInt16LE(pngs.length, 4);
  let off = 6 + 16 * pngs.length; const dir = [], data = [];
  for (const { size, png } of pngs) { const e = Buffer.alloc(16); e[0] = size >= 256 ? 0 : size; e[1] = size >= 256 ? 0 : size; e.writeUInt16LE(1, 4); e.writeUInt16LE(32, 6); e.writeUInt32LE(png.length, 8); e.writeUInt32LE(off, 12); off += png.length; dir.push(e); data.push(png); }
  return Buffer.concat([head, ...dir, ...data]);
}
const src = 'data:image/png;base64,' + fs.readFileSync(path.join(__dirname, '..', 'build', 'electron-atom-256.png')).toString('base64');
const code = (target, sizes) => `(async () => {
  const img = new Image(); img.src = ${JSON.stringify(src)}; await img.decode();
  const c = document.createElement('canvas'); c.width = c.height = 256; const x = c.getContext('2d'); x.drawImage(img, 0, 0);
  const d = x.getImageData(0, 0, 256, 256), p = d.data, bg = ${JSON.stringify(BG)}, tg = ${JSON.stringify(target)};
  const lum = (r, g, b) => 0.299 * r + 0.587 * g + 0.114 * b, lb = lum(...bg), lf = lum(207, 247, 255);
  for (let i = 0; i < p.length; i += 4) { if (!p[i + 3]) continue; const t = Math.max(0, Math.min(1, (lum(p[i], p[i + 1], p[i + 2]) - lb) / (lf - lb) * 1.25));
    for (let k = 0; k < 3; k++) p[i + k] = Math.round(tg[k] * (1 - t) + 255 * t); }
  x.putImageData(d, 0, 0);
  const out = {};
  for (const s of ${JSON.stringify(sizes)}) { const o = document.createElement('canvas'); o.width = o.height = s; const q = o.getContext('2d'); q.imageSmoothingQuality = 'high'; q.drawImage(c, 0, 0, s, s); out[s] = o.toDataURL('image/png').split(',')[1]; }
  return out; })()`;
app.whenReady().then(async () => {
  const win = new BrowserWindow({ show: false, webPreferences: { offscreen: true } });
  await win.loadURL('data:text/html,<body></body>');
  for (const [file, target] of EDITIONS) {
    const res = await win.webContents.executeJavaScript(code(target, SIZES));
    fs.writeFileSync(path.join(__dirname, '..', 'build', file), ico(SIZES.map(size => ({ size, png: Buffer.from(res[size], 'base64') }))));
    console.log('wrote', file);
  }
  app.quit();
});
