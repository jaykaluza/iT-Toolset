'use strict';
/* Draws the Silos icon (three silos on a base line) and writes build/icon.ico (standard edition, blue) and build/icon-drm.ico (DRM edition, red).
   Run from this folder:  node_modules/.bin/electron scripts/make-icons.js   The .ico files are committed; this only needs to run when the design changes. */
const { app, BrowserWindow } = require('electron');
const fs = require('fs'), path = require('path');
const SIZES = [16, 24, 32, 48, 64, 128, 256];
const svg = (bg, size) => `<svg xmlns="http://www.w3.org/2000/svg" width="${size}" height="${size}" viewBox="0 0 64 64"><circle cx="32" cy="32" r="32" fill="${bg}"/>` +
  `<g transform="translate(6.4 5.6) scale(1.6)" fill="none" stroke="#fff" stroke-width="2.3" stroke-linecap="round" stroke-linejoin="round"><path d="M4 26V13a3 3 0 0 1 6 0v13M13 26V10a3 3 0 0 1 6 0v16M22 26V13a3 3 0 0 1 6 0v13M3 26h26"/></g></svg>`;
function ico(pngs) {   // PNG-compressed ICO (Windows Vista and later)
  const head = Buffer.alloc(6); head.writeUInt16LE(0, 0); head.writeUInt16LE(1, 2); head.writeUInt16LE(pngs.length, 4);
  let off = 6 + 16 * pngs.length; const dir = [], data = [];
  for (const { size, png } of pngs) { const e = Buffer.alloc(16); e[0] = size >= 256 ? 0 : size; e[1] = size >= 256 ? 0 : size; e.writeUInt16LE(1, 4); e.writeUInt16LE(32, 6); e.writeUInt32LE(png.length, 8); e.writeUInt32LE(off, 12); off += png.length; dir.push(e); data.push(png); }
  return Buffer.concat([head, ...dir, ...data]);
}
app.whenReady().then(async () => {
  const win = new BrowserWindow({ show: false, width: 256, height: 256, useContentSize: true, transparent: true, frame: false, webPreferences: { offscreen: true } });
  for (const [file, bg] of [['icon.ico', '#0096d6'], ['icon-drm.ico', '#8c1515']]) {
    const pngs = [];
    for (const size of SIZES) {
      win.setContentSize(size, size);
      await win.loadURL('data:text/html,' + encodeURIComponent('<body style="margin:0;background:transparent">' + svg(bg, size) + '</body>'));
      await new Promise(r => setTimeout(r, 250));
      const img = await win.webContents.capturePage({ x: 0, y: 0, width: size, height: size });
      pngs.push({ size, png: img.toPNG() });
    }
    fs.writeFileSync(path.join(__dirname, '..', 'build', file), ico(pngs));
    console.log('wrote', file, SIZES.length, 'sizes');
  }
  app.quit();
});
