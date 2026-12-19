const { _electron: electron } = require('playwright'); const path = require('path'), os = require('os'), fs = require('fs');
/* a saved screenshot PDF is split into A4-shaped pages (or one long page when asked) */
(async () => {
  const app = await electron.launch({ executablePath: path.resolve('node_modules/electron/dist/electron'), args: ['.', '--no-sandbox', '--user-data-dir=' + fs.mkdtempSync(path.join(os.tmpdir(), 'ud-'))], env: { ...process.env, SILO_TEST: '1' } });
  await app.firstWindow(); let fails = 0;
  const chk = (n, ok, e) => { console.log((ok ? 'PASS ' : 'FAIL ') + n + (e ? ' ' + e : '')); if (!ok) fails++; };
  const r = await app.evaluate((el) => { const { nativeImage } = el; const w = 1000, h = 4200, b = Buffer.alloc(w * h * 4, 200); const png = nativeImage.createFromBitmap(b, { width: w, height: h }).toPNG();
    const pages = x => { const s = x.toString('latin1'); return { n: (s.match(/\/Type \/Page /g) || []).length, boxes: [...s.matchAll(/\/MediaBox \[0 0 (\d+) ([\d.]+)\]/g)].map(m => +m[2]) }; };
    return { pdf: pages(global.__silo.shotConvert(png, 'pdf')), one: pages(global.__silo.shotConvert(png, 'pdf1')) }; });
  chk('PDF (pages): 3 A4-shaped pages for a 1000 x 4200 picture', r.pdf.n === 3 && Math.abs(r.pdf.boxes[0] - 842) <= 1 && Math.abs(r.pdf.boxes[1] - 842) <= 1, JSON.stringify(r.pdf));
  const r2 = await app.evaluate((el) => { const { nativeImage } = el; const w = 1000, h = 4200, b = Buffer.alloc(w * h * 4, 200); const png = nativeImage.createFromBitmap(b, { width: w, height: h }).toPNG();
    global.__silo.setShotPagePx(1400); const s = global.__silo.shotConvert(png, 'pdf').toString('latin1'); return { n: (s.match(/\/Type \/Page /g) || []).length, boxes: [...s.matchAll(/\/MediaBox \[0 0 (\d+) ([\d.]+)\]/g)].map(m => +m[2]) }; });
  chk('PDF (pages) with a chosen page length (1400 px): 3 pages of 833 pt', r2.n === 3 && Math.abs(r2.boxes[0] - 833) <= 2, JSON.stringify(r2));
  chk('PDF (one long page): a single page', r.one.n === 1 && r.one.boxes[0] > 2000, JSON.stringify(r.one));
  await app.close(); process.exit(fails ? 1 : 0);
})().catch(e => { console.error('ERR', e); process.exit(2); });
