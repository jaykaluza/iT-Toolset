const { _electron: electron } = require('playwright'); const http = require('http'), path = require('path'), os = require('os'), fs = require('fs'), QR = require('qrcode');
(async () => {
  const qrPng = await QR.toBuffer('https://micr0soft-login.xyz/verify?u=a', { width: 260 });
  const srv = http.createServer((q, r) => { if (q.url === '/c.png') { r.setHeader('content-type', 'image/png'); r.end(qrPng); return; } r.setHeader('content-type', 'text/html'); r.end('<title>Attachment</title><body style="margin:0;padding:30px"><h2>Invoice</h2><img src="/c.png" style="display:block"></body>'); });
  await new Promise(r => srv.listen(0, '127.0.0.1', r)); const base = 'http://127.0.0.1:' + srv.address().port;
  const app = await electron.launch({ executablePath: path.resolve('node_modules/electron/dist/electron'), args: ['.', '--no-sandbox', '--user-data-dir=' + fs.mkdtempSync(path.join(os.tmpdir(), 'ud-'))], env: { ...process.env, SILO_TEST: '1' } });
  const win = await app.firstWindow(); await win.waitForSelector('#addr'); let fails = 0; const wait = ms => new Promise(r => setTimeout(r, ms));
  const chk = (n, ok, e) => { console.log((ok ? 'PASS ' : 'FAIL ') + n + (e ? ' ' + e : '')); if (!ok) fails++; };
  const inv = (ch, ...a) => win.evaluate(([ch, a]) => window.silo.invoke(ch, ...a), [ch, a]);
  const aid = () => app.evaluate(() => global.__silo.stateForUi().activeId);
  await app.evaluate((el) => { global.__menus = []; el.Menu.prototype.popup = function () { global.__menus.push(this); }; });
  await inv('nav:go', await aid(), base + '/'); await wait(2000);
  // holding the mouse button no longer scans anything
  const ev = (type, x, y, b) => app.evaluate((el, a) => { const t = [...global.__silo.tabs.values()][0]; t.wc.sendInputEvent({ type: a.ty, x: a.x, y: a.y, button: a.b, clickCount: 1 }); }, { ty: type, x, y, b });
  await ev('mouseDown', 700, 400, 'left'); await wait(1800); await ev('mouseUp', 700, 400, 'left'); await wait(1200);
  let t = await inv('threat:get'); chk('holding the left button on the page scans nothing', !(t.results || []).length && !(await win.isVisible('#panel')));
  // the right-click menu offers the scan
  await ev('mouseDown', 700, 400, 'right'); await ev('mouseUp', 700, 400, 'right'); await wait(900);
  const labels = await app.evaluate(() => global.__menus[global.__menus.length - 1].items.map(i => i.label));
  chk('the right-click menu offers "Scan this page for QR codes" and "Check this page\'s safety"', labels.includes('Scan this page for QR codes') && labels.includes('Check this page\u2019s safety'), JSON.stringify(labels));
  await app.evaluate(() => { const m = global.__menus[global.__menus.length - 1]; m.items.find(i => i.label === 'Scan this page for QR codes').click(); }); await wait(2500);
  t = await inv('threat:get'); chk('choosing it reads the QR code', (t.results || []).some(r => r.text === 'https://micr0soft-login.xyz/verify?u=a'), JSON.stringify((t.results || []).map(r => r.text)));
  chk('and opens the result panel with a red Threat header', await win.isVisible('#panel') && (await win.locator('#pbody .fold.danger .vp', { hasText: 'Threat' }).count()) >= 1);
  // every scan starts with an empty list: scanning again shows one result, not two
  await app.evaluate(() => { const m = global.__menus[global.__menus.length - 1]; m.items.find(i => i.label === 'Scan this page for QR codes').click(); }); await wait(2500);
  t = await inv('threat:get'); chk('scanning again clears the previous results (still one QR result)', (t.results || []).filter(r => r.text === 'https://micr0soft-login.xyz/verify?u=a').length === 1 && (t.results || []).length === 1, JSON.stringify((t.results || []).map(r => r.text)));
  await win.evaluate(() => window.silo.invoke('qr:page')); await wait(2500);
  t = await inv('threat:get'); chk('the Scan this page button clears them too', (t.results || []).length === 1, String((t.results || []).length));
  // a scan of a very busy picture must not freeze the browser
  const lag = await app.evaluate(async (el) => { const { nativeImage } = el; const w = 2560, h = 1440, b = Buffer.alloc(w * h * 4); for (let i = 0; i < b.length; i += 4) { const v = (Math.imul(i / 4, 2654435761) >>> 24) & 255; b[i] = b[i + 1] = b[i + 2] = v; b[i + 3] = 255; }
    const img = nativeImage.createFromBitmap(b, { width: w, height: h }); let last = Date.now(), max = 0; const iv = setInterval(() => { const n = Date.now(); max = Math.max(max, n - last); last = n; }, 50);
    const t0 = Date.now(); await global.__silo.scanAsync(img, 'test'); clearInterval(iv); return { max, ms: Date.now() - t0 }; });
  chk('a very busy picture is scanned without freezing the app (longest stall under 1 s)', lag.max < 1000, JSON.stringify(lag));
  await app.close(); srv.close(); process.exit(fails ? 1 : 0);
})().catch(e => { console.error('ERR', e); process.exit(2); });
