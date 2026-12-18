const { _electron: electron } = require('playwright'); const http = require('http'), path = require('path'), os = require('os'), fs = require('fs');
/* Outlook on the web: our menu stays off the email list and shows only in the reading pane (a frame) */
const PDF = Buffer.from('%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 400 400]>>endobj\ntrailer<</Size 4/Root 1 0 R>>\n%%EOF\n');
(async () => {
  const srv = http.createServer((q, r) => { if (q.url === '/t.pdf') { r.setHeader('content-type', 'application/pdf'); r.end(PDF); return; } if (q.url === '/pdfpane') { r.setHeader('content-type', 'text/html'); r.end('<title>Mail</title><body style="margin:0"><div style="height:200px;background:#eee">email list</div><embed src="/t.pdf" type="application/pdf" style="width:100%;height:300px"><script>document.addEventListener("contextmenu",e=>e.preventDefault(),true)</script></body>'); return; } r.setHeader('content-type', 'text/html');
    if (q.url === '/dialog') { r.end('<title>Mail</title><body style="margin:0"><div id="list" style="height:200px;background:#eee">email list</div><div role="dialog" aria-modal="true" style="position:fixed;left:200px;top:220px;width:600px;height:300px;background:#ffe"><div id="pg" style="margin:20px;height:240px;background:#fff">attachment preview, PDF page drawn by Outlook</div></div><script>document.addEventListener("contextmenu",e=>e.preventDefault(),true)</script></body>'); return; }
    r.end('<title>Mail</title><body style="margin:0"><div id="list" style="height:200px;background:#eee">email list</div><iframe style="width:100%;height:300px;border:0" srcdoc="<body>reading pane<script>document.addEventListener(\'contextmenu\',e=>e.preventDefault(),true)</script></body>"></iframe><script>document.addEventListener("contextmenu",e=>e.preventDefault(),true)</script></body>'); });
  await new Promise(r => srv.listen(0, '127.0.0.1', r)); const base = 'http://127.0.0.1:' + srv.address().port;
  const app = await electron.launch({ executablePath: path.resolve('node_modules/electron/dist/electron'), args: ['.', '--no-sandbox', '--user-data-dir=' + fs.mkdtempSync(path.join(os.tmpdir(), 'ud-'))], env: { ...process.env, SILO_TEST: '1', SILO_TEST_MAILHOST: '127.0.0.1' } });
  const win = await app.firstWindow(); await win.waitForSelector('#addr'); let fails = 0; const wait = ms => new Promise(r => setTimeout(r, ms));
  const chk = (n, ok, e) => { console.log((ok ? 'PASS ' : 'FAIL ') + n + (e ? ' ' + e : '')); if (!ok) fails++; };
  const inv = (ch, ...a) => win.evaluate(([ch, a]) => window.silo.invoke(ch, ...a), [ch, a]);
  const aid = () => app.evaluate(() => global.__silo.stateForUi().activeId);
  await app.evaluate((el) => { global.__menus = []; el.Menu.prototype.popup = function () { global.__menus.push(this.items.map(i => i.label)); }; });
  const rclick = (y) => app.evaluate((x, yy) => { const t = [...global.__silo.tabs.values()][0]; t.wc.sendInputEvent({ type: 'mouseDown', x: 100, y: yy, button: 'right', clickCount: 1 }); t.wc.sendInputEvent({ type: 'mouseUp', x: 100, y: yy, button: 'right', clickCount: 1 }); }, y);
  await inv('nav:go', await aid(), base + '/'); await wait(1800);
  await rclick(100); await wait(1200);
  chk('right-click on the email list: no menu of ours', (await app.evaluate(() => global.__menus.length)) === 0);
  await rclick(350); await wait(1200);
  const m = await app.evaluate(() => global.__menus);
  chk('right-click in the reading pane (a frame): our menu', m.length === 1 && m[0].includes('Scan this page for QR codes'), JSON.stringify(m));
  // the attachment preview window (a dialog drawn by Outlook): a right-click on the document gives a menu, the list behind it does not
  await inv('nav:go', await aid(), base + '/dialog'); await wait(1500); await app.evaluate(() => { global.__menus.length = 0; });
  await rclick(100); await wait(1200); const dm1 = await app.evaluate(() => global.__menus.length);
  await app.evaluate((x) => { const t = [...global.__silo.tabs.values()][0]; t.wc.sendInputEvent({ type: 'mouseDown', x: 400, y: 350, button: 'right', clickCount: 1 }); t.wc.sendInputEvent({ type: 'mouseUp', x: 400, y: 350, button: 'right', clickCount: 1 }); }); await wait(1300);
  const dm2 = await app.evaluate(() => global.__menus);
  chk('right-click on the email list behind the preview: no menu of ours', dm1 === 0, String(dm1));
  chk('right-click on the document in Outlook\'s attachment preview: our menu', dm2.length === 1 && dm2[0].includes('Scan this page for QR codes'), JSON.stringify(dm2));
  // a PDF shown inside the page (an attachment preview) is not Outlook's own area: right-click there must give a menu
  await inv('nav:go', await aid(), base + '/pdfpane'); await wait(3500); await app.evaluate(() => { global.__menus.length = 0; });
  await rclick(350); await wait(1500);
  const pm = await app.evaluate(() => global.__menus);
  chk('right-click on a PDF shown inside the Outlook page gives a menu', pm.length >= 1, JSON.stringify(pm));
  await app.close(); srv.close(); process.exit(fails ? 1 : 0);
})().catch(e => { console.error('ERR', e); process.exit(2); });
