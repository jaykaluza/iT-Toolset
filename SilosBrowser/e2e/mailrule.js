const { _electron: electron } = require('playwright'); const http = require('http'), path = require('path'), os = require('os'), fs = require('fs');
/* Outlook on the web: our menu stays off the email list and shows only in the reading pane (a frame) */
(async () => {
  const srv = http.createServer((q, r) => { r.setHeader('content-type', 'text/html');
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
  await app.close(); srv.close(); process.exit(fails ? 1 : 0);
})().catch(e => { console.error('ERR', e); process.exit(2); });
