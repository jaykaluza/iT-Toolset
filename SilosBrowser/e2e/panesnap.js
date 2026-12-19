const { _electron: electron } = require('playwright'); const http = require('http'), path = require('path'), os = require('os'), fs = require('fs');
/* after a click inside a frame (a mail reading pane), a plain screenshot is of that frame only */
(async () => {
  const srv = http.createServer((q, r) => { r.setHeader('content-type', 'text/html');
    if (q.url === '/div') { r.end('<title>Mail2</title><body style="margin:0;overflow:hidden"><div style="height:150px;background:#ddd">toolbar</div><div style="position:absolute;left:300px;top:150px;width:500px;height:400px;overflow:auto;background:#cfe">' + '<p style="height:60px">line</p>'.repeat(30) + '</div></body>'); return; }
    r.end('<title>Mail</title><body style="margin:0"><div style="height:150px;background:#ddd">toolbar and list</div><iframe style="position:absolute;left:300px;top:150px;width:500px;height:400px;border:0" srcdoc="<body style=\'background:#cfe\'>reading pane</body>"></iframe></body>'); });
  await new Promise(r => srv.listen(0, '127.0.0.1', r)); const base = 'http://127.0.0.1:' + srv.address().port;
  const app = await electron.launch({ executablePath: path.resolve('node_modules/electron/dist/electron'), args: ['.', '--no-sandbox', '--user-data-dir=' + fs.mkdtempSync(path.join(os.tmpdir(), 'ud-'))], env: { ...process.env, SILO_TEST: '1' } });
  const win = await app.firstWindow(); await win.waitForSelector('#addr'); let fails = 0; const wait = ms => new Promise(r => setTimeout(r, ms));
  const chk = (n, ok, e) => { console.log((ok ? 'PASS ' : 'FAIL ') + n + (e ? ' ' + e : '')); if (!ok) fails++; };
  const inv = (ch, ...a) => win.evaluate(([ch, a]) => window.silo.invoke(ch, ...a), [ch, a]);
  const aid = () => app.evaluate(() => global.__silo.stateForUi().activeId);
  await inv('nav:go', await aid(), base + '/'); await wait(1800);
  const click = (x, y) => app.evaluate((el, a) => { const t = [...global.__silo.tabs.values()][0]; t.wc.sendInputEvent({ type: 'mouseDown', x: a.x, y: a.y, button: 'left', clickCount: 1 }); t.wc.sendInputEvent({ type: 'mouseUp', x: a.x, y: a.y, button: 'left', clickCount: 1 }); }, { x, y });
  const shot = mode => app.evaluate((el, m) => global.__silo.screenshotPage([...global.__silo.tabs.values()][0], m), mode);
  await click(500, 300); await wait(300);
  let r = await shot('visible'); chk('after a click in the reading pane: just the pane (about 500 x 400)', r.ok && r.pane === true && Math.abs(r.width - 500) <= 4 && Math.abs(r.height - 400) <= 4, JSON.stringify(r));
  r = await shot('window'); chk('"Whole window" still takes everything', r.ok && !r.pane && r.width > 1000, JSON.stringify(r));
  await click(100, 80); await wait(300);
  r = await shot('visible'); chk('after a click outside the pane: the whole window', r.ok && !r.pane && r.width > 1000, JSON.stringify(r));
  // a reading pane that is a scrolling panel of the page itself (not a frame)
  await inv('nav:go', await aid(), base + '/div'); await wait(1800);
  await click(500, 300); await wait(300);
  r = await shot('visible'); chk('a scrolling panel (not a frame): just that panel (about 500 x 400)', r.ok && r.pane === true && Math.abs(r.width - 500) <= 4 && Math.abs(r.height - 400) <= 4, JSON.stringify(r));
  await click(100, 80); await wait(300);
  r = await shot('visible'); chk('a click on the page chrome: the whole window', r.ok && !r.pane && r.width > 1000, JSON.stringify(r));
  await app.close(); srv.close(); process.exit(fails ? 1 : 0);
})().catch(e => { console.error('ERR', e); process.exit(2); });
