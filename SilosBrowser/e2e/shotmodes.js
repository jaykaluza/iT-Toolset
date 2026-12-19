const { _electron: electron } = require('playwright'); const http = require('http'), path = require('path'), os = require('os'), fs = require('fs');
(async () => {
  const srv = http.createServer((q, r) => { r.setHeader('content-type', 'text/html');
    r.end('<title>Long</title><body style="margin:0">' + Array.from({ length: 200 }, (_, i) => '<p style="height:100px;margin:0;border-bottom:1px solid #ccc">row ' + i + '</p>').join('') + '</body>'); });
  await new Promise(r => srv.listen(0, '127.0.0.1', r)); const base = 'http://127.0.0.1:' + srv.address().port;
  const app = await electron.launch({ executablePath: path.resolve('node_modules/electron/dist/electron'), args: ['.', '--no-sandbox', '--user-data-dir=' + fs.mkdtempSync(path.join(os.tmpdir(), 'ud-'))], env: { ...process.env, SILO_TEST: '1', SILO_TEST_PAGE_WINDOWS: '1' } });
  const win = await app.firstWindow(); await win.waitForSelector('#addr'); let fails = 0; const wait = ms => new Promise(r => setTimeout(r, ms));
  const chk = (n, ok, e) => { console.log((ok ? 'PASS ' : 'FAIL ') + n + (e ? ' ' + e : '')); if (!ok) fails++; };
  const inv = (ch, ...a) => win.evaluate(([ch, a]) => window.silo.invoke(ch, ...a), [ch, a]);
  const aid = () => app.evaluate(() => global.__silo.stateForUi().activeId);
  await inv('nav:go', await aid(), base + '/'); await wait(1800);
  const labels = await app.evaluate(() => global.__silo.screenshotMenuTemplate(() => null, true).map(i => i.label));
  chk('five choices, the visible part first (default)', labels.length === 5 && /^Currently visible \(default\)/.test(labels[0]) && /^Entire document \(up to 10 pages\)/.test(labels[1]) && /^Entire page, the whole thing/.test(labels[2]) && /^Select an area/.test(labels[3]) && /^Whole window/.test(labels[4]), JSON.stringify(labels));
  const vh = await app.evaluate(() => [...global.__silo.tabs.values()][0].wc.executeJavaScript('innerHeight'));
  let r = await app.evaluate(() => global.__silo.screenshotPage([...global.__silo.tabs.values()][0], 'visible'));
  chk('currently visible: just the window (' + vh + ' px high)', r.ok && Math.abs(r.height - vh) <= 3, JSON.stringify(r));
  r = await app.evaluate(() => global.__silo.screenshotPage([...global.__silo.tabs.values()][0], 'full'));
  chk('entire document: stops after 10 pages (a page is one long page: here 1 window-height) on a very long page', r.ok && r.cut === true && Math.abs(r.height - 10 * vh) <= 15, JSON.stringify(r) + ' vh=' + vh);
  r = await app.evaluate(() => global.__silo.screenshotPage([...global.__silo.tabs.values()][0], 'all'));
  chk('entire page, the whole thing: no 10-page limit (about 20000 px)', r.ok && r.height >= 19000 && !r.cut, JSON.stringify(r) + ' vh=' + vh);
  // select an area: drag a box
  const p = app.evaluate(() => global.__silo.screenshotPage([...global.__silo.tabs.values()][0], 'area')); await wait(700);
  await app.evaluate(() => { const t = [...global.__silo.tabs.values()][0]; t.wc.sendInputEvent({ type: 'mouseDown', x: 100, y: 120, button: 'left', clickCount: 1 }); });
  await wait(150); await app.evaluate(() => { const t = [...global.__silo.tabs.values()][0]; t.wc.sendInputEvent({ type: 'mouseMove', x: 400, y: 320, button: 'left' }); }); await wait(150);
  await app.evaluate(() => { const t = [...global.__silo.tabs.values()][0]; t.wc.sendInputEvent({ type: 'mouseUp', x: 400, y: 320, button: 'left', clickCount: 1 }); });
  r = await p; chk('select an area: the dragged box (about 300 x 200)', r.ok && Math.abs(r.width - 300) <= 4 && Math.abs(r.height - 200) <= 4, JSON.stringify(r));
  const left = await app.evaluate(() => [...global.__silo.tabs.values()][0].wc.executeJavaScript('document.documentElement.lastElementChild.tagName'));
  chk('the selection overlay is gone afterwards', left === 'BODY', left);
  // Esc cancels
  const p2 = app.evaluate(() => global.__silo.screenshotPage([...global.__silo.tabs.values()][0], 'area')); await wait(700);
  await app.evaluate(() => { const t = [...global.__silo.tabs.values()][0]; t.wc.sendInputEvent({ type: 'keyDown', keyCode: 'Escape' }); t.wc.sendInputEvent({ type: 'keyUp', keyCode: 'Escape' }); });
  r = await p2; chk('Esc cancels the selection', r.ok === false && r.cancelled === true, JSON.stringify(r));
  await app.close(); srv.close(); process.exit(fails ? 1 : 0);
})().catch(e => { console.error('ERR', e); process.exit(2); });
