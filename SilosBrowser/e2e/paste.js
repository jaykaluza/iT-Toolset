const { _electron: electron } = require('playwright'); const http = require('http'), path = require('path'), os = require('os'), fs = require('fs');
(async () => {
  const srv = http.createServer((q, r) => { r.setHeader('content-type', 'text/html'); r.end('<title>Page ' + q.url + '</title>ok'); }); await new Promise(r => srv.listen(0, '127.0.0.1', r)); const base = 'http://127.0.0.1:' + srv.address().port;
  const app = await electron.launch({ executablePath: path.resolve('node_modules/electron/dist/electron'), args: ['.', '--no-sandbox', '--user-data-dir=' + fs.mkdtempSync(path.join(os.tmpdir(), 'ud-'))], env: { ...process.env, SILO_TEST: '1' } });
  const win = await app.firstWindow(); await win.waitForSelector('#addr'); let fails = 0; const chk = (n, ok, e) => { console.log((ok ? 'PASS ' : 'FAIL ') + n + (e ? ' ' + e : '')); if (!ok) fails++; };
  const wait = ms => new Promise(r => setTimeout(r, ms));
  const tabUrl = () => app.evaluate(() => { const t = [...global.__silo.tabs.values()].find(x => x.id === global.__silo.stateForUi().activeId); return t.url; });
  const clip = txt => app.evaluate(({ clipboard }, t) => clipboard.writeText(t), txt);
  // 1. paste with keyboard shortcut, then Enter
  await clip(base + '/one'); await win.click('#addr'); await win.keyboard.press('Control+V'); await wait(200);
  chk('Ctrl+V puts the clipboard text in the address bar', (await win.inputValue('#addr')) === base + '/one', await win.inputValue('#addr'));
  await win.keyboard.press('Enter'); await wait(1200); chk('Enter opens the pasted address', (await tabUrl()) === base + '/one', await tabUrl());
  // 2. paste into a box that already has text (select-all replaces it)
  await clip(base + '/two'); await win.click('#addr'); await win.keyboard.press('Control+V'); await win.keyboard.press('Enter'); await wait(1200);
  chk('pasting over the old address replaces it', (await tabUrl()) === base + '/two', await tabUrl());
  // 3. Go button
  const goBtn = await win.locator('#go').count(); chk('a Go button exists', goBtn === 1);
  if (goBtn) { await clip(base + '/three'); await win.click('#addr'); await win.keyboard.press('Control+V'); await win.click('#go'); await wait(1200); chk('clicking Go opens the address', (await tabUrl()) === base + '/three', await tabUrl()); }
  // 4. right-click menu in the address bar, including Paste and go
  await app.evaluate(({ clipboard }, t) => clipboard.writeText(t), '<' + base + '/four>');
  const labels = await app.evaluate(() => global.__silo.toolbarMenuTemplate({ isEditable: true }).map(i => i.label || i.role)); chk('right-click offers Cut / Copy / Paste / Paste and go', ['cut', 'copy', 'paste', 'Paste and go'].every(l => labels.includes(l)), labels.join(','));
  await app.evaluate(() => { global.__silo.toolbarMenuTemplate({ isEditable: true }).find(i => i.label === 'Paste and go').click(); }); await wait(1200);
  chk('Paste and go opens a link wrapped in <angle brackets>', (await tabUrl()) === base + '/four', await tabUrl());
  // 5. real right-click opens a menu window without errors
  const errs = []; win.on('pageerror', x => errs.push(x.message)); await win.click('#addr', { button: 'right' }); await wait(300); await win.keyboard.press('Escape'); chk('no errors on right-click', errs.length === 0, errs.join(';'));
  await app.close(); srv.close(); process.exit(fails ? 1 : 0);
})().catch(e => { console.error('ERR', e); process.exit(2); });
