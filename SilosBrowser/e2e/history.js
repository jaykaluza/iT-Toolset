const { _electron: electron } = require('playwright'); const http = require('http'), path = require('path'), os = require('os'), fs = require('fs');
(async () => {
  const srv = http.createServer((q, r) => { r.setHeader('content-type', 'text/html'); r.end('<title>Page ' + q.url.slice(1) + '</title><img src="http://localhost:' + srv.address().port + '/px">hello'); }); await new Promise(r => srv.listen(0, '127.0.0.1', r)); const base = 'http://127.0.0.1:' + srv.address().port;
  const ud = fs.mkdtempSync(path.join(os.tmpdir(), 'ud-'));
  const launch = () => electron.launch({ executablePath: path.resolve('node_modules/electron/dist/electron'), args: ['.', '--no-sandbox', '--user-data-dir=' + ud], env: { ...process.env, SILO_TEST: '1' } });
  let app = await launch(); let win = await app.firstWindow(); await win.waitForSelector('#addr'); let fails = 0; const chk = (n, ok, e) => { console.log((ok ? 'PASS ' : 'FAIL ') + n + (e ? ' ' + e : '')); if (!ok) fails++; }; const wait = ms => new Promise(r => setTimeout(r, ms)); const errs = []; win.on('pageerror', e => errs.push(e.message));
  const inv = (ch, ...a) => win.evaluate(([ch, a]) => window.silo.invoke(ch, ...a), [ch, a]);
  for (const p of ['/alpha', '/beta', '/gamma']) { await inv('nav:go', await app.evaluate(() => global.__silo.stateForUi().activeId), base + p); await wait(1300); }
  let h = await inv('history:get', ''); chk('history lists the visited pages under today', h.days.length === 1 && h.days[0].entries.length === 3 && h.days[0].entries[0].title === 'Page gamma', JSON.stringify(h.days.map(d => [d.day, d.entries.map(e => e.title)])));
  h = await inv('history:get', 'bet'); chk('search finds one page', h.days.length === 1 && h.days[0].entries.length === 1 && h.days[0].entries[0].url.endsWith('/beta'));
  // UI: panel shows a collapsible day group
  await win.click('#histbtn'); await wait(900); let txt = await win.textContent('#pbody'); chk('history panel shows "Today" and the pages', /Today/.test(txt) && /Page alpha/.test(txt) && /Page gamma/.test(txt), txt.slice(0, 90));
  await win.click('.dayhead'); await wait(300); chk('clicking the day collapses it', !/Page alpha/.test(await win.textContent('#pbody')));
  await win.click('.dayhead'); await wait(300); chk('clicking again expands it', /Page alpha/.test(await win.textContent('#pbody')));
  // privacy report by day
  await win.click('#pclose'); await win.click('#privbtn'); await wait(700); await win.click('text=By day'); await wait(900); txt = await win.textContent('#pbody');
  chk('privacy report has a Today group with hosts', /Today/.test(txt) && /127\.0\.0\.1/.test(txt) && /localhost/.test(txt), txt.slice(0, 120));
  // clearing the report needs two taps
  await win.click('#pbody >> text=Clear the whole report'); await wait(300); chk('first tap only arms the button', /Tap again to confirm/.test(await win.textContent('#pbody')) && (await inv('report:days')).days.length === 1);
  await win.click('#pbody >> text=Tap again to confirm'); await wait(700); chk('second tap clears the daily report', (await inv('report:days')).days.length === 0);
  // data survives a restart
  await app.evaluate(() => global.__silo.store.data.settings && 0); await inv('history:get', ''); await app.close(); app = await launch(); win = await app.firstWindow(); await win.waitForSelector('#addr');
  const inv2 = (ch, ...a) => win.evaluate(([ch, a]) => window.silo.invoke(ch, ...a), [ch, a]); h = await inv2('history:get', ''); chk('history is still there after restart', h.days.length === 1 && h.days[0].entries.length === 3);
  const mode = (fs.statSync(path.join(ud, 'silo-history.json')).mode & 0o777).toString(8); chk('history file is private (0600)', mode === '600', mode);
  // keep-history off stops recording; clear all
  await inv2('settings:set', { keepHistory: false }); await inv2('nav:go', await app.evaluate(() => global.__silo.stateForUi().activeId), base + '/delta'); await wait(1300); h = await inv2('history:get', ''); chk('with Keep history off, new pages are not recorded', h.days[0].entries.length === 3 && h.keep === false);
  await inv2('history:clearAll'); h = await inv2('history:get', ''); chk('Clear all history empties it', h.days.length === 0);
  // full screen
  const fs1 = await inv2('window:fullscreen'); await wait(700); const isFs = await app.evaluate(() => global.__silo.win.isFullScreen()); chk('full screen toggle turns it on', fs1 === true || isFs === true, String(isFs));
  const st = await app.evaluate(() => global.__silo.stateForUi().fullscreen); chk('toolbar is told it is full screen', st === true, String(st));
  await app.evaluate(() => { global.__silo.win.setFullScreen(false); }); await wait(700); chk('toggling back works', !(await app.evaluate(() => global.__silo.win.isFullScreen())));
  // page (video) full screen: the page covers the whole window and the previous state returns afterwards
  const b0 = await app.evaluate(() => { const t = [...global.__silo.tabs.values()].find(x => x.id === global.__silo.stateForUi().activeId); return t.view.getBounds(); });
  await app.evaluate(() => { const t = [...global.__silo.tabs.values()].find(x => x.id === global.__silo.stateForUi().activeId); t.wc.emit('enter-html-full-screen'); }); await wait(800);
  const b1 = await app.evaluate(() => { const t = [...global.__silo.tabs.values()].find(x => x.id === global.__silo.stateForUi().activeId); return t.view.getBounds(); }); chk('page full screen covers the whole window (toolbar hidden)', b1.y === 0 && b1.height > b0.height, JSON.stringify([b0, b1]));
  await app.evaluate(() => { const t = [...global.__silo.tabs.values()].find(x => x.id === global.__silo.stateForUi().activeId); t.wc.emit('leave-html-full-screen'); }); await wait(800);
  const b2 = await app.evaluate(() => { const t = [...global.__silo.tabs.values()].find(x => x.id === global.__silo.stateForUi().activeId); return t.view.getBounds(); }); chk('leaving page full screen restores the toolbar layout', b2.y === b0.y && !(await app.evaluate(() => global.__silo.win.isFullScreen())), JSON.stringify(b2));
  chk('no script errors', errs.length === 0, errs.join(';'));
  await app.close(); srv.close(); process.exit(fails ? 1 : 0);
})().catch(e => { console.error('ERR', e); process.exit(2); });
