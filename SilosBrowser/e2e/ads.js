const { _electron: electron } = require('playwright'); const http = require('http'), path = require('path'), os = require('os'), fs = require('fs');
(async () => {
  const srv = http.createServer((q, r) => { r.setHeader('content-type', 'text/html'); r.end('<title>News</title><h1 id="h">Headline</h1><div id="w1" style="height:140px"><div id="lab">Advertisement</div><div id="slot" style="height:100px"></div></div><div id="w2"><span>Advertisement</span><img id="real" width="50" height="50" src="data:image/gif;base64,R0lGODlhAQABAAAAACw="></div><p id="after">Story text</p>'); });
  await new Promise(r => srv.listen(0, '127.0.0.1', r)); const base = 'http://127.0.0.1:' + srv.address().port;
  const ud = fs.mkdtempSync(path.join(os.tmpdir(), 'ud-'));
  const app = await electron.launch({ executablePath: path.resolve('node_modules/electron/dist/electron'), args: ['.', '--no-sandbox', '--user-data-dir=' + ud], env: { ...process.env, SILO_TEST: '1' } });
  const win = await app.firstWindow(); await win.waitForSelector('#addr'); let fails = 0; const wait = ms => new Promise(r => setTimeout(r, ms));
  const chk = (n, ok, e) => { console.log((ok ? 'PASS ' : 'FAIL ') + n + (e ? ' ' + e : '')); if (!ok) fails++; };
  const inv = (ch, ...a) => win.evaluate(([ch, a]) => window.silo.invoke(ch, ...a), [ch, a]);
  const page = js => app.evaluate((x, js) => { const t = [...global.__silo.tabs.values()].find(t => t.id === global.__silo.stateForUi().activeId); return t.wc.executeJavaScript(js); }, js);
  await inv('nav:go', await app.evaluate(() => global.__silo.stateForUi().activeId), base + '/'); await wait(3500);
  chk('empty "Advertisement" box is removed', await page('getComputedStyle(document.getElementById("w1")).display') === 'none');
  chk('story text moved up (no gap)', await page('document.getElementById("after").getBoundingClientRect().top < 140'));
  chk('an ad label next to a real image is kept', await page('getComputedStyle(document.getElementById("w2")).display') !== 'none');
  await inv('settings:set', { hideAds: false }); await inv('nav:go', await app.evaluate(() => global.__silo.stateForUi().activeId), base + '/?2'); await wait(3500);
  chk('switching the option off leaves the page untouched', await page('getComputedStyle(document.getElementById("w1")).display') !== 'none');
  await app.close(); srv.close(); process.exit(fails ? 1 : 0);
})().catch(e => { console.error('ERR', e); process.exit(2); });
