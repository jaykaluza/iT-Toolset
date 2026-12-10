const { _electron: electron } = require('playwright'); const http = require('http'), path = require('path'), os = require('os'), fs = require('fs');
(async () => {
  let port = 0; const hits = [];
  const srv = http.createServer((q, r) => { q.url = q.url.split('?')[0]; hits.push(q.url);
    if (q.url === '/') { r.setHeader('content-type', 'text/html'); r.end('<title>P</title><script>window.main=1</script><script src="http://adhost.test:' + port + '/ad.js" onload="window.adOnload=1" onerror="window.adErr=1"></script><img id="i" src="http://adhost.test:' + port + '/px.gif"><p>hello</p>'); }
    else if (q.url === '/ad.js') { r.setHeader('content-type', 'application/javascript'); r.end('window.adRan=1'); }
    else { r.setHeader('content-type', 'image/gif'); r.end(Buffer.from('R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7', 'base64')); } });
  await new Promise(r => srv.listen(0, '127.0.0.1', r)); port = srv.address().port; const base = 'http://127.0.0.1:' + port;
  const ud = fs.mkdtempSync(path.join(os.tmpdir(), 'ud-'));
  const launch = () => electron.launch({ executablePath: path.resolve('node_modules/electron/dist/electron'), args: ['.', '--no-sandbox', '--user-data-dir=' + ud, '--no-proxy-server', '--host-resolver-rules=MAP adhost.test 127.0.0.1'], env: { ...process.env, SILO_TEST: '1' } });
  let app = await launch(); let win = await app.firstWindow(); await win.waitForSelector('#addr'); let fails = 0; const wait = ms => new Promise(r => setTimeout(r, ms));
  const chk = (n, ok, e) => { console.log((ok ? 'PASS ' : 'FAIL ') + n + (e ? ' ' + e : '')); if (!ok) fails++; };
  let inv = (ch, ...a) => win.evaluate(([ch, a]) => window.silo.invoke(ch, ...a), [ch, a]);
  const aid = () => app.evaluate(() => global.__silo.stateForUi().activeId);
  const js = (id, code) => app.evaluate((x, [id, code]) => global.__silo.tabs.get(id).wc.executeJavaScript(code), [id, code]);
  await inv('settings:set', { httpsOnly: false }); await inv('nav:go', await aid(), base + '/'); await wait(1500); const id = await aid();
  chk('baseline: third-party script runs', await js(id, 'window.adRan === 1'));
  await win.click('#privbtn'); await wait(1500); const txt0 = await win.textContent('#pbody'); chk('row shows Block and Redirect buttons', /Block/.test(txt0) && /Redirect to empty/.test(txt0));
  chk('host row no longer clips: pills wrap inside the row', await win.evaluate(() => { const r = document.querySelector('#pbody .hline'); return !!r && getComputedStyle(r).flexWrap === 'wrap'; }));
  await inv('host:rule', 'adhost.test', 'redirect'); await inv('nav:go', id, base + '/?r'); await wait(1800);
  chk('redirect: the ad script is replaced by an empty reply (page keeps working)', await js(id, 'window.main === 1 && window.adRan !== 1 && window.adErr !== 1'), await js(id, 'JSON.stringify([window.main,window.adRan,window.adErr,window.adOnload])'));
  const before = hits.filter(h => h === '/ad.js').length; await inv('nav:go', id, base + '/?r2'); await wait(1500); chk('nothing more is sent to the host', hits.filter(h => h === '/ad.js').length === before);
  await inv('host:rule', 'adhost.test', 'block'); await inv('nav:go', id, base + '/?b'); await wait(1500); chk('block: script fails to load', await js(id, 'window.adErr === 1 && window.adRan !== 1'));
  chk('rule shows in the report', (await inv('report:get', 'all')).rows.some(r => r.host === 'adhost.test' && r.rule === 'block'));
  await app.close(); app = await launch(); win = await app.firstWindow(); await win.waitForSelector('#addr'); inv = (ch, ...a) => win.evaluate(([ch, a]) => window.silo.invoke(ch, ...a), [ch, a]);
  chk('rule survives a restart', await app.evaluate(() => global.__silo.hostRuleOf('adhost.test')) === 'block');
  await inv('host:rule', 'adhost.test', 'allow'); chk('Allow again removes it', await app.evaluate(() => global.__silo.hostRuleOf('adhost.test')) === '');
  await app.close(); srv.close(); process.exit(fails ? 1 : 0);
})().catch(e => { console.error('ERR', e); process.exit(2); });
