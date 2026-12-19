const { _electron: electron } = require('playwright'); const http = require('http'), path = require('path'), os = require('os'), fs = require('fs');
(async () => {
  const srv = http.createServer((q, r) => { r.setHeader('content-type', 'text/html');
    if (q.url === '/list') { r.setHeader('set-cookie', 'm365sid=secret; Path=/'); r.end('<title>Inbox</title><body><script>window.pop=()=>{const w=window.open("","_blank");w.location="/mail/1";}</script></body>'); }
    else if (q.url.startsWith('/mail/')) r.end('<title>Message</title><script>document.title="cookie="+document.cookie+"|opener="+(window.opener?"yes":"no")</script>');
    else r.end('<title>x</title>ok'); });
  await new Promise(r => srv.listen(0, '127.0.0.1', r)); const base = 'http://127.0.0.1:' + srv.address().port;
  const app = await electron.launch({ executablePath: path.resolve('node_modules/electron/dist/electron'), args: ['.', '--no-sandbox', '--user-data-dir=' + fs.mkdtempSync(path.join(os.tmpdir(), 'ud-'))], env: { ...process.env, SILO_TEST: '1' } });
  const win = await app.firstWindow(); await win.waitForSelector('#addr'); let fails = 0; const wait = ms => new Promise(r => setTimeout(r, ms));
  const chk = (n, ok, e) => { console.log((ok ? 'PASS ' : 'FAIL ') + n + (e ? ' ' + e : '')); if (!ok) fails++; };
  await app.evaluate(async (x, b) => { const S = global.__silo; S.store.data.settings.strictIsolation = false; if (!S.store.data.containers.some(c => c.name === 'Microsoft 365')) S.store.data.containers.push({ name: 'Microsoft 365', color: '#d83b01', label: 'confidential' }); S.createTab({ url: b + '/list', container: 'Microsoft 365', force: true }); }, base); await wait(2500);
  // open the popup from the Microsoft 365 tab with a real click
  await app.evaluate(() => { const S = global.__silo; const t = [...S.tabs.values()].find(x => x.container === 'Microsoft 365'); global.__m = t; t.wc.sendInputEvent({ type: 'mouseDown', x: 20, y: 20, button: 'left', clickCount: 1 }); t.wc.executeJavaScript('window.pop()'); }); await wait(2500);
  const r = await app.evaluate((el) => { const t = global.__m; const pops = el.BrowserWindow.getAllWindows().filter(w => /\/mail\//.test(w.webContents.getURL())); return { n: pops.length, sameSession: pops.length > 0 && pops.every(w => w.webContents.session === t.ses), title: pops[0] && pops[0].webContents.getTitle() }; });
  chk('the popup opens, in the Microsoft 365 container\'s own session', r.n >= 1 && r.sameSession, JSON.stringify(r));
  chk('it sees the sign-in cookie (so the message loads)', /cookie=m365sid=secret/.test(r.title || ''), r.title);
  // an isolated tab must see none of it
  await app.evaluate(async (x, b) => { global.__silo.createTab({ url: b + '/mail/9', container: 'iso' }); }, base); await wait(2000);
  const iso = await app.evaluate(() => { const t = [...global.__silo.tabs.values()].find(x => x.container === 'iso' && /\/mail\/9/.test(x.url)); return { title: t && t.wc.getTitle(), samSes: t && global.__m && t.ses === global.__m.ses }; });
  chk('an isolated tab cannot read the Microsoft 365 cookie', iso.title && !/m365sid/.test(iso.title) && !iso.samSes, JSON.stringify(iso));
  await app.close(); srv.close(); process.exit(fails ? 1 : 0);
})().catch(e => { console.error('ERR', e); process.exit(2); });
