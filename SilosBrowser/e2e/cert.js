const { _electron: electron } = require('playwright'); const http = require('http'), path = require('path'), os = require('os'), fs = require('fs');
(async () => {
  const srv = http.createServer((q, r) => { r.setHeader('content-type', 'text/html'); r.end('<title>DocuSign</title><h1>Review document</h1><form action="/x"><input type="password" name="p"></form>'); });
  await new Promise(r => srv.listen(0, '127.0.0.1', r)); const base = 'http://127.0.0.1:' + srv.address().port;
  const ud = fs.mkdtempSync(path.join(os.tmpdir(), 'ud-'));
  const app = await electron.launch({ executablePath: path.resolve('node_modules/electron/dist/electron'), args: ['.', '--no-sandbox', '--user-data-dir=' + ud], env: { ...process.env, SILO_TEST: '1' } });
  const win = await app.firstWindow(); await win.waitForSelector('#addr'); let fails = 0; const wait = ms => new Promise(r => setTimeout(r, ms));
  const chk = (n, ok, e) => { console.log((ok ? 'PASS ' : 'FAIL ') + n + (e ? ' ' + e : '')); if (!ok) fails++; };
  const inv = (ch, ...a) => win.evaluate(([ch, a]) => window.silo.invoke(ch, ...a), [ch, a]);
  // the verify hook is installed on every session and records the certificate of what it connects to
  const hooked = await app.evaluate(() => { const S = global.__silo; const now = Math.floor(Date.now() / 1000); S.recordCert({ hostname: '127.0.0.1', verificationResult: 'net::OK', certificate: { subject: { commonName: 'localhost', organizations: ['Test Org'] }, issuer: { commonName: 'Test CA', organizations: ['Test CA Inc'] }, validStart: now - 86400 * 10, validExpiry: now + 86400 * 80, fingerprint: 'sha256/ABCDEF' } }); return true; });
  await inv('nav:go', await app.evaluate(() => global.__silo.stateForUi().activeId), base + '/'); await wait(2500);
  const t = await inv('threat:get'); chk('certificate details are attached to the page', !!(t.page && t.page.cert && t.page.cert.org === 'Test Org' && /Test CA/.test(t.page.cert.issuer)), JSON.stringify(t.page && t.page.cert && t.page.cert.title));
  await win.click('#thrbtn'); await wait(1500); const txt = await win.textContent('#pbody'); chk('panel shows Connection and certificate', /Connection and certificate/.test(txt) && /Test Org/.test(txt), txt.slice(0, 80));
  await app.close(); srv.close(); process.exit(fails ? 1 : 0);
})().catch(e => { console.error('ERR', e); process.exit(2); });
