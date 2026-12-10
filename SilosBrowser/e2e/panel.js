const { _electron: electron } = require('playwright'); const http = require('http'), path = require('path'), os = require('os'), fs = require('fs');
(async () => {
  const srv = http.createServer((q, r) => { r.setHeader('content-type','text/html'); r.end(q.url==='/px'?'':'<title>Demo</title><img src="http://localhost:'+srv.address().port+'/px"><p>hi</p>'); }); await new Promise(r => srv.listen(0, '127.0.0.1', r));
  const app = await electron.launch({ executablePath: path.resolve('node_modules/electron/dist/electron'), args: ['.', '--no-sandbox', '--user-data-dir=' + fs.mkdtempSync(path.join(os.tmpdir(), 'silo-'))], env: { ...process.env, SILO_TEST: '1' } });
  const win = await app.firstWindow(); const errs = []; win.on('pageerror', e => errs.push(e.message)); win.on('console', m => m.type()==='error' && errs.push(m.text()));
  await win.waitForSelector('#addr'); await win.fill('#addr', 'http://127.0.0.1:' + srv.address().port + '/'); await win.press('#addr', 'Enter'); await new Promise(r => setTimeout(r, 1500));
  await win.click('#privbtn'); await new Promise(r => setTimeout(r, 800));
  console.log((await win.textContent('#pbody')).slice(0, 700)); console.log('errs', errs);
  await app.evaluate(async () => { const i = await global.__silo.win.webContents.capturePage(); process.mainModule.require('fs').writeFileSync('/tmp/priv.png', i.toPNG()); });
  await app.close(); srv.close();
})().catch(e => { console.error(e); process.exit(1); });
