const { _electron: electron } = require('playwright');
const http = require('http'), path = require('path'), os = require('os'), fs = require('fs');
const assert = require('assert');
(async () => {
  const srv = http.createServer((q, r) => {
    if (q.url === '/set') { r.setHeader('Set-Cookie', 'sid=abc; Path=/'); r.setHeader('content-type','text/html'); return r.end('<script>localStorage.k="v"</script>set'); }
    if (q.url === '/get') { r.setHeader('content-type','text/html'); return r.end('<body id=b></body><script>document.body.textContent=JSON.stringify({c:document.cookie,l:localStorage.k||null})</script>'); }
    if (q.url === '/v.mp4') { r.setHeader('content-type','video/mp4'); return r.end(Buffer.alloc(60000)); }
    if (q.url === '/m') { r.setHeader('content-type','text/html'); return r.end('<video src="/v.mp4" autoplay muted></video>'); }
    if (q.url === '/r') { r.setHeader('content-type','text/html'); return r.end('<img src="http://localhost:'+port+'/px"><script>fetch("/post",{method:"POST",body:"x".repeat(5000)})</script>'); }
    r.end('ok');
  }); await new Promise(r => srv.listen(0, '127.0.0.1', r));
  const port = srv.address().port, base = 'http://127.0.0.1:' + port;
  const ud = fs.mkdtempSync(path.join(os.tmpdir(), 'silo-'));
  const app = await electron.launch({ executablePath: require('path').resolve('node_modules/electron/dist/electron'), args: ['.', '--no-sandbox', '--user-data-dir=' + ud], env: { ...process.env, SILO_TEST: '1' } });
  const win = await app.firstWindow();
  await win.waitForSelector('#addr');
  const ev = (fn, a) => app.evaluate(fn, a);
  const text = async id => ev(async (_, id) => { const t = global.__silo.tabs.get(id); return await t.wc.executeJavaScript('document.body.innerText'); }, id);
  const open = async (url, container) => { const id = await ev(async (_, [u, c]) => { const t = await global.__silo.createTab({ url: u, container: c }); return t.id; }, [url, container]); await new Promise(r => setTimeout(r, 1500)); return id; };
  const log = (n, ok, extra) => console.log((ok ? 'PASS ' : 'FAIL ') + n + (extra ? ' ' + extra : ''));
  let fails = 0; const chk = (n, ok, e) => { log(n, ok, e); if (!ok) fails++; };

  const a = await open(base + '/set', 'iso');
  const b = await open(base + '/get', 'iso');
  const tb = await text(b); chk('isolated tabs do not share cookies/storage', tb.includes('"c":""') && tb.includes('"l":null'), tb);
  const w = await open(base + '/set', 'Work');
  const wc = await ev((_, id) => global.__silo.tabs.get(id).container, w); chk('strict mode forces containers to isolated', wc === 'iso', wc);
  await ev(() => { global.__silo.store.data.settings.strictIsolation = false; });
  const c1 = await open(base + '/set', 'Work');
  const c2 = await open(base + '/get', 'Work');
  const t2 = await text(c2); chk('same container shares cookies/storage', t2.includes('sid=abc') || t2.includes('"l":"v"'), t2);
  const c3 = await open(base + '/get', 'Personal');
  const t3 = await text(c3); chk('different container is separate', !t3.includes('sid=abc') && t3.includes('"l":null'), t3);
  const rt = await open(base + '/r', 'iso'); await new Promise(r => setTimeout(r, 1000));
  const tot = await ev((_, id) => { const t = global.__silo.tabs.get(id).traffic; return { totals: t.totals(), rows: t.rows().map(r => r.host + ':' + r.party + ':' + r.sent) }; }, rt);
  chk('report counts hosts, third-party and uploaded bytes', tot.totals.hosts === 2 && tot.totals.thirdPartyHosts === 1 && tot.totals.sent > 5000, JSON.stringify(tot));
  const m = await open(base + '/m', 'iso');
  await new Promise(r=>setTimeout(r,1500)); const media = await ev((_, id) => global.__silo.tabs.get(id).media.size, m); chk('media detected', media >= 1, String(media));
  const st = await ev(() => JSON.stringify(global.__silo.stateForUi().tabs.length)); chk('state ok', +st >= 6, st);
  await ev(async ()=>{const i=await global.__silo.win.webContents.capturePage();process.mainModule.require('fs').writeFileSync('/tmp/shot.png',i.toPNG());});
  await app.close(); srv.close();
  process.exit(fails ? 1 : 0);
})().catch(e => { console.error('ERR', e); process.exit(2); });
