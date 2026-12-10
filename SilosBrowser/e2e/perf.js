const { _electron: electron } = require('playwright'); const http = require('http'), path = require('path'), os = require('os'), fs = require('fs');
(async () => {
  const png = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==', 'base64');
  const srv = http.createServer((q, r) => {
    if (q.url.startsWith('/i')) { r.setHeader('content-type', 'image/png'); r.setHeader('cache-control', 'no-store'); return r.end(png); }
    if (q.url.startsWith('/s')) { r.setHeader('content-type', 'application/javascript'); r.setHeader('cache-control', 'no-store'); return r.end('window.__n=(window.__n||0)+1'); }
    let h = '<title>perf</title>'; for (let i = 0; i < 400; i++) h += '<img width=1 height=1 src="/i' + i + '.png">'; for (let i = 0; i < 100; i++) h += '<script src="/s' + i + '.js"></script>';
    h += '<script>addEventListener("load",()=>document.title="done")</script>'; r.setHeader('content-type', 'text/html'); r.end(h);
  }); await new Promise(r => srv.listen(0, '127.0.0.1', r)); const url = 'http://127.0.0.1:' + srv.address().port + '/';
  const app = await electron.launch({ executablePath: path.resolve('node_modules/electron/dist/electron'), args: ['.', '--no-sandbox', '--user-data-dir=' + fs.mkdtempSync(path.join(os.tmpdir(), 'perf-'))], env: { ...process.env, SILO_TEST: '1' } });
  const win = await app.firstWindow(); await win.waitForSelector('#addr');
  const load = (kind) => app.evaluate(async ({ BrowserWindow, WebContentsView, session }, [u, kind]) => {
    const t0 = Date.now(); let wc, cleanup;
    if (kind === 'silo') { const t = await global.__silo.createTab({ url: u, container: 'iso' }); wc = t.wc; cleanup = () => global.__silo.closeTab(t.id); }
    else { const w = new BrowserWindow({ show: false, webPreferences: { partition: 'base' + Math.random() } }); w.loadURL(u); wc = w.webContents; cleanup = () => w.destroy(); }
    await new Promise(res => { const iv = setInterval(() => { if (wc.getTitle() === 'done') { clearInterval(iv); res(); } }, 5); setTimeout(res, 30000); });
    const ms = Date.now() - t0; cleanup(); return ms; }, [url, kind]);
  const stat = a => { a.sort((x, y) => x - y); return 'median ' + a[Math.floor(a.length / 2)] + ' ms (min ' + a[0] + ', max ' + a[a.length - 1] + ')'; };
  for (const k of ['plain', 'silo']) { const r = []; for (let i = 0; i < 5; i++) r.push(await load(k)); console.log(k.padEnd(6), '500 requests:', stat(r)); }
  // memory with N isolated tabs
  const mem = () => app.evaluate(({ app }) => { const m = app.getAppMetrics(); return { procs: m.length, mb: Math.round(m.reduce((s, p) => s + p.memory.workingSetSize, 0) / 1024) }; });
  console.log('memory at start:', JSON.stringify(await mem()));
  for (const n of [1, 5, 10]) { await app.evaluate(async (_, [u, n]) => { for (let i = 0; i < n; i++) await global.__silo.createTab({ url: u.replace(/\/$/, '') + '/blank', container: 'iso' }); }, [url, n === 1 ? 1 : n === 5 ? 4 : 5]); await new Promise(r => setTimeout(r, 2500)); console.log('after', n, 'extra tabs:', JSON.stringify(await mem())); }
  const cpu = async () => { await app.evaluate(({ app }) => app.getAppMetrics()); await new Promise(r => setTimeout(r, 5000)); return app.evaluate(({ app }) => { const m = app.getAppMetrics(); return m.map(p => p.type + ':' + p.cpu.percentCPUUsage.toFixed(1)).join(' '); }); };
  console.log('idle CPU % per process (10 tabs, 5s):', await cpu());
  await app.close(); srv.close();
})().catch(e => { console.error('ERR', e); process.exit(2); });
