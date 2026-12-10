const { _electron: electron } = require('playwright'); const http = require('http'), path = require('path'), os = require('os'), fs = require('fs');
(async () => {
  const mp4 = fs.readFileSync('/tmp/test.mp4');
  const srv = http.createServer((q, r) => { if (q.url === '/t.mp4') { r.setHeader('content-type', 'video/mp4'); return r.end(mp4); } r.setHeader('content-type', 'text/html'); r.end('<title>Clip</title><video src="/t.mp4" controls></video>'); });
  await new Promise(r => srv.listen(0, '127.0.0.1', r)); const url = 'http://127.0.0.1:' + srv.address().port + '/';
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'home-'));
  const app = await electron.launch({ executablePath: path.resolve('node_modules/electron/dist/electron'), args: ['.', '--no-sandbox', '--user-data-dir=' + path.join(home, 'ud')], env: { ...process.env, SILO_TEST: '1', HOME: home, XDG_DOWNLOAD_DIR: path.join(home, 'dl') } });
  const win = await app.firstWindow(); await win.waitForSelector('#addr');
  const ev = (fn, a) => app.evaluate(fn, a); let fails = 0; const chk = (n, ok, e) => { console.log((ok ? 'PASS ' : 'FAIL ') + n + (e ? ' ' + e : '')); if (!ok) fails++; };
  const id = await ev(async (_, u) => { const t = await global.__silo.createTab({ url: u, container: 'iso' }); return t.id; }, url); await new Promise(r => setTimeout(r, 1500));
  // 1. tools missing: no crash, no download record, UI told
  await ev((_, id) => { global.__silo.store.data.settings.ytdlpPath = ''; global.__silo.startMedia(id, { mode: 'page', url: global.__silo.tabs.get(id).url }); }, id);
  const n0 = await ev(() => global.__silo.downloads.length); chk('missing tools: no broken download started', n0 === 0, String(n0));
  // 2. real yt-dlp page download
  await ev((_, id) => { const s = global.__silo.store.data.settings; s.ytdlpPath = '/tmp/toolsT/yt-dlp'; s.ffmpegPath = '/tmp/toolsT/ffmpeg'; global.__silo.startMedia(id, { mode: 'page', url: global.__silo.tabs.get(id).url }); }, id);
  let rec = null; for (let i = 0; i < 60; i++) { await new Promise(r => setTimeout(r, 1000)); rec = await ev(() => { const d = global.__silo.downloads[0]; return d && { state: d.state, path: d.path, error: d.error, name: d.name }; }); if (rec && rec.state !== 'progressing') break; }
  chk('yt-dlp saved the page video', rec && rec.state === 'completed' && rec.path && fs.existsSync(rec.path) && fs.statSync(rec.path).size > 1000, JSON.stringify(rec));
  const showRes = await win.evaluate(async id => window.silo.invoke('download:show', id), await ev(() => global.__silo.downloads.find(d => d.kind === 'media').id));
  chk('show-in-folder finds the final file', showRes === 'file', String(showRes));
  chk('final name is the real file, not a fragment', rec && !/\.f\d+\./.test(rec.name) && rec.name.endsWith('.mp4'), rec && rec.name);
  // 3. direct download of detected media file
  await ev((_, id) => { const t = global.__silo.tabs.get(id); global.__silo.startMedia(id, { mode: 'direct', url: new URL('/t.mp4', t.url).href }); }, id);
  let d2 = null; for (let i = 0; i < 20; i++) { await new Promise(r => setTimeout(r, 500)); d2 = await ev(() => { const d = global.__silo.downloads.find(x => x.kind !== 'media'); return d && { state: d.state, path: d.path, name: d.name }; }); if (d2 && d2.state === 'completed') break; }
  chk('direct media download saved', d2 && d2.state === 'completed' && d2.path && fs.existsSync(d2.path), JSON.stringify(d2));
  await win.click('#pclose'); await win.click('#mediabtn'); await new Promise(r => setTimeout(r, 1500)); const txt = await win.textContent('#pbody'); chk('media panel shows video tools section', /Video tools/.test(txt) && /yt-dlp: ready/.test(txt), txt.slice(txt.indexOf('Video tools') - 20, txt.indexOf('Video tools') + 220));
  await win.evaluate(() => window.silo.on && 0); const tb = await win.evaluate(() => { const t = document.getElementById('toast'); t.textContent = 'x'; t.hidden = false; const r = t.getBoundingClientRect(); return r.top + r.height; });
  chk('toast sits inside the toolbar area (not hidden behind the page)', tb < 118, String(tb));
  await app.close(); srv.close(); process.exit(fails ? 1 : 0);
})().catch(e => { console.error('ERR', e); process.exit(2); });
