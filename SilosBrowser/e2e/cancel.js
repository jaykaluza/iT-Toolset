const { _electron: electron } = require('playwright'); const http = require('http'), path = require('path'), os = require('os'), fs = require('fs'), { spawnSync } = require('child_process');
(async () => {
  let served = 0, served2 = 0; const BIG = 300e6;
  const srv = http.createServer((q, r) => {
    if (q.url === '/dl.bin') { served2 = 0; r.writeHead(200, { 'content-type': 'application/octet-stream', 'content-disposition': 'attachment; filename="slow.bin"', 'content-length': 200e6 }); const c = Buffer.alloc(256 * 1024); const iv = setInterval(() => { served2 += c.length; r.write(c); }, 40); r.on('close', () => clearInterval(iv)); return; }
    if (q.url === '/big.mp4') { r.writeHead(200, { 'content-type': 'video/mp4', 'content-length': BIG }); const chunk = Buffer.alloc(256 * 1024); const iv = setInterval(() => { served += chunk.length; if (!r.write(chunk)) { /* backpressure */ } if (served >= BIG) { clearInterval(iv); r.end(); } }, 40); r.on('close', () => clearInterval(iv)); return; }
    r.setHeader('content-type', 'text/html'); r.end('<title>Big Clip</title><video src="/big.mp4" controls></video>'); });
  await new Promise(r => srv.listen(0, '127.0.0.1', r)); const base = 'http://127.0.0.1:' + srv.address().port + '/';
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'home-')); const dl = path.join(home, 'Downloads'); fs.mkdirSync(dl, { recursive: true });
  const app = await electron.launch({ executablePath: path.resolve('node_modules/electron/dist/electron'), args: ['.', '--no-sandbox', '--user-data-dir=' + path.join(home, 'ud')], env: { ...process.env, SILO_TEST: '1', HOME: home, XDG_DOWNLOAD_DIR: dl } });
  const win = await app.firstWindow(); await win.waitForSelector('#addr'); let fails = 0; const chk = (n, ok, e) => { console.log((ok ? 'PASS ' : 'FAIL ') + n + (e ? ' ' + e : '')); if (!ok) fails++; };
  const ev = (fn, a) => app.evaluate(fn, a); const wait = ms => new Promise(r => setTimeout(r, ms));
  const procs = () => spawnSync('pgrep', ['-f', '/tmp/toolsT/yt-dlp'], { encoding: 'utf8' }).stdout.trim().split('\n').filter(Boolean).length;
  const dlDir = await ev(({ app }) => app.getPath('downloads')); const IGNORE = new Set(['ud', 'Downloads', '.cache', '.config', '.local']); const leftovers = () => fs.existsSync(dlDir) ? fs.readdirSync(dlDir).filter(n => !IGNORE.has(n)) : [];
  const id = await ev(async (_, u) => (await global.__silo.createTab({ url: u, container: 'iso' })).id, base); await wait(1500);
  await ev((_, id) => { const s = global.__silo.store.data.settings; s.ytdlpPath = '/tmp/toolsT/yt-dlp'; s.ffmpegPath = '/tmp/toolsT/ffmpeg'; global.__silo.startMedia(id, { mode: 'page', url: global.__silo.tabs.get(id).url }); }, id);
  let rec; for (let i = 0; i < 40; i++) { await wait(500); rec = await ev(() => { const d = global.__silo.downloads[0]; return { id: d.id, state: d.state, received: d.received, name: d.name }; }); if (served > 8e6) break; }
  chk('download is running before cancel', rec.state === 'progressing' && procs() > 0 && served > 8e6, JSON.stringify({ served, procs: procs(), rec }));
  const t0 = Date.now(); await win.evaluate(async id => window.silo.invoke('download:cancel', id), rec.id);
  const after = await ev(() => { const d = global.__silo.downloads[0]; return { state: d.state, error: d.error }; }); chk('state flips to cancelled immediately', after.state === 'cancelled', JSON.stringify(after) + ' ' + (Date.now() - t0) + 'ms');
  await wait(1500); const s1 = served; await wait(1500);
  chk('the server stops being read (download really stopped)', served - s1 < 2e6, 'served after cancel: ' + (served - s1));
  chk('no yt-dlp processes left running', procs() === 0, String(procs()));
  chk('no partial files left in Downloads', leftovers().length === 0, leftovers().join(','));
  const tmpLeft = fs.readdirSync(os.tmpdir()).filter(n => n.startsWith('silo-dl-')).length; chk('private temp folder removed', tmpLeft === 0, String(tmpLeft));
  chk('state stays cancelled (not changed to failed)', (await ev(() => global.__silo.downloads[0].state)) === 'cancelled');
  // "video with sound" (two downloads + join): Cancel during the first download
  await ev((_, u) => { global.__silo.store.data.settings.ffmpegPath = '/tmp/toolsT/ffmpeg'; global.__silo.startMedia(global.__silo.stateForUi().activeId, { mode: 'together', videoUrl: u + 'dl.bin', audioUrl: u + 'dl.bin' }); }, base);
  let r3; for (let i = 0; i < 30; i++) { await wait(400); r3 = await ev(() => { const d = global.__silo.downloads[0]; return { id: d.id, state: d.state, name: d.name }; }); if (served2 > 6e6) break; }
  const sb = served2; await win.evaluate(async id => window.silo.invoke('download:cancel', id), r3.id); await wait(1500); const sc = served2; await wait(1000);
  chk('video-with-sound: cancelled, stopped, temp files removed', (await ev(() => global.__silo.downloads[0].state)) === 'cancelled' && served2 - sc < 1e6 && fs.readdirSync(os.tmpdir()).filter(n => n.startsWith('silo-tog-')).length === 0 && leftovers().length === 0, 'state/after: ' + (served2 - sc));
  // normal browser download (file link): Cancel stops it and removes the partial file
  await ev((_, u) => { global.__silo.startMedia(global.__silo.stateForUi().activeId, { mode: 'direct', url: u }); }, base + 'dl.bin');
  let r2; for (let i = 0; i < 30; i++) { await wait(400); r2 = await ev(() => { const d = global.__silo.downloads.find(x => x.kind === 'file'); return d && { id: d.id, state: d.state, path: d.path }; }); if (r2 && served2 > 6e6) break; }
  chk('file download is running', r2 && r2.state === 'progressing' && served2 > 6e6, JSON.stringify(r2));
  await win.evaluate(async id => window.silo.invoke('download:cancel', id), r2.id); await wait(1500); const sa = served2; await wait(1000);
  chk('file download: cancelled and stopped', (await ev(() => global.__silo.downloads.find(x => x.kind === 'file').state)) === 'cancelled' && served2 - sa < 1e6, 'served after: ' + (served2 - sa));
  chk('file download: no partial file left', leftovers().length === 0, leftovers().join(','));
  await app.close(); srv.close(); process.exit(fails ? 1 : 0);
})().catch(e => { console.error('ERR', e); process.exit(2); });
