const { _electron: electron } = require('playwright'); const http = require('http'), path = require('path'), os = require('os'), fs = require('fs'), { spawnSync } = require('child_process');
(async () => {
  const files = { '/v.mp4': '/tmp/bigsilent.mp4', '/a.m4a': '/tmp/bigmusic.m4a', '/vs.mp4': '/tmp/bigsound.mp4' };
  const srv = http.createServer((q, r) => { if (q.url === '/missing.mp4') { r.statusCode = 404; return r.end('nope'); } if (files[q.url]) { const b = fs.readFileSync(files[q.url]); r.setHeader('content-type', q.url.endsWith('m4a') ? 'audio/mp4' : 'video/mp4'); r.setHeader('content-length', b.length); return r.end(b); }
    r.setHeader('content-type', 'text/html'); r.end('<title>Split Clip</title><video src="/v.mp4"></video><audio src="/a.m4a"></audio><script>document.querySelector("video").load();fetch("/a.m4a");</script>'); });
  await new Promise(r => srv.listen(0, '127.0.0.1', r)); const base = 'http://127.0.0.1:' + srv.address().port;
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'home-'));
  const app = await electron.launch({ executablePath: path.resolve('node_modules/electron/dist/electron'), args: ['.', '--no-sandbox', '--user-data-dir=' + path.join(home, 'ud')], env: { ...process.env, SILO_TEST: '1', HOME: home } });
  const win = await app.firstWindow(); await win.waitForSelector('#addr'); let fails = 0; const chk = (n, ok, e) => { console.log((ok ? 'PASS ' : 'FAIL ') + n + (e ? ' ' + e : '')); if (!ok) fails++; };
  const ev = (fn, a) => app.evaluate(fn, a); const wait = ms => new Promise(r => setTimeout(r, ms));
  const info = f => { const t = spawnSync('/tmp/toolsT/ffmpeg', ['-hide_banner', '-i', f], { encoding: 'utf8' }).stderr; return { v: (t.match(/Video:/g) || []).length, a: (t.match(/Audio:/g) || []).length }; };
  await ev((_, ) => { global.__silo.store.data.settings.ffmpegPath = '/tmp/toolsT/ffmpeg'; });
  const id = await ev(async (_, u) => { const t = await global.__silo.createTab({ url: u, container: 'iso' }); return t.id; }, base + '/page'); await wait(2500);
  const found = await ev((_, id) => [...global.__silo.tabs.get(id).media.values()].map(m => m.kind), id); chk('page detected as separate video and audio', found.includes('video') && found.includes('audio'), found.join(','));
  await win.click('#mediabtn'); await wait(900); const txt = await win.textContent('#pbody'); chk('panel offers "Save video with sound" for the split page', /Video with sound, in one file/.test(txt) && /Save video with sound/.test(txt), txt.slice(0, 120));
  const run = async (vu, au) => { await ev((_, [id, vu, au]) => { const t = global.__silo.tabs.get(id); global.__silo.startMedia(id, { mode: 'together', videoUrl: new URL(vu, t.url).href, audioUrl: new URL(au, t.url).href }); }, [id, vu, au]);
    let rec; for (let i = 0; i < 60; i++) { await wait(500); rec = await ev(() => { const d = global.__silo.downloads[0]; return { state: d.state, path: d.path, error: d.error, name: d.name }; }); if (rec.state !== 'progressing') break; } return rec; };
  let r = await run('/v.mp4', '/a.m4a'); chk('separate video + audio saved as ONE file', r.state === 'completed' && fs.existsSync(r.path), JSON.stringify(r)); chk('result has one picture and one sound', (() => { const i = info(r.path); return i.v === 1 && i.a === 1; })(), r.path && JSON.stringify(info(r.path)));
  const tmpLeft = fs.readdirSync(os.tmpdir()).filter(n => n.startsWith('silo-tog-')).length; chk('temporary files cleaned up', tmpLeft === 0, String(tmpLeft));
  r = await run('/vs.mp4', '/a.m4a'); chk('video that already has sound is kept as is', r.state === 'completed' && info(r.path).a === 1 && /already had sound/.test(r.name), JSON.stringify(r));
  r = await run('/a.m4a', '/a.m4a'); chk('a file with no picture is refused clearly', r.state === 'failed' && /no picture/.test(r.error), r.error);
  r = await run('/missing.mp4', '/a.m4a'); chk('a dead link fails with a clear message', r.state === 'failed' && /HTTP 404/.test(r.error), r.error);
  await app.close(); srv.close(); process.exit(fails ? 1 : 0);
})().catch(e => { console.error('ERR', e); process.exit(2); });
