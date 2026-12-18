const { _electron: electron } = require('playwright'); const path = require('path'), os = require('os'), fs = require('fs');
(async () => {
  const app = await electron.launch({ executablePath: path.resolve('node_modules/electron/dist/electron'), args: ['.', '--no-sandbox', '--user-data-dir=' + fs.mkdtempSync(path.join(os.tmpdir(), 'ud-'))], env: { ...process.env, SILO_TEST: '1' } });
  const win = await app.firstWindow(); await win.waitForSelector('#addr'); let fails = 0; const wait = ms => new Promise(r => setTimeout(r, ms));
  const chk = (n, ok, e) => { console.log((ok ? 'PASS ' : 'FAIL ') + n + (e ? ' ' + e : '')); if (!ok) fails++; };
  const done = { id: 1, name: 'screenshot.pdf', kind: 'file', state: 'completed', received: 100, total: 100, path: '', error: '' };
  await win.evaluate(d => { S.downloads = [d]; try { if (S.panelOpen) closePanel(); openPanel('media'); } catch (e) {} }, done); await wait(800);
  chk('finished downloads are not listed under Audio and video', (await win.locator('#pbody .dlstrip').count()) === 0 && !/Recent/.test(await win.textContent('#pbody')));
  await win.evaluate(d => { S.downloads = [Object.assign({}, d, { id: 2, name: 'video.mp4', state: 'progressing', received: 40 })]; drawPanel(); }, done); await wait(500);
  chk('a download that is still being saved still shows its progress', (await win.locator('#pbody .dlstrip').count()) === 1 && /Saving/.test(await win.textContent('#pbody .dlstrip')));
  await app.close(); process.exit(fails ? 1 : 0);
})().catch(e => { console.error('ERR', e); process.exit(2); });
