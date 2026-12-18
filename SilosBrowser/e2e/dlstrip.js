const { _electron: electron } = require('playwright'); const path = require('path'), os = require('os'), fs = require('fs');
(async () => {
  const app = await electron.launch({ executablePath: path.resolve('node_modules/electron/dist/electron'), args: ['.', '--no-sandbox', '--user-data-dir=' + fs.mkdtempSync(path.join(os.tmpdir(), 'ud-'))], env: { ...process.env, SILO_TEST: '1' } });
  const win = await app.firstWindow(); await win.waitForSelector('#addr'); let fails = 0; const wait = ms => new Promise(r => setTimeout(r, ms));
  const chk = (n, ok, e) => { console.log((ok ? 'PASS ' : 'FAIL ') + n + (e ? ' ' + e : '')); if (!ok) fails++; };
  const done = { id: 1, name: 'screenshot.pdf', kind: 'file', state: 'completed', received: 100, total: 100, path: '', error: '' };
  await win.evaluate(d => { S.downloads = [d]; try { if (S.panelOpen) closePanel(); openPanel('media'); } catch (e) {} }, done); await wait(800);
  chk('no download list inside the Audio and video panel', (await win.locator('#pbody .dlstrip').count()) === 0 && !/Recent/.test(await win.textContent('#pbody')));
  await app.evaluate(() => { global.__dlPopCalls = []; });
  await win.evaluate(d => { S.downloads = [Object.assign({}, d, { id: 2, name: 'video.mp4', state: 'progressing', received: 40 })]; render(); }, done); await wait(500);
  const pops = await app.evaluate(() => global.__dlPopCalls);
  chk('a save that starts opens the small popup under the download arrow', pops.length === 1 && pops[0] === true, JSON.stringify(pops));
  chk('and the Audio and video panel still has no list of its own', (await win.locator('#pbody .dlstrip').count()) === 0);
  await win.evaluate(d => { render(); }, done); await wait(300);
  chk('the popup is asked for once per download, not on every refresh', (await app.evaluate(() => global.__dlPopCalls.length)) === 1);
  await app.close(); process.exit(fails ? 1 : 0);
})().catch(e => { console.error('ERR', e); process.exit(2); });
