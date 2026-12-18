const { _electron: electron } = require('playwright'); const path = require('path'), os = require('os'), fs = require('fs');
/* the small popup under the download arrow is the "Recent" history: folded until clicked */
(async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dl-')); const f1 = path.join(dir, 'a.pdf'), f2 = path.join(dir, 'b.pdf'); fs.writeFileSync(f1, 'x'); fs.writeFileSync(f2, 'y');
  const app = await electron.launch({ executablePath: path.resolve('node_modules/electron/dist/electron'), args: ['.', '--no-sandbox', '--user-data-dir=' + fs.mkdtempSync(path.join(os.tmpdir(), 'ud-'))], env: { ...process.env, SILO_TEST: '1' } });
  const win = await app.firstWindow(); await win.waitForSelector('#addr'); let fails = 0; const wait = ms => new Promise(r => setTimeout(r, ms));
  const chk = (n, ok, e) => { console.log((ok ? 'PASS ' : 'FAIL ') + n + (e ? ' ' + e : '')); if (!ok) fails++; };
  await app.evaluate((x, a) => { const d = global.__silo.downloads; d.length = 0; d.unshift({ id: 1, name: 'a.pdf', kind: 'file', state: 'completed', received: 1, total: 1, path: a[0], error: '' }, { id: 2, name: 'b.pdf', kind: 'file', state: 'completed', received: 1, total: 1, path: a[1], error: '' }); }, [f1, f2]);
  await win.evaluate(() => window.silo.invoke('dlpop:pop', 1200, 40, false)); await wait(1500);
  const pop = app.windows().find(p => /dlpop\.html/.test(p.url())); if (!pop) { console.log('FAIL popup window not found', app.windows().map(p => p.url())); process.exit(1); }
  chk('the popup has a "Recent" header with the count', /Recent/.test(await pop.textContent('#hdr')) && /\(2\)/.test(await pop.textContent('#hdr')), await pop.textContent('#hdr'));
  chk('it starts folded: no file rows, no All downloads link', (await pop.locator('#rows .row').count()) === 0 && !(await pop.isVisible('#all')));
  await pop.click('#hdr'); await wait(600);
  chk('a click on Recent opens the history (2 files)', (await pop.locator('#rows .row').count()) === 2 && (await pop.isVisible('#all')));
  await pop.click('#hdr'); await wait(600);
  chk('and folds it again', (await pop.locator('#rows .row').count()) === 0);
  await app.evaluate((x, a) => { global.__silo.downloads.unshift({ id: 3, name: 'video.mp4', kind: 'media', state: 'progressing', received: 40, total: 100, path: '', error: '' }); }, [f1]); await wait(1500);
  chk('a download that is still being saved shows even while Recent is folded', (await pop.locator('#rows .row').count()) === 1 && /video\.mp4/.test(await pop.textContent('#rows')));
  await app.close(); process.exit(fails ? 1 : 0);
})().catch(e => { console.error('ERR', e); process.exit(2); });
