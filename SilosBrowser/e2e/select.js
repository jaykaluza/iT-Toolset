const { _electron: electron } = require('playwright'); const path = require('path'), os = require('os'), fs = require('fs');
(async () => {
  const ud = fs.mkdtempSync(path.join(os.tmpdir(), 'ud-'));
  const app = await electron.launch({ executablePath: path.resolve('node_modules/electron/dist/electron'), args: ['.', '--no-sandbox', '--user-data-dir=' + ud], env: { ...process.env, SILO_TEST: '1' } });
  const win = await app.firstWindow(); await win.waitForSelector('#addr'); let fails = 0; const wait = ms => new Promise(r => setTimeout(r, ms));
  const chk = (n, ok, e) => { console.log((ok ? 'PASS ' : 'FAIL ') + n + (e ? ' ' + e : '')); if (!ok) fails++; };
  await win.click('#cirbtn'); await wait(1500); const sel = win.locator('#pbody select').first(); await sel.focus();
  await win.evaluate(() => { window.__sel = document.querySelector('#pbody select'); });
  await wait(5500); // longer than two refresh polls
  chk('a focused dropdown is not rebuilt by the refresh timer', await win.evaluate(() => document.querySelector('#pbody select') === window.__sel && document.activeElement === window.__sel));
  await sel.selectOption('confidential'); await wait(1200);
  chk('choosing a label sticks and the panel refreshes', await win.evaluate(() => document.querySelector('#pbody select').value === 'confidential'));
  chk('panel explains the chosen label', /10 minutes/.test(await win.textContent('#pbody')));
  await app.close(); process.exit(fails ? 1 : 0);
})().catch(e => { console.error('ERR', e); process.exit(2); });
