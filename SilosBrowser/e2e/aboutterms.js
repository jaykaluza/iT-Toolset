const { _electron: electron } = require('playwright'); const path = require('path'), os = require('os'), fs = require('fs');
(async () => {
  const app = await electron.launch({ executablePath: path.resolve('node_modules/electron/dist/electron'), args: ['.', '--no-sandbox', '--user-data-dir=' + fs.mkdtempSync(path.join(os.tmpdir(), 'ud-'))], env: { ...process.env, SILO_TEST: '1' } });
  const win = await app.firstWindow(); await win.waitForSelector('#addr'); let fails = 0; const wait = ms => new Promise(r => setTimeout(r, ms));
  const chk = (n, ok, e) => { console.log((ok ? 'PASS ' : 'FAIL ') + n + (e ? ' ' + e : '')); if (!ok) fails++; };
  const labels = await app.evaluate((el) => { const m = el.Menu.getApplicationMenu().items.find(i => i.label === 'About'); return m.submenu.items.map(i => i.label); });
  chk('the About menu lists Privacy policy, Terms and Conditions, EULA in that order', (() => { const i = labels.indexOf('Privacy policy'); return i >= 0 && labels[i + 1] === 'Terms and Conditions' && labels[i + 2] === 'EULA'; })(), JSON.stringify(labels));
  const before = await app.evaluate(() => global.__silo.tabs.size);
  await app.evaluate((el) => { el.Menu.getApplicationMenu().items.find(i => i.label === 'About').submenu.items.find(i => i.label === 'Terms and Conditions').click(); }); await wait(1500);
  const after = await app.evaluate(() => ({ n: global.__silo.tabs.size, urls: [...global.__silo.tabs.values()].map(t => t.url) }));
  chk('choosing Terms and Conditions opens terms.html on nesiam.com in a new tab', after.n === before + 1 && after.urls.some(u => /nesiam\.com\/terms\.html/.test(u)), JSON.stringify(after));
  await app.close(); process.exit(fails ? 1 : 0);
})().catch(e => { console.error('ERR', e); process.exit(2); });
