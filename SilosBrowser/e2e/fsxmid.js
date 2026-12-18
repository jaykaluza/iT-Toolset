const { _electron: electron } = require('playwright'); const path = require('path'), os = require('os'), fs = require('fs');
(async () => {
  const app = await electron.launch({ executablePath: path.resolve('node_modules/electron/dist/electron'), args: ['.', '--no-sandbox', '--user-data-dir=' + fs.mkdtempSync(path.join(os.tmpdir(), 'ud-'))], env: { ...process.env, SILO_TEST: '1' } });
  await app.firstWindow(); let fails = 0; const wait = ms => new Promise(r => setTimeout(r, ms));
  const chk = (n, ok, e) => { console.log((ok ? 'PASS ' : 'FAIL ') + n + (e ? ' ' + e : '')); if (!ok) fails++; };
  await app.evaluate(() => global.__silo.fsxSet(true, 1280)); await wait(500);
  const b = await app.evaluate(() => global.__silo.fsxBounds());
  chk('the full-screen exit x is at the top middle (a 44 px box centred on a 1280 px screen)', b && b.x === 618 && b.y === 0 && b.width === 44, JSON.stringify(b));
  await app.evaluate(() => global.__silo.fsxSet(true, 1920)); await wait(300);
  const b2 = await app.evaluate(() => global.__silo.fsxBounds()); chk('and it follows the screen width (1920)', b2 && b2.x === 938, JSON.stringify(b2));
  await app.close(); process.exit(fails ? 1 : 0);
})().catch(e => { console.error('ERR', e); process.exit(2); });
