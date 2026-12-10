const { _electron: electron } = require('playwright'); const path = require('path'), os = require('os'), fs = require('fs');
(async () => {
  const ud = fs.mkdtempSync(path.join(os.tmpdir(), 'ud-'));
  const app = await electron.launch({ executablePath: path.resolve('node_modules/electron/dist/electron'), args: ['.', '--no-sandbox', '--user-data-dir=' + ud], env: { ...process.env, SILO_TEST: '1' } });
  const win = await app.firstWindow(); await win.waitForSelector('#addr'); let fails = 0;
  const chk = (n, ok, e) => { console.log((ok ? 'PASS ' : 'FAIL ') + n + (e ? ' ' + e : '')); if (!ok) fails++; };
  const r = await app.evaluate(() => {
    const S = global.__silo; const st = S.store || null;
    return Object.keys(S).join(',');
  });
  console.log(r);
  const out = await app.evaluate(() => { const S = global.__silo; const t = S.speedDialTiles(); const url = S.newTabPage(); return { n: t.length, html: decodeURIComponent(url.split(',').slice(1).join(',')) }; });
  chk('new tab page renders a search box', /class="sb"/.test(out.html));
  chk('grid CSS present', /grid-template-columns/.test(out.html));
  chk('page allows only data: images', /img-src data:;/.test(out.html) && !/script-src/.test(out.html));
  const t2 = await app.evaluate(() => { const S = global.__silo; S.store.data.pins = [{ url: 'https://example.com/', title: 'Example' }, { url: 'https://news.test/', title: 'A very long headline-like site title that must be truncated nicely' }]; S.store.data.icons = { 'https://example.com': 'data:image/png;base64,iVBORw0KGgo=' }; return decodeURIComponent(S.newTabPage().split(',').slice(1).join(',')); });
  chk('pinned tiles show, with cached icon or letter fallback', /<img src="data:image\/png/.test(t2) && /class="l">N</.test(t2) && (t2.match(/class="tile"/g) || []).length === 2);
  chk('tiles carry unpin links', /silo-action:unpin/.test(t2));
  await app.close(); process.exit(fails ? 1 : 0);
})().catch(e => { console.error('ERR', e); process.exit(2); });
