const { _electron: electron } = require('playwright'); const http = require('http'), path = require('path'), os = require('os'), fs = require('fs'), QR = require('qrcode');
(async () => {
  let port = 0;
  const qrPng = await QR.toBuffer('https://micr0soft-login.xyz/verify?u=a', { width: 300 });
  const srv = http.createServer((q, r) => {
    const html = s => { r.setHeader('content-type', 'text/html'); r.end(s); };
    if (q.url === '/fake') html('<title>Sign in to your Microsoft account</title><img src="https://aadcdn.msauth.net/logo.png"><h1>Document shared with you</h1><p>Sign in to Microsoft to view the document</p><form action="http://localhost:' + port + '/steal" method="post"><input name="email"><input type="password" name="p"></form>');
    else if (q.url === '/ok') html('<title>My bakery</title><h1>Fresh bread</h1><form action="/login"><input type="password" name="p"></form>');
    else if (q.url === '/qr') html('<title>Poster</title><h1>Scan to pay</h1><img src="/code.png">');
    else if (q.url === '/code.png') { r.setHeader('content-type', 'image/png'); r.end(qrPng); }
    else if (q.url === '/r1') { r.statusCode = 302; r.setHeader('location', '/r2'); r.end(); }
    else if (q.url === '/r2') { r.statusCode = 301; r.setHeader('location', 'https://example.test/final'); r.end(); }
    else html('<title>x</title>ok');
  });
  await new Promise(r => srv.listen(0, '127.0.0.1', r)); port = srv.address().port; const base = 'http://127.0.0.1:' + port;
  const ud = fs.mkdtempSync(path.join(os.tmpdir(), 'ud-'));
  const app = await electron.launch({ executablePath: path.resolve('node_modules/electron/dist/electron'), args: ['.', '--no-sandbox', '--user-data-dir=' + ud], env: { ...process.env, SILO_TEST: '1', SILO_ALLOW_LOCAL_FOLLOW: '1' } });
  const win = await app.firstWindow(); await win.waitForSelector('#addr'); let fails = 0; const wait = ms => new Promise(r => setTimeout(r, ms));
  const chk = (n, ok, e) => { console.log((ok ? 'PASS ' : 'FAIL ') + n + (e ? ' ' + e : '')); if (!ok) fails++; };
  const inv = (ch, ...a) => win.evaluate(([ch, a]) => window.silo.invoke(ch, ...a), [ch, a]);
  const aid = () => app.evaluate(() => global.__silo.stateForUi().activeId);
  await inv('nav:go', await aid(), base + '/ok'); await wait(1800);
  let t = await inv('threat:get'); chk('a normal page with its own login is fine', t.page && t.page.verdict === 'ok', JSON.stringify(t.page && t.page.reasons));
  chk('panel stays closed for a normal page', !(await win.isVisible('#panel')));
  await inv('nav:go', await aid(), base + '/fake'); await wait(2500);
  t = await inv('threat:get'); chk('fake Microsoft login detected as dangerous', t.page && t.page.verdict === 'danger' && t.page.claimed.includes('Microsoft 365 / Outlook'), JSON.stringify(t.page && t.page.reasons.map(r => r.code)));
  chk('reasons include hotlinked logo + password sent elsewhere + lure', ['hotlink', 'formaway', 'impersonation'].every(c => t.page.reasons.some(r => r.code === c)), JSON.stringify(t.page.reasons.map(r => r.code)));
  chk('panel opened by itself with a red Threat header', await win.isVisible('#panel') && (await win.locator('#pbody .fold.danger .vp', { hasText: 'Threat' }).count()) >= 1);
  await win.locator('#pbody .fold.danger .fh').first().click(); await wait(400);   // sections start folded
  chk('opening it shows Dangerous and who it pretends to be', /Dangerous/.test(await win.textContent('#pbody')) && /Pretends to be: Microsoft/.test(await win.textContent('#pbody')), (await win.textContent('#pbody')).slice(0, 150));
  chk('toolbar shows the alert', (await win.textContent('#thrn')) === '!', await win.textContent('#thrn') + ' ' + JSON.stringify(await app.evaluate(() => global.__silo.stateForUi().threat)) + ' vis=' + await win.isVisible('#panel'));
  // QR on the page
  await inv('nav:go', await aid(), base + '/qr'); await wait(1800);
  const ids = await inv('qr:page'); await wait(300); t = await inv('threat:get');
  const q = t.results.find(r => ids.includes(r.id)); chk('QR code read from the page', !!q && q.text === 'https://micr0soft-login.xyz/verify?u=a', JSON.stringify(q && q.text));
  chk('QR link judged dangerous (lookalike Microsoft)', q && q.verdict === 'danger' && q.assess.reasons.some(r => r.code === 'lookalike' || r.code === 'brandhost'));
  // image file report: png with hidden payload appended
  const rid = await app.evaluate((x, b64) => global.__silo.imageReport(Buffer.from(b64, 'base64'), 'test image').id, await qrPng.toString('base64'));
  await wait(200); t = await inv('threat:get'); const ir = t.results.find(r => r.id === rid); chk('clipboard image analyzed with format/size and its QR', ir && ir.image.format === 'PNG' && ir.qr.length === 1, JSON.stringify(ir && ir.image && ir.image.format));
  // manual check, shortener and embedded redirect
  const c1 = await inv('threat:check', 'https://bit.ly/3abc'); chk('shortener flagged', c1.assess.reasons.some(r => r.code === 'short'));
  const c2 = await inv('threat:check', 'https://trusted.example/r?u=https%3A%2F%2Fevil.example%2Fp'); chk('hidden redirect target revealed', c2.assess.targets[0] === 'https://evil.example/p', JSON.stringify(c2.assess.targets));
  const c3 = await inv('threat:check', 'WIFI:S:CafeFree;T:nopass;;'); chk('Wi-Fi QR explained', c3.kind === 'wifi' && c3.notes.length === 1 && c3.detail.ssid === 'CafeFree');
  // follow redirects
  const f = await inv('threat:follow', base + '/r1'); chk('redirect chain followed to the real destination', f.hops.length === 3 && f.final === 'https://example.test/final', JSON.stringify(f.hops));
  // threat list
  await app.evaluate(() => { const f = global.__silo.feeds(); f.d = { updated: Date.now(), lists: { OpenPhish: { kind: 'urls', urls: ['http://127.0.0.1:' + 1 + '/x'], hosts: [] } } }; f.build(); });
  // trust this site
  await inv('nav:go', await aid(), base + '/fake'); await wait(2200); await inv('threat:trust', '127.0.0.1'); t = await inv('threat:get'); chk('trusting a site clears the warning', t.page.trusted === true);
  // panel renders results
  await win.click('#thrbtn').catch(() => {}); await wait(700); if (!(await win.isVisible('#panel'))) { await win.click('#thrbtn'); await wait(700); } for (let k = 0; k < 6 && (await win.locator('#pbody .fold:not(.open) .fh').count()) > 0; k++) { await win.locator('#pbody .fold:not(.open) .fh').first().click({ timeout: 3000 }).catch(() => {}); await wait(300); }   // open every folded section
  const txt = await win.textContent('#pbody');
  chk('panel shows the QR contents and scan buttons', /Scan this page/.test(txt) && /micr0soft-login/.test(txt) && /Exactly what it contains/.test(txt), txt.slice(0, 160));
  await app.close(); srv.close(); process.exit(fails ? 1 : 0);
})().catch(e => { console.error('ERR', e); process.exit(2); });
