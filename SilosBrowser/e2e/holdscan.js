const { _electron: electron } = require('playwright'); const http = require('http'), path = require('path'), os = require('os'), fs = require('fs'), QR = require('qrcode');
(async () => {
  const qrPng = await QR.toBuffer('https://micr0soft-login.xyz/verify?u=a', { width: 260 });
  const srv = http.createServer((q, r) => {
    if (q.url === '/code.png') { r.setHeader('content-type', 'image/png'); r.end(qrPng); return; }
    r.setHeader('content-type', 'text/html');
    r.end('<title>Attachment</title><body style="margin:0"><a href="http://bit.ly/3abc" style="display:block;width:300px;height:40px">short link</a><img src="/code.png" style="display:block;margin-top:20px"></body>'); });
  await new Promise(r => srv.listen(0, '127.0.0.1', r)); const base = 'http://127.0.0.1:' + srv.address().port;
  const app = await electron.launch({ executablePath: path.resolve('node_modules/electron/dist/electron'), args: ['.', '--no-sandbox', '--user-data-dir=' + fs.mkdtempSync(path.join(os.tmpdir(), 'ud-'))], env: { ...process.env, SILO_TEST: '1' } });
  const win = await app.firstWindow(); await win.waitForSelector('#addr'); let fails = 0; const wait = ms => new Promise(r => setTimeout(r, ms));
  const chk = (n, ok, e) => { console.log((ok ? 'PASS ' : 'FAIL ') + n + (e ? ' ' + e : '')); if (!ok) fails++; };
  const inv = (ch, ...a) => win.evaluate(([ch, a]) => window.silo.invoke(ch, ...a), [ch, a]);
  const aid = () => app.evaluate(() => global.__silo.stateForUi().activeId);
  await inv('nav:go', await aid(), base + '/'); await wait(2000);
  const ev = (type, x) => app.evaluate((el, a) => { const t = [...global.__silo.tabs.values()][0]; t.wc.sendInputEvent({ type: a.ty, x: a.x, y: 15, button: 'left', clickCount: 1 }); }, { ty: type, x: x || 30 });
  // a quick click must not scan
  await ev('mouseDown', 700); await wait(150); await ev('mouseUp', 700); await wait(1500);
  let t = await inv('threat:get'); chk('a normal click does not start a scan', !(t.results || []).length, JSON.stringify((t.results || []).length));
  // press and hold on an empty part of the page (like the reading pane or a PDF): the screen is scanned for a QR code
  const evy = (type, x, y) => app.evaluate((el, a) => { const t = [...global.__silo.tabs.values()][0]; t.wc.sendInputEvent({ type: a.ty, x: a.x, y: a.y, button: 'left', clickCount: 1 }); }, { ty: type, x, y });
  await evy('mouseDown', 700, 400); await wait(1500); await evy('mouseUp', 700, 400); await wait(1200);
  t = await inv('threat:get'); let rs = t.results || [];
  chk('holding on the page reads the QR code on screen', rs.some(r => r.text === 'https://micr0soft-login.xyz/verify?u=a'), JSON.stringify(rs.map(r => r.text)));
  chk('the safety panel opens by itself', await win.isVisible('#panel'));
  const txt = await win.textContent('#pbody');
  chk('no raw "[object" text in the panel', !/\[object /.test(txt));
  chk('sections are collapsed, with a coloured header', (await win.locator('#pbody .fold').count()) >= 2 && (await win.locator('#pbody .fold.open').count()) === 0, txt.slice(0, 120));
  chk('the QR section header reads Threat in red (look-alike address)', await win.locator('#pbody .fold.danger .vp.danger', { hasText: 'Threat' }).count() >= 1);
  chk('the page section header reads OK in green', await win.locator('#pbody .fold.ok .vp.ok', { hasText: 'OK' }).count() >= 1);
  await win.locator('#pbody .fold.danger .fh').first().click(); await wait(500);
  chk('a click on the header opens the details', (await win.locator('#pbody .fold.open').count()) === 1 && /micr0soft|Link|QR/.test(await win.textContent('#pbody .fold.open .fb')));
  chk('results are in separate sections (QR codes)', /QR codes found \(1\)/.test(txt), txt.slice(0, 160));
  // press and hold on a link: the page\'s own hold check handles it once, and releasing does not follow the link
  await evy('mouseDown', 30, 15); await wait(1800); await evy('mouseUp', 30, 15); await wait(1500);
  chk('releasing after a hold on a link does not follow it', /127\.0\.0\.1/.test(await app.evaluate(() => [...global.__silo.tabs.values()][0].url)));
  t = await inv('threat:get'); rs = t.results || [];
  chk('the held link is checked once', rs.filter(r => /bit\.ly/.test(r.text || '')).length === 1, JSON.stringify(rs.map(r => r.text)));
  // a hold whose release never arrives must not swallow a later right-click release
  await evy('mouseDown', 700, 400); await wait(1500);   // hold fires, no mouseUp for the left button
  await evy('mouseDown', 700, 400);                     // the next press clears the state
  const stuck = await app.evaluate(() => [...global.__silo.tabs.values()][0].holdFired);
  chk('a new press clears a lost hold release', stuck === false, String(stuck));
  await evy('mouseUp', 700, 400);
  await app.close(); srv.close(); process.exit(fails ? 1 : 0);
})().catch(e => { console.error('ERR', e); process.exit(2); });
