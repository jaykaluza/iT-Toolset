/* Pictures of the real Silos browser for its "How it works" video, with made-up pages and a throwaway profile.
   Run after "npm ci" and "npm install --no-save playwright" in SilosBrowser/.  Writes work/silos/*.png and menus.json. */
const path = require('path'), os = require('os'), fs = require('fs'), http = require('http');
const SILOS = path.join(__dirname, '..', 'SilosBrowser');
const { _electron: electron } = require(path.join(SILOS, 'node_modules', 'playwright'));
const QR = require(path.join(SILOS, 'node_modules', 'qrcode'));
const SLIDES = process.argv.includes('--slides');   // the landing page carousel's pictures (1360 x 820)
const OUT = path.join(__dirname, 'work', SLIDES ? 'silos-slides' : 'silos');
fs.mkdirSync(OUT, { recursive: true });
const W = SLIDES ? 1360 : 1280, H = SLIDES ? 820 : 640, wait = ms => new Promise(r => setTimeout(r, ms));
const page = (title, body, bg = '#fff') => `<!doctype html><meta charset="utf-8"><title>${title}</title><body style="margin:0;font:18px/1.5 'Segoe UI',sans-serif;background:${bg};color:#1b2430">${body}</body>`;
const head = (name, color) => `<div style="background:${color};color:#fff;padding:18px 48px;font-size:22px;font-weight:700">${name}</div>`;

(async () => {
  let port = 0;
  const qr = await QR.toBuffer('https://micr0soft-login.example/verify?u=you', { width: 280 });
  const srv = http.createServer((q, r) => {
    const host = (q.headers.host || '').split(':')[0], send = s => { r.setHeader('content-type', 'text/html; charset=utf-8'); r.end(s); };
    const hop = (to, code = 302) => { r.statusCode = code; r.setHeader('location', to); r.end(); };
    const at = (h, p) => `http://${h}${port === 80 ? '' : ':' + port}${p}`;
    const jwt = o => [{ alg: 'none' }, o, 'demo'].map(x => Buffer.from(typeof x === 'string' ? x : JSON.stringify(x)).toString('base64url')).join('.');
    if (/^(work|inbox)\.example$/.test(host)) r.setHeader('set-cookie', `session_id=made-up-demo-value-0123456789; Max-Age=1209600; Path=/; HttpOnly; SameSite=Lax`);
    const token = `<script>localStorage.setItem('access_token','${jwt({ iss: 'http://work.example', aud: 'board', upn: 'you@example.com', name: 'you', amr: ['pwd', 'mfa'], iat: Math.floor(Date.now() / 1000), exp: Math.floor(Date.now() / 1000) + 3600 })}')</script>`;
    if (q.url === '/poster.jpg') { r.setHeader('content-type', 'image/jpeg'); r.end(fs.readFileSync(path.join(__dirname, '..', 'docs', 'how-to-run.jpg'))); return; }
    if (q.url === '/town-clip.mp4') { r.setHeader('content-type', 'video/mp4'); r.end(fs.readFileSync(path.join(__dirname, '..', 'docs', 'how-to-run.mp4'))); return; }
    if (host === 'videos.example') return send(page('Town Videos', head('Town Videos', '#2b4a6f') + `<div style="padding:24px 48px"><h2>Our own clip: opening day</h2><video src="/town-clip.mp4" poster="/poster.jpg" width="640" height="360" controls style="background:#000;border-radius:8px"></video></div>`));
    if (host === 'promo.example') return send(page('Prize page', head('Daily Deals', '#6a1b9a') + `<div style="text-align:center;padding:36px"><a href="${at('short.example', '/x7')}"><img id="banner" width="640" height="220" alt="You won a prize"></a><p>Click the picture to claim it.</p></div><script>const c=document.createElement('canvas');c.width=640;c.height=220;const g=c.getContext('2d');g.fillStyle='#ffc400';g.fillRect(0,0,640,220);g.fillStyle='#4a148c';g.textAlign='center';g.font='bold 52px Segoe UI';g.fillText('YOU WON A PRIZE!',320,100);g.font='28px Segoe UI';g.fillText('Click here to claim',320,160);document.getElementById('banner').src=c.toDataURL('image/png')</script>`));
    if (host === 'short.example') return hop(at('track.example', '/c?id=1'), 301);
    if (host === 'track.example') return hop(at('micr0soft-login.example', '/signin'));
    if (host === 'micr0soft-login.example') return send(page('Sign in to your Microsoft account', `<div style="width:420px;margin:50px auto;background:#fff;padding:34px;box-shadow:0 6px 30px #0002"><img src="https://aadcdn.msauth.net/logo.png" alt="" style="display:none"><h2>Document shared with you</h2><p>Sign in to Microsoft to view the document</p><form action="${at('collect.example', '/p')}" method="post"><input name="email" placeholder="Email" style="width:100%;padding:8px;margin:5px 0"><input type="password" name="p" placeholder="Password" style="width:100%;padding:8px;margin:5px 0"><button style="background:#0067b8;color:#fff;border:0;padding:9px 30px">Sign in</button></form></div>`, '#eef1f4'));
    if (host === 'inbox.example') return send(page('Inbox - Example Mail', head('Example Mail', '#31507a') + `<div style="padding:28px 48px"><p style="color:#667">From: Parcel Desk</p><h2>Your parcel is waiting</h2><p>We could not deliver your parcel. Confirm your address today.</p><p><a id="lnk" href="${at('short.example', '/x7')}" style="font-size:22px">Track your parcel</a></p><p><a id="lnk2" href="${at('micr0soft-login.example', '/signin')}">Sign in to see your parcel</a></p></div>`));
    if (host === 'parking.example') return send(page('Parking - Scan to pay', head('City Parking', '#176b52') + `<div style="text-align:center;padding:24px"><h2>Scan to pay for parking</h2><img src="data:image/png;base64,${qr.toString('base64')}" width="280" height="280"></div>`));
    if (host === 'news.example') return send(page('Example News', head('Example News', '#8a2b2b') + `<div style="padding:28px 48px;max-width:760px"><h1>Town library opens a new reading room</h1><p>The room has forty seats, long tables and a quiet corner for children. It opens on Saturday morning.</p></div><script src="${at('cdn.example', '/app.js')}"></script><img src="${at('photos.example', '/p.gif')}" width="1" height="1"><script>setInterval(()=>fetch('${at('stats.example', '/hit')}',{mode:'no-cors'}).catch(()=>{}),1500)</script>`));
    if (host === 'work.example') return send(page('Team board', head('Team Board', '#4b3f8f') + `<div style="padding:28px 48px"><h2>This week</h2><ul><li>Finish the budget draft</li><li>Book the meeting room</li><li>Send the newsletter</li></ul></div>${token}`));
    return send(page('Bakery', head('Corner Bakery', '#a5662a') + '<div style="padding:28px 48px"><h1>Fresh bread every morning</h1></div>'));
  });
  await new Promise(res => { srv.once('error', () => srv.listen(8080, '127.0.0.1', res)); srv.listen(80, '127.0.0.1', res); });
  port = srv.address().port;
  const url = (h, p = '/') => `http://${h}${port === 80 ? '' : ':' + port}${p}`;
  const ud = fs.mkdtempSync(path.join(os.tmpdir(), 'silos-video-'));
  const app = await electron.launch({ executablePath: path.join(SILOS, 'node_modules/electron/dist/electron.exe'), cwd: SILOS,
    args: ['.', '--force-device-scale-factor=1', '--host-resolver-rules=MAP *.example 127.0.0.1', '--user-data-dir=' + ud], env: { ...process.env, SILO_TEST: '1', SILO_ALLOW_LOCAL_FOLLOW: '1' } });
  try {
    const win = await app.firstWindow(); await win.waitForSelector('#addr'); await wait(1500);
    const inv = (ch, ...a) => win.evaluate(([ch, a]) => window.silo.invoke(ch, ...a), [ch, a]);
    const aid = () => app.evaluate(() => global.__silo.stateForUi().activeId);
    const go = async (u, ms = 2500) => { await inv('nav:go', await aid(), u); await wait(ms); };
    await app.evaluate((el, s) => {
      global.__menus = []; el.Menu.prototype.popup = function () { global.__menus.push(this); };
      const w = global.__silo.win; w.unmaximize(); w.setMenuBarVisibility(false); w.setContentSize(s.W, s.H);
    }, { W, H });
    await wait(800);
    const snap = async (name) => {   // every visible window and view, drawn into one picture
      const b64 = await app.evaluate(async (el, s) => {
        const main = global.__silo.win, o = main.getContentBounds(), out = Buffer.alloc(s.W * s.H * 4), layers = [];
        const walk = async (view, x, y) => {
          for (const c of view.children || []) {
            if (c.getVisible && !c.getVisible()) continue;
            const b = c.getBounds();
            if (c.webContents && b.width > 0 && b.height > 0) layers.push({ x: x + b.x, y: y + b.y, w: b.width, h: b.height, img: await c.webContents.capturePage() });
            await walk(c, x + b.x, y + b.y);
          }
        };
        const wins = [main, ...el.BrowserWindow.getAllWindows().filter(w => w !== main && w.isVisible())];
        for (const w of wins) {
          const b = w.getContentBounds(), x = b.x - o.x, y = b.y - o.y;
          const big = b.height > 400, cx = w === main ? x : big ? Math.round((s.W - b.width) / 2) : Math.max(8, Math.min(x, s.W - b.width - 8)), cy = w === main ? y : big ? Math.max(0, Math.round((s.H - b.height) / 2)) : Math.max(110, Math.min(y, s.H - b.height - 8));
          if (w !== main) { if (b.width < 50) continue; }
          layers.push({ x: cx, y: cy, w: b.width, h: b.height, img: await w.webContents.capturePage() });
          await walk(w.contentView, cx, cy);
        }
        for (const l of layers) {
          let img = l.img; if (img.isEmpty()) continue;
          if (img.getSize().width !== l.w) img = img.resize({ width: l.w, height: l.h });
          const px = img.toBitmap(), { width, height } = img.getSize();
          for (let r = 0; r < height; r++) for (let c = 0; c < width; c++) {
            const X = l.x + c, Y = l.y + r; if (X < 0 || Y < 0 || X >= s.W || Y >= s.H) continue;
            const i = (r * width + c) * 4, j = (Y * s.W + X) * 4, a = px[i + 3] / 255;
            if (!a) continue;
            for (let k = 0; k < 3; k++) out[j + k] = Math.min(255, px[i + k] + out[j + k] * (1 - a));
            out[j + 3] = 255;
          }
        }
        return el.nativeImage.createFromBitmap(out, { width: s.W, height: s.H }).toPNG().toString('base64');
      }, { W, H });
      fs.writeFileSync(path.join(OUT, name + '.png'), Buffer.from(b64, 'base64'));
      console.log('saved', name);
    };
    const popups = () => app.evaluate(async (el) => { for (const w of el.BrowserWindow.getAllWindows()) if (w !== global.__silo.win && !w.isDestroyed()) w.showInactive(); });
    const closePopups = async () => { await app.evaluate((el) => { for (const w of el.BrowserWindow.getAllWindows()) if (w !== global.__silo.win && !w.isDestroyed()) w.destroy(); }); await wait(500); };
    const menus = {};
    const lastMenu = async name => {
      menus[name] = await app.evaluate(() => { const m = global.__menus[global.__menus.length - 1]; const read = x => x.items.filter(i => i.visible !== false).map(i => i.type === 'separator' ? '-' : i.label + (i.submenu ? '  ▸' : '')); return m ? read(m) : []; });
      console.log(name, JSON.stringify(menus[name]));
    };
    const click = async (selector, button = 'right') => {   // a real mouse press in the page, on the element
      const at = await app.evaluate((el, sel) => global.__silo.tabs.get(global.__silo.stateForUi().activeId).wc.executeJavaScript(`(()=>{const r=document.querySelector(${JSON.stringify(sel)}).getBoundingClientRect();return{x:Math.round(r.x+r.width/2),y:Math.round(r.y+r.height/2)}})()`), selector);
      for (const type of ['mouseDown', 'mouseUp']) await app.evaluate((el, a) => global.__silo.tabs.get(global.__silo.stateForUi().activeId).wc.sendInputEvent({ type: a.type, x: a.x, y: a.y, button: a.button, clickCount: 1 }), { type, ...at, button });
      await wait(900);
      return at;
    };
    const closePanel = async () => { if (await win.isVisible('#panel')) { await win.click('#pclose'); await wait(500); } };

    // pinned sites and bookmarks, made up
    await app.evaluate((el, pins) => { const d = global.__silo.store.data; d.pins = pins; d.settings.httpsOnly = false; }, [{ url: url('news.example'), title: 'Example News' }, { url: url('inbox.example'), title: 'Example Mail' }, { url: url('work.example'), title: 'Team Board' }, { url: url('bakery.example'), title: 'Corner Bakery' }]);
    await inv('tab:new'); await wait(1800); await snap('home');

    // containers
    await win.click('#newtabIn'); await wait(900); await lastMenu('newtab');
    await go(url('news.example'));
    await inv('tab:new', { container: 'Work', url: url('work.example') }); await wait(3000);
    await app.evaluate(() => { const t = global.__silo.tabs.get(global.__silo.stateForUi().activeId); global.__silo.tabMenuTemplate && (global.__tm = global.__silo.tabMenuTemplate(t)); });
    menus.tab = await app.evaluate(() => (global.__tm || []).map(i => i.type === 'separator' ? '-' : i.label + (i.submenu ? '  ▸' : '')));
    console.log('tab', JSON.stringify(menus.tab));
    await snap('work');
    await win.click('#cirbtn'); await wait(1200); await snap('containers'); await closePanel();

    // (before the link checks: once those have flagged the address, Silos shows its stop page instead)
    // page safety: a fake sign-in
    await go(url('micr0soft-login.example', '/signin'), 4000);
    if (!await win.isVisible('#panel')) { await win.click('#thrbtn'); await wait(1500); }
    await snap('fake');
    const fold = win.locator('#pbody .fold.danger .fh').first();
    if (await fold.count()) { await fold.click(); await wait(700); await snap('fake-open'); }
    await closePanel();

    if (SLIDES) {
      const docs = path.join(__dirname, '..', 'docs', 'shots');
      const slide = async (from, to) => fs.writeFileSync(path.join(docs, to), Buffer.from(await app.evaluate((el, f) => el.nativeImage.createFromPath(f).toJPEG(88).toString('base64'), path.join(OUT, from + '.png')), 'base64'));
      await slide('fake-open', 'silos-fake-login-warning.jpg');
      await go(url('news.example'), 6000); await win.click('#privbtn'); await wait(3500); await snap('privacy'); await slide('privacy', 'silos-privacy-report.jpg');
      console.log('privacy', JSON.stringify(await win.evaluate(() => document.querySelector('#pbody').innerText.slice(0, 500))));
      await closePanel(); await inv('tab:new'); await wait(2500); await snap('speed'); await slide('speed', 'silos-speed-dial.jpg');
      return;
    }

    // links and right-click
    await go(url('inbox.example'));
    await snap('mail');
    menus.linkAt = await click('#lnk'); await lastMenu('link');
    await app.evaluate(() => { const m = global.__menus[global.__menus.length - 1]; const i = m.items.find(x => /Where does this link go/.test(x.label)); if (i) i.click(); });
    await wait(1500);
    await app.evaluate((el, a) => { const o = global.__silo.win.getContentBounds(); for (const w of el.BrowserWindow.getAllWindows()) if (w !== global.__silo.win) { const b = w.getBounds(); w.setPosition(o.x + 260, o.y + 250); w.showInactive(); } }, {});
    await wait(4000); await snap('linkpop');
    await closePopups();

    // press and hold: a link, then a picture (the browser itself starts the check after 0.7 seconds)
    const hold = async (selector, name, x, y) => {
      const wc = 'global.__silo.tabs.get(global.__silo.stateForUi().activeId).wc';
      const at = await app.evaluate((el, sel) => global.__silo.tabs.get(global.__silo.stateForUi().activeId).wc.executeJavaScript(`(()=>{const r=document.querySelector(${JSON.stringify(sel)}).getBoundingClientRect();return{x:Math.round(r.x+r.width/2),y:Math.round(r.y+r.height/2)}})()`), selector);
      const send = type => app.evaluate((el, a) => global.__silo.tabs.get(global.__silo.stateForUi().activeId).wc.sendInputEvent({ type: a.type, x: a.x, y: a.y, button: 'left', clickCount: 1 }), { type, ...at });
      await send('mouseDown'); await wait(1600); await send('mouseUp'); await wait(3500);
      await app.evaluate((el, a) => { const o = global.__silo.win.getContentBounds(); for (const w of el.BrowserWindow.getAllWindows()) if (w !== global.__silo.win && !w.isDestroyed()) { w.setPosition(o.x + a.x, o.y + a.y); w.showInactive(); } }, { x, y });
      await wait(1500); await snap(name);
      console.log(name, JSON.stringify({ at, panel: await win.isVisible('#panel') }));
      await closePopups(); await closePanel();
    };
    await go(url('inbox.example'), 2500); await hold('#lnk2', 'hold-link', 260, 250);
    await go(url('parking.example'), 2500); await hold('img', 'hold-image', 760, 150);

    // a picture: right-click it, analyze it, or hold it
    await go(url('promo.example'), 2500); await snap('banner');
    menus.imageAt = await click('#banner'); await lastMenu('image');
    await app.evaluate(() => { const m = global.__menus[global.__menus.length - 1]; const i = m.items.find(x => /Analyze image/.test(x.label)); if (i) i.click(); });
    await wait(5000); await popups(); await wait(800);
    if (!await win.isVisible('#panel')) { await win.click('#thrbtn'); await wait(1500); }
    await snap('image-result');
    console.log('image', JSON.stringify(await win.evaluate(() => document.querySelector('#pbody').innerText.slice(0, 1500))));
    await closePanel(); await closePopups();
    await go(url('promo.example'), 2500); await click('#banner');
    await app.evaluate(() => { const m = global.__menus[global.__menus.length - 1]; const i = m.items.find(x => /Where does this link go/.test(x.label)); if (i) i.click(); });
    await wait(1500);
    await app.evaluate((el) => { const o = global.__silo.win.getContentBounds(); for (const w of el.BrowserWindow.getAllWindows()) if (w !== global.__silo.win && !w.isDestroyed()) { w.setPosition(o.x + 700, o.y + 190); w.showInactive(); } });
    await wait(4000); await snap('banner-goes'); await closePopups();

    // QR code on the page
    await go(url('parking.example'));
    await snap('qr');
    menus.pageAt = await click('h2'); await lastMenu('page');
    await inv('qr:page'); await wait(3500);
    if (!await win.isVisible('#panel')) { await win.click('#thrbtn'); await wait(1500); }
    const f2 = win.locator('#pbody .fold.danger .fh').first();
    if (await f2.count()) { await f2.click(); await wait(700); }
    await snap('qr-result'); await closePanel();

    // bookmarks
    for (const h of ['bakery.example', 'work.example', 'news.example']) { await go(url(h), 1800); await win.click('#star'); await wait(600); }
    await snap('starred');
    const bar = await win.evaluate(() => [...document.querySelectorAll('#bm *, #bmcols *, #bmbar *, [id^=bm] button')].map(e => (e.tagName + '#' + e.id + '.' + e.className + ' ' + (e.textContent || '').slice(0, 20))).slice(0, 12));
    console.log('bar', JSON.stringify(bar));
    await win.click('.bmmore >> nth=0').catch(e => console.log('bm', e.message)); await wait(2000); await popups(); await wait(1500); await snap('bookmarks');
    await closePopups();

    // sign-ins and tokens
    await go(url('work.example'), 3500);
    await app.evaluate(() => global.__silo.win.webContents.send('open-panel', 'm365')); await wait(2500);
    await snap('tokens');
    console.log('rows', JSON.stringify(await win.evaluate(() => document.querySelector('#pbody').innerText.slice(0, 700))));
    const row = win.locator('#pbody').getByText('Access token for board').first();
    if (await row.count()) { await row.click(); await wait(800); await snap('tokens-open'); }

    await closePanel(); await closePopups();

    // screenshots: the choices, then what was taken
    await go(url('news.example'), 3000);
    await win.click('#shotbtn'); await wait(1500);
    const place = (x, y, w, h) => app.evaluate((el, a) => { const o = global.__silo.win.getContentBounds(); for (const z of el.BrowserWindow.getAllWindows()) if (z !== global.__silo.win && !z.isDestroyed()) z.setBounds({ x: o.x + a.x, y: o.y + a.y, width: a.w || z.getBounds().width, height: a.h || z.getBounds().height }); }, { x, y, w, h });
    await popups(); await place(540, 104); await wait(1200); await snap('shot-menu'); await closePopups();
    console.log('shot', JSON.stringify(await app.evaluate(async () => { const t = global.__silo.tabs.get(global.__silo.stateForUi().activeId); const r = await global.__silo.screenshotPage(t, 'page'); return r && { ok: r.ok, msg: r.msg }; })));
    await wait(2500); await popups(); await place(90, 10, 1100, 620); await wait(1500); await snap('shot-done'); await closePopups();

    // PDF tools, on a made-up document
    const { PDFDocument, StandardFonts, rgb } = require(path.join(SILOS, 'node_modules', 'pdf-lib'));
    const doc = await PDFDocument.create(), bold = await doc.embedFont(StandardFonts.HelveticaBold), plain = await doc.embedFont(StandardFonts.Helvetica);
    for (const [title, color] of [['Parking receipt', rgb(.09, .42, .32)], ['Library card form', rgb(.54, .17, .17)], ['Team budget', rgb(.29, .25, .56)], ['Meeting notes', rgb(.19, .31, .48)]]) {
      const g = doc.addPage([595, 842]); g.drawRectangle({ x: 0, y: 760, width: 595, height: 82, color }); g.drawText(title, { x: 48, y: 790, size: 28, font: bold, color: rgb(1, 1, 1) });
      for (let i = 0; i < 14; i++) g.drawText('Made-up demo text for the Silos video, line ' + (i + 1) + '.', { x: 48, y: 720 - i * 30, size: 14, font: plain, color: rgb(.2, .2, .25) });
    }
    const pdf = path.join(ud, 'demo.pdf'); fs.writeFileSync(pdf, await doc.save());
    await win.click('#pdfbtn'); await wait(900); await lastMenu('pdf');
    await app.evaluate((el, f) => global.__silo.openPdfTools('pages', null, [f]), pdf); await wait(1500);
    await popups(); await place(90, 10, 1100, 620); await wait(4000); await snap('pdf'); await closePopups();

    // live connections
    await go(url('news.example'), 6000);
    await app.evaluate(() => global.__silo.win.webContents.send('open-panel', 'live')); await wait(4500);
    await snap('live');
    console.log('live', JSON.stringify(await win.evaluate(() => document.querySelector('#pbody').innerText.slice(0, 600))));
    await closePanel();

    // performance
    await app.evaluate(() => global.__silo.win.webContents.send('open-panel', 'perf')); await wait(7000);
    await snap('perf'); await closePanel();

    // saving video (only what you may keep) and recording; anything written goes to the throwaway folder
    await app.evaluate((el, d) => { el.app.setPath('downloads', d); }, ud);
    await go(url('videos.example'), 6000);
    await win.click('#mediabtn'); await wait(4000); await snap('media');
    console.log('media', JSON.stringify(await win.evaluate(() => document.querySelector('#pbody').innerText)));
    await win.evaluate(() => { const h = [...document.querySelectorAll('#pbody h3')].find(e => /Record this tab/.test(e.textContent)); h.scrollIntoView({ block: 'start' }); }); await wait(1500); await snap('record');
    await win.locator('#pbody button', { hasText: 'Record video and sound' }).first().click(); await wait(5000); await snap('recording');
    console.log('recording', JSON.stringify(await win.evaluate(() => document.querySelector('#pbody').innerText)));

    fs.writeFileSync(path.join(OUT, 'menus.json'), JSON.stringify(menus, null, 1));
  } finally {
    await app.close().catch(() => {}); srv.close();
    fs.rmSync(ud, { recursive: true, force: true });
  }
})().catch(e => { console.error('ERR', e); process.exit(2); });
