const { _electron: electron } = require('playwright'); const http = require('http'), path = require('path'), os = require('os'), fs = require('fs');
(async () => {
  const srv = http.createServer((q, r) => { r.setHeader('content-type', 'text/html');
    if (q.url === '/list') { r.setHeader('set-cookie','sid=abc; Path=/'); r.end('<title>Inbox</title><body><div id="m" style="padding:40px">Mail row</div><script>' +
      'm.ondblclick=()=>{ const w=window.open("","_blank"); w.location="/mail/1"; };' +                       // blank popup, then navigate (Outlook style)
      'window.slow=()=>setTimeout(()=>window.open("/mail/2","_blank"),4000);</script></body>'); }
    else if (q.url.startsWith('/mail/')) r.end('<title>Message</title><div role="menu" style="position:fixed;left:420px;top:320px;width:120px;height:50px;background:#eee">toolbar menu, always visible</div><script>document.addEventListener("contextmenu",e=>e.preventDefault(),true);document.title="cookie="+document.cookie</script>message body');
    else r.end('ok'); });
  await new Promise(r => srv.listen(0, '127.0.0.1', r)); const base = 'http://127.0.0.1:' + srv.address().port;
  const ud = fs.mkdtempSync(path.join(os.tmpdir(), 'ud-'));
  const app = await electron.launch({ executablePath: path.resolve('node_modules/electron/dist/electron'), args: ['.', '--no-sandbox', '--user-data-dir=' + ud], env: { ...process.env, SILO_TEST: '1' } });
  const win = await app.firstWindow(); await win.waitForSelector('#addr'); let fails = 0; const wait = ms => new Promise(r => setTimeout(r, ms));
  const chk = (n, ok, e) => { console.log((ok ? 'PASS ' : 'FAIL ') + n + (e ? ' ' + e : '')); if (!ok) fails++; };
  const inv = (ch, ...a) => win.evaluate(([ch, a]) => window.silo.invoke(ch, ...a), [ch, a]);
  const aid = () => app.evaluate(() => global.__silo.stateForUi().activeId);
  await inv('nav:go', await aid(), base + '/list'); await wait(1500);
  const seen = () => app.evaluate((el) => { const S = global.__silo; const wins = el.BrowserWindow.getAllWindows().map(w => w.webContents.getURL()); return { tabs: [...S.tabs.values()].map(t => t.url), wins }; });
  // real double-click on the row (a user gesture)
  await app.evaluate(() => { const t = [...global.__silo.tabs.values()][0]; t.wc.sendInputEvent({ type: 'mouseDown', x: 60, y: 60, button: 'left', clickCount: 2 }); t.wc.sendInputEvent({ type: 'mouseUp', x: 60, y: 60, button: 'left', clickCount: 2 }); t.wc.executeJavaScript('document.getElementById("m").dispatchEvent(new MouseEvent("dblclick",{bubbles:true}))'); }); await wait(2000);
  let s = await seen(); chk('double-click that opens a blank popup then navigates is NOT lost', [...s.tabs, ...s.wins].some(u => /\/mail\/1/.test(u)), JSON.stringify(s));
  const titles = await app.evaluate((el) => el.BrowserWindow.getAllWindows().map(w => w.webContents.getTitle()));
  chk('the popup window shares the tab\'s cookies (stays signed in)', titles.some(t => t === 'cookie=sid=abc'), JSON.stringify(titles));
  // the popup window has a right-click menu of its own
  const menu = await app.evaluate((el) => { let got = null; const orig = el.Menu.prototype.popup; el.Menu.prototype.popup = function () { got = this.items.map(i => i.label || i.role || '-'); }; const w = el.BrowserWindow.getAllWindows().find(x => /\/mail\//.test(x.webContents.getURL())); w.webContents.emit('context-menu', {}, { linkURL: 'https://example.org/x', mediaType: 'none', selectionText: 'abc', isEditable: false }); el.Menu.prototype.popup = orig; return got; });
  chk('the message window has a right-click menu (link, copy, select all, scan)', !!menu && menu.includes('Open link in a new tab') && menu.includes('Copy link address') && menu.some(x => /^copy$/i.test(x)) && menu.some(x => /^select ?all$/i.test(x)) && menu.includes('Scan this window for QR codes'), JSON.stringify(menu));
  // a message window that swallows the right-click still gets a menu (like the main window)
  const fb = await app.evaluate(async (el) => { let got = null; el.Menu.prototype.popup = function () { got = this.items.map(i => i.label || i.role || '-'); }; const w = el.BrowserWindow.getAllWindows().find(x => /\/mail\//.test(x.webContents.getURL())); w.webContents.sendInputEvent({ type: 'mouseDown', x: 60, y: 60, button: 'right', clickCount: 1 }); w.webContents.sendInputEvent({ type: 'mouseUp', x: 60, y: 60, button: 'right', clickCount: 1 }); await new Promise(r => setTimeout(r, 1300)); return got; });
  chk('a message window that blocks right-click still gets a menu (scan, copy, select all)', !!fb && fb.includes('Scan this window for QR codes') && fb.some(x => /select ?all/i.test(x)), JSON.stringify(fb));
  // results for the message window are drawn inside it (the main window's panel would be hidden behind it)
  const rep = await app.evaluate(async (el) => { let items = null; const orig = el.Menu.prototype.popup; el.Menu.prototype.popup = function () { items = this.items; }; const w = el.BrowserWindow.getAllWindows().find(x => /\/mail\//.test(x.webContents.getURL())); w.webContents.emit('context-menu', {}, { linkURL: '', mediaType: 'none', selectionText: '', isEditable: false }); el.Menu.prototype.popup = orig;
    const labels = items.map(i => i.label); const safety = items.find(i => /page.s safety/.test(i.label || '')); if (safety) safety.click(); await new Promise(r => setTimeout(r, 1800));
    const has = await w.webContents.executeJavaScript('!!window.__siloRep'); return { labels, has, report: global.__lastPopupReport }; });
  chk('the message window menu has "Check this page\u2019s safety"', rep.labels.some(x => /page.s safety/.test(x || '')), JSON.stringify(rep.labels));
  chk('its result is shown inside the message window', rep.has === true && rep.report && rep.report.items.length >= 1, JSON.stringify(rep.report));
  // slow popup (async work before window.open) from the same site
  await app.evaluate(() => { const t = [...global.__silo.tabs.values()][0]; t.wc.sendInputEvent({ type: 'mouseDown', x: 60, y: 60, button: 'left', clickCount: 1 }); t.wc.executeJavaScript('window.slow()'); }); await wait(6500);
  s = await seen(); chk('same-site popup a few seconds after a click is allowed', [...s.tabs, ...s.wins].some(u => /\/mail\/2/.test(u)), JSON.stringify(s));
  await app.close(); srv.close(); process.exit(fails ? 1 : 0);
})().catch(e => { console.error('ERR', e); process.exit(2); });
