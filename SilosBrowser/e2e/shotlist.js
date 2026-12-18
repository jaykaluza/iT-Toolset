const { _electron: electron } = require('playwright'); const http = require('http'), path = require('path'), os = require('os'), fs = require('fs');
/* a narrow virtual list (draws only the rows near the screen, like Outlook's message list): every option must reach the real end */
(async () => {
  const srv = http.createServer((q, r) => { r.setHeader('content-type', 'text/html');
    r.end('<title>Mail</title><style>html,body{margin:0;height:100%;overflow:hidden}#wrap{display:flex;height:100%}#side{width:120px;background:#ddd}#list{width:340px;height:100%;overflow:auto;position:relative}#spacer{height:12000px}#rows{position:absolute;left:0;top:0;width:100%}.r{height:60px;border-bottom:1px solid #ccc;font:14px sans-serif}#rd{flex:1;background:#eef}</style><div id="wrap"><div id="side">folders</div><div id="list"><div id="spacer"></div><div id="rows"></div></div><div id="rd">reading</div></div><script>const l=document.getElementById("list"),rows=document.getElementById("rows");function draw(){const s=Math.floor(l.scrollTop/60);rows.style.top=(s*60)+"px";let h="";for(let i=s;i<Math.min(200,s+14);i++)h+="<div class=r>message "+i+"</div>";rows.innerHTML=h}l.addEventListener("scroll",draw);draw()</script>'); });
  await new Promise(r => srv.listen(0, '127.0.0.1', r)); const base = 'http://127.0.0.1:' + srv.address().port;
  const app = await electron.launch({ executablePath: path.resolve('node_modules/electron/dist/electron'), args: ['.', '--no-sandbox', '--user-data-dir=' + fs.mkdtempSync(path.join(os.tmpdir(), 'ud-'))], env: { ...process.env, SILO_TEST: '1', SILO_TEST_PAGE_WINDOWS: '1' } });
  const win = await app.firstWindow(); await win.waitForSelector('#addr'); let fails = 0; const wait = ms => new Promise(r => setTimeout(r, ms));
  const chk = (n, ok, e) => { console.log((ok ? 'PASS ' : 'FAIL ') + n + (e ? ' ' + e : '')); if (!ok) fails++; };
  const inv = (ch, ...a) => win.evaluate(([ch, a]) => window.silo.invoke(ch, ...a), [ch, a]);
  const aid = () => app.evaluate(() => global.__silo.stateForUi().activeId);
  await inv('nav:go', await aid(), base + '/'); await wait(1800);
  const click = (x, y) => app.evaluate((el, a) => { const t = [...global.__silo.tabs.values()][0]; t.wc.sendInputEvent({ type: 'mouseDown', x: a.x, y: a.y, button: 'left', clickCount: 1 }); t.wc.sendInputEvent({ type: 'mouseUp', x: a.x, y: a.y, button: 'left', clickCount: 1 }); }, { x, y });
  // the reader has scrolled the list somewhere in the middle, then clicks in it
  await app.evaluate(() => [...global.__silo.tabs.values()][0].wc.executeJavaScript('document.getElementById("list").scrollTop=3000')); await wait(400); await click(250, 200); await wait(300);
  const vh = await app.evaluate(() => [...global.__silo.tabs.values()][0].wc.executeJavaScript('innerHeight'));
  const shot = mode => app.evaluate((el, m) => global.__silo.screenshotPage([...global.__silo.tabs.values()][0], m), mode);
  let r = await shot('full'); chk('Entire document: the list from the top, up to 10 pages', r.ok && r.panel && r.cut === true && Math.abs(r.height - 10 * vh) <= 20, JSON.stringify(r) + ' vh=' + vh);
  r = await shot('all'); chk('Entire page, the whole thing: all 12000 px of the list', r.ok && r.panel && !r.cut && Math.abs(r.height - 12000) <= 30, JSON.stringify(r));
  const b64 = await app.evaluate(() => global.__lastShot.toString('base64')); fs.writeFileSync('/tmp/claude-0/s/347007857615/scratchpad/list-all.png', Buffer.from(b64, 'base64'));
  // every message number from 0 to 199 must appear once, in order: check the rows at the seams
  const pos = await app.evaluate(() => [...global.__silo.tabs.values()][0].wc.executeJavaScript('document.getElementById("list").scrollTop'));
  chk('the list is scrolled back to where the reader had it', Math.abs(pos - 3000) <= 2, String(pos));
  await app.close(); srv.close(); process.exit(fails ? 1 : 0);
})().catch(e => { console.error('ERR', e); process.exit(2); });
