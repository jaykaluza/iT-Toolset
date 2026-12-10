const { _electron: electron } = require('playwright'); const path = require('path'), os = require('os'), fs = require('fs');
(async () => {
  const app = await electron.launch({ executablePath: path.resolve('node_modules/electron/dist/electron'), args: ['.', '--no-sandbox', '--user-data-dir=' + fs.mkdtempSync(path.join(os.tmpdir(), 'ud-'))], env: { ...process.env, SILO_TEST: '1' } });
  const win = await app.firstWindow(); await win.waitForSelector('#addr'); let fails = 0; const chk = (n, ok, e) => { console.log((ok ? 'PASS ' : 'FAIL ') + n + (e ? ' ' + e : '')); if (!ok) fails++; }; const wait = ms => new Promise(r => setTimeout(r, ms)); const errs = []; win.on('pageerror', e => errs.push(e.message));
  await app.evaluate(() => { global.__silo.store.data.settings.strictIsolation = false; global.__silo.stateForUi && 0; }); await win.evaluate(async () => { await window.silo.invoke('settings:set', { strictIsolation: false }); }); await wait(500);
  await app.evaluate(() => global.__silo.newTabMenuTemplate().slice(-1)[0].click()); await wait(300);
  chk('form is shown', /New container/.test(await win.textContent('#ptitle')) && (await win.locator('#cname').count()) === 1);
  await app.evaluate(() => { [...global.__silo.tabs.values()][0].wc.emit('did-start-loading'); }); await wait(1000);   // a state refresh used to wipe the form
  chk('form survives a panel refresh (was going blank)', (await win.locator('#cname').count()) === 1 && (await win.locator('#pbody button.pri').count()) === 1);
  await win.fill('#cname', 'Banking'); await win.locator('#pbody .row button').nth(3).click(); await wait(300);
  chk('typed name is kept after choosing a colour', (await win.inputValue('#cname')) === 'Banking');
  await app.evaluate(() => { [...global.__silo.tabs.values()][0].wc.emit('did-start-loading'); }); await wait(700);
  chk('typed name survives another refresh', (await win.inputValue('#cname')) === 'Banking');
  await win.click('#pbody button.pri'); await wait(700);
  const names = await app.evaluate(() => global.__silo.store.data.containers.map(c => c.name + ':' + c.color)); chk('container created with the chosen colour', names.some(n => n === 'Banking:#9333ea'), names.join(','));
  chk('panel closed and no script errors', (await win.locator('#panel').isHidden()) && errs.length === 0, errs.join(';'));
  await app.evaluate(() => global.__silo.newTabMenuTemplate().slice(-1)[0].click()); await wait(300); await win.click('#pbody button.pri'); await wait(300);
  chk('empty name is refused (form stays)', (await win.locator('#cname').count()) === 1);
  await app.close(); process.exit(fails ? 1 : 0);
})().catch(e => { console.error('ERR', e); process.exit(2); });
