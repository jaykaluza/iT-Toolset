const { _electron: electron } = require('playwright'); const path = require('path'), os = require('os'), fs = require('fs');
(async () => {
  const ud = fs.mkdtempSync(path.join(os.tmpdir(), 'ud-'));
  const app = await electron.launch({ executablePath: path.resolve('node_modules/electron/dist/electron'), args: ['.', '--no-sandbox', '--user-data-dir=' + ud], env: { ...process.env, SILO_TEST: '1' } });
  const win = await app.firstWindow(); await win.waitForSelector('#addr'); let fails = 0; const wait = ms => new Promise(r => setTimeout(r, ms));
  const chk = (n, ok, e) => { console.log((ok ? 'PASS ' : 'FAIL ') + n + (e ? ' ' + e : '')); if (!ok) fails++; };
  const ms = 'https://login.microsoftonline.com/common/oauth2/v2.0/authorize?client_id=9199bf20-a13f-4107-85dc-02114787ef48&scope=https%3A%2F%2Foutlook.office.com%2F.default%20openid%20profile%20offline_access&redirect_uri=https%3A%2F%2Foutlook.cloud.microsoft%2Fmail%2F&response_mode=fragment&prompt=select_account&response_type=code&code_challenge=myn-tfIsXCcjznxa08soPcdj7qd_Mo2ZlF-&code_challenge_method=S256&x-client-SKU=msal.js.browser';
  const r = await app.evaluate((x, u) => ({ ms: global.__silo.riskCheck({ allowRisk: new Set() }, u), g: global.__silo.riskCheck({ allowRisk: new Set() }, 'https://accounts.google.com/signin/v2/identifier?continue=https%3A%2F%2Fmail.google.com'), fake: global.__silo.riskCheck({ allowRisk: new Set() }, 'https://microsoft-login-verify.xyz/signin') }), ms);
  chk('real Microsoft sign-in URL is not blocked by the "risky link" page', r.ms === true);
  chk('real Google sign-in is not blocked either', r.g === true);
  chk('a look-alike still triggers the warning page', r.fake === false);
  // Silos' own warning page must never be assessed as a "dangerous page"
  await app.evaluate(async (x, u) => { const S = global.__silo; const t = [...S.tabs.values()][0]; t.special = 'warn'; t.threat = { verdict: 'danger', score: 99, reasons: [], url: 'data:x' }; S.checkTab(t, true); }, ms); await wait(300);
  chk('the warning page is not reported as a dangerous page', (await app.evaluate(() => global.__silo.stateForUi().threat)) === null);
  const inv = (ch, ...a) => win.evaluate(([ch, a]) => window.silo.invoke(ch, ...a), [ch, a]);
  chk('trusting with no address says so instead of silently doing nothing', (await inv('threat:trust', '')) === false);
  await app.close(); process.exit(fails ? 1 : 0);
})().catch(e => { console.error('ERR', e); process.exit(2); });
