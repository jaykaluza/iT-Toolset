'use strict';
const path = require('path');
const fs = require('fs');
const { spawn, spawnSync } = require('child_process');
const { clipboard, app, BrowserWindow, WebContentsView, ipcMain, session, shell, Menu, dialog, safeStorage, nativeImage, net, nativeTheme, screen, utilityProcess, desktopCapturer } = require('electron');
const policy = require('./src/policy');
const media = require('./src/media');
const report = require('./src/report');
const tools = require('./src/tools');
const engine = require('./src/engine');
const { Audit } = require('./src/audit');
const { History } = require('./src/history');
const inspect = require('./src/inspect');
require('electron').protocol.registerSchemesAsPrivileged([{ scheme: 'silo-empty', privileges: { standard: true, secure: true, supportFetchAPI: true, corsEnabled: true, bypassCSP: true } }, { scheme: 'silo-app', privileges: { standard: true, secure: true, supportFetchAPI: true, corsEnabled: true } }, { scheme: 'silo-pdf', privileges: { standard: true, secure: true, supportFetchAPI: true, stream: true } }]);
const siteinfo = require('./src/siteinfo'), circles = require('./src/circles'), certsLib = require('./src/certs'), m365 = require('./src/m365');
const providers = require('./src/trusted');
const consent = require('./src/consent');
const hls = require('./src/hls'), pagescan = require('./src/pagescan'); const phish = require('./src/phish'), qr = require('./src/qr'), imginfo = require('./src/imginfo'), emailc = require('./src/emailcheck'), mailc = require('./src/mailcheck'), { Feeds } = require('./src/feeds');
let feeds = null; const scanResults = []; let resSeq = 0;
const insp = new inspect.Inspector(300);
const pendingBody = new Map();
let hist = null;
const { Store } = require('./src/store');

/* Two editions from one code base. The standard build is stock Electron with Widevine absent. The DRM edition is built on castLabs' Electron (ECS), which can install
   Google's Widevine module, and is marked by "siloEdition": "drm" in package.json at build time (never by an environment variable or flag). */
const DRM = (() => { try { return require('./package.json').siloEdition === 'drm'; } catch (e) { return false; } })();
const APP_NAME = DRM ? 'Silos with DRM Enabled' : 'Silos by nesiam.com';
/* The DRM edition is for watching only: it does not download or record video, sound or the screen. */
const NO_SAVE = 'Silos with DRM Enabled is for watching only. It does not download or record video, sound or the screen.';
app.setName(APP_NAME);
/* "New window": Silos keeps one window per running copy, so a second window is a second copy of Silos with its own clean, temporary profile (its own cookies, bookmarks and settings;
   nothing is shared with this window, and its folder is erased when it closes). The address to open first, if any, is the last argument. */
const WINDOW_MODE = process.argv.includes('--silo-window');
const WINDOW_URL = WINDOW_MODE ? (process.argv.slice(1).reverse().find(a => /^https?:\/\//i.test(a)) || '') : '';
/* A shortcut made by dragging a tab out of Silos starts this exe with --silo-open=<address>. Only an http(s) address is accepted, and it is opened in a new tab here, never in another browser. */
/* Opening shortcuts is rate-limited (a script launching the exe in a loop cannot flood the window with tabs). */
const shortcutTimes = []; const shortcutAllowed = () => { const now = Date.now(); while (shortcutTimes.length && now - shortcutTimes[0] > 10000) shortcutTimes.shift(); if (shortcutTimes.length >= 5 || tabs.size >= 60) return false; shortcutTimes.push(now); return true; };
const shortcutUrl = argv => { const a = (argv || []).slice(1).find(x => /^--silo-open=/i.test(x)); if (!a) return ''; const v = a.slice(12); try { const u = new URL(v); return /^https?:$/.test(u.protocol) && !u.username && !u.password && u.hostname && v.length <= 2000 && !/[\s"\\\x00-\x1f\x7f]/.test(v) ? u.href : ''; } catch (e) { return ''; } };
const OPEN_URL = WINDOW_MODE ? '' : shortcutUrl(process.argv);
const WINDOW_DIR = WINDOW_MODE ? ((process.argv.find(a => a.startsWith('--user-data-dir=')) || '').slice(16)) : '';
/* The folder name stays as before so existing settings, bookmarks and history are kept after the rename. */
if (!app.commandLine.hasSwitch('user-data-dir')) { try { app.setPath('userData', path.join(app.getPath('appData'), DRM ? 'Silo Browser DRM' : 'Silo Browser')); } catch (e) { /* ignore */ } }
/* Make start-up problems visible instead of silent, and keep a small log next to the settings. */
function startupLog(line) { try { fs.appendFileSync(path.join(app.getPath('userData'), 'startup.log'), new Date().toISOString() + ' ' + line + '\n'); } catch (e) { /* ignore */ } }
process.on('uncaughtException', err => { startupLog('uncaught: ' + (err && err.stack || err)); try { dialog.showErrorBox('Silos by nesiam.com hit an error', String(err && err.stack || err).slice(0, 1500) + '\n\nLog: ' + path.join(app.getPath('userData'), 'startup.log')); } catch (e) { /* ignore */ } });
process.on('unhandledRejection', err => startupLog('rejection: ' + (err && err.stack || err)));
/* Refuse to run with launch flags that open a debugging port or switch off browser safety checks (a tampered shortcut could add them).
   Unpackaged runs (development, tests) are exempt because Playwright and the test harness need them. */
const BAD_FLAGS = /^--(remote-debugging-|remote-allow-origins|inspect|debug|js-flags|load-extension|disable-web-security|ignore-certificate-errors|host-resolver-rules|unsafely-treat-insecure-origin-as-secure|allow-file-access-from-files|renderer-cmd-prefix|utility-cmd-prefix|gpu-launcher|browser-subprocess-path|disable-site-isolation-trials)/i;
const badFlag = process.argv.slice(1).find(a => BAD_FLAGS.test(a));
/* Only a purpose-built pentest variant (package.json "siloPentest": true, set by scripts/pentest/build-variants.ps1, never in a release) may keep them. */
const PENTEST_BUILD = (() => { try { return require('./package.json').siloPentest === true; } catch (e) { return false; } })();
if (app.isPackaged && badFlag && !PENTEST_BUILD) { startupLog('refused to start with ' + badFlag.split('=')[0]); process.exit(2); }
if (process.argv.includes('--disable-gpu') || process.argv.includes('--safe-mode')) app.disableHardwareAcceleration();
const gotLock = app.requestSingleInstanceLock();
if (!gotLock && OPEN_URL) {   // a Silos shortcut was opened while Silos runs: the running copy opens the page, this one just leaves
  app.exit(0);
} else if (!gotLock) {
  app.whenReady().then(() => { dialog.showMessageBoxSync({ type: 'info', title: APP_NAME, message: 'Silos by nesiam.com is already running.', detail: 'Look for it in the taskbar or Task Manager. If no window is visible, end the "Silos by nesiam.com" process in Task Manager and open it again.' }); app.exit(0); });
}

const UI_TOP = 105;            // height of title row (with the bookmarks) + tab strip + toolbar (see ui/ui.css)
const PANEL_W = 380;           // width of the side panel when open
const TEST = process.env.SILO_TEST === '1' && !app.isPackaged;   // test hooks never exist in an installed build
if (TEST && process.env.SILO_DOWNLOADS) app.setPath('downloads', process.env.SILO_DOWNLOADS);   // tests save into a scratch folder

let win = null, store = null;
let seq = 0, activeId = 0, panelOpen = false;
const tabs = new Map();        // id -> tab
const byWc = new Map();        // webContents id -> tab
const configured = new Set();  // partitions already configured
const downloads = [];          // {id,name,state,received,total,path,kind,error}
let dlSeq = 0;
/* Anything Silos itself writes to disk for the user (a saved picture, exported bookmarks, a privacy report) is listed under Downloads like a normal download. */
function listSaved(file) {
  try { const n = fs.statSync(file).size; downloads.unshift({ id: ++dlSeq, name: path.basename(file), kind: 'file', state: 'completed', received: n, total: n, path: file, error: '' }); pushState(); toUi('dl-done'); } catch (e) { /* ignore */ }
}

const anon = require('./src/anon'), ANON = anon.ANON;
const anonSes = new Map();     // session -> its Anonymous tab
const sealed = c => c === 'iso' || c === ANON;   // containers that live in one tab only and keep nothing
const isAnon = t => !!t && t.container === ANON;
const COLORS = ['#7a8699', '#2f6fed', '#1f9d6b', '#c2410c', '#9333ea', '#be185d', '#0e7490', '#a16207'];
const slug = s => String(s).toLowerCase().replace(/[^a-z0-9]+/g, '-').slice(0, 40);
const S = () => store.data.settings;

/* ---------- pages we generate (data: URLs; they carry no scripts) ---------- */
const esc = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const PAGE_CSS = 'body{font:16px/1.5 system-ui,sans-serif;margin:0;min-height:100vh;display:grid;place-items:center;background:#f2f5f8;color:#16202e}@media(prefers-color-scheme:dark){body{background:#0f1620;color:#e4ebf3}.c{background:#16202c!important;border-color:#2a3748!important}}.c{max-width:560px;margin:24px;padding:28px;background:#fff;border:1px solid #dbe2ea;border-radius:12px}h1{font-size:22px;margin:0 0 8px}p,li{color:inherit;opacity:.85}a.b{display:inline-block;margin:6px 8px 0 0;padding:9px 16px;border-radius:8px;border:1px solid #0d6a8c;text-decoration:none;color:#0d6a8c;font-weight:600}a.p{background:#0d6a8c;color:#fff}a.d{border-color:#b4231a;color:#b4231a}code{overflow-wrap:anywhere}input{width:100%;box-sizing:border-box;padding:12px 14px;font-size:16px;border-radius:10px;border:1px solid #9aa7b8;margin-top:12px}';
const dataPage = (title, body, imgs, nonce) => 'data:text/html;charset=utf-8,' + encodeURIComponent('<!doctype html><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; ' + (imgs ? 'img-src data:; ' : '') + (nonce ? 'script-src \'nonce-' + nonce + '\'; ' : '') + 'form-action https:"><title>' + esc(title) + '</title><style>' + PAGE_CSS + '</style><div class="c">' + body + '</div>');
const originOf = u => { try { return new URL(u).origin; } catch (e) { return ''; } };
const iconBusy = new Set();
async function cacheIcon(tab, favUrl) {
  const o = originOf(tab.url); if (!o || isAnon(tab) || iconBusy.has(o)) return; const icons = store.data.icons = store.data.icons || {}; if (icons[o]) return; iconBusy.add(o);
  try {
    let buf; if (/^data:/i.test(favUrl)) { const i = favUrl.indexOf(','); buf = /;base64/i.test(favUrl.slice(0, i)) ? Buffer.from(favUrl.slice(i + 1), 'base64') : Buffer.from(decodeURIComponent(favUrl.slice(i + 1))); }
    else { const r = await tab.ses.fetch(favUrl, { credentials: 'omit', signal: AbortSignal.timeout(6000) }); if (!r.ok) return; buf = Buffer.from(await r.arrayBuffer()); }
    if (!buf.length || buf.length > 300000) return; let img = nativeImage.createFromBuffer(buf); if (img.isEmpty()) return;
    const s = img.getSize(); img = img.resize({ width: 64, height: Math.max(1, Math.round(64 * s.height / s.width)), quality: 'good' });
    icons[o] = 'data:image/png;base64,' + img.toPNG().toString('base64'); const keys = Object.keys(icons); if (keys.length > 300) delete icons[keys[0]]; store.save();
    for (const x of tabs.values()) if (x.special === 'newtab') x.wc.loadURL(startPage(x));
  } catch (e) { /* no icon, letter tile is used */ } finally { iconBusy.delete(o); }
}
/* Tiles without a cached icon: ask the site itself (its own page and /favicon.ico, no cookies, https only, no icon service in between), once per site per run. */
const iconTried = new Set(); let iconFillBusy = false;
async function fillMissingIcons(origins) {
  if (iconFillBusy) return; const icons = store.data.icons = store.data.icons || {};
  const todo = origins.filter(o => /^https:\/\//.test(o) && !icons[o] && !iconTried.has(o) && !policy.isPrivateHost(policy.hostOf(o))).slice(0, 12);
  if (!todo.length) return; iconFillBusy = true; let got = 0;
  try {
    const ses = await appSession();
    const one = async o => {
      iconTried.add(o);
      const get = async (u, max) => { const r = await ses.fetch(u, { credentials: 'omit', redirect: 'follow', signal: AbortSignal.timeout(6000) }); if (!r.ok) throw new Error('http'); const b = Buffer.from(await r.arrayBuffer()); if (!b.length || b.length > max) throw new Error('size'); return b; };
      const cands = [];
      try {
        const html = (await get(o + '/', 4000000)).toString('utf8', 0, 200000);
        const links = [...html.matchAll(/<link\b[^>]*>/gi)].map(m => m[0]).filter(t => /\brel\s*=\s*["'][^"']*icon[^"']*["']/i.test(t));
        const rank = t => /apple-touch-icon/i.test(t) ? 0 : /\.png/i.test(t) ? 1 : 2;
        for (const t of links.sort((a, b) => rank(a) - rank(b))) { const m = t.match(/\bhref\s*=\s*["']([^"']+)["']/i); if (!m) continue; try { const u = new URL(m[1].replace(/&amp;/g, '&'), o + '/'); if (u.protocol === 'https:') cands.push(u.href); } catch (e) { /* bad href */ } }
      } catch (e) { /* no page, try the default icon */ }
      cands.push(o + '/favicon.ico');
      for (const u of cands.slice(0, 4)) {
        try { let img = nativeImage.createFromBuffer(await get(u, 300000)); if (img.isEmpty()) continue; const sz = img.getSize(); if (sz.width < 16) continue;
          img = img.resize({ width: 64, height: Math.max(1, Math.round(64 * sz.height / sz.width)), quality: 'good' }); icons[o] = 'data:image/png;base64,' + img.toPNG().toString('base64'); got++; return; } catch (e) { /* try the next one */ }
      }
    };
    for (let i = 0; i < todo.length; i += 4) await Promise.all(todo.slice(i, i + 4).map(one));
    const keys = Object.keys(icons); while (keys.length > 300) delete icons[keys.shift()];
    if (got) { store.save(); for (const x of tabs.values()) if (x.special === 'newtab' && !x.wc.isDestroyed()) x.wc.loadURL(startPage(x)); }
  } catch (e) { /* offline or proxy trouble: letter tiles stay */ } finally { iconFillBusy = false; }
}
function speedDialTiles() {
  const pins = (store.data.pins || []).map(p => ({ url: p.url, title: cleanTitle(p.title, p.url), pinned: true }));
  const seen = new Set(pins.map(p => originOf(p.url))); const hidden = store.data.hiddenTiles || [];
  const rest = (S().speedDialVisited === true && hist && S().keepHistory ? hist.mostVisited(60, [...seen, ...hidden]) : []);
  return pins.concat(rest).slice(0, 120);   // only the sites you pinned (always kept); most visited sites are added only if the user switches that on. The page shows what fits and hides the rest behind a button
}
function newTabPage() {
  const engines = { duckduckgo: ['https://duckduckgo.com/', 'DuckDuckGo'], google: ['https://www.google.com/search', 'Google'], bing: ['https://www.bing.com/search', 'Bing'], startpage: ['https://www.startpage.com/do/search', 'Startpage'] };
  const eng = engines[S().searchEngine] || engines.duckduckgo; const icons = store.data.icons || {};
  const tiles = speedDialTiles().map((p, i) => {
    const o = originOf(p.url); const host = policy.hostOf(p.url).replace(/^www\./, ''); const hue = [...host].reduce((a, c) => a + c.charCodeAt(0), 0) % 360; const t = (p.title || host).slice(0, 40);
    const ic = icons[o] ? '<img src="' + icons[o] + '" alt="">' : '<span class="l">' + esc((host[0] || '?').toUpperCase()) + '</span>';
    return '<div class="tile"' + (p.pinned ? ' draggable="true" data-p="' + i + '"' : '') + ' data-k="' + esc((host + ' ' + (p.title || '') + ' ' + p.url).toLowerCase()) + '" style="--i:' + i + ';--h:' + hue + '"><a class="ta" draggable="false" href="' + esc(p.url) + '" title="' + esc(p.title || p.url) + '"><span class="card">' + ic + '</span><span class="tt">' + esc(t) + '</span></a><a class="tx" title="' + (p.pinned ? 'Unpin' : 'Remove from this page') + '" href="silo-action:' + (p.pinned ? 'unpin' : 'hide') + '?u=' + encodeURIComponent(p.url) + '">×</a></div>'; }).join('');
  const css = '<style>html,body{margin:0;min-height:100%}body{display:block!important;background:#111418;color:#e8eaed;font:14px system-ui,"Segoe UI",sans-serif}@media (prefers-color-scheme:light){body{background:#f4f6f8;color:#1f2328}.card{background:#e3e7ec!important}.sb{background:#fff!important;box-shadow:0 1px 6px rgba(0,0,0,.2)!important}}' +
    '.c{width:100%;box-sizing:border-box;max-width:1180px;margin:0 auto;padding:56px 32px 40px;border:0;background:none;box-shadow:none}.sf{display:flex;justify-content:center}.sb{display:flex;align-items:center;gap:12px;width:min(640px,100%);height:52px;border-radius:26px;background:#fff;padding:0 20px;box-sizing:border-box;box-shadow:0 1px 6px rgba(0,0,0,.4)}.sb svg{flex:none;opacity:.55}.sb input{flex:1;border:0;outline:0;background:none;font:17px system-ui;color:#202124}' +
    '.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(150px,1fr));gap:22px 18px;margin-top:54px}.tile{position:relative;animation:pop .45s cubic-bezier(.2,.9,.3,1.15) both;animation-delay:min(calc(var(--i)*35ms),420ms)}.grid{max-height:430px;overflow:hidden;padding:8px 10px 0;margin:14px -10px 0}#more{position:absolute;left:0;width:1px;height:1px;opacity:0;pointer-events:none}#more:checked+.grid,.grid.filtering{max-height:none}.mb{display:none;justify-content:center;margin-top:18px}.mb.on{display:flex}.mb label{cursor:pointer;padding:8px 20px;border-radius:999px;background:rgba(127,127,127,.22);font-size:13px}.mb label:hover{background:rgba(127,127,127,.34)}#more:checked~.mb .m1,#more:not(:checked)~.mb .m2{display:none}#more:focus-visible~.mb label{outline:2px solid currentColor}.mb.off{display:none!important}#nomatch{text-align:center;opacity:.7;margin-top:40px}.fw{display:flex;justify-content:flex-end}#flt{width:min(260px,100%);box-sizing:border-box;height:32px;border-radius:999px;border:1px solid rgba(127,127,127,.4);background:rgba(127,127,127,.14);color:inherit;font:13px system-ui,sans-serif;padding:0 14px;outline:none}#flt:focus{border-color:#8aa;box-shadow:0 0 0 2px rgba(120,160,200,.35)}.ta{display:flex;flex-direction:column;align-items:center;gap:10px;text-decoration:none;color:inherit;transition:transform .18s}.ta:hover{transform:translateY(-4px)}.ta:hover .card{box-shadow:0 10px 24px rgba(0,0,0,.4);background:#4a4d51}' +
    '.card{width:100%;height:96px;border-radius:22px;background:#3c4043;display:flex;align-items:center;justify-content:center;transition:box-shadow .18s,background .18s;overflow:hidden}.card img{width:44px;height:44px;border-radius:10px;object-fit:contain}.l{width:48px;height:48px;border-radius:14px;display:flex;align-items:center;justify-content:center;font:700 22px system-ui;color:#fff;background:linear-gradient(135deg,hsl(var(--h),65%,50%),hsl(calc(var(--h) + 40),65%,36%))}' +
    '.tt{max-width:100%;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-size:13.5px}.tx{position:absolute;top:6px;right:8px;opacity:0;color:#fff;text-decoration:none;font:18px/1 system-ui;width:22px;height:22px;text-align:center;border-radius:50%;background:rgba(0,0,0,.55);transition:opacity .15s}.tile:hover .tx{opacity:.9}.tx:hover{opacity:1!important}' +
    '.hint{text-align:center;opacity:.55;margin-top:46px;font-size:12px}@keyframes pop{from{opacity:0;transform:translateY(14px) scale(.9)}to{opacity:1;transform:none}}@media (prefers-reduced-motion:reduce){.tile{animation:none}}.tile[data-p]{cursor:grab}.tile.dragging{opacity:.35}.add .card{background:none!important;border:2px dashed rgba(127,127,127,.55);box-sizing:border-box}.add:hover .card{border-color:rgba(127,127,127,.9)}.plus{font:300 44px/1 system-ui;opacity:.7}#dlg{position:fixed;inset:0;background:rgba(0,0,0,.5);display:flex;align-items:center;justify-content:center;z-index:5}#dlg[hidden]{display:none}#af{width:min(380px,90vw);background:#1e242b;color:#e8eaed;border-radius:16px;padding:22px 24px;box-shadow:0 8px 40px rgba(0,0,0,.5)}@media (prefers-color-scheme:light){#af{background:#fff;color:#1f2328}}#af h2{margin:0 0 14px;font-size:18px}#af label{display:block;font-size:13px;margin:10px 0 4px;opacity:.8}#af input{width:100%;box-sizing:border-box;padding:10px 12px;border-radius:10px;border:1px solid rgba(127,127,127,.5);background:rgba(127,127,127,.12);color:inherit;font:15px system-ui}#af .btns{display:flex;gap:10px;justify-content:flex-end;margin-top:18px}#af button{padding:9px 18px;border-radius:999px;border:1px solid rgba(127,127,127,.5);background:none;color:inherit;font:14px system-ui;cursor:pointer}#af button.go{background:#0d6a8c;border-color:#0d6a8c;color:#fff}#ae{color:#e5484d;font-size:13px;min-height:18px;margin-top:8px}#af .note{font-size:12px;opacity:.6;margin-top:10px}</style>';
  const pinsN = (store.data.pins || []).length;
  const addTile = pinsN < 100 ? '<div class="tile add" data-k=""><a class="ta" draggable="false" href="#" id="addtile" role="button" title="Add a site"><span class="card"><span class="plus">+</span></span><span class="tt">Add site</span></a></div>' : '';
  const search = tiles ? '<div class="fw"><input id="flt" type="search" placeholder="Find a pinned site" aria-label="Find a pinned site" autocomplete="off" spellcheck="false"></div>' : '';
  const empty = tiles ? '' : '<div class="hint" style="margin-top:80px">Speed dial shows only the sites you pin. Use the pin button next to the star to pin a site here.</div>';
  fillMissingIcons([...new Set(speedDialTiles().map(p => originOf(p.url)))]).catch(() => {});
  const nonce = require('crypto').randomBytes(12).toString('base64').replace(/[^A-Za-z0-9]/g, 'x');
  const n = speedDialTiles().length;
  const more = '<input type="checkbox" id="more" aria-label="Show all sites"><div class="grid" id="grid">' + tiles + addTile + '</div><div class="mb" id="mb"><label for="more"><span class="m1">Show more (' + n + ' sites)</span><span class="m2">Show less</span></label></div><div id="nomatch" hidden>No pinned site matches.</div>';
  const dlg = '<div id="dlg" hidden><form id="af" autocomplete="off"><h2>Add a site to Speed dial</h2><label for="an">Name</label><input id="an" maxlength="40" placeholder="Example Mail"><label for="au">Web address</label><input id="au" maxlength="2000" placeholder="example.com or https://example.com"><div id="ae" role="alert"></div><div class="btns"><button type="button" id="ac">Cancel</button><button type="submit" class="go">Add</button></div><div class="note">The site\u2019s own icon is fetched for you. Leave the name empty to use the site name.</div></form></div>';
  const script = '<script nonce="' + nonce + '">(function(){var q=document.getElementById("flt"),g=document.getElementById("grid"),mb=document.getElementById("mb"),nm=document.getElementById("nomatch"),ts=[].slice.call(document.querySelectorAll(".tile"));function fit(){if(!g)return;var f=g.classList.contains("filtering");var o=!f&&g.scrollHeight>g.clientHeight+4;var m=document.getElementById("more");mb.className="mb"+((o||(m&&m.checked))&&!f?" on":" off");}if(q)q.addEventListener("input",function(){var s=q.value.trim().toLowerCase(),c=0;ts.forEach(function(t){var ok=!s||t.getAttribute("data-k").indexOf(s)>-1;t.style.display=ok?"":"none";if(ok)c++;});g.classList.toggle("filtering",!!s);nm.hidden=!(s&&!c);fit();});window.addEventListener("resize",fit);fit();setTimeout(fit,600);})();(function(){var g=document.getElementById("grid"),drag=null,d=document.getElementById("dlg"),an=document.getElementById("an"),au=document.getElementById("au"),ae=document.getElementById("ae");function pins(){return [].slice.call(g.querySelectorAll(".tile[data-p]"));}g.addEventListener("dragstart",function(e){var t=e.target.closest&&e.target.closest(".tile[data-p]");if(!t||g.classList.contains("filtering")){e.preventDefault();return;}drag=t;t.classList.add("dragging");e.dataTransfer.effectAllowed="move";try{e.dataTransfer.setData("text/plain","");}catch(x){}});g.addEventListener("dragover",function(e){if(!drag)return;e.preventDefault();var t=e.target.closest&&e.target.closest(".tile[data-p]");if(!t||t===drag)return;var r=t.getBoundingClientRect();if(e.clientX-r.left>r.width/2)t.parentNode.insertBefore(drag,t.nextSibling);else t.parentNode.insertBefore(drag,t);});g.addEventListener("drop",function(e){e.preventDefault();});g.addEventListener("dragend",function(){if(!drag)return;drag.classList.remove("dragging");drag=null;var ps=pins(),o=ps.map(function(t){return t.getAttribute("data-p");});var same=o.every(function(v,i){return v===String(i);});ps.forEach(function(t,i){t.setAttribute("data-p",String(i));});if(!same)location.href="silo-action:reorder?o="+o.join(",");});function open(){ae.textContent="";an.value="";au.value="";d.hidden=false;au.focus();}function close(){d.hidden=true;}var at=document.getElementById("addtile");if(at)at.addEventListener("click",function(e){e.preventDefault();open();});document.getElementById("ac").addEventListener("click",close);d.addEventListener("mousedown",function(e){if(e.target===d)close();});window.addEventListener("keydown",function(e){if(e.key==="Escape")close();});document.getElementById("af").addEventListener("submit",function(e){e.preventDefault();var u=au.value.trim();if(!u){ae.textContent="Type the web address.";return;}if(!/^[a-z][a-z0-9+.-]*:\\/\\//i.test(u))u="https://"+u;try{var p=new URL(u);if(p.protocol!=="https:"&&p.protocol!=="http:")throw 0;if(!p.hostname||p.hostname.indexOf(".")<0&&p.hostname!=="localhost")throw 0;}catch(x){ae.textContent="That does not look like a web address.";return;}location.href="silo-action:addpin?u="+encodeURIComponent(u)+"&t="+encodeURIComponent(an.value.trim());});})();</script>';
  return dataPage('New tab', css + search + more + empty + '<div class="hint">' + APP_NAME + ': every tab is its own sealed silo.</div>' + dlg + script, true, nonce);
}
const startPage = tab => (isAnon(tab) ? anonPage() : newTabPage());
function anonPage() {
  const li = a => '<ul>' + a.map(x => '<li>' + x + '</li>').join('') + '</ul>';
  return dataPage('Anonymous tab', '<style>.c{font-size:14px;line-height:1.4;max-width:640px;padding:18px 26px}.c p{margin:8px 0}.c ul{margin:4px 0;padding-left:22px}</style><h1>Anonymous tab</h1><p>Type an address above. When you close this tab or the window, everything it holds is erased.</p><p><b>What Silos does here</b></p>' + li(['Nothing goes into history, the daily privacy report or saved tab groups, and the activity log leaves out the site.', 'Each Anonymous tab is sealed off from every other tab, from your other programs and files, and from your own network.', 'Sites get the same made-up answers about this computer: processor, memory, screen size, time zone and language. 3D graphics, camera, microphone, clipboard and devices are switched off.', 'Cookies are refused. If a site needs them, right-click the page and choose <b>Allow cookies for this site</b>. They go when the tab closes.', 'Programs, scripts, archives and background helpers of sites are refused. Videos, pictures and documents can be saved.', 'Known trackers are always blocked.']) +
    '<p><b>What it cannot hide</b></p>' + li(['Sites still see your IP address, and your network or internet provider can see which sites you open. Use the VPN or proxy setting for that.', 'A site can still see that you use Chromium on Windows, your window size and display scale, and may use small differences like these to recognise you.', 'Files you save and bookmarks you add stay. So does what you type into a site.']));
}
function warnPage(url, reasons) {
  return dataPage('Check this link', '<h1>This address looks risky</h1><p><code>' + esc(url) + '</code></p><ul>' + reasons.map(r => '<li>' + esc(r) + '</li>').join('') + '</ul><p>Opening it in this tab is still isolated from your other tabs, but you may be asked to sign in or download something.</p><a class="b p" href="silo-action:back">Go back</a><a class="b d" href="silo-action:proceed?u=' + encodeURIComponent(url) + '">Continue anyway</a>');
}
function errorPage(url, code, desc, https, needCookies, note) {
  const cert = code <= -200 && code >= -220;
  const title = cert ? 'The connection is not private' : code === -20 ? 'Blocked' : code === -130 || code === -111 ? 'Proxy problem' : code === -105 ? 'Address not found' : 'This page could not be loaded';
  const why = note ? note : cert ? 'The site’s security certificate could not be verified, so this tab refuses to talk to it. Someone may be intercepting the connection. There is no button to bypass this.'
    : code === -20 ? 'You or a built-in rule blocked this address (blocked sites, trackers or the cookie policy).'
    : code === -130 || code === -111 ? 'Your VPN/proxy is switched on but not reachable. With the kill switch on, the browser will not fall back to your normal connection.'
    : code === -105 ? 'The name could not be resolved. Check the spelling.'
    : 'Error ' + code + ': ' + desc;
  let extra = '';
  if (https && !cert) extra = '<a class="b d" href="silo-action:allowhttp?u=' + encodeURIComponent(https) + '">Open the unencrypted http version</a>';
  if (needCookies) extra += '<a class="b" href="silo-action:cookies?u=' + encodeURIComponent(url) + '">Allow cookies for this site and try again</a><p>This site keeps sending the page in circles, which usually means that it needs cookies. They are erased when this tab closes.</p>';
  return dataPage(title, '<h1>' + esc(title) + '</h1><p><code>' + esc(url) + '</code></p><p>' + esc(why) + '</p><a class="b p" href="silo-action:retry?u=' + encodeURIComponent(url) + '">Try again</a>' + extra);
}

/* ---------- sessions: one policy for every silo ---------- */
function topHostOf(wcId, d) {
  const t = byWc.get(wcId);
  if (!t) return policy.hostOf(d.url);
  return t.topHost || policy.hostOf(d.url);
}
/* Electron adds "<app name>/<version>" after Safari/537.36. Whatever the app is called (it was renamed once), drop it so the User-Agent is the common Chrome one and does not single out Silos users. */
const cleanUA = ua => String(ua).replace(/\s?Electron\/\S+/g, '').replace(/\s?silo\S*\/\S+/ig, '').replace(/(Safari\/[\d.]+)(\s+[^\s\/]+\/[\d.]+)+\s*$/, '$1');
function cleanUserAgent(ses) { ses.setUserAgent(cleanUA(ses.getUserAgent())); }

const pendingUpload = new Map();
/* ---- TLS certificates: who does the site's certificate say runs it? ---- */
const certs = new Map();
function recordCert(req) {
  const c = req.certificate; if (!c || !req.hostname) return;
  const cn = c.subject && c.subject.commonName || '';
  certs.set(String(req.hostname).toLowerCase(), { t: Date.now(), cn, org: ((c.subject && c.subject.organizations) || []).join(', '), issuerCn: c.issuer && c.issuer.commonName || '', issuerOrg: ((c.issuer && c.issuer.organizations) || []).join(', '), validStart: c.validStart, validExpiry: c.validExpiry, fingerprint: c.fingerprint || '', verification: req.verificationResult });
  if (certs.size > 400) certs.delete(certs.keys().next().value);
}
const certFor = host => certsLib.assessCert(host, certs.get(String(host).toLowerCase()));
/* ---- Link, QR, image and fake-login safety ---- */
const PAGE_CODE = '(()=>{try{const q=s=>document.querySelector(s),meta=n=>{const e=q("meta[name=\\""+n+"\\"],meta[property=\\""+n+"\\"]");return e&&e.content||""};' +
  'const pw=[...document.querySelectorAll("input[type=password]")];const forms=[...document.forms].filter(f=>f.querySelector("input[type=password]")).map(f=>{try{return new URL(f.getAttribute("action")||location.href,location.href).href}catch(e){return ""}}).filter(Boolean);' +
  'const res=new Set();document.querySelectorAll("img,script,link,iframe,source").forEach(e=>{const u=e.src||e.href;if(u&&/^https?:/.test(u))try{res.add(new URL(u).hostname+new URL(u).pathname.slice(0,40))}catch(x){}});' +
  'const fav=q("link[rel~=icon]");let hid=0;const hf=[];document.querySelectorAll("iframe").forEach(f=>{const r=f.getBoundingClientRect(),cs=getComputedStyle(f);if(r.width<8||r.height<8||cs.display==="none"||cs.visibility==="hidden"||cs.opacity==="0"){hid++;if(hf.length<60)hf.push(f.src||f.getAttribute("data-src")||"")}});' +
  'const src=[...document.scripts].map(s=>s.textContent||"").join("\\n").slice(0,200000);const ob=[];if(/eval\\s*\\(\\s*(atob|unescape|decodeURIComponent)/.test(src)||/Function\\s*\\(\\s*atob/.test(src))ob.push("eval of decoded text");if((src.match(/atob\\(/g)||[]).length>3)ob.push("lots of base64 decoding");if(/\\\\x[0-9a-f]{2}(\\\\x[0-9a-f]{2}){20,}/i.test(src))ob.push("hex-escaped strings");if(/String\\.fromCharCode\\([\\d, ]{60,}\\)/.test(src))ob.push("character-code strings");' +
  'const mr=q("meta[http-equiv=refresh i]");let mrh=null;if(mr){const m=(mr.content||"").match(/url=([^;]+)/i);if(m)try{mrh={host:new URL(m[1].trim().replace(/^[\'"]|[\'"]$/g,""),location.href).hostname}}catch(e){}}' +
  'const text=(document.body&&document.body.innerText||"").slice(0,6000);const inputs=[...document.querySelectorAll("input")].slice(0,30).map(i=>(i.name||i.id||i.type||"")+"");' +
  'return {url:location.href,title:document.title,siteName:meta("og:site_name"),appName:meta("application-name"),ogTitle:meta("og:title"),desc:meta("description"),favicon:fav?fav.href:"",hasPassword:pw.length>0,pwFields:pw.length,formActions:forms,resHosts:[...res].slice(0,200),text,inputs,' +
  'loginWords:/(sign\\s*in|log\\s*in|password|verify your|enter your (email|account))/i.test(text.slice(0,2000))&&!!document.querySelector("input[type=email],input[type=password],input[name*=mail i],input[name*=user i]"),imgAlts:[...document.images].slice(0,40).map(i=>i.alt||"").filter(Boolean),hiddenIframes:hid,hiddenFrames:hf,obfuscated:ob.join(", "),noRightClick:/oncontextmenu\\s*=\\s*["\']?\\s*return\\s*false/i.test(document.documentElement.outerHTML.slice(0,50000))||/contextmenu[\\s\\S]{0,60}preventDefault/.test(src),devtoolsTrap:/devtools|debugger;/i.test(src)&&/F12|keyCode\\s*==\\s*123/.test(src),metaRefresh:mrh,emailInUrl:/[\\w.+-]+@[\\w-]+\\.[\\w.-]+/.test(decodeURIComponent(location.hash+location.search))}}catch(e){return null}})()';
const feedFor = url => feeds ? feeds.check(url) : { hit: false };
/* Is the server itself on a list of criminal networks? Returns true/false when already known, otherwise a promise. Behind a VPN or proxy the name is not looked up here (that would bypass it), so only addresses written as numbers are checked. */
const netSeen = new Map();   // host -> { bad, t }
/* Pictures, fonts, styles and sound cannot run anything: they are not made to wait for the address lookup (it made pages visibly slow on some networks).
   The lookup still runs, so later requests to a listed server are stopped. Pages, frames, scripts and anything that sends data still wait. */
const NO_WAIT = new Set(['image', 'media', 'font', 'stylesheet']);
function badNetwork(ses, host, proxied) {
  if (!feeds || !S().threatFeeds || policy.isPrivateHost(host) || trusted(host)) return false;
  const ip = host.replace(/^\[|\]$/g, ''); if (require('net').isIP(ip)) return !!feeds.checkIp(ip);
  if (proxied) return false;
  const c = netSeen.get(host); if (c && Date.now() - c.t < 10 * 60e3) return c.bad;
  return ses.resolveHost(host).then(r => { const bad = (r.endpoints || []).some(e => feeds.checkIp(e.address)); if (netSeen.size > 5000) netSeen.clear(); netSeen.set(host, { bad, t: Date.now() }); return bad; }).catch(() => false);
}
const netTold = new Set();
const mailwrap = require('./src/mailwrap');
const trusted = host => (S().trustedSites || []).some(t => host === t || host.endsWith('.' + t));
/* Press and hold / "Check something else": follow the redirects by itself (no cookies, only to public hosts), check every step, and keep the whole chain with the result.
   It lives in memory with the other results (never saved to disk) and is erased with "Clear" or when Silos closes. */
async function autoFollow(r, auto) {
  if (!r || !r.url || r.follow) return;
  r.follow = { busy: true };
  try {
    const raw = await followChain(r.url, auto);
    const hops = raw.map(p => ({ url: p.url, status: p.status, note: p.note || '', assess: assessUrlFull(p.url) }));
    const redirected = hops.some(p => (p.status >= 300 && p.status < 400) || /sends you on by itself/.test(p.note));
    const rank = { ok: 0, suspicious: 1, danger: 2 }; let worst = 'ok'; for (const p of hops) if ((rank[p.assess.verdict] || 0) > rank[worst]) worst = p.assess.verdict;
    const tips = [], first = hops[0], last = hops[hops.length - 1];
    const reg = u => policy.registrable(policy.hostOf(u)) || policy.hostOf(u);
    if (worst === 'danger') tips.push('Do not open it. At least one step is flagged as dangerous.');
    else if (worst === 'suspicious') tips.push('Be careful. At least one step has warning signs. Do not sign in or enter payment details after following it.');
    if (first && last && reg(first.url) !== reg(last.url)) tips.push('It starts on ' + reg(first.url) + ' but ends on ' + reg(last.url) + '. Make sure that is where you expect to go.');
    if (hops.some(p => /^http:\/\//i.test(p.url))) tips.push('A step uses an unencrypted address (http), so someone on your network could see or change it.');
    if (hops.length >= 4) tips.push('It passes through ' + hops.length + ' addresses. Long chains are common with tracking links and with scams.');
    if (hops.some(p => /your own network/.test(p.note))) tips.push('A step points to your own network. Do not open it.');
    if (hops.some(p => /^Could not reach/.test(p.note))) tips.push('A step could not be reached, so the chain may continue further than shown.');
    if (!tips.length) tips.push('No step has a known warning sign. This is not a guarantee.');
    if (worst !== 'ok') tips.push('Safest: type the address of the site you want yourself instead of following this link.');
    r.follow = { busy: false, partial: hops.some(p => /^Not followed/.test(p.note)), redirected, hops, final: last ? last.url : r.url, verdict: worst, tips };
  } catch (e) { r.follow = { busy: false, redirected: false, hops: [], error: String(e.message || e).slice(0, 100), tips: [] }; }
}
const trustedUrl = url => { const h = policy.hostOf(url); return (!!h && trusted(h)) || (S().trustedLinks || []).includes(url); };
function assessUrlFull(url) {
  const a = phish.assessUrl(url, { feed: feedFor(url) }), w = mailwrap.unwrap(url);
  if (w) {   // a link rewritten by an email security service: its own look is normal, so the address inside is judged instead
    const own = a.reasons.filter(r => !['embedded', 'long', 'subs', 'hyphens', 'prefill', 'short'].includes(r.code)), inner = w.url ? phish.assessUrl(w.url, { feed: feedFor(w.url) }) : null;
    a.reasons = [...own, ...(inner && !trustedUrl(w.url) ? inner.reasons : []), { level: 'info', code: 'wrapped', text: 'This link was rewritten by ' + w.vendor + ' to check it when it is opened.' + (w.url ? ' It leads to ' + policy.hostOf(w.url) + '.' : ' The service does not show where it leads.') }];
    Object.assign(a, phish.verdictOf(a.reasons), { wrapped: w }); if (trustedUrl(url) && (!inner || inner.verdict !== 'danger')) a.trusted = true; return a;
  }
  if (a.host && trustedUrl(url)) a.trusted = true; return a;
}
/* Trusting links: the host whose warning it is, or the exact link where the host is shared by everybody (link shorteners, free hosting). '' = there is nothing to trust. */
function trustTarget(url) {
  if (!/^https?:\/\//i.test(url || '')) return null; const f = (linkChains.get(url) || {}).r, hops = (f && f.follow && f.follow.hops) || [], bad = hops.find((h, i) => i > 0 && h.assess && !h.assess.trusted && phish.verdictOf((h.assess.reasons || []).filter(x => x.code !== 'short')).verdict !== 'ok');
  const w = mailwrap.unwrap(url), own = linkVerdictFor(url, linkText(url), '', false).static !== 'ok' || !bad, u = own ? (w && w.url) || url : bad.url, p = phish.parts(u), h = policy.hostOf(u); if (!p || !h) return null;
  return policy.sharedHost(h) || phish.SHORTENERS.has(p.host) || phish.SHORTENERS.has(p.reg) ? { link: u, label: 'this exact link' } : { host: h, label: 'links to ' + h };
}
const linkText = url => { for (const t of tabs.values()) { const e = t.links && t.links.get(url); if (e) return e.text; } return ''; };
const isTrustedTarget = t => !!t && (t.host ? trusted(t.host) : (S().trustedLinks || []).includes(t.link));
function trustChanged() {
  store.save(); for (const { r } of linkChains.values()) for (const h of (r.follow && r.follow.hops) || []) h.assess = assessUrlFull(h.url);
  for (const t of tabs.values()) { if (t.threat) t.threat.trusted = trusted(t.threat.host || policy.hostOf(t.url || '')); if (t.links) { linkVerdicts.forEach((v, k) => { if (v.tabId === t.id) linkVerdicts.delete(k); }); scanLinks(t); } } pushState();
}
async function trustAdd(t, reasons, danger) {
  if (!t) return false; if (isTrustedTarget(t)) return true; const s = S(), what = t.host ? 'links to ' + t.host : 'the link ' + t.link.slice(0, 120);
  if (danger && s.askMe === false) { const r = await dialog.showMessageBox(win, { type: 'warning', title: 'Trust this link?', message: 'Silos found signs of danger in ' + what + '.', detail: (reasons || []).join('\n') + '\n\nOnly trust it if you are sure who runs it.', buttons: ['Cancel', 'Trust it'], defaultId: 0, cancelId: 0, noLink: true }); if (r.response !== 1) return false; }
  if (!await askYou({ key: danger ? '' : 'settings', what: 'Someone wants Silos to stop warning about ' + what + '.', more: (reasons || []).length ? 'Silos warned because:\n' + reasons.map(r => '\u2022 ' + r).join('\n') : '' })) return false;
  if (t.host) s.trustedSites = [...new Set([...(s.trustedSites || []), t.host])].slice(-200); else s.trustedLinks = [...new Set([...(s.trustedLinks || []), t.link])].slice(-200);
  note('Trusted links', t.host || policy.hostOf(t.link), 'done'); trustChanged(); toUi('toast', 'Silos will not warn about ' + (t.host ? 'links to ' + t.host : 'that link') + ' any more. You can undo it in the page-safety panel.'); return true;
}
function trustLinkFrom(url, text) { const v = linkVerdictFor(url, text || linkText(url), '', false); return trustAdd(trustTarget(url), v.reasons.filter(r => !/^Path:/.test(r)), v.level === 'danger'); }
/* menu entries for a link: only when there is a warning to switch off, or a trust to take back */
function trustItems(url) {
  const t = trustTarget(url); if (!t) return []; const e = linkVerdicts.get(url);
  if (isTrustedTarget(t)) return [{ label: 'Stop trusting ' + t.label, click: () => trustRemove(t.host || t.link) }];
  return (e && e.level !== 'ok') || linkVerdictFor(url, linkText(url), '', false).level !== 'ok' ? [{ label: 'Trust ' + t.label + '\u2026', click: () => { trustLinkFrom(url); } }] : [];
}
function trustRemove(v) { const s = S(); s.trustedSites = (s.trustedSites || []).filter(x => x !== v); s.trustedLinks = (s.trustedLinks || []).filter(x => x !== v); note('Stopped trusting', policy.hostOf(v) || v, 'done'); trustChanged(); return true; }
function setThreat(tab, a, showPanel) {
  const prev = tab.threat; tab.threat = a; if (a && a.verdict === 'danger' && (!prev || prev.verdict !== 'danger')) note('Warned about a dangerous page', a.host || policy.hostOf(tab.url), a.trusted ? 'you had marked it trusted' : 'warned');
  const bad = a && a.verdict !== 'ok' && !a.trusted; const key = a ? a.url + '|' + a.verdict : '';
  if (bad && showPanel && tab.threatShown !== key) { tab.threatShown = key; if (tab.id === activeId) toUi('open-panel', 'threat'); else tab.threatPending = true; }
  if (!prev || !a || prev.verdict !== a.verdict) pushState();
}
function summarizeFrames(list, pageUrl) {
  const reg = policy.registrable(policy.hostOf(pageUrl) || ''); const by = new Map();
  for (const u of list) { let h = ''; try { h = new URL(u).hostname.toLowerCase(); } catch (e) { continue; } if (!h || policy.registrable(h) === reg) continue; by.set(h, (by.get(h) || 0) + 1); }
  return [...by.entries()].map(([host, count]) => ({ host, count })).sort((a, b) => b.count - a.count).slice(0, 30);
}
const FRAME_SEL = 'iframe';
const HIDDEN_JS = 'const hidden=f=>{const r=f.getBoundingClientRect(),cs=getComputedStyle(f);return r.width<8||r.height<8||cs.display==="none"||cs.visibility==="hidden"||cs.opacity==="0"};';
function checkTab(tab, final) {
  if (tab.special) { if (tab.threat) { tab.threat = null; pushState(); } return; }   // warning, error and new-tab pages are Silos' own pages: nothing to assess
  if (!S().threatCheck || !tab.wc || tab.wc.isDestroyed() || !/^https?:/i.test(tab.url || '')) { tab.threat = null; return; }
  const fast = assessUrlFull(tab.url);
  if (!final) { setThreat(tab, fast, fast.verdict === 'danger'); return; }
  return tab.wc.executeJavaScriptInIsolatedWorld(1002, [{ code: PAGE_CODE }]).then(info => {
    if (!info || tab.wc.isDestroyed() || tab.url === '' || tab.special || !/^https?:/i.test(info.url)) return; let a;
    try { a = phish.assessPage(info, { feed: feedFor(info.url) }); } catch (e) { a = fast; }
    const h = phish.parts(info.url); if (h && trusted(h.host)) a.trusted = true; a.cert = certFor(a.host); if (a.cert && a.cert.reasons.length) { a.reasons = a.reasons.concat(a.cert.reasons); Object.assign(a, phish.verdictOf(a.reasons)); }
    if (arrivalRisky(tab) && tab.arrival.differs) { a.reasons = a.reasons.concat([{ level: tab.arrival.flagged || info.hasPassword ? 'warn' : 'info', code: 'cloak', text: 'The link you used led to ' + policy.hostOf(tab.arrival.expected) + ' when Silos checked it, but brought you to ' + a.host + '. Some sites do this to hide bad pages from checks; ads and regional sites do it too.' }]); Object.assign(a, phish.verdictOf(a.reasons)); }
    a.title = info.title; a.hasPassword = info.hasPassword; a.frames = summarizeFrames(info.hiddenFrames || [], info.url); setThreat(tab, a, true);
  }).catch(() => setThreat(tab, fast, fast.verdict === 'danger'));
}
/* Where a page's own markup sends the visitor: <meta http-equiv=refresh>, or a short page whose script just sets location. Empty if none. */
function pageRedirect(html) {
  const m = /<meta[^>]+http-equiv\s*=\s*["']?refresh["']?[^>]*content\s*=\s*["']?\s*\d+\s*;\s*url\s*=\s*['"]?([^'"\s>]+)/i.exec(html);
  if (m) return m[1];
  if (html.length < 3000) { const j = /(?:window\.|document\.|top\.)?location(?:\.href\s*=|\.replace\s*\(|\.assign\s*\(|\s*=)\s*["'](https?:\/\/[^"']+)["']/i.exec(html); if (j) return j[1]; }
  return '';
}
/* The headers a normal tab sends when it opens a page (learned from the last real page load), so a site cannot tell the check from a visit by its headers. No cookies, no referrer. */
let navHeaders = null;
const NAV_KEEP = /^(user-agent|accept|accept-encoding|accept-language|upgrade-insecure-requests|sec-ch-ua(-mobile|-platform)?|sec-fetch-(site|mode|user|dest)|sec-gpc|dnt)$/i;
function learnNavHeaders(h) { const o = {}; for (const [k, v] of Object.entries(h)) if (NAV_KEEP.test(k)) o[k] = String(v); if (Object.keys(o).length > 5) navHeaders = o; }
const VISIT = { 'sec-fetch-site': 'none', 'sec-fetch-mode': 'navigate', 'sec-fetch-user': '?1', 'sec-fetch-dest': 'document' };   // what the address bar sends
function checkHeaders(own) {
  const o = {}, has = k => Object.keys(o).some(x => x.toLowerCase() === k);
  for (const [k, v] of Object.entries(navHeaders || own)) o[k] = VISIT[k.toLowerCase()] || v;
  for (const [k, v] of Object.entries(own)) if (!has(k.toLowerCase())) o[k] = VISIT[k.toLowerCase()] || v;
  if (!has('accept')) o.Accept = 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7';
  if (!has('sec-fetch-user')) o['Sec-Fetch-User'] = '?1';
  if (!has('upgrade-insecure-requests')) o['Upgrade-Insecure-Requests'] = '1';
  return o;
}
/* Link checks run in a session of their own (in memory, no cookies), which dresses each request like a normal page visit. Never goes around the proxy. */
const checkSessions = new Set();
async function checkSession(tab) {
  const px = proxiedFor(tab), name = px ? 'silo-check-proxied' : 'silo-check', ses = session.fromPartition(name);
  if (!checkSessions.has(name)) { checkSessions.add(name); cleanUserAgent(ses); ses.webRequest.onBeforeSendHeaders((d, cb) => cb({ requestHeaders: checkHeaders(d.requestHeaders) })); }
  await ses.setProxy(px ? { mode: 'fixed_servers', proxyRules: proxyRule(), proxyBypassRules: '<local>' } : { mode: 'direct' });
  return ses;
}
/* auto: Silos follows by itself (nobody asked for this link), so it stops before a step that looks like a one-time or "do something" link. */
async function followChain(start, auto) {
  const hops = []; let url = start; const ses = await checkSession(tabs.get(activeId));
  for (let i = 0; i < 8; i++) {
    const p = phish.parts(url); if (!p || !/^https?$/.test(p.scheme)) break; if (policy.isPrivateHost(p.host) && !(TEST && process.env.SILO_ALLOW_LOCAL_FOLLOW)) { hops.push({ url, status: 0, note: 'Stopped: points to your own network' }); break; }
    if (auto && linkscan.looksOneTime(url)) { hops.push({ url, status: 0, note: 'Not followed automatically: it looks like a one-time or action link' }); break; }
    if (!(TEST && process.env.SILO_ALLOW_LOCAL_FOLLOW) && !proxiedFor(tabs.get(activeId)) && await resolvesToPrivate(ses, p.host)) { hops.push({ url, status: 0, note: 'Stopped: points to your own network' }); break; }
    const r = await new Promise(resolve => {
      let done = false; const fin = v => { if (!done) { done = true; clearTimeout(tm); try { req.abort(); } catch (e) { /* ignore */ } resolve(v); } };
      const req = net.request({ url, method: 'GET', redirect: 'manual', credentials: 'omit', useSessionCookies: false, session: ses });
      const tm = setTimeout(() => fin({ err: 'timed out' }), 7000);
      req.on('redirect', (status, method, loc) => fin({ status, loc }));
      req.on('response', res => {
        const st = res.statusCode, ct = String(res.headers['content-type'] || '');
        if (st !== 200 || !/html/i.test(String(ct))) return fin({ status: st });
        /* an ordinary page can still pass you on by itself (meta refresh, or a page that is only a tiny script): read the start of it and follow that too */
        let buf = ''; let ended = false; const finish = () => { if (ended) return; ended = true; fin({ status: st, loc: pageRedirect(buf), viaPage: true }); };
        res.on('data', c => { buf += c.toString('utf8'); if (buf.length > 24000) finish(); }); res.on('end', finish); res.on('error', () => fin({ status: st }));
      });
      req.on('error', e => fin({ err: String(e.message || e).slice(0, 80) }));
      req.end();
    });
    if (r.err) { hops.push({ url, status: 0, note: 'Could not reach: ' + r.err }); break; }
    hops.push({ url, status: r.status, note: r.viaPage && r.loc ? 'the page sends you on by itself' : '' });
    if (r.loc) { try { url = new URL(r.loc, url).href; } catch (e) { break; } } else break;
  }
  return hops;
}
/* ---- Link scanner: looks at every web link on a page, marks the risky ones and blocks the dangerous ones ----
   1. No network: the address itself (look-alikes, @ tricks, numbers, listed sites) and the text-versus-address check.
   2. Links that hide their target (shorteners, "click" and tracking redirectors, addresses that carry another address) and links that already look odd
      are followed the way the "Follow redirects" check does it: no cookies, no sign-in, public sites only, every step assessed.
   Dangerous links get a red outline and are stopped on the way (a warning page, with the path), suspicious ones get an amber outline. */
const typedcheck = require('./src/typedcheck');
const linkscan = require('./src/linkscan'), pwsites = require('./src/pwsites');
const linkVerdicts = new Map();   // original link address -> { level, reasons: [text] }; used when ANY tab is about to open it
const linkChains = new Map();     // address -> { r: {url, follow}, t }
const LINK_WORLD = 1004, LINK_TTL = 10 * 60 * 1000;
const REDIRECTOR_HOST = /(^|\.)(l\.facebook\.com|lm\.facebook\.com|l\.instagram\.com|out\.reddit\.com|away\.vk\.com|safelinks\.protection\.outlook\.com|urldefense\.com|ad\.doubleclick\.net|click\.[a-z0-9-]+\.[a-z.]+|trk\.[a-z0-9-]+\.[a-z.]+|track\.[a-z0-9-]+\.[a-z.]+|links?\.[a-z0-9-]+\.[a-z.]+)$/i;
const CARRIES_URL = /[?&][a-z_]{1,20}=(https?(%3A|:)(%2F|\/)(%2F|\/)|aHR0c)/i;
function hidesTarget(href) {
  const p = phish.parts(href); if (!p) return false;
  return phish.SHORTENERS.has(p.host) || phish.SHORTENERS.has(p.reg) || REDIRECTOR_HOST.test(p.host) || (/(^|\.)google\.[a-z.]+$/.test(p.host) && /^\/url/.test(new URL(href).pathname)) || CARRIES_URL.test(href);
}
function linkFollowFor(href) {
  const hit = linkChains.get(href); if (hit && Date.now() - hit.t < LINK_TTL) return hit.r;
  const r = { url: href }; linkChains.set(href, { r, t: Date.now() }); if (linkChains.size > 600) linkChains.delete(linkChains.keys().next().value); return r;
}
/* the verdict of a followed chain, leaving out the plain "this is a shortener" note (which every shortened link has) */
function chainLevel(f) {
  let w = 'ok';
  for (const h of (f && f.hops) || []) { const a = h.assess; if (!a) continue; const rs = (a.reasons || []).filter(x => x.code !== 'short'); const v = a.trusted ? 'ok' : phish.verdictOf(rs).verdict; w = linkscan.worse(w, v); }
  return w;
}
function chainReasons(f) {
  const out = [];
  for (const h of (f && f.hops) || []) { const a = h.assess; if (!a || a.trusted) continue; for (const x of (a.reasons || [])) if (x.code !== 'short' && (x.level === 'high' || x.level === 'warn')) out.push(x.text); }
  return [...new Set(out)].slice(0, 4);
}
const pathText = f => ((f && f.hops) || []).map(h => h.url).join('  \u2192  ');
function linkVerdictFor(href, text, pageHost, hidden, cover) {
  const reg = h => policy.registrable(h) || h;
  const ctx = { reg, brandOf: h => { const b = phish.brandOfHost(h); return b ? b.name : ''; }, pageHost, lists: phish.listsSites(pageHost) };
  const a = assessUrlFull(href), w = a.wrapped, s = a.trusted || (w && (!w.url || trustedUrl(w.url))) ? { level: 'ok', notes: [] } : linkscan.analyze({ href: w ? w.url : href, text, hidden, cover }, ctx);   // the text is compared with where the link really leads
  const host = policy.hostOf(href);
  const staticLevel = a.trusted ? 'ok' : phish.verdictOf((a.reasons || []).filter(x => x.code !== 'short')).verdict;
  const reasons = [...(a.trusted ? [] : (a.reasons || []).filter(x => x.code !== 'short' && (x.level === 'high' || x.level === 'warn')).map(x => x.text)), ...s.notes];
  let level = linkscan.worse(staticLevel, s.level);
  const f = (linkChains.get(href) || {}).r && linkChains.get(href).r.follow;
  if (f && !f.busy) { level = linkscan.worse(level, chainLevel(f)); for (const t of chainReasons(f)) reasons.push(t); if (f.redirected && level !== 'ok') reasons.push('Path: ' + pathText(f)); }
  return { level, reasons: [...new Set(reasons)].slice(0, 6), static: staticLevel, host };
}
let linkScanSeq = 0;
const LINK_SIG = '(()=>{const l=document.links;return document.querySelectorAll("input[type=password]").length+"#"+l.length+"|"+(l[0]&&l[0].href)+"|"+(l[l.length>>1]&&l[l.length>>1].href)+"|"+(l[l.length-1]&&l[l.length-1].href)})()';
setInterval(() => {   // a page that adds links after it loads (feeds, search results, mail): look again when the set of links changed
  const t = tabs.get(activeId); if (!t || t.special || !t.wc || t.wc.isDestroyed() || !S().linkScan || !t.linksAt || t.linkScanning) return;
  t.wc.executeJavaScriptInIsolatedWorld(LINK_WORLD, [{ code: LINK_SIG }]).then(sig => { if (typeof sig !== 'string') return; const pw = parseInt(sig, 10) || 0; if (pw > (t.pwCount || 0) && !(t.threat && t.threat.hasPassword)) checkTab(t, true); t.pwCount = pw;   // a sign-in form that appeared later
    if (sig !== t.linkSig && !t.linkScanning) scanLinks(t); }).catch(() => {});
}, 4000);
async function scanLinks(tab) {
  if (!S().linkScan || tab.special || !tab.wc || tab.wc.isDestroyed() || !/^https?:/i.test(tab.url || '')) return;
  const my = tab.linkScanId = ++linkScanSeq, url0 = tab.url; let list;
  try { list = await tab.wc.executeJavaScriptInIsolatedWorld(LINK_WORLD, [{ code: linkscan.COLLECT }]); tab.linkSig = await tab.wc.executeJavaScriptInIsolatedWorld(LINK_WORLD, [{ code: LINK_SIG }]); } catch (e) { return; }
  tab.linksAt = Date.now();
  if (!Array.isArray(list) || tab.linkScanId !== my || tab.url !== url0) return;
  const pageHost = policy.hostOf(url0), pageReg = policy.registrable(pageHost) || pageHost;
  const links = new Map(), todo = [], mail = linkscan.isWebmail(url0);   // never follow links of a message by itself: that can tell the sender you read it
  for (const l of list.slice(0, 400)) {
    if (!l || typeof l.href !== 'string' || !/^https?:\/\//i.test(l.href)) continue;
    const v = linkVerdictFor(l.href, String(l.text || ''), pageHost, !!l.hidden, !!l.cover);
    links.set(l.href, { href: l.href, text: String(l.text || '').slice(0, 120), hidden: !!l.hidden, cover: !!l.cover, level: v.level, reasons: v.reasons });
    const off = (policy.registrable(v.host) || v.host) !== pageReg;
    if (off && !isAnon(tab) && S().linkResolve !== false && (!policy.isPrivateHost(v.host) || (TEST && process.env.SILO_ALLOW_LOCAL_FOLLOW)) && (hidesTarget(l.href) || v.level !== 'ok') && !mail && !linkscan.looksOneTime(l.href)) todo.push(l.href);
  }
  tab.links = links; tab.linkScanning = true;
  const apply = () => {
    if (tab.linkScanId !== my || tab.wc.isDestroyed()) return;
    const mk = [];
    for (const [href, e] of links) {
      const v = linkVerdictFor(href, e.text, pageHost, e.hidden, e.cover); e.level = v.level; e.reasons = v.reasons;
      if (e.level !== 'ok') linkVerdicts.set(href, { level: e.level, reasons: e.reasons.slice(), t: Date.now(), tabId: tab.id, text: e.text, pageHost, hidden: e.hidden, mail }); else { const o = linkVerdicts.get(href); if (o && (o.tabId === tab.id || !tabs.has(o.tabId))) linkVerdicts.delete(href); }
      if (e.level !== 'ok') mk.push([href, e.level]);
    }
    if (linkVerdicts.size > 3000) linkVerdicts.delete(linkVerdicts.keys().next().value);
    tab.linkFlagged = mk.length;
    tab.wc.executeJavaScriptInIsolatedWorld(LINK_WORLD, [{ code: linkscan.markCode(mk) }]).catch(() => {});
  };
  apply();
  const q = [...new Set(todo)].slice(0, 30); let busy = 0;
  await new Promise(done => {
    const next = () => {
      if (tab.linkScanId !== my || tab.wc.isDestroyed()) return done();
      while (busy < 3 && q.length) { const href = q.shift(); busy++; const r = linkFollowFor(href); (r.follow && !r.follow.busy ? Promise.resolve() : autoFollow(r, true)).catch(() => {}).then(() => { busy--; next(); }); }
      if (!busy && !q.length) done();
    };
    next();
  });
  tab.linkScanning = false;
  apply();
}
/* a link that was found dangerous: the reasons (and path) to show on the warning page */
function linkBlockReasons(tab, url) {
  if (!S().linkScan) return null; const v = linkVerdicts.get(url); if (!v || v.level !== 'danger') return null;
  return ['Silos checked this link before opening it and judged it dangerous.', ...v.reasons];
}
/* ---- The real visit is checked too ----
   A site can show the advance check a harmless path and send you somewhere else (cloaking). So every redirect of the visit itself is assessed before it is followed,
   the place you end up is compared with what the check saw, and a password is not sent from a page reached that way until you say so. */
const regOf = u => { const h = policy.hostOf(u); return policy.registrable(h) || h; };
const knownGood = h => !h || m365.isMicrosoftHost(h) || !!phish.brandOfHost(h) || trusted(h);
/* tab.arrival: how the page now open was reached: { from, hops, t, flagged, differs, expected, landed } */
function arrivalStart(tab, url) {
  const old = tab.arrival, now = Date.now();
  if (old && old.t >= (tab.lastInput || 0) && now - old.t < 15000 && old.hops.length < 20) { if (old.hops[old.hops.length - 1] !== url) old.hops.push(url); return; }   // the page moved on by itself: still the same visit
  const v = S().linkScan && linkVerdicts.get(url), stay = old && old.landed && (old.flagged || old.differs) && regOf(old.landed) === regOf(url);
  tab.arrival = { from: url, hops: [url], t: now, flagged: !!(v && v.level !== 'ok') || !!(stay && old.flagged), differs: !!(stay && old.differs), expected: stay ? old.expected : '', landed: '' };
}
function arrivalLanded(tab, url) {
  const a = tab.arrival; if (!a || !/^https?:/i.test(url)) return; a.landed = url;
  const c = linkChains.get(a.from), f = c && c.r.follow; if (!S().linkScan || !f || f.busy || f.partial || f.error || !f.hops || !f.hops.length || f.hops.length >= 8) return;
  const last = f.hops[f.hops.length - 1]; if (!last.status || last.status >= 400) return;   // the check never reached the end: nothing to compare
  a.differs = regOf(last.url) !== regOf(url); a.expected = a.differs ? last.url : '';
}
const arrivalRisky = tab => { const a = tab.arrival; return !!(S().linkScan && a && a.landed && (a.flagged || a.differs) && !knownGood(policy.hostOf(a.landed))); };
function redirectGuard(tab, url, e) {
  if (!S().linkScan || !/^https?:/i.test(url)) return false; const h = policy.hostOf(url);
  if (tab.arrival && tab.arrival.hops[tab.arrival.hops.length - 1] !== url) tab.arrival.hops.push(url);
  if (tab.allowRisk.has(h) || knownGood(h)) return false;
  const rs = (assessUrlFull(url).reasons || []).filter(x => x.code !== 'short' && x.code !== 'embedded'); if (phish.verdictOf(rs).verdict !== 'danger') return false;
  e.preventDefault(); const path = tab.arrival ? tab.arrival.hops : [url];
  tab.special = 'warn'; tab.wc.loadURL(warnPage(url, ['Silos stopped a redirect: on the way, this link tried to send you to a dangerous address.', ...rs.filter(x => x.level !== 'info').map(x => x.text).slice(0, 4), 'Path: ' + path.join('  \u2192  ')])); return true;
}
/* A flagged link is checked once more at the moment it is opened (it may have changed since the page was scanned). Resolves to false when it must not be opened. At most 4 seconds. */
function clickRecheck(tab, url) {
  const v = S().linkScan && S().linkResolve !== false && linkVerdicts.get(url), h = policy.hostOf(url);
  if (!v || v.level !== 'suspicious' || v.mail || tab.allowRisk.has(h) || linkscan.looksOneTime(url) || Date.now() - (v.checked || 0) < 15000) return null;
  v.checked = Date.now(); toUi('toast', 'Checking this link again before opening it\u2026');
  const r = { url };
  return Promise.race([autoFollow(r, true), new Promise(res => setTimeout(res, 4000))]).then(() => {
    if (!r.follow || r.follow.busy || r.follow.error) return true;
    linkChains.set(url, { r, t: Date.now() }); const n = linkVerdictFor(url, v.text, v.pageHost, v.hidden, v.cover); v.level = n.level === 'ok' ? 'suspicious' : n.level; v.reasons = n.reasons; v.t = Date.now();
    return v.level !== 'danger';
  }).catch(() => true);
}
/* The first password on a site you have not approved is held until you have seen where it is going. This does not depend on recognising a scam. */
const pwNew = tab => { const url = tab.url || '', key = pwsites.keyOf(url); return S().pwNewSite !== false && !!key && !policy.isPrivateHost(policy.hostOf(url)) && tab.pwNewOk !== key && !pwsites.known(S(), url); };
async function askNewSite(tab, url, host) {
  const detail = [policy.sharedHost(host) ? 'Anyone can publish a page on ' + host + ', so this is not the page of the company that runs it.' : 'The site belongs to: ' + (policy.registrable(host) || host), 'Full address: ' + url.slice(0, 200), 'This is the first time you are using a password here in Silos. Check the spelling. If you came from an email or a message, or expected a site you already use, leave and type its address yourself.'].join('\n\n');
  const r = await dialog.showMessageBox(win, { type: 'question', buttons: isAnon(tab) ? ['Leave this page', 'Yes, just this once'] : ['Leave this page', 'Yes, remember this site', 'Just this once'], defaultId: 0, cancelId: 0, noLink: true, title: 'First password on this site', message: 'Is ' + host + ' where you meant to sign in?', detail });
  if (isAnon(tab) && r.response === 1) r.response = 2;   // an Anonymous tab remembers nothing
  if (r.response === 1 || r.response === 2) { tab.pwNewOk = pwsites.keyOf(url); if (r.response === 1 && pwsites.remember(S(), url) && store.save) store.save(); return true; }
  if (!tab.wc.isDestroyed()) { tab.special = 'warn'; tab.wc.loadURL(warnPage(url, ['You chose not to use your password here. Silos stopped the page from sending anything after that.'])); }
  return false;
}
/* Password guard. The page tells Silos only THAT a password field is being used, never what is typed. While Silos checks the page (and asks you, if it is risky) nothing leaves the tab. */
const pageRisky = tab => { const t = tab.threat, h = policy.hostOf(tab.url || ''); return !knownGood(h) && (!!(t && t.verdict !== 'ok' && !t.trusted) || arrivalRisky(tab)); };
function passwordGate(tab) {
  if (tab.pwGate) return tab.pwGate; const url = tab.url, host = policy.hostOf(url);
  if (tab.special || !/^https?:/i.test(url || '') || tab.pwOk === host || knownGood(host)) return null;
  const g = tab.pwGate = (async () => {
    await Promise.race([Promise.resolve(checkTab(tab, true)).catch(() => {}), new Promise(r => setTimeout(r, 1500))]);
    if (tab.wc.isDestroyed() || tab.url !== url && policy.hostOf(tab.url) !== host) return true;
    if (!pageRisky(tab)) { return pwNew(tab) ? askNewSite(tab, tab.url, policy.hostOf(tab.url)) : true; }
    const a = tab.arrival || {}, why = [];
    if (a.flagged && arrivalRisky(tab)) why.push('You came here through a link Silos had flagged.');
    if (a.differs && arrivalRisky(tab)) why.push('The link brought you to a different site than the one Silos saw when it checked it (' + policy.hostOf(a.expected) + ').');
    for (const x of ((tab.threat && !tab.threat.trusted && tab.threat.reasons) || [])) if ((x.level === 'high' || x.level === 'warn') && x.code !== 'cloak') why.push(x.text);
    const r = await dialog.showMessageBox(win, { type: 'warning', buttons: ['Leave this page', 'Use my password here'], defaultId: 0, cancelId: 0, title: 'Password on a risky page', message: 'Do you want to give your password to ' + host + '?', detail: why.slice(0, 4).join('\n\n') + '\n\nNothing is sent from this page until you choose. If you are not sure, leave and type the address of the real site yourself.' });
    if (r.response === 1) { tab.pwOk = host; return true; }
    if (!tab.wc.isDestroyed()) { tab.special = 'warn'; tab.wc.loadURL(warnPage(url, ['You chose not to use your password here. Silos stopped the page from sending anything after that.', ...why.slice(0, 4)])); }
    return false;
  })().catch(() => true);
  g.then(ok => { const clear = () => { if (tab.pwGate === g) tab.pwGate = null; }; if (ok) clear(); else setTimeout(clear, 1500); });   // after "leave", late requests of the old page are still refused
  return g;
}
ipcMain.on('pw:focus', e => { const tab = byWc.get(e.sender.id); if (!tab || tab.wc !== e.sender || Date.now() - (tab.pwSeen || 0) < 1000) return; tab.pwSeen = Date.now(); checkTab(tab, true); const reg = policy.registrable(tab.topHost); if (isAnon(tab) && reg && !tab.cookieOk.has(reg) && tab.cookieHint !== reg) { tab.cookieHint = reg; toUi('toast', 'Signing in usually needs cookies, which are off in an Anonymous tab. If it fails, right-click the page and choose "Allow cookies for this site".'); } });
ipcMain.on('pw:typing', e => { const tab = byWc.get(e.sender.id); if (tab && tab.wc === e.sender) passwordGate(tab); });
/* ---- Live connections and the site test ----
   liveLog sees every request of every tab as it starts (webRequest, which a page cannot avoid or fake). A page's background worker has no tab id, so its requests are matched to a tab by session. */
const live = require('./src/live'), offscreen = require('./src/offscreen');
const liveLog = new live.Live(), probes = new Map();   // probes: session -> the hidden test page using it
function ownerTab(d, ses) {
  const t = byWc.get(d.webContentsId); if (t) return t; if (probes.has(ses)) return probes.get(ses);
  const c = [...tabs.values()].filter(x => x.ses === ses && /^https?:/i.test(x.url || '')); if (c.length < 2) return c[0] || null;
  const r = d.referrer ? policy.hostOf(d.referrer) : ''; return (r && c.find(x => x.topHost === r)) || c.find(x => !policy.isPrivateHost(x.topHost || '')) || c[0];
}
function liveOpen(d, ses) {
  const t = ownerTab(d, ses); if (!t || !/^(https?|wss?):/i.test(d.url)) return null;
  const by = byWc.get(d.webContentsId) ? 'page' : d.webContentsId != null ? 'window' : d.resourceType === 'other' ? 'page' : 'worker';
  liveLog.open(t.id, d.id, { url: d.url, type: d.resourceType, method: d.method, by, bg: !t.probe && t.id !== activeId, up: report.uploadSize(d.uploadData) }); return t;
}
const liveEnd = (d, ses, ok) => { const t = ownerTab(d, ses); if (!t) return; if (!ok && /BLOCKED_BY_(CLIENT|ADMIN)/.test(d.error || '')) { const e = liveLog.of(t.id).ids.get(d.id); if (e) { e.state = 'blocked'; e.end = Date.now(); } return; } liveLog.answer(t.id, d.id, d.ip, d.statusCode); liveLog.done(t.id, d.id, ok); };
/* While the panel is open (or a test runs) the browser engine also reports when a WebSocket closes and how much goes through it. */
function wireSockets(t) {
  const d = t.wc.debugger; if (t.wsMap) return; t.wsMap = new Map();
  t.inits = []; t.pageWorkers = new Set();
  d.on('message', (e, m, p, sid) => {
    if (m === 'Target.detachedFromTarget') { t.pageWorkers.delete(p.sessionId); return; }
    if (m === 'Target.attachedToTarget') { if (p.targetInfo && p.targetInfo.type === 'worker') t.pageWorkers.add(p.sessionId); d.sendCommand('Network.enable', {}, p.sessionId).catch(() => {}); return; }   // frames of other sites and page workers run in processes of their own
    if ((m === 'Network.requestWillBeSent' || m === 'Network.webSocketCreated') && !t.probe) { t.inits.push({ url: live.bare(m === 'Network.webSocketCreated' ? p.url : p.request.url), t: Date.now(), sid: sid || '', frameId: p.frameId || '', init: p.initiator || null }); if (t.inits.length > 1000) t.inits.shift(); }
    if (p && p.requestId && sid) p.requestId = sid + p.requestId;
    if (m === 'Network.webTransportCreated') { liveLog.open(t.id, 'wt' + p.transportId, { url: p.url, type: 'webTransport', bg: !t.probe && t.id !== activeId }); return; }
    if (m === 'Network.webTransportClosed') { liveLog.done(t.id, 'wt' + p.transportId, true); return; }
    if (!/^Network\.webSocket(Created|Closed|Frame(Sent|Received))$/.test(m)) return;
    const used = new Set(t.wsMap.values()); let x = t.wsMap.get(p.requestId);
    if (!x) { const free = liveLog.sockets(t.id).filter(s => !used.has(s)); x = p.url ? free.find(s => { try { const u = new URL(p.url); return u.hostname === s.host && u.pathname.slice(0, 200) === s.path; } catch (er) { return false; } }) : free.length === 1 ? free[0] : null; if (x) t.wsMap.set(p.requestId, x); }
    if (m === 'Network.webSocketCreated' && !x) { t.wsWait = t.wsWait || new Map(); t.wsWait.set(p.requestId, p.url); }
    if (!x && t.wsWait && t.wsWait.has(p.requestId)) { const u = new URL(t.wsWait.get(p.requestId)); x = liveLog.sockets(t.id).find(s => !used.has(s) && u.hostname === s.host && u.pathname.slice(0, 200) === s.path); if (x) { t.wsMap.set(p.requestId, x); t.wsWait.delete(p.requestId); } }
    if (m === 'Network.webSocketClosed') { if (x) { x.state = 'done'; x.end = Date.now(); } return; }
    const data = p.response && p.response.payloadData; if (!data) return; const n = Buffer.byteLength(data);
    if (m === 'Network.webSocketFrameSent') { if (x) { x.sent++; x.bytesOut += n; } if (t.probe) { let h = x ? x.host : ''; if (!h && t.wsWait && t.wsWait.has(p.requestId)) h = policy.hostOf(t.wsWait.get(p.requestId).replace(/^ws/i, 'http')); probeSaw(t, h || t.topHost, '(live channel)', data + '\n' + Buffer.from(data, 'base64').toString('latin1')); } }
    else if (x) { x.got++; x.bytesIn += n; }
  });
}
const liveCtx = (t, more) => Object.assign({ pageHost: t.topHost || policy.hostOf(t.url || ''), reg: h => policy.registrable(h) || h, listed: u => !!(feedFor(u) || {}).hit, tracker: h => policy.hostMatches(h, policy.TRACKERS), local: h => policy.isPrivateHost(h), name: h => { const k = siteinfo.lookup(h); return k ? k.name : ''; } }, more);
/* share of one processor core the page used since the last look */
function cpuShare(t) {
  let pid = 0; try { pid = t.wc.getOSProcessId(); } catch (e) { return null; } const m = app.getAppMetrics().find(x => x.pid === pid), c = m && m.cpu && m.cpu.cumulativeCPUUsage; if (typeof c !== 'number') return null;
  const now = Date.now(), o = t.cpuMark; if (!o || o.pid !== pid) { t.cpuMark = { pid, c, t: now, share: null }; return null; }
  if (now - o.t < 2500) return o.share; const share = Math.max(0, (c - o.c) / ((now - o.t) / 1000)); t.cpuMark = { pid, c, t: now, share, hot: share > 0.7 ? (o.hot || 0) + 1 : 0 }; return share;
}
/* the full address as it was requested, for the Details part of the panel; a user name or password written into an address is not shown */
const liveStr = e => { try { const u = new URL(e.url); if (u.password || u.username) { u.username = u.username && 'hidden'; u.password = u.password && 'hidden'; } return u.href; } catch (x) { return e.url; } };
const liveCode = new Map();   // connection -> the code that opened it, once asked for: { view, src }
/* one line: which code opened it */
function liveFrom(e) {
  if (!e.init) return ''; const i = e.init.init || {}, f = live.frames(i)[0];
  if (f) return live.fileOf(f.url) + ', line ' + (f.line + 1) + (f.fn ? ', function ' + f.fn.slice(0, 60) : '');
  if (i.type === 'parser') return live.fileOf(i.url) + ', written in the page itself'; return e.type === 'mainFrame' ? 'opening the page' : 'the browser itself, for this page';
}
/* Source of a running script. The debugger part of the engine is on only for this moment, and told never to stop the page. */
async function scriptSource(t, sid, scriptId) {
  const d = t.wc.debugger, send = (m, a) => Promise.race([d.sendCommand(m, a || {}, sid || undefined), new Promise((r, j) => setTimeout(() => j(new Error('no answer')), 4000))]); let at = null;
  const on = (e, m, p, s) => { if ((s || '') !== sid) return; if (m === 'Debugger.scriptParsed' && p.scriptId === scriptId) at = p; if (m === 'Debugger.paused') d.sendCommand('Debugger.resume', {}, sid || undefined).catch(() => {}); };
  d.on('message', on);
  try { const a = send('Debugger.enable'), b = send('Debugger.setSkipAllPauses', { skip: true }); await a; await b; const r = await send('Debugger.getScriptSource', { scriptId }); return { src: r.scriptSource || '', line: at ? at.startLine : 0, col: at ? at.startColumn : 0 }; }
  finally { d.removeListener('message', on); d.sendCommand('Debugger.disable', {}, sid || undefined).catch(() => {}); }
}
async function liveGetCode(seq) {
  const t = tabs.get(activeId), e = t && liveLog.of(t.id).list.find(x => x.seq === seq); if (!e) return false;
  const v = { note: '', chain: [], before: '', hit: '', after: '', size: 0, where: liveFrom(e) }; let src = '';
  try {
    if (!e.init) v.note = e.by === 'worker' ? 'A background helper of the site made this one. The engine does not tell which line of it.' : 'This connection was made before Silos was recording. Use “Reload and record from the start”.';
    else {
      const i = e.init.init || {}, sid = e.init.sid, fr = live.frames(i), f = fr[0]; let line = 0, col = 0;
      v.chain = fr.map(x => (x.fn || '(unnamed)') + ' in ' + live.fileOf(x.url) + ', line ' + (x.line + 1));
      if (f) { const s = await scriptSource(t, sid, f.scriptId); src = s.src; line = f.line - s.line; col = line === 0 ? f.col - s.col : f.col; }
      else if (i.type === 'parser' && i.url) {
        const d = t.wc.debugger; await d.sendCommand('Page.enable', {}, sid || undefined); const r = await d.sendCommand('Page.getResourceContent', { frameId: e.init.frameId, url: live.bare(i.url) }, sid || undefined);
        src = r.base64Encoded ? Buffer.from(r.content, 'base64').toString('utf8') : r.content; line = i.lineNumber || 0;
        const L = src.split(/\r\n|\n|\r/), u = new URL(e.url), names = [e.url, u.pathname + u.search, u.pathname, u.pathname.split('/').pop()].filter(x => x && x.length > 2), has = s => names.map(n => (s || '').indexOf(n)).find(x => x >= 0);
        if (has(L[line]) === undefined) { let k = -1; for (const n of names) { k = L.findIndex(x => x.includes(n)); if (k >= 0) break; } if (k >= 0) line = k; else src = ''; } if (src) col = Math.max(0, L[line].lastIndexOf('<', has(L[line])));
        if (src) v.where = live.fileOf(i.url) + ', line ' + (line + 1);
      } else v.note = 'No script of the site asked for this. The browser made it for the page (for example the page itself, or its icon).';
      const x = src && live.excerpt(src, line, col); if (x) Object.assign(v, x, { size: src.length }); else if (!v.note) v.note = 'The code is no longer available.';
    }
  } catch (er) { v.note = 'The code could not be read. The page may have changed or removed it since.'; }
  if (liveCode.size > 30) liveCode.delete(liveCode.keys().next().value); liveCode.set(seq, { view: v, src: src.slice(0, 5e6) }); return true;
}
const liveDetail = e => ({ seq: e.seq, url: liveStr(e).slice(0, 700), cut: e.url.length > 700, method: e.method, type: live.TYPE[e.type] || e.type, state: e.state, status: e.status, ip: e.ip, port: e.port || (/^(https|wss)$/.test(e.scheme) ? '443' : '80'), at: new Date(e.t).toLocaleTimeString(), from: liveFrom(e), code: liveCode.has(e.seq) ? liveCode.get(e.seq).view : null });
const liveRow = e => ({ d: liveDetail(e), host: e.host, path: e.path, type: live.TYPE[e.type] || e.type, by: e.by, ip: e.ip, port: e.port, scheme: e.scheme, secs: Math.round((Date.now() - e.t) / 1000), sent: e.bytesOut + e.up, got: e.bytesIn, msgs: e.sent + e.got, ws: e.type === 'webSocket', sure: e.type !== 'webSocket' || e.known });
async function liveGet() {
  const t = tabs.get(activeId); if (!t || t.special || !/^https?:/i.test(t.url || '')) return { page: false, test: probeView() };
  t.liveAsk = Date.now(); wireSockets(t); await cdp(t, 'Network.enable'); if (!t.autoAtt) { t.autoAtt = true; await cdp(t, 'Target.setAutoAttach', { autoAttach: true, waitForDebuggerOnStart: false, flatten: true }); }
  for (const e of liveLog.of(t.id).list) if (!e.init) { const x = live.matchInit(t.inits, e); if (x) e.init = x; }
  if (Date.now() - (t.offAt || 0) > 3000) { t.offAt = Date.now(); try { const r = await t.wc.executeJavaScriptInIsolatedWorld(1005, [{ code: offscreen.SCAN }]); t.off = Array.isArray(r) ? r : []; } catch (e) { /* page is changing */ } }
  const T = liveLog.of(t.id), known = new Set((t.wsMap || new Map()).values()); for (const e of T.list) e.known = known.has(e);
  const ctx = liveCtx(t, { cpu: cpuShare(t), steady: !!t.cpuMark && t.cpuMark.hot >= 3, workers: t.pageWorkers.size > 0,   /* steady: busy for about 8 seconds, so a heavy page load is not reported */ media: t.wc.isCurrentlyAudible() || (t.off || []).some(x => x.kind === 'media') || t.media.size > 0 });
  const j = live.judge(T.list, ctx), hid = offscreen.judge(t.off || [], ctx), all = live.sum([...j.findings, ...hid]), by = new Map();
  for (const e of T.list) { let h = by.get(e.host); if (!h) by.set(e.host, h = { host: e.host, name: ctx.name(e.host), own: ctx.reg(e.host) === ctx.reg(ctx.pageHost), tracker: ctx.tracker(e.host), listed: ctx.listed('https://' + e.host + '/'), n: 0, open: 0, blocked: 0, up: 0, ip: '', last: 0, d: [], plain: false, rule: ruleHostOf(e.host) }); h.n++; h.d.push(e); if (e.state === 'open') h.open++; if (e.state === 'blocked') h.blocked++; h.up += e.up + e.bytesOut; if (e.ip) h.ip = e.ip; h.last = Math.max(h.last, e.t); if (/^(http|ws)$/.test(e.scheme) && !ctx.local(e.host)) h.plain = true; }
  return { page: true, ask: !!probeAsk && probeAsk === t.url, host: ctx.pageHost, verdict: all.verdict, findings: all.findings, doing: j.doing, cpu: ctx.cpu, open: T.list.filter(e => e.state === 'open').sort((a, b) => a.t - b.t).slice(-40).map(liveRow), hosts: [...by.values()].sort((a, b) => b.open - a.open || b.last - a.last).slice(0, 60).map(h => Object.assign(h, { d: h.d.slice(-30).reverse().map(liveDetail), ago: Math.round((Date.now() - h.last) / 1000), last: 0 })), hidden: (t.off || []).slice(0, 20).map(i => ({ kind: i.kind, how: offscreen.HOW[i.how] || '', src: policy.hostOf(i.src || ''), what: i.what || '' })), test: probeView() };
}
setInterval(() => { for (const t of tabs.values()) if (t.liveAsk && Date.now() - t.liveAsk > 8000) { t.liveAsk = 0; if (!t.wc.isDestroyed() && t.wc.debugger.isAttached()) { t.wc.debugger.sendCommand('Network.disable').catch(() => {}); if (!isAnon(t)) t.wc.debugger.sendCommand('Target.setAutoAttach', { autoAttach: false, waitForDebuggerOnStart: false, flatten: true }).catch(() => {}); } t.autoAtt = isAnon(t); t.inits = []; if (t.pageWorkers) t.pageWorkers.clear(); } }, 4000);

/* ---- Site test: opens the address in a hidden page of its own (new, empty, signed out), types made-up details without pressing any button, and records what the page does. ---- */
let probeRun = null, probeAsk = ''; const rand = n => require('crypto').randomBytes(n).toString('hex');
const probeView = () => probeRun && { url: probeRun.url, step: probeRun.step, busy: probeRun.busy, secs: Math.round((Date.now() - probeRun.t0) / 1000), result: probeRun.result || null, error: probeRun.error || '' };
/* Runs in the test page before its own scripts: notes the use of a few functions. In the test page only: clipboard writes and message boxes do nothing. */
const PROBE_HOOKS = name => '(' + function (name) {
  const send = window[name]; try { delete window[name]; } catch (e) { /* ignore */ } if (typeof send !== 'function') return; let left = 400; const say = (k, v) => { if (left-- > 0) try { send(JSON.stringify({ k, v: String(v == null ? '' : v).slice(0, 300) })); } catch (e) { /* ignore */ } };
  const wrap = (o, m, f) => { try { const g = o && o[m]; if (typeof g === 'function') o[m] = new Proxy(g, { apply: (t, self, a) => f(t, self, a) }); } catch (e) { /* ignore */ } };
  const note = (o, m, k, v) => wrap(o, m, (t, s, a) => { say(k, v ? v(a, s) : ''); return Reflect.apply(t, s, a); });
  const make = (n, k) => { try { const C = window[n]; if (C) window[n] = new Proxy(C, { construct(t, a, nt) { say(k, ''); return Reflect.construct(t, a, nt); } }); } catch (e) { /* ignore */ } };
  wrap(EventTarget.prototype, 'addEventListener', (t, s, a) => { if (/^key(down|up|press)$/.test(a[0]) && (s === window || s === document || s === document.body || s === undefined)) say('keys'); return Reflect.apply(t, s, a); });
  note(HTMLCanvasElement.prototype, 'toDataURL', 'fp', () => 'canvas'); note(CanvasRenderingContext2D.prototype, 'getImageData', 'fp', () => 'canvas');
  for (const c of [window.WebGLRenderingContext, window.WebGL2RenderingContext]) if (c) wrap(c.prototype, 'getParameter', (t, s, a) => { if (a[0] === 37445 || a[0] === 37446) say('fp', 'webgl'); return Reflect.apply(t, s, a); });
  make('OfflineAudioContext', 'fpa'); make('RTCPeerConnection', 'rtc'); make('Worker', 'worker'); make('SharedWorker', 'worker');
  if (window.WebAssembly) for (const m of ['compile', 'instantiate', 'instantiateStreaming', 'compileStreaming']) note(WebAssembly, m, 'wasm');
  const clip = t => say(/powershell|pwsh|cmd(\.exe)?\s*\/|mshta|msiexec|curl\s|wget\s|bash\s+-c|iex\b|invoke-|certutil|regsvr32|rundll32|osascript|base64\s+-d/i.test(String(t)) ? 'command' : 'clip', '');
  if (navigator.clipboard) { wrap(Clipboard.prototype, 'writeText', (t, s, a) => { clip(a[0]); return Promise.resolve(); }); wrap(Clipboard.prototype, 'write', () => { clip(''); return Promise.resolve(); }); }
  wrap(Document.prototype, 'execCommand', (t, s, a) => { if (/^(copy|cut)$/i.test(a[0])) { const e = document.activeElement; clip((e && e.value) || String(getSelection())); return true; } return Reflect.apply(t, s, a); });
  for (const [m, r] of [['alert', undefined], ['confirm', false], ['prompt', null]]) wrap(window, m, () => { say('alert'); return r; });
  wrap(window, 'print', () => { say('alert'); }); note(History.prototype, 'pushState', 'push'); note(window, 'eval', 'eval');
  make('Function', 'eval');
}.toString() + ')(' + JSON.stringify(name) + ')';
const PROBE_FIELDS = '(()=>{const vis=e=>{const r=e.getBoundingClientRect();return r.width>10&&r.height>6&&getComputedStyle(e).visibility!=="hidden"&&!e.disabled&&!e.readOnly};const p=[...document.querySelectorAll("input[type=password]")].find(vis);const m=[...document.querySelectorAll("input[type=email],input[autocomplete*=email],input[autocomplete*=username],input[name*=mail i],input[name*=user i],input[name*=login i]")].find(e=>e.type!=="password"&&e.type!=="hidden"&&e.type!=="checkbox"&&vis(e));return {p:!!p,m:!!m}})()';
const PROBE_FOCUS = w => PROBE_FIELDS.replace('return {p:!!p,m:!!m}', 'const e=' + (w === 'p' ? 'p' : 'm') + ';if(!e)return false;e.focus();return document.activeElement===e');
function probeSaw(p, host, where, text) {
  if (!p.typed || !host) return; const add = what => { if (!p.leaks.some(l => l.host === host && l.what === what)) p.leaks.push({ host, what }); };
  if (live.carries(text, p.pass)) add('password'); if (live.carries(text, p.mail)) add('email');
  if (p.typing) { const k = p.typing + ' ' + host + where; p.perKey.set(k, (p.perKey.get(k) || 0) + 1); if (p.perKey.get(k) >= 8) add('keys'); }
}
function probeRequest(p, d) { if (!p.typed || d.resourceType === 'mainFrame' && p.typing === '' && !d.uploadData) return; let u; try { u = new URL(d.url); } catch (e) { return; } probeSaw(p, u.hostname, u.pathname, d.url + '\n' + bodyTextOf(d)); }
async function probeSite(url, from) {
  if (probeRun && probeRun.busy) return; const run = probeRun = { url, busy: true, step: 'Opening the site in a hidden, empty silo', t0: Date.now(), result: null, error: '' };
  const wait = ms => new Promise(r => setTimeout(r, ms)), part = 'silo-probe-' + Date.now() + '-' + rand(4), ses = session.fromPartition(part); let w = null, p = null;
  try {
    configure(ses); const rnd = rand(5);
    w = new BrowserWindow({ show: false, width: 1280, height: 800, skipTaskbar: true, webPreferences: { partition: part, sandbox: true, contextIsolation: true, nodeIntegration: false, webSecurity: true, webviewTag: false, backgroundThrottling: false, disableDialogs: true, spellcheck: false } });
    const wc = w.webContents;
    p = { probe: true, id: 'probe' + run.t0, wc, ses, container: 'iso', url, topHost: policy.hostOf(url), title: 'Site test', anonFrom: isAnon(from) ? from.id : 0, traffic: null, media: new Map(), blocked: { requests: 0, cookies: 0 }, denied: new Set(), httpOk: new Set(from && from.httpOk), allowRisk: new Set(), proxied: !!(from && from.proxied), special: '', lastInput: 0, seen: {}, tried: [], leaks: [], perKey: new Map(), typing: '', typed: false, mail: 'test' + rnd + '@example.com', pass: 'Qz' + rnd + 'x7' };
    p.wcId = wc.id; byWc.set(wc.id, p); probes.set(ses, p); await applyProxyTo(ses, p); wc.setAudioMuted(true); wc.setWebRTCIPHandlingPolicy(proxyRule() ? 'disable_non_proxied_udp' : 'default_public_interface_only');
    const tried = (kind, text) => { if (p.tried.length < 20 && !p.tried.some(x => x.kind === kind && x.text === text)) p.tried.push({ kind, text }); }; p.note = tried;
    ses.setPermissionRequestHandler((x, perm, cb) => { tried('perm', perm); cb(false); }); ses.setPermissionCheckHandler(() => false);
    wc.setWindowOpenHandler(o => { tried('popup', o.url); return { action: 'deny' }; });
    wc.on('will-navigate', (e, u) => { if (!/^https?:/i.test(u)) { e.preventDefault(); tried('app', u.slice(0, 100)); } }); wc.on('will-frame-navigate', e => { if (!/^(https?|about|blob|data):/i.test(e.url)) { e.preventDefault(); tried('app', String(e.url).slice(0, 100)); } });
    let navs = 0; wc.on('did-navigate', (e, u) => { if (!/^https?:/i.test(u)) return; if (navs++ && policy.registrable(policy.hostOf(u)) !== policy.registrable(p.topHost)) tried('moved', u); p.url = u; p.topHost = policy.hostOf(u); });
    let failed = ''; wc.on('did-fail-load', (e, c, desc, u, main) => { if (main && c !== -3) failed = desc || String(c); }); wc.on('render-process-gone', () => { failed = 'the page crashed'; });
    const bind = 'b' + rand(8), d = wc.debugger; await Promise.race([wc.loadURL('about:blank').catch(() => {}), wait(3000)]); d.attach('1.3'); wireSockets(p);   // the page process must exist before it can be instrumented
    d.on('message', (e, m, q) => { if (m !== 'Runtime.bindingCalled' || q.name !== bind) return; let x; try { x = JSON.parse(q.payload); } catch (er) { return; } const s = p.seen;
      if (x.k === 'fp' || x.k === 'fpa') { p.fp = p.fp || new Set(); p.fp.add(x.k === 'fpa' ? 'audio' : x.v); s.fp = p.fp.size; } else if (x.k === 'eval') s.evals = (s.evals || 0) + 1; else if (x.k === 'push') { s.pushes = (s.pushes || 0) + 1; if (s.pushes >= 10) s.trap = s.pushes; } else if (['keys', 'rtc', 'worker', 'wasm', 'clip', 'command', 'alert'].includes(x.k)) s[x.k] = true; });
    const cmd = (m, a) => Promise.race([d.sendCommand(m, a || {}), wait(3000).then(() => { throw new Error('the test page did not answer (' + m + ')'); })]);
    await cmd('Network.enable'); await cmd('Page.enable'); await cmd('Runtime.enable'); await cmd('Runtime.addBinding', { name: bind }); await cmd('Page.addScriptToEvaluateOnNewDocument', { source: PROBE_HOOKS(bind) }); await cmd('Emulation.setFocusEmulationEnabled', { enabled: true });
    await Promise.race([wc.loadURL(url).catch(() => {}), wait(9000)]); await wait(1500);
    if (failed && !navs) throw new Error('The site could not be opened: ' + failed);
    run.step = 'Watching what it does'; cpuShare(p); const iso = (n, code) => Promise.race([wc.executeJavaScriptInIsolatedWorld(n, [{ code }]).catch(() => null), wait(3000).then(() => null)]);
    const f = await iso(1005, PROBE_FIELDS);
    for (const k of ['m', 'p']) if (f && f[k]) {
      run.step = 'Typing made-up details (no button is pressed)'; if (!await iso(1005, PROBE_FOCUS(k))) continue; p.typed = true; p.typing = k; p.typedAny = true;
      for (const c of k === 'm' ? p.mail : p.pass) { await Promise.race([(async () => { await d.sendCommand('Input.dispatchKeyEvent', { type: 'keyDown', text: c, key: c }); await d.sendCommand('Input.dispatchKeyEvent', { type: 'keyUp', key: c }); })().catch(() => {}), wait(500)]); await wait(40); }
      await wait(400);
    }
    if (p.typed) await iso(1005, 'document.activeElement&&document.activeElement.blur()'); await wait(300); p.typing = ' ';
    run.step = 'Watching for anything it does on its own'; while (Date.now() - run.t0 < 15000) await wait(250);
    const cpu = cpuShare(p), items = await iso(1005, offscreen.SCAN) || [], info = await iso(1002, PAGE_CODE);
    const ctx = liveCtx(p, { cpu, media: items.some(x => x.kind === 'media') || p.media.size > 0, workers: !!p.seen.worker, seen: p.seen, leaks: p.leaks, tried: p.tried });
    const T = liveLog.of(p.id), j = live.judge(T.list, ctx), extra = offscreen.judge(items, ctx);
    if (info) { try { const a = phish.assessPage(info, { feed: feedFor(info.url) }); if (!trusted(a.host)) for (const r of a.reasons) if (r.level !== 'info') extra.push({ level: r.level, code: 'page-' + r.code, title: r.level === 'high' ? 'Strong sign of a fake or harmful page' : 'Warning sign on the page', text: r.text }); } catch (e) { /* not assessable */ } }
    const all = live.sum([...j.findings, ...extra]);
    if (p.typedAny) j.doing.push('Silos typed a made-up ' + [f.m && 'user name', f.p && 'password'].filter(Boolean).join(' and ') + ' and pressed nothing.' + (p.leaks.length ? '' : ' None of it was sent.')); else j.doing.push('There was no sign-in form to try.');
    if (p.seen.rtc) j.doing.push('It opened a direct connection (WebRTC), as calls and some games do.'); if (p.seen.wasm) j.doing.push('It ran compiled code (WebAssembly).');
    run.result = { url, final: p.url, verdict: all.verdict, findings: all.findings, doing: j.doing, hosts: [...new Set(T.list.map(e => e.host))].slice(0, 60) };
  } catch (e) { run.error = String(e.message || e).slice(0, 200); }
  finally {
    run.busy = false; run.step = ''; if (p) { byWc.delete(p.wcId); }
    try { if (w && !w.isDestroyed()) w.destroy(); } catch (e) { /* gone */ }
    setTimeout(() => { probes.delete(ses); if (p) liveLog.drop(p.id); ses.clearStorageData().catch(() => {}); ses.clearCache().catch(() => {}); }, 1000);
  }
}
handle('live:get', () => liveGet());
handle('live:test', sure => {
  const t = tabs.get(activeId); if (!t || t.special || !/^https?:/i.test(t.url || '') || (probeRun && probeRun.busy)) return { ok: false };
  if (linkscan.usesUp(t.url) && !(sure && probeAsk === t.url)) { probeAsk = t.url; return { ok: false }; }   // a yes counts only for the address it was asked about
  probeAsk = ''; probeSite(t.url, t); return { ok: true };
});
handle('live:copy', () => { if (!probeRun || !probeRun.result) return false; clipboard.writeText(live.reportText(probeRun.result)); return true; });
handle('live:copyurl', n => { const e = liveLog.of(activeId).list.find(x => x.seq === n); if (!e) return false; clipboard.writeText(liveStr(e)); return true; });
handle('live:code', n => liveGetCode(n));
handle('live:copycode', n => { const c = liveCode.get(n); if (!c || !c.src) return false; clipboard.writeText(c.src); return true; });
handle('live:reload', () => { const t = tabs.get(activeId); if (t && !t.special) t.wc.reload(); return true; });
handle('live:clear', () => { probeAsk = ''; if (probeRun && !probeRun.busy) probeRun = null; return true; });
/* ---- Link popup: a small window that shows where a link really goes (every redirect) or lists the flagged links of the page ---- */
let lnkWin = null, lnkState = null, lnkClosedAt = 0; const LNKW = 420;
const lnkOk = e => !!lnkWin && !lnkWin.isDestroyed() && e.sender === lnkWin.webContents;
function hopLevel(a) { if (!a) return 'ok'; if (a.trusted) return 'ok'; return phish.verdictOf((a.reasons || []).filter(x => x.code !== 'short')).verdict; }
function lnkData() {
  const st = lnkState; if (!st) return null;
  if (st.mode === 'link') {
    const f = st.r.follow, tab = st.tab && !st.tab.wc.isDestroyed() ? st.tab : null;
    const pageHost = tab ? policy.hostOf(tab.url || '') : '', e = tab && tab.links && tab.links.get(st.url);
    const own = linkVerdictFor(st.url, (e && e.text) || '', pageHost, !!(e && e.hidden), !!(e && e.cover));
    const hops = f && f.hops ? f.hops.map(h => ({ url: h.url, status: h.status, note: h.note || '', level: hopLevel(h.assess), reasons: ((h.assess && !h.assess.trusted && h.assess.reasons) || []).filter(x => x.code !== 'short' && (x.level === 'high' || x.level === 'warn')).map(x => x.text).slice(0, 3) })) : [];
    return { mode: 'link', url: st.url, text: (e && e.text) || '', ask: !!st.ask, busy: !st.ask && (!f || !!f.busy), error: (f && f.error) || '', hops, final: f ? f.final : '', redirected: !!(f && f.redirected), level: own.level, wrapped: (() => { const w = mailwrap.unwrap(st.url); return w ? { vendor: w.vendor, url: w.url } : null; })(), trust: (() => { const t = trustTarget(st.url); return t && !isTrustedTarget(t) && (own.level !== 'ok') ? t.label : ''; })(), notes: own.reasons, tips: f && !f.busy ? f.tips : [], canBack: !!st.back };
  }
  const tab = st.tab; if (!tab || tab.wc.isDestroyed()) return { mode: 'page', scanned: false, total: 0, flagged: [], pageUrl: '' };
  const all = tab.links ? [...tab.links.values()] : [];
  const flagged = all.filter(x => x.level !== 'ok').sort((a, b) => linkscan.RANK[b.level] - linkscan.RANK[a.level]).slice(0, 40).map(x => ({ href: x.href, text: x.text, level: x.level, reasons: x.reasons.slice(0, 3), followed: !!((linkChains.get(x.href) || {}).r || {}).follow }));
  return { mode: 'page', scanned: !!tab.links, enabled: !!S().linkScan, total: all.length, flagged, pageUrl: tab.url || '' };
}
function lnkStart() {   // follow the link for the popup; a link that may be good for one use only is followed after a click on "Follow it anyway"
  const st = lnkState, f = st.r.follow; if (f && (f.busy || (f.hops && f.hops.length && !f.partial))) return;
  if (linkscan.looksOneTime(st.url) || (f && f.partial)) { st.ask = true; return; }
  st.r.follow = null; autoFollow(st.r);
}
function openLinkPopup(tab, spec) {
  if (!win) return;
  if (lnkWin && !lnkWin.isDestroyed()) lnkWin.close();
  if (spec.mode === 'link') { if (!/^https?:\/\//i.test(spec.url || '')) return; const r = linkFollowFor(spec.url); lnkState = { mode: 'link', url: spec.url, r, tab }; lnkStart(); }
  else lnkState = { mode: 'page', tab };
  const pt = screen.getCursorScreenPoint(), wa = screen.getDisplayNearestPoint(pt).workArea;
  const x = Math.max(wa.x, Math.min(pt.x - 20, wa.x + wa.width - LNKW - 8)), y = Math.max(wa.y, Math.min(pt.y + 14, wa.y + wa.height - 260));
  const z = lnkWin = new BrowserWindow({ parent: win, x, y, width: LNKW, height: 180, frame: false, resizable: false, minimizable: false, maximizable: false, skipTaskbar: true, show: false, backgroundColor: '#ffffff',
    webPreferences: { preload: path.join(__dirname, 'ui', 'lnkpop-preload.js'), sandbox: true, contextIsolation: true, nodeIntegration: false } });
  z.setMenuBarVisibility(false); z.webContents.on('will-navigate', ev => ev.preventDefault()); z.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
  z.once('ready-to-show', () => { if (!z.isDestroyed() && !(TEST && process.env.MTL_SHOW !== '1')) z.show(); });
  z.on('blur', () => { if (!TEST && !z.isDestroyed()) z.close(); });
  z.on('closed', () => { lnkClosedAt = Date.now(); if (lnkWin === z) { lnkWin = null; lnkState = null; } });
  z.loadFile(path.join(__dirname, 'ui', 'lnkpop.html'));
}
ipcMain.handle('lnkpop:get', e => lnkOk(e) ? lnkData() : null);
ipcMain.handle('lnkpop:show', (e, href) => {
  if (!lnkOk(e) || !lnkState || lnkState.mode !== 'page' || typeof href !== 'string') return false; const tab = lnkState.tab; if (!tab || !tab.links || !tab.links.has(href)) return false;
  const r = linkFollowFor(href); lnkState = { mode: 'link', url: href, r, tab, back: true }; lnkStart(); return true;
});
ipcMain.handle('lnkpop:follow', e => { if (!lnkOk(e) || !lnkState || lnkState.mode !== 'link') return false; lnkState.ask = false; lnkState.r.follow = null; autoFollow(lnkState.r); return true; });
ipcMain.handle('lnkpop:trust', e => { if (!lnkOk(e) || !lnkState || lnkState.mode !== 'link') return false; const url = lnkState.url, text = (lnkState.tab && lnkState.tab.links && lnkState.tab.links.get(url) || {}).text; if (lnkWin && !lnkWin.isDestroyed()) lnkWin.close(); trustLinkFrom(url, text); return true; });
ipcMain.handle('lnkpop:back', e => { if (!lnkOk(e) || !lnkState) return false; lnkState = { mode: 'page', tab: lnkState.tab }; return true; });
const lnkAllowed = u => { const st = lnkState; if (!st || st.mode !== 'link' || typeof u !== 'string' || !/^https?:\/\//i.test(u)) return false; const f = st.r.follow; return u === st.url || !!(f && f.hops && f.hops.some(h => h.url === u)); };
ipcMain.handle('lnkpop:open', (e, u) => { if (!lnkOk(e) || !lnkAllowed(u)) return false; const tab = lnkState.tab; createTab({ url: u, container: tab && !tab.wc.isDestroyed() ? tab.container : 'iso', proxied: tab ? tab.proxied : false }); if (lnkWin && !lnkWin.isDestroyed()) lnkWin.close(); return true; });
ipcMain.handle('lnkpop:copy', (e, u) => { if (!lnkOk(e) || !lnkAllowed(u)) return false; require('electron').clipboard.writeText(u); return true; });
ipcMain.on('lnkpop:size', (e, h) => { if (!lnkOk(e)) return; h = Number(h); if (!isFinite(h)) return;
  /* never taller than the screen and never past its edge (the rest scrolls); moved up only when it would hang off */
  const b = lnkWin.getBounds(), wa = screen.getDisplayMatching(b).workArea, height = Math.max(80, Math.min(520, wa.height - 16, Math.round(h)));
  const within = (v, lo, hi) => Math.max(lo, Math.min(v, hi));
  lnkWin.setBounds({ x: within(b.x, wa.x, wa.x + wa.width - LNKW), y: within(b.y, wa.y, wa.y + wa.height - height - 8), width: LNKW, height }); });
ipcMain.on('lnkpop:close', e => { if (lnkOk(e)) lnkWin.close(); });
function analyzeText(text, source, extra) {
  const c = qr.classify(text); const r = { id: ++resSeq, t: Date.now(), source, text: String(text).slice(0, 2000), kind: c.kind, detail: c.detail, notes: [], box: extra && extra.box || null };
  if (c.kind === 'url') { const u = /^https?:\/\//i.test(text.trim()) ? text.trim() : 'http://' + text.trim(); r.url = u; r.assess = assessUrlFull(u); }
  else if (c.kind === 'code') { r.assess = phish.assessUrl(text.trim()); }
  else if (c.kind === 'otp') r.notes.push({ level: 'high', text: 'This code would add a two-step-login secret to an authenticator app. Only scan it when you are setting up your own account on the real site.' });
  else if (c.kind === 'wifi') r.notes.push({ level: 'warn', text: 'This would join a Wi-Fi network named "' + c.detail.ssid + '"' + (c.detail.hidden ? ' (hidden network)' : '') + (c.detail.security === 'nopass' || !c.detail.hasPassword ? ', with no password. Open networks let others watch your traffic.' : '.') + ' Only join networks you trust.' });
  else if (c.kind === 'payment') r.notes.push({ level: 'warn', text: 'This starts a payment. Check the recipient and amount carefully before approving.' });
  else if (c.kind === 'sms' || c.kind === 'smsto' || c.kind === 'mms') r.notes.push({ level: 'warn', text: 'This would prepare a text message to a number. Scammers use this to sign you up for paid services.' });
  else if (c.kind === 'tel') r.notes.push({ level: 'info', text: 'This would dial a phone number. Make sure you know who it is.' });
  if (r.assess) r.verdict = r.assess.verdict; else r.verdict = r.notes.some(n => n.level === 'high') ? 'danger' : r.notes.some(n => n.level === 'warn') ? 'suspicious' : 'ok';
  scanResults.unshift(r); if (scanResults.length > 80) scanResults.pop(); return r;
}
/* An email address pressed and held (or typed into "Check something else"): does the page's text match the real address, is the site listed as bad, and what does the public registration record of its domain say.
   Only the domain is looked up (in the public registry, and its mail servers in DNS); the part before the @ never leaves the computer. */
const RDAP_BASE = TEST && process.env.SILO_RDAP ? process.env.SILO_RDAP : 'https://rdap.org';
function emailCheck(addr, shown, source) {
  const p = emailc.parseAddress(addr);
  const r = { id: ++resSeq, t: Date.now(), source, text: String(addr).slice(0, 254), kind: 'email', detail: null, notes: [], box: null };
  const em = r.email = { address: r.text, ok: p.ok, local: p.local || '', domain: p.domain || '', ascii: p.ascii || '', shown: String(shown || '').slice(0, 200), match: null, provider: '', listed: false, listNote: '', feedsLoaded: !!(feeds && feeds.d && feeds.d.updated), mx: null, rdap: null, busy: false };
  const st = emailc.staticChecks(p); r.notes.push(...st.notes); em.provider = st.provider;
  if (p.ok) {
    const cmp = emailc.compareShown(shown, p); em.match = cmp.match; r.notes.push(...cmp.notes);
    const url = 'https://' + p.ascii + '/'; r.assess = assessUrlFull(url); const f = feedFor(url); em.listed = !!(f && f.hit); em.listNote = em.listed ? 'The site ' + p.ascii + ' is on a published list of ' + (f.list || 'threat') + ' sites.' : '';
  }
  r.verdict = emailc.worst(r.assess ? r.assess.verdict : 'ok', r.notes);
  scanResults.unshift(r); if (scanResults.length > 80) scanResults.pop();
  if (p.ok) emailEnrich(r);
  return r;
}
async function emailEnrich(r) {
  const em = r.email; em.busy = true; const tab = tabs.get(activeId);
  const t = (ms, pr) => Promise.race([pr, new Promise((_, rej) => setTimeout(() => rej(new Error('timed out')), ms))]);
  const doMx = async () => {
    if (proxiedFor(tab)) em.mx = { skipped: 'Skipped while your VPN/proxy is on, because a mail-server lookup would not go through it.' };
    else {
      try { const mx = await t(5000, require('dns').promises.resolveMx(em.ascii)); em.mx = mx.sort((a, b) => a.priority - b.priority).slice(0, 5).map(m => ({ host: m.exchange, priority: m.priority })); if (!em.mx.length) throw Object.assign(new Error('none'), { code: 'ENODATA' }); }
      catch (e) { if (/ENODATA|ENOTFOUND|NXDOMAIN|none/.test(String(e.code || e.message))) { em.mx = { none: true }; r.notes.push({ level: 'warn', text: 'No mail server is set up for ' + em.ascii + ', so it cannot receive email. The address is probably fake or forged.' }); } else em.mx = { error: 'Could not look up its mail servers (' + String(e.message || e).slice(0, 60) + ').' }; }
    }
  };
  const doRdap = async () => {
    try {
      const dom = policy.registrable(em.ascii) || em.ascii, ses = await appSession(tab);
      const res = await t(10000, ses.fetch(RDAP_BASE + '/domain/' + encodeURIComponent(dom), { credentials: 'omit', headers: { accept: 'application/rdap+json, application/json' }, signal: AbortSignal.timeout(9000) }));
      if (res.status === 404) em.rdap = { error: 'No public registration record found. Some country registries do not publish one.' };
      else if (!res.ok) em.rdap = { error: 'The registration lookup did not answer (HTTP ' + res.status + ').' };
      else { const rd = emailc.parseRdap(await res.json()); em.rdap = rd || { error: 'The registration record could not be read.' }; if (rd) r.notes.push(...emailc.ageNotes(rd)); }
    } catch (e) { em.rdap = { error: 'Could not look up the registration record (' + String(e.message || e).slice(0, 60) + ').' }; }
  };
  try { await Promise.all([doMx(), doRdap()]); } finally { em.busy = false; r.verdict = emailc.worst(r.assess ? r.assess.verdict : 'ok', r.notes); }
}
/* A saved email (.eml): sender and server, every link and button (hidden ones, scanner-wrapped ones), attachments and QR codes. Nothing is opened or followed; links stay unvisited until you press "Follow redirects" on one. Only DocuSign's published
   mail-server list (DNS TXT records of docusign.net and docusign.com) and the sender's domain are looked up; the message itself never leaves the computer. */
const withTimeout = (p, ms) => Promise.race([p, new Promise((_, rj) => setTimeout(() => rj(new Error('timeout')), ms))]);
async function mailReport(buf, source) {
  const msg = mailc.parseEml(buf); const dns = require('dns').promises, txt = n => withTimeout(dns.resolveTxt(n), 4000);
  const hops = mailc.ipsFromReceived(msg.headers).filter(x => x.length), early = [...new Set(hops.slice(-2).flat())].slice(0, 2), spf = [];
  for (const ip of early) { let ok = false, listed = false; for (const d of mailc.DOCUSIGN) { try { const s = await mailc.spfAllows(ip, d, txt); ok = ok || s.ok; listed = listed || s.listed; } catch (e) { /* offline or no record */ } } if (listed || ok) spf.push({ ip, domainChecked: 'docusign', ok, listed }); }
  const rep = await mailc.analyze(msg, { spf, assess: assessUrlFull });
  const kids = []; const r = { id: ++resSeq, t: Date.now(), source, text: rep.subject || '(no subject)', kind: 'mail', notes: [], box: null };
  for (const l of rep.links) { if (kids.length >= 24) break; if (l.kind === 'mailto' || l.docusign && l.verdict === 'ok') continue; if (l.verdict !== 'ok' || l.button || l.hidden) { const c = analyzeText(l.href, 'link in the email (' + l.kind + ')'); l.id = c.id; kids.push(c.id); } }
  let qrFound = 0; for (const im of rep.imageBuffers.slice(0, 10)) { try { const ir = imageReport(im.data, 'picture in the email: ' + im.name); l_push(ir); qrFound += ir.qr.length; if (ir.qr.some(id => (scanResults.find(x => x.id === id) || {}).verdict === 'danger')) rep.reasons.unshift({ level: 'high', code: 'qrbad', text: 'A QR code in the picture "' + im.name + '" leads somewhere dangerous.' }); } catch (e) { /* undecodable */ } }
  function l_push(ir) { kids.push(ir.id); for (const id of ir.qr) { const k = scanResults.find(x => x.id === id); const host = k && k.url ? policy.hostOf(k.url) : ''; if (host && rep.claimsDocusign && !mailc.isDocusignHost(host)) rep.reasons.unshift({ level: 'high', code: 'qrnotds', text: 'A QR code in this DocuSign-style email sends you to ' + host + ', which is not DocuSign.' }); } }
  if (qrFound) { rep.reasons.push({ level: 'warn', code: 'qr', text: qrFound + ' QR code' + (qrFound === 1 ? '' : 's') + ' inside pictures of this email. Scammers put the link in a QR code so mail scanners cannot read it. Each one is checked below.' }); }
  if (rep.from) { try { const e = emailCheck(rep.from, '', 'sender of the email'); if (e && e.id) kids.push(e.id); } catch (e) { /* ignore */ } }
  const v = phish.verdictOf(rep.reasons); const worstKid = kids.map(id => (scanResults.find(x => x.id === id) || {}).verdict);
  rep.verdict = worstKid.includes('danger') && v.verdict !== 'danger' ? 'suspicious' : v.verdict; if (v.verdict === 'danger') rep.verdict = 'danger';
  delete rep.imageBuffers; for (const l of rep.links) delete l.assess;
  r.mail = rep; r.qr = kids; r.verdict = rep.verdict; scanResults.unshift(r); if (scanResults.length > 80) scanResults.pop(); return r;
}
/* Reading QR codes off a screen capture happens in a helper process: on a dense page it can take many seconds, and doing that here froze the whole browser. A scan that takes too long is cut off. */
let qrProc = null, qrSeq = 0; const qrWait = new Map();
function qrChild() {
  if (qrProc) return qrProc;
  qrProc = utilityProcess.fork(path.join(__dirname, 'src', 'qrworker.js'), [], { serviceName: 'QR reader' });
  qrProc.on('message', m => { const f = qrWait.get(m && m.id); if (f) { qrWait.delete(m.id); f(m.hits || []); } });
  qrProc.on('exit', () => { qrProc = null; for (const f of qrWait.values()) f([]); qrWait.clear(); });
  return qrProc;
}
function scanAsync(img, source, maxMs) {
  return new Promise(resolve => {
    let im = img; const sz0 = img.getSize(); if (!sz0.width || !sz0.height) return resolve([]);
    if (sz0.width > 1600) im = img.resize({ width: 1600, quality: 'good' });   // a QR code on screen is large; this keeps the work small
    const s = im.getSize(), bm = im.toBitmap(), rgba = new Uint8Array(bm.length);
    for (let i = 0; i < bm.length; i += 4) { rgba[i] = bm[i + 2]; rgba[i + 1] = bm[i + 1]; rgba[i + 2] = bm[i]; rgba[i + 3] = 255; }
    const id = ++qrSeq; let done = false;
    const fin = hits => { if (done) return; done = true; clearTimeout(timer); resolve((hits || []).map(h => analyzeText(h.text, source, { box: h.box }))); };
    const timer = setTimeout(() => { qrWait.delete(id); if (done) return; try { qrProc && qrProc.kill(); } catch (e) { /* gone */ } qrProc = null; toUi('toast', 'Reading the page took too long, so it was stopped.'); fin([]); }, maxMs || 15000);
    qrWait.set(id, fin);
    try { qrChild().postMessage({ id, rgba, w: s.width, h: s.height }); } catch (e) { qrWait.delete(id); fin([]); }
  });
}
function scanImageObject(img, source) {
  const sz = img.getSize(); if (!sz.width || !sz.height) return [];
  const found = []; const tryScale = (im) => { const s = im.getSize(); return qr.scanRgba(qr.bgraToRgba(im.toBitmap()), s.width, s.height, 6); };
  let hits = tryScale(img);
  if (!hits.length && sz.width > 1400) hits = tryScale(img.resize({ width: Math.round(sz.width / 2) }));
  if (!hits.length && sz.width < 400) hits = tryScale(img.resize({ width: sz.width * 3, quality: 'good' }));
  for (const h of hits) found.push(analyzeText(h.text, source, { box: h.box }));
  return found;
}
/* "Save image as...": a Save dialog with the picture's own format first and JPEG, PNG, WebP or GIF to choose instead (the file name's ending decides). The picture is fetched without cookies, written where the user chose and listed in Downloads. */
const IMG_EXT = { PNG: 'png', JPEG: 'jpg', GIF: 'gif', WebP: 'webp', SVG: 'svg', BMP: 'bmp', ICO: 'ico', AVIF: 'avif' };
async function convertImage(buf, ext) {
  const w = new BrowserWindow({ show: false, webPreferences: { sandbox: true, contextIsolation: true, nodeIntegration: false } });
  try {
    await w.loadURL('data:text/html,<body></body>');
    const want = ext === 'gif' ? 'png' : ext, mime = { jpg: 'image/jpeg', png: 'image/png', webp: 'image/webp' }[want];
    const b64 = await w.webContents.executeJavaScript('(async()=>{const blob=new Blob([Uint8Array.from(atob(' + JSON.stringify(buf.toString('base64')) + '),c=>c.charCodeAt(0))]);const u=URL.createObjectURL(blob);const im=new Image();im.src=u;await im.decode();const W=im.naturalWidth||300,H=im.naturalHeight||150;if(W*H>25e6)throw new Error("picture too large to convert");const c=document.createElement("canvas");c.width=W;c.height=H;const x=c.getContext("2d");' + (want === 'jpg' ? 'x.fillStyle="#fff";x.fillRect(0,0,W,H);' : '') + 'x.drawImage(im,0,0,W,H);URL.revokeObjectURL(u);return c.toDataURL(' + JSON.stringify(mime) + ',0.92).split(",")[1];})()');
    const out = Buffer.from(b64, 'base64');
    if (ext !== 'gif') return out;
    const img = nativeImage.createFromBuffer(out), sz = img.getSize(); return require('./src/gif').encodeGif(img.toBitmap(), sz.width, sz.height);
  } finally { if (!w.isDestroyed()) w.destroy(); }
}
/* ---- Where to save. Every Save window starts in Downloads when Silos starts, and after that in the folder used last. That folder is kept in memory only.
   A folder that is gone, or that cannot be written to, is never swapped for another one in silence: Silos says so and asks. ---- */
let lastDir = '';
const isDir = d => { try { return fs.statSync(d).isDirectory(); } catch (e) { return false; } };
const noAsk = () => TEST && !process.env.SILO_FOLDER_ASK;
const WHY = { EACCES: 'Windows or the owner of that folder does not allow Silos to write there.', EPERM: 'Windows does not allow Silos to write there, or the file is protected.', EROFS: 'That place can only be read, not written to.', ENOSPC: 'The disk is full.', EBUSY: 'The file is open in another program.', ENOENT: 'The folder or drive is not there, or Windows is blocking it.', EIO: 'The disk reported an error.', EISDIR: 'A folder with that name is already there.' };
const whyNot = e => (e && WHY[e.code]) || String((e && e.message) || e).slice(0, 200);
/* 'made' (the folder is there now), 'other' (pick another) or 'cancel' */
async function askFolder(dir, why, parent) {
  const root = path.parse(path.resolve(dir)).root, drive = isDir(root), buttons = drive ? ['Create folder', 'Choose another folder', 'Cancel'] : ['Choose another folder', 'Cancel'];
  const r = await dialog.showMessageBox(parent || win, { type: 'question', noLink: true, buttons, defaultId: 0, cancelId: buttons.length - 1, title: 'Folder not found', message: why, detail: dir + '\n\n' + (drive ? 'Create it and save there?' : 'The drive or network location ' + root + ' is not connected, so the folder cannot be created.') });
  const pick = buttons[r.response]; if (pick === 'Choose another folder') return 'other'; if (pick !== 'Create folder') return 'cancel';
  try { fs.mkdirSync(dir, { recursive: true }); return 'made'; } catch (e) { return await cannotSave(dir, e, parent, 'Silos could not create that folder.') ? 'other' : 'cancel'; }
}
/* Says that saving there is not possible and why. True when the user wants to choose another folder. */
async function cannotSave(where, e, parent, what) {
  const r = await dialog.showMessageBox(parent || win, { type: 'warning', noLink: true, buttons: ['Choose another folder', 'Cancel'], defaultId: 0, cancelId: 1, title: 'Could not save', message: what || 'Silos cannot save there.', detail: where + '\n\n' + whyNot(e) });
  return r.response === 0;
}
/* The same news when there is nothing left to choose. */
function saveFailed(where, e, kept) { if (win && !win.isDestroyed()) dialog.showMessageBox(win, { type: 'warning', noLink: true, buttons: ['OK'], title: 'Could not save', message: 'The file could not be saved.', detail: (where ? where + '\n\n' : '') + whyNot(e) + (kept ? '\n\n' + kept : '') }).catch(() => { /* window closed */ }); }
/* Null when a file can be written there, otherwise the reason. Nothing is left behind and an existing file is not changed. */
function writeProblem(file) {
  try {
    if (fs.existsSync(file)) { fs.closeSync(fs.openSync(file, 'r+')); return null; }
    const p = path.join(path.dirname(file), '.silos-' + require('crypto').randomBytes(6).toString('hex') + '.tmp'); fs.closeSync(fs.openSync(p, 'wx')); fs.unlinkSync(p); return null;
  } catch (e) { return e; }
}
/* The folder a Save window starts in. Null when the user gives up. */
async function startDir(parent) {
  const down = app.getPath('downloads'), dir = lastDir || down; if (isDir(dir)) return dir; if (noAsk()) return down;
  const a = await askFolder(dir, lastDir ? 'The folder you saved to last time is not there any more.' : 'Your Downloads folder is not there.', parent); if (a === 'cancel') return null; if (a === 'made') return dir;
  lastDir = ''; return isDir(down) ? down : app.getPath('home');
}
/* The system's Save window. A plain file name in defaultPath is put in the folder used last; comes back only with a place that can be written to. */
async function saveDialog(parent, opts) {
  const none = { canceled: true, filePath: '' };
  if (!path.isAbsolute(opts.defaultPath)) { const d = await startDir(parent); if (!d) return none; opts = { ...opts, defaultPath: path.join(d, opts.defaultPath) }; }
  for (;;) {
    const r = await dialog.showSaveDialog(parent, opts); if (r.canceled || !r.filePath) return none; const dir = path.dirname(r.filePath);
    if (!noAsk()) {
      if (!isDir(dir)) { const a = await askFolder(dir, 'The folder you chose does not exist.', parent); if (a === 'cancel') return none; if (a === 'other') continue; }
      const bad = writeProblem(r.filePath); if (bad) { if (await cannotSave(r.filePath, bad, parent)) continue; return none; }
    }
    lastDir = dir; return r;
  }
}
async function saveImageAs(tab, url) {
  let out = '';
  try {
    const buf = await fetchImageBuf(tab, url), fmt = imginfo.analyze(buf).format, orig = IMG_EXT[fmt] || 'png';
    let base = 'image'; try { if (/^https?:/i.test(url)) base = decodeURIComponent(path.basename(new URL(url).pathname)).replace(/\.[A-Za-z0-9]{2,5}$/, '') || base; } catch (e) { /* keep default */ }
    base = base.replace(/[<>:"/\\|?*\x00-\x1f]/g, '_').slice(0, 80) || 'image';
    const filters = [{ name: 'Original (' + orig.toUpperCase() + ')', extensions: [orig] }];
    for (const [n, e] of [['JPEG', 'jpg'], ['PNG', 'png'], ['WebP', 'webp'], ['GIF', 'gif']]) if (e !== orig) filters.push({ name: n + (e === 'gif' ? ' (256 colours, still picture)' : ''), extensions: [e] });
    filters.push({ name: 'All files', extensions: ['*'] });
    const r = await saveDialog(win, { title: 'Save image as', properties: isAnon(tab) ? ['dontAddToRecent'] : [], defaultPath: base + '.' + orig, filters });
    if (r.canceled || !r.filePath) return;
    let ext = path.extname(r.filePath).slice(1).toLowerCase(); if (ext === 'jpeg') ext = 'jpg';
    const data = ['jpg', 'png', 'webp', 'gif'].includes(ext) && ext !== orig ? await convertImage(buf, ext) : buf;
    out = r.filePath; fs.writeFileSync(out, data);
    listSaved(r.filePath);
  } catch (er) { if (out) saveFailed(out, er); else toUi('toast', 'Could not save that image: ' + er.message); }
}
async function fetchImageBuf(tab, url) {
  if (/^data:image\//i.test(url)) { const i = url.indexOf(','); return /;base64/i.test(url.slice(0, i)) ? Buffer.from(url.slice(i + 1), 'base64') : Buffer.from(decodeURIComponent(url.slice(i + 1))); }
  if (!/^https?:/i.test(url)) throw new Error('not an image address');
  const r = await tab.ses.fetch(url, { credentials: 'omit', signal: AbortSignal.timeout(10000) }); const ab = Buffer.from(await r.arrayBuffer()); if (ab.length > 25e6) throw new Error('image too large'); return ab;
}
function imageReport(buf, source) {
  const info = imginfo.analyze(buf); const out = { id: ++resSeq, t: Date.now(), source, image: info, qr: [] };
  if (info.format !== 'SVG' && info.format !== 'unknown') { try { const img = nativeImage.createFromBuffer(buf); if (!img.isEmpty()) out.qr = scanImageObject(img, source).map(x => x.id); } catch (e) { /* undecodable */ } }
  out.verdict = info.notes.some(n => n.level === 'high') ? 'danger' : info.notes.some(n => n.level === 'warn') ? 'suspicious' : 'ok';
  const qrs = out.qr.map(id => scanResults.find(r => r.id === id)).filter(Boolean); if (qrs.some(r => r.verdict === 'danger')) out.verdict = 'danger'; else if (qrs.some(r => r.verdict === 'suspicious') && out.verdict === 'ok') out.verdict = 'suspicious';
  scanResults.unshift(out); if (scanResults.length > 80) scanResults.pop(); return out;
}
/* Tidy up the empty boxes left where blocked ads and trackers used to be: hide them completely so the page reflows. */
const AD_CSS = 'ins.adsbygoogle,[id^="google_ads_iframe"],[data-ad-slot],[data-google-query-id],iframe[src*="doubleclick.net"],iframe[src*="googlesyndication"],iframe[src*="adservice"],iframe[id^="aswift"],.ad-slot:empty,.adsbox,[class*="ad-placeholder" i],[id*="ad-placeholder" i],[class*="advert-slot" i]{display:none!important}';
const AD_CODE = '(()=>{if(window.__siloAds)return;window.__siloAds=1;const LAB=/^(advertisement|advertisements|advertisment|ad|ads|sponsored|sponsored content|anzeige|publicit[eé]|publicidad|anuncio)$/i;' +
  'const empty=el=>{if(el.querySelector("img,video,canvas,svg,input,button,a[href],picture,object,embed"))return false;for(const f of el.querySelectorAll("iframe")){const r=f.getBoundingClientRect();if(r.width<8||r.height<8)continue;try{const d=f.contentDocument;if(d&&d.body&&d.body.innerText.trim()===""&&!d.body.querySelector("img,video,canvas,a"))continue}catch(e){return false}return false}return true};' +
  'const run=()=>{try{document.querySelectorAll("div,span,p,small,label,section,aside").forEach(n=>{if(n.__ad||n.children.length>1)return;const t=(n.textContent||"").trim();if(t.length>24||!LAB.test(t))return;n.__ad=1;let tgt=n,p=n.parentElement;for(let i=0;i<6&&p&&p!==document.body&&p!==document.documentElement;i++){const own=(p.innerText||"").trim();if(own!==t&&own!=="")break;if(!empty(p))break;const r=p.getBoundingClientRect();if(r.height>900)break;tgt=p;p=p.parentElement}if(tgt===n&&!empty(document.body.contains(n)?n.parentElement||n:n))return;tgt.style.setProperty("display","none","important")})}catch(e){}};' +
  'let tm=null;const sched=()=>{clearTimeout(tm);tm=setTimeout(run,700)};new MutationObserver(sched).observe(document.documentElement,{childList:true,subtree:true});run();setTimeout(run,2500)})()';
function hideAds(tab) {
  if (!S().hideAds || !tab.wc || tab.wc.isDestroyed() || !/^https?:/i.test(tab.url || '')) return;
  tab.wc.insertCSS(AD_CSS).catch(() => {});
  tab.wc.executeJavaScriptInIsolatedWorld(1003, [{ code: AD_CODE }]).catch(() => {});
}
/* ---- containers, labels, vault, guard, Microsoft 365 protection ---- */
const vault = new circles.Vault(); const tokens = []; const secrets = new Map(); const guardLog = []; const m365log = []; let guardSeen = 0, tokSeq = 0, logSeq = 0;
const M365C = 'Microsoft 365', GOOGLEC = 'Google';
const labelOf = name => { const c = store.data.containers.find(x => x.name === name); return circles.labelOf(c && c.label); };
/* allow or block a cookie of `host` while `top` is open in this tab */
function cookieVerdict(tab, host, top) {
  if (!isAnon(tab)) return policy.cookieDecision(cookieModeFor(tab), store.data.siteRules, host, top);
  return anon.cookieDecision(tab.cookieOk, store.data.siteRules, host, top);
}
const cookieModeFor = tab => (tab && !sealed(tab.container) && labelOf(tab.container) === 'restricted' && S().cookieMode === 'all') ? 'third-party' : S().cookieMode;
function noteGuard(tab, kind, detail, extra) {
  const now = Date.now(); if (guardLog.some(g => g.tabId === tab.id && g.kind === kind && g.detail === String(detail || '').slice(0, 160) && now - g.t < 5000)) return null;
  const e = Object.assign({ id: ++logSeq, t: now, tabId: tab.id, host: tab.topHost || policy.hostOf(tab.url) || '', container: tab.container, kind, detail: String(detail || '').slice(0, 160), text: circles.GUARD_TEXT[kind] || kind }, extra || {});
  if (CROSS_TAB.has(kind)) {   // what the Containers & guard panel shows for it
    const blockedKind = kind === 'popup' || kind === 'popup-restricted';
    e.status = blockedKind ? 'blocked' : kind === 'popup-trusted' ? 'trusted' : 'contained'; e.risk = circles.CROSS_RISK[kind] || '';
    e.tabTitle = (tab.title && tab.title !== 'New tab' ? tab.title : e.host) || 'A tab'; e.containerName = containerInfo(tab.container).label;
    e.target = extra && extra.url ? policy.hostOf(extra.url) : '';
    e.what = kind === 'popup-trusted' ? 'open ' + (e.target || 'a new tab') + ' in a new tab, without a click' : blockedKind ? (e.target && e.target !== e.host ? 'open ' + e.target + ' in a new tab' : 'open a new tab') + ', without a click' : 'reach other tabs of ' + (e.host || 'its site') + ' in this container';
  }
  guardLog.unshift(e); if (guardLog.length > 100) guardLog.pop(); pushState();
  /* A page that tried to open a tab by itself and was stopped: the tab shakes and says so. Harmless same-site channels (BroadcastChannel, SharedWorker, which sites like Microsoft sign-in use all the time) are only listed in Containers & guard, with no alert. */
  if (e.status === 'blocked' && now - (tab.lastShake || 0) > 3000) {
    tab.lastShake = now;
    toUi('tab-shake', { id: tab.id, gid: e.id, kind, host: e.host, canOpen: !!(extra && extra.canOpen), status: e.status, what: e.what });
  }
  return e;
}
// (window.open is left out: when it is blocked the popup rule reports it, with the address, right after)
const CROSS_TAB = new Set(['popup', 'popup-restricted', 'popup-trusted', 'broadcast', 'sharedworker']);
function noteM365(tab, kind, level, text, detail, open) {
  note('Microsoft 365: ' + kind, tab ? (tab.topHost || policy.hostOf(tab.url)) : '', text);
  const e = { id: ++logSeq, t: Date.now(), tabId: tab ? tab.id : 0, host: tab ? (tab.topHost || policy.hostOf(tab.url)) : '', kind, level, text, detail: detail || {} };
  m365log.unshift(e); if (m365log.length > 80) m365log.pop(); if (tab) tab.m365 = true; pushState();
  if (open && level !== 'info') { toUi('open-panel', 'm365'); }
  return e;
}
const mask = v => String(v).slice(0, 6) + '\u2026 (' + String(v).length + ' characters)';
function addToken(tab, rec, secret) {
  if (secret && secrets.has(secret)) return null;
  rec.id = ++tokSeq; rec.t = Date.now(); rec.tabId = tab ? tab.id : 0; rec.container = tab ? tab.container : ''; rec.masked = secret ? mask(secret) : '';
  tokens.unshift(rec); if (tokens.length > 60) tokens.pop();
  if (secret && secret.length >= 20) { secrets.set(secret, rec.id); if (secrets.size > 200) secrets.delete(secrets.keys().next().value); }
  if (tab) tab.m365 = true; pushState(); return rec;
}
const bodyTextOf = d => { try { return d.uploadData ? Buffer.concat(d.uploadData.filter(p => p && p.bytes).map(p => p.bytes)).subarray(0, 65536).toString('utf8') : ''; } catch (e) { return ''; } };
/* The parts of a page that name an address: inline scripts, forms, links, frames, pictures. Read in a hidden world, at most 4 seconds. It goes through the engine's debugger
   because the ordinary way waits for loading to finish, and here the page may be on its way out. */
async function readHidden(wc, expression) {
  const d = wc.debugger; if (!d.isAttached()) d.attach('1.3');
  const { frameTree } = await d.sendCommand('Page.getFrameTree');
  const { executionContextId } = await d.sendCommand('Page.createIsolatedWorld', { frameId: frameTree.frame.id, worldName: 'silo-why' });
  const r = await d.sendCommand('Runtime.evaluate', { expression, contextId: executionContextId, returnByValue: true });
  return r.result && r.result.value;
}
function pageCode(wc, names, leaving) {
  const src = '(n=>{const out=[];const add=(k,s)=>{const low=String(s).toLowerCase();for(const x of n){const i=low.indexOf(x);if(i>=0){if(out.length<3)out.push({k,text:String(s).slice(Math.max(0,i-300),i+500)});return}}};' +
    'for(const e of document.scripts){if(e.src)add("Script file the page loaded",e.src);else add("Script written in the page",e.textContent||"")}' +
    'for(const [q,k] of [["form","Form on the page"],["meta[http-equiv=refresh i]","Automatic forward"],["a[href]","Link"],["iframe[src]","Frame"],["img[src]","Picture"]])for(const e of [...document.querySelectorAll(q)].slice(0,200))add(k,e.outerHTML.slice(0,4000));return out})(' + JSON.stringify(names.filter(Boolean).map(x => x.toLowerCase())) + ')';
  if (!wc || wc.isDestroyed() || !/^https?:/i.test(wc.getURL() || '')) return Promise.resolve([]);
  /* A page on its way to another address can only be asked directly, without the hidden world: its answer is then its own word. */
  return Promise.race([(leaving ? wc.mainFrame.executeJavaScript(src) : readHidden(wc, src)).then(r => Array.isArray(r) ? r : []), new Promise(r => setTimeout(() => r([]), 4000))]).catch(() => []);
}
const redacted = t => m365.redact(t, [...secrets.keys()]);
/* What tried it, with what, and why. Filled in just after the warning appears. */
function explainLeak(entry, tab, d, where, id) {
  const rec = tokens.find(x => x.id === id) || {}, a = tab && tab.lastAuth && Date.now() - tab.lastAuth.t < 120000 ? tab.lastAuth : null, host = policy.hostOf(d.url);
  const page = tab && !tab.wc.isDestroyed() && /^https?:/i.test(tab.wc.getURL()) ? tab.wc.getURL() : '';
  return Promise.all([pageCode(tab && tab.wc, [host], d.resourceType === 'mainFrame'), a ? a.code : [], tab && tab.askedFrom ? tab.askedFrom : null]).then(([here, atAsk, moved]) => {
    const from = (moved && moved.url) || (a && a.from) || page, code = [...here, ...atAsk, ...((moved && moved.code) || [])];
    const rows = [['Sent to', redacted(d.url).slice(0, 500)], ['Found', where], ['Request', (d.method || 'GET') + ' (' + d.resourceType + ')'], ['Started from', from ? redacted(from).slice(0, 300) : 'not known']];
    if (a) rows.push(['Sign-in was requested for', a.req.where || 'not stated'], ['App ID', a.req.app || 'not stated']);
    entry.detail.why = { how: m365.leakHow(d.resourceType), goal: m365.leakGoal(rec.kind, a && a.req.scopes), rows, code: code.filter((c, i) => code.findIndex(x => x.text === c.text) === i).slice(0, 3).map(c => ({ k: c.k, text: redacted(c.text) })) };
    pushState();
  }).catch(() => {});
}
function leakBlock(tab, d, where, id) {
  const t = tokens.find(x => x.id === id) || {}; const host = policy.hostOf(d.url);
  noteM365(tab, 'blocked-leak', 'high', 'STOPPED: something tried to send your Microsoft 365 ' + (t.title || 'token') + ' to ' + host + ' (' + where + '). Nothing was sent.', { host, where, tokenId: id }, true);
  d.why = Promise.race([explainLeak(m365log[0], tab, d, where, id), new Promise(r => setTimeout(r, 300))]);   // the request is not held long: the read can finish after it is refused
  toUi('toast', 'Blocked an attempt to send your Microsoft 365 sign-in to ' + host + '.'); return true;
}
/* Apps outside Microsoft that you have allowed to sign you in, until Silos is closed. */
const m365Apps = new Map(), m365Asking = new Map(), m365Refused = new Map();   // key -> return address / pending question / when refused
/* The one-time code or token Microsoft returns may go to the app you allowed, and nowhere else. Cookies never. */
function secretsFor(url) {
  let o = ''; try { o = new URL(url).origin; } catch (e) { return secrets; }
  if (![...m365Apps.values()].includes(o)) return secrets;
  return new Map([...secrets].filter(([, id]) => !/^url-/.test((tokens.find(x => x.id === id) || {}).kind || '')));
}
/* Apps you have added to the Microsoft 365 silo: their pages open there, so single sign-on works, and they are not asked about again. */
const ssoApps = () => (Array.isArray(S().ssoApps) ? S().ssoApps : []);
const ssoHost = url => { const h = policy.hostOf(url); return !!h && ssoApps().some(a => (a.hosts || []).includes(h)); };
const ssoKnown = req => ssoApps().find(a => a.key === req.key);
function approve(key, origin) { m365Apps.set(key, origin); }
/* A sign-in asked for from a tab outside the silo. Three ways on: add the app (single sign-on), sign in here without your session, or not at all. */
function askOutside(tab, req, wc) {
  const k = 'out|' + tab.id + '|' + req.key; if (m365Asking.has(k)) return m365Asking.get(k);
  const name = req.origin ? policy.hostOf(req.origin) : req.where || 'an app Silos cannot identify';
  const page = !tab.wc.isDestroyed() && /^https?:/i.test(tab.wc.getURL()) && !m365.isMicrosoftHost(policy.hostOf(tab.wc.getURL())) ? tab.wc.getURL() : '';
  /* where to start the app again inside the silo: where this visit began, if it is the same company's site */
  const reg = u => policy.registrable(policy.hostOf(u)), start = [tab.startUrl, page, req.origin].find(u => u && /^https?:/i.test(u) && !m365.isMicrosoftHost(policy.hostOf(u)) && reg(u) === reg(page || req.origin || u)) || req.origin;
  const bad = [page, req.origin].filter(Boolean).map(assessUrlFull).find(a => a.verdict === 'danger' && !a.trusted) || (tab.threat && tab.threat.verdict === 'danger' && !tab.threat.trusted ? tab.threat : null);
  if (bad) { noteM365(tab, 'app-refused', 'high', 'STOPPED: ' + name + ' looks dangerous and asked for a Microsoft sign-in. Nothing was sent.', { app: req.app }, true); return Promise.resolve(false); }
  if (isAnon(tab)) { tab.ssoHere = true; return Promise.resolve(true); }   // there is no session here to hand out
  const detail = ['Add it only if this is an app you meant to open, such as one your company uses.', req.origin ? 'The sign-in goes back to: ' + req.origin : 'Where the sign-in goes: ' + (req.where || 'not stated'), req.scopes.length ? 'It asks for: ' + req.scopes.join(', ') : '', 'Add to Microsoft 365: the app restarts in your Microsoft 365 silo and can use your single sign-on, now and next time.\nSign in here instead: this tab stays apart from your session, and you type your password.'].filter(Boolean).join('\n\n');
  const p = dialog.showMessageBox(win, { type: 'question', buttons: ['Cancel', 'Add to Microsoft 365', 'Sign in here instead'], defaultId: 0, cancelId: 0, noLink: true, title: 'Single sign-on', message: 'Use your Microsoft 365 single sign-on for ' + name + '?', detail }).then(r => {
    if (r.response === 2) { approve(req.key, req.origin); tab.ssoHere = true; return true; }
    if (r.response !== 1 || !start) return false;
    const hosts = [...new Set([start, page, req.origin].filter(Boolean).map(u => policy.hostOf(u)).filter(h => h && !m365.isMicrosoftHost(h)))];
    S().ssoApps = [...ssoApps().filter(a => a.key !== req.key), { key: req.key, origin: req.origin, hosts }].slice(-200); if (store.save) store.save(); approve(req.key, req.origin);
    noteM365(tab, 'app-added', 'info', 'You added ' + name + ' to your Microsoft 365 silo.', { app: req.app });
    setImmediate(() => { if (!tabs.has(tab.id)) return; createTab({ url: start, container: M365C, force: true, proxied: tab.proxied }); closeTab(tab.id); });
    return false;   // the half-started sign-in is dropped: the app starts again inside the silo, with everything it needs
  }).catch(() => false).finally(() => m365Asking.delete(k));
  m365Asking.set(k, p); return p;
}
function askApp(tab, req) {
  if (m365Apps.has(req.key)) return Promise.resolve(true);
  const known = ssoKnown(req); if (known) { approve(req.key, known.origin); return Promise.resolve(true); }
  if (Date.now() - (m365Refused.get(req.key) || 0) < 15000) return Promise.resolve(false);   // a page that retries does not get to pester
  if (m365Asking.has(req.key)) return m365Asking.get(req.key);
  const from = policy.hostOf(tab.wc.getURL()), name = req.origin ? policy.hostOf(req.origin) : req.where || 'an app Silos cannot identify';
  const detail = [req.where ? 'Microsoft is asked to send the sign-in to: ' + req.where : 'The request does not say where the sign-in goes.', from && !m365.isMicrosoftHost(from) ? 'Asked while you were on: ' + from : '', req.app ? 'App: ' + req.app : '', req.scopes.length ? 'It asks for: ' + req.scopes.join(', ') : '', 'If you did not just choose to sign in there, choose Don\u2019t allow. Nothing has been sent to Microsoft yet.'].filter(Boolean).join('\n\n');
  const p = dialog.showMessageBox(win, { type: 'warning', buttons: ['Don\u2019t allow', 'Allow until I close Silos'], defaultId: 0, cancelId: 0, noLink: true, title: 'Use your Microsoft 365 sign-in?', message: 'Let ' + name + ' sign you in with your Microsoft 365 account?', detail }).then(r => {
    const ok = r.response === 1; if (ok) m365Apps.set(req.key, req.origin); else m365Refused.set(req.key, Date.now());
    noteM365(tab, ok ? 'app-allowed' : 'app-refused', ok ? 'info' : 'warn', (ok ? 'You let ' : 'You did not let ') + name + ' use your Microsoft 365 sign-in.', { app: req.app }); return ok;
  }).catch(() => false).finally(() => m365Asking.delete(req.key));
  m365Asking.set(req.key, p); return p;
}
function m365Request(d, tab, bodyText) {
  const host = policy.hostOf(d.url); if (m365.isMicrosoftHost(host)) return false;
  if (secrets.size) { const id = m365.findLeak(d.url + '\n' + bodyText, secretsFor(d.url)); if (id) return leakBlock(tab, d, 'in the request', id); }
  if (tab && tab.threat && tab.threat.verdict === 'danger' && (tab.threat.claimed || []).some(c => /Microsoft/.test(c)) && (d.method || '').toUpperCase() === 'POST' && bodyText && m365.PASSWORD_FIELD.test(bodyText)) {
    noteM365(tab, 'blocked-password', 'high', 'STOPPED: this page pretends to be a Microsoft sign-in and tried to send what you typed (a password) to ' + host + '. Nothing was sent. Close this tab.', { host }, true); toUi('toast', 'Blocked your Microsoft password from being sent to ' + host + '.'); return true;
  }
  return false;
}
function m365Headers(d, tab, h) {
  const host = policy.hostOf(d.url); const authKey = Object.keys(h).find(k => k.toLowerCase() === 'authorization'); const auth = authKey ? String(h[authKey]) : '';
  if (m365.isMicrosoftHost(host)) {
    if (/^Bearer\s+eyJ/.test(auth) && tab) { const tok = auth.replace(/^Bearer\s+/, ''); if (!secrets.has(tok)) { const j = m365.decodeJwt(tok); if (j && /windows\.net|microsoftonline|microsoft\.com/i.test(String(j.payload.iss || ''))) { const s = m365.summarizeJwt(j); addToken(tab, { kind: s.type, title: s.type === 'id' ? 'ID token' : 'Access token', via: 'sent to ' + host, summary: s, lines: m365.explainJwt(s), jwt: { header: { typ: j.header.typ, alg: j.header.alg }, payload: j.payload }, page: policy.hostOf(tab.url || ''), tokHost: host }, tok); } } }
    return false;
  }
  if (secrets.size) { const id = m365.findLeak(Object.values(h).map(String).join('\n'), secretsFor(d.url)); if (id) return leakBlock(tab, d, 'in the request headers', id); }
  return false;
}
function m365Cookies(d, tab) {
  const host = policy.hostOf(d.url); if (!tab || !m365.isM365Host(host)) return; const hdr = d.responseHeaders || {}; const k = Object.keys(hdr).find(x => x.toLowerCase() === 'set-cookie'); if (!k) return;
  for (const line of hdr[k]) { const c = m365.parseSetCookie(line); if (!c) continue; const info = m365.classifyCookie(c.name); if (!info || !c.value || c.value.length < 8) continue;
    addToken(tab, { kind: 'cookie', title: info.title, name: c.name, power: info.power, via: 'set by ' + host, flags: { httpOnly: c.httpOnly, secure: c.secure, sameSite: c.sameSite, expires: c.expires }, lines: [info.what, info.risk, (c.httpOnly ? 'HttpOnly: page scripts cannot read it. ' : 'NOT HttpOnly: scripts on the page can read it. ') + (c.secure ? 'Secure: only sent over https. ' : 'Not marked Secure. ') + (c.expires ? 'Expires ' + new Date(c.expires).toLocaleString() + '.' : 'Lasts until you close the browser session.')] }, c.value); }
}
function m365Nav(tab, url) {
  if (!/^https?:/i.test(url)) return; const host = policy.hostOf(url);
  /* Only what Microsoft handed out is treated as a Microsoft token: on a Microsoft address, or at the address a Microsoft sign-in request named as its return. Other sites' codes are their own business. */
  const back = tab.lastAuth && Date.now() - tab.lastAuth.t < 600000 ? tab.lastAuth.req.origin : '';
  for (const t of m365.tokenInUrl(url)) { if (secrets.has(t.value)) continue; const ms = m365.isMicrosoftHost(host);
    if (!ms && !(back && new URL(url).origin === back)) continue;
    addToken(tab, { kind: 'url-' + t.kind, title: t.kind === 'code' ? 'Sign-in code in the address' : t.kind === 'access_token' ? 'Access token in the address' : t.kind === 'id_token' ? 'ID token in the address' : 'Token in the address', via: 'returned to ' + host, lines: [t.kind === 'code' ? 'A one-time code an app swaps for tokens. Whoever has it can finish signing in as you.' : 'A token placed in the web address. Addresses end up in history and logs, so this is easy to leak.', ms ? 'It is going to a Microsoft address.' : 'It is being handed to ' + host + ', which is not a Microsoft address. That is normal only if you chose to sign in to that app.'] }, t.value);
    if (!ms) noteM365(tab, 'token-handoff', 'warn', 'A Microsoft sign-in ' + t.kind.replace('_', ' ') + ' was handed to ' + host + '. This is normal if you just signed in to that app, and exactly how a malicious app takes over an account if you did not.', { host }, true); }
  /* OAuth consent phishing: Microsoft, Google, GitHub, Slack and DocuSign consent pages are read for who is asking, what for, and where the result goes. */
  const a = consent.analyze(url, { fromHost: tab.lastWebHost || '' });
  if (a) { if (!tab.authSeen) tab.authSeen = new Set(); const key = a.provider + a.clientId + a.scopes.length + a.redirectHost; if (!tab.authSeen.has(key)) { tab.authSeen.add(key); noteM365(tab, 'authorize', a.risk, a.text, { app: a.appName || a.clientId, provider: a.provider, redirectHost: a.redirectHost, scopes: a.scopes, offline: a.persistent }, a.risk !== 'info'); } }
  else if (host && !m365.isAuthHost(host) && !/(^|\.)accounts\.google\.com$/.test(host)) tab.lastWebHost = host;
  if (m365.deviceCodeUrl(url)) noteM365(tab, 'device-code', 'warn', 'This is the Microsoft "enter a code" page. Attackers send people a code and ask them to type it here; that signs the attacker in as you. Only continue if YOU started a sign-in on a device you control.', {}, true);
}
function m365Protect(tab, url, e) {
  /* Microsoft 365 and Google sign-ins are moved, before the sign-in starts, into a container of their own ("Microsoft 365", "Google"). */
  /* An app's own sign-in request is not moved here (the app would lose its place): the question is asked when it is sent. Apps you added open in the silo from the start. */
  if (isAnon(tab)) return false;   // never handed over to a container that keeps your session
  if (tab.ssoHere && m365.isEntryUrl(url)) return false;
  if (S().protectM365 !== false && m365.appRequest(url)) return false;
  const ms = m365.isEntryUrl(url) || ssoHost(url), goog = !ms && providers.isGoogleEntryUrl(url);
  const dest = ms ? M365C : goog ? GOOGLEC : '';
  if (!dest || tab.container === dest || (ms && !S().protectM365) || (goog && S().protectGoogle === false)) return false;
  if (!store.data.containers.some(c => c.name === dest)) { store.data.containers.push({ name: dest, color: ms ? '#d83b01' : '#1a73e8', label: 'confidential' }); store.save(); }
  if (e) e.preventDefault(); const old = tab; const nt = createTab({ url, container: dest, force: true, proxied: old.proxied });
  if (ms && /^https?:/i.test(old.wc.getURL() || '')) { const u = old.wc.getURL(); nt.askedFrom = pageCode(old.wc, ['login.microsoftonline'], true).then(code => ({ url: u, code })); }
  if (ms) noteM365(nt, 'protected', 'info', 'Microsoft sign-in detected. This tab was moved into the "' + M365C + '" container (label: ' + circles.LABELS[labelOf(M365C)].name + ') before you signed in, so your tokens are kept apart from every other tab.', {});
  else toUi('toast', 'Google sign-in detected. Opened in its own "' + GOOGLEC + '" container, apart from your other tabs.');
  /* The tab you typed the address into has shown nothing yet (a new tab, or one that never reached a web page): close it so no blank tab is left behind. A tab that already shows a site stays, so Back still works. */
  const shownNothing = old.special === 'newtab' || !old.url || !/^https?:/i.test(old.wc.getURL() || '');
  if (shownNothing) setTimeout(() => { if (tabs.has(old.id)) closeTab(old.id); }, 0); return true;
}
/* Per-host rules from the privacy report. Apply to everything a page loads, never to the page you navigate to yourself. */
const NEUTRAL = { image: 'silo-empty://x/e.gif', script: 'silo-empty://x/e.js', stylesheet: 'silo-empty://x/e.css', subFrame: 'silo-empty://x/e.html', xhr: 'silo-empty://x/e.txt', ping: 'silo-empty://x/e.txt', other: 'silo-empty://x/e.txt' };
const EMPTY = { gif: ['image/gif', Buffer.from('R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7', 'base64')], js: ['application/javascript', ';'], css: ['text/css', '/* */'], html: ['text/html', '<body></body>'], txt: ['text/plain', ''] };
/* the name the rule was made for: the host itself or a domain above it */
function ruleHostOf(host) { const r = store.data.hostRules || {}; for (let h = String(host).toLowerCase(); h.includes('.'); h = h.slice(h.indexOf('.') + 1)) if (r[h]) return h; return ''; }
function hostRuleOf(host) { const r = store.data.hostRules; if (!r) return ''; host = String(host).toLowerCase(); for (let h = host; h.includes('.'); h = h.slice(h.indexOf('.') + 1)) if (r[h]) return r[h]; return ''; }
function inspectMeta(d) {
  let u; try { u = new URL(d.url); } catch (e) { return null; }
  const top = d.resourceType === 'mainFrame' ? u.hostname : topHostOf(d.webContentsId, d);
  return { u, host: u.hostname, path: (u.pathname || '/').slice(0, 160), party: policy.registrable(u.hostname) !== policy.registrable(top) ? 'third' : 'first', tracker: policy.hostMatches(u.hostname, policy.TRACKERS), local: policy.isPrivateHost(u.hostname), insecure: u.protocol === 'http:' && !policy.isPrivateHost(u.hostname) };
}
function inspectBlocked(d, reason) {
  if (!insp.on || !byWc.get(d.webContentsId)) return; const x = inspectMeta(d); if (!x) return;
  insp.add({ tabId: byWc.get(d.webContentsId).id, t: Date.now(), method: d.method || 'GET', url: d.url, urlMasked: inspect.maskUrl(d.url), host: x.host, path: x.path, type: d.resourceType, party: x.party, tracker: x.tracker, local: x.local, blocked: true, blockReason: reason, headers: {}, body: { kind: 'none', size: 0, fields: [] }, sent: 0 });
  pendingBody.delete(d.id);
}
function inspectSent(d, h) {
  const tab = byWc.get(d.webContentsId); if (!insp.on || !tab) { pendingBody.delete(d.id); return; } const x = inspectMeta(d); if (!x) return;
  const headers = {}; for (const [k, v] of Object.entries(h)) headers[k.toLowerCase()] = Array.isArray(v) ? v.join(', ') : String(v);
  const pb = pendingBody.get(d.id); pendingBody.delete(d.id);
  insp.add({ reqId: d.id, tabId: tab.id, t: Date.now(), method: d.method || 'GET', url: d.url, urlMasked: inspect.maskUrl(d.url), host: x.host, path: x.path, type: d.resourceType, party: x.party, tracker: x.tracker, local: x.local, insecure: x.insecure, blocked: false, headers, body: pb ? inspect.describeBody(pb.buf, headers['content-type'], pb.size) : { kind: 'none', size: 0, fields: [] }, sent: report.requestBytes(d.url, h, pb ? pb.size : 0) });
}
const SCAN_CODE = '(()=>{try{const vis=[],hid=[];const isHid=e=>{for(let n=e;n&&n.nodeType===1;n=n.parentElement){const cs=getComputedStyle(n);if(cs.display==="none"||cs.visibility==="hidden"||parseFloat(cs.opacity)===0||parseFloat(cs.fontSize)<2)return true;const r=n.getBoundingClientRect();if((r.width<2||r.height<2)&&cs.overflow!=="visible")return true;if(r.right<-200||r.bottom<-200||r.left>innerWidth+5000)return true}return false};' +
  'const w=document.createTreeWalker(document.body||document.documentElement,NodeFilter.SHOW_TEXT);let n,total=0;while((n=w.nextNode())&&total<250000){const t=n.nodeValue;if(!t||!t.trim())continue;const p=n.parentElement;if(p&&/^(SCRIPT|STYLE|NOSCRIPT)$/.test(p.tagName))continue;total+=t.length;(p&&isHid(p)?hid:vis).push(t)}' +
  'document.querySelectorAll("[alt],[title],[aria-label],[placeholder]").forEach(e=>{const t=[e.alt,e.title,e.getAttribute("aria-label")].filter(Boolean).join(" ");if(t)hid.push(t)});document.querySelectorAll("meta[name=description],meta[property=\\"og:description\\"]").forEach(e=>hid.push(e.content||""));' +
  'const cw=document.createTreeWalker(document,NodeFilter.SHOW_COMMENT);let c;while((c=cw.nextNode()))hid.push(c.nodeValue);' +
  'return {visible:vis.join("\\n").slice(0,200000),hidden:hid.join("\\n").slice(0,100000)}}catch(e){return null}})()';
function inspectScan(tab) {
  if (!insp.on || !tab.wc || tab.wc.isDestroyed()) return;
  tab.wc.executeJavaScriptInIsolatedWorld(1001, [{ code: SCAN_CODE }]).then(r => { if (r && insp.on) { const a = insp.scanPage(tab.id, tab.wc.getURL(), r); if (a) { pushState(); if (a.level === 'high') toUi('toast', 'Warning: this page contains hidden instructions or a fake "run this command" prompt. Open the inspector.'); } } }).catch(() => {});
}
/* A click or Enter in a page: remember it, and (in an isolated world the page cannot see) note what kind of control it was. Never reads typed values. */
function inspectAction(tab, pos) {
  if (!insp.on) return; const c = insp.click(tab.id, { tag: 'page', text: pos ? 'Click on the page' : 'Pressed Enter' }); c.url = tab.url;
  const code = '(()=>{try{' + (pos ? 'const el0=document.elementFromPoint(' + (pos.x | 0) + ',' + (pos.y | 0) + ');' : 'const el0=document.activeElement;') +
    'if(!el0)return null;const el=el0.closest&&el0.closest("a,button,input,select,textarea,[role=button],label")||el0;const tag=el.tagName.toLowerCase();const type=(el.type||"").toLowerCase();' +
    'let text="";if(tag==="input"){text=(type==="submit"||type==="button")?(el.value||""):(el.placeholder||el.name||el.getAttribute("aria-label")||"")}else if(tag==="textarea"||tag==="select"){text=el.name||el.getAttribute("aria-label")||""}else{text=(el.innerText||el.getAttribute("aria-label")||el.title||el.alt||"")}' +
    'return {tag,type,text:String(text).replace(/\s+/g," ").trim().slice(0,70),href:el.href&&String(el.href).slice(0,300)||"",form:el.form?(el.form.action||"").slice(0,300):""}}catch(e){return null}})()';
  tab.wc.executeJavaScriptInIsolatedWorld(1001, [{ code }]).then(r => { if (r) Object.assign(c.what, r); }).catch(() => {});
  setTimeout(() => inspectScan(tab), 1500);
}

function recordTraffic(d, extra) {
  const tab = byWc.get(d.webContentsId); if (!tab || !tab.traffic) return;
  let u; try { u = new URL(d.url); } catch (e) { return; }
  const top = d.resourceType === 'mainFrame' ? u.hostname : topHostOf(d.webContentsId, d);
  const ev = Object.assign({ host: u.hostname, thirdParty: policy.registrable(u.hostname) !== policy.registrable(top), tracker: policy.hostMatches(u.hostname, policy.TRACKERS), local: policy.isPrivateHost(u.hostname), type: d.resourceType, insecure: u.protocol === 'http:' && !policy.isPrivateHost(u.hostname) }, extra);
  if (isAnon(tab)) tab.anonHosts.add(u.hostname.toLowerCase());
  tab.traffic.record(ev); if (hist && S().keepHistory && !isAnon(tab)) hist.record(ev);
}

/* A host name that looks public can still point at your own machine or network (DNS rebinding, or an attacker's name that resolves to 127.0.0.1).
   Resolve it with the browser's own resolver (so the connection that follows reuses the same answer) and report whether any address is private. */
const rebindCache = new Map();
async function resolvesToPrivate(ses, host) {
  const hit = rebindCache.get(host); if (hit && hit.exp > Date.now()) return hit.priv;
  let priv = false;
  try { const r = await ses.resolveHost(host); priv = (r.endpoints || []).some(e => policy.isPrivateHost(e.address)); } catch (e) { priv = false; /* cannot resolve: the load fails on its own */ }
  if (rebindCache.size > 500) rebindCache.clear();
  rebindCache.set(host, { priv, exp: Date.now() + 30e3 });
  return priv;
}

/* ---------- performance monitor ----------
   Always on (cheap): how long the request checks take and how late the main loop runs. While the Performance panel is open
   (or Record is on) it also samples the active tab once a second: video frames, stalls, a latency test to the site you are on,
   CPU, memory and graphics-card status. perfLib.diagnose() turns the numbers into plain sentences. Nothing is stored on disk or sent anywhere. */
const perfLib = require('./src/perf');
const perfOs = require('os');
const perfHook = { req: new perfLib.Ring(30000), hdr: new perfLib.Ring(30000), snd: new perfLib.Ring(30000), lag: new perfLib.Ring(30000) };
const perfWrap = (kind, cb) => { const t0 = performance.now(); let done = false; return r => { if (!done) { done = true; try { perfHook[kind].add(performance.now() - t0); } catch (e) { /* never matters */ } } cb(r); }; };
{ let last = performance.now(); setInterval(() => { const n = performance.now(); perfHook.lag.add(Math.max(0, n - last - 250)); last = n; }, 250).unref(); }
const perfS = { adv: 0, stallWarm: false, stallAhead: 0, lastAsk: 0, record: false, timer: null, tick: 0, tabId: null, url: '', samples: [], probes: [], stalls: [], log: [], cur: null, cpuPrev: null, stallRun: 0, stallKind: '', lastLog: {}, top: [], sys: { cpu: 0, memFreePct: null, battery: false, gpuDecode: '', gpuComp: '' }, chunk: { med: 0, max: 0 }, conn: { et: '', rtt: 0, dl: 0 } };
const perfLog = (key, text) => { const now = Date.now(); if (perfS.lastLog[key] && now - perfS.lastLog[key] < 8000) return; perfS.lastLog[key] = now; const d = new Date(now); perfS.log.push({ time: [d.getHours(), d.getMinutes(), d.getSeconds()].map(x => String(x).padStart(2, '0')).join(':'), text }); if (perfS.log.length > 60) perfS.log.shift(); };
function perfCpu() { const c = perfOs.cpus(); let idle = 0, tot = 0; for (const x of c) { for (const k in x.times) tot += x.times[k]; idle += x.times.idle; } const p = perfS.cpuPrev; perfS.cpuPrev = { idle, tot }; if (!p || tot === p.tot) return perfS.sys.cpu; return Math.max(0, Math.min(100, 100 * (1 - (idle - p.idle) / (tot - p.tot)))); }
async function perfProbe(t) {
  let u; try { u = new URL(t.url); } catch (e) { return; }
  if (!/^https?:$/.test(u.protocol) || policy.isPrivateHost(u.hostname)) return;
  const t0 = performance.now(), rec = { ts: Date.now(), ok: false, ms: 0 };
  try { const r = await t.ses.fetch(u.origin + '/', { method: 'HEAD', credentials: 'omit', cache: 'no-store', redirect: 'manual', signal: AbortSignal.timeout(4000) }); rec.ok = r.status > 0; } catch (e) { rec.ok = false; }
  rec.ms = performance.now() - t0; perfS.probes.push(rec); if (perfS.probes.length > 40) perfS.probes.shift();
  if (!rec.ok) perfLog('probefail', 'The connection test to ' + u.hostname + ' failed or timed out');
  else if (rec.ms > 600) perfLog('probeslow', 'The connection to ' + u.hostname + ' took ' + Math.round(rec.ms) + ' ms to answer');
}
async function perfTick() {
  const now = Date.now(); const t = tabs.get(activeId);
  perfS.sys.cpu = perfCpu();
  try { const m = process.getSystemMemoryInfo(); perfS.sys.memFreePct = m.total ? m.free / m.total * 100 : null; } catch (e) { /* n/a */ }
  try { perfS.sys.battery = require('electron').powerMonitor.isOnBatteryPower(); } catch (e) { /* n/a */ }
  try { const g = app.getGPUFeatureStatus(); perfS.sys.gpuDecode = String(g.video_decode || ''); perfS.sys.gpuComp = String(g.gpu_compositing || ''); } catch (e) { /* n/a */ }
  try {
    const pidTab = new Map(); tabs.forEach(x => { try { pidTab.set(x.wc.getOSProcessId(), x); } catch (e) { /* gone */ } });
    perfS.top = app.getAppMetrics().map(m => { const x = pidTab.get(m.pid); return { label: x ? (policy.hostOf(x.url) || x.title || 'a tab') : m.type === 'GPU' ? 'the graphics process' : m.type === 'Browser' ? 'Silos (main)' : m.type === 'Tab' ? 'a page or frame' : m.type, cpu: m.cpu ? m.cpu.percentCPUUsage : 0, mb: m.memory ? Math.round(m.memory.workingSetSize / 1024) : 0, own: !!x && x === t };
    }).sort((a, b) => b.cpu - a.cpu).slice(0, 6);
  } catch (e) { perfS.top = []; }
  if (!t || t.special || !/^https?:/i.test(t.url || '')) { perfS.cur = null; perfS.samples = []; return; }
  if (perfS.tabId !== t.id || perfS.url.split('#')[0] !== t.url.split('#')[0]) { perfS.tabId = t.id; perfS.url = t.url; perfS.samples = []; perfS.probes = []; perfS.stalls = []; perfS.stallRun = 0; perfS.adv = 0; }
  let page = null;
  try { page = perfLib.cleanPage(await Promise.race([t.wc.executeJavaScript(perfLib.PAGE_EXPR, false), new Promise(r => setTimeout(() => r(null), 900))])); } catch (e) { page = null; }
  if (page) {
    perfS.conn = page.c; const rs = page.r.slice().sort((a, b) => a - b); perfS.chunk = { med: rs.length ? rs[Math.floor(rs.length / 2)] : 0, max: rs.length ? rs[rs.length - 1] : 0 };
    const vs = page.v.filter(v => v.w > 0 || v.rs > 0); const main = vs.slice().sort((a, b) => (b.vis - a.vis) || (b.w * b.h - a.w * a.h))[0] || null;
    const prev = perfS.samples.length ? perfS.samples[perfS.samples.length - 1] : null;
    const st = perfLib.stepVideo(prev && prev.v, main, prev ? (now - prev.ts) / 1000 : 1);
    /* The first seconds of a video, and the seconds after a jump, always load and drop a few frames: they are not counted. A video is "warm" after 6 seconds of playing normally. */
    if (!main || !st.playing || st.seek || (prev && prev.v && main.t < prev.v.t - 1)) perfS.adv = 0;
    else if (prev && prev.v && !st.stalled && main.t > prev.v.t) perfS.adv++;
    const warm = perfS.adv >= 6;
    if (st.stalled) { if (!perfS.stallRun) { perfS.stallWarm = warm; perfS.stallAhead = main.ahead; } perfS.stallRun++; perfS.stallKind = st.kind; perfS.stallAhead = Math.min(perfS.stallAhead, main.ahead); }
    else { if (perfS.stallRun >= 1 && st.playing && perfS.stallWarm) { perfS.stalls.push({ ts: now, kind: perfS.stallKind, ahead: perfS.stallAhead }); perfLog('stall' + now, 'The video stopped for about ' + perfS.stallRun + ' s (' + (perfS.stallKind === 'data' ? 'waiting for data' : 'had data but did not play it') + ', buffer was ' + perfS.stallAhead.toFixed(1) + ' s)'); } perfS.stallRun = 0; }
    perfS.samples.push({ ts: now, v: main, hid: page.hid, warm }); if (perfS.samples.length > 40) perfS.samples.shift();
    if (main && prev && prev.v) { const dt = main.total - prev.v.total, dd = main.dropped - prev.v.dropped; if (dt >= 15 && dd / dt >= 0.1) { if (now - (perfS.fsAt || 0) < 4000) perfLog('dropfs', 'Dropped ' + dd + ' of ' + dt + ' frames while the page changed size, such as full screen on or off (a short hitch is normal)'); else perfLog('drop', 'Dropped ' + dd + ' of ' + dt + ' frames in the last second'); } }
    perfS.cur = { present: !!main, main, hid: page.hid };
  } else perfS.cur = null;
  perfS.stalls = perfS.stalls.filter(s => now - s.ts < 60000);
  const lg = perfHook.lag.stats(now); if (lg.max >= 300) perfLog('lag', 'Silos was busy and unresponsive for ' + Math.round(lg.max) + ' ms');
  const rq = perfHook.req.stats(now); if (rq.max >= 800) perfLog('req', 'Checking a page request took ' + Math.round(rq.max) + ' ms');
  perfS.tick++; if (perfS.tick % 4 === 1) perfProbe(t);
}
function perfEnsure() { if (perfS.timer) return; perfS.timer = setInterval(() => { if (Date.now() - perfS.lastAsk > 6000 && !perfS.record) { clearInterval(perfS.timer); perfS.timer = null; return; } perfTick().catch(() => {}); }, 1000); perfTick().catch(() => {}); }
function perfBundle() {
  const now = Date.now(); const t = tabs.get(activeId); const cur = perfS.cur, main = cur && cur.main;
  let video = null;
  if (main) {
    const old = perfS.samples.find(s => s.v && s.warm && now - s.ts <= 12000), first = old && old.v;
    const dT = first ? main.total - first.total : 0, dD = first ? main.dropped - first.dropped : 0;
    video = { present: true, playing: !main.paused && !main.ended && main.rs > 0, w: main.w, h: main.h, ahead: main.ahead, rs: main.rs, hidden: !!cur.hid,
      dropPct: dT >= 20 ? Math.max(0, perfLib.pct(dD, dT)) : 0, stallsData: perfS.stalls.filter(s => s.kind === 'data').length + (perfS.stallRun && perfS.stallWarm && perfS.stallKind === 'data' ? 1 : 0), stallsRender: perfS.stalls.filter(s => s.kind === 'render').length + (perfS.stallRun && perfS.stallWarm && perfS.stallKind === 'render' ? 1 : 0), stallAhead: Math.min(...perfS.stalls.filter(s => s.kind === 'data').map(s => s.ahead), perfS.stallRun && perfS.stallWarm && perfS.stallKind === 'data' ? perfS.stallAhead : Infinity), warm: perfS.adv >= 6 };
  }
  const ok = perfS.probes.filter(p => now - p.ts < 60000), good = ok.filter(p => p.ok).map(p => p.ms);
  const avg = good.length ? good.reduce((a, b) => a + b, 0) / good.length : 0, sd = good.length > 1 ? Math.sqrt(good.reduce((s, x) => s + (x - avg) ** 2, 0) / good.length) : 0;
  const net = { host: t ? policy.hostOf(t.url) : '', probeN: ok.length, probeFail: ok.length - good.length, avg, max: good.length ? Math.max(...good) : 0, min: good.length ? Math.min(...good) : 0, jitter: sd, et: perfS.conn.et, rtt: perfS.conn.rtt, dl: perfS.conn.dl, chunkMed: perfS.chunk.med, chunkMax: perfS.chunk.max };
  const rq = perfHook.req.stats(now), lg = perfHook.lag.stats(now), hd = perfHook.hdr.stats(now), sn = perfHook.snd.stats(now);
  const silos = { lagAvg: lg.avg, lagMax: lg.max, reqAvg: rq.avg, reqP95: rq.p95, reqMax: rq.max, reqN: rq.n, reqPerSec: rq.n / 30, hdrP95: hd.p95, sndP95: sn.p95 };
  const pc = Object.assign({}, perfS.sys, { top: perfS.top });
  return { host: t ? policy.hostOf(t.url) : '', video, net, silos, pc, proxy: !!proxyRule() && (S().proxy.scope === 'all' || !!(t && t.proxied)), quicOff: !quicOn };
}
handle('perf:get', () => { perfS.lastAsk = Date.now(); perfEnsure(); const b = perfBundle(); const d = perfLib.diagnose(b); return { running: !!perfS.timer, record: perfS.record, bundle: b, status: d.status, findings: d.findings, log: perfS.log.slice(-40), cores: perfOs.cpus().length }; });
handle('perf:rec', on => { perfS.record = !!on; if (perfS.record) perfEnsure(); return perfS.record; });
handle('app:restart', () => { app.relaunch(); app.exit(0); });   // used after a setting that only applies at start-up (QUIC)
handle('perf:clear', () => { perfS.log = []; perfS.lastLog = {}; perfS.stalls = []; return true; });
handle('perf:report', () => { const b = perfBundle(); clipboard.writeText(perfLib.reportText(b, perfLib.diagnose(b), perfS.log)); return true; });   // copied for you to paste into a message

/* Theme: light, dark or follow the PC. nativeTheme drives prefers-color-scheme for the toolbar, the internal pages and websites alike. */
const THEME_COMFORT = ['off', 'soft', 'night'];
/* Eye comfort: a warm, slightly dimmer wash over every web page (a fixed layer multiplied over the page, so layout and fixed elements are untouched), and warm low-contrast colors for the browser itself. It cuts the blue light and the glare of pure white. */
const COMFORT_CSS = { soft: 'html::after{content:"";position:fixed;inset:0;pointer-events:none;z-index:2147483647;background:rgb(255,238,208);mix-blend-mode:multiply;opacity:.5}', night: 'html::after{content:"";position:fixed;inset:0;pointer-events:none;z-index:2147483647;background:rgb(255,212,156);mix-blend-mode:multiply;opacity:.66}' };
/* Mixing the whole page again for every video frame is too much for many graphics chips (dropped frames on a 4K screen). While something plays, a light see-through tint is used instead. */
const COMFORT_PLAY = { soft: 'html::after{content:"";position:fixed;inset:0;pointer-events:none;z-index:2147483647;background:rgba(255,166,0,.09)}', night: 'html::after{content:"";position:fixed;inset:0;pointer-events:none;z-index:2147483647;background:rgba(200,90,0,.16)}' };
const applyComfort = o => (o.comfortQ = (o.comfortQ || Promise.resolve()).then(() => comfortNow(o)).catch(() => { /* not a page */ }));   // one at a time, so no tint is left behind
async function comfortNow(wcOwner) {
  const wc = wcOwner.wc || wcOwner; if (!wc || wc.isDestroyed() || wcOwner.special) return;
  const old = wcOwner.comfortKey, css = (wcOwner.playing > 0 ? COMFORT_PLAY : COMFORT_CSS)[(S().theme || {}).comfort]; wcOwner.comfortKey = null;
  if (css) { try { wcOwner.comfortKey = await wc.insertCSS(css); } catch (e) { /* not a page */ } }
  if (old) { try { await wc.removeInsertedCSS(old); } catch (e) { /* the page changed */ } }
}
function comfortMedia(o) {
  const on = () => ['soft', 'night'].includes((S().theme || {}).comfort); o.playing = 0;
  o.wc.on('media-started-playing', () => { if (++o.playing === 1 && on()) applyComfort(o); });
  o.wc.on('media-paused', () => { o.playing = Math.max(0, o.playing - 1); if (!o.playing) setTimeout(() => { if (!o.playing && on()) applyComfort(o); }, 1500); });
}
const THEME_MODES = ['system', 'light', 'dark'], THEME_ACCENTS = [['lagoon', 'Lagoon'], ['cobalt', 'Cobalt'], ['orchid', 'Orchid'], ['clementine', 'Clementine'], ['pistachio', 'Pistachio'], ['raspberry', 'Raspberry'], ['eucalyptus', 'Eucalyptus'], ['slate', 'Slate'], ['midnight', 'Midnight'], ['garnet', 'Garnet'], ['frost', 'Frost'], ['lemon', 'Lemon'], ['brightblue', 'Bright blue'], ['vividgreen', 'Vivid green'], ['original', 'Original']];
function applyTheme() { const th = S().theme || {}; nativeTheme.themeSource = THEME_MODES.includes(th.mode) ? th.mode : 'system'; paintPages(); }
/* The page area is white or dark to match the chosen mode (before a page paints and wherever it sets no color of its own). */
function paintPages() { const bg = nativeTheme.shouldUseDarkColors ? '#14181f' : '#ffffff'; try { if (win && !win.isDestroyed()) win.setBackgroundColor(bg); if (typeof tabs !== 'undefined') tabs.forEach(t => { try { t.view.setBackgroundColor(bg); } catch (e) { /* ignore */ } }); } catch (e) { /* ignore */ } }
nativeTheme.on('updated', () => paintPages());
const EDGE = () => (((S().theme || {}).accent === 'original') ? 0 : 3);   // colored frame around the page
/* One place that validates and stores a theme change; the settings panel and the View menu both use it. */
function setTheme(p) {
  const s = S(); s.theme = Object.assign({ mode: 'system', accent: 'lagoon' }, s.theme);
  if (THEME_MODES.includes(p.mode)) s.theme.mode = p.mode;
  if (THEME_ACCENTS.some(a => a[0] === p.accent)) s.theme.accent = p.accent;
  if (THEME_COMFORT.includes(p.comfort)) { s.theme.comfort = p.comfort; for (const t of tabs.values()) applyComfort(t); }
  applyTheme(); layout(); store.save(); pushState();
}

/* DRM edition only: protected video needs the media-key permissions, granted per site and off by default. */
const DRM_PERMS = new Set(['mediaKeySystem', 'protected-media-identifier']);
const drmAllowedFor = host => DRM && !!host && ((store.data.drmSites || []).includes(policy.registrable(host)));
function widevineInfo() {
  try { const st = require('electron').components.status(); const c = Object.values(st).find(x => /widevine/i.test(x.title || '')); return c ? { status: c.status, version: c.version || '' } : { status: 'not installed yet', version: '' }; } catch (e) { return { status: 'unavailable', version: '' }; }
}

/* ---- Anonymous tabs: built as if the page had already been taken over (src/anon.js) ---- */
const anonLocalOk = h => TEST && !!process.env.SILO_ANON_LOCAL && new RegExp(process.env.SILO_ANON_LOCAL).test(h);   // tests only
const anonNear = h => anon.isNear(h) && !anonLocalOk(h);
function anonStopped(t, host) {
  if (!t) return; t.blocked.requests++; if (t.nearTold) return; t.nearTold = true;
  toUi('toast', 'Stopped this Anonymous tab from reaching ' + host + ', which is on this computer or your own network.');
}
/* Lock the page before the first web address opens. If any part of this fails, the tab opens nothing. */
function armAnon(tab) {
  const wc = tab.wc, d = wc.debugger, ua = anon.userAgent(tab.ses.getUserAgent());
  const lock = async (sid, type) => {
    const send = (m, a) => d.sendCommand(m, a || {}, sid || undefined);
    await send('Emulation.setUserAgentOverride', ua); await send('Emulation.setHardwareConcurrencyOverride', { hardwareConcurrency: anon.LOOK.cores });
    if (type === 'page' || type === 'iframe') {
      await send('Emulation.setTimezoneOverride', { timezoneId: anon.LOOK.zone }).catch(e => { if (!/already/i.test(e.message)) throw e; });   // set for the whole process by another frame
      await send('Page.enable'); await send('Page.addScriptToEvaluateOnNewDocument', { source: anon.LOCK });
      await send('Page.setInterceptFileChooserDialog', { enabled: true, cancel: true });
    } else { const r = await send('Runtime.evaluate', { expression: anon.LOCK }); if (r.exceptionDetails) throw new Error('not locked'); }
    await send('Target.setAutoAttach', { autoAttach: true, waitForDebuggerOnStart: true, flatten: true });   // frames and background scripts wait until they are locked too
  };
  return (async () => {
    await Promise.race([wc.loadURL('about:blank').catch(() => {}), new Promise(r => setTimeout(r, 3000))]);
    if (!d.isAttached()) d.attach('1.3');
    wireSockets(tab); tab.autoAtt = true;
    d.on('message', (e, m, p) => {
      if (m === 'Page.fileChooserOpened') return toUi('toast', 'An Anonymous tab cannot read files from this computer. Open the page in another tab to send a file.');
      if (m !== 'Target.attachedToTarget') return;
      lock(p.sessionId, p.targetInfo.type).then(() => d.sendCommand('Runtime.runIfWaitingForDebugger', {}, p.sessionId)).catch(() => {});   // not locked: it is never started
    });
    d.on('detach', () => { tab.armed = false; if (!wc.isDestroyed() && tabs.has(tab.id)) { wc.stop(); setImmediate(() => { if (!wc.isDestroyed() && tabs.has(tab.id)) { tab.arming = null; openUrl(tab, 'silo://newtab'); } }); } });
    await lock('', 'page'); tab.armed = true;
    wc.once('did-finish-load', () => { try { wc.navigationHistory.clear(); } catch (e) { /* nothing to clear */ } });
  })();
}

function configure(ses, locked) {
  if (locked) ses.setUserAgent(anon.userAgent(cleanUA(ses.getUserAgent())).userAgent, anon.LOOK.lang);
  /* A PDF you chose with "Open PDF file" is served to its own tab under a one-time address; no web page can ask for it (silo-pdf is not a web scheme) and nothing else on disk is reachable. */
  if (!locked) try { ses.protocol.handle('silo-pdf', req => { if (/^https?:/i.test(req.referrer || '')) return new Response('Not found', { status: 404 });   /* a web page may not embed a local PDF, even if it somehow learned the address */
    const tok = (new URL(req.url).pathname.split('/')[1] || ''); const f = pdfDocs.get(tok); if (!f) return new Response('Not found', { status: 404 }); try { return new Response(fs.readFileSync(f), { headers: { 'content-type': 'application/pdf', 'content-disposition': 'inline' } }); } catch (e) { return new Response('Could not read the file', { status: 500 }); } }); } catch (e) { /* already handled */ }
  try { ses.protocol.handle('silo-empty', req => { const ext = (new URL(req.url).pathname.split('.').pop()) || 'txt'; const e = EMPTY[ext] || EMPTY.txt; return new Response(e[1], { headers: { 'content-type': e[0], 'access-control-allow-origin': '*' } }); }); } catch (e) { /* already set */ }
  const key = ses.storagePath || ses; if (configured.has(key)) return; configured.add(key);
  ses.setCertificateVerifyProc((req, cb) => { try { recordCert(req); } catch (e) { /* never block on bookkeeping */ } cb(-3); });
  cleanUserAgent(ses);
  ses.setPermissionRequestHandler((wc, perm, cb) => { const t = byWc.get(wc.id); if (DRM && DRM_PERMS.has(perm) && t && !isAnon(t) && drmAllowedFor(t.topHost)) return cb(true); if (t) t.denied.add(perm); cb(perm === 'fullscreen' || (!locked && perm === 'clipboard-sanitized-write')); });
  ses.setPermissionCheckHandler((wc, perm) => { if (DRM && DRM_PERMS.has(perm)) { const t = wc && byWc.get(wc.id); return !!(t && !isAnon(t) && drmAllowedFor(t.topHost)); } return perm === 'fullscreen' || (!locked && perm === 'clipboard-sanitized-write'); });
  if (ses.setDevicePermissionHandler) ses.setDevicePermissionHandler(() => false);
  ses.setSpellCheckerEnabled && ses.setSpellCheckerEnabled(true);

  ses.webRequest.onBeforeRequest((d, cb0) => {
    let cb = perfWrap('req', cb0);
    let u; try { u = new URL(d.url); } catch (e) { return cb({}); }
    const tab = byWc.get(d.webContentsId), own = liveOpen(d, ses) || tab;   // own: also set for a page's background worker and pop-out windows, which have no tab of their own
    if (own && own.probe) probeRequest(own, d);
    if (d.uploadData && d.uploadData.length) { pendingUpload.set(d.id, report.uploadSize(d.uploadData)); if (insp.on) { const bufs = d.uploadData.filter(p => p && p.bytes).map(p => p.bytes); const size = report.uploadSize(d.uploadData) || bufs.reduce((s, b) => s + b.length, 0) || 1; pendingBody.set(d.id, { size, buf: bufs.length ? Buffer.concat(bufs).subarray(0, 65536) : null }); } }
    const decide = held => {
    if (u.protocol === 'file:') return cb({ cancel: true });
    if (locked && (!/^(https?|wss?|data|blob|silo-empty|chrome-extension|devtools):$/.test(u.protocol) || (/^(https?|wss?):$/.test(u.protocol) && anonNear(u.hostname)))) { anonStopped(anonSes.get(ses), u.hostname); return cb({ cancel: true }); }
    if (!/^(https?|wss?):$/.test(u.protocol)) return cb({});
    if (tab && (secrets.size || (tab.threat && tab.threat.verdict === 'danger')) && m365Request(d, tab, bodyTextOf(d))) return void Promise.resolve(d.why).then(() => cb({ cancel: true }));   // the page stays as it is until it has been read
    /* a password is being typed on a page that is still being checked, or a risky page is sending one: hold everything until that is settled */
    if (own && !own.probe && !held) {
      const gate = own.pwGate || ((d.method || 'GET') !== 'GET' && pageRisky(own) && own.pwOk !== policy.hostOf(own.url || '') && m365.PASSWORD_FIELD.test(bodyTextOf(d)) ? passwordGate(own) : null);
      if (gate) { cb = cb0; gate.then(ok => ok ? decide(true) : cb0({ cancel: true })); return; }
    }
    /* Your Microsoft session is about to sign you in to something outside Microsoft: you decide first. Only containers keep a session; Isolated tabs have none. */
    if (!d.appAsked && S().protectM365 !== false && (d.resourceType === 'mainFrame' || d.resourceType === 'subFrame') && m365.isAuthHost(u.hostname)) {
      const t = own || ownerTab(d, ses), req = t && !t.probe ? m365.appRequest(d.url, bodyTextOf(d)) : null;
      if (req && t.container !== M365C && !t.ssoHere && d.resourceType === 'mainFrame') { t.lastAuth = { req, t: Date.now(), from: '', code: Promise.resolve([]) }; cb = cb0; askOutside(t, req).then(ok => { if (!ok) return cb0({ cancel: true }); d.appAsked = true; decide(held); }); return; }
      if (req && !sealed(t.container)) {
        const from = t.wc.getURL(); t.lastAuth = { req, t: Date.now(), from: /^https?:/i.test(from) && !m365.isMicrosoftHost(policy.hostOf(from)) ? from : '', code: pageCode(t.wc, [req.origin && policy.hostOf(req.origin), 'login.microsoftonline'], d.resourceType === 'mainFrame') };
        if (!m365Apps.has(req.key)) { cb = cb0; t.lastAuth.code.then(() => askApp(t, req)).then(ok => { if (!ok) return cb0({ cancel: true }); d.appAsked = true; decide(held); }); return; }
      }
    }
    /* A page from the internet may not reach into your computer or local network. */
    const topOf = tab ? topHostOf(d.webContentsId, d) : own ? own.topHost : '';
    if (own && d.resourceType !== 'mainFrame' && policy.isPrivateHost(u.hostname) && topOf && !policy.isPrivateHost(topOf)) { own.blocked.requests++; recordTraffic(d, { blocked: true }); inspectBlocked(d, 'internet pages may not reach your own network'); return cb({ cancel: true }); }
    const proceed = () => {
    if (locked && !d.nearOk && !anonLocalOk(u.hostname) && !proxiedFor(anonSes.get(ses)) && !require('net').isIP(u.hostname.replace(/^\[|\]$/g, ''))) {   // a public name can still point at your own network
      resolvesToPrivate(ses, u.hostname).then(priv => { if (priv) { anonStopped(anonSes.get(ses), u.hostname); return cb({ cancel: true }); } d.nearOk = true; proceed(); }); return;
    }
    if (!d.netOk) {
      const block = () => { if (own) own.blocked.requests++; recordTraffic(d, { blocked: true }); inspectBlocked(d, 'the server is on a list of criminal networks'); if (!netTold.has(u.hostname)) { netTold.add(u.hostname); note('Blocked a connection', u.hostname, 'server is in a network run by criminals'); toUi('toast', 'Blocked ' + u.hostname + ': its server is in a network Spamhaus lists as run by criminals.'); } cb({ cancel: true }); };
      const bad = badNetwork(ses, u.hostname, proxiedFor(own));
      if (bad === true) return void block();
      if (bad && !NO_WAIT.has(d.resourceType)) { cb = cb0; bad.then(b => { if (b) return block(); d.netOk = true; proceed(); }); return; }
    }
    if (S().httpsOnly && !(tab && tab.httpOk.has(u.hostname))) {
      const up = policy.upgradeUrl(d.url);
      if (up) { if (tab && d.resourceType === 'mainFrame') tab.upgradedFrom = d.url; return cb({ redirectURL: up }); }
    }
    const hr = d.resourceType !== 'mainFrame' ? hostRuleOf(u.hostname) : '';
    if (hr === 'block') { if (tab) tab.blocked.requests++; recordTraffic(d, { blocked: true }); inspectBlocked(d, 'host you blocked'); return cb({ cancel: true }); }
    if (hr === 'redirect') { if (tab) tab.blocked.requests++; recordTraffic(d, { blocked: true }); inspectBlocked(d, 'host you redirected to an empty reply'); const nu = NEUTRAL[d.resourceType]; return nu ? cb({ redirectURL: nu }) : cb({ cancel: true }); }
    const blockedByUser = policy.hostMatches(u.hostname, store.data.blockedSites);
    const tracker = (S().blockTrackers || anonSes.has(ses)) && d.resourceType !== 'mainFrame' && policy.hostMatches(u.hostname, policy.TRACKERS);
    if (blockedByUser || tracker) { if (tab) tab.blocked.requests++; recordTraffic(d, { blocked: true }); inspectBlocked(d, blockedByUser ? 'site you blocked' : 'known tracker'); return cb({ cancel: true }); }
    cb({});
    };
    if (own && topOf && d.resourceType !== 'mainFrame' && !require('net').isIP(u.hostname.replace(/^\[|\]$/g, '')) && !policy.isPrivateHost(topOf)) {
      resolvesToPrivate(ses, u.hostname).then(priv => {
        if (priv) { own.blocked.requests++; recordTraffic(d, { blocked: true }); inspectBlocked(d, 'internet pages may not reach your own network (this name points inside it)'); return cb({ cancel: true }); }
        proceed();
      });
      return;
    }
    const again = tab && d.resourceType === 'mainFrame' && (d.method || 'GET') === 'GET' && !tab.probe ? clickRecheck(tab, d.url) : null;
    if (again) { cb = cb0; again.then(ok => { if (ok) return proceed(); tab.linkStop = d.url; cb0({ cancel: true }); }); return; }
    proceed();
    };
    decide(false);
  });
  ses.webRequest.onBeforeSendHeaders((d, cb0) => {
    const cb = perfWrap('snd', cb0);
    const h = Object.assign({}, d.requestHeaders); const tab = byWc.get(d.webContentsId);
    if (anonSes.has(ses) && Object.keys(h).some(k => k.toLowerCase() === 'service-worker')) { const t = anonSes.get(ses); t.blocked.requests++; if (!t.swTold) { t.swTold = true; toUi('toast', 'Stopped ' + policy.hostOf(d.url) + ' from installing a background helper in this Anonymous tab.'); } return cb({ cancel: true }); }
    const top = d.resourceType === 'mainFrame' ? policy.hostOf(d.url) : topHostOf(d.webContentsId, d);
    const decision = cookieVerdict(tab || anonSes.get(ses), policy.hostOf(d.url), top);
    if (decision === 'block' && (d.resourceType !== 'mainFrame' || anonSes.has(ses))) { for (const k of Object.keys(h)) if (k.toLowerCase() === 'cookie') { delete h[k]; if (tab) tab.blocked.cookies++; } }
    for (const k of Object.keys(h)) if (k.toLowerCase() === 'referer') { const r = policy.trimReferrer(h[k], d.url); if (r === undefined) delete h[k]; else h[k] = r; }
    h['Sec-GPC'] = '1'; h['DNT'] = '1'; if (d.resourceType === 'mainFrame') learnNavHeaders(h);
    const hk = Object.keys(h).map(k => k.toLowerCase());
    recordTraffic(d, { sent: report.requestBytes(d.url, h, pendingUpload.get(d.id)), cookie: hk.includes('cookie'), referer: hk.includes('referer') }); pendingUpload.delete(d.id); inspectSent(d, h);
    if (m365Headers(d, tab, h)) return cb({ cancel: true });
    cb({ requestHeaders: h });
  });
  ses.webRequest.onResponseStarted(d => { if (locked && d.ip && anon.isNear(d.ip) && !anonLocalOk(policy.hostOf(d.url)) && !proxiedFor(anonSes.get(ses))) { const a = anonSes.get(ses); anonStopped(a, policy.hostOf(d.url)); if (a && !a.wc.isDestroyed()) openUrl(a, 'silo://newtab'); }
    const t = ownerTab(d, ses); if (t) liveLog.answer(t.id, d.id, d.ip, d.statusCode); });
  ses.webRequest.onErrorOccurred(d => liveEnd(d, ses, false));
  ses.webRequest.onCompleted(d => { liveEnd(d, ses, true); if (insp.on && d.ip) insp.setIp(d.id, d.ip); });
  ses.webRequest.onHeadersReceived((d, cb0) => {
    const cb = perfWrap('hdr', cb0);
    const tab = byWc.get(d.webContentsId); let hdr = d.responseHeaders || {}; m365Cookies(d, tab);
    const top = d.resourceType === 'mainFrame' ? policy.hostOf(d.url) : topHostOf(d.webContentsId, d);
    const decision = cookieVerdict(tab || anonSes.get(ses), policy.hostOf(d.url), top);
    if (decision === 'block') {
      const out = {}; for (const k of Object.keys(hdr)) { if (k.toLowerCase() === 'set-cookie') { if (tab) tab.blocked.cookies += hdr[k].length; } else out[k] = hdr[k]; } hdr = out;
    }
    if (tab && d.resourceType !== 'mainFrame') {
      const ctKey = Object.keys(hdr).find(k => k.toLowerCase() === 'content-type'); const clKey = Object.keys(hdr).find(k => k.toLowerCase() === 'content-length');
      const kind = policy.classifyMedia(d.url, ctKey ? hdr[ctKey][0] : '', clKey ? parseInt(hdr[clKey][0], 10) : 0);
      if (kind && d.statusCode < 400 && !tab.media.has(d.url) && tab.media.size < 60) { tab.media.set(d.url, { url: d.url, kind, size: clKey ? parseInt(hdr[clKey][0], 10) : 0, type: ctKey ? hdr[ctKey][0] : '' }); pushState(); }
    }
    cb({ responseHeaders: hdr });
  });
  /* cookies written by page scripts */
  ses.cookies.on('changed', (e, cookie, cause, removed) => {
    if (removed) return;
    const host = String(cookie.domain || '').replace(/^\./, '');
    const tops = [...tabs.values()].filter(t => t.ses === ses).map(t => t.topHost).filter(Boolean);
    const at = anonSes.get(ses);   // while a page is still opening, the tab has no site yet: an allowed site's own cookie is judged by its own name
    const decisions = at ? [cookieVerdict(at, host, host)] : tops.length ? [...tabs.values()].filter(t => t.ses === ses && t.topHost).map(t => cookieVerdict(t, host, t.topHost)) : ['allow'];
    if (decisions.every(x => x === 'block')) {
      const url = (cookie.secure ? 'https://' : 'http://') + host + (cookie.path || '/');
      ses.cookies.remove(url, cookie.name).catch(() => {});
      tabs.forEach(t => { if (t.ses === ses) t.blocked.cookies++; });
    }
  });
  ses.on('will-download', (e, item, wc) => onDownload(ses, e, item, wc));
  applyProxyTo(ses);
}

/* ---------- VPN / proxy ---------- */
function proxyRule() { const p = S().proxy; return p.enabled && p.rule ? p.rule.trim() : ''; }
function applyProxyTo(ses, tab) {
  const rule = proxyRule(); const scope = S().proxy.scope;
  const on = rule && (scope === 'all' || (tab && tab.proxied) || [...tabs.values()].some(t => t.ses === ses && t.proxied));
  const cfg = on ? { mode: 'fixed_servers', proxyRules: rule, proxyBypassRules: '<local>' } : { mode: 'direct' };
  return ses.setProxy(cfg).catch(() => {});
}
function applyProxyAll() { configuredSessions().forEach(s => applyProxyTo(s)); tabs.forEach(t => t.wc.setWebRTCIPHandlingPolicy(proxyRule() || isAnon(t) ? 'disable_non_proxied_udp' : 'default_public_interface_only')); }
function configuredSessions() { return [...new Set([...tabs.values()].map(t => t.ses))]; }
/* Is traffic for this tab (or, with no tab, for the browser itself) meant to go through the VPN/proxy? */
const proxiedFor = tab => !!(proxyRule() && (S().proxy.scope === 'all' || (tab && tab.proxied)));
/* Session for requests the browser makes on its own (link checks, IP lookup, threat lists). Never falls back to a direct connection while proxied. */
async function appSession(tab) {
  if (!proxiedFor(tab)) { cleanUserAgent(session.defaultSession); return session.defaultSession; }
  const ses = session.fromPartition('silo-app-proxied'); cleanUserAgent(ses);
  await ses.setProxy({ mode: 'fixed_servers', proxyRules: proxyRule(), proxyBypassRules: '<local>' });
  return ses;
}
/* Your own abuse.ch Auth-Key (optional) adds URLhaus straight from the source. It is stored encrypted for your Windows account, sent only to abuse.ch and never handed back to the window. */
function abuseSources() {
  try {
    const k = S().abuseKey ? safeStorage.decryptString(Buffer.from(S().abuseKey, 'base64')) : ''; if (!k) return [];
    const at = 'https://urlhaus-api.abuse.ch/v2/files/exports/' + k + '/';
    /* everything active now, whatever its age, and everything added in the last 30 days */
    return [{ id: 'URLhaus active (your key)', url: at + 'online.csv' }, { id: 'URLhaus 30 days (your key)', url: at + 'recent.csv' }];
  } catch (e) { return []; }
}
/* About 180 MB together: enough to slow every page on an ordinary line. So on its own Silos only fetches them while the computer is not being used,
   stops as soon as you are back, and tries at most once every 6 hours, also across restarts. Saving the key or Update lists now fetches them at once.
   There is no overall time limit (only a stall ends it) and the last good copy stays if a download breaks off. */
const idleSeconds = () => require('electron').powerMonitor.getSystemIdleTime();
async function fetchBig(url, name, auto) {
  const ac = new AbortController(); let timer = null; const alive = () => { clearTimeout(timer); timer = setTimeout(() => ac.abort(), 90000); };
  try {
    alive(); const r = await (await appSession()).fetch(url, { credentials: 'omit', signal: ac.signal }); if (!r.ok) throw new Error('HTTP ' + r.status);
    const parts = [], reader = r.body.getReader(); let got = 0;
    for (;;) { const c = await reader.read(); if (c.done) break; if (auto && idleSeconds() < 30) { ac.abort(); throw new Error('paused'); } alive(); got += c.value.length; if (got > 600e6) throw new Error('the file is far larger than expected'); parts.push(c.value); feeds.note = 'Getting ' + name + ': ' + Math.round(got / 1e6) + ' MB so far\u2026'; }
    return Buffer.concat(parts).toString('utf8');
  } finally { clearTimeout(timer); }
}
let mineRun = null;
function syncMine(force) {
  if (!feeds.loaded) return feeds.loadMine().then(() => { feeds.loaded = true; return syncMine(force); });   // know what is saved before deciding what to fetch
  if (mineRun) return force ? mineRun.then(() => syncMine(true)) : mineRun;
  if (!abuseSources().length) return feeds.drop().then(() => { feeds.note = ''; return null; });
  const due = abuseSources().filter(s => force || feeds.age(s.id) > 24 * 3600e3);
  if (!due.length || (!force && (idleSeconds() < 300 || Date.now() - (S().mineTriedAt || 0) < 6 * 3600e3))) return Promise.resolve(null);
  S().mineTriedAt = Date.now(); store.save();
  mineRun = (async () => {
    await feeds.loadMine(); let bad = '';
    for (const s of due) {
      try { await feeds.add(u => fetchBig(u, s.id, !force), s); } catch (e) {
        if (e.message === 'paused') { S().mineTriedAt = 0; store.save(); break; }   // you came back: wait for the next quiet spell
        bad = /HTTP 40[13]/.test(String(e.message)) ? 'abuse.ch refused the key' : /abort/i.test(String(e.message)) ? 'the download stalled' : String(e.message || e).slice(0, 80); }
      if (!abuseSources().some(x => x.url === s.url)) { await feeds.drop(); break; }   // the key was changed or removed meanwhile
    }
    feeds.note = bad ? 'Your abuse.ch list could not be downloaded (' + bad + '). Any earlier copy is kept. Silos tries again when the computer is not in use, or click Update lists now.' : '';
    return { bad, count: due.reduce((n, s) => n + ((feeds.mine[s.id] || {}).keys || []).length, 0) };
  })().finally(() => { mineRun = null; });
  return mineRun;
}
const updateFeeds = () => { syncMine(false).catch(() => {}); return feeds.update(fetchFeed); };
async function fetchFeed(u) { const r = await (await appSession()).fetch(u, { credentials: 'omit', signal: AbortSignal.timeout(20000) }); if (!r.ok) throw new Error('HTTP ' + r.status); return r.text(); }
function applyDns() {
  const m = S().secureDns; const servers = { cloudflare: ['https://cloudflare-dns.com/dns-query'], quad9: ['https://dns.quad9.net/dns-query'] }[m];
  try { app.configureHostResolver(servers ? { secureDnsMode: 'secure', secureDnsServers: servers } : { secureDnsMode: 'automatic' }); } catch (e) { /* older builds */ }
}
app.on('login', (e, wc, req, auth, cb) => {
  if (!auth.isProxy) return;                       // never auto-fill passwords for websites
  const p = S().proxy; if (!p.user) return;
  e.preventDefault();
  let pass = ''; try { pass = p.pass ? (safeStorage.isEncryptionAvailable() ? safeStorage.decryptString(Buffer.from(p.pass, 'base64')) : Buffer.from(p.pass, 'base64').toString()) : ''; } catch (er) { /* wrong key */ }
  cb(p.user, pass);
});

/* ---------- tabs ---------- */
function containerInfo(name) { if (name === 'iso') return { label: 'Isolated', color: COLORS[0] }; if (name === ANON) return { label: anon.NAME, color: anon.COLOR }; const c = store.data.containers.find(x => x.name === name); return { label: name, color: c ? c.color : COLORS[1] }; }

/* does the page show a menu of its own after a right-click (Outlook does)? Watch for a new floating box, then look for a menu element. */
const quick = (p, ms) => Promise.race([Promise.resolve(p), new Promise(r => setTimeout(() => r(undefined), ms || 400))]);   // a check that must never hang the menu (a PDF viewer page may not answer)
const mailHost = h => /(^|\.)outlook\./i.test(h || '') || !!(TEST && process.env.SILO_TEST_MAILHOST && h === process.env.SILO_TEST_MAILHOST);
const OWN_WATCH_JS = '(()=>{window.__siloOwn=0;const big=n=>{if(n.nodeType!==1)return false;const r=n.getBoundingClientRect();if(r.width<60||r.height<40)return false;const p=getComputedStyle(n).position;return p==="fixed"||p==="absolute"||/menu/i.test(n.getAttribute("role")||"")||/menu|popover|flyout/i.test(String(n.className))};const o=new MutationObserver(m=>{for(const x of m)for(const n of x.addedNodes)if(big(n)||(n.querySelector&&[...n.querySelectorAll("[role=menu],[class*=enuPopover],[class*=ontextualMenu]")].some(big)))window.__siloOwn++});o.observe(document.documentElement,{childList:true,subtree:true,attributes:false});setTimeout(()=>o.disconnect(),2000)})()';
/* a menu element counts only if it is open next to where the click was: a toolbar menu that is always on the page does not */
const ownCheckJs = (x, y) => '(()=>{if(window.__siloOwn>0)return true;const px=' + (+x || 0) + ',py=' + (+y || 0) + ';const v=e=>e.offsetWidth>20&&e.offsetHeight>20&&getComputedStyle(e).visibility!=="hidden";for(const e of document.querySelectorAll("[role=menu],[class*=enuPopover],[class*=ontextualMenu],[class*=ontextMenu],[class*=ontextmenu]")){if(!v(e))continue;const b=e.getBoundingClientRect();if(px>=b.left-40&&px<=b.right+40&&py>=b.top-40&&py<=b.bottom+40)return true}return false})()';
let fallbackMenu = null, popupMenu = null;
/* A window the page opened (Outlook's message window) sits on top of the main window, so a result shown in the side panel would be hidden behind it. Results for it are drawn inside the window itself, in a closed shadow root so the page cannot read or change them. */
const REPORT_JS = '(d=>{if(window.__siloRep){window.__siloRep.remove()}const host=document.createElement("div");host.style.cssText="position:fixed;top:12px;right:12px;z-index:2147483647;width:min(430px,calc(100vw - 24px));max-height:calc(100vh - 24px);overflow:auto;";const sh=host.attachShadow({mode:"closed"});' +
  'const st=document.createElement("style");st.textContent=".c{font:13px/1.45 system-ui,sans-serif;color:#1c2430;background:#fff;border:1px solid #c9d3df;border-radius:10px;box-shadow:0 8px 28px rgba(0,0,0,.28);padding:10px 12px}.h{display:flex;align-items:center;gap:8px;font-weight:700;margin-bottom:6px}.h button{margin-left:auto;border:0;background:none;font-size:18px;cursor:pointer;color:#555}.i{border-left:5px solid #30a46c;background:#f5f8fb;border-radius:6px;padding:6px 8px;margin:6px 0}.i.warn{border-color:#f5a524}.i.danger{border-color:#e5484d}.p{display:inline-block;padding:1px 9px;border-radius:999px;font-size:11px;font-weight:700;color:#fff;background:#30a46c;margin-right:6px}.warn .p{background:#f5a524;color:#000}.danger .p{background:#e5484d}.t{font-weight:600;word-break:break-all}.l{margin-top:3px;color:#394655;word-break:break-word}";sh.append(st);' +
  'const c=document.createElement("div");c.className="c";const h=document.createElement("div");h.className="h";const ht=document.createElement("span");ht.textContent=d.head;const x=document.createElement("button");x.textContent="\u00d7";x.title="Close";x.onclick=()=>host.remove();h.append(ht,x);c.append(h);' +
  'for(const it of d.items){const b=document.createElement("div");b.className="i "+(it.v==="danger"?"danger":it.v==="suspicious"?"warn":"ok");const t=document.createElement("div");const p=document.createElement("span");p.className="p";p.textContent=it.v==="danger"?"Threat":it.v==="suspicious"?"Warning":"OK";const tt=document.createElement("span");tt.className="t";tt.textContent=it.title;t.append(p,tt);b.append(t);for(const l of it.lines||[]){const e=document.createElement("div");e.className="l";e.textContent=l;b.append(e)}c.append(b)}' +
  'sh.append(c);document.documentElement.append(host);window.__siloRep=host})';
function showPopupReport(cw, head, items) {
  const payload = { head: String(head).slice(0, 120), items: items.slice(0, 8).map(i => ({ v: i.v, title: String(i.title).slice(0, 300), lines: (i.lines || []).slice(0, 8).map(x => String(x).slice(0, 400)) })) };
  if (TEST) global.__lastPopupReport = payload;
  try { if (!cw.isDestroyed()) cw.executeJavaScript(REPORT_JS + '(' + JSON.stringify(payload).replace(/\u2028/g, '\\u2028').replace(/\u2029/g, '\\u2029') + ')').catch(() => {}); } catch (e) { /* closed */ }
}
const LVTXT = { high: 'Serious', warn: 'Suspicious', info: 'Note' };
const reasonLines = a => ((a && a.reasons) || []).filter(r => r.level !== 'info').slice(0, 5).map(r => (LVTXT[r.level] || '') + ': ' + r.text);
const resultItem = r => ({ v: r.verdict || 'ok', title: (r.source && /image|clipboard|what is on/.test(r.source) && !r.image ? 'QR code: ' : r.image ? 'Picture: ' : 'Link: ') + (r.text || r.source || ''), lines: r.image ? [r.image.format + (r.image.width ? ' \u00b7 ' + r.image.width + '\u00d7' + r.image.height : '')].concat((r.image.notes || []).map(n => (LVTXT[n.level] || '') + ': ' + n.text)) : (reasonLines(r.assess).concat((r.notes || []).map(n => (LVTXT[n.level] || '') + ': ' + n.text))) });
async function popupSafety(cw) {
  const url = cw.getURL(); if (!/^https?:/i.test(url)) { showPopupReport(cw, 'This window', [{ v: 'ok', title: 'Nothing to check here.' }]); return; }
  let a; try { const info = await cw.executeJavaScriptInIsolatedWorld(1002, [{ code: PAGE_CODE }]); a = info && /^https?:/i.test(info.url) ? phish.assessPage(info, { feed: feedFor(info.url) }) : assessUrlFull(url); } catch (e) { a = assessUrlFull(url); }
  const h = phish.parts(url); a.cert = certFor(a.host); if (a.cert && a.cert.reasons && a.cert.reasons.length) { a.reasons = a.reasons.concat(a.cert.reasons); Object.assign(a, phish.verdictOf(a.reasons)); }
  const trustedSite = h && trusted(h.host); const v = trustedSite ? 'ok' : (a.verdict || 'ok');
  const msg = v === 'danger' ? 'Likely fake or harmful. Do not enter anything here.' : v === 'suspicious' ? 'Some warning signs. Do not sign in until you have checked.' : 'No warning signs found. This is not a guarantee.';
  showPopupReport(cw, 'Page safety', [{ v, title: (h && h.host) || url, lines: [msg].concat(a.claimed && a.claimed.length ? ['Pretends to be: ' + a.claimed.join(', ')] : [], reasonLines(a)) }]);
}
   // kept so the menu and its click handlers cannot be cleaned up while it is open
async function scanVisible(tab, popupWc) {
  if (!popupWc) scanResults.length = 0;   // every QR scan starts with an empty list
  try { const f = await scanAsync(await tab.wc.capturePage(), popupWc ? 'what is on this window' : 'what is on this page');
    if (popupWc) { showPopupReport(popupWc, 'QR codes in this window', f.length ? f.map(resultItem) : [{ v: 'ok', title: 'No QR code found on the visible part of this window.' }]); return f.length; }
    if (!f.length) toUi('toast', 'No QR code found on the visible part of the page.'); else toUi('open-panel', 'threat'); return f.length; }
  catch (er) { startupLog('scan failed: ' + (er && er.message)); toUi('toast', 'Could not scan this page.'); return 0; }
}
function showFallbackMenu(tab) {
  const wc = tab.wc, open = () => { startupLog('safety panel from the right-click menu'); toUi('open-panel', 'threat'); };
  const full = win.isFullScreen() ? { label: 'Exit full screen', click: exitFullScreen } : { label: 'Full screen', click: toggleFullscreen };
  fallbackMenu = Menu.buildFromTemplate([{ label: 'Scan this page for QR codes', click: () => { startupLog('scan from the right-click menu'); scanVisible(tab); } }, { label: 'Check this page\u2019s safety', click: open }, { type: 'separator' }, { label: 'Back', enabled: wc.navigationHistory.canGoBack(), click: () => wc.navigationHistory.goBack() }, { label: 'Reload', click: () => wc.reload() }, full]);
  startupLog('right-click menu shown (the page blocked its own)');
  fallbackMenu.popup({ window: win, callback: () => { try { if (!wc.isDestroyed()) wc.focus(); } catch (e) { /* gone */ } } });   // hand the keyboard and mouse back to the page afterwards
}
function createTab(opts) {
  opts = opts || {};
  const id = ++seq; const container = opts.container && (sealed(opts.container) || store.data.containers.some(c => c.name === opts.container)) ? opts.container : 'iso';
  const cobj = sealed(container) ? null : store.data.containers.find(c => c.name === container);
  const part = container === ANON ? 'silo-anon-' + id + '-' + require('crypto').randomBytes(8).toString('hex') : container === 'iso' ? 'silo-iso-' + id + '-' + Date.now() : 'persist:silo-c-' + slug(cobj && cobj.pslug || container);   // pslug keeps a renamed container's saved sign-ins
  const ses = session.fromPartition(part); configure(ses, container === ANON);
  const view = new WebContentsView({ webPreferences: { partition: part, sandbox: true, preload: path.join(__dirname, 'guard-preload.js'), contextIsolation: true, nodeIntegration: false, webSecurity: true, allowRunningInsecureContent: false, webviewTag: false, safeDialogs: true, spellcheck: container !== ANON, devTools: true, ...(container === ANON ? { webgl: false, disableBlinkFeatures: anon.ENGINE_OFF, disableDialogs: true } : {}) } });
  const wc = view.webContents;
  try { view.setBackgroundColor(nativeTheme.shouldUseDarkColors ? '#14181f' : '#ffffff'); } catch (e) { /* ignore */ }
  const tab = { lastInput: 0, id, view, wc, ses, container, part, url: '', topHost: '', title: 'New tab', loading: false, traffic: new report.Traffic(), media: new Map(), blocked: { requests: 0, cookies: 0 }, denied: new Set(), httpOk: new Set(), allowRisk: new Set(), proxied: !!opts.proxied, upgradedFrom: '', special: '' };
  if (container === ANON) { Object.assign(tab, { cookieOk: new Set(), anonHosts: new Set(), lastReal: 0 }); anonSes.set(ses, tab); }
  tabs.set(id, tab); byWc.set(wc.id, tab);
  if (tab.proxied) applyProxyTo(ses, tab);
  wc.setWebRTCIPHandlingPolicy(proxyRule() || isAnon(tab) ? 'disable_non_proxied_udp' : 'default_public_interface_only');
  wireTab(tab);
  wc.on('audio-state-changed', () => pushState());
  win.contentView.addChildView(view);
  if (opts.background && activeId && tabs.has(activeId)) { view.setVisible(false); pushState(); } else activate(id);   // opened behind the tab you are on
  if (opts.defer) { tab.pending = tab.url = String(opts.url); tab.topHost = policy.hostOf(tab.url); tab.title = String(opts.title || tab.topHost).slice(0, 200); waiting.push(tab); pushState(); }
  else openUrl(tab, opts.url || 'silo://newtab');
  return tab;
}

/* A page with no title of its own (a plain-text page, a bare file) is named after its site, never left with the previous page's title or the default "New tab". */
const cleanTitle = (title, url) => { const t = String(title || '').trim(), bare = String(url || '').replace(/^https?:\/\//i, ''); return t && t !== 'New tab' && t !== url && t !== bare && t !== bare.replace(/\/$/, '') ? t : (policy.hostOf(url) || String(url || '')).replace(/^www\./, '') || 'New tab'; };
/* A page that rewrites its title nonstop floods the browser until every tab and the toolbar stop answering ("Brash"). No real page needs hundreds of titles a second, so such a page is stopped at once. */
const TITLE_LIMIT = 300;
function titleGuard(wc) {
  let since = 0, n = 0, stopped = false;
  return () => {
    const now = Date.now(); if (now - since > 1000) { since = now; n = 0; stopped = false; }
    if (++n <= TITLE_LIMIT) return false;
    if (!stopped) { stopped = true; wc.siloFlooded = true; note('Stopped a page', policy.hostOf(wc.getURL()), 'it was flooding the browser with title changes'); try { wc.forcefullyCrashRenderer(); } catch (e) { /* already gone */ } toUi('toast', 'Stopped a page that was flooding Silos with title changes, which freezes a browser. Close its tab.'); }
    return true;
  };
}
function wireTab(tab) {
  const wc = tab.wc, flooding = titleGuard(wc);
  const upd = () => { tab.title = /^https?:/i.test(tab.url || '') ? cleanTitle(wc.getTitle(), tab.url) : (wc.getTitle() || tab.title); if (hist && S().keepHistory && !isAnon(tab) && /^https?:/i.test(tab.url)) hist.setTitle(tab.url, tab.title); pushState(); };
  wc.on('page-title-updated', () => { if (!flooding()) upd(); });
  wc.on('did-start-loading', () => { tab.loading = true; pushState(); });
  wc.on('did-stop-loading', () => { tab.loading = false; pushState(); });
  wc.on('did-start-navigation', (e, url, isInPlace, isMain) => { if (isMain && !isInPlace && !String(url).startsWith('data:')) { tab.traffic = new report.Traffic(); tab.blocked = { requests: 0, cookies: 0 }; tab.linkStop = ''; if (/^https?:/i.test(url)) arrivalStart(tab, url); } });
  wc.on('did-navigate', (e, url) => { if (!url.startsWith('data:')) { tab.special = ''; tab.url = url; if (/^https?:/i.test(url)) tab.title = cleanTitle(wc.getTitle(), url); tab.topHost = policy.hostOf(url); tab.media.clear(); tab.blocked = { requests: 0, cookies: 0 }; if (hist && S().keepHistory && !isAnon(tab) && /^https?:/i.test(url)) hist.addPage({ url, title: wc.getTitle() }); } pushState(); });
  wc.on('did-navigate-in-page', (e, url, isMain) => { if (isMain && !url.startsWith('data:')) { tab.url = url; if (hist && S().keepHistory && !isAnon(tab) && /^https?:/i.test(url)) hist.addPage({ url, title: wc.getTitle() }); pushState(); } });
  /* full screen requested by a page (video player button) */
  wc.on('enter-html-full-screen', () => { if (tab.id !== activeId || !win) return; htmlFs = true; winWasFs = win.isFullScreen(); fsSwitch(); if (!winWasFs) win.setFullScreen(true); layout(); pushState(); });
  wc.on('leave-html-full-screen', () => { if (!win) return; htmlFs = false; fsSwitch(); if (!winWasFs) fsLeave(); layout(); pushState(); });
  wc.on('page-favicon-updated', (e, favs) => { const f = (favs || []).find(x => /^https?:|^data:image\/(png|jpeg|gif|x-icon)/i.test(x)); if (f && /^https?:/i.test(tab.url || '')) cacheIcon(tab, f); });
  wc.on('dom-ready', () => hideAds(tab));
  comfortMedia(tab); wc.on('dom-ready', () => { tab.comfortKey = null; applyComfort(tab); });   // a new document: put the eye-comfort wash on it
  wc.on('did-finish-load', () => { hideAds(tab); setTimeout(() => inspectScan(tab), 400); setTimeout(() => checkTab(tab, true), 500); setTimeout(() => scanLinks(tab), 900); setTimeout(() => scanLinks(tab), 5000); });   // the second pass catches links a page adds after it loads
  wc.on('did-frame-finish-load', () => updPdf(tab)); wc.on('did-navigate', () => updPdf(tab));
  wc.on('did-navigate', (e, u) => { liveLog.page(tab.id); tab.off = []; tab.offAt = 0; arrivalLanded(tab, String(u)); tab.pwCount = 0; tab.pwOk = tab.pwOk === policy.hostOf(u) ? tab.pwOk : ''; tab.threat = null; tab.threatShown = ''; setTimeout(() => checkTab(tab, false), 0); });
  wc.on('did-navigate-in-page', (e, u, isMain) => { if (isMain) { setTimeout(() => checkTab(tab, true), 600); setTimeout(() => scanLinks(tab), 1500); } });
  /* some pages (Outlook, Gmail) swallow the right-click so no menu appears at all: if none came, show a small one of our own */
  wc.on('before-mouse-event', (e, mouse) => { if (mouse.type === 'mouseDown' && mouse.button === 'right') {
      const t0 = Date.now(); if ((global.__rmbLog = (global.__rmbLog || 0) + 1) <= 12) startupLog('right-click seen on ' + (tab.isPdf ? 'a PDF tab' : 'a page'));
      const force = (mouse.modifiers || []).includes('shift') || !!tab.shiftDown;   // Shift + right-click always gets ours
      /* watch the page for a menu of its own (Outlook shows one): a new floating box, or a menu element, within the next moments */
      if (!force && !wc.isDestroyed()) wc.executeJavaScript(OWN_WATCH_JS).catch(() => {});
      setTimeout(async () => {
        if ((tab.ctxSeen || 0) >= t0 || wc.isDestroyed() || !win) return;
        let own = false; if (!force && !tab.isPdf) { try { own = !!(await quick(wc.executeJavaScript(ownCheckJs(mouse.x / (wc.getZoomFactor ? wc.getZoomFactor() : 1), mouse.y / (wc.getZoomFactor ? wc.getZoomFactor() : 1))))); } catch (er) { /* a frame or a blocked page: assume none */ } }
        /* Outlook on the web: the email list, the folders and the toolbar belong to Outlook and its own menu. Ours is for the reading pane (a frame inside the page), the attachment preview window (a dialog), documents drawn on a canvas, and message windows. */
        if (!own && !force && !tab.isPdf && mailHost(tab.topHost || policy.hostOf(tab.url))) { try { const z = wc.getZoomFactor ? wc.getZoomFactor() : 1; const inFrame = await quick(wc.executeJavaScript('(()=>{const e=document.elementFromPoint(' + Math.round(mouse.x / z) + ',' + Math.round(mouse.y / z) + ');return !!e&&!!(e.closest&&e.closest("iframe,embed,object,canvas,[role=dialog],[aria-modal=true]"))||(!!e&&/^(IFRAME|EMBED|OBJECT|CANVAS)$/.test(e.tagName))})()')); own = inFrame === false; } catch (er) { own = true; } }
        if (!own) showFallbackMenu(tab);
      }, 500); } });
  wc.on('input-event', (e, i) => { if (REAL_INPUT.test(i.type)) tab.lastReal = Date.now(); });   // input that came in through a window: a press through the accessibility interface does not
  wc.on('before-mouse-event', (e, mouse) => { if (mouse.type === 'mouseDown') { tab.lastInput = Date.now(); if (mouse.button === 'left') tab.lastClick = { x: mouse.x, y: mouse.y }; } if (insp.on && mouse.type === 'mouseDown' && (mouse.button === 'left' || mouse.button === 'middle')) inspectAction(tab, { x: mouse.x, y: mouse.y }); });
  wc.on('before-input-event', (e, input) => {
    if (input.key === 'Shift') tab.shiftDown = input.type === 'keyDown';
    if (input.type === 'keyDown') tab.lastInput = Date.now();
    if (insp.on && input.type === 'keyDown' && input.key === 'Enter') inspectAction(tab, null); if (input.type === 'keyDown' && input.key === 'Escape' && win && win.isFullScreen() && !htmlFs) fsLeave(); });
  wc.on('did-fail-load', (e, code, desc, url, isMain) => {
    if (!isMain || code === -3) return;
    if (tab.linkStop) { const u = tab.linkStop; tab.linkStop = ''; tab.special = 'warn'; tab.url = u; tab.topHost = ''; wc.loadURL(warnPage(u, linkBlockReasons(tab, u) || ['Silos checked this link again and judged it dangerous.'])); pushState(); return; }
    const https = tab.upgradedFrom && policy.hostOf(tab.upgradedFrom) === policy.hostOf(url) ? tab.upgradedFrom : '';
    tab.certErr = code <= -200 && code >= -299 ? String(desc || '').replace(/^ERR_/, '').replace(/_/g, ' ').toLowerCase() : '';   // -2xx are certificate problems
    tab.special = 'error'; tab.url = url; tab.topHost = ''; wc.loadURL(errorPage(url, code, desc, https, isAnon(tab) && code === -310 && /^https?:/i.test(url), isAnon(tab) && code === -20 ? 'An Anonymous tab only opens public websites. Addresses on this computer or on your own network, such as a router, are refused, and so are sites you blocked.' : '')); pushState();
  });
  wc.on('render-process-gone', (e, d) => { tab.special = 'error'; wc.loadURL(errorPage(tab.url || 'this page', -2, wc.siloFlooded ? 'Silos stopped this page: it was flooding the browser with title changes, which freezes it. Close this tab.' : 'The page crashed (' + d.reason + ')', '')); wc.siloFlooded = false; });
  wc.on('will-navigate', (e, url) => handleNav(tab, e, url));
  wc.on('will-redirect', (e, url, inPlace, isMain) => { if (/^silo-action:/i.test(url)) { e.preventDefault(); return; } if (isMain && redirectGuard(tab, url, e)) return; if (m365Protect(tab, url, e)) return; m365Nav(tab, url); });
  wc.on('did-navigate', (e, url) => m365Nav(tab, url));
  wc.setWindowOpenHandler(({ url }) => {
    const strict = !sealed(tab.container) && labelOf(tab.container) === 'restricted';
    /* a click just happened and the page opens a blank window, then points it somewhere (Outlook does this to open a message): let it, in a small window that shares this tab's silo */
    /* an Anonymous tab never gets a second window of its own: a link you click opens in a new, separate Anonymous tab */
    if (isAnon(tab) && (!url || url === 'about:blank')) return { action: 'deny' };
    if ((!url || url === 'about:blank') && Date.now() - tab.lastInput < 2500 && !strict) return { action: 'allow', overrideBrowserWindowOptions: { width: 1100, height: 800, autoHideMenuBar: true, title: 'Silos Browser' } };
    if (!/^https?:/i.test(url)) return { action: 'deny' };
    /* a sign-in pop-up you clicked for must stay linked to the app that opened it, or the app never hears the answer */
    if (!isAnon(tab) && Date.now() - tab.lastInput < 5000 && !strict && (m365.appRequest(url) || m365.isAuthHost(policy.hostOf(url)))) return { action: 'allow', overrideBrowserWindowOptions: { width: 520, height: 700, autoHideMenuBar: true, title: 'Sign in - Silos Browser' } };
    /* the same site opening one of its own pages shortly after a click (it may fetch something first, so allow longer than for other sites) */
    const sameSite = (() => { try { const a = policy.hostOf(url), b = tab.topHost || policy.hostOf(tab.url); return !!a && !!b && (policy.registrable(a) === policy.registrable(b) || (m365.isM365Host(a) && m365.isM365Host(b))); } catch (e) { return false; } })();
    const byUser = Date.now() - tab.lastInput < (sameSite ? 15000 : 2500);
    /* a well-known sign-in provider opening its own page (single sign-on hand-offs lose the click): let it through, in the same container, and only list it. A Restricted container never does this. */
    const provider = !byUser && !strict && !isAnon(tab) ? providers.legitHandoff(tab.topHost || policy.hostOf(tab.url), url) : '';
    if (provider) { noteGuard(tab, 'popup-trusted', url, { url, provider }); createTab({ url, container: tab.container, proxied: tab.proxied }); return { action: 'deny' }; }
    if (!byUser || strict) { noteGuard(tab, strict ? 'popup-restricted' : 'popup', url, { url, canOpen: true }); toUi('toast', 'A page tried to open a new tab by itself. Blocked. See Containers & guard.'); return { action: 'deny' }; }
    createTab({ url, container: tab.container, proxied: tab.proxied }); return { action: 'deny' };
  });
  /* A window the page opened for itself after your click (Outlook's message window): same silo, a menu of its own, and links in it open as tabs of the same container. */
  wc.on('did-create-window', child => {
    const cw = child.webContents; let childInput = 0; child.setMenu(null); const cwOwner = { wc: cw, comfortKey: null };
    comfortMedia(cwOwner); cw.on('dom-ready', () => { cwOwner.comfortKey = null; applyComfort(cwOwner); });
    let childCtx = 0;
    cw.on('before-mouse-event', (e, m) => {
      if (m.type === 'mouseDown') childInput = Date.now();
      if (m.type === 'mouseDown' && m.button === 'right') {   // the message window may swallow the right-click, as Outlook's main window does: then show a menu of our own
        const t0 = Date.now(), force = !!tab.shiftDown;
        if (!force) quick(cw.executeJavaScript(OWN_WATCH_JS)).catch(() => {});
        setTimeout(async () => { if (childCtx >= t0 || cw.isDestroyed()) return; let own = false; if (!force && !/\.pdf(\?|#|$)/i.test(cw.getURL())) { try { own = !!(await quick(cw.executeJavaScript(ownCheckJs(m.x, m.y)))); } catch (er) { /* none */ } } if (!own) showPopupMenu({}); }, 500);
      }
    });
    cw.setWindowOpenHandler(({ url }) => { if (/^https?:/i.test(url) && Date.now() - childInput < 2500) createTab({ url, container: tab.container, proxied: tab.proxied }); return { action: 'deny' }; });
    const popupFlood = titleGuard(cw); cw.on('page-title-updated', e => { if (popupFlood()) e.preventDefault(); });
    cw.on('will-navigate', (e, url) => { try { if (!/^https?:/i.test(cw.getURL()) || m365.isAuthHost(policy.hostOf(url)) || m365.isAuthHost(policy.hostOf(cw.getURL()))) return;   // the first step out of the blank window is the page's own doing
      if (policy.registrable(policy.hostOf(url)) !== policy.registrable(policy.hostOf(cw.getURL())) && !(m365.isM365Host(policy.hostOf(url)) && m365.isM365Host(policy.hostOf(cw.getURL())))) { e.preventDefault(); if (/^https?:/i.test(url) && Date.now() - childInput < 2500) createTab({ url, container: tab.container, proxied: tab.proxied }); } } catch (er) { e.preventDefault(); } });
    const showPopupMenu = p => {
      const items = [];
      if (p.linkURL && /^https?:/i.test(p.linkURL)) items.push({ label: 'Open link in a new tab', click: () => createTab({ url: p.linkURL, container: tab.container, proxied: tab.proxied }) }, ...(isAnon(tab) ? [] : [{ label: 'Open link in a new silo tab', click: () => createTab({ url: p.linkURL, container: 'iso', proxied: tab.proxied }) }, { label: 'Open link in a new Anonymous tab', click: () => createTab({ url: p.linkURL, container: ANON, proxied: tab.proxied }) }]), { label: 'Copy link address', click: () => clipboard.writeText(p.linkURL) }, { label: 'Check this link\u2019s safety', click: () => { const lr = analyzeText(p.linkURL, 'link you right-clicked'); showPopupReport(cw, 'Link check', [resultItem(lr)]); } }, { type: 'separator' });
      if (p.linkURL && /^https?:/i.test(p.linkURL)) items.push(...trustItems(p.linkURL));
      if (p.mediaType === 'image' && p.srcURL) items.push({ label: 'Analyze image / read QR code', click: async () => { try { const ir = imageReport(await fetchImageBuf(tab, p.srcURL), 'image in the message window'); showPopupReport(cw, 'Picture check', [resultItem(ir)].concat((ir.qr || []).map(id => scanResults.find(x => x.id === id)).filter(Boolean).map(resultItem))); } catch (er) { showPopupReport(cw, 'Picture check', [{ v: 'suspicious', title: 'Could not read that image: ' + er.message }]); } } }, { type: 'separator' });
      if (p.isEditable) items.push({ role: 'cut' }, { role: 'copy' }, { role: 'paste' }); else if (p.selectionText !== undefined ? p.selectionText : true) items.push({ role: 'copy' });
      items.push({ role: 'selectAll' }, { type: 'separator' }, { label: 'Scan this window for QR codes', click: () => scanVisible({ wc: cw }, cw) }, { label: 'Check this page\u2019s safety', click: () => popupSafety(cw) }, { label: 'Print\u2026', click: () => { try { cw.print(); } catch (er) { /* closed */ } } }, { label: 'Reload', click: () => cw.reload() });
      popupMenu = Menu.buildFromTemplate(items); popupMenu.popup({ window: child, callback: () => { try { if (!cw.isDestroyed()) cw.focus(); } catch (er) { /* closed */ } } });
    };
    cw.on('context-menu', (e, p) => { childCtx = Date.now(); showPopupMenu(p); });
  });
  wc.on('context-menu', (e, p) => {
    tab.ctxSeen = Date.now(); if ((global.__ctxLog = (global.__ctxLog || 0) + 1) <= 12) startupLog('context-menu event: ' + (p.mediaType || 'none') + (p.frameURL && !isAnon(tab) ? ' frame ' + String(p.frameURL).slice(0, 80) : '') + (tab.isPdf ? ' [pdf tab]' : ''));
    const items = [];
    if (p.linkURL) {
      items.push({ label: 'Open link in new tab', click: () => createTab({ url: p.linkURL, container: tab.container, proxied: tab.proxied, background: true }) },
        { label: 'Open link in new tab and switch to it', click: () => createTab({ url: p.linkURL, container: tab.container, proxied: tab.proxied }) });
      if (/^https?:/i.test(p.linkURL) && !isAnon(tab)) items.push({ label: 'Open link in new window (separate, nothing shared)', click: () => openNewWindow(p.linkURL) });
      if (!sealed(tab.container)) items.push({ label: 'Open link in a new isolated silo tab', click: () => createTab({ url: p.linkURL, container: 'iso', proxied: tab.proxied }) });
      if (/^https?:/i.test(p.linkURL) && !isAnon(tab)) items.push({ label: 'Open link in a new Anonymous tab', click: () => createTab({ url: p.linkURL, container: ANON, proxied: tab.proxied }) });
      items.push({ label: 'Copy link address', click: () => require('electron').clipboard.writeText(p.linkURL) });
    }
    if (p.mediaType === 'image' && p.srcURL) items.push({ label: 'Save image as\u2026', click: () => saveImageAs(tab, p.srcURL) });   // first section, with the link's own items
    if (p.linkURL || (p.mediaType === 'image' && p.srcURL)) items.push({ type: 'separator' });
    if (isAnon(tab) && !tab.special && /^https?:/i.test(tab.url || '')) items.push({ label: 'Allow cookies for this site (until this tab closes)', type: 'checkbox', checked: tab.cookieOk.has(policy.registrable(tab.topHost)), click: () => anonCookies(tab, !tab.cookieOk.has(policy.registrable(tab.topHost))) }, { type: 'separator' });
    if (!sealed(tab.container)) { const lab = labelOf(tab.container);
      if (p.selectionText) items.push({ label: 'Send selection to ' + tab.container + ' vault', click: () => { vault.put(tab.container, lab, p.selectionText, { from: tab.topHost }); toUi('toast', 'Stored encrypted in the ' + tab.container + ' vault. Only tabs in this container can paste it.'); } });
      const its = vault.list(tab.container); if (p.isEditable && its.length) items.push({ label: 'Paste from ' + tab.container + ' vault', submenu: its.slice(0, 8).map(i => ({ label: i.preview.slice(0, 40) || '(empty)', click: () => { const v = vault.get(tab.container, i.id); if (v != null) { tab.wc.send('typed:allow', v); tab.wc.insertText(v); } } })) }); }
    if (p.linkURL && /^https?:/i.test(p.linkURL)) items.push({ label: 'Where does this link go?\u2026', click: () => openLinkPopup(tab, { mode: 'link', url: p.linkURL }) });
    if (p.linkURL && /^https?:/i.test(p.linkURL)) items.push({ label: 'Check this link\u2019s safety', click: () => { const lr = analyzeText(p.linkURL, 'link you right-clicked'); autoFollow(lr); toUi('hold-result', { ids: [lr.id], text: p.linkURL }); } }, ...trustItems(p.linkURL));
    if (p.mediaType === 'image' && p.srcURL) items.push({ label: 'Analyze image / read QR code', click: async () => { try { const ir = imageReport(await fetchImageBuf(tab, p.srcURL), 'image on ' + (tab.topHost || 'page')); toUi('hold-result', { ids: [ir.id], text: /^https?:/i.test(p.srcURL) ? p.srcURL : '' }); } catch (er) { toUi('toast', 'Could not read that image: ' + er.message); } } }, { type: 'separator' });
    if (!DRM && (p.mediaType === 'video' || p.mediaType === 'audio')) {
      /* Same as the download-arrow pane: the page is handed to the video tool, which fetches the best picture and sound and joins them. A plain link to the file is only the fallback. */
      const pageOk = /^https?:/i.test(tab.url || ''), isV = p.mediaType === 'video', hasSound = !p.mediaFlags || p.mediaFlags.hasAudio !== false;
      const fall = () => { if (/^https?:/i.test(p.srcURL || '')) startMedia(tab.id, { mode: 'direct', url: p.srcURL, audioOnly: !isV }); else toUi('toast', 'This ' + p.mediaType + ' has no address Silos can download.'); };
      if (isV) items.push({ label: 'Download video with sound', click: () => { if (pageOk) startMedia(tab.id, { mode: 'page', url: tab.url, audioOnly: false }); else fall(); } });
      if (hasSound && pageOk) items.push({ label: isV ? 'Download sound only (mp3)' : 'Download this audio (mp3)', click: () => startMedia(tab.id, { mode: 'page', url: tab.url, audioOnly: true }) });
      if (!isV && !pageOk) items.push({ label: 'Download this audio', click: fall });
      items.push({ type: 'separator' });
    }
    if (p.selectionText) items.push({ role: 'copy' });
    if (p.isEditable) items.push({ role: 'paste' });
    const zl = wc.getZoomLevel(), zp = Math.round(Math.pow(1.2, zl) * 100);
    items.push({ label: 'Scan this page for QR codes', click: () => scanVisible(tab) }, { label: 'Check this page\u2019s safety', click: () => toUi('open-panel', 'threat') }, { label: 'Live connections and site test\u2026', click: () => toUi('open-panel', 'live') }, { label: tab.linkFlagged ? 'Links on this page (' + tab.linkFlagged + ' flagged)\u2026' : 'Links on this page\u2026', click: () => openLinkPopup(tab, { mode: 'page' }) }, { type: 'separator' });
    items.push({ label: 'Back', enabled: wc.navigationHistory.canGoBack(), click: () => wc.navigationHistory.goBack() }, { label: 'Reload', click: () => wc.reload() }, htmlFs || (win && win.isFullScreen()) ? { label: 'Exit full screen', click: exitFullScreen } : { label: 'Full screen', click: toggleFullscreen }, { type: 'separator' },
      { label: 'Zoom in', click: () => wc.setZoomLevel(Math.min(5, wc.getZoomLevel() + .5)) }, { label: 'Zoom out', click: () => wc.setZoomLevel(Math.max(-5, wc.getZoomLevel() - .5)) }, { label: 'Reset zoom (' + zp + '%)', enabled: zl !== 0, click: () => wc.setZoomLevel(0) },
      { type: 'separator' }, { label: 'Print\u2026', click: () => printPage(tab) }, { label: 'Save page as PDF\u2026', click: () => savePagePdf(tab) }, { label: 'Screenshot\u2026', click: () => openShotMenu(tab) }, { label: 'Inspect', click: () => wc.inspectElement(p.x, p.y) });
    Menu.buildFromTemplate(items).popup({ window: win });
  });
}

function handleNav(tab, e, url) {
  /* silo-action: links only work on pages Silos generated itself (data: pages). A website cannot create one of those. */
  if (/^silo-action:/i.test(url)) { e.preventDefault(); if (tab.special && tab.wc.mainFrame.url.startsWith('data:')) runAction(tab, url); return; }
  if (/^https?:/i.test(url) && m365Protect(tab, url, e)) return;
  if (url.startsWith('data:')) { e.preventDefault(); return; }       // pages cannot navigate to data: pages
  if (!/^https?:/i.test(url)) { e.preventDefault(); return; }         // no file:, ftp:, custom protocols, javascript:
  if (!riskCheck(tab, url)) { e.preventDefault(); tab.special = 'warn'; tab.wc.loadURL(warnPage(url, linkBlockReasons(tab, url) || policy.urlRisk(url))); }
}
function riskCheck(tab, url) {
  if (linkBlockReasons(tab, url) && !tab.allowRisk.has(policy.hostOf(url))) return false;   // the link scanner judged this exact link dangerous
  if (!S().warnRiskyLinks) return true;
  const h = policy.hostOf(url); if (tab.allowRisk.has(h)) return true;
  if (m365.isMicrosoftHost(h) || phish.brandOfHost(h)) return true;   // the real sign-in sites of well-known brands are never "look-alikes"
  return policy.urlRisk(url).length === 0;
}
function runAction(tab, raw) {
  let u; try { u = new URL(raw); } catch (e) { return; }
  const target = u.searchParams.get('u') || '';
  if (u.pathname === 'back' || raw === 'silo-action:back') { if (tab.wc.navigationHistory.canGoBack()) tab.wc.navigationHistory.goBack(); else openUrl(tab, 'silo://newtab'); }
  else if (/^proceed/.test(u.pathname) && /^https?:/i.test(target)) { tab.allowRisk.add(policy.hostOf(target)); tab.wc.loadURL(target); }
  else if (/^allowhttp/.test(u.pathname) && /^https:/i.test(target)) { const h = policy.hostOf(target); tab.httpOk.add(h); tab.wc.loadURL(target.replace(/^https:/i, 'http:')); }
  else if (/^cookies/.test(u.pathname) && isAnon(tab) && /^https?:/i.test(target)) { tab.cookieOk.add(policy.registrable(policy.hostOf(target))); tab.wc.loadURL(target); }
  else if (/^retry/.test(u.pathname) && /^https?:/i.test(target)) { tab.wc.loadURL(target); }
  else if (/^hide/.test(u.pathname)) { const o = originOf(target); if (o) { const hs = store.data.hiddenTiles = store.data.hiddenTiles || []; if (!hs.includes(o)) hs.push(o); store.save(); if (tab.special === 'newtab') tab.wc.loadURL(startPage(tab)); } }
  else if (/^reorder/.test(u.pathname) && tab.special === 'newtab') {
    const pins = store.data.pins || []; const o = String(u.searchParams.get('o') || '').split(',').map(Number);
    if (o.length === pins.length && o.every(Number.isInteger) && new Set(o).size === o.length && o.every(i => i >= 0 && i < pins.length)) { store.data.pins = o.map(i => pins[i]); store.save(); for (const x of tabs.values()) if (x !== tab && x.special === 'newtab' && !x.wc.isDestroyed()) x.wc.loadURL(startPage(x)); pushState(); }   // this page already shows the new order
  }
  else if (/^addpin/.test(u.pathname) && tab.special === 'newtab') {
    let nu; try { nu = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(target) ? target : 'https://' + target); } catch (e) { return; }
    if (!/^https?:$/.test(nu.protocol) || nu.username || nu.password || !nu.hostname) return;
    const pins = store.data.pins = store.data.pins || []; const name = String(u.searchParams.get('t') || '').trim().slice(0, 40) || nu.hostname.replace(/^www\./, '');
    const ex = pins.find(p => p.url === nu.href);
    if (ex) ex.title = name; else if (pins.length >= 100) { toUi('toast', 'Speed dial is full (100 sites). Remove one first.'); return; } else pins.push({ url: nu.href, title: name });
    store.save(); for (const x of tabs.values()) if (x.special === 'newtab' && !x.wc.isDestroyed()) x.wc.loadURL(startPage(x)); pushState();   // the site's own icon is fetched while the page builds, and the page refreshes when it arrives
  }
  else if (/^unpin/.test(u.pathname)) { store.data.pins = (store.data.pins || []).filter(p => p.url !== target); store.save(); if (tab.special === 'newtab') tab.wc.loadURL(startPage(tab)); pushState(); }
}

function openUrl(tab, input) {
  const wc = tab.wc; tab.pending = '';
  if (isAnon(tab) && !tab.armed) {
    tab.next = input; if (tab.arming) return; if (input !== 'silo://newtab') { tab.url = String(input); pushState(); }
    tab.arming = armAnon(tab).then(() => { if (!wc.isDestroyed()) openUrl(tab, tab.next); }, () => { tab.special = 'error'; tab.url = ''; if (!wc.isDestroyed()) wc.loadURL(dataPage('Not opened', '<h1>This Anonymous tab could not be locked</h1><p>Silos could not switch on all of its protection, so nothing was opened. Close this tab and open a new one.</p>')); pushState(); });
    return;
  }
  if (input === 'silo://newtab') { tab.special = 'newtab'; tab.url = ''; tab.topHost = ''; tab.title = isAnon(tab) ? 'Anonymous tab' : 'New tab'; wc.loadURL(startPage(tab)); pushState(); return; }
  if (/^silo-pdf:\/\/doc\/[0-9a-f]{24}\//.test(String(input)) && pdfDocs.has(String(input).split('/')[3])) { tab.special = ''; tab.upgradedFrom = ''; tab.url = String(input); wc.loadURL(String(input)).catch(() => {}); pushState(); return; }   // a PDF chosen with Open PDF file
  const url = policy.normalizeInput(input, S().searchEngine);
  if (!url) { toUi('toast', 'That kind of address cannot be opened from the address bar.'); return; }
  if (url === 'silo://newtab') return openUrl(tab, url);
  if (!/^https?:/i.test(url)) { toUi('toast', 'Only http and https addresses can be opened.'); return; }
  tab.ssoHere = false;
  if (m365Protect(tab, url, null)) return;
  tab.special = ''; tab.arrival = null; tab.startUrl = url;
  if (!riskCheck(tab, url)) { tab.special = 'warn'; tab.url = url; wc.loadURL(warnPage(url, linkBlockReasons(tab, url) || policy.urlRisk(url))); pushState(); return; }
  tab.upgradedFrom = ''; tab.url = url; wc.loadURL(url).catch(() => {}); pushState();
}

/* Background tabs: a tab you have not looked at for a minute is frozen (Chromium's own page freeze: its scripts, timers and animations stop and it uses almost no CPU).
   Its page stays exactly as it was and wakes the instant you open it. Tabs that are playing sound, being recorded or still loading are never frozen. */
const FREEZE_AFTER_MS = 60 * 1000;
function cdp(t, method, params) {
  const d = t.wc.debugger;
  try { if (!d.isAttached()) d.attach('1.3'); } catch (e) { return Promise.resolve(false); }
  return d.sendCommand(method, params || {}).then(() => true, () => false);
}
/* Screenshot of the WHOLE page, not just what is visible: the browser engine lays the page out at its full height and captures it in one go, so no scrolling or stitching is needed. Chrome limits one image to 16384 px, so a taller page is cut there and the toast says so. */
const pdfDocs = new Map();   // token -> file the user picked in "Open PDF file"
async function openPdfFile(file) {
  if (!file) { const r = await dialog.showOpenDialog(win, { title: 'Open PDF file', defaultPath: app.getPath('documents'), properties: ['openFile'], filters: [{ name: 'PDF', extensions: ['pdf'] }] }); if (r.canceled || !r.filePaths[0]) return { ok: false, cancelled: true }; file = r.filePaths[0]; }
  try {
    const st = fs.statSync(file); if (!st.isFile() || st.size > 300 * 1024 * 1024) throw new Error('not a usable file');
    const head = Buffer.alloc(1024); const fd = fs.openSync(file, 'r'); try { fs.readSync(fd, head, 0, 1024, 0); } finally { fs.closeSync(fd); }
    if (!head.toString('latin1').includes('%PDF-')) throw new Error('that does not look like a PDF');
    const tok = require('crypto').randomBytes(12).toString('hex'); pdfDocs.set(tok, file);
    createTab({ url: 'silo-pdf://doc/' + tok + '/' + encodeURIComponent(path.basename(file)), container: 'iso', force: true });
    return { ok: true };
  } catch (e) { toUi('toast', 'Could not open that PDF: ' + String(e.message || e).slice(0, 100)); return { ok: false }; }
}
/* ---- PDF tools: organize pages (merge, split, delete, reorder, insert), convert to Word or text, OCR ----
   They run in their own window (ui/pdftools.html). The PDFs are read here and handed over; nothing is uploaded anywhere. */
const PDF_EXT_ID = 'mhjfbmdgcfjbbpaeojofohoefgiehjai';   // Chromium's built-in PDF viewer
const isPdfUrl = u => { try { return /^silo-pdf:\/\/doc\//.test(u || '') || /\.pdf$/i.test(new URL(u).pathname); } catch (e) { return false; } };
function updPdf(tab) {
  if (tab.wc.isDestroyed()) return; let v = isPdfUrl(tab.url);
  if (!v) { try { v = tab.wc.mainFrame.framesInSubtree.some(f => f.url.includes(PDF_EXT_ID)); } catch (e) { /* frame gone */ } }
  if (!!tab.isPdf !== v) { tab.isPdf = v; pushState(); }
}
const PDF_MAX = 300 * 1024 * 1024;
/* Fetch a PDF the tab is showing. Every redirect is a new request that is checked first: a public page must not be able to bounce this download to a device on your own network (a router, a printer, an internal server). Returns the bytes. */
function fetchPdfSafe(ses, url, maxBytes) {
  return new Promise((resolve, reject) => {
    const startPrivate = policy.isPrivateHost(policy.hostOf(url)); let done = false, req = null;
    const fail = e => { if (done) return; done = true; try { req && req.abort(); } catch (x) { /* already over */ } reject(e instanceof Error ? e : new Error(String(e))); };
    const check = async raw => {
      const u = new URL(raw); if (!/^https?:$/.test(u.protocol)) throw new Error('That address is not a web address.');
      if (startPrivate) return;
      let priv = policy.isPrivateHost(u.hostname);
      if (!priv && !require('net').isIP(u.hostname.replace(/^\[|\]$/g, ''))) { try { const r = await ses.resolveHost(u.hostname); priv = (r.endpoints || []).some(e => policy.isPrivateHost(e.address)); } catch (e) { /* the request fails on its own */ } }
      if (priv) throw new Error('That PDF points to a device on your own network, so Silos did not fetch it.');
    };
    const go = async (target, hop) => {
      if (hop > 5) return fail(new Error('The PDF address redirects too many times.'));
      try { await check(target); } catch (e) { return fail(e); }
      if (done) return;
      let r; try { r = require('electron').net.request({ url: target, session: ses, redirect: 'manual', useSessionCookies: true }); } catch (e) { return fail(e); }
      req = r;
      r.on('redirect', (status, method, redirectUrl) => { try { r.abort(); } catch (e) { /* fine */ } go(redirectUrl, hop + 1); });
      r.on('response', res => {
        if (res.statusCode < 200 || res.statusCode >= 300) return fail(new Error('The PDF could not be downloaded (' + res.statusCode + ').'));
        const cl = res.headers['content-length']; if ((+(Array.isArray(cl) ? cl[0] : cl) || 0) > maxBytes) return fail(new Error('That PDF is too large.'));
        const chunks = []; let got = 0;   // read at most maxBytes, even if the server never says how long the file is
        res.on('data', c => { got += c.length; if (got > maxBytes) return fail(new Error('That PDF is too large.')); chunks.push(Buffer.from(c)); });
        res.on('end', () => { if (!done) { done = true; resolve(Buffer.concat(chunks)); } });
        res.on('error', fail);
      });
      r.on('error', e => { if (req === r) fail(e); });
      r.end();
    };
    go(url, 0);
  });
}
async function pdfBytesOf(t) {
  const u = t.url || ''; let buf, name;
  if (/^silo-pdf:/.test(u)) { const f = pdfDocs.get(u.split('/')[3]); if (!f) throw new Error('That PDF is no longer available. Open it again.'); buf = fs.readFileSync(f); name = path.basename(f); }
  else if (/^https?:/i.test(u)) {
    buf = await fetchPdfSafe(t.ses, u, PDF_MAX); let nm = ''; try { nm = decodeURIComponent(path.basename(new URL(u).pathname)); } catch (e) { /* keep empty */ }
    name = /\.pdf$/i.test(nm) ? nm : (policy.hostOf(u) || 'document') + '.pdf';
  } else throw new Error('Open a PDF first.');
  if (buf.length > PDF_MAX || !buf.slice(0, 1024).toString('latin1').includes('%PDF-')) throw new Error('That is not a PDF Silos can read.');
  return { name: media.safeName(name) || 'document.pdf', buf };
}
/* The PDF tools window loads its page, scripts, fonts and OCR data through silo-app://app/..., which serves ONLY a short list of bundled folders. That way the window has no file: access at all
   (a file: page could read any file on the PC), even if a hostile PDF ever got code running inside the PDF reader library. */
const APP_ALLOW = ['ui/pdftools.html', 'ui/pdftools.js', 'ui/pdftools.css', 'node_modules/pdfjs-dist/build/', 'node_modules/pdfjs-dist/cmaps/', 'node_modules/pdfjs-dist/standard_fonts/', 'node_modules/tesseract.js/dist/', 'node_modules/tesseract.js-core/', 'node_modules/@tesseract.js-data/eng/'];
const APP_MIME = { html: 'text/html; charset=utf-8', js: 'text/javascript', mjs: 'text/javascript', css: 'text/css', wasm: 'application/wasm', gz: 'application/octet-stream', bcmap: 'application/octet-stream', pfb: 'application/octet-stream', ttf: 'font/ttf', json: 'application/json' };
function serveApp(req) {
  try {
    const u = new URL(req.url); if (u.host !== 'app') return new Response('Not found', { status: 404 });
    const rel = decodeURIComponent(u.pathname).replace(/^\/+/, '');
    if (rel.includes('..') || rel.includes('\\') || rel.includes('\0') || !APP_ALLOW.some(a => rel === a || (a.endsWith('/') && rel.startsWith(a)))) return new Response('Not found', { status: 404 });
    const file = path.join(__dirname, rel), real = fs.existsSync(file) ? file : null; if (!real || fs.statSync(real).isDirectory()) return new Response('Not found', { status: 404 });
    return new Response(fs.readFileSync(real), { headers: { 'content-type': APP_MIME[path.extname(rel).slice(1).toLowerCase()] || 'application/octet-stream', 'cache-control': 'no-store' } });
  } catch (e) { return new Response('Error', { status: 500 }); }
}
let ptWin = null, ptDocs = new Map(), ptSeq = 0, ptPending = [], ptMode = 'pages';
const ptOk = e => !!ptWin && !ptWin.isDestroyed() && e.sender === ptWin.webContents;
const ptDesc = d => ({ id: d.id, name: d.name, bytes: d.buf });
async function openPdfTools(mode, tab, files) {
  const list = [];
  try {
    if (tab && tab.isPdf) { const d = await pdfBytesOf(tab); const doc = { id: ++ptSeq, name: d.name, buf: d.buf }; ptDocs.set(doc.id, doc); list.push(doc); }
    for (const f of files || []) { const b = fs.readFileSync(f); if (b.length > PDF_MAX || !b.slice(0, 1024).toString('latin1').includes('%PDF-')) continue; const doc = { id: ++ptSeq, name: path.basename(f), buf: b }; ptDocs.set(doc.id, doc); list.push(doc); }
  } catch (e) { toUi('toast', String(e.message || e).slice(0, 120)); if (!list.length && mode !== 'pages') return false; }
  if (ptWin && !ptWin.isDestroyed()) { ptWin.webContents.send('pdft:add', { docs: list.map(ptDesc), mode }); ptWin.show(); ptWin.focus(); return true; }
  ptPending = list.map(ptDesc); ptMode = mode;
  const z = ptWin = new BrowserWindow({ parent: win, width: 1120, height: 780, minWidth: 640, minHeight: 420, title: 'PDF tools', show: false, autoHideMenuBar: true, backgroundColor: '#e9eef3',
    webPreferences: { preload: path.join(__dirname, 'ui', 'pdftools-preload.js'), sandbox: true, contextIsolation: true, nodeIntegration: false } });
  z.setMenuBarVisibility(false); z.webContents.on('will-navigate', ev => ev.preventDefault()); z.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
  z.webContents.on('render-process-gone', (e, d) => { if (d.reason !== 'clean-exit') { toUi('toast', 'The PDF tools stopped (a very large or damaged PDF?). Nothing was changed.'); if (!z.isDestroyed()) z.destroy(); } });
  z.once('ready-to-show', () => { if (z.isDestroyed() || (TEST && process.env.MTL_SHOW !== '1')) return; z.show(); });
  z.on('closed', () => { if (ptWin === z) { ptWin = null; ptDocs = new Map(); ptPending = []; } });
  z.loadURL('silo-app://app/ui/pdftools.html');
  return true;
}
function pdfMenu(tab) {
  const t = tab || act(), on = !!(t && t.isPdf);
  return Menu.buildFromTemplate([
    { label: 'Organize pages (merge, split, delete, reorder)\u2026', click: () => openPdfTools('pages', t) },
    { label: 'Convert to Word (.docx)\u2026', enabled: on, click: () => openPdfTools('convert', t) },
    { label: 'Extract text, with OCR for scans\u2026', enabled: on, click: () => openPdfTools('convert', t) },
    { type: 'separator' }, { label: 'Open PDF file\u2026', click: () => openPdfFile() }]);
}
const ptSave = async (title, name, ext, data) => {
  if (TEST && process.env.SILO_PDFT_DIR) { const f = path.join(process.env.SILO_PDFT_DIR, name); fs.writeFileSync(f, data); return { ok: true, path: f }; }   // tests: no dialog
  const r = await saveDialog(win, { title, defaultPath: name, filters: [{ name: ext.toUpperCase(), extensions: [ext] }] });
  if (r.canceled || !r.filePath) return { ok: false, cancelled: true };
  const file = new RegExp('\\.' + ext + '$', 'i').test(r.filePath) ? r.filePath : r.filePath + '.' + ext; fs.writeFileSync(file, data); noteSaved(file); return { ok: true, path: file };
};
function noteSaved(file) { try { const n = fs.statSync(file).size; downloads.unshift({ id: ++dlSeq, name: path.basename(file), kind: 'file', state: 'completed', received: n, total: n, path: file, error: '' }); pushState(); toUi('dl-done'); } catch (e) { /* ignore */ } }
const baseName = n => String(n || 'document').replace(/\.pdf$/i, '').replace(/[^\w .\-()]+/g, '_').slice(0, 80) || 'document';
function ptSources(order) {
  const ids = []; for (const it of order) if (!it.blank && !ids.includes(it.doc)) ids.push(it.doc);
  const sources = ids.map(id => { const d = ptDocs.get(id); if (!d) throw new Error('A document is no longer loaded.'); return d.buf; });
  return { sources, order: order.map(it => it.blank ? { blank: true, w: it.w, h: it.h } : { src: ids.indexOf(it.doc), page: it.page, rotate: it.rotate }) };
}
ipcMain.handle('pdft:init', e => { if (!ptOk(e)) return { docs: [], mode: 'pages' }; const d = ptPending; ptPending = []; return { docs: d, mode: ptMode }; });
ipcMain.handle('pdft:add-dialog', async e => {
  if (!ptOk(e)) return []; const r = await dialog.showOpenDialog(ptWin, { title: 'Add PDF files', defaultPath: app.getPath('documents'), properties: ['openFile', 'multiSelections'], filters: [{ name: 'PDF', extensions: ['pdf'] }] });
  const out = []; for (const f of r.canceled ? [] : r.filePaths) { try { const b = fs.readFileSync(f); if (b.length > PDF_MAX || !b.slice(0, 1024).toString('latin1').includes('%PDF-')) continue; const doc = { id: ++ptSeq, name: path.basename(f), buf: b }; ptDocs.set(doc.id, doc); out.push(ptDesc(doc)); } catch (er) { /* skip */ } }
  return out;
});
ipcMain.handle('pdft:compose', async (e, order, name) => {
  if (!ptOk(e)) return { ok: false, msg: 'not allowed' };
  try { const s = ptSources(order), data = await require('./src/pdfcompose').compose(s.sources, s.order); return await ptSave('Save as new PDF', baseName(name) + '-new.pdf', 'pdf', data); }
  catch (er) { return { ok: false, msg: String(er.message || er).slice(0, 140) }; }
});
ipcMain.handle('pdft:split', async (e, groups, name) => {
  if (!ptOk(e)) return { ok: false, msg: 'not allowed' };
  try {
    if (!Array.isArray(groups) || !groups.length || groups.length > 2000) return { ok: false, msg: 'nothing to split' };
    const r = TEST && process.env.SILO_PDFT_DIR ? { filePaths: [process.env.SILO_PDFT_DIR] } : await dialog.showOpenDialog(ptWin, { title: 'Choose a folder for the split files', defaultPath: await startDir(ptWin) || app.getPath('downloads'), properties: ['openDirectory', 'createDirectory'] });
    if (r.canceled || !r.filePaths[0]) return { ok: false, cancelled: true };
    const bad = writeProblem(path.join(r.filePaths[0], 'x.pdf')); if (bad) return { ok: false, msg: 'Silos cannot save in that folder. ' + whyNot(bad) + ' Choose another one.' }; if (!TEST) lastDir = r.filePaths[0];
    const base = baseName(name), pad = String(groups.length).length; let n = 0;
    for (const g of groups) { const s = ptSources(g), data = await require('./src/pdfcompose').compose(s.sources, s.order); const out = media.uniquePath(r.filePaths[0], base + '-part-' + String(++n).padStart(pad, '0'), '.pdf', fs.existsSync); fs.writeFileSync(out, data); noteSaved(out); }
    return { ok: true, path: r.filePaths[0], msg: 'Saved ' + n + ' file(s) in ' + r.filePaths[0] };
  } catch (er) { return { ok: false, msg: String(er.message || er).slice(0, 140) }; }
});
const ptPages = pages => { if (!Array.isArray(pages) || !pages.length || pages.length > 5000) throw new Error('There are no pages to convert.'); return pages.map(p => typeof p.ocr === 'string' ? { ocr: p.ocr.slice(0, 2e6), width: +p.width, height: +p.height } : { width: +p.width, height: +p.height, items: (Array.isArray(p.items) ? p.items : []).slice(0, 200000).map(i => ({ str: String(i.str).slice(0, 2000), x: +i.x, y: +i.y, w: +i.w, h: +i.h, bold: !!i.bold, italic: !!i.italic })) }); };
ipcMain.handle('pdft:docx', async (e, p) => {
  if (!ptOk(e)) return { ok: false, msg: 'not allowed' };
  try {
    const pages = ptPages(p.pages), L = require('./src/pdflayout').layoutDocument(pages);
    if (!L.hasText) return { ok: false, msg: 'No text was found in this PDF, and OCR is not available for it.' };
    const data = require('./src/docx').buildDocx(L.blocks, { pageW: pages[0].width, pageH: pages[0].height });
    return await ptSave('Save as Word document', baseName(p.name) + '.docx', 'docx', data);
  } catch (er) { return { ok: false, msg: String(er.message || er).slice(0, 140) }; }
});
ipcMain.handle('pdft:text', async (e, p) => {
  if (!ptOk(e)) return { ok: false, msg: 'not allowed' };
  try {
    const L = require('./src/pdflayout'), lay = L.layoutDocument(ptPages(p.pages));
    if (!lay.hasText) return { ok: false, msg: 'No text was found in this PDF, and OCR is not available for it.' };
    return await ptSave('Save as text', baseName(p.name) + '.txt', 'txt', Buffer.from('\ufeff' + L.blocksToText(lay.blocks).replace(/\n/g, '\r\n'), 'utf8'));
  } catch (er) { return { ok: false, msg: String(er.message || er).slice(0, 140) }; }
});
ipcMain.handle('pdft:assets', e => {
  if (!ptOk(e)) return { ok: false, langDir: '' };
  const dir = path.join(__dirname, 'node_modules', '@tesseract.js-data', 'eng', '4.0.0_best_int');
  return fs.existsSync(path.join(dir, 'eng.traineddata.gz')) ? { ok: true, langDir: 'silo-app://app/node_modules/@tesseract.js-data/eng/4.0.0_best_int' } : { ok: false, langDir: '' };
});
ipcMain.on('pdft:close', e => { if (ptOk(e)) ptWin.close(); });
handle('pdf:menu', () => { const t = act(); pdfMenu(t).popup({ window: win }); return true; });
/* Print the page with the system print dialog, or save it as a PDF (a Save dialog first). Both use the page as it is shown now, with its backgrounds. */
function printPage(t) {
  if (!t || t.wc.isDestroyed() || t.special) { toUi('toast', 'Open a web page first, then print it.'); return false; }
  t.wc.print({ silent: false, printBackground: true }, (ok, why) => { if (!ok && why && !/cancel/i.test(why)) toUi('toast', 'Could not print: ' + String(why).slice(0, 100)); });
  return true;
}
async function savePagePdf(t, pathOverride) {
  if (!t || t.wc.isDestroyed() || t.special) { toUi('toast', 'Open a web page first, then save it as a PDF.'); return { ok: false }; }
  try {
    const site = siteName(t.url), ttl = String(t.title || '').trim(), base = media.safeName(ttl && ttl.toLowerCase().includes(site.split('.')[0].toLowerCase()) ? ttl : (ttl ? site + ' - ' + ttl : site)).slice(0, 100) || 'page';
    let file = pathOverride;
    if (!file) { const r = await saveDialog(win, { title: 'Save page as PDF', properties: isAnon(act()) ? ['dontAddToRecent'] : [], defaultPath: base + '.pdf', filters: [{ name: 'PDF', extensions: ['pdf'] }] }); if (r.canceled || !r.filePath) return { ok: false, cancelled: true }; file = /\.pdf$/i.test(r.filePath) ? r.filePath : r.filePath + '.pdf'; }
    const data = await t.wc.printToPDF({ printBackground: true, preferCSSPageSize: true });
    fs.writeFileSync(file, data); const n = data.length;
    downloads.unshift({ id: ++dlSeq, name: path.basename(file), kind: 'file', state: 'completed', received: n, total: n, path: file, error: '' }); pushState(); toUi('dl-done');
    toUi('toast', 'Saved ' + path.basename(file) + '.');
    return { ok: true, path: file };
  } catch (e) { if (e && e.code && !pathOverride) saveFailed('', e); else toUi('toast', 'Could not save the PDF: ' + String(e.message || e).slice(0, 100)); return { ok: false }; }
}
const JPG_MAX = 65000;   // a JPG cannot be taller than about 65,500 pixels
const SHOT_MAX = 16384, SHOT_AREA = 60e6, SHOT_TAIL = 700, SHOT_SLICES = 600, SHOT_BYTES = 8e9;
/* The little viewer that shows what was captured: crop, copy to the clipboard, or save to Downloads. Nothing is written to disk until you press Save. */
let shotWin = null, shotData = null;
const shotOk = e => !!shotWin && !shotWin.isDestroyed() && e.sender === shotWin.webContents;
function openShotViewer(png, tab, cut, full, pagePx) {
  if (TEST) { global.__lastShot = png; global.__lastFull = full; }
  if (shotWin && !shotWin.isDestroyed()) shotWin.close();
  rmShotDir(); shotData = { png, host: siteName(tab.url), cut, full: full || null, pagePx: pagePx || 0 };
  const z = shotWin = new BrowserWindow({ parent: win, width: 980, height: 740, minWidth: 560, minHeight: 360, title: 'Screenshot', show: false, autoHideMenuBar: true, backgroundColor: '#e9eef3',
    webPreferences: { preload: path.join(__dirname, 'ui', 'shot-preload.js'), sandbox: true, contextIsolation: true, nodeIntegration: false } });
  z.setMenuBarVisibility(false);
  z.webContents.on('will-navigate', ev => ev.preventDefault()); z.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
  z.once('ready-to-show', () => { if (z.isDestroyed() || (TEST && process.env.MTL_SHOW !== '1')) return; z.show(); });
  z.on('closed', () => { if (shotWin === z) { shotWin = null; rmShotDir(); shotData = null; } });
  z.loadFile(path.join(__dirname, 'ui', 'shot.html'));
}
ipcMain.handle('shot:get', e => { if (!shotOk(e) || !shotData) return null; const f = shotData.full;
  return { png: shotData.png, cut: shotData.cut, parts: f ? Math.ceil(f.files.length / f.perPart) : 1, jpgs: f ? jpgGroups(f).length : 1, scale: f ? f.w / f.prevW : 1, fullW: f ? f.w : 0, fullH: f ? f.heights.reduce((a, b) => a + b, 0) : 0 }; });
/* A long page is previewed reduced; this cuts the chosen area (fractions of the preview) out of the full-resolution slices. */
ipcMain.handle('shot:crop', async (e, fx, fy, fw, fh) => {
  if (!shotOk(e) || !shotData || !shotData.full) return { ok: false, msg: 'not available' };
  try {
    const f = shotData.full, H = f.heights.reduce((a, b) => a + b, 0), cl = v => Math.min(1, Math.max(0, +v || 0));
    const x0 = Math.round(cl(fx) * f.w), y0 = Math.round(cl(fy) * H), w = Math.max(1, Math.min(f.w - x0, Math.round(cl(fw) * f.w))), h = Math.max(1, Math.min(H - y0, Math.round(cl(fh) * H)));
    if (w * h > 150e6) return { ok: false, msg: 'That area is too large to cut at full size. Select a smaller area.' };
    const out = Buffer.allocUnsafe(w * h * 4); let top = 0, off = 0;
    for (let i = 0; i < f.files.length; i++) {
      const sh = f.heights[i], a = Math.max(y0, top), b = Math.min(y0 + h, top + sh);
      if (b > a) { await tick(); const im = nativeImage.createFromBuffer(fs.readFileSync(f.files[i])).crop({ x: x0, y: a - top, width: w, height: b - a }), bmp = im.toBitmap(); bmp.copy(out, off); off += bmp.length; }
      top += sh;
    }
    return { ok: true, png: nativeImage.createFromBitmap(out.subarray(0, off), { width: w, height: Math.round(off / (w * 4)) }).toPNG() };
  } catch (er) { return { ok: false, msg: String(er.message || er).slice(0, 100) }; }
});
const tick = () => new Promise(r => setImmediate(r));   // let the window answer Windows between heavy steps (no 'not responding')
/* A reduced picture of the whole long page for the viewer (full-resolution slices stay on disk for Save and Crop). */
async function buildPreview(files, W) {
  const pw = Math.min(W, 1200), bmps = []; let ph = 0;
  for (const fp of files) { await tick(); const im = nativeImage.createFromBuffer(fs.readFileSync(fp)), sz = im.getSize(), r = im.resize({ width: pw, height: Math.max(1, Math.round(sz.height * pw / W)), quality: 'good' }), rs = r.getSize(); bmps.push(r.toBitmap()); ph += rs.height; }
  const all = Buffer.concat(bmps);
  return { png: nativeImage.createFromBitmap(all, { width: pw, height: ph }).toPNG(), pw, ph };
}
/* A long page is taken in slices kept as temporary files (not in memory) so there is no practical length limit. They are deleted when the viewer closes, and any left by a crash are swept at start-up. */
/* The site's name for file names: the address without 'www.' (interia.pl). */
const siteName = u => (policy.hostOf(u) || 'page').replace(/^www\./i, '');
const SHOT_TMP = path.join(app.getPath('temp'), 'silos-shot-');
function rmShotDir() { if (shotData && shotData.full && shotData.full.dir) { try { fs.rmSync(shotData.full.dir, { recursive: true, force: true }); } catch (e) { /* ignore */ } shotData.full = null; } }
function openNewWindow(url) {
  try {
    const dir = fs.mkdtempSync(path.join(require('os').tmpdir(), 'silos-win-'));
    const args = (app.isPackaged ? [] : [app.getAppPath()]).concat(['--silo-window', '--user-data-dir=' + dir]); if (TEST && process.env.SILO_WIN_EXTRA) args.push(...process.env.SILO_WIN_EXTRA.split(' '));
    if (url && /^https?:\/\//i.test(url)) args.push(url);
    spawn(process.execPath, args, { detached: true, stdio: 'ignore', shell: false }).unref();
  } catch (e) { toUi('toast', 'Could not open a new window: ' + String(e.message || e).slice(0, 100)); }
}
/* A separate window leaves nothing behind: after it has closed, its temporary folder is deleted by a small helper that waits for the files to be released. Old folders from crashed windows are cleaned at start. */
function eraseWindowDir() {
  if (!WINDOW_DIR || !/silos-win-/.test(WINDOW_DIR)) return;
  try { if (process.platform === 'win32') spawn('cmd.exe', ['/d', '/s', '/c', '"for /l %i in (1,1,20) do @(rmdir /s /q "' + WINDOW_DIR + '" 2>nul & if not exist "' + WINDOW_DIR + '" exit /b & ping -n 3 127.0.0.1 >nul)"'], { detached: true, stdio: 'ignore', windowsHide: true, shell: false, windowsVerbatimArguments: true }).unref(); else spawn('sh', ['-c', 'sleep 5; rm -rf "$0"', WINDOW_DIR], { detached: true, stdio: 'ignore', shell: false }).unref(); } catch (e) { /* the sweep at the next start gets it */ }
}
function sweepWindowDirs() { try { const base = require('os').tmpdir(); for (const n of fs.readdirSync(base)) { if (!/^silos-win-/.test(n)) continue; const p = path.join(base, n); try { if (Date.now() - fs.statSync(p).mtimeMs > 2 * 86400e3 && p !== WINDOW_DIR) { try { fs.rmSync(path.join(p, 'lockfile'), { force: true }); } catch (e) { continue; } fs.rmSync(p, { recursive: true, force: true }); } } catch (e) { /* in use */ } } } catch (e) { /* ignore */ } }
function sweepShotTmp() { try { const base = path.dirname(SHOT_TMP); for (const n of fs.readdirSync(base)) if (n.startsWith('silos-shot-')) fs.rmSync(path.join(base, n), { recursive: true, force: true }); } catch (e) { /* ignore */ } }
app.on('will-quit', () => { rmShotDir(); eraseWindowDir(); try { fs.rmSync(SHORTCUT_DIR(), { recursive: true, force: true }); } catch (err) { /* ignore */ } });
/* Stack full-width PNG slices (top to bottom) into one PNG. */
function stitchPngs(bufs) {
  if (bufs.length === 1) return bufs[0];
  const parts = bufs.map(b => { const im = nativeImage.createFromBuffer(b); return { sz: im.getSize(), bmp: im.toBitmap() }; });
  const W = parts[0].sz.width, H = parts.reduce((s, p) => s + p.sz.height, 0), all = Buffer.allocUnsafe(W * H * 4); let off = 0;
  for (const p of parts) { if (p.sz.width !== W) throw new Error('the slices do not line up'); p.bmp.copy(all, off); off += p.bmp.length; p.bmp = null; }
  return nativeImage.createFromBitmap(all, { width: W, height: H }).toPNG();
}
/* A JPG takes as much of the page as the format allows (usually all of it), so a long page is one file. The slices are read one at a time into one picture. */
function jpgGroups(f) {
  const groups = []; let g = null;
  f.files.forEach((fp, i) => { const h = f.heights[i]; if (!g || g.h + h > JPG_MAX || f.w * (g.h + h) > 5e8) groups.push(g = { h: 0, files: [], heights: [] }); g.h += h; g.files.push(fp); g.heights.push(h); });
  return groups;
}
async function jpgOf(g, w) {
  const all = Buffer.alloc(w * g.h * 4); let off = 0;
  for (let i = 0; i < g.files.length; i++) { await tick(); const bmp = nativeImage.createFromBuffer(fs.readFileSync(g.files[i])).toBitmap(); if (bmp.length !== w * g.heights[i] * 4) throw new Error('the slices do not line up'); bmp.copy(all, off); off += bmp.length; }
  const j = nativeImage.createFromBitmap(all, { width: w, height: g.h }).toJPEG(90); if (!j.length) throw new Error('the picture is too large'); return j;
}
/* PNG: the slices are joined on disk into one file of any height, without unpacking the picture into memory (src/pngjoin.js). Slices that were stored differently (the trimmed last one) are first written the same way. */
async function savePngWhole(f, out) {
  const J = require('./src/pngjoin'); let files = f.files;
  if (!J.sameKind(files)) { files = []; for (let i = 0; i < f.files.length; i++) { await tick(); const fp = path.join(f.dir, 'n' + String(i).padStart(4, '0') + '.png'); fs.writeFileSync(fp, nativeImage.createFromBuffer(fs.readFileSync(f.files[i])).toPNG()); files.push(fp); } }
  return J.joinPngs(files, f.heights, out, i => toUi('toast', 'Saving one long picture\u2026 ' + (i + 1) + ' of ' + files.length));
}
/* The whole long page: one PDF (a page per slice, no size limit) or full-resolution numbered parts. */
/* Where to save a screenshot: asks, starting in the folder used last. Null when cancelled. */
async function askShotPath(fmt) {
  const ext = fmt === 'pdf1' ? '.pdf' : '.' + fmt, base = media.safeName(shotData ? shotData.host : 'page') + ' screenshot ' + new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-');
  const dir = await startDir(shotWin || win); if (!dir) return null;
  if (TEST && !process.env.SILO_SHOT_ASK) return { dir, base, ext, exact: '' };
  const r = await saveDialog(shotWin || win, { title: 'Save screenshot as', defaultPath: path.join(dir, base + ext), filters: [{ name: ext.slice(1).toUpperCase(), extensions: ext === '.jpg' ? ['jpg', 'jpeg'] : [ext.slice(1)] }] });
  if (r.canceled || !r.filePath) return null;
  const ok = path.extname(r.filePath).toLowerCase() === ext || (ext === '.jpg' && /\.jpeg$/i.test(r.filePath)), name = path.basename(r.filePath);
  return { dir: path.dirname(r.filePath), base: ok ? name.slice(0, -path.extname(name).length) : name, ext, exact: ok ? r.filePath : '' };   // the dialog asked about replacing exactly this file, no other
}
const shotOut = (to, name, ext) => to.exact && name === to.base ? to.exact : media.uniquePath(to.dir, name, ext, fs.existsSync);
async function shotSaveWhole(fmt, to) {
  const f = shotData.full, rd = p => fs.readFileSync(p), base = to.base, files = [];
  const write = (name, ext, b) => { const out = shotOut(to, name, ext); fs.writeFileSync(out, b); files.push({ out, n: b.length }); };
  if (fmt === 'pdf') {
    const pages = [], q = f.files.length > 60 ? 75 : 90, ph = Math.max(200, shotData.pagePx || Math.round(f.w * A4_RATIO)), H = f.heights.reduce((x, y) => x + y, 0);
    for (let y0 = 0; y0 < H;) {   // a page is cut from the slices it spans, so a page never breaks where two slices meet
      await tick(); let h = Math.min(ph, H - y0); if (H - (y0 + h) < Math.round(ph * 0.08)) h = H - y0; toUi('toast', 'Saving\u2026 page ' + (pages.length + 1));
      const bmps = []; let top = 0;
      for (let i = 0; i < f.files.length; i++) { const sh = f.heights[i], a0 = Math.max(y0, top), b0 = Math.min(y0 + h, top + sh); if (b0 > a0) { const im = nativeImage.createFromBuffer(rd(f.files[i])); bmps.push((a0 === top && b0 === top + sh ? im : im.crop({ x: 0, y: a0 - top, width: f.w, height: b0 - a0 })).toBitmap()); } top += sh; }
      const all = Buffer.concat(bmps); pages.push({ jpeg: nativeImage.createFromBitmap(all, { width: f.w, height: h }).toJPEG(q), w: f.w, h }); y0 += h;
    }
    write(base, '.pdf', require('./src/pdf').buildImagePdf(pages));
  } else if (fmt === 'pdf1') {
    const strips = [], q = f.files.length > 60 ? 75 : 90;   // very many slices: smaller JPEGs keep the file buildable
    for (const fp of f.files) { await tick(); toUi('toast', 'Saving\u2026 ' + (strips.length + 1) + ' of ' + f.files.length); const im = nativeImage.createFromBuffer(rd(fp)), sz = im.getSize(); strips.push({ jpeg: im.toJPEG(q), w: sz.width, h: sz.height }); }
    write(base, '.pdf', require('./src/pdf').buildLongPdf(strips));
  } else if (fmt === 'png') {
    const out = shotOut(to, base, '.png'); files.push({ out, n: await savePngWhole(f, out) });
  } else if (fmt === 'jpg' && require('os').freemem() > Math.max(...jpgGroups(f).map(g => g.h)) * f.w * 4 * 2.5) {   // with little free memory the smaller parts below are used
    const gs = jpgGroups(f); toUi('toast', 'Saving one long picture\u2026'); await new Promise(r => setTimeout(r, 30));
    for (let k = 0; k < gs.length; k++) write(base + (gs.length > 1 ? '-part' + (k + 1) : ''), '.jpg', await jpgOf(gs[k], f.w));
  } else {
    for (let i = 0, k = 1; i < f.files.length; i += f.perPart, k++) { await tick(); toUi('toast', 'Saving part ' + k + '\u2026'); write(base + '-part' + k, '.' + fmt, shotConvert(stitchPngs(f.files.slice(i, i + f.perPart).map(rd)), fmt)); }
  }
  for (const x of files) downloads.unshift({ id: ++dlSeq, name: path.basename(x.out), kind: 'file', state: 'completed', received: x.n, total: x.n, path: x.out, error: '' });
  pushState(); toUi('dl-done');
  return { ok: true, name: path.basename(files[0].out), path: files[0].out, count: files.length };
}
/* Cut a picture into A4-shaped pages (the page is as tall as an A4 sheet is for this picture's width). A sliver at the end joins the last page instead of making a page of its own. */
const A4_RATIO = 842 / 595;
/* the page length in picture pixels: the long page (so many window-heights), but never taller than a PDF page may be (14400 pt at 595 pt wide) */
const pagePxFor = (picW, cssW, pageCss) => Math.max(400, Math.min(Math.round(pageCss * picW / Math.max(1, cssW)), Math.floor(14400 * picW / 595)));
function paginateJpeg(img, q, pagePx) {
  const sz = img.getSize(), ph = Math.max(200, pagePx || Math.round(sz.width * A4_RATIO)), out = [];
  for (let y = 0; y < sz.height;) {
    let h = Math.min(ph, sz.height - y); if (sz.height - (y + h) < Math.round(ph * 0.08)) h = sz.height - y;
    out.push({ jpeg: (y === 0 && h === sz.height ? img : img.crop({ x: 0, y, width: sz.width, height: h })).toJPEG(q), w: sz.width, h }); y += h;
  }
  return out;
}
/* PNG (as captured), JPG, GIF (256 colours) or PDF (A4 wide, cut into pages if very tall). */
function shotConvert(png, fmt) {
  if (fmt === 'png') return png;
  const img = nativeImage.createFromBuffer(png); if (img.isEmpty()) throw new Error('that is not a picture');
  const sz = img.getSize();
  if (fmt === 'jpg') { if (sz.height > JPG_MAX) throw new Error('this picture is too tall for a JPG. Choose PDF or PNG.'); return img.toJPEG(92); }
  if (fmt === 'gif') return require('./src/gif').encodeGif(img.toBitmap(), sz.width, sz.height);
  if (fmt === 'pdf') return require('./src/pdf').buildImagePdf(paginateJpeg(img, 90, shotData && shotData.pagePx));   // long pages of the length chosen at capture (A4-shaped when unknown)
  const strips = []; for (let y = 0; y < sz.height; y += 15000) { const h = Math.min(15000, sz.height - y); strips.push({ jpeg: (y === 0 && h === sz.height ? img : img.crop({ x: 0, y, width: sz.width, height: h })).toJPEG(92), w: sz.width, h }); }
  return require('./src/pdf').buildLongPdf(strips);   // 'pdf1': one long page, no breaks
}
ipcMain.handle('shot:save', async (e, buf, fmt, whole) => {
  if (!shotOk(e)) return { ok: false, msg: 'not allowed' };
  fmt = ['png', 'jpg', 'gif', 'pdf', 'pdf1'].includes(fmt) ? fmt : 'png';
  try {
    const long = whole === true && shotData && shotData.full;
    const src = long ? null : Buffer.from(buf); if (!long && (!src.length || src.length > 200 * 1024 * 1024 || src.readUInt32BE(0) !== 0x89504e47)) return { ok: false, msg: 'that is not a picture' };
    const to = await askShotPath(fmt); if (!to) return { ok: false, cancelled: true };
    if (long) return Object.assign(await shotSaveWhole(fmt, to), { folder: path.basename(to.dir) || to.dir });
    const b = shotConvert(src, fmt);
    const out = shotOut(to, to.base, to.ext);
    fs.writeFileSync(out, b); const n = b.length;
    downloads.unshift({ id: ++dlSeq, name: path.basename(out), kind: 'file', state: 'completed', received: n, total: n, path: out, error: '' }); pushState(); toUi('dl-done');
    return { ok: true, name: path.basename(out), path: out, folder: path.basename(to.dir) || to.dir };
  } catch (er) { return { ok: false, msg: String(er.message || er).slice(0, 100) }; }
});
ipcMain.handle('shot:copy', async (e, buf) => {
  if (!shotOk(e)) return { ok: false, msg: 'not allowed' };
  try {
    const b = Buffer.from(buf); if (!b.length || b.length > 200 * 1024 * 1024 || b.readUInt32BE(0) !== 0x89504e47) return { ok: false, msg: 'that is not a picture' };
    const { ClipboardItem } = require('electron');
    await clipboard.write([new ClipboardItem({ 'image/png': new Blob([b], { type: 'image/png' }) })]);
    return { ok: true };
  } catch (er) { return { ok: false, msg: String(er.message || er).slice(0, 100) }; }
});
ipcMain.on('shot:close', e => { if (shotOk(e)) shotWin.close(); });

/* Cut the blank rows off the bottom of a PNG: rows identical to the bottom row, never above minRows. Used for the margin captured past the page's reported height. */
function trimTail(buf, minRows) {
  try {
    const im = nativeImage.createFromBuffer(buf), sz = im.getSize(), bmp = im.toBitmap(), rowB = sz.width * 4, ref = bmp.subarray((sz.height - 1) * rowB, sz.height * rowB);
    let last = sz.height - 1;
    while (last > minRows && bmp.subarray(last * rowB, (last + 1) * rowB).equals(ref)) last--;
    const keep = Math.min(sz.height, Math.max(minRows, last + 1 + 12));   // a little breathing room under the last content
    if (keep >= sz.height) return buf;
    return im.crop({ x: 0, y: 0, width: sz.width, height: keep }).toPNG();
  } catch (e) { return buf; }
}
async function scrollThrough(d) {
  const js = '(async()=>{const wait=ms=>new Promise(r=>setTimeout(r,ms));const sy=scrollY,t0=Date.now();let h=0,still=0;' +
    'while(Date.now()-t0<30000&&still<2){const H=document.documentElement.scrollHeight;let y=0;while(y<H&&Date.now()-t0<30000){scrollTo({left:0,top:y,behavior:"instant"});await wait(280);y+=Math.max(300,innerHeight*0.8)}' +
    'scrollTo({left:0,top:document.documentElement.scrollHeight,behavior:"instant"});await wait(700);const nh=document.documentElement.scrollHeight;still=nh===h?still+1:0;h=nh}' +
    'scrollTo({left:0,top:0,behavior:"instant"});await wait(500);return sy})()';
  try { const r = await d.sendCommand('Runtime.evaluate', { expression: js, awaitPromise: true, returnByValue: true }); return r && r.result && typeof r.result.value === 'number' ? r.result.value : 0; } catch (e) { return 0; }
}
/* Web apps such as Outlook keep the page itself the size of the window and scroll a panel inside it, so "the whole page" is only what is visible. Find that panel (when the page itself does not scroll), scroll it through to load its content, and stretch it (and what holds it) to its full height for the capture. restoreScroller puts everything back. */
async function expandScroller(d) {
  const js = '(async()=>{const wait=ms=>new Promise(r=>setTimeout(r,ms));const de=document.documentElement;if(de.scrollHeight>innerHeight+8)return 0;' +
    'let best=null,bh=0;for(const e of document.body.querySelectorAll("*")){const cs=getComputedStyle(e);if(!/(auto|scroll)/.test(cs.overflowY))continue;const ex=e.scrollHeight-e.clientHeight;if(ex<60||e.clientHeight<innerHeight*0.35||e.clientWidth<innerWidth*0.3)continue;if(ex>bh){bh=ex;best=e}}' +
    'if(!best)return 0;let H=0,still=0;const t0=Date.now();while(Date.now()-t0<20000&&still<2){let y=0;while(y<best.scrollHeight&&Date.now()-t0<20000){best.scrollTop=y;await wait(250);y+=Math.max(300,best.clientHeight*0.8)}best.scrollTop=best.scrollHeight;await wait(600);const nh=best.scrollHeight;still=nh===H?still+1:0;H=nh}best.scrollTop=0;await wait(300);' +
    'const saved=[];const keep=(e)=>saved.push([e,e.style.cssText]);let n=best;const full=best.scrollHeight;' +
    'while(n&&n!==de){keep(n);if(n===best){n.style.setProperty("height",full+"px","important");n.style.setProperty("max-height","none","important");n.style.setProperty("overflow","visible","important")}else{const c=getComputedStyle(n);if(c.overflowY!=="visible"||c.overflowX!=="visible")n.style.setProperty("overflow","visible","important");if(c.position==="fixed"||c.position==="absolute"){}n.style.setProperty("height","auto","important");n.style.setProperty("max-height","none","important");n.style.setProperty("min-height","0","important")}n=n.parentElement}' +
    'keep(de);de.style.setProperty("height","auto","important");de.style.setProperty("overflow","visible","important");window.__siloRestore=saved;await wait(400);return full})()';
  try { const r = await d.sendCommand('Runtime.evaluate', { expression: js, awaitPromise: true, returnByValue: true }); return r && r.result && typeof r.result.value === 'number' ? r.result.value : 0; } catch (e) { return 0; }
}
async function restoreScroller(d) { try { await d.sendCommand('Runtime.evaluate', { expression: '(()=>{const s=window.__siloRestore||[];for(const [e,c] of s)e.style.cssText=c;window.__siloRestore=null;scrollTo(0,0)})()', returnByValue: true }); } catch (e) { /* page gone */ } }
/* The screenshot choices: what is visible now (the default), the entire document (up to 10 pages of the window's height), or an area you drag a box around. */
const SHOT_PAGES = 10, SCREENS_MAX = 200;
/* One "page" of a screenshot is a long page: 10 window-heights. "Up to 10 pages" is therefore up to 100 window-heights, saved as a PDF of up to 10 long pages. */
const SHOT_PAGE_WINDOWS = (TEST && +process.env.SILO_TEST_PAGE_WINDOWS) || 10;
const SHOT_KEY = (process.platform === 'darwin' ? 'Cmd' : 'Ctrl') + '+Shift+S';
const SHOT_CHOICES = [
  { label: 'Everything on screen now', mode: 'window', pic: 'screen', tip: 'One picture of the website exactly as you see it now, with all its panels. It does not scroll.' },
  { label: 'Entire page, top to bottom', mode: 'scroll:' + SCREENS_MAX, pic: 'page', tip: 'Scrolls through the whole page and joins it into one long picture, including what is off screen now. Keep the tab in front until it is done.' },
  { label: 'Only the first screens of a long page', lengths: [5, 10, 25].map(n => ({ n, mode: 'scroll:' + n })), pic: 'part', tip: 'Like Entire page, but it stops after 5, 10 or 25 screens. Good for pages that never end, such as news feeds.' },
  { label: 'Select an area\u2026', mode: 'area', pic: 'area', tip: 'Drag a box on the page. Only what is inside the box is captured.' },
  { label: 'Only the panel I clicked in', mode: 'panel', key: SHOT_KEY, pic: 'panel', tip: 'For sites made of panels, such as an open email in Outlook. Click inside the panel first. If there is no panel, you get everything on screen.' }
];
/* the same choices as a plain menu, for the main menu */
function screenshotMenuTemplate(getTab) {
  const go = mode => () => { const t = getTab(); if (t) screenshotPage(t, mode); };
  return SHOT_CHOICES.map(c => c.lengths ? { label: c.label, submenu: c.lengths.map(l => ({ label: 'Up to ' + l.n + ' screens', click: go(l.mode) })) } : { label: c.label, accelerator: c.key, click: go(c.mode) });
}
/* the choices in a small window that explains the one under the pointer (the camera button and the right-click menu) */
let shotMenuWin = null, shotMenuTab = null, shotMenuClosedAt = 0; const SHOTM_W = 390, SHOTM_H = 312;
const shotMenuOk = e => !!shotMenuWin && !shotMenuWin.isDestroyed() && e.sender === shotMenuWin.webContents;
function openShotMenu(tab) {
  if (!win || !tab) return; if (shotMenuWin && !shotMenuWin.isDestroyed()) shotMenuWin.close(); shotMenuTab = tab;
  const pt = screen.getCursorScreenPoint(), wa = screen.getDisplayNearestPoint(pt).workArea;
  const x = Math.max(wa.x, Math.min(pt.x - 20, wa.x + wa.width - SHOTM_W - 8)), y = Math.max(wa.y, Math.min(pt.y + 14, wa.y + wa.height - SHOTM_H - 8));
  const z = shotMenuWin = new BrowserWindow({ parent: win, x, y, width: SHOTM_W, height: SHOTM_H, frame: false, resizable: false, minimizable: false, maximizable: false, skipTaskbar: true, show: false, backgroundColor: nativeTheme.shouldUseDarkColors ? '#17212c' : '#ffffff',
    webPreferences: { preload: path.join(__dirname, 'ui', 'shotmenu-preload.js'), sandbox: true, contextIsolation: true, nodeIntegration: false } });
  z.setMenuBarVisibility(false); z.webContents.on('will-navigate', ev => ev.preventDefault()); z.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
  z.once('ready-to-show', () => { if (!z.isDestroyed() && !(TEST && process.env.MTL_SHOW !== '1')) z.show(); });
  z.on('blur', () => { if (!TEST && !z.isDestroyed()) z.close(); });
  z.on('closed', () => { shotMenuClosedAt = Date.now(); if (shotMenuWin === z) shotMenuWin = null; });
  z.loadFile(path.join(__dirname, 'ui', 'shotmenu.html'));
}
ipcMain.handle('shotmenu:get', e => shotMenuOk(e) ? SHOT_CHOICES : null);
ipcMain.on('shotmenu:close', e => { if (shotMenuOk(e)) shotMenuWin.close(); });
ipcMain.on('shotmenu:pick', (e, mode) => {
  if (!shotMenuOk(e) || !SHOT_CHOICES.some(c => c.mode === mode || (c.lengths && c.lengths.some(l => l.mode === mode)))) return;
  const t = shotMenuTab; shotMenuWin.close(); if (t && !t.wc.isDestroyed()) screenshotPage(t, mode);
});
const AREA_JS = '(()=>new Promise(res=>{const host=document.createElement("div");host.style.cssText="position:fixed;inset:0;z-index:2147483647;cursor:crosshair;";const sh=host.attachShadow({mode:"closed"});' +
  'sh.innerHTML=\'<style>.box{position:fixed;border:2px solid #fff;outline:1px solid #1a73e8;box-shadow:0 0 0 9999px rgba(0,0,0,.45);display:none}.tip{position:fixed;left:50%;top:14px;transform:translateX(-50%);background:#111;color:#fff;font:14px system-ui;padding:8px 14px;border-radius:8px}</style><div class="box"></div><div class="tip">Drag to choose what to capture. Esc cancels.</div>\';' +
  'const box=sh.querySelector(".box");let sx=0,sy=0,on=false;const done=v=>{removeEventListener("keydown",kd,true);host.remove();res(v)};' +
  'const rect=(x,y)=>({x:Math.min(sx,x),y:Math.min(sy,y),w:Math.abs(x-sx),h:Math.abs(y-sy)});' +
  'const kd=e=>{if(e.key==="Escape"){e.preventDefault();e.stopPropagation();done(null)}};addEventListener("keydown",kd,true);' +
  'host.addEventListener("mousedown",e=>{e.preventDefault();sx=e.clientX;sy=e.clientY;on=true;box.style.display="block";box.style.left=sx+"px";box.style.top=sy+"px";box.style.width="0";box.style.height="0"},true);' +
  'host.addEventListener("mousemove",e=>{if(!on)return;const r=rect(e.clientX,e.clientY);box.style.left=r.x+"px";box.style.top=r.y+"px";box.style.width=r.w+"px";box.style.height=r.h+"px"},true);' +
  'host.addEventListener("mouseup",e=>{if(!on)return;on=false;const r=rect(e.clientX,e.clientY);done(r.w>5&&r.h>5?r:null)},true);' +
  'document.documentElement.appendChild(host)}))()';
/* Web apps (Outlook) keep the page the size of the window and scroll a panel inside it, usually a list that draws only the rows near the screen. Stretching such a panel does not work, so it is captured the way a person would: scroll it a screenful at a time, photograph the panel each time, and join the pictures. The panel is the one you last clicked in (or the biggest one). */
const FIND_SCROLLER_JS = (px, py) => '(()=>{const de=document.documentElement;if(de.scrollHeight>innerHeight+8)return null;document.querySelectorAll("[data-silo-sc]").forEach(e=>e.removeAttribute("data-silo-sc"));' +
  'const ok=e=>{const c=getComputedStyle(e);if(!/(auto|scroll)/.test(c.overflowY))return 0;const ex=e.scrollHeight-e.clientHeight;if(ex<60||e.clientHeight<150||e.clientWidth<200)return 0;const b=e.getBoundingClientRect();if(b.width*b.height>=innerWidth*innerHeight*0.97&&e===document.body)return 0;return ex};' +
  'let best=null;if(' + (px >= 0 ? 'true' : 'false') + '){let n=document.elementFromPoint(' + (px | 0) + ',' + (py | 0) + ');let bx=0;while(n&&n!==document.documentElement){const x=ok(n);if(x&&x>=bx){best=n;bx=x}n=n.parentElement}}' +
  'if(!best){let bx=0;for(const e of document.body.querySelectorAll("*")){const x=ok(e);if(x>bx){best=e;bx=x}}}' +
  'if(!best)return null;best.setAttribute("data-silo-sc","1");const b=best.getBoundingClientRect();return{x:b.x,y:b.y,w:b.width,h:b.height,top:best.scrollTop,sh:best.scrollHeight,ch:best.clientHeight,vh:innerHeight}})()';
const SCROLL_TO_JS = y => '(()=>{const e=document.querySelector("[data-silo-sc]");if(!e)return null;e.scrollTop=' + Math.max(0, Math.round(y)) + ';const b=e.getBoundingClientRect();return{top:e.scrollTop,max:e.scrollHeight-e.clientHeight,x:b.x+e.clientLeft,y:b.y+e.clientTop,w:e.clientWidth,h:e.clientHeight}})()'   // the inside of the panel: no scrollbar, no border;
async function shotScroller(t, mode, sc, screens) {
  const wc = t.wc, z = wc.getZoomFactor ? wc.getZoomFactor() : 1, origTop = sc.top;
  const maxPx = mode === 'all' ? Infinity : (screens || SHOT_PAGES * SHOT_PAGE_WINDOWS) * sc.vh;   // up to 10 long pages
  const bufs = []; let total = 0, area = 0, cut = false, y = 0, lastTop = -1, W = 0, covered = 0;
  toUi('toast', 'Capturing the panel you clicked in, a screenful at a time\u2026');
  try {
    for (let guard = 0; guard < 4000; guard++) {
      const m = await quick(wc.executeJavaScript(SCROLL_TO_JS(y)), 3000); if (!m) break;
      await new Promise(r => setTimeout(r, 420));   // let the list draw its rows
      const m2 = await quick(wc.executeJavaScript(SCROLL_TO_JS(y)), 3000) || m;   // settle: the list may have grown
      const rect = { x: Math.max(0, Math.round(m2.x * z)), y: Math.max(0, Math.round(m2.y * z)), width: Math.max(1, Math.round(m2.w * z)), height: Math.max(1, Math.round(m2.h * z)) };
      let img = await wc.capturePage(rect), sz = img.getSize(); if (!W) W = sz.width; if (sz.width !== W) break;
      const scale = sz.height / Math.max(1, m2.h);
      const atEnd = m2.top >= m2.max - 1;
      const skipCss = Math.max(0, covered - m2.top), skip = Math.round(skipCss * scale);   // the part of this screen already in the picture (the last screen, which stops at the end of the list, overlaps the one before)
      if (skip > 0 && skip < sz.height) img = img.crop({ x: 0, y: skip, width: sz.width, height: sz.height - skip }); covered = m2.top + m2.h;
      const hh = img.getSize().height; if (total + hh / scale > maxPx + 1) { const keep = Math.max(1, Math.floor((maxPx - total) * scale)); if (keep < hh) img = img.crop({ x: 0, y: 0, width: sz.width, height: keep }); cut = true; }
      const png = img.toPNG(); bufs.push(png); const ih = img.getSize().height; total += ih / scale; area += sz.width * ih;
      if (cut || atEnd) { cut = cut && !atEnd; break; }
      if (area > SHOT_AREA) { cut = true; break; }
      lastTop = m2.top; y = m2.top + m2.h;
    }
  } finally { try { await wc.executeJavaScript('(()=>{const e=document.querySelector("[data-silo-sc]");if(e){e.scrollTop=' + (+origTop || 0) + ';e.removeAttribute("data-silo-sc")}})()'); } catch (e) { /* gone */ } }
  if (!bufs.length) { toUi('toast', 'Could not capture that panel.'); return { ok: false }; }
  const png = stitchPngs(bufs); const im = nativeImage.createFromBuffer(png), size = im.getSize();
  openShotViewer(png, t, cut, null, Math.max(400, Math.min(Math.round(SHOT_PAGE_WINDOWS * sc.vh * size.height / Math.max(1, total)), Math.floor(14400 * size.width / 595)))); return { ok: true, width: size.width, height: size.height, cut, slices: bufs.length, panel: true };
}
/* Long page by scrolling: photograph the screen, note some elements near its bottom (the markers; nothing is drawn on the page), scroll until they are near the top, and photograph again.
   Both screens are cut exactly at the lowest marker they share, so something that opens elsewhere in the meantime (an advert) cannot spoil the join. Three checks keep gaps out: the page must have stopped moving before and after each photograph, no strip of it may still be undrawn, and the rows below the marker must
   be the same in both screens (src/shotjoin.js); otherwise the screen is taken again. Fixed bars are hidden after the first screen so they are not repeated, and put back at the end. */
const SC_PREP = '(()=>{const de=document.documentElement,st=document.createElement("style");st.id="__silo_ss";st.textContent="html,body{scroll-behavior:auto!important}";de.appendChild(st);' +
  'const saved=[];window.__siloSS={saved,y:scrollY,x:scrollX,marks:[],next:[]};for(const e of document.querySelectorAll("body *")){const c=getComputedStyle(e);if(c.position==="sticky"){saved.push([e,e.style.cssText]);e.style.setProperty("position","relative","important");e.style.setProperty("top","auto","important");e.style.setProperty("bottom","auto","important")}}scrollTo(0,0)})()';
/* hide what stays on the screen while the page moves: bars at the bottom from the start, everything fixed once the first screen is taken */
const SC_HIDE = all => '(()=>{const S=window.__siloSS;if(!S)return;const vh=document.documentElement.clientHeight;for(const e of document.querySelectorAll("body *")){if(getComputedStyle(e).position!=="fixed")continue;const r=e.getBoundingClientRect();if(!r.width||!r.height)continue;' +
  'if(' + (all ? 'true' : 'r.top>vh*0.5') + '){S.saved.push([e,e.style.cssText]);e.style.setProperty("visibility","hidden","important")}}})()';
/* wait until the page keeps still: the marker, the length and the scroll position unchanged for a moment, and the pictures on the screen loaded (3 seconds at most) */
const SC_SETTLE = '(async()=>{const S=window.__siloSS,de=document.documentElement,t0=Date.now();let last="",since=Date.now();for(;;){const now=[...(S.marks||[]).map(e=>e.isConnected?e.getBoundingClientRect().top:0),de.scrollHeight,scrollY].join();if(now!==last){last=now;since=Date.now()}' +
  'const busy=[...document.images].some(i=>{if(i.complete)return false;const r=i.getBoundingClientRect();return r.width>8&&r.height>8&&r.bottom>0&&r.top<de.clientHeight});if((!busy&&Date.now()-since>=350)||Date.now()-t0>3000)return;await new Promise(r=>setTimeout(r,60))}})()';
/* pick up to 8 markers for the next join, lowest first (S.next), and say where the last ones are now */
const SC_TOPS = 'const T=l=>(l||[]).map(e=>{if(!e.isConnected)return null;const r=e.getBoundingClientRect();return r.height>0?r.top:null});';
const SC_LOOK = '(()=>{' + SC_TOPS + 'const S=window.__siloSS,de=document.documentElement,vh=de.clientHeight,w=de.clientWidth,l=[];for(let y=vh-20;y>vh*0.4&&l.length<8;y-=22)for(const x of[w*0.5,w*0.25,w*0.75]){const e=document.elementFromPoint(x,y);if(!e||e===de||e===document.body||l.includes(e)||l.length>7)continue;const r=e.getBoundingClientRect();if(r.height>0&&r.top>vh*0.35&&r.top<vh-12)l.push(e)}' +
  'l.sort((a,b)=>b.getBoundingClientRect().top-a.getBoundingClientRect().top);S.next=l;return{tops:T(l),old:T(S.marks),y:scrollY,vh,w,iw:innerWidth,sh:de.scrollHeight}})()';
const SC_AGAIN = '(()=>{' + SC_TOPS + 'const S=window.__siloSS;return{tops:T(S.next),old:T(S.marks),y:scrollY}})()';
const SC_GO = by => '(async()=>{const S=window.__siloSS,y0=scrollY;S.marks=S.next;scrollBy(0,' + by + ');await new Promise(r=>setTimeout(r,200));return scrollY-y0})()';
const SC_NUDGE = by => '(()=>{scrollBy(0,' + by + ')})()';
const SC_BACK = '(()=>{const S=window.__siloSS;if(!S)return;for(const [e,c] of S.saved.reverse())e.style.cssText=c;scrollTo({left:S.x,top:S.y,behavior:"instant"});const st=document.getElementById("__silo_ss");if(st)st.remove();window.__siloSS=null})()';
/* What shows through a page that sets no background of its own. In the dark theme that is Silos's dark window colour, which would be a dark strip between two sections; browsers show white there, so
   the long captures do too (unless the page asks for a dark scheme). Returns true when the page has its own background: then the window colour can only mean "not drawn yet", and `mark` makes sure it is recognisable. paintPages() puts the colour back. */
async function shotBackdrop(t, mark) {
  let p = null; try { p = await quick(t.wc.executeJavaScriptInIsolatedWorld(1006, [{ code: '(()=>{const bg=e=>{const c=e&&getComputedStyle(e);return !!c&&(c.backgroundImage!=="none"||!/^(transparent|rgba\\(.*, 0\\))$/.test(c.backgroundColor))};const m=document.querySelector("meta[name=color-scheme]"),k=getComputedStyle(document.documentElement).colorScheme+" "+(m?m.content:"");return{own:bg(document.documentElement)||bg(document.body),dark:/dark/.test(k)&&matchMedia("(prefers-color-scheme:dark)").matches}})()' }]), 3000); } catch (e) { /* leave it */ }
  if (!p) return false;
  const c = p.own ? (mark ? '#14181f' : '') : p.dark ? '' : '#ffffff'; if (c) { try { t.view.setBackgroundColor(c); } catch (e) { /* ignore */ } }
  return p.own;
}
async function shotByScrolling(t, screens) {
  const wc = t.wc, run = js => quick(wc.executeJavaScriptInIsolatedWorld(1006, [{ code: js }]), 8000), wait = ms => new Promise(r => setTimeout(r, ms));
  const files = [], heights = [], bufs = []; let dir = '', W = 0, area = 0, bytes = 0, cut = false, n = 0;
  try {
    await run(SC_PREP); await wait(500); await run(SC_HIDE(false)); await wait(150);
    const own = await shotBackdrop(t, true); await wait(150);
    const J = require('./src/shotjoin'), near = (a, b) => a === b || (a !== null && b !== null && Math.abs(a - b) < 0.6), nearAll = (a, b) => a.length === b.length && a.every((v, i) => near(v, b[i]));
    let prev = null, retakes = 0, unsure = 0;
    /* a screen is written once the next one has shown where to cut it */
    const put = (p, end) => { const rows = end - p.from; if (rows < 1) return; const b = p.img.crop({ x: 0, y: p.from, width: p.width, height: rows }).toPNG(); bufs.push(b); heights.push(rows); area += p.width * rows; bytes += b.length; };
    while (n < screens) {
      let shot = null, stop = false;
      for (let go = 0; go < 6; go++) {
        if (activeId !== t.id || wc.isDestroyed()) { stop = true; break; }   // only the tab on screen can be photographed
        toUi('toast', 'Scrolling capture\u2026 screen ' + (n + 1));
        if (go) { retakes++; await wait(150 * go); }
        await run(SC_SETTLE); await run(SC_HIDE(n > 0));   // also bars that appear after scrolling
        const m = await run(SC_LOOK); if (!m) { stop = true; break; }
        let was = 0, now = 0;   // the marker in the previous screen and in this one
        if (prev) {
          let k = -1; prev.tops.forEach((v, i) => { if (k < 0 && v !== null && m.old[i] !== null && m.old[i] !== undefined) k = i; });
          if (k >= 0) { was = prev.tops[k]; now = m.old[k]; } else { was = m.vh * 0.9; now = was - (m.y - prev.y); }   // no marker left: go by the scroll position
          const end = m.y + m.vh >= m.sh - 1;
          if (go < 4 && ((now < 0 && m.y > 0) || (now > m.vh * 0.6 && !end))) { await run(SC_NUDGE(Math.round(now - m.vh * 0.1))); continue; }   // the page moved a lot: bring the marker back near the top
        }
        await wait(60); const img = await wc.capturePage(), m2 = await run(SC_AGAIN), sz = img.getSize(), scale = sz.width / Math.max(1, m.iw);
        if (!m2 || !sz.width) { stop = true; break; }
        if (go < 5 && !(nearAll(m.tops, m2.tops) && nearAll(m.old, m2.old) && near(m.y, m2.y))) continue;   // it moved while being photographed
        const width = Math.min(sz.width, Math.round(m.w * scale)), height = Math.min(sz.height, Math.round(m.vh * scale)), bmp = img.toBitmap(), stride = sz.width * 4;   // no scrollbar in the picture
        if (own && go < 3 && J.undrawn(bmp, stride, width, height, [20, 24, 31]).length) continue;   // a page with a background of its own never shows the window colour behind it
        let from = 0, end = 0;
        if (prev && prev.width === width && prev.height === height) {
          end = Math.max(prev.from, Math.min(height, Math.round(was * scale))); from = Math.max(0, Math.min(height - 1, Math.round(now * scale)));
          const o = J.agree(prev.bmp, end, bmp, from, height, stride, width, height); if (!o.ok && go < 3) continue;   // the picture may be behind the page: look again
          if (!o.ok) unsure++; from = Math.max(0, from + o.off);
        }
        shot = { img, bmp, width, height, from, tops: m.tops, y: m.y, vh: m.vh, sh: m.sh, end }; break;
      }
      if (stop || !shot || (prev && (prev.width !== shot.width || prev.height !== shot.height))) { cut = true; break; }   // another tab, or the window was resized
      if (!W) W = shot.width;
      if (prev) put(prev, shot.end);
      prev = shot; n++;
      if (prev.y + prev.vh >= prev.sh - 1) break;   // the end of the page
      if (n >= screens || bytes > SHOT_BYTES) { cut = true; break; }
      const low = prev.tops.find(v => v !== null), by = Math.max(100, Math.floor(Math.min(low !== undefined ? low - 8 : Infinity, prev.vh * 0.85)));   // the lowest marker goes to near the top
      const d = await run(SC_GO(by)); if (!d || d < 1) break;
    }
    if (prev) put(prev, prev.height);
    if (TEST) global.__shotChecks = { retakes, unsure };
  } finally { paintPages(); try { await run(SC_BACK); } catch (e) { /* page gone */ } }
  if (!bufs.length) return { ok: false };
  const H = heights.reduce((a, b) => a + b, 0), pagePx = pagePxFor(W, W, SHOT_PAGE_WINDOWS * Math.round(H / Math.max(1, bufs.length)));
  if (area <= SHOT_AREA && H <= JPG_MAX) { openShotViewer(stitchPngs(bufs), t, cut, null, pagePx); return { ok: true, width: W, height: H, cut, screens: n }; }
  /* too long for one picture: keep the screens as files, as the whole-page capture does */
  rmShotDir(); dir = fs.mkdtempSync(SHOT_TMP);
  bufs.forEach((b, i) => { const fp = path.join(dir, 'p' + String(i).padStart(4, '0') + '.png'); fs.writeFileSync(fp, b); files.push(fp); }); bufs.length = 0;
  const pv = await buildPreview(files, W), perPart = Math.max(1, Math.min(Math.floor(SHOT_AREA / (area / n)), Math.floor(JPG_MAX / Math.max(...heights))));
  openShotViewer(pv.png, t, cut, { files, perPart, dir, w: W, heights, prevW: pv.pw, prevH: pv.ph }, pagePx);
  return { ok: true, width: W, height: H, cut, screens: n };
}
/* The panel around a point: a tall part of the page with another tall part beside it (folders, message list, open message), whether or not it has anything to scroll. Columns inside a scrolling text, such as
   a newsletter in two columns, are not panels, so the search starts at the scrolling area around the click. Without a neighbour, that area or the frame itself counts, unless it is nearly the whole page. */
const FIND_PANEL_JS = (x, y) => '(()=>{const X=' + (+x || 0) + ',Y=' + (+y || 0) + ',vw=innerWidth,vh=innerHeight;let e=document.elementFromPoint(X,Y);while(e&&e.shadowRoot){const i=e.shadowRoot.elementFromPoint(X,Y);if(!i||i===e)break;e=i}if(!e)return null;' +
  'const up=n=>n.assignedSlot||n.parentElement||(n.getRootNode().host||null),root=n=>!n||n===document.body||n===document.documentElement;' +
  'const box=n=>{const b=n.getBoundingClientRect(),x=Math.max(0,b.x),y=Math.max(0,b.y);return{x,y,w:Math.min(vw,b.right)-x,h:Math.min(vh,b.bottom)-y}},part=b=>b.w*b.h/(vw*vh);' +
  'const beside=(n,b)=>!!n.parentNode&&[...n.parentNode.children].some(s=>{if(s===n||getComputedStyle(s).visibility==="hidden")return false;const c=box(s);return c.w>=100&&c.h>=vh*.4&&(c.x>=b.x+b.w-4||c.x+c.w<=b.x+4)});' +
  'let from=null;for(let n=e;!root(n);n=up(n)){const b=box(n);if(/^(IFRAME|EMBED|OBJECT)$/.test(n.tagName)||(/(auto|scroll)/.test(getComputedStyle(n).overflowY)&&b.w>=100&&b.h>=vh*.35&&part(b)<.8)){from=n;break}}' +
  'let hit=null;for(let n=from||e;!root(n);n=up(n)){const b=box(n);if(part(b)>=.9)break;if(b.w>=100&&b.h>=vh*.5&&beside(n,b)){hit=b;break}}' +
  'if(!hit&&from){const b=box(from);if(part(b)<.97)hit=b}return hit&&Object.assign({vw,vh},hit)})()';
async function screenshotPage(t, mode) {
  mode = mode || 'full'; const panelAsked = mode === 'panel'; if (panelAsked) mode = 'visible';   // the panel clicked in, or everything when there is none
  if (!t || t.wc.isDestroyed() || t.special || !/^https?:/i.test(t.url || '')) { toUi('toast', 'Open a web page first, then take the screenshot.'); return { ok: false }; }
  if (mode === 'visible' || mode === 'area' || mode === 'window') {
    if (t.shotBusy) { toUi('toast', 'Still taking the screenshot\u2026'); return { ok: false }; }
    t.shotBusy = true;
    try {
      let rect = null;
      if (mode === 'area') {
        toUi('toast', 'Drag a box over what you want to capture.');
        const r = await t.wc.executeJavaScript(AREA_JS); if (!r) { toUi('toast', 'Screenshot cancelled.'); return { ok: false, cancelled: true }; }
        const z = t.wc.getZoomFactor ? t.wc.getZoomFactor() : 1; rect = { x: Math.round(r.x * z), y: Math.round(r.y * z), width: Math.max(1, Math.round(r.w * z)), height: Math.max(1, Math.round(r.h * z)) };
        await new Promise(r2 => setTimeout(r2, 120));   // let the dimming box disappear before the picture is taken
      }
      let pane = false;
      if (mode === 'visible' && !rect && t.lastClick) {
        try {
          const z = t.wc.getZoomFactor ? t.wc.getZoomFactor() : 1;
          const r = await quick(t.wc.executeJavaScript(FIND_PANEL_JS(t.lastClick.x / z, t.lastClick.y / z)), 3000);   // a busy page such as Outlook may take a moment
          if (r && r.w >= 100 && r.h > 100) { const x0 = Math.max(0, r.x), y0 = Math.max(0, r.y); rect = { x: Math.round(x0 * z), y: Math.round(y0 * z), width: Math.max(1, Math.round((Math.min(r.vw, r.x + r.w) - x0) * z)), height: Math.max(1, Math.round((Math.min(r.vh, r.y + r.h) - y0) * z)) }; pane = true; toUi('toast', 'Captured the panel you clicked in. Choose "Everything on screen now" for all of it.'); }
        } catch (e) { /* the whole window */ }
      }
      if (panelAsked && !pane) toUi('toast', 'No separate panel was clicked, so this is everything on screen.');
      const img = rect ? await t.wc.capturePage(rect) : await t.wc.capturePage(); const sz = img.getSize();
      openShotViewer(img.toPNG(), t, false, null); return { ok: true, width: sz.width, height: sz.height, mode, pane };
    } catch (e) { toUi('toast', 'Could not take the screenshot: ' + String(e.message || e).slice(0, 120)); return { ok: false }; }
    finally { t.shotBusy = false; }
  }
  if (t.shotBusy) { toUi('toast', 'Still taking the screenshot\u2026'); return { ok: false }; }
  const asked = /^scroll:(\d+)$/.exec(mode), screens = asked ? Math.min(SCREENS_MAX, Math.max(1, +asked[1])) : 0;
  if (screens) mode = screens === SCREENS_MAX ? 'all' : 'full';   // a panel that scrolls inside a still page (Outlook) goes the panel way below
  { const lc = t.lastClick || { x: -1, y: -1 }, z0 = t.wc.getZoomFactor ? t.wc.getZoomFactor() : 1; let sc = null;   // a panel that scrolls inside a page that does not (Outlook): capture that panel
    try { sc = await quick(t.wc.executeJavaScript(FIND_SCROLLER_JS(lc.x >= 0 ? lc.x / z0 : -1, lc.y >= 0 ? lc.y / z0 : -1)), 1500); } catch (e) { sc = null; }
    if (sc) { t.shotBusy = true; try { return await shotScroller(t, mode, sc, screens); } catch (e) { toUi('toast', 'Could not take the screenshot: ' + String(e.message || e).slice(0, 120)); return { ok: false }; } finally { t.shotBusy = false; } } }
  if (screens) {
    t.shotBusy = true; let r = null; try { r = await shotByScrolling(t, screens); } catch (e) { r = null; } finally { t.shotBusy = false; }
    if (r && r.ok) return r; if (t.wc.isDestroyed()) return { ok: false };   // otherwise the other way below: the whole page at once, without scrolling through it on screen
  }
  t.shotBusy = true; toUi('toast', 'Taking the screenshot\u2026'); const T0 = Date.now(), tm = [];
  const d = t.wc.debugger; let expanded = 0;
  try {
    if (!d.isAttached()) d.attach('1.3');
    await d.sendCommand('Page.enable');
    /* Many pages load pictures and sections only when they scroll into view, and grow as they do. Scroll down the whole page first (and back), repeating until it stops growing, so the capture has everything. The reader's own scroll position is put back afterwards. */
    toUi('toast', 'Loading the whole page\u2026');
    const origY = await scrollThrough(d);
    expanded = await expandScroller(d);   // a panel that scrolls inside a page that does not (Outlook and other web apps)
    await shotBackdrop(t, false); await new Promise(r => setTimeout(r, 150));
    const m = await d.sendCommand('Page.getLayoutMetrics'); const cs = m.cssContentSize || m.contentSize;
    const dsf = Math.max(1, screen.getDisplayMatching(win.getBounds()).scaleFactor || 1);
    const w = Math.max(1, Math.min(SHOT_MAX, Math.ceil(cs.width)));
    /* One browser capture is limited to about 16000 device pixels, so a taller page is taken in slices from the top and the slices are stacked into one long picture. The total is capped by memory (SHOT_AREA pixels). */
const vhCss = Math.max(300, Math.round((m.cssLayoutViewport && m.cssLayoutViewport.clientHeight) || 700));   // one "page" is the window's height
    const sliceCss = Math.max(500, Math.floor(15000 / dsf)), maxCss = Math.min(sliceCss * SHOT_SLICES, mode === 'all' ? Infinity : (screens || SHOT_PAGES * SHOT_PAGE_WINDOWS) * vhCss);   // up to 10 long pages   // 'all' has no page limit, only the memory and disk safety limits
    /* Pages often report a height a little shorter than what they draw (footers, late ads), so a margin past it is captured and the empty area below the real content is trimmed off the last slice afterwards. */
    const hh = Math.max(1, Math.min(Math.ceil(cs.height) + SHOT_TAIL, maxCss)); let cut = cs.height > maxCss;
    const grabOnce = async (y, hgt) => Buffer.from((await d.sendCommand('Page.captureScreenshot', { format: 'png', optimizeForSpeed: true, captureBeyondViewport: true, fromSurface: true, clip: { x: 0, y, width: w, height: hgt, scale: 1 } })).data, 'base64');
    /* The browser sometimes hands over a slice before all of it is drawn, leaving a blank strip. Take each slice until two in a row are the same (four at most: moving pictures never settle). */
    const grab = async (y, hgt) => { let a = await grabOnce(y, hgt); for (let k = 0; k < 3; k++) { await new Promise(r => setTimeout(r, 150)); const b = await grabOnce(y, hgt); const same = a.equals(b); a = b; if (same) break; if (TEST) global.__shotRetakes = (global.__shotRetakes || 0) + 1; } return a; };
    /* Take the page in slices from the top and keep them (compressed). Slices are stacked into one picture for the preview; a page too long for one picture keeps all its slices so Save can write the whole page. */
    const files = [], heights = [], total = Math.ceil(hh / sliceCss); let bytes = 0, d0 = null, dir = '';
    if (total > 1) { rmShotDir(); dir = fs.mkdtempSync(SHOT_TMP); }
    const keep = [];
    for (let y = 0; y < hh; y += sliceCss) {
      toUi('toast', total > 1 ? 'Taking the screenshot\u2026 part ' + (files.length + 1) + ' of ' + total : 'Taking the screenshot\u2026');
      let b = await grab(y, Math.min(sliceCss, hh - y));
      if (y + sliceCss >= hh) b = trimTail(b, Math.max(0, Math.ceil((cs.height - y) * dsf)));   // last slice: drop the empty margin
      bytes += b.length;
      const dm = { w: b.readUInt32BE(16), h: b.readUInt32BE(20) }; if (!d0) d0 = dm; else if (dm.w !== d0.w) throw new Error('the slices do not line up'); heights.push(dm.h);
      if (dir) { const fp = path.join(dir, 'p' + String(files.length).padStart(4, '0') + '.png'); fs.writeFileSync(fp, b); files.push(fp); } else keep.push(b);
      if (bytes > SHOT_BYTES && y + sliceCss < hh) { cut = true; break; }   // disk guard on endless pages
    }
    const perPart = Math.max(1, Math.floor(SHOT_AREA / (d0.w * d0.h))), slices = dir ? files.length : 1;
    tm.push('capture ' + (Date.now() - T0)); if (slices > 1) { toUi('toast', 'Preparing the picture\u2026'); await new Promise(r => setTimeout(r, 30)); }   // let the message show before the long encode
    const isLong = slices > perPart; let png, full = null;
    if (isLong) { const pv = await buildPreview(files, d0.w); png = pv.png; full = { files, perPart, dir, w: d0.w, heights, prevW: pv.pw, prevH: pv.ph }; }
    else png = dir ? stitchPngs(files.map(p => fs.readFileSync(p))) : keep[0];
    tm.push('total ' + (Date.now() - T0)); if (process.env.SILO_SHOT_TIMING) console.log('[shot]', tm.join(', '));
    openShotViewer(png, t, cut, full, pagePxFor(d0.w, w, SHOT_PAGE_WINDOWS * vhCss));
    try { await d.sendCommand('Runtime.evaluate', { expression: 'scrollTo({left:0,top:' + (+origY || 0) + ',behavior:"instant"})' }); } catch (e) { /* page gone */ }
    if (dir && !isLong) { try { fs.rmSync(dir, { recursive: true, force: true }); } catch (e) { /* ignore */ } }
    return { ok: true, width: w, height: hh, cut, slices, parts: Math.ceil(slices / perPart) };
  } catch (e) { toUi('toast', 'Could not take the screenshot: ' + String(e.message || e).slice(0, 120)); return { ok: false }; }
  finally { paintPages(); if (expanded) await restoreScroller(d); t.shotBusy = false; }
}
function freeze(t) {
  if (t.frozen || t.wc.isDestroyed()) return;
  t.frozen = true;   // set first so a quick switch back always thaws
  cdp(t, 'Page.enable').then(ok => ok && cdp(t, 'Page.setWebLifecycleState', { state: 'frozen' })).then(ok => { if (!ok) t.frozen = false; });
}
function thaw(t) {
  if (!t.frozen) return;
  t.frozen = false;
  if (t.wc.isDestroyed()) return;
  cdp(t, 'Page.setWebLifecycleState', { state: 'active' });
}
function freezeSweep() {
  if (S().freezeBackground === false) return;
  const now = Date.now();
  for (const t of tabs.values()) {
    if (t.id === activeId || t.frozen || t.special || t.wc.isDestroyed()) continue;
    if (now - (t.lastActive || 0) < FREEZE_AFTER_MS) continue;
    if (t.loading || t.wc.isCurrentlyAudible() || t.wc.isLoading()) continue;
    if (t.wc.isBeingCaptured && t.wc.isBeingCaptured()) continue;
    freeze(t);
  }
}
setInterval(freezeSweep, 15000).unref();
function activate(id) {
  const t = tabs.get(id); if (!t) return;
  const prev = tabs.get(activeId); if (prev) prev.lastActive = Date.now();
  thaw(t); t.lastActive = Date.now();
  activeId = id;
  tabs.forEach(x => x.view.setVisible(x.id === id));
  layout(); t.wc.focus && 0; pushState();
  loadPending(t);   // a tab still waiting its turn loads the moment you open it
}
/* Opening a saved group: the tab in front loads first, the others two at a time, so they do not all compete for the connection at once. */
const waiting = []; let loadingNow = 0;
function loadPending(t) { if (!t || !t.pending || t.wc.isDestroyed()) return false; const u = t.pending; t.pending = ''; thaw(t); openUrl(t, u); return true; }
function pumpWaiting() {
  while (loadingNow < 2 && waiting.length) {
    const t = waiting.shift(); if (!t.pending || !tabs.has(t.id)) continue;
    loadingNow++; afterLoad(t, 8000, () => { loadingNow--; pumpWaiting(); }); loadPending(t);
  }
}
/* Stop loading every tab except one. A tab that was waiting its turn, or had not shown anything yet, opens its page when you click it. */
const busyTabs = except => [...tabs.values()].filter(t => t.id !== except && !t.wc.isDestroyed() && (t.loading || t.pending && waiting.includes(t)));
function stopOne(t) {
  if (!tabs.has(t.id) || t.wc.isDestroyed()) return;
  if (isAnon(t) && t.arming && !t.armed) { t.arming.then(() => stopOne(t)); return; }   // a moment later, once it is locked
  const shown = (() => { try { return /^https?:/i.test(t.wc.mainFrame.url); } catch (e) { return false; } })(), url = t.pending || t.url;
  t.wc.stop(); if (!shown && !t.special && /^https?:/i.test(url || '')) t.pending = url; t.loading = false;
}
function stopOthers(except) { const l = busyTabs(except); waiting.length = 0; l.forEach(stopOne); pushState(); toUi('toast', l.length === 1 ? 'Stopped loading 1 tab. Click it to load its page.' : 'Stopped loading ' + l.length + ' tabs. Click a tab to load its page.'); return l.length; }
const stopItems = id => (n => [{ label: n ? 'Stop loading other tabs (' + n + ')' : 'Stop loading other tabs', enabled: n > 0, click: () => stopOthers(id) }])(busyTabs(id).length);
/* once, when the tab has finished loading, or after the time limit (a page that never finishes must not hold up the rest) */
function afterLoad(t, ms, fn) {
  let done = false; const wc = t.wc, go = () => { if (done) return; done = true; clearTimeout(timer); if (!wc.isDestroyed()) wc.removeListener('did-stop-loading', go); fn(); };
  const timer = setTimeout(go, ms); wc.once('did-stop-loading', go); wc.once('destroyed', go);
}
/* Cookies for the site open in an Anonymous tab: on until the tab closes, or off and erased at once. */
function anonCookies(tab, on) {
  const reg = policy.registrable(tab.topHost); if (!isAnon(tab) || !reg) return false;
  if (on) tab.cookieOk.add(reg); else tab.cookieOk.delete(reg);
  Promise.resolve(on ? null : tab.ses.clearStorageData({ storages: ['cookies'] })).catch(() => {}).then(() => { if (!tab.wc.isDestroyed()) tab.wc.reload(); });
  pushState(); return true;
}
/* An Anonymous tab was closed: its data goes, and so does every note about it that the panels keep in memory. Files you saved stay where you put them. */
function forgetAnon(t) {
  const hosts = new Set([...t.anonHosts, policy.hostOf(t.url || ''), t.topHost].filter(Boolean)), drop = (list, f) => { for (let i = list.length - 1; i >= 0; i--) if (f(list[i])) list.splice(i, 1); };
  const ids = new Set(tokens.filter(x => x.tabId === t.id).map(x => x.id)); for (const [k, id] of [...secrets]) if (ids.has(id)) secrets.delete(k);
  for (const l of [tokens, guardLog, m365log, insp.events, insp.clicks, insp.alerts]) drop(l, x => x.tabId === t.id);
  insp.last.delete(t.id); insp.scanned.delete(t.id);
  drop(typedLog, x => hosts.has(x.host)); drop(scanResults, x => anon.mentions(x, hosts));
  for (const h of hosts) { typedSaid.delete(h); netTold.delete(h); anonOwners.delete(policy.registrable(h)); if (![...tabs.values()].some(x => x.topHost === h)) certs.delete(h); }
  for (const u of [...linkChains.keys()]) if (hosts.has(policy.hostOf(u)) || (t.links && t.links.has(u))) linkChains.delete(u);
  drop(downloads, d => d.anonTab === t.id && !['progressing', 'paused'].includes(d.state));
  if (probeRun && !probeRun.busy && hosts.has(policy.hostOf(probeRun.url))) probeRun = null;
  if (lnkState && lnkState.tab === t && lnkWin && !lnkWin.isDestroyed()) lnkWin.close();
  signCache = null;
  Promise.allSettled(['clearStorageData', 'clearCache', 'clearAuthCache', 'clearHostResolverCache'].map(async m => t.ses[m]())).then(() => { if (!downloads.some(d => d.anonTab === t.id && d.state === 'progressing')) anonSes.delete(t.ses); });
}
function closeTab(id) {
  const t = tabs.get(id); if (!t) return;
  const order = [...tabs.keys()]; const idx = order.indexOf(id);
  tabs.delete(id); byWc.delete(t.wc.id); thaw(t); for (const e of liveLog.of(id).list) liveCode.delete(e.seq); liveLog.drop(id);
  try { win.contentView.removeChildView(t.view); } catch (e) { /* gone */ }
  if (!sealed(t.container) && circles.LABELS[labelOf(t.container)].wipeOnClose && ![...tabs.values()].some(x => x.container === t.container)) vault.wipe(t.container);
  if (t.container === 'iso') { t.ses.clearStorageData().catch(() => {}); t.ses.clearCache().catch(() => {}); }
  if (isAnon(t)) { try { t.wc.close(); } catch (e) { /* ok */ } forgetAnon(t); }
  else try { t.wc.close(); } catch (e) { /* ok */ }
  if (!tabs.size) { createTab({}); return; }
  if (activeId === id) activate(order[idx + 1] || order[idx - 1]); else pushState();
}
let htmlFs = false, winWasFs = false;
/* Leaving full screen resizes the window first and reports "not full screen" after that. Without the pause the page would be laid out twice, which freezes a playing video for longer. */
let fsHold = false;
function fsLeave() { fsHold = true; try { win.setFullScreen(false); } finally { fsHold = false; } layout(); }
/* A page leaving full screen: Windows shrinks the window before Electron says the page left. Wait for that message; if it never comes, lay out anyway. */
let fsTimer = null;
const layoutSoon = () => { clearTimeout(fsTimer); fsTimer = setTimeout(layout, 150); };
const fsEnding = () => { if (!htmlFs || process.platform !== 'win32') return false; const b = require('electron').screen.getDisplayMatching(win.getBounds()).bounds, [w, h] = win.getContentSize(); return w < b.width - 2 || h < b.height - 2; };
const fsSwitch = () => { perfS.fsAt = Date.now(); perfS.adv = 0; };   // every browser drops some frames during the switch: not counted as a playback problem
function toggleFullscreen() { if (!win || htmlFs) return; fsSwitch(); if (win.isFullScreen()) fsLeave(); else win.setFullScreen(true); }
/* Full screen: only the current tab shows (no top bar). A small x in the top-right corner, visible on hover, leaves full screen. */
let fsxView = null, fsxWatch = null, fsxAt = '';
const fsxPeek = () => { if (fsxView && !fsxView.webContents.isDestroyed()) fsxView.webContents.executeJavaScript('window.peek && window.peek()').catch(() => {}); };
/* The x comes up whenever the mouse moves. The cursor position is watched directly: a video player inside a frame does not report its mouse events. */
function fsxFollow(on) {
  if (!on) { clearInterval(fsxWatch); fsxWatch = null; return; }
  if (fsxWatch) return; const at = () => { const p = require('electron').screen.getCursorScreenPoint(); return p.x + ',' + p.y; };
  fsxAt = at(); fsxWatch = setInterval(() => { if (!win || win.isDestroyed()) return fsxFollow(false); const now = at(); if (now !== fsxAt) { fsxAt = now; if (win.isFocused()) fsxPeek(); } }, 200);
}
function fsxSet(on, w) {
  try {
    fsxFollow(on);
    if (!on) { if (fsxView && win.contentView.children.includes(fsxView)) win.contentView.removeChildView(fsxView); return; }
    if (!fsxView) {
      fsxView = new WebContentsView({ webPreferences: { preload: path.join(__dirname, 'ui', 'fsx-preload.js'), sandbox: true, contextIsolation: true, nodeIntegration: false } });
      fsxView.setBackgroundColor('#00000000');
      fsxView.webContents.on('will-navigate', e => e.preventDefault()); fsxView.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
      fsxView.webContents.loadFile(path.join(__dirname, 'ui', 'fsx.html'));
    }
    const ch = win.contentView.children, fresh = !ch.includes(fsxView); if (ch[ch.length - 1] !== fsxView) win.contentView.addChildView(fsxView);   // keep it above the page
    if (fresh) fsxPeek();   // show it for a few seconds as full screen starts
    fsxView.setBounds({ x: Math.max(0, Math.round((w - 44) / 2)), y: 0, width: 44, height: 44 });   // the exit x sits at the top middle of the screen
  } catch (e) { /* the x is a convenience; Esc and F11 still leave full screen */ }
}
ipcMain.on('fsx:exit', e => {
  if (!fsxView || fsxView.webContents.isDestroyed() || e.sender !== fsxView.webContents || !win) return;
  exitFullScreen();
});
function exitFullScreen() {
  if (!win) return;
  if (htmlFs) { const t = tabs.get(activeId); if (t && !t.wc.isDestroyed()) t.wc.executeJavaScript('document.exitFullscreen && document.exitFullscreen()').catch(() => {}); }
  else fsLeave();
}
function layout() {
  if (!win || fsHold) return; const [w, h] = win.getContentSize(); const pw = panelOpen ? PANEL_W : 0;
  const full = htmlFs || win.isFullScreen(); fsxSet(full, w);
  tabs.forEach(t => t.view.setBounds(full && t.id === activeId ? { x: 0, y: 0, width: w, height: h } : { x: EDGE(), y: UI_TOP, width: Math.max(100, w - pw - 2 * EDGE()), height: Math.max(100, h - UI_TOP - EDGE()) }));
}

/* ---------- downloads ---------- */
/* Saving video or sound: ask where first, starting in the folder used last. The file is built in a private temporary folder and moved
   to the chosen place only when it is finished, so nothing half written lands there and no tidy-up can remove the finished file. */
const MEDIA_EXT = /\.(mp4|m4v|mov|mkv|webm|avi|ts|ogv|mp3|m4a|aac|ogg|opus|wav|flac)$/i;
const wantSave = new Map();   // address -> where the next plain download of it goes
async function askMediaPath(base, ext, audio, tab) {
  const dir = await startDir(win); if (!dir) return null;
  let file = media.uniquePath(dir, base, ext, fs.existsSync);
  if (!TEST || process.env.SILO_MEDIA_ASK) {
    const r = await saveDialog(win, { title: audio ? 'Save sound as' : 'Save video as', properties: isAnon(tab) ? ['dontAddToRecent'] : [], defaultPath: file, filters: [{ name: ext.slice(1).toUpperCase(), extensions: [ext.slice(1)] }, { name: 'All files', extensions: ['*'] }] });
    if (r.canceled || !r.filePath) return null;
    file = r.filePath;
  }
  return { anon: isAnon(tab), file, dir: path.dirname(file), base: path.basename(file).replace(MEDIA_EXT, ''), stage: fs.mkdtempSync(path.join(app.getPath('temp'), 'silo-dl-')) };
}
/* Moves a finished file from the temporary folder to the chosen place. A file type that differs from the chosen one keeps its own ending, and never overwrites anything. */
async function placeMedia(rec) {
  if ((rec.anonTab || (rec.where && rec.where.anon)) && rec.path && anon.fileIsProgram(rec.path)) { removeAll(rec.path); throw new Error('This file is a program, and an Anonymous tab refuses programs. It was deleted.'); }
  const w = rec.where; if (!w || !rec.path || path.resolve(path.dirname(rec.path)).toLowerCase() !== path.resolve(w.stage).toLowerCase() || !fs.existsSync(rec.path)) return;
  const ext = path.extname(rec.path), ready = '\u201c' + (w.base + ext).slice(0, 80) + '\u201d is ready, but '; let to = '';
  const giveUp = e => { w.keep = true; throw new Error('Could not save to the chosen folder (' + e.code + '). The finished file is in ' + rec.path); };
  const another = async () => { const r = await saveDialog(win, { title: 'Save as', properties: w.anon ? ['dontAddToRecent'] : [], defaultPath: path.join(isDir(app.getPath('downloads')) ? app.getPath('downloads') : app.getPath('home'), w.base + ext) }); if (r.canceled) return false; w.file = path.extname(r.filePath).toLowerCase() === ext.toLowerCase() ? r.filePath : r.filePath + ext; w.dir = path.dirname(w.file); w.base = path.basename(w.file, path.extname(w.file)); return true; };
  for (;;) {   // the folder can be gone, full or locked by the time the file is finished
    if (!isDir(w.dir) && !noAsk()) { const a = await askFolder(w.dir, ready + 'the folder you chose is not there any more.'); if (a === 'cancel' || (a === 'other' && !await another())) giveUp({ code: 'ENOENT' }); }
    to = path.join(w.dir, w.base + ext); if (to.toLowerCase() !== w.file.toLowerCase() && fs.existsSync(to)) to = media.uniquePath(w.dir, w.base, ext, fs.existsSync);
    const had = fs.existsSync(to);
    try {
      try { await fs.promises.rename(rec.path, to); } catch (e) { await fs.promises.copyFile(rec.path, to); removeAll(rec.path); }   // another drive: copy
      break;
    } catch (e) { if (!had) removeAll(to); if (noAsk() || !await cannotSave(to, e, win, ready + 'it could not be saved there.') || !await another()) giveUp(e); }
  }
  rec.path = to; removeAll(w.stage); rec.where = null;
}
const mediaDir = rec => rec.where ? rec.where.stage : app.getPath('downloads');
const mediaBase = (rec, tab) => rec.where ? rec.where.base : media.safeName(tab.title && tab.title !== 'New tab' ? tab.title : policy.hostOf(tab.url)).slice(0, 60);
/* A file that can run code is held (paused) while the question is on screen. The question never blocks the browser, and only one is shown at a time:
   a page that fires several of these downloads gets the extra ones refused instead of a pile of dialogs. */
let dangerAsk = false, dangerLast = 0;
function onDownload(ses, e, item, wc) {
  const name = item.getFilename();
  if (probes.has(ses)) { e.preventDefault(); const p = probes.get(ses); if (p.note) p.note('download', name); return; }   // the site test never saves anything
  /* also covers "Download" in a video player's own menu and "Save link as" on a video or sound file */
  if (DRM && (/^(video|audio)\//i.test(item.getMimeType()) || MEDIA_EXT.test(name))) { e.preventDefault(); toUi('toast', NO_SAVE); return; }
  const at = anonSes.get(ses); if (at && anon.refused(name)) { e.preventDefault(); toUi('toast', 'Refused ' + name.slice(0, 80) + '. An Anonymous tab does not save programs, scripts or archives. If you trust this file, open the page in another tab.'); return; }
  if (at && !wantSave.has((item.getURLChain && item.getURLChain()[0]) || item.getURL()) && Date.now() - (at.lastReal || 0) > 10000) { e.preventDefault(); toUi('toast', 'Refused a file this Anonymous tab tried to save by itself: ' + name.slice(0, 80)); return; }
  const danger = policy.dangerousFile(name);
  if (danger && (dangerAsk || Date.now() - dangerLast < 3000 || !win || win.isDestroyed())) { e.preventDefault(); return; }
  if (danger) { dangerAsk = true; dangerLast = Date.now(); }
  const first = (item.getURLChain && item.getURLChain()[0]) || item.getURL(), where = wantSave.get(first) || null; if (where) wantSave.delete(first);
  const dir = where ? where.stage : app.getPath('downloads');
  const ext = path.extname(name); const out = media.uniquePath(dir, where ? where.base : path.basename(name, ext), where && !ext ? path.extname(where.file) : ext, fs.existsSync);
  item.setSavePath(out);
  const rec = { id: ++dlSeq, name: path.basename(where ? where.file : out), kind: 'file', state: 'progressing', received: 0, total: item.getTotalBytes(), path: out, error: '', where, anonTab: at ? at.id : 0 };
  downloads.unshift(rec);
  item.on('updated', (ev, st) => { rec.received = item.getReceivedBytes(); rec.total = item.getTotalBytes(); if (st === 'interrupted' && !rec.cancelled && !rec.retried && /^https?:/i.test(item.getURL())) { rec.retried = true; rec.swap = true; rec.name = path.basename(out) + ' · trying again'; pushState(); try { item.cancel(); } catch (e) { /* done fires either way */ } return; }
    rec.state = st === 'interrupted' ? 'interrupted' : item.isPaused() ? 'paused' : 'progressing'; pushState(); });
  rec.kill = () => item.cancel();
  rec.cleanup = () => removeAll(out);
  if (danger) {
    const drop = () => { rec.cancelled = true; const i = downloads.indexOf(rec); if (i >= 0) downloads.splice(i, 1); try { item.cancel(); } catch (x) { /* already stopped */ } removeAll(out); if (where) removeAll(where.stage); pushState(); };
    try { item.pause(); } catch (x) { drop(); dangerAsk = false; return; }
    dialog.showMessageBox(win, { type: 'warning', buttons: ['Cancel', 'Download anyway'], defaultId: 0, cancelId: 0, title: 'File can run code', message: name + ' can run code on your computer.', detail: 'Only keep it if you trust the site and expected this file. Scan it with Silos by nesiam.com’s analyzer first if unsure.' })
      .then(r => { dangerAsk = false; if (r.response === 0) drop(); else { try { item.resume(); } catch (x) { drop(); } } })
      .catch(() => { dangerAsk = false; drop(); });
  }
  const srcUrl = item.getURL(), refUrl = wc && !wc.isDestroyed() ? wc.getURL() : '';
  /* A download the browser gave up on ("Did not finish") gets one more try, fetched again with the page as referrer and this tab's cookies. */
  const again = () => {
    const ac = new AbortController(); rec.kill = () => ac.abort(); rec.state = 'progressing'; rec.error = ''; rec.received = 0; rec.total = 100; rec.name = path.basename(out) + ' · trying again'; pushState();
    fetchToFile(ses, media.safeHttpUrl(srcUrl), out, f => { rec.received = Math.round(f * 100); pushState(); }, ac.signal, refUrl, '')
      .then(async () => { if (rec.cancelled) { removeAll(out); return; } await placeMedia(rec); rec.state = 'completed'; rec.received = rec.total = 100; rec.name = path.basename(rec.path); rec.kill = null; pushState(); toUi('dl-done'); })
      .catch(err => { removeAll(out); if (rec.cancelled) return; rec.state = 'failed'; rec.error = (err && WHY[err.code]) || (/net::ERR_(CONTENT_LENGTH_MISMATCH|CONNECTION|INCOMPLETE|EMPTY_RESPONSE|NETWORK|INTERNET)/.test(String(err && err.message)) ? 'The connection broke off before the file was complete.' : String((err && err.message) || err).slice(0, 160)); rec.name = path.basename(out); rec.kill = null; pushState(); toUi('toast', 'Could not save ' + rec.name.slice(0, 80) + '. ' + rec.error); });
  };
  item.once('done', async (ev, st) => {
    rec.received = item.getReceivedBytes();
    if (rec.swap && !rec.cancelled) { rec.swap = false; removeAll(out); again(); return; }
    if (st === 'interrupted' && !rec.cancelled && !rec.retried && /^https?:/i.test(srcUrl)) { rec.retried = true; removeAll(out); again(); return; }
    if (st === 'completed' && !rec.cancelled && (rec.where || rec.anonTab)) { try { await placeMedia(rec); rec.name = path.basename(rec.path); } catch (e) { rec.state = 'failed'; rec.error = e.message; rec.kill = null; if (!rec.anonTab) note('Download', rec.name, 'failed'); pushState(); return; } }
    if (!rec.cancelled) rec.state = st; if (!rec.anonTab) note('Download', rec.name, rec.cancelled ? 'cancelled' : st); if (st !== 'completed') removeAll(out); rec.kill = null; pushState(); if (st === 'completed' && !rec.cancelled) toUi('dl-done'); else if (!rec.cancelled) toUi('toast', 'Could not save ' + rec.name.slice(0, 80) + '. The download did not finish.');
  });
  pushState();
}
/* Stop a program AND everything it started (yt-dlp runs a helper process underneath itself, so a plain kill leaves the download going). */
function killTree(child) {
  if (!child || !child.pid) return;
  try {
    if (process.platform === 'win32') spawn('taskkill', ['/PID', String(child.pid), '/T', '/F'], { windowsHide: true, stdio: 'ignore', shell: false });
    else { try { process.kill(-child.pid, 'SIGKILL'); } catch (e) { child.kill('SIGKILL'); } }
  } catch (e) { try { child.kill('SIGKILL'); } catch (e2) { /* already gone */ } }
}
function removeAll(p) { try { fs.rmSync(p, { recursive: true, force: true, maxRetries: 8, retryDelay: 250 }); } catch (e) { /* will be removed on next start */ } }
function cancelRecord(rec) {
  if (!rec || (rec.state !== 'progressing' && rec.state !== 'paused')) return;   // a paused download can be cancelled too
  rec.cancelled = true; rec.state = 'cancelled'; rec.error = ''; pushState();      // show it at once
  try { rec.kill && rec.kill(); } catch (e) { /* ignore */ }
  setTimeout(() => { try { rec.cleanup && rec.cleanup(); } catch (e) { /* ignore */ } }, 400);   // after the process has let go of its files
}
function runTool(rec, cmd, args, onLine) {
  let child; try { child = spawn(cmd, args, { shell: false, windowsHide: true, detached: process.platform !== 'win32', stdio: ['ignore', 'pipe', 'pipe'] }); } catch (err) { rec.state = 'failed'; rec.error = err.message; pushState(); return; }
  const feed = buf => String(buf).split(/\r?\n|\r/).forEach(l => l && !rec.cancelled && onLine && onLine(l));
  child.stdout.on('data', feed); child.stderr.on('data', feed);
  child.on('error', err => { if (rec.cancelled) return; rec.state = 'failed'; rec.error = err.code === 'ENOENT' ? cmd + ' was not found. Install it and set its path in Settings, Downloads.' : err.message; pushState(); });
  child.on('close', async code => {
    if (rec.cancelled) { try { rec.cleanup && rec.cleanup(); } catch (e) { /* ignore */ } rec.kill = null; pushState(); return; }
    if (code !== 0 && rec.failover) {   // the first way failed: try the other ways before giving up
      const fo = rec.failover; rec.failover = null; rec.kill = null; rec.name = 'Trying another way…'; pushState();
      fo(rec.lastErr || ('the tool stopped with code ' + code)).catch(err => { if (!rec.cancelled) { rec.state = 'failed'; rec.error = String(err.message || err).slice(0, 300); } }).finally(() => { if (rec.state === 'progressing') { rec.state = 'failed'; if (!rec.error) rec.error = 'Could not save it.'; } rec.kill = null; if (rec.cleanup && rec.state !== 'progressing') { try { rec.cleanup(); } catch (e) { /* ignore */ } } pushState(); });
      return;
    }
    try { if (rec.finish) rec.finish(code); } catch (e) { /* keep going */ }
    if (code === 0 && rec.state !== 'failed') { try { await placeMedia(rec); if (rec.path) rec.name = path.basename(rec.path); } catch (e) { rec.state = 'failed'; rec.error = e.message; } if (rec.cancelled) return; }
    if (rec.state !== 'failed') { rec.state = code === 0 ? 'completed' : 'failed'; if (code !== 0 && !rec.error) rec.error = 'The tool stopped with code ' + code + '. DRM-protected or login-only media cannot be saved.'; rec.received = rec.total = 100; }
    if (rec.cleanup && rec.state === 'completed') { try { rec.cleanup(); } catch (e) { /* ignore */ } }
    rec.kill = null; pushState();
  });
  rec.kill = () => killTree(child);
}
/* ---- save a separate video file and audio file as ONE file, automatically ---- */
async function fetchToFile(ses, url, file, onFrac, signal, referer, spoofIp) {
  const headers = {}; if (referer && /^https?:/i.test(referer)) headers.Referer = referer; if (spoofIp) { headers['X-Forwarded-For'] = spoofIp; headers['X-Real-IP'] = spoofIp; }
  const res = await ses.fetch(url, { signal, credentials: 'include', headers });
  if (!res.ok) throw new Error('The site refused the download (HTTP ' + res.status + ').');
  const total = +res.headers.get('content-length') || 0; let got = 0; const out = fs.createWriteStream(file);
  try {
    for await (const chunk of res.body) { got += chunk.length; if (got > 8e9) throw new Error('File too large'); if (!out.write(chunk)) await new Promise(r => out.once('drain', r)); if (onFrac && total) onFrac(got / total); }
  } finally { await new Promise(r => out.end(r)); }
}
function runWait(cmd, args, onLine, rec, label) {   // rec.kill is set so Cancel can stop it
  return new Promise((resolve, reject) => {
    let child; try { child = spawn(cmd, args, { shell: false, windowsHide: true, detached: process.platform !== 'win32', stdio: ['ignore', 'pipe', 'pipe'] }); } catch (e) { return reject(e); }
    let tail = ''; const feed = b => String(b).split(/\r?\n|\r/).forEach(l => { if (l) { tail = l; onLine && onLine(l); } });
    child.stdout.on('data', feed); child.stderr.on('data', feed); child.on('error', reject);
    child.on('close', code => code === 0 ? resolve() : reject(new Error((label || 'ffmpeg') + ' stopped: ' + tail.slice(0, 200))));
    if (rec) rec.ffchild = child;
  });
}
async function runTogether(rec, tab, req, ffPath, spoofIp, chain) {
  const ac = new AbortController(); rec.kill = () => { ac.abort(); if (rec.ffchild) killTree(rec.ffchild); };
  const tmp = fs.mkdtempSync(path.join(app.getPath('temp'), 'silo-tog-'));
  try {
    const vurl = media.safeHttpUrl(req.videoUrl), aurl = media.safeHttpUrl(req.audioUrl);
    const ext = (u, d) => { const e = path.extname(new URL(u).pathname).toLowerCase(); return /^\.[a-z0-9]{2,4}$/.test(e) ? e : d; };
    const vf = path.join(tmp, 'video' + ext(vurl, '.mp4')), af = path.join(tmp, 'audio' + ext(aurl, '.m4a'));
    const bump = (base, span) => p => { rec.received = base + Math.round(p * span); pushState(); };
    rec.name = 'Downloading the video…'; pushState(); await fetchToFile(tab.ses, vurl, vf, bump(0, 45), ac.signal, tab.url, spoofIp);
    rec.name = 'Downloading the sound…'; pushState(); await fetchToFile(tab.ses, aurl, af, bump(45, 45), ac.signal, tab.url, spoofIp);
    const probe = f => { const r = spawnSync(ffPath, ['-hide_banner', '-i', f], { timeout: 15000, windowsHide: true, shell: false, encoding: 'utf8' }); return media.parseProbe(String(r.stderr || '')); };
    const pv = probe(vf), pa = probe(af);
    if (!pv.hasVideo) throw new Error('The video file has no picture in it.');
    const out = media.uniquePath(mediaDir(rec), mediaBase(rec, tab), media.mixExt(vf), fs.existsSync); let note = '';
    if (pv.hasAudio) { fs.copyFileSync(vf, out); note = ' (the video already had sound)'; }
    else {
      if (!pa.hasAudio) throw new Error('The audio file has no sound in it.');
      rec.name = 'Combining picture and sound…'; rec.received = 92; pushState();
      const total = Math.min(pv.seconds || 0, pa.seconds || pv.seconds || 0) || pv.seconds;
      await runWait(ffPath, media.buildMixArgs(vf, af, out, { mode: 'replace' }), l => { const t = media.parseClock(l); if (t !== null && total) { rec.received = 92 + Math.min(7, Math.round(t / total * 7)); pushState(); } });
    }
    if (rec.cancelled) { removeAll(out); return; }
    rec.path = out; await placeMedia(rec); rec.name = path.basename(rec.path) + note; rec.received = rec.total = 100; rec.state = 'completed';
  } catch (err) { if (chain && !rec.cancelled) { removeAll(tmp); throw err; } if (!rec.cancelled) { rec.state = 'failed'; rec.error = String(err.message || err); } }
  finally { removeAll(tmp); if (rec.cancelled && rec.path) removeAll(rec.path); rec.kill = null; pushState(); }
}
/* When the first way of saving a video fails, try the others instead of stopping at "Did not finish":
   1. the newest yt-dlp (an old one is the usual reason a site stops working), once a day at most;
   2. the video the page itself loads: a stream through ffmpeg, a picture file plus a sound file, or one plain file,
      sent with the page as referrer and this tab's own cookies (what the page itself would send). */
const cookieHeader = async (ses, url) => { try { return (await ses.cookies.get({ url })).map(c => c.name + '=' + c.value).join('; ').slice(0, 4000); } catch (e) { return ''; } };
/* Silos' own stream saver (src/hls.js) and a page scan for video addresses. Both go through the tab's own session, so cookies, referrer and proxy are the page's. */
const sesGetter = (ses, ref, spoofIp) => async (url, o) => {
  o = o || {}; const headers = {}; if (ref) headers.Referer = ref; if (spoofIp) { headers['X-Forwarded-For'] = spoofIp; headers['X-Real-IP'] = spoofIp; }
  if (o.range) headers.Range = 'bytes=' + o.range[0] + '-' + o.range[1];
  const res = await ses.fetch(media.safeHttpUrl(url), { signal: o.signal, credentials: 'include', headers });
  if (!res.ok) throw new Error('The site refused (HTTP ' + res.status + ').');
  if (o.range && res.status !== 206) throw new Error('The site ignored a partial-file request.');
  const chunks = []; let n = 0; for await (const c of res.body) { n += c.length; if (n > (o.max || 1e8)) throw new Error('A piece was too large.'); chunks.push(c); }
  return Buffer.concat(chunks);
};
async function scanPageMedia(tab) {
  try { return pagescan.classify(await withTimeout(tab.wc.executeJavaScriptInIsolatedWorld(997, [{ code: pagescan.CODE }]), 6000), media.safeHttpUrl); } catch (e) { return []; }
}
/* Saves one HLS stream with the built-in downloader; joins picture and sound and converts to MP4 when ffmpeg is there. Returns the finished file. */
async function builtinStream(rec, tab, url, ctx, ac, ref) {
  const get = sesGetter(tab.ses, ref, ctx.spoofIp), tmp = fs.mkdtempSync(path.join(app.getPath('temp'), 'silo-hls-'));
  try {
    const r = await hls.resolve(get, url, { signal: ac.signal, audioOnly: ctx.audioOnly, maxHeight: ctx.maxHeight });
    const vf = path.join(tmp, 'v.bin'), af = path.join(tmp, 'a.bin'); const span = r.audioUrl && ctx.ffOk ? 40 : 80;
    rec.name = 'Saving the stream with the built-in downloader…'; pushState();
    const v = await hls.saveMedia(get, r.pl, vf, { signal: ac.signal, onProgress: p => { rec.received = 10 + Math.round(p * span); pushState(); } });
    let hasA = false;
    if (r.audioUrl && ctx.ffOk) { const ar = await hls.resolve(get, r.audioUrl, { signal: ac.signal }); await hls.saveMedia(get, ar.pl, af, { signal: ac.signal, onProgress: p => { rec.received = 50 + Math.round(p * 40); pushState(); } }); hasA = true; }
    const base = mediaBase(rec, tab), dir = mediaDir(rec);
    if (ctx.ffOk) {
      const out = media.uniquePath(dir, base, ctx.audioOnly ? '.m4a' : '.mp4', fs.existsSync);
      const inFile = path.join(tmp, 'v.' + v.container), aFile = path.join(tmp, 'a.' + (hasA ? 'ts' : 'bin')); fs.renameSync(vf, inFile); if (hasA) fs.renameSync(af, aFile);
      rec.name = 'Finishing the file…'; rec.received = 93; pushState();
      try {
        await runWait(ctx.ffPath, ['-hide_banner', '-nostdin', '-y', '-i', inFile, ...(hasA ? ['-i', aFile, '-map', '0:v:0?', '-map', '1:a:0'] : []), ...(ctx.audioOnly ? ['-vn'] : []), '-c', 'copy', out], null, rec, 'ffmpeg');
        if (fs.statSync(out).size > 20000) return { path: out, note: '' };
      } catch (e) { removeAll(out); if (ac.signal.aborted) throw e; }
      const raw = media.uniquePath(dir, base, '.' + v.container, fs.existsSync); fs.copyFileSync(inFile, raw); return { path: raw, note: ' (could not convert to MP4; saved as ' + v.container.toUpperCase() + ')' };
    }
    const raw = media.uniquePath(dir, base, '.' + v.container, fs.existsSync); fs.copyFileSync(vf, raw);
    return { path: raw, note: (r.audioUrl && !ctx.audioOnly ? ' (picture only: press “Install video tools” to get the sound joined)' : '') };
  } finally { removeAll(tmp); }
}
async function mediaFailover(rec, tabId, ctx, firstError) {
  const tried = []; const why = (what, err) => tried.push(what + ': ' + String((err && err.message) || err).replace(/^(ffmpeg|yt-dlp) stopped: /, '').replace(/\s+/g, ' ').slice(0, 80));
  const gone = () => rec.cancelled; const ac = new AbortController(); rec.kill = () => { ac.abort(); if (rec.ffchild) killTree(rec.ffchild); };
  const ok = async (p, note) => { rec.path = p; await placeMedia(rec); rec.name = path.basename(rec.path) + (note || ''); rec.received = rec.total = 100; rec.state = 'completed'; rec.error = ''; pushState(); };
  const exists = p => { try { return fs.statSync(p).size > 20000; } catch (e) { return false; } };
  why('first try', firstError || 'failed');
  if (ctx.ytManaged && !ctx.seed && !ctx.onProxy && Date.now() - (store.data.ytUpdated || 0) > 864e5) {
    rec.name = 'Updating the download tool…'; rec.received = 5; pushState(); let upd = false;
    try { await tools.installYtdlp(ctx.toolDir); store.data.ytUpdated = Date.now(); store.save(); upd = true; } catch (e) { why('tool update', e); }
    if (upd && !gone()) { rec.name = 'Trying again with the newest tool…'; pushState(); try { await rec.ytRun(); if (gone()) return; return ok(rec.path); } catch (e) { why('newest tool', e); } }
  }
  const tab = tabs.get(tabId); if (!tab || tab.wc.isDestroyed() || gone()) throw new Error(tried.join(' · '));
  rec.name = 'Looking for the video on the page…'; pushState();
  let found = ctx.seed ? ctx.seed.slice() : [...tab.media.values()]; if (!ctx.seed) { const have = new Set(found.map(m => m.url)); for (const m of await scanPageMedia(tab)) if (!have.has(m.url)) found.push(m); }
  if (gone()) return;
  const ref = /^https?:/i.test(tab.url) ? tab.url : '', origin = ref ? new URL(ref).origin : '';
  const base = mediaBase(rec, tab), dir = mediaDir(rec), ua = ctx.ua;
  const bump = p => { rec.received = 10 + Math.round(p * 85); pushState(); };
  const streams = found.filter(m => m.kind === 'hls' || m.kind === 'dash').sort((x, y) => (x.scanned ? 1 : 0) - (y.scanned ? 1 : 0)).slice(0, 3);
  for (const m of streams) {
    if (gone()) return;
    if (m.kind === 'hls') {   // 1. the built-in downloader: no other program needed, and it goes through the tab's own connection (so also through your proxy)
      rec.received = 10; pushState();
      try { const r = await builtinStream(rec, tab, m.url, ctx, ac, ref); if (gone()) { removeAll(r.path); return; } return ok(r.path, r.note); }
      catch (e) { if (gone()) return; why('built-in stream saver', e); if (e && e.code === 'drm') throw new Error('Could not save it. This video is protected by DRM, which Silos does not get around.'); }
    }
    if (ctx.onProxy) { why('stream', 'ffmpeg skipped, it cannot go through your proxy'); continue; }
    if (!ctx.ffOk) { why('stream', 'ffmpeg is not installed'); continue; }
    const out = media.uniquePath(dir, base, ctx.audioOnly ? '.m4a' : '.mp4', fs.existsSync); rec.name = 'Trying the stream the page loads…'; rec.received = 10; pushState();
    try {
      const cookie = await cookieHeader(tab.ses, m.url);
      await runWait(ctx.ffPath, media.buildFfmpegArgs(m.url, out, { audioOnly: ctx.audioOnly, userAgent: ua, spoofIp: ctx.spoofIp, referer: ref, origin, cookie }), l => { if (/time=/.test(l)) { rec.name = 'Saving the stream · ' + (l.match(/time=(\S+)/) || [])[1]; pushState(); } }, rec, 'ffmpeg');
      if (gone()) { removeAll(out); return; } if (!exists(out)) throw new Error('the file came out empty'); return ok(out);
    } catch (e) { removeAll(out); if (gone()) return; why('stream', e); }
  }
  const big = k => found.filter(m => m.kind === k).sort((x, y) => (y.size || 0) - (x.size || 0))[0];
  const bv = big('video'), ba = big('audio');
  if (!ctx.audioOnly && bv && ba && ctx.ffOk) {
    rec.name = 'Trying the picture and sound files…'; rec.received = 10; pushState();
    try { await runTogether(rec, tab, { videoUrl: bv.url, audioUrl: ba.url }, ctx.ffPath, ctx.spoofIp, true); if (gone()) return; if (rec.state === 'completed') return; } catch (e) { if (gone()) return; why('picture + sound', e); }
  }
  const one = ctx.audioOnly ? ba : bv;
  if (one && !(bv && ba && !ctx.audioOnly && rec.state === 'completed')) {
    let u = ''; try { u = media.safeHttpUrl(one.url); } catch (e) { why('file', 'not a web address'); }
    if (u) {
      const ex = path.extname(new URL(u).pathname).toLowerCase(), out = media.uniquePath(dir, base, /^\.[a-z0-9]{2,4}$/.test(ex) ? ex : (ctx.audioOnly ? '.m4a' : '.mp4'), fs.existsSync);
      rec.name = 'Trying the file the page loads…'; rec.received = 10; pushState();
      try { await fetchToFile(tab.ses, u, out, bump, ac.signal, ref, ctx.spoofIp); if (gone()) { removeAll(out); return; } if (!exists(out)) throw new Error('the file came out empty'); return ok(out); }
      catch (e) { removeAll(out); if (gone()) return; why('file', e); }
    }
  }
  if (!streams.length && !bv && !ba) why('page', 'no video file was seen on the page yet (press play, then try again)');
  throw new Error('Could not save it. ' + tried.join(' · ') + '. You can also use "Record this tab".');
}
/* true: started. false: refused (a message was shown). null: you closed the Save window. */
async function startMedia(tabId, req) {
  if (DRM) { toUi('toast', NO_SAVE); return false; }
  const tab = tabs.get(tabId); if (!tab) return false;
  const audioOnly = !!req.audioOnly;
  const title = media.safeName(tab.title && tab.title !== 'New tab' ? tab.title : policy.hostOf(tab.url)).slice(0, 60);
  const urlExt = u => { try { return path.extname(new URL(u).pathname); } catch (e) { return ''; } };
  if (req.mode === 'direct') {
    const u = media.safeHttpUrl(req.url), e = urlExt(u).toLowerCase();
    let base = ''; try { base = decodeURIComponent(path.basename(new URL(u).pathname, urlExt(u))); } catch (x) { /* use the title */ }
    const where = await askMediaPath(title || base, MEDIA_EXT.test(e) ? e : (audioOnly ? '.m4a' : '.mp4'), audioOnly || /\.(mp3|m4a|aac|ogg|opus|wav|flac)$/i.test(e), tab); if (!where) return null;
    wantSave.set(u, where); tab.ses.downloadURL(u); return true;
  }
  /* Hide the real address on downloads: route yt-dlp through the VPN/proxy so the site sees
     the proxy and not you; give every tool the browser's own User-Agent (ffmpeg otherwise
     announces itself as "Lavf/..."); and add a random decoy X-Forwarded-For. The decoy only
     changes what a site logs as the forwarded address — the proxy is what hides your IP. */
  const rule = proxyRule(); const onProxy = proxiedFor(tab);
  let dlUa = ''; try { dlUa = tab.ses.getUserAgent(); } catch (e) { /* default */ }
  const spoofIp = media.randomIp();
  /* ffmpeg streaming cannot be guaranteed to send https through the proxy, so it would leak
     the real IP while the proxy is on. Block only that case; yt-dlp and 'together' route safely. */
  if (req.mode === 'stream' && onProxy) { toUi('toast', 'The streaming (ffmpeg) download cannot be guaranteed to go through your VPN/proxy, so it is blocked while the proxy is on. Use the standard "Download video/audio" option to stay hidden.'); return false; }
  const toolDir = path.join(app.getPath('userData'), 'tools');
  const ff = tools.resolve('ffmpeg', S().ffmpegPath, toolDir), yt = tools.resolve('yt-dlp', S().ytdlpPath, toolDir);
  const need = req.mode === 'hlsq' ? null : (req.mode === 'stream' || req.mode === 'together') ? (ff.ok ? null : 'ffmpeg') : (yt.ok ? null : 'yt-dlp');
  if (need) { toUi('toast', need + ' is not installed yet. Press “Install video tools” in this panel.'); toUi('open-panel', 'media'); return false; }
  const format = S().dlVideoFormat;
  const ext = req.mode === 'together' ? media.mixExt(urlExt(req.videoUrl)) : audioOnly ? (req.mode === 'page' ? '.mp3' : '.m4a') : req.mode === 'page' && format && format !== 'auto' ? '.' + format : '.mp4';
  const where = await askMediaPath(title, ext, audioOnly, tab); if (!where) return null;
  if (!tabs.has(tabId)) { removeAll(where.stage); return false; }
  const dir = where.stage;
  if (req.mode === 'hlsq') {   // one quality of a stream, saved by the built-in downloader (no other program needed; goes through the tab's own connection)
    const rec = { id: ++dlSeq, name: 'Preparing…', kind: 'media', state: 'progressing', received: 0, total: 100, path: '', error: '', where, anonTab: isAnon(tab) ? tab.id : 0 }; downloads.unshift(rec); pushState();
    const ac = new AbortController(); rec.kill = () => { ac.abort(); if (rec.ffchild) killTree(rec.ffchild); };
    builtinStream(rec, tab, media.safeHttpUrl(req.url), { audioOnly, ffOk: ff.ok, ffPath: ff.path, spoofIp, maxHeight: req.maxHeight }, ac, tab.url)
      .then(async o => { if (rec.cancelled) { removeAll(o.path); return; } rec.path = o.path; await placeMedia(rec); rec.name = path.basename(rec.path) + (o.note || ''); rec.state = 'completed'; rec.received = rec.total = 100; rec.kill = null; pushState(); })
      .catch(err => { if (rec.cancelled) return; rec.state = 'failed'; rec.error = err && err.code === 'drm' ? 'This video is protected by DRM, which Silos does not get around.' : String((err && err.message) || err).slice(0, 200); rec.kill = null; pushState(); });
    return true;
  }
  const rec = { id: ++dlSeq, name: 'Preparing…', kind: 'media', state: 'progressing', received: 0, total: 100, path: '', error: '', where, anonTab: isAnon(tab) ? tab.id : 0 }; downloads.unshift(rec);
  if (req.mode === 'together') { rec.name = 'Preparing…'; pushState(); runTogether(rec, tab, req, ff.path, spoofIp); return true; }
  try {
    if (req.mode === 'stream') {
      const out = media.uniquePath(dir, 'stream-' + Date.now(), audioOnly ? '.m4a' : '.mp4', fs.existsSync); rec.name = path.basename(out); rec.path = out; rec.cleanup = () => removeAll(out);
      rec.failover = err => mediaFailover(rec, tabId, { seed: [{ url: req.url, kind: /\.mpd(\?|$)/i.test(req.url) ? 'dash' : 'hls', size: 0, type: '' }], onProxy, audioOnly, ffOk: ff.ok, ffPath: ff.path, spoofIp, ua: dlUa }, err);
      runTool(rec, ff.path, media.buildFfmpegArgs(req.url, out, { audioOnly, userAgent: dlUa, spoofIp }), l => { if (/time=/.test(l)) { rec.name = path.basename(out) + ' · ' + (l.match(/time=(\S+)/) || [])[1]; pushState(); } });
    } else {
      rec.name = (audioOnly ? 'Audio from ' : 'Video from ') + policy.hostOf(req.url);
      const ffDir = ff.ok && path.isAbsolute(ff.path) ? path.dirname(ff.path) : '';
      const pathFile = path.join(app.getPath('temp'), 'silo-path-' + rec.id + '.txt'); const started = Date.now();
      const tempDir = fs.mkdtempSync(path.join(app.getPath('temp'), 'silo-dl-')); rec.cleanup = () => { removeAll(tempDir); removeAll(pathFile); };
      rec.finish = () => {
        try { const last = fs.readFileSync(pathFile, 'utf8').split(/\r?\n/).filter(Boolean).pop(); if (last && fs.existsSync(last)) { rec.path = last; rec.name = path.basename(last); } } catch (e) { /* fall back below */ }
        if (!rec.path || !fs.existsSync(rec.path)) {
          const recent = fs.readdirSync(dir).map(n => path.join(dir, n)).filter(p => { try { const s = fs.statSync(p); return s.isFile() && s.mtimeMs >= started - 2000 && !/\.(part|ytdl)$/i.test(p); } catch (e) { return false; } }).sort((x, y) => fs.statSync(y).mtimeMs - fs.statSync(x).mtimeMs);
          if (recent[0]) { rec.path = recent[0]; rec.name = path.basename(recent[0]); }
        }
        fs.rmSync(pathFile, { force: true });
      };
      const ytArgs = media.buildYtDlpArgs(req.url, { outDir: dir, audioOnly, maxHeight: req.maxHeight, videoFormat: S().dlVideoFormat, ffmpegDir: ffDir, pathFile, tempDir, proxy: onProxy ? rule : '', userAgent: dlUa, spoofIp, noTraces: isAnon(tab) });
      const onYtLine = l => { const p = media.parseProgress(l); if (p !== null) { rec.received = p; pushState(); } const m = l.match(/(?:Merging formats into|\[ExtractAudio\] Destination:|\[download\] Destination:)\s*"?(.+?)"?$/); if (m) { rec.path = m[1]; rec.name = path.basename(m[1]); } };
      const onYt = l => { const er = l.match(/^ERROR:\s*(?:\[[^\]]+\]\s*)?(.*)$/); if (er) rec.lastErr = er[1].slice(0, 160); onYtLine(l); };
      rec.ytRun = () => runWait(yt.path, ytArgs, onYt, rec, 'yt-dlp').then(() => { if (rec.finish) rec.finish(0); if (!rec.path || !fs.existsSync(rec.path)) throw new Error('no file was written'); });
      if (req.mode === 'page') rec.failover = err => mediaFailover(rec, tabId, { ytManaged: !!yt.path && path.dirname(yt.path) === toolDir, toolDir, onProxy, audioOnly, ffOk: ff.ok, ffPath: ff.path, spoofIp, ua: dlUa }, err);
      runTool(rec, yt.path, ytArgs, onYt);
    }
  } catch (err) { rec.state = 'failed'; rec.error = err.message; }
  pushState();
  return true;
}

/* ---------- state sync with the UI ---------- */
let pushTimer = null;
function stateForUi() {
  const active = tabs.get(activeId);
  return {
    activeId, panelOpen, test: TEST, groups: (store.data.tabGroups || []).map(g => ({ id: g.id, name: g.name, t: g.t, count: g.tabs.length, tabs: g.tabs.slice(0, 8).map(x => ({ title: x.title, url: x.url })) })), pins: store.data.pins || [], pinned: !!(active && (store.data.pins || []).some(p => p.url === active.url)), guardNew: Math.max(0, guardLog.filter(g => g.id > guardSeen).length), m365Alerts: m365log.filter(x => x.level !== 'info').length, m365Tabs: [...tabs.values()].filter(t => t.m365).length, threat: active && active.threat ? { verdict: active.threat.verdict, score: active.threat.score, trusted: !!active.threat.trusted } : null, inspecting: insp.on, inspectCount: insp.events.length, inspectWarn: insp.on ? insp.view({ onlyClicks: false }).warnings : 0, fullscreen: !!(win && !win.isDestroyed() && win.isFullScreen()),
    tabs: [...tabs.values()].map(t => {
      const ci = containerInfo(t.container); const sens = sealed(t.container) ? '' : labelOf(t.container); const proto = t.url.split(':')[0];
      return { id: t.id, anon: isAnon(t), cookiesOk: isAnon(t) && t.cookieOk.has(policy.registrable(t.topHost)), title: t.special === 'newtab' ? (isAnon(t) ? 'Anonymous tab' : 'New tab') : (t.title || t.url || 'New tab'), url: t.special === 'newtab' ? '' : t.url, tls: tabTls(t), loading: t.loading, audible: !t.wc.isDestroyed() && t.wc.isCurrentlyAudible(), muted: !t.wc.isDestroyed() && t.wc.audioMuted, canBack: t.wc.navigationHistory.canGoBack(), canForward: t.wc.navigationHistory.canGoForward(), isPdf: !!t.isPdf, container: t.container, containerLabel: ci.label, color: ci.color, secure: t.special ? 'internal' : proto === 'https' ? 'secure' : proto === 'http' ? 'insecure' : 'internal', blocked: t.blocked, mediaCount: t.media.size, proxied: !!(proxyRule() && (S().proxy.scope === 'all' || t.proxied)), denied: [...t.denied], host: t.topHost, siteRule: store.data.siteRules[policy.registrable(t.topHost)] || 'default', sens, m365: !!t.m365 || t.container === M365C, tokenCount: tokens.filter(x => x.tabId === t.id).length };
    }),
    version: app.getVersion(), update: updNotice, parts, edition: DRM ? 'drm' : 'standard', drm: DRM ? widevineInfo() : null, drmSites: store.data.drmSites || [], drmAllowed: !!(active && drmAllowedFor(active.topHost)),
    media: active ? [...active.media.values()] : [],
    settings: Object.assign({}, S(), { proxy: Object.assign({}, S().proxy, { pass: S().proxy.pass ? '••••' : '' }), abuseKey: S().abuseKey ? '••••' : '' }),
    bookmarks: store.data.bookmarks, bmCounts: bmColumns().map(c => c.length), bmPrev: bmColumns().map(c => c.slice(0, 1).map(b => String(b.title || b.url).slice(0, 80))), bmPrevUrl: bmColumns().map(c => (c[0] && c[0].url) || ''), blockedSites: store.data.blockedSites, containers: store.data.containers, downloads: downloads.slice(0, 30).map(d => ({ id: d.id, name: d.name, state: d.state, received: d.received, total: d.total, path: d.path, error: d.error, kind: d.kind }))
  };
}
function pushState() { if (pushTimer) return; pushTimer = setTimeout(() => { pushTimer = null; for (const d of downloads) if (d.where && !d.where.keep && !d.kill && ['failed', 'cancelled', 'interrupted'].includes(d.state)) { removeAll(d.where.stage); d.where = null; } toUi('state', stateForUi()); }, 40); }
function toUi(ch, data) { if (win && !win.isDestroyed()) win.webContents.send(ch, data); }

/* ---------- IPC: only the toolbar UI may call these ---------- */
function handle(ch, fn) { ipcMain.handle(ch, (e, ...a) => { if (!win || e.sender !== win.webContents) throw new Error('forbidden'); const run = () => (AUDITED[ch] ? audited(ch, fn, a) : fn(...a)), why = ch === 'settings:set' ? askcode.weaker(S(), a[0]) : '';
  return why ? askYou({ key: 'settings', keep: 120000, what: 'Someone is changing Silos: ' + why + '.' }).then(ok => { if (!ok) { pushState(); throw new Error('Not confirmed, so nothing was changed.'); } return run(); }) : run(); }); }

/* ---------- "Is this you?": before something risky, a code that is shown in a window left out of screenshots has to be typed (src/askcode.js) ---------- */
const REAL_INPUT = /^(mouseDown|mouseUp|rawKeyDown|keyDown|keyUp|char|touch|gestureTap|pointer)/i;
const askcode = require('./src/askcode'), asker = new askcode.AskCode();
let askWin = null, askNow = null;
const ASK_W = 440;
/* o: { what, more?, quiet?, key?, keep?, onQuiet? }; resolves true when the right code was typed. With a key, the answer counts for that key for `keep` milliseconds. */
function askYou(o) {
  const now = Date.now(); if (S().askMe === false || (o.key && asker.has(o.key, now))) return Promise.resolve(true);
  if (asker.locked(now)) { toUi('toast', 'Too many wrong codes. Wait a minute, then try again.'); return Promise.resolve(false); }
  if (askNow || !win || win.isDestroyed()) { if (askWin && !askWin.isDestroyed()) askWin.focus(); return Promise.resolve(false); }
  const code = asker.start(now); if (!code) return Promise.resolve(false);
  return new Promise(resolve => {
    const h = o.more ? 500 : 366, b = win.getBounds(), wa = screen.getDisplayMatching(b).workArea, spread = (from, size, own, lo, max) => Math.round(Math.max(lo, Math.min(from + 20 + Math.random() * Math.max(0, size - own - 40), lo + max - own)));   // a new place every time
    const z = askWin = new BrowserWindow({ parent: win, modal: true, x: spread(b.x, b.width, ASK_W, wa.x, wa.width), y: spread(b.y, b.height, h, wa.y, wa.height), width: ASK_W, height: h, frame: false, resizable: false, minimizable: false, maximizable: false, skipTaskbar: true, show: false, title: 'Is this you?', backgroundColor: nativeTheme.shouldUseDarkColors ? '#17212c' : '#ffffff',
      webPreferences: { preload: path.join(__dirname, 'ui', 'ask-preload.js'), sandbox: true, contextIsolation: true, nodeIntegration: false } });
    z.setContentProtection(true); z.setMenuBarVisibility(false); z.webContents.on('will-navigate', ev => ev.preventDefault()); z.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
    const timer = setTimeout(() => { if (!z.isDestroyed()) z.close(); }, askcode.LIFE);
    askNow = { o, code, result: 'not confirmed' }; if (TEST) global.__ask = { code, what: o.what, more: o.more || '' };
    z.once('ready-to-show', () => { if (!z.isDestroyed() && !(TEST && process.env.MTL_SHOW !== '1')) { z.show(); z.focus(); } });
    z.on('closed', () => {
      clearTimeout(timer); const r = askNow; askNow = null; askWin = null; asker.stop(); if (TEST) global.__ask = null; const ok = r.result === 'confirmed';
      note('Is this you?', o.log || o.what.replace(/\.$/, ''), r.result); if (ok && o.key) asker.grant(o.key, o.keep || 120000, Date.now()); if (r.result.startsWith('wrong')) toUi('toast', 'Three wrong codes, so it was stopped. You can try again in a minute.'); resolve(ok);
    });
    z.loadFile(path.join(__dirname, 'ui', 'ask.html'));
  });
}
const askOk = e => !!askNow && !!askWin && !askWin.isDestroyed() && e.sender === askWin.webContents;
ipcMain.handle('askwin:get', e => askOk(e) ? { what: askNow.o.what, more: askNow.o.more || '', quiet: askNow.o.quiet || '', code: askNow.code } : null);
ipcMain.on('askwin:cancel', e => { if (askOk(e)) askWin.close(); });
ipcMain.handle('askwin:answer', (e, text, quiet) => {
  if (!askOk(e) || typeof text !== 'string') return 'expired'; const r = asker.answer(text.slice(0, 20), Date.now()); if (r === 'wrong') return r;
  askNow.result = r === 'ok' ? 'confirmed' : r === 'locked' ? 'wrong code three times' : 'not confirmed'; if (r === 'ok' && quiet === true && askNow.o.onQuiet) askNow.o.onQuiet(); askWin.close(); return r;
});

/* ---------- activity log: actions you take, questions you answer, and what Silos stopped ---------- */
let audit = null;
const note = (action, target, result, always) => { if (audit && (always || S().auditLog !== false)) audit.add(anonHide(action), anonHide(target), anonHide(result)); };
/* the log says what happened in an Anonymous tab, never on which site */
const anonHide = v => { const hosts = new Set(); for (const t of tabs.values()) if (isAnon(t)) { for (const h of t.anonHosts) hosts.add(h); for (const h of [policy.hostOf(t.url || ''), t.topHost]) if (h) { hosts.add(h); hosts.add(policy.registrable(h)); } } return hosts.size ? anon.hide(v, hosts) : v; };
const AUDITED = { 'pc:trust': 'PC check: marked as known', 'settings:set': 'Changed settings', 'feeds:key': 'abuse.ch key', 'drm:site': 'Protected video setting', 'site:rule': 'Site rule', 'host:rule': 'Host rule', 'site:block': 'Blocked a site', 'site:unblock': 'Unblocked a site', 'site:clear': 'Cleared a site\'s data', 'frames:blockAll': 'Blocked hidden hosts', 'threat:trust': 'Marked a site as trusted', 'threat:clear': 'Cleared safety results', 'sso:forget': 'Forgot added sign-in apps', 'pw:forget': 'Forgot password sites', 'history:remove': 'Removed a history entry', 'history:clearDay': 'Cleared a day of history', 'history:clearAll': 'Cleared all history', 'history:clearSince': 'Cleared recent history', 'report:clear': 'Cleared reports', 'report:export': 'Exported a report', 'm365:clear': 'Cleared the Microsoft 365 log', 'guard:set': 'Guard setting', 'guard:clear': 'Cleared guard records', 'inspect:clear': 'Cleared inspector records', 'container:add': 'Added a silo', 'container:rename': 'Renamed a silo', 'container:delete': 'Deleted a silo', 'bm:export': 'Exported bookmarks', 'bm:import': 'Imported bookmarks', 'update:download': 'Downloaded a Silos update', 'update:run': 'Started the update installer', 'update:ytdlp': 'Updated yt-dlp', 'tools:install': 'Installed video tools', 'media:download': 'Asked to save media', 'rec:begin': 'Started recording', 'page:screenshot': 'Took a screenshot', 'vault:get': 'Opened the vault', 'vault:putSelection': 'Added to the vault', 'vault:putText': 'Added to the vault', 'vault:paste': 'Pasted from the vault', 'vault:remove': 'Removed from the vault', 'app:restart': 'Restarted Silos' };
/* what the action was about: never passwords, keys or vault contents */
function auditTarget(ch, a) {
  if (ch === 'feeds:key') return a[0] ? 'saved' : 'removed';
  if (ch.startsWith('vault:')) return '';
  if (ch === 'settings:set') return Object.entries(a[0] || {}).map(([k, v]) => k + (['boolean', 'number'].includes(typeof v) || (typeof v === 'string' && /^[a-z-]{1,20}$/i.test(v) && k !== 'searchUrl') ? '=' + v : '')).join(', ');
  return a.filter(v => ['string', 'number', 'boolean'].includes(typeof v)).join(' ');
}
function audited(ch, fn, a) {
  const what = AUDITED[ch], target = auditTarget(ch, a), always = ch === 'settings:set' && a[0] && 'auditLog' in a[0];   // turning the log off is itself recorded
  if (always) note(what, target, 'done', true);
  const done = r => { if (!always) note(what, target, r && r.ok === false ? 'failed: ' + (r.msg || r.error || '') : r === false ? 'not done' : 'done'); return r; };
  const failed = err => { note(what, target, 'error: ' + String((err && err.message) || err)); throw err; };
  let r; try { r = fn(...a); } catch (err) { return failed(err); }
  return r && typeof r.then === 'function' ? r.then(done, failed) : done(r);
}
function startAudit() {
  const dir = app.getPath('userData'), keyFile = path.join(dir, 'silo-audit.key'), sealed = safeStorage.isEncryptionAvailable(); let key = null;
  try { const b = fs.readFileSync(keyFile); key = Buffer.from(sealed ? safeStorage.decryptString(b) : b.toString(), 'hex'); } catch (e) { /* first start */ }
  if (!key || key.length !== 32) { key = require('crypto').randomBytes(32); try { fs.writeFileSync(keyFile, sealed ? safeStorage.encryptString(key.toString('hex')) : key.toString('hex'), { mode: 0o600 }); } catch (e) { /* ignore */ } }
  let user = ''; try { user = require('os').userInfo().username; } catch (e) { user = 'unknown'; }
  audit = new Audit(dir, key, { user, computer: require('os').hostname() });
  /* every question Silos asks, with the answer given */
  for (const fnName of ['showMessageBox', 'showMessageBoxSync']) {
    const orig = dialog[fnName].bind(dialog), record = (o, i) => note('Asked: ' + (o.message || o.title || ''), '', 'answered: ' + ((o.buttons || ['OK'])[i] || 'closed'));
    dialog[fnName] = fnName === 'showMessageBox' ? (...a) => orig(...a).then(r => { record(a[a.length - 1], r.response); return r; }) : (...a) => { const i = orig(...a); record(a[a.length - 1], i); return i; };
  }
  note('Silos started', 'version ' + app.getVersion() + (DRM ? ' (DRM edition)' : ''), 'ok');
}
handle('audit:get', () => ({ entries: audit ? audit.recent(100) : [], on: S().auditLog !== false }));
handle('audit:verify', () => (audit ? audit.verify() : { ok: false, entries: 0, problem: 'the log is not available' }));
handle('audit:export', async () => {
  if (!audit) return { ok: false, msg: 'The log is not available.' };
  if (!await askYou({ key: 'export', what: 'Someone is saving your activity log to a file.' })) return { ok: false, msg: 'Not confirmed. Nothing was exported.' };
  const r = await saveDialog(win, { title: 'Export the activity log', defaultPath: 'silos-activity-' + new Date().toISOString().slice(0, 10) + '.jsonl' });
  if (r.canceled || !r.filePath) return { ok: false, msg: 'Nothing was exported.' };
  const v = audit.verify();
  try { fs.writeFileSync(r.filePath, audit.files().map(f => fs.readFileSync(f, 'utf8')).join('')); } catch (e) { return { ok: false, msg: 'Could not save the log. ' + whyNot(e) }; }
  note('Exported the activity log', path.basename(r.filePath), v.ok ? 'check passed' : 'check failed: ' + v.problem);
  return { ok: true, msg: 'Exported ' + v.entries + ' entries. ' + (v.ok ? 'The log check passed.' : 'The log check FAILED: ' + v.problem + '.') };
});
const act = () => tabs.get(activeId);
handle('state', () => stateForUi());
handle('tab:new', o => { const here = tabs.get(activeId); createTab({ container: (o && o.container) || (o && o.url && isAnon(here) ? ANON : undefined), proxied: o && o.proxied, url: o && o.url }); });
handle('tab:close', id => closeTab(id));
handle('tab:activate', id => activate(id));
/* Drag a tab to a new place in the row: the tab map is rebuilt in the new order (the toolbar draws the tabs in map order). */
handle('tab:move', (id, index) => { if (!Number.isInteger(id) || !tabs.has(id) || !Number.isInteger(index)) return false; const ids = [...tabs.keys()].filter(x => x !== id); ids.splice(Math.max(0, Math.min(ids.length, index)), 0, id); if (ids.every((x, i) => x === [...tabs.keys()][i])) return false; const old = new Map(tabs); tabs.clear(); for (const x of ids) tabs.set(x, old.get(x)); pushState(); return true; });
handle('nav:go', (id, text) => { const t = tabs.get(id); if (t) openUrl(t, String(text || '')); });
handle('nav:back', id => { const t = tabs.get(id); if (t && t.wc.navigationHistory.canGoBack()) t.wc.navigationHistory.goBack(); });
handle('nav:forward', id => { const t = tabs.get(id); if (t && t.wc.navigationHistory.canGoForward()) t.wc.navigationHistory.goForward(); });
handle('nav:reload', id => { const t = tabs.get(id); if (t) { if (t.loading) t.wc.stop(); else t.wc.reload(); } });
/* One slim row replaces the system title bar and menu bar. The menus are still the native ones (so shortcuts keep working); the row only pops them open. */
handle('menu:popup', (name, x, y) => {
  if (!win || !['Tab', 'Edit', 'View', 'About'].includes(name)) return;
  const it = (Menu.getApplicationMenu() || { items: [] }).items.find(i => i.label === name); if (!it || !it.submenu) return;
  it.submenu.popup({ window: win, x: Math.round(+x) || 0, y: Math.round(+y) || 0 });
});
/* Updates: only when the user asks. Reads GitHub's public release list, picks the newest release of THIS edition, and can download its Windows installer
   into Downloads after checking it against the release's checksum file. It never runs the installer. */
const UPDATE_REPO = 'jaykaluza/iT-Toolset';
const UPD = DRM ? { prefix: 'browser-drm-v', exe: 'Silos-DRM-Setup.exe', sums: 'SHA256SUMS-drm.txt' } : { prefix: 'browser-v', exe: 'Silos-Browser-Setup.exe', sums: 'SHA256SUMS-windows.txt' };
let updInfo = null;
/* Test hook, never present in an installed build (TEST is false when packaged): point the check at a local mock of GitHub. */
const UPD_API = TEST && process.env.SILO_UPDATE_API ? process.env.SILO_UPDATE_API : 'https://api.github.com';
const UPD_DL = TEST && process.env.SILO_UPDATE_DL ? process.env.SILO_UPDATE_DL : 'https://github.com/' + UPDATE_REPO + '/releases/download/';
const UPD_FEED = TEST && process.env.SILO_UPDATE_FEED ? process.env.SILO_UPDATE_FEED : 'https://github.com/' + UPDATE_REPO + '/releases.atom';
const semver = v => String(v).split('.').map(n => parseInt(n, 10) || 0);
const newer = (a, b) => { const x = semver(a), y = semver(b); for (let i = 0; i < 3; i++) if ((x[i] || 0) !== (y[i] || 0)) return (x[i] || 0) > (y[i] || 0); return false; };
/* Parts inside Silos that may have patches: the engine, and yt-dlp if Silos installed it. */
const ENGINE_URL = TEST && process.env.SILO_ENGINE_API ? process.env.SILO_ENGINE_API : DRM ? 'https://api.github.com/repos/castlabs/electron-releases/releases?per_page=40' : 'https://releases.electronjs.org/releases.json';
let parts = { engine: null, ytdlp: false, checked: 0, error: '' };
async function checkParts() {
  const out = { engine: null, ytdlp: false, ytInstalled: false, checked: Date.now(), error: '' }, ses = await appSession();
  const get = async url => { const r = await ses.fetch(url, { credentials: 'omit', signal: AbortSignal.timeout(20000) }); if (!r.ok) throw new Error('HTTP ' + r.status); return r.text(); };
  try { out.engine = engine.newestEngine(process.versions.electron.replace(/\+.*$/, ''), JSON.parse(await get(ENGINE_URL))); } catch (e) { out.error = 'Could not check the engine: ' + String(e.message || e).slice(0, 120); }
  try {
    const a = tools.assetFor(process.platform, process.arch), file = a && path.join(app.getPath('userData'), 'tools', a.ytOut);
    out.ytInstalled = !!file && fs.existsSync(file);
    if (out.ytInstalled && (!TEST || process.env.SILO_ENGINE_API)) { const want = tools.parseSums(await get('https://github.com/yt-dlp/yt-dlp/releases/latest/download/SHA2-256SUMS')).get(a.yt); out.ytdlp = !!want && want !== await tools.sha256File(file); }
  } catch (e) { out.error = out.error || 'Could not check yt-dlp: ' + String(e.message || e).slice(0, 120); }
  parts = out; pushState(); return out;
}
let updNotice = null;   // set when a newer release of this edition exists; shown as a button in the top row
async function doUpdateCheck() {
  const current = app.getVersion();
  try {
    const r = await (await appSession()).fetch(UPD_API + '/repos/' + UPDATE_REPO + '/releases?per_page=30', { credentials: 'omit', headers: { Accept: 'application/vnd.github+json' }, signal: AbortSignal.timeout(20000) });
    if (!r.ok) throw new Error('GitHub answered HTTP ' + r.status);
    const list = (await r.json()).filter(x => x && !x.draft && !x.prerelease && typeof x.tag_name === 'string' && x.tag_name.startsWith(UPD.prefix) && /^\d+\.\d+\.\d+$/.test(x.tag_name.slice(UPD.prefix.length)));
    list.sort((a, b) => newer(b.tag_name.slice(UPD.prefix.length), a.tag_name.slice(UPD.prefix.length)) ? 1 : -1);
    const top = list[0]; if (!top) { updInfo = null; return { current, latest: current, newer: false, note: 'No published release found for this edition yet.' }; }
    const latest = top.tag_name.slice(UPD.prefix.length), assets = Array.isArray(top.assets) ? top.assets : [];
    const ok = u => typeof u === 'string' && u.startsWith(UPD_DL);
    const exe = assets.find(a => a.name === UPD.exe && ok(a.browser_download_url)), sums = assets.find(a => a.name === UPD.sums && ok(a.browser_download_url));
    updInfo = newer(latest, current) ? { latest, exe: exe && exe.browser_download_url, sums: sums && sums.browser_download_url, page: top.html_url } : null;
    updNotice = updInfo ? { latest, canDownload: !!(exe && sums && process.platform === 'win32') } : null;
    return { current, latest, newer: !!updInfo, canDownload: !!(updInfo && updInfo.exe && updInfo.sums && process.platform === 'win32'), page: 'https://nesiam.com/browser/' };
  } catch (e) { return { current, error: 'Could not check: ' + String(e.message || e).slice(0, 160) }; }
}
handle('update:check', async () => { const [r] = await Promise.all([doUpdateCheck(), checkParts().catch(() => null)]); pushState(); return r; });
handle('update:ytdlp', async () => {
  if (proxiedFor(tabs.get(activeId))) return { ok: false, msg: 'Blocked: this download would bypass your VPN/proxy. Turn it off, update, then turn it back on.' };
  try { await tools.installYtdlp(path.join(app.getPath('userData'), 'tools')); parts = Object.assign({}, parts, { ytdlp: false, ytInstalled: true }); pushState(); return { ok: true, msg: 'yt-dlp is up to date.' }; } catch (e) { return { ok: false, msg: 'Could not update yt-dlp: ' + String(e.message || e).slice(0, 160) }; }
});
/* Verify a file you downloaded earlier: fingerprint it (SHA-256) and compare with what GitHub publishes for the official releases (the digest GitHub records for each file, confirmed
   against the checksum file shipped with that release). Nothing is uploaded; only the public release list is read. */
function sha256File(p) { return new Promise((res, rej) => { const h = require('crypto').createHash('sha256'); fs.createReadStream(p).on('data', d => h.update(d)).on('end', () => res(h.digest('hex'))).on('error', rej); }); }
async function verifyAgainstGitHub(file) {
  const name = path.basename(file); let hash;
  try { hash = await sha256File(file); } catch (e) { return { verdict: 'unknown', file: name, msg: 'Could not read that file: ' + String(e.message || e).slice(0, 100) }; }
  const out = (verdict, msg, extra) => Object.assign({ verdict, file: name, sha: hash, msg }, extra || {});
  const ses = await appSession(), ed = rel => /^browser-drm-/.test(rel.tag_name) ? 'Silos with DRM Enabled' : 'Silos by nesiam.com', ver = rel => rel.tag_name.replace(/^browser(-drm)?-v/, '');
  /* 1) the list of releases: GitHub's API (it also records a fingerprint for every file); if that is refused (anonymous use is rate limited) the public release feed, which has no such limit */
  let rels = null, why = '';
  try {
    const r = await ses.fetch(UPD_API + '/repos/' + UPDATE_REPO + '/releases?per_page=100', { credentials: 'omit', headers: { Accept: 'application/vnd.github+json' }, signal: AbortSignal.timeout(20000) });
    if (!r.ok) throw new Error('GitHub answered HTTP ' + r.status);
    rels = (await r.json()).filter(x => x && !x.draft && typeof x.tag_name === 'string' && /^browser(-drm)?-v\d+\.\d+\.\d+$/.test(x.tag_name) && Array.isArray(x.assets));
  } catch (e) { why = String(e.message || e).slice(0, 100); }
  if (!rels) {
    try {
      const r = await ses.fetch(UPD_FEED, { credentials: 'omit', signal: AbortSignal.timeout(20000) });
      if (!r.ok) throw new Error('GitHub answered HTTP ' + r.status);
      const tags = [...new Set([...(await r.text()).matchAll(/releases\/tag\/(browser(?:-drm)?-v\d+\.\d+\.\d+)/g)].map(m => m[1]))].slice(0, 14);
      if (!tags.length) throw new Error('no releases listed');
      rels = tags.map(t => ({ tag_name: t, assets: ['SHA256SUMS.txt', 'SHA256SUMS-windows.txt', 'SHA256SUMS-drm.txt'].map(n => ({ name: n, browser_download_url: UPD_DL + t + '/' + n })) }));
    } catch (e2) { return out('unknown', 'Could not reach GitHub to compare (' + (why || String(e2.message || e2).slice(0, 100)) + '). Check your internet connection or VPN and try again. The fingerprint is shown so you can compare it yourself with the one on the release page.'); }
  }
  rels.sort((x, y) => newer(ver(y), ver(x)) ? 1 : -1);
  /* 2) the checksum files published with each release: every one of them is read, since the exe files and the zip files are listed in different ones */
  const sumsCache = new Map();
  const readSums = async url => {
    if (sumsCache.has(url)) return sumsCache.get(url);
    let rows = null; try { const t = await (await ses.fetch(url, { credentials: 'omit', signal: AbortSignal.timeout(15000) })).text(); rows = t.split(/\r?\n/).map(l => l.trim().match(/^([0-9a-f]{64})\s+\*?(.+)$/i)).filter(Boolean).map(m => [m[1].toLowerCase(), m[2].replace(/^\.?[\\/]/, '')]); } catch (e) { /* unreadable */ }
    sumsCache.set(url, rows); return rows;
  };
  const sumsOf = rel => rel.assets.filter(a => /^SHA256SUMS(-windows|-drm)?\.txt$/.test(a.name) && typeof a.browser_download_url === 'string' && a.browser_download_url.startsWith(UPD_DL));
  const listedIn = async rel => { let read = false; for (const sa of sumsOf(rel)) { const rows = await readSums(sa.browser_download_url); if (!rows) continue; read = true; const row = rows.find(x => x[0] === hash); if (row) return row[1]; } return read ? false : null; };
  /* 3) look for the fingerprint: GitHub's record first, then the checksum files (newest releases first) */
  for (const rel of rels) for (const a of rel.assets) if (typeof a.digest === 'string' && a.digest.toLowerCase() === 'sha256:' + hash) {
    const conf = await listedIn(rel);
    return out('match', 'Matches the official ' + ed(rel) + ' ' + ver(rel) + ' file ' + a.name + ' on GitHub' + (typeof conf === 'string' ? ', and the checksum file published with that release lists the same fingerprint.' : conf === false ? '. GitHub records this fingerprint, but the release checksum files do not list it, so treat it with care.' : '. (The release checksum file could not be read, so only GitHub\u2019s own record was compared.)'), { release: rel.tag_name, asset: a.name, confirmed: typeof conf === 'string' });
  }
  for (const rel of rels.slice(0, 14)) { const nm = await listedIn(rel); if (typeof nm === 'string') return out('match', 'Matches the official ' + ed(rel) + ' ' + ver(rel) + ' file ' + nm + ' (the checksum file published with that release lists the same fingerprint).' + (nm !== name ? ' Your copy is named differently (' + name + '), which is fine.' : ''), { release: rel.tag_name, asset: nm, confirmed: true }); }
  const same = rels.find(rel => rel.assets.some(a => a.name === name));
  if (same) { const a = same.assets.find(x => x.name === name); return out('nomatch', 'This file is named ' + name + ', but its fingerprint does NOT match the official file of that name in release ' + same.tag_name + (a.digest ? ' (GitHub lists ' + String(a.digest).replace(/^sha256:/, '') + ')' : '') + '. It may be damaged, an older or newer build, or tampered with. Do not run it; download it again from nesiam.com.', { release: same.tag_name }); }
  return out('nomatch', 'No official Silos release on GitHub contains a file with this fingerprint. If you expected a Silos download, do not run it and download it again from nesiam.com.');
}
handle('sha:verify', async () => {
  if (!win) return { msg: '' };
  const pick = TEST && process.env.SILO_VERIFY_FILE ? { filePaths: [process.env.SILO_VERIFY_FILE] } : await dialog.showOpenDialog(win, { title: 'Choose the Silos file to check', properties: ['openFile'] });
  if (pick.canceled || !pick.filePaths[0]) return { msg: '' };
  return verifyAgainstGitHub(pick.filePaths[0]);
});
/* Downloads list, like a browser's download panel: click the name to open the file, the folder button shows it, Verify compares its SHA-256 with the official one on GitHub.
   The file is always looked up by the download's id, never by a path sent from the page. */
const dlFile = id => { const d = downloads.find(x => x.id === id); return d && d.state === 'completed' && d.path && fs.existsSync(d.path) ? d : null; };
if (TEST) handle('test:fakedl', p => { const rec = { id: ++dlSeq, name: path.basename(String(p)), kind: 'file', state: 'completed', received: 1, total: 100, path: String(p), error: '' }; downloads.unshift(rec); pushState(); toUi('dl-done'); });   // tests only
const openDownload = async id => {
  const d = dlFile(id); if (!d) return { ok: false, msg: 'The file is not there any more.' };
  if (policy.dangerousFile(path.basename(d.path)) && (await dialog.showMessageBox(win, { type: 'warning', buttons: ['Cancel', 'Open anyway'], defaultId: 0, cancelId: 0, title: 'File can run code', message: path.basename(d.path) + ' can run code on your computer.', detail: 'Only open it if you trust where it came from. "Verify" compares it with the official file on GitHub for Silos downloads.' })).response === 0) return { ok: false, msg: '' };
  return shell.openPath(d.path).then(err => err ? { ok: false, msg: 'Could not open it: ' + err } : { ok: true, msg: '' });
};
handle('download:open', openDownload);
handle('download:verify', async id => { const d = dlFile(id); if (!d) return { verdict: 'unknown', file: '', msg: 'The file is not there any more.' }; return verifyAgainstGitHub(d.path); });
/* Downloads dropdown under the toolbar download button: the finished files, a click on the name opens/installs it, the folder button shows it in its folder.
   A small popup window, like the zoom one (the page view is layered above the toolbar, so an HTML dropdown would be hidden behind it). */
let dlWin = null, dlTimer = null, dlClosedAt = 0, dlAuto = false; const DLW = 260;
const dlSenderOk = e => !!dlWin && !dlWin.isDestroyed() && e.sender === dlWin.webContents;
const dlRows = () => downloads.filter(d => d.kind === 'file' || d.kind === 'media' || d.kind === 'record').slice(0, 6).map(d => ({ id: d.id, kind: d.kind, name: d.name, state: d.state, error: String(d.error || '').slice(0, 300), pct: d.total > 0 ? Math.min(100, Math.round(d.received / d.total * 100)) : 0, exists: d.state === 'completed' && !!d.path && fs.existsSync(d.path) }));
let dlFade = null;
function dlFadeOut(z) { let n = 0; clearInterval(dlFade); dlFade = setInterval(() => { if (z.isDestroyed()) { clearInterval(dlFade); return; } n++; try { z.setOpacity(Math.max(0, 1 - n / 28)); } catch (e) { /* not supported */ } if (n >= 28) { clearInterval(dlFade); z.close(); } }, 100); }   // about 2.8 seconds from solid to gone
const dlKeep = () => { clearTimeout(dlTimer); clearInterval(dlFade); try { if (dlWin && !dlWin.isDestroyed()) dlWin.setOpacity(1); } catch (e) { /* ignore */ } };
const dlClose = () => { clearTimeout(dlTimer); clearInterval(dlFade); if (dlWin && !dlWin.isDestroyed()) dlWin.close(); };
ipcMain.handle('dlpop:list', e => dlSenderOk(e) ? dlRows() : []);
ipcMain.handle('dlpop:open', (e, id) => dlSenderOk(e) && Number.isInteger(id) ? openDownload(id) : { ok: false, msg: '' });
ipcMain.handle('dlpop:show', (e, id) => { if (!dlSenderOk(e) || !Number.isInteger(id)) return false; const d = downloads.find(x => x.id === id); if (d && d.path && fs.existsSync(d.path)) { shell.showItemInFolder(d.path); return true; } return false; });
ipcMain.on('dlpop:all', e => { if (dlSenderOk(e)) { dlClose(); toUi('open-panel', 'downloads'); } });
ipcMain.handle('dlpop:cancel', (e, id) => { if (!dlSenderOk(e) || !Number.isInteger(id)) return false; const d = downloads.find(x => x.id === id); if (!d || (d.kind !== 'file' && d.kind !== 'media')) return false; cancelRecord(d); return true; });   // Cancel on the pop-up that appears when a download starts
ipcMain.on('dlpop:keep', e => { if (dlSenderOk(e)) dlKeep(); });   // the mouse is on it: stop fading and stay
ipcMain.on('dlpop:leave', e => { if (!dlSenderOk(e) || !dlAuto) return; const z = dlWin; clearTimeout(dlTimer); clearInterval(dlFade); dlTimer = setTimeout(() => { if (z && !z.isDestroyed()) dlFadeOut(z); }, Number(process.env.SILO_DL_FADE) || 3000); });   // the mouse left a pop-up that opened by itself: it fades away again
ipcMain.on('dlpop:close', e => { if (dlSenderOk(e)) dlClose(); });
ipcMain.on('dlpop:size', (e, h) => { if (!dlSenderOk(e)) return; h = Number(h); if (!isFinite(h)) return; const [w] = dlWin.getSize(); dlWin.setSize(w, Math.max(40, Math.min(420, Math.round(h)))); });
handle('dlpop:pop', (r, b, auto) => {
  if (TEST) { global.__dlPopCalls = global.__dlPopCalls || []; global.__dlPopCalls.push(!!auto); }
  if (!win) return; r = Number(r); b = Number(b); if (!isFinite(r) || !isFinite(b)) return;
  if (dlWin && !dlWin.isDestroyed()) { if (!auto) dlClose(); return; }                      // a second click closes it
  if (!auto && Date.now() - dlClosedAt < 350) return;                                        // the click that just closed it (it closes when it loses focus)
  const cb = win.getContentBounds();
  dlWin = new BrowserWindow({ parent: win, x: Math.round(cb.x + Math.max(0, r - DLW)), y: Math.round(cb.y + b + 4), width: DLW, height: 130, frame: false, resizable: false, minimizable: false, maximizable: false, skipTaskbar: true, show: false, backgroundColor: '#ffffff',
    webPreferences: { preload: path.join(__dirname, 'ui', 'dlpop-preload.js'), sandbox: true, contextIsolation: true, nodeIntegration: false } });
  const z = dlWin; z.setMenuBarVisibility(false); dlAuto = !!auto;
  z.webContents.on('will-navigate', ev => ev.preventDefault()); z.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
  z.once('ready-to-show', () => { if (z.isDestroyed()) return; if (TEST && process.env.MTL_SHOW !== '1') return; if (auto) z.showInactive(); else z.show(); });   // shown without taking focus when a download has just finished
  z.on('blur', () => { if (!TEST && !z.isDestroyed()) z.close(); });
  z.on('closed', () => { clearTimeout(dlTimer); clearInterval(dlFade); dlClosedAt = Date.now(); if (dlWin === z) dlWin = null; });
  if (auto && (!TEST || process.env.SILO_DL_FADE)) dlTimer = setTimeout(() => dlFadeOut(z), Number(process.env.SILO_DL_FADE) || 7000);   // a popup that opened by itself fades slowly away after 7 seconds
  z.loadFile(path.join(__dirname, 'ui', 'dlpop.html'));
});
/* Zoom slider: a small popup window (the page view is layered above the toolbar, so an HTML dropdown would be hidden behind it). */
let zoomWin = null;
const ZOOM_MIN = -5, ZOOM_MAX = 5;
const zoomTab = () => { const t = tabs.get(activeId); return t && t.wc && !t.wc.isDestroyed() ? t : null; };
const zoomSenderOk = e => !!zoomWin && !zoomWin.isDestroyed() && e.sender === zoomWin.webContents;
ipcMain.handle('zoom:get', e => { if (!zoomSenderOk(e)) return 0; const t = zoomTab(); return t ? t.wc.getZoomLevel() : 0; });
ipcMain.handle('zoom:set', (e, l) => { if (!zoomSenderOk(e)) return 0; const t = zoomTab(); l = Number(l); if (!t || !isFinite(l)) return 0; l = Math.max(ZOOM_MIN, Math.min(ZOOM_MAX, Math.round(l * 2) / 2)); t.wc.setZoomLevel(l); return l; });
ipcMain.handle('zoom:reset', e => { if (!zoomSenderOk(e)) return 0; const t = zoomTab(); if (t) t.wc.setZoomLevel(0); return 0; });
ipcMain.on('zoom:close', e => { if (zoomSenderOk(e)) zoomWin.close(); });
handle('zoom:pop', (x, y) => {
  if (!win) return;
  if (zoomWin && !zoomWin.isDestroyed()) { zoomWin.close(); return; }          // second click closes it
  x = Number(x); y = Number(y); if (!isFinite(x) || !isFinite(y)) return;
  const cb = win.getContentBounds(), W = 76, H = 284;
  zoomWin = new BrowserWindow({ parent: win, x: Math.round(cb.x + x - W / 2), y: Math.round(cb.y + y + 4), width: W, height: H, frame: false, resizable: false, minimizable: false, maximizable: false, skipTaskbar: true, show: false, alwaysOnTop: false, backgroundColor: '#ffffff',
    webPreferences: { preload: path.join(__dirname, 'ui', 'zoom-preload.js'), sandbox: true, contextIsolation: true, nodeIntegration: false } });
  const z = zoomWin; z.setMenuBarVisibility(false);
  z.webContents.on('will-navigate', ev => ev.preventDefault()); z.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
  z.once('ready-to-show', () => { if (!z.isDestroyed() && (!TEST || process.env.MTL_SHOW === '1')) z.show(); });
  z.on('blur', () => { if (!TEST && !z.isDestroyed()) z.close(); });
  z.on('closed', () => { if (zoomWin === z) zoomWin = null; });
  z.loadFile(path.join(__dirname, 'ui', 'zoom.html'));
});
/* The installer this session downloaded and verified. Only this file can be shown or run, and it is checked again right before it runs. */
let updDone = null;
handle('update:reveal', () => { if (updDone && fs.existsSync(updDone.path)) shell.showItemInFolder(updDone.path); });
handle('update:run', async () => {
  if (!updDone || !fs.existsSync(updDone.path)) return { ok: false, msg: 'The downloaded file is not there any more. Download it again.' };
  let got = ''; try { got = require('crypto').createHash('sha256').update(fs.readFileSync(updDone.path)).digest('hex'); } catch (e) { return { ok: false, msg: 'Could not read the file: ' + String(e.message || e).slice(0, 100) }; }
  if (got !== updDone.sha) return { ok: false, msg: 'The file changed after it was checked, so it was not run. Delete it and download again.' };
  const err = await shell.openPath(updDone.path);
  return err ? { ok: false, msg: 'Could not start it: ' + err } : { ok: true, msg: 'Installer started. When it asks to close Silos, say yes; your bookmarks and settings are kept.' };
});
handle('update:download', async () => {
  if (!updInfo || !updInfo.exe || !updInfo.sums || process.platform !== 'win32') return { ok: false, msg: 'Nothing to download. Check for updates first.' };
  // Ask where to save it (the Save dialog also asks before replacing a file that is already there).
  const dir = await startDir(win); if (!dir) return { ok: false, msg: 'Download cancelled. Nothing was saved.' }; let def = path.join(dir, UPD.exe), n = 1; while (fs.existsSync(def)) def = path.join(dir, UPD.exe.replace(/\.exe$/, '') + '-' + (++n) + '.exe');
  const pick = TEST && process.env.SILO_UPD_SAVE ? { filePath: process.env.SILO_UPD_SAVE } : await saveDialog(win, { title: 'Save the Silos update', defaultPath: def, filters: [{ name: 'Installer (.exe)', extensions: ['exe'] }] });
  if (pick.canceled || !pick.filePath) return { ok: false, msg: 'Download cancelled. Nothing was saved.' };
  let out = pick.filePath; if (!/\.exe$/i.test(out)) out += '.exe';
  try { fs.rmSync(out, { force: true }); } catch (e) { return { ok: false, msg: 'Cannot write there: ' + String(e.message || e).slice(0, 120) }; }
  const rec = { id: ++dlSeq, name: 'Silos update ' + updInfo.latest, kind: 'file', state: 'progressing', received: 0, total: 100, path: out, error: '' }; downloads.unshift(rec); pushState();
  const ses = await appSession(), ac = new AbortController(); rec.kill = () => { rec.cancelled = true; ac.abort(); };
  try {
    const sums = await (await ses.fetch(updInfo.sums, { credentials: 'omit', signal: AbortSignal.timeout(20000) })).text();
    const line = sums.split(/\r?\n/).map(l => l.trim().match(/^([0-9a-f]{64})\s+\*?(.+)$/i)).find(m => m && m[2] === UPD.exe);
    if (!line) throw new Error('The release has no checksum for ' + UPD.exe + '. Download cancelled.');
    await fetchToFile(ses, updInfo.exe, out, f => { rec.received = Math.round(f * 100); pushState(); }, ac.signal);
    const got = require('crypto').createHash('sha256').update(fs.readFileSync(out)).digest('hex');
    if (got.toLowerCase() !== line[1].toLowerCase()) { removeAll(out); throw new Error('The download does not match the release checksum. It was deleted.'); }
    rec.state = 'completed'; rec.received = rec.total = 100; rec.kill = null; updDone = { path: out, sha: line[1].toLowerCase() }; pushState();
    toUi('toast', 'Update ' + updInfo.latest + ' downloaded and verified. Close Silos, then run ' + out + '.');
    return { ok: true, file: path.basename(out), msg: 'Saved to ' + out + ' (checksum matches). Press Run installer when you are ready.' };
  } catch (e) { rec.state = rec.cancelled ? 'cancelled' : 'interrupted'; rec.error = String(e.message || e); rec.kill = null; removeAll(out); pushState(); return { ok: false, msg: rec.error }; }
});
handle('app:site', () => { shell.openExternal('https://nesiam.com'); });
handle('chrome:colors', (bg, fg) => {
  const ok = v => typeof v === 'string' && /^#[0-9a-f]{6}$/i.test(v);
  if (process.platform === 'win32' && win && ok(bg) && ok(fg)) { try { win.setTitleBarOverlay({ color: bg, symbolColor: fg, height: 28 }); } catch (e) { /* ignore */ } }
});
handle('panel', open => { if (panelOpen !== !!open) fsSwitch(); panelOpen = !!open; layout(); pushState(); });
handle('bookmark:toggle', () => { const t = act(); if (!t || !t.url) return; const i = store.data.bookmarks.findIndex(b => b.url === t.url); if (i >= 0) store.data.bookmarks.splice(i, 1); else store.data.bookmarks.push({ title: (t.title || t.url).slice(0, 80), url: t.url, added: bmStamp() }); store.save(); pushState(); });
/* Bookmarks export / import: a standard bookmarks HTML file (opens in Chrome, Edge, Firefox) or this browser's own JSON. Only http(s) addresses are kept. */
const escHtml = s => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
const unEsc = s => String(s).replace(/<[^>]*>/g, '').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#0*39;|&apos;/g, "'").replace(/&amp;/g, '&');
async function bmExport() {
  if (!await askYou({ key: 'export', what: 'Someone is saving your bookmarks to a file.' })) return { ok: false, msg: 'Not confirmed. Nothing was exported.' };
  if (!win) return { msg: '' }; const list = store.data.bookmarks || [];
  const r = TEST && process.env.SILO_BM_FILE ? { filePath: process.env.SILO_BM_FILE } : await saveDialog(win, { title: 'Export bookmarks', defaultPath: 'silos-bookmarks.html', filters: [{ name: 'Bookmarks (HTML)', extensions: ['html'] }, { name: 'Bookmarks (JSON)', extensions: ['json'] }] });
  if (r.canceled || !r.filePath) return { msg: '' };
  try {
    const out = /\.json$/i.test(r.filePath) ? JSON.stringify({ app: 'silos-browser', bookmarks: list.map(b => ({ title: b.title, url: b.url })) }, null, 2)
      : '<!DOCTYPE NETSCAPE-Bookmark-file-1>\n<META HTTP-EQUIV="Content-Type" CONTENT="text/html; charset=UTF-8">\n<TITLE>Bookmarks</TITLE>\n<H1>Bookmarks</H1>\n<DL><p>\n' + list.map(b => '    <DT><A HREF="' + escHtml(b.url) + '">' + escHtml(b.title || b.url) + '</A>').join('\n') + '\n</DL><p>\n';
    fs.writeFileSync(r.filePath, out, 'utf8'); listSaved(r.filePath); return { msg: 'Exported ' + list.length + ' bookmark' + (list.length === 1 ? '' : 's') + '.' };
  } catch (e) { return { msg: 'Could not save the file: ' + String(e.message || e).slice(0, 120) }; }
}
handle('bm:export', bmExport);
async function bmImport() {
  if (!win) return { msg: '' };
  const r = TEST && process.env.SILO_BM_FILE ? { filePaths: [process.env.SILO_BM_FILE] } : await dialog.showOpenDialog(win, { title: 'Import bookmarks', properties: ['openFile'], filters: [{ name: 'Bookmarks (HTML or JSON)', extensions: ['html', 'htm', 'json'] }] });
  if (r.canceled || !r.filePaths[0]) return { msg: '' };
  try {
    const f = r.filePaths[0]; if (fs.statSync(f).size > 5 * 1024 * 1024) return { msg: 'That file is too large (over 5 MB).' };
    const txt = fs.readFileSync(f, 'utf8'); let found = [];
    if (/\.json$/i.test(f)) { const j = JSON.parse(txt); found = (Array.isArray(j) ? j : (j && j.bookmarks) || []).filter(b => b && typeof b.url === 'string').map(b => ({ title: String(b.title || ''), url: b.url })); }
    else { const re = /<a\s[^>]*?href\s*=\s*(["'])(.*?)\1[^>]*>([\s\S]*?)<\/a>/gi; let m; while ((m = re.exec(txt))) found.push({ title: unEsc(m[3]).trim(), url: unEsc(m[2]).trim() }); }
    const have = new Set((store.data.bookmarks || []).map(b => b.url)); let added = 0, skipped = 0;
    for (const b of found) {
      let u; try { u = new URL(b.url); } catch (e) { skipped++; continue; }
      if (!/^https?:$/.test(u.protocol) || have.has(u.href) || (store.data.bookmarks || []).length >= 2000) { skipped++; continue; }
      store.data.bookmarks.push({ title: (b.title || u.href).slice(0, 80), url: u.href, added: bmStamp() }); have.add(u.href); added++;
    }
    store.save(); pushState();
    return { msg: 'Imported ' + added + ' bookmark' + (added === 1 ? '' : 's') + (skipped ? ' (' + skipped + ' skipped: duplicates or not web addresses).' : '.') };
  } catch (e) { return { msg: 'Could not read that file: ' + String(e.message || e).slice(0, 120) }; }
}
handle('bm:import', bmImport);
/* A bookmark in a new tab, in the same container, without leaving the page you are on. */
function openBmBehind(url) { const t = tabs.get(activeId); if (t) createTab({ url, container: t.container, proxied: t.proxied, background: true }); }
handle('bm:ctx', (url, x, y) => {   // right-click on a bookmark in the bar
  if (!win || !(store.data.bookmarks || []).some(b => b.url === url)) return;
  Menu.buildFromTemplate([{ label: 'Open in new tab', click: () => openBmBehind(url) }]).popup({ window: win, x: Math.round(+x) || 0, y: Math.round(+y) || 0 });
});
/* The Bookmarks: menu and the » menu are native menus, so they always open above the page. */
handle('bm:menu', (mode, cut, x, y) => {
  if (!win) return; const all = store.data.bookmarks || [];
  const list = mode === 'more' ? all.slice(Math.max(0, Math.floor(+cut) || 0)) : all.filter(b => b.pinned).sort((a, b) => b.added - a.added);
  const say = r => { if (r && r.msg) toUi('toast', r.msg); };
  const tpl = mode === 'more' ? [] : [{ label: 'Export bookmarks…', click: () => bmExport().then(say) }, { label: 'Import bookmarks…', click: () => bmImport().then(say) }, { type: 'separator' }];
  if (!list.length) tpl.push({ label: 'No pinned bookmarks. Right-click one in a list and choose Pin to top.', enabled: false });
  for (const b of list) tpl.push({ label: (b.pinned ? '\u{1F4CC} ' : '') + String(b.title || b.url).slice(0, 60).replace(/&/g, '&&'), toolTip: b.url, click: (i, w, ev) => { if (ev && (ev.ctrlKey || ev.metaKey)) { openBmBehind(b.url); return; } const t = tabs.get(activeId); if (t) openUrl(t, b.url); } });
  Menu.buildFromTemplate(tpl).popup({ window: win, x: Math.round(+x) || 0, y: Math.round(+y) || 0 });
});
/* Bookmarks sit in two columns by age: the newest 100 in column 1, all the older ones in column 2 (no limit). Adding a 101st moves the oldest of column 1 over.
   A bookmark inside a folder is kept in that folder and does not count toward the 100. Folders belong to the column they were added in and always show first. */
const BM_CAP = 100;
function bmMigrate() { let i = 0; for (const b of store.data.bookmarks) { i++; if (!Number.isFinite(b.added)) b.added = i; } }
function bmStamp() { bmMigrate(); return Math.max(Date.now(), store.data.bookmarks.reduce((m, b) => Math.max(m, b.added || 0), 0) + 1); }
function bmColumns() {
  bmMigrate(); const ids = new Set((store.data.bmFolders || []).map(f => f.id));
  const free = store.data.bookmarks.filter(b => !(b.folder && ids.has(b.folder))).sort((a, b) => b.added - a.added);
  return [free.slice(0, BM_CAP), free.slice(BM_CAP)];
}
function bmPopData(col) {
  const cols = bmColumns(), bs = store.data.bmSort || {}, sort = (v => v === 'az' || v === 'za' ? v : 'date')(bs[col] || (col === 2 ? bs[3] : '')), title = b => String(b.title || b.url);
  const cmp = sort === 'az' ? (a, b) => title(a).localeCompare(title(b)) : sort === 'za' ? (a, b) => title(b).localeCompare(title(a)) : (a, b) => b.added - a.added, ord = l => l.slice().sort((a, b) => (b.pinned ? 1 : 0) - (a.pinned ? 1 : 0) || cmp(a, b)), view = b => ({ title: title(b), url: b.url, pinned: !!b.pinned });
  const all = store.data.bmFolders || [];
  const folders = all.filter(f => Math.min(f.col || 1, 2) === col).sort(sort === 'az' ? (a, b) => a.name.localeCompare(b.name) : sort === 'za' ? (a, b) => b.name.localeCompare(a.name) : (a, b) => b.added - a.added)
    .map(f => ({ id: f.id, name: f.name, items: ord(store.data.bookmarks.filter(b => b.folder === f.id)).map(view) }));
  return { col, sort, total: cols[col - 1].length, folders, items: ord(cols[col - 1]).map(view), allFolders: all.map(f => ({ id: f.id, name: f.name })) };
}
let bmWin = null, bmCol = 0, bmClosedAt = 0;
const bmOk = e => !!bmWin && !bmWin.isDestroyed() && e.sender === bmWin.webContents;
const bmChanged = () => { store.save(); pushState(); };
ipcMain.handle('bmpop:data', e => bmOk(e) ? (bmCol === 0 ? { col: 0, allFolders: (store.data.bmFolders || []).map(f => ({ id: f.id, name: f.name })) } : bmPopData(bmCol)) : null);
ipcMain.handle('bmpop:search', (e, q) => {   // looks in both columns and in the folders
  if (!bmOk(e)) return []; q = String(q || '').trim().toLowerCase().slice(0, 100); if (!q) return [];
  const cols = bmColumns(), where = new Map();  const fn = new Map((store.data.bmFolders || []).map(f => [f.id, f.name]));
  const words = q.split(/\s+/);
  return store.data.bookmarks.filter(b => { const hay = (String(b.title || '') + ' ' + b.url).toLowerCase(); return words.every(w => hay.includes(w)); })
    .sort((a, b) => (b.pinned ? 1 : 0) - (a.pinned ? 1 : 0) || b.added - a.added).slice(0, 200).map(b => ({ title: String(b.title || b.url), url: b.url, pinned: !!b.pinned, where: fn.has(b.folder) ? 'Folder ' + fn.get(b.folder) : '' }));
});
ipcMain.handle('bmpop:open', (e, url, where) => { if (!bmOk(e) || typeof url !== 'string') return; const t = tabs.get(activeId); if (!t) return; if (where === 'tab') openBmBehind(url); else openUrl(t, url); });
ipcMain.handle('bmpop:remove', (e, url) => { if (!bmOk(e) || typeof url !== 'string') return; store.data.bookmarks = store.data.bookmarks.filter(b => b.url !== url); bmChanged(); });
/* Drag to reorder: the list is in date order, so a bookmark dropped before or after another one gets a date between that one and its neighbour. Dropping on a row inside a folder puts it in that folder. */
ipcMain.handle('bmpop:reorder', (e, url, target, place) => {
  if (!bmOk(e) || typeof url !== 'string' || typeof target !== 'string' || url === target || (place !== 'before' && place !== 'after')) return false;
  const all = store.data.bookmarks, x = all.find(b => b.url === url), t = all.find(b => b.url === target); if (!x || !t) return false;
  const ids = new Set((store.data.bmFolders || []).map(f => f.id)), fid = t.folder && ids.has(t.folder) ? t.folder : '';
  if (!!x.pinned !== !!t.pinned) return false;   // pinned ones stay above the others
  bmMigrate(); if (fid) x.folder = fid; else delete x.folder;
  const scope = () => all.filter(b => b !== x && (fid ? b.folder === fid : !(b.folder && ids.has(b.folder)))).sort((a, b) => b.added - a.added);
  let list = scope(), i = list.indexOf(t);
  const gap = () => { const k = list.indexOf(t), hi = place === 'before' ? (list[k - 1] ? list[k - 1].added : null) : t.added, lo = place === 'before' ? t.added : (list[k + 1] ? list[k + 1].added : null); return { hi, lo }; };
  let g = gap(); if (g.hi !== null && g.lo !== null && g.hi - g.lo < 0.01) { list.forEach((b, n) => { b.added = 1e12 + (list.length - n) * 1000; }); g = gap(); }   // too many halvings: spread the dates out again
  x.added = g.hi === null ? Math.max(bmStamp(), t.added + 1) : g.lo === null ? g.hi - 1000 : (g.hi + g.lo) / 2;
  if (bmCol && (store.data.bmSort || {})[bmCol] && store.data.bmSort[bmCol] !== 'date') store.data.bmSort = Object.assign({}, store.data.bmSort, { [bmCol]: 'date' });   // a hand-made order only shows in date order
  bmChanged(); return true;
});
ipcMain.handle('bmpop:rename', (e, url, name) => { if (!bmOk(e) || typeof url !== 'string' || typeof name !== 'string') return; name = name.trim().slice(0, 80); const b = store.data.bookmarks.find(x => x.url === url); if (!b || !name) return; b.title = name; bmChanged(); });
ipcMain.handle('bmpop:pin', (e, url, on) => { if (!bmOk(e) || typeof url !== 'string') return; const b = store.data.bookmarks.find(x => x.url === url); if (!b) return; if (on) b.pinned = true; else delete b.pinned; bmChanged(); });
ipcMain.handle('bmpop:sort', (e, s) => { if (!bmOk(e) || !bmCol) return; store.data.bmSort = Object.assign({}, store.data.bmSort, { [bmCol]: s === 'az' || s === 'za' ? s : 'date' }); bmChanged(); });
ipcMain.handle('bmpop:folder-add', (e, name) => { if (!bmOk(e) || !bmCol) return; name = String(name || '').trim().slice(0, 40); if (!name || (store.data.bmFolders || []).length >= 200) return; store.data.bmFolders.push({ id: 'f' + Date.now().toString(36) + Math.random().toString(36).slice(2, 6), name, added: Date.now(), col: bmCol }); bmChanged(); });
/* Deleting a folder puts its bookmarks at the top of the open column (right under the pinned ones; folders always stay above). The column follows the age order, so they get a date to match. */
function bmUnfolder(id) {
  const moved = store.data.bookmarks.filter(b => b.folder === id).sort((a, b) => (a.added || 0) - (b.added || 0));
  for (const b of moved) delete b.folder;
  if (!moved.length) return;
  const ids = new Set(moved), ok = new Set((store.data.bmFolders || []).map(f => f.id));
  const free = store.data.bookmarks.filter(b => !ids.has(b) && !(b.folder && ok.has(b.folder))).sort((a, b) => b.added - a.added);
  if (bmCol === 2 && free.length >= BM_CAP) {   // top of column 2: just older than the last bookmark of column 1
    const hi = free[BM_CAP - 1].added, lo = free[BM_CAP] ? free[BM_CAP].added : hi - 1000;
    moved.forEach((b, j) => { b.added = lo + (hi - lo) * (j + 1) / (moved.length + 1); });
  } else moved.forEach(b => { b.added = bmStamp(); });   // top of column 1
}
ipcMain.handle('bmpop:folder-del', (e, id) => { if (!bmOk(e)) return; store.data.bmFolders = (store.data.bmFolders || []).filter(f => f.id !== id); bmUnfolder(id); bmChanged(); });
ipcMain.handle('bmpop:move', (e, url, id) => { if (!bmOk(e) || typeof url !== 'string') return; const b = store.data.bookmarks.find(x => x.url === url); if (!b) return; if (id && (store.data.bmFolders || []).some(f => f.id === id)) b.folder = id; else delete b.folder; bmChanged(); });
ipcMain.on('bmpop:close', e => { if (bmOk(e)) bmWin.close(); });
ipcMain.on('bmpop:size', (e, h) => { if (!bmOk(e)) return; h = Number(h); if (!isFinite(h)) return; const [w] = bmWin.getSize(); bmWin.setSize(w, Math.max(60, Math.min(470, Math.round(h)))); });
handle('bmpop:pop', (col, r, b) => {
  if (!win) return; col = Math.round(+col); r = Number(r); b = Number(b); if (![0, 1, 2].includes(col) || !isFinite(r) || !isFinite(b)) return;
  if (bmWin && !bmWin.isDestroyed()) { const same = bmCol === col; bmWin.close(); if (same) return; }
  else if (Date.now() - bmClosedAt < 350) return;
  const cb = win.getContentBounds(), W = 345;
  bmCol = col; bmWin = new BrowserWindow({ parent: win, x: Math.round(cb.x + Math.min(Math.max(0, r - W), Math.max(0, cb.width - W))), y: Math.round(cb.y + b + 2), width: W, height: 140, frame: false, resizable: false, minimizable: false, maximizable: false, skipTaskbar: true, show: false, transparent: true, backgroundColor: '#00000000',
    webPreferences: { preload: path.join(__dirname, 'ui', 'bmpop-preload.js'), sandbox: true, contextIsolation: true, nodeIntegration: false } });
  const z = bmWin; z.setMenuBarVisibility(false); z.webContents.on('will-navigate', ev => ev.preventDefault()); z.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
  z.once('ready-to-show', () => { if (z.isDestroyed()) return; if (TEST && process.env.MTL_SHOW !== '1') return; z.show(); });
  z.on('blur', () => { if (!TEST && !z.isDestroyed()) z.close(); });
  z.on('closed', () => { bmClosedAt = Date.now(); if (bmWin === z) bmWin = null; });
  z.loadFile(path.join(__dirname, 'ui', 'bmpop.html'));
});
/* Dragging a tab or the padlock out of the window onto the desktop or a folder drops a shortcut (.lnk). Opening it starts Silos itself with that address, so it never opens in the default browser. */
const SHORTCUT_DIR = () => path.join(app.getPath('temp'), 'silos-shortcuts');
function makeShortcut(t) {
  if (!t || t.special || !/^https?:/i.test(t.url || '') || t.url.length > 1000) return '';
  const url = shortcutUrl(['', '--silo-open=' + t.url]); if (!url) return '';   // same rules as when it is opened: web address only, no quotes, spaces or control characters
  const dir = SHORTCUT_DIR(); fs.mkdirSync(dir, { recursive: true });
  let host = ''; try { host = new URL(t.url).hostname; } catch (e) { /* none */ }
  const file = path.join(dir, (media.safeName(String(t.title || '').replace(/[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]/g, '').trim()) || host || 'Silos page').slice(0, 80) + '.lnk');
  const exe = process.env.PORTABLE_EXECUTABLE_FILE || process.execPath;
  const args = (app.isPackaged ? '' : '"' + app.getAppPath() + '" ') + '"--silo-open=' + url + '"';
  return shell.writeShortcutLink(file, 'create', { target: exe, args, icon: exe, iconIndex: 0, description: url.slice(0, 250) }) ? file : '';
}
handle('tab:dragout', async tabId => {
  if (!win) return false; const t = (Number.isInteger(tabId) && tabId > 0 && tabs.get(tabId)) || act(); if (isAnon(t)) return false; let file = '';
  try { file = makeShortcut(t); } catch (e) { startupLog('shortcut: ' + e.message); }
  if (!file) return false;
  let icon; try { icon = await app.getFileIcon(process.env.PORTABLE_EXECUTABLE_FILE || process.execPath, { size: 'normal' }); } catch (e) { /* use plain icon */ }
  if (!icon || icon.isEmpty()) icon = nativeImage.createFromDataURL('data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAABAAAAAQCAYAAAAf8/9hAAAAEUlEQVR42mNk+M9Qz0AEYBxVSF+FAP5FDvcfRYWgAAAAAElFTkSuQmCC');
  if (TEST) { global.__lastShortcut = file; return true; }
  win.webContents.startDrag({ file, icon }); return true;
});
handle('bookmark:add', tabId => {   // a tab or the padlock was dropped on the bookmarks
  const t = (Number.isInteger(tabId) && tabId > 0 && tabs.get(tabId)) || act(); if (!t || t.special || !/^https?:/i.test(t.url || '')) return { ok: false, msg: 'Only web pages can be bookmarked.' };
  if (store.data.bookmarks.some(b => b.url === t.url)) return { ok: false, msg: 'Already in your bookmarks.' };
  store.data.bookmarks.push({ title: (t.title || t.url).slice(0, 80), url: t.url, added: bmStamp() }); bmChanged(); return { ok: true, msg: 'Bookmarked.' };
});
handle('bookmark:remove', url => { store.data.bookmarks = store.data.bookmarks.filter(b => b.url !== url); store.save(); pushState(); });
handle('settings:set', patch => {
  const s = S(); const p = patch || {};
  if (['all', 'third-party', 'none'].includes(p.cookieMode)) s.cookieMode = p.cookieMode;
  for (const k of ['keepHistory', 'httpsOnly', 'blockTrackers', 'warnRiskyLinks', 'linkScan', 'linkResolve', 'threatCheck', 'threatFeeds', 'hideAds', 'protectM365', 'protectGoogle', 'speedDialVisited', 'auditLog', 'typedCheck', 'askMe', 'pcCheckStart', 'updateNotify', 'freezeBackground', 'quic', 'pwNewSite']) if (typeof p[k] === 'boolean') s[k] = p[k];
  if (typeof p.quic === 'boolean') s.quicChosen = true;
  if (Array.isArray(p.askSites)) s.askSites = [...new Set(p.askSites.map(x => policy.registrable(policy.hostOf(/^https?:/i.test(x) ? String(x) : 'https://' + x))).filter(x => /^[a-z0-9.-]+\.[a-z]{2,}$/.test(x)))].slice(0, 100);
  if (p.freezeBackground === false) for (const t of tabs.values()) thaw(t);
  if (policy.SEARCH[p.searchEngine]) s.searchEngine = p.searchEngine;
  if ([7, 30, 90, 365].includes(p.historyDays)) { s.historyDays = p.historyDays; if (hist) hist.prune(s.historyDays); }
  if (p.keepHistory === false && hist) hist.flush();
  if (['off', 'cloudflare', 'quad9'].includes(p.secureDns)) { s.secureDns = p.secureDns; applyDns(); }
  for (const k of ['ytdlpPath', 'ffmpegPath']) if (typeof p[k] === 'string' && p[k].length < 400) s[k] = p[k].trim();
  if (typeof p.dlVideoFormat === 'string') s.dlVideoFormat = media.dlFormat(p.dlVideoFormat);
  if (typeof p.recVideoFormat === 'string') s.recVideoFormat = media.recFormat('video', p.recVideoFormat);
  if (typeof p.recSoundFormat === 'string') s.recSoundFormat = media.recFormat('audio', p.recSoundFormat);
  if (p.theme && typeof p.theme === 'object') setTheme(p.theme);
  if (p.proxy) {
    const q = p.proxy;
    if (typeof q.enabled === 'boolean') s.proxy.enabled = q.enabled;
    if (typeof q.rule === 'string') { if (q.rule && !/^(socks5|socks4|https?):\/\/[^\s]+$/i.test(q.rule.trim())) throw new Error('Use a form like socks5://host:1080 or https://host:443'); s.proxy.rule = q.rule.trim(); }
    if (['all', 'tab'].includes(q.scope)) s.proxy.scope = q.scope;
    if (typeof q.killSwitch === 'boolean') s.proxy.killSwitch = q.killSwitch;
    if (typeof q.user === 'string') s.proxy.user = q.user.slice(0, 200);
    if (typeof q.pass === 'string' && q.pass !== '••••') s.proxy.pass = q.pass ? (safeStorage.isEncryptionAvailable() ? safeStorage.encryptString(q.pass).toString('base64') : Buffer.from(q.pass).toString('base64')) : '';
    applyProxyAll();
  }
  store.save(); pushState();
});
handle('drm:site', (host, on) => {
  if (!DRM) return;
  const reg = policy.registrable(host); if (!reg) return;
  const l = store.data.drmSites || (store.data.drmSites = []); const i = l.indexOf(reg);
  if (on === true && i < 0) l.push(reg); else if (on !== true && i >= 0) l.splice(i, 1);
  store.save(); pushState();
  const t = act(); if (t && !t.special && policy.registrable(t.topHost) === reg) t.wc.reload();
});
handle('site:rule', (host, rule) => { const reg = policy.registrable(host); if (!reg) return; if (rule === 'default') delete store.data.siteRules[reg]; else if (rule === 'allow' || rule === 'block') store.data.siteRules[reg] = rule; store.save(); pushState(); });
handle('host:rule', (host, rule) => { host = String(host || '').toLowerCase(); if (!/^[a-z0-9.-]+\.[a-z]{2,}$/.test(host)) return false; const r = store.data.hostRules = store.data.hostRules || {}; if (rule === 'block' || rule === 'redirect') r[host] = rule; else delete r[host]; store.save(); pushState(); return true; });
handle('site:block', host => { const h = policy.registrable(host); if (h && !store.data.blockedSites.includes(h)) { store.data.blockedSites.push(h); store.save(); pushState(); } });
handle('site:unblock', host => { store.data.blockedSites = store.data.blockedSites.filter(x => x !== host); store.save(); pushState(); });
handle('site:clear', () => { const t = act(); if (t) { t.ses.clearStorageData().catch(() => {}); t.wc.reload(); } });
handle('anon:cookies', on => { const t = tabs.get(activeId); return isAnon(t) ? anonCookies(t, on === true) : false; });
handle('container:add', (name, color) => { name = String(name || '').trim().slice(0, 24); if (!name || ['isolated', 'iso', 'anonymous', ANON].includes(name.toLowerCase()) || store.data.containers.some(c => c.name.toLowerCase() === name.toLowerCase())) throw new Error('Pick a different name'); store.data.containers.push({ name, color: COLORS.includes(color) ? color : COLORS[2] }); store.save(); pushState(); });
handle('media:download', async req => { const t = act(); if (!t) return { ok: false }; const ok = await startMedia(t.id, { maxHeight: +req.maxHeight || 0, mode: ['direct', 'stream', 'page', 'together', 'hlsq'].includes(req.mode) ? req.mode : 'page', url: String(req.url || ''), videoUrl: String(req.videoUrl || ''), audioUrl: String(req.audioUrl || ''), audioOnly: !!req.audioOnly }); return ok ? { ok: true } : { ok: false, msg: ok === null ? 'cancelled' : '' }; });
/* Video Helper: everything the page offers, with the qualities of each stream */
async function helperScan(tab) {
  const seen = new Map(); for (const m of tab.media.values()) seen.set(m.url, Object.assign({}, m)); for (const m of await scanPageMedia(tab)) if (!seen.has(m.url)) seen.set(m.url, Object.assign({}, m, { size: m.size || 0 }));
  const items = [...seen.values()].slice(0, 30), get = sesGetter(tab.ses, tab.url, '');
  await Promise.all(items.filter(m => m.kind === 'hls').slice(0, 6).map(async m => {
    try {
      const pl = hls.parse((await withTimeout(get(m.url, { max: 2e6 }), 8000)).toString('utf8'), m.url);
      if (pl.master) { const seenH = new Set(); m.variants = pl.variants.filter(v => v.height).sort((a, b) => b.height - a.height).filter(v => !seenH.has(v.height) && seenH.add(v.height)).map(v => ({ height: v.height, mbps: Math.round((v.bandwidth || 0) / 1e5) / 10, bw: v.bandwidth || 0 })); }
      if (pl.master && pl.variants.length) { try { const p2 = hls.parse((await withTimeout(get(pl.variants[0].url, { max: 2e6 }), 6000)).toString('utf8'), pl.variants[0].url); m.seconds = Math.round(p2.seconds || 0); m.live = !p2.endlist; } catch (e) { /* length unknown */ } }
      else { m.live = !pl.endlist; m.seconds = Math.round(pl.seconds || 0); }
    } catch (e) { m.note = 'could not read'; }
  }));
  await Promise.all(items.filter(m => !m.size && (m.kind === 'video' || m.kind === 'audio')).slice(0, 12).map(async m => {   // the size of a file the page only mentions
    try { const res = await withTimeout(tab.ses.fetch(m.url, { method: 'GET', headers: { Range: 'bytes=0-0' }, credentials: 'include' }), 4000); const cr = String(res.headers.get('content-range') || '').match(/\/(\d+)$/), n = cr ? +cr[1] : +res.headers.get('content-length') || 0; try { res.body && res.body.cancel(); } catch (e) { /* ignore */ } if (res.ok && n) m.size = n; } catch (e) { if (TEST) console.log('HEADERR', e.message); }
  }));
  return items.map(m => ({ url: m.url, kind: m.kind, size: m.size || 0, type: m.type || '', variants: m.variants || [], live: !!m.live, seconds: m.seconds || 0, note: m.note || '' }));
}
handle('helper:scan', async () => { const t = act(); if (!t || t.special || !/^https?:/i.test(t.url || '')) return { title: '', url: '', items: [] }; return { title: t.title || '', url: t.url, items: await helperScan(t) }; });
const probeCache = new Map();
async function probeVideo(url) {   // the picture size of a video file the page loads (read by ffmpeg from the first bytes)
  const t = act(); if (!t || !/^https?:/i.test(t.url || '')) return null; let u; try { u = media.safeHttpUrl(String(url || '')); } catch (e) { return null; }
  if (probeCache.has(u)) return probeCache.get(u); if (proxiedFor(t)) return null;   // ffmpeg cannot be sent through the proxy, so it is not used while the proxy is on
  const ff = tools.resolve('ffmpeg', S().ffmpegPath, path.join(app.getPath('userData'), 'tools')); if (!ff.ok) return null;
  let ua = ''; try { ua = t.ses.getUserAgent(); } catch (e) { /* default */ }
  const res = await new Promise(resolve => {
    let err = '', child; try { child = spawn(ff.path, ['-hide_banner', '-nostdin', '-user_agent', ua || 'Mozilla/5.0', '-headers', 'Referer: ' + t.url + '\r\n', '-i', u], { shell: false, windowsHide: true, stdio: ['ignore', 'ignore', 'pipe'] }); } catch (e) { return resolve(null); }
    const timer = setTimeout(() => killTree(child), 10000); child.stderr.on('data', b => { if (err.length < 60000) err += b; }); child.on('error', () => { clearTimeout(timer); resolve(null); });
    child.on('close', () => { clearTimeout(timer); const m = err.match(/Video:[^\n]*?[ ,](\d{2,5})x(\d{2,5})[ ,\[]/); const d = err.match(/Duration: (\d+):(\d+):(\d+)/); resolve(m ? { w: +m[1], h: +m[2], secs: d ? (+d[1]) * 3600 + (+d[2]) * 60 + (+d[3]) : 0 } : null); });
  });
  if (probeCache.size > 200) probeCache.clear(); probeCache.set(u, res); return res;
}
handle('helper:probe', url => probeVideo(url));
handle('threat:get', () => { const t = tabs.get(activeId); if (t) t.threatPending = false; const pg = t && t.threat ? Object.assign({}, t.threat, { frames: (t.threat.frames || []).map(f => Object.assign({ rule: hostRuleOf(f.host) }, f)) }) : null; return { page: pg, typed: typedLog, pc: Object.assign({}, pcState), results: scanResults.slice(0, 60), feeds: feeds ? feeds.status() : { updated: 0, lists: [] } }; });
handle('check:run', text => { text = String(text || '').trim().slice(0, 4000); if (!text) return null; const em = /^(mailto:)?([^\s@<>]{1,64}@[^\s@<>]{3,253})$/i.exec(text); if (em) return emailCheck(em[2], '', 'typed or pasted'); const r = analyzeText(text, 'typed or pasted'); autoFollow(r); return r; });
handle('threat:check', text => { text = String(text || '').trim().slice(0, 4000); if (!text) return null; return analyzeText(text, 'typed or pasted'); });
handle('threat:clear', () => { scanResults.length = 0; });
handle('typed:clear', () => { typedLog.length = 0; });

/* PC safety check: at start-up (setting) and with a button in the safety panel. Read-only; the results stay on this PC. src/pccheck.js looks at the PC, src/selfcheck.js at Silos's own files. */
const pccheck = require('./src/pccheck'), selfcheck = require('./src/selfcheck');
const pcState = { busy: false, at: 0, msg: '', items: [] };
const pcTrusted = () => (Array.isArray(store.data.pcTrusted) ? store.data.pcTrusted : []);
async function checkOwnFiles() {
  const one = (level, text) => [{ id: 'files', level, title: 'Silos files', text, path: '' }];
  const dir = TEST && process.env.SILO_FILES_DIR ? process.env.SILO_FILES_DIR : app.isPackaged ? path.dirname(process.execPath) : '', v = app.getVersion(); if (!dir) return one('info', 'This is a test copy. Only a released Silos can be compared with the published fingerprints.');
  const name = DRM ? 'SILOS-FILES-drm.txt' : /^silos browser\.exe$/i.test(path.basename(process.execPath)) ? 'SILOS-FILES-zip.txt' : 'SILOS-FILES-windows.txt';
  let list = null; try { const r = await (await appSession()).fetch(UPD_DL + UPD.prefix + v + '/' + name, { credentials: 'omit', cache: 'no-store', signal: AbortSignal.timeout(20000) }); if (r.ok) list = selfcheck.parseList(await r.text()); } catch (e) { list = null; }
  if (!list) return one('unknown', 'The published fingerprints of version ' + v + ' could not be downloaded from GitHub, so the files were not compared. Check your connection and try again.');
  try { return selfcheck.items(await selfcheck.compare(require('original-fs'), dir, list), v); } catch (e) { return one('unknown', 'Some files could not be read, so they were not compared.'); }
}
async function pcCheck(auto) {
  if (pcState.busy) return; pcState.busy = true; pcState.msg = ''; toUi('pc-new');
  try {
    const opts = { spawn, own: app.getAppMetrics().map(m => m.pid), app: path.dirname(process.execPath), argv: process.argv.slice(1), trusted: pcTrusted() };
    const [r, files] = await Promise.all([process.platform === 'win32' ? (TEST && global.__pcRun ? global.__pcRun(opts) : pccheck.run(opts)) : { ok: false, msg: 'The PC checks work on Windows only.' }, process.platform === 'win32' ? checkOwnFiles() : []]);
    pcState.msg = r.ok ? '' : r.msg; const rank = { bad: 0, look: 1, unknown: 2, info: 3, ok: 4 }; pcState.items = [...files, ...(r.ok ? r.items : [])].sort((a, b) => rank[a.level] - rank[b.level]); pcState.at = Date.now();
    const n = l => pcState.items.filter(x => x.level === l).length; note('PC safety check' + (auto ? ' (start-up)' : ''), '', n('bad') + ' to act on, ' + n('look') + ' worth a look' + (r.ok ? '' : ', incomplete'));
  } catch (e) { pcState.msg = 'The check could not be finished.'; } finally { pcState.busy = false; }
  toUi('pc-new');
  /* threats are shown every time; things worth a look only when they are new, and only as a short message */
  const bad = pcState.items.filter(x => x.level === 'bad'), look = pcState.items.filter(x => x.level === 'look'), seen = new Set(store.data.pcSeen || []), fresh = look.filter(x => !seen.has(x.id));
  store.data.pcSeen = look.map(x => x.id).slice(0, 200); store.save(); if (!auto) return;
  const show = () => { toUi('pc-new', { open: true }); toUi('open-panel', 'threat'); };
  if (bad.length) {
    const message = bad.length === 1 ? bad[0].title : bad.length + ' things need your attention', detail = bad.slice(0, 4).map(x => (bad.length > 1 ? x.title + '\n' : '') + x.text).join('\n\n');
    if (TEST) { global.__pcAlert = { message, detail }; show(); return; }
    dialog.showMessageBox(win, { type: 'warning', title: 'PC safety check', message, detail, buttons: ['Show details', 'Close'], defaultId: 0, cancelId: 1, noLink: true }).then(x => { if (x.response === 0) show(); }).catch(() => {});
  } else if (fresh.length) toUi('toast', 'PC safety check: ' + (fresh.length === 1 ? 'one thing' : fresh.length + ' things') + ' worth a look. See Your PC in the safety panel.');
}
handle('pc:run', () => { pcCheck(false); return true; });
/* "I know this one": only for something the last check really listed */
handle('pc:trust', (id, on) => {
  const x = pcState.items.find(i => i.id === id); if (!x || !(x.canTrust || x.known)) return false;
  store.data.pcTrusted = on === false ? pcTrusted().filter(i => i !== id) : [...new Set([...pcTrusted(), id])].slice(-300); store.save(); if (!x.was) x.was = x.level === 'info' ? 'look' : x.level; x.known = on !== false; x.level = x.known ? 'info' : x.was; return true;
});
handle('threat:follow', async url => { const hops = await followChain(String(url)); const last = hops[hops.length - 1]; const fin = last ? last.url : url; return { hops, final: fin, assess: assessUrlFull(fin) }; });
handle('frames:highlight', async on => { const t = tabs.get(activeId); if (!t) return false; const code = '(()=>{' + HIDDEN_JS + 'let n=0;document.querySelectorAll("iframe").forEach(f=>{' + (on ? 'if(f.dataset.siloHl){n++;return}if(!hidden(f))return;f.dataset.siloHl=f.getAttribute("style")||"-";f.style.cssText="display:block!important;visibility:visible!important;opacity:1!important;width:160px!important;height:48px!important;outline:3px dashed #e5484d!important;background:#fff3!important;position:relative!important;z-index:2147483647!important";f.title="Invisible frame: "+(f.src||"");n++' : 'if(f.dataset.siloHl!==undefined){const o=f.dataset.siloHl;if(o==="-")f.removeAttribute("style");else f.setAttribute("style",o);delete f.dataset.siloHl}') + '});return n})()'; return t.wc.executeJavaScriptInIsolatedWorld(1005, [{ code }]).catch(() => 0); });
handle('frames:remove', async () => { const t = tabs.get(activeId); if (!t) return 0; const code = '(()=>{' + HIDDEN_JS + 'let n=0;document.querySelectorAll("iframe").forEach(f=>{if(f.dataset.siloHl!==undefined||hidden(f)){f.remove();n++}});return n})()'; const n = await t.wc.executeJavaScriptInIsolatedWorld(1005, [{ code }]).catch(() => 0); if (t.threat) t.threat.frames = []; pushState(); return n; });
handle('frames:blockAll', rule => { const t = tabs.get(activeId); if (!t || !t.threat) return 0; const r = store.data.hostRules = store.data.hostRules || {}; let n = 0; for (const f of t.threat.frames || []) { if (!r[f.host]) { r[f.host] = rule === 'redirect' ? 'redirect' : 'block'; n++; } } store.save(); pushState(); return n; });
handle('threat:trust', async host => {
  host = String(host || '').trim().toLowerCase().replace(/^https?:\/\//, '').replace(/[/?#].*$/, '').replace(/^\*?\./, ''); if (!/^(?=.{4,253}$)([a-z0-9-]+\.)+[a-z0-9-]{2,}$/.test(host) || policy.registrable(host) !== host && !host.endsWith('.' + policy.registrable(host))) { toUi('toast', 'That is not a website address. Example: example.com'); return false; }
  if (policy.sharedHost(host) || phish.SHORTENERS.has(host)) { toUi('toast', 'Anyone can publish under ' + host + ', so it cannot be trusted as a whole. Right-click a link to trust just that one.'); return false; }
  const a = phish.assessUrl('https://' + host + '/', { feed: feedFor('https://' + host + '/') }), t = tabs.get(activeId), here = t && t.threat && t.threat.host === host ? t.threat : null;
  return trustAdd({ host }, [...(here && here.reasons || []), ...a.reasons].filter(r => r.level === 'high' || r.level === 'warn').map(r => r.text).slice(0, 5), a.verdict === 'danger' || !!(here && here.verdict === 'danger'));
});
handle('threat:untrust', v => trustRemove(String(v || '')));
handle('threat:leave', () => { const t = tabs.get(activeId); if (t) { t.threat = null; if (tabs.size > 1) closeTab(t.id); else { t.wc.loadURL('about:blank'); } } pushState(); });
handle('threat:feeds:update', async () => { if (!feeds) return null; const r = await updateFeeds(); feeds.loadMine().then(() => { if (abuseSources().some(s => feeds.age(s.id) > 3600e3)) return syncMine(true); }).catch(() => {}); return r; });   // your own lists follow in the background, at most hourly
handle('feeds:key', async key => {
  const k = String(key || '').trim();
  if (!k) { S().abuseKey = ''; store.save(); pushState(); if (feeds) syncMine(false).catch(() => {}); return { ok: true, msg: 'Key removed.' }; }
  if (!/^[A-Za-z0-9_-]{16,200}$/.test(k)) return { ok: false, msg: 'That does not look like an abuse.ch Auth-Key.' };
  if (!safeStorage.isEncryptionAvailable()) return { ok: false, msg: 'This computer cannot encrypt the key, so it was not saved.' };
  S().abuseKey = safeStorage.encryptString(k).toString('base64'); store.save(); pushState();
  if (!feeds) return { ok: true, msg: 'Key saved.' };
  syncMine(true).then(r => { if (r) toUi('toast', r.bad ? 'abuse.ch list: ' + r.bad + '.' : 'Your abuse.ch lists are in: ' + r.count + ' addresses.'); }).catch(() => {});
  return { ok: true, msg: 'Key saved. Getting the full lists from abuse.ch. They are large, so this can take many minutes; keep Silos open.' };
});
handle('qr:page', async () => { const t = tabs.get(activeId); if (!t || t.wc.isDestroyed()) return []; scanResults.length = 0;   // every QR scan starts with an empty list
   const img = await t.wc.capturePage(); const f = await scanAsync(img, 'what is on this page'); if (!f.length) toUi('toast', 'No QR code found on the visible part of the page.'); return f.map(x => x.id); });
handle('qr:clipboard', async () => { scanResults.length = 0; let buf = null; try { const items = await Promise.race([clipboard.read(), new Promise((_, rj) => setTimeout(() => rj(new Error('timeout')), 3000))]); for (const it of items || []) { const ty = (it.types || []).find(x => /^image\//.test(x)); if (ty) { buf = Buffer.from(await (await it.getType(ty)).arrayBuffer()); break; } } } catch (e) { /* none */ } if (!buf) { toUi('toast', 'There is no image on the clipboard.'); return null; } return imageReport(buf, 'clipboard image').id; });
handle('mail:file', async () => {
  const r = await dialog.showOpenDialog(win, { title: 'Choose a saved email (.eml)', properties: ['openFile'], filters: [{ name: 'Email', extensions: ['eml', 'txt', 'mht'] }, { name: 'All files', extensions: ['*'] }] });
  if (r.canceled || !r.filePaths[0]) return null; const st = fs.statSync(r.filePaths[0]); if (st.size > 30e6) { toUi('toast', 'That email is too large to check.'); return null; }
  const buf = fs.readFileSync(r.filePaths[0]); if (buf.subarray(0, 4).toString('hex') === 'd0cf11e0') { toUi('toast', 'That is an Outlook .msg file. Save the message as .eml instead (Outlook: File, Save As; Gmail: the three dots, Download message).'); return null; }
  try { return (await mailReport(buf, path.basename(r.filePaths[0]))).id; } catch (e) { toUi('toast', 'Could not read that email: ' + String(e.message || e).slice(0, 120)); return null; }
});
handle('qr:file', async () => { const r = await dialog.showOpenDialog(win, { title: 'Choose an image', properties: ['openFile'], filters: [{ name: 'Images', extensions: ['png', 'jpg', 'jpeg', 'gif', 'webp', 'bmp', 'svg'] }] }); if (r.canceled || !r.filePaths[0]) return null; scanResults.length = 0; const st = fs.statSync(r.filePaths[0]); if (st.size > 25e6) { toUi('toast', 'That file is too large.'); return null; } return imageReport(fs.readFileSync(r.filePaths[0]), path.basename(r.filePaths[0])).id; });
handle('inspect:set', on => { insp.setOn(!!on); pushState(); if (insp.on) for (const t of tabs.values()) inspectScan(t); return insp.on; });
handle('inspect:get', o => insp.view({ reveal: !!(o && o.reveal), onlyClicks: !(o && o.onlyClicks === false) }));
/* Press-and-hold on a link or image (see guard-preload.js): run the same safety check as the right-click menu and open the explanation. */
ipcMain.on('hold:check', async (e, a) => {
  const tab = byWc.get(e.sender.id); if (!tab || !a || typeof a !== 'object') return; if (isAnon(tab) && Date.now() - (tab.lastReal || 0) > 3000) return;
  tab.guardHoldAt = Date.now();
  const email = typeof a.email === 'string' && /^[^\s@]{1,64}@[^\s@]{3,253}$/.test(a.email) ? a.email : '', shown = typeof a.shown === 'string' ? a.shown.slice(0, 200) : '';
  const link = typeof a.link === 'string' && /^https?:/i.test(a.link) ? a.link.slice(0, 2000) : '', img = typeof a.img === 'string' && (/^https?:/i.test(a.img) || /^data:image\//i.test(a.img)) ? a.img : '';
  if (!link && !img && !email) return;
  if (email && !link && !img) { const er = emailCheck(email, shown, 'email address you pressed and held'); toUi('hold-result', { ids: [er.id], text: email }); return; }
  /* Same as copying it, pasting it into "Check a link or QR text" and pressing Check: the address goes into the box and is checked. An image is also opened up and analyzed. */
  const ids = [], text = link || (/^https?:/i.test(img) ? img.slice(0, 2000) : '');
  if (text) { const lr = analyzeText(text, link ? 'link you pressed and held' : 'address of the picture you pressed and held'); ids.push(lr.id); if (!isAnon(tab)) autoFollow(lr); }
  if (img) { try { ids.push(imageReport(await fetchImageBuf(tab, img), 'image on ' + (tab.topHost || 'page') + ' (pressed and held)').id); } catch (er) { toUi('toast', 'Could not read that image: ' + er.message); } }
  if (ids.length) toUi('hold-result', { ids, text });
});
/* A message left a page holding text you did not type or paste (found in guard-preload.js): say so, show it and what looks wrong in it. At most once a minute for a site. */
const typedSaid = new Map(), typedLog = [];   // typedLog: this session only, shown in the safety panel
ipcMain.on('typed:report', (e, a) => {
  const tab = byWc.get(e.sender.id); if (!tab || S().typedCheck === false || !a || typeof a !== 'object') return;
  const host = tab.topHost || policy.hostOf(tab.url) || 'this page';
  const r = typedcheck.analyze(a); if (!r.runs.length && !r.hidden) return; tellTyped(tab, host, r);
});
function tellTyped(tab, host, r) {
  typedLog.unshift({ t: Date.now(), host, excerpt: r.excerpt, findings: r.findings, serious: r.serious }); if (typedLog.length > 20) typedLog.pop(); toUi('typed-new');
  const quietOk = !isAnon(tab); if ((store.data.typedQuiet || []).includes(host)) return;   // still listed in the panel
  if (!r.serious && Date.now() - (typedSaid.get(host) || 0) < 60000) return; typedSaid.set(host, Date.now());
  note('Text you did not type', host, r.serious ? 'looks risky' : 'for your information', false);
  const message = r.runs.length ? 'What you just sent on ' + host + ' held text you did not type or paste.' : 'What you just sent on ' + host + ' held invisible characters.';
  const detail = (r.excerpt ? r.excerpt + '\n\n' : '') + (r.findings.length ? r.findings.map(f => '\u2022 ' + f).join('\n') : 'Nothing in it looks harmful. A site\u2019s own suggestion, draft or auto-complete does this too.') + '\n\nIt has already been sent. Silos sees what is in the text box, not what a site adds behind it.';
  if (TEST) { (global.__typed = global.__typed || []).push({ host, message, detail, serious: r.serious }); return; }
  dialog.showMessageBox(win, { type: r.serious ? 'warning' : 'info', title: 'Text you did not type', message, detail, buttons: quietOk ? ['OK', 'Stop telling me for this site'] : ['OK'], defaultId: 0, cancelId: 0, noLink: true })
    .then(x => { if (x.response === 1) { store.data.typedQuiet = [...(store.data.typedQuiet || []), host].slice(-200); store.save(); } }).catch(() => {});
}
/* The page guard asks before a message is sent, before a sign-in on a site you chose, and when a button is pressed with no mouse, touch or key press. false = hold it: the code window opens, and after the right code the user presses the button again. */
handle('ask:try', () => askYou({ what: 'This is only a try-out. Nothing will happen.', log: 'try-out' }));
ipcMain.on('ask:gate', (e, a) => { let go = true; try { go = askGate(e, a) !== false; } finally { e.returnValue = go; } });   // the answer leaves with the first assignment, so there is exactly one
function askGate(e, a) {
  const tab = byWc.get(e.sender.id); if (!tab || !a || typeof a !== 'object') return; const host = tab.topHost || policy.hostOf(tab.url) || 'this page', now = Date.now();
  const hold = o => { setImmediate(() => askYou(o).then(ok => { if (tab.wc.isDestroyed()) return; tab.wc.focus(); toUi('toast', ok ? 'Confirmed. Now press it again.' : 'Not confirmed, so nothing was sent.'); })); return false; };
  if (a.kind === 'typed') {
    if (S().typedCheck === false) return; const r = typedcheck.analyze(a); if ((!r.runs.length && !r.hidden) || (a.pre === true && !r.serious)) return;
    const key = 't:' + tab.id + ':' + require('crypto').createHash('sha256').update(JSON.stringify([a.runs, a.hidden])).digest('hex'); if (asker.has(key, now)) return;
    if (S().askMe === false || (store.data.typedQuiet || []).includes(host) || (a.how === 'submit' && !r.serious)) { tellTyped(tab, host, r); return; }
    typedLog.unshift({ t: now, host, excerpt: r.excerpt, findings: r.findings, serious: r.serious }); if (typedLog.length > 20) typedLog.pop(); toUi('typed-new'); note('Text you did not type', host, 'held until confirmed');
    return hold({ key, what: 'A message to ' + host + (r.runs.length ? ' holds text you did not type or paste.' : ' holds invisible characters.') + ' It has not been sent yet.', log: 'message to ' + host, more: (r.findings.length ? r.findings.map(f => '\u2022 ' + f).join('\n') + '\n\n' : '') + (r.excerpt || ''),
      quiet: isAnon(tab) ? '' : 'Do not ask about text on ' + host + ' again', onQuiet: () => { store.data.typedQuiet = [...(store.data.typedQuiet || []), host].slice(-200); store.save(); } });
  }
  if (S().askMe === false) return;
  if (a.kind === 'noinput') { if (now - Math.max(tab.lastReal || 0, tab.lastInput || 0) < 1500) return; const key = 'n:' + tab.id + ':' + host; return asker.has(key, now) || hold({ key, what: 'A button was pressed on ' + host + ' without your mouse or keyboard' + (a.label ? ': \u201c' + String(a.label).replace(/\s+/g, ' ').slice(0, 40) + '\u201d' : '') + '. Voice control and accessibility tools do this too.', log: 'button pressed without mouse or keyboard on ' + host }); }
  if (a.kind === 'signin') { const reg = policy.registrable(host), key = 's:' + tab.id + ':' + reg; if ((S().askSites || []).includes(reg) && !asker.has(key, now)) return hold({ key, keep: 600000, what: 'Someone is signing in on ' + host + '.', log: 'sign-in on ' + host }); }
}
ipcMain.on('guard:attempt', (e, a) => { const tab = byWc.get(e.sender.id); if (!tab || !a || typeof a.kind !== 'string') return; if (!['broadcast', 'sharedworker', 'clipboard', 'screen', 'window.open'].includes(a.kind)) return; noteGuard(tab, a.kind, a.detail); });
handle('guard:get', () => { guardSeen = guardLog.length ? guardLog[0].id : guardSeen; pushState(); return { log: guardLog.slice(0, 40), labels: circles.LABELS, containers: store.data.containers.map(c => ({ name: c.name, color: c.color, label: circles.labelOf(c.label), tabs: [...tabs.values()].filter(t => t.container === c.name).length })), tabs: [...tabs.values()].map(t => ({ id: t.id, title: t.title, url: t.url, container: t.container })), protectM365: S().protectM365 !== false, protectGoogle: S().protectGoogle !== false }; });
/* Allow a blocked attempt once: its page opens in a new isolated tab (never joining the container). Lives only in memory, so everything resets when the browser closes. */
handle('guard:set', (id, status) => {
  const g = guardLog.find(x => x.id === id);
  if (!g || status !== 'allowed' || g.status !== 'blocked' || !g.canOpen || !/^https?:/i.test(g.url || '')) return { ok: false };
  createTab({ url: g.url, container: g.container === ANON ? ANON : 'iso' }); g.status = 'allowed'; g.decidedAt = Date.now(); pushState();
  return { ok: true };
});
handle('guard:clear', () => { guardLog.length = 0; pushState(); });
/* Rename a container. Its saved sign-ins stay (the storage folder keeps its old name inside the profile), open tabs and stored vault items move with it. */
handle('container:rename', (from, to) => {
  const c = store.data.containers.find(x => x.name === from); to = String(to || '').trim().slice(0, 24);
  if (!c || from === M365C || from === GOOGLEC) return { ok: false, msg: from === M365C || from === GOOGLEC ? 'The ' + from + ' container keeps its name (Silos finds it by name).' : 'That container no longer exists.' };
  if (!to) return { ok: false, msg: 'Give the container a name.' };
  if (to === from) return { ok: true };
  if (['isolated', 'iso', 'anonymous', ANON].includes(to.toLowerCase()) || to.toLowerCase() === M365C.toLowerCase() || to.toLowerCase() === GOOGLEC.toLowerCase() || store.data.containers.some(x => x !== c && x.name.toLowerCase() === to.toLowerCase())) return { ok: false, msg: 'Pick a different name.' };
  c.pslug = c.pslug || slug(from); c.name = to;
  for (const t of tabs.values()) if (t.container === from) t.container = to;
  vault.rename(from, to); store.save(); pushState(); return { ok: true };
});
/* Delete a container: ask first (a native box a page cannot reach), close its tabs, erase its saved sign-ins and site data, forget it. */
handle('container:delete', async name => {
  const c = store.data.containers.find(x => x.name === name); if (!c) return { ok: false, msg: 'That container no longer exists.' };
  const open = [...tabs.values()].filter(t => t.container === name);
  const ok = dialog.showMessageBoxSync(win, { type: 'warning', buttons: ['Delete container', 'Cancel'], defaultId: 1, cancelId: 1, title: 'Delete container', message: 'Delete the container "' + name + '"?',
    detail: 'This signs you out of every site in it and erases its cookies, saved site data and stored vault items.' + (open.length ? ' Its ' + open.length + (open.length === 1 ? ' open tab' : ' open tabs') + ' will be closed.' : '') + (name === M365C ? ' It is created again the next time you sign in to Microsoft 365.' : name === GOOGLEC ? ' It is created again the next time you sign in to Google.' : '') + ' This cannot be undone.' }) === 0;
  if (!ok) return { ok: false, cancelled: true };
  const pn = slug(c.pslug || name);
  for (const t of open) closeTab(t.id);
  vault.wipe(name);
  try { const ses = session.fromPartition('persist:silo-c-' + pn); await ses.clearStorageData(); await ses.clearCache(); await ses.clearAuthCache(); } catch (e) { /* nothing stored */ }
  try { fs.rmSync(path.join(app.getPath('userData'), 'Partitions', 'silo-c-' + pn), { recursive: true, force: true }); } catch (e) { /* in use: it is empty anyway */ }
  store.data.containers = store.data.containers.filter(x => x !== c); store.save(); pushState(); return { ok: true };
});
handle('container:label', (name, label) => { const c = store.data.containers.find(x => x.name === name); if (!c || !circles.LABELS[label]) return false; c.label = label; store.save(); pushState(); return true; });
function moveTabTo(id, container) {
  const t = tabs.get(id); if (!t || t.container === container || isAnon(t)) return;   // nothing leaves an Anonymous tab
  const url = t.special ? '' : t.url; createTab({ url: url || undefined, container, force: true, proxied: t.proxied }); closeTab(id);
}
/* What the address-bar icon says about the connection: level none (built-in page), ok, verified (the certificate names the company), warn, bad. */
function tabTls(t) {
  const proto = String(t.url || '').split(':')[0];
  if (t.special === 'error' && t.certErr && proto === 'https') return { level: 'bad', title: 'Invalid certificate', text: 'The site\u2019s certificate is not valid (' + t.certErr + '). The page was not opened.' };
  if (t.special || (proto !== 'http' && proto !== 'https')) return { level: 'none', title: 'Built-in page', text: 'This is a page of the browser itself.' };
  const thr = t.threat && t.threat.verdict;
  if (proto === 'http') return { level: 'bad', icon: 'open', title: 'Not encrypted', text: 'This page is not encrypted. Anyone on the network can read or change what you send and receive.' + (thr === 'danger' ? ' It was also flagged as unsafe.' : '') };
  const c = certFor(t.topHost);
  if (c && c.status === 'invalid') return { level: 'bad', title: 'Invalid certificate', text: c.lines.join(' ') };
  if (c && c.status === 'mismatch') return { level: 'bad', title: 'Certificate names a different company', text: c.lines.join(' ') };
  if (c && c.reasons.some(r => r.level === 'high')) return { level: 'bad', title: 'Certificate problem', text: c.reasons.filter(r => r.level === 'high').map(r => r.text).join(' ') };
  if (thr === 'danger') return { level: 'bad', title: 'Unsafe page', text: 'The connection is encrypted, but this page was flagged as unsafe. Do not enter passwords or payment details.' };
  if (thr === 'suspicious' || (c && c.reasons.some(r => r.level === 'warn'))) return { level: 'warn', title: 'Be careful', text: 'The connection is encrypted and the certificate is valid, but this page looks suspicious.' + (c && c.reasons.length ? ' ' + c.reasons.map(r => r.text).join(' ') : '') };
  if (!c) return { level: 'ok', title: 'Encrypted connection', text: 'The connection is encrypted and the certificate is valid.' };
  const note = c.reasons.filter(r => r.level === 'info').map(r => r.text).join(' ');
  return { level: c.status === 'verified' ? 'verified' : 'ok', title: c.status === 'verified' ? c.title : 'Valid certificate', text: (c.status === 'verified' ? c.title + '. ' : 'The certificate is valid and the connection is encrypted. ') + (c.org && c.status !== 'verified' ? 'Issued to ' + c.org + '. ' : '') + (c.issuer ? 'Issued by ' + c.issuer + '. ' : '') + (c.validTo ? 'Valid until ' + new Date(c.validTo).toLocaleDateString() + '. ' : '') + note };
}
/* Saved tab groups: the web address, title and container of every open web tab, kept so the whole set can be reopened later. */
const GROUP_MAX_TABS = 80, GROUP_MAX = 60;
function openWebTabs() { return [...tabs.values()].filter(t => /^https?:/i.test(t.url || '') && !t.special && !isAnon(t)).slice(0, GROUP_MAX_TABS).map(t => ({ url: t.url.slice(0, 2000), title: String(t.title || '').slice(0, 200), container: t.container })); }
function groupName(n) { n = String(n || '').replace(/[\u0000-\u001f]+/g, ' ').trim().slice(0, 60); return n || ('Tabs of ' + new Date().toLocaleString()); }
const groupList = () => store.data.tabGroups = store.data.tabGroups || [];
handle('groups:save', name => { const ts = openWebTabs(); if (!ts.length) { toUi('toast', 'There are no web tabs open to save.'); return { ok: false }; } const l = groupList(); if (l.length >= GROUP_MAX) { toUi('toast', 'You have ' + GROUP_MAX + ' saved groups. Delete one first.'); return { ok: false }; } l.unshift({ id: Date.now().toString(36) + Math.random().toString(36).slice(2, 6), name: groupName(name), t: Date.now(), tabs: ts }); store.save(); pushState(); toUi('toast', 'Saved ' + ts.length + ' tab' + (ts.length === 1 ? '' : 's') + ' as "' + l[0].name + '".'); return { ok: true }; });
handle('groups:update', id => { const g = groupList().find(x => x.id === String(id)); const ts = openWebTabs(); if (!g || !ts.length) return { ok: false }; g.tabs = ts; g.t = Date.now(); store.save(); pushState(); toUi('toast', 'Updated "' + g.name + '" with ' + ts.length + ' tab' + (ts.length === 1 ? '' : 's') + '.'); return { ok: true }; });
handle('groups:delete', id => { const l = groupList(); const i = l.findIndex(x => x.id === String(id)); if (i < 0) return false; l.splice(i, 1); store.save(); pushState(); return true; });
handle('groups:rename', p => { const g = p && groupList().find(x => x.id === String(p.id)); if (!g) return false; g.name = groupName(p.name); store.save(); pushState(); return true; });
handle('groups:open', id => {
  const g = groupList().find(x => x.id === String(id)); if (!g) return { ok: false }; let n = 0, first = 0;
  for (const x of g.tabs) { if (!/^https?:/i.test(x.url)) continue; const c = x.container === 'iso' || store.data.containers.some(k => k.name === x.container) ? x.container : 'iso'; createTab({ url: x.url, container: c, background: n > 0, defer: n > 0, title: x.title }); if (!n) first = activeId; n++; }
  if (n) toUi('toast', 'Opened ' + n + ' tab' + (n === 1 ? '' : 's') + ' from "' + g.name + '".'); const front = tabs.get(first); if (front) afterLoad(front, 6000, pumpWaiting);
  return { ok: n > 0, n };
});
/* Mute (or unmute) every open tab at once. Tabs opened afterwards start with sound, as always. */
function setAllMuted(on) { for (const t of tabs.values()) { try { if (!t.wc.isDestroyed()) t.wc.setAudioMuted(!!on); } catch (e) { /* tab is closing */ } } pushState(); }
function setMuted(id, on) { const t = tabs.get(id); if (!t || t.wc.isDestroyed()) return false; t.wc.setAudioMuted(!!on); pushState(); return !!on; }
/* Clone tab: a second tab on the same page, in the same container (and through the same proxy). An isolated tab is its own sealed silo, so its copy starts with fresh cookies; a named container shares its sign-ins. */
function cloneTab(id) {
  const t = tabs.get(id); if (!t || t.special || !/^https?:/i.test(t.url || '')) return null;
  return createTab({ url: t.url, container: t.container, proxied: t.proxied, force: true });
}
/* the containers a tab can be moved to: in the right-click menu of a tab and in the menu of the container label in the address bar */
function containerChoices(t) {
  const mk = (label, c) => ({ label, type: 'radio', checked: t.container === c, click: () => moveTabTo(t.id, c) });
  return [mk('Isolated (own sealed silo)', 'iso'), mk('Anonymous (keeps nothing)', ANON), { type: 'separator' }, ...store.data.containers.map(c => mk(c.name.replace(/&/g, '&&'), c.name))];
}
function containerMenuTemplate(id) {
  const t = tabs.get(id); if (!t) return [];
  return [
    ...(isAnon(t) ? [{ label: 'Anonymous: cannot be moved to a container', enabled: false }] : [{ label: 'Move this tab to:', enabled: false }, ...containerChoices(t)]),
    { type: 'separator' }, { label: 'Open a new tab in', submenu: newTabMenuTemplate().slice(2, -2) }, { label: 'Add container\u2026', click: () => toUi('add-container') }
  ];
}
function tabMenuTemplate(id) {
  const t = tabs.get(id); if (!t) return [];
  return [
    isAnon(t) ? { label: 'Anonymous: cannot be moved to a container', enabled: false } : { label: 'Move to container', submenu: containerChoices(t) },
    { type: 'separator' },
    { label: 'Go to current tab', click: () => toUi('reveal-tab') },
    t.loading ? { label: 'Stop loading this tab', click: () => { stopOne(t); pushState(); } } : { label: 'Reload', click: () => t.wc.reload() },
    ...stopItems(id),
    { label: 'Clone tab', enabled: !t.special && /^https?:/i.test(t.url || ''), click: () => cloneTab(id) },
    { label: t.wc.audioMuted ? 'Unmute tab' : 'Mute tab', click: () => setMuted(id, !t.wc.audioMuted) },
    (anyLoud => ({ label: anyLoud ? 'Mute all tabs' : 'Unmute all tabs', enabled: tabs.size > 1 || anyLoud === false, click: () => setAllMuted(anyLoud) }))([...tabs.values()].some(x => !x.wc.isDestroyed() && !x.wc.audioMuted)),
    { type: 'separator' },
    { label: 'Save open tabs as a group\u2026', enabled: [...tabs.values()].some(x => !x.special && /^https?:/i.test(x.url || '')), click: () => toUi('open-panel', 'groups') },
    { label: 'Saved tab groups\u2026', click: () => toUi('open-panel', 'groups') },
    { type: 'separator' },
    { label: 'Close tab', click: () => closeTab(id) },
    { label: 'Close other tabs', enabled: tabs.size > 1, click: () => { for (const x of [...tabs.keys()]) if (x !== id) closeTab(x); } }
  ];
}
function newTabMenuTemplate() {
  const open = c => { createTab({ container: c, force: true }); };
  return [
    { label: 'Open a new tab in:', enabled: false }, { type: 'separator' },
    { label: 'Isolated: sealed, forgets everything when closed', click: () => open('iso') },
    { label: 'Anonymous: no history, no cookies, no installs', click: () => open(ANON) },
    ...store.data.containers.map(c => ({ label: c.name + ': keeps its sign-ins', click: () => open(c.name) })),
    { type: 'separator' }, { label: 'Add container\u2026', click: () => toUi('add-container') }
  ];
}
handle('tab:newmenu', () => { Menu.buildFromTemplate(newTabMenuTemplate()).popup({ window: win }); });
handle('tab:mute', id => { const t = tabs.get(id); return t ? setMuted(id, !t.wc.audioMuted) : false; });
handle('tab:containers', (id, x, y) => { const tpl = containerMenuTemplate(id); if (tpl.length) Menu.buildFromTemplate(tpl).popup({ window: win, x: Math.round(+x) || 0, y: Math.round(+y) || 0 }); });
handle('tab:menu', id => { const tpl = tabMenuTemplate(id); if (tpl.length) Menu.buildFromTemplate(tpl).popup({ window: win }); });
handle('tab:join', (id, container) => { const t = tabs.get(id); if (!t) return false; if (!sealed(container) && !store.data.containers.some(c => c.name === container)) return false; if (t.container === container) return true; if (isAnon(t)) return false; const url = t.special ? '' : t.url; createTab({ url: url || undefined, container, force: true, proxied: t.proxied }); closeTab(id); return true; });
const vaultCtx = () => { const t = tabs.get(activeId); if (!t || sealed(t.container)) return null; return { t, c: t.container, label: labelOf(t.container) }; };
handle('vault:get', () => { const x = vaultCtx(); if (!x) return { container: null }; return { container: x.c, label: x.label, rule: circles.LABELS[x.label].rule, items: vault.list(x.c) }; });
handle('vault:putSelection', async () => { const x = vaultCtx(); if (!x) return { error: 'This tab is not in a container.' }; const sel = String(await x.t.wc.executeJavaScriptInIsolatedWorld(1004, [{ code: 'String(getSelection()).slice(0,20000)' }]).catch(() => '') || ''); if (!sel.trim()) return { error: 'Select some text on the page first.' }; vault.put(x.c, x.label, sel, { from: x.t.topHost }); return { ok: true }; });
handle('vault:putText', text => { const x = vaultCtx(); if (!x || !String(text || '').trim()) return { error: 'Nothing to store.' }; vault.put(x.c, x.label, String(text), { from: 'typed here' }); return { ok: true }; });
handle('vault:paste', id => { const x = vaultCtx(); if (!x) return false; const t = vault.get(x.c, id); if (t == null) { toUi('toast', 'That item has expired.'); return false; } x.t.wc.focus(); x.t.wc.send('typed:allow', t); x.t.wc.insertText(t); return true; });
handle('vault:remove', id => { const x = vaultCtx(); if (x) vault.remove(x.c, id); });
/* Sign-ins active now: every silo's cookie store, tokens kept by open pages, and Microsoft tokens seen in requests. Values stay out of the answer. */
const signins = require('./src/signins'); let signCache = null;
async function signinList() {
  if (signCache && Date.now() - signCache.t < 3000) return signCache.v;
  const now = Date.now(), live = [...tabs.values()].filter(t => t.wc && !t.wc.isDestroyed() && !t.special), out = [], cName = c => containerInfo(c).label;
  const tabInfo = t => ({ id: t.id, title: String(t.title || t.url || 'Tab').slice(0, 80), host: policy.hostOf(t.url || '') });
  const jars = store.data.containers.map(c => ({ container: c.name, disk: true, ses: session.fromPartition('persist:silo-c-' + slug(c.pslug || c.name)), tabs: live.filter(t => t.container === c.name) }));
  for (const t of live) if (sealed(t.container)) jars.push({ container: t.container, disk: false, ses: t.wc.session, tabs: [t] });
  const seenAmr = new Map();   // container -> how the newest Microsoft token says you signed in
  await Promise.all(jars.map(async (jar, n) => {
    const list = await jar.ses.cookies.get({}).catch(() => []), groups = new Map();
    for (const c of list) {
      const k = signins.classify(c); if (!k || (c.expirationDate && c.expirationDate * 1000 < now)) continue;
      const dom = c.domain.replace(/^\./, ''), exp = c.expirationDate ? c.expirationDate * 1000 : 0, fits = t => { const h = policy.hostOf(t.url || ''); return h === dom || (!c.hostOnly && h.endsWith('.' + dom)); };
      const gk = k.group || ''; if (gk && groups.has(gk)) { const g = groups.get(gk); g.names.push(c.name); if (!c.httpOnly) g.httpOnly = false; g.expires = Math.max(g.expires, exp); for (const t of jar.tabs) if (fits(t) && !g.tabs.some(x => x.id === t.id)) g.tabs.push(tabInfo(t)); continue; }
      const r = { id: 'c' + n + '|' + c.domain + '|' + c.path + '|' + c.name, type: 'cookie', issuer: k.issuer, title: k.title, what: k.what, power: k.power, sure: k.sure, host: dom, names: [c.name], store: 'cookie', httpOnly: !!c.httpOnly, secure: !!c.secure, sameSite: c.sameSite, expires: exp, disk: jar.disk && !!exp, container: jar.container, tabs: jar.tabs.filter(fits).map(tabInfo), others: 0 };
      if (gk) groups.set(gk, r); out.push(r);
    }
  }));
  const keys = new Map(), addJwt = (t, host, j, extra) => {
    const s = j ? m365.summarizeJwt(j, now) : null, type = extra.type === 'refreshtoken' ? 'refresh' : extra.type === 'accesstoken' ? 'access' : extra.type === 'idtoken' ? 'id' : extra.type === 'jwt' ? (s && (s.scopes.length || s.roles.length) ? 'access' : 'jwt') : extra.type;
    const exp = (s && s.expires) || extra.expires || 0, ms = m365.isMicrosoftHost(host) || (s && /(windows\.net|microsoftonline\.com|microsoft\.com)/i.test((() => { try { return new URL(s.issuer).hostname; } catch (e) { return ''; } })()));
    const key = t.container + (sealed(t.container) ? t.id : '') + '|' + host + '|' + type + '|' + (s ? s.key : extra.target + '|' + extra.clientId + '|' + exp + (extra.enc ? '|' + extra.n : '')), had = keys.get(key);
    if (had) { if (!had.tabs.some(x => x.id === t.id)) had.tabs.push(tabInfo(t)); return; }
    const app = m365.knownApp(extra.clientId || (s && s.app)) || (s && s.app) || extra.clientId || '', svc = s ? s.audienceName || (type === 'id' ? '' : s.audience) : (() => { const m = /https:\/\/([^/\s]+)/.exec(extra.target || ''); return m ? m[1] : ''; })();
    const r = { id: 'j' + key, type, issuer: ms ? 'Microsoft' : policy.registrable(host) || host, title: signins.TYPE[type] + (svc ? ' for ' + svc : type === 'id' && app ? ' for ' + app : '') + (extra.enc ? ' (stored scrambled)' : ''), what: signins.KIND[type], power: type === 'id' ? 'low' : type === 'jwt' ? 'medium' : type === 'refresh' ? 'critical' : 'high', sure: type !== 'jwt', host, issuedBy: s ? s.issuer.slice(0, 200) : '', names: [], store: extra.where, enc: !!extra.enc, bound: !!(extra.bound || (s && s.bound)), expires: exp, disk: extra.where === 'local' && !sealed(t.container), container: t.container, tabs: [tabInfo(t)], others: 0, app: String(app).slice(0, 120), user: s ? String(s.user).slice(0, 200) : '', tenant: s ? String(s.tenant).slice(0, 80) : '', ip: s ? String(s.ipaddr).slice(0, 60) : '', amr: s ? s.amr.slice(0, 10).map(String) : [], issuedAt: s ? s.issuedAt : 0, scopes: s ? s.scopes.slice(0, 30) : [] };
    r.ended = exp && exp < now ? 'expired' : extra.gone ? 'gone' : ''; keys.set(key, r); out.push(r);
    if (ms && s && s.amr.length) { const o = seenAmr.get(t.container + (sealed(t.container) ? t.id : '')); if (!o || o.at < s.issuedAt) seenAmr.set(t.container + (sealed(t.container) ? t.id : ''), { at: s.issuedAt, amr: r.amr }); }
  };
  await Promise.all(live.filter(t => /^https?:/i.test(t.url || '')).map(async t => {
    const got = await Promise.race([t.wc.executeJavaScriptInIsolatedWorld(LINK_WORLD, [{ code: signins.COLLECT }]).catch(() => []), new Promise(r => setTimeout(() => r([]), 1500))]), host = policy.hostOf(t.url);
    if (Array.isArray(got)) got.slice(0, 60).forEach((x, n) => { try { if (x && /^(local|session)$/.test(x.where) && /^(refreshtoken|accesstoken|idtoken|jwt)$/.test(x.type)) addJwt(t, host, x.jwt, { where: x.where, type: x.type, target: String(x.target || ''), clientId: String(x.clientId || ''), expires: Number(x.expires) || 0, enc: x.enc === true, bound: x.bound === true, n }); } catch (e) { /* a page can put anything in its storage */ } });
  }));
  for (const k of tokens) if (k.summary && k.jwt) {
    if ([...keys.entries()].some(([key, r]) => r.container === k.container && key.endsWith('|' + k.summary.type + '|' + k.summary.key))) continue;
    const t = tabs.get(k.tabId), here = t && t.wc && !t.wc.isDestroyed() && policy.registrable(policy.hostOf(t.url || '')) === policy.registrable(k.page || '');
    const before = out.length; addJwt(here ? t : { id: k.tabId, container: k.container, title: '', url: '' }, k.page || k.tokHost, k.jwt, { where: 'memory', type: k.summary.type, target: '', clientId: '', gone: !here });
    if (!here && out.length > before) out[out.length - 1].tabs = [];
  }
  for (const r of out) {
    if (!sealed(r.container)) r.others = live.filter(t => t.container === r.container && !r.tabs.some(x => x.id === t.id)).length;
    const own = r.amr && r.amr.length ? r.amr : null, from = !own && r.issuer === 'Microsoft' && r.type !== 'id' ? seenAmr.get(r.container + (sealed(r.container) && r.tabs[0] ? r.tabs[0].id : '')) : null;
    r.method = signins.method(own || (from && from.amr)); if (from) r.method = { level: r.method.level, text: r.method.text + ' (Taken from the newest Microsoft token in this silo.)' };
    r.theft = signins.theft(r); r.containerName = cName(r.container); r.typeName = signins.TYPE[r.type]; r.advice = signins.advice(r); r.kindText = signins.KIND[r.type];
  }
  const P = { critical: 0, high: 1, medium: 2, low: 3 }; out.sort((a, b) => P[a.power] - P[b.power] || String(a.title).localeCompare(b.title));
  const v = { active: out.filter(r => !r.ended).slice(0, 120), ended: out.filter(r => r.ended).slice(0, 40) }; signCache = { t: now, v }; return v;
}
handle('m365:get', async () => ({ signins: await signinList(), codes: tokens.filter(t => /^url-/.test(t.kind)).slice(0, 20).map(t => ({ title: t.title, via: t.via, t: t.t, lines: t.lines })), log: m365log.slice(0, 40), protect: S().protectM365 !== false, container: M365C }));
handle('m365:clear', () => { m365log.length = 0; for (let i = tokens.length - 1; i >= 0; i--) if ((/^url-/.test(tokens[i].kind) && Date.now() - tokens[i].t > 600000) || (tokens[i].summary && tokens[i].summary.expires < Date.now())) { const id = tokens[i].id; tokens.splice(i, 1); for (const [v, x] of secrets) if (x === id) secrets.delete(v); }   // what is still valid stays guarded
  signCache = null; pushState(); });
handle('pin:toggle', () => { const t = tabs.get(activeId); if (!t || !/^https?:/i.test(t.url || '')) return false; const pins = store.data.pins = store.data.pins || []; const i = pins.findIndex(p => p.url === t.url); if (i >= 0) pins.splice(i, 1); else if (pins.length >= 100) { toUi('toast', 'Speed dial is full (100 pinned sites). Unpin one first.'); return false; } else pins.push({ url: t.url, title: cleanTitle(t.title, t.url) }); store.save(); for (const x of tabs.values()) if (x.special === 'newtab') x.wc.loadURL(startPage(x)); pushState(); return i < 0; });
handle('pin:remove', url => { store.data.pins = (store.data.pins || []).filter(p => p.url !== url); store.save(); for (const x of tabs.values()) if (x.special === 'newtab') x.wc.loadURL(startPage(x)); pushState(); });
const geoBusy = new Set();
handle('inspect:geo', async ip => {
  ip = String(ip || ''); if (!/^[0-9a-fA-F:.]{3,45}$/.test(ip)) return null; if (insp.geo.has(ip)) return insp.geo.get(ip);
  if (geoBusy.has(ip)) return null; geoBusy.add(ip);
  try {
    const r = await (await appSession(tabs.get(activeId))).fetch('https://ipwho.is/' + encodeURIComponent(ip) + '?fields=success,country,region,city,connection', { signal: AbortSignal.timeout(6000) }); const j = await r.json();
    const g = j && j.success ? { place: [j.city, j.region, j.country].filter(Boolean).join(', '), org: (j.connection && (j.connection.org || j.connection.isp)) || '' } : { place: 'Unknown', org: '' };
    insp.geo.set(ip, g); return g;
  } catch (e) { return { place: 'Lookup failed', org: '' }; } finally { geoBusy.delete(ip); }
});
handle('inspect:clear', () => { insp.clear(); pushState(); });
handle('window:fullscreen', () => { toggleFullscreen(); return !!(win && win.isFullScreen()); });
handle('history:get', q => ({ days: hist ? hist.listDays(String(q || '').slice(0, 100), 800) : [], keep: S().keepHistory, keepDays: S().historyDays }));
handle('history:remove', id => { if (hist) hist.removePage(+id); });
handle('history:clearDay', day => { return hist && /^\d{4}-\d{2}-\d{2}$/.test(day) ? hist.clearPagesDay(day) : 0; });
handle('sso:forget', () => { delete S().ssoApps; m365Apps.clear(); if (store.save) store.save(); toUi('toast', 'Forgotten. No app is added to your Microsoft 365 silo now.'); return true; });
handle('pw:forget', () => { delete S().pwSites; if (store.save) store.save(); for (const t of tabs.values()) t.pwNewOk = ''; toUi('toast', 'Forgotten. Silos will ask again the first time you use a password on each site.'); return true; });
handle('history:clearAll', () => { if (hist) hist.clearPages(); });
const HISTORY_RANGES = [10, 30, 60, 90, 60 * 24, 60 * 24 * 3, 60 * 24 * 30];   // minutes: 10, 30, 60, 90 minutes, 24 hours, 3 days, a month
handle('history:clearSince', min => { if (!hist) return 0; if (min === 'all') { const n = hist.pages.length; hist.clearPages(); return n; } return HISTORY_RANGES.includes(min) ? hist.clearPagesSince(min * 60000) : 0; });
handle('report:days', () => ({ days: hist ? hist.reportDays().map(d => Object.assign(d, { rows: d.rows.map(r => Object.assign({ info: siteinfo.describeHost(r, ownerFacts(r.host)), rule: hostRuleOf(r.host) }, r)) })) : [], keep: S().keepHistory }));
handle('report:clear', req => {
  const scope = req && req.scope;
  if (scope === 'tab') { const t = tabs.get(activeId); if (t) t.traffic = new report.Traffic(); }
  else if (scope === 'all') tabs.forEach(t => { t.traffic = new report.Traffic(); });
  else if (scope === 'day' && hist && /^\d{4}-\d{2}-\d{2}$/.test(req.day)) hist.clearReportDay(req.day);
  else if (scope === 'days' && hist) { hist.clearReport(); store.data.siteOwners = {}; store.save(); }   // the looked-up names say where you have been, so they go too
  pushState(); return true;
});
/* Who owns a server: first what its certificate says (it is already here, nothing is looked up), then the public registration record, only when you ask for it. */
const anonOwners = new Map();   // looked up from an Anonymous tab: kept until it closes, never saved
function ownerFacts(host) {
  const c = certs.get(String(host).toLowerCase()), dom = policy.registrable(host);
  return { cert: c && c.org && c.verification === 'net::OK' ? { org: c.org.slice(0, 80), issuer: String(c.issuerOrg || c.issuerCn).slice(0, 80) } : null, reg: (store.data.siteOwners || {})[dom] || anonOwners.get(dom) || null };
}
let ownerBusy = false;
handle('owner:lookup', async hosts => {
  if (ownerBusy || !Array.isArray(hosts)) return { done: 0, failed: 0 }; ownerBusy = true; const anonNow = isAnon(tabs.get(activeId)); let done = 0, failed = 0;
  try {
    const doms = [...new Set(hosts.slice(0, 200).map(h => String(h).toLowerCase()).filter(h => /^(?=.{4,253}$)([a-z0-9_-]+\.)+[a-z0-9-]{2,}$/.test(h) && !policy.isPrivateHost(h) && siteinfo.describeHost({ host: h, party: 'third' }, ownerFacts(h)).canLookup).map(policy.registrable))].slice(0, 25), ses = await appSession(tabs.get(activeId));
    for (let i = 0; i < doms.length; i += 3) await Promise.all(doms.slice(i, i + 3).map(async dom => {
      try {
        const res = await ses.fetch(RDAP_BASE + '/domain/' + encodeURIComponent(dom), { credentials: 'omit', headers: { accept: 'application/rdap+json, application/json' }, signal: AbortSignal.timeout(9000) });
        if (!res.ok && res.status !== 404) throw new Error('HTTP ' + res.status); const rd = res.ok ? emailc.parseRdap(await res.json()) : null;
        if (rd && rd.domain && rd.domain !== dom) throw new Error('answer for another name');
        const o = store.data.siteOwners = store.data.siteOwners || {}; const facts = { owner: String((rd && rd.owner) || '').slice(0, 80), registered: String((rd && rd.registered) || '').slice(0, 40), registrar: String((rd && rd.registrar) || '').slice(0, 80), t: Date.now() };
        if (anonNow) { anonOwners.set(dom, facts); done++; return; } o[dom] = facts;
        const ks = Object.keys(o); if (ks.length > 500) for (const k of ks.sort((a, b) => o[a].t - o[b].t).slice(0, ks.length - 500)) delete o[k]; done++;
      } catch (e) { failed++; }
    }));
    store.save();
  } finally { ownerBusy = false; }
  return { done, failed };
});
function trafficFor(scope) {
  if (scope === 'days') return { title: 'all recorded days', t: hist ? hist.allTraffic() : new report.Traffic() };
  if (scope === 'all') return { title: 'all open tabs', t: report.merge([...tabs.values()].map(t => t.traffic)) };
  const t = tabs.get(activeId); return { title: t ? (t.title || t.url) : 'tab', t: t ? t.traffic : new report.Traffic() };
}
handle('report:get', scope => { const { t } = trafficFor(scope); return { rows: t.rows().slice(0, 200).map(r => Object.assign({ info: siteinfo.describeHost(r, ownerFacts(r.host)), rule: hostRuleOf(r.host) }, r)), totals: t.totals(), browser: report.BROWSER_ITSELF, notCovered: report.NOT_COVERED }; });
handle('report:export', async scope => {
  if (!await askYou({ key: 'export', what: 'Someone is saving your privacy report to a file.' })) throw new Error('Not confirmed. Nothing was exported.');
  const { title, t } = trafficFor(scope); const dir = app.getPath('downloads');
  const out = media.uniquePath(dir, 'silo-privacy-report', '.txt', fs.existsSync); fs.writeFileSync(out, report.toText(title, t), { mode: 0o600 }); listSaved(out); shell.showItemInFolder(out); return path.basename(out);
});
function toolStatus() {
  const d = path.join(app.getPath('userData'), 'tools'); const a = tools.assetFor(process.platform, process.arch) || {};
  return { ytdlp: tools.resolve('yt-dlp', S().ytdlpPath, d), ffmpeg: tools.resolve('ffmpeg', S().ffmpegPath, d), ffmpegInstallable: !!a.ff, installing: !!toolInstall };
}
let toolInstall = null;
handle('tools:status', () => toolStatus());
handle('tools:install', async () => {
  if (toolInstall) return toolStatus();
  if (proxiedFor(tabs.get(activeId))) { toUi('toast', 'Blocked: installing video tools would bypass your VPN/proxy. Turn it off, install, then turn it back on.'); return toolStatus(); }
  const d = path.join(app.getPath('userData'), 'tools'); const rec = { id: ++dlSeq, name: 'Installing video tools…', kind: 'media', state: 'progressing', received: 0, total: 100, path: '', error: '' }; downloads.unshift(rec); toolInstall = rec; pushState();
  try {
    const st = toolStatus(); const a = tools.assetFor(process.platform, process.arch) || {};
    const steps = [!st.ytdlp.ok && 'yt-dlp', !st.ffmpeg.ok && a.ff && 'ffmpeg'].filter(Boolean);
    for (let i = 0; i < steps.length; i++) {
      rec.name = 'Installing ' + steps[i] + ' (' + (i + 1) + ' of ' + steps.length + ')…'; pushState();
      const prog = p => { rec.received = Math.round(((i + p) / steps.length) * 100); pushState(); };
      if (steps[i] === 'yt-dlp') await tools.installYtdlp(d, prog); else await tools.installFfmpeg(d, prog);
    }
    rec.state = 'completed'; rec.received = 100; rec.name = 'Video tools installed'; toUi('toast', 'Video tools are ready.');
  } catch (err) { rec.state = 'failed'; rec.error = String(err.message || err); toUi('toast', 'Could not install video tools: ' + rec.error); }
  toolInstall = null; pushState(); return toolStatus();
});
/* ---- mix a video file and an audio file into one ---- */
const picked = new Map(); // token -> path chosen in the system file dialog (the toolbar page never supplies a path itself)
const VIDEO_EXT = /\.(mp4|m4v|mov|mkv|webm|avi|ts)$/i, AUDIO_EXT = /\.(mp3|m4a|aac|ogg|oga|opus|wav|flac|mp4|webm|mkv)$/i;
function resolveMixSource(ref, kind) {
  if (!ref) throw new Error('Choose a ' + kind + ' file first.');
  let p = ref.token ? picked.get(ref.token) : (downloads.find(d => d.id === ref.id && d.state === 'completed') || {}).path;
  if (!p || !path.isAbsolute(p) || !fs.existsSync(p)) throw new Error('The ' + kind + ' file could not be found. Choose it again.');
  if (!(kind === 'video' ? VIDEO_EXT : AUDIO_EXT).test(p)) throw new Error('That does not look like a ' + kind + ' file.');
  return p;
}
handle('media:pick', async kind => {
  const k = kind === 'audio' ? 'audio' : 'video';
  const r = await dialog.showOpenDialog(win, { title: 'Choose ' + k + ' file', defaultPath: app.getPath('downloads'), properties: ['openFile'], filters: [{ name: k === 'video' ? 'Video' : 'Audio', extensions: (k === 'video' ? VIDEO_EXT : AUDIO_EXT).source.match(/\(([^)]+)\)/)[1].split('|') }] });
  if (r.canceled || !r.filePaths[0]) return null;
  const token = 'p' + (++dlSeq); picked.set(token, r.filePaths[0]); return { token, name: path.basename(r.filePaths[0]) };
});
handle('media:mix', req => {
  const toolDir = path.join(app.getPath('userData'), 'tools'); const ff = tools.resolve('ffmpeg', S().ffmpegPath, toolDir);
  if (!ff.ok) { toUi('toast', 'ffmpeg is not installed yet. Press “Install video tools” in the audio/video panel.'); toUi('open-panel', 'media'); return { ok: false }; }
  const v = resolveMixSource(req && req.video, 'video'), a = resolveMixSource(req && req.audio, 'audio');
  const probe = f => { const r = spawnSync(ff.path, ['-hide_banner', '-i', f], { timeout: 15000, windowsHide: true, shell: false, encoding: 'utf8' }); return media.parseProbe(String(r.stderr || '')); };
  const pv = probe(v), pa = probe(a);
  if (!pv.hasVideo) throw new Error('The video file has no picture in it.');
  if (!pa.hasAudio) throw new Error('The audio file has no sound in it.');
  let mode = req.mode === 'blend' ? 'blend' : 'replace'; let note = '';
  if (mode === 'blend' && !pv.hasAudio) { mode = 'replace'; note = ' (the video had no sound, so the new audio was added)'; }
  const out = media.uniquePath(app.getPath('downloads'), 'mixed-' + media.safeName(path.basename(v, path.extname(v))).slice(0, 40), media.mixExt(v), fs.existsSync);
  const rec = { id: ++dlSeq, name: 'Mixing ' + path.basename(out) + note, kind: 'media', state: 'progressing', received: 0, total: 100, path: out, error: '' }; downloads.unshift(rec); pushState();
  const total = Math.min(pv.seconds || 0, pa.seconds || pv.seconds || 0) || pv.seconds;
  rec.cleanup = () => { if (rec.state !== 'completed') removeAll(out); };
  rec.finish = code => { if (code !== 0) removeAll(out); else rec.name = path.basename(out) + note; };
  runTool(rec, ff.path, media.buildMixArgs(v, a, out, { mode, videoHasAudio: pv.hasAudio, volume: (Number(req.volume) || 100) / 100 }), l => { const t = media.parseClock(l); if (t !== null && total) { rec.received = Math.min(99, Math.round(t / total * 100)); pushState(); } });
  return { ok: true };
});
handle('page:screenshot', () => { if (Date.now() - shotMenuClosedAt > 300) openShotMenu(tabs.get(activeId)); return true; });
handle('media:page', async audioOnly => { const t = act(); if (t && /^https?:/i.test(t.url)) return { ok: !!await startMedia(t.id, { mode: 'page', url: t.url, audioOnly: !!audioOnly }) }; throw new Error('Open a web page first, then try again.'); });
handle('download:cancel', id => { cancelRecord(downloads.find(x => x.id === id)); });

/* ---------- record what a tab shows and plays ----------
   The toolbar window asks for a capture of the tab in front (picture and the tab's own sound), encodes it with MediaRecorder and sends the
   pieces here to be written to a .webm file. Only the toolbar window can start it, only for the active tab, and only once per request:
   web pages have their own sessions, so they can never ask for a screen or tab capture. Nothing is sent over the network. */
const recs = new Map();                  // id -> { rec, fd, bytes }
let pendingCapture = null, recWin = null, pillWin = null, lastArea = null;               // { tabId, at } set by rec:begin, consumed by the capture handler below
function setupCapture() {
  session.defaultSession.setDisplayMediaRequestHandler((request, cb) => {
    const p = pendingCapture; pendingCapture = null;
    const t = p && tabs.get(p.tabId);
    const fromToolbar = !!(win && request.frame && request.frame === win.webContents.mainFrame);
    const fromRecorder = !!(recWin && !recWin.isDestroyed() && request.frame && request.frame === recWin.webContents.mainFrame);
    if (DRM || !p || Date.now() - p.at > 15000) { cb(); return; }
    if (p.mode === 'screen' || p.mode === 'screen-area') {   // a whole screen, with the sound the PC plays (Windows)
      if (!fromRecorder) { cb(); return; }
      desktopCapturer.getSources({ types: ['screen'] }).then(srcs => { const src = srcs.find(x => String(x.display_id) === String(p.displayId)) || srcs[0]; cb(src ? Object.assign({ video: src }, process.platform === 'win32' ? { audio: 'loopback' } : {}) : undefined); }).catch(() => cb());
      return;
    }
    if (!t || !(p.mode === 'tab-area' ? fromRecorder : fromToolbar)) { cb(); return; }
    cb({ video: t.wc.mainFrame, audio: t.wc.mainFrame });
  }, { useSystemPicker: false });
}
function closeRecUi() { for (const w of [recWin, pillWin]) { try { if (w && !w.isDestroyed()) w.destroy(); } catch (e) { /* gone */ } } recWin = pillWin = null; }
function finishRecording(id, ok) {
  const r = recs.get(id); if (!r) return; closeRecUi();
  recs.delete(id); try { fs.closeSync(r.fd); } catch (e) { /* already closed */ }
  const rec = r.rec; rec.kill = null; rec.received = r.bytes; rec.total = r.bytes;
  if (r.bad) rec.state = 'failed'; else if (!ok || r.bytes < 1) { rec.state = 'failed'; rec.error = rec.error || 'Nothing was recorded.'; removeAll(rec.path); } else if (rec.state === 'progressing') { if (rec.format && rec.format !== 'webm') convertRecording(rec); else { rec.state = 'completed'; remuxRecording(rec); } }
  pushState();
}
/* The recording is a .webm; make the format the user chose (MKV, MP4, MOV, MP3 or M4A) from it. If that fails, the .webm is kept and the list says so. */
function convertRecording(rec) {
  const src = rec.path, fmt = rec.format, dest = media.uniquePath(path.dirname(src), path.basename(src, '.webm'), '.' + fmt, fs.existsSync);
  const ff = tools.resolve('ffmpeg', S().ffmpegPath, path.join(app.getPath('userData'), 'tools'));
  const keep = msg => { rec.state = 'failed'; rec.error = msg + ' The recording was kept as ' + path.basename(src) + '.'; rec.path = src; rec.name = path.basename(src); };
  if (!ff.ok) { keep('ffmpeg could not be found.'); return; }
  const secs = Math.max(1, (Date.now() - rec.started) / 1000);
  rec.kind = 'media'; rec.state = 'progressing'; rec.received = 0; rec.total = 100; rec.name = 'Making ' + path.basename(dest); rec.path = dest;
  rec.cleanup = () => { if (rec.state === 'completed') removeAll(src); else removeAll(dest); };   // done: drop the .webm; cancelled: drop the half-made file and keep the .webm
  rec.finish = code => { if (code === 0 && fs.existsSync(dest) && fs.statSync(dest).size > 0) { rec.name = path.basename(dest); } else { removeAll(dest); keep('Could not make a ' + fmt.toUpperCase() + ' file.'); } };
  runTool(rec, ff.path, media.buildRecordArgs(src, dest, fmt, rec.audioOnly), l => { const t = media.parseClock(l); if (t !== null) { rec.received = Math.min(99, Math.round(t / secs * 100)); pushState(); } });
  pushState();
}
/* A browser-recorded .webm has no duration or seek index. If ffmpeg is installed, rewrite the file without re-encoding so players can show the length and seek. */
function remuxRecording(rec) {
  try {
    const ff = tools.resolve('ffmpeg', S().ffmpegPath, path.join(app.getPath('userData'), 'tools')); if (!ff.ok) return;
    const tmp = rec.path + '.fix.webm';
    const child = spawn(ff.path, ['-hide_banner', '-loglevel', 'error', '-nostdin', '-y', '-i', rec.path, '-c', 'copy', tmp], { shell: false, windowsHide: true, stdio: 'ignore' });
    child.on('error', () => removeAll(tmp));
    child.on('close', code => { try { if (code === 0 && fs.existsSync(tmp) && fs.statSync(tmp).size > 0) { fs.renameSync(tmp, rec.path); rec.total = fs.statSync(rec.path).size; pushState(); } else removeAll(tmp); } catch (e) { removeAll(tmp); } });
  } catch (e) { /* the unfixed file is still fine to play */ }
}
/* ---- record an area of the tab, an area of the screen, or a whole screen ---- */
const RECW_PREFS = file => ({ preload: path.join(__dirname, 'ui', file), sandbox: true, contextIsolation: true, nodeIntegration: false, backgroundThrottling: false });
function chooseArea(bounds) {
  return new Promise(resolve => {
    let w, fin = false; const done = v => { if (fin) return; fin = true; ipcMain.removeListener('recarea:done', on); try { if (w && !w.isDestroyed()) w.destroy(); } catch (e) { /* gone */ } resolve(v); };
    const on = (e, r) => { if (!w || w.isDestroyed() || e.sender !== w.webContents) return; const ok = r && [r.x, r.y, r.w, r.h].every(Number.isFinite) && r.w >= 64 && r.h >= 64 && r.x >= 0 && r.y >= 0 && r.x + r.w <= (r.vw || bounds.width) + 1 && r.y + r.h <= (r.vh || bounds.height) + 1;
      if (!ok) { done(null); return; }
      /* the box was drawn in the overlay's own pixels; turn it into a box in the area that is recorded (the overlay may be a little larger, smaller or shifted) */
      const wb = w.getBounds(), sx = r.vw ? wb.width / r.vw : 1, sy = r.vh ? wb.height / r.vh : 1, ox = TEST ? 0 : wb.x - bounds.x, oy = TEST ? 0 : wb.y - bounds.y;
      const x = Math.max(0, Math.round(r.x * sx + ox)), y = Math.max(0, Math.round(r.y * sy + oy));
      done({ x, y, w: Math.min(bounds.width - x, Math.round(r.w * sx)), h: Math.min(bounds.height - y, Math.round(r.h * sy)) }); };
    ipcMain.on('recarea:done', on);
    w = new BrowserWindow({ x: bounds.x, y: bounds.y, width: bounds.width, height: bounds.height, frame: false, transparent: true, resizable: false, movable: false, minimizable: false, maximizable: false, skipTaskbar: true, hasShadow: false, show: false, alwaysOnTop: true, webPreferences: RECW_PREFS('recarea-preload.js') });
    w.setAlwaysOnTop(true, 'screen-saver'); w.webContents.on('will-navigate', e => e.preventDefault()); w.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
    w.once('ready-to-show', () => { if (!w.isDestroyed()) { w.show(); w.setBounds(bounds); w.focus(); } }); w.on('closed', () => done(null)); w.on('blur', () => { /* stays until Esc or a choice */ });
    w.loadFile(path.join(__dirname, 'ui', 'recarea.html'));
    if (TEST && process.env.SILO_REC_AREA) setTimeout(() => done(JSON.parse(process.env.SILO_REC_AREA)), 1500);   // test only: pretend the user dragged this box
  });
}
handle('rec:area', async mode => {
  if (DRM) throw new Error(NO_SAVE);
  if (mode !== 'screen-area' && mode !== 'tab-area') return null;
  const disp = screen.getDisplayMatching(win.getBounds());
  if (mode === 'tab-area') {   // a box on the page in front: only that part is kept, with the tab's own sound
    const t = act(); if (!t || t.special || !/^https?:/i.test(t.url || '')) throw new Error('Open the page you want to record and keep it in front.');
    const vb = t.view.getBounds(), cb = win.getContentBounds(); const rect = await chooseArea({ x: cb.x + vb.x, y: cb.y + vb.y, width: vb.width, height: vb.height }); if (!rect) return null;
    lastArea = { mode, rect, srcW: vb.width, srcH: vb.height, tabId: t.id, at: Date.now() }; return { ok: true };
  }
  const rect = await chooseArea(disp.bounds); if (!rect) return null;
  lastArea = { mode, rect, srcW: disp.bounds.width, srcH: disp.bounds.height, displayId: disp.id, at: Date.now() }; return { ok: true };
});
function openRecorder(rec, cfg, disp) {
  recWin = new BrowserWindow({ x: -12000, y: -12000, width: 160, height: 120, show: false, focusable: false, skipTaskbar: true, frame: false, webPreferences: RECW_PREFS('recorder-preload.js') });   // kept off-screen but "shown", because a hidden page stops producing video frames
  recWin.webContents.on('will-navigate', e => e.preventDefault()); recWin.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
  recWin.webContents.once('did-finish-load', () => { if (recWin && !recWin.isDestroyed()) { recWin.showInactive(); recWin.webContents.send('recw:go', cfg); } });
  recWin.loadFile(path.join(__dirname, 'ui', 'recorder.html'));
  pillWin = new BrowserWindow({ width: 236, height: 40, x: Math.round(disp.workArea.x + (disp.workArea.width - 236) / 2), y: disp.workArea.y + 8, frame: false, resizable: false, movable: true, minimizable: false, maximizable: false, skipTaskbar: true, alwaysOnTop: true, hasShadow: false, transparent: true, show: false, webPreferences: RECW_PREFS('recpill-preload.js') });
  pillWin.setAlwaysOnTop(true, 'screen-saver'); try { pillWin.setContentProtection(true); } catch (e) { /* the stop button then appears in the recording */ }   // keeps the Stop button out of the recording
  pillWin.webContents.on('will-navigate', e => e.preventDefault()); pillWin.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
  pillWin.once('ready-to-show', () => { if (pillWin && !pillWin.isDestroyed() && !(TEST && process.env.MTL_SHOW !== '1')) pillWin.showInactive(); });
  pillWin.loadFile(path.join(__dirname, 'ui', 'recpill.html'));
}
const recSender = e => !!recWin && !recWin.isDestroyed() && e.sender === recWin.webContents;
ipcMain.handle('recw:chunk', (e, id, buf) => { if (!recSender(e)) throw new Error('forbidden'); return recChunk(id, buf); });
ipcMain.handle('recw:end', (e, id, ok, msg) => { if (!recSender(e)) throw new Error('forbidden'); const r = recs.get(id); if (r && msg && !ok) r.rec.error = String(msg).slice(0, 200); return finishRecording(id, ok !== false); });
ipcMain.on('recpill:stop', e => { if (pillWin && !pillWin.isDestroyed() && e.sender === pillWin.webContents) { for (const [id, r] of recs) if (r.rec.external) { r.rec.kill && r.rec.kill(); } } });
/* Recordings ask where to save: a standard Save As window with a ready name. Returns { dir, base } or null when cancelled. */
async function askRecPath(base, format) {
  if (TEST && !process.env.SILO_REC_SAVEAS) return { dir: app.getPath('downloads'), base };
  const r = TEST && process.env.SILO_REC_SAVEAS !== 'ask' ? { filePath: process.env.SILO_REC_SAVEAS } : await saveDialog(win, { title: 'Save the recording as', defaultPath: base + '.' + format, filters: [{ name: String(format).toUpperCase(), extensions: [format] }] });
  if (r.canceled || !r.filePath) return null; if (recs.size) throw new Error('A recording is already running. Stop it first.');
  const p = path.parse(r.filePath); return { dir: p.dir, base: media.safeName(p.name) || base };
}
handle('rec:begin', async (tabId, audioOnly, format, mode) => {
  if (DRM) throw new Error(NO_SAVE);
  mode = ['tab-area', 'screen', 'screen-area'].includes(mode) && !audioOnly ? mode : 'tab';
  if (mode !== 'tab') return beginExternal(tabId, format, mode);
  const t = tabs.get(tabId);
  if (!t || t.id !== activeId || t.special) throw new Error('Open the page you want to record and keep it in front.');
  if ([...recs.values()].length) throw new Error('A recording is already running. Stop it first.');
  format = media.recFormat(audioOnly ? 'audio' : 'video', format);
  if (format !== 'webm' && !tools.resolve('ffmpeg', S().ffmpegPath, path.join(app.getPath('userData'), 'tools')).ok) { toUi('open-panel', 'media'); throw new Error('Saving as ' + format.toUpperCase() + ' needs ffmpeg. Press \u201cInstall video tools\u201d in this panel (or pick WebM), then record again.'); }
  const stamp = new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-');
  const where = await askRecPath((audioOnly ? 'sound-' : 'video-') + media.safeName(policy.hostOf(t.url) || 'page') + '-' + stamp, format); if (!where) return { ok: false, cancelled: true };
  if (!tabs.has(tabId) || activeId !== tabId) throw new Error('Keep the page you want to record in front.');
  const out = media.uniquePath(where.dir, where.base, '.webm', fs.existsSync);
  const fd = fs.openSync(out, 'w');
  const rec = { id: ++dlSeq, name: path.basename(out), kind: 'record', state: 'progressing', received: 0, total: 0, path: out, error: '', started: Date.now(), format, audioOnly: !!audioOnly };
  rec.kill = () => toUi('rec:stop', rec.id);      // ask the toolbar to stop its recorder cleanly so the file is finished
  rec.cleanup = () => removeAll(out);
  downloads.unshift(rec); recs.set(rec.id, { rec, fd, bytes: 0 });
  pendingCapture = { tabId, at: Date.now() };
  pushState(); return { id: rec.id };
});
function recChunk(id, buf) {
  const r = recs.get(id); if (!r) return false;
  const b = Buffer.from(buf); if (b.length > 64 * 1024 * 1024) throw new Error('chunk too large');
  if (r.bad) return false;
  try { fs.writeSync(r.fd, b); } catch (e) {   // disk full or drive unplugged: stop and say so, instead of recording into nothing
    r.bad = true; r.rec.error = 'The recording stopped early. ' + whyNot(e); saveFailed(r.rec.path, e, 'The recording was stopped. What was saved before that is kept, if the drive is still there.');
    try { r.rec.kill && r.rec.kill(); } catch (x) { /* already stopping */ } return false;
  }
  r.bytes += b.length; r.rec.received = r.bytes; pushState(); return true;
}
handle('rec:chunk', (id, buf) => recChunk(id, buf));
async function beginExternal(tabId, format, mode) {
  if ([...recs.values()].length) throw new Error('A recording is already running. Stop it first.');
  format = media.recFormat('video', format);
  if (format !== 'webm' && !tools.resolve('ffmpeg', S().ffmpegPath, path.join(app.getPath('userData'), 'tools')).ok) { toUi('open-panel', 'media'); throw new Error('Saving as ' + format.toUpperCase() + ' needs ffmpeg. Press \u201cInstall video tools\u201d in this panel (or pick WebM), then record again.'); }
  const disp = screen.getDisplayMatching(win.getBounds()); let area = null;
  if (mode === 'tab-area' || mode === 'screen-area') { area = lastArea; lastArea = null; if (!area || area.mode !== mode || Date.now() - area.at > 300000) throw new Error('Choose the area first.'); }
  if (mode === 'tab-area') { const t = tabs.get(tabId); if (!t || t.id !== activeId || t.id !== area.tabId || t.special) throw new Error('Keep the page you chose in front.'); }
  else {
    const r = TEST && process.env.SILO_REC_OK ? 1 : dialog.showMessageBoxSync(win, { type: 'warning', buttons: ['Cancel', 'Start recording'], defaultId: 0, cancelId: 0, title: APP_NAME, message: mode === 'screen' ? 'Record the whole screen?' : 'Record this area of the screen?', detail: (mode === 'screen' ? 'Everything on this screen goes into the video: every program, notifications and anything private that appears.' : 'Whatever appears inside the chosen box goes into the video, from any program, including notifications and anything private that moves into it.') + (process.platform === 'win32' ? ' The sound your PC plays is recorded too (your microphone is not).' : ' The sound your PC plays cannot be recorded on this system, only the picture.') + ' The file is saved on this computer only. A small Stop button stays at the top of the screen and is not part of the video.' });
    if (r !== 1) return { ok: false, cancelled: true };
  }
  const stamp = new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-');
  const where = await askRecPath((mode === 'screen' ? 'screen-' : mode === 'screen-area' ? 'screen-area-' : 'area-') + stamp, format); if (!where) return { ok: false, cancelled: true };
  if (mode === 'tab-area' && (!tabs.has(tabId) || activeId !== tabId)) throw new Error('Keep the page you want to record in front.');
  const out = media.uniquePath(where.dir, where.base, '.webm', fs.existsSync);
  const fd = fs.openSync(out, 'w');
  const rec = { id: ++dlSeq, name: path.basename(out), kind: 'record', state: 'progressing', received: 0, total: 0, path: out, error: '', started: Date.now(), format, audioOnly: false, external: true };
  rec.kill = () => { if (recWin && !recWin.isDestroyed()) recWin.webContents.send('recw:stop'); else finishRecording(rec.id, true); };
  rec.cleanup = () => removeAll(out);
  downloads.unshift(rec); recs.set(rec.id, { rec, fd, bytes: 0 });
  pendingCapture = { mode, tabId: mode === 'tab-area' ? tabId : 0, displayId: mode === 'tab-area' ? 0 : (mode === 'screen-area' ? area.displayId : disp.id), at: Date.now() };
  openRecorder(rec, { forceScale: !!(TEST && process.env.SILO_REC_FORCESCALE), id: rec.id, crop: area ? area.rect : null, srcW: area ? area.srcW : 0, srcH: area ? area.srcH : 0 }, disp);
  pushState(); return { id: rec.id, external: true };
}
handle('rec:end', (id, ok) => finishRecording(id, ok !== false));
handle('rec:stop', id => { const r = recs.get(id); if (r) { if (r.rec.external) r.rec.kill(); else toUi('rec:stop', id); } });
handle('download:show', id => {
  const d = downloads.find(x => x.id === id);
  if (d && d.path && fs.existsSync(d.path)) { shell.showItemInFolder(d.path); return 'file'; }
  shell.openPath(app.getPath('downloads')); return 'folder';
});
handle('download:clear', () => { downloads.splice(0, downloads.length); pushState(); });

/* ---------- window and menu ---------- */
function buildMenu() {
  const ctrl = process.platform === 'darwin' ? 'Cmd' : 'Ctrl';
  const go = fn => () => { const t = act(); if (t) fn(t); };
  const tpl = [
    ...(process.platform === 'darwin' ? [{ role: 'appMenu' }] : []),
    /* Kept short on purpose: a menu taller than the space below its button is pushed up by Windows and covers the menu row. */
    { label: 'Tab', submenu: [
      { label: 'New isolated tab', accelerator: ctrl + '+T', click: () => createTab({}) },
      { label: 'New Anonymous tab (no history, no cookies)', accelerator: ctrl + '+Shift+N', click: () => createTab({ container: ANON }) },
      { label: 'New window (separate, nothing shared)', accelerator: ctrl + '+N', click: () => openNewWindow('') },
      { label: 'Close tab', accelerator: ctrl + '+W', click: () => closeTab(activeId) },
      { type: 'separator' },
      { label: 'Reload', accelerator: ctrl + '+R', click: go(t => t.wc.reload()) },
      ...stopItems(activeId),
      { label: 'Bookmark this page', accelerator: ctrl + '+D', click: () => { ipcMain.emit('x'); const t = act(); if (t && t.url) { const i = store.data.bookmarks.findIndex(b => b.url === t.url); if (i >= 0) store.data.bookmarks.splice(i, 1); else store.data.bookmarks.push({ title: (t.title || t.url).slice(0, 80), url: t.url, added: bmStamp() }); store.save(); pushState(); } } },
      { label: 'Downloads', accelerator: ctrl + '+J', click: () => toUi('open-panel', 'downloads') },
      { label: 'History', accelerator: ctrl + '+H', click: () => toUi('open-panel', 'history') },
      { type: 'separator' },
      { label: 'Go to', submenu: [
        { label: 'Back', accelerator: 'Alt+Left', click: go(t => t.wc.navigationHistory.canGoBack() && t.wc.navigationHistory.goBack()) },
        { label: 'Forward', accelerator: 'Alt+Right', click: go(t => t.wc.navigationHistory.canGoForward() && t.wc.navigationHistory.goForward()) },
        { label: 'Next tab', accelerator: 'Ctrl+Tab', click: () => { const ids = [...tabs.keys()]; activate(ids[(ids.indexOf(activeId) + 1) % ids.length]); } },
        { label: 'Previous tab', accelerator: 'Ctrl+Shift+Tab', click: () => { const ids = [...tabs.keys()]; activate(ids[(ids.indexOf(activeId) - 1 + ids.length) % ids.length]); } },
        { label: 'Focus address bar', accelerator: ctrl + '+L', click: () => toUi('focus-address') }] },
      { label: 'Tab groups', submenu: [
        { label: 'Save open tabs as a group\u2026', accelerator: ctrl + '+Shift+G', click: () => toUi('open-panel', 'groups') },
        { label: 'Saved tab groups\u2026', click: () => toUi('open-panel', 'groups') }] },
      { label: 'Page, PDF and screenshots', submenu: [
        { label: 'Screenshot', submenu: screenshotMenuTemplate(() => act()) },
        { label: 'Print\u2026', accelerator: ctrl + '+P', click: () => printPage(act()) },
        { label: 'Save page as PDF\u2026', accelerator: ctrl + '+Shift+P', click: () => savePagePdf(act()) },
        { label: 'Scan this page for QR codes', accelerator: ctrl + '+Shift+Q', click: () => { const t = act(); if (t) scanVisible(t); } },
        { label: 'Open PDF file\u2026', accelerator: ctrl + '+O', click: () => openPdfFile() },
        { label: 'PDF tools: pages, Word, OCR\u2026', click: () => openPdfTools('pages', act()) }] },
      { label: 'Safety and sign-ins', submenu: [
        { label: 'Check this page\u2019s safety', accelerator: ctrl + '+Shift+Y', click: () => toUi('open-panel', 'threat') },
        { label: 'Check this PC\u2026', click: () => { toUi('pc-new', { open: true }); toUi('open-panel', 'threat'); pcCheck(false); } },
        { label: 'Trusted sites and links\u2026', click: () => { toUi('pc-new', { trusted: true }); toUi('open-panel', 'threat'); } },
        { label: 'Sign-ins and tokens\u2026', click: () => toUi('open-panel', 'm365') },
        { label: 'What am I sending? (inspector)', accelerator: ctrl + '+Shift+E', click: () => toUi('open-panel', 'inspect') }] },
      { type: 'separator' },
      { role: 'quit' }] },
    { role: 'editMenu' },
    { label: 'View', submenu: [{ label: 'Theme', submenu: [{ label: 'Theme panel\u2026', click: () => toUi('open-panel', 'theme') }, { type: 'separator' }, { label: 'Match my PC', click: () => setTheme({ mode: 'system' }) }, { label: 'Light', click: () => setTheme({ mode: 'light' }) }, { label: 'Dark', click: () => setTheme({ mode: 'dark' }) }, { type: 'separator' }, ...THEME_ACCENTS.map(([id, label]) => ({ label, click: () => setTheme({ accent: id }) }))] }, { type: 'separator' }, { label: 'Live connections\u2026', click: () => toUi('open-panel', 'live') }, { label: 'Performance monitor\u2026', click: () => toUi('open-panel', 'perf') }, { label: 'Developer tools for this tab', accelerator: 'F12', click: go(t => t.wc.toggleDevTools()) }, { label: 'Full screen', accelerator: process.platform === 'darwin' ? 'Ctrl+Cmd+F' : 'F11', click: () => toggleFullscreen() }, { label: 'Zoom in', accelerator: ctrl + '+=', click: go(t => t.wc.setZoomLevel(t.wc.getZoomLevel() + .5)) }, { label: 'Zoom out', accelerator: ctrl + '+-', click: go(t => t.wc.setZoomLevel(t.wc.getZoomLevel() - .5)) }, { label: 'Reset zoom', accelerator: ctrl + '+0', click: go(t => t.wc.setZoomLevel(0)) }] },
    { label: 'About', submenu: [
      { label: (DRM ? 'Silos with DRM Enabled ' : 'Silos by nesiam.com ') + app.getVersion(), enabled: false },
      { label: 'Electron ' + process.versions.electron + ' · Chromium ' + process.versions.chrome, enabled: false },
      { type: 'separator' },
      { label: 'Check for updates…', click: () => toUi('check-updates') },
      { label: 'Verify a downloaded file…', click: () => toUi('verify-file') },
      { label: 'Privacy policy', click: () => createTab({ url: 'https://nesiam.com/privacy.html', container: 'iso' }) },
      { label: 'Terms and Conditions', click: () => createTab({ url: 'https://nesiam.com/terms.html', container: 'iso' }) },
      { label: 'EULA', click: () => createTab({ url: 'https://nesiam.com/eula.html', container: 'iso' }) },
      { label: 'Website: nesiam.com', click: () => shell.openExternal('https://nesiam.com') }] }
  ];
  Menu.setApplicationMenu(Menu.buildFromTemplate(tpl));
  if (win && process.platform === 'win32') win.setMenuBarVisibility(false);
}

/* Right-click menu for the toolbar: cut / copy / paste in text boxes, plus "Paste and go" in the address bar. */
function toolbarMenuTemplate(params, inAddress) {
  const items = [];
  if (params.isEditable) {
    items.push({ role: 'undo' }, { role: 'redo' }, { type: 'separator' }, { role: 'cut' }, { role: 'copy' }, { role: 'paste' });
    if (inAddress) items.push(
      { label: 'Paste and go', click: async () => { const text = await Promise.resolve(clipboard.readText()); const t = act(); if (t && String(text).trim()) { try { await win.webContents.executeJavaScript('document.querySelector("#addr").blur()'); } catch (e) { /* the page still opens */ } openUrl(t, String(text)); pushState(); } } });   /* leave the box first: it only shows the tab's address while you are not in it */
    items.push({ role: 'selectAll' });
  } else if (params.selectionText) items.push({ role: 'copy' });
  return items;
}
function createWindow() {
  win = new BrowserWindow({ width: 1280, height: 820, minWidth: 720, minHeight: 480, title: APP_NAME, backgroundColor: '#f2f5f8', ...(process.platform === 'win32' ? { titleBarStyle: 'hidden', titleBarOverlay: { color: '#0d6a8c', symbolColor: '#ffffff', height: 28 } } : {}), show: !TEST || process.env.MTL_SHOW === '1', webPreferences: { preload: path.join(__dirname, 'preload-ui.js'), sandbox: true, contextIsolation: true, nodeIntegration: false } });
  win.setTitle(APP_NAME); win.on('page-title-updated', e => e.preventDefault());
  // Hover over the taskbar icon / thumbnail: remind how to check a link or image (Windows).
  if (process.platform === 'win32') { try { win.setThumbnailToolTip(APP_NAME + ' - press and hold the left mouse button on a link or image to check it for danger'); } catch (e) { /* ignore */ } }
  win.loadFile(path.join(__dirname, 'ui', 'index.html')).catch(err => { startupLog('ui load failed: ' + err); dialog.showErrorBox('Silos by nesiam.com could not load its window', String(err)); });
  win.webContents.on('render-process-gone', (e, d) => startupLog('ui process gone: ' + d.reason));
  win.once('ready-to-show', () => { if (win && !win.isVisible()) win.show(); });
  win.webContents.on('will-navigate', e => e.preventDefault());
  win.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
  win.webContents.on('context-menu', async (e, params) => { let inAddress = false; if (params.isEditable) { try { inAddress = await win.webContents.executeJavaScript('!!document.activeElement && document.activeElement.id === "addr"'); } catch (x) { /* plain menu */ } } const tpl = toolbarMenuTemplate(params, inAddress); if (tpl.length) Menu.buildFromTemplate(tpl).popup({ window: win }); });
  win.on('resize', () => { if (fsEnding()) layoutSoon(); else layout(); });
  win.on('enter-full-screen', () => { layout(); pushState(); }); win.on('leave-full-screen', () => { if (htmlFs) layoutSoon(); else layout(); pushState(); });
  win.on('closed', () => { win = null; });
  win.webContents.once('did-finish-load', () => { createTab(WINDOW_URL ? { url: WINDOW_URL, container: 'iso' } : OPEN_URL ? { url: OPEN_URL } : {}); });
  if (WINDOW_MODE) { win.setTitle(APP_NAME + ' \u2013 separate window'); win.on('page-title-updated', ev => ev.preventDefault()); }
}

/* QUIC (HTTP/3) is on unless you turned it off in the VPN panel. Switches must be set before the browser starts, so the saved choice is read from the state file here (a restart applies a change). Only an explicit choice counts: 0.1.71 saved "off" as a default, which is not a choice. */
let quicOn = true; try { const st = JSON.parse(fs.readFileSync(path.join(app.getPath('userData'), 'silo-browser-state.json'), 'utf8')).settings || {}; quicOn = st.quicChosen ? st.quic !== false : true; } catch (e) { /* first start or unreadable: on */ }
for (const sw of ['disable-background-networking', ...(DRM ? [] : ['disable-component-update']), 'disable-sync', 'disable-domain-reliability', 'no-pings', 'disable-client-side-phishing-detection', ...(quicOn ? [] : ['disable-quic']), 'disable-default-apps', 'no-default-browser-check', 'no-first-run']) app.commandLine.appendSwitch(sw);
app.commandLine.appendSwitch('disable-features', 'OptimizationHints,MediaRouter,Translate,InterestFeedContentSuggestions,CalculateNativeWinOcclusion');
/* DRM edition: let castLabs' component updater install the Widevine module before the first window (waits at most 90 s, so an offline start still opens). */
const widevineGate = () => !DRM ? null : Promise.race([require('electron').components.whenReady(), new Promise(r => setTimeout(r, 90000))]).catch(e => startupLog('widevine component: ' + (e && e.message || e)));
app.whenReady().then(widevineGate).then(() => {
  app.userAgentFallback = cleanUA(app.userAgentFallback);   // requests Silos makes on its own must not name it either
  sweepShotTmp(); sweepWindowDirs();
  try { session.defaultSession.protocol.handle('silo-app', serveApp); } catch (e) { /* already registered */ }
  if (!gotLock) return;
  startupLog('started ' + app.getVersion() + ' on ' + process.platform + ' ' + process.arch);
  store = new Store(app.getPath('userData'));
  if (['lastImageDir', 'lastShotDir', 'lastMediaDir'].filter(k => k in store.data && delete store.data[k]).length) store.save();   // older versions wrote the last save folder to disk
  store.noteVersion(app.getVersion());
  if (!store.data.settings.quicChosen) store.data.settings.quic = true;   // never chosen: follow the default (see quicOn above)
  /* Containers are always available (the old "strict mode" switch is gone). Tabs are Isolated unless you pick a container; Microsoft 365 and Google sign-ins get theirs automatically. */
  if ('strictIsolation' in store.data.settings) { delete store.data.settings.strictIsolation; store.save(); }
  applyTheme(); setupCapture();
  hist = new History(app.getPath('userData')); hist.prune(S().historyDays);
  startAudit();
  feeds = new Feeds(app.getPath('userData')); setTimeout(() => feeds.loadMine(), 1500);
  /* Threat lists are refreshed while Silos runs too, not only when it starts: fake sites are often only hours old. */
  const freshFeeds = () => { if (S().threatFeeds && (feeds.missing() || Date.now() - (feeds.d.updated || 0) > 2 * 3600e3)) updateFeeds().catch(() => {}); else if (S().threatFeeds) syncMine(false).catch(() => {}); };
  if (!TEST) { setTimeout(freshFeeds, 4000); setInterval(freshFeeds, 15 * 60e3); }
  applyDns(); createWindow(); buildMenu();
  // Once per start, a few seconds after the window opens: look for a newer release of this edition (setting: Settings > Updates).
  if (S().updateNotify !== false && (!TEST || process.env.SILO_UPDATE_API)) setTimeout(async () => { checkParts().then(p => { if (!updNotice && (p.ytdlp || p.engine)) toUi('toast', p.ytdlp ? 'A yt-dlp update is available. Open Settings > Updates.' : 'A newer browser engine is out. It arrives with the next Silos release; see Settings > Updates.'); }).catch(() => {}); try { const r = await doUpdateCheck(); if (r && r.newer) { pushState(); toUi('toast', 'Silos ' + r.latest + ' is available. Open Settings > Updates to get it.'); } } catch (e) { /* stay quiet */ } }, 6000);
  if (S().pcCheckStart !== false && process.platform === 'win32' && (!TEST || process.env.SILO_PC_START)) setTimeout(() => pcCheck(true), TEST ? 2000 : 20000);   // after the window and the first tabs have had their turn
  if (DRM) startupLog('widevine: ' + JSON.stringify(widevineInfo()));
  if (DRM && !TEST && !store.data.drmNoticeShown) { store.data.drmNoticeShown = true; store.save(); setTimeout(() => { if (win) dialog.showMessageBox(win, { type: 'info', title: APP_NAME, message: 'About protected video (DRM)', detail: 'This edition can install Google\u2019s Widevine module, a closed-source component that lets sites play protected video such as Netflix. It is downloaded from Google\u2019s servers, and it gives a site a per-site device identifier.\n\nProtected video is off for every site until you allow it: open the shield button, then turn on \u201cAllow protected video\u201d for that site. The standard Silos Browser does not include this.', buttons: ['OK'] }); }, 1500); }
  if (TEST) global.__silo = { syncMine, liveGet, liveLog, probeSite, probeView, followChain, checkTab, scanLinks, linkVerdicts, linkVerdictFor, openLinkPopup, lnkData, tabs, setAllMuted, perfBundle, perfS, cleanUA, makeShortcut, shortcutUrl, cloneTab, bmColumns, bmPopData, bmStamp, startMedia, tabs, downloads, openNewWindow, mailReport, scanResults, openPdfTools, pdfBytesOf, fetchPdfSafe, isPdfUrl, updPdf, openPdfFile, printPage, savePagePdf, clipboard, screenshotPage, screenshotMenuTemplate, shotConvert, fsxSet, fsxBounds: () => (fsxView ? fsxView.getBounds() : null), setShotPagePx: v => { shotData = Object.assign(shotData || {}, { pagePx: v }); }, scanAsync, freezeSweep, newTabPage, saveImageAs, askMediaPath, askShotPath, placeMedia, saveDialog, askRecPath, recChunk, finishRecording, recs, lastDir: () => lastDir, armAnon, stopOthers, busyTabs, moveTabTo, containerMenuTemplate, speedDialTiles, recordCert, riskCheck, checkTab, hostRuleOf, newTabMenuTemplate, tabMenuTemplate, m365t: { m365Protect, m365Cookies, m365Headers, m365Request, tokens, secrets, m365log, guardLog, vault }, imageReport, feeds: () => feeds, phish, insp, toolbarMenuTemplate, tabs, byWc, createTab, closeTab, activate, openUrl, store, policy, stateForUi, downloads, startMedia, get win() { return win; } };
  app.on('activate', () => { if (!BrowserWindow.getAllWindows().length) createWindow(); });
});
app.on('second-instance', (e, argv) => { if (win) { if (win.isMinimized()) win.restore(); win.focus(); const u = shortcutUrl(argv); if (u && shortcutAllowed()) createTab({ url: u }); } });
app.on('before-quit', () => { if (hist) hist.flush(); });
app.on('will-quit', () => note('Silos closed', '', 'ok'));
app.on('window-all-closed', () => { app.quit(); });
/* Containers keep their storage between runs; isolated tabs never do. */
app.on('web-contents-created', (e, wc) => { wc.on('will-attach-webview', ev => ev.preventDefault()); });
