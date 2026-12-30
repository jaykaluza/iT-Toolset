'use strict';
/* Toolbar UI. It only talks to the main process through the narrow `silo` bridge, and draws everything with textContent. */
const $ = s => document.querySelector(s);
function h(tag, props, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === false || v == null) continue;
    if (k === 'class') e.className = v; else if (k === 'text') e.textContent = v; else if (k === 'style') e.style.cssText = v;
    else if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
    else if (k === 'checked' || k === 'disabled' || k === 'selected') { if (v) e[k] = true; }
    else e.setAttribute(k, v === true ? '' : v);
  }
  for (const c of kids.flat(Infinity)) { if (c == null || c === false) continue; e.append(c.nodeType ? c : document.createTextNode(String(c))); }
  return e;
}
let S = null, panel = null; const dlSeenBusy = new Set();
const upd = { current: '', latest: '', newer: false, canDownload: false, busy: false, msg: '' };
function checkUpdates() { upd.busy = true; upd.msg = ''; drawPanel(); call('update:check').then(r => { upd.busy = false; Object.assign(upd, { newer: false, canDownload: false }, r); upd.msg = r.error ? r.error : r.note ? r.note : r.newer ? 'Version ' + r.latest + ' is available.' + (r.canDownload ? ' The download is checked against the release checksum before you run it.' : '') : 'You have the latest version (' + r.current + ').'; drawPanel(); }); }
const SVGA = '<svg width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round">';
const RELOAD_ICON = SVGA + '<path d="M13.2 8a5.2 5.2 0 1 1-1.6-3.8"/><path d="M13.4 2.2v3.2H10.2"/></svg>', RELOAD_STOP = SVGA + '<path d="M4 4l8 8M12 4l-8 8"/></svg>';
let auditView = null, auditMsg = '';
function auditSection(s) {
  return h('div', { class: 'sec' }, h('h3', { text: 'Activity log' }),
    sw('Keep an activity log', 'Records who did what and when, with the result: your actions, your answers to Silos\u2019s questions and what it stopped. Kept only on this computer; addresses are cut to the site name; no passwords or keys.', s.auditLog !== false, v => call('settings:set', { auditLog: v })),
    h('div', { class: 'row' },
      h('button', { class: 'btn sm', text: auditView ? 'Hide' : 'Show', onclick: () => { if (auditView) { auditView = null; drawPanel(); } else call('audit:get').then(r => { if (r) { auditView = r.entries; drawPanel(); } }); } }),
      h('button', { class: 'btn sm', text: 'Check the log', onclick: () => call('audit:verify').then(r => { if (r) { auditMsg = r.ok ? 'Check passed: ' + r.entries + ' entries, none changed or missing.' : 'CHECK FAILED: ' + r.problem + '.'; drawPanel(); } }) }),
      h('button', { class: 'btn sm', text: 'Export a copy\u2026', onclick: () => call('audit:export').then(r => { if (r) { auditMsg = r.msg; drawPanel(); } }) })),
    auditMsg ? h('div', { class: 'hint', text: auditMsg }) : null,
    auditView ? auditView.map(e => h('div', { class: 'hint', style: 'user-select:text;word-break:break-word', text: new Date(e.time).toLocaleString() + ' \u00b7 ' + e.user + ' on ' + e.computer + ' \u00b7 ' + e.action + (e.target ? ' \u00b7 ' + e.target : '') + ' \u2192 ' + e.result })) : null);
}
function verifyFile() { call('sha:verify').then(r => { if (r && r.msg) { upd.verify = r; drawPanel(); } }); }
function downloadUpdate() { upd.msg = 'Downloading…'; upd.canDownload = false; drawPanel(); call('update:download').then(r => { upd.msg = r.msg; if (r.ok && r.file) upd.file = r.file; drawPanel(); }); }
const call = (ch, ...a) => window.silo.invoke(ch, ...a).catch(err => { const m = String(err.message || err).replace(/^Error invoking remote method '[^']+': Error: /, ''); toast(m); if (m.startsWith('Not confirmed')) drawPanel(); });
let toastT; function toast(m) { const t = $('#toast'); t.textContent = m; t.hidden = false; clearTimeout(toastT); toastT = setTimeout(() => t.hidden = true, 4000); }
const active = () => S && S.tabs.find(t => t.id === S.activeId);
const fmt = n => n > 1e9 ? (n / 1e9).toFixed(1) + ' GB' : n > 1e6 ? (n / 1e6).toFixed(1) + ' MB' : n > 1e3 ? (n / 1e3).toFixed(0) + ' KB' : n + ' B';

/* ---------- main render ---------- */
/* Theme: accent colors with a shade for light and one for dark (every pair checked for WCAG contrast). Light/dark itself is switched by the main process (nativeTheme).
   The colors and names are original: inspired by the translucent, candy-colored look of late-1990s consumer electronics, but not copies of any company's palette or product names. */
const THEME_ACCENTS = [
  { id: 'lagoon', label: 'Lagoon', light: ['#00798f', '#ffffff'], dark: ['#4fc3d9', '#04232b'] },
  { id: 'cobalt', label: 'Cobalt', light: ['#2f5fc4', '#ffffff'], dark: ['#7da6ff', '#0a1f4d'] },
  { id: 'orchid', label: 'Orchid', light: ['#8a3fc0', '#ffffff'], dark: ['#c79bff', '#2a0f45'] },
  { id: 'clementine', label: 'Clementine', light: ['#c2410c', '#ffffff'], dark: ['#ffa05c', '#3a1600'] },
  { id: 'pistachio', label: 'Pistachio', light: ['#4d7c0f', '#ffffff'], dark: ['#a3e04a', '#14260a'] },
  { id: 'raspberry', label: 'Raspberry', light: ['#c2185b', '#ffffff'], dark: ['#ff7fb0', '#3d0a20'] },
  { id: 'eucalyptus', label: 'Eucalyptus', light: ['#3f7a6a', '#ffffff'], dark: ['#8fd1bd', '#0c2a22'] },
  { id: 'slate', label: 'Slate', light: ['#4b5563', '#ffffff'], dark: ['#a9b4c4', '#14181f'] },
  { id: 'midnight', label: 'Midnight', light: ['#3730a3', '#ffffff'], dark: ['#9aa0ff', '#14123d'] },
  { id: 'garnet', label: 'Garnet', light: ['#9f1239', '#ffffff'], dark: ['#ff8a9f', '#3a0714'] },
  { id: 'original', label: 'Original', light: ['#0d6a8c', '#ffffff'], dark: ['#4cb3d4', '#06222c'] },
  { id: 'frost', label: 'Frost', light: ['#4f7391', '#ffffff'], dark: ['#a9c8e0', '#0f2233'] },
  /* fgLight: the darker shade used for thin text and lines on a white surface, where the pale/bright bar color would be hard to read */
  { id: 'lemon', label: 'Lemon', light: ['#f2df85', '#3b3200'], dark: ['#f5e58f', '#3b3200'], fgLight: '#8a6d00' },
  { id: 'brightblue', label: 'Bright blue', light: ['#1a6dff', '#ffffff'], dark: ['#6fa8ff', '#06255e'] },
  { id: 'vividgreen', label: 'Vivid green', light: ['#22c55e', '#04210f'], dark: ['#4ade80', '#04210f'], fgLight: '#15803d' }
];
const darkMq = matchMedia('(prefers-color-scheme: dark)'); const isDark = () => darkMq.matches;
function themeOf() { const t = (S && S.settings && S.settings.theme) || {}; return { mode: ['system', 'light', 'dark'].includes(t.mode) ? t.mode : 'system', accent: THEME_ACCENTS.some(a => a.id === t.accent) ? t.accent : 'lagoon', comfort: ['off', 'soft', 'night'].includes(t.comfort) ? t.comfort : 'off' }; }
function pushChrome() { const cs = getComputedStyle(document.documentElement), a = cs.getPropertyValue('--bar').trim(), k = cs.getPropertyValue('--bar-ink').trim(); if (a + k !== pushChrome.last) { pushChrome.last = a + k; call('chrome:colors', a, k); } }
function applyTheme() { document.documentElement.dataset.comfort = themeOf().comfort; const a = THEME_ACCENTS.find(x => x.id === themeOf().accent); /* Dark mode keeps the same accent as light mode (the same bar, buttons and badges). Only the accent used as thin text or lines on a dark surface is the lighter variant, so it stays readable. */
  const c = a.light; const r = document.documentElement.style; r.setProperty('--accent', c[0]); r.setProperty('--accent-ink', c[1]); r.setProperty('--accent-fg', isDark() ? a.dark[0] : (a.fgLight || c[0])); const orig = a.id === 'original'; const O = { '--bar': 'var(--bg)', '--bar-ink': 'var(--ink)', '--tabbg': 'var(--tab)', '--chrome': 'var(--panel)', '--barhi': 'color-mix(in srgb,var(--ink) 12%,var(--bg))' }; for (const k in O) { if (orig) r.setProperty(k, O[k]); else r.removeProperty(k); } pushChrome(); }
darkMq.addEventListener('change', () => { applyTheme(); if (S && S.panelOpen && panel === 'theme') drawPanel(); });

/* Bookmarks that do not fit in the top row move into a dropdown behind a \u00bb button. */
// A native menu: it opens above the page, which an HTML dropdown cannot (the page is a separate layer on top of this window).
function openBmMenu(anchor, mode, cut) { const r = anchor.getBoundingClientRect(); call('bm:menu', mode, cut || 0, r.left, r.bottom); }
function fitBm() {
  const bm = document.getElementById('bm'); if (!bm) return;
  const old = bm.querySelector('.more'); if (old) old.remove();
  const links = [...bm.querySelectorAll('a')]; links.forEach(a => { a.style.display = ''; }); if (!links.length) return;
  const room = bm.clientWidth; let cut = links.length;
  for (let i = 0; i < links.length; i++) if (links[i].offsetLeft - bm.offsetLeft + links[i].offsetWidth > room) { cut = i; break; }
  if (cut === links.length) return;
  // leave space for the button, then hide whatever no longer fits
  while (cut > 0 && links[cut - 1].offsetLeft - bm.offsetLeft + links[cut - 1].offsetWidth > room - 34) cut--;
  const hidden = S.bookmarks.slice(cut); links.slice(cut).forEach(a => { a.style.display = 'none'; });

}
addEventListener('resize', () => { if (typeof S !== 'undefined' && S) fitBm(); });
function render() {
  if (!S) return;
  if (pressed && !document.body.classList.contains('reorder') && Date.now() - pressedAt < 2000) { renderLater = true; return; }   // see the pointerdown handler below
  renderLater = false;
  applyTheme();
  const strip = $('#tabs'), keepScroll = strip.scrollLeft; strip.textContent = '';
  for (const t of S.tabs) {
    const shaken = shakeAt.get(t.id), shk = shaken && Date.now() - shaken < 650;   // keep the shake going across re-draws
    const pend = pendingNote.get(t.id);
    strip.append(h('div', { class: 'tab' + (shk ? ' shake' : ''), style: shk ? 'animation-delay:-' + (Date.now() - shaken) + 'ms' : false, 'data-tid': t.id, role: 'tab', 'aria-selected': String(t.id === S.activeId), title: t.title + ' · ' + t.containerLabel, onclick: () => call('tab:activate', t.id), onauxclick: e => { if (e.button === 1) call('tab:close', t.id); }, oncontextmenu: e => { e.preventDefault(); e.stopPropagation(); call('tab:menu', t.id); } },
      pend ? h('button', { class: 'chip alert', type: 'button', title: 'This tab tried to reach other tabs. Click for details.', text: '!', onclick: e => { e.stopPropagation(); showGuard(pend.gid, false); } }) : null,
      h('span', { class: 'lock ' + (t.secure === 'secure' ? 'secure' : t.secure === 'insecure' ? 'insecure' : ''), title: t.secure === 'secure' ? 'Encrypted connection' : t.secure === 'insecure' ? 'Not encrypted' : 'Built-in page' }), t.m365 ? h('span', { class: 'chip m', title: 'Microsoft 365 session' + (t.tokenCount ? ': ' + t.tokenCount + ' token' + (t.tokenCount > 1 ? 's' : '') + ' protected' : ''), text: '365' }) : null, t.sens ? h('span', { class: 'chip s ' + t.sens, title: 'Label: ' + t.sens, text: t.sens === 'restricted' ? 'R' : t.sens === 'confidential' ? 'C' : t.sens === 'public' ? 'P' : 'I' }) : null, t.loading ? h('span', { class: 'spin' }) : null,
      h('span', { class: 't', text: t.title }), t.audible || t.muted ? h('button', { class: 'snd' + (t.muted ? ' off' : ''), type: 'button', title: t.muted ? 'Sound is off. Click to unmute' : 'Playing sound. Click to mute', 'aria-label': t.muted ? 'Unmute tab' : 'Mute tab', text: t.muted ? '\u{1F507}' : '\u{1F50A}', onclick: e => { e.stopPropagation(); call('tab:mute', t.id); } }) : null, h('button', { class: 'x', 'aria-label': 'Close tab', text: '×', onclick: e => { e.stopPropagation(); call('tab:close', t.id); } })));
  }
  strip.scrollLeft = keepScroll; tabsFit(S.activeId !== lastActiveTab); lastActiveTab = S.activeId;
  const t = active(); if (!t) return;
  $('#back').disabled = !t.canBack; $('#fwd').disabled = !t.canForward;
  $('#reload').innerHTML = t.loading ? RELOAD_STOP : RELOAD_ICON; $('#reload').title = t.loading ? 'Stop' : 'Reload';
  if (document.activeElement !== $('#addr')) $('#addr').value = t.url;
  const tls = t.tls || { level: 'none', title: 'Built-in page', text: '' };
  $('#lock').className = 'lock tls-' + tls.level + (tls.icon ? ' ' + tls.icon : ''); $('#lock').title = tls.title + (tls.text ? '\n' + tls.text : '') + '\nClick for details about this site';
  $('#lock').setAttribute('role', 'button'); $('#lock').setAttribute('tabindex', '0'); $('#lock').setAttribute('aria-label', 'Connection: ' + tls.title + '. ' + tls.text);
  const chip = $('#chip'); chip.textContent = t.containerLabel; chip.style.background = t.color;
  const starred = S.bookmarks.some(b => b.url === t.url); $('#star').firstElementChild.setAttribute('fill', starred ? 'currentColor' : 'none'); $('#star').classList.toggle('on', starred);
  const bl = t.blocked.requests + t.blocked.cookies; $('#shieldn').textContent = bl ? String(Math.min(bl, 99)) : '';
  $('#median').textContent = t.mediaCount ? String(t.mediaCount) : '';
  $('#mediabtn').classList.toggle('on', !!recording()); $('#mediabtn').title = recording() ? 'Recording this tab. Open to stop.' : 'Download audio or video';
  $('#vpn').classList.toggle('on', t.proxied); $('#pdfbtn').classList.toggle('on', !!t.isPdf);
  const bm = $('#bm'); bm.textContent = '';
  [1, 2].forEach(n => {   // the bar is two columns: each shows its newest bookmarks and opens its list when clicked
    const prev = (S.bmPrev || [])[n - 1] || [], cnt = (S.bmCounts || [])[n - 1] || 0;
    const url = (S.bmPrevUrl || [])[n - 1] || '';   // left half opens the bookmark, right half opens the list
    const pop = el => { const r = el.getBoundingClientRect(); call('bmpop:pop', n, r.left + 300, r.bottom); };
    const seg = h('div', { class: 'bmseg' + (cnt ? '' : ' empty') });
    const openBtn = h('button', { type: 'button', class: 'bmopen', title: url ? prev[0] + '\n' + url + '\nClick: open here. Ctrl-click or middle-click: new tab.' : 'No bookmarks yet', 'aria-label': url ? 'Open bookmark ' + prev[0] : 'No bookmarks yet', text: cnt ? prev[0] : 'Empty',
      onclick: e => { if (!url) return pop(seg); if (e.ctrlKey || e.metaKey) call('tab:new', { url }); else call('nav:go', S.activeId, url); },
      onauxclick: e => { if (e.button === 1 && url) call('tab:new', { url }); } });
    const moreBtn = h('button', { type: 'button', class: 'bmmore', title: cnt + ' bookmarks. Click to open the list.', 'aria-label': 'Bookmarks list, ' + cnt + ' bookmarks', 'aria-haspopup': 'true', onclick: () => pop(seg) });
    moreBtn.innerHTML = '<svg width="10" height="10" viewBox="0 0 10 10" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M2 3.5l3 3 3-3"/></svg>';
    seg.append(openBtn, moreBtn); bm.append(seg);
  });
  fitBm();
  { bm.append(h('button', { type: 'button', class: 'bmc bms', title: 'Search all bookmarks', 'aria-label': 'Search bookmarks', 'aria-haspopup': 'true', onclick: e => { const r = e.currentTarget.getBoundingClientRect(); call('bmpop:pop', 0, r.right, r.bottom); } }, (() => { const s = h('span'); s.innerHTML = '<svg width="12" height="12" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><circle cx="6.7" cy="6.7" r="4.6"/><path d="M10.2 10.2L14 14"/></svg>'; return s; })())); }
  const up = $('#updpill'); up.hidden = !S.update; if (S.update) { up.textContent = 'Update ' + S.update.latest; Object.assign(upd, { latest: S.update.latest, newer: true, canDownload: !!S.update.canDownload }); }
  const act = S.downloads.filter(d => d.state === 'progressing'), btn = $('#dlbtn');
  for (const d of act) if (!dlSeenBusy.has(d.id)) { dlSeenBusy.add(d.id); if (typeof dlPop === 'function') setTimeout(() => dlPop(true), 0); }   // a save has started: its progress shows in the small popup under the download arrow
  const known = act.filter(d => d.total > 0), avg = known.length ? Math.round(known.reduce((s, d) => s + dlPct(d), 0) / known.length) : 0;
  btn.classList.toggle('dl', act.length > 0); btn.classList.toggle('indet', act.length > 0 && !known.length); btn.style.setProperty('--p', String(avg));
  $('#dln').textContent = act.length ? String(act.length) : '';
  btn.title = act.length ? 'Downloading ' + act.length + (known.length ? ' · ' + avg + '%' : '') + ' (Ctrl+J)' : 'Downloads (Ctrl+J)';
  const finished = S.downloads.filter(d => d.state === 'completed').length;
  if (lastFinished !== null && finished > lastFinished) { btn.classList.add('dldone'); setTimeout(() => btn.classList.remove('dldone'), 3200); }
  lastFinished = finished;
  { const v = S.threat && !S.threat.trusted ? S.threat.verdict : 'ok'; const b = $('#thrbtn'); b.classList.toggle('tbad', v === 'danger'); b.classList.toggle('twarn', v === 'suspicious'); $('#thrn').textContent = v === 'danger' ? '!' : v === 'suspicious' ? '?' : ''; $('#thrn').classList.toggle('bad', v !== 'ok'); }
  $('#pinbtn').classList.toggle('on', !!S.pinned); $('#pinbtn').title = S.pinned ? 'Unpin from Speed dial' : 'Pin to Speed dial';
  $('#cirn').textContent = S.guardNew ? String(S.guardNew) : ''; $('#cirn').classList.toggle('bad', !!S.guardNew);
  { const show = !!(S.m365Tabs || S.m365Alerts); $('#tokbtn').hidden = !show; $('#tokn').textContent = S.m365Alerts ? String(S.m365Alerts) : ''; $('#tokn').classList.toggle('bad', !!S.m365Alerts); $('#tokbtn').classList.toggle('tbad', !!S.m365Alerts); }
  $('#inspbtn').classList.toggle('on', !!S.inspecting); $('#inspbtn').classList.toggle('rec', !!S.inspecting); $('#inspn').textContent = S.inspecting && S.inspectWarn ? String(S.inspectWarn) : ''; $('#inspn').classList.toggle('bad', !!S.inspectWarn);
  $('#fsbtn').classList.toggle('on', !!S.fullscreen); $('#fsbtn').title = S.fullscreen ? 'Exit full screen (F11 or Esc)' : 'Full screen (F11)';
  $('#panel').hidden = !S.panelOpen;
  if (S.panelOpen && panel) schedulePanel();
}
let drawT = null, pressed = false;
function schedulePanel() { if (drawT) return; drawT = setTimeout(function again() { if (pressed) { drawT = setTimeout(again, 120); return; } drawT = null; if (S && S.panelOpen && panel) drawPanel(); }, 250); }
/* While a mouse button is held down the page is not redrawn: a redraw replaces the very button being pressed, so its click is lost (a tab's x then needs a second click). The redraw happens right after the button is released; after 2 seconds it goes ahead anyway. */
let pressedAt = 0, renderLater = false;
const released = () => { pressed = false; setTimeout(() => { if (renderLater && !pressed) { renderLater = false; render(); } }, 0); };
addEventListener('pointerdown', () => { pressed = true; pressedAt = Date.now(); }, true); addEventListener('pointerup', released, true); addEventListener('pointercancel', released, true);
addEventListener('blur', () => { if (pressed) released(); });

/* ---------- side panels ---------- */
/* ---- Inspector ("what am I sending?") ---- */
let inspData = null, inspReveal = false, inspOnly = true;
let perfData = null, quicRestart = false;
function loadPerf(f) { if (pressed && f !== true) return; call('perf:get').then(r => { if (r && panel === 'perf') { const j = JSON.stringify(r); if (j !== (perfData && perfData._j)) { r._j = j; perfData = r; schedulePanel(); } } }); }
const fmtMs = x => x ? Math.round(x) + ' ms' : '0 ms';
let liveData = null; const liveOpenD = new Set();
const codeBox = x => { const c = x.code; return h('div', {}, c.hit ? [h('div', { class: 'hint', text: 'Code of the site, ' + c.where + ':' }), h('pre', { class: 'src', tabindex: '0', 'aria-label': 'Code that opened the connection' }, c.before, h('mark', { text: c.hit }), c.after)] : h('div', { class: 'hint', text: c.note }),
  c.chain.length > 1 ? h('div', { class: 'hint', text: 'Called from: ' + c.chain.slice(1).join(' ← ') }) : null, c.size ? h('button', { class: 'btn sm', type: 'button', text: 'Copy whole script (' + liveSize(c.size) + ')', onclick: () => call('live:copycode', x.seq).then(ok => toast(ok ? 'Script copied' : 'The script is no longer available')) }) : null); };
/* collapsible Details: the panel is redrawn every second, so which ones are open is remembered here */
const liveDet = (key, label, list) => h('details', { class: 'cs', open: liveOpenD.has(key), ontoggle: e => { if (e.target.isConnected) liveOpenD[e.target.open ? 'add' : 'delete'](key); } }, h('summary', { id: 'cs-' + key, 'data-k': key, text: label }), list.map(x => h('div', { class: 'csi' },
  h('code', { text: x.url + (x.cut ? '…' : '') }), h('div', { class: 'hint', text: [x.method, x.type, { open: 'open', done: 'finished', blocked: 'stopped by Silos', failed: 'failed' }[x.state] || x.state, x.status ? 'answer ' + x.status : '', x.ip ? (x.ip.includes(':') ? '[' + x.ip + ']' : x.ip) + ':' + x.port : 'port ' + x.port, x.at].filter(Boolean).join(' · ') }),
  x.from ? h('div', { class: 'hint', text: 'Opened by: ' + x.from }) : null, x.code ? codeBox(x) : null,
  x.code ? null : h('button', { class: 'btn sm', type: 'button', text: 'Show the code', title: 'Show the website’s own code that opened this connection', onclick: () => call('live:code', x.seq).then(() => loadLive(true)) }),
  h('button', { class: 'btn sm', type: 'button', text: 'Copy address', title: 'Copy the full connection string', onclick: () => call('live:copyurl', x.seq).then(ok => toast(ok ? 'Connection string copied' : 'That connection is no longer listed')) }))));
const liveReading = () => { const s = getSelection(); return !!(s && !s.isCollapsed && s.anchorNode && s.anchorNode.parentElement && s.anchorNode.parentElement.closest('.cs')); };   // text is being selected: do not redraw under it
function loadLive(f) { if ((pressed || liveReading()) && f !== true) return; call('live:get').then(r => { if (r && panel === 'live' && (f === true || !liveReading())) { const j = JSON.stringify(r); if (j !== (liveData && liveData._j)) { r._j = j; liveData = r; schedulePanel(); } } }); }
const findBox = f => h('div', { class: { high: 'warn high red', warn: 'warn warn' }[f.level] || 'item' }, h('b', { text: f.title }), h('div', { class: 'hint', text: f.text }));
const liveAge = s => s < 60 ? s + ' s' : s < 3600 ? Math.floor(s / 60) + ' min' : Math.floor(s / 3600) + ' h';
const liveSize = n => n > 1048576 ? (n / 1048576).toFixed(1) + ' MB' : n > 1024 ? Math.round(n / 1024) + ' KB' : n + ' bytes';
function drawLiveTest(body, d) {
  const t = d.test, sec = h('div', { class: 'sec' }, h('h3', { text: 'Test this site' })), start = sure => call('live:test', sure).then(() => loadLive(true));
  body.append(sec);
  if (t && t.busy) { sec.append(h('div', { class: 'item', role: 'status' }, h('b', { text: 'Testing… ' + t.secs + ' s' }), h('div', { class: 'hint', text: t.step }))); return; }
  if (t && t.error) sec.append(h('div', { class: 'warn warn', role: 'alert' }, h('b', { text: 'The test did not finish' }), h('div', { class: 'hint', text: t.error })));
  if (t && t.result) {
    const r = t.result, w = { danger: ['warn high red', 'Dangerous behaviour seen'], suspicious: ['warn warn', 'Something to be careful about'], ok: ['item', 'Nothing harmful seen'] }[r.verdict];
    sec.append(h('div', { class: w[0], role: 'status' }, h('b', { text: w[1] }), h('div', { class: 'hint', style: 'word-break:break-all', text: r.url + (r.final !== r.url ? ' → ' + r.final : '') })));
    for (const f of r.findings) sec.append(findBox(f));
    sec.append(h('div', { class: 'item' }, h('b', { text: 'What it did' }), h('ul', { class: 'hint', style: 'padding-left:18px;margin:4px 0 0' }, r.doing.map(x => h('li', { text: x })))));
    sec.append(h('div', { class: 'hint', text: 'A test can miss things: a site may behave differently for you, later, or after signing in.' }));
  } else if (!t) sec.append(h('div', { class: 'hint', text: 'Opens this address in a hidden, empty silo where you are not signed in, watches it for about 15 seconds and types a made-up name and password without pressing any button. The site sees one more visitor from your connection.' }));
  if (d.ask) sec.append(h('div', { class: 'warn warn', role: 'alert' }, h('b', { text: 'This looks like a one-time link' }), h('div', { class: 'hint', text: 'Opening it again could use it up or do what it says (sign in, confirm, unsubscribe).' })));
  sec.append(h('div', { class: 'row' }, h('button', { class: 'btn pri', type: 'button', disabled: !d.page, text: d.ask ? 'Test anyway' : t && t.result ? 'Test the open page' : 'Test this site', onclick: () => start(!!d.ask) }),
    t && t.result ? h('button', { class: 'btn', type: 'button', text: 'Copy result', onclick: () => call('live:copy').then(() => toast('Result copied')) }) : null, t && !t.busy ? h('button', { class: 'btn', type: 'button', text: 'Clear', onclick: () => call('live:clear').then(() => loadLive(true)) }) : null));
}
function drawLive(body, title) {
  title.textContent = 'Live connections'; const d = liveData; if (!d) { body.append(h('div', { class: 'hint', text: 'Looking…' })); return; }
  if (!d.page) { body.append(h('div', { class: 'hint', text: 'Open a web page to see what it connects to.' })); if (d.test) drawLiveTest(body, d); return; }
  const w = { danger: ['warn high red', 'Dangerous signs'], suspicious: ['warn warn', 'Something to be careful about'], ok: ['item', 'No harmful signs so far'] }[d.verdict];
  body.append(h('div', { class: w[0], role: 'status' }, h('b', { text: w[1] }), h('div', { class: 'hint', text: d.host + '. ' + d.doing.join(' ') })));
  for (const f of d.findings) body.append(findBox(f));
  drawLiveTest(body, d);
  body.append(h('div', { class: 'row' }, h('button', { class: 'btn', type: 'button', text: 'Reload and record from the start', title: 'Reloads the page, so Silos can tell which code opened every connection', onclick: () => call('live:reload') })));
  body.append(h('div', { class: 'sec' }, h('h3', { text: 'Open right now (' + d.open.length + ')' }), d.open.length ? d.open.map(e => h('div', { class: 'item' }, h('b', { style: 'word-break:break-all', text: e.host + (e.port ? ':' + e.port : '') }),
    h('div', { class: 'hint', style: 'word-break:break-all', text: e.type + (e.by === 'worker' ? ', by a background helper' : e.by === 'window' ? ', by a pop-out window' : '') + ', for ' + liveAge(e.secs) + (e.ip ? ', ' + e.ip : '') + (/^(http|ws)$/.test(e.scheme) ? ', not encrypted' : '') }),
    e.ws ? h('div', { class: 'hint', text: e.sure ? e.msgs + ' messages: ' + liveSize(e.sent) + ' sent, ' + liveSize(e.got) + ' received' : 'Opened before this panel, so Silos cannot tell whether it has closed since.' }) : null, liveDet('c' + e.d.seq, 'Details', [e.d]))) : h('div', { class: 'hint', text: 'Nothing is open at this moment.' })));
  body.append(h('div', { class: 'sec' }, h('h3', { text: 'Servers contacted (' + d.hosts.length + ')' }), d.hosts.map(x => h('div', { class: x.listed ? 'warn high red' : 'item' },
    h('div', { style: 'display:flex;gap:8px;align-items:flex-start' }, h('div', { style: 'flex:1;min-width:0' }, h('b', { style: 'word-break:break-all', text: x.host }), h('div', { class: 'hint', text: [x.own ? 'this site' : x.name || 'another site', x.tracker ? 'advert or tracking' : '', x.listed ? 'known to be harmful' : '', x.n + ' connection' + (x.n === 1 ? '' : 's') + (x.open ? ' (' + x.open + ' open)' : '') + (x.blocked ? ' (' + x.blocked + ' stopped)' : ''), x.up ? liveSize(x.up) + ' sent' : '', x.ip, x.plain ? 'not encrypted' : ''].filter(Boolean).join(' · ') })),
      x.own || !/\.[a-z]{2,}$/i.test(x.host) ? null : h('button', { class: 'btn sm', type: 'button', text: x.rule ? 'Unblock' : 'Block', title: x.rule ? 'Let pages use ' + x.rule + ' again' + (x.rule !== x.host ? ' (the block was made for ' + x.rule + ')' : '') : 'Stop every page from using ' + x.host + ' (from the next connection on)', onclick: () => call('host:rule', x.rule || x.host, x.rule ? '' : 'block').then(() => loadLive(true)) })), x.rule && x.open ? h('div', { class: 'row' }, h('div', { class: 'hint', text: 'Blocked, but a connection opened before that may still be running. Reload the page to end it.' }), h('button', { class: 'btn sm', type: 'button', text: 'Reload', onclick: () => call('live:reload') })) : null, liveDet('h' + x.host, x.n > x.d.length ? 'Details (latest ' + x.d.length + ' of ' + x.n + ')' : 'Details', x.d)))));
  if (d.hidden.length) body.append(h('div', { class: 'sec' }, h('h3', { text: 'Hidden on this page (' + d.hidden.length + ')' }), h('div', { class: 'hint', text: 'Hidden parts are common and often harmless. Anything worrying is listed at the top.' }), d.hidden.map(i => h('div', { class: 'hint', style: 'word-break:break-all', text: '• ' + ({ frame: 'Frame', field: 'Text field', media: 'Player', overlay: 'Layer' }[i.kind] || i.kind) + (i.what && i.what !== 'other' ? ' for ' + ({ personal: 'personal details', card: 'card details', login: 'a user name or email', password: 'a password' }[i.what] || i.what) : '') + (i.src ? ' from ' + i.src : '') + ': ' + i.how }))));
  body.append(h('div', { class: 'hint', text: 'Silos lists web requests, WebSockets and WebTransport. Direct WebRTC connections (calls) are not listed. Kept in memory only.' }));
}
function drawPerf(body, title) {
  title.textContent = 'Performance';
  const d = perfData; if (!d) { body.append(h('div', { class: 'hint', text: 'Measuring…' })); return; }
  const b = d.bundle, v = b.video, n = b.net, s = b.silos, p = b.pc;
  const head = { bad: ['warn high', 'Problems found'], warn: ['warn warn', 'Something to look at'], ok: ['item', 'Looks healthy'], idle: ['item', 'Waiting for a video'] }[d.status] || ['item', ''];
  body.append(h('div', { class: head[0], role: 'status' }, h('b', { text: head[1] }), h('div', { class: 'hint', text: 'Live for the tab you are looking at' + (b.host ? ' (' + b.host + ')' : '') + '. Numbers cover the last 30 to 60 seconds. Nothing is saved or sent anywhere.' })));
  for (const f of d.findings) body.append(h('div', { class: { bad: 'warn high', warn: 'warn warn', info: 'item', ok: 'item' }[f.level] || 'item' }, h('b', { text: f.title }), h('div', { class: 'hint', text: f.text })));
  body.append(h('div', { class: 'sec' }, h('h3', { text: 'Video' }), v ? kv([['Picture', v.w ? v.w + ' × ' + v.h : 'not loaded'], ['State', v.hidden ? 'tab in background' : v.playing ? 'playing' : 'paused or stopped'], ['Dropped frames', v.dropPct.toFixed(1) + '% (last 12 s)'], ['Buffered ahead', v.ahead.toFixed(1) + ' s'], ['Ran out of data', v.stallsData + ' times in the last minute'], ['Froze, had data', v.stallsRender + ' times in the last minute']], 'wide') : h('div', { class: 'hint', text: 'No video found in this tab.' })));
  body.append(h('div', { class: 'sec' }, h('h3', { text: 'Connection to ' + (b.host || 'the site') }), n.probeN ? kv([['Response time', 'average ' + fmtMs(n.avg) + ', best ' + fmtMs(n.min) + ', worst ' + fmtMs(n.max)], ['Unevenness', fmtMs(n.jitter)], ['Failed tests', n.probeFail + ' of ' + n.probeN], ['Recent requests', 'typical ' + fmtMs(n.chunkMed) + ', slowest ' + fmtMs(n.chunkMax)], ['Browser rating', (n.et || 'n/a') + (n.dl ? ', ' + n.dl + ' Mbit/s, ' + n.rtt + ' ms' : '')], ['VPN or proxy', b.proxy ? 'on' : 'off']], 'wide') : h('div', { class: 'hint', text: 'Testing… (a small request to the site you are on, every few seconds)' })));
  body.append(h('div', { class: 'sec' }, h('h3', { text: 'Silos itself' }), kv([['Request checks', 'average ' + fmtMs(s.reqAvg) + ', slowest ' + fmtMs(s.reqMax) + ', ' + s.reqPerSec.toFixed(1) + ' per second'], ['Main loop delay', 'average ' + fmtMs(s.lagAvg) + ', worst ' + fmtMs(s.lagMax)]], 'wide'), h('div', { class: 'hint', text: 'Every request a page makes is checked before it is sent. If these are high, video pieces arrive late.' })));
  body.append(h('div', { class: 'sec' }, h('h3', { text: 'This PC' }), kv([['Processor', Math.round(p.cpu) + '% in use'], ['Free memory', p.memFreePct == null ? 'n/a' : p.memFreePct.toFixed(0) + '%'], ['Video decoding', p.gpuDecode || 'n/a'], ['Page drawing', p.gpuComp || 'n/a'], ['Power', p.battery ? 'on battery' : 'plugged in']], 'wide'),
    p.top && p.top.length ? h('div', { class: 'hint', text: 'Busiest parts of Silos (% of one processor core, memory): ' + p.top.map(x => x.label + ' ' + Math.round(x.cpu) + '%, ' + x.mb + ' MB').join(' · ') }) : null));
  body.append(h('div', { class: 'sec' }, h('h3', { text: 'What happened' }), d.log.length ? h('div', { class: 'hint', style: 'user-select:text;font-family:Consolas,monospace' }, d.log.slice().reverse().map(e => h('div', { text: e.time + '  ' + e.text }))) : h('div', { class: 'hint', text: 'Nothing yet. Stutters and slow moments are listed here as they happen.' }),
    h('div', { class: 'row' }, h('button', { class: 'btn pri', type: 'button', text: 'Copy report', title: 'Copies a text summary you can paste into a message', onclick: () => call('perf:report').then(() => toast('Report copied')) }), h('button', { class: 'btn', type: 'button', text: 'Clear', onclick: () => call('perf:clear').then(() => loadPerf(true)) }))));
  body.append(sw('Keep recording when this panel is closed', 'Lets Silos keep watching the tab in the background so you can open this panel after a stutter and see what happened. Uses a little processor. Off when you quit.', d.record, on => call('perf:rec', on).then(() => loadPerf(true))));
}
function loadInspect(f) { if (pressed && f !== true) return; call('inspect:get', { reveal: inspReveal, onlyClicks: inspOnly }).then(r => { if (r && panel === 'inspect') { const j = JSON.stringify(r); if (j !== (inspData && inspData._j)) { r._j = j; inspData = r; schedulePanel(); } } }); }
const LV = { high: 'Serious', warn: 'Suspicious', info: 'Note' };
function kv(rows, cls) { return h('div', { class: 'kv' + (cls ? ' ' + cls : '') }, rows.map(r => h('div', { class: 'kvr' }, h('span', { class: 'k', text: r[0] }), h('span', { class: 'v' + (r[2] ? ' mask' : ''), text: r[1] })))); }
function geoLine(e) {
  if (e.local) return h('div', { class: 'hint', text: 'Destination ' + e.host + (e.ip ? ' (' + e.ip + ')' : '') + ' is on your own network.' });
  if (!e.ip) return h('div', { class: 'hint', text: 'Server address (IP): not known yet.' });
  const g = e.geo; return h('div', { class: 'ipline' }, h('span', { text: 'Server IP ' + e.ip + (g ? ' · ' + g.place + (g.org ? ' · ' + g.org : '') : '') }),
    g ? null : h('button', { class: 'btn sm', text: 'Look up location', title: 'Sends only this server IP to ipwho.is', onclick: () => call('inspect:geo', e.ip).then(loadInspect) }));
}
function reqRow(e) {
  const key = 'rq:' + e.id, open = openKeys.get(key) || false, tog = () => { openKeys.set(key, !open); drawPanel(); };
  const sev = e.warnings.some(w => w.level === 'high') ? 'high' : e.warnings.some(w => w.level === 'warn') ? 'warn' : '';
  const head = h('div', { class: 'rq ' + sev + (e.blocked ? ' blk' : ''), role: 'button', tabindex: '0', 'aria-expanded': String(open), onclick: tog, onkeydown: ev => { if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); tog(); } } },
    h('span', { class: 'chev', text: open ? '▾' : '▸' }), h('span', { class: 'm', text: e.method }), h('span', { class: 'hp', text: e.host + e.path, title: e.url }),
    h('span', { class: 'badges' }, e.blocked ? h('i', { class: 'bg ok', text: 'blocked' }) : null, e.party === 'third' && !e.blocked ? h('i', { class: 'bg', text: 'other company' }) : null, e.tracker ? h('i', { class: 'bg warn', text: 'tracker' }) : null,
      e.sensitive.filter(x => x.conf !== 'low').length ? h('i', { class: 'bg bad', text: e.sensitive.filter(x => x.conf !== 'low').length + ' sensitive' }) : null, e.warnings.some(w => w.level !== 'info') ? h('i', { class: 'bg bad', text: '⚠' }) : null));
  if (!open) return head;
  const d = h('div', { class: 'rqd' }, h('div', { class: 'sum', text: e.summary }));
  for (const w of e.warnings) d.append(h('div', { class: 'warn ' + w.level }, h('b', { text: LV[w.level] + ': ' }), w.text, w.todo ? h('div', { class: 'todo', text: 'What to do: ' + w.todo }) : null));
  if (!e.blocked) d.append(geoLine(e));
  if (e.sensitive.length) {
    const hi = e.sensitive.filter(x => x.conf !== 'low'), lo = e.sensitive.filter(x => x.conf === 'low');
    const item = x => h('div', { class: 'sitem' }, h('b', { text: x.kind + ' \u2014 \u201c' + x.name + '\u201d (' + x.where + ')' }), h('div', { text: x.means }), h('div', { class: 'whose', text: 'Whose / where to: ' + x.whose }), h('div', { class: 'todo', text: 'What to do: ' + x.todo }));
    if (hi.length) d.append(h('div', { class: 'sens' }, h('b', { text: 'Sensitive data in this request' }), hi.map(item)));
    if (lo.length) d.append(h('div', { class: 'sens low' }, h('b', { text: 'Long random values (probably IDs, not passwords)' }), lo.map(item)));
  }
  d.append(h('div', { class: 'full', text: e.url }));
  if (e.query.length) d.append(h('div', { class: 'sh', text: 'Values in the address' }), kv(e.query.map(q => [q.key, q.text, q.hidden])));
  if (e.cookies.length) d.append(h('div', { class: 'sh', text: 'Cookies sent' }), kv(e.cookies.map(c => [c.name, c.text, c.hidden])));
  if (e.body.size) { d.append(h('div', { class: 'sh', text: 'Uploaded data (' + e.body.size + ' bytes, ' + e.body.kind + ')' })); if (e.body.fields.length) d.append(kv(e.body.fields.map(f => [f.key, f.text, f.hidden]))); else if (e.body.preview) d.append(h('pre', { class: 'pv', text: e.body.preview })); }
  if (e.headers.length) d.append(h('div', { class: 'sh', text: 'Headers' }), kv(e.headers.map(x => [x.name, x.text, x.hidden])));
  return h('div', {}, head, d);
}
function drawInspect(body, title) {
  title.textContent = 'What am I sending?';
  const on = !!S.inspecting;
  body.append(h('div', { class: 'hint', style: 'font-weight:600', text: 'Quick check: press and hold the left mouse button on any link or image (about a second) and Silos checks it for danger and explains the result.' }));
  body.append(sw('Inspect while I click', 'Turn on, then click links and buttons. Each click lists every request it caused: where it went (name, IP, location), cookies, and what you uploaded. Kept in memory only; erased when turned off or when you quit.', on, v => call('inspect:set', v).then(() => { inspData = null; loadInspect(); })));
  if (!on) { body.append(h('div', { class: 'hint', text: 'Off. Nothing is being recorded.' })); return; }
  body.append(sw('Only requests after my clicks', 'Off also shows what pages send on their own.', inspOnly, v => { inspOnly = v; inspData = null; loadInspect(); }),
    sw('Show hidden values', 'Reveals passwords, tokens and cookie values on this screen. Careful if someone can see your screen.', inspReveal, v => { inspReveal = v; inspData = null; loadInspect(); }));
  body.append(h('div', { class: 'row' }, h('button', { class: 'btn', text: 'Clear list', onclick: () => call('inspect:clear').then(loadInspect) })));
  if (!inspData) { body.append(h('div', { class: 'hint', text: 'Loading…' })); return; }
  if (inspData.alerts.length) {
    body.append(h('div', { class: 'sh big', text: 'Page warnings' }));
    for (const a of inspData.alerts) body.append(h('div', { class: 'warn ' + a.level }, h('b', { text: a.level === 'high' ? 'Serious: ' : 'Suspicious: ' }), (() => { let host = a.url; try { host = new URL(a.url).hostname; } catch (e) { /* keep */ } return host; })() + ' ' + a.items.map(i => (i.hidden ? 'has HIDDEN text that ' : 'shows text that ') + i.what + ' (“' + i.quote + '”)').join('; ') + '. ' + (a.items.some(i => i.kind === 'clickfix') ? 'Never paste commands from a web page into a terminal.' : 'If you use an AI assistant on this page, it may be manipulated.')));
  }
  if (!inspData.groups.length) { body.append(h('div', { class: 'hint', style: 'margin-top:12px', text: 'Now click something on the page.' })); return; }
  inspData.groups.forEach((g, i) => {
    const w = g.what || {}; const label = (w.tag === 'a' ? 'Link: ' : w.tag === 'button' || w.type === 'submit' ? 'Button: ' : w.tag === 'input' || w.tag === 'textarea' ? 'Field: ' : '') + (w.text || w.href || 'Click');
    const sum = g.count + (g.count === 1 ? ' request' : ' requests') + (g.thirdParty ? ' · ' + g.thirdParty + ' other compan' + (g.thirdParty === 1 ? 'y' : 'ies') : '') + (g.sens && g.sens.length ? ' · sensitive: ' + g.sens.join(', ') : '') + (g.high ? ' · ⚠ ' + g.high + ' serious' : g.warn ? ' · ⚠ ' + g.warn : '') + (g.sent ? ' · ' + (g.sent > 1024 ? Math.round(g.sent / 1024) + ' KB' : g.sent + ' B') + ' sent' : '');
    body.append(dayGroup('ig:' + g.id, label, sum, i === 0, g.events.length ? g.events.map(reqRow) : [h('div', { class: 'hint', text: 'This click sent nothing.' })]));
  });
}

/* ---- Link, QR, image and fake-login safety ---- */
let thrData = null, thrFollow = {}, thrCheck = '', thrHeld = [];
function loadThreat(f) { if (pressed && f !== true) return; call('threat:get').then(r => { if (r && (panel === 'threat' || panel === 'check')) { const j = JSON.stringify(r); if (j !== (thrData && thrData._j)) { r._j = j; thrData = r; schedulePanel(); } } }); }
const VT = { danger: ['Dangerous', 'Likely fake or harmful. Do not enter anything here.'], suspicious: ['Be careful', 'Some warning signs. Do not sign in until you have checked.'], ok: ['No warning signs found', 'This is not a guarantee. Check the address before you sign in.'] };
function addrView(a) {
  if (!a || !a.host) return null; const reg = a.reg || a.host; const sub = a.sub ? a.sub + '.' : '';
  return h('div', { class: 'addr' }, h('span', { class: 'sc', text: (a.scheme || 'https') + '://' }), h('span', { class: 'sb', text: sub }), h('b', { class: 'rg', text: reg }), h('span', { class: 'sb', text: ' (the real site)' }));
}
function reasonList(rs) { return rs.map(r => h('div', { class: 'warn ' + r.level }, h('b', { text: LV[r.level] + ': ' }), r.text)); }
function verdictCard(a, opts) {
  const v = a.verdict || 'ok'; const c = h('div', { class: 'vcard ' + v }, h('div', { class: 'vh', text: VT[v][0] }), h('div', { class: 'hint', text: VT[v][1] }));
  if (a.claimed && a.claimed.length) c.append(h('div', { class: 'claim', text: 'Pretends to be: ' + a.claimed.join(', ') }));
  const av = addrView(a); if (av) c.append(av);
  if (a.reasons && a.reasons.length) c.append(...reasonList(a.reasons)); else c.append(h('div', { class: 'hint', text: 'No lookalike names, no password form pointing elsewhere, no known threat list match.' }));
  return c;
}
function urlActions(body, r, auto) {
    const f = thrFollow[r.id];
    body.append(h('div', { class: 'row' }, auto ? null : h('button', { class: 'btn', text: f === 'busy' ? 'Following…' : 'Follow redirects (contacts the site)', onclick: () => { thrFollow[r.id] = 'busy'; drawPanel(); call('threat:follow', r.url).then(x => { thrFollow[r.id] = x; drawPanel(); }); } }),
      r.verdict === 'danger' ? confirmBtn('Open anyway', 'open' + r.id, () => call('tab:new', { url: r.url }), 'btn dng') : h('button', { class: 'btn', text: 'Open in new silo', onclick: () => call('tab:new', { url: r.url }) })));
    if (f && f !== 'busy') { body.append(h('div', { class: 'sh', text: 'Path it takes' }), ...f.hops.map((p, i) => h('div', { class: 'hop' }, h('span', { text: (i + 1) + '. ' + (p.status || '–') + '  ' }), h('span', { class: 'fu', text: p.url }), p.note ? h('i', { text: ' ' + p.note }) : null))); if (f.hops.length > 1) body.append(h('div', { class: 'sh', text: 'Final destination' }), verdictCard(f.assess)); else body.append(h('div', { class: 'hint', text: 'It did not redirect anywhere.' })); }
}
/* A checked email: verdict, who sent it, what the sending server is, then every finding, link, button and attachment. */
function mailCard(r, body) {
  const m = r.mail, v = r.verdict || 'ok';
  body.append(h('div', { class: 'sh big', text: 'Email: ' + (m.subject || r.source) }),
    h('div', { class: 'vcard ' + v }, h('div', { class: 'vh', text: VT[v][0] }), h('div', { class: 'hint', text: v === 'ok' ? 'No warning signs found. This is not a guarantee.' : 'Do not click links, open attachments or reply until you have checked who really sent this.' })));
  const rows = [['From', (m.fromName ? m.fromName + '  ' : '') + '<' + (m.from || 'unknown') + '>'], ['Replies go to', m.replyTo || 'the sender'], ['Hidden return path', m.returnPath || 'none']];
  rows.push(['Sender checks', 'SPF ' + (m.auth.spf || 'none') + ' \u00b7 DKIM ' + (m.auth.dkim || 'none') + ' \u00b7 DMARC ' + (m.auth.dmarc || 'none')]);
  rows.push(['Sending server', (m.originIp || 'unknown') + (m.spf && m.spf.length ? (m.spf.some(s => s.ok) ? '  \u2192 IS a DocuSign mail server' : '  \u2192 NOT a DocuSign mail server') : '')]);
  if (m.claimsDocusign) rows.push(['Mentions DocuSign', m.senderIsDocusign ? 'and is sent from a DocuSign address' : 'but is NOT sent from a DocuSign address']);
  body.append(kv(rows));
  if (m.reasons.length) body.append(h('div', { class: 'sh', text: 'What was found' }), ...reasonList(m.reasons.filter(x => x.code !== 'att')));
  if (m.links.length) {
    body.append(h('div', { class: 'sh', text: m.links.length + ' link' + (m.links.length === 1 ? '' : 's') + ' and button' + (m.links.length === 1 ? '' : 's') + ' (none were opened)' }));
    for (const l of m.links.slice(0, 40)) body.append(h('div', { class: 'warn ' + (l.verdict === 'danger' ? 'high' : l.verdict === 'suspicious' ? 'warn' : 'info') }, h('b', { text: (l.kind === 'button' ? 'Button' : l.kind === 'hidden' ? 'HIDDEN link' : l.kind === 'form' ? 'Form' : 'Link') + (l.text ? ' \u201c' + l.text.slice(0, 40) + '\u201d' : '') + ' \u2192 ' }), (l.host || l.href.slice(0, 60)) + (l.docusign ? '  (DocuSign)' : ''), ...l.reasons.slice(0, 3).map(x => h('div', { class: 'hint', text: x.text }))));
  }
  if (m.attachments.length) { body.append(h('div', { class: 'sh', text: m.attachments.length + ' attachment' + (m.attachments.length === 1 ? '' : 's') })); for (const a of m.attachments) body.append(h('div', { class: 'warn ' + (a.notes.some(n => n.level === 'high') ? 'high' : a.notes.some(n => n.level === 'warn') ? 'warn' : 'info') }, h('b', { text: a.name + ' ' }), '(' + (a.size > 1024 ? Math.round(a.size / 1024) + ' KB' : a.size + ' B') + ')', ...a.notes.map(n => h('div', { class: 'hint', text: n.text })))); }
  const kids = (thrData.results || []).filter(x => (r.qr || []).includes(x.id));
  if (kids.length) { body.append(h('div', { class: 'sh big', text: 'Details for what needs a closer look' })); for (const k of kids) body.append(resultCard(k)); }
  return body;
}
function resultCard(r) {
  const body = h('div', { class: 'rescard' }); if (r.kind === 'mail' && r.mail) return mailCard(r, body);
  if (r.image) {
    const im = r.image; body.append(h('div', { class: 'sh big', text: 'Image: ' + r.source }), h('div', { class: 'hint', text: im.format + (im.width ? ' · ' + im.width + '×' + im.height : '') + ' · ' + (im.size > 1024 ? Math.round(im.size / 1024) + ' KB' : im.size + ' B') }));
    for (const n of im.notes) body.append(h('div', { class: 'warn ' + n.level }, h('b', { text: LV[n.level] + ': ' }), n.text));
    if (!im.notes.length) body.append(h('div', { class: 'hint', text: 'No hidden data, scripts or location information found.' }));
    if (r.qr.length) { body.append(h('div', { class: 'sh', text: r.qr.length + ' QR code' + (r.qr.length > 1 ? 's' : '') + ' inside this image' })); for (const id of r.qr) { const q = (thrData.results || []).find(x => x.id === id); if (q) body.append(resultCard(q)); } }
    else if (im.format !== 'SVG') body.append(h('div', { class: 'hint', text: 'No QR code found in this image.' }));
    return body;
  }
  const kinds = { email: 'Email address', url: 'Web address', code: 'Code (not a web address)', otp: 'Two-step login secret', wifi: 'Wi-Fi network', payment: 'Payment request', sms: 'Text message', smsto: 'Text message', tel: 'Phone call', mailto: 'Email', contact: 'Contact card', geo: 'Map location', event: 'Calendar event', text: 'Plain text' };
  body.append(h('div', { class: 'sh big', text: (r.source.startsWith('what') || /image|clipboard|\./.test(r.source) ? 'QR code' : 'Link') + ' → ' + (kinds[r.kind] || r.kind) }), h('div', { class: 'sh', text: 'Exactly what it contains:' }), h('pre', { class: 'pv', text: r.text }));
  if (r.assess) { body.append(verdictCard(r.assess)); if (r.assess.targets && r.assess.targets.length) body.append(h('div', { class: 'warn warn' }, h('b', { text: 'It really leads to: ' }), r.assess.targets.join('  →  '))); }
  for (const n of r.notes || []) body.append(h('div', { class: 'warn ' + n.level }, h('b', { text: LV[n.level] + ': ' }), n.text));
  if (r.kind === 'wifi') body.append(kv([['Network', r.detail.ssid], ['Security', r.detail.security || 'unknown']]));
  if (r.url) urlActions(body, r);
  return body;
}
/* The dedicated "Link & image check" panel: what you checked, is it safe, where it leads, and (for pictures) what is inside. */
let chkIn = '';
const fmtDate = iso => { const t = Date.parse(iso); if (!isFinite(t)) return ''; const d = Math.floor((Date.now() - t) / 86400e3), age = d < 0 ? '' : d < 60 ? d + ' day' + (d === 1 ? '' : 's') + ' ago' : d < 730 ? Math.floor(d / 30) + ' months ago' : Math.floor(d / 365) + ' years ago'; return new Date(t).toISOString().slice(0, 10) + (age ? ' \u00b7 ' + age : ''); };
/* "3. About the sender's domain": what the page shows vs the real address, threat lists, and the public registration record. */
function emailSection(lk) {
  const em = lk.email, rows = [['Address', em.address]];
  if (em.shown && em.shown.toLowerCase() !== em.address.toLowerCase()) rows.push(['The page shows', em.shown + (em.match === false ? '  \u2192 DOES NOT MATCH' : em.match ? '  \u2192 matches' : '')]);
  rows.push(['Site', em.ascii + (em.ascii !== em.domain ? '  (written as ' + em.domain + ')' : '')]);
  rows.push(['Threat lists', em.listed ? 'LISTED: ' + em.listNote : em.feedsLoaded ? 'Not on the downloaded phishing/malware lists' : 'The lists are not downloaded yet (Settings \u2192 threat lists)']);
  const rd = em.rdap;
  if (em.busy && !rd) rows.push(['Registration', 'Looking up\u2026']);
  else if (rd && rd.error) rows.push(['Registration', rd.error]);
  else if (rd) {
    rows.push(['Registered', fmtDate(rd.registered) || 'not published']);
    if (rd.updated) rows.push(['Last changed', fmtDate(rd.updated)]);
    if (rd.expires) rows.push(['Expires', new Date(Date.parse(rd.expires)).toISOString().slice(0, 10)]);
    rows.push(['Registrar', (rd.registrar || 'not published') + (rd.registrarId ? ' (IANA ' + rd.registrarId + ')' : '')]);
    rows.push(['Owner', rd.owner ? rd.owner + (rd.ownerCountry ? ' \u00b7 ' + rd.ownerCountry : '') : 'Hidden by the registrar (privacy rules)']);
    if (rd.nameservers.length) rows.push(['Name servers', rd.nameservers.join(', ')]);
    if (rd.status.length) rows.push(['Status', rd.status.join(', ')]);
    if (rd.abuse) rows.push(['Report abuse to', rd.abuse]);
  }
  const mx = em.mx; if (mx) rows.push(['Mail servers', Array.isArray(mx) ? mx.map(m => m.host + ' (' + m.priority + ')').join(', ') : mx.none ? 'NONE: it cannot receive email' : mx.skipped || mx.error]); else if (em.busy) rows.push(['Mail servers', 'Looking up\u2026']);
  return h('div', { class: 'rescard' }, h('div', { class: 'sh big', text: '3. About the sender\u2019s site' }), kv(rows), h('div', { class: 'hint', text: 'Only the site name (' + em.ascii + ') is looked up, in the public registration records and in DNS. The part before the @ is never sent anywhere.' }));
}
const PILL = { danger: '#b4231a', suspicious: '#b7791f', ok: '#30a46c' };
function redirectSection(f) {
  const parts = [h('div', { class: 'hint', text: 'This address sends you on to other addresses. Silos followed every step without cookies and checked each one. Only normal web redirects are followed; a page that redirects itself with a script is not.' })];
  f.hops.forEach((p, i) => {
    const v = p.assess.verdict || 'ok', kind = p.status >= 300 && p.status < 400 ? 'Redirects on (' + p.status + ')' : p.status ? 'Final page (' + p.status + ')' : 'Stopped';
    parts.push(h('div', { class: 'item' }, h('div', { class: 'hline' }, h('b', { class: 'hn', text: (i + 1) + '. ' + kind }), h('span', { class: 'pill', style: 'background:' + PILL[v] + ';color:#fff', text: VT[v][0] })),
      h('div', { class: 'fu', style: 'user-select:text;word-break:break-all', text: p.url }), p.note ? h('div', { class: 'hint', text: p.note }) : null, ...(p.assess.reasons || []).map(x => h('div', { class: 'warn ' + x.level }, h('b', { text: LV[x.level] + ': ' }), x.text))));
  });
  const v = f.verdict || 'ok';
  parts.push(h('div', { class: 'vcard ' + v }, h('div', { class: 'vh', text: 'Overall: ' + VT[v][0] }), ...f.tips.map(t => h('div', { class: 'hint', text: '\u2022 ' + t }))));
  return h('div', { class: 'rescard' }, h('div', { class: 'sh big', text: 'Redirects (' + f.hops.length + ' steps)' }), ...parts);
}
function drawCheck(body, title) {
  title.textContent = 'Link & image check';
  if (!thrData) { body.append(h('div', { class: 'hint', text: 'Loading\u2026' })); return; }
  const rs = (thrData.results || []).filter(r => thrHeld.includes(r.id)), img = rs.find(r => r.image), lk = rs.find(r => !r.image);
  const sec = (name, ...kids) => h('div', { class: 'rescard' }, h('div', { class: 'sh big', text: name }), ...kids);
  if (!lk && !img) body.append(h('div', { class: 'hint', text: 'Press and hold the left mouse button on a link, picture or email address on a page (about a second) and it is checked here. You can also type or paste an address below.' }));
  else {
    const what = lk ? (lk.kind === 'email' ? (/^email address you/.test(lk.source) ? 'An email address on the page' : 'Text you typed or pasted') : /^link you/.test(lk.source) ? 'A link on the page' : /^address of the picture/.test(lk.source) ? 'The address of a picture on the page' : 'Text you typed or pasted') : 'A picture on the page';
    body.append(sec('1. What you checked', h('div', { class: 'hint', text: what }), lk ? h('pre', { class: 'pv', text: lk.text }) : h('div', { class: 'hint', text: img.source })));
    if (lk) {
      const parts = [];
      if (lk.kind === 'email') { const v = lk.verdict || 'ok'; parts.push(h('div', { class: 'vcard ' + v }, h('div', { class: 'vh', text: VT[v][0] }), h('div', { class: 'hint', text: v === 'ok' ? 'No warning signs found. This is not a guarantee: anyone can write from any address.' : 'Do not reply, click links in the message or send anything until you have checked who this is.' }))); for (const x of (lk.assess && lk.assess.reasons) || []) parts.push(h('div', { class: 'warn ' + x.level }, h('b', { text: LV[x.level] + ': ' }), x.text)); }
      else if (lk.assess) parts.push(verdictCard(lk.assess));
      for (const n of lk.notes || []) parts.push(h('div', { class: 'warn ' + n.level }, h('b', { text: LV[n.level] + ': ' }), n.text));
      if (parts.length) body.append(sec('2. Is it safe?', ...parts));
      if (lk.kind === 'email' && lk.email && lk.email.ok) body.append(emailSection(lk));
      if (lk.url) { const w = h('div', {}); if (lk.assess && lk.assess.targets && lk.assess.targets.length) w.append(h('div', { class: 'warn warn' }, h('b', { text: 'It really leads to: ' }), lk.assess.targets.join('  \u2192  '))); urlActions(w, lk, true); if (lk.follow && lk.follow.busy) w.append(h('div', { class: 'hint', text: 'Checking whether it redirects\u2026' })); body.append(sec('3. Where it leads', w)); }
      if (lk && lk.follow && lk.follow.redirected) body.append(redirectSection(lk.follow));
    }
    if (img) {
      const im = img.image, parts = [h('div', { class: 'hint', text: im.format + (im.width ? ' \u00b7 ' + im.width + '\u00d7' + im.height : '') + ' \u00b7 ' + (im.size > 1024 ? Math.round(im.size / 1024) + ' KB' : im.size + ' B') })];
      for (const n of im.notes) parts.push(h('div', { class: 'warn ' + n.level }, h('b', { text: LV[n.level] + ': ' }), n.text));
      if (!im.notes.length) parts.push(h('div', { class: 'hint', text: 'No hidden data, scripts or location information found.' }));
      if (img.qr.length) { parts.push(h('div', { class: 'sh', text: img.qr.length + ' QR code' + (img.qr.length > 1 ? 's' : '') + ' inside this picture' })); for (const id of img.qr) { const q = (thrData.results || []).find(x => x.id === id); if (q) parts.push(resultCard(q)); } }
      else if (im.format !== 'SVG') parts.push(h('div', { class: 'hint', text: 'No QR code found in this picture.' }));
      body.append(sec(lk ? '4. Inside the picture' : '2. Inside the picture', ...parts));
    }
  }
  body.append(sec('Check something else', h('div', { class: 'field' }, h('input', { type: 'text', id: 'chkin', placeholder: 'Paste a link or what a QR code says', value: chkIn, autocomplete: 'off', oninput: e => { chkIn = e.target.value; }, onkeydown: e => { if (e.key === 'Enter') $('#chkgo').click(); } })),
    h('div', { class: 'row' }, h('button', { class: 'btn', id: 'chkgo', text: 'Check', onclick: () => { if (chkIn.trim()) call('check:run', chkIn).then(r => { chkIn = ''; thrHeld = r ? [r.id] : []; loadThreat(true); }); } }), h('button', { class: 'btn', text: 'Safety of this page\u2026', onclick: () => openPanel('threat') }), h('button', { class: 'btn', text: 'Clear', onclick: () => { thrHeld = []; drawPanel(); } }))));
}
/* collapsed result sections: a coloured header (OK green, Warning orange, Threat red) that opens on a click */
const thrOpen = {};
const VRANK = { ok: 0, suspicious: 1, danger: 2 };
const worstOf = list => list.reduce((w, v) => (VRANK[v] > VRANK[w] ? v : w), 'ok');
const imgVerdict = r => { const n = (r.image && r.image.notes) || []; return n.some(x => x.level === 'high') ? 'danger' : n.some(x => x.level === 'warn') ? 'suspicious' : 'ok'; };
const foldSection = (key, name, verdict, ...kids) => {
  const other = /^none:(.*)$/.exec(verdict), open = !!thrOpen[key], cls = other ? 'none' : verdict === 'danger' ? 'danger' : verdict === 'suspicious' ? 'warn' : 'ok', word = other ? other[1] : verdict === 'danger' ? 'Threat' : verdict === 'suspicious' ? 'Warning' : 'OK';
  return h('div', { class: 'fold ' + cls + (open ? ' open' : '') },
    h('button', { type: 'button', class: 'fh', 'aria-expanded': String(open), title: open ? 'Click to fold' : 'Click to see the details', onclick: () => { thrOpen[key] = !thrOpen[key]; schedulePanel(); } },
      h('span', { class: 'vp ' + cls, text: word }), h('span', { text: name }), h('span', { class: 'ch', text: '\u203a' })),
    open ? h('div', { class: 'fb' }, ...kids) : null);
};
/* the short how-to, folded at the top of the safety panel (the same as HOW-TO.md) */
function howTo() {
  const open = !!thrOpen.howto;
  const rows = [['A link', 'Click and hold it.', '\u201cYour parcel is waiting\u201d: see where it really goes.'],
    ['A short or strange link', 'Right-click \u2192 Where does this link go?', 'A bit.ly link: every stop on the way, without opening the page.'],
    ['An image', 'Click and hold it.', 'A \u201cYou won!\u201d banner: is it safe, does it hide a QR code?'],
    ['An email address', 'Click and hold it.', 'support@paypa1-help.com: spot the fake.'],
    ['The site you\u2019re on', 'Right-click \u2192 Check this page\u2019s safety.', 'A sign-in page that feels off.'],
    ['A QR code on screen', 'Right-click \u2192 Scan this page for QR codes.', 'A \u201cscan to pay\u201d code: read it before your phone does.']];
  return h('div', { class: 'fold' + (open ? ' open' : '') },
    h('button', { type: 'button', class: 'fh', 'aria-expanded': String(open), onclick: () => { thrOpen.howto = !open; drawPanel(); } }, h('span', { text: 'How to check: not sure? Check before you click.' }), h('span', { class: 'ch', text: '\u203a' })),
    open ? h('div', { class: 'fb' },
      rows.map(r => h('div', { style: 'margin:0 0 8px' }, h('b', { text: r[0] }), h('div', { text: r[1] }), h('div', { class: 'hint', text: r[2] }))),
      h('div', { class: 'hint', text: 'Dangerous: leave, and type nothing. Be careful: check the address letter by letter. No warning signs: nothing was found, which is not a guarantee.' }),
      h('div', { class: 'hint', text: 'Asked for a password you didn\u2019t expect? Close the tab and go to the site yourself.' })) : null);
}
/* Messages that left a page holding text you did not type or paste (this session). */
function typedSection(set) {
  const list = thrData.typed || [], on = set.typedCheck !== false;
  return foldSection('typed', 'Text you did not type' + (list.length ? ' (' + list.length + ')' : ''), list.some(x => x.serious) ? 'suspicious' : 'ok',
    sw('Tell me about text I did not enter', 'When a message is sent from a text box, Silos says if it held text you did not type, paste or dictate, or invisible characters. It is checked on this computer; what you type is not stored.', on, v => call('settings:set', { typedCheck: v })),
    list.length ? list.map(x => h('div', { class: 'item' }, h('div', { class: 'hline' }, h('b', { class: 'hn', text: x.host }), h('span', { class: 'hint', text: new Date(x.t).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) })),
      x.excerpt ? h('div', { class: 'hint', style: 'white-space:pre-wrap;word-break:break-word', text: x.excerpt }) : null, x.findings.map(f => h('div', { class: x.serious ? 'warn warn' : 'hint', text: f }))))
      : h('div', { class: 'hint', text: on ? 'Nothing found since Silos started.' : 'Switched off.' }),
    list.length ? h('div', { class: 'row' }, h('button', { class: 'btn', text: 'Clear this list', onclick: () => call('typed:clear').then(() => loadThreat(true)) })) : null);
}
/* Sites and links the user told Silos not to warn about */
function trustSection(set) {
  const all = [...(set.trustedSites || []), ...(set.trustedLinks || [])], inp = h('input', { type: 'text', id: 'trustin', placeholder: 'example.com', 'aria-label': 'Website to trust', style: 'flex:1;min-width:0' });
  const add = () => { if (inp.value.trim()) call('threat:trust', inp.value).then(ok => { if (ok) inp.value = ''; }); }; inp.addEventListener('keydown', e => { if (e.key === 'Enter') add(); });
  return foldSection('trusted', 'Trusted sites and links' + (all.length ? ' (' + all.length + ')' : ''), 'none:' + (all.length ? 'In use' : 'None'),
    h('div', { class: 'hint', text: 'Silos does not warn about these. A trusted site includes its sub-sites (example.com also covers mail.example.com). To trust a link, right-click it and choose Trust. If a trusted link sends you on to another site, that site is still checked.' }),
    h('div', { class: 'row' }, inp, h('button', { class: 'btn', text: 'Trust', onclick: add })),
    all.map(x => h('div', { class: 'row' }, h('b', { class: 'hn', style: 'white-space:normal;word-break:break-all;flex:1', text: x }), h('button', { class: 'btn sm', text: 'Remove', onclick: () => call('threat:untrust', x) }))));
}
/* The code question before risky moments (src/askcode.js) */
function askSection(set) {
  const on = set.askMe !== false, sites = set.askSites || [], here = active() && /^https?:/i.test(active().url || '') ? new URL(active().url).hostname : '';
  return foldSection('ask', 'Is this you?', on ? 'none:On' : 'none:Off',
    h('div', { class: 'hint', text: 'Why: a program or an AI assistant can click and type as if it were you. Before something risky, Silos shows a code that is hidden from ordinary screenshots and screen sharing, so it takes a person at this screen to answer.' }),
    sw('Ask me before risky actions', 'Before a message goes out with text you did not type or paste, when a button is pressed without your mouse or keyboard, when a protection is turned off, and when Silos data is saved to a file.', on, v => call('settings:set', { askMe: v })),
    h('div', { class: 'row' }, h('button', { class: 'btn', text: 'Try it', disabled: !on, onclick: () => call('ask:try').then(ok => toast(ok ? 'That was the right code.' : 'Not confirmed.')) }), here && on ? h('button', { class: 'btn', text: 'Also ask before signing in on ' + here, onclick: () => call('settings:set', { askSites: [...sites, here] }) }) : null),
    sites.length ? [h('div', { class: 'hint', text: 'Asked before signing in on:' }), sites.map(s => h('div', { class: 'row' }, h('b', { class: 'hn', text: s }), h('button', { class: 'btn sm', text: 'Remove', onclick: () => call('settings:set', { askSites: sites.filter(x => x !== s) }) })))] : null,
    h('div', { class: 'hint', text: 'It confirms that moment, not every click, and it cannot name the program behind an action. During remote support, you have to type the code yourself.' }));
}
/* Signs of a keylogger, remote control, or something changed in or loaded into Silos (src/pccheck.js, src/selfcheck.js). */
let pcAll = false;
function pcSection(set) {
  const pc = thrData.pc || { items: [] }, n = l => pc.items.filter(x => x.level === l).length, bad = n('bad'), look = n('look'), gaps = n('unknown') > 0 || !!pc.msg;
  const card = x => h('div', { class: 'item' }, h('div', { class: 'hline' }, h('b', { class: 'hn', style: 'white-space:normal;word-break:break-word', text: x.title }), x.level === 'bad' || x.level === 'look' || x.level === 'unknown' ? h('span', { class: 'pill', style: x.level === 'bad' ? 'background:#e5484d;color:#fff' : x.level === 'look' ? 'background:#f5a524;color:#000' : '', text: x.level === 'bad' ? 'Act on this' : x.level === 'look' ? 'Worth a look' : 'Not checked' }) : null),
    h('div', { class: 'hint', text: x.text }), x.path ? h('div', { class: 'hint', style: 'word-break:break-all', text: x.path }) : null,
    x.known ? h('div', { class: 'row' }, h('span', { class: 'hint', text: 'You said you know this one.' }), h('button', { class: 'btn sm', text: 'Warn me again', onclick: () => call('pc:trust', x.id, false).then(() => loadThreat(true)) })) : x.canTrust ? h('div', { class: 'row' }, h('button', { class: 'btn sm', text: 'I know this one', title: 'Stops the warning for this exact file. If the file changes, you are told again.', onclick: () => call('pc:trust', x.id, true).then(() => loadThreat(true)) })) : null);
  const main = pc.items.filter(x => ['bad', 'look', 'unknown'].includes(x.level)), rest = pc.items.filter(x => !['bad', 'look', 'unknown'].includes(x.level));
  return foldSection('pc', 'Your PC' + (bad + look ? ' (' + (bad + look) + ')' : ''), bad ? 'danger' : look ? 'suspicious' : !pc.at ? 'none:' + (pc.busy ? 'Checking' : 'Not checked') : gaps ? 'none:Incomplete' : 'ok',
    h('div', { class: 'hint', text: 'Looks for signs of a keylogger, remote control programs, weak virus protection, and changed or unknown files in Silos. It only reads, and the results stay on your PC. The file check downloads a list from GitHub.' }),
    h('div', { class: 'row' }, h('button', { class: 'btn', id: 'pcgo', disabled: pc.busy, text: pc.busy ? 'Checking\u2026 about 10 seconds' : 'Check now', onclick: () => call('pc:run').then(() => loadThreat(true)) }), pc.at && !pc.busy ? h('span', { class: 'hint', text: 'Last check: ' + new Date(pc.at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) }) : null),
    sw('Check when Silos starts', 'Runs quietly 20 seconds after start. You get a warning only for something serious, or a short message when something new is worth a look.', set.pcCheckStart !== false, v => call('settings:set', { pcCheckStart: v })),
    pc.msg ? h('div', { class: 'warn warn', text: pc.msg }) : null, main.map(card),
    pc.at && !main.length && !pc.msg ? h('div', { class: 'hint', text: 'No warning signs.' }) : null,
    rest.length ? h('div', { class: 'row' }, h('button', { class: 'btn sm', 'aria-expanded': String(pcAll), text: pcAll ? 'Hide the rest' : 'Show everything that was checked (' + rest.length + ' more)', onclick: () => { pcAll = !pcAll; drawPanel(); } })) : null, pcAll ? rest.map(card) : null,
    pc.at ? h('div', { class: 'hint', text: 'A clean result means nothing known was found. A well-hidden keylogger can escape any check like this one.' }) : null);
}
function drawThreat(body, title) {
  title.textContent = 'Link, QR & page safety';
  if (!thrData) { body.append(h('div', { class: 'hint', text: 'Loading…' })); return; }
  body.append(howTo());
  const set = S.settings || {}; const pg = thrData.page;
  const outer = body; body = h('div', {});   // the page checks are collected here and folded below
  if (pg && !pg.trusted) {
    body.append(verdictCard(pg));
    if (pg.verdict !== 'ok') body.append(h('div', { class: 'hint', text: 'Safest: close this tab and open the real site by typing its address yourself. If you already typed a password here, change it on the real site now.' }), h('div', { class: 'row' }, h('button', { class: 'btn dng', text: 'Close this tab', onclick: () => call('threat:leave') }), confirmBtn('I trust this site', 'trust', () => call('threat:trust', pg.host), 'btn')));
  } else body.append(h('div', { class: 'hint', text: pg ? 'You marked this site as trusted.' : 'Nothing to check on this page.' }));
  if (pg && pg.cert) {
    const c = pg.cert; const cls = c.status === 'verified' ? 'ok' : c.status === 'mismatch' || c.status === 'invalid' ? 'danger' : 'ok';
    body.append(h('div', { class: 'sh big', text: 'Connection and certificate' }), h('div', { class: 'vcard ' + (c.status === 'verified' ? 'ok' : cls === 'danger' ? 'danger' : '') }, h('div', { class: 'vh', text: (c.status === 'verified' ? '\u2714 ' : '') + (c.title || 'Certificate') }), c.lines.map(l => h('div', { class: 'hint', text: l })), c.reasons.map(r => h('div', { class: 'warn ' + r.level }, h('b', { text: LV[r.level] + ': ' }), r.text)), c.fingerprint ? h('div', { class: 'hint', style: 'word-break:break-all', text: 'Fingerprint: ' + c.fingerprint.replace(/^sha256\//, '').slice(0, 48) + '\u2026' }) : null));
  }
  if (pg && pg.frames && pg.frames.length) {
    const total = pg.frames.reduce((n, f) => n + f.count, 0);
    body.append(h('div', { class: 'sh big', text: 'Invisible frames on this page (' + total + ')' }), h('div', { class: 'hint', text: 'Frames are web pages shown inside this page. These are 0-size or hidden, so you never see them. They belong to the companies below, and load every time you open the page.' }));
    body.append(h('div', { class: 'row' }, h('button', { class: 'btn', text: thrHl ? 'Hide the outlines again' : 'Show them on the page', title: 'Draws a red dashed box where each hidden frame sits', onclick: () => { thrHl = !thrHl; call('frames:highlight', thrHl).then(n => { toast(thrHl ? (n || 0) + ' hidden frame(s) outlined in red on the page.' : 'Outlines removed.'); drawPanel(); }); } }), h('button', { class: 'btn', text: 'Remove them from this page now', onclick: () => call('frames:remove').then(n => { toast('Removed ' + n + ' hidden frame(s).'); loadThreat(true); }) })));
    for (const f of pg.frames) body.append(h('div', { class: 'item' }, h('div', { class: 'hline' }, h('b', { class: 'hn', text: f.host }), h('span', { class: 'pill', text: f.count + ' frame' + (f.count > 1 ? 's' : '') })),
      f.rule ? h('div', { class: 'hacts' }, h('span', { class: 'pill', style: 'background:#30a46c;color:#fff', text: f.rule === 'block' ? 'blocked from now on' : 'neutralized from now on' }), h('button', { class: 'btn sm', text: 'Allow again', onclick: () => call('host:rule', f.host, 'allow').then(() => loadThreat(true)) }))
        : h('div', { class: 'hacts' }, h('button', { class: 'btn sm', text: 'Block', onclick: () => call('host:rule', f.host, 'block').then(() => loadThreat(true)) }), h('button', { class: 'btn sm', text: 'Redirect to empty', onclick: () => call('host:rule', f.host, 'redirect').then(() => loadThreat(true)) }))));
    body.append(h('div', { class: 'row' }, confirmBtn('Block all of these hosts', 'blkframes', () => call('frames:blockAll', 'block').then(n => { toast('Blocked ' + n + ' host(s) for all future visits. Reload the page.'); loadThreat(true); }))));
  }
  { const pv = !pg || pg.trusted ? 'ok' : (pg.verdict || 'ok'), cv = pg && pg.cert && (pg.cert.status === 'mismatch' || pg.cert.status === 'invalid') ? 'danger' : 'ok';
    outer.append(foldSection('page', 'This page', worstOf([pv, cv]), body), pcSection(set), askSection(set), typedSection(set), trustSection(set)); body = outer; }
  body.append(h('div', { class: 'sh big', text: 'Check a link or QR text' }), h('div', { class: 'field' }, h('input', { type: 'text', id: 'thrin', placeholder: 'Paste a link or what a QR code says', value: thrCheck, autocomplete: 'off', oninput: e => { thrCheck = e.target.value; }, onkeydown: e => { if (e.key === 'Enter') $('#thrgo').click(); } })),
    h('div', { class: 'row' }, h('button', { class: 'btn', id: 'thrgo', text: 'Check', onclick: () => { if (thrCheck.trim()) call('threat:check', thrCheck).then(() => { thrCheck = ''; loadThreat(); }); } })));
  body.append(h('div', { class: 'sh big', text: 'Read a QR code or analyze an image' }), h('div', { class: 'hint', text: 'Shows exactly what is hidden inside and where it leads, and checks it. Right-click any image on a page for “Analyze image”.' }),
    h('div', { class: 'row' }, h('button', { class: 'btn', text: 'Scan this page', onclick: () => call('qr:page').then(loadThreat) }), h('button', { class: 'btn', text: 'Open image file…', onclick: () => call('qr:file').then(loadThreat) }), h('button', { class: 'btn', text: 'Clipboard image', onclick: () => call('qr:clipboard').then(loadThreat) })));
  body.append(h('div', { class: 'sh big', text: 'Check a suspicious email (DocuSign, password expiry, invoices)' }), h('div', { class: 'hint', text: 'Save the message as an .eml file (Gmail: three dots, Download message; Outlook: File, Save As) and open it here. Silos checks the sender, whether the sending server belongs to DocuSign, every link, button and hidden link, attachments and QR codes. Nothing is opened or sent to the sender.' }), h('div', { class: 'row' }, h('button', { class: 'btn', text: 'Open email file\u2026', onclick: () => call('mail:file').then(() => loadThreat(true)) })));
  const res = (thrData.results || []).filter(r => !(thrData.results || []).some(i => i.qr && i.qr.includes(r.id)));
  /* the results, kept apart: links, QR codes, pictures (the page itself is "This page" above) */
  const isQr = r => !r.image && (r.source.startsWith('what') || /image|clipboard|\./.test(r.source));
  const seenTxt = new Set(); const links = res.filter(r => !r.image && !isQr(r) && !seenTxt.has(r.text) && seenTxt.add(r.text)), qrs = res.filter(isQr), pics = res.filter(r => r.image);
  const block = (key, name, note, list, vOf) => { if (!list.length) return; body.append(foldSection(key, name + ' (' + list.length + ')', worstOf(list.map(vOf)), ...(note ? [h('div', { class: 'hint', text: note })] : []), ...list.slice(0, 8).map(resultCard))); };
  block('links', 'Links checked', '', links, r => r.verdict || 'ok');
  block('qr', 'QR codes found', 'Only square QR codes can be read, not ordinary striped barcodes.', qrs, r => r.verdict || 'ok');
  block('pics', 'Pictures analyzed', '', pics, imgVerdict);
  if (!res.length) body.append(h('div', { class: 'hint', text: 'No links, QR codes or pictures checked yet. Click and hold a link, picture or email address to check it. For a QR code on screen, right-click the page and choose \u201cScan this page for QR codes\u201d.' }));
  if (res.length) body.append(h('div', { class: 'row' }, h('button', { class: 'btn', text: 'Clear results', onclick: () => { call('threat:clear').then(loadThreat); } })));
  body.append(h('div', { class: 'sh big', text: 'Settings and threat lists' }), sw('Check pages automatically', 'Looks for fake sign-in pages, look-alike addresses and hidden tricks, and opens this panel when something looks wrong.', set.threatCheck !== false, v => call('settings:set', { threatCheck: v })),
    sw('Download public threat lists', 'Fetches public lists of phishing and malware sites (OpenPhish, URLhaus, the malware-filter project, and Spamhaus DROP for criminal server networks) when Silos starts and every couple of hours while it is open. Pages are checked on your computer; the sites you visit are never sent anywhere.', set.threatFeeds !== false, v => call('settings:set', { threatFeeds: v })));
  const keyIn = h('input', { type: 'password', id: 'abkey', autocomplete: 'off', placeholder: S.settings.abuseKey ? 'A key is saved' : 'Paste your Auth-Key' });
  const keySend = v => call('feeds:key', v).then(r => { keyIn.value = ''; if (r) toast(r.msg); loadThreat(); });
  body.append(h('div', { class: 'field' }, h('label', { for: 'abkey', text: 'abuse.ch Auth-Key (optional)' }), keyIn), h('div', { class: 'row' }, h('button', { class: 'btn sm', text: 'Save key', onclick: () => { if (keyIn.value.trim()) keySend(keyIn.value); } }), S.settings.abuseKey ? h('button', { class: 'btn sm', text: 'Remove key', onclick: () => keySend('') }) : null), h('div', { class: 'hint', text: 'Adds URLhaus straight from abuse.ch: everything active now and everything from the last 30 days (about 180 MB a day). The key is stored encrypted on this computer and sent only to abuse.ch.' }));
  body.append(h('div', { class: 'hint', text: 'To get a key (free): 1. Open auth.abuse.ch and sign in. 2. Create an Auth-Key and copy it. 3. Paste it above and click Save key. The lists are large, so pages may load slowly while they download. After that they update daily, only while your computer is not in use. To update them now, click Update lists now below.' }), h('div', { class: 'row' }, h('button', { class: 'btn sm', text: 'Open auth.abuse.ch', onclick: () => call('tab:new', { url: 'https://auth.abuse.ch/' }) })));
  if (thrData.feeds.note) body.append(h('div', { class: 'hint', text: thrData.feeds.note }));
  const fs_ = thrData.feeds; body.append(h('div', { class: 'hint', text: fs_.updated ? 'Lists updated ' + new Date(fs_.updated).toLocaleString() + ': ' + fs_.lists.map(l => l.id + ' (' + l.count + ')').join(', ') : 'Lists not downloaded yet.' }), h('div', { class: 'row' }, h('button', { class: 'btn', text: thrBusy ? 'Updating…' : 'Update lists now', onclick: () => { thrBusy = true; drawPanel(); call('threat:feeds:update').then(r => { thrBusy = false; if (r && r.error) toast('Could not update: ' + r.error); loadThreat(); }); } })));
}
let thrBusy = false, thrHl = false;

/* ---- Containers, labels, vault, guard ---- */
let cirData = null, vaultData = null, vaultText = '';
function loadCircles(f) { if (pressed && f !== true) return; Promise.all([call('guard:get'), call('vault:get')]).then(([g, v]) => { if (panel === 'circles') { const j = JSON.stringify([g, v]); if (j !== (cirData && cirData._j)) { g._j = j; cirData = g; vaultData = v; schedulePanel(); } } }); }
const LABCOL = { public: '#7c8798', internal: '#2f6fed', confidential: '#f5a524', restricted: '#e5484d' };
function drawCircles(body, title) {
  title.textContent = 'Containers & guard';
  if (!cirData) { body.append(h('div', { class: 'hint', text: 'Loading…' })); return; }
  const g = cirData, v = vaultData;
  body.append(h('div', { class: 'hint', text: 'Every tab is a sealed silo. Tabs in the same container share sign-ins and can pass things to each other through an encrypted vault. No page can add itself to a container: only you can, here. Anything that tries is logged below.' }));
  body.append(h('button', { class: 'gh', type: 'button', 'aria-expanded': String(guardOpen.containers), title: guardOpen.containers ? 'Click to fold' : 'Click to unfold', onclick: () => { guardOpen.containers = !guardOpen.containers; schedulePanel(); } }, h('span', { class: 'gcaret', text: guardOpen.containers ? '\u25BE' : '\u25B8' }), h('b', { text: 'Containers' }), h('span', { class: 'gcount', text: String(g.containers.length) })));
  if (guardOpen.containers) for (const c of g.containers) body.append(h('div', { class: 'ccard' }, h('span', { class: 'cdot', style: 'background:' + c.color }), h('b', { text: c.name }), h('span', { class: 'hint', text: c.tabs + (c.tabs === 1 ? ' tab' : ' tabs') }), h('span', { class: 'cbtns' }, c.name === 'Microsoft 365' || c.name === 'Google' ? null : h('button', { class: 'btn', type: 'button', text: 'Rename…', onclick: () => renameContainer(c.name) }), h('button', { class: 'btn', type: 'button', text: 'Delete…', title: 'Sign out of everything in it and erase its saved data', onclick: () => call('container:delete', c.name).then(r => { if (r && r.ok) { toast('Container deleted'); loadCircles(true); } else if (r && r.msg) toast(r.msg); }) }))
  ));
  body.append(h('div', { class: 'sh big', text: 'Encrypted vault' }));
  if (!v || !v.container) body.append(h('div', { class: 'hint', text: 'This tab is an isolated silo, so it has no vault. Move it into a container above, or open a container tab, to share text with other tabs in the same container.' }));
  else {
    body.append(h('div', { class: 'hint', text: 'Container: ' + v.container + ' · ' + v.rule + ' Stored encrypted (AES-256-GCM) in memory. Only tabs in this container can read it back. Tabs in other containers or isolated silos cannot see it exists.' }),
      h('div', { class: 'row' }, h('button', { class: 'btn', text: 'Send page selection here', onclick: () => call('vault:putSelection').then(r => { if (r && r.error) toast(r.error); loadCircles(); }) })),
      h('div', { class: 'field' }, h('input', { type: 'text', id: 'vtxt', placeholder: 'Or type something to share with this container', value: vaultText, autocomplete: 'off', oninput: e => { vaultText = e.target.value; } })), h('div', { class: 'row' }, h('button', { class: 'btn', text: 'Store', onclick: () => { call('vault:putText', vaultText).then(r => { if (r && r.error) toast(r.error); else vaultText = ''; loadCircles(); }); } })));
    if (!v.items.length) body.append(h('div', { class: 'hint', text: 'Nothing stored.' }));
    for (const i of v.items) body.append(h('div', { class: 'item' }, h('div', { class: 'hrow' }, h('span', { class: 'chip s ' + i.label, text: i.label[0].toUpperCase() }), h('span', { text: ' ' + i.preview })), h('div', { class: 'hint', text: (i.from ? 'from ' + i.from + ' · ' : '') + 'expires ' + new Date(i.expiresAt).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) }), h('div', { class: 'row' }, h('button', { class: 'btn', text: 'Paste into this page', onclick: () => call('vault:paste', i.id) }), h('button', { class: 'btn', text: 'Delete', onclick: () => call('vault:remove', i.id).then(loadCircles) }))));
  }
  const cross = g.log.filter(e => e.status), other = g.log.filter(e => !e.status);
  const now = Date.now(), hlInfo = now < guardInfoUntil, hlGid = now < guardFocus.until ? guardFocus.gid : 0;
  body.append(h('div', { class: 'sh big', text: 'Tabs reaching for other tabs' }));
  body.append(h('div', { class: 'rescard guardinfo' + (hlInfo ? ' hl' : ''), id: 'guardinfo' },
    h('b', { text: 'What this means' }),
    h('div', { class: 'hint', text: 'Sometimes a page tries to open another tab, or to talk to its other tabs, without you asking. Silos watches for this and tells you, because the other tab could be one of yours that is signed in, or a lookalike page.' }),
    h('div', { class: 'hint', text: 'Blocked: Silos stopped it. Nothing was opened and the page could not reach the other tab. This is the default.' }),
    h('div', { class: 'hint', text: 'Allowed once: you chose to let it through, once. The page it wanted opens in its own isolated tab: it cannot see this page\u2019s sign-ins or cookies and cannot talk to it. Nothing is remembered, so the next attempt is blocked again.' }),
    h('div', { class: 'hint', text: 'Trusted providers: Microsoft, Google and Salesforce pages opening their own sign-in and hand-off windows over https are let through and only listed here, with no alert. Other sites are never trusted this way, and a Restricted container never opens tabs by itself.' }),
    h('div', { class: 'hint', text: 'Contained: a page asking for a channel to its own site\u2019s tabs. It can only reach tabs of the same site inside the same container, never your other containers, so there is nothing to allow. Many sites do this (Microsoft sign-in, for one), so it is only listed here, with no alert.' }),
    h('div', { class: 'hint', text: 'This list is kept only in memory and is cleared when Silos closes.' })));
  const entry = (e, allowed) => h('div', { class: 'rescard gentry' + (hlGid === e.id ? ' hl' : ''), 'data-gid': e.id },
    h('div', null, h('b', { text: e.tabTitle || e.host || 'A tab' }), h('span', { class: 'hint', text: ' \u00b7 ' + (e.host || '') + ' \u00b7 ' + (e.containerName || 'Isolated') })),
    h('div', { class: 'hint', text: 'Tried to ' + (e.what || e.text) + '.' }),
    h('div', { class: 'hint', text: 'Risk: ' + (e.risk || '') }),
    e.url ? h('div', { class: 'hint', text: 'Address: ' + e.url.slice(0, 140) }) : null,
    e.status === 'trusted' ? h('div', { class: 'hint', text: 'Opened automatically at ' + new Date(e.t).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) + ': both pages belong to ' + (e.provider || 'a trusted provider') + '.' })
      : allowed ? h('div', { class: 'hint', text: 'Allowed once at ' + new Date(e.decidedAt || e.t).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) + '. Opened in its own isolated tab.' })
      : e.status === 'blocked' && e.canOpen ? h('div', { class: 'row' }, h('button', { class: 'btn', type: 'button', text: 'Allow once', title: 'Opens the page in its own isolated tab', onclick: () => guardAllow(e.id).then(() => loadCircles(true)) })) : null);
  /* collapsible lists: a click on the heading folds or unfolds it; one that holds the entry you came for opens by itself */
  const group = (key, title, list, allowed, empty) => {
    if (guardScroll && list.some(e => e.id === hlGid)) guardOpen[key] = true;
    const open = guardOpen[key];
    body.append(h('button', { class: 'gh', type: 'button', 'aria-expanded': String(open), title: open ? 'Click to fold' : 'Click to unfold', onclick: () => { guardOpen[key] = !guardOpen[key]; schedulePanel(); } }, h('span', { class: 'gcaret', text: open ? '\u25be' : '\u25b8' }), h('b', { text: title }), h('span', { class: 'gcount', text: String(list.length) })));
    if (!open) return;
    if (!list.length) body.append(h('div', { class: 'hint', text: empty }));
    for (const e of list) body.append(entry(e, allowed));
  };
  group('blocked', 'Blocked', cross.filter(e => e.status === 'blocked'), false, 'Nothing blocked.');
  group('allowed', 'Allowed once', cross.filter(e => e.status === 'allowed'), true, 'Nothing allowed.');
  group('trusted', 'Trusted providers (opened automatically)', cross.filter(e => e.status === 'trusted'), false, 'Nothing.');
  group('contained', 'Contained', cross.filter(e => e.status === 'contained'), false, 'Nothing.');
  body.append(h('div', { class: 'sh big', text: 'Other things pages tried' }));
  if (!other.length) body.append(h('div', { class: 'hint', text: 'Nothing so far.' }));
  for (const e of other) body.append(h('div', { class: 'warn ' + (/clipboard|screen/.test(e.kind) ? 'high' : 'warn') }, h('b', { text: (e.host || 'A page') + ': ' }), e.text, e.detail ? h('div', { class: 'hint', text: e.detail }) : null));
  if (guardScroll) { guardScroll = false; setTimeout(() => { const t = body.querySelector(hlInfo ? '#guardinfo' : '.gentry.hl') || body.querySelector('#guardinfo'); if (t) t.scrollIntoView({ block: 'center', behavior: 'smooth' }); }, 60); }
  if (g.log.length) body.append(h('div', { class: 'row' }, h('button', { class: 'btn', text: 'Clear log', onclick: () => call('guard:clear').then(loadCircles) })));
  body.append(sw('Protect Google sign-ins automatically', 'Moves Gmail and Google sign-in into their own "Google" container the moment they start, apart from your other tabs.', g.protectGoogle !== false, v2 => call('settings:set', { protectGoogle: v2 })));
  body.append(sw('Protect Microsoft 365 sign-ins automatically', 'Moves any Office 365 / Outlook / SharePoint / Entra sign-in into its own "Microsoft 365" container the moment it starts, and asks you before an app outside Microsoft can sign in with it.', g.protectM365, v2 => call('settings:set', { protectM365: v2 })));
  body.append(h('div', { class: 'row' }, h('button', { class: 'btn sm', text: 'Forget apps added to Microsoft 365', onclick: () => call('sso:forget') })));
}
/* ---- Microsoft 365 tokens ---- */
let tokData = null;
function loadTok(f) { if (pressed && f !== true) return; call('m365:get').then(r => { if (r && panel === 'm365') { const j = JSON.stringify(r); if (j !== (tokData && tokData._j)) { r._j = j; tokData = r; schedulePanel(); } } }); }
const PWR = { critical: 'Full access', high: 'Powerful', medium: 'Moderate', low: 'Minor' };
/* one section per sign-in: the answers in plain words, the technical part behind "More details" */
const when = ms => new Date(ms).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' });
function tokenCard(t) {
  const key = 'tok:' + t.id, more = key + ':more', open = !!thrOpen[more], care = key + ':care', cOpen = !!thrOpen[care], ad = t.advice, bul = l => l.map(x => h('div', { class: 'hint', text: '\u2022 ' + x })), ends = t.expires ? when(t.expires) : t.type === 'cookie' ? 'when the browser session ends' : 'not shown', iso = t.container === 'iso';
  const access = [...t.tabs.map(x => h('div', { text: '\u2022 ' + (x.title || x.host) + (x.host && x.title !== x.host ? ' (' + x.host + ')' : '') })), !t.tabs.length ? h('div', { text: t.ended ? 'None any more.' : 'No open tab is on ' + t.host + ' now.' }) : null,
    t.ended ? null : h('div', { class: 'hint', text: iso ? 'Isolated tab: no other tab can use it.' : (t.others ? t.others + ' other open ' + (t.others === 1 ? 'tab' : 'tabs') + ' in this silo could use it by opening ' + t.host + '.' : 'Any tab you open in this silo can use it on ' + t.host + '.') + ' Tabs in other silos cannot.' })];
  const q = (name, ...kids) => h('div', { class: 'tokq' }, h('div', { class: 'sh', text: name }), ...kids);
  return foldSection(key, t.title + (t.names && t.names.length && !t.sure ? ' \u2013 ' + t.host : ''), t.ended ? 'none:' + (t.ended === 'expired' ? 'Expired' : 'Not in use') : t.theft.level === 'easy' && t.type === 'cookie' && t.sure ? 'suspicious' : 'none:' + (t.sure ? PWR[t.power] : 'Maybe'),
    t.type === 'cookie' ? h('div', { text: t.what }) : null, t.user ? h('div', { class: 'hint', text: 'Signed in as ' + t.user }) : null,
    q('Who issued it', h('div', { text: t.issuer + (t.host ? ' (' + (t.type === 'cookie' ? 'set for ' : 'used by ') + t.host + ')' : '') })),
    q('What type it is', h('div', { text: t.typeName + '. ' + t.kindText })),
    q('Which tabs have access', ...access),
    q('Is the session on this computer?', h('div', { text: t.ended === 'gone' ? 'The page that held it is closed. It may still be valid until ' + ends + '.' : (t.disk ? 'Yes, saved here in the \u201c' + t.containerName + '\u201d silo. It is still there after you close Silos.' : 'Yes, but only while Silos is open' + (iso ? ', and it is erased when the tab closes.' : '.')) + ' Ends: ' + ends + '.' })),
    q('Can it be stolen?', h('div', null, h('b', { text: t.theft.short + '. ' })), ...t.theft.how.map(x => h('div', { class: 'hint', text: '\u2022 ' + x }))),
    q('Is it phishing-resistant?', h('div', null, h('b', { text: 'The sign-in: ' }), t.method.text), h('div', null, h('b', { text: 'The ' + (t.type === 'cookie' ? 'cookie' : 'token') + ' itself: ' }), t.bound ? 'Yes. A copy does not work without its key.' : 'Not that Silos can see. A stolen copy skips the sign-in, even a passkey.')),
    h('div', { class: 'row' }, h('button', { class: 'btn sm', type: 'button', 'aria-expanded': String(cOpen), text: cOpen ? 'Hide protection tips' : 'How to protect it', onclick: () => { thrOpen[care] = !cOpen; schedulePanel(); } }),
      h('button', { class: 'btn sm', type: 'button', 'aria-expanded': String(open), text: open ? 'Fewer details' : 'More details', onclick: () => { thrOpen[more] = !open; schedulePanel(); } })),
    cOpen ? h('div', { class: 'tokcare' }, q('How to protect it', ...bul(ad.protect)), ad.stolen.length ? q('If you think it was stolen', ...bul(ad.stolen)) : null, ad.page ? h('div', { class: 'row' }, h('button', { class: 'btn sm', type: 'button', text: 'Open ' + ad.page.name, onclick: () => call('tab:new', { url: ad.page.url }) })) : null, ad.admin.length ? q('For your administrator (Microsoft Entra)', ...bul(ad.admin)) : null) : null,
    open ? h('div', null, kv([['Silo', t.containerName], ...(t.names.length ? [['Cookie name', t.names.join(', ')]] : []), ...(t.issuedBy ? [['Issuer address', t.issuedBy]] : []), ...(t.app ? [['Issued to app', t.app]] : []), ...(t.tenant ? [['Tenant ID', t.tenant]] : []), ...(t.issuedAt ? [['Issued', when(t.issuedAt)]] : []), ['Ends', ends], ...(t.ip ? [['IP address', t.ip]] : []), ...(t.amr && t.amr.length ? [['Method codes', t.amr.join(', ')]] : []),
      ...(t.type === 'cookie' ? [['HttpOnly', t.httpOnly ? 'Yes: page scripts cannot read it' : 'No: page scripts can read it'], ['Secure', t.secure ? 'Yes: only sent over https' : 'No'], ['SameSite', { strict: 'Strict: not sent from other sites', lax: 'Lax: from other sites only when you follow a link', no_restriction: 'None: also sent from other sites' }[t.sameSite] || 'not set']] : [['Kept in', { local: 'the site\u2019s storage, saved', session: 'the tab\u2019s own storage', memory: 'not found in storage, seen in use' }[t.store] || t.store]])]),
      t.scopes && t.scopes.length ? h('div', { class: 'sh', text: 'What it allows' }) : null, ...(t.scopes || []).map(sc => h('div', { class: 'hint', text: '\u2022 ' + sc.name + ': ' + sc.text }))) : null);
}
const whyOpen = new Set();   // which "Details" the reader has unfolded, kept while the panel redraws
const whyBox = e => { const w = e.detail && e.detail.why; if (!w) return null;
  return h('details', { class: 'cs', open: whyOpen.has(e.id), ontoggle: ev => { if (ev.target.isConnected) whyOpen[ev.target.open ? 'add' : 'delete'](e.id); } }, h('summary', { text: 'Details' }),
    h('div', { class: 'sh', text: 'What tried it' }), h('div', { text: w.how }), kv(w.rows),
    h('div', { class: 'sh', text: 'What it was trying to do' }), h('div', { text: w.goal }),
    h('div', { class: 'sh', text: 'Script or code used' }), w.code.length ? w.code.map(c => [h('div', { class: 'hint', text: c.k + ':' }), h('pre', { class: 'src', tabindex: '0' }, c.text)]) : h('div', { class: 'hint', text: 'No code naming that address was found in the page. It was most likely a redirect sent by a server, or a script file that was not read.' }));
};
function drawM365(body, title) {
  title.textContent = 'Sign-ins and tokens';
  if (!tokData) { body.append(h('div', { class: 'hint', text: 'Loading…' })); return; }
  body.append(h('div', { class: 'hint', text: 'Sign-ins to Microsoft 365 are moved into the "' + tokData.container + '" container before you type anything, so tabs outside it cannot see them. The token values themselves are never shown here.' }));
  const bad = tokData.log.filter(x => x.level !== 'info');
  body.append(h('div', { class: 'sh big', text: 'Warnings and blocked theft attempts' }));
  if (!bad.length) body.append(h('div', { class: 'hint', text: 'None. Nothing has tried to take or misuse your tokens.' }));
  for (const e of bad) {
    const d = e.detail || {}; const card = h('div', { class: 'warn ' + (e.level === 'high' ? 'high' : 'warn') }, h('b', { text: (e.level === 'high' ? 'Serious: ' : 'Warning: ') }), e.text, h('div', { class: 'hint', text: new Date(e.t).toLocaleTimeString() + (e.host ? ' · on ' + e.host : '') }));
    if (d.scopes && d.scopes.length) for (const sc of d.scopes) card.append(h('div', { class: 'hint', text: '• ' + sc.name + ': ' + sc.text }));
    if (d.redirectHost) card.append(h('div', { class: 'hint', text: 'Would send the result to: ' + d.redirectHost }));
    const why = whyBox(e); if (why) card.append(why); body.append(card);
  }
  const info = tokData.log.filter(x => x.level === 'info'); for (const e of info.slice(0, 3)) body.append(h('div', { class: 'hint', text: '• ' + e.text }));
  const si = tokData.signins || { active: [], ended: [] }, sure = si.active.filter(t => t.sure), maybe = si.active.filter(t => !t.sure), by = new Map();
  for (const t of sure) by.set(t.issuer, [...(by.get(t.issuer) || []), t]);
  body.append(h('div', { class: 'sh big', text: 'Active sign-ins (' + sure.length + ')' }), h('div', { class: 'hint', text: 'Click one to see who issued it, which tabs can use it and whether it can be stolen. Only sign-ins inside Silos are listed, not those in other browsers or on other devices. Tokens a site hides in its own way cannot be seen.' }));
  if (!sure.length) body.append(h('div', { class: 'hint', text: 'None found.' }));
  for (const [who, list] of [...by].sort((a, b) => (b[0] === 'Microsoft') - (a[0] === 'Microsoft') || a[0].localeCompare(b[0]))) body.append(h('div', { class: 'sh', text: who + ' (' + list.length + ')' }), ...list.map(tokenCard));
  const codes = tokData.codes || [];
  if (maybe.length) body.append(foldSection('tokmaybe', 'Possible sign-ins on other sites (' + maybe.length + ')', 'none:Maybe', h('div', { class: 'hint', text: 'Judged by name only. Some just number visitors who never signed in.' }), ...maybe.map(tokenCard)));
  if (si.ended.length || codes.length) body.append(foldSection('tokended', 'Ended, expired or used once (' + (si.ended.length + codes.length) + ')', 'none:Ended', ...codes.map(c => h('div', { class: 'item' }, h('b', { text: c.title }), h('div', { class: 'hint', text: c.via + ' \u00b7 ' + when(c.t) }), h('div', { class: 'hint', text: (c.lines || [])[0] || '' }))), ...si.ended.map(tokenCard)));
  body.append(h('div', { class: 'hint', text: 'Worried that one was stolen? Sign out on that site, then use its \u201csign out everywhere\u201d option and change your password. Closing the tab does not cancel a stolen copy.' }));
  body.append(h('div', { class: 'row' }, h('button', { class: 'btn', text: 'Clear warnings and ended ones', onclick: () => call('m365:clear').then(() => loadTok(true)) })));
}

let toolsInfo = null, lastFinished = null, grpIn = '', grpRen = '';
const dlPct = d => d.total > 0 ? Math.min(100, Math.round(d.received / d.total * 100)) : 0;
const dlVerify = {};
function dlItem(d) {
  if (d.kind === 'record' && d.state === 'progressing') return h('div', { class: 'item' }, h('b', { text: d.name }), h('div', { class: 'hint', text: 'Recording · ' + fmt(d.received) }), h('div', { class: 'row' }, h('button', { class: 'btn dng', text: 'Stop and save', onclick: () => call('rec:stop', d.id) })));
  const pct = dlPct(d);
  const done = d.state === 'completed' && ['file', 'media', 'record'].includes(d.kind) && d.path, vr = dlVerify[d.id];
  return h('div', { class: 'item' }, done ? h('a', { href: '#', class: 'dlname', title: 'Open this file', style: 'font-weight:700;word-break:break-all', text: d.name, onclick: e => { e.preventDefault(); call('download:open', d.id).then(r => { if (r && r.msg) toast(r.msg); }); } }) : h('b', { text: d.name }),
    h('div', { class: 'hint', text: d.state === 'completed' ? 'Done' + (d.total > 100 ? ' · ' + fmt(d.total) : '') : d.state === 'cancelled' ? 'Cancelled. Partial data was removed.' : d.state === 'progressing' ? (d.kind === 'media' ? (d.total > 0 ? pct + '%' : 'Working…') : fmt(d.received) + (d.total > 0 ? ' of ' + fmt(d.total) + ' (' + pct + '%)' : '')) : d.state }),
    d.error ? h('div', { class: 'warn', text: d.error }) : null,
    d.state === 'progressing' || d.state === 'paused' ? h('div', { class: 'bar' }, h('i', { style: 'width:' + pct + '%' })) : null,
    vr === 'busy' ? h('div', { class: 'hint', text: 'Checking the fingerprint\u2026' }) : vr && vr.msg ? h('div', { class: 'warn ' + (vr.verdict === 'match' ? '' : vr.verdict === 'nomatch' ? 'high' : 'warn'), style: 'user-select:text', text: (vr.verdict === 'match' ? 'OK: ' : vr.verdict === 'nomatch' ? 'WARNING: ' : '') + vr.msg }) : null,
    vr && vr.sha ? h('div', { class: 'hint', style: 'user-select:text;word-break:break-all', text: 'SHA-256: ' + vr.sha }) : null,
    h('div', { class: 'row' }, done ? h('button', { class: 'btn pri', text: 'Open', title: 'Open or run this file', onclick: () => call('download:open', d.id).then(r => { if (r && r.msg) toast(r.msg); }) }) : null, done ? h('button', { class: 'btn', text: 'Verify', title: 'Compare its SHA-256 with the official one on GitHub (Silos downloads)', onclick: () => { dlVerify[d.id] = 'busy'; drawPanel(); call('download:verify', d.id).then(r => { dlVerify[d.id] = r; drawPanel(); }); } }) : null, d.state === 'completed' ? h('button', { class: 'btn', text: '\u{1F4C1} Show in folder', title: 'Show in folder', onclick: () => call('download:show', d.id).then(r => r === 'folder' && toast('Opened the Downloads folder')) }) : null,
      d.state === 'progressing' || d.state === 'paused' ? h('button', { class: 'btn dng', text: 'Cancel', onclick: () => call('download:cancel', d.id) }) : null));
}
/* ---- record what the tab in front shows and plays ---- */
const recorders = new Map();
let recMode = 'tab';
async function startRecording(audioOnly) {
  if (!audioOnly && recMode !== 'tab') {   // an area of the tab, an area of the screen, or the whole screen: recorded by a helper window in the main process
    try {
      if (recMode.endsWith('-area')) { const a = await window.silo.invoke('rec:area', recMode); if (!a) return; }
      const r = await window.silo.invoke('rec:begin', S.activeId, false, S.settings.recVideoFormat, recMode);
      if (r && r.external) toast('Recording. Use the Stop button at the top of the screen, or the panel here.');
    } catch (err) { toast(String(err.message || err).replace(/^Error invoking remote method '[^']+': Error: /, '')); }
    return;
  }
  let id;
  try { const r0 = await window.silo.invoke('rec:begin', S.activeId, !!audioOnly, audioOnly ? S.settings.recSoundFormat : S.settings.recVideoFormat); if (r0 && r0.cancelled) return; id = r0.id; } catch (err) { toast(String(err.message || err).replace(/^Error invoking remote method '[^']+': Error: /, '')); return; }
  let stream;
  try { stream = await navigator.mediaDevices.getDisplayMedia({ video: { width: { max: 1920 }, height: { max: 1080 }, frameRate: { max: 30 } }, audio: true }); } catch (err) { call('rec:end', id, false); toast('Could not capture this tab (' + (err && err.name || 'error') + ').'); return; }
  const out = audioOnly ? new MediaStream(stream.getAudioTracks()) : stream;
  if (audioOnly) stream.getVideoTracks().forEach(tr => tr.stop());
  if (!out.getAudioTracks().length && audioOnly) { stream.getTracks().forEach(tr => tr.stop()); call('rec:end', id, false); toast('This tab is not playing any sound.'); return; }
  const mime = (audioOnly ? ['audio/webm;codecs=opus'] : ['video/webm;codecs=vp9,opus', 'video/webm;codecs=vp8,opus', 'video/webm']).find(m => MediaRecorder.isTypeSupported(m));
  const mr = new MediaRecorder(out, mime ? { mimeType: mime, videoBitsPerSecond: 6000000 } : {});
  let chain = Promise.resolve();
  mr.ondataavailable = e => { if (e.data && e.data.size) chain = chain.then(async () => { await window.silo.invoke('rec:chunk', id, await e.data.arrayBuffer()); }).catch(() => {}); };
  mr.onstop = () => { stream.getTracks().forEach(tr => tr.stop()); recorders.delete(id); chain.then(() => window.silo.invoke('rec:end', id, true)).catch(() => {}); };
  stream.getTracks().forEach(tr => tr.addEventListener('ended', () => { if (mr.state !== 'inactive') mr.stop(); }));
  recorders.set(id, mr); mr.start(1000); toast('Recording. Keep this tab in front, then press Stop and save.');
}
window.silo.on('rec:stop', id => { const mr = recorders.get(id); if (mr && mr.state !== 'inactive') mr.stop(); });
const recording = () => S && S.downloads.find(d => d.kind === 'record' && d.state === 'progressing');

let helperData = null, helperFmt = null, helperBusy = false;
function loadHelper() { helperBusy = true; call('helper:scan').then(d => { helperData = d; helperBusy = false; if (panel === 'helper') drawPanel(); }).catch(() => { helperData = { items: [] }; helperBusy = false; if (panel === 'helper') drawPanel(); }); }
function helperName(m) { try { const p = decodeURIComponent(new URL(m.url).pathname.split('/').filter(Boolean).pop() || ''); return (p || new URL(m.url).hostname).slice(0, 60); } catch (e) { return m.url.slice(0, 60); } }
const fmtDur = s => s >= 3600 ? Math.floor(s / 3600) + ':' + String(Math.floor(s % 3600 / 60)).padStart(2, '0') + ':' + String(s % 60).padStart(2, '0') : Math.floor(s / 60) + ':' + String(s % 60).padStart(2, '0');
const probeRes = new Map(), probeTried = new Set();
function foundRow(m) {
  const stream = m.kind === 'hls', top = stream && m.variants && m.variants[0];
  const pr = probeRes.get(m.url), res = top ? top.height + 'p' : pr ? pr.h + 'p (' + pr.w + '\u00d7' + pr.h + ')' : (m.kind === 'video' && !probeTried.has(m.url) ? '\u2026' : (m.kind === 'audio' ? 'audio' : ''));
  if (m.kind === 'video' && !pr && !probeTried.has(m.url) && probeTried.size < 12) { probeTried.add(m.url); call('helper:probe', m.url).then(x => { if (x) probeRes.set(m.url, x); if (panel === 'media') drawPanel(); }); }
  const sel = stream && m.variants && m.variants.length > 1 ? h('select', { class: 'f fq', 'aria-label': 'Quality', title: 'Quality' }, h('option', { value: '', text: 'Best' }), m.variants.map(v => h('option', { value: String(v.height), text: v.height + 'p' }))) : null;
  const go = () => call('media:download', stream ? { mode: 'hlsq', url: m.url, maxHeight: sel && sel.value ? +sel.value : 0 } : m.kind === 'dash' ? { mode: 'stream', url: m.url } : { mode: 'direct', url: m.url }).then(started);
  return h('div', { class: 'frow', role: 'listitem' },
    h('div', { class: 'fn' }, h('div', { class: 'fname', text: helperName(m), title: m.url }), h('div', { class: 'fmeta', text: [m.kind === 'hls' ? 'stream' : m.kind, m.size ? fmt(m.size) : (m.seconds ? fmtDur(m.seconds) : ''), res].filter(Boolean).join(' \u00b7 ') + (m.live ? ' \u00b7 live' : '') })),
    sel, m.live ? h('span', { class: 'hint', text: 'live' }) : h('button', { class: 'btn pri', type: 'button', text: 'Download', onclick: go }));
}
function started(r) { if (r && r.ok) toast('Download started. Progress is shown here and on the download button.'); }   // only when it really started: a refusal shows its own message
/* ---- mix audio and video ---- */
const mix = { video: null, audio: null, mode: 'replace', volume: 100, extra: { video: [], audio: [] } };
function mixSection() {
  const done = S.downloads.filter(d => d.state === 'completed' && d.path);
  const pickSel = kind => {
    const cur = mix[kind]; const sel = h('select', { class: 'field', 'aria-label': kind === 'video' ? 'Video file' : 'Audio file' });
    sel.append(h('option', { value: '', text: kind === 'video' ? 'Video: choose…' : 'Audio: choose…' }));
    for (const d of done) sel.append(h('option', { value: 'id:' + d.id, text: d.name, selected: cur && cur.id === d.id }));
    for (const x of mix.extra[kind]) sel.append(h('option', { value: 'tk:' + x.token, text: x.name, selected: cur && cur.token === x.token }));
    sel.append(h('option', { value: 'pick', text: 'Browse for a file…' }));
    sel.onchange = async () => {
      const v = sel.value;
      if (v === 'pick') { const r = await call('media:pick', kind); if (r) { mix.extra[kind].push(r); mix[kind] = { token: r.token }; } else sel.value = cur ? (cur.id ? 'id:' + cur.id : 'tk:' + cur.token) : ''; }
      else if (v.startsWith('id:')) mix[kind] = { id: +v.slice(3) }; else if (v.startsWith('tk:')) mix[kind] = { token: v.slice(3) }; else mix[kind] = null;
      drawPanel();
    };
    return sel;
  };
  const ready = mix.video && mix.audio;
  return h('div', { class: 'sec' }, h('h3', { text: 'Mix audio and video' }),
    h('div', { class: 'hint', text: 'Combine a video file and an audio file into one new file. The originals are not changed.' }),
    pickSel('video'), pickSel('audio'),
    seg([['replace', 'Replace the sound'], ['blend', 'Blend with original sound']], mix.mode, v => { mix.mode = v; drawPanel(); }),
    h('div', { class: 'hint', text: mix.mode === 'replace' ? 'The new audio plays instead of the video’s own sound.' : 'The video’s own sound and the new audio play together.' }),
    h('div', { class: 'field' }, h('label', { for: 'mixvol', text: 'New audio volume: ' + mix.volume + '%' }), h('input', { type: 'range', id: 'mixvol', min: '10', max: '200', step: '10', value: String(mix.volume), oninput: e => { mix.volume = +e.target.value; e.target.previousSibling.textContent = 'New audio volume: ' + mix.volume + '%'; } })),
    h('button', { class: 'btn pri', disabled: !ready, text: 'Mix into one file', onclick: () => call('media:mix', { video: mix.video, audio: mix.audio, mode: mix.mode, volume: mix.volume }).then(r => r && r.ok && toast('Mixing started')) }),
    h('div', { class: 'hint', text: 'The result is saved in your Downloads folder as mixed-….mp4. The video picture is copied without re-encoding; the sound is saved as AAC.' }));
}
function loadTools() { call('tools:status').then(s => { toolsInfo = s; if (panel === 'media') drawPanel(); }); }
/* ---- shared helpers for the day-grouped panels ---- */
let histData = null, histQuery = '', hqT = null, repDays = null, armedKey = null, armedT = null; const openKeys = new Map();
const hostOfUrl = u => { try { return new URL(u).hostname; } catch (e) { return u; } };
const ymd = d => d.getFullYear() + '-' + String(d.getMonth() + 1).padStart(2, '0') + '-' + String(d.getDate()).padStart(2, '0');
function dayLabel(day) { const now = new Date(); if (day === ymd(now)) return 'Today'; if (day === ymd(new Date(now.getTime() - 864e5))) return 'Yesterday'; return new Date(day + 'T12:00:00').toLocaleDateString(undefined, { weekday: 'long', month: 'long', day: 'numeric', year: 'numeric' }); }
function dayGroup(key, label, summary, defOpen, body) {
  const open = openKeys.has(key) ? openKeys.get(key) : defOpen;
  const toggle = () => { openKeys.set(key, !open); drawPanel(); };
  return h('div', { class: 'dayg' }, h('div', { class: 'dayhead', role: 'button', tabindex: '0', 'aria-expanded': String(open), onclick: toggle, onkeydown: e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); toggle(); } } },
    h('span', { class: 'chev', text: open ? '▾' : '▸' }), h('span', { class: 'dl', text: label }), h('span', { class: 'ds', text: summary })), open ? h('div', { class: 'daybody' }, body) : null);
}
/* Destructive buttons ask twice: first tap arms it, second tap within 4 seconds does it. */
function confirmBtn(label, key, action, cls) {
  return h('button', { class: (cls || 'btn') + (armedKey === key ? ' armed' : ''), text: armedKey === key ? 'Tap again to confirm' : label, onclick: () => {
    if (armedKey === key) { clearTimeout(armedT); armedKey = null; action(); }
    else { armedKey = key; clearTimeout(armedT); armedT = setTimeout(() => { armedKey = null; if (S && S.panelOpen) drawPanel(); }, 4000); drawPanel(); } } });
}
let ownBusy = false;
function ownerButton(rows) {
  const ask = rows.filter(x => x.info && x.info.canLookup).map(x => x.host); if (!ask.length && !ownBusy) return null;
  return h('div', null, h('div', { class: 'row' }, h('button', { class: 'btn', id: 'ownlook', disabled: ownBusy, text: ownBusy ? 'Looking up\u2026' : 'Look up unknown owners (' + ask.length + ')', onclick: () => { ownBusy = true; drawPanel(); call('owner:lookup', ask).then(r => { ownBusy = false; if (r) toast(r.done + (r.done === 1 ? ' name' : ' names') + ' looked up' + (r.failed ? ', ' + r.failed + ' did not answer. Try again later.' : '.')); loadReport(); }); } })),
    h('div', { class: 'hint', text: 'Asks the public registry of web names (rdap.org) who registered them. It gets only the site names, such as example.com, up to 25 at a time. Silos remembers the answers.' }));
}
function hostRow(x) {
  const i = x.info; const RK = { low: 'Low risk', med: 'Worth a look', high: 'Higher risk' };
  const tip = i ? h('div', { class: 'tipbox ' + i.risk, role: 'tooltip' }, h('div', { class: 'th', text: i.name + ' \u00b7 ' + i.cat }), h('div', { text: i.what }), i.lines.map(l => h('div', { class: 'tl', text: l })), h('div', { class: 'tr', text: RK[i.risk] })) : null;
  const canAct = x.party !== 'first' && !x.local;
  const rule = (r) => call('host:rule', x.host, r).then(() => { if (panel === 'privacy') loadReport(); });
  const acts = !canAct ? null : x.rule ? h('div', { class: 'hacts' }, h('span', { class: 'pill', style: 'background:#30a46c;color:#fff', text: x.rule === 'block' ? 'blocked from now on' : 'neutralized from now on' }), h('button', { class: 'btn sm', text: 'Allow again', onclick: e => { e.stopPropagation(); rule('allow'); } }))
    : h('div', { class: 'hacts' }, h('button', { class: 'btn sm', title: 'Stop every future request to ' + x.host + ' from any tab', text: 'Block', onclick: e => { e.stopPropagation(); rule('block'); } }),
      h('button', { class: 'btn sm', title: 'Answer future requests to ' + x.host + ' with an empty harmless reply, so pages keep working but nothing is sent', text: 'Redirect to empty', onclick: e => { e.stopPropagation(); rule('redirect'); } }));
  return h('div', { class: 'item hasTip', tabindex: '0', 'aria-label': i ? i.name + '. ' + i.what + ' ' + i.lines.join(' ') : x.host },
    h('div', { class: 'hline' }, h('b', { class: 'hn', text: x.host }), h('span', { class: 'pill', text: x.party === 'first' ? 'this site' : 'third-party' }), x.tracker ? h('span', { class: 'pill', style: 'background:#fde2e2;color:#9b1c1c', text: 'tracker' }) : null, x.local ? h('span', { class: 'pill', text: 'local' }) : null, i && x.party !== 'first' && !x.local && i.risk === 'low' && i.owner ? h('span', { class: 'pill', text: i.owner }) : null, i && i.risk !== 'low' && x.party !== 'first' ? h('span', { class: 'pill rk ' + i.risk, text: i.pill || (i.risk === 'high' ? 'higher risk' : 'check') }) : null),
    h('div', { class: 'hint', text: x.requests + ' sent (' + fmt(x.sent) + ')' + (x.cookies ? ', ' + x.cookies + ' with cookies' : '') + (x.referer ? ', ' + x.referer + ' told it the previous site' : '') + (x.blocked ? ', ' + x.blocked + ' blocked' : '') + (x.insecure ? ', NOT encrypted' : '') }), acts, tip);
}
let histRange = '10';
/* says what a Clear button did: with nothing in the chosen time, the list looks exactly as before */
function historyCleared(n, when) { if (typeof n === 'number') toast(n ? 'Cleared ' + n + (n === 1 ? ' page' : ' pages') + when : 'Nothing to clear' + when.replace(' from ', ' in ')); }
function loadHistory() { call('history:get', histQuery).then(r => { if (r && panel === 'history') { histData = r; drawPanel(); } }); }
let reportScope = 'tab', reportData = null, reportTimer = null;
function loadReport() { if (reportScope === 'days') call('report:days').then(r => { if (r && panel === 'privacy') { repDays = r; drawPanel(); } }); else call('report:get', reportScope).then(r => { if (r && panel === 'privacy') { reportData = r; drawPanel(); } }); }

function openPanel(name) { if (S.panelOpen && panel === name) { closePanel(); return; } clearInterval(reportTimer); if (name === 'circles') { cirData = null; vaultData = null; loadCircles(true); reportTimer = setInterval(loadCircles, 2000); } if (name === 'm365') { tokData = null; loadTok(true); reportTimer = setInterval(loadTok, 2000); } if (name === 'threat' || name === 'check') { thrData = null; loadThreat(true); reportTimer = setInterval(loadThreat, 2000); } if (name === 'live') { liveOpenD.clear(); liveData = null; loadLive(true); reportTimer = setInterval(loadLive, 1000); } if (name === 'perf') { perfData = null; loadPerf(true); reportTimer = setInterval(loadPerf, 1000); } if (name === 'inspect') { inspData = null; reportTimer = setInterval(loadInspect, 1200); loadInspect(true); } if (name === 'media') { loadTools(); helperData = null; loadHelper(); } if (name === 'helper') { helperData = null; helperFmt = null; loadHelper(); } if (name === 'history') { histData = null; histQuery = ''; } if (name === 'privacy') { reportData = null; repDays = null; reportTimer = setInterval(loadReport, 2500); } panel = name; call('panel', true); S.panelOpen = true; drawPanel(); $('#panel').hidden = false; }
function closePanel() { clearInterval(reportTimer); panel = null; call('panel', false); if (S) S.panelOpen = false; $('#panel').hidden = true; }
function seg(options, current, onPick) { return h('div', { class: 'seg', role: 'group' }, options.map(([v, l]) => h('button', { type: 'button', 'aria-pressed': String(v === current), text: l, onclick: () => onPick(v) }))); }
function sw(label, hint, checked, onChange) { return h('label', { class: 'sw' }, h('input', { type: 'checkbox', checked, onchange: e => onChange(e.target.checked) }), h('span', null, h('b', { text: label }), hint ? h('div', { class: 'hint', text: hint }) : null)); }

/* A native dropdown that is open must not be rebuilt under the user's finger, or it flashes and vanishes. */
let selT = null;
const selectActive = () => { const a = document.activeElement; return !!(a && a.tagName === 'SELECT' && $('#pbody').contains(a)); };
document.addEventListener('change', e => { if (e.target && e.target.tagName === 'SELECT') setTimeout(() => e.target.blur(), 0); }, true);
function drawPanel() {
  if (selectActive()) { clearTimeout(selT); selT = setTimeout(() => { if (S && S.panelOpen && panel) drawPanel(); }, 300); return; }
  const body = $('#pbody'); const keepScroll = body.scrollTop; const focus = document.activeElement && document.activeElement.id;
  // An empty slot (null/false) or a list passed straight to append() would otherwise be written on the page as the word "null" or "[object …]".
  body.append = (...nodes) => Element.prototype.append.apply(body, nodes.flat(Infinity).filter(n => n != null && n !== false));
  body.textContent = ''; const t = active(); const title = $('#ptitle');
  if (panel === 'site') {
    title.textContent = 'Site protections';
    const dom = t.host || 'this page';
    /* What the lock / amber triangle in the address bar means, in full (the hover text there is only the short version). */
    const tl = t.tls || { level: 'none', title: 'Built-in page', text: 'This is a page of the browser itself.' }, bad = tl.level === 'bad', warnLvl = tl.level === 'warn';
    body.append(h('div', { class: 'sec' }, h('h3', { text: 'Connection' }),
      h('div', { class: bad ? 'warn high' : warnLvl ? 'warn warn' : 'item', role: bad || warnLvl ? 'alert' : null },
        h('div', null, h('b', { text: (bad ? '\u26d4 ' : warnLvl ? '\u26a0\ufe0f ' : tl.level === 'none' ? '' : '\u2705 ') + tl.title })),
        h('div', { class: 'hint', text: tl.text || 'Nothing to report.' }),
        bad || warnLvl ? h('div', { class: 'hint', text: 'Do not enter passwords or payment details here unless you are sure this is the right site.' }) : null),
      bad || warnLvl ? h('div', { class: 'row' }, h('button', { class: 'btn', type: 'button', text: 'See the page check', onclick: () => openPanel('threat') })) : null));
    if (t.host) body.append(h('div', { class: 'row' }, h('button', { class: 'btn', type: 'button', text: 'Live connections and site test', onclick: () => openPanel('live') })));
    body.append(h('div', { class: 'sec' }, h('h3', { text: 'This tab' }),
      h('div', { class: 'item' }, h('div', null, h('span', { class: 'pill', style: 'background:' + t.color + ';color:#fff;border:0', text: t.containerLabel }), t.secure === 'secure' ? 'Encrypted (https)' : t.secure === 'insecure' ? 'Not encrypted' : 'Built-in page'),
        h('div', { class: 'hint', text: t.container === 'iso' ? 'Sealed silo. Its cookies, storage and cache exist only in this tab and are erased when it closes. No other tab can read them.' : 'Shares storage only with other tabs in the “' + t.containerLabel + '” container. Isolated tabs and other containers cannot see it.' }),
        h('div', { class: 'hint', text: 'Blocked here: ' + t.blocked.requests + ' tracker or blocked requests, ' + t.blocked.cookies + ' cookies.' + (t.denied.length ? ' Denied permission requests: ' + t.denied.join(', ') + '.' : '') }))));
    if (t.host) {
      body.append(h('div', { class: 'sec' }, h('h3', { text: 'Cookies for ' + dom }),
        seg([['default', 'Use global'], ['allow', 'Allow'], ['block', 'Block']], t.siteRule, v => call('site:rule', t.host, v)),
        h('div', { class: 'hint', text: 'Global mode is “' + ({ all: 'allow all', 'third-party': 'block third-party', none: 'block all' })[S.settings.cookieMode] + '”. Blocking is applied after a reload.' }),
        h('div', { class: 'row' }, h('button', { class: 'btn', text: 'Clear this tab’s data and reload', onclick: () => call('site:clear') }), h('button', { class: 'btn dng', text: 'Block this site', onclick: () => { call('site:block', t.host); toast('Blocked ' + t.host); } }))));
    }
    if (t.host && S.edition === 'drm') body.append(h('div', { class: 'sec' }, h('h3', { text: 'Protected video (DRM)' }),
      sw('Allow protected video on ' + dom, 'Lets this site use the Widevine module to play protected video. Off by default. The page reloads when you change it.', !!S.drmAllowed, v => call('drm:site', t.host, v)),
      h('div', { class: 'hint', text: 'Widevine module: ' + (S.drm ? S.drm.status + (S.drm.version ? ' ' + S.drm.version : '') : 'n/a') })));
    if (S.blockedSites.length) body.append(h('div', { class: 'sec' }, h('h3', { text: 'Blocked sites' }), S.blockedSites.map(s => h('div', { class: 'row' }, h('span', { text: s }), h('button', { class: 'btn', text: 'Unblock', onclick: () => call('site:unblock', s) })))));
  } else if (panel === 'vpn') {
    title.textContent = 'VPN and proxy'; const p = S.settings.proxy;
    const rule = h('input', { type: 'text', id: 'prule', value: p.rule, placeholder: 'socks5://host:1080', spellcheck: 'false' });
    const user = h('input', { type: 'text', id: 'puser', value: p.user, autocomplete: 'off' });
    const pass = h('input', { type: 'password', id: 'ppass', value: p.pass, autocomplete: 'off' });
    body.append(
      h('div', { class: 'warn', text: 'This sends the browser’s traffic through a proxy server you provide. It does not tunnel other apps. For a whole-device VPN, use your VPN provider’s app. Many providers offer a SOCKS5 or HTTPS proxy address you can enter here.' }),
      sw('Route through the proxy', null, p.enabled, v => call('settings:set', { proxy: { enabled: v } })),
      h('div', { class: 'field' }, h('label', { for: 'prule', text: 'Proxy address' }), rule),
      h('div', { class: 'row' }, h('div', { class: 'field', style: 'flex:1' }, h('label', { for: 'puser', text: 'User (optional)' }), user), h('div', { class: 'field', style: 'flex:1' }, h('label', { for: 'ppass', text: 'Password' }), pass)),
      h('button', { class: 'btn pri', text: 'Save proxy settings', onclick: () => call('settings:set', { proxy: { rule: rule.value, user: user.value, pass: pass.value } }).then(() => toast('Saved')) }),
      h('div', { class: 'sec', style: 'margin-top:16px' }, h('h3', { text: 'Which tabs' }), seg([['all', 'Every tab'], ['tab', 'Only tabs I mark']], p.scope, v => call('settings:set', { proxy: { scope: v } })), h('div', { class: 'hint', text: p.scope === 'tab' ? 'Open a new tab with the VPN switch below. Tabs in a shared container share one setting.' : 'All tabs use the proxy while it is switched on.' })),
      p.scope === 'tab' ? h('button', { class: 'btn', text: 'New isolated tab through the proxy', onclick: () => call('tab:new', { container: 'iso', proxied: true }) }) : null,
      sw('Kill switch', 'If the proxy is down, pages fail instead of silently using your normal connection. Always on while the proxy is enabled.', p.killSwitch, v => call('settings:set', { proxy: { killSwitch: v } })),
      h('div', { class: 'sec' }, h('h3', { text: 'DNS and leaks' }), seg([['off', 'Default'], ['cloudflare', 'Cloudflare'], ['quad9', 'Quad9']], S.settings.secureDns, v => call('settings:set', { secureDns: v })), h('div', { class: 'hint', text: 'Encrypted DNS stops your network from seeing which sites you look up. WebRTC is restricted while the proxy is on so it cannot reveal your real address.' }),
        h('button', { class: 'btn', text: 'Check my visible IP address', onclick: () => call('tab:new', { container: 'iso', url: 'https://api.ipify.org' }) })));
    body.append(h('div', { class: 'sec' }, h('h3', { text: 'QUIC (HTTP/3)' }),
      sw('Use QUIC for websites', 'QUIC is a newer way for the browser to talk to a site. It uses UDP instead of the usual TCP. YouTube, Google, Facebook and Cloudflare offer it. It starts connections faster and recovers better from lost packets, so on a weak or lossy connection (Wi-Fi far from the router, mobile data) video stutters less. On by default.', !!S.settings.quic, v => { call('settings:set', { quic: v }).then(() => { quicRestart = true; drawPanel(); }); }),
      h('div', { class: 'hint', text: 'Why you might turn it off: QUIC keeps a UDP socket open, and a firewall, VPN or network that only expects TCP can handle UDP badly (video that will not start, pages that hang, or traffic that bypasses a filter). With QUIC off, every site uses TCP and sites still work; they simply do not use the faster path. The Performance monitor tells you when video keeps running out of data.' }),
      quicRestart ? h('div', { class: 'row' }, h('span', { class: 'hint', text: 'The change applies after Silos restarts.' }), h('button', { class: 'btn pri', type: 'button', text: 'Restart now', onclick: () => call('app:restart') })) : null));
  } else if (panel === 'media') {
    title.textContent = 'Audio and video';
    const wrap = h('div', { class: 'mp' }); body.append(wrap);
    wrap.append(h('div', { class: 'mphead' }, h('span', { class: 'hint', text: 'Download copies a file. Record films the tab.' }), h('button', { class: 'linkbtn', type: 'button', text: 'How it works', onclick: () => { panel = 'mediahelp'; drawPanel(); body.scrollTop = 0; } })));
    const rc = recording();
    const biggest = k => S.media.filter(m => m.kind === k).sort((x, y) => (y.size || 0) - (x.size || 0))[0];
    const bv = biggest('video'), ba = biggest('audio');
    const ts = toolsInfo;
    const web = !!t && /^https?:/i.test(t.url || ''), noWeb = web ? null : 'Open a web page first';
    // 1. Video Helper: pick a quality from a list
    wrap.append(h('div', { class: 'sec' }, h('h3', null, '1. Download this page\u2019s video using Video Helper'),
      h('div', { class: 'hint', text: web ? 'Shows the qualities this page offers, highest first, with their sizes. Pick one and press Download.' : 'Open a web page with a video first. This works on the page you are viewing.' }),
      h('div', { class: 'row' }, h('button', { class: 'btn pri', disabled: !web, title: noWeb, text: 'Video Helper: pick a quality', onclick: e => { const r = e.currentTarget.getBoundingClientRect(); call('vh:pop', r.right, r.bottom); } }))));
    // 2. the easy way
    wrap.append(h('div', { class: 'sec' }, h('h3', null, '2. Download this page\u2019s video (one click)'),
      h('div', { class: 'hint', text: web ? 'The simplest way. Gets the best picture and sound and joins them into one file.' : 'Open a web page with a video first. This works on the page you are viewing.' }),
      h('div', { class: 'field' }, h('label', { for: 'dvf', text: 'Save video as' }), h('select', { id: 'dvf', class: 'f', onchange: e => call('settings:set', { dlVideoFormat: e.target.value }) }, [['auto', 'Best (as the site has it)'], ['mp4', 'MP4'], ['mov', 'MOV'], ['mkv', 'MKV']].map(([v, l]) => h('option', { value: v, text: l, selected: (S.settings.dlVideoFormat || 'auto') === v })))),
      h('div', { class: 'row stack' }, h('button', { class: 'btn pri', disabled: !web, title: noWeb, text: 'Video with sound', onclick: () => call('media:page', false).then(started) }), h('button', { class: 'btn', disabled: !web, title: noWeb, text: 'Sound only (mp3)', onclick: () => call('media:page', true).then(started) }))));
    // 2. what the page itself loads: a scrollable list with name, size, picture size and a download button
    const found = helperData && helperData.items ? helperData.items : S.media.map(m => ({ url: m.url, kind: m.kind, size: m.size || 0, variants: [], live: false, seconds: 0 }));
    wrap.append(h('div', { class: 'sec' }, h('h3', null, '3. Found on this page (' + found.length + ')'),
      bv && ba ? [h('div', { class: 'hint', text: 'This page keeps picture and sound in separate files. One button downloads both and joins them.' }),
        h('div', { class: 'row' }, h('button', { class: 'btn pri', text: 'Download video with sound', onclick: () => call('media:download', { mode: 'together', videoUrl: bv.url, audioUrl: ba.url }).then(started) }))] : null,
      found.length ? h('div', { class: 'foundbox', role: 'list' }, found.map(foundRow)) : h('div', { class: 'hint', text: 'Nothing found yet. Press play on the page, then open this panel again.' }),
      h('div', { class: 'row' }, h('button', { class: 'linkbtn', type: 'button', text: 'Scan again', onclick: () => { helperData = null; loadHelper(); drawPanel(); } }), h('button', { class: 'linkbtn', type: 'button', text: 'More options (Video Helper)', onclick: () => openPanel('helper') })),
      bv && !ba ? h('div', { class: 'hint', text: 'Only a picture file was found. If the downloaded video has no sound, use option 2.' }) : null));
    // 4. record the tab
    wrap.append(h('div', { class: 'sec' }, h('h3', null, '4. ' + 'Record this tab'),
      rc ? [h('div', { class: 'hint', text: 'Recording ' + rc.name + ' \u00b7 ' + fmt(rc.received) + '. Keep this tab in front.' }), h('div', { class: 'row' }, h('button', { class: 'btn dng', text: 'Stop and save', onclick: () => call('rec:stop', rc.id) }))]
        : [h('div', { class: 'hint', text: 'For pages the other options cannot download. Records what you see and hear.' }),
          h('div', { class: 'row2' },
            h('div', { class: 'field' }, h('label', { for: 'rvf', text: 'Video format' }), h('select', { id: 'rvf', class: 'f', onchange: e => call('settings:set', { recVideoFormat: e.target.value }) }, [['webm', 'WebM'], ['mkv', 'MKV'], ['mp4', 'MP4'], ['mov', 'MOV']].map(([v, l]) => h('option', { value: v, text: l, selected: (S.settings.recVideoFormat || 'webm') === v })))),
            h('div', { class: 'field' }, h('label', { for: 'rsf', text: 'Sound-only format' }), h('select', { id: 'rsf', class: 'f', onchange: e => call('settings:set', { recSoundFormat: e.target.value }) }, [['webm', 'WebM'], ['mp3', 'MP3'], ['m4a', 'M4A']].map(([v, l]) => h('option', { value: v, text: l, selected: (S.settings.recSoundFormat || 'webm') === v }))))),
          h('div', { class: 'field' }, h('label', { for: 'rmode', text: 'What to record' }), h('select', { id: 'rmode', class: 'f', onchange: e => { recMode = e.target.value; drawPanel(); } }, [['tab', 'This tab (the whole page)'], ['tab-area', 'An area of this tab (drag a box)'], ['screen-area', 'An area of the screen (drag a box)'], ['screen', 'The whole screen']].map(([v, l]) => h('option', { value: v, text: l, selected: recMode === v })))),
          recMode === 'screen' || recMode === 'screen-area' ? h('div', { class: 'hint', text: 'Records everything inside it from every program, with the sound your PC plays (Windows; your microphone is not recorded). A small Stop button stays at the top of the screen and is not in the video.' }) : recMode === 'tab-area' ? h('div', { class: 'hint', text: 'Only the box you drag is saved, with the sound of this tab. Keep this tab in front.' }) : null,
          h('div', { class: 'row' }, h('button', { class: 'btn pri', disabled: !web && recMode !== 'screen' && recMode !== 'screen-area', title: noWeb, text: recMode === 'tab' ? 'Record video and sound' : recMode === 'screen' ? 'Record the screen with sound' : 'Choose the area and record', onclick: () => startRecording(false) }), h('button', { class: 'btn', disabled: !web, title: noWeb, text: 'Record sound only', onclick: () => startRecording(true) })),
          web ? null : h('div', { class: 'hint', text: 'Open the page you want to record first.' }),
          ts && !ts.ffmpeg.ok ? h('div', { class: 'hint', text: 'Formats other than WebM need the video tools (below).' }) : null]));
    // 5. tools
    wrap.append(h('div', { class: 'sec' }, h('h3', null, '5. ' + 'Video tools'),
      h('div', { class: 'hint', text: !ts ? 'Checking\u2026' : (ts.ytdlp.ok ? 'yt-dlp ready' : 'yt-dlp not installed') + ' \u00b7 ' + (ts.ffmpeg.ok ? 'ffmpeg ready' : ts.ffmpegInstallable ? 'ffmpeg not installed' : 'ffmpeg not installed (Mac: brew install ffmpeg)') }),
      ts && (!ts.ytdlp.ok || (!ts.ffmpeg.ok && ts.ffmpegInstallable)) ? h('div', { class: 'row' }, h('button', { class: 'btn pri', disabled: ts.installing, text: ts.installing ? 'Installing\u2026 see Downloads' : 'Install video tools', onclick: () => { call('tools:install').then(s => { toolsInfo = s; if (panel === 'media') drawPanel(); }); toolsInfo = Object.assign({}, ts, { installing: true }); drawPanel(); toast('Downloading from github.com and checking checksums'); } })) : null,
      h('div', { class: 'row' }, h('button', { class: 'linkbtn', type: 'button', text: mediaAdv ? 'Hide tool paths' : 'Tool paths\u2026', onclick: () => { mediaAdv = !mediaAdv; drawPanel(); } })),
      mediaAdv ? [h('div', { class: 'field' }, h('label', { for: 'ytp', text: 'yt-dlp' }), h('input', { type: 'text', id: 'ytp', value: S.settings.ytdlpPath, onchange: e => call('settings:set', { ytdlpPath: e.target.value }) })),
        h('div', { class: 'field' }, h('label', { for: 'ffp', text: 'ffmpeg' }), h('input', { type: 'text', id: 'ffp', value: S.settings.ffmpegPath, onchange: e => call('settings:set', { ffmpegPath: e.target.value }) }))] : null));
    wrap.append(h('div', { class: 'hint', text: 'Only download or record what you have the right to keep. Protected (DRM) video is not supported.' }));
  } else if (panel === 'helper') {
    title.textContent = 'Video Helper';
    const wrap = h('div', { class: 'mp' }); body.append(wrap);
    const web = !!t && /^https?:/i.test(t.url || '');
    wrap.append(h('div', { class: 'mphead' }, h('button', { class: 'linkbtn', type: 'button', text: '\u2190 Audio and video', onclick: () => { panel = 'media'; loadTools(); drawPanel(); body.scrollTop = 0; } }), h('button', { class: 'linkbtn', type: 'button', text: 'Scan again', onclick: () => { helperData = null; loadHelper(); drawPanel(); } })));
    wrap.append(h('div', { class: 'hint', text: web ? 'Videos and sounds this page offers. Press play on the page first if the list is empty, then scan again. Pick a quality and press Download.' : 'Open a web page with a video first.' }));
    if (web) {
      const items = helperData ? helperData.items : null;
      wrap.append(h('div', { class: 'sec' }, h('h3', null, 'On this page' + (items ? ' (' + items.length + ')' : '')),
        !items ? h('div', { class: 'hint', text: 'Looking\u2026' })
          : !items.length ? h('div', { class: 'hint', text: 'Nothing found yet. Start the video, wait a few seconds, then press Scan again. If still nothing, use the site\u2019s own list below.' })
          : items.map(m => {
            const q = m.kind === 'hls' ? m.variants || [] : [];
            return h('div', { class: 'item' },
              h('div', null, h('span', { class: 'pill', text: m.kind === 'hls' ? 'STREAM' : m.kind === 'dash' ? 'DASH' : m.kind.toUpperCase() }), ' ' + (m.size ? fmt(m.size) : '') + (m.seconds ? ' \u00b7 ' + fmtDur(m.seconds) : '') + (m.live ? ' \u00b7 live' : '')),
              h('div', { class: 'u', text: helperName(m), title: m.url }),
              m.live ? h('div', { class: 'hint', text: 'A live stream cannot be saved as a file. Use Record in Audio and video.' }) : null,
              h('div', { class: 'row' },
                m.kind === 'hls' && !m.live ? [
                  ...q.map(v => h('button', { class: 'btn', text: v.height + 'p' + (v.mbps ? ' \u00b7 ' + v.mbps + ' Mbps' : ''), onclick: () => call('media:download', { mode: 'hlsq', url: m.url, maxHeight: v.height }).then(started) })),
                  q.length ? null : h('button', { class: 'btn pri', text: 'Download', onclick: () => call('media:download', { mode: 'hlsq', url: m.url }).then(started) }),
                  h('button', { class: 'btn', text: 'Audio only', onclick: () => call('media:download', { mode: 'hlsq', url: m.url, audioOnly: true }).then(started) })]
                : m.kind === 'dash' ? h('button', { class: 'btn pri', text: 'Download stream', onclick: () => call('media:download', { mode: 'stream', url: m.url }).then(started) })
                : !m.live ? h('button', { class: 'btn pri', text: m.kind === 'audio' ? 'Download audio' : 'Download', onclick: () => call('media:download', { mode: 'direct', url: m.url }).then(started) }) : null));
          })));
      const f = helperFmt;
      wrap.append(h('div', { class: 'sec' }, h('h3', null, 'From the site\u2019s own list'),
        h('div', { class: 'hint', text: 'Asks the download tool (yt-dlp) which qualities the page address gives. Works for most well-known video sites.' }),
        !f ? h('div', { class: 'row' }, h('button', { class: 'btn pri', text: 'Check qualities', onclick: () => { helperFmt = { busy: true }; drawPanel(); call('helper:formats').then(x => { helperFmt = x; if (panel === 'helper') drawPanel(); }); } }))
          : f.busy ? h('div', { class: 'hint', text: 'Checking\u2026 this can take up to a minute.' })
          : !f.ok ? [h('div', { class: 'hint', text: f.error || 'Nothing found.' }), h('div', { class: 'row' }, h('button', { class: 'btn', text: 'Try again', onclick: () => { helperFmt = null; drawPanel(); } }))]
          : [h('div', { class: 'u', text: f.title }), f.heights.length ? null : h('div', { class: 'hint', text: 'The site gives one version only. Use Download best.' }),
            f.heights.length ? null : h('div', { class: 'row' }, h('button', { class: 'btn pri', text: 'Download best', onclick: () => call('media:download', { mode: 'page', url: t.url }).then(started) })),
            h('div', { class: 'row' }, ...f.heights.map(x => h('button', { class: 'btn', text: x.height + 'p' + (x.fps > 30 ? ' ' + Math.round(x.fps) + 'fps' : '') + (x.size ? ' \u00b7 ' + fmt(x.size) : ''), onclick: () => call('media:download', { mode: 'page', url: t.url, maxHeight: x.height }).then(started) })), h('button', { class: 'btn', text: 'Audio only (mp3)', onclick: () => call('media:download', { mode: 'page', url: t.url, audioOnly: true }).then(started) }))]));
    }
    wrap.append(h('div', { class: 'hint', text: 'Only download what you have the right to keep. Protected (DRM) video is not supported.' }));
  } else if (panel === 'mediahelp') {
    title.textContent = 'How saving works';
    const wrap = h('div', { class: 'mp' }); body.append(wrap);
    const P = (t) => h('div', { class: 'hint', text: t });
    wrap.append(h('div', { class: 'mphead' }, h('button', { class: 'linkbtn', type: 'button', text: '\u2190 Back to Audio and video', onclick: () => { panel = 'media'; drawPanel(); body.scrollTop = 0; } })),
      h('div', { class: 'sec' }, h('h3', { text: '1. Download this page\u2019s video using Video Helper' }),
        P('Opens a small window listing the qualities the page offers, highest first, with their sizes. Type in the filter to narrow the list, pick one and press Download. When the page keeps picture and sound in separate files, they are joined into one.')),
      h('div', { class: 'sec' }, h('h3', { text: '2. Download this page\u2019s video (one click)' }),
        P('Uses the yt-dlp tool to find the best picture and the best sound for the page, then ffmpeg joins them into one file. It works on most video sites. The file goes to Downloads and its progress shows under the download arrow.'),
        P('\u201cDownload sound only (mp3)\u201d does the same but keeps just the sound.')),
      h('div', { class: 'sec' }, h('h3', { text: '3. Found on this page' }),
        P('These are the media files the page itself loaded while you watched. A plain video or audio file is downloaded exactly as it is. A stream (HLS or DASH) is put together from its pieces, which needs ffmpeg.'),
        P('Many sites send the picture and the sound as two files. When both are found you get one button that downloads both and joins them.')),
      h('div', { class: 'sec' }, h('h3', { text: '4. Record this tab' }),
        P('Unlike a download, nothing is copied from the site. It works like a screen recording of this one tab, with its sound, so you get what you see and hear. Use it when the other options cannot download the page. Keep the tab in front while it records, then press Stop and save.'),
        P('WebM is saved right away. MKV keeps the recording as it is, with no loss of quality. MP4 and MOV are converted to H.264 video with AAC sound, which plays almost everywhere; this takes a moment after you stop. MP3 and M4A keep only the sound. All formats except WebM need ffmpeg.'),
        P('Recordings stay on your computer. If a conversion fails, the original WebM file is kept.')),
      h('div', { class: 'sec' }, h('h3', { text: '5. Video tools' }),
        P('yt-dlp and ffmpeg are downloaded from their official GitHub releases into this app\u2019s own folder, and their checksums are verified. Nothing is installed system-wide. If you already have them, enter their paths under \u201cTool paths\u201d.')),
      h('div', { class: 'sec' }, h('h3', { text: 'Protected (DRM) video' }),
        P(S.edition === 'drm' ? 'Protected video such as Netflix records as a black picture or with no sound, and cannot be saved. Allow protected video per site in the shield panel to play it.' : 'Protected video such as Netflix records as a black picture or with no sound, and cannot be saved. To play it, use \u201cSilos with DRM Enabled\u201d from nesiam.com/browser. This standard build does not include it.')),
      h('div', { class: 'sec' }, h('h3', { text: 'Your responsibility' }),
        P('Only download or record what you have the right to keep. Some sites\u2019 terms forbid downloading, and that is up to you.')));
  } else if (panel === 'addc') {
    title.textContent = 'New container';
    const name = h('input', { type: 'text', id: 'cname', placeholder: 'e.g. Banking', maxlength: '24', value: addName, autocomplete: 'off', oninput: e => { addName = e.target.value; }, onkeydown: e => { if (e.key === 'Enter') create(); } });
    const create = () => { if (!addName.trim()) { toast('Give the container a name.'); return; } call('container:add', addName.trim(), addColor).then(() => { closePanel(); toast('Container created'); }); };
    body.append(h('div', { class: 'hint', text: 'A container keeps cookies and sign-ins between visits, but only for tabs opened in it. Isolated tabs and other containers cannot see it.' }),
      h('div', { class: 'field' }, h('label', { for: 'cname', text: 'Name' }), name),
      h('div', { class: 'row' }, ADD_COLORS.map(c => h('button', { class: 'btn', style: 'background:' + c + ';width:30px;height:30px;padding:0;' + (c === addColor ? 'outline:3px solid var(--ink);outline-offset:2px' : ''), 'aria-label': 'Colour ' + c, 'aria-pressed': String(c === addColor), onclick: () => { addColor = c; drawPanel(); } }))),
      h('button', { class: 'btn pri', style: 'margin-top:12px', text: 'Create', onclick: create }));
  } else if (panel === 'renc') {
    title.textContent = 'Rename container';
    const nm = h('input', { type: 'text', id: 'rname', maxlength: '24', value: renName, autocomplete: 'off', oninput: e => { renName = e.target.value; }, onkeydown: e => { if (e.key === 'Enter') save(); } });
    const save = () => call('container:rename', renFrom, renName).then(r => { if (r && r.ok) { closePanel(); toast('Container renamed'); } else toast((r && r.msg) || 'Could not rename.'); });
    body.append(h('div', { class: 'hint', text: 'Only the name changes. Its sign-ins, open tabs and stored items stay with it.' }),
      h('div', { class: 'field' }, h('label', { for: 'rname', text: 'New name for "' + renFrom + '"' }), nm),
      h('button', { class: 'btn pri', style: 'margin-top:12px', text: 'Rename', onclick: save }));
  } else if (panel === 'privacy') {
    title.textContent = 'Privacy report';
    body.append(seg([['tab', 'This tab'], ['all', 'Open tabs'], ['days', 'By day']], reportScope, v => { reportScope = v; reportData = null; repDays = null; loadReport(); }));
    if (reportScope === 'days') {
      if (!repDays) { body.append(h('div', { class: 'hint', text: 'Loading…' })); loadReport(); }
      else {
        if (!repDays.keep) body.append(h('div', { class: 'warn', text: 'Recording is off. Turn on “Keep history” in the History panel to build this daily report.' }));
        body.append(h('div', { class: 'hint', text: 'One entry per day, kept only on this computer: host names and sizes, never page addresses or cookie values.' }));
        if (!repDays.days.length) body.append(h('div', { class: 'hint', text: 'Nothing recorded yet.' }));
        repDays.days.forEach((d, i) => {
          const t = d.totals;
          body.append(dayGroup('rep:' + d.day, dayLabel(d.day), t.hosts + ' hosts · ' + fmt(t.sent), i === 0,
            [h('div', { class: 'hint', text: t.thirdPartyHosts + ' third-party, ' + t.trackerHosts + ' known trackers, ' + t.requests + ' requests, ' + t.cookiesSent + ' with cookies, ' + t.blocked + ' blocked.' }), ownerButton(d.rows), d.rows.map(hostRow),
              confirmBtn('Clear this day', 'rd:' + d.day, () => call('report:clear', { scope: 'day', day: d.day }).then(loadReport))]));
        });
        if (repDays.days.length) body.append(h('div', { class: 'row' }, confirmBtn('Clear the whole report', 'rdall', () => call('report:clear', { scope: 'days' }).then(loadReport), 'btn dng'),
          h('button', { class: 'btn', text: 'Save as text file', onclick: () => call('report:export', 'days').then(n => n && toast('Saved ' + n + ' in Downloads')) })));
      }
    } else if (!reportData) { body.append(h('div', { class: 'hint', text: 'Loading…' })); loadReport(); }
    else {
      const r = reportData, t = r.totals;
      body.append(
        h('div', { class: 'item' }, h('b', { text: 'This page talked to ' + t.hosts + ' hosts' }),
          h('div', { class: 'hint', text: t.thirdPartyHosts + ' belong to other companies (third-party), ' + t.trackerHosts + ' are known trackers.' }),
          h('div', { class: 'hint', text: t.requests + ' requests sent, about ' + fmt(t.sent) + ' leaving your computer. ' + t.cookiesSent + ' carried cookies. ' + t.blocked + ' were blocked' + (t.insecure ? '. ' + t.insecure + ' were not encrypted.' : '.') })),
        h('div', { class: 'sec' }, h('h3', { text: 'Where it went' }), ownerButton(r.rows), r.rows.length ? r.rows.map(hostRow) : h('div', { class: 'hint', text: 'Nothing sent yet. Load a page.' })),
        h('div', { class: 'row' }, h('button', { class: 'btn pri', text: 'Save report as text file', onclick: () => call('report:export', reportScope).then(n => n && toast('Saved ' + n + ' in Downloads')) }), confirmBtn('Clear', 'rclear', () => call('report:clear', { scope: reportScope }).then(loadReport), 'btn dng')),
        h('div', { class: 'sec' }, h('h3', { text: 'What the browser does by itself' }), h('ul', { class: 'hint', style: 'padding-left:18px;margin:0' }, r.browser.map(x => h('li', { text: x })))),
        h('div', { class: 'sec' }, h('h3', { text: 'Not covered here' }), h('ul', { class: 'hint', style: 'padding-left:18px;margin:0' }, r.notCovered.map(x => h('li', { text: x })))));
    }
  } else if (panel === 'circles') {
    drawCircles(body, title);
  } else if (panel === 'm365') {
    drawM365(body, title);
  } else if (panel === 'check') {
    drawCheck(body, title);
  } else if (panel === 'threat') {
    drawThreat(body, title);
  } else if (panel === 'live') {
    drawLive(body, title);
  } else if (panel === 'perf') {
    drawPerf(body, title);
  } else if (panel === 'inspect') {
    drawInspect(body, title);
  } else if (panel === 'history') {
    title.textContent = 'History';
    body.append(h('div', { class: 'field' }, h('input', { type: 'text', id: 'hq', placeholder: 'Search history', value: histQuery, autocomplete: 'off', oninput: e => { histQuery = e.target.value; clearTimeout(hqT); hqT = setTimeout(loadHistory, 250); } })));
    if (!histData) { body.append(h('div', { class: 'hint', text: 'Loading…' })); loadHistory(); }
    else {
      body.append(sw('Pause background tabs', 'A tab you have not opened for a minute is frozen so it stops using your processor and battery. It wakes when you open it. Tabs playing sound or recording are never paused.', S.settings.freezeBackground !== false, v => call('settings:set', { freezeBackground: v })),
        sw('Keep history', 'Saved only on this computer: page addresses and titles, never page content. Also feeds the daily privacy report.', histData.keep, v => call('settings:set', { keepHistory: v }).then(loadHistory)),
        h('div', { class: 'hint', text: 'Keep for' }), seg([[7, '7 days'], [30, '30 days'], [90, '90 days'], [365, '1 year']], histData.keepDays, v => call('settings:set', { historyDays: v }).then(loadHistory)));
      if (!histData.days.length) body.append(h('div', { class: 'hint', style: 'margin-top:12px', text: histQuery ? 'No matches.' : 'No history yet.' }));
      histData.days.forEach((d, i) => body.append(dayGroup('his:' + d.day, dayLabel(d.day), d.entries.length + (d.entries.length === 1 ? ' page' : ' pages'), histQuery ? true : i === 0,
        [d.entries.map(e => h('div', { class: 'hrow' }, h('a', { title: e.url, onclick: () => call('nav:go', S.activeId, e.url) }, h('span', { class: 'ht', text: new Date(e.t).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) }), h('span', { class: 'hn', text: e.title || hostOfUrl(e.url) }), h('span', { class: 'hu', text: hostOfUrl(e.url) })), h('button', { class: 'x', 'aria-label': 'Remove from history', title: 'Remove', text: '×', onclick: () => call('history:remove', e.id).then(loadHistory) }))),
          confirmBtn('Clear this day', 'hd:' + d.day, () => call('history:clearDay', d.day).then(n => { historyCleared(n, ' from ' + dayLabel(d.day).replace(/^(Today|Yesterday)$/, w => w.toLowerCase())); loadHistory(); }))])));
      if (histData.days.length) {
        const rng = [[10, 'Last 10 minutes'], [30, 'Last 30 minutes'], [60, 'Last 60 minutes'], [90, 'Last 90 minutes'], [1440, 'Last 24 hours'], [4320, 'Last 3 days'], [43200, 'Last month'], ['all', 'Everything']];
        body.append(h('div', { class: 'hint', style: 'margin-top:10px', text: 'Clear history for' }),
          h('div', { class: 'row' }, h('select', { class: 'f', id: 'hrange', 'aria-label': 'Time range to clear', onchange: e => { histRange = e.target.value; } }, rng.map(([v, l]) => h('option', { value: String(v), text: l, selected: String(v) === histRange }))),
            confirmBtn('Clear', 'hrng', () => call('history:clearSince', histRange === 'all' ? 'all' : +histRange).then(n => { historyCleared(n, histRange === 'all' ? '' : ' from the ' + rng.find(r => String(r[0]) === histRange)[1].toLowerCase()); loadHistory(); }), 'btn dng')));
      }
    }
  } else if (panel === 'downloads') {
    title.textContent = 'Downloads';
    body.append(h('div', { class: 'row' }, h('button', { class: 'btn', text: 'Clear list', onclick: () => call('download:clear') })));
    if (!S.downloads.length) body.append(h('div', { class: 'hint', text: 'Nothing downloaded in this session.' }));
    for (const d of S.downloads) body.append(dlItem(d));
    body.append(mixSection());
  } else if (panel === 'groups') {
    title.textContent = 'Saved tab groups';
    const nOpen = S.tabs.filter(x => /^https?:/i.test(x.url || '')).length;
    body.append(h('div', { class: 'sec' }, h('h3', { text: 'Save the open tabs' }),
      h('div', { class: 'hint', text: 'Keeps the address, title and container of every web tab open now, so you can bring the whole set back later.' }),
      h('div', { class: 'field' }, h('label', { for: 'grpname', text: 'Name (optional)' }), h('input', { id: 'grpname', class: 'f', type: 'text', maxlength: '60', value: grpIn, placeholder: 'For example: Research', oninput: e => { grpIn = e.target.value; }, onkeydown: e => { if (e.key === 'Enter') { e.preventDefault(); $('#grpsave').click(); } } })),
      h('div', { class: 'row' }, h('button', { class: 'btn pri', id: 'grpsave', disabled: !nOpen, text: nOpen ? 'Save ' + nOpen + ' open tab' + (nOpen === 1 ? '' : 's') + ' as a group' : 'No web tabs to save', onclick: () => call('groups:save', grpIn).then(r => { if (r && r.ok) { grpIn = ''; drawPanel(); } }) }))));
    const gl = S.groups || [];
    body.append(h('div', { class: 'sec' }, h('h3', { text: 'Saved groups (' + gl.length + ')' }),
      gl.length ? gl.map(g => h('div', { class: 'item' }, h('b', { text: g.name }), h('div', { class: 'hint', text: g.count + ' tab' + (g.count === 1 ? '' : 's') + ' · saved ' + new Date(g.t).toLocaleString() }),
        h('div', { class: 'u', text: g.tabs.map(x => x.title || x.url).slice(0, 5).join(' · ') + (g.count > 5 ? ' …' : '') }),
        h('div', { class: 'row' }, h('button', { class: 'btn pri', text: 'Open all', onclick: () => call('groups:open', g.id) }),
          h('button', { class: 'btn', text: 'Replace with open tabs', disabled: !nOpen, title: 'Saves the tabs open now into this group', onclick: () => call('groups:update', g.id) }),
          h('button', { class: 'btn', text: 'Rename', onclick: () => { grpRen = g.id; drawPanel(); } }),
          h('button', { class: 'btn dng', text: 'Delete', onclick: () => call('groups:delete', g.id) })),
        grpRen === g.id ? h('div', { class: 'field' }, h('input', { id: 'grpren', class: 'f', type: 'text', maxlength: '60', value: g.name, onkeydown: e => { if (e.key === 'Enter') { call('groups:rename', { id: g.id, name: e.target.value }).then(() => { grpRen = ''; drawPanel(); }); } else if (e.key === 'Escape') { grpRen = ''; drawPanel(); } } }), h('div', { class: 'hint', text: 'Press Enter to save the new name.' })) : null))
        : h('div', { class: 'hint', text: 'Nothing saved yet.' })));
    if (grpRen) setTimeout(() => { const i = $('#grpren'); if (i) { i.focus(); i.select(); } }, 0);
  } else if (panel === 'theme') {
    title.textContent = 'Theme'; const th = themeOf();
    body.append(
      h('div', { class: 'sec' }, h('h3', { text: 'Appearance' }), seg([['system', 'Match my PC'], ['light', 'Light'], ['dark', 'Dark']], th.mode, v => call('settings:set', { theme: { mode: v } }))),
      h('div', { class: 'sec' }, h('h3', { text: 'Eye comfort' }), seg([['off', 'Off'], ['soft', 'Soft warm'], ['night', 'Night']], th.comfort, v => call('settings:set', { theme: { comfort: v } })), h('div', { class: 'hint', text: 'Easier on the eyes for long reading: warm, softer colors for the browser, and a gentle warm, dimmer wash over web pages that cuts blue light and the glare of pure white. Night is the warmest and dimmest. Pictures and videos keep their shape, only their tone is warmed.' })),
      h('div', { class: 'sec' }, h('h3', { text: 'Color' }),
        h('div', { class: 'swatches', role: 'group', 'aria-label': 'Accent color' }, THEME_ACCENTS.filter(a => a.id !== 'original').map(a => h('button', { type: 'button', class: 'swatch', title: a.label, 'aria-label': a.label, 'aria-pressed': String(a.id === th.accent), style: 'background:' + a.light[0], onclick: () => call('settings:set', { theme: { accent: a.id } }) }, a.id === th.accent ? '\u2713' : ''))),
        h('div', { class: 'hint', text: 'Selected: ' + THEME_ACCENTS.find(a => a.id === th.accent).label + '. Colors the top row, tab strip, toolbar, side panels and the frame around the page. Light and dark also set the page background, the new-tab page and websites that follow your preference.' }),
        h('button', { type: 'button', class: 'btn', style: 'margin-top:10px', onclick: () => call('settings:set', { theme: { mode: 'system', accent: 'original' } }) }, 'Reset to original colors')));
  } else if (panel === 'settings') {
    title.textContent = 'Settings'; const s = S.settings;
    body.append(
      h('div', { class: 'sec' }, h('h3', { text: 'Updates' }),
        h('div', { class: 'hint', text: 'You have version ' + (upd.current || S.version || '') + (S.edition === 'drm' ? ' (DRM edition)' : '') + '. Checking contacts GitHub and sends no personal data.' }),
        sw('Tell me at start-up when a new version is out', 'Looks once each time the browser starts, for new versions of Silos, its browser engine and yt-dlp (asks GitHub and the engine maker). Turn it off and it only checks when you press the button.', s.updateNotify !== false, v => call('settings:set', { updateNotify: v })),
        h('div', { class: 'row' }, h('button', { class: 'btn', text: upd.busy ? 'Checking…' : 'Check for updates', onclick: checkUpdates }),
          upd.canDownload ? h('button', { class: 'btn pri', text: 'Download ' + upd.latest, onclick: downloadUpdate }) : null,
          upd.newer && !upd.canDownload ? h('button', { class: 'btn pri', text: 'Get ' + upd.latest + ' at nesiam.com', onclick: () => call('app:site') }) : null),
        upd.msg ? h('div', { class: 'hint', text: upd.msg }) : null,
        S.parts && S.parts.engine ? h('div', { class: 'warn', text: 'A newer browser engine is out: Electron ' + S.parts.engine.latest + (S.parts.engine.chromium ? ' (Chromium ' + S.parts.engine.chromium + ')' : '') + '. You have ' + S.parts.engine.have + '. It cannot be installed on its own; it arrives with a Silos update.' }) : null,
        S.parts && S.parts.checked && !S.parts.engine && !S.parts.error ? h('div', { class: 'hint', text: 'The browser engine is the newest available for this edition.' }) : null,
        S.parts && S.parts.error ? h('div', { class: 'hint', text: S.parts.error }) : null,
        S.parts && S.parts.ytdlp ? h('div', { class: 'row' }, h('button', { class: 'btn pri', text: 'Update yt-dlp', onclick: () => call('update:ytdlp').then(r => { if (r) toast(r.msg); }) })) : null,
        S.parts && S.parts.checked && !S.parts.error ? h('div', { class: 'hint', text: S.parts.ytdlp ? 'A newer yt-dlp is out.' : S.parts.ytInstalled ? 'yt-dlp is up to date.' : 'yt-dlp: not installed by Silos, so there is nothing to update.' }) : null,
        h('div', { class: 'row' }, h('button', { class: 'btn', type: 'button', text: 'Verify a downloaded file…', title: 'Pick a Silos download and compare its SHA-256 with the official one on GitHub', onclick: verifyFile })),
        upd.verify ? h('div', { class: 'hint', style: 'color:' + (upd.verify.verdict === 'match' ? 'var(--ok)' : upd.verify.verdict === 'nomatch' ? 'var(--bad)' : 'inherit') + ';font-weight:600;user-select:text', text: (upd.verify.verdict === 'match' ? 'OK: ' : upd.verify.verdict === 'nomatch' ? 'WARNING: ' : '') + upd.verify.file + ' — ' + upd.verify.msg }) : null,
        upd.verify && upd.verify.sha ? h('div', { class: 'hint', style: 'user-select:text;word-break:break-all', text: 'SHA-256: ' + upd.verify.sha }) : null,
        upd.file ? h('div', { class: 'row' }, h('button', { class: 'ibtn', type: 'button', title: 'Show in folder', 'aria-label': 'Show the downloaded file in its folder', text: '\u{1F4C1}', onclick: () => call('update:reveal') }), h('b', { text: upd.file }), h('button', { class: 'btn pri', type: 'button', text: 'Run installer', onclick: () => call('update:run').then(r => { upd.msg = r.msg; drawPanel(); }) })) : null),
      h('div', { class: 'sec' }, h('h3', { text: 'Cookies' }), seg([['all', 'Allow all'], ['third-party', 'Block third-party'], ['none', 'Block all']], s.cookieMode, v => call('settings:set', { cookieMode: v })), h('div', { class: 'hint', text: 'Third-party cookies are the ones ad and tracking sites set from inside other pages. Per-site exceptions are under the shield button.' })),
      auditSection(s),
      h('div', { class: 'sec' }, h('h3', { text: 'Security' }),
        sw('HTTPS only', 'Upgrade plain http to https. If the secure version fails you are asked before using http. Local addresses are exempt.', s.httpsOnly, v => call('settings:set', { httpsOnly: v })),
        sw('Block known trackers', 'Stops requests to common ad and tracking hosts.', s.blockTrackers, v => call('settings:set', { blockTrackers: v })),
        sw('Speed dial: also add most visited sites', 'Off by default: Speed dial shows only the sites you pinned yourself. Turn this on to also fill it with your most visited sites (from your local history).', s.speedDialVisited === true, v => call('settings:set', { speedDialVisited: v })),
        sw('Hide empty ad boxes', 'Removes the blank “Advertisement” spaces left where ads and trackers were blocked, so the page closes up.', s.hideAds !== false, v => call('settings:set', { hideAds: v })),
        sw('Warn before risky links', 'Raw IP addresses, @ tricks, lookalike brand names and abused domain endings get a warning page first.', s.warnRiskyLinks, v => call('settings:set', { warnRiskyLinks: v })),
        sw('Ask before the first password on a site', 'The first time you type a password on a site, Silos shows you the real address before anything is sent. Big well-known sign-in sites and your trusted sites are not asked about.', s.pwNewSite !== false, v => call('settings:set', { pwNewSite: v })),
        h('div', { class: 'row' }, h('button', { class: 'btn sm', text: 'Forget sites I approved for passwords', onclick: () => call('pw:forget') })),
        sw('Scan the links on a page', 'Checks every link on the page you open. Risky ones get an amber outline, dangerous ones a red outline and a warning page when clicked. Press and hold a link to check it. Right-click a link and choose \u201cWhere does this link go?\u201d to see every redirect.', s.linkScan !== false, v => call('settings:set', { linkScan: v })),
        sw('Look up where hidden links lead', 'For shortened, tracking and suspicious links to other sites, Silos follows the redirects itself, without cookies or signing in, so it can judge the real destination. That site then sees a request from your connection (through your VPN or proxy if one is on). Turn off to check addresses only.', s.linkResolve !== false, v => call('settings:set', { linkResolve: v }))),
      h('div', { class: 'sec' }, h('h3', { text: 'Search engine' }), seg([['duckduckgo', 'DuckDuckGo'], ['startpage', 'Startpage'], ['google', 'Google'], ['bing', 'Bing']], s.searchEngine, v => call('settings:set', { searchEngine: v }))),
      h('div', { class: 'sec' }, h('h3', { text: 'Always on' }), h('ul', { class: 'hint', style: 'padding-left:18px;margin:0' }, ['Each tab is a separate sandboxed process with its own storage', 'Camera, microphone, location and notification requests are denied', 'Certificate errors cannot be bypassed', 'Cross-site Referer is cut to the site name; Global Privacy Control is sent', 'Pages cannot open file, data or custom-protocol addresses', 'Risky download types ask before saving'].map(x => h('li', { text: x })))));
  }
  body.scrollTop = keepScroll; if (focus && document.getElementById(focus) && document.getElementById(focus) !== document.activeElement) { const f = document.getElementById(focus); if (f.tagName === 'SUMMARY') f.focus({ preventScroll: true }); if (f.tagName === 'INPUT' && f.type !== 'checkbox') { f.focus(); try { f.setSelectionRange(f.value.length, f.value.length); } catch (e) { /* not a text field */ } } }
}
let addName = '', addColor = '#2f6fed';
const ADD_COLORS = ['#2f6fed', '#1f9d6b', '#c2410c', '#9333ea', '#be185d', '#0e7490', '#a16207'];
let renFrom = '', renName = '', mediaAdv = false;
function renameContainer(name) { clearInterval(reportTimer); renFrom = name; renName = name; panel = 'renc'; call('panel', true); S.panelOpen = true; drawPanel(); $('#panel').hidden = false; }
function addContainer() { clearInterval(reportTimer); addName = ''; addColor = ADD_COLORS[0]; panel = 'addc'; call('panel', true); S.panelOpen = true; drawPanel(); $('#panel').hidden = false; }

/* ---------- wiring ---------- */
$('#newtab').onclick = () => call('tab:new', { container: 'iso' });
$('#newtabIn').onclick = () => call('tab:newmenu'); $('#newtab').oncontextmenu = e => { e.preventDefault(); call('tab:newmenu'); };
window.silo.on('add-container', () => addContainer());
$('#back').onclick = () => call('nav:back', S.activeId); $('#fwd').onclick = () => call('nav:forward', S.activeId); $('#reload').onclick = () => call('nav:reload', S.activeId);
$('#addr').addEventListener('keydown', e => { if (e.key === 'Enter') { call('nav:go', S.activeId, e.target.value); e.target.blur(); } else if (e.key === 'Escape') { e.target.value = active().url; e.target.blur(); } });
$('#go').onclick = () => { call('nav:go', S.activeId, $('#addr').value); $('#addr').blur(); };
$('#addr').addEventListener('focus', e => e.target.select());
$('#star').onclick = () => call('bookmark:toggle');
$('#brand').onclick = e => { e.preventDefault(); call('app:site'); };
document.querySelectorAll('.mnu').forEach(b => { b.onclick = () => { const r = b.getBoundingClientRect(); call('menu:popup', b.dataset.m, r.left, r.bottom); }; });
$('#zoombtn').onclick = () => { const r = $('#zoombtn').getBoundingClientRect(); call('zoom:pop', Math.round(r.left + r.width / 2), Math.round(r.bottom)); };
$('#thmbtn').onclick = () => openPanel('theme'); $('#shield').onclick = () => openPanel('site'); $('#lock').onclick = () => openPanel('site'); $('#lock').onkeydown = e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); openPanel('site'); } }; $('#vpn').onclick = () => openPanel('vpn'); $('#mediabtn').onclick = () => openPanel('media'); $('#shotbtn').onclick = () => call('page:screenshot'); $('#pdfbtn').onclick = () => call('pdf:menu'); $('#privbtn').onclick = () => openPanel('privacy'); $('#histbtn').onclick = () => openPanel('history'); $('#inspbtn').onclick = () => openPanel('inspect'); $('#cirbtn').onclick = () => openPanel('circles'); $('#tokbtn').onclick = () => openPanel('m365'); $('#pinbtn').onclick = () => { const b = $('#pinbtn'); b.classList.remove('pinpop'); void b.offsetWidth; b.classList.add('pinpop'); call('pin:toggle').then(r => { if (r === false) toast('Open a website first, then pin it.'); else toast(r ? 'Pinned. It now shows on the new-tab page.' : 'Unpinned.'); }); }; $('#thrbtn').onclick = () => openPanel('threat'); $('#fsbtn').onclick = () => call('window:fullscreen'); const dlPop = auto => { const r = $('#dlbtn').getBoundingClientRect(); call('dlpop:pop', Math.round(r.right), Math.round(r.bottom), !!auto); };
$('#dlbtn').onclick = () => dlPop(false);
window.silo.on('dl-done', () => dlPop(true)); $('#setbtn').onclick = () => openPanel('settings');
$('#pclose').onclick = closePanel;
window.silo.on('state', s => { S = s; render(); });
window.silo.on('toast', toast);
window.silo.on('pc-new', d => { if (d && d.open) thrOpen.pc = true; if (d && d.trusted) thrOpen.trusted = true; if (panel === 'threat') loadThreat(true); });
window.silo.on('typed-new', () => { if (panel === 'threat') loadThreat(true); });
/* A tab that tried to reach another tab: it shakes and a small 3D note rises above it.
   On the note, the status word (Blocked) opens a list: Blocked, Allowed, Info. Clicking the rest of the note opens Containers & guard at that entry. */
const shakeAt = new Map(), pendingNote = new Map();   // pendingNote: tabs with an attempt the user has not looked at yet
let guardFocus = { gid: 0, until: 0 }, guardInfoUntil = 0, guardScroll = false;
const guardOpen = { blocked: true, allowed: true, trusted: false, contained: false, containers: true };   // which lists are expanded in Containers & guard
function showGuard(gid, info) {
  guardFocus = { gid: gid || 0, until: Date.now() + 15000 };
  if (info) guardInfoUntil = Date.now() + 15000;
  guardScroll = true;
  for (const [k, v] of pendingNote) if (v.gid === gid) pendingNote.delete(k);
  render();
  if (!S.panelOpen || panel !== 'circles') openPanel('circles'); else loadCircles(true);
  setTimeout(() => { if (panel === 'circles') schedulePanel(); }, 15100);   // the highlight ends
}
function guardAllow(gid) {
  return call('guard:set', gid, 'allowed').then(r => {
    if (!r || !r.ok) { toast('This one cannot be allowed any more.'); return false; }
    for (const [k, v] of pendingNote) if (v.gid === gid) pendingNote.delete(k);
    render(); if (panel === 'circles') loadCircles(true); return true;
  });
}
window.silo.on('tab-shake', d => {
  if (!d || typeof d.id !== 'number') return;
  shakeAt.set(d.id, Date.now()); pendingNote.set(d.id, d); render(); setTimeout(render, 700);   // the second draw clears the shake
  const el = document.querySelector('.tab[data-tid="' + d.id + '"]'); if (!el) return;
  const r = el.getBoundingClientRect();
  document.querySelectorAll('.tabnote,.tabmenu').forEach(x => x.remove());
  const blocked = d.status === 'blocked';
  const word = blocked ? 'Blocked' : 'Contained';
  const status = h('button', { class: 'tn-status', type: 'button', 'aria-haspopup': 'menu', 'aria-expanded': 'false', title: 'Choose what to do', text: word + ' \u25be' });
  const text = h('span', { class: 'tn-text', text: blocked ? 'tried to open a tab' : 'tried to reach other tabs' });
  const note = h('div', { class: 'tabnote', role: 'status', title: 'Click for details' }, status, text);
  let gone = 0, menu = null;
  /* stays about 30 seconds (and while the pointer is on it or its list is open), then fades; the tab keeps its red ! until you look at it */
  const fade = delay => { clearTimeout(gone); gone = setTimeout(() => { note.classList.add('leaving'); if (menu) menu.remove(); setTimeout(() => note.remove(), 700); }, delay); };
  const arm = () => { if (!menu) fade(30000); };
  note.addEventListener('mouseenter', () => clearTimeout(gone)); note.addEventListener('mouseleave', arm);
  text.onclick = () => { note.remove(); if (menu) menu.remove(); showGuard(d.gid, false); };
  const closeMenu = () => { if (menu) { menu.remove(); menu = null; status.setAttribute('aria-expanded', 'false'); document.removeEventListener('mousedown', outside, true); } };
  const outside = e => { if (menu && !menu.contains(e.target) && e.target !== status) closeMenu(); };
  const pick = v => {
    closeMenu();
    if (v === 'info') { showGuard(d.gid, true); return; }
    if (v === 'allowed') guardAllow(d.gid).then(ok => { if (!ok) return; note.classList.add('ok'); status.textContent = 'Allowed once'; status.disabled = true; text.textContent = 'opened once, in its own isolated tab'; fade(3500); });
  };
  status.onclick = e => {
    e.stopPropagation();
    if (menu) { closeMenu(); return; }
    const opts = blocked ? [['blocked', 'Blocked', 'Keep it blocked (default)'], ['allowed', 'Allow once', 'Open it once, in its own isolated tab'], ['info', 'Info', 'Explain this in Containers & guard']] : [['blocked', 'Contained', 'Nothing to allow: it stays inside this container (default)'], ['info', 'Info', 'Explain this in Containers & guard']];
    menu = h('div', { class: 'tabmenu', role: 'menu' }, opts.map(([v, l, t]) => h('button', { type: 'button', role: 'menuitemradio', 'aria-checked': String(v === 'blocked'), title: t, class: v === 'blocked' ? 'cur' : '', text: l, onclick: () => pick(v) })));
    document.body.append(menu);
    const nr = note.getBoundingClientRect();
    menu.style.left = nr.left + 'px'; menu.style.top = (nr.bottom + 2) + 'px';
    status.setAttribute('aria-expanded', 'true'); clearTimeout(gone);
    document.addEventListener('mousedown', outside, true);
    menu.querySelector('button').focus();
  };
  document.body.append(note);
  note.style.left = Math.max(4, Math.min(innerWidth - note.offsetWidth - 4, r.left + r.width / 2 - note.offsetWidth / 2)) + 'px';
  note.style.top = Math.max(0, r.top - note.offsetHeight - 2) + 'px';
  arm();
});
window.silo.on('verify-file', () => { if (!S.panelOpen || panel !== 'settings') openPanel('settings'); verifyFile(); });
window.silo.on('check-updates', () => { if (!S.panelOpen || panel !== 'settings') openPanel('settings'); checkUpdates(); });
$('#bmlabel').addEventListener('click', () => openBmMenu($('#bmlabel'), 'all', 0));
$('#updpill').addEventListener('click', () => { if (!S.panelOpen || panel !== 'settings') openPanel('settings'); });
window.silo.on('focus-address', () => $('#addr').focus());
window.silo.on('hold-result', d => { thrHeld = d && Array.isArray(d.ids) ? d.ids.filter(Number.isInteger) : []; if (!S.panelOpen || panel !== 'check') openPanel('check'); loadThreat(true); setTimeout(() => { const b = $('#pbody'); if (b) b.scrollTop = 0; }, 250); });
window.silo.on('reveal-tab', () => tabsFit(true));
window.silo.on('open-panel', n => { if (!S.panelOpen || panel !== n) openPanel(n); });
window.silo.invoke('state').then(s => { S = s; render(); });

/* Drag a tab (or the padlock) onto the bookmarks to bookmark that page. It always goes into column 1. */
(function () {
  const targets = '#bm, #bmcols, #bmlabel';
  let dragTid = 0, osDrag = false, osTid = 0;   /* a tab or the padlock is dragged as a real shortcut file, so it can also be dropped on the desktop or in a folder */
  document.addEventListener('dragstart', e => {
    const tab = e.target.closest && e.target.closest('.tab'), lock = e.target.id === 'lock';
    if (!tab && !lock) return; dragTid = tab ? +tab.dataset.tid : 0;
    const t = S && S.tabs.find(x => x.id === (dragTid || S.activeId)); if (!t || !/^https?:/i.test(t.url || '')) { e.preventDefault(); toast('Only web pages can be bookmarked.'); return; }
    e.preventDefault();
    startOsDrag(t.id);
  });
  function startOsDrag(id) {
    osDrag = true; osTid = id; document.body.classList.add('dnd');
    call('tab:dragout', id).then(r => { if (!r) { osDrag = false; document.body.classList.remove('dnd'); toast('Could not make a shortcut for this page.'); } });
  }
  let reorder = null;   /* {id, x, y, moved}: a tab is being dragged along the row (own mouse tracking: the browser's drag would swallow the mouse moves) */
  document.addEventListener('mousedown', e => {
    if (e.button !== 0 || e.target.closest('button')) return; const tab = e.target.closest && e.target.closest('.tab'); if (!tab) return;
    reorder = { id: +tab.dataset.tid, x: e.clientX, y: e.clientY, moved: false };
  }, true);
  document.addEventListener('mousemove', e => {
    if (!reorder) return;
    if (e.buttons === 0) { reorder = null; document.body.classList.remove('reorder'); return; }
    const bar = $('#tabstrip').getBoundingClientRect();
    if (e.clientY < bar.top - 24 || e.clientY > bar.bottom + 18 || e.clientX < 0 || e.clientX > innerWidth) { const id = reorder.id; reorder = null; document.body.classList.remove('reorder'); const pg = S && S.tabs.find(x => x.id === id); if (pg && /^https?:/i.test(pg.url || '')) startOsDrag(id); else toast('Only web pages can be bookmarked.'); return; }   // pulled out of the row: drag the page as a shortcut file
    if (!reorder.moved && Math.hypot(e.clientX - reorder.x, e.clientY - reorder.y) < 5) return;
    const tt = S && S.tabs.find(x => x.id === reorder.id); if (!reorder.moved && !(e.clientY < bar.top - 24 || e.clientY > bar.bottom + 18) && !tt) { reorder = null; return; }
    reorder.moved = true; document.body.classList.add('reorder');
    const strip = $('#tabs'), els = [...strip.querySelectorAll('.tab')].filter(x => +x.dataset.tid !== reorder.id);
    let idx = els.length; for (let i = 0; i < els.length; i++) { const r = els[i].getBoundingClientRect(); if (e.clientX < r.left + r.width / 2) { idx = i; break; } }
    const cur = [...strip.querySelectorAll('.tab')].map(x => +x.dataset.tid).indexOf(reorder.id);
    if (idx !== cur) call('tab:move', reorder.id, idx);
    if (e.clientX < bar.left + 40) strip.scrollLeft -= 12; else if (e.clientX > $('#tabs').getBoundingClientRect().right - 40) strip.scrollLeft += 12;   // near an edge: the row follows
  }, true);
  document.addEventListener('mouseup', () => { if (reorder) { reorder = null; document.body.classList.remove('reorder'); } }, true);
  document.addEventListener('dragend', () => { document.body.classList.remove('dnd'); document.querySelectorAll('.dropok').forEach(x => x.classList.remove('dropok')); });
  document.addEventListener('mousemove', e => { if (osDrag && e.buttons === 0) { osDrag = false; document.body.classList.remove('dnd'); document.querySelectorAll('.dropok').forEach(x => x.classList.remove('dropok')); } });
  const ok = e => e.dataTransfer && (osDrag && [...e.dataTransfer.types].includes('Files') || [...e.dataTransfer.types].includes('application/x-silo-tab'));
  document.addEventListener('drop', e => { if (osDrag) e.preventDefault(); }, true);   // a dropped shortcut file must never be opened by the toolbar page
  document.addEventListener('dragover', e => { if (!ok(e) || !e.target.closest(targets)) return; e.preventDefault(); e.dataTransfer.dropEffect = 'copy'; document.querySelectorAll('.dropok').forEach(x => x.classList.remove('dropok')); (e.target.closest('.bmc') || e.target.closest('#bm') || e.target.closest(targets)).classList.add('dropok'); });
  document.addEventListener('dragleave', e => { if (e.target.closest && e.target.closest(targets) && !e.relatedTarget) document.querySelectorAll('.dropok').forEach(x => x.classList.remove('dropok')); });
  document.addEventListener('drop', e => {
    if (!ok(e) || !e.target.closest(targets)) return; e.preventDefault(); document.body.classList.remove('dnd'); document.querySelectorAll('.dropok').forEach(x => x.classList.remove('dropok'));
    call('bookmark:add', osDrag ? osTid : +e.dataTransfer.getData('application/x-silo-tab') || 0).then(r => { if (r && r.msg) toast(r.msg); });
  });
})();

/* Many tabs: they keep a readable width and the row scrolls left and right (mouse wheel, the arrows, or a touchpad). The active tab is brought into view when it changes. */
let lastActiveTab = 0;
function tabsFit(reveal) {
  const strip = $('#tabs'), L = $('#tabL'), R = $('#tabR'); if (!strip) return;
  if (reveal) { const el = strip.querySelector('.tab[aria-selected="true"]'); if (el) { const a = el.offsetLeft - strip.offsetLeft, b = a + el.offsetWidth; if (a < strip.scrollLeft) strip.scrollLeft = a - 4; else if (b > strip.scrollLeft + strip.clientWidth) strip.scrollLeft = b - strip.clientWidth + 4; } }
  const over = strip.scrollWidth > strip.clientWidth + 1; L.hidden = R.hidden = !over;
  if (over) { L.disabled = strip.scrollLeft <= 0; R.disabled = strip.scrollLeft + strip.clientWidth >= strip.scrollWidth - 1; }
}
$('#tabstrip').addEventListener('wheel', e => { const s = $('#tabs'); if (s.scrollWidth <= s.clientWidth) return; e.preventDefault(); s.scrollLeft += Math.abs(e.deltaX) > Math.abs(e.deltaY) ? e.deltaX : e.deltaY; }, { passive: false });   // anywhere on the tab row, arrows and free space included
$('#tabs').addEventListener('scroll', () => tabsFit(false));
$('#tabL').onclick = () => $('#tabs').scrollBy({ left: -260, behavior: 'smooth' });
$('#tabR').onclick = () => $('#tabs').scrollBy({ left: 260, behavior: 'smooth' });
addEventListener('resize', () => tabsFit(false));
