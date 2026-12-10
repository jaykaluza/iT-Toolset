'use strict';
/* Runs in every tab before the page. Watches for pages trying to reach other tabs or read your clipboard, and reports to the browser. It changes nothing for the page. */
const { ipcRenderer, webFrame } = require('electron');
let n = 0;
window.addEventListener('__silo_guard', e => { if (n++ > 40) return; const d = String(e.detail || '').split('|'); ipcRenderer.send('guard:attempt', { kind: d[0].slice(0, 30), detail: (d[1] || '').slice(0, 120) }); });
webFrame.executeJavaScript('(' + function () {
  const rep = (k, d) => { try { window.dispatchEvent(new CustomEvent('__silo_guard', { detail: k + '|' + (d || '') })); } catch (e) { /* ignore */ } };
  try { const BC = window.BroadcastChannel; if (BC) window.BroadcastChannel = new Proxy(BC, { construct(t, a) { rep('broadcast', String(a[0]).slice(0, 60)); return Reflect.construct(t, a); } }); } catch (e) { /* ignore */ }
  try { const SW = window.SharedWorker; if (SW) window.SharedWorker = new Proxy(SW, { construct(t, a) { rep('sharedworker', String(a[0]).slice(0, 80)); return Reflect.construct(t, a); } }); } catch (e) { /* ignore */ }
  try { const c = navigator.clipboard; if (c) for (const m of ['read', 'readText']) { const f = c[m]; if (f) c[m] = function () { rep('clipboard', m); return f.apply(this, arguments); }; } } catch (e) { /* ignore */ }
  try { const md = navigator.mediaDevices; if (md && md.getDisplayMedia) { const f = md.getDisplayMedia; md.getDisplayMedia = function () { rep('screen', ''); return f.apply(this, arguments); }; } } catch (e) { /* ignore */ }
  try { const wo = window.open; window.open = function () { if (!(navigator.userActivation && navigator.userActivation.isActive)) rep('window.open', String(arguments[0] || '').slice(0, 100)); return wo.apply(this, arguments); }; } catch (e) { /* ignore */ }
}.toString() + ')()').catch(() => {});
