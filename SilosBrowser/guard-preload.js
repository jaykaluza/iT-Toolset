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

/* Press and hold the left mouse button on a link or image for about 0.7 seconds and the browser checks it for you and explains what it found (the same check as the right-click menu).
   Nothing is changed on the page; releasing after a hold does not open the link. Only the address is sent to the browser. */
(function () {
  let timer = null, sx = 0, sy = 0, held = false, last = 0;
  const cancel = () => { if (timer) { clearTimeout(timer); timer = null; } };
  const http = u => typeof u === 'string' && /^https?:/i.test(u);
  const EM = /[A-Za-z0-9._%+'-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z][A-Za-z0-9-]{1,62}/g;
  const firstEmail = t => { const m = String(t || '').match(EM); return m ? m[0] : ''; };
  const emailAt = ev => { try { const r = document.caretRangeFromPoint && document.caretRangeFromPoint(ev.clientX, ev.clientY); if (!r || r.startContainer.nodeType !== 3) return ''; const tx = r.startContainer.data || '', off = r.startOffset; let m; EM.lastIndex = 0; while ((m = EM.exec(tx))) { if (off >= m.index && off <= m.index + m[0].length) { const q = document.createRange(); q.setStart(r.startContainer, m.index); q.setEnd(r.startContainer, m.index + m[0].length); const bx = q.getBoundingClientRect(); if (ev.clientX >= bx.left - 2 && ev.clientX <= bx.right + 2 && ev.clientY >= bx.top - 2 && ev.clientY <= bx.bottom + 2) return m[0]; } } } catch (x) { /* none */ } return ''; };
  addEventListener('mousedown', e => {
    cancel(); held = false;
    if (!e.isTrusted || e.button !== 0 || e.ctrlKey || e.shiftKey || e.altKey || e.metaKey || !e.target || !e.target.closest) return;
    if (e.target.closest('input,textarea,select,[contenteditable="true"]')) return;
    const a = e.target.closest('a[href]'), im = e.target.closest('img');
    /* An email address: a mailto: link, or an address written in the page text under the pointer. */
    let email = '', shown = '';
    if (a && /^mailto:/i.test(a.getAttribute('href') || '')) { email = firstEmail(decodeURIComponent((a.getAttribute('href') || '').replace(/^mailto:/i, '').split('?')[0]).split(/[,;]/)[0]); shown = (a.textContent || '').trim(); }
    else if (!a && !im) { email = emailAt(e); shown = email; }
    if (!a && !im && !email) return;
    const link = a && http(a.href) ? a.href : '', img = im && (http(im.currentSrc || im.src) || /^data:image\//i.test(im.currentSrc || im.src || '')) ? (im.currentSrc || im.src) : '';
    if (!link && !img && !email) return;
    sx = e.clientX; sy = e.clientY;
    timer = setTimeout(() => { timer = null; if (Date.now() - last < 1500) return; last = Date.now(); held = true; ipcRenderer.send('hold:check', { link: link.slice(0, 2000), img: img.slice(0, 200000), email: email.slice(0, 254), shown: shown.slice(0, 200) }); }, 700);
  }, true);
  addEventListener('mousemove', e => { if (timer && (Math.abs(e.clientX - sx) > 6 || Math.abs(e.clientY - sy) > 6)) cancel(); }, true);
  addEventListener('mouseup', cancel, true); addEventListener('dragstart', cancel, true); addEventListener('wheel', cancel, true); addEventListener('blur', cancel);
  addEventListener('click', e => { if (held) { held = false; e.preventDefault(); e.stopImmediatePropagation(); } }, true);
})();

/* A password field is being used: tell the browser THAT it happens (never what is typed), so it can check the page again and hold what the page sends if the page looks risky. */
(function () {
  const isPw = e => { const t = e.composedPath ? e.composedPath()[0] : e.target; return e.isTrusted && t && t.tagName === 'INPUT' && t.type === 'password'; };
  let last = 0;
  addEventListener('focusin', e => { if (isPw(e)) ipcRenderer.send('pw:focus'); }, true);
  addEventListener('beforeinput', e => { if (isPw(e) && Date.now() - last > 400) { last = Date.now(); ipcRenderer.send('pw:typing'); } }, true);
})();
