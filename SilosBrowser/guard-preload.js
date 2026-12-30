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

/* Text you did not enter. In the isolated world (the page cannot see or change this) Silos keeps what YOU put in: keys pressed, pasted, dropped and dictated text. When a message is sent
   from a text box, any long stretch that is in the box but was never entered that way, and any invisible character, is reported to the browser. What you typed never leaves this script. */
(function () {
  let typed = '', given = '', lastKey = 0, composing = false, lastField = null; const told = new Set();
  const cap = s => s.length > 120000 ? s.slice(-100000) : s;
  const add = t => { if (t) given = cap(given + ' ' + String(t).slice(0, 50000)); };
  const textual = el => el && el.tagName === 'INPUT' && /^(text|search|)$/i.test(el.getAttribute('type') || '');
  const fieldOf = t => {
    if (!t) return null; if (t.nodeType !== 1) t = t.parentElement;
    if (!t) return null; if (t.tagName === 'TEXTAREA' || textual(t)) return t;
    if (!t.isContentEditable) return null; while (t.parentElement && t.parentElement.isContentEditable) t = t.parentElement; return t;
  };
  const from = e => fieldOf(e.composedPath ? e.composedPath()[0] : e.target);
  const read = el => {
    if (el.tagName === 'TEXTAREA' || el.tagName === 'INPUT') return String(el.value || '');
    let t = String(el.innerText || ''); try { for (const q of el.querySelectorAll('blockquote,.gmail_signature')) t = t.replace(q.innerText, ' '); } catch (x) { /* keep all */ }   // quoted mail and signatures are not new text
    return t;
  };
  const norm = s => String(s).replace(/[\s\u00a0]+/g, ' ').toLowerCase();
  const foreign = text => {
    const words = text.split(/[\s\u00a0]+/).filter(Boolean).slice(0, 4000), pools = [norm(typed), norm(given)], inPool = s => pools.some(p => p.includes(s));
    const own = i => { const w = words[i].toLowerCase(); if (words.length === 1) return inPool(w); return (i > 0 && inPool(words[i - 1].toLowerCase() + ' ' + w)) || (i + 1 < words.length && inPool(w + ' ' + words[i + 1].toLowerCase())) || (w.length > 12 && inPool(w)); };
    const runs = []; let run = []; const end = () => { const s = run.join(' '); if (run.length >= 4 || s.length >= 40) runs.push(s.slice(0, 600)); run = []; };
    words.forEach((w, i) => { if (own(i)) end(); else run.push(w); }); end(); return runs.slice(0, 5);
  };
  /* sending: the browser may hold it until you have typed a code (false = held) */
  const gate = (e, a) => { if (ipcRenderer.sendSync('ask:gate', a) !== false) return true; e.preventDefault(); e.stopImmediatePropagation(); return false; };
  const labelOf = b => [b.getAttribute('aria-label'), b.getAttribute('title'), b.getAttribute('data-testid'), b.value, String(b.textContent || '').trim().slice(0, 40)].filter(Boolean).join(' ');
  const SENDS = /(?<![a-z])(send|submit|post|reply|publish|comment|tweet|pay|buy|order|checkout|confirm|transfer|sign ?in|log ?in|continue|delete|wy\u015blij|opublikuj|odpowiedz|zap\u0142a\u0107|zaloguj|potwierd\u017a|usu\u0144|enviar|publicar|responder|envoyer|publier|r\u00e9pondre|senden|antworten|anmelden|invia|verzenden|skicka)/i;
  const sends = b => (b.form && (b.type === 'submit' || b.type === 'image')) || SENDS.test(labelOf(b));
  const signIn = (e, el) => { const f = el && el.closest && el.closest('form'), pw = f ? f.querySelector('input[type="password"]') : el && el.type === 'password' ? el : null; return !pw || !pw.value || gate(e, { kind: 'signin' }); };
  let okHidden = '';
  const HIDDEN = /[\u200B\u202A-\u202E\u2060-\u2064\u2066-\u2069]|[\u{E0000}-\u{E007F}]/gu;
  /* e and how are given when this is a sending: then the answer is false if it was held */
  const check = (el, e, how) => {
    if (!el || !el.isConnected) return true; const text = read(el).slice(0, 20000); if (!text.trim()) return true;
    const marks = text.match(HIDDEN) || [], hid = marks.length >= 3 || /[\u202A-\u202E\u2066-\u2069]|[\u{E0000}-\u{E007F}]/u.test(text), runs = foreign(text), hidden = hid && marks.join('') !== okHidden ? marks.join('').slice(0, 8000) : '';
    if (!runs.length && !hidden) return true;
    const key = text.length + ':' + text.slice(0, 200) + text.slice(-100); if (told.has(key)) return true;
    if (how) {
      let q = ''; try { q = decodeURIComponent(location.search.replace(/\+/g, ' ')); } catch (x) { /* odd address */ }
      const old = norm((el.defaultValue || '') + ' ' + q);   // what the page itself came with, such as your last search
      if (!gate(e, { kind: 'typed', how, runs, hidden, pre: !hidden && runs.every(r => norm(r).trim().split(' ').filter(w => !old.includes(w)).length < 2) })) return false;
      runs.forEach(add); if (hidden) okHidden = marks.join('');
    } else ipcRenderer.send('typed:report', { runs, hidden });
    told.add(key); return true;
  };
  addEventListener('keydown', e => {
    if (!e.isTrusted) { if (e.key === 'Enter') check(from(e)); return; }
    lastKey = Date.now();
    if (e.key.length === 1 && !e.ctrlKey && !e.metaKey) typed = cap(typed + e.key); else if (e.key === 'Backspace') typed = typed.slice(0, -1); else if (e.key === 'Enter') typed += ' ';
    if (e.key === 'Enter' && !e.shiftKey && !e.isComposing) { const t = e.composedPath()[0]; if (t && t.tagName === 'INPUT' && !signIn(e, t)) return; check(from(e), e, 'send'); }
  }, true);
  addEventListener('beforeinput', e => {
    if (!e.isTrusted || !String(e.inputType || '').startsWith('insert')) return;
    const data = e.data || (e.dataTransfer && e.dataTransfer.getData('text/plain')) || '';
    if (e.inputType === 'insertText' && data.length > 20 && !composing && Date.now() - lastKey > 300) return;   // a whole sentence with no key pressed was put there by a script
    add(data);
  }, true);
  addEventListener('compositionstart', e => { if (e.isTrusted) composing = true; }, true);
  addEventListener('compositionend', e => { if (e.isTrusted) { composing = false; add(e.data); } }, true);
  addEventListener('paste', e => { if (e.isTrusted && e.clipboardData) add(e.clipboardData.getData('text/plain')); }, true);
  addEventListener('drop', e => { if (e.isTrusted && e.dataTransfer) add(e.dataTransfer.getData('text/plain')); }, true);
  addEventListener('focusin', e => { const f = from(e); if (f) lastField = f; }, true);
  addEventListener('input', e => { const f = from(e); if (f) lastField = f; }, true);
  addEventListener('click', e => {
    const t = e.composedPath ? e.composedPath()[0] : e.target, b = t && t.closest && t.closest('button,[role="button"],input[type="submit"],input[type="image"]'); if (!b) return;
    if (!sends(b)) { check(lastField); return; }
    if (e.isTrusted && !/^(touch|pen)$/.test(e.pointerType) && !gate(e, { kind: 'noinput', label: labelOf(b).slice(0, 80) })) return;   // the browser compares it with the mouse and key input it passed on: a press through the accessibility interface looks real in the page, but no input came before it
    if (e.isTrusted && !signIn(e, b)) return;
    check(lastField, e, 'send');
  }, true);
  addEventListener('submit', e => { try { for (const el of e.target.querySelectorAll('textarea,input,[contenteditable="true"]')) if (!check(fieldOf(el), e, 'submit')) return; } catch (x) { /* none */ } }, true);
  ipcRenderer.on('typed:allow', (e, t) => add(t));   // text you pasted from a Silos vault
})();
