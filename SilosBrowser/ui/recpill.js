'use strict';
const t0 = Date.now(), el = document.getElementById('t');
setInterval(() => { const s = Math.floor((Date.now() - t0) / 1000); el.textContent = 'Recording ' + Math.floor(s / 60) + ':' + String(s % 60).padStart(2, '0'); }, 500);
document.getElementById('stop').onclick = () => window.recPill.stop();
