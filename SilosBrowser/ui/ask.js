'use strict';
const $ = id => document.getElementById(id), api = window.askApi, opened = Date.now();
/* drawn as a picture, so the code is not in the page as text that another program could read */
function draw(code) {
  const c = $('pic').getContext('2d'), ink = getComputedStyle(document.body).color; c.fillStyle = ink; c.strokeStyle = ink; c.font = '600 72px Consolas, monospace'; c.textAlign = 'center'; c.textBaseline = 'middle';
  [...code].forEach((d, i) => { c.save(); c.translate(68 + i * 76, 58 + (Math.random() - .5) * 14); c.rotate((Math.random() - .5) * .3); c.fillText(d, 0, 0); c.restore(); });
  c.globalAlpha = .35; c.lineWidth = 3; for (let i = 0; i < 3; i++) { c.beginPath(); c.moveTo(0, Math.random() * 112); c.lineTo(440, Math.random() * 112); c.stroke(); }
}
api.get().then(q => { if (!q) return; $('what').textContent = q.what; if (q.more) { $('more').textContent = q.more; $('more').hidden = false; } if (q.quiet) { $('qtext').textContent = q.quiet; $('qrow').hidden = false; } draw(q.code); $('code').focus(); });
$('no').onclick = () => api.cancel();
$('f').onsubmit = async e => {
  e.preventDefault(); if (Date.now() - opened < 500 || !$('code').value.trim()) return;   // the key press that caused the question must not answer it
  if (await api.answer($('code').value, $('quiet').checked) === 'wrong') { $('msg').textContent = 'That is not the code. Try again.'; $('code').value = ''; $('code').focus(); }
};
addEventListener('keydown', e => { if (e.key === 'Escape') api.cancel(); });
