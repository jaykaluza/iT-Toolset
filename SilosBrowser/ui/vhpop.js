'use strict';
const listEl = document.getElementById('list'), flt = document.getElementById('flt'), msg = document.getElementById('msg'), cnt = document.getElementById('cnt');
const mk = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };
const fmt = n => n > 1e9 ? (n / 1e9).toFixed(1) + ' GB' : n > 1e6 ? (n / 1e6).toFixed(1) + ' MB' : n > 1e3 ? Math.round(n / 1e3) + ' KB' : n + ' B';
let rows = [], active = null, siteDone = false, timer = null;
const fit = () => window.vhApi.size(Math.ceil(document.body.getBoundingClientRect().height) + 2);
function draw() {
  const min = +flt.value || 0, shown = rows.filter(r => r.audio || !min || r.h >= min); listEl.textContent = '';
  cnt.textContent = shown.length + ' found';
  for (const r of shown) {
    const row = mk('div', 'row'); row.setAttribute('role', 'listitem');
    row.append(mk('div', 'q', r.label));
    const i = mk('div', 'i'); i.append(mk('div', 'n', r.name)); i.title = r.name;
    const live = active && active.row === r.id ? active.st : null;
    i.append(mk('div', 'm', live && live.state === 'progressing' ? (live.pct ? live.pct + '%' : 'Starting\u2026') : (r.size ? (r.est ? '\u2248 ' : '') + fmt(r.size) : 'size unknown') + (r.note ? ' \u00b7 ' + r.note : '')));
    if (live && live.state === 'progressing') { const b = mk('div', 'bar'); const f = mk('i'); f.style.width = (live.pct || 3) + '%'; b.append(f); i.append(b); }
    row.append(i);
    if (live && live.state === 'progressing') { const c = mk('button', 'stop', 'Cancel'); c.type = 'button'; c.onclick = async () => { await window.vhApi.cancel(live.id); poll(); }; row.append(c); }
    else { const g = mk('button', 'go', live && live.state === 'completed' ? 'Done' : 'Download'); g.type = 'button'; g.disabled = !!(active && active.st && active.st.state === 'progressing'); g.onclick = async () => { const x = await window.vhApi.get(r.id); if (x && x.ok) { active = { row: r.id, st: { state: 'progressing', pct: 0, id: 0 } }; msg.textContent = ''; poll(); startPoll(); } else msg.textContent = (x && x.msg) || 'Could not start.'; draw(); }; row.append(g); }
    listEl.append(row);
  }
  if (!shown.length) listEl.append(mk('div', 'none', rows.length ? 'Nothing at this quality or higher. Choose All qualities.' : 'Nothing found yet. Press play on the page, wait a few seconds and reopen this window.'));
  fit();
}
async function poll() {
  if (!active) return; const s = await window.vhApi.status(); const st = s && s[0];
  if (st) { active.st = st; if (st.state !== 'progressing') { clearInterval(timer); timer = null; msg.textContent = st.state === 'completed' ? 'Saved: ' + st.name : st.state === 'cancelled' ? 'Cancelled.' : (st.error || 'Did not finish.'); if (st.state !== 'completed') active = null; } }
  draw();
}
const startPoll = () => { clearInterval(timer); timer = setInterval(poll, 700); };
async function load(site) { msg.textContent = site ? 'Asking the site\u2026 this can take up to a minute.' : 'Looking\u2026'; document.getElementById('site').disabled = true; const r = await window.vhApi.list(site); rows = (r && r.rows) || []; if (site) siteDone = true; msg.textContent = site && r && r.error ? r.error : ''; document.getElementById('site').disabled = siteDone; draw(); }
flt.onchange = draw; document.getElementById('close').onclick = () => window.vhApi.close(); document.getElementById('site').onclick = () => load(true);
document.addEventListener('keydown', e => { if (e.key === 'Escape') window.vhApi.close(); });
load(false);
