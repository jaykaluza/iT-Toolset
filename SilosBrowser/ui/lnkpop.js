'use strict';
const root = document.getElementById('root');
const mk = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };
const WORD = { ok: 'No warning signs', suspicious: 'Be careful', danger: 'Dangerous' };
const STATUS = s => s >= 300 && s < 400 ? 'redirects (' + s + ')' : s >= 200 && s < 300 ? 'page loads (' + s + ')' : s ? 'answers ' + s : '';
let sig = '';
function pill(level) { return mk('span', 'pill ' + level, WORD[level] || level); }
function drawLink(d) {
  const f = document.createDocumentFragment();
  const h = mk('h1'); h.append('Where this link goes ', pill(d.level)); const x = mk('button', 'x', '\u2715'); x.type = 'button'; x.title = 'Close'; x.setAttribute('aria-label', 'Close'); x.onclick = () => window.lnkApi.close(); h.append(x); f.append(h);
  if (d.canBack) { const b = mk('button', 'back', '\u2039 All flagged links'); b.type = 'button'; b.onclick = async () => { await window.lnkApi.back(); sig = ''; tick(); }; f.append(b); }
  if (d.text) f.append(mk('p', 'start', 'The page calls it: \u201c' + d.text + '\u201d'));
  if (d.busy && !d.hops.length) f.append(mk('p', 'busy', 'Following the link without opening it'));
  else {
    const ol = mk('ol', 'path');
    d.hops.forEach((p, i) => {
      const li = mk('li', p.level + (i === d.hops.length - 1 ? ' last' : '')); li.append(p.url);
      const st = p.note || STATUS(p.status); if (st) li.append(' ', mk('span', 'st', '\u2014 ' + st));
      for (const r of p.reasons) li.append(mk('span', 'why', r));
      ol.append(li);
    });
    f.append(ol);
    if (d.busy) f.append(mk('p', 'busy', 'Still following'));
    else if (d.error) f.append(mk('p', 'mut', 'Could not follow it: ' + d.error));
    else if (d.ask) { }
    else if (!d.redirected && d.hops.length) f.append(mk('p', 'mut', 'No redirects: it goes straight to this address.'));
  }
  const seen = new Set(d.hops.flatMap(p => p.reasons)); const lines = [...d.notes.filter(t => !/^Path:/.test(t) && !seen.has(t)), ...(d.tips || []).filter(t => !/^A step uses an unencrypted/.test(t) || d.level !== 'danger')]; if (lines.length && !d.busy) { const n = mk('div', 'note ' + d.level); const ul = mk('ul'); for (const t of lines.slice(0, 6)) ul.append(mk('li', null, t)); n.append(ul); f.append(n); }
  if (d.ask) f.append(mk('p', 'note suspicious', 'Not followed yet. This looks like a one-time or action link (sign in, confirm, unsubscribe). Following it could use it up or do what it says.'));
  const acts = mk('div', 'acts');
  if (d.ask) { const g = mk('button', '', 'Follow it anyway'); g.type = 'button'; g.onclick = async () => { await window.lnkApi.follow(); sig = ''; tick(); }; acts.append(g); } const target = d.final || d.url;
  if (!d.busy) {
    const o = mk('button', d.level === 'danger' ? 'danger' : '', d.level === 'danger' ? 'Open anyway (not recommended)' : 'Open in a new tab'); o.type = 'button'; o.onclick = () => window.lnkApi.open(d.url); acts.append(o);
  }
  const c1 = mk('button', '', 'Copy link'); c1.type = 'button'; c1.onclick = async () => { await window.lnkApi.copy(d.url); c1.textContent = 'Copied'; }; acts.append(c1);
  if (d.final && d.final !== d.url) { const c2 = mk('button', '', 'Copy final address'); c2.type = 'button'; c2.onclick = async () => { await window.lnkApi.copy(d.final); c2.textContent = 'Copied'; }; acts.append(c2); }
  f.append(acts); return f;
}
function drawPage(d) {
  const f = document.createDocumentFragment();
  const h = mk('h1'); h.append('Links on this page'); const x = mk('button', 'x', '\u2715'); x.type = 'button'; x.title = 'Close'; x.setAttribute('aria-label', 'Close'); x.onclick = () => window.lnkApi.close(); h.append(x); f.append(h);
  if (!d.enabled) f.append(mk('p', 'mut', 'The link scanner is switched off (Settings, Privacy and safety).'));
  else if (!d.scanned) f.append(mk('p', 'busy', 'Scanning the links of this page'));
  else if (!d.flagged.length) f.append(mk('p', 'mut', 'Checked ' + d.total + ' link' + (d.total === 1 ? '' : 's') + '. None has a warning sign.'));
  else {
    f.append(mk('p', 'mut', 'Checked ' + d.total + ' links. ' + d.flagged.length + ' flagged (marked on the page). Click one to see where it goes.'));
    const ul = mk('ul', 'list');
    for (const l of d.flagged) {
      const li = mk('li', l.level); li.tabIndex = 0; li.setAttribute('role', 'button');
      li.append(mk('span', 't', (l.level === 'danger' ? 'Blocked: ' : '') + (l.text || l.href)), mk('span', 'u', l.href));
      for (const r of l.reasons.slice(0, 2)) li.append(mk('span', 'r', r));
      const go = async () => { await window.lnkApi.show(l.href); sig = ''; tick(); }; li.onclick = go; li.onkeydown = e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); go(); } };
      ul.append(li);
    }
    f.append(ul);
  }
  return f;
}
const HOVER = location.hash === '#hover';
function drawHover(d) {
  const f = document.createDocumentFragment();
  const h = mk('h1'); h.append(pill(d.level), d.level === 'danger' ? ' This link is blocked' : ' This link looks odd'); f.append(h);
  if (d.text) f.append(mk('p', 'start', 'Shown as: \u201c' + d.text.slice(0, 80) + '\u201d'));
  for (const r of d.reasons) f.append(mk('p', 'why-l', r));
  if (d.final) f.append(mk('p', 'start', 'Ends up at: ' + d.final.slice(0, 160) + (d.hops > 2 ? ' (' + d.hops + ' steps)' : '')));
  else if (d.busy) f.append(mk('p', 'busy', 'Following it'));
  f.append(mk('p', 'mut', 'Right-click the link and choose \u201cWhere does this link go?\u201d for every step.'));
  return f;
}
async function tick() {
  if (HOVER) { let d; try { d = await window.lnkApi.hover(); } catch (e) { return; } if (!d) return; const s = JSON.stringify(d); if (s === sig) return; sig = s; root.textContent = ''; root.append(drawHover(d)); window.lnkApi.hoverSize(Math.ceil(document.body.getBoundingClientRect().height) + 2); return; }
  let d; try { d = await window.lnkApi.get(); } catch (e) { return; } if (!d) return;
  const s = JSON.stringify(d); if (s === sig) return; sig = s;
  root.textContent = ''; root.append(d.mode === 'link' ? drawLink(d) : drawPage(d));
  window.lnkApi.size(Math.ceil(document.body.getBoundingClientRect().height) + 2);
}
document.addEventListener('keydown', e => { if (e.key === 'Escape') window.lnkApi.close(); });
tick(); setInterval(tick, 500);
