'use strict';
/* Finds things a page keeps where you cannot see them: pushed off the screen, shrunk to a dot, fully transparent, or laid invisibly over the page.
   scan() runs INSIDE the page (isolated world, read-only). judge() turns the raw list into findings. Being hidden is common and usually harmless, so most items are only notes. */
function scan() {
  const out = [], W = innerWidth, H = innerHeight, MAX = 60;
  const roots = [document]; for (let i = 0; i < roots.length && roots.length < 40; i++) { let n = 0; for (const e of roots[i].querySelectorAll('*')) { if (++n > 20000) break; if (e.shadowRoot) roots.push(e.shadowRoot); } }
  const all = sel => { const r = []; for (const x of roots) for (const e of x.querySelectorAll(sel)) { if (r.length > 1500) return r; r.push(e); } return r; };
  const how = e => {
    const r = e.getBoundingClientRect(); let op = 1, clip = false;
    for (let n = e; n && n.nodeType === 1; n = n.parentElement || (n.getRootNode && n.getRootNode().host)) {
      const c = getComputedStyle(n); if (c.display === 'none') return 'none'; op *= parseFloat(c.opacity);
      if (n === e && (c.visibility === 'hidden' || c.visibility === 'collapse')) return 'invisible';
      if (/inset\((50|100)%|circle\(0|rect\(0(px)?,? 0(px)?,? 0(px)?,? 0(px)?\)/.test(c.clipPath + ' ' + c.clip)) clip = true;
    }
    if (r.right + scrollX <= 0 || r.bottom + scrollY <= 0 || r.left + scrollX >= Math.max(document.documentElement.scrollWidth, W) + 200) return 'offscreen';
    if (op < 0.05) return 'transparent'; if (r.width < 4 || r.height < 4) return 'tiny'; if (clip) return 'clipped'; return '';
  };
  const add = (kind, e, h, extra) => { if (out.length < MAX) { const r = e.getBoundingClientRect(); out.push(Object.assign({ kind, how: h, x: Math.round(r.left + scrollX), y: Math.round(r.top + scrollY), w: Math.round(r.width), h: Math.round(r.height) }, extra)); } };
  const src = e => { try { return new URL(e.src || e.data || e.href || '', location.href).href.slice(0, 500); } catch (x) { return ''; } };
  for (const e of all('iframe,embed,object')) { const h = how(e); if (h) add('frame', e, h, { src: src(e) }); }
  for (const e of all('input,textarea')) {
    if (e.tagName === 'INPUT' && !/^(text|email|tel|password|number|url|search)$/.test(e.type)) continue;
    const h = how(e); if (!h || h === 'none') continue;
    const id = (e.name + ' ' + e.id + ' ' + e.autocomplete).toLowerCase().slice(0, 120);
    const what = e.type === 'password' ? 'password' : /cc-|card|cvc|cvv|iban/.test(id) ? 'card' : /street|address|postal|zip|bday|birth|phone|tel\b/.test(id) || e.type === 'tel' ? 'personal' : /mail|user|login/.test(id) || e.type === 'email' ? 'login' : 'other';
    add('field', e, h, { what, off: e.autocomplete === 'off' || e.tabIndex < 0 });
  }
  for (const e of all('video,audio')) { if (e.paused || e.ended) continue; const h = e.tagName === 'AUDIO' && !e.controls ? '' : how(e); if (h) add('media', e, h, { muted: e.muted, src: String(e.currentSrc || '').slice(0, 200) }); }
  /* an invisible layer over the page: what is really on top where you would click? */
  const seen = new Set();
  for (let i = 1; i < 6; i++) for (let j = 1; j < 6; j++) {
    const e = document.elementFromPoint(W * i / 6, H * j / 6); if (!e || seen.has(e)) continue; seen.add(e); const r = e.getBoundingClientRect();
    if (r.width * r.height < W * H * 0.3 || e === document.body || e === document.documentElement) continue;
    const c = getComputedStyle(e), frame = e.tagName === 'IFRAME', link = e.closest('a[href]'), see = how(e) === 'transparent';
    const empty = !frame && !e.textContent.trim() && !e.querySelector('img,svg,video,canvas,input') && !/^(IMG|VIDEO|CANVAS|SVG|EMBED|OBJECT)$/i.test(e.tagName) && c.backgroundImage === 'none' && /rgba\(.*, 0(\.0\d*)?\)|transparent/.test(c.backgroundColor);
    if ((frame && see) || (link && (see || empty)) || (see && e.onclick)) add('overlay', e, 'transparent', { frame, src: frame ? src(e) : link ? src(link) : '', share: Math.min(100, Math.round(100 * r.width * r.height / (W * H))) });
  }
  return out;
}
const SCAN = '(' + scan.toString() + ')()';
const HOW = { none: 'switched off (not displayed)', invisible: 'set to invisible', offscreen: 'placed outside the screen', transparent: 'fully transparent', tiny: 'shrunk to almost nothing', clipped: 'cut away so nothing shows' };
const safeHost = u => { try { return new URL(u).hostname.toLowerCase(); } catch (e) { return ''; } };
/* ctx: { pageHost, reg(host), listed(url) -> bool, hasVisiblePassword } */
function judge(items, ctx) {
  const f = [], list = Array.isArray(items) ? items.slice(0, 60) : [], add = (level, code, title, text) => f.push({ level, code, title, text });
  const own = h => !h || ctx.reg(h) === ctx.reg(ctx.pageHost);
  for (const i of list) {
    const h = safeHost(i.src), where = HOW[i.how] || 'hidden';
    if (i.kind === 'frame' && h && ctx.listed(i.src)) add('high', 'hidframe', 'A hidden frame loads a site known to be harmful', h + ' is ' + where + ' on this page.');
    if (i.kind === 'overlay') add('warn', 'overlay', 'An invisible layer covers the page', (i.frame ? 'A transparent frame' + (h ? ' from ' + h : '') : 'An invisible link' + (h ? ' to ' + h : '')) + ' lies over about ' + (Number(i.share) || 0) + '% of the page. Your clicks go to it, not to what you see (this trick is called clickjacking).');
    if (i.kind === 'media' && !i.muted) add('warn', 'hidmedia', 'Sound or video plays where you cannot see it', 'A player is ' + where + '.');
    if (i.kind === 'media' && i.muted) add('info', 'hidmedia', 'A silent video plays where you cannot see it', 'A player is ' + where + '. Often used to run up advert views.');
  }
  const fields = list.filter(i => i.kind === 'field' && !i.off), sens = fields.filter(i => i.what === 'card' || i.what === 'personal');
  if (sens.length) add('warn', 'hidfield', sens.length + ' hidden field' + (sens.length > 1 ? 's ask' : ' asks') + ' for personal or card details', 'You cannot see ' + (sens.length > 1 ? 'them' : 'it') + ', but a browser or password manager that fills in forms could put your details there. ' + 'They are ' + (HOW[sens[0].how] || 'hidden') + '.');
  const frames = list.filter(i => i.kind === 'frame' && !own(safeHost(i.src)) && !ctx.listed(i.src));
  if (frames.length) add('info', 'hidframes', frames.length + ' hidden frame' + (frames.length > 1 ? 's' : '') + ' from other sites', [...new Set(frames.map(i => safeHost(i.src)))].slice(0, 6).join(', ') + '. Common for adverts, sign-in and robot checks.');
  const seen = new Set(); return f.filter(x => { const k = x.code + x.text; if (seen.has(k)) return false; seen.add(k); return true; }).slice(0, 12);
}
module.exports = { SCAN, scan, judge, HOW };
