'use strict';
/* Performance monitor: pure helpers (no Electron here, so they can be unit-tested).
   main.js collects the raw numbers; this file turns them into plain-language findings. */

/* A rolling window of [time, value] pairs. */
class Ring {
  constructor(maxAgeMs, cap) { this.maxAge = maxAgeMs || 30000; this.cap = cap || 2000; this.a = []; }
  add(v, now) { now = now || Date.now(); if (!Number.isFinite(v)) return; this.a.push([now, v]); if (this.a.length > this.cap) this.a.shift(); this.trim(now); }
  trim(now) { now = now || Date.now(); while (this.a.length && now - this.a[0][0] > this.maxAge) this.a.shift(); }
  stats(now) {
    this.trim(now); const n = this.a.length; if (!n) return { n: 0, avg: 0, p95: 0, max: 0, min: 0 };
    const v = this.a.map(x => x[1]).sort((x, y) => x - y); const sum = v.reduce((s, x) => s + x, 0);
    return { n, avg: sum / n, p95: v[Math.min(n - 1, Math.floor(n * 0.95))], max: v[n - 1], min: v[0] };
  }
}

const num = (x, lo, hi) => { x = Number(x); return Number.isFinite(x) ? Math.min(hi, Math.max(lo, x)) : 0; };
const ET = new Set(['slow-2g', '2g', '3g', '4g']);

/* What the page tells us is untrusted: keep numbers only, clamp them, keep at most four videos. */
function cleanPage(raw) {
  let o; try { o = typeof raw === 'string' ? JSON.parse(raw) : raw; } catch (e) { return null; }
  if (!o || typeof o !== 'object') return null;
  const v = (Array.isArray(o.v) ? o.v : []).slice(0, 4).map(x => x && typeof x === 'object' ? ({
    t: num(x.t, 0, 1e7), paused: x.paused === true, ended: x.ended === true, rs: num(x.rs, 0, 4), ns: num(x.ns, 0, 3),
    w: num(x.w, 0, 16384), h: num(x.h, 0, 16384), rate: num(x.rate, 0, 16) || 1, dropped: num(x.dropped, 0, 1e9), total: num(x.total, 0, 1e9),
    ahead: num(x.ahead, 0, 1e5), vis: x.vis === true, dur: num(x.dur, 0, 1e7)
  }) : null).filter(Boolean);
  const c = o.c && typeof o.c === 'object' ? o.c : {};
  const r = (Array.isArray(o.r) ? o.r : []).slice(-40).map(x => num(x, 0, 1e6));
  return { v, c: { et: ET.has(c.et) ? c.et : '', rtt: num(c.rtt, 0, 1e5), dl: num(c.dl, 0, 1e5) }, r, hid: o.hid === true };
}

/* The expression run inside the page (read-only, leaves nothing behind in it). */
const PAGE_EXPR = '(()=>{try{const v=[...document.querySelectorAll("video")].slice(0,4).map(e=>{const q=e.getVideoPlaybackQuality?e.getVideoPlaybackQuality():{};let a=0;try{for(let i=0;i<e.buffered.length;i++){if(e.buffered.start(i)<=e.currentTime+0.1&&e.buffered.end(i)>=e.currentTime)a=e.buffered.end(i)-e.currentTime}}catch(x){}' +
  'return{t:e.currentTime,paused:e.paused,ended:e.ended,rs:e.readyState,ns:e.networkState,w:e.videoWidth,h:e.videoHeight,dur:isFinite(e.duration)?e.duration:0,rate:e.playbackRate,dropped:q.droppedVideoFrames||0,total:q.totalVideoFrames||0,ahead:a,vis:e.offsetWidth*e.offsetHeight>0}});' +
  'const c=navigator.connection||{};let r=[];try{r=performance.getEntriesByType("resource").filter(x=>x.initiatorType==="fetch"||x.initiatorType==="xmlhttprequest").slice(-40).map(x=>Math.round(x.duration))}catch(x){}' +
  'return JSON.stringify({v:v,c:{et:c.effectiveType||"",rtt:c.rtt||0,dl:c.downlink||0},r:r,hid:document.hidden})}catch(e){return "{}"}})()';

/* Follows one video between samples taken about a second apart and says what it did. */
function stepVideo(prev, cur, dtSec) {
  const out = { playing: false, stalled: false, kind: '', seek: false };
  if (!cur) return out;
  out.playing = !cur.paused && !cur.ended && cur.rs > 0;
  if (!prev || !out.playing || !prev || prev.paused) return out;
  const adv = cur.t - prev.t;
  if (Math.abs(adv) > Math.max(5, dtSec * 4)) { out.seek = true; return out; }
  const expected = dtSec * (cur.rate || 1);
  if (adv < expected * 0.5) { out.stalled = true; out.kind = (cur.rs < 3 || cur.ahead < 1) ? 'data' : 'render'; }
  return out;
}

const pct = (a, b) => b > 0 ? a / b * 100 : 0;
const ms = x => Math.round(x) + ' ms';

/* b = everything collected; returns { status, findings: [{ level: 'bad'|'warn'|'info'|'ok', title, text }] } */
function diagnose(b) {
  const f = []; const add = (level, title, text) => f.push({ level, title, text });
  const vid = b.video, net = b.net || {}, si = b.silos || {}, pc = b.pc || {};
  const playing = !!(vid && vid.playing);

  if (playing) {
    if (vid.dropPct >= 10) add('bad', 'Many video frames are being dropped (' + vid.dropPct.toFixed(1) + '%)', 'The picture stutters because frames are skipped. ' + dropCause(b));
    else if (vid.dropPct >= 3) add('warn', 'Some video frames are being dropped (' + vid.dropPct.toFixed(1) + '%)', dropCause(b));
    if (vid.stallsData > 0) add(vid.stallsData >= 3 ? 'bad' : 'warn', 'The video ran out of data ' + vid.stallsData + (vid.stallsData === 1 ? ' time' : ' times') + ' in the last minute',
      'It paused to wait for more data (the buffer was down to ' + (Number.isFinite(vid.stallAhead) ? vid.stallAhead : vid.ahead).toFixed(1) + ' s). ' + netCause(b));
    if (vid.stallsRender > 0) add(vid.stallsRender >= 3 ? 'bad' : 'warn', 'The picture froze ' + vid.stallsRender + (vid.stallsRender === 1 ? ' time' : ' times') + ' although data had arrived',
      'The video had data buffered but did not play it, so the delay is inside this PC or the browser, not the internet. ' + renderCause(b));
  }

  if (si.lagMax >= 250 || si.lagAvg >= 40) add(si.lagMax >= 500 ? 'bad' : 'warn', 'The browser itself was busy', 'The main part of Silos was unresponsive for up to ' + ms(si.lagMax) + ' in the last 30 seconds. Page requests wait for it, so video pieces arrive late. Close extra tabs or panels (the Inspect and Security panels do extra work) and check the PC section below.');
  if (si.reqP95 >= 80 || si.reqMax >= 400) add(si.reqMax >= 800 ? 'bad' : 'warn', 'Silos is slow checking page requests', 'Each request is checked (trackers, your blocked sites, local-network protection) before it is sent. The slowest took ' + ms(si.reqMax) + ' and 1 in 20 took ' + ms(si.reqP95) + '. On a video site this delays the pieces of the video.');

  if (net.probeN >= 3 && net.probeFail / net.probeN >= 0.25) add('bad', 'The connection to this site is unreliable', Math.round(net.probeFail) + ' of ' + net.probeN + ' test requests to ' + (net.host || 'the site') + ' failed or timed out. Check Wi-Fi signal, VPN or proxy, and other downloads.');
  else if (net.probeN >= 3 && net.min >= 500) add('bad', 'The connection to this site is slow (' + ms(net.avg) + ')', 'Even the fastest of the last tests took ' + ms(net.min) + '. ' + (b.proxy ? 'A VPN or proxy is on and adds delay. Try switching it off for this tab. ' : '') + 'Check Wi-Fi signal and other downloads on the network.');
  else if (net.probeN >= 3 && (net.min >= 300 || net.jitter >= 120 || net.max >= 3 * Math.max(net.min, 50) + 250)) add('warn', 'The connection to this site is slow or uneven', 'Tests took ' + ms(net.min) + ' at best and ' + ms(net.max) + ' at worst (this includes the site\'s own processing time, so only large or jumpy values matter). ' + (b.proxy ? 'A VPN or proxy is on. ' : ''));

  if (pc.cpu >= 90) add('bad', 'The whole PC is at ' + Math.round(pc.cpu) + '% CPU', 'Something is using almost all of the processor. ' + (pc.top && pc.top.length ? 'In Silos the busiest is ' + pc.top[0].label + ' (' + Math.round(pc.top[0].cpu) + '% of one core). ' : '') + 'Close heavy programs or tabs.');
  else if (pc.cpu >= 75) add('warn', 'The PC is fairly busy (' + Math.round(pc.cpu) + '% CPU)', 'High-resolution video needs spare CPU. Close other programs if the video stutters.');
  if (pc.memFreePct != null && pc.memFreePct < 8) add('bad', 'The PC is almost out of memory (' + pc.memFreePct.toFixed(0) + '% free)', 'Windows is probably swapping to disk, which makes everything stutter. Close tabs and programs.');
  else if (pc.memFreePct != null && pc.memFreePct < 15) add('warn', 'Memory is getting low (' + pc.memFreePct.toFixed(0) + '% free)', 'Close tabs you do not need.');
  if (pc.battery) add('info', 'The PC is on battery', 'Windows may slow the processor and graphics card to save power. Plug in, or choose "Best performance" in the Windows power settings.');
  if (b.proxy) add('info', 'A VPN or proxy is on for this browser', 'Video goes through it, so its speed limits the video.');
  if (pc.gpuDecode && pc.gpuDecode !== 'enabled' && playing) add('warn', 'Video decoding is not using the graphics card', 'Status: ' + pc.gpuDecode + '. The processor has to decode video instead, which is slower and hotter. Update the graphics driver; if you started Silos with --disable-gpu or --safe-mode, start it normally.');
  if (pc.gpuComp && pc.gpuComp !== 'enabled') add('warn', 'Page drawing is not using the graphics card', 'Status: ' + pc.gpuComp + '. Pages are drawn by the processor. Update the graphics driver.');
  if (vid && vid.hidden) add('info', 'This tab is in the background', 'Browsers slow down hidden tabs. Switch to the tab to measure it.');
  if (net.et && (net.et === 'slow-2g' || net.et === '2g' || net.et === '3g')) add('warn', 'The browser rates this connection as ' + net.et, 'Reported speed ' + (net.dl || '?') + ' Mbit/s, round trip ' + (net.rtt || '?') + ' ms.');

  const rank = { bad: 0, warn: 1, info: 2, ok: 3 }; f.sort((x, y) => rank[x.level] - rank[y.level]);
  let status = 'idle';
  if (vid && (vid.present || playing)) status = 'ok';
  if (f.some(x => x.level === 'warn' || x.level === 'bad')) status = f.some(x => x.level === 'bad') ? 'bad' : 'warn';
  else if (playing) add('ok', 'No problem seen', 'Frames are not being dropped, the video is not running out of data, and the PC and connection look healthy right now. If it stutters later, keep this panel open: it will show what happened at that moment.');
  else if (!f.length) add('ok', 'Nothing to report', 'No video is playing in this tab. Start the video that stutters, then watch this panel.');
  return { status, findings: f };
}

function dropCause(b) {
  const pc = b.pc || {}, si = b.silos || {};
  if (pc.gpuDecode && pc.gpuDecode !== 'enabled') return 'The graphics card is not decoding video (' + pc.gpuDecode + '), so the processor does it.';
  if (pc.cpu >= 85) return 'The PC is at ' + Math.round(pc.cpu) + '% CPU, so frames cannot be drawn in time.';
  if (si.lagMax >= 250) return 'The browser itself was busy and missed frame deadlines.';
  if (b.video && b.video.h >= 1440) return 'This is ' + b.video.w + 'x' + b.video.h + ' video; try a lower quality in the player.';
  return 'Try a lower quality in the player, and update the graphics driver.';
}
function netCause(b) {
  const net = b.net || {}, si = b.silos || {};
  if (net.probeN >= 3 && (net.probeFail / net.probeN >= 0.25 || net.min >= 400)) return 'The connection test to the site is also bad, so the internet link is the likely cause.';
  if (si.reqP95 >= 80 || si.lagMax >= 250) return 'Silos was slow handling requests at the same time, which delays video pieces.';
  if (net.chunkMax >= 3000) return 'The slowest recent video request took ' + ms(net.chunkMax) + '. The site or its video server is slow right now.';
  if (b.quicOff) return 'Connection looks fine in the tests. QUIC (HTTP/3) is off, which can make video wait longer on a lossy connection: you can turn it on in the VPN panel (needs a restart). Otherwise the video server may be slow; try a lower quality.';
  return 'Connection looks fine in the tests, so the video server may be slow at the moment. Try a lower quality or reload the video.';
}
function renderCause(b) {
  const pc = b.pc || {}, si = b.silos || {};
  if (si.lagMax >= 250) return 'The browser itself was unresponsive for up to ' + ms(si.lagMax) + '.';
  if (pc.cpu >= 85) return 'The PC is at ' + Math.round(pc.cpu) + '% CPU.';
  if (pc.gpuDecode && pc.gpuDecode !== 'enabled') return 'Decoding runs on the processor (' + pc.gpuDecode + ').';
  return 'Check the PC and Silos numbers below.';
}

function reportText(b, d, log) {
  const L = []; const t = new Date().toISOString().replace('T', ' ').slice(0, 19);
  L.push('Silos performance report  ' + t + ' UTC'); L.push('Site: ' + (b.host || 'n/a'));
  L.push('Verdict: ' + d.status.toUpperCase());
  for (const x of d.findings) L.push('- [' + x.level + '] ' + x.title + ' -- ' + x.text);
  const v = b.video; if (v) L.push('Video: ' + (v.w ? v.w + 'x' + v.h : 'n/a') + ', dropped ' + v.dropPct.toFixed(1) + '%, buffer ' + v.ahead.toFixed(1) + ' s, stalls(60s) data ' + v.stallsData + ' / render ' + v.stallsRender);
  const n = b.net || {}; L.push('Network: test n=' + (n.probeN || 0) + ', avg ' + Math.round(n.avg || 0) + ' ms, max ' + Math.round(n.max || 0) + ' ms, failed ' + (n.probeFail || 0) + (n.et ? ', browser rating ' + n.et : ''));
  const s = b.silos || {}; L.push('Silos: loop lag max ' + Math.round(s.lagMax || 0) + ' ms, request check avg ' + Math.round(s.reqAvg || 0) + ' ms / max ' + Math.round(s.reqMax || 0) + ' ms, ' + (s.reqPerSec || 0).toFixed(1) + ' requests/s');
  const p = b.pc || {}; L.push('PC: cpu ' + Math.round(p.cpu || 0) + '%, free memory ' + (p.memFreePct != null ? p.memFreePct.toFixed(0) + '%' : 'n/a') + ', gpu decode ' + (p.gpuDecode || 'n/a') + ', gpu drawing ' + (p.gpuComp || 'n/a') + (p.battery ? ', on battery' : '') + (b.proxy ? ', VPN/proxy on' : ''));
  if (log && log.length) { L.push('Events:'); for (const e of log.slice(-30)) L.push('  ' + e.time + '  ' + e.text); }
  return L.join('\n');
}

module.exports = { Ring, cleanPage, PAGE_EXPR, stepVideo, diagnose, reportText, pct };
