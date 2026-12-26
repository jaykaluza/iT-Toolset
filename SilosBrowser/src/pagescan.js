'use strict';
/* Runs INSIDE a web page (in an isolated world, read-only) and lists every address of a video, audio or stream the page names:
   media elements, og:video tags and web addresses ending in .m3u8 .mpd .mp4 .webm .m4a .mp3 anywhere in the page's HTML. */
function scan() {
  const out = new Set();
  const add = u => { try { u = new URL(u, location.href).href; if (/^https?:/i.test(u)) out.add(u.slice(0, 2000)); } catch (e) { /* not an address */ } };
  document.querySelectorAll('video,audio,source').forEach(e => { add(e.currentSrc); add(e.src); add(e.getAttribute && e.getAttribute('src')); });
  document.querySelectorAll('meta[property^="og:video"],meta[property^="og:audio"],meta[name="twitter:player:stream"]').forEach(m => add(m.content));
  const html = document.documentElement.outerHTML.slice(0, 3e6).split('\\/').join('/').split('&amp;').join('&');
  const re = /https?:\/\/[^\s"'<>\\]+?\.(?:m3u8|mpd|mp4|webm|m4a|mp3)(?:\?[^\s"'<>\\]*)?/gi; let m, n = 0;
  while ((m = re.exec(html)) && n++ < 80) add(m[0]);
  return [...out].slice(0, 100);
}
const CODE = '(' + scan.toString() + ')()';
/* Turns the raw list into { url, kind } items; kind is hls, dash, audio or video. */
function classify(list, safe) {
  const seen = new Set(), res = [];
  for (const u of Array.isArray(list) ? list : []) {
    let x; try { x = safe(String(u)); } catch (e) { continue; } if (seen.has(x)) continue; seen.add(x);
    const p = new URL(x).pathname.toLowerCase(); const kind = /\.m3u8$/.test(p) ? 'hls' : /\.mpd$/.test(p) ? 'dash' : /\.(m4a|mp3)$/.test(p) ? 'audio' : 'video';
    res.push({ url: x, kind, size: 0, type: '', scanned: true });
  }
  return res;
}
module.exports = { CODE, classify, scan };
