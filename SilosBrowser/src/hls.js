'use strict';
/* Silos' own video saver for streams, used when yt-dlp and ffmpeg cannot do it. It reads an HLS playlist (.m3u8), picks the best
   picture, fetches every piece through the tab's own connection (same cookies, referrer and proxy as the page) and joins them
   into one file. Plain AES-128 streams are decrypted with the key the playlist names. Streams protected by DRM (Widevine,
   PlayReady, FairPlay, SAMPLE-AES) are refused: nothing here gets around DRM. Pure functions plus one downloader that takes a fetch function. */
const crypto = require('crypto'), fs = require('fs');

const MAX_PLAYLIST = 5e6, MAX_SEGMENT = 300e6, MAX_SEGMENTS = 20000;
class HlsError extends Error { constructor(msg, code) { super(msg); this.code = code || 'hls'; } }

function attrs(s) {
  const o = {}; const re = /([A-Z0-9-]+)=("[^"]*"|[^,]*)/g; let m;
  while ((m = re.exec(s))) o[m[1]] = m[2].replace(/^"|"$/g, '');
  return o;
}
function abs(u, base) {
  const x = new URL(u, base); if (!/^https?:$/.test(x.protocol)) throw new HlsError('The playlist points at a non-web address.', 'bad-url');
  return x.href;
}
function looksLikePlaylist(text) { return /^\s*#EXTM3U/.test(String(text)); }

/* A master playlist lists the available qualities; a media playlist lists the pieces. */
function parse(text, base) {
  text = String(text);
  if (!looksLikePlaylist(text)) throw new HlsError('That address did not return a stream playlist.', 'not-hls');
  const lines = text.split(/\r?\n/).map(l => l.trim()).filter(Boolean);
  if (lines.some(l => l.startsWith('#EXT-X-STREAM-INF'))) {
    const variants = [], audios = []; let pend = null;
    for (const l of lines) {
      if (l.startsWith('#EXT-X-STREAM-INF:')) pend = attrs(l.slice(18));
      else if (l.startsWith('#EXT-X-MEDIA:')) { const a = attrs(l.slice(13)); if (a.TYPE === 'AUDIO' && a.URI) audios.push({ url: abs(a.URI, base), group: a['GROUP-ID'] || '', def: a.DEFAULT === 'YES', name: a.NAME || '' }); }
      else if (!l.startsWith('#') && pend) { const r = (pend.RESOLUTION || '').match(/(\d+)x(\d+)/); variants.push({ url: abs(l, base), bandwidth: +pend.BANDWIDTH || +pend['AVERAGE-BANDWIDTH'] || 0, width: r ? +r[1] : 0, height: r ? +r[2] : 0, codecs: pend.CODECS || '', audio: pend.AUDIO || '' }); pend = null; }
    }
    if (!variants.length) throw new HlsError('The playlist lists no video.', 'empty');
    return { master: true, variants, audios };
  }
  const segs = []; let seq = 0, key = null, map = null, dur = 0, range = null, endlist = false, lastEnd = 0;
  for (const l of lines) {
    if (l.startsWith('#EXT-X-MEDIA-SEQUENCE:')) seq = parseInt(l.slice(22), 10) || 0;
    else if (l.startsWith('#EXT-X-ENDLIST')) endlist = true;
    else if (l.startsWith('#EXT-X-KEY:')) {
      const a = attrs(l.slice(11)); const method = (a.METHOD || 'NONE').toUpperCase(), fmt = (a.KEYFORMAT || 'identity').toLowerCase();
      if (method === 'NONE') key = null;
      else if (method !== 'AES-128' || fmt !== 'identity') throw new HlsError('This stream is protected by DRM (' + (method !== 'AES-128' ? method : a.KEYFORMAT) + '). It cannot be saved.', 'drm');
      else key = { uri: abs(a.URI, base), iv: a.IV || '' };
    }
    else if (l.startsWith('#EXT-X-MAP:')) { const a = attrs(l.slice(11)); const br = (a.BYTERANGE || '').match(/(\d+)@(\d+)/); map = { url: abs(a.URI, base), range: br ? [+br[2], +br[2] + +br[1] - 1] : null }; }
    else if (l.startsWith('#EXTINF:')) dur = parseFloat(l.slice(8)) || 0;
    else if (l.startsWith('#EXT-X-BYTERANGE:')) { const m = l.slice(17).match(/(\d+)(?:@(\d+))?/); if (m) { const off = m[2] != null ? +m[2] : lastEnd; range = [off, off + +m[1] - 1]; lastEnd = off + +m[1]; } }
    else if (!l.startsWith('#')) {
      if (segs.length >= MAX_SEGMENTS) throw new HlsError('The stream has too many pieces.', 'big');
      segs.push({ url: abs(l, base), dur, key, map, range, seq: seq + segs.length }); dur = 0; range = null;
    }
  }
  if (!segs.length) throw new HlsError('The playlist has no video pieces.', 'empty');
  return { master: false, segments: segs, endlist, seconds: segs.reduce((n, s) => n + s.dur, 0) };
}

function pickVariant(pl, opts) {
  opts = opts || {}; let vs = pl.variants.slice();
  if (opts.maxHeight) { const ok = vs.filter(v => !v.height || v.height <= opts.maxHeight); if (ok.length) vs = ok; }
  vs.sort((a, b) => (b.bandwidth - a.bandwidth) || (b.height - a.height)); return vs[0];
}
function pickAudio(pl, variant) {
  if (!variant || !variant.audio) return null;
  const g = pl.audios.filter(a => a.group === variant.audio); return g.find(a => a.def) || g[0] || null;
}
const ivFor = (seg, key) => {
  if (key.iv) { const h = key.iv.replace(/^0x/i, '').padStart(32, '0'); if (!/^[0-9a-f]{32}$/i.test(h)) throw new HlsError('The stream has a bad encryption IV.', 'bad-iv'); return Buffer.from(h, 'hex'); }
  const b = Buffer.alloc(16); b.writeUInt32BE(Math.floor(seg.seq / 4294967296) >>> 0, 8); b.writeUInt32BE(seg.seq >>> 0, 12); return b;
};

/* get(url, {range, signal}) must resolve to a Buffer or reject. */
async function withRetry(fn, tries, signal) {
  let err; for (let i = 0; i < tries; i++) { if (signal && signal.aborted) throw new HlsError('Cancelled', 'cancel'); try { return await fn(); } catch (e) { err = e; if (e && e.code === 'drm') throw e; await new Promise(r => setTimeout(r, 400 * (i + 1))); } }
  throw err;
}
async function fetchText(get, url, signal) {
  const b = await withRetry(() => get(url, { signal, max: MAX_PLAYLIST }), 3, signal); return b.toString('utf8');
}

/* Resolve a playlist address down to the list of pieces (picks a quality when it is a master playlist). */
async function resolve(get, url, opts) {
  opts = opts || {}; let text = await fetchText(get, url, opts.signal), pl = parse(text, url), audio = null, hops = 0;
  while (pl.master && hops++ < 3) {
    const v = pickVariant(pl, opts); const a = opts.audioOnly ? null : pickAudio(pl, v);
    if (a && !audio) audio = a.url;
    const next = opts.audioOnly && pl.audios.length ? (pickAudio(pl, v) || { url: v.url }).url : v.url;
    url = next; text = await fetchText(get, url, opts.signal); pl = parse(text, url);
  }
  if (pl.master) throw new HlsError('The playlist nests too deeply.', 'deep');
  if (!pl.endlist) throw new HlsError('This is a live stream that has not ended. Use "Record this tab" to capture it.', 'live');
  return { pl, audioUrl: audio, url };
}

/* Download all pieces of one media playlist into `out`. Returns { bytes, container: 'ts' | 'mp4' }. */
async function saveMedia(get, pl, out, opts) {
  opts = opts || {}; const conc = opts.concurrency || 4, signal = opts.signal; const keys = new Map(); let bytes = 0, written = 0, mapUrl = '';
  const fd = fs.createWriteStream(out); const w = buf => new Promise((res, rej) => { fd.write(buf, e => e ? rej(e) : res()); });
  const done = pl.segments.length; const fmp4 = pl.segments.some(s => s.map);
  const piece = async seg => {
    let buf = await withRetry(() => get(seg.url, { signal, range: seg.range, max: MAX_SEGMENT }), 4, signal);
    if (seg.key) {
      let k = keys.get(seg.key.uri); if (!k) { k = await withRetry(() => get(seg.key.uri, { signal, max: 4096 }), 3, signal); if (k.length !== 16) throw new HlsError('The stream\u2019s key is not a normal AES key.', 'bad-key'); keys.set(seg.key.uri, k); }
      try { const d = crypto.createDecipheriv('aes-128-cbc', k, ivFor(seg, seg.key)); buf = Buffer.concat([d.update(buf), d.final()]); } catch (e) { if (e instanceof HlsError) throw e; throw new HlsError('A piece could not be decrypted.', 'decrypt'); }
    }
    return buf;
  };
  try {
    const q = []; let next = 0;
    const fill = () => { while (q.length < conc && next < done) { const s = pl.segments[next++]; q.push(piece(s).then(b => ({ b, s }), e => { throw e; })); q[q.length - 1].catch(() => {}); } };
    fill();
    for (let i = 0; i < done; i++) {
      const { b, s } = await q.shift(); fill();
      if (s.map && s.map.url !== mapUrl) { mapUrl = s.map.url; const init = await withRetry(() => get(s.map.url, { signal, range: s.map.range, max: 50e6 }), 3, signal); await w(init); bytes += init.length; }
      bytes += b.length; if (bytes > (opts.maxBytes || 8e9)) throw new HlsError('The file is too large.', 'big');
      await w(b); written = i + 1; opts.onProgress && opts.onProgress(written / done);
    }
  } finally { await new Promise(r => fd.end(r)); }
  return { bytes, container: fmp4 ? 'mp4' : 'ts' };
}

module.exports = { parse, resolve, saveMedia, pickVariant, pickAudio, looksLikePlaylist, HlsError, attrs, ivFor };
