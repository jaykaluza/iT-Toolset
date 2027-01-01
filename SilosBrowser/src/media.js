'use strict';
/* Builds argument arrays for external tools. Never uses a shell; URLs always come after "--". */
const path = require('path');

function safeHttpUrl(u) {
  let x; try { x = new URL(u); } catch (e) { throw new Error('Not a valid address'); }
  if (!/^https?:$/.test(x.protocol)) throw new Error('Only http and https addresses can be downloaded');
  return x.toString();
}
/* A file name made from a page title or address. The original wording is kept (letters of any language, spaces, brackets, dashes); only what Windows and other systems refuse in a file name is dropped. */
function safeName(s) {
  let n = String(s || 'media').replace(/[\u0000-\u001f<>:"\/\\|?*]+/g, ' ').replace(/\s+/g, ' ').trim().replace(/^[. ]+/, '').replace(/[. ]+$/, '').slice(0, 80).trim().replace(/[. ]+$/, '');
  if (/^(con|prn|aux|nul|com[0-9]|lpt[0-9])(\..*)?$/i.test(n)) n = '_' + n;
  return n || 'media';
}

/* A random, routable-looking IPv4 that avoids private and reserved ranges, for a
   decoy X-Forwarded-For. Note: this only changes what a site logs as the forwarded
   address; it does NOT hide the real connection IP. Use the proxy/VPN for that. */
function randomIp() {
  const bad = new Set([0, 10, 100, 127, 169, 172, 192, 198, 203]);
  let a; do { a = 1 + Math.floor(Math.random() * 223); } while (bad.has(a));
  const o = () => Math.floor(Math.random() * 256);
  return a + '.' + o() + '.' + o() + '.' + (1 + Math.floor(Math.random() * 254));
}

function buildFfmpegArgs(url, outFile, opts) {
  opts = opts || {};
  const u = safeHttpUrl(url);
  const pre = [];
  if (opts.userAgent) pre.push('-user_agent', String(opts.userAgent));
  const hv = v => String(v).replace(/[\r\n]+/g, ' ').slice(0, 4000);
  let hdr = '';
  if (opts.spoofIp) hdr += 'X-Forwarded-For: ' + opts.spoofIp + '\r\nX-Real-IP: ' + opts.spoofIp + '\r\n';
  if (opts.referer) hdr += 'Referer: ' + hv(opts.referer) + '\r\n';
  if (opts.origin) hdr += 'Origin: ' + hv(opts.origin) + '\r\n';
  if (opts.cookie) hdr += 'Cookie: ' + hv(opts.cookie) + '\r\n';
  if (hdr) pre.push('-headers', hdr);
  pre.push('-reconnect', '1', '-reconnect_streamed', '1', '-reconnect_delay_max', '5');
  const args = ['-hide_banner', '-nostdin', '-y', ...pre, '-protocol_whitelist', 'http,https,tcp,tls,crypto', '-i', u];
  if (opts.audioOnly) args.push('-vn', '-c:a', 'copy'); else args.push('-c', 'copy');
  args.push(outFile);
  return args;
}

const DL_FORMATS = ['auto', 'mp4', 'mov', 'mkv'];
const dlFormat = v => DL_FORMATS.includes(v) ? v : 'auto';
function buildYtDlpArgs(pageUrl, opts) {
  opts = opts || {};
  const u = safeHttpUrl(pageUrl);
  const args = ['--newline', '--no-playlist', '--no-exec', '--windows-filenames', '-P', opts.outDir, '-o', '%(title).80s [%(id)s].%(ext)s'];
  if (opts.tempDir) args.push('-P', 'temp:' + opts.tempDir);
  if (opts.ffmpegDir) args.push('--ffmpeg-location', opts.ffmpegDir);
  if (opts.pathFile) args.push('--print-to-file', 'after_move:filepath', opts.pathFile);
  if (opts.audioOnly) args.push('-x', '--audio-format', opts.audioFormat || 'mp3');
  else {
    const vf = DL_FORMATS.includes(opts.videoFormat) && opts.videoFormat !== 'auto' ? opts.videoFormat : '';
    const mh = Math.round(Number(opts.maxHeight)) || 0;
    args.push('-f', mh >= 100 && mh <= 8000 ? `bv*[height<=${mh}]+ba/b[height<=${mh}]/bv*+ba/b` : 'bv*+ba/b');
    /* mp4 and mov: prefer H.264 + AAC so the picture and sound fit the container without re-encoding. */
    if (vf === 'mp4' || vf === 'mov') args.push('-S', 'vcodec:h264,acodec:aac');
    if (vf) args.push('--merge-output-format', vf);
  }
  if (opts.proxy) args.push('--proxy', String(opts.proxy));          // route through the VPN/proxy so the site sees it, not you
  if (opts.userAgent) args.push('--user-agent', String(opts.userAgent));
  if (opts.spoofIp) args.push('--add-header', 'X-Forwarded-For:' + opts.spoofIp, '--add-header', 'X-Real-IP:' + opts.spoofIp);
  args.push('--retries', '10', '--fragment-retries', '10', '--socket-timeout', '30');
  if (opts.noTraces) args.push('--no-cache-dir');   // nothing about the site stays in the tool's own cache
  args.push('--', u);
  return args;
}

/* Combine a video file and an audio file into one. mode: 'replace' (use only the new audio) or 'blend' (original sound plus the new audio). */
function buildMixArgs(videoPath, audioPath, outFile, opts) {
  opts = opts || {};
  for (const p of [videoPath, audioPath, outFile]) if (typeof p !== 'string' || !p) throw new Error('Missing file');
  const vol = Math.max(0, Math.min(2, Number(opts.volume) || 1));
  const args = ['-hide_banner', '-nostdin', '-y', '-i', videoPath, '-i', audioPath];
  if (opts.mode === 'blend' && opts.videoHasAudio) {
    args.push('-filter_complex', '[1:a:0]volume=' + vol + '[x];[0:a:0][x]amix=inputs=2:duration=first:dropout_transition=0,volume=2[a]', '-map', '0:v:0', '-map', '[a]');
  } else {
    args.push('-map', '0:v:0', '-map', '1:a:0');
    if (vol !== 1) args.push('-filter:a', 'volume=' + vol);
  }
  args.push('-c:v', 'copy', '-c:a', 'aac', '-b:a', '192k', '-shortest', outFile);
  return args;
}
function mixExt(videoPath) { return /\.(webm|mkv)$/i.test(videoPath) ? '.mkv' : '.mp4'; }
function parseProbe(text) {
  const t = String(text); const d = t.match(/Duration:\s*(\d+):(\d+):(\d+(?:\.\d+)?)/);
  return { hasAudio: /Stream #[^\n]*Audio:/.test(t), hasVideo: /Stream #[^\n]*Video:/.test(t), seconds: d ? (+d[1]) * 3600 + (+d[2]) * 60 + parseFloat(d[3]) : 0 };
}
function parseClock(line) { const m = String(line).match(/time=(\d+):(\d+):(\d+(?:\.\d+)?)/); return m ? (+m[1]) * 3600 + (+m[2]) * 60 + parseFloat(m[3]) : null; }

function parseProgress(line) {
  const m = String(line).match(/\[download\]\s+(\d+(?:\.\d+)?)%/);
  return m ? Math.min(100, parseFloat(m[1])) : null;
}

/* What a recording of a tab can be saved as. The browser records WebM; the other formats are made from it with ffmpeg when the recording ends. */
const REC_FORMATS = { video: ['webm', 'mkv', 'mp4', 'mov'], audio: ['webm', 'mp3', 'm4a'] };
const recFormat = (kind, f) => REC_FORMATS[kind === 'audio' ? 'audio' : 'video'].includes(String(f).toLowerCase()) ? String(f).toLowerCase() : 'webm';
function buildRecordArgs(src, dest, format, audioOnly) {
  const head = ['-hide_banner', '-nostdin', '-y', '-i', src];
  if (audioOnly) return head.concat(format === 'mp3' ? ['-vn', '-c:a', 'libmp3lame', '-q:a', '2', dest] : ['-vn', '-c:a', 'aac', '-b:a', '192k', '-movflags', '+faststart', dest]);
  if (format === 'mkv') return head.concat(['-c', 'copy', dest]);           // WebM's picture and sound fit in Matroska unchanged: no quality loss, very fast
  return head.concat(['-vf', 'scale=trunc(iw/2)*2:trunc(ih/2)*2', '-c:v', 'libx264', '-preset', 'veryfast', '-crf', '20', '-pix_fmt', 'yuv420p', '-c:a', 'aac', '-b:a', '160k', '-movflags', '+faststart', dest]);   // MP4 and MOV: H.264 + AAC play almost everywhere
}
function uniquePath(dir, base, ext, exists) {
  let n = 0, p;
  do { p = path.join(dir, safeName(base) + (n ? ' (' + n + ')' : '') + ext); n++; } while (exists(p) && n < 500);
  return p;
}
module.exports = { DL_FORMATS, dlFormat, REC_FORMATS, recFormat, buildRecordArgs, buildMixArgs, mixExt, parseProbe, parseClock, safeHttpUrl, safeName, buildFfmpegArgs, buildYtDlpArgs, parseProgress, uniquePath, randomIp };
