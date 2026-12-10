'use strict';
/* Builds argument arrays for external tools. Never uses a shell; URLs always come after "--". */
const path = require('path');

function safeHttpUrl(u) {
  let x; try { x = new URL(u); } catch (e) { throw new Error('Not a valid address'); }
  if (!/^https?:$/.test(x.protocol)) throw new Error('Only http and https addresses can be downloaded');
  return x.toString();
}
function safeName(s) { return String(s || 'media').replace(/[^\w.\- ]+/g, '_').replace(/\s+/g, ' ').trim().slice(0, 80) || 'media'; }

function buildFfmpegArgs(url, outFile, opts) {
  opts = opts || {};
  const u = safeHttpUrl(url);
  const args = ['-hide_banner', '-nostdin', '-y', '-protocol_whitelist', 'http,https,tcp,tls,crypto', '-i', u];
  if (opts.audioOnly) args.push('-vn', '-c:a', 'copy'); else args.push('-c', 'copy');
  args.push(outFile);
  return args;
}

function buildYtDlpArgs(pageUrl, opts) {
  opts = opts || {};
  const u = safeHttpUrl(pageUrl);
  const args = ['--newline', '--no-playlist', '--no-exec', '--restrict-filenames', '-P', opts.outDir, '-o', '%(title).80s [%(id)s].%(ext)s'];
  if (opts.tempDir) args.push('-P', 'temp:' + opts.tempDir);
  if (opts.ffmpegDir) args.push('--ffmpeg-location', opts.ffmpegDir);
  if (opts.pathFile) args.push('--print-to-file', 'after_move:filepath', opts.pathFile);
  if (opts.audioOnly) args.push('-x', '--audio-format', opts.audioFormat || 'mp3');
  else args.push('-f', 'bv*+ba/b');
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

function uniquePath(dir, base, ext, exists) {
  let n = 0, p;
  do { p = path.join(dir, safeName(base) + (n ? ' (' + n + ')' : '') + ext); n++; } while (exists(p) && n < 500);
  return p;
}
module.exports = { buildMixArgs, mixExt, parseProbe, parseClock, safeHttpUrl, safeName, buildFfmpegArgs, buildYtDlpArgs, parseProgress, uniquePath };
