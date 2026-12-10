'use strict';
/* Finds, installs and verifies the two helper programs used for saving video and audio: yt-dlp and ffmpeg. */
const fs = require('fs'), path = require('path'), crypto = require('crypto'), https = require('https'), { spawn, spawnSync } = require('child_process');

const YT_BASE = 'https://github.com/yt-dlp/yt-dlp/releases/latest/download/';
const FF_BASE = 'https://github.com/yt-dlp/FFmpeg-Builds/releases/latest/download/';
const HOSTS = new Set(['github.com', 'objects.githubusercontent.com', 'release-assets.githubusercontent.com', 'github-releases.githubusercontent.com']);

function assetFor(platform, arch) {
  const a = arch === 'arm64';
  if (platform === 'win32') return { yt: a ? 'yt-dlp_arm64.exe' : 'yt-dlp.exe', ytOut: 'yt-dlp.exe', ff: a ? 'ffmpeg-master-latest-winarm64-gpl.zip' : 'ffmpeg-master-latest-win64-gpl.zip', ffOut: 'ffmpeg.exe', ffKind: 'zip' };
  if (platform === 'linux') return { yt: a ? 'yt-dlp_linux_aarch64' : 'yt-dlp_linux', ytOut: 'yt-dlp', ff: a ? 'ffmpeg-master-latest-linuxarm64-gpl.tar.xz' : 'ffmpeg-master-latest-linux64-gpl.tar.xz', ffOut: 'ffmpeg', ffKind: 'tarxz' };
  if (platform === 'darwin') return { yt: 'yt-dlp_macos', ytOut: 'yt-dlp', ff: null, ffOut: 'ffmpeg', ffKind: null };
  return null;
}
function parseSums(text) { const m = new Map(); for (const l of String(text).split(/\r?\n/)) { const x = l.match(/^([0-9a-f]{64})\s+\*?(.+?)\s*$/i); if (x) m.set(x[2], x[1].toLowerCase()); } return m; }
function sha256File(file) { return new Promise((res, rej) => { const h = crypto.createHash('sha256'); fs.createReadStream(file).on('data', d => h.update(d)).on('end', () => res(h.digest('hex'))).on('error', rej); }); }
function allowedUrl(u) { try { const x = new URL(u); return x.protocol === 'https:' && HOSTS.has(x.hostname); } catch (e) { return false; } }

function get(url, dest, onProgress, hops = 0) {
  return new Promise((resolve, reject) => {
    if (!allowedUrl(url) || hops > 6) return reject(new Error('Blocked download address'));
    https.get(url, { headers: { 'User-Agent': 'silo-browser' } }, res => {
      if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) { res.resume(); return resolve(get(new URL(res.headers.location, url).href, dest, onProgress, hops + 1)); }
      if (res.statusCode !== 200) { res.resume(); return reject(new Error('Download failed (HTTP ' + res.statusCode + ')')); }
      const total = +res.headers['content-length'] || 0; let got = 0; const out = dest ? fs.createWriteStream(dest) : null; const chunks = [];
      res.on('data', d => { got += d.length; if (got > 600e6) { res.destroy(new Error('File too large')); return; } if (out) out.write(d); else chunks.push(d); onProgress && total && onProgress(got / total); });
      res.on('end', () => { if (out) out.end(() => resolve()); else resolve(Buffer.concat(chunks).toString()); });
      res.on('error', reject);
    }).on('error', reject);
  });
}

function probe(cmd) { try { const r = spawnSync(cmd, [/ffmpeg/i.test(cmd) ? '-version' : '--version'], { timeout: 8000, windowsHide: true, shell: false }); return r.status === 0; } catch (e) { return false; } }
function resolve(name, configured, toolDir) {
  const exe = name + (process.platform === 'win32' ? '.exe' : '');
  const cands = [configured && path.isAbsolute(configured) ? configured : null, path.join(toolDir, exe)].filter(Boolean);
  for (const c of cands) if (fs.existsSync(c)) return { ok: true, path: c };
  const bare = configured && !path.isAbsolute(configured) ? configured : name;
  return { ok: probe(bare), path: bare };
}

async function installYtdlp(toolDir, onProgress) {
  const a = assetFor(process.platform, process.arch); if (!a) throw new Error('Unsupported system');
  fs.mkdirSync(toolDir, { recursive: true });
  const sums = parseSums(await get(YT_BASE + 'SHA2-256SUMS')); const want = sums.get(a.yt); if (!want) throw new Error('No checksum published for ' + a.yt);
  const tmp = path.join(toolDir, a.ytOut + '.part'); await get(YT_BASE + a.yt, tmp, onProgress);
  if (await sha256File(tmp) !== want) { fs.rmSync(tmp, { force: true }); throw new Error('Checksum mismatch for yt-dlp. The file was discarded.'); }
  const dest = path.join(toolDir, a.ytOut); fs.renameSync(tmp, dest); fs.chmodSync(dest, 0o755); return dest;
}
async function installFfmpeg(toolDir, onProgress) {
  const a = assetFor(process.platform, process.arch); if (!a || !a.ff) throw new Error('ffmpeg is not offered for this system. On a Mac, install it with: brew install ffmpeg');
  fs.mkdirSync(toolDir, { recursive: true });
  const sums = parseSums(await get(FF_BASE + 'checksums.sha256')); const want = sums.get(a.ff); if (!want) throw new Error('No checksum published for ' + a.ff);
  const arc = path.join(toolDir, a.ff + '.part'); await get(FF_BASE + a.ff, arc, onProgress);
  if (await sha256File(arc) !== want) { fs.rmSync(arc, { force: true }); throw new Error('Checksum mismatch for ffmpeg. The file was discarded.'); }
  const work = path.join(toolDir, 'ff-extract'); fs.rmSync(work, { recursive: true, force: true }); fs.mkdirSync(work);
  const r = spawnSync('tar', [a.ffKind === 'zip' ? '-xf' : '-xJf', arc, '-C', work], { timeout: 180000, windowsHide: true, shell: false });
  if (r.status !== 0) throw new Error('Could not unpack ffmpeg (' + String(r.stderr || r.error || '').slice(0, 200) + ')');
  let found = null; (function walk(d) { for (const e of fs.readdirSync(d, { withFileTypes: true })) { const p = path.join(d, e.name); if (e.isDirectory()) walk(p); else if (e.name === a.ffOut && path.basename(d) === 'bin') found = p; } })(work);
  if (!found) throw new Error('ffmpeg was not found in the download');
  const dest = path.join(toolDir, a.ffOut); fs.copyFileSync(found, dest); fs.chmodSync(dest, 0o755);
  fs.rmSync(work, { recursive: true, force: true }); fs.rmSync(arc, { force: true }); return dest;
}

module.exports = { assetFor, parseSums, sha256File, allowedUrl, resolve, installYtdlp, installFfmpeg };
