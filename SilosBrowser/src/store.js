'use strict';
const fs = require('fs');
const path = require('path');

const DEFAULTS = {
  settings: {
    cookieMode: 'third-party',
    httpsOnly: true,
    blockTrackers: true,
    warnRiskyLinks: true,
    linkScan: true,
    linkResolve: true,
    hideAds: true,
    updateNotify: true,
    speedDialVisited: false,
    auditLog: true,
    typedCheck: true,
    askMe: true,
    askSites: [],
    pcCheckStart: true,
    recVideoFormat: 'webm',
    dlVideoFormat: 'auto',
    recSoundFormat: 'webm',
    protectM365: true,
    protectGoogle: true,
    threatCheck: true,
    pwNewSite: true,
    threatFeeds: true,
    trustedSites: [],
    trustedLinks: [],
    searchEngine: 'duckduckgo',
    keepHistory: true,
    freezeBackground: true,
    quic: true,
    historyDays: 90,
    secureDns: 'off',
    theme: { mode: 'system', accent: 'lagoon', comfort: 'off' },
    proxy: { enabled: false, rule: '', user: '', pass: '', scope: 'all', killSwitch: true },
    ytdlpPath: 'yt-dlp',
    ffmpegPath: 'ffmpeg'
  },
  bookmarks: [],
  bmFolders: [],
  bmSort: {},
  pins: [],
  hostRules: {},
  siteOwners: {},
  icons: {},
  hiddenTiles: [],
  blockedSites: [],
  siteRules: {},
  drmSites: [],
  drmNoticeShown: false,
  containers: [{ name: 'Work', color: '#2f6fed' }, { name: 'Personal', color: '#1f9d6b' }],
  lastVersion: ''
};
const KEEP = 3;   // how many older copies of the state file are kept

/* The state file holds your bookmarks, Speed dial pins and settings. It lives in the user profile (not in the program folder), so upgrading, repairing or reinstalling the program never touches it.
   On top of that: every write goes to a temporary file first and is then renamed over the real one (a crash or power cut cannot leave half a file), the previous good copy is kept as a backup, a copy is made
   before the first start of a new version, a file that cannot be read is set aside (never overwritten) and the newest good backup is used instead, and keys this version does not know are carried along untouched. */
const parse = f => { try { const o = JSON.parse(fs.readFileSync(f, 'utf8')); return o && typeof o === 'object' && !Array.isArray(o) ? o : null; } catch (e) { return null; } };
class Store {
  constructor(dir) { this.dir = dir; this.file = path.join(dir, 'silo-browser-state.json'); this.recovered = ''; this.existed = fs.existsSync(this.file); this.data = this.load(); }
  backups() { try { return fs.readdirSync(this.dir).filter(n => /^silo-browser-state\.(bak|before-.+|corrupt-.+)\.json$/.test(n)).map(n => ({ n, t: fs.statSync(path.join(this.dir, n)).mtimeMs })).sort((a, b) => b.t - a.t); } catch (e) { return []; } }
  prune(kind) { this.backups().filter(b => b.n.startsWith('silo-browser-state.' + kind)).slice(KEEP).forEach(b => { try { fs.unlinkSync(path.join(this.dir, b.n)); } catch (e) { /* ignore */ } }); }
  load() {
    let raw = fs.existsSync(this.file) ? parse(this.file) : null;
    if (!raw && fs.existsSync(this.file)) {   // there is a file but it cannot be read: keep it for inspection, then fall back to the newest good copy
      try { fs.renameSync(this.file, path.join(this.dir, 'silo-browser-state.corrupt-' + Date.now() + '.json')); this.prune('corrupt'); } catch (e) { /* ignore */ }
    }
    if (!raw) for (const b of this.backups().filter(x => !x.n.includes('corrupt'))) { raw = parse(path.join(this.dir, b.n)); if (raw) { this.recovered = b.n; break; } }
    if (!raw) return JSON.parse(JSON.stringify(DEFAULTS));
    const known = new Set(Object.keys(DEFAULTS));
    const out = {
      settings: Object.assign({}, DEFAULTS.settings, raw.settings, { proxy: Object.assign({}, DEFAULTS.settings.proxy, (raw.settings || {}).proxy) }),
      bookmarks: Array.isArray(raw.bookmarks) ? raw.bookmarks : [],
      bmFolders: Array.isArray(raw.bmFolders) ? raw.bmFolders.filter(f => f && typeof f.id === 'string' && typeof f.name === 'string').slice(0, 200) : [],
      bmSort: raw.bmSort && typeof raw.bmSort === 'object' ? raw.bmSort : {},
      pins: Array.isArray(raw.pins) ? raw.pins.filter(p => p && /^https?:/i.test(p.url)).slice(0, 100) : [],
      blockedSites: Array.isArray(raw.blockedSites) ? raw.blockedSites : [],
      icons: raw.icons && typeof raw.icons === 'object' ? raw.icons : {},
      hiddenTiles: Array.isArray(raw.hiddenTiles) ? raw.hiddenTiles : [],
      hostRules: raw.hostRules && typeof raw.hostRules === 'object' ? raw.hostRules : {},
      siteRules: raw.siteRules && typeof raw.siteRules === 'object' ? raw.siteRules : {},
      drmSites: Array.isArray(raw.drmSites) ? raw.drmSites.filter(s => typeof s === 'string' && s.length < 100).slice(0, 200) : [],
      drmNoticeShown: raw.drmNoticeShown === true,
      containers: Array.isArray(raw.containers) ? raw.containers : DEFAULTS.containers,
      lastVersion: typeof raw.lastVersion === 'string' ? raw.lastVersion.slice(0, 40) : ''
    };
    for (const k of Object.keys(raw)) if (!known.has(k)) out[k] = raw[k];   // from a newer version: keep it, do not drop it
    return out;
  }
  /* Call once at start: the first time a new version runs, a copy of what the old version saved is kept. */
  noteVersion(v) {
    v = String(v || '').slice(0, 40); if (!v || this.data.lastVersion === v) return;
    if (this.existed || this.recovered) { try { const safe = (this.data.lastVersion || 'older').replace(/[^0-9A-Za-z._-]/g, '_'); fs.copyFileSync(fs.existsSync(this.file) ? this.file : path.join(this.dir, this.recovered), path.join(this.dir, 'silo-browser-state.before-' + safe + '.json')); this.prune('before'); } catch (e) { /* ignore */ } }
    this.data.lastVersion = v; this.save();
  }
  save() {
    try {
      fs.mkdirSync(this.dir, { recursive: true });
      const text = JSON.stringify(this.data, null, 2), tmp = this.file + '.tmp';
      fs.writeFileSync(tmp, text, { mode: 0o600 });
      if (parse(this.file)) { try { const bk = path.join(this.dir, 'silo-browser-state.bak.json'); if (!fs.existsSync(bk) || Date.now() - fs.statSync(bk).mtimeMs > 600000) fs.copyFileSync(this.file, bk); } catch (e) { /* ignore */ } }
      fs.renameSync(tmp, this.file);
    } catch (e) { /* ignore */ }
  }
}
module.exports = { Store, DEFAULTS };
