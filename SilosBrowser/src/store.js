'use strict';
const fs = require('fs');
const path = require('path');

const DEFAULTS = {
  settings: {
    cookieMode: 'third-party',
    strictIsolation: true,
    httpsOnly: true,
    blockTrackers: true,
    warnRiskyLinks: true,
    hideAds: true,
    updateNotify: true,
    speedDial: true,
    protectM365: true,
    threatCheck: true,
    threatFeeds: true,
    trustedSites: [],
    searchEngine: 'duckduckgo',
    keepHistory: true,
    historyDays: 90,
    secureDns: 'off',
    theme: { mode: 'system', accent: 'lagoon' },
    proxy: { enabled: false, rule: '', user: '', pass: '', scope: 'all', killSwitch: true },
    ytdlpPath: 'yt-dlp',
    ffmpegPath: 'ffmpeg'
  },
  bookmarks: [],
  pins: [],
  hostRules: {},
  icons: {},
  hiddenTiles: [],
  blockedSites: [],
  siteRules: {},
  drmSites: [],
  drmNoticeShown: false,
  containers: [{ name: 'Work', color: '#2f6fed' }, { name: 'Personal', color: '#1f9d6b' }]
};

class Store {
  constructor(dir) { this.file = path.join(dir, 'silo-browser-state.json'); this.data = this.load(); }
  load() {
    try {
      const raw = JSON.parse(fs.readFileSync(this.file, 'utf8'));
      return {
        settings: Object.assign({}, DEFAULTS.settings, raw.settings, { proxy: Object.assign({}, DEFAULTS.settings.proxy, (raw.settings || {}).proxy) }),
        bookmarks: Array.isArray(raw.bookmarks) ? raw.bookmarks : [],
        pins: Array.isArray(raw.pins) ? raw.pins.filter(p => p && /^https?:/i.test(p.url)).slice(0, 100) : [],
        blockedSites: Array.isArray(raw.blockedSites) ? raw.blockedSites : [],
        icons: raw.icons && typeof raw.icons === 'object' ? raw.icons : {},
        hiddenTiles: Array.isArray(raw.hiddenTiles) ? raw.hiddenTiles : [],
        hostRules: raw.hostRules && typeof raw.hostRules === 'object' ? raw.hostRules : {},
        siteRules: raw.siteRules && typeof raw.siteRules === 'object' ? raw.siteRules : {},
        drmSites: Array.isArray(raw.drmSites) ? raw.drmSites.filter(s => typeof s === 'string' && s.length < 100).slice(0, 200) : [],
        drmNoticeShown: raw.drmNoticeShown === true,
        containers: Array.isArray(raw.containers) ? raw.containers : DEFAULTS.containers
      };
    } catch (e) { return JSON.parse(JSON.stringify(DEFAULTS)); }
  }
  save() { try { fs.mkdirSync(path.dirname(this.file), { recursive: true }); fs.writeFileSync(this.file, JSON.stringify(this.data, null, 2), { mode: 0o600 }); } catch (e) { /* ignore */ } }
}
module.exports = { Store, DEFAULTS };
