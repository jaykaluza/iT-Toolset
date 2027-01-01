'use strict';
/* Rules of the Anonymous container (the "Anonymous" tabs). Its container id starts with ':' so it can never be the name of a container you made. */
const fs = require('fs'), path = require('path');
const policy = require('./policy');
const ANON = ':anon', NAME = 'Anonymous', COLOR = '#5b21b6';

/* Installs are refused: programs, scripts, shortcuts, add-ons, documents with macros, and archives or disk images that may hold any of these. */
const REFUSED = /\.(?:msix|msixbundle|appx|appxbundle|appinstaller|application|msp|mst|gadget|inf|scf|url|website|webloc|desktop|crx|xpi|py|pyw|pyz|rb|pl|psm1|psd1|ps1xml|ws|wsh|wsc|sct|chm|hlp|ocx|sys|drv|run|bin|out|rdp|diagcab|settingcontent-ms|library-ms|search-ms|theme|themepack|docm|dotm|xlsm|xltm|xlam|xll|pptm|potm|ppam|sldm|one|zip|zipx|rar|7z|tar|gz|tgz|bz2|tbz2|xz|txz|zst|cab|arj|lzh|ace|z|wim|esd|vhdx|vmdk|ova|udf|xapk|apks|ipa|snap|flatpak|flatpakref|mpkg|osx|action|workflow)$/i;
const refused = name => { const n = String(name || '').replace(/[\s.]+$/, ''); return policy.dangerousFile(n) || REFUSED.test(n); };
/* A program that hides behind another name ("holiday.mp4") is known by its first bytes. */
function looksProgram(b) {
  if (!b || b.length < 4) return false;
  if (b[0] === 0x4d && b[1] === 0x5a) return true;   // Windows
  const m = b.readUInt32BE(0); return m === 0x7f454c46 || [0xfeedface, 0xfeedfacf, 0xcefaedfe, 0xcffaedfe, 0xcafebabe].includes(m);   // Linux, Mac
}
function fileIsProgram(file) { let fd; try { fd = fs.openSync(file, 'r'); const b = Buffer.alloc(8); const n = fs.readSync(fd, b, 0, 8, 0); return looksProgram(b.subarray(0, n)); } catch (e) { return false; } finally { if (fd !== undefined) fs.closeSync(fd); } }

/* Cookies: none, unless you allowed them for this site in this tab. Never for other sites on the page. */
function cookieDecision(okSites, siteRules, cookieHost, topHost) {
  const reg = policy.registrable(cookieHost), top = policy.registrable(topHost || cookieHost);
  return reg && reg === top && !!okSites && okSites.has(reg) && (siteRules || {})[reg] !== 'block' ? 'allow' : 'block';
}
/* Takes the sites of Anonymous tabs out of a line before it is written down. */
function hide(text, hosts) {
  let s = String(text == null ? '' : text);
  for (const h of [...hosts].filter(x => x && x.length > 3).sort((a, b) => b.length - a.length)) if (s.toLowerCase().includes(h)) s = s.replace(new RegExp(h.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'gi'), 'anonymous-tab');
  return s;
}
/* Does this record (kept in memory for a panel) speak of one of these sites? */
function mentions(rec, hosts) {
  let s; try { s = JSON.stringify(rec, (k, v) => (v && (v.type === 'Buffer' || ArrayBuffer.isView(v)) ? undefined : typeof v === 'string' ? v.slice(0, 4000) : v)).toLowerCase(); } catch (e) { return true; }
  for (const h of hosts) if (h && s.includes(h)) return true; return false;
}

/* ---- the lock: an Anonymous tab is built as if the page in it had already been taken over ---- */
/* Parts of the engine that reach devices, files, other programs or other pages. Removed inside the engine, so no script can bring them back. */
const ENGINE_OFF = 'WebUSB,WebHID,Serial,WebBluetooth,WebXR,WebShare,WebNFC,SharedWorker,FontAccess,FileSystemAccess,FileSystemAccessLocal,ComputePressure,EyeDropperAPI,EyeDropper,Notifications,Presentation,RemotePlayback,DocumentPictureInPictureAPI,GenericSensor,ScriptedSpeech,ScriptedSpeechSynthesis,IdleDetection';
/* What every Anonymous tab answers, whatever the computer really is. */
const LOOK = { cores: 4, memory: 8, width: 1920, height: 1080, zone: 'UTC', lang: 'en-US,en' };
/* Runs in every page, frame and background script before its own code. Takes away what the engine has no switch for and gives the same plain answers everywhere. */
const LOCK = '(' + function (L) {
  const g = globalThis, drop = (o, l) => { for (const k of l) { if (!o) return; try { delete o[k]; } catch (e) { /* fixed */ } if (k in o || (o === g && !g.document)) { /* a background script gets some of these later, just before it starts: the name is taken first */ try { Object.defineProperty(o, k, { value: undefined, writable: false, configurable: false }); } catch (e) { /* fixed */ } } } };
  const say = (p, k, v) => { try { if (p && k in p) Object.defineProperty(p, k, { get: () => v, configurable: false, enumerable: true }); } catch (e) { /* fixed */ } };
  const call = (p, k, f) => { try { if (p && p[k]) Object.defineProperty(p, k, { value: f, writable: false, configurable: false }); } catch (e) { /* fixed */ } };
  drop(g, ['RTCPeerConnection', 'webkitRTCPeerConnection', 'RTCDataChannel', 'WebTransport', 'WebSocketStream', 'PaymentRequest', 'getScreenDetails', 'IdleDetector', 'Gamepad', 'launchQueue', 'SharedWorker', 'BroadcastChannel', 'MediaDevices', 'queryLocalFonts', 'GPU']);
  const N = g.Navigator && g.Navigator.prototype || g.WorkerNavigator && g.WorkerNavigator.prototype;
  drop(N, ['gpu', 'keyboard', 'connection', 'getBattery', 'mediaDevices', 'getUserMedia', 'webkitGetUserMedia', 'getGamepads', 'requestMIDIAccess', 'registerProtocolHandler', 'unregisterProtocolHandler', 'virtualKeyboard', 'credentials', 'wakeLock', 'clipboard', 'geolocation', 'serviceWorker', 'devicePosture', 'managed', 'getInstalledRelatedApps', 'setAppBadge', 'clearAppBadge', 'usb', 'hid', 'serial', 'bluetooth', 'xr']);
  say(N, 'hardwareConcurrency', L.cores); say(N, 'deviceMemory', L.memory);
  if (g.Screen) { const S = g.Screen.prototype; for (const k of ['width', 'availWidth']) say(S, k, L.width); for (const k of ['height', 'availHeight']) say(S, k, L.height); for (const k of ['availLeft', 'availTop']) say(S, k, 0); say(S, 'colorDepth', 24); say(S, 'pixelDepth', 24); say(S, 'isExtended', false); }
  for (const k of ['screenX', 'screenY', 'screenLeft', 'screenTop']) say(g, k, 0);
  if (g.StorageManager) call(g.StorageManager.prototype, 'estimate', () => Promise.resolve({ quota: 1073741824, usage: 0 }));
  if (g.Performance) drop(g.Performance.prototype, ['memory', 'measureUserAgentSpecificMemory']);
  if (g.OffscreenCanvas) { const P = g.OffscreenCanvas.prototype, c = P.getContext; call(P, 'getContext', function (t) { return /webgl|webgpu/i.test(String(t)) ? null : Reflect.apply(c, this, arguments); }); }
  if (g.Document) { const P = g.Document.prototype, x = P.execCommand; call(P, 'execCommand', function (c) { return /copy|cut|paste/i.test(String(c)) ? false : Reflect.apply(x, this, arguments); }); }
  if (g.document) {
    call(g, 'print', () => undefined);
    const stop = e => { try { if (e.dataTransfer && [...e.dataTransfer.types].includes('Files')) { e.preventDefault(); e.stopImmediatePropagation(); } } catch (x) { /* not a file */ } };
    for (const k of ['dragenter', 'dragover', 'drop']) g.addEventListener(k, stop, true);
  }
}.toString() + ')(' + JSON.stringify(LOOK) + ')';
/* Addresses on this computer or the network around it. Names without a dot ("router") only exist there. */
const isNear = h => { h = String(h || '').toLowerCase().replace(/\.$/, ''); return !h || policy.isPrivateHost(h) || (!h.includes('.') && !h.includes(':')) || /\.(local|localhost|localdomain|lan|home|corp|intranet|internal|private|arpa)$/.test(h); };
/* The browser's own description, without the Windows version or the exact build. */
function userAgent(ua) {
  const v = (ua.match(/Chrome\/(\d+)/) || [])[1] || '0', p = /Windows/.test(ua) ? ['Win32', 'Windows', '10.0.0'] : /Mac/.test(ua) ? ['MacIntel', 'macOS', '15.0.0'] : ['Linux x86_64', 'Linux', ''], b = full => [{ brand: 'Not:A-Brand', version: full ? '8.0.0.0' : '8' }, { brand: 'Chromium', version: v + (full ? '.0.0.0' : '') }];
  return { userAgent: ua.replace(/Chrome\/[\d.]+/, 'Chrome/' + v + '.0.0.0'), acceptLanguage: LOOK.lang, platform: p[0], userAgentMetadata: { brands: b(false), fullVersionList: b(true), platform: p[1], platformVersion: p[2], architecture: 'x86', bitness: '64', model: '', mobile: false, wow64: false } };
}
module.exports = { ENGINE_OFF, LOOK, LOCK, isNear, userAgent, ANON, NAME, COLOR, refused, looksProgram, fileIsProgram, cookieDecision, hide, mentions };
