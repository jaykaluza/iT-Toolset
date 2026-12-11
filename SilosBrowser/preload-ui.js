'use strict';
const { contextBridge, ipcRenderer } = require('electron');
const INVOKE = new Set(['state', 'tab:new', 'tab:close', 'tab:activate', 'nav:go', 'nav:back', 'nav:forward', 'nav:reload', 'panel', 'bookmark:toggle', 'bookmark:remove', 'settings:set', 'site:rule', 'site:block', 'site:unblock', 'site:clear', 'container:add', 'media:download', 'media:page', 'report:get', 'inspect:set', 'inspect:get', 'inspect:clear', 'guard:get', 'guard:open', 'guard:clear', 'container:label', 'tab:join', 'tab:menu', 'host:rule', 'tab:newmenu', 'vault:get', 'vault:putSelection', 'vault:putText', 'vault:paste', 'vault:remove', 'm365:get', 'm365:clear', 'pin:toggle', 'pin:remove', 'threat:get', 'frames:highlight', 'frames:remove', 'frames:blockAll', 'threat:check', 'threat:clear', 'threat:follow', 'threat:trust', 'threat:leave', 'threat:feeds:update', 'qr:page', 'qr:clipboard', 'qr:file', 'inspect:geo', 'window:fullscreen', 'history:get', 'history:remove', 'history:clearDay', 'history:clearAll', 'report:days', 'report:clear', 'media:pick', 'media:mix', 'tools:status', 'tools:install', 'report:export', 'download:cancel', 'drm:site', 'rec:begin', 'rec:chunk', 'rec:end', 'rec:stop', 'download:show', 'download:clear']);
const ON = new Set(['state', 'toast', 'focus-address', 'open-panel', 'rec:stop', 'add-container']);
contextBridge.exposeInMainWorld('silo', {
  invoke: (ch, ...a) => INVOKE.has(ch) ? ipcRenderer.invoke(ch, ...a) : Promise.reject(new Error('blocked channel')),
  on: (ch, fn) => { if (ON.has(ch)) ipcRenderer.on(ch, (e, d) => fn(d)); }
});
