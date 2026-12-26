'use strict';
const { contextBridge, ipcRenderer } = require('electron');
contextBridge.exposeInMainWorld('recApi', {
  onGo: cb => ipcRenderer.on('recw:go', (e, cfg) => cb(cfg)),
  onStop: cb => ipcRenderer.on('recw:stop', () => cb()),
  chunk: (id, buf) => ipcRenderer.invoke('recw:chunk', id, buf),
  end: (id, ok, msg) => ipcRenderer.invoke('recw:end', id, ok, msg || '')
});
