'use strict';
const { contextBridge, ipcRenderer } = require('electron');
contextBridge.exposeInMainWorld('zoomApi', {
  get: () => ipcRenderer.invoke('zoom:get'),
  set: l => ipcRenderer.invoke('zoom:set', l),
  reset: () => ipcRenderer.invoke('zoom:reset'),
  close: () => ipcRenderer.send('zoom:close')
});
