'use strict';
const { contextBridge, ipcRenderer } = require('electron');
contextBridge.exposeInMainWorld('shotApi', {
  get: () => ipcRenderer.invoke('shot:get'),
  save: (png, fmt, whole) => ipcRenderer.invoke('shot:save', png, fmt, !!whole),
  crop: (fx, fy, fw, fh) => ipcRenderer.invoke('shot:crop', fx, fy, fw, fh),
  copy: png => ipcRenderer.invoke('shot:copy', png),
  close: () => ipcRenderer.send('shot:close')
});
