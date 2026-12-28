'use strict';
const { contextBridge, ipcRenderer } = require('electron');
contextBridge.exposeInMainWorld('lnkApi', {
  get: () => ipcRenderer.invoke('lnkpop:get'),
  show: href => ipcRenderer.invoke('lnkpop:show', href),
  follow: () => ipcRenderer.invoke('lnkpop:follow'),
  back: () => ipcRenderer.invoke('lnkpop:back'),
  open: url => ipcRenderer.invoke('lnkpop:open', url),
  copy: url => ipcRenderer.invoke('lnkpop:copy', url),
  hover: () => ipcRenderer.invoke('hov:get'),
  hoverSize: h => ipcRenderer.send('hov:size', h),
  size: h => ipcRenderer.send('lnkpop:size', h),
  close: () => ipcRenderer.send('lnkpop:close')
});
