'use strict';
const { contextBridge, ipcRenderer } = require('electron');
contextBridge.exposeInMainWorld('dlApi', {
  list: () => ipcRenderer.invoke('dlpop:list'),
  open: id => ipcRenderer.invoke('dlpop:open', id),
  show: id => ipcRenderer.invoke('dlpop:show', id),
  all: () => ipcRenderer.send('dlpop:all'),
  keep: () => ipcRenderer.send('dlpop:keep'),
  size: h => ipcRenderer.send('dlpop:size', h),
  close: () => ipcRenderer.send('dlpop:close')
});
