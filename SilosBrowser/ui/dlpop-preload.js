'use strict';
const { contextBridge, ipcRenderer } = require('electron');
contextBridge.exposeInMainWorld('dlApi', {
  list: () => ipcRenderer.invoke('dlpop:list'),
  open: id => ipcRenderer.invoke('dlpop:open', id),
  show: id => ipcRenderer.invoke('dlpop:show', id),
  cancel: id => ipcRenderer.invoke('dlpop:cancel', id),
  all: () => ipcRenderer.send('dlpop:all'),
  keep: () => ipcRenderer.send('dlpop:keep'),
  leave: () => ipcRenderer.send('dlpop:leave'),
  size: h => ipcRenderer.send('dlpop:size', h),
  close: () => ipcRenderer.send('dlpop:close')
});
