'use strict';
const { contextBridge, ipcRenderer } = require('electron');
contextBridge.exposeInMainWorld('vhApi', {
  list: site => ipcRenderer.invoke('vh:list', !!site),
  get: id => ipcRenderer.invoke('vh:get', id),
  status: () => ipcRenderer.invoke('vh:status'),
  cancel: id => ipcRenderer.invoke('vh:cancel', id),
  size: h => ipcRenderer.send('vh:size', h),
  close: () => ipcRenderer.send('vh:close')
});
