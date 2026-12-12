'use strict';
const { contextBridge, ipcRenderer } = require('electron');
contextBridge.exposeInMainWorld('pdfApi', {
  init: () => ipcRenderer.invoke('pdft:init'),
  addDialog: () => ipcRenderer.invoke('pdft:add-dialog'),
  compose: (order, name) => ipcRenderer.invoke('pdft:compose', order, name),
  split: (groups, name) => ipcRenderer.invoke('pdft:split', groups, name),
  docx: (payload) => ipcRenderer.invoke('pdft:docx', payload),
  text: (payload) => ipcRenderer.invoke('pdft:text', payload),
  assets: () => ipcRenderer.invoke('pdft:assets'),
  onAdd: cb => ipcRenderer.on('pdft:add', (e, d) => cb(d)),
  close: () => ipcRenderer.send('pdft:close')
});
