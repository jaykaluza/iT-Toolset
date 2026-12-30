'use strict';
const { contextBridge, ipcRenderer } = require('electron');
contextBridge.exposeInMainWorld('shotMenuApi', {
  get: () => ipcRenderer.invoke('shotmenu:get'),
  pick: mode => ipcRenderer.send('shotmenu:pick', mode),
  close: () => ipcRenderer.send('shotmenu:close')
});
