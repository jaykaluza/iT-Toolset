'use strict';
const { contextBridge, ipcRenderer } = require('electron');
contextBridge.exposeInMainWorld('recPill', { stop: () => ipcRenderer.send('recpill:stop') });
