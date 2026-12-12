'use strict';
const { contextBridge, ipcRenderer } = require('electron');
contextBridge.exposeInMainWorld('fsx', { exit: () => ipcRenderer.send('fsx:exit') });
