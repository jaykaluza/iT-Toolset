'use strict';
const { contextBridge, ipcRenderer } = require('electron');
contextBridge.exposeInMainWorld('askApi', { get: () => ipcRenderer.invoke('askwin:get'), answer: (code, quiet) => ipcRenderer.invoke('askwin:answer', String(code), quiet === true), cancel: () => ipcRenderer.send('askwin:cancel') });
