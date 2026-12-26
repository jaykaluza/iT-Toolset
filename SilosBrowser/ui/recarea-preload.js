'use strict';
const { contextBridge, ipcRenderer } = require('electron');
contextBridge.exposeInMainWorld('recArea', { done: r => ipcRenderer.send('recarea:done', r ? { x: r.x, y: r.y, w: r.w, h: r.h } : null) });
