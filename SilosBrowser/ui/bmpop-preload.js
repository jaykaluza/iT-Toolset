'use strict';
const { contextBridge, ipcRenderer } = require('electron');
contextBridge.exposeInMainWorld('bmApi', {
  data: () => ipcRenderer.invoke('bmpop:data'),
  search: q => ipcRenderer.invoke('bmpop:search', q),
  open: (url, where) => ipcRenderer.invoke('bmpop:open', url, where),
  remove: url => ipcRenderer.invoke('bmpop:remove', url),
  reorder: (url, target, place) => ipcRenderer.invoke('bmpop:reorder', url, target, place),
  rename: (url, name) => ipcRenderer.invoke('bmpop:rename', url, name),
  pin: (url, on) => ipcRenderer.invoke('bmpop:pin', url, on),
  sort: s => ipcRenderer.invoke('bmpop:sort', s),
  addFolder: name => ipcRenderer.invoke('bmpop:folder-add', name),
  delFolder: id => ipcRenderer.invoke('bmpop:folder-del', id),
  move: (url, id) => ipcRenderer.invoke('bmpop:move', url, id),
  size: h => ipcRenderer.send('bmpop:size', h),
  close: () => ipcRenderer.send('bmpop:close')
});
