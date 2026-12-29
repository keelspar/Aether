const { contextBridge, ipcRenderer } = require('electron');

// Безопасный мост между UI и main-процессом. Никаких токенов в коде!
contextBridge.exposeInMainWorld('aether', {
  isElectron: true,
  win: {
    minimize: () => ipcRenderer.send('win:minimize'),
    maximize: () => ipcRenderer.send('win:maximize'),
    close: () => ipcRenderer.send('win:close'),
  },
  vpn: {
    toggle: (payload) => ipcRenderer.invoke('vpn:toggle', payload),
    status: () => ipcRenderer.invoke('vpn:status'),
    pickConfig: () => ipcRenderer.invoke('vpn:pick-config'),
  },
  extensions: {
    loadUnpacked: () => ipcRenderer.invoke('ext:load-unpacked'),
    list: () => ipcRenderer.invoke('ext:list'),
  },
  google: {
    signIn: () => ipcRenderer.invoke('google:sign-in'),
  },
  updates: {
    check: () => ipcRenderer.invoke('update:check'),
    download: () => ipcRenderer.send('update:download'),
    install: () => ipcRenderer.send('update:install'),
    onEvent: (cb) => ipcRenderer.on('update:event', (_e, data) => cb(data)),
  },
  pickFile: (filters) => ipcRenderer.invoke('file:pick', filters),
});
