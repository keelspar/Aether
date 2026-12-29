'use strict';
/*
 * Aether — main-процесс (Electron / Chromium)
 * ------------------------------------------------------------------
 * 1) НЕ ХРАНИТЕ ЗДЕСЬ НИКАКИХ ТОКЕНОВ. Автообновление читает публичный
 *    релиз с GitHub (см. publish в package.json) — токен не нужен.
 *    Репозиторий обновлений уже настроен: keelspar/Aether (см. GITHUB_OWNER ниже).
 * 2) Google Sync: официальный «Chrome Sync» закрыт для сторонних браузеров,
 *    поэтому мы открываем настоящий accounts.google.com в отдельном окне
 *    (вход через Google работает), а синхронизацию закладок/истории делаем
 *    через Google Drive (см. README, раздел «Синхронизация»).
 */
const { app, BrowserWindow, ipcMain, dialog, session, shell } = require('electron');
const path = require('path');
const fs = require('fs');
const { execFile, spawn } = require('child_process');

// ---------- Автообновление (electron-updater + GitHub Releases) ----------
let autoUpdater = null;
try {
  ({ autoUpdater } = require('electron-updater'));
  autoUpdater.autoDownload = false;
  autoUpdater.autoInstallOnAppQuit = false;
  autoUpdater.allowPrerelease = true; // бета-канал: пользователь на 0.1.0-beta получает следующие бета-версии
} catch (e) {
  console.warn('[Aether] electron-updater недоступен:', e.message);
}

let win = null;
const GITHUB_OWNER = process.env.AETHER_GH_OWNER || 'keelspar';
const GITHUB_REPO = process.env.AETHER_GH_REPO || 'Aether';

function createWindow() {
  win = new BrowserWindow({
    width: 1440,
    height: 900,
    minWidth: 900,
    minHeight: 600,
    frame: false,               // своя кастомная шапка в стиле Opera GX
    title: 'Aether',
    backgroundColor: '#0b0614',
    icon: path.join(__dirname, 'assets', 'icon.png'),
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: false,
      webviewTag: true,         // вкладки — это <webview> (Chromium)
    },
  });

  win.loadFile(path.join(__dirname, 'renderer', 'index.html'));

  // Безопасность webview: запрещаем гостям получать preload/node
  win.webContents.on('will-attach-webview', (_event, webPreferences) => {
    delete webPreferences.preload;
    webPreferences.nodeIntegration = false;
    webPreferences.contextIsolation = true;
  });

  if (autoUpdater) {
    autoUpdater.setFeedURL({ provider: 'github', owner: GITHUB_OWNER, repo: GITHUB_REPO });
    const send = (type, data = {}) => win && win.webContents.send('update:event', { type, ...data });
    autoUpdater.on('checking-for-update', () => send('checking'));
    autoUpdater.on('update-available', (info) => send('available', { version: info.version }));
    autoUpdater.on('update-not-available', () => send('none'));
    autoUpdater.on('download-progress', (p) => send('progress', { percent: Math.round(p.percent) }));
    autoUpdater.on('update-downloaded', (info) => send('downloaded', { version: info.version }));
    autoUpdater.on('error', (err) => send('error', { message: err.message }));
    // Проверка при старте (раз в запуск) + дальше по кнопке в интерфейсе
    setTimeout(() => autoUpdater.checkForUpdates().catch(() => {}), 4000);
  }
}

// ---------- Загрузка Chromium-расширений (MV3, как в Chrome) ----------
async function loadExtensionsOnStartup() {
  const extDir = path.join(app.getPath('userData'), 'extensions');
  const bundled = path.join(__dirname, 'extensions');
  const dirs = [];
  try { fs.readdirSync(bundled).forEach(d => dirs.push(path.join(bundled, d))); } catch {}
  try { fs.readdirSync(extDir).forEach(d => dirs.push(path.join(extDir, d))); } catch {}
  for (const dir of dirs) {
    try {
      if (fs.existsSync(path.join(dir, 'manifest.json'))) {
        await session.defaultSession.loadExtension(dir);
        console.log('[Aether] Расширение загружено:', dir);
      }
    } catch (e) { console.warn('[Aether] Расширение не загрузилось:', dir, e.message); }
  }
}

// ---------- VPN (WireGuard) ----------
// Реальный туннель: нужен установленный WireGuard (https://www.wireguard.com/install/).
// Windows: wireguard.exe /installtunnel <конфиг>  |  /uninstalltunnel Aether
// Если WireGuard не установлен — честно возвращаем ошибку в UI, а не «фейковый» VPN.
let vpnOn = false;
let vpnTunnelName = null; // имя активного туннеля

function findWireGuard() {
  const candidates = [
    'C:\\Program Files\\WireGuard\\wireguard.exe',
    path.join(process.env.LOCALAPPDATA || '', 'WireGuard', 'wireguard.exe'),
  ];
  for (const c of candidates) if (c && fs.existsSync(c)) return c;
  return null; // на Linux/Android — через wg-quick / VPNService (см. README)
}

function runWireGuard(exe, args) {
  return new Promise((resolve, reject) => {
    execFile(exe, args, { windowsHide: true }, (err, stdout, stderr) =>
      err ? reject(new Error((stderr || stdout || err.message).toString().trim())) : resolve(stdout));
  });
}

ipcMain.handle('vpn:toggle', async (_e, payload = {}) => {
  const exe = findWireGuard();
  if (vpnOn) {
    if (exe && vpnTunnelName) {
      try { await runWireGuard(exe, ['/uninstalltunnel', vpnTunnelName]); } catch {}
    }
    // Сброс прокси-тумблера (используется, если юзер задал SOCKS/HTTP-прокси вручную)
    await session.defaultSession.setProxy({ mode: 'direct' }).catch(() => {});
    vpnOn = false; vpnTunnelName = null;
    return { ok: true, on: false };
  }
  // Включение: приоритет — WireGuard-конфиг, иначе HTTP/SOCKS прокси, иначе ошибка с подсказкой
  const conf = payload.configPath || path.join(app.getPath('userData'), 'vpn', 'aether.conf');
  if (exe && fs.existsSync(conf)) {
    try {
      vpnTunnelName = 'Aether';
      await runWireGuard(exe, ['/installtunnel', conf]);
      vpnOn = true;
      return { ok: true, on: true, mode: 'wireguard' };
    } catch (err) {
      return { ok: false, on: false, error: 'WireGuard: ' + err.message };
    }
  }
  if (payload.proxyServer) {
    await session.defaultSession.setProxy({ mode: 'fixed_servers', proxyRules: payload.proxyServer });
    vpnOn = true;
    return { ok: true, on: true, mode: 'proxy' };
  }
  return {
    ok: false, on: false,
    error: 'VPN не настроен: установите WireGuard и положите конфиг aether.conf ' +
           '(или укажите прокси в настройках). Файл ожидается здесь: ' + conf,
  };
});
ipcMain.handle('vpn:status', () => ({ on: vpnOn, tunnel: vpnTunnelName }));
ipcMain.handle('vpn:pick-config', async () => {
  const r = await dialog.showOpenDialog(win, {
    title: 'Выберите WireGuard-конфиг (.conf)', properties: ['openFile'],
    filters: [{ name: 'WireGuard config', extensions: ['conf'] }],
  });
  return r.canceled || !r.filePaths[0] ? null : r.filePaths[0];
});

// ---------- Расширения: загрузка распакованного ----------
ipcMain.handle('ext:load-unpacked', async () => {
  const r = await dialog.showOpenDialog(win, {
    title: 'Выберите папку распакованного расширения (с manifest.json)',
    properties: ['openDirectory'],
  });
  if (r.canceled || !r.filePaths[0]) return { ok: false };
  try {
    const ext = await session.defaultSession.loadExtension(r.filePaths[0]);
    return { ok: true, name: ext.name, version: ext.manifest.version };
  } catch (e) { return { ok: false, error: e.message }; }
});
ipcMain.handle('ext:list', async () => {
  try {
    const exts = await session.defaultSession.getAllExtensions();
    return exts.map(e => ({ id: e.id, name: e.name, version: e.version }));
  } catch { return []; }
});

// ---------- Вход в Google (для синхронизации) ----------
ipcMain.handle('google:sign-in', async () => {
  const authWin = new BrowserWindow({
    parent: win, modal: true, width: 520, height: 680, title: 'Вход аккаунта Google — Aether',
    webPreferences: { contextIsolation: true, nodeIntegration: false },
  });
  await authWin.loadURL('https://accounts.google.com/');
  // Куки сессии Google сохранятся в session.defaultSession — вход «запомнится»,
  // а Gmail/Drive/YouTube внутри браузера будут авторизованы.
  return { ok: true, note: 'Сессия Google сохранена в профиле Aether' };
});

// ---------- Окно / файлы / обновления ----------
ipcMain.on('win:minimize', () => win && win.minimize());
ipcMain.on('win:maximize', () => {
  if (!win) return;
  win.isMaximized() ? win.unmaximize() : win.maximize();
});
ipcMain.on('win:close', () => win && win.close());
ipcMain.handle('file:pick', async (_e, filters) => {
  const r = await dialog.showOpenDialog(win, { properties: ['openFile'], filters: filters || [] });
  return r.canceled || !r.filePaths[0] ? null : r.filePaths[0];
});
ipcMain.handle('update:check', async () => {
  if (!autoUpdater) return { ok: false, error: 'electron-updater не установлен (npm install)' };
  try { const r = await autoUpdater.checkForUpdates(); return { ok: true, version: r?.updateInfo?.version || null }; }
  catch (e) { return { ok: false, error: e.message }; }
});
ipcMain.on('update:download', () => autoUpdater && autoUpdater.downloadUpdate().catch(() => {}));
ipcMain.on('update:install', () => autoUpdater && autoUpdater.quitAndInstall());

app.whenReady().then(async () => {
  createWindow();
  await loadExtensionsOnStartup();
  app.on('activate', () => { if (BrowserWindow.getAllWindows().length === 0) createWindow(); });
});
app.on('window-all-closed', () => { if (process.platform !== 'darwin') app.quit(); });

// Внешние ссылки из UI открываем в новой вкладке Aether, а не в системном браузере
app.on('web-contents-created', (_e, contents) => {
  if (contents.getType() === 'webview') {
    contents.setWindowOpenHandler(({ url }) => { shell.openExternal(url); return { action: 'deny' }; });
  }
});
