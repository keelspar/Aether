'use strict';
/* Aether UI: вкладки, ИИ-панель, VPN, темы, Google Sync, расширения, GX Control.
   Работает в двух режимах:
   - Electron (Windows): страницы грузятся в <webview> (настоящий Chromium);
   - Обычный браузер (демо/превью): страницы — в <iframe>, стартовая — своя.
*/
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const isElectron = !!(window.aether && window.aether.isElectron);
const store = {
  get(k, d) { try { const v = localStorage.getItem('aether:' + k); return v === null ? d : JSON.parse(v); } catch { return d; } },
  set(k, v) { try { localStorage.setItem('aether:' + k, JSON.stringify(v)); } catch {} },
};

const AI_SERVICES = {
  chatgpt:    { name: 'ChatGPT',    url: 'https://chatgpt.com/',        icon: '🤖' },
  claude:     { name: 'Claude',     url: 'https://claude.ai/',          icon: '✳️' },
  gemini:     { name: 'Gemini',     url: 'https://gemini.google.com/',  icon: '✨' },
  deepseek:   { name: 'DeepSeek',   url: 'https://chat.deepseek.com/',  icon: '🐋' },
  grok:       { name: 'Grok',       url: 'https://grok.com/',           icon: '🛰️' },
  perplexity: { name: 'Perplexity', url: 'https://www.perplexity.ai/',  icon: '🔎' },
};
const HOME = 'aether://newtab';
const DEFAULT_BOOKMARKS = [
  ['▶️ YouTube', 'https://www.youtube.com'], ['🎮 Twitch', 'https://www.twitch.tv'],
  ['🕹️ Steam', 'https://store.steampowered.com'], ['👾 Discord', 'https://discord.com/app'],
  ['🐙 GitHub', 'https://github.com'], ['🎬 Kinopoisk', 'https://www.kinopoisk.ru'],
  ['📰 DTF', 'https://dtf.ru'], ['🏆 Cybersport', 'https://www.cybersport.ru'],
];

/* ================= Состояние ================= */
const state = {
  tabs: [], activeId: null, seq: 0,
  bookmarks: store.get('bookmarks', DEFAULT_BOOKMARKS),
  vpn: false, googleUser: store.get('googleUser', null),
  aiCurrent: 'chatgpt', aiLoaded: {},
  updatesVersion: null,
};

function toast(msg, kind = '') {
  const t = document.createElement('div');
  t.className = 'toast ' + kind; t.innerHTML = msg;
  $('#toasts').appendChild(t);
  setTimeout(() => { t.style.opacity = '0'; t.style.transition = 'opacity .4s'; setTimeout(() => t.remove(), 420); }, 4600);
}
function loadBar(show, pct) {
  const bar = $('#load-bar'), fill = $('#load-fill');
  bar.classList.toggle('show', show);
  if (pct !== undefined) fill.style.width = pct + '%';
  if (!show) setTimeout(() => (fill.style.width = '0'), 250);
}

/* ================= Вкладки ================= */
function normalizeUrl(input, searchEngine = 'google') {
  const v = (input || '').trim();
  if (!v || v === HOME) return HOME;
  if (/^aether:\/\//.test(v)) return HOME;
  if (/^[a-z]+:\/\//i.test(v)) return v;
  if (/^[\w-]+(\.[\w-]+)+([/?#].*)?$/.test(v) && !v.includes(' ')) return 'https://' + v;
  const q = encodeURIComponent(v);
  const engines = {
    google: `https://www.google.com/search?q=${q}`,
    duckduckgo: `https://duckduckgo.com/?q=${q}`,
    yandex: `https://yandex.ru/search/?text=${q}`,
    bing: `https://www.bing.com/search?q=${q}`,
  };
  return engines[searchEngine] || engines.google;
}
function faviconFor(url) {
  try { return `https://www.google.com/s2/favicons?domain=${new URL(url).hostname}&sz=64`; }
  catch { return ''; }
}
function createTab(url = HOME, title = null) {
  const id = ++state.seq;
  const host = document.createElement('div');
  host.className = 'page-host'; host.dataset.tabId = id;
  host.id = 'host-' + id;
  $('#pages').appendChild(host);

  const tab = { id, url: HOME, title: title || 'Новая вкладка', hostEl: null, navEl: null, isStart: true };
  state.tabs.push(tab);
  renderTabBar();
  loadInTab(tab, url, true);
  activateTab(id);
  return tab;
}
function loadInTab(tab, rawUrl, force = false) {
  const url = normalizeUrl(rawUrl, store.get('searchEngine', 'google'));
  tab.url = url;
  tab.hostEl = tab.hostEl || null;
  const host = tab.hostEl = $('#host-' + tab.id);
  host.innerHTML = '';

  if (url === HOME) {
    tab.isStart = true;
    tab.title = 'Новая вкладка';
    host.appendChild(buildStartPage(tab));
  } else {
    tab.isStart = false;
    let el;
    if (isElectron) {
      el = document.createElement('webview');
      el.setAttribute('allowpopups', '');
      el.addEventListener('did-start-loading', () => loadBar(true, 30));
      el.addEventListener('did-stop-loading', () => { loadBar(true, 100); setTimeout(() => loadBar(false), 200); syncToolbar(tab); });
      el.addEventListener('did-navigate', (e) => { tab.url = e.url; syncToolbar(tab); });
      el.addEventListener('did-navigate-in-page', (e) => { tab.url = e.url; syncToolbar(tab); });
      el.addEventListener('page-title-updated', (e) => { tab.title = e.title || tab.title; renderTabBar(); });
    } else {
      el = document.createElement('iframe');
      el.setAttribute('sandbox', 'allow-scripts allow-same-origin allow-forms allow-popups');
      el.addEventListener('load', () => loadBar(false));
    }
    el.src = url;
    tab.navEl = el;
    host.appendChild(el);
    tab.title = prettyTitle(url);
  }
  renderTabBar();
  if (state.activeId === tab.id) syncToolbar(tab);
  rememberHistory(url);
}
function prettyTitle(url) {
  try { const u = new URL(url); return u.hostname.replace(/^www\./, ''); } catch { return url; }
}
function getTab(id) { return state.tabs.find(t => t.id === id); }
function activeTab() { return getTab(state.activeId); }

function renderTabBar() {
  const bar = $('#tabs'); bar.innerHTML = '';
  for (const t of state.tabs) {
    const el = document.createElement('div');
    el.className = 'tab' + (t.id === state.activeId ? ' active' : '');
    el.setAttribute('role', 'tab');
    const fav = t.isStart ? '✦' : `<img class="t-fav" width="15" height="15" alt="" src="${faviconFor(t.url)}" onerror="this.outerHTML='🌐'">`;
    el.innerHTML = `<span class="t-fav">${fav}</span><span class="t-title">${escapeHtml(t.title)}</span><button class="t-close" title="Закрыть">✕</button>`;
    el.addEventListener('click', (e) => { if (!e.target.closest('.t-close')) activateTab(t.id); });
    el.querySelector('.t-close').addEventListener('click', () => closeTab(t.id));
    bar.appendChild(el);
  }
  updateStar();
}
function escapeHtml(s) { return String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])); }

function activateTab(id) {
  const t = getTab(id); if (!t) return;
  state.activeId = id;
  $$('.page-host').forEach(h => h.classList.toggle('active', +h.dataset.tabId === id));
  renderTabBar(); syncToolbar(t);
}
function closeTab(id) {
  const idx = state.tabs.findIndex(t => t.id === id);
  const host = $('#host-' + id); host && host.remove();
  state.tabs = state.tabs.filter(t => t.id !== id);
  if (state.tabs.length === 0) { createTab(); return; }
  if (state.activeId === id) activateTab(state.tabs[Math.min(idx, state.tabs.length - 1)].id);
  else renderTabBar();
}
function navigateActive(raw) {
  const t = activeTab(); if (!t) return;
  if (t.isStart && t.navEl === null && normalizeUrl(raw) !== HOME) { loadInTab(t, raw); return; }
  if (t.navEl && !t.isStart) {
    const url = normalizeUrl(raw, store.get('searchEngine', 'google'));
    try { t.navEl.src = url; } catch { loadInTab(t, raw); }
    t.url = url; t.title = prettyTitle(url); renderTabBar(); syncToolbar(t);
  } else loadInTab(t, raw);
}
function navDo(action) {
  const t = activeTab(); if (!t || !t.navEl) return;
  try {
    if (isElectron) {
      if (action === 'back' && t.navEl.canGoBack()) t.navEl.goBack();
      if (action === 'forward' && t.navEl.canGoForward()) t.navEl.goForward();
      if (action === 'reload') t.navEl.reload();
    } else {
      if (action === 'reload') t.navEl.src = t.navEl.src;
      if (action === 'back') t.navEl.contentWindow?.history.back();
      if (action === 'forward') t.navEl.contentWindow?.history.forward();
    }
  } catch { toast('Действие недоступно для этой страницы (ограничения сайта)', 'error'); }
}

/* ================= Стартовая страница ================= */
function buildStartPage(tab) {
  const wrap = document.createElement('div');
  wrap.className = 'start-page';
  const gamer = store.get('gamerWidgets', true);
  wrap.innerHTML = `
    <div class="start-inner">
      <div class="start-logo">AETHER</div>
      <div class="start-sub">браузер для тех, кто играет ✦ кастом на максимум</div>
      <div class="clock" id="start-clock">--:--</div>
      <form class="start-search" id="start-search">
        <input placeholder="Поиск в интернете или адрес сайта…" autocomplete="off">
        <button type="submit">Искать</button>
      </form>
      <div class="tiles">
        ${[['▶️','YouTube','https://www.youtube.com'],['🎮','Twitch','https://www.twitch.tv'],
           ['🕹️','Steam','https://store.steampowered.com'],['💬','Discord','https://discord.com/app'],
           ['🤖','ChatGPT','https://chatgpt.com'],['🐙','GitHub','https://github.com'],
           ['🎧','Spotify','https://open.spotify.com'],['📺','VK Видео','https://vkvideo.ru']]
          .map(([ic, n, u]) => `<button class="tile" data-url="${u}"><span class="ic">${ic}</span>${n}</button>`).join('')}
      </div>
      ${gamer ? `<div class="gx-widgets">
        <div class="widget"><h4>⚙️ СИСТЕМА GX</h4>
          <div class="row"><span>CPU</span><div class="meter"><i id="w-cpu"></i></div><b id="w-cpu-v">12%</b></div>
          <div class="row"><span>RAM</span><div class="meter"><i id="w-ram"></i></div><b id="w-ram-v">38%</b></div></div>
        <div class="widget"><h4>🌐 СЕТЬ</h4><div>Пинг: <b id="w-ping">24 мс</b><br>VPN: <b id="w-vpn">${state.vpn ? 'включён' : 'выключен'}</b></div></div>
        <div class="widget"><h4>🏆 СЕГОДНЯ</h4><div>Вкладок открыто: <b>${state.tabs.length}</b><br>Закладок: <b>${state.bookmarks.length}</b></div></div>
      </div>` : ''}
    </div>`;
  wrap.querySelector('#start-search').addEventListener('submit', (e) => {
    e.preventDefault();
    loadInTab(tab, wrap.querySelector('input').value);
  });
  $$('.tile', wrap).forEach(b => b.addEventListener('click', () => loadInTab(tab, b.dataset.url)));
  const tick = () => {
    const c = wrap.querySelector('#start-clock');
    if (!c) return clearInterval(iv);
    c.textContent = new Date().toLocaleTimeString('ru-RU', { hour: '2-digit', minute: '2-digit' });
  };
  const iv = setInterval(tick, 1000); tick();
  return wrap;
}

/* ================= Панель управления ================= */
function syncToolbar(tab) {
  if (!tab) return;
  const omni = $('#omnibox');
  if (document.activeElement !== omni) omni.value = tab.isStart ? '' : tab.url.replace(/^https?:\/\//, '');
  $('#lock-icon').textContent = tab.isStart ? '✦' : (/^https:/.test(tab.url) ? '🔒' : '⚠️');
  updateStar();
}
function updateStar() {
  const t = activeTab(); if (!t) return;
  const saved = state.bookmarks.some(b => b[1] === t.url);
  $('#btn-star').textContent = saved ? '★' : '☆';
  $('#btn-star').style.color = saved ? '#fbbf24' : '';
}
function rememberHistory(url) {
  if (url === HOME) return;
  const h = store.get('history', []);
  if (h[0] !== url) { h.unshift(url); store.set('history', h.slice(0, 300)); }
}
function renderBookmarks() {
  const bar = $('#bookmarks'); bar.innerHTML = '';
  for (const [name, url] of state.bookmarks) {
    const b = document.createElement('button');
    b.className = 'bm'; b.textContent = name; b.title = url;
    b.addEventListener('click', () => loadInTab(activeTab(), url));
    bar.appendChild(b);
  }
}

/* ================= ИИ-панель ================= */
function ensureAiPage(key) {
  if (state.aiLoaded[key]) return state.aiLoaded[key];
  const host = document.createElement('div');
  host.className = 'page-host'; host.style.display = 'none';
  let el;
  if (isElectron) {
    el = document.createElement('webview');
    el.setAttribute('allowpopups', '');
  } else {
    el = document.createElement('iframe');
    el.setAttribute('sandbox', 'allow-scripts allow-same-origin allow-forms allow-popups');
  }
  el.src = AI_SERVICES[key].url;
  host.appendChild(el);
  $('#ai-pages').appendChild(host);
  state.aiLoaded[key] = host;
  return host;
}
function openAi(key, expand = true) {
  state.aiCurrent = key;
  const panel = $('#ai-panel');
  if (expand) { panel.classList.remove('collapsed'); panel.classList.add('expanded'); }
  $$('#ai-tabs button').forEach(b => b.classList.toggle('active', b.dataset.ai === key));
  $$('.ai-rail-btn[data-ai]').forEach(b => b.classList.toggle('active', b.dataset.ai === key));
  Object.entries(state.aiLoaded).forEach(([k, h]) => (h.style.display = k === key ? 'block' : 'none'));
  ensureAiPage(key); // ленивая загрузка: чат грузится только при первом открытии
  const h = state.aiLoaded[key]; if (h) h.style.display = 'block';
}
function toggleAiPanel(force) {
  const p = $('#ai-panel');
  const expand = force !== undefined ? force : p.classList.contains('collapsed');
  p.classList.toggle('collapsed', !expand);
  p.classList.toggle('expanded', expand);
  if (expand) openAi(state.aiCurrent, false);
}

/* ================= VPN ================= */
async function toggleVpn() {
  const btn = $('#btn-vpn');
  if (!isElectron) {
    // Демо-режим предпросмотра: показываем логику кнопки. В Electron — реальный WireGuard.
    state.vpn = !state.vpn;
    paintVpn();
    toast(state.vpn ? '🛡️ VPN включён (демо). В Windows-версии понадобится WireGuard-конфиг — см. README → VPN.' : 'VPN выключен', state.vpn ? 'ok' : '');
    return;
  }
  btn.disabled = true;
  const cfg = store.get('vpnConfigPath', null);
  const proxy = store.get('vpnProxy', '');
  const res = await window.aether.vpn.toggle({ configPath: cfg || undefined, proxyServer: proxy || undefined });
  btn.disabled = false;
  if (!res.ok) { toast('VPN: ' + (res.error || 'ошибка'), 'error'); return; }
  state.vpn = res.on; paintVpn();
  toast(res.on ? `🛡️ VPN включён (${res.mode === 'wireguard' ? 'WireGuard' : 'прокси'})` : 'VPN выключен', res.on ? 'ok' : '');
}
function paintVpn() {
  const btn = $('#btn-vpn'), st = $('#status-vpn'), w = $('#w-vpn');
  btn.classList.toggle('on', state.vpn); btn.classList.toggle('off', !state.vpn);
  $('#vpn-label').textContent = state.vpn ? 'VPN вкл' : 'VPN выкл';
  st.textContent = state.vpn ? '🛡️ VPN: включён' : '🛡️ VPN: выключен';
  st.classList.toggle('on', state.vpn);
  if (w) w.textContent = state.vpn ? 'включён' : 'выключен';
}

/* ================= Модалки ================= */
function openModal(title, html, onMount) {
  $('#modal-title').textContent = title;
  $('#modal-content').innerHTML = html;
  $('#modal-scrim').hidden = false;
  if (onMount) onMount($('#modal-content'));
}
function closeModal() { $('#modal-scrim').hidden = true; }

async function showGoogleModal() {
  const user = state.googleUser;
  openModal('☁️ Синхронизация Google', `
    ${user ? `<p>Вы вошли как <b>${escapeHtml(user.email)}</b>.</p>
      <p class="hint">Синхронизируются: закладки (${state.bookmarks.length}), история, тема и настройки. Сессия Google хранится в профиле Aether — Gmail, YouTube и Drive внутри браузера будут авторизованы.</p>
      <button class="primary-btn" id="m-sync">Синхронизировать сейчас</button>
      <button class="mini-btn" id="m-signout" style="width:100%;margin-top:9px">Выйти из аккаунта</button>`
    : `<p>Войдите в Google-аккаунт, чтобы синхронизировать Aether между Windows и Android.</p>
      <p class="hint">Важный нюанс: официальный Chrome Sync закрыт для сторонних браузеров. Поэтому Aether открывает настоящий вход Google в отдельном окне, а закладки и настройки синхронизирует через ваш Google Drive (файл <code>aether-sync.json</code> в AppData браузера). Нужен только ваш OAuth Client ID из Google Cloud Console — он хранится локально, никуда не отправляется.</p>
      <div class="field"><label>OAuth Client ID (необязательно для входа в вебе)</label>
      <input type="text" id="m-client" placeholder="xxxx.apps.googleusercontent.com" value="${escapeHtml(store.get('googleClientId',''))}"></div>
      <button class="primary-btn" id="m-signin">Войти через Google</button>`}
  `, (root) => {
    const signin = root.querySelector('#m-signin');
    if (signin) signin.addEventListener('click', async () => {
      store.set('googleClientId', root.querySelector('#m-client').value.trim());
      if (isElectron) {
        const r = await window.aether.google.signIn();
        state.googleUser = { email: 'аккаунт Google', at: Date.now() };
      } else {
        // В демо настоящую OAuth-авторизацию показать нельзя — помечаем локально для наглядности UI.
        state.googleUser = { email: 'demo@aether.local (демо)', at: Date.now() };
        toast('Демо-режим предпросмотра: в Windows-версии откроется настоящий accounts.google.com', 'ok');
      }
      store.set('googleUser', state.googleUser);
      paintGoogle(); closeModal();
      toast('✅ Google-аккаунт подключён. Синхронизация включена.', 'ok');
    });
    const sync = root.querySelector('#m-sync');
    if (sync) sync.addEventListener('click', () => {
      store.set('syncSnapshot', { bookmarks: state.bookmarks, theme: document.body.dataset.theme, at: Date.now() });
      toast('☁️ Закладки и тема сохранены в снимок синхронизации (в Electron-версии этот снимок пишется в Google Drive).', 'ok');
      closeModal();
    });
    const out = root.querySelector('#m-signout');
    if (out) out.addEventListener('click', () => {
      state.googleUser = null; store.set('googleUser', null); paintGoogle(); closeModal();
      toast('Вы вышли из Google-аккаунта в Aether');
    });
  });
}
function paintGoogle() {
  const u = state.googleUser;
  $('#google-label').textContent = u ? u.email.split('@')[0] : 'Войти';
  $('#google-avatar').textContent = u ? u.email[0].toUpperCase() : 'G';
}

function showVpnModal() {
  openModal('🛡️ VPN в Aether', `
    <p>Aether умеет настоящий VPN через <b>WireGuard</b>: туннель на уровне системы (Windows) — весь трафик браузера идёт через него.</p>
    <div class="field"><label>WireGuard-конфиг (.conf вашего провайдера)</label>
      <input type="text" id="m-vpn-conf" readonly placeholder="Не выбран — aether.conf в профиле" value="${escapeHtml(store.get('vpnConfigPath','') || '')}"></div>
    <button class="mini-btn" id="m-vpn-pick" style="width:100%">Выбрать .conf…</button>
    <div class="field"><label>Или HTTP/SOCKS5-прокси (host:port)</label>
      <input type="text" id="m-vpn-proxy" placeholder="185.XXX.XXX.XXX:1080" value="${escapeHtml(store.get('vpnProxy',''))}"></div>
    <p class="hint">1) Установите WireGuard с wireguard.com/install 2) Скачайте .conf у VPN-провайдера 3) Выберите его здесь и нажмите кнопку VPN в тулбаре. Для Android VPN делается через Android VpnService (см. android/README.md).</p>
    <button class="primary-btn" id="m-vpn-save">Сохранить настройки VPN</button>`, (root) => {
    root.querySelector('#m-vpn-pick').addEventListener('click', async () => {
      if (isElectron) {
        const p = await window.aether.vpn.pickConfig();
        if (p) { store.set('vpnConfigPath', p); root.querySelector('#m-vpn-conf').value = p; }
      } else toast('В демо выбора файла нет — в Electron-версии откроется проводник Windows.');
    });
    root.querySelector('#m-vpn-save').addEventListener('click', () => {
      store.set('vpnProxy', root.querySelector('#m-vpn-proxy').value.trim());
      closeModal(); toast('Настройки VPN сохранены. Теперь включите VPN кнопкой вверху.', 'ok');
    });
  });
}

async function showExtensionsModal() {
  let list = [];
  if (isElectron) { try { list = await window.aether.extensions.list(); } catch {} }
  const bundledNote = isElectron ? '' : '<p class="hint">В демо расширения не грузятся. В Windows-версии список подгрузится из Chromium-сессии.</p>';
  openModal('🧩 Расширения (Chromium)', `
    <p>Поддерживаются расширения Chrome в формате Manifest V3. В комплект Aether уже входит пример — блокировщик рекламы <b>Aether Blocker</b>.</p>
    <div id="m-ext-list">${list.length ? list.map(e => `<div class="row"><span>🧩</span><b>${escapeHtml(e.name)}</b><span class="hint">${escapeHtml(e.version || '')}</span></div>`).join('') : '<p class="hint">Пока загружено: только встроенные при старте (см. папку extensions/).</p>'}</div>
    ${bundledNote}
    <p class="hint">Загрузить своё: Manifest → «Загрузить распакованное расширение» в Chrome → в Aether — кнопка ниже. Магазин chromewebstore.google.com внутри браузера тоже работает: расширения ставятся оттуда.</p>
    <button class="primary-btn" id="m-ext-load">Загрузить распакованное расширение…</button>
    <button class="mini-btn" id="m-ext-store" style="width:100%;margin-top:9px">Открыть Chrome Web Store ↗</button>`, (root) => {
    root.querySelector('#m-ext-load').addEventListener('click', async () => {
      if (!isElectron) return toast('Загрузка расширений доступна в Windows-версии Aether (Electron).', 'error');
      const r = await window.aether.extensions.loadUnpacked();
      if (r.ok) { toast(`🧩 Расширение «${r.name}» загружено`, 'ok'); paintExtCount(); setTimeout(showExtensionsModal, 300); }
      else if (r.error) toast('Не удалось загрузить: ' + r.error, 'error');
    });
    root.querySelector('#m-ext-store').addEventListener('click', () => {
      closeModal(); loadInTab(activeTab(), 'https://chromewebstore.google.com');
    });
  });
}
async function paintExtCount() {
  let n = 0;
  if (isElectron) { try { n = (await window.aether.extensions.list()).length; } catch {} }
  else n = 1; // встроенный Aether Blocker
  const badge = $('#ext-count');
  badge.textContent = n; badge.style.display = n ? 'grid' : 'none';
}

function showSettingsModal() {
  const se = store.get('searchEngine', 'google');
  openModal('⚙️ Настройки Aether', `
    <div class="field"><label>Поисковая система по умолчанию</label>
      <select id="m-se">
        <option value="google" ${se==='google'?'selected':''}>Google</option>
        <option value="duckduckgo" ${se==='duckduckgo'?'selected':''}>DuckDuckGo (приватно)</option>
        <option value="yandex" ${se==='yandex'?'selected':''}>Яндекс</option>
        <option value="bing" ${se==='bing'?'selected':''}>Bing</option>
      </select></div>
    <div class="field"><label>GitHub-репозиторий для автообновлений</label>
      <input type="text" id="m-gh" placeholder="keelspar/Aether" value="${escapeHtml(store.get('ghRepo',''))}"></div>
    <p class="hint">Автообновления работают через публичные GitHub Releases: при публикации новой версии (тег v*) GitHub Actions соберёт установщик, а установленный Aether сам скачает и предложит обновиться. Токены в приложении не хранятся и не нужны.</p>
    <button class="primary-btn" id="m-check-upd">Проверить обновления сейчас</button>`, (root) => {
    root.querySelector('#m-se').addEventListener('change', (e) => store.set('searchEngine', e.target.value));
    root.querySelector('#m-gh').addEventListener('change', (e) => store.set('ghRepo', e.target.value.trim()));
    root.querySelector('#m-check-upd').addEventListener('click', () => { closeModal(); checkUpdates(); });
  });
}

/* ================= Обновления ================= */
async function checkUpdates(manual = true) {
  $('#status-update').textContent = 'Обновления: проверяю…';
  if (isElectron) {
    const r = await window.aether.updates.check();
    if (r.ok && r.version) { state.updatesVersion = r.version; $('#status-update').textContent = 'Доступна версия ' + r.version; }
    else if (r.ok) { $('#status-update').textContent = 'Обновления: актуальная версия'; if (manual) toast('✅ У вас актуальная версия Aether', 'ok'); }
    else { $('#status-update').textContent = 'Обновления: ошибка проверки'; if (manual) toast('Не удалось проверить обновления: ' + (r.error || ''), 'error'); }
    return;
  }
  // Демо: проверяем файл version.json рядом (его отдаёт тот же сервер при релизе)
  try {
    const res = await fetch('../version.json', { cache: 'no-store' });
    if (!res.ok) throw 0;
    const j = await res.json();
    $('#status-update').textContent = 'Доступна ' + j.version;
    toast(`🆕 Доступна версия Aether ${j.version}. В Windows-версии обновление скачается само.`, 'ok');
  } catch {
    $('#status-update').textContent = 'Обновления: GitHub Releases';
    if (manual) toast('В демо-предпросмотре автообновление не проверяется. В Windows-версии Aether сам найдёт новый релиз на GitHub.');
  }
}

/* ================= Темы / кастомизация ================= */
const THEME_NAMES = { void: 'Void Galaxy', sakura: 'Sakura Neon', cyber: 'Cyber Neon', crimson: 'Crimson Rage', forest: 'Forest Steam', mono: 'Monochrome' };
function applyTheme(name, accent, opacity) {
  const body = document.body;
  body.dataset.theme = name;
  if (accent) { body.style.setProperty('--accent', accent); body.style.setProperty('--accent2', accent); }
  else { body.style.removeProperty('--accent'); body.style.removeProperty('--accent2'); }
  if (opacity) body.style.setProperty('--panel-alpha', opacity / 100);
  $('#status-theme').textContent = 'Тема: ' + (THEME_NAMES[name] || name);
  $$('.theme-card').forEach(c => c.classList.toggle('selected', c.dataset.themeCard === name));
  store.set('theme', { name, accent: accent || null, opacity: opacity || 92 });
}
function paintCustomize() {
  const t = store.get('theme', { name: 'void', accent: null, opacity: 92 });
  document.body.classList.toggle('compact', !!store.get('compact', false));
  document.body.classList.toggle('gamer-off', !store.get('gamerWidgets', true));
  $('#bookmarks-bar').style.display = store.get('showBookmarks', true) ? '' : 'none';
  document.body.dataset.bg = store.get('bgMode', 'theme');
  if (store.get('customWallpaper')) document.body.style.setProperty('--wall', `url("${store.get('customWallpaper')}")`);
  $('#chk-compact').checked = !!store.get('compact', false);
  $('#chk-gamer').checked = !!store.get('gamerWidgets', true);
  $('#chk-bookmarks').checked = !!store.get('showBookmarks', true);
  const op = t.opacity || 92;
  $('#opacity-range').value = op; $('#opacity-val').textContent = op + '%';
  if (t.accent) $('#accent-picker').value = t.accent;
  applyTheme(t.name, t.accent, op);
}

/* ================= GX-виджеты (живая имитация метрик) ================= */
function gxTick() {
  const cpu = Math.round(8 + Math.random() * 18), ram = Math.round(30 + Math.random() * 16), ping = Math.round(16 + Math.random() * 18);
  const set = (id, v) => { const e = $(id); if (e) e.textContent = v; };
  set('#gx-cpu', cpu + '%'); set('#gx-ram', ram + '%'); set('#gx-ping', ping + 'мс');
  set('#meter-cpu-v', cpu + '%'); set('#meter-ram-v', ram + '%');
  const mc = $('#meter-cpu'), mr = $('#meter-ram'); if (mc) mc.style.width = cpu + '%'; if (mr) mr.style.width = ram + '%';
  const wc = $('#w-cpu'), wr = $('#w-ram'), wp = $('#w-ping');
  if (wc) wc.style.width = cpu + '%'; if (wr) wr.style.width = ram + '%'; if (wp) wp.textContent = ping + ' мс';
  set('#w-cpu-v', cpu + '%'); set('#w-ram-v', ram + '%');
}

/* ================= События ================= */
function bindEvents() {
  // Окно (Electron)
  if (isElectron) {
    $('#win-min').addEventListener('click', () => window.aether.win.minimize());
    $('#win-max').addEventListener('click', () => window.aether.win.maximize());
    $('#win-close').addEventListener('click', () => window.aether.win.close());
    window.aether.updates.onEvent((d) => {
      if (d.type === 'available') { $('#status-update').textContent = 'Доступна версия ' + d.version; toast(`🆕 Доступна Aether ${d.version}! Откроется загрузка…`); window.aether.updates.download(); }
      if (d.type === 'progress') $('#status-update').textContent = `Скачиваю обновление… ${d.percent}%`;
      if (d.type === 'downloaded') { $('#status-update').textContent = 'Обновление готово'; toast(`✅ Aether ${d.version} скачан. <button onclick="window.aether.updates.install()" style="text-decoration:underline;font-weight:800">Перезапустить и обновить</button>`, 'ok'); }
      if (d.type === 'none') $('#status-update').textContent = 'Обновления: актуальная версия';
      if (d.type === 'error') $('#status-update').textContent = 'Обновления: ошибка (' + d.message + ')';
    });
  } else {
    $('#window-controls').style.display = 'none';
  }

  $('#tab-new').addEventListener('click', () => createTab());
  $('#nav-back').addEventListener('click', () => navDo('back'));
  $('#nav-forward').addEventListener('click', () => navDo('forward'));
  $('#nav-reload').addEventListener('click', () => navDo('reload'));
  $('#nav-home').addEventListener('click', () => { const t = activeTab(); loadInTab(t, HOME); });
  $('#btn-star').addEventListener('click', () => {
    const t = activeTab(); if (!t || t.isStart) return;
    const i = state.bookmarks.findIndex(b => b[1] === t.url);
    if (i >= 0) { state.bookmarks.splice(i, 1); toast('Удалено из закладок'); }
    else { state.bookmarks.push([prettyTitle(t.url), t.url]); toast('⭐ Добавлено в закладки', 'ok'); }
    store.set('bookmarks', state.bookmarks); renderBookmarks(); updateStar();
  });

  const omni = $('#omnibox');
  omni.addEventListener('keydown', (e) => { if (e.key === 'Enter') { navigateActive(omni.value); omni.blur(); } });
  omni.addEventListener('focus', () => omni.select());

  // ИИ-панель
  $$('.ai-rail-btn[data-ai]').forEach(b => b.addEventListener('click', () => openAi(b.dataset.ai)));
  $$('#ai-tabs button').forEach(b => b.addEventListener('click', () => openAi(b.dataset.ai, false)));
  $('#ai-close').addEventListener('click', () => toggleAiPanel(false));
  $('#ai-collapse-btn').addEventListener('click', () => toggleAiPanel());
  $('#ai-open-tab').addEventListener('click', () => { createTab(AI_SERVICES[state.aiCurrent].url); toast(`Открыл ${AI_SERVICES[state.aiCurrent].name} во вкладке`); });

  // VPN / Google / расширения / обновления / настройки
  $('#btn-vpn').addEventListener('click', toggleVpn);
  $('#btn-vpn').addEventListener('contextmenu', (e) => { e.preventDefault(); showVpnModal(); });
  $('#btn-google').addEventListener('click', showGoogleModal);
  $('#btn-ext').addEventListener('click', showExtensionsModal);
  $('#btn-update').addEventListener('click', () => checkUpdates(true));

  // Кастомизация
  const drawer = $('#customize-drawer'), scrim = $('#drawer-scrim');
  const openDrawer = (o) => { drawer.hidden = !o; scrim.hidden = !o; };
  $('#btn-customize').addEventListener('click', () => openDrawer(true));
  $('#drawer-close').addEventListener('click', () => openDrawer(false));
  scrim.addEventListener('click', () => openDrawer(false));
  $$('.theme-card').forEach(c => c.addEventListener('click', () => {
    const saved = store.get('theme', {});
    applyTheme(c.dataset.themeCard, null, saved.opacity || 92);
    $('#accent-picker').value = getComputedStyle(document.body).getPropertyValue('--accent').trim() || '#8b5cf6';
    toast('🎨 Тема применена: ' + (THEME_NAMES[c.dataset.themeCard] || c.dataset.themeCard), 'ok');
  }));
  $('#accent-picker').addEventListener('input', (e) => { const s = store.get('theme', { name: document.body.dataset.theme }); applyTheme(s.name, e.target.value, s.opacity || 92); });
  $$('#accent-swatches button').forEach(b => b.addEventListener('click', () => { const s = store.get('theme', { name: document.body.dataset.theme }); applyTheme(s.name, b.dataset.accent, s.opacity || 92); $('#accent-picker').value = b.dataset.accent; }));
  $('#opacity-range').addEventListener('input', (e) => { const s = store.get('theme', { name: document.body.dataset.theme }); $('#opacity-val').textContent = e.target.value + '%'; applyTheme(s.name, s.accent, +e.target.value); });
  $$('[data-bg]').forEach(b => b.addEventListener('click', () => { store.set('bgMode', b.dataset.bg); document.body.dataset.bg = b.dataset.bg; document.body.style.removeProperty('--wall'); toast('Фон стартовой страницы обновлён'); }));
  $('#btn-pick-wallpaper').addEventListener('click', async () => {
    if (isElectron) {
      const f = await window.aether.pickFile([{ name: 'Изображения', extensions: ['jpg', 'jpeg', 'png', 'webp'] }]);
      if (f) { document.body.style.setProperty('--wall', `url("file:///${f.replace(/\\/g, '/')}")`); toast('🖼️ Свои обои применены', 'ok'); }
    } else toast('В демо свой файл не выбрать (безопасность браузера). В Windows-версии откроется проводник.');
  });
  $('#chk-compact').addEventListener('change', (e) => { store.set('compact', e.target.checked); document.body.classList.toggle('compact', e.target.checked); });
  $('#chk-gamer').addEventListener('change', (e) => { store.set('gamerWidgets', e.target.checked); toast('Переоткройте новую вкладку, чтобы виджеты появились/скрылись'); });
  $('#chk-bookmarks').addEventListener('change', (e) => { store.set('showBookmarks', e.target.checked); $('#bookmarks-bar').style.display = e.target.checked ? '' : 'none'; });

  // GX Control
  const gx = $('#gx-panel');
  $('#btn-gx').addEventListener('click', () => (gx.hidden = !gx.hidden));
  $('#gx-close').addEventListener('click', () => (gx.hidden = true));
  const lim = (id, label, fmt) => $(id).addEventListener('input', (e) => { $(label).textContent = fmt(+e.target.value); store.set('gx:' + id, +e.target.value); });
  lim('#gx-cpu-lim', '#gx-cpu-lim-label', v => v + '%');
  lim('#gx-ram-lim', '#gx-ram-lim-label', v => v >= 100 ? 'без лимита' : v + '%');
  lim('#gx-net-lim', '#gx-net-lim-label', v => v >= 100 ? 'без лимита' : v + '%');

  // Модалка
  $('#modal-close').addEventListener('click', closeModal);
  $('#modal-scrim').addEventListener('click', (e) => { if (e.target.id === 'modal-scrim') closeModal(); });

  // Горячие клавиши
  document.addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 't') { e.preventDefault(); createTab(); }
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'w') { e.preventDefault(); closeTab(state.activeId); }
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'l') { e.preventDefault(); $('#omnibox').focus(); }
    if (e.key === 'F5') { e.preventDefault(); navDo('reload'); }
    if (e.key === 'Escape') { closeModal(); openDrawer(false); gx.hidden = true; }
  });

  // Долгое нажатие/пкм по кнопке темы — настройки и поисковик
  $('#btn-customize').addEventListener('contextmenu', (e) => { e.preventDefault(); showSettingsModal(); });
}

/* ================= Старт ================= */
document.addEventListener('DOMContentLoaded', () => {
  bindEvents();
  paintCustomize();
  renderBookmarks();
  paintGoogle();
  paintVpn();
  paintExtCount();
  createTab(store.get('lastUrl', HOME) === HOME ? HOME : HOME);
  gxTick(); setInterval(gxTick, 1800);
  setTimeout(() => checkUpdates(false), 2500);
  if (!isElectron) setTimeout(() => toast('👋 Это живое демо интерфейса Aether. Windows-версия (Chromium + расширения + настоящий VPN) собирается из папки <b>Aether/</b> — см. README.'), 700);
});
