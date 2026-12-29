# Æ Aether — браузер для геймеров

[![Build & Release](https://github.com/keelspar/Aether/actions/workflows/build.yml/badge.svg)](https://github.com/keelspar/Aether/actions/workflows/build.yml)
[![Последний релиз](https://img.shields.io/github/v/release/keelspar/Aether?include_prereleases&label=релиз)](https://github.com/keelspar/Aether/releases)
[![Лицензия MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Версия](https://img.shields.io/badge/version-0.1.0--beta.1-f43f5e.svg)](CHANGELOG.md)

> **📦 Скачать бета-версию:** [Releases](https://github.com/keelspar/Aether/releases) — установщик `Aether-Setup-0.1.0-beta.1.exe` для Windows (Android APK собирается в артефактах Actions, см. ниже).
> **🌐 Веб-демо интерфейса:** [keelspar.github.io/Aether](https://keelspar.github.io/Aether/) (если GitHub Pages включён).

Aether — браузер в духе Opera GX для Windows и Android: куча кастомизации, аниме/игровые темы,
боковая панель нейросетей, кнопка VPN, расширения Chromium и автообновления через GitHub Releases.

**Статус: бета `0.1.0-beta.1`.**

![Темы: Void Galaxy · Sakura Neon · Cyber Neon](assets/wallpapers/void-galaxy.jpg)

> **Честно про архитектуру.** Собрать *свой форк Chromium из исходников* — это недели сборки
> и отдельные билд-серверы. Практичный путь к тому же результату для пользователя —
> **Electron** (это настоящий Chromium-движок, тот же, что в VS Code и Discord):
> вкладки на `<webview>`, расширения MV3, свой UI. На Android — **Capacitor + WebView**
> (Chromium на самом устройстве обновляет Google). Дальше форк Chromium — это уже отдельная
> большая работа поверх этого каркаса, интерфейс переиспользуется 1-в-1.

---

## ⚠️ Про токены GitHub (важно!)

Репозиторий `keelspar/Aether` полностью настроен, код и бета-релиз опубликованы.
**Токены в проекте не хранятся**: ни в коде, ни в коммитах, ни в настройках приложения их нет.

- **Автообновления** читают *публичный* релиз на GitHub — токена не требуется вообще.
- **Сборка и публикация релизов** идут в GitHub Actions через встроенный `GITHUB_TOKEN`
  (Actions создаёт и отзывает его сам для каждого запуска).
- Токен, которым репозиторий настраивали через чат, лучше **отозвать** (GitHub → Settings →
  Developer settings → Personal access tokens → Revoke): он засветился в переписке, а для
  дальнейшей работы он не нужен — следующие релизы делаются тегом `v*` силами Actions.
- Если когда-нибудь понадобится личный токен для локальных скриптов — храните его в `.env`
  (уже в `.gitignore`) или в менеджере паролей, а не в коде и не в чатах. VPN-конфиги `*.conf` — тоже секреты, они в `.gitignore`.

## Что внутри

| Возможность | Как реализовано |
|---|---|
| **Окно в стиле Opera GX** | Кастомная шапка без рамок (`frame:false`), свои кнопки окна, неоновый акцент |
| **Вкладки** | `<webview>` (Windows) / WebView-окно на вкладку (Android). Ctrl+T / Ctrl+W / Ctrl+L, F5 |
| **Адресная строка** | Поиск или URL, поисковик на выбор (Google/DuckDuckGo/Яндекс/Bing), ⭐ закладки, панель закладок |
| **Боковая панель нейросетей** | Свёрнутый рейл справа: ChatGPT, Claude, Gemini, DeepSeek, Grok, Perplexity. Клик — чат разворачивается в панель; история чатов живёт на стороне сервисов (вы входите один раз) |
| **Темы** | Void Galaxy, Sakura Neon, Cyber Neon (+ Crimson/Forest/Mono). Свои обои (любая картинка), акцентный цвет, прозрачность панелей, компакт-режим. Всё сохраняется в профиль |
| **Стартовая страница геймера** | Часы, поиск, плитки (YouTube/Twitch/Steam/Discord/ChatGPT…), GX-виджеты CPU/RAM/пинга и состояния VPN |
| **GX Control** | Слайдеры-лимиты CPU/RAM/сети как в Opera GX + живые метрики в статус-баре |
| **Кнопка VPN** | Настоящий туннель **WireGuard** (`wireguard.exe /installtunnel`) или HTTP/SOCKS-прокси. Правый клик по кнопке — настройки VPN. Детали — `vpn/README.md` |
| **Расширения** | Chromium MV3: кнопка 🧩 → список, загрузка распакованного, магазин Chrome Web Store. В комплекте пример `extensions/aether-blocker` |
| **Вход Google / синк** | Кнопка «Войти» открывает настоящий `accounts.google.com` (сессия запоминается). Закладки/тема синкаются снимком через Google Drive — официальный Chrome Sync закрыт для чужих браузеров, это ограничение Google, а не баг |
| **Автообновления** | `electron-updater` + GitHub Releases: проверка при старте, скачивание в фоне, «перезапустить и обновить» одной кнопкой |

## Запуск (Windows)

Нужны Node.js 20+ (https://nodejs.org).

```bat
cd Aether
npm install
npm start
```

Готовый установщик:
```bat
npm run dist:win
:: результат — release\Aether-Setup-0.1.0-beta.1.exe
```

> При первом включении VPN Windows спросит подтверждение UAC — это нормально:
> WireGuard-туннель ставится на уровне системы и всегда требует прав администратора.

## Релизы и автообновления (GitHub: keelspar/Aether)

Репозиторий уже настроен: `build.publish` в `package.json` и константы в `main.js` указывают на
`keelspar/Aether`. Следующий релиз:

1. Поднимите версию везде одинаково: `package.json` и `version.json` → `"0.2.0-beta.1"`, запишите изменения в `CHANGELOG.md`.
2. Закоммитьте и поставьте тег:
   ```bat
   git add .
   git commit -m "Релиз 0.2.0-beta.1"
   git tag -a v0.2.0-beta.1 -m "Aether 0.2.0-beta.1"
   git push origin main v0.2.0-beta.1
   ```
3. GitHub Actions (`.github/workflows/build.yml`) соберёт Windows-установщик и опубликует его
   как pre-release (бета-канал `beta.yml`), а Android debug-APK приложит артефактом запуска.
4. Установленный Aether при следующем запуске найдёт релиз, сам скачает обновление и предложит перезапуск.
   Никаких токенов в приложении — обновление читает публичный фид релизов.

Ручная сборка без релиза — вкладка Actions → *Build & Release Aether* → Run workflow (`.exe` и APK будут артефактами запуска).

## Android

Коротко: `npm install` → скопировать `renderer/` в `www/` → `npx cap add android` → открыть Android Studio.
Полная инструкция, честный список того, что доделывается нативно (VPN через `VpnService`, подпись), —
в [`android/README.md`](android/README.md). GitHub Actions job `android` уже собирает debug-APK.

## Структура проекта

```
Aether/
├── main.js            # Electron: окно, VPN (WireGuard), расширения, Google-вход, автообновление
├── preload.js         # безопасный мост UI ↔ main
├── renderer/          # весь интерфейс (также запускается как веб-демо: npm run demo)
│   ├── index.html     #   шапка, вкладки, ИИ-панель, drawer кастомизации, GX Control
│   ├── style.css      #   темы через CSS-переменные
│   └── app.js         #   вкладки, темы, VPN-кнопка, синк, расширения, обновления
├── extensions/aether-blocker/   # пример MV3-расширения
├── assets/wallpapers/ # обои тем: void-galaxy / anime-sakura / cyber-neon
├── vpn/README.md      # как настроить WireGuard
├── android/README.md  # сборка Android + что доделать нативно
└── .github/workflows/build.yml  # сборка Windows + Android, публикация релизов
```

## Демо без установки

`renderer/` самодостаточен: `npm run demo` поднимет сервер из корня проекта — откройте
`http://localhost:5173/renderer/` (в этом режиме страницы грузятся в iframe, а ИИ-чаты могут
не встраиваться из-за политики сайтов — в Electron-версии это `<webview>`, и всё работает полноценно).

## Что дальше (роадмап)

- [ ] Подпись установщика (EV-сертификат), чтобы Windows SmartScreen не ругался
- [ ] Нативный `VpnService` на Android (wireguard-android)
- [ ] Синхронизация через Google Drive API по-настоящему (нужен OAuth Client ID — поле в окне входа)
- [ ] Встроенный блокировщик видео-рекламы (расширение-пример — задел)
- [ ] Вкладки-«спящие» (экономия RAM в духе GX) и вертикальные вкладки
- [ ] Если вырастет команда — форк Chromium (Brave/Chromium base) с этим же интерфейсом
