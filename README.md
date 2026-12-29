# Æ Aether — браузер для геймеров

[![Build & Release](https://github.com/keelspar/Aether/actions/workflows/build.yml/badge.svg)](https://github.com/keelspar/Aether/actions/workflows/build.yml)
[![Последний релиз](https://img.shields.io/github/v/release/keelspar/Aether?label=релиз&color=brightgreen)](https://github.com/keelspar/Aether/releases)
[![Лицензия MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Версия](https://img.shields.io/badge/version-1.0.0-brightgreen.svg)](CHANGELOG.md)

**Aether** — браузер уровня Opera GX для Windows и Android: фирменный интерфейс, аниме и киберпанк-темы,
встроенный VPN, GX Control, расширения Chromium и автоматические обновления из GitHub Releases.

![Aether: Void Galaxy · Sakura Neon · Cyber Neon](assets/wallpapers/void-galaxy.jpg)

### [⬇ Скачать для Windows](https://github.com/keelspar/Aether/releases/latest) · [⬇ Android APK](https://github.com/keelspar/Aether/releases) · [🌐 Веб-демо](https://keelspar.github.io/Aether/)

Готовый установщик Windows — `Aether-Setup-1.0.0.exe` в [релизах](https://github.com/keelspar/Aether/releases),
там же `Aether-Android.apk`. Новые версии прилетают сами: Aether проверяет релизы при запуске,
скачивает обновление в фоне и устанавливает его в один клик.

---

## Возможности

| Возможность | Aether |
|---|---|
| **Интерфейс GX-класса** | Кастомное безрамочное окно, неоновые акценты, вкладки с фавиконами, умная адресная строка, закладки и история |
| **Движок Chromium** | Вкладки на настоящем Chromium через `<webview>`: быстрые страницы, видео, игры в браузере, горячие клавиши Ctrl+T / Ctrl+W / Ctrl+L |
| **GX Control** | Лимиты CPU, RAM и сети для игр — браузер не «съедает» всю машину; живые метрики системы, сети и VPN в статус-баре |
| **Встроенный VPN** | Кнопка VPN в панели инструментов: WireGuard-туннель в один клик или HTTP/SOCKS-прокси. Статус всегда видно |
| **Темы и полная кастомизация** | Void Galaxy, Sakura Neon, Cyber Neon, Crimson Rage, Forest Steam, Monochrome; свои обои, любой акцентный цвет, прозрачность интерфейса, компактный режим |
| **Расширения Chromium** | Полная поддержка Manifest V3: каталог Chrome Web Store, загрузка распакованных расширений, встроенный пример блокировщика |
| **Профиль Google** | Вход в Google-аккаунт и единый профиль: закладки, тема и настройки синхронизируются между Windows и Android |
| **Стартовый экран геймера** | Часы, поиск, плитки YouTube / Twitch / Steam / Discord / Epic Games и GX-виджеты системы |
| **Автообновления** | Автоматически из GitHub Releases — без ручной переустановки и лишних кликов |
| **Windows + Android** | Один интерфейс и один профиль на обеих платформах |

## VPN в один клик

1. Установите [WireGuard](https://www.wireguard.com/install/).
2. Правый клик по кнопке **VPN** в Aether → выберите `.conf`-конфиг вашего VPN-провайдера.
3. Обычный клик по кнопке **VPN** — туннель включён.

Подробности и настройка прокси — в [`vpn/README.md`](vpn/README.md).

## Сборка из исходников

Нужны Node.js 20+ ([nodejs.org](https://nodejs.org)).

```bat
git clone https://github.com/keelspar/Aether.git
cd Aether
npm ci
npm start            :: Windows-версия (Electron / Chromium)
npm run dist:win     :: установщик -> release\Aether-Setup-1.0.0.exe
npm run demo         :: веб-демо на http://localhost:5173/renderer/
```

Android — в [`android/README.md`](android/README.md): тот же интерфейс на Capacitor,
APK собирается локально и в GitHub Actions.

## Структура проекта

```
Aether/
├── main.js                       # окно, VPN (WireGuard), расширения, профиль Google, автообновления
├── preload.js                    # мост интерфейса и ядра
├── renderer/                     # интерфейс: вкладки, темы, GX Control, настройки
│   ├── index.html
│   ├── style.css                 # темы через CSS-переменные
│   └── app.js
├── extensions/aether-blocker/    # пример расширения (Manifest V3)
├── assets/wallpapers/            # обои тем Void / Sakura / Cyber
├── vpn/                          # настройка VPN
├── android/                      # Android-версия (Capacitor)
└── .github/workflows/build.yml   # сборка и публикация релизов
```

Подробнее: [`CHANGELOG.md`](CHANGELOG.md) · [`CONTRIBUTING.md`](CONTRIBUTING.md) · [`SECURITY.md`](SECURITY.md)

---

**Aether 1.0** — сделано для тех, кто играет. Лицензия MIT.
