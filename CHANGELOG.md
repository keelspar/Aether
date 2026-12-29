# Changelog

Формат основан на [Keep a Changelog](https://keepachangelog.com/ru/1.0.0/),
версии — [SemVer](https://semver.org/lang/ru/). Бета-версии имеют суффикс `-beta.N`
и обновляются по бета-каналу (`beta.yml`).

## [Unreleased]

## [0.1.0-beta.1] — 2026-12-29 (бета)

Первая публичная бета Aether для Windows и Android.

### Добавлено
- Кастомное окно в стиле Opera GX, вкладки на Chromium (`<webview>`), адресная строка, закладки и история.
- Боковая панель нейросетей (свёрнутый рейл): ChatGPT, Claude, Gemini, DeepSeek, Grok, Perplexity.
- Темы: Void Galaxy, Sakura Neon, Cyber Neon, Crimson Rage, Forest Steam, Monochrome; свои обои, акцентный цвет, прозрачность интерфейса.
- Стартовая страница геймера: часы, плитки сервисов, GX-виджеты CPU/RAM/пинга.
- GX Control: лимиты CPU/RAM/сети.
- Кнопка VPN: WireGuard-туннель (`wireguard.exe`) и HTTP/SOCKS-прокси, настройка в модальном окне.
- Поддержка Chromium-расширений MV3 (загрузка распакованных + Chrome Web Store), пример расширения `aether-blocker`.
- Вход в Google-аккаунт и синхронизация закладок/темы (через Google Drive; Chrome Sync закрыт Google для сторонних браузеров).
- Автообновления через GitHub Releases (`electron-updater`, бета-канал).
- Android-каркас на Capacitor + WebView, сборки Windows/Android в GitHub Actions.
- Полная настройка репозитория: шаблоны issues/PR, Dependabot, автогенерация release notes, CODEOWNERS.

### Известные ограничения беты
- VPN требует установленный WireGuard и `.conf`-конфиг провайдера (или прокси).
- Android: нативный `VpnService`, подписанный APK и полноценный WebView-пул вкладок — следующие этапы (см. `android/README.md`).
- Синхронизация Google: для настоящего Drive-синка нужен OAuth Client ID пользователя.
- Установщик Windows не подписан сертификатом — SmartScreen может показать предупреждение.
