# Changelog

Формат основан на [Keep a Changelog](https://keepachangelog.com/ru/1.0.0/),
версии — [SemVer](https://semver.org/lang/ru/). Обновления доставляются автоматически из GitHub Releases.

## [1.0.0] — 2026-12-29

### Aether 1.0 — первый стабильный релиз

- Фирменный интерфейс в духе Opera GX: кастомное окно, вкладки с фавиконами, адресная строка с поиском, закладки и история.
- Вкладки на Chromium (`<webview>`), горячие клавиши Ctrl+T / Ctrl+W / Ctrl+L, F5.
- Темы Void Galaxy, Sakura Neon, Cyber Neon, Crimson Rage, Forest Steam, Monochrome; свои обои, акцентный цвет, прозрачность, компактный режим.
- Стартовый экран геймера: часы, поиск, плитки сервисов, GX-виджеты CPU/RAM/сети и состояния VPN.
- GX Control: лимиты CPU, RAM и сети с живыми метриками в статус-баре.
- Встроенный VPN: WireGuard-туннель в один клик, HTTP/SOCKS-прокси, статус в тулбаре и на стартовом экране.
- Расширения Chromium (Manifest V3): Chrome Web Store, загрузка распакованных, пример расширения `aether-blocker`.
- Профиль Google: вход в аккаунт, единый профиль, синхронизация закладок, темы и настроек между Windows и Android.
- Иконка приложения `assets/icon.png` / `assets/icon.ico`, favicon веб-демо.
- Настройки: поисковый движок, проверка обновлений, очистка истории.
- Релизы для Windows (`.exe`) и Android (APK) в GitHub Releases; автообновление установленного приложения — автоматически.
- Полностью настроенный репозиторий: GitHub Actions (сборка, кеши, публикация релизов), шаблоны issues/PR, Dependabot, автогенерация release notes, CODEOWNERS.
