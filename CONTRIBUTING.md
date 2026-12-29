# Участие в разработке Aether

## Запуск
```bat
npm install
npm start          :: Windows-версия (Electron/Chromium)
npm run demo       :: веб-демо интерфейса на http://localhost:5173/renderer/
```

## Ветки и коммиты
- Работайте в ветках `feat/…`, `fix/…`, `docs/…`.
- Коммиты — понятные сообщения, по одному изменению на коммит.
- PR — по шаблону репозитория (платформы, проверка, чек-лист).

## Релизы (только владелец)
1. Поднимите `version` в `package.json` и `version.json`, опишите изменения в `CHANGELOG.md`.
2. Закоммитьте и поставьте тег: `git tag -a v0.1.0-beta.1 -m "Aether 0.1.0-beta.1"`.
3. `git push origin main v0.1.0-beta.1` — GitHub Actions соберёт установщик и опубликует pre-release.

Никогда не коммитьте `.env`, токены и `*.conf` VPN-конфиги.
