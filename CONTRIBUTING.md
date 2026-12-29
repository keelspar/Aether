# Разработка Aether

## Быстрый старт

```bat
npm ci
npm start          :: Windows-версия (Electron / Chromium)
npm run demo       :: веб-демо на http://localhost:5173/renderer/
```

## Вклад в проект

- Ветки: `feat/…`, `fix/…`, `docs/…`; понятные сообщения коммитов, одно изменение — один коммит.
- Pull request — по шаблону репозитория: что изменено, платформы, как проверено.
- issues — по шаблонам баг-репорта и предложения функции.

## Релизы

1. Поднимите `version` в `package.json`, опишите изменения в `CHANGELOG.md`.
2. Закоммитьте и поставьте тег: `git tag -a v1.0.1 -m "Aether 1.0.1"`.
3. `git push origin main v1.0.1` — GitHub Actions соберёт установщик Windows и Android APK и опубликует релиз; установленные копии обновятся автоматически.
