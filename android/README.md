# Aether для Android

Android-версия = тот же интерфейс (`renderer/`) внутри **Capacitor + системного WebView**
(Chromium на устройстве отдаёт Google сам — на Android он обновляется через Play и не
входит в размер APK).

## Быстрый старт
```bash
cd Aether
npm install
mkdir -p www && cp -r renderer/* www/ && cp -r assets www/assets
npx cap add android
npx cap sync android
npx cap open android        # откроется Android Studio
```
В Android Studio: Build → Build APK (debug) или Build → Generate Signed Bundle/APK (release).

## Что работает «из коробки» после cap add
- Весь UI: темы (Void/Sakura/Cyber…), кастомизация, вкладки, адресная строка;
- Боковая ИИ-панель: те же сайты нейросетей открываются в WebView;
- Закладки/история/настройки — localStorage;
- Синхронизация с Windows не через Chrome Sync (он закрыт), а через Google Drive:
  снимок `aether-sync.json` (закладки + тема + настройки), см. раздел «Синхронизация» в корневом README.

## Что нужно доделать нативно (честно)
1. **VPN**: класс `AetherVpnService extends VpnService` + манифест
   (`<service android:foregroundServiceType="...">`), библиотека
   `com.wireguard.android:tunnel`. Без этого кнопка VPN на Android будет только UI.
   Разрешение `BIND_VPN_SERVICE` обязательно.
2. **Вкладки в WebView**: для полноценной многоконтекстной работы лучше WebView-пул
   по числу вкладок (в демо одна страница = одна вкладка). Для MVP — 1 WebView на вкладку.
3. **Подпись релиза**: свой keystore (`keytool -genkey`), хранить вне репозитория,
   в GitHub Actions — через Secrets (`KEYSTORE_BASE64` и т.д.).
4. **Chrome Custom Tabs** можно использовать для OAuth-входа Google на Android
   (безопаснее, чем WebView): `@capacitor/browser` + свой redirect-схема `com.aether.browser://auth`.

## Автозборка APK
GitHub Actions workflow (`.github/workflows/build.yml`, job `android`) уже ставит
Capacitor-проект и собирает debug-APK как артефакт при каждом ручном запуске.
Релизный подписанный APK делается локально через Android Studio или секреты CI.
