# Aether для Android

Android-версия Aether — тот же интерфейс (`renderer/`) на Capacitor и системном WebView:
темы, вкладки, адресная строка, закладки, история и профиль Google работают одинаково
на Windows и Android.

## Сборка

Требуется: Node.js 20+, JDK 17, Android SDK (удобнее всего — через Android Studio).

```bash
cd Aether
npm ci
mkdir -p www && cp -r renderer/* www/ && cp -r assets www/assets
npx cap add android
npx cap sync android
npx cap open android        # Android Studio: Build → Build APK(s)
```

Командная строка:

```bash
cd android && ./gradlew assembleDebug
# android/app/build/outputs/apk/debug/app-debug.apk
```

GitHub Actions (job `android` в `.github/workflows/build.yml`) собирает APK при каждом
запуске workflow и прикрепляет его к релизу по тегу `v*` под именем `Aether-Android.apk`.

## Релизная подпись

Для публикации в магазинах приложение подписывается своим keystore:

```bash
keytool -genkeypair -v -keystore aether-release.keystore -alias aether -keyalg RSA -keysize 2048 -validity 10000
```

Keystore и пароли хранятся вне репозитория (в CI — секреты `KEYSTORE_BASE64`,
`KEYSTORE_PASSWORD`, `KEY_ALIAS`, `KEY_PASSWORD`).

## Развитие Android-версии

- Системный VPN: сервис на базе `VpnService` и библиотека `com.wireguard.android:tunnel`.
- OAuth-вход Google через Chrome Custom Tabs (`@capacitor/browser`).
- Подписанные AAB-сборки для Google Play.
