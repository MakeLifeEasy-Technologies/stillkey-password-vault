# Stillkey

Stillkey is a Flutter password vault with a static landing page. Vault contents are encrypted locally with AES-256-GCM. The master password derives a key with PBKDF2-HMAC-SHA256 (310,000 iterations); only the encrypted vault envelope is stored. The app does not sync data to a server.

## Run the app

```sh
cd stillkey_app
flutter pub get
flutter run
```

The Flutter project includes Android, iOS, macOS, Windows, Linux, and web targets. Build commands:

```sh
flutter build apk
flutter build ios --no-codesign
flutter build macos
flutter build windows
flutter build linux
flutter build web --base-href /app/
```

Windows and Linux desktop builds need their respective build hosts/toolchains. iOS App Store distribution requires an Apple developer account, provisioning, and release signing. The current iOS target is the vault application; a Credential Provider extension target must be added and signed before iOS can offer Stillkey passwords in other apps through Password AutoFill. Android Autofill Framework and browser-extension integrations are also separate platform work.

## Data and security notes

- Forgetting the master password means the vault cannot be decrypted.
- Biometric unlock stores the vault key in platform secure storage with biometric access control on iOS, macOS, and Android. Windows uses local authentication before reading the protected OS storage entry.
- The Flutter Secure Storage web implementation is experimental. Browser storage is limited to the current browser and origin. Use the native app for a production password vault.
- The web app has no operating-system autofill integration, no cloud sync, and no recovery service.
- Clipboard copies are not automatically cleared by the current app.

## Cloudflare website

The root `index.html` is the landing page. The Flutter web build is published under `/app/`. Run the build command above from `stillkey_app` before deploying with Wrangler.
