# Stillkey

Stillkey is a Flutter password vault with a static landing page. Vault contents are encrypted locally with AES-256-GCM. The master password derives a key with PBKDF2-HMAC-SHA256 (600,000 iterations); older 310,000-iteration vaults are upgraded after a successful master-password unlock. Only the authenticated encrypted vault envelope is stored. The app does not sync data to a server.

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

Windows and Linux desktop builds need their respective build hosts/toolchains. An Android release build requires a dedicated release keystore through `ANDROID_KEYSTORE_PATH`, `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`, and `ANDROID_KEY_PASSWORD`; the app intentionally refuses to sign a release APK with a debug key. iOS distribution requires an Apple developer account, provisioning, and release signing.

Android includes an `AutofillService` for Android 8.0 and later. Users must enable Stillkey under Android Settings → Passwords and accounts → Autofill service. Autofill unlocks with the master password and offers entries only for an exact website host or an `android:package.name` identifier. Newly entered passwords are not saved from other apps yet. The iOS Credential Provider extension is not implemented, so iOS currently offers in-app vault access and copy/paste only.

## Data and security notes

- Forgetting the master password means the vault cannot be decrypted.
- Biometric unlock stores the vault key in platform secure storage with biometric access control on iOS, macOS, and Android. Windows uses local authentication before reading the protected OS storage entry.
- The Flutter Secure Storage web implementation is experimental. Browser storage is limited to the current browser and origin. The current app has no encrypted export/restore flow, so the web build is not suitable as the only copy of high-value credentials.
- Biometric unlock is intentionally hidden in the browser build. Native mobile and desktop builds use their platform authentication and secure-storage APIs.
- The web app has no operating-system autofill integration, no cloud sync, and no recovery service.
- Clipboard copies are not automatically cleared by the current app.

## Cloudflare website

The root `index.html` is the landing page. The Flutter web build is published under `/app/`. The `deploy/pd-makelifeeasy` branch builds and deploys the site to `https://pd.makelifeeasy.co.in` whenever it receives a push. The workflow uses the custom domain configured in `wrangler.jsonc`, so its deployments update the live site.

Add these GitHub Actions repository secrets before the first deployment:

- `CLOUDFLARE_API_TOKEN`: an account scoped Cloudflare API token with the **Edit Cloudflare Workers** permission.
- `CLOUDFLARE_ACCOUNT_ID`: the Cloudflare account ID that owns the Worker and domain.

The deployment is run by `.github/workflows/deploy-pd-domain.yml`. Push changes to `deploy/pd-makelifeeasy`; pushes to `main` do not trigger this workflow.
