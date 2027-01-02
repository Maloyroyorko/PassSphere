# ◈ PassSphere

A local-first encrypted password manager for desktop, browsers and Android.

Developed by [Maloy Roy Orko](https://maloyroyorko.kesug.com/) and [Web Security Insights](https://www.websecurityinsights.my.id/).

> Development prerelease (0.5.3). Use synthetic entries until the platform builds, lifecycle behavior, backups and security review have been independently verified. No signed installers or store releases are issued yet.

## PassSphere website

[Landing page, downloads, security, privacy and documentation](https://maloyroyorko.github.io/PassSphere/) — Published through GitHub Pages. The site includes aggregate release download counts; active users are not tracked.

## Downloads — v0.5.3

The v0.5.3 desktop installers include the registered Google OAuth client. Each user authorizes their own Google Drive. If Google authorization is restricted to test users, only those users can connect. Android needs a matching registered signing identity; browser extensions use encrypted manual transfer.

| Platform | Download |
|---|---|
| Windows | [Standalone EXE installer](https://github.com/Maloyroyorko/PassSphere/releases/download/v0.5.3/PassSphere-Setup-0.5.3.exe) |
| Android | [Single APK](https://github.com/Maloyroyorko/PassSphere/releases/download/v0.5.3/PassSphere-0.5.3-Android.apk) |
| Chrome, Edge, Brave, Opera, Vivaldi | [Chromium extension (ZIP)](https://github.com/Maloyroyorko/PassSphere/releases/download/v0.5.3/PassSphere-0.5.3-chromium.zip) |
| Firefox | [Firefox extension (ZIP)](https://github.com/Maloyroyorko/PassSphere/releases/download/v0.5.3/PassSphere-0.5.3-firefox.zip) |
| Safari | [Xcode project (ZIP; signing required)](https://github.com/Maloyroyorko/PassSphere/releases/download/v0.5.3/PassSphere-0.5.3-Safari-Xcode.zip) |
| macOS | [DMG](https://github.com/Maloyroyorko/PassSphere/releases/download/v0.5.3/PassSphere-0.5.3-macOS.dmg) |
| Linux | [AppImage](https://github.com/Maloyroyorko/PassSphere/releases/download/v0.5.3/PassSphere-0.5.3-Linux.AppImage) |
| Integrity verification | [SHA-256 checksums](https://github.com/Maloyroyorko/PassSphere/releases/download/v0.5.3/SHA256SUMS.txt) |

[All release assets](https://github.com/Maloyroyorko/PassSphere/releases/tag/v0.5.3) · [Release notes](release-notes/v0.5.3.md) · [Verified build](https://github.com/Maloyroyorko/PassSphere/actions/runs/53302398202) · [Prior SAST report](security/SAST-v0.4.2.md)

Development prerelease: desktop installers are unsigned; the APK is debug-signed. Browser packages require developer installation or platform signing. All six required build jobs, registered OAuth desktop builds and release checksums passed. Extended Windows/macOS runtime checks passed; Android emulator instrumentation and physical-device testing are not yet confirmed for this release. Live Google Drive retesting, production signing and independent assessment remain outstanding. See [owner validation](security/OWNER-VALIDATION.md).

## What's new in 0.5.3

- Uses the documented Google Drive folder ordering syntax, and checks read-only Drive API access before showing a connected session.
- Reports safe HTTP error details for API, permission, authorization and quota failures rather than only a generic error. No Google response text, tokens or vault content is exposed.
- To troubleshoot OAuth success followed by upload failure, confirm the [Google Drive API](https://console.cloud.google.com/apis/library/drive.googleapis.com) is enabled in the project that owns the OAuth client. [Release notes](release-notes/v0.5.3.md).

## What's new in 0.5.2

- Restored the original system-adaptive application theme. The landing page alone uses the redesigned black-and-white layout.
- Google Drive backup completion now checks the returned file ID, filename, parent folder and byte size. The upload receipt shows the actual cloud filename, local upload time and **Copy Drive file link** while the vault is unlocked. Connecting alone does not upload a backup.
- Retains the existing OAuth handoff and encrypted backup format. [Release notes](release-notes/v0.5.2.md).

## What's new in 0.5.1

- Clear Google authorization status, native session confirmation and panel recovery after unlocking; background and inactivity lock remain enabled.
- Black header/sidebar and Google Drive panel, white workspace/forms, on desktop, Android and browser extensions.
- Encrypted vault/backup format unchanged. [Release notes](release-notes/v0.5.1.md).

## What's new in 0.5.0

- Configurable failed-attempt threshold (3–10, default 5), set inside unlocked Settings. A 2-second wait precedes the threshold; the delay at the threshold is 60 seconds and doubles up to 15 minutes. Correct master passphrase resets the counter. Device-local throttling does not protect a copied vault offline.
- Public OAuth-ready desktop builds and dedicated encrypted backup folder on desktop/Android. The developer must register the application once, then users authorize their own Google Drive. See [public OAuth setup](docs/PUBLIC-OAUTH.md).
- [0.5.0 candidate notes](release-notes/v0.5.0.md). Direct browser OAuth and live authorization remain pending.

## Features

- Create and unlock a private vault using a master passphrase.
- Create, edit, categorize and delete login records and private notes. Instant multiword site/domain/account/category search, encrypted favorites and recently accessed sorting, duplicate-entry warnings and local weak/reused-password counts.
- Cryptographic password generator and explicit clipboard copy. Desktop and Android attempt to clear unchanged copied text after 30 seconds; Android marks clips sensitive. Browser clipboard controls and OS history remain outside the app’s control.
- Manual lock, configurable 1/2/5/10-minute inactivity lock (two-minute default), lock when leaving the app, and OS lock/suspend. In 0.4.3, app-owned file dialogs do not prematurely lock or extend the inactivity deadline.
- AES-256-GCM encrypted records and metadata; scrypt derives a non-extractable key using 64 MiB memory (N=65536, r=8, p=2) and a unique random salt. Legacy PBKDF2 vaults upgrade after master-passphrase authentication.
- Portable authenticated encrypted `.passsphere` backup files (export only after unlocking).
- Persistent local progressive failed-attempt delays with countdown; fifth failed attempt waits 60 seconds, subsequent failures up to 15 minutes. This is local UI throttling, not offline cryptographic protection.
- Favorites filtering is read-only; favorite/recent-use metadata saves locally without automatic backup generation.
- Desktop opt-in automatic versioned backups to a chosen folder (including a locally synced Google Drive folder).
- Android system document picker for encrypted backup export and restore, including compatible cloud document providers when installed.
- Minimal light/dark UI using the OS preference; no external assets, analytics, password capture, remote scripts, or broad website access.
- Browser extensions support opt-in, exact HTTPS origin autofill for simple same-origin POST login forms, with no credential capture, background page monitoring, or automatic submission.
- Change the master passphrase with fresh salt and key; old backups retain their former passphrase.
- Optional Android strong-biometric unlock on API 30+ using a local authentication-bound Keystore key.

## Clients and builds

| Client | Build/install |
|---|---|
| Windows, macOS, Linux | Electron desktop source; installer packaging configured |
| Chrome, Edge, Brave, Opera, Vivaldi | Chromium MV3 package; unpacked developer installation |
| Firefox | Firefox MV3 package; temporary developer installation |
| Android | Android Gradle project; unsigned development/release build configuration |
| Safari | Xcode conversion script and hosted packaging job; signing and Safari installation require verification |

Other browsers and mobile browsers are not guaranteed to accept these packages. Browser-store distribution requires signing/review where applicable.

### Desktop

Install Node.js 24+ and npm. Clone this repository, then:

```sh
npm ci
npm test
npm start
npm run build:desktop
```

The installer target is NSIS on Windows (custom installation location supported), DMG on macOS, and AppImage on Linux. Build on the corresponding OS. For production distribution, sign and verify the artifacts using your own signing identity.

### Browser extensions

```sh
npm run build:extensions
```

- Chromium: open the browser's extensions management page, enable developer mode, select Load unpacked, and select `dist/chromium`.
- Firefox: open `about:debugging#/runtime/this-firefox`, Load Temporary Add-on, then choose `dist/firefox/manifest.json`.
- Safari: run `bash scripts/safari.sh` on macOS with Xcode. Open the generated project in `dist/safari` and sign/build using your Apple team. Platform testing and distribution signing are required.

Each browser profile has its own encrypted vault. Closing the popup discards the unlocked session; opening it again requires the passphrase. Only clipboard write, active tab and scripting permissions are requested. Autofill requires a user click, exact saved HTTPS origin, a single visible password field and username/email field in a same-origin POST form; arbitrary pages, iframe forms, and automatic submission are excluded. Websites can access values you explicitly fill.

### Android

Install Android Studio, JDK 17, Android SDK 35 and Gradle 8.11.1. Open the `android` directory and sync the Gradle project. Then build and run on an emulator or device, or from the Android directory run:

```sh
gradle :app:assembleDebug
```

The debug APK is produced under `android/app/build/outputs/apk/debug/`. Keep Android System WebView updated. The debug APK is for evaluation, not trusted production distribution. Release builds need a separately protected signing key.

## Google Drive backups

Google Drive is a backup destination, not the encryption provider. PassSphere exports the same authenticated ciphertext stored locally; your passphrase and plaintext entries are never sent to Drive by this application.

1. Create a vault and add a few synthetic entries.
2. On desktop, choose Encrypted backup to save a snapshot, or select Auto backup: off and choose a folder that Google Drive for desktop actually syncs. Automatic mode writes distinct encrypted snapshots after saved changes and never overwrites previous backups. Confirm that the Drive client syncs the files; periodically remove old versions yourself.
3. On Android, choose Encrypted backup and select Google Drive if the installed document provider offers it. Otherwise save locally and upload the encrypted file using Drive.
4. In a browser, export the encrypted snapshot, then upload it with Google Drive. Use a browser download setting that asks where to save if you want to choose a synced folder.
5. To restore, lock the vault, select Restore encrypted backup, choose the file, and enter that backup's master passphrase. If a local vault exists, replacement requires the current local master passphrase, the backup master passphrase, and explicit confirmation.

Desktop and Android support Google Drive backups for user-authorized encrypted snapshots through Google OAuth. Connect, back up now, enable automatic backup after saved changes, or disconnect. The locked screen provides Restore from Google Drive with the 100 newest accessible matching snapshots. Restoration always requires the original backup master passphrase, and replacing an existing vault additionally requires its current master passphrase and confirmation. The app never sends the passphrase or decrypted entries to Drive.

Desktop setup: registered distributions launch Google's consent screen directly. Unconfigured developer builds retain the JSON fallback. See [public OAuth setup](docs/PUBLIC-OAUTH.md).

Android setup: in the same Google Cloud project, enable Drive API, configure your consent screen and test users, create an Android OAuth client for package `com.passsphere.app` and register the SHA-1 of the signing certificate used by the APK. Install on a Google Play Services compatible device. Open the vault, choose Google Drive backups, connect and grant the narrow file scope. The app holds the access token only in memory while running. Reconnect after expiration or restart; opt-in automatic snapshots run after saved changes while authorized; automatic upload is disabled when the vault locks; re-enable after unlocking and connecting. Manual encrypted file export remains available. A debug APK uses a build-specific signing key; register a stable production signing identity for distribution. OAuth clients in the same Cloud project must be tested for cross-device file visibility.

Browser extensions retain encrypted file export/import rather than direct OAuth; upload snapshots manually through [Google Drive](https://drive.google.com/). To restore, download the .passsphere file, open any PassSphere v0.4.1 client, choose Restore encrypted backup from the locked screen, and enter the original master passphrase. Export the existing encrypted vault first if you want to preserve it. A verified legacy backup is upgraded to the current format; older clients cannot read v2. They never request broad Drive access.

There is no live cross-device sync, unattended background upload after app exit, browser OAuth upload, merge, or cryptographic rollback protection in this candidate. Old snapshots remain independently restorable with their original passphrase. Backups are snapshots. Every device retains its own vault; transfer explicitly. Old snapshots retain the old data and may be recoverable by anyone who has the corresponding passphrase. Losing the master passphrase means losing access to the backup. Optional Android biometric unlock is device-specific and cannot restore a backup.

## Architecture

```text
                  PassSphere shared vault UI
         +----------------+---------------+---------------+
         | Desktop        | Browser        | Android       |
         | Electron       | WebExtension   | local WebView |
         +----------------+---------------+---------------+
                              |
              scrypt (legacy PBKDF2) -> Web Crypto AES-GCM
                              |
          encrypted envelope in local platform storage
                              |
        explicit export / optional desktop folder backup
                              |
              local files / Google Drive sync provider
```

The native desktop bridge exposes folder selection, encrypted snapshot writing, explicit Drive connection, backup upload and history/restore, and conditional clipboard clearing. Android uses a local asset allowlist, screenshot protection and dedicated encrypted export, native Google Drive network client and optional device biometric key bridges. Only the native Drive client initiates fixed-host HTTPS operations; the local vault renderer remains network restricted. For biometric unlock, first unlock with the master passphrase, choose Enable biometric unlock, re-enter the passphrase and authenticate using a strong enrolled biometric. Change of passphrase or restoring another backup disables the local enrollment. A device biometric change or Keystore reset may require the passphrase and re-enrollment. Physical-device validation is still required.

## Verification

```sh
npm test
npm run build:extensions
npx playwright install chromium
npx playwright test tests/ui.spec.mjs --browser=chromium
```

The unit suite exercises encryption/decryption, wrong-passphrase rejection, modified ciphertext rejection, nonce and salt randomness, format validation, duplicate record IDs, password generation, master-passphrase rotation, device-key compatibility, origin matching and mocked encrypted OAuth uploads. The UI smoke tests cover creation, editing, lock, rotation, restoration, site-name search, favorites, categories and configurable auto-lock. Native package builds and device/browser integration require separate verification. See [SECURITY.md](SECURITY.md).

## Credits

Maloy Roy Orko | Web Security Insights  
[GitHub](https://github.com/Maloyroyorko) · [Web Security Insights](https://www.websecurityinsights.my.id/)
