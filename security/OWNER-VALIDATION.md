# Owner-only release verification
Production signing cannot be completed without an owner-controlled signing identity. Never send a private signing key, master password, recovery vault, or OAuth secret in a chat, issue, or committed file.

## Production signing
Use the manual **Owner-controlled production signing** workflow on the reviewed main branch. In GitHub repository settings, configure a protected environment named `production-signing` with required reviewer approval if available. Use owner-controlled, securely backed-up signing keys. For Windows, the supported workflow uses an Authenticode certificate that electron-builder accepts (e.g. a PFX where export is permitted); cloud/HSM signing requires a separate provider-specific setup. Android uses the owner's stable APK signing keystore.

Configure environment secrets:
- `ANDROID_KEYSTORE_B64` (base64 encoded keystore), `ANDROID_STORE_PASSWORD`, `ANDROID_KEY_ALIAS`, `ANDROID_KEY_PASSWORD`.
- `WINDOWS_CSC_LINK` (electron-builder-compatible certificate input, preferably base64), `WINDOWS_CSC_KEY_PASSWORD`.

Configure environment variables `ANDROID_CERT_SHA256` and `WINDOWS_CERT_THUMBPRINT` using the expected public certificate fingerprints obtained independently from the owner certificate. The manual workflow refuses missing configuration, builds and verifies the signatures and expected fingerprints, and uploads signed candidates only. It does not publish automatically. The unsigned/debug prerelease remains distinct. Existing debug-signed APKs cannot be upgraded in place with a different production signing key; first export and verify an encrypted backup.

## Live Drive and device acceptance
With synthetic entries only, on a physical Android phone and Windows PC:
1. Create a new test vault and verify search, save, lock, and unlock.
2. Configure the Google Desktop/Android OAuth clients for your own project. Register the correct Android signing-certificate SHA-1; never commit client files.
3. Authorize the narrow Drive file permission using a test Google account. Upload an encrypted snapshot, verify the file is present, and restore on a new installation with the original test passphrase.
4. Verify wrong passphrase and wrong local replacement passphrase are rejected. Verify lock, screen-off, app backgrounding, biometric cancellation, and backup consent after reauthorization.
5. Test a second account and confirm no queued backup from an earlier authorization transfers to it. Verify disconnected/expired token handling and manual browser transfer.
6. Verify signed APK installation/update, Windows publisher identity, and downloaded SHA-256 checksums. Record device model, OS, signing certificate fingerprints, app version, and pass/fail without credentials.

Independent assessment of cryptography and the application trust boundaries is still required. Automated tests, dependency checks, and SAST cannot establish that no vulnerabilities exist.
