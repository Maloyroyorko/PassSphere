# Security model

PassSphere is a local-first development preview, not an audited production password manager.

## Design

- New vaults use a 128-bit randomly generated salt and scrypt (N=65536, r=8, p=2; 64 MiB working memory), using the pinned @noble/hashes 2.5.1 implementation. Legacy format-1 PBKDF2-HMAC-SHA-256 with 600,000 iterations is supported for authenticated migration to v2. A new salt is generated on migration and passphrase rotation. Old backups are unchanged.
- The derived AES-256-GCM CryptoKey is non-extractable; each encryption uses a fresh random 96-bit nonce and 128-bit authentication tag.
- A versioned format binds the KDF parameters and salt as associated data. Incoming file lengths, algorithm identifiers, iteration count, binary field lengths and decrypted record schemas are validated.
- Local storage contains only the encrypted envelope. The UI displays entries using text nodes, not HTML interpolation.
- There is no plaintext export, telemetry, server escrow or password reset flow. Optional native OAuth initiates only authorized Google Drive ciphertext upload, list and download; the renderer remains network-restricted.
- Desktop Electron runs isolated and sandboxed renderers, denies navigation and new windows, and uses a narrow backup IPC bridge. Android requests Internet access for the native Drive client, blocks non-asset WebView requests, disables Android application backup and sets FLAG_SECURE.
- Unlock attempts receive a bounded local delay. This is not an offline guessing defense; use a long, randomly generated master passphrase.
- Lock removes references to the key and entries and clears rendered secrets and editable fields. JavaScript garbage collection cannot guarantee memory erasure. System clipboard contents may retain explicitly copied values after locking.

- Desktop OAuth uses a user-selected installed-client configuration, fixed Google endpoints, state validation, PKCE, a transient loopback listener, short network timeouts, no token persistence and `drive.file` scope. Google live consent and upload require an actual OAuth client. The mock tests do not establish OAuth compliance. Android uses Google Play Services AuthorizationClient with the same narrow file scope, tokens in native memory and fixed HTTPS endpoints. No token or client secret is given to the renderer. Cloud restores are staged as encrypted data and must pass authenticated decryption using the original backup passphrase. Replacing an existing local vault also requires its current master passphrase. Automatic backups are opt-in per connection, disabled on lock, versioned and never overwrite prior snapshots. Desktop and Android clipboard cleanup after 30 seconds is best effort and only clears unchanged content.
- Browser autofill requires a user click and exact HTTPS origin match checked both before injection and in the top-frame page. It does not capture credentials or submit forms; a page can access values intentionally filled into it.
- Android 30+ biometric mode is optional and stores only a derived key wrapped by an Android Keystore AES-GCM key requiring strong per-operation biometric authentication. No passphrase is stored. The wrapped key binds the salt; restoration and rotation invalidate enrollment. Authentication-bound Keystore behavior must be validated on physical devices. JavaScript and bridge string erasure cannot be guaranteed.

## Dependency checks

The desktop build uses pinned transitive versions for tar, minimatch and semver after an initial build-tool audit. The updated npm lockfile audit reported zero known npm advisories at the time of checking. These overrides still require native packaging compatibility validation; the audit does not cover the Android SDK, the operating system or undisclosed issues.

## Threats and limitations

Encryption protects a copied vault or encrypted snapshot against disclosure with a sufficiently strong passphrase. It does not protect against a compromised OS, malicious browser, keylogger, privileged memory inspection, tampered binaries, unauthorized access while unlocked or removal/rollback of ciphertext. Snapshot age must be checked by the user. Local storage may be lost when browser data or app data is cleared. Device storage permissions, WebView versions, OS lock handling and provider availability must be tested on supported platforms.

Before production: independent cryptographic and implementation review; UI/lifecycle test coverage; dependency and supply-chain audit; OS/device compatibility, backup/restore and failure tests; signed reproducible release workflow; platform-specific secure clipboard and storage review; privacy review and live tests for OAuth integration. Independently review the scrypt implementation and format migration, including performance on memory-constrained Android devices. Do not claim FIPS validation or vulnerability-free operation.

## References

- [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
- [Electron security guidelines](https://www.electronjs.org/docs/latest/tutorial/security)
- [Android Storage Access Framework](https://developer.android.com/training/data-storage/shared/documents-files)

## Responsible disclosure

Use GitHub's private vulnerability reporting if enabled, or contact the project maintainer privately. Never attach real vaults, passwords or backup files to public issues.

## Physical device and recovery guidance

Source code, salt and KDF parameters are public by design. A copied vault permits offline guesses; the UI retry delay does not prevent this. Choose a unique randomly generated master passphrase (for example six or more independently selected random words). Enable OS full-disk encryption and keep devices updated. Do not share the backup unnecessarily. Backups reveal approximate size and timestamps; file contents and entry names are encrypted. Old backups keep their original security parameters and passphrase. No cloud provider can reset the vault password. A device-bound biometric key is an optional local unlock path, never a backup restore path.

## v0.4.1 targeted SAST and remediation

See [security/SAST-v0.4.1.md](security/SAST-v0.4.1.md) for the first-party source review, static rule checks, and residual limitations.

## v0.4.2 follow-up

See [the second security review](security/SAST-v0.4.2.md) and [owner validation](security/OWNER-VALIDATION.md). Browser writes use exclusive locks and compare-and-write; native Drive uploads are bound to a specific authorization. Physical device, real OAuth and independent assurance remain outstanding.

## 0.4.3 lock policy

Inactivity is measured from the last trusted interaction; opening an app-owned file picker does not reset or suspend the deadline. Desktop application focus loss outside app-owned dialogs, minimize, OS lock and suspend still lock. Android ordinary activity pause and screen-off lock; an app-owned document picker is the narrow exception, with the deadline checked on resume. Browser popup/background behavior is unchanged. Native picker interactions are not trusted vault activity; when the deadline passes, unlocking is required again.

All vault record fields (including private notes containing source code) are encrypted and authenticated. The salt, nonce, format and KDF settings are public recovery metadata, not passwords or keys. The app source and executable code are not encrypted by the vault; external files are not automatically encrypted.

## 0.4.4 authentication and backup controls

The local application stores only the failed-attempt count and retry deadline, not the passphrase. Delay is 2/4/8/16 seconds, then 60 seconds after five failures, doubling up to 15 minutes. Authentication succeeds only with the correct passphrase or enrolled biometric. The retry state survives normal reloads/restarts; a local administrator who can alter application storage or change the clock can bypass UI throttling, so it is not cryptographic protection against offline guesses. No export button is provided while locked. Ciphertext already on disk is still copyable outside the app. Favorites and recent-use metadata updates stay local until a manual backup or a later credential change.
