# PassSphere v0.4.1 — First-party static security review
**Scope:** PassSphere application source created for this project: shared vault, Electron main/preload/Drive, Android activity/Drive client and manifest, browser manifests/autofill, build and release workflow. No external targets or live accounts were tested. Third-party crypto code was not modified; npm audit and pinned vendor byte comparison are separate dependency checks.

## Findings and changes
| ID | Risk | Area | Source finding and remediation |
|---|---|---|---|
| PS-SAST-01 | Medium | All clients | Restore previously authenticated only the incoming vault, allowing replacement of a locked existing vault through the UI without its current passphrase. Existing vault authentication and explicit confirmation are now required. |
| PS-SAST-02 | Medium | Android | WebView content URI access and file chooser exposed an unnecessary document-provider boundary. Native bounded encrypted-only reader replaces it; WebView content/file access disabled. |
| PS-SAST-03 | Medium | Android, desktop | Backup envelope acceptance differed across native boundaries; Android accepted coercible metadata and desktop local backup could persist uncanonicalized input. Strict typed/canonical Base64 validation and canonicalized persistence/transfers eliminate inconsistent acceptance. |
| PS-SAST-04 | Low | Desktop | IPC trusted the renderer identity but did not independently pin its URL. Exact packaged vault URL is now required, permissions are limited to that page, and renderer HTTP/S is denied. |
| PS-SAST-05 | Low | Desktop | OAuth exchange and upload acknowledgements had unbounded JSON parsing. Both are now limited to 64 KiB, with stricter token and file-ID validation. |
| PS-SAST-06 | Low | All clients | Lock during pending KDF work could allow another concurrent memory-hard derivation. Single-in-flight derivation guard now enforces a bounded workload per renderer. |
| PS-SAST-07 | Low | All clients | An automatic upload waiting for connection status could outlive the unlocked session. Lock clears opt-in and queued data, rechecks authorization before upload, and desktop rechecks native connection generation. Requests already started cannot be recalled. |
| PS-SAST-08 | Low | Android, desktop | Clipboard retention was unnecessarily broad. Android marks copied clips sensitive and conditionally clears them after 30 seconds; desktop attempts cleanup on quit. Android WebView OS autofill and form persistence are disabled. OS clipboard history and sync are not controlled by the application. |
| PS-SAST-09 | Low | Android | Biometric callback could finish after enrollment invalidation. Native generation check rejects stale successful callbacks. |
| PS-SAST-10 | Low | Browser | Autofill did not require page visibility and accepted overly broad username input types. Top-frame visible HTTPS origin and distinct intended user fields now required. |

Risk ratings indicate implementation exposure, not CVSS claims or proven exploitation. Authentication and bridge controls are defense in depth, not guarantees against a malicious OS or local administrator.

## Verification
- First-party source inspection and targeted static security checks: `node scripts/sast.mjs` (44 checks passed locally; integrated into CI).
- Unit regression tests: `npm test` (17 passed locally, including serialized key derivation and bounded upload acknowledgements).
- Added browser regression covering replacement authorization; hosted execution is required.
- npm audit: zero known npm advisories reported locally at review time. Dependency audit is not SAST.
- Android lint/build and desktop packaging are handled by the hosted workflow. No physical-device verification, independent penetration test, live OAuth validation or production signing performed.

## Residual risks
A weak master passphrase remains susceptible to offline guessing. Unlocked secrets and clipboard values may be accessible to a compromised OS or malicious browser; memory erasure, backup freshness, OS clipboard history, and trusted-device state are not guaranteed. Cross-process storage modification, deletion or rollback by an administrator is outside the vault's confidentiality guarantee. Signed installers, independent cryptographic review, real-device lifecycle tests, and Google OAuth validation remain necessary. The custom source checks are targeted invariants, not a comprehensive commercial data-flow analysis.
