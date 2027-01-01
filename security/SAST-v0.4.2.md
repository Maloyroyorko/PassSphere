# PassSphere 0.4.2 — second first-party security review

Scope: shared vault, desktop IPC and backup lifecycle, Android native bridge and lifecycle, browser storage, common cryptography, and build configuration. No real password records or external accounts were tested.

| Finding | Remediation |
| --- | --- |
| Concurrent browser vault writes could lose encrypted updates | Exclusive cross-context lock, compare-and-write, fail closed if locking is unavailable |
| Delayed automatic Drive backup could outlive consent or connection | Session/consent epoch checks and native connection identifier validation |
| Stale asynchronous operations could update a locked or replaced UI session | Epoch and visibility checks; cancellation of staged restore |
| Legacy encryption format remained an implicit API default | Current authenticated scrypt format is now the default; explicit legacy fixture retained |
| Production signing had no owner-controlled validation path | Separate manually triggered protected-environment workflow verifies expected certificate and artifact digest |

Local evidence: 20/20 Node tests passed; 49/49 custom static security checks passed; npm audit returned zero known advisories for the current lockfile; extension packaging succeeded. Semgrep ran 91 applicable rules across 24 first-party files with zero findings and zero errors. Hosted CI run [53088312581](https://github.com/Maloyroyorko/PassSphere/actions/runs/53088312581) passed all six jobs, including 8/8 Chromium integration tests, native Electron runtime smoke, Android lint/unit/build, and desktop and extension packaging. Release workflow [53088416795](https://github.com/Maloyroyorko/PassSphere/actions/runs/53088416795) passed checksum verification and published the prerelease. Local browser launch was unavailable due to an incomplete system Chromium installation; hosted execution provides the browser evidence.

The review does not establish the absence of vulnerabilities. Physical Android and Windows lifecycle validation, real Google OAuth and backup/restore, owner-controlled signing, and independent review remain prerequisites for production use. See [owner verification](OWNER-VALIDATION.md).
