# Public Google Drive backup

PassSphere users authorize their own Google account. They do not need a personal Google Cloud project or an OAuth JSON file when using a registered distribution.

## One-time developer setup

1. In [Google Cloud Console](https://console.cloud.google.com/), create one PassSphere project and [enable Drive API](https://console.cloud.google.com/apis/library/drive.googleapis.com).
2. Configure [Google Auth Platform](https://console.cloud.google.com/auth/overview): branding, support contact, External audience, developer contact and required public homepage/privacy links. Start with test users; complete Google review/publishing requirements before public use.
3. In [Data Access](https://console.cloud.google.com/auth/scopes), request only `https://www.googleapis.com/auth/drive.file`.
4. In [Clients](https://console.cloud.google.com/auth/clients), create a Desktop app client. Download its installed-client JSON locally. Never post it in a chat, issue, source file, or public repository. Native installed clients are public clients: their distributed identification material is extractable; the OAuth security boundary is the Google account grant and PKCE, not the embedded client secret.
5. Set a protected GitHub environment named `public-oauth`, and add environment secret `PASSSPHERE_DESKTOP_OAUTH_JSON` containing the registered desktop JSON. Run the **Registered public OAuth desktop candidate** workflow manually from main. Or locally run `node scripts/configure-oauth.mjs /private/path/to/client.json` before packaging. Do not commit the generated desktop/oauth-client.json. Build artifacts necessarily contain the public native-client configuration.
6. Create an Android client in the same project for package `com.passsphere.app` and the SHA-1 of the final signed APK. Test only with an APK signed by that identity. Registering a debug certificate does not register the production certificate.
7. Test consent, own-account isolation, uploads, automatic backup after saves, disconnect, restore on a clean install and cross-platform visibility using real accounts and signed builds before publishing. Complete Google's verification as required. Store/browser distribution may require separate client registrations and review.

## Data behavior

The app requests per-file access, creates an app-marked **PassSphere Backups** folder and writes authenticated encrypted snapshots. No Google Account password or master passphrase is sent by PassSphere to the Drive API. The token is session-only; users reconnect after expiry/restart. Automatic backup pauses when locked. Browser extensions currently require manual transfer of the encrypted file. Direct OAuth for extensions is not yet shipped. Existing separate OAuth projects may not see each other's Drive files; download and restore the file manually if needed.

The application-level delay is not protection from an offline attack against a copied vault. Use a strong unique master passphrase. The salt is intentionally public; encryption and scrypt protect the secrets. The backup requires its original master passphrase.
