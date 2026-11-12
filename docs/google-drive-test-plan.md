# V.ZON Google Drive integration — isolated test plan

## Scope and safety

This branch is based on `checkpoint/keyboard-presence-refinements-2026-11-12`.
It is isolated from the R2 experiment and the E2EE prototype. It must not be merged or deployed until reviewed.

The integration is explicitly disabled unless `GOOGLE_DRIVE_TEST_ENABLED=true` is configured in the Worker environment. Do not enable it on production. Test only with dedicated test accounts and non-sensitive dummy files. This first batch implements OAuth connection management only; it does not yet upload, share, or download attachments.

## Intended architecture

- Each V.ZON user authorizes their own Google account.
- Request only the `https://www.googleapis.com/auth/drive.file` scope.
- The sender's Drive owns the attachment. Recipients do not need to connect their own Drive.
- V.ZON authorizes each recipient using conversation membership and message-level metadata, then transfers ciphertext only after E2EE is implemented and verified.
- D1 stores file metadata and the encrypted OAuth token payload, never a plaintext Google refresh token.
- The Worker decrypts tokens only in memory to call Google APIs. Tokens are never returned to the browser.
- Disconnect revokes the refresh token on a best-effort basis and removes the stored connection.

## OAuth implementation in this branch

Routes:
- `GET /api/integrations/google-drive/status`
- `POST /api/integrations/google-drive/connect`
- `GET /api/integrations/google-drive/callback`
- `POST /api/integrations/google-drive/disconnect`

Security controls:
- Authenticated V.ZON session required to start, inspect, and disconnect a connection.
- Random OAuth state stored as a SHA-256 hash, single-use, ten-minute expiry.
- PKCE S256.
- Authorization-code exchange occurs server-side.
- OAuth access/refresh token payload encrypted using AES-256-GCM with a 32-byte key held only as a Worker secret.
- No Google credentials, client secret, encryption key, or token committed to Git.

## Required Cloudflare Worker configuration (not set by this branch)

Secrets:
- `GOOGLE_DRIVE_CLIENT_ID`
- `GOOGLE_DRIVE_CLIENT_SECRET`
- `GOOGLE_TOKEN_ENCRYPTION_KEY` — base64url encoding of exactly 32 random bytes

Variables:
- `GOOGLE_DRIVE_REDIRECT_URI` — exact callback URL registered in Google Cloud Console
- `GOOGLE_DRIVE_TEST_ENABLED` — set to `true` only in a dedicated test Worker after the migration and Google project are configured

Google Cloud Console:
1. Create/select a dedicated V.ZON test project.
2. Enable Google Drive API.
3. Configure the OAuth consent screen and add only the dedicated tester accounts while the app remains in testing.
4. Register the exact redirect URI `https://<TEST-WORKER-HOST>/api/integrations/google-drive/callback`.
5. Create a Web application OAuth client.
6. Keep the client ID and secret out of GitHub and browser code.

## Policy gate

Do not enable real user attachment storage until Google confirms this specific private-messaging/workgroup-communication use case is permitted under the Drive API Terms. Do not describe this as an approved use case until written confirmation is obtained.

## Next implementation batches

1. Review and test OAuth callback, token encryption, token revocation, and state replay/expiry.
2. Add server-side refresh-token handling and a status UI; never expose tokens to the browser.
3. Add test-only encrypted dummy-file upload and recipient download with strict conversation authorization.
4. Add file ownership, sender deletion, recipient download receipt, and re-download rules.
5. Integrate with the completed E2EE file-key mechanism. Do not ship real attachments before this step.
6. Preserve the 1 MB fallback for accounts without a connected provider.

## Current limitations

- This batch does not yet implement attachment upload/download.
- No migration has been applied to any database.
- No Worker secrets or variables have been set.
- No deployment has occurred.
- OAuth cannot be tested until the test Google Cloud project, redirect URI, secrets, and test D1 migration are configured.
