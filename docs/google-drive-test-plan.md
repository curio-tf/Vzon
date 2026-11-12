# V.ZON Google Drive integration — isolated test plan

## Safety and scope

This branch is based on `checkpoint/keyboard-presence-refinements-2026-11-12`. It is isolated from the R2 experiment and E2EE prototype. It must not be merged or deployed to production.

The integration is disabled unless `GOOGLE_DRIVE_TEST_ENABLED=true`. Enable only on a dedicated test Worker after applying migrations to a separate test D1 database and configuring a dedicated Google Cloud OAuth project. Use dedicated test accounts and dummy files only. This branch transfers files without E2EE; never use it for private material.

## Intended architecture

- Each V.ZON user authorizes their own Google account.
- Request only `https://www.googleapis.com/auth/drive.file`.
- Sender's Drive owns each uploaded file. Recipients do not need to connect Google Drive.
- Worker checks conversation membership, then streams file bytes from the sender's Drive to an authorized member.
- D1 stores file IDs, conversation/owner mapping and metadata, not file bytes.
- D1 stores OAuth tokens only as AES-256-GCM ciphertext; key remains a Worker secret.
- The Worker transfers plaintext during this pre-E2EE test. That is why this feature is restricted to dummy data.

## Implemented routes

OAuth:
- `GET /api/integrations/google-drive/status`
- `POST /api/integrations/google-drive/connect`
- `GET /api/integrations/google-drive/callback`
- `POST /api/integrations/google-drive/disconnect`

Test file transfer:
- `POST /api/conversations/:conversationId/media/google-drive-test?fileName=...` — authenticated conversation member with their own Drive connection uploads a file. Maximum 10 MiB.
- `GET /api/media/:attachmentId` — any authenticated member of that conversation can download. The Worker uses the sender's Drive token; recipient does not need Drive.
- `GET /api/integrations/google-drive/test-files` — lists the current user's active test uploads.
- `POST /api/media/:attachmentId/delete` — only the sender/owner can delete the Drive file. Future downloads are blocked after successful deletion.
- Settings displays the sender's active test uploads and exposes owner-only delete controls.

The existing media upload path remains unchanged for users without Drive, with its 1 MiB limit. When Drive is connected and test integration is enabled, the current remote attachment sender uses the test Drive route. The receiver uses the existing media download path.

## Security controls

- Authenticated V.ZON sessions required.
- Conversation membership checked for upload and download.
- Sender ownership checked for deletion.
- OAuth state is random, hashed in D1, single-use and expires after ten minutes.
- PKCE S256.
- Access and refresh tokens encrypted at rest using AES-256-GCM, with the V.ZON user ID bound as authenticated additional data.
- Access tokens refreshed server-side and never returned to the browser.
- File type allowlist and 10 MiB server-enforced upload cap.
- Download responses are private and non-cacheable.
- No public Drive links are created. The Worker retrieves the file as the sender.

## Important deletion semantics

Sender deletion removes the Drive file and marks its D1 metadata as deleted. Subsequent server downloads return not found. A copy already downloaded or cached on a recipient device cannot be remotely erased. If a sender disconnects Drive without deleting files, downloads may fail because the Worker no longer has the sender's authorization; test this case before product design is finalized.

## Required isolated test setup (not performed)

Worker secrets:
- `GOOGLE_DRIVE_CLIENT_ID`
- `GOOGLE_DRIVE_CLIENT_SECRET`
- `GOOGLE_TOKEN_ENCRYPTION_KEY` — base64url encoding of exactly 32 random bytes

Worker variables:
- `GOOGLE_DRIVE_REDIRECT_URI` — exact registered callback URL
- `GOOGLE_DRIVE_TEST_ENABLED=true` — dedicated test Worker only

Google Cloud:
1. Dedicated test project, Drive API enabled.
2. OAuth consent screen configured; only dedicated tester accounts added.
3. Web OAuth client with exact test Worker callback URL.
4. Keep credentials out of GitHub and browser code.

D1:
- Apply `0006_google_drive_oauth.sql` and `0007_google_drive_test_attachments.sql` to the dedicated test database only.

## Policy gate

Do not enable real user attachment storage until Google confirms this private messaging/workgroup-communication use case is permitted under Drive API terms. Do not describe it as approved until written confirmation is obtained.

## Current limitations

- Test transfer is not E2EE; the Worker handles plaintext dummy file bytes.
- 10 MiB test upload cap; no resumable/chunked uploads.
- No recipient download receipt tracking yet.
- No automated cleanup for orphaned Drive files if the subsequent message-send request fails.
- No runtime OAuth, D1 migration, or Google API integration test has been performed.
- No migration has been applied, no secrets configured, and no deployment has occurred.
