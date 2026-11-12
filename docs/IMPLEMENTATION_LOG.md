# V.ZON implementation log

This file is the durable handoff record for work on the Google Drive test-integration branch. Update it whenever a code or configuration change is made. Do not treat this branch as deployed or production-ready.

## Current branch and safety boundary

- Repository: `curio-tf/Vzon`
- Working branch: `google-drive-test-integration-2026-11-12`
- Latest recorded code commit: `9beb7c2a52ed3fd89f61922e799ca78bbdfb992d`
- Separate checkpoint branch: `checkpoint/keyboard-presence-refinements-2026-11-12` (do not modify)
- Separate R2 work / PR #4 and E2EE prototype / PR #3 remain untouched.
- No merge, deployment, Cloudflare configuration, secret entry, D1 migration, or production data change has been performed for this branch.
- Google Drive integration is test-only and disabled unless explicitly enabled by Worker configuration. It is not end-to-end encrypted. Never use private/personal files for testing.

## Implementation history

### Google Drive test integration groundwork

- Added test-only Google OAuth connect/callback/status/disconnect endpoints with PKCE and single-use, hashed OAuth state.
- Added AES-GCM encryption at rest for OAuth token payloads; tokens are not returned to the browser.
- Added migration `0006_google_drive_oauth.sql` for OAuth state and connection records.
- Added test attachment metadata migration `0007_google_drive_test_attachments.sql`; file bytes are stored in the user's Google Drive, not D1.
- Added sender-owned Drive test uploads (10 MiB cap), recipient downloads through the sender's Drive authorization, and sender-only deletion.
- Added settings UI for Drive connect/disconnect and test attachment listing/deletion.
- Existing non-Drive attachment upload remains limited to 1 MiB.
- Drive transfer is a plaintext test path, not E2EE. The Worker can access file bytes.

### Reliability and validation hardening

- `ed9d2b4`: removed a frontend 1 MiB picker precheck for remote contacts and raised the remote voice-note path to 10 MiB; a later commit corrected the local voice-note limit.
- `cf2ceaa`: exposed the V.ZON file-name and storage-provider response headers through CORS.
- `f09ca97`: parameterized voice-note normalization size; local recordings retain the 1 MiB default, remote-contact Drive path can use 10 MiB.
- `7d0eaf5`: added stale-conversation retry for remote media upload and message send, including re-upload to the refreshed conversation and best-effort cleanup of the stale Drive object.
- `812c9642` (SHA abbreviated in prior handoff): added compensation cleanup when D1 metadata insertion fails after Drive upload.
- `ab8eaaed`: reconciles uncertain D1 insert outcomes before deleting the Drive object, avoiding deletion when the metadata row may have committed.
- `1bfe323a`: marks a Drive attachment unavailable in D1 before deleting the remote Drive file; attempts to restore availability if the Drive deletion call fails. A rollback failure leaves it blocked. Note: remote deletion errors can be ambiguous, so this is not a fully robust deletion state machine.

### 2026-11-12 — attachment lifecycle and cleanup hardening

- `5085f97a`: generalized the sender-only media deletion endpoint to handle both D1-backed and Drive-backed uploads. Drive deletion now tombstones access first and never restores access after an ambiguous upstream failure.
- `d238fccf`: added a retry marker for successful upstream Drive deletion; this migration was superseded and removed before application.
- `168c847b`: added migration `0008_media_linkage_and_drive_cleanup.sql` to associate uploaded media with a chat message and track confirmed Drive deletion separately. Existing rows are backfilled as linked so they are not broken by the new gate.
- `f1738fd3`: removed the superseded duplicate migration so only one migration numbered 0008 remains.
- `778bb473`: server validates that a submitted attachment belongs to the authenticated sender and exact conversation, then records its message ID when the message is persisted. Unlinked uploads are not downloadable.
- `f55e111a`: made attachment linkage retry-safe when a message insert succeeded but its response/link update was interrupted.
- `cccfc971`: client now cleans up an uploaded attachment after a definite 4xx message rejection, cleans stale-conversation uploads for both storage backends, and exposes Drive cleanup retry/pending-upload status in settings.
- `f90c6acf`: client sends the attachment ID as a separate authenticated API field so the server can link the media row without parsing message content.
- `b7cf9a4d`: corrected retry handling so a previously saved message can complete an attachment link that failed on the first attempt.
- `ec16bb1a`: moved attachment validation out of the separate direct-message endpoint and into the conversation-scoped message endpoint; verified by re-reading both route blocks. This correction was necessary because the first placement referenced a conversation ID that was not in scope.
- `7105a248`: downloads now additionally verify that a linked message (when present) belongs to the same conversation and was sent by the attachment owner; legacy pre-linkage rows remain compatible.
- `1afd4a27`: a post-insert attachment-link failure now returns a server error rather than a client-rejection status, preventing the client from deleting an attachment when the message may already have committed.
- `ec16bb1a`: moved attachment validation out of the separate direct-message endpoint and into the conversation-scoped message endpoint; both routes were re-inspected to confirm correct variable scope.
- `7105a248`: download now verifies the linked message belongs to the same conversation and was sent by the attachment owner, while preserving compatibility for older rows without message IDs.
- `1afd4a27`: post-insert attachment-link failure returns a server error, not a definite client rejection, because the message may already have committed.
- `9beb7c2a`: definite 4xx failures during the stale-conversation recovery attempt also trigger cleanup of the current uploaded object.
- Validation performed: migration 0008 SQL executed successfully against an in-memory SQLite schema matching the two attachment tables; resulting columns and indexes were confirmed. This does not substitute for a Cloudflare D1 migration run.
- Migration SQL passed an in-memory SQLite execution check. GitHub Actions run 754 (on this code series) failed all four jobs, including the runner-availability diagnostic, with no step details; this is consistent with the previously observed runner/account restriction, but does not validate source syntax. No successful JavaScript syntax result, full Worker/frontend integration, actual Drive API behavior, or real D1 execution is confirmed.

### 2026-11-12 — download authorization audit

- Inspected the real download route in `src/index.js`.
- Finding: the route is `GET /api/media/:attachmentId`; it does not accept a conversation ID. Therefore a caller cannot submit a mismatched conversation ID to this endpoint.
- Existing access control associated the attachment's stored `conversation_id` with the requesting user's membership.
- Commit `2b22a0465bf14cd18441b403366b7687c06588a5`: made the Drive download authorization explicit using two correlated `EXISTS` checks: the requesting recipient must be a member of the attachment's stored conversation, and the attachment owner/sender must also be a member of that same conversation. Deleted attachments remain excluded.
- This hardening does not add a caller-controlled conversation ID and does not alter the regular chat UI.

## Current known limitations / outstanding work

- No E2EE attachment encryption. This Drive test flow transfers plaintext to the Worker and Google Drive.
- No real Google OAuth, Drive upload/download/delete, or D1 fault-injection test has been run.
- No deployment or live staging test has been performed.
- GitHub Actions runs previously failed before jobs started; the exact account/runner cause was not confirmed. Do not call these source-code test failures.
- The last code change above has not yet had a fresh syntax check or live integration test.
- Drive deletion now uses a permanent download-blocking tombstone plus `drive_deleted_at`; failed/ambiguous cleanup remains visible in the sender's test-file list and can be retried. The migration must be applied before this code is deployed.
- Uploads are linked to their persisted message by an explicit `mediaId` request field; downloads reject newly uploaded rows until linked. Definite 4xx message rejection triggers client cleanup. If the app closes after upload but before message send, an unlinked object can remain; it is visible as 'not attached to a message' in Drive settings and can be manually deleted. Automatic scheduled orphan collection is not implemented.
- E2EE remains the main product security requirement; Drive storage is only a separate test experiment and must not be described as private/E2EE.

## Handoff instructions for the next chat

1. Read this file first, then inspect the current branch head before editing.
2. Continue on `google-drive-test-integration-2026-11-12` unless the user explicitly changes scope.
3. After every code change, update this log with the commit SHA, exact behavior changed, and what was/wasn't verified.
4. Never claim a test, deployment, migration, or production change unless a tool confirms it.
5. Do not modify the checkpoint branch, merge PRs, deploy, configure Cloudflare, or touch real user data without explicit user authorization.


## 2026-11-12 — E2EE v2 backend integration (separate branch)

Branch: `e2ee-v2-integration-2026-11-12`, based on Google Drive test branch head `9190d331a41ff245fcb8b8b785f85d05ef92f7ab`.

Implemented:
- Added `src/e2ee/worker.js` with authenticated E2EE endpoints for device registration, signed prekey upload/claim, per-device ciphertext send/pull/ack, and device revocation.
- Wired those routes into `src/index.js` using V.ZON's existing session authentication, including the authenticated device ID.
- Restricted E2EE directory and message access to users who share a direct conversation; self-device synchronization is permitted.
- Added `migrations/0009_e2ee_v2.sql` creating isolated `e2ee_*` tables and indexes. No existing V.ZON tables were altered.
- Fixed the prekey claim rate-limit race in the new Worker handler: reservation and hourly count check are performed in one conditional SQLite INSERT ... RETURNING statement. This replaces the prior read-then-write race in the supplied ZIP.

Commits:
- `b9e9d83cdb35e1631c15846b2f24ec04bd07e53a` — add E2EE Worker endpoints
- `45e96719cbe5ffe760b062b2f831e03ae3dd01a9` — add migration 0009
- `0a28a3f7fc42c287a89e1635732f4829ec3bace1` — wire Worker endpoints into V.ZON authentication and direct-conversation authorization

Validation and limits:
- Migration SQL executed successfully in an in-memory SQLite database; all five E2EE tables and both indexes were present. This is not a Cloudflare D1 migration test.
- The concurrent rate-limit test could not be run because the user-visible Python analysis tool was temporarily unavailable.
- No CI run was created by the push; GitHub Actions API showed zero runs for this branch at the time checked.
- Frontend engine integration is NOT complete yet. The legacy `/api/messages/send` Base64 path remains active and must not be represented as E2EE.
- No Cloudflare migration, secret change, deployment, merge, or production data operation was performed.


## E2EE v2 integration attempt — 2026-11-12 (incomplete; not deployable)

- Working branch: `e2ee-v2-integration-2026-11-12`.
- Added an E2EE Worker endpoint module at `src/e2ee/worker.js`, migration `migrations/0009_e2ee_v2.sql`, and a router hook in `src/index.js`.
- The hook uses the existing authenticated V.ZON session's `userId` and `deviceId`; the existing session query was inspected and does return both values.
- The hook restricts peer directory/key access and message delivery to users who share a direct conversation; self-device sync is allowed.
- The new migration creates isolated `e2ee_*` tables only. It was executed successfully in an in-memory SQLite database during this turn.
- The supplied Claude package's eight E2EE JavaScript modules passed `node --check` locally. This is syntax validation only; it does not establish integration or cryptographic correctness.
- **Not integrated:** the supplied E2EE client modules and WASM assets have not yet been copied into `public/e2ee/`; the real frontend still uses the old `vzon-plain-v1:` Base64 path. Text, media, replies, reactions, edits, deletes, inbox polling, and device trust UI are therefore NOT E2EE in the app.
- The server implementation currently in this branch is an initial compatible endpoint implementation, not a validated integration of Claude's exact `worker/e2ee.js`. It must be reconciled against the supplied module before use.
- **No deployment, remote migration, production change, merge, or live D1 test occurred.**
- This branch is an integration work-in-progress and must not be deployed. Do not describe V.ZON as E2EE until client integration, legacy plaintext-path removal, and two-device tests pass.


### 2026-11-12 — E2EE device enrollment race fix

- `3222dc1`: changed the E2EE per-account device cap from a separate `COUNT`-then-`INSERT` sequence to a conditional `INSERT OR IGNORE ... SELECT ... WHERE COUNT(*) < limit`. This makes the cap decision part of the SQLite write statement, preventing concurrent new-device enrollments from both passing a stale count and exceeding the configured limit.
- Validation: fetched the committed Worker source and parsed it successfully with the JavaScript runtime after removing module export syntax for the parser check. This is a syntax check only; it is not a Cloudflare Worker/D1 integration test.
- Still not complete: E2EE client modules/WASM are not installed in `public/e2ee/`; `public/index.html` still sends legacy `vzon-plain-v1:` content. Do not deploy or describe V.ZON as E2EE until frontend integration and end-to-end tests pass.
