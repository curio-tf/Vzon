# V.ZON implementation log

This file is the durable handoff record for work on the Google Drive test-integration branch. Update it whenever a code or configuration change is made. Do not treat this branch as deployed or production-ready.

## Current branch and safety boundary

- Repository: `curio-tf/Vzon`
- Working branch: `google-drive-test-integration-2026-11-12`
- Latest recorded code commit: `2b22a0465bf14cd18441b403366b7687c06588a5`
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
- Drive deletion still needs a proper pending/deleted state machine to handle ambiguous upstream timeouts safely.
- Need continue auditing attachment/message association, cleanup/orphan handling, and only then consider a controlled test environment. Do not change the existing staging Worker or production.
- E2EE remains the main product security requirement; Drive storage is only a separate test experiment and must not be described as private/E2EE.

## Handoff instructions for the next chat

1. Read this file first, then inspect the current branch head before editing.
2. Continue on `google-drive-test-integration-2026-11-12` unless the user explicitly changes scope.
3. After every code change, update this log with the commit SHA, exact behavior changed, and what was/wasn't verified.
4. Never claim a test, deployment, migration, or production change unless a tool confirms it.
5. Do not modify the checkpoint branch, merge PRs, deploy, configure Cloudflare, or touch real user data without explicit user authorization.
