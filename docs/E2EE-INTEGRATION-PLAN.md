# V.ZON E2EE Integration Plan

## Current state

The existing username/device login is authentication, not end-to-end encryption. Its ECDSA P-256 keys remain dedicated to signing login challenges. They must not be reused as encryption or key-agreement keys.

The authenticated conversation/message API is on `feature/secure-messaging`. It stores opaque message payloads in the existing `messages.encrypted_content` column, but it does not encrypt content itself. Do not connect the current plaintext composer to that API and call it E2EE.

## Candidate protocol SDK

Candidate: `@open-e2ee/signal-protocol-sdk` (OpenE2EE), a browser-capable TypeScript implementation of a versioned profile based on Signal Protocol designs.

Important limitations:
- It is not Signal Messenger/libsignal wire-compatible.
- Its maintainers state that it has not been audited by an independent security firm.
- Browser storage keys and protocol state remain within the browser origin; same-origin JavaScript, XSS, malicious dependencies, or compromised application code can access plaintext or invoke the client.
- The existing V.ZON static HTML app has no npm package manifest or bundling pipeline. Adding this SDK needs an intentional browser build step; loading it from an unpinned third-party CDN is not an acceptable production solution.

## Relay decision

The SDK's self-hosted relay contract is much larger than a message POST endpoint. It includes authenticated device registration, identity-key publication/rotation, prekey upload and atomic one-time-prekey consumption, durable envelope delivery/acknowledgement, device cleanup, and group/device operations. A read-then-delete prekey implementation is unsafe under concurrent fetches.

The hosted Sandbox is useful only for a prototype: published limits include 10,000 delivery units, 2,500 attachment uploads, 100 MB monthly storage, 24-hour default ciphertext retention (up to seven days), and suspension after 30 inactive days. It is not an unlimited or permanent free production backend. Do not add it without explicitly accepting those constraints.

## Safe integration sequence

1. Build an isolated browser proof of concept with the candidate SDK and two fresh test identities. Do not import or overwrite the existing login private keys.
2. Verify actual encrypt/decrypt between two separate browser profiles/devices, offline mailbox delivery, replay/reordering behavior, identity-change handling, and persistence across reloads.
3. Decide whether the relay is self-hosted or the limited hosted Sandbox. For self-hosting, implement the complete documented contract and atomic prekey consumption before connecting production accounts.
4. Add the SDK bundle to the V.ZON frontend through a reproducible, pinned build. Keep the current deployed static app unchanged until the new build passes.
5. Migrate the chat UI only after the two-device test succeeds. Store protocol state in a separate SDK-owned IndexedDB database; preserve `vzon-account-keys`, `vzon_mobile_v3`, account IDs, sessions, and current login behavior.
6. Add encrypted media object storage and calls only after text messaging passes.

## Non-goals

- No custom cryptographic protocol.
- No reuse of ECDSA login keys for encryption.
- No claim of E2EE before client-side encryption and authenticated key verification are implemented.
- No merge, deployment, D1 migration, or destructive local-storage operation as part of this planning step.


## Isolated protocol smoke test added

The `e2ee-poc/` folder now contains a separate, non-production smoke test pinned to `@open-e2ee/signal-protocol-sdk@14.3.0`. It creates two temporary in-memory identities, sends one message through the provider's Sandbox relay, and checks recipient-side decryption. It does not touch V.ZON login keys, existing IndexedDB stores, Worker routes, or D1.

This test is only a protocol integration spike. The provider Sandbox is limited (five test accounts, 10,000 delivery units, 2,500 attachment uploads, 100 MB monthly storage, short retention, and inactivity suspension). It is not V.ZON's production relay and does not meet an unlimited/permanent-free production requirement. The SDK has no independent security audit, so it is not approved as a production security dependency. A successful smoke test would prove only that the SDK and Sandbox can exchange one encrypted message.

The test script is intentionally not connected to the existing chat UI. The current branch still requires a production client-platform decision, an independently reviewed cryptographic implementation, durable device-local key storage, V.ZON identity binding and key verification, a suitable self-hosted relay, and full multi-device/recovery testing.


## Repository verification (2026-11-13)

The following statements in earlier prototype notes are **not true of the current `feature/e2ee-integration` branch** and must not be used as implementation assumptions:

- `src/index.js` does not currently implement any `/api/e2ee/*` routes.
- The branch does not contain `migrations/0009_e2ee_v2.sql`.
- The current V.ZON Worker uses `getAuthenticatedSession(request, env)`, which resolves a bearer session to both `userId` and `deviceId`. The E2EE relay must call that existing function rather than inventing a second session format.
- The V.ZON schema currently has `users`, `devices`, `sessions`, `conversations`, `conversation_members`, `messages`, and `media_attachments`; the standalone prototype's migration is not a drop-in migration for this schema.
- The current chat message path persists through V.ZON's existing `messages` table and receipt endpoints. E2EE envelopes must remain a separate transport until the client integration is complete; do not route E2EE ciphertext through legacy plaintext composer/history assumptions.

The standalone prototype README explicitly says it was tested in Chromium and Node, but **not** on physical devices over HTTPS, Safari/iPad, or the actual `curio-tf/Vzon` repository. It also states that no independent security audit has been completed. Therefore those tests must not be represented as V.ZON integration or cross-device compatibility evidence.

## Required V.ZON adaptation before implementation

1. Add the relay as an isolated module and invoke it early in the existing Worker router, after OPTIONS handling and before the static asset fallback. Inject `getAuthenticatedSession` as the relay auth callback and return only `{ userId: session.userId, deviceId: session.deviceId }`.
2. Implement `canMessage` using a parameterized query against `conversation_members`. A sender may address another user only when both users share an existing conversation. Device discovery for another user must use the same authorization rule.
3. Review and strengthen the prototype relay before importing it: validate all request shapes and decoded base64 lengths; bound total request bytes while streaming rather than calling unbounded `request.text()`; make queue-cap checks safe under concurrent sends; ensure idempotency constraints match the desired retry semantics; and define retention/cleanup for stale envelopes and claims.
4. Design a new sequential V.ZON migration after inspecting the exact deployed branch migration history. Keep E2EE device identities separate from V.ZON login signing keys. Do not apply the prototype's standalone `0002_e2ee.sql` blindly.
5. Integrate the browser engine and pinned WASM JS glue into the existing frontend without replacing the current app. Reconcile the engine's expected account/device identifiers and auth header with V.ZON's current local session/device state.
6. Keep legacy and E2EE conversations explicitly distinguished. When an E2EE conversation is enabled, sending, retry, inbox processing, attachment handling, and history rendering must fail closed and must never fall back to legacy message or media routes.
7. Add automated tests for authorization boundaries, simultaneous one-time-prekey claims, replay/duplicate send behavior, stale/revoked devices, queue limits, browser storage persistence, and end-to-end exchange between two independent browser profiles. Physical iPad Safari ↔ Android Chrome testing remains a release gate.

No production deployment, live D1 migration, or change to `main` is authorized by this plan.


## Relay code review findings (pre-integration)

A static review of the prototype's `server/e2ee-worker.js` found issues that must be resolved before it is connected to V.ZON:

- **Unbounded body read:** `readJson()` calls `request.text()` and only checks the size after the entire body is buffered. Replace it with a streaming byte-limited reader; enforce both per-request and per-envelope decoded-byte limits.
- **Queue-cap race:** send checks each recipient queue count before a later batch insert. Concurrent requests can both pass and exceed the configured cap. Enforce the cap atomically or use a bounded transactional design.
- **Authorization must be mandatory:** the module defaults `canMessage` to allow all users. V.ZON must always inject a real shared-conversation membership policy; fail closed if it is absent or errors.
- **CORS policy:** the prototype response helper does not inherit V.ZON's CORS policy and the Worker router currently allows wildcard origin. Keep E2EE same-origin unless there is a documented cross-origin requirement; never weaken authentication to accommodate CORS.
- **Operational limits:** define retention and cleanup for ciphertext envelopes and claim rows, and add abuse/rate limits for device publication, key uploads, and fallback-key claims. Document metadata exposure and queue quotas.
- **Error behavior:** preserve the prototype's non-disclosure of internal errors, but add structured server-side logging with request correlation IDs and no keys/ciphertext/plaintext in logs.

These are implementation blockers, not cosmetic follow-ups. The prototype's existing Chromium test results do not cover these concurrency and authorization properties. No relay code has been added to the live V.ZON Worker as part of this review.

## Additional relay authorization findings (2026-11-13)

A deeper read of the prototype send path found an authorization gap beyond the generic shared-conversation check:

- **Send requests are not scoped to a conversation.** The prototype's `canMessage(senderUserId, recipientUserId)` check only establishes that two accounts share *some* conversation. The envelope has no `conversationId`, so it cannot prove that this particular send belongs to the conversation the sender intended. A client could potentially use a different shared conversation as authorization to address a peer outside the intended thread.
- **Required correction:** every send request and stored envelope must carry the exact `conversationId`. Before accepting any envelope, the Worker must verify that both sender and recipient are active members of that same conversation, using parameterized D1 queries. The client must bind the conversation ID from the currently open V.ZON thread; the server must not trust a client-supplied ID without checking both memberships. Group conversations must validate all recipient accounts against that same conversation.
- **Idempotency key should include the sender account.** The prototype unique constraint uses `(from_device, client_msg_id, to_user, to_device)`. Device IDs are currently UUIDs in V.ZON, but the schema does not declare them globally unique across all users. Use `(from_user, from_device, client_msg_id, to_user, to_device)` or an equivalent globally unique sender-device key.
- **Acknowledgement and pending delivery must remain device-scoped.** The current recipient-side `to_user + to_device` predicate is the right boundary; preserve it in every future inbox deletion or retry operation.

This is a security blocker: do not import the prototype relay unchanged. The migration and client transport must be designed around exact conversation-scoped authorization, not a user-pair-only policy.

## Existing V.ZON conversation-mode boundary

The current Worker confirms that legacy chat creates/resolves a direct conversation inside `POST /api/messages/send`, then persists the payload in `messages.encrypted_content`. The field name does not prove client-side E2EE. The current media routes also store and serve uploaded bytes through the existing `media_attachments` table.

Before enabling E2EE for any existing conversation, implementation must add an explicit, server-enforced conversation mode/state. A safe design needs a dedicated conversation security record (or an equivalent constrained schema) that records the protocol version and a one-way activation state after every required participant has completed the key-verification/consent flow. Existing conversations remain legacy by default; they must not silently become E2EE because a client has new code.

The Worker must enforce both directions of the boundary:

- Legacy `/api/messages/send`, legacy message-history routes, and legacy media upload/download must reject operations for an E2EE-active conversation.
- E2EE key discovery and envelope send must reject conversations that are not E2EE-active, and each send must include and validate the exact conversation ID.
- There must be no automatic retry, fallback, or downgrade from an E2EE endpoint to a legacy message or media endpoint.
- E2EE attachments must be encrypted on the client before upload; the server may store opaque ciphertext and non-sensitive transport metadata only.
- Conversation activation must be transactional and auditable without logging key material. A participant/device change or identity-key change must trigger a clear re-verification policy rather than silently trusting the new key.

Do not add a simple `e2ee_enabled` client-side flag as the security boundary. The Worker must consult the authoritative server-side state on every relevant send/history/media operation. This is required to prevent a modified or stale client from sending plaintext into an E2EE conversation.

## Protocol implementation conflict — decision required before code integration

There are currently two different E2EE tracks in this branch/workspace, and they are **not interchangeable**:

1. The isolated `e2ee-poc/` branch folder tests `@open-e2ee/signal-protocol-sdk@14.3.0` against the provider's hosted Sandbox relay.
2. The supplied `vzon-prototype.zip` contains a browser engine built around the pinned `vodozemac 0.11.2` Olm WASM package, plus its own custom V.ZON relay contract, IndexedDB storage, attachment encryption, safety-number UI, and tests.

Their identity keys, prekey formats, ciphertext/session formats, relay APIs, and client storage are different. The OpenE2EE smoke test cannot validate the vodozemac engine or its relay, and the vodozemac relay cannot serve the OpenE2EE SDK. Do not combine their code or migrate data between them.

**Recommended direction for the next engineering pass:** treat the supplied vodozemac prototype as the primary integration candidate because it already contains the full browser-side engine and a V.ZON-shaped relay, while keeping `e2ee-poc/` isolated as a separate experiment. This is not a security approval: the vodozemac integration still needs the relay blockers above fixed, its own tests rerun, code review, and physical iPad Safari ↔ Android Chrome testing. Do not ship either stack until the protocol choice and threat model are reviewed.

No migration should be authored by copying the prototype SQL until the selected protocol's exact wire contract and the V.ZON conversation-mode boundary are finalized.

## Additive database foundation committed

An initial V.ZON-specific schema foundation now exists at `migrations/0005_e2ee_foundation.sql` (commit `c942d50`). It is additive and deliberately does not convert any current conversation or alter existing message rows.

It defines:
- A server-side per-conversation protocol/state record; absence means legacy.
- E2EE identities bound to existing authenticated V.ZON device records.
- Signed one-time and fallback prekeys.
- Per-device ciphertext envelopes carrying the exact conversation ID.
- Device-scoped inbox indexes and claim-rate tracking.
- Database triggers that reject envelope insertion unless the exact conversation is active, both accounts are members, and both endpoint devices are not revoked.
- A SQLite-enforced per-device queue cap to close the check-then-insert race.
- A ciphertext body length constraint and sender-scoped idempotency key.

**Not yet implemented:** activation/consent endpoints, relay routes, body-stream limits, atomic prekey claim endpoint, device publication and signature verification, E2EE client engine integration, legacy-route guards, and end-to-end tests. The migration has been committed to the feature branch only; it has not been applied to any database. It must be reviewed and validated against a disposable copy of the exact V.ZON schema before staging use.

### Foundation schema smoke test

The new table definitions, foreign-key targets, indexes, and trigger logic were exercised against SQLite with foreign-key enforcement enabled. Table/trigger creation passed; a valid envelope for an active conversation was accepted; an envelope targeting a different/nonexistent conversation was rejected by the database trigger. This is a focused schema/guard smoke test, not a full replay of the repository migration chain or a Worker integration test.
