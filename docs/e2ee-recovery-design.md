# V.ZON E2EE Recovery and Backup Protocol

Status: design decision record; implementation is intentionally not enabled yet.

Scope: `feature/e2ee-integration` only. This document does not authorize production deployment, production D1 changes, or Google Drive OAuth setup.

## 1. Security goals and non-goals

A user who has the recovery secret and completes the explicit recovery flow must be able to restore the same E2EE identity and the local cryptographic state needed to continue existing conversations and decrypt retained history. The recovery secret and plaintext private keys must never reach V.ZON servers, logs, telemetry, or Google Drive.

A backup is a recovery artifact, not an account-login credential. Account authentication, E2EE trust, and Drive authorization remain separate capabilities.

No plaintext fallback is allowed. If a required cryptographic item cannot be exported or validated, backup creation and restore must fail closed with a clear error. The existing active/pending enrollment guard must not be relaxed for ordinary login or device registration.

Not promised: recovery of messages or media that were never included in a backup and are no longer available from a peer/server; restoration of a session after the peer has independently discarded its matching ratchet state; background execution while a browser app is fully closed.

## 2. Identity domains

V.ZON currently has distinct key domains:

- Account authentication: device-specific ECDSA private key stored in IndexedDB database `vzon-account-keys`. This authenticates a browser/device session to the Worker.
- E2EE identity: Olm account identity (Curve25519 and Ed25519 material) and its associated prekeys, sessions, and trust state in the E2EE store.
- Local storage protection: a non-exportable browser wrapping key protects the local pickle key and sealed records.

These are not interchangeable. Exporting the account ECDSA key as if it were the Olm identity would be incorrect. The non-exportable local wrapping key must never be copied into the archive.

Confirmed current E2EE IndexedDB stores are exactly `meta`, `account`, `sessions`, `outbox`, and `trust`. The `meta` store currently holds the sealed pickle key, sealed `history:<conversationId>` records, and plaintext `seen` / `sids` replay registries. Account and session values are Olm pickles under the pickle key. Outbox entries contain message content sealed with the local wrapping key plus already-generated ciphertext envelopes. This inventory must be updated whenever a new store or key is introduced.

## 3. Recovery archive envelope (proposed v1)

The archive is a binary-safe, versioned envelope with a small public header and authenticated encrypted payload.

Public header:
- fixed format identifier and integer format version;
- KDF identifier and explicit parameters;
- AEAD identifier;
- random salt and unique 96-bit nonce;
- ciphertext length and a non-secret format capability list.

Encrypted payload:
- account/user binding identifier and source E2EE device identifier for display/audit only;
- export timestamp and engine/schema version;
- portable Olm account pickle and all live Olm session pickles;
- the pickle key needed to open those pickles, encrypted only inside this archive;
- conversation history, pending outbox, trust decisions/pins, replay-protection state, session indexes, prekey state, and required engine metadata;
- attachment descriptors and references, plus any ciphertext blobs not guaranteed to remain retrievable;
- integrity manifest with record counts and hashes of included ciphertext/blob objects.

The archive must not contain the old browser's non-exportable wrapping CryptoKey, bearer tokens, server session tokens, plaintext account password, plaintext recovery phrase, or decrypted attachment cache. Because history is currently retained as the latest 500 records per conversation, v1 must report that limit and must not claim to contain older history.

Encryption:
1. Generate recovery entropy with `crypto.getRandomValues`; the UI phrase must encode the full entropy with a checksum (prefer a vetted BIP-39 implementation if already available and license/compatibility are verified; do not hand-roll a wordlist/checksum).
2. Convert the phrase to key material with a documented, versioned KDF. Initial candidate: WebCrypto PBKDF2-HMAC-SHA-256 with a fresh random salt and a calibrated work factor; benchmark on supported iOS/Android devices before locking the parameter. Do not use a fast hash as a KDF.
3. Use HKDF-SHA-256 for domain-separated archive-encryption and manifest-authentication keys if both are needed. Use AES-256-GCM with a fresh 96-bit nonce and authenticate the complete canonical header as additional authenticated data.
4. Reject unknown versions/algorithms, malformed parameters, oversized inputs, duplicate/nonconforming nonce use, authentication failures, and manifest mismatch before importing state.

The final KDF parameters and phrase encoding must be fixed in a versioned spec and covered by cross-browser test vectors before implementation. Never silently change parameters for existing archives.

## 4. Engine snapshot and restore contract

Add explicit engine-level APIs rather than reaching into IndexedDB from UI code:

- `exportRecoverySnapshot()`: quiesce writes; take a consistent snapshot; validate required stores and invariants; return a versioned portable object. It must not mutate or clear the live database.
- `validateRecoverySnapshot(snapshot)`: validate format, bounds, required keys, indexes, session references, and integrity metadata without writing to the live database.
- `importRecoverySnapshot(snapshot)`: import into a fresh, isolated namespace/database; create a new local non-exportable wrapping key; restore the archived pickle key and re-seal local records; verify account/session unpickle and history readability; only then atomically mark the restored namespace active.

The archive's pickle key is portable only because it is encrypted by the recovery archive. On restore it is unsealed from the archive in memory, then protected again by a newly generated local wrapping key. Do not persist the recovery-derived key or plaintext pickle key outside the minimum import lifetime.

Snapshot consistency:
- Pause or serialize send, receive, sync, attachment and key-rotation writes while snapshotting.
- Preserve message IDs and outbox idempotency identifiers to prevent duplicate sends.
- Preserve replay-protection and trust records; do not reset them as a shortcut.
- Preserve all session records and the exact peer/session mapping.
- Verify that no secret-bearing records are omitted when a new store/key is added in future schema versions; unknown critical records make export fail until supported.
- Use a staging namespace and atomic activation. Failed imports must leave the existing local state untouched and must be safely discardable.

The current history retention cap and whether every encrypted attachment blob remains available must be explicitly reflected in the manifest and UI; never label a partial archive as a complete backup.

## 5. Device recovery authorization protocol

Recovery on a new browser has two separate phases.

### Phase A — account authentication

The new browser creates a fresh device-specific ECDSA key pair and uses a dedicated recovery-authentication flow. Do not clone the old browser's authentication private key. The account recovery credential may authorize account access, but must not by itself silently approve E2EE trust or expose server-held plaintext (there should be none).

The account recovery/password backend is not yet proven complete. The current welcome gate only auto-authenticates a locally remembered account/device; it has no real existing-account sign-in form. Registration generates extractable ECDSA key pairs and stores private CryptoKeys in IndexedDB. Current auth challenges are issued only for an existing `devices` row and verified against that device's ECDSA public key; there is no confirmed existing-account flow that provisions a fresh authenticated device. Password-based login and recovery-based account authentication therefore require a separately designed backend credential lifecycle, device-key provisioning, rate limiting, and safe migration for existing accounts. The normal E2EE `/devices/publish` route binds the E2EE identity signature to the authenticated session's device ID and rejects new devices during pending/active E2EE. Therefore, a recovery-auth flow and a narrowly scoped recovery E2EE enrollment route must be designed together. Until both exist, the UI must not claim that username/password or phrase login works.

### Phase B — E2EE identity continuity

After the archive is decrypted locally and its Olm identity is validated, the restored client creates a fresh device binding. It proves possession of the restored Ed25519 signing identity by signing a server-issued, short-lived, single-use challenge that is bound to:
- authenticated account ID;
- new authenticated device ID;
- restored E2EE identity public-key fingerprint;
- recovery operation ID and expiry;
- explicit user consent and selected old-device disposition.

The server verifies the signature against the previously registered E2EE identity and atomically records the new device binding while revoking the source E2EE device, deleting its prekeys and queued envelopes. This is a narrowly scoped recovery route, not a general bypass of the active/pending enrollment guard. It must require a recently authenticated account session on the newly provisioned auth device plus the restored Olm identity's signature over the challenge. It must be rate-limited, replay-protected, auditable without recording secrets, and reject account/identity mismatches.

If the server does not have a prior trusted E2EE identity binding to verify, recovery cannot silently bootstrap trust. A separately designed recovery authorization proof is required. Do not accept a client assertion that the archive was decrypted as proof.

### Old-device policy

Initial recovery must be a device-transfer operation, not a clone operation: revoke the source E2EE device as part of the same server-side transaction that registers the restored device, and clearly warn the user before confirmation. Do not offer a keep-both option in v1. The snapshot contains ratchet state; allowing both copies to continue independently can fork session state and cause message loss/replay conflicts. The old account-authentication device may still exist, but its E2EE device binding must be revoked and its queued E2EE envelopes/prekeys invalidated. A future multi-device design must use independent per-device Olm accounts and an explicit key-sharing protocol rather than cloning a live ratchet.

## 6. Attachments and cloud storage

E2EE attachment blobs are ciphertext. The archive must include each blob or prove it remains retrievable using a stable authenticated reference. A descriptor without its ciphertext is not a complete media backup. The current relay exposes conversation-scoped upload/download endpoints and stores ciphertext in `e2ee_attachments`; downloads require an authenticated, currently registered E2EE device and an active conversation. The relay enforces a 1 MiB per-attachment cap and a per-conversation aggregate cap. There is no verified retention guarantee, so v1 must embed the ciphertext bytes in the encrypted archive and verify each blob hash.

The local media cache may contain decrypted plaintext and must never be copied directly. If media is included, export the original encrypted blob from the E2EE attachment pipeline or re-encrypt bytes under a backup-specific key before leaving the device.

Google Drive integration is a later phase:
- use the narrowest supported Drive scope and preferably the app data folder;
- upload only the completed encrypted archive;
- never upload the phrase, derived keys, private keys, or plaintext manifest;
- use temporary upload + verify + versioned commit so interruption cannot overwrite the last known-good backup;
- restore must verify envelope authentication and archive integrity before importing;
- Drive OAuth on a new device is a separate explicit authorization.

Daily scheduling is best-effort while the web app is active. Do not promise background backups after the browser/app is fully closed, especially on iOS, without a proven platform capability.

## 7. Required tests before user-facing recovery

### Cryptographic envelope
- known-answer KDF/HKDF/AES-GCM vectors;
- wrong phrase, altered header, altered ciphertext, truncated archive, invalid nonce, unknown version/algorithm;
- random salt/nonce uniqueness and phrase entropy/checksum;
- bounded KDF parameters to prevent malicious archive CPU exhaustion.

### Engine snapshot
- snapshot while messages are being sent/received (writes serialize correctly);
- complete account + session + outbox + history + trust + replay + prekey round trip;
- export does not mutate source DB;
- import into a genuinely fresh IndexedDB instance creates a new local wrapping key;
- imported account and sessions unpickle; prekeys and replay protections remain valid;
- failed import never replaces existing local state;
- unsupported schema/critical record fails closed.

### End-to-end recovery
- create two test devices and establish E2EE;
- exchange messages and encrypted attachments in both directions;
- export on device A; restore into a clean browser profile C;
- prove C decrypts archived history and attachments and can continue a conversation without duplicate outbox sends;
- prove a forged account/device/identity binding, replayed challenge, expired challenge, and unapproved normal login are rejected;
- test old-device keep/revoke behavior and simultaneous-use conflicts.

### Operational checks
- run repository syntax and E2EE tests;
- Cloudflare staging validation only after local tests pass;
- no production migration/deploy until separately authorized.

## 8. Implementation order

1. Map and freeze the E2EE IndexedDB schema and all state mutation paths.
2. Implement and test the archive envelope independently of the engine.
3. Implement engine snapshot/restore APIs with fresh-DB tests.
4. Prove encrypted attachment completeness and history-retention limits.
5. Specify and implement the server recovery challenge/authorization route.
6. Add the user-facing recovery phrase UX only after the above passes.
7. Add Drive encrypted archive storage only after fresh-device recovery is proven.

## 9. Open blockers to resolve before coding recovery

- Exact current IndexedDB store schema and all record key conventions must be documented from the full store implementation.
- Confirm whether the Olm library exposes safe pickle/unpickle APIs for account and session records and how prekeys are persisted.
- Confirm whether existing registered Ed25519 identity signatures can authorize a new device binding, and whether the server stores the necessary public key/fingerprint.
- Decide and test whether the same Olm identity can safely exist on two devices; do not assume it can.
- Attachment ciphertexts are stored by conversation-scoped E2EE attachment endpoints and can be downloaded by ID only while the conversation is active and the authenticated device remains registered. No retention guarantee is established; archive v1 must include ciphertext bytes and verify their hashes.
- Verify current account registration/login lifecycle before adding any recovery-auth endpoint.

No recovery endpoint, migration, frontend recovery UI, or Drive integration should be implemented until these blockers have concrete answers and automated tests.
