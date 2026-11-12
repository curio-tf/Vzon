# V.ZON E2EE — Phase 1 Architecture Decisions

**Status:** Accepted as the implementation target for one-to-one E2EE prototyping. This is not a production security certification or an independent cryptographic audit.

## 1. Protocol and scope

- Use the pinned `vodozemac 0.11.2` Olm implementation through the checked-in Rust/WASM wrapper. Do not write custom cryptographic primitives or invent a wire protocol.
- Phase 1/first encrypted release is one-to-one messaging only. Each browser/device has its own Olm identity and sessions. Group messaging, calls, push payloads, and cross-device history restoration are out of scope until separately designed and reviewed.
- V.ZON login ECDSA keys remain authentication-only. They are not reused as Olm identity or encryption keys.
- Each message is encrypted on the sending device for every approved recipient device and the sender's other explicitly approved devices. The relay stores opaque Olm envelopes.
- Attachments are encrypted client-side with a fresh random AES-256-GCM key and nonce per object. The descriptor (key, nonce, name, MIME type, size, kind) is carried only inside the encrypted Olm message. The blob store receives ciphertext only.

## 2. Identity, trust, verification, and revocation

- A device identity is persistent and immutable for that device ID. Replacing its identity keys in place is a hard error.
- First-seen peer devices are blocked until explicit user approval. A changed key is a separate, higher-risk approval requiring an out-of-band identity comparison; the old session is discarded and the safety-number verification is invalidated.
- A device identity signature and signed prekeys must verify before use. Trust must be checked against the device's current server-published identity for **every inbound envelope**, including messages on an already-established session; an old ratchet session must never bypass current trust/revocation checks.
- Safety numbers/QR verification is unavailable while either account has unapproved, malformed, or changed devices. Any device-set or identity change invalidates the verified state.
- Revocation disables the device at the relay and removes its queued envelopes/prekeys. Revocation cannot retract plaintext or keys already obtained by that device.

## 3. Key lifecycle and recovery policy (v1)

- Device identity, Olm account/session state, trust pins, and queued outbox state are stored in a dedicated IndexedDB database, separate from V.ZON login storage.
- The Olm pickle is encrypted with a random 256-bit local pickle key. The pickle key and sealed local records are wrapped with AES-256-GCM using a non-extractable WebCrypto `CryptoKey` held in IndexedDB.
- This protects against a raw database-file copy that does not include a usable CryptoKey. It does **not** protect against same-origin malicious JavaScript/XSS, compromised app updates, browser/OS compromise, or an attacker able to use the live origin to invoke the key.
- There is no password-derived recovery key, server escrow, cloud key backup, or account-password recovery of E2EE state in v1. Loss/eviction/clearing of the device's IndexedDB means that device's identity and old sessions are irrecoverable. Existing messages are not restored to a replacement device.
- A replacement device creates a new identity and must be explicitly approved by contacts; users should revoke the lost device when possible. Account login recovery restores account access only, never E2EE keys.
- No raw IndexedDB export or unencrypted key backup is supported. Any future recovery/export feature requires a separately reviewed, user-held recovery secret and a migration/rollback design; server-side plaintext or server-held recovery keys are prohibited.
- One-time prekeys are consumed once by the relay; signed fallback prekeys are rotated as the OTK pool is replenished. Session ratchets advance with ciphertext/outbox persistence committed atomically. Unsent outbox entries expire after seven days and their locally sealed plaintext is dropped.
- Logout alone must not silently destroy the identity. “Log out and forget this device” / explicit wipe is destructive and must clearly warn that the identity and local encrypted state cannot be recovered.

## 4. No-plaintext-fallback invariant

For any conversation/device pair marked or presented as E2EE:

1. The composer may send only after the local E2EE engine, WASM runtime, durable IndexedDB, device identity, peer-device trust, and required prekeys are available.
2. Any failure (unsupported browser, storage failure, WASM load/init failure, untrusted/changed device, stale device set, missing key, encryption failure, attachment encryption/upload failure) fails closed. It must not retry through legacy `/api/messages/send`, the legacy conversation message endpoint, plaintext prefixes, or an unencrypted attachment route.
3. E2EE and legacy plaintext messages must never be silently mixed in one conversation. There is no transparent downgrade. A conversation cannot be labelled “end-to-end encrypted” until the client has completed encryption and verification gates.
4. Existing historical messages remain legacy/server-readable; enabling E2EE does not retroactively encrypt them. The UI must disclose that boundary.
5. Until the app composer, history, inbox/polling, attachment upload/download, and all retry paths are integrated and tested against this invariant, the product must continue to say it is **not yet end-to-end encrypted**. The E2EE relay endpoints being present does not change this.

## 5. Server-visible metadata and threat model

The relay necessarily sees account/device routing identifiers, envelope sizes, timestamps, queue/ack activity, and traffic patterns. It can deny service, delay/drop ciphertext, and publish/withhold device records. Safety-number comparison out of band is required to detect a malicious directory substitution. E2EE does not protect unlocked endpoints, recipient screenshots/forwarding, compromised operating systems, malicious same-origin code, notification previews, or metadata. There is no claim of forward secrecy against endpoint compromise beyond the properties provided by the underlying Olm implementation and its current state handling.

## 6. Phase 1 acceptance boundary

Architecture decisions are now fixed for implementation. Acceptance does **not** mean that V.ZON is already E2EE. Before the first staging E2EE test, the branch must contain the browser engine and generated WASM artifacts, the existing `0009_e2ee_v2.sql` migration must be applied (do not add a duplicate migration), IndexedDB persistence/restart tests must pass in a real browser, the current-identity trust check must be present, and CI must run protocol and engine tests. Before production, add independent security review and real iPad Safari ↔ Android Chrome validation.

The current repository's existing `/api/e2ee/*` Worker routes are session/device authenticated and restrict peer routing to shared conversations. They are relay plumbing only: the normal chat composer/history/media paths are not yet wired to this engine. No production deployment or migration is authorized by this document.
