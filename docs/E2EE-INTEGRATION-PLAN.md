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
