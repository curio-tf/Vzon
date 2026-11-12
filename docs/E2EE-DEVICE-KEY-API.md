# V.ZON E2EE device-key API (prototype)

This API is isolated to the E2EE prototype branch. It is not deployed.

## Authentication

All routes require the existing V.ZON bearer session. The existing ECDSA P-256 login keys remain authentication-only and are not reused for Olm.

## Publish a device bundle

`POST /api/e2ee/keys/publish`

Request:

```json
{
  "protocol": "vzon-olm-v1",
  "ed25519IdentityKey": "base64",
  "curve25519IdentityKey": "base64",
  "oneTimeKeys": [
    { "id": "key-id", "key": "base64", "signature": "base64" }
  ]
}
```

- Publishes only public material.
- The client signs each one-time key with its Ed25519 identity key.
- A device identity key is immutable through this endpoint. A changed identity returns HTTP 409; key rotation requires a separate explicit user-confirmed flow.
- The server stores no private key and cannot verify Olm signatures itself; every recipient must verify the signature before using a prekey.
- Maximum 100 one-time keys per request.

## Check prekey inventory

`GET /api/e2ee/keys/status`

Returns the authenticated device's count of unused one-time prekeys. The client adapter replenishes when the count drops below 10, up to the server-side maximum of 100.

## Retrieve and claim recipient device bundles

`GET /api/e2ee/bundle?userId=<V.ZON-user-UUID>`

Returns every published device (up to 20) for the target account, excluding the requesting device. Add `identityOnly=1` to read public identity keys without consuming a one-time key. A full one-time-key claim for another account requires an existing two-member direct conversation; the client creates that conversation before establishing the first session. The claim atomically consumes at most one unused one-time key per device using a single SQLite UPDATE ... RETURNING statement. A device may have `oneTimeKey: null` when its pool is empty; the client must not establish a new session without a valid signed one-time key.

The server can see account/device identifiers, public keys, key-claim timing, and traffic metadata. It must never receive plaintext or private Olm state.

## Client integration status

- The Rust crypto core uses vodozemac Olm v1. Private account/session state stays in the WASM object; exported state is encrypted locally with WebCrypto AES-GCM before IndexedDB persistence.
- The browser adapter publishes keys, pins peer identity keys, requires fingerprint confirmation, establishes per-device sessions, fans messages out to the recipient's and sender's other registered devices, stores a locally encrypted sender copy, and retains exact ciphertext in an encrypted outbox until the server confirms the message.
- Direct one-to-one text, stickers, reactions, and attachments are wired through E2EE in the prototype chat client. Attachments use random AES-256-GCM file keys; the file key, IV, original filename, MIME type and size are carried inside an Olm-encrypted message. The server receives only encrypted file bytes and opaque upload metadata.
- The chat client's legacy Base64 encoder has been removed. Legacy messages already stored in the database can still be decoded for history, but those old messages were not E2EE when originally sent.
- The app exposes the local device fingerprint in Settings and blocks first-time sends until the user confirms the peer device fingerprint. Changed identity keys are blocked, and a previously pinned device identity cannot silently move to a different V.ZON account.
- Incoming ciphertext is checked against the authenticated sender account ID from the Worker message row; the browser rejects a valid device key presented under a different sender account.
- Before advancing any Olm ratchet, the sender checks that every recipient and linked device has an available signed one-time prekey.
- CI runs native Rust tests, builds the browser WASM package, tests the generated WASM under Node, and runs three isolated Chromium device contexts against a mock relay/API. It covers recipient and linked-device fan-out, fingerprint trust and change detection, tamper rejection, two-way Olm exchange, encrypted attachment upload/download, exact-ciphertext retry across reload, and account/device storage isolation. The verified WASM runtime files and Rust dependency lockfile are committed to this branch so the Worker static-assets directory contains the browser module.

## Remaining before production use

- CI now runs the real Worker code against a local Wrangler/D1 database, including authenticated key publication, concurrent atomic prekey claims, opaque message persistence, and browser Olm text/media round-trips. The remote staging Cloudflare Worker/D1 has not been migrated or deployed.
- Group conversations are not yet supported by the E2EE adapter. The prototype's E2EE send path is for direct one-to-one chats.
- Voice/video calls are not real calls in this prototype and have no E2EE media/signaling implementation.
- No key-transparency service or independent key verification channel; first-use trust is based on manual fingerprint comparison.
- No explicit key-rotation, account recovery, or secure cross-device transfer flow. Losing browser IndexedDB can make the E2EE identity unrecoverable; the server deliberately refuses silent identity replacement.
- Browser storage and lifecycle behavior still need real iPad Safari and Android Chrome testing.
- The browser app is server-delivered JavaScript. E2EE does not protect plaintext from malicious or compromised app code served by the origin.
- No independent cryptographic/security audit has been performed. Do not market this prototype as audited or production-ready.
