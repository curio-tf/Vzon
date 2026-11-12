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

Returns every published device (up to 20) for the target account, excluding the requesting device. Add `identityOnly=1` to read identity keys without consuming a one-time key. Otherwise it atomically claims at most one unused one-time key per device using a single SQLite UPDATE ... RETURNING statement. A device may have `oneTimeKey: null` when its pool is empty; the client must not establish a new session without a valid signed one-time key.

The server can see account/device identifiers, public keys, key-claim timing, and traffic metadata. It must never receive plaintext or private Olm state.

## Client prototype status

- The Rust crypto core uses vodozemac Olm v1. Private account/session state stays in the WASM object; its export is encrypted locally with WebCrypto AES-GCM before IndexedDB persistence.
- The browser adapter publishes keys, pins peer identity keys, requires explicit fingerprint trust, establishes sessions, encrypts/decrypts text payloads, and provides AES-GCM attachment encryption helpers.
- CI runs native Rust tests, builds the browser WASM package, runs the generated WASM under Node, and runs a two-isolated-Chromium-context integration test against a mock relay/API. These are prototype tests, not an independent security audit.

## Remaining before V.ZON uses E2EE

- The existing chat UI still sends Base64-encoded plaintext. The E2EE adapter is not yet wired into the composer, inbox/history decryption, or message receipts. Do not describe current V.ZON chats as E2EE.
- The encrypted attachment helpers are not wired into current upload/render paths.
- No multi-device message fan-out or group encryption yet.
- No key-transparency service or out-of-band identity verification workflow; current adapter requires fingerprint trust but the app UI for comparing fingerprints is not implemented.
- No explicit identity-change approval/recovery UI.
- Browser storage behavior and persistence need real iPad Safari and Android Chrome testing.
- The browser app is server-delivered JavaScript. E2EE does not protect plaintext from malicious or compromised app code served by the origin.
- No live Worker/D1 migration has been run. Do not deploy this branch.
