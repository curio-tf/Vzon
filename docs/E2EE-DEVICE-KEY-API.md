# V.ZON E2EE device-key API (prototype)

This API is isolated to the E2EE prototype branch. It is not deployed.

## Authentication

Both routes require the existing V.ZON bearer session. The existing ECDSA P-256 login keys remain authentication-only and are not reused for Olm.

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

## Retrieve and claim recipient device bundles

`GET /api/e2ee/bundle?userId=<V.ZON-user-UUID>`

Returns every published device (up to 20) for the target account, excluding the requesting device. It atomically claims at most one unused one-time key per device using a single SQLite UPDATE ... RETURNING statement. A device may have `oneTimeKey: null` when its pool is empty; the client must not establish a new session without a valid signed one-time key.

The server can see account/device identifiers, public keys, key-claim timing, and traffic metadata. It must never receive plaintext or private Olm state.

## Current limitations

- No key-transparency service or out-of-band identity verification yet.
- No explicit identity-change approval/recovery UI yet.
- No prekey replenishment scheduler yet.
- No client call sites yet; existing messages still use Base64 and are not E2EE.
- No media encryption, group encryption, multi-device fan-out, or browser persistence adapter yet.
- No live Worker/D1 migration has been run. Do not deploy this branch.
