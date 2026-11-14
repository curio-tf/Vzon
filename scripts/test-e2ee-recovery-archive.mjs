import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
globalThis.crypto = webcrypto;

import { encryptRecoveryArchive, decryptRecoveryArchive } from "../public/e2ee/recovery-archive.js";

const key = crypto.getRandomValues(new Uint8Array(32));
const snapshot = {
  schemaVersion: 1,
  stores: {
    meta: [{ key: "pickleKey", value: "sealed-pickle-key" }, { key: "seen", value: ["env-1"] }],
    account: [{ key: "self", value: "olm-account-pickle" }],
    sessions: [{ key: "peer:device", value: [{ pickle: "olm-session-pickle" }] }],
    outbox: [],
    trust: [{ key: "peer", value: { devices: {} } }]
  },
  attachments: { items: [{ id: "blob-1", ciphertext: new Uint8Array([0, 1, 2, 253, 254, 255]) }] }
};

const archive = await encryptRecoveryArchive(snapshot, key);
assert.equal(archive.format, "vzon-e2ee-recovery");
assert.equal(archive.version, 1);
assert.notEqual(archive.ciphertext, JSON.stringify(snapshot));
const restored = await decryptRecoveryArchive(archive, key);
assert.deepEqual(restored, snapshot);

const wrongKey = crypto.getRandomValues(new Uint8Array(32));
await assert.rejects(() => decryptRecoveryArchive(archive, wrongKey), { code: "RECOVERY_AUTH_FAILED" });

const changedCiphertext = { ...archive, ciphertext: archive.ciphertext.slice(0, -2) + "AA" };
await assert.rejects(() => decryptRecoveryArchive(changedCiphertext, key));

const changedHeader = { ...archive, version: 2 };
await assert.rejects(() => decryptRecoveryArchive(changedHeader, key), { code: "BAD_RECOVERY_ARCHIVE" });

const incomplete = structuredClone(snapshot);
delete incomplete.stores.trust;
await assert.rejects(() => encryptRecoveryArchive(incomplete, key), { code: "BAD_RECOVERY_SNAPSHOT" });

await assert.rejects(() => encryptRecoveryArchive(snapshot, new Uint8Array(16)), { code: "BAD_RECOVERY_KEY" });
console.log("E2EE recovery archive tests passed");