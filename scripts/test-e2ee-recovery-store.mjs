import assert from "node:assert/strict";
import { exportRecoveryStoreSnapshot, importRecoveryStoreSnapshot } from "../public/e2ee/recovery-store.js";
import { E2EEEngine } from "../public/e2ee/engine.js";

class MemoryStore {
  constructor() {
    this.data = new Map();
    this.wrapKey = null;
  }
  map(name) { if (!this.data.has(name)) this.data.set(name, new Map()); return this.data.get(name); }
  async keys(name) { return [...this.map(name).keys()]; }
  async get(name, key) { return this.map(name).get(key) ?? null; }
  async batch(ops) {
    for (const op of ops) {
      if (op.delete) this.map(op.store).delete(op.key);
      else this.map(op.store).set(op.key, op.value);
    }
  }
  async initialize() {
    this.wrapKey = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
    await this.batch([{ store: "meta", key: "wrapKey", value: this.wrapKey }]);
  }
  async seal(value) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const bytes = new TextEncoder().encode(JSON.stringify(value));
    const ciphertext = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, this.wrapKey, bytes));
    const combined = new Uint8Array(iv.length + ciphertext.length);
    combined.set(iv);
    combined.set(ciphertext, iv.length);
    return Buffer.from(combined).toString("base64");
  }
  async unseal(value) {
    const combined = new Uint8Array(Buffer.from(value, "base64"));
    const plaintext = await crypto.subtle.decrypt({ name: "AES-GCM", iv: combined.slice(0, 12) }, this.wrapKey, combined.slice(12));
    return JSON.parse(new TextDecoder().decode(plaintext));
  }
}

const source = new MemoryStore();
await source.initialize();
await source.batch([
  { store: "meta", key: "pickleKey", value: await source.seal({ k: "a1".repeat(32) }) },
  { store: "meta", key: "history:conversation-1", value: await source.seal([{ id: "m1", content: { type: "text", text: "private history" } }]) },
  { store: "meta", key: "seen", value: ["env-1"] },
  { store: "meta", key: "sids", value: ["sid-1"] },
  { store: "account", key: "self", value: "olm-account-pickle" },
  { store: "sessions", key: "peer:device", value: [{ pickle: "olm-session-pickle", lastUsed: 10 }] },
  { store: "outbox", key: "msg-1", value: { clientMsgId: "msg-1", conversationId: "conversation-1", memberUserIds: ["user-1", "peer"], sealed: await source.seal({ type: "text", text: "queued secret" }), envelopes: [], createdAt: 1, attempts: 0, status: "pending", lastError: null } },
  { store: "trust", key: "peer", value: { devices: { device: { ed25519: "pub", curve25519: "curve" } }, verifiedNumber: null } }
]);

const snapshot = await exportRecoveryStoreSnapshot(source);
assert.equal(snapshot.schemaVersion, 1);
assert.equal(snapshot.stores.meta.some((record) => record.key === "wrapKey"), false);
assert.deepEqual(snapshot.stores.meta.find((record) => record.key === "history:conversation-1").value, [{ id: "m1", content: { type: "text", text: "private history" } }]);
assert.equal(snapshot.stores.outbox[0].value.recoveryContent.text, "queued secret");

const target = new MemoryStore();
await target.initialize();
const restoreResult = await importRecoveryStoreSnapshot(target, snapshot);
assert.deepEqual(restoreResult.attachments, { items: [] });
assert.notEqual(await target.get("meta", "pickleKey"), await source.get("meta", "pickleKey"));
assert.deepEqual(await target.unseal(await target.get("meta", "pickleKey")), { k: "a1".repeat(32) });
assert.deepEqual(await target.unseal(await target.get("meta", "history:conversation-1")), [{ id: "m1", content: { type: "text", text: "private history" } }]);
assert.deepEqual(await target.unseal((await target.get("outbox", "msg-1")).sealed), { type: "text", text: "queued secret" });
assert.equal((await target.get("account", "self")), "olm-account-pickle");
assert.deepEqual(await target.get("sessions", "peer:device"), [{ pickle: "olm-session-pickle", lastUsed: 10 }]);
assert.deepEqual(await target.get("trust", "peer"), { devices: { device: { ed25519: "pub", curve25519: "curve" } }, verifiedNumber: null });
await assert.rejects(() => importRecoveryStoreSnapshot(target, snapshot), { code: "RECOVERY_TARGET_NOT_EMPTY" });



// Snapshot waits for in-flight engine mutations instead of reading a mixed state.
const engine = new E2EEEngine({ wasm: {}, store: source, transport: {}, userId: "user-1", deviceId: "device-1", conversationId: "conversation-1" });
let releaseMutation;
const mutationGate = new Promise((resolve) => { releaseMutation = resolve; });
const mutation = engine._lock(() => mutationGate);
let snapshotFinished = false;
const consistentSnapshotPromise = engine.snapshotRecoveryState().then((value) => { snapshotFinished = true; return value; });
await Promise.resolve();
assert.equal(snapshotFinished, false);
releaseMutation();
await mutation;
const consistentSnapshot = await consistentSnapshotPromise;
assert.equal(consistentSnapshot.schemaVersion, 1);

const duplicateSnapshot = structuredClone(snapshot);
duplicateSnapshot.stores.sessions.push({ ...duplicateSnapshot.stores.sessions[0] });
const invalidTarget = new MemoryStore();
await invalidTarget.initialize();
await assert.rejects(() => importRecoveryStoreSnapshot(invalidTarget, duplicateSnapshot), { code: "BAD_RECOVERY_SNAPSHOT" });
assert.deepEqual(await invalidTarget.keys("account"), []);

const missingAttachment = structuredClone(snapshot);
missingAttachment.stores.meta.find((record) => record.key === "history:conversation-1").value[0].content = {
  type: "attachment", descriptor: { v: 1, key: "key", iv: "iv", size: 10 }, blob: { id: "blob-missing" }
};
const attachmentTarget = new MemoryStore();
await attachmentTarget.initialize();
await assert.rejects(() => importRecoveryStoreSnapshot(attachmentTarget, missingAttachment), { code: "BAD_RECOVERY_SNAPSHOT" });
assert.deepEqual(await attachmentTarget.keys("account"), []);

console.log("E2EE recovery store snapshot/restore tests passed");
