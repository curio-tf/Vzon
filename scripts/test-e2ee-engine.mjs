import assert from "node:assert/strict";
import fs from "node:fs";
import * as wasm from "../public/e2ee/pkg/vzon_olm_wasm.js";
import { E2EEEngine } from "../public/e2ee/engine.js";
import { encryptAttachment } from "../public/e2ee/attachments.js";

await wasm.default({ module_or_path: fs.readFileSync(new URL("../public/e2ee/pkg/vzon_olm_wasm_bg.wasm", import.meta.url)) });
const enc = new TextEncoder(), dec = new TextDecoder();
const b64 = (bytes) => Buffer.from(bytes).toString("base64");
const unb64 = (value) => new Uint8Array(Buffer.from(value, "base64"));

class MemoryStore {
  constructor() { this.data = new Map(); this.wrapKey = null; }
  _map(store) { if (!this.data.has(store)) this.data.set(store, new Map()); return this.data.get(store); }
  async get(store, key) { return this._map(store).get(key) ?? null; }
  async keys(store) { return [...this._map(store).keys()]; }
  async putIfAbsent(store, key, value) { const map = this._map(store); if (map.has(key)) return false; map.set(key, value); return true; }
  async batch(ops) { for (const op of ops) { const map = this._map(op.store); if (op.delete) map.delete(op.key); else map.set(op.key, op.value); } }
  async pickleKeyHex() { return "ab".repeat(32); }
  async _key() { return this.wrapKey ||= await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]); }
  async seal(value) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const cipher = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, await this._key(), enc.encode(JSON.stringify(value))));
    const out = new Uint8Array(iv.length + cipher.length); out.set(iv); out.set(cipher, iv.length); return b64(out);
  }
  async unseal(value) {
    const bytes = unb64(value);
    return JSON.parse(dec.decode(await crypto.subtle.decrypt({ name: "AES-GCM", iv: bytes.slice(0, 12) }, await this._key(), bytes.slice(12))));
  }
}

class FakeServer {
  constructor() { this.devices = new Map(); this.queue = []; let id = 0; this.nextId = () => "env-" + (++id); }
  list(userId) {
    return [...(this.devices.get(userId)?.values() || [])].map(d => ({
      deviceId: d.deviceId, ed25519: d.ed25519, curve25519: d.curve25519, identitySig: d.identitySig
    }));
  }
  transport(userId, deviceId) {
    const server = this;
    return {
      async listDevices(conversationId, targetUserId) {
        if (conversationId !== "conversation-1") throw new Error("wrong conversation scope");
        return server.list(targetUserId);
      },
      async publishDevice(bundle) {
        let account = server.devices.get(userId);
        if (!account) server.devices.set(userId, account = new Map());
        const old = account.get(deviceId);
        if (old && (old.ed25519 !== bundle.ed25519 || old.curve25519 !== bundle.curve25519)) {
          throw Object.assign(new Error("identity mismatch"), { code: "IDENTITY_MISMATCH" });
        }
        account.set(deviceId, { userId, deviceId, ...bundle, otks: { ...bundle.otks }, fallback: { ...bundle.fallback } });
      },
      async uploadKeys(bundle) {
        const device = server.devices.get(userId)?.get(deviceId);
        Object.assign(device.otks, bundle.otks || {});
        Object.assign(device.fallback, bundle.fallback || {});
      },
      async claimKey(conversationId, targetUserId, targetDeviceId) {
        if (conversationId !== "conversation-1") throw new Error("wrong claim scope");
        const device = server.devices.get(targetUserId)?.get(targetDeviceId);
        if (!device) throw new Error("device missing");
        const oneTime = Object.entries(device.otks)[0];
        if (oneTime) {
          delete device.otks[oneTime[0]];
          return { ed25519: device.ed25519, curve25519: device.curve25519, kind: "one-time", key: { id: oneTime[0], key: oneTime[1].key, sig: oneTime[1].sig } };
        }
        const fallback = Object.entries(device.fallback)[0];
        if (!fallback) throw new Error("no prekey");
        return { ed25519: device.ed25519, curve25519: device.curve25519, kind: "fallback", key: { id: fallback[0], key: fallback[1].key, sig: fallback[1].sig } };
      },
      async send({ conversationId, clientMsgId, envelopes }) {
        for (const envelope of envelopes) server.queue.push({
          id: server.nextId(), conversationId, fromUserId: userId, fromDeviceId: deviceId, clientMsgId, ...envelope
        });
      },
      async fetchPending() {
        return { messages: server.queue.filter(m => m.toUserId === userId && m.toDeviceId === deviceId), otkCount: 100 };
      },
      async ack(ids) {
        const set = new Set(ids);
        server.queue = server.queue.filter(m => !set.has(m.id));
      },
      async revokeDevice() {}
    };
  }
}

const server = new FakeServer(), eventsA = [], eventsB = [], conversationId = "conversation-1", attachmentBlobs = new Map();
let attachmentSequence = 0;
const alice = await E2EEEngine.create({
  wasm, store: new MemoryStore(), transport: server.transport("alice", "alice-phone"),
  userId: "alice", deviceId: "alice-phone", conversationId, onEvent: e => eventsA.push(e)
});
const bob = await E2EEEngine.create({
  wasm, store: new MemoryStore(), transport: server.transport("bob", "bob-phone"),
  userId: "bob", deviceId: "bob-phone", conversationId, onEvent: e => eventsB.push(e)
});

try {
  let blocked = false;
  try { await alice.sendMessage(conversationId, ["alice", "bob"], { type: "text", text: "must wait for approval" }); }
  catch (error) { blocked = error.code === "NEW_DEVICE"; }
  if (!blocked) throw new Error("first-contact peer device was not blocked");

  await alice.acceptDevices("bob", ["bob-phone"], { conversationId });
  const sent = await alice.sendMessage(conversationId, ["alice", "bob"], { type: "text", text: "V.ZON encrypted round trip" });
  if (sent.status !== "sent") throw new Error("sender did not confirm envelope storage");

  const held = await bob.pull();
  if (held.acked !== 0 || !eventsB.some(e => e.type === "security" && e.code === "NEW_DEVICE")) {
    throw new Error("receiver did not hold unknown sender device for approval");
  }
  let verificationBlocked = false;
  try { await bob.safetyInfo(conversationId, "alice"); }
  catch (error) { verificationBlocked = error.code === "UNTRUSTED_DEVICES"; }
  if (!verificationBlocked) throw new Error("safety number was available while peer device was unapproved");

  await bob.acceptDevices("alice", ["alice-phone"], { conversationId });
  const received = await bob.pull();
  if (received.acked !== 1 || !eventsB.some(e => e.type === "message" && e.content.text === "V.ZON encrypted round trip")) {
    throw new Error("receiver failed to decrypt after explicit approval");
  }
  const receivedMessage = eventsB.find(e => e.type === "message" && e.content?.text === "V.ZON encrypted round trip");
  if (receivedMessage.id !== sent.clientMsgId) throw new Error("sender and receiver do not share a stable message ID");
  await bob.sendMessage(conversationId, ["alice", "bob"], { type: "receipt", target: sent.clientMsgId, status: "read" });
  await bob.sendMessage(conversationId, ["alice", "bob"], { type: "reaction", target: sent.clientMsgId, emoji: "👍" });
  await alice.pull();
  if (!eventsA.some(e => e.type === "message" && e.content?.type === "receipt" && e.content.target === sent.clientMsgId) ||
      !eventsA.some(e => e.type === "message" && e.content?.type === "reaction" && e.content.target === sent.clientMsgId)) {
    throw new Error("encrypted receipts or reactions did not route to the original shared message ID");
  }

  await alice.sendMessage(conversationId, ["alice", "bob"], { type: "text", text: "must be held after identity signature corruption" });
  const device = server.devices.get("alice").get("alice-phone"), validSignature = device.identitySig;
  device.identitySig = "invalid-signature";
  const heldExisting = await bob.pull();
  if (heldExisting.acked !== 0 || eventsB.some(e => e.type === "message" && e.content.text === "must be held after identity signature corruption")) {
    throw new Error("established session bypassed current device identity verification");
  }
  device.identitySig = validSignature;
  const resumed = await bob.pull();
  if (resumed.acked !== 1 || !eventsB.some(e => e.type === "message" && e.content.text === "must be held after identity signature corruption")) {
    throw new Error("held ciphertext did not decrypt after identity verification recovered");
  }
  await assert.rejects(
    () => encryptAttachment(new Uint8Array(1024 * 1024 + 1), { name: "too-large.bin", mime: "application/octet-stream", kind: "document" }),
    error => error.code === "ATTACHMENT_TOO_LARGE",
    "default client attachment limit must match the relay's 1 MiB plaintext cap"
  );
  await assert.rejects(
    () => encryptAttachment(new Uint8Array(1024 * 1024 + 1), { name: "override-too-large.bin", mime: "application/octet-stream", kind: "document" }, { maxBytes: 100 * 1024 * 1024 }),
    error => error.code === "ATTACHMENT_TOO_LARGE",
    "caller overrides must not raise the relay's hard attachment limit"
  );
  const plainAttachment = enc.encode("private attachment plaintext");
  const attachment = await alice.sendAttachment(conversationId, ["alice", "bob"], plainAttachment,
    { name: "private.txt", mime: "text/plain", kind: "document" }, {
      maxBytes: 1024 * 1024,
      upload: async ciphertext => {
        const id = "blob-" + (++attachmentSequence);
        attachmentBlobs.set(id, new Uint8Array(ciphertext));
        return id;
      }
    });
  await bob.pull();
  const attachmentEvent = eventsB.findLast(e => e.type === "message" && e.content?.type === "attachment");
  if (!attachmentEvent) throw new Error("encrypted attachment envelope was not received");
  const storedCiphertext = attachmentBlobs.get(attachment.blob.id);
  if (!storedCiphertext || Buffer.from(storedCiphertext).equals(Buffer.from(plainAttachment))) {
    throw new Error("attachment blob was stored without client-side encryption");
  }
  const recovered = await bob.downloadAttachment(attachmentEvent.content, async id => attachmentBlobs.get(id));
  if (dec.decode(recovered) !== "private attachment plaintext") throw new Error("attachment AES-GCM decryption failed");

  const history = await bob.history(conversationId);
  if (!history.some(item => item.content?.text === "V.ZON encrypted round trip") ||
      !history.some(item => item.content?.type === "attachment")) throw new Error("decrypted history was not persisted locally");
  await bob.clearConversation(conversationId);
  if ((await bob.history(conversationId)).length) throw new Error("clearConversation did not erase sealed local history");
  console.log("E2EE_ENGINE_ROUNDTRIP_OK");
} finally {
  await alice.wipeLocal();
  await bob.wipeLocal();
}
