import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { webcrypto } from "node:crypto";
import { handleE2EE } from "../src/e2ee.js";

globalThis.crypto ||= webcrypto;
const enc = new TextEncoder();
const b64 = bytes => Buffer.from(bytes).toString("base64");
const unb64 = value => new Uint8Array(Buffer.from(value, "base64"));
const db = new DatabaseSync(":memory:");
db.exec("PRAGMA foreign_keys = ON");

for (const file of readdirSync(join(process.cwd(), "migrations"))
  .filter(name => /^\d+.*\.sql$/.test(name)).sort()) {
  db.exec(readFileSync(join(process.cwd(), "migrations", file), "utf8"));
}

// Small D1-compatible adapter over real SQLite. The production relay module is
// exercised unchanged; only the Cloudflare D1 transport surface is adapted.
class D1Statement {
  constructor(sql, values = []) { this.sql = sql; this.values = values; }
  bind(...values) { return new D1Statement(this.sql, values); }
  first() { return db.prepare(this.sql).get(...this.values) ?? null; }
  all() {
    const results = db.prepare(this.sql).all(...this.values);
    return { results, success: true, meta: { changes: 0 } };
  }
  run() {
    const result = db.prepare(this.sql).run(...this.values);
    return { success: true, meta: { changes: Number(result.changes) } };
  }
}
const DB = {
  prepare(sql) { return new D1Statement(sql); },
  batch(statements) {
    db.exec("BEGIN");
    try {
      const results = statements.map(statement => {
        const rows = db.prepare(statement.sql).all(...statement.values);
        const changes = Number(db.prepare("SELECT changes() AS n").get().n);
        return { success: true, results: rows, meta: { changes } };
      });
      db.exec("COMMIT");
      return results;
    } catch (error) {
      db.exec("ROLLBACK");
      throw error;
    }
  }
};
const env = { DB };
const tokens = new Map();
const authenticate = request => tokens.get(request.headers.get("Authorization") || "") || null;

function addAccount(userId, username, deviceId) {
  db.prepare("INSERT INTO users(id,username,identity_public_key) VALUES(?,?,?)")
    .run(userId, username, "test-account-key");
  db.prepare("INSERT INTO devices(id,user_id,device_name,public_key) VALUES(?,?,?,?)")
    .run(deviceId, userId, deviceId, "test-device-key");
  const token = "Bearer integration-token-" + deviceId;
  tokens.set(token, { userId, deviceId });
  return token;
}
function addDevice(userId, deviceId) {
  db.prepare("INSERT INTO devices(id,user_id,device_name,public_key) VALUES(?,?,?,?)")
    .run(deviceId, userId, deviceId, "test-device-key");
  const token = "Bearer integration-token-" + deviceId;
  tokens.set(token, { userId, deviceId });
  return token;
}
async function signedBundle(userId, deviceId, otkCount = 0) {
  const pair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const ed25519 = b64(new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey)));
  const curve25519 = b64(crypto.getRandomValues(new Uint8Array(32)));
  const sign = async message => b64(new Uint8Array(await crypto.subtle.sign("Ed25519", pair.privateKey, enc.encode(message))));
  const identitySig = await sign(`vzon-identity-v2|${userId}|${deviceId}|${curve25519}|${ed25519}`);
  const otks = {};
  for (let i = 1; i <= otkCount; i++) {
    const id = "otk-" + i, key = b64(crypto.getRandomValues(new Uint8Array(32)));
    otks[id] = { key, sig: await sign(`vzon-otk-v2|${userId}|${deviceId}|${curve25519}|${id}|${key}`) };
  }
  const fallbackId = "fallback-1", fallbackKey = b64(crypto.getRandomValues(new Uint8Array(32)));
  const fallback = { [fallbackId]: {
    key: fallbackKey,
    sig: await sign(`vzon-fallback-v2|${userId}|${deviceId}|${curve25519}|${fallbackId}|${fallbackKey}`)
  } };
  return { ed25519, curve25519, identitySig, otks, fallback };
}
async function call(token, path, { method = "GET", body, protocol = "https:", origin, raw = false } = {}) {
  const headers = new Headers();
  if (token) headers.set("Authorization", token);
  if (body !== undefined) headers.set("Content-Type", "application/json");
  if (origin) headers.set("Origin", origin);
  const request = new Request(`${protocol}//vzon.test/api/e2ee${path}`, {
    method, headers, body: body === undefined ? undefined : JSON.stringify(body)
  });
  const response = await handleE2EE(request, env, authenticate);
  assert.ok(response, "E2EE handler should claim its route");
  return { status: response.status, body: raw ? new Uint8Array(await response.arrayBuffer()) : await response.json() };
}
async function publish(token, bundle) {
  return call(token, "/devices/publish", { method: "POST", body: bundle });
}
async function consent(token, decision) {
  return call(token, "/conversations/c1/consent", { method: "POST", body: { decision } });
}
function envelope(toUserId, toDeviceId, body = "Y2lwaGVydGV4dA==", type = 0) {
  return { toUserId, toDeviceId, body, type };
}

try {
  const aliceToken = addAccount("alice", "alice", "alice-phone");
  const bobToken = addAccount("bob", "bob", "bob-phone");
  const bobSecondToken = addDevice("bob", "bob-tablet");
  const aliceSecondToken = addDevice("alice", "alice-tablet");
  const outsiderToken = addAccount("outsider", "outsider", "outsider-phone");

  db.prepare("INSERT INTO conversations(id,type,created_by) VALUES('c1','direct','alice')").run();
  db.prepare("INSERT INTO conversations(id,type,created_by) VALUES('legacy','direct','alice')").run();
  for (const userId of ["alice", "bob"]) {
    db.prepare("INSERT INTO conversation_members(conversation_id,user_id) VALUES('c1',?)").run(userId);
  }
  for (const userId of ["alice", "outsider"]) {
    db.prepare("INSERT INTO conversation_members(conversation_id,user_id) VALUES('legacy',?)").run(userId);
  }

  assert.equal((await call(null, "/messages/pending")).status, 401, "missing session must be rejected");
  assert.equal((await call(aliceToken, "/messages/pending", { protocol: "http:" })).status, 426,
    "HTTP must be rejected before authenticated relay work");
  assert.equal((await call(aliceToken, "/messages/pending", { origin: "https://attacker.test" })).status, 403,
    "cross-origin relay requests must be rejected");

  const aliceBundle = await signedBundle("alice", "alice-phone");
  const bobBundle = await signedBundle("bob", "bob-phone", 2);
  const bobSecondBundle = await signedBundle("bob", "bob-tablet");
  const aliceSecondBundle = await signedBundle("alice", "alice-tablet");
  const outsiderBundle = await signedBundle("outsider", "outsider-phone");
  assert.equal((await publish(aliceToken, { ...aliceBundle, identitySig: "A".repeat(86) })).status, 400,
    "invalid identity signature must not register a device");
  const mismatchedIdentity = await signedBundle("bob", "alice-phone");
  assert.equal((await publish(aliceToken, mismatchedIdentity)).body.error, "BAD_IDENTITY_SIGNATURE",
    "a valid signature for another account/device must not enroll under the authenticated session");
  assert.equal((await publish(aliceToken, aliceBundle)).status, 200);
  assert.equal((await publish(bobToken, bobBundle)).status, 200);
  assert.equal((await publish(bobSecondToken, bobSecondBundle)).status, 200);
  assert.equal((await publish(aliceSecondToken, aliceSecondBundle)).status, 200);
  assert.equal((await publish(outsiderToken, outsiderBundle)).status, 200,
    "outsider must have a registered E2EE device so the attachment check reaches conversation authorization");

  const discovery = await call(aliceToken, "/conversations/c1/users/bob/devices");
  assert.equal(discovery.status, 200);
  assert.equal(discovery.body.devices.length, 2, "members may discover all live peer devices before consent");
  assert.equal((await call(outsiderToken, "/conversations/c1/users/bob/devices")).status, 403,
    "non-members must not discover conversation device identities");

  const firstConsent = await consent(aliceToken, "approve");
  assert.equal(firstConsent.body.state, "pending", "one member's approval must not activate E2EE");

  // A device must not appear after a member has already approved a pending
  // conversation, otherwise that approval would silently cover a new identity.
  const aliceLateToken = addDevice("alice", "alice-late-device");
  const aliceLateBundle = await signedBundle("alice", "alice-late-device");
  assert.equal((await publish(aliceLateToken, aliceLateBundle)).body.error, "E2EE_DEVICE_LINK_REQUIRED",
    "new devices require explicit linking while any E2EE conversation is pending");
  assert.equal(db.prepare("SELECT 1 AS ok FROM e2ee_devices WHERE user_id='alice' AND device_id='alice-late-device'").get(), undefined,
    "rejected pending enrollment must not leave a partial E2EE identity");

  assert.equal((await call(aliceToken, "/messages/send", {
    method: "POST", body: { conversationId: "c1", clientMsgId: "premature", envelopes: [envelope("bob", "bob-phone")] }
  })).body.error, "E2EE_NOT_ACTIVE");
  const secondConsent = await consent(bobToken, "approve");
  assert.equal(secondConsent.body.state, "active", "all member approvals and device readiness activate E2EE");
  assert.equal((await consent(aliceToken, "approve")).body.error, "E2EE_ALREADY_ACTIVE");

  // The same fail-closed rule remains in force after activation.
  assert.equal((await publish(aliceLateToken, aliceLateBundle)).body.error, "E2EE_DEVICE_LINK_REQUIRED",
    "new devices cannot silently join already-active E2EE conversations");
  assert.equal((await publish(aliceToken, aliceBundle)).status, 200,
    "an already-enrolled device may idempotently republish its unchanged identity");
  assert.equal((await publish(aliceToken, await signedBundle("alice", "alice-phone"))).body.error,
    "DEVICE_IDENTITY_IMMUTABLE", "an enrolled device cannot replace its E2EE identity");

  const claimedOne = await call(aliceToken, "/keys/claim", {
    method: "POST", body: { conversationId: "c1", userId: "bob", deviceId: "bob-phone" }
  });
  assert.equal(claimedOne.status, 200);
  assert.equal(claimedOne.body.kind, "otk");
  const claimedTwo = await call(aliceToken, "/keys/claim", {
    method: "POST", body: { conversationId: "c1", userId: "bob", deviceId: "bob-phone" }
  });
  assert.equal(claimedTwo.body.kind, "otk", "each one-time key may be claimed once");
  const claimedFallback = await call(aliceToken, "/keys/claim", {
    method: "POST", body: { conversationId: "c1", userId: "bob", deviceId: "bob-phone" }
  });
  assert.equal(claimedFallback.body.kind, "fallback", "fallback key is used only after one-time keys are exhausted");

  const partial = await call(aliceToken, "/messages/send", {
    method: "POST", body: {
      conversationId: "c1", clientMsgId: "msg-incomplete",
      envelopes: [envelope("bob", "bob-phone")]
    }
  });
  assert.equal(partial.status, 409);
  assert.equal(partial.body.error, "DEVICE_SET_INCOMPLETE",
    "every live device other than the sending device must receive an envelope");

  const completeBody = {
    conversationId: "c1", clientMsgId: "msg-1",
    envelopes: [envelope("bob", "bob-phone"), envelope("bob", "bob-tablet"), envelope("alice", "alice-tablet")]
  };
  const sent = await call(aliceToken, "/messages/send", { method: "POST", body: completeBody });
  assert.equal(sent.status, 200);
  assert.equal(sent.body.accepted, 3, "envelopes should persist for all other live account devices");
  const duplicate = await call(aliceToken, "/messages/send", { method: "POST", body: completeBody });
  assert.equal(duplicate.status, 200);
  assert.equal(duplicate.body.duplicate, true, "identical client-message retries must be idempotent");
  const conflict = await call(aliceToken, "/messages/send", {
    method: "POST", body: { ...completeBody, envelopes: completeBody.envelopes.map((item, i) => i ? item : envelope("bob", "bob-phone", "ZGlmZmVyZW50")) }
  });
  assert.equal(conflict.status, 409);
  assert.equal(conflict.body.error, "CLIENT_MESSAGE_ID_CONFLICT",
    "a reused client message ID with different ciphertext must be rejected");
  const duplicateRecipient = await call(aliceToken, "/messages/send", {
    method: "POST", body: { conversationId: "c1", clientMsgId: "msg-dup-recipient",
      envelopes: [envelope("bob", "bob-phone"), envelope("bob", "bob-phone")] }
  });
  assert.equal(duplicateRecipient.body.error, "DUPLICATE_RECIPIENT");
  const outsiderSend = await call(aliceToken, "/messages/send", {
    method: "POST", body: { conversationId: "c1", clientMsgId: "msg-outsider",
      envelopes: [envelope("bob", "bob-phone"), envelope("bob", "bob-tablet"),
        envelope("alice", "alice-tablet"), envelope("outsider", "outsider-phone")] }
  });
  assert.equal(outsiderSend.status, 403);
  assert.equal(outsiderSend.body.error, "RECIPIENT_NOT_IN_CONVERSATION");

  const bobInbox = await call(bobToken, "/messages/pending");
  assert.equal(bobInbox.status, 200);
  assert.equal(bobInbox.body.messages.length, 1);
  assert.equal(bobInbox.body.messages[0].conversationId, "c1");
  assert.equal(bobInbox.body.messages[0].body, "Y2lwaGVydGV4dA==");
  const aliceTabletInbox = await call(aliceSecondToken, "/messages/pending");
  assert.equal(aliceTabletInbox.body.messages.length, 1, "other sender devices receive their own envelopes");
  const bobTabletInbox = await call(bobSecondToken, "/messages/pending");
  assert.equal(bobTabletInbox.body.messages.length, 1, "each recipient device has an isolated inbox");

  const aliceTabletEnvelopeId = aliceTabletInbox.body.messages[0].id;
  assert.equal((await call(bobToken, "/messages/ack", {
    method: "POST", body: { ids: [aliceTabletEnvelopeId] }
  })).status, 200);
  assert.equal((await call(aliceSecondToken, "/messages/pending")).body.messages.length, 1,
    "one device must not acknowledge another device's envelope");
  assert.equal((await call(aliceSecondToken, "/messages/ack", {
    method: "POST", body: { ids: [aliceTabletEnvelopeId] }
  })).status, 200);
  assert.equal((await call(aliceSecondToken, "/messages/pending")).body.messages.length, 0);

  const attachmentBytes = crypto.getRandomValues(new Uint8Array(256));
  const upload = await call(aliceToken, "/conversations/c1/attachments", {
    method: "POST", body: { dataBase64: b64(attachmentBytes) }
  });
  assert.equal(upload.status, 201);
  const download = await call(bobToken, `/conversations/c1/attachments/${upload.body.attachmentId}`, { raw: true });
  assert.equal(download.status, 200);
  assert.deepEqual(download.body, attachmentBytes,
    "downloaded ciphertext bytes must exactly match the uploaded bytes");

  const nonMemberDownload = await call(outsiderToken,
    `/conversations/c1/attachments/${upload.body.attachmentId}`);
  assert.equal(nonMemberDownload.status, 404, "non-members must not retrieve encrypted attachments");
  const legacyUpload = await call(aliceToken, "/conversations/legacy/attachments", {
    method: "POST", body: { dataBase64: b64(attachmentBytes) }
  });
  assert.equal(legacyUpload.status, 403, "legacy conversations must not accept E2EE attachment uploads");

  const revoke = await call(bobToken, "/devices/revoke", {
    method: "POST", body: { deviceId: "bob-tablet" }
  });
  assert.equal(revoke.status, 200);
  assert.equal((await call(bobSecondToken, "/messages/pending")).body.error, "DEVICE_REVOKED",
    "revoked devices must lose relay access immediately");
  assert.equal((await publish(bobSecondToken, bobSecondBundle)).body.error, "DEVICE_IDENTITY_IMMUTABLE",
    "revoked E2EE identities cannot be silently reactivated by republishing");
  const devicesAfterRevoke = await call(aliceToken, "/conversations/c1/users/bob/devices");
  assert.deepEqual(devicesAfterRevoke.body.devices.map(device => device.deviceId), ["bob-phone"]);
  assert.equal((await call(bobToken, "/devices/revoke", {
    method: "POST", body: { deviceId: "bob-phone" }
  })).body.error, "BAD_DEVICE", "a device must not revoke itself through this endpoint");

  assert.equal((await call(aliceToken, "/messages/ack", {
    method: "POST", body: { ids: ["bad id"] }
  })).body.error, "BAD_ACK");
  assert.equal((await call(aliceToken, "/unknown")).status, 404);

  console.log("E2EE_RELAY_D1_INTEGRATION_OK");
} finally {
  db.close();
}
