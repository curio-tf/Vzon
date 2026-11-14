import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import { webcrypto } from "node:crypto";
import { getAuthenticatedSession, sha256 } from "../src/session-auth.js";

globalThis.crypto ||= webcrypto;

const db = new DatabaseSync(":memory:");
db.exec("PRAGMA foreign_keys = ON");
db.exec(readFileSync("migrations/0001_initial.sql", "utf8"));

class Statement {
  constructor(sql, values = []) { this.sql = sql; this.values = values; }
  bind(...values) { return new Statement(this.sql, values); }
  first() { return db.prepare(this.sql).get(...this.values) ?? null; }
  run() {
    const result = db.prepare(this.sql).run(...this.values);
    return { success: true, meta: { changes: Number(result.changes) } };
  }
}
const env = { DB: { prepare: sql => new Statement(sql) } };

function account(userId, deviceId) {
  db.prepare("INSERT INTO users(id,username,identity_public_key) VALUES(?,?,?)")
    .run(userId, userId, "test-key");
  db.prepare("INSERT INTO devices(id,user_id,device_name,public_key) VALUES(?,?,?,?)")
    .run(deviceId, userId, deviceId, "test-device-key");
}
async function addSession(id, userId, deviceId, token, { revoked = false, expired = false } = {}) {
  db.prepare(`INSERT INTO sessions(id,user_id,device_id,token_hash,expires_at,revoked_at,last_used_at)
    VALUES(?,?,?,?,?, ?, NULL)`)
    .run(id, userId, deviceId, await sha256(token),
      expired ? "2000-01-01 00:00:00" : "2099-01-01 00:00:00",
      revoked ? "2026-01-01 00:00:00" : null);
}
const request = authorization => new Request("https://vzon.test/api/e2ee/messages/pending", {
  headers: authorization ? { Authorization: authorization } : {}
});

try {
  account("alice", "alice-phone");
  account("bob", "bob-phone");

  const validToken = "integration-session-token-alice";
  await addSession("session-alice", "alice", "alice-phone", validToken);
  await addSession("session-revoked", "alice", "alice-phone", "integration-session-token-revoked", { revoked: true });
  await addSession("session-expired", "alice", "alice-phone", "integration-session-token-expired", { expired: true });

  assert.equal(await getAuthenticatedSession(request(null), env), null,
    "missing authorization must not authenticate");
  assert.equal(await getAuthenticatedSession(request("Basic abcdefghijklmnopqrstuvwxyz"), env), null,
    "non-bearer authorization must not authenticate");
  assert.equal(await getAuthenticatedSession(request("Bearer short"), env), null,
    "short bearer tokens must not authenticate");
  assert.equal(await getAuthenticatedSession(request("Bearer integration-session-token-revoked"), env), null,
    "revoked sessions must not authenticate");
  assert.equal(await getAuthenticatedSession(request("Bearer integration-session-token-expired"), env), null,
    "expired sessions must not authenticate");

  const session = await getAuthenticatedSession(request("Bearer " + validToken), env);
  assert.equal(session.userId, "alice");
  assert.equal(session.deviceId, "alice-phone");
  assert.equal(session.deviceName, "alice-phone");
  assert.ok(db.prepare("SELECT last_used_at FROM sessions WHERE id='session-alice'").get().last_used_at,
    "successful authentication must update last_used_at");

  // A malformed cross-account session row must not combine one user's account
  // with another user's device, even if both foreign keys independently exist.
  const mismatchedToken = "integration-session-token-mismatched";
  await addSession("session-mismatched", "alice", "bob-phone", mismatchedToken);
  assert.equal(await getAuthenticatedSession(request("Bearer " + mismatchedToken), env), null,
    "session user and device owner must match");

  console.log("SESSION_AUTH_INTEGRATION_OK");
} finally {
  db.close();
}
