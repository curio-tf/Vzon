import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";

const db = new DatabaseSync(":memory:");
db.exec("PRAGMA foreign_keys = ON");
const migrationDir = join(process.cwd(), "migrations");
for (const file of readdirSync(migrationDir).filter((name) => /^\d+.*\.sql$/.test(name)).sort()) {
  db.exec(readFileSync(join(migrationDir, file), "utf8"));
}

const run = (sql, ...args) => db.prepare(sql).run(...args);
const get = (sql, ...args) => db.prepare(sql).get(...args);
assert.ok(get("SELECT name FROM sqlite_master WHERE type='table' AND name='e2ee_rate_limits'"),
  "request rate-limit table must be present in the migration chain");

// The fixed-window upsert must stop at the limit and reset cleanly next minute.
const takeRate = db.prepare(`INSERT INTO e2ee_rate_limits(bucket_key,window_started_at,request_count)
  VALUES(?,?,1)
  ON CONFLICT(bucket_key) DO UPDATE SET
    window_started_at=CASE WHEN e2ee_rate_limits.window_started_at <= ? THEN excluded.window_started_at ELSE e2ee_rate_limits.window_started_at END,
    request_count=CASE WHEN e2ee_rate_limits.window_started_at <= ? THEN 1 ELSE e2ee_rate_limits.request_count+1 END
  WHERE e2ee_rate_limits.window_started_at <= ? OR e2ee_rate_limits.request_count < ?
  RETURNING request_count`);
const take = (now, limit) => takeRate.get("u1:d1:all", now - (now % 60),
  now - 60, now - 60, now - 60, limit);
assert.equal(take(120, 2).request_count, 1);
assert.equal(take(121, 2).request_count, 2);
assert.equal(take(122, 2), undefined, "request limit must reject the next request");
assert.equal(take(180, 2).request_count, 1, "request limit must reset in the next window");

// Parent rows must exist before inserting foreign-keyed one-time keys.
for (const [id, username] of [["u1", "alice"], ["u2", "bob"], ["u3", "carol"]]) {
  run("INSERT INTO users(id,username,identity_public_key) VALUES(?,?,?)", id, username, "test-key");
}
for (const [user, device] of [["u1", "d1"], ["u2", "d2"]]) {
  run("INSERT INTO devices(id,user_id,device_name,public_key) VALUES(?,?,?,?)", device, user, "test", "{}");
  run("INSERT INTO e2ee_devices(user_id,device_id,ed25519,curve25519,identity_sig) VALUES(?,?,?,?,?)",
    user, device, "ed25519", "curve25519", "signature");
}

// The claim transaction deletes one key and records its claim together.
for (let i = 1; i <= 6; i++) {
  run("INSERT INTO e2ee_otks(user_id,device_id,key_id,key,sig) VALUES('u2','d2',?,?,?)",
    "k" + i, "key" + i, "sig");
}
const deleteOne = db.prepare(`DELETE FROM e2ee_otks
  WHERE rowid=(SELECT rowid FROM e2ee_otks WHERE user_id=? AND device_id=? ORDER BY rowid LIMIT 1)
    AND (SELECT COUNT(*) FROM e2ee_claims WHERE claimer_user=? AND target_user=? AND target_device=?
      AND claimed_at >= datetime('now','-1 hour')) < 5
  RETURNING key_id,key,sig`);
const recordClaim = db.prepare(`INSERT INTO e2ee_claims(claimer_user,target_user,target_device)
  SELECT ?,?,? WHERE changes() > 0`);
const claimOnce = () => {
  db.exec("BEGIN");
  try {
    const claimed = deleteOne.all("u2", "d2", "u1", "u2", "d2");
    recordClaim.run("u1", "u2", "d2");
    db.exec("COMMIT");
    return claimed[0];
  } catch (error) {
    db.exec("ROLLBACK");
    throw error;
  }
};
assert.ok(claimOnce(), "first one-time key should be claimable");
assert.equal(get("SELECT COUNT(*) AS n FROM e2ee_claims WHERE claimer_user='u1'").n, 1,
  "key deletion must be paired with a claim record");
for (let i = 0; i < 4; i++) run("INSERT INTO e2ee_claims(claimer_user,target_user,target_device) VALUES('u1','u2','d2')");
assert.equal(claimOnce(), undefined, "the one-time key claim cap must be enforced atomically");
assert.equal(get("SELECT COUNT(*) AS n FROM e2ee_otks WHERE user_id='u2' AND device_id='d2'").n, 5,
  "a rate-limited claim must not consume a one-time key");
run("INSERT INTO conversations(id,type,created_by) VALUES('c1','direct','u1')");
run("INSERT INTO conversations(id,type,created_by) VALUES('legacy','direct','u1')");
for (const id of ["u1", "u2"]) run("INSERT INTO conversation_members(conversation_id,user_id) VALUES('c1',?)", id);
run("INSERT INTO conversation_members(conversation_id,user_id) VALUES('legacy','u1')");
run("INSERT INTO e2ee_conversations(conversation_id,protocol_version,state) VALUES('c1',2,'pending')");
run("INSERT INTO e2ee_consents(conversation_id,user_id,approved) VALUES('c1','u1',1)");
const activate = () => run(`UPDATE e2ee_conversations SET state='active',activated_at=CURRENT_TIMESTAMP
  WHERE conversation_id='c1' AND state='pending'
  AND NOT EXISTS (SELECT 1 FROM conversation_members cm LEFT JOIN e2ee_consents c
    ON c.conversation_id=cm.conversation_id AND c.user_id=cm.user_id AND c.approved=1
    WHERE cm.conversation_id='c1' AND c.user_id IS NULL)
  AND NOT EXISTS (SELECT 1 FROM conversation_members cm WHERE cm.conversation_id='c1'
    AND NOT EXISTS (SELECT 1 FROM e2ee_devices ed WHERE ed.user_id=cm.user_id AND ed.revoked_at IS NULL))`);
activate();
assert.equal(get("SELECT state FROM e2ee_conversations WHERE conversation_id='c1'").state, "pending",
  "one member's approval must not activate E2EE");
run("INSERT INTO e2ee_consents(conversation_id,user_id,approved) VALUES('c1','u2',1)");
activate();
assert.equal(get("SELECT state FROM e2ee_conversations WHERE conversation_id='c1'").state, "active",
  "all approved, device-ready members should activate E2EE");
run(`INSERT INTO e2ee_envelopes(id,conversation_id,from_user,from_device,to_user,to_device,client_msg_id,message_type,body)
  VALUES('m1','c1','u1','d1','u2','d2','client-1',0,'ciphertext')`);
assert.equal(get("SELECT COUNT(*) AS n FROM e2ee_envelopes").n, 1);
run("INSERT INTO e2ee_attachments(id,conversation_id,owner_id,data_base64,byte_size) VALUES('a1','c1','u1','Y2lwaGVydGV4dA==',10)");
assert.equal(get("SELECT COUNT(*) AS n FROM e2ee_attachments WHERE conversation_id='c1'").n, 1,
  "active members may store opaque ciphertext attachments");
assert.throws(() => run("INSERT INTO e2ee_attachments(id,conversation_id,owner_id,data_base64,byte_size) VALUES('a2','legacy','u1','YQ==',1)"),
  /E2EE attachment authorization failed/);
assert.throws(() => run("INSERT INTO e2ee_attachments(id,conversation_id,owner_id,data_base64,byte_size) VALUES('a3','c1','u1','YQ==',1048593)"),
  /CHECK constraint failed/);
assert.throws(() => run("INSERT INTO conversation_members(conversation_id,user_id) VALUES('c1','u3')"),
  /Suspend E2EE/);
assert.throws(() => run("DELETE FROM conversation_members WHERE conversation_id='c1' AND user_id='u2'"),
  /Suspend E2EE/);
assert.equal(get("SELECT COUNT(*) AS n FROM e2ee_conversations WHERE conversation_id='legacy'").n, 0,
  "legacy conversations must remain outside E2EE");
run("DELETE FROM conversations WHERE id='c1'");
assert.equal(get("SELECT COUNT(*) AS n FROM e2ee_conversations WHERE conversation_id='c1'").n, 0,
  "conversation deletion must cascade cleanly");
assert.equal(get("SELECT COUNT(*) AS n FROM e2ee_attachments WHERE conversation_id='c1'").n, 0,
  "encrypted attachment blobs must cascade with conversation deletion");
db.close();
console.log("E2EE migration smoke test passed.");
