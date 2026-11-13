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
assert.ok(get("SELECT name FROM sqlite_master WHERE type='table' AND name='e2ee_rate_limits'"),
  "request rate-limit table must be present in the migration chain");
const get = (sql, ...args) => db.prepare(sql).get(...args);
for (const [id, username] of [["u1", "alice"], ["u2", "bob"], ["u3", "carol"]]) {
  run("INSERT INTO users(id,username,identity_public_key) VALUES(?,?,?)", id, username, "test-key");
}
run("INSERT INTO conversations(id,type,created_by) VALUES('c1','direct','u1')");
run("INSERT INTO conversations(id,type,created_by) VALUES('legacy','direct','u1')");
for (const id of ["u1", "u2"]) run("INSERT INTO conversation_members(conversation_id,user_id) VALUES('c1',?)", id);
run("INSERT INTO conversation_members(conversation_id,user_id) VALUES('legacy','u1')");
for (const [user, device] of [["u1", "d1"], ["u2", "d2"]]) {
  run("INSERT INTO devices(id,user_id,device_name,public_key) VALUES(?,?,?,?)", device, user, "test", "{}");
  run("INSERT INTO e2ee_devices(user_id,device_id,ed25519,curve25519,identity_sig) VALUES(?,?,?,?,?)",
    user, device, "ed25519", "curve25519", "signature");
}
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
