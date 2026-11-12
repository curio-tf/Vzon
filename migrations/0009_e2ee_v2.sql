-- V.ZON E2EE v2. Public keys, signed prekeys and opaque ciphertext only.
CREATE TABLE IF NOT EXISTS e2ee_devices (
  user_id TEXT NOT NULL, device_id TEXT NOT NULL,
  ed25519 TEXT NOT NULL, curve25519 TEXT NOT NULL, identity_sig TEXT NOT NULL,
  created_at INTEGER NOT NULL, revoked_at INTEGER,
  PRIMARY KEY (user_id, device_id)
);
CREATE TABLE IF NOT EXISTS e2ee_otks (
  user_id TEXT NOT NULL, device_id TEXT NOT NULL, key_id TEXT NOT NULL,
  key TEXT NOT NULL, sig TEXT NOT NULL,
  PRIMARY KEY (user_id, device_id, key_id)
);
CREATE TABLE IF NOT EXISTS e2ee_fallback (
  user_id TEXT NOT NULL, device_id TEXT NOT NULL, key_id TEXT NOT NULL,
  key TEXT NOT NULL, sig TEXT NOT NULL,
  PRIMARY KEY (user_id, device_id)
);
CREATE TABLE IF NOT EXISTS e2ee_envelopes (
  id TEXT PRIMARY KEY, from_user TEXT NOT NULL, from_device TEXT NOT NULL,
  to_user TEXT NOT NULL, to_device TEXT NOT NULL, client_msg_id TEXT NOT NULL,
  type INTEGER NOT NULL CHECK (type IN (0,1)), body TEXT NOT NULL, created_at INTEGER NOT NULL,
  UNIQUE (from_device, client_msg_id, to_user, to_device)
);
CREATE INDEX IF NOT EXISTS e2ee_env_inbox ON e2ee_envelopes(to_user,to_device,created_at);
CREATE TABLE IF NOT EXISTS e2ee_claims (
  claimer_user TEXT NOT NULL, target_user TEXT NOT NULL, target_device TEXT NOT NULL, ts INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS e2ee_claims_idx ON e2ee_claims(claimer_user,target_user,target_device,ts);
