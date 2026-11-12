-- E2EE keys are separate from the existing ECDSA login-authentication keys.
CREATE TABLE IF NOT EXISTS e2ee_device_keys (
  device_id TEXT PRIMARY KEY NOT NULL,
  user_id TEXT NOT NULL,
  ed25519_identity_key TEXT NOT NULL,
  curve25519_identity_key TEXT NOT NULL,
  protocol TEXT NOT NULL DEFAULT 'vzon-olm-v1',
  published_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (device_id) REFERENCES devices(id) ON DELETE CASCADE,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_e2ee_device_keys_user
  ON e2ee_device_keys(user_id);

CREATE TABLE IF NOT EXISTS e2ee_one_time_keys (
  id TEXT PRIMARY KEY NOT NULL,
  device_id TEXT NOT NULL,
  key_id TEXT NOT NULL,
  public_key TEXT NOT NULL,
  signature TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  claimed_at TEXT,
  FOREIGN KEY (device_id) REFERENCES devices(id) ON DELETE CASCADE,
  UNIQUE (device_id, key_id)
);

CREATE INDEX IF NOT EXISTS idx_e2ee_one_time_keys_available
  ON e2ee_one_time_keys(device_id, claimed_at, created_at);
