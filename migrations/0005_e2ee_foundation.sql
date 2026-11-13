-- V.ZON E2EE foundation.
-- This migration is intentionally additive. It does not convert existing conversations.
-- Absence of an e2ee_conversations row means the conversation remains legacy.
-- Apply only after review and an explicit staging migration window.

CREATE TABLE IF NOT EXISTS e2ee_conversations (
  conversation_id TEXT PRIMARY KEY NOT NULL,
  protocol_version INTEGER NOT NULL CHECK (protocol_version = 2),
  state TEXT NOT NULL CHECK (state IN ('pending', 'active')),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  activated_at TEXT,
  FOREIGN KEY (conversation_id) REFERENCES conversations(id) ON DELETE CASCADE,
  CHECK (
    (state = 'pending' AND activated_at IS NULL) OR
    (state = 'active' AND activated_at IS NOT NULL)
  )
);

-- Parent key required for the composite device ownership foreign key below.
CREATE UNIQUE INDEX IF NOT EXISTS idx_devices_id_user ON devices(id, user_id);

CREATE TABLE IF NOT EXISTS e2ee_devices (
  user_id TEXT NOT NULL,
  device_id TEXT NOT NULL,
  ed25519 TEXT NOT NULL,
  curve25519 TEXT NOT NULL,
  identity_sig TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  revoked_at TEXT,
  PRIMARY KEY (user_id, device_id),
  FOREIGN KEY (device_id, user_id) REFERENCES devices(id, user_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_e2ee_devices_user_active
  ON e2ee_devices(user_id, revoked_at, created_at);

CREATE TABLE IF NOT EXISTS e2ee_otks (
  user_id TEXT NOT NULL,
  device_id TEXT NOT NULL,
  key_id TEXT NOT NULL,
  key TEXT NOT NULL,
  sig TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (user_id, device_id, key_id),
  FOREIGN KEY (user_id, device_id) REFERENCES e2ee_devices(user_id, device_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS e2ee_fallback (
  user_id TEXT NOT NULL,
  device_id TEXT NOT NULL,
  key_id TEXT NOT NULL,
  key TEXT NOT NULL,
  sig TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (user_id, device_id),
  FOREIGN KEY (user_id, device_id) REFERENCES e2ee_devices(user_id, device_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS e2ee_envelopes (
  id TEXT PRIMARY KEY NOT NULL,
  conversation_id TEXT NOT NULL,
  from_user TEXT NOT NULL,
  from_device TEXT NOT NULL,
  to_user TEXT NOT NULL,
  to_device TEXT NOT NULL,
  client_msg_id TEXT NOT NULL,
  message_type INTEGER NOT NULL CHECK (message_type IN (0, 1)),
  body TEXT NOT NULL CHECK (length(body) BETWEEN 1 AND 98304),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE (from_user, from_device, client_msg_id, to_user, to_device),
  FOREIGN KEY (conversation_id) REFERENCES conversations(id) ON DELETE CASCADE,
  FOREIGN KEY (from_user, from_device) REFERENCES e2ee_devices(user_id, device_id),
  FOREIGN KEY (to_user, to_device) REFERENCES e2ee_devices(user_id, device_id)
);

CREATE INDEX IF NOT EXISTS idx_e2ee_envelopes_inbox
  ON e2ee_envelopes(to_user, to_device, created_at, id);

CREATE INDEX IF NOT EXISTS idx_e2ee_envelopes_conversation
  ON e2ee_envelopes(conversation_id, created_at);

CREATE TABLE IF NOT EXISTS e2ee_claims (
  claimer_user TEXT NOT NULL,
  target_user TEXT NOT NULL,
  target_device TEXT NOT NULL,
  claimed_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_e2ee_claims_rate
  ON e2ee_claims(claimer_user, target_user, target_device, claimed_at);

-- Defense in depth: the database refuses envelopes unless the exact conversation
-- is active for E2EE and both endpoint accounts are members of that same conversation.
CREATE TRIGGER IF NOT EXISTS trg_e2ee_envelope_validate
BEFORE INSERT ON e2ee_envelopes
FOR EACH ROW
WHEN NOT EXISTS (
  SELECT 1
  FROM e2ee_conversations ec
  JOIN conversation_members sender_member
    ON sender_member.conversation_id = ec.conversation_id
   AND sender_member.user_id = NEW.from_user
  JOIN conversation_members recipient_member
    ON recipient_member.conversation_id = ec.conversation_id
   AND recipient_member.user_id = NEW.to_user
  JOIN e2ee_devices sender_device
    ON sender_device.user_id = NEW.from_user
   AND sender_device.device_id = NEW.from_device
   AND sender_device.revoked_at IS NULL
  JOIN e2ee_devices recipient_device
    ON recipient_device.user_id = NEW.to_user
   AND recipient_device.device_id = NEW.to_device
   AND recipient_device.revoked_at IS NULL
  WHERE ec.conversation_id = NEW.conversation_id
    AND ec.state = 'active'
)
BEGIN
  SELECT RAISE(ABORT, 'E2EE conversation authorization failed');
END;

-- Enforce a hard per-device queue cap inside SQLite so concurrent inserts cannot
-- both pass a separate application-level COUNT check.
CREATE TRIGGER IF NOT EXISTS trg_e2ee_envelope_queue_limit
BEFORE INSERT ON e2ee_envelopes
FOR EACH ROW
WHEN (
  SELECT COUNT(*) FROM e2ee_envelopes
  WHERE to_user = NEW.to_user AND to_device = NEW.to_device
) >= 5000
BEGIN
  SELECT RAISE(ABORT, 'E2EE recipient queue full');
END;
