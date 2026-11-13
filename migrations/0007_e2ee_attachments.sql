-- Encrypted attachment blobs for active E2EE conversations.
-- Only ciphertext is stored; names, MIME types, keys and IVs remain inside Olm envelopes.
CREATE TABLE IF NOT EXISTS e2ee_attachments (
  id TEXT PRIMARY KEY NOT NULL,
  conversation_id TEXT NOT NULL,
  owner_id TEXT NOT NULL,
  data_base64 TEXT NOT NULL,
  byte_size INTEGER NOT NULL CHECK (byte_size BETWEEN 1 AND 1048592),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (conversation_id) REFERENCES conversations(id) ON DELETE CASCADE,
  FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_e2ee_attachments_conversation
  ON e2ee_attachments(conversation_id, created_at);

-- Defense in depth: only a live E2EE member device may attach ciphertext to an active conversation.
CREATE TRIGGER IF NOT EXISTS trg_e2ee_attachment_validate
BEFORE INSERT ON e2ee_attachments
FOR EACH ROW
WHEN NOT EXISTS (
  SELECT 1
  FROM e2ee_conversations ec
  JOIN conversation_members cm
    ON cm.conversation_id=ec.conversation_id AND cm.user_id=NEW.owner_id
  JOIN e2ee_devices ed
    ON ed.user_id=NEW.owner_id AND ed.revoked_at IS NULL
  WHERE ec.conversation_id=NEW.conversation_id AND ec.state='active'
)
BEGIN
  SELECT RAISE(ABORT, 'E2EE attachment authorization failed');
END;

CREATE TRIGGER IF NOT EXISTS trg_e2ee_attachment_total_limit
BEFORE INSERT ON e2ee_attachments
FOR EACH ROW
WHEN (
  SELECT COALESCE(SUM(byte_size),0) FROM e2ee_attachments
  WHERE conversation_id=NEW.conversation_id
) + NEW.byte_size > 52428800
BEGIN
  SELECT RAISE(ABORT, 'E2EE conversation attachment limit reached');
END;
