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
