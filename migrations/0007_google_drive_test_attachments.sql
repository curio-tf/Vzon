-- Dummy-only Google Drive attachments. These rows never contain file bytes.
-- Each attachment remains owned by the sender's connected Drive account.
CREATE TABLE IF NOT EXISTS google_drive_test_attachments (
  id TEXT PRIMARY KEY NOT NULL,
  conversation_id TEXT NOT NULL,
  owner_id TEXT NOT NULL,
  drive_file_id TEXT NOT NULL UNIQUE,
  file_name TEXT NOT NULL,
  mime_type TEXT NOT NULL,
  byte_size INTEGER NOT NULL CHECK (byte_size > 0 AND byte_size <= 10485760),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  deleted_at TEXT,
  FOREIGN KEY (conversation_id) REFERENCES conversations(id) ON DELETE CASCADE,
  FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_google_drive_test_attachments_conversation
  ON google_drive_test_attachments(conversation_id, created_at);

CREATE INDEX IF NOT EXISTS idx_google_drive_test_attachments_owner
  ON google_drive_test_attachments(owner_id, deleted_at);
