ALTER TABLE messages ADD COLUMN delivered_at TEXT;
ALTER TABLE messages ADD COLUMN read_at TEXT;
CREATE INDEX IF NOT EXISTS idx_messages_receipts ON messages(conversation_id, sender_id, delivered_at, read_at);
