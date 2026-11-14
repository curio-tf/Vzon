-- Explicit, per-member opt-in for E2EE. Existing conversations remain legacy until every
-- current member approves and has at least one registered, non-revoked E2EE device.
CREATE TABLE IF NOT EXISTS e2ee_consents (
  conversation_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  approved INTEGER NOT NULL CHECK (approved IN (0, 1)),
  decided_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (conversation_id, user_id),
  FOREIGN KEY (conversation_id) REFERENCES conversations(id) ON DELETE CASCADE,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_e2ee_consents_user
  ON e2ee_consents(user_id, conversation_id, approved);

-- Membership changes cannot silently add an unconsented participant to an active
-- encrypted conversation. A future membership-change flow must explicitly suspend
-- E2EE and renegotiate before changing membership.
CREATE TRIGGER IF NOT EXISTS trg_e2ee_block_active_member_insert
BEFORE INSERT ON conversation_members
FOR EACH ROW
WHEN EXISTS (
  SELECT 1 FROM e2ee_conversations
  WHERE conversation_id = NEW.conversation_id AND state = 'active'
)
BEGIN
  SELECT RAISE(ABORT, 'Suspend E2EE before changing conversation membership');
END;

-- Whole-conversation deletion must still cascade. Mark it pending before
-- member rows are cascaded; direct member removal remains blocked while active.
CREATE TRIGGER IF NOT EXISTS trg_e2ee_prepare_conversation_delete
BEFORE DELETE ON conversations
FOR EACH ROW
WHEN EXISTS (
  SELECT 1 FROM e2ee_conversations
  WHERE conversation_id = OLD.id AND state = 'active'
)
BEGIN
  UPDATE e2ee_conversations
  SET state = 'pending', activated_at = NULL
  WHERE conversation_id = OLD.id;
END;

CREATE TRIGGER IF NOT EXISTS trg_e2ee_block_active_member_delete
BEFORE DELETE ON conversation_members
FOR EACH ROW
WHEN EXISTS (
  SELECT 1 FROM e2ee_conversations
  WHERE conversation_id = OLD.conversation_id AND state = 'active'
)
BEGIN
  SELECT RAISE(ABORT, 'Suspend E2EE before changing conversation membership');
END;
