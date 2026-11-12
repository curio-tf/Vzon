-- Associate each uploaded object with the chat message that references it.
-- Existing records predate this linkage requirement and remain accessible.
ALTER TABLE media_attachments ADD COLUMN message_id TEXT;
ALTER TABLE media_attachments ADD COLUMN linked_at TEXT;
UPDATE media_attachments SET linked_at = CURRENT_TIMESTAMP WHERE linked_at IS NULL;

ALTER TABLE google_drive_test_attachments ADD COLUMN message_id TEXT;
ALTER TABLE google_drive_test_attachments ADD COLUMN linked_at TEXT;
UPDATE google_drive_test_attachments SET linked_at = CURRENT_TIMESTAMP WHERE linked_at IS NULL;

-- Distinguish a local access tombstone from confirmed upstream Drive deletion.
ALTER TABLE google_drive_test_attachments ADD COLUMN drive_deleted_at TEXT;

CREATE INDEX IF NOT EXISTS idx_media_attachments_pending
  ON media_attachments(owner_id, linked_at, created_at);
CREATE INDEX IF NOT EXISTS idx_google_drive_test_attachments_pending
  ON google_drive_test_attachments(owner_id, linked_at, created_at);
CREATE INDEX IF NOT EXISTS idx_google_drive_test_attachments_cleanup
  ON google_drive_test_attachments(owner_id, deleted_at, drive_deleted_at);
