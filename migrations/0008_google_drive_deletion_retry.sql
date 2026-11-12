-- Track successful upstream deletion separately from the local access tombstone.
-- If a Google API request times out ambiguously, deleted_at stays set and
-- drive_deleted_at stays NULL so the sender can safely retry (Google DELETE 404 is idempotent).
ALTER TABLE google_drive_test_attachments
  ADD COLUMN drive_deleted_at TEXT;

CREATE INDEX IF NOT EXISTS idx_google_drive_test_attachments_cleanup
  ON google_drive_test_attachments(owner_id, deleted_at, drive_deleted_at);
