-- Keep existing D1 Base64 rows readable while new uploads move to R2.
ALTER TABLE media_attachments ADD COLUMN storage_key TEXT;
CREATE INDEX IF NOT EXISTS idx_media_attachments_storage_key ON media_attachments(storage_key);
