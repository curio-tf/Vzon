-- Per-device E2EE request limits. One row per device/route bucket is updated
-- atomically, so this table stays bounded instead of accumulating request logs.
CREATE TABLE IF NOT EXISTS e2ee_rate_limits (
  bucket_key TEXT PRIMARY KEY NOT NULL,
  window_started_at INTEGER NOT NULL,
  request_count INTEGER NOT NULL CHECK (request_count >= 1)
);
