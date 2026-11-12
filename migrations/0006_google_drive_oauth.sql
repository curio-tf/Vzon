-- Per-user Google Drive OAuth connection for isolated test integration.
-- OAuth state is single-use and expires after ten minutes.
CREATE TABLE IF NOT EXISTS google_drive_oauth_states (
  id TEXT PRIMARY KEY NOT NULL,
  user_id TEXT NOT NULL,
  state_hash TEXT NOT NULL UNIQUE,
  code_verifier TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  used_at TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_google_drive_oauth_states_expiry
  ON google_drive_oauth_states(expires_at);

CREATE TABLE IF NOT EXISTS google_drive_connections (
  user_id TEXT PRIMARY KEY NOT NULL,
  encrypted_tokens TEXT NOT NULL,
  token_type TEXT NOT NULL DEFAULT 'Bearer',
  scope TEXT NOT NULL,
  google_email TEXT,
  connected_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);
