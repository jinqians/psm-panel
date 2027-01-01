CREATE TABLE IF NOT EXISTS external_sources (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL UNIQUE,
  url_enc TEXT NOT NULL,
  cache_enc TEXT,
  cached_at INTEGER,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
ALTER TABLE subscriptions ADD COLUMN orchestration TEXT;
