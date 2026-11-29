CREATE TABLE IF NOT EXISTS records (
  kind       TEXT    NOT NULL,
  id         TEXT    NOT NULL,
  data       TEXT    NOT NULL,
  updated    INTEGER NOT NULL,
  updated_by TEXT,
  PRIMARY KEY (kind, id)
);
