-- Общая база BoxCount. Удалённые записи остаются с data = NULL, прошлые версии хранит history.
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v INTEGER NOT NULL);
INSERT OR IGNORE INTO meta (k, v) VALUES ('rev', 0);
CREATE TABLE IF NOT EXISTS docs (c TEXT NOT NULL, id TEXT NOT NULL, data TEXT, rev INTEGER NOT NULL, PRIMARY KEY (c, id));
CREATE INDEX IF NOT EXISTS docs_rev ON docs (rev);
CREATE TABLE IF NOT EXISTS history (n INTEGER PRIMARY KEY AUTOINCREMENT, c TEXT NOT NULL, id TEXT NOT NULL, data TEXT, rev INTEGER NOT NULL, replaced_at TEXT NOT NULL DEFAULT (datetime('now')));
