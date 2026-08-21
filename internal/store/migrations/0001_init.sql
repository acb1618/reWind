CREATE TABLE schema_version (
  version    INTEGER NOT NULL,
  applied_at TEXT    NOT NULL
);

CREATE TABLE snapshot (
  id          TEXT PRIMARY KEY,
  parent_id   TEXT REFERENCES snapshot(id),
  taken_at    TEXT NOT NULL,
  trigger     TEXT NOT NULL,
  label       TEXT,
  session_id  TEXT REFERENCES session(id),
  machine_id  TEXT NOT NULL,
  boot_id     TEXT NOT NULL,
  schema_ver  INTEGER NOT NULL,
  status      TEXT NOT NULL
);
CREATE INDEX snapshot_taken_at ON snapshot(taken_at);
CREATE INDEX snapshot_session  ON snapshot(session_id);
CREATE INDEX snapshot_label    ON snapshot(label) WHERE label IS NOT NULL;

CREATE TABLE facet (
  snapshot_id TEXT NOT NULL REFERENCES snapshot(id) ON DELETE CASCADE,
  kind        TEXT NOT NULL,
  status      TEXT NOT NULL,
  digest      TEXT NOT NULL,
  blob_oid    TEXT NOT NULL,
  item_count  INTEGER NOT NULL,
  duration_ms INTEGER NOT NULL,
  err         TEXT,
  PRIMARY KEY (snapshot_id, kind)
);
CREATE INDEX facet_digest ON facet(digest);

CREATE TABLE facet_item (
  digest   TEXT NOT NULL,
  item_key TEXT NOT NULL,
  attrs    TEXT NOT NULL,
  PRIMARY KEY (digest, item_key)
) WITHOUT ROWID;
CREATE INDEX facet_item_key ON facet_item(item_key);

CREATE TABLE session (
  id             TEXT PRIMARY KEY,
  origin         TEXT NOT NULL,
  label          TEXT,
  opened_at      TEXT NOT NULL,
  closed_at      TEXT,
  open_snapshot  TEXT NOT NULL,
  close_snapshot TEXT
);
CREATE INDEX session_opened_at ON session(opened_at);
