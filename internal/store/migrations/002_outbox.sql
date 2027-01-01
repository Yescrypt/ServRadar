-- The outbox of 001 was never used, its new form is needed. Nor was scans.
DROP TABLE outbox;
DROP TABLE scans;

-- A message that waits to be sent. It is deleted once it is sent.
CREATE TABLE outbox (
    id          INTEGER PRIMARY KEY,
    key         TEXT NOT NULL UNIQUE, -- the same news waits only once
    priority    INTEGER NOT NULL,     -- the lower, the more urgent
    payload     TEXT NOT NULL,
    attempts    INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    created_at  INTEGER NOT NULL,
    next_try_at INTEGER NOT NULL
) STRICT;

ALTER TABLE findings ADD COLUMN resolved_at INTEGER; -- NULL unless resolved
