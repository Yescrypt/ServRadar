-- All times are UTC, stored as INTEGER unix seconds.

-- Language, owner, setup finished.
CREATE TABLE settings (
    key   TEXT NOT NULL PRIMARY KEY,
    value TEXT NOT NULL
) STRICT;

CREATE TABLE findings (
    fingerprint       TEXT NOT NULL PRIMARY KEY,
    kind              TEXT NOT NULL,
    severity          TEXT NOT NULL CHECK (severity IN ('red', 'yellow', 'grey')),
    project_id        TEXT NOT NULL, -- '' when the finding belongs to no project
    subject           TEXT NOT NULL,
    data_json         TEXT NOT NULL,
    status            TEXT NOT NULL CHECK (status IN ('open', 'snoozed', 'ignored', 'resolved')),
    first_seen        INTEGER NOT NULL,
    last_seen         INTEGER NOT NULL,
    snoozed_until     INTEGER,
    notified_severity TEXT CHECK (notified_severity IN ('red', 'yellow', 'grey')),
    message_id        INTEGER,
    -- Without an end time a snoozed red finding would stay silent forever.
    CHECK (status <> 'snoozed' OR snoozed_until IS NOT NULL)
) STRICT;

-- No foreign key to findings: an old button must survive its finding.
CREATE TABLE callbacks (
    id          TEXT NOT NULL PRIMARY KEY, -- random
    fingerprint TEXT NOT NULL,
    action      TEXT NOT NULL,
    created_at  INTEGER NOT NULL,
    used_at     INTEGER -- NULL until used
) STRICT;

CREATE TABLE outbox (
    id           INTEGER PRIMARY KEY,
    priority     INTEGER NOT NULL,
    payload_json TEXT NOT NULL,
    attempts     INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    next_try_at  INTEGER NOT NULL,
    sent_at      INTEGER -- NULL until sent
) STRICT;

CREATE TABLE feed_cache (
    key        TEXT NOT NULL PRIMARY KEY,
    body       BLOB NOT NULL,
    etag       TEXT NOT NULL DEFAULT '',
    fetched_at INTEGER NOT NULL
) STRICT;

CREATE TABLE known_ports (
    proto      TEXT NOT NULL,
    address    TEXT NOT NULL,
    port       INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
    process    TEXT NOT NULL,
    first_seen INTEGER NOT NULL,
    PRIMARY KEY (proto, address, port, process)
) STRICT;

CREATE TABLE scans (
    id          INTEGER PRIMARY KEY,
    kind        TEXT NOT NULL,
    started_at  INTEGER NOT NULL,
    finished_at INTEGER, -- NULL while running
    ok          INTEGER NOT NULL DEFAULT 0 CHECK (ok IN (0, 1)),
    note        TEXT NOT NULL DEFAULT ''
) STRICT;
