-- ARTEX Lite schema, version 1.
-- Ported from ARTEX db/schema.sql (PostgreSQL) to SQLite: JSONB -> JSON text,
-- arrays -> rows, TIMESTAMPTZ -> INTEGER unix milliseconds. One engagement
-- replaces ARTEX's task + exploration + company-scoped asset graph.

CREATE TABLE engagement (
    id          INTEGER PRIMARY KEY,
    name        TEXT    NOT NULL UNIQUE,
    mode        TEXT    NOT NULL DEFAULT 'engagement' CHECK (mode IN ('engagement','lab')),
    goal        TEXT    NOT NULL DEFAULT '',
    state       TEXT    NOT NULL DEFAULT 'draft' CHECK (state IN ('draft','running','paused','done')),
    created_at  INTEGER NOT NULL
);

-- Scope rules as they were when the engagement ran (the TOML file is the source;
-- this copy is the record).
CREATE TABLE scope_rule (
    engagement_id INTEGER NOT NULL REFERENCES engagement(id) ON DELETE CASCADE,
    kind          TEXT    NOT NULL CHECK (kind IN ('include','exclude')),
    value         TEXT    NOT NULL,
    PRIMARY KEY (engagement_id, kind, value)
);

-- Asset graph, per engagement. key is the normalized identity (host, ip, host:port, URL).
CREATE TABLE asset (
    id            INTEGER PRIMARY KEY,
    engagement_id INTEGER NOT NULL REFERENCES engagement(id) ON DELETE CASCADE,
    type          TEXT    NOT NULL CHECK (type IN ('root_domain','subdomain','ip','service','app','endpoint')),
    key           TEXT    NOT NULL,
    parent_id     INTEGER REFERENCES asset(id) ON DELETE SET NULL,
    data          TEXT    NOT NULL DEFAULT '{}' CHECK (json_valid(data)),
    created_at    INTEGER NOT NULL,
    UNIQUE (engagement_id, type, key)
);

-- Exploration graph. Kinds and per-kind states match ARTEX ck_node_state.
CREATE TABLE node (
    id             INTEGER PRIMARY KEY,
    engagement_id  INTEGER NOT NULL REFERENCES engagement(id) ON DELETE CASCADE,
    kind           TEXT    NOT NULL CHECK (kind IN ('begin','goal','intent','fact','finding','hint','digest')),
    state          TEXT    NOT NULL,
    payload        TEXT    NOT NULL DEFAULT '{}' CHECK (json_valid(payload)),
    priority       INTEGER NOT NULL DEFAULT 0,
    origin         TEXT,
    owner          TEXT,
    blocked_reason TEXT,
    not_before     INTEGER,            -- intent is not ready before this time (ms)
    claim_token    TEXT,               -- fencing token of the current claim
    heartbeat_at   INTEGER,            -- claimer's latest heartbeat (ms)
    created_at     INTEGER NOT NULL,
    updated_at     INTEGER NOT NULL,
    completed_at   INTEGER,
    CHECK (
        (kind='begin'   AND state IN ('open')) OR
        (kind='intent'  AND state IN ('open','running','paused','done','blocked','exhausted','stopped','deleted')) OR
        (kind='goal'    AND state IN ('open','met','abandoned')) OR
        (kind='fact'    AND state IN ('confirmed','dismissed','origin')) OR
        (kind='finding' AND state IN ('confirmed','dismissed')) OR
        (kind='hint'    AND state IN ('active','consumed')) OR
        (kind='digest'  AND state IN ('active','superseded'))
    ),
    CHECK ((state = 'running') = (claim_token IS NOT NULL))
);
CREATE INDEX node_frontier ON node (engagement_id, kind, state, priority DESC, id);

CREATE TABLE edge (
    engagement_id INTEGER NOT NULL REFERENCES engagement(id) ON DELETE CASCADE,
    src_id        INTEGER NOT NULL REFERENCES node(id) ON DELETE CASCADE,
    dst_id        INTEGER NOT NULL REFERENCES node(id) ON DELETE CASCADE,
    rel           TEXT    NOT NULL CHECK (rel IN ('spawns','derived_from','yields','proves','covers')),
    created_at    INTEGER NOT NULL,
    PRIMARY KEY (src_id, rel, dst_id),
    CHECK (src_id <> dst_id)
);
CREATE INDEX edge_dst ON edge (dst_id);

CREATE TABLE anchor (
    node_id  INTEGER NOT NULL REFERENCES node(id) ON DELETE CASCADE,
    asset_id INTEGER NOT NULL REFERENCES asset(id) ON DELETE CASCADE,
    PRIMARY KEY (node_id, asset_id)
);

-- One recorded request/response. Bodies live in content-addressed files; the
-- columns hold their sha256.
CREATE TABLE exchange (
    id            INTEGER PRIMARY KEY,
    engagement_id INTEGER NOT NULL REFERENCES engagement(id) ON DELETE CASCADE,
    node_id       INTEGER REFERENCES node(id) ON DELETE SET NULL,
    source        TEXT    NOT NULL CHECK (source IN ('http','browser','exec')),
    method        TEXT    NOT NULL DEFAULT '',
    url           TEXT    NOT NULL DEFAULT '',
    host          TEXT    NOT NULL DEFAULT '',
    status        INTEGER,
    req_headers   TEXT    NOT NULL DEFAULT '{}' CHECK (json_valid(req_headers)),
    resp_headers  TEXT    NOT NULL DEFAULT '{}' CHECK (json_valid(resp_headers)),
    req_body_sha  TEXT,
    resp_body_sha TEXT,
    started_at    INTEGER NOT NULL,
    duration_ms   INTEGER
);
CREATE INDEX exchange_host ON exchange (engagement_id, host);

CREATE TABLE finding (
    id            INTEGER PRIMARY KEY,
    engagement_id INTEGER NOT NULL REFERENCES engagement(id) ON DELETE CASCADE,
    node_id       INTEGER REFERENCES node(id) ON DELETE SET NULL,
    title         TEXT    NOT NULL,
    severity      TEXT    NOT NULL CHECK (severity IN ('info','low','medium','high','critical')),
    status        TEXT    NOT NULL DEFAULT 'candidate' CHECK (status IN ('candidate','verified','dismissed')),
    fingerprint   TEXT    NOT NULL,
    description   TEXT    NOT NULL DEFAULT '',
    created_at    INTEGER NOT NULL,
    UNIQUE (engagement_id, fingerprint)
);

-- Proof: a finding is 'verified' only when every bound quote occurs verbatim in
-- its exchange (checked in code, as in ARTEX evidence/).
CREATE TABLE finding_evidence (
    finding_id  INTEGER NOT NULL REFERENCES finding(id) ON DELETE CASCADE,
    exchange_id INTEGER NOT NULL REFERENCES exchange(id) ON DELETE CASCADE,
    quote       TEXT    NOT NULL DEFAULT '',
    PRIMARY KEY (finding_id, exchange_id, quote)
);

-- Every tool call and the guard's decision. prev_hash/hash chain the rows so
-- an edited or deleted row is detectable.
CREATE TABLE tool_call (
    id            INTEGER PRIMARY KEY,
    engagement_id INTEGER NOT NULL REFERENCES engagement(id) ON DELETE CASCADE,
    node_id       INTEGER REFERENCES node(id) ON DELETE SET NULL,
    tool          TEXT    NOT NULL,
    input         TEXT    NOT NULL DEFAULT '{}' CHECK (json_valid(input)),
    decision      TEXT    NOT NULL CHECK (decision IN ('allow','deny','ask')),
    decided_by    TEXT    NOT NULL CHECK (decided_by IN ('scope','rule','human','system')),
    reason        TEXT    NOT NULL DEFAULT '',
    output_sha    TEXT,
    started_at    INTEGER NOT NULL,
    finished_at   INTEGER,
    prev_hash     TEXT    NOT NULL,
    hash          TEXT    NOT NULL UNIQUE
);

CREATE TABLE llm_usage (
    id            INTEGER PRIMARY KEY,
    engagement_id INTEGER NOT NULL REFERENCES engagement(id) ON DELETE CASCADE,
    node_id       INTEGER REFERENCES node(id) ON DELETE SET NULL,
    model         TEXT    NOT NULL,
    input_tokens  INTEGER NOT NULL DEFAULT 0,
    output_tokens INTEGER NOT NULL DEFAULT 0,
    cache_read_tokens INTEGER NOT NULL DEFAULT 0, -- part of input_tokens served from the provider's cache
    at            INTEGER NOT NULL
);

CREATE TABLE setting (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
