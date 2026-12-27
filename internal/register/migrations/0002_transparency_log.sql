-- The transparency log of the access certificates. Nothing changes or deletes
-- an entry: the tree would no longer agree with the signed ones.

CREATE TABLE log_entries (
    position        bigint      PRIMARY KEY CHECK (position >= 0),
    logged_at       timestamptz NOT NULL,       -- to the millisecond: it is signed
    issuer_key_hash bytea       NOT NULL CHECK (length(issuer_key_hash) = 32),
    tbs             bytea       NOT NULL
);
