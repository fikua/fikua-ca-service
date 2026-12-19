-- The register of certificates (fikua-docs ADR 0024, section 7). The tables are
-- created in the role's own schema: its search_path names it.

CREATE TABLE authorities (
    id          text    PRIMARY KEY,             -- <provider>/<folder>, e.g. sandbox-qtsp/ca-seals
    root        boolean NOT NULL,                -- operated offline: this service never signs with it
    certificate bytea   NOT NULL,
    crl_number  bigint  NOT NULL CHECK (crl_number > 0),
    crl         bytea   NOT NULL                 -- the last one issued, DER
);

CREATE TABLE certificates (
    sha256            bytea       PRIMARY KEY CHECK (length(sha256) = 32),
    authority         text        REFERENCES authorities, -- NULL: not issued by this PKI, only registered
    serial            text        NOT NULL CHECK (serial ~ '^([0-9A-F]{2})+$'),
    issuer            text        NOT NULL,
    subject           text        NOT NULL,
    not_before        timestamptz NOT NULL,
    not_after         timestamptz NOT NULL,
    profile           text        NOT NULL CHECK (profile <> ''),
    holder            text        NOT NULL,      -- who has the key; empty when it is not known
    approved_by       text        NOT NULL CHECK (approved_by <> ''),
    csr_sha256        bytea       CHECK (length(csr_sha256) = 32),
    certificate       bytea       NOT NULL,
    recorded_at       timestamptz NOT NULL DEFAULT now(),
    revoked_at        timestamptz,
    revocation_reason text,
    revoked_by        text,
    UNIQUE (authority, serial),
    CHECK (num_nulls(revoked_at, revocation_reason, revoked_by) IN (0, 3)),
    CHECK (authority IS NOT NULL OR revoked_at IS NULL)
);
