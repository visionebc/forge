-- TLS trust store (0.6.0): extra CAs every outbound connection accepts on top of the
-- bundled public roots. New table only = additive (an older binary ignores it).
CREATE TABLE IF NOT EXISTS trusted_cas (
    id          uuid PRIMARY KEY,
    name        text NOT NULL UNIQUE,
    pem         text NOT NULL,
    fingerprint text NOT NULL UNIQUE,          -- sha256 of the DER, hex
    subject     text NOT NULL,
    issuer      text NOT NULL,
    role        text NOT NULL CHECK (role IN ('root','intermediate')),
    not_before  timestamptz NOT NULL,
    not_after   timestamptz NOT NULL,
    enabled     boolean NOT NULL DEFAULT true,
    note        text NOT NULL DEFAULT '',
    added_by    text NOT NULL DEFAULT '',
    created_at  timestamptz NOT NULL DEFAULT now()
);
