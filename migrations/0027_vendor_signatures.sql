-- 0.36.0: Fortinet's own signatures, as SATOM reads them from the FortiWebs, FortiGates and FortiADCs (GET /api/v1/forge/signatures).
CREATE TABLE vendor_devices (
    device_id   uuid PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
    catalogue   text NOT NULL DEFAULT '',          -- which signatures it has; '' = SATOM has no list of it
    versions    jsonb NOT NULL DEFAULT '{}',       -- {"ips": "36.00216", "web": "1.00002"}
    db_date     timestamptz,
    read_at     timestamptz,                       -- when SATOM read the device
    licensed    boolean,                           -- NULL = the device does not say
    error       text NOT NULL DEFAULT '',
    synced_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX vendor_devices_catalogue ON vendor_devices (catalogue);
-- One copy per catalogue, however many devices have it.
CREATE TABLE vendor_signatures (
    catalogue   text NOT NULL,
    family      text NOT NULL CHECK (family IN ('ips','web')),
    sig_id      text NOT NULL,
    name        text NOT NULL,
    severity    text NOT NULL DEFAULT '',
    action      text NOT NULL DEFAULT '',
    enabled     boolean NOT NULL DEFAULT true,     -- Fortinet ships it switched on
    category    text NOT NULL DEFAULT '',
    location    text NOT NULL DEFAULT '',
    os          text NOT NULL DEFAULT '',
    application text NOT NULL DEFAULT '',
    service     text NOT NULL DEFAULT '',
    date        date,
    description text NOT NULL DEFAULT '',
    cves        text[] NOT NULL DEFAULT '{}',
    PRIMARY KEY (catalogue, family, sig_id)
);
CREATE INDEX vendor_signatures_cves ON vendor_signatures USING gin (cves);
ALTER TABLE integrations ADD COLUMN signatures_error text NOT NULL DEFAULT '';
