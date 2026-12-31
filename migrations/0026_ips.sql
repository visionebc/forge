-- 0.35.0: what the IPS of each FortiGate does with each CVE, as its SATOM reads it (GET /api/v1/forge/ips).
CREATE TABLE ips_devices (
    device_id   uuid PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
    read_at     timestamptz,                       -- when SATOM read the FortiGate
    error       text NOT NULL DEFAULT '',          -- why its last reading failed
    db_version  text NOT NULL DEFAULT '',
    db_date     timestamptz,
    db_old      boolean NOT NULL DEFAULT true,
    licensed    boolean NOT NULL DEFAULT false,
    revision    text NOT NULL DEFAULT '',          -- the detail is fetched again only when it changes
    zones       jsonb NOT NULL DEFAULT '[]',       -- [[{network, policies, gaps}]], shared by the CVEs
    synced_at   timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE ips_coverage (
    device_id   uuid NOT NULL REFERENCES ips_devices(device_id) ON DELETE CASCADE,
    cve_id      text NOT NULL,
    state       text NOT NULL CHECK (state IN ('block','detect','unused')),
    next        text NOT NULL,
    zone        integer,                           -- index into ips_devices.zones
    signatures  jsonb NOT NULL DEFAULT '[]',
    PRIMARY KEY (device_id, cve_id)
);
CREATE INDEX ips_coverage_cve ON ips_coverage (cve_id);
ALTER TABLE integrations ADD COLUMN ips_error text NOT NULL DEFAULT '';
