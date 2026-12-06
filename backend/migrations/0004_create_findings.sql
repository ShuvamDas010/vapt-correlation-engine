CREATE TABLE findings (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    asset_id      UUID NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    -- Kis scan mein pehli baar dikha, aur sabse haal mein kis mein dikha.
    first_scan_id UUID REFERENCES scans(id) ON DELETE SET NULL,
    last_scan_id  UUID REFERENCES scans(id) ON DELETE SET NULL,
    -- Kahan se aaya: "exposure-rules" (hamare rules) ya baad mein "openvas" jaise scanner.
    source        TEXT NOT NULL,
    rule_id       TEXT NOT NULL,
    title         TEXT NOT NULL,
    description   TEXT NOT NULL,
    severity      TEXT NOT NULL
                  CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
    cvss_score    DOUBLE PRECISION CHECK (cvss_score BETWEEN 0 AND 10),
    cve_id        TEXT CHECK (cve_id ~ '^CVE-[0-9]{4}-[0-9]{4,}$'),
    -- potential: sirf andaza ya exposure. confirmed: scanner ne pakka kiya.
    certainty     TEXT NOT NULL DEFAULT 'potential'
                  CHECK (certainty IN ('potential', 'confirmed')),
    status        TEXT NOT NULL DEFAULT 'open'
                  CHECK (status IN ('open', 'resolved', 'accepted')),
    -- 0 aur '' ka matlab: kisi khaas port se nahi jura (poore asset ka finding).
    port          INTEGER NOT NULL DEFAULT 0 CHECK (port BETWEEN 0 AND 65535),
    protocol      TEXT NOT NULL DEFAULT '',
    evidence      TEXT NOT NULL,
    remediation   TEXT NOT NULL,
    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- Ek hi cheez do baar nahi: wahi asset, source, rule, port aur protocol.
    UNIQUE (asset_id, source, rule_id, port, protocol)
);

CREATE INDEX findings_asset_id_idx ON findings (asset_id);
CREATE INDEX findings_status_idx ON findings (status);