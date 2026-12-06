CREATE TABLE scans (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    asset_id        UUID NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    -- Scan ke waqt ka IP. Asset ka IP baad mein badal sakta hai.
    target_ip       TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending', 'running', 'completed', 'failed')),
    requested_by    UUID REFERENCES users(id) ON DELETE SET NULL,
    error_message   TEXT,
    nmap_version    TEXT,
    elapsed_seconds DOUBLE PRECISION,
    host_state      TEXT,
    -- Nmap ne jo ports list nahi kiye (jaise "96 filtered") unki ginti.
    ports_not_shown INTEGER NOT NULL DEFAULT 0,
    not_shown_state TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at      TIMESTAMPTZ,
    finished_at     TIMESTAMPTZ
);

CREATE INDEX scans_asset_id_idx ON scans (asset_id);
CREATE INDEX scans_created_at_idx ON scans (created_at DESC);

CREATE TABLE scan_ports (
    id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_id          UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    port             INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
    protocol         TEXT NOT NULL,
    state            TEXT NOT NULL,
    service          TEXT,
    product          TEXT,
    version          TEXT,
    extra_info       TEXT,
    -- "probed" (asli jaanch) ya "table" (sirf port number se andaza).
    detection_method TEXT,
    confidence       SMALLINT CHECK (confidence BETWEEN 0 AND 10),
    UNIQUE (scan_id, protocol, port)
);