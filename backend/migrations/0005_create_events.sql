CREATE TABLE events (
    id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    -- Source, asset aur raw text ka SHA-256. Ek hi event do baar save nahi hota.
    fingerprint    TEXT NOT NULL UNIQUE,
    event_time     TIMESTAMPTZ NOT NULL,
    received_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- Kaun sa parser: "linux-auth", "json", ...
    source         TEXT NOT NULL,
    -- Kis machine ka log tha.
    host           TEXT,
    -- Asset hatne par events bachte hain, bas ye khaali ho jaata hai.
    asset_id       UUID REFERENCES assets(id) ON DELETE SET NULL,
    source_ip      TEXT,
    destination_ip TEXT,
    username       TEXT,
    event_type     TEXT NOT NULL
                   CHECK (event_type IN ('auth_failure', 'auth_success', 'invalid_user',
                                         'logout', 'privilege_escalation', 'account_change',
                                         'service_change', 'network_connection',
                                         'web_request', 'error', 'other')),
    severity       TEXT NOT NULL
                   CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
    description    TEXT NOT NULL,
    raw_event      TEXT NOT NULL
);

CREATE INDEX events_time_idx ON events (event_time DESC);
CREATE INDEX events_asset_time_idx ON events (asset_id, event_time DESC);
CREATE INDEX events_source_ip_idx ON events (source_ip);
CREATE INDEX events_type_idx ON events (event_type);