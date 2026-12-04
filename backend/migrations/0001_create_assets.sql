CREATE TABLE assets (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name        TEXT NOT NULL,
    ip_address  TEXT NOT NULL UNIQUE,
    hostname    TEXT,
    criticality TEXT NOT NULL DEFAULT 'medium'
                CHECK (criticality IN ('low', 'medium', 'high', 'critical')),
    description TEXT,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);