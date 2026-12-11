CREATE TABLE reports (
    id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    kind           TEXT NOT NULL CHECK (kind IN ('asset')),
    -- Asset hatne par report bachta hai, bas ye khaali ho jaata hai.
    asset_id       UUID REFERENCES assets(id) ON DELETE SET NULL,
    title          TEXT NOT NULL,
    html           TEXT NOT NULL,
    risk_score     INTEGER NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
    open_findings  INTEGER NOT NULL CHECK (open_findings >= 0),
    incident_count INTEGER NOT NULL CHECK (incident_count >= 0),
    generated_by   UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX reports_created_idx ON reports (created_at DESC);
CREATE INDEX reports_asset_idx ON reports (asset_id);