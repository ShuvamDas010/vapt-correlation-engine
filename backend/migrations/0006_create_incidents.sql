CREATE TABLE correlation_rules (
    id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    rule_key       TEXT NOT NULL UNIQUE,
    name           TEXT NOT NULL,
    description    TEXT NOT NULL,
    -- Engine ke code mein jo kism ke rules hain, unmein se ek.
    rule_type      TEXT NOT NULL
                   CHECK (rule_type IN ('bruteforce_success', 'bruteforce_attempt',
                                        'attack_on_vulnerable_asset')),
    enabled        BOOLEAN NOT NULL DEFAULT TRUE,
    -- Kitne minute ke andar ki ghatnayein ek hi hamla maani jaayein.
    window_minutes INTEGER NOT NULL CHECK (window_minutes BETWEEN 1 AND 1440),
    -- Kam se kam kitni ghatnayein (jaise galat logins) par rule lage.
    threshold      INTEGER NOT NULL CHECK (threshold BETWEEN 2 AND 1000),
    severity       TEXT NOT NULL
                   CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE incidents (
    id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    rule_key       TEXT NOT NULL,
    -- Asset hatne par incident bachta hai, bas ye khaali ho jaata hai.
    asset_id       UUID REFERENCES assets(id) ON DELETE SET NULL,
    title          TEXT NOT NULL,
    -- Ye incident kyun bana, saaf bhasha mein.
    explanation    TEXT NOT NULL,
    severity       TEXT NOT NULL
                   CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
    risk_score     INTEGER NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
    status         TEXT NOT NULL DEFAULT 'open'
                   CHECK (status IN ('open', 'investigating', 'resolved', 'false_positive')),
    source_ip      TEXT,
    username       TEXT,
    -- Wahi hamla dobara pakda jaye to naya incident nahi banta.
    dedup_key      TEXT NOT NULL UNIQUE,
    first_event_at TIMESTAMPTZ NOT NULL,
    last_event_at  TIMESTAMPTZ NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX incidents_status_idx ON incidents (status);
CREATE INDEX incidents_asset_idx ON incidents (asset_id);
CREATE INDEX incidents_last_event_idx ON incidents (last_event_at DESC);

CREATE TABLE incident_evidence (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    incident_id UUID NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    kind        TEXT NOT NULL CHECK (kind IN ('event', 'finding', 'scan')),
    -- Event, finding ya scan ki ID. Jaan boojhkar foreign key nahi hai: saboot ka
    -- saar niche `summary` mein bhi rehta hai, chahe asli cheez baad mein hat jaye.
    ref_id      UUID NOT NULL,
    occurred_at TIMESTAMPTZ NOT NULL,
    summary     TEXT NOT NULL,
    UNIQUE (incident_id, kind, ref_id)
);

CREATE INDEX incident_evidence_incident_idx ON incident_evidence (incident_id, occurred_at);