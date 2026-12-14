-- No scheduled work is enabled by this migration.
CREATE TABLE ipam_passive_schedule (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    enabled BOOLEAN NOT NULL DEFAULT FALSE,
    interval_minutes INTEGER NOT NULL CHECK (interval_minutes BETWEEN 15 AND 10080),
    time_range TEXT NOT NULL CHECK (time_range IN ('1h', '24h', '7d', '30d')),
    scan_level TEXT NOT NULL CHECK (scan_level IN ('quick', 'balanced', 'deep')),
    next_run_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_by TEXT
);

CREATE TABLE ipam_passive_schedule_runs (
    id BIGSERIAL PRIMARY KEY,
    started_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    finished_at TIMESTAMPTZ,
    status TEXT NOT NULL CHECK (status IN ('running', 'completed', 'partial', 'failed', 'interrupted')),
    settings JSONB NOT NULL,
    result JSONB,
    error TEXT
);
CREATE INDEX idx_ipam_passive_runs_started ON ipam_passive_schedule_runs (started_at DESC, id DESC);
