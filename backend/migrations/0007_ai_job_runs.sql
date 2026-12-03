-- Records each background or analyst-requested AI job (automatic triage,
-- briefing refresh, scheduled digest) so a failed or skipped run is visible
-- instead of only appearing in the server log.
CREATE TABLE IF NOT EXISTS ai_job_runs (
    id SERIAL PRIMARY KEY,
    job_type TEXT NOT NULL,
    investigation_id INTEGER REFERENCES investigations(id) ON DELETE CASCADE,
    status TEXT NOT NULL DEFAULT 'running',
    detail TEXT,
    triggered_by TEXT,
    started_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    finished_at TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_ai_job_runs_started ON ai_job_runs (started_at DESC);
CREATE INDEX IF NOT EXISTS idx_ai_job_runs_investigation ON ai_job_runs (investigation_id, job_type);
