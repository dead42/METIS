-- Administrator edits to AI prompts. The original text of every prompt stays
-- in the application code, so removing a row here restores the original.
CREATE TABLE IF NOT EXISTS ai_prompt_overrides (
    id SERIAL PRIMARY KEY,
    prompt_key TEXT NOT NULL UNIQUE,
    prompt_text TEXT NOT NULL,
    updated_by TEXT,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Every save, reset, and restore, so an earlier edit can be brought back.
-- prompt_text is NULL for a reset to the original.
CREATE TABLE IF NOT EXISTS ai_prompt_versions (
    id SERIAL PRIMARY KEY,
    prompt_key TEXT NOT NULL,
    prompt_text TEXT,
    action TEXT NOT NULL,
    changed_by TEXT,
    changed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_ai_prompt_versions_key ON ai_prompt_versions (prompt_key, changed_at DESC);
