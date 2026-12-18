-- Pending integration only.  Legacy Global history remains in ai_chat_messages.
CREATE TABLE ai_workspace_chat_messages (
    id SERIAL PRIMARY KEY,
    mission_id INTEGER NOT NULL REFERENCES missions(id) ON DELETE CASCADE,
    investigation_id INTEGER REFERENCES investigations(id) ON DELETE CASCADE,
    analyst_id INTEGER NOT NULL REFERENCES analyst_profiles(id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK (role IN ('user', 'assistant', 'tool')),
    content TEXT,
    tool_calls JSONB,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX ai_workspace_chat_case_history_idx
    ON ai_workspace_chat_messages (mission_id, investigation_id, created_at DESC, id DESC)
    WHERE investigation_id IS NOT NULL;
CREATE INDEX ai_workspace_chat_personal_history_idx
    ON ai_workspace_chat_messages (mission_id, analyst_id, created_at DESC, id DESC)
    WHERE investigation_id IS NULL;
