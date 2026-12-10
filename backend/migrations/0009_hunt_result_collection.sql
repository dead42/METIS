-- Provenance for hunt detection results gathered automatically from a data
-- source (source, window, indicators, counts). NULL for results typed by an analyst.
ALTER TABLE hunt_detection_results ADD COLUMN IF NOT EXISTS collection JSONB;
