CREATE OR REPLACE FUNCTION ipam_safe_inet(value text) RETURNS inet AS $$
BEGIN
    IF position(':' in split_part(value, '/', 1)) = 0
       AND split_part(value, '/', 1) !~ '^([0-9]{1,3}\.){3}[0-9]{1,3}$' THEN
        RETURN NULL;
    END IF;
    RETURN value::inet;
EXCEPTION WHEN invalid_text_representation OR invalid_parameter_value THEN
    RETURN NULL;
END;
$$ LANGUAGE plpgsql IMMUTABLE STRICT PARALLEL SAFE;

CREATE INDEX IF NOT EXISTS idx_ipam_explorer_location
    ON ipam_entries ((COALESCE(NULLIF(network_location, ''), 'Unknown')));
CREATE INDEX IF NOT EXISTS idx_ipam_explorer_network
    ON ipam_entries USING gist (ipam_safe_inet(network) inet_ops);
