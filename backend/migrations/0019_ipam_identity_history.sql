-- Exact host matches exclude subnet containers when observations resolve assets.
CREATE OR REPLACE FUNCTION ipam_discovery_mapping_exact_host(network_text text, address inet)
RETURNS boolean AS $$
DECLARE
    candidate inet;
BEGIN
    candidate := network_text::inet;
    RETURN candidate = address
       AND masklen(candidate) = CASE family(address) WHEN 4 THEN 32 ELSE 128 END;
EXCEPTION WHEN invalid_text_representation THEN
    RETURN false;
END;
$$ LANGUAGE plpgsql IMMUTABLE STRICT;

-- Keep reusable IP/MAC identity transitions in the same transaction as the
-- inventory write. Actor fields are independent of assigned analyst fields.
CREATE OR REPLACE FUNCTION ipam_record_identity_change() RETURNS trigger AS $$
DECLARE
    changed_fields text[] := ARRAY[]::text[];
    actor_id_value integer;
    actor_name_value text;
    actor_email_value text;
BEGIN
    IF OLD.network IS DISTINCT FROM NEW.network THEN
        changed_fields := array_append(changed_fields, 'network');
    END IF;
    IF OLD.network_location IS DISTINCT FROM NEW.network_location THEN
        changed_fields := array_append(changed_fields, 'network_location');
    END IF;
    IF OLD.mac_address IS DISTINCT FROM NEW.mac_address THEN
        changed_fields := array_append(changed_fields, 'mac_address');
    END IF;
    IF cardinality(changed_fields) = 0 THEN
        RETURN NEW;
    END IF;

    actor_id_value := NULLIF(current_setting('metis.ipam_actor_id', true), '')::integer;
    actor_name_value := NULLIF(current_setting('metis.ipam_actor_name', true), '');
    actor_email_value := NULLIF(current_setting('metis.ipam_actor_email', true), '');
    INSERT INTO audit_log
        (action, category, actor_id, actor_name, actor_email, target_type, target_id,
         target_name, details)
    VALUES
        ('ipam_identity_changed', 'ipam', actor_id_value, actor_name_value, actor_email_value,
         'ipam_entry', NEW.id, NEW.network,
         jsonb_build_object(
             'changed_fields', changed_fields,
             'previous', jsonb_build_object(
                 'network', OLD.network, 'network_location', OLD.network_location,
                 'mac_address', OLD.mac_address,
                 'assigned_analyst_id', OLD.owner_analyst_id),
             'current', jsonb_build_object(
                 'network', NEW.network, 'network_location', NEW.network_location,
                 'mac_address', NEW.mac_address,
                 'assigned_analyst_id', NEW.owner_analyst_id)
         ));
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS ipam_record_identity_change ON ipam_entries;
CREATE TRIGGER ipam_record_identity_change
AFTER UPDATE OF network, network_location, mac_address ON ipam_entries
FOR EACH ROW EXECUTE FUNCTION ipam_record_identity_change();
