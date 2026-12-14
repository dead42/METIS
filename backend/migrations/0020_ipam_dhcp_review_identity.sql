-- Preserve review identity across backup/merge without relying on local IDs.
ALTER TABLE ipam_dhcp_reviews
    ADD COLUMN review_key UUID NOT NULL DEFAULT gen_random_uuid();
ALTER TABLE ipam_dhcp_reviews
    ADD CONSTRAINT ipam_dhcp_reviews_review_key_unique UNIQUE (review_key);

CREATE TABLE ipam_dhcp_review_tombstones (
    id BIGSERIAL PRIMARY KEY,
    review_key UUID NOT NULL UNIQUE,
    deleted_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

UPDATE audit_log
SET details = (CASE WHEN jsonb_typeof(details) = 'object' THEN details
                    ELSE jsonb_build_object('legacy_details', details) END)
              || jsonb_build_object('_dhcp_event_key', gen_random_uuid()::text)
WHERE action IN ('dhcp_review_apply', 'dhcp_review_dismiss', 'dhcp_review_delete',
                 'dhcp_review_identity_update');

UPDATE audit_log a
SET details = a.details || jsonb_build_object('_dhcp_review_key', r.review_key::text)
FROM ipam_dhcp_reviews r
WHERE (a.action IN ('dhcp_review_apply', 'dhcp_review_dismiss', 'dhcp_review_delete')
       AND a.target_type = 'dhcp_review' AND a.target_id = r.id)
   OR (a.action = 'dhcp_review_identity_update'
       AND a.details->>'review_id' = r.id::text);

CREATE UNIQUE INDEX ipam_dhcp_review_audit_event_key
ON audit_log ((details->>'_dhcp_event_key'))
WHERE action IN ('dhcp_review_apply', 'dhcp_review_dismiss', 'dhcp_review_delete',
                 'dhcp_review_identity_update');

CREATE FUNCTION ipam_dhcp_review_audit_key() RETURNS trigger AS $$
DECLARE
    referenced_review_key UUID;
BEGIN
    IF NEW.action IN ('dhcp_review_apply', 'dhcp_review_dismiss', 'dhcp_review_delete',
                      'dhcp_review_identity_update') THEN
        IF NEW.details IS NULL THEN NEW.details := '{}'::jsonb; END IF;
        IF jsonb_typeof(NEW.details) <> 'object' THEN
            RAISE EXCEPTION 'DHCP review audit details must be an object';
        END IF;
        IF NEW.details ? '_dhcp_event_key' THEN
            IF NEW.details->>'_dhcp_event_key' IS NULL THEN
                RAISE EXCEPTION 'DHCP review audit identity cannot be null';
            END IF;
            NEW.details := jsonb_set(
                NEW.details, '{_dhcp_event_key}',
                to_jsonb(((NEW.details->>'_dhcp_event_key')::uuid)::text));
        ELSE
            NEW.details := NEW.details || jsonb_build_object('_dhcp_event_key', gen_random_uuid()::text);
        END IF;
        SELECT review_key INTO referenced_review_key FROM ipam_dhcp_reviews
        WHERE id = CASE WHEN NEW.action = 'dhcp_review_identity_update'
                        THEN (NEW.details->>'review_id')::bigint ELSE NEW.target_id END;
        IF NEW.details ? '_dhcp_review_key' THEN
            IF NEW.details->>'_dhcp_review_key' IS NULL OR
               (referenced_review_key IS NOT NULL AND referenced_review_key IS DISTINCT FROM
                (NEW.details->>'_dhcp_review_key')::uuid) THEN
                RAISE EXCEPTION 'DHCP review audit identity does not match the review';
            END IF;
            NEW.details := jsonb_set(
                NEW.details, '{_dhcp_review_key}',
                to_jsonb(((NEW.details->>'_dhcp_review_key')::uuid)::text));
        ELSIF referenced_review_key IS NOT NULL THEN
            NEW.details := NEW.details || jsonb_build_object('_dhcp_review_key', referenced_review_key::text);
        END IF;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER ipam_dhcp_review_audit_key
BEFORE INSERT ON audit_log FOR EACH ROW EXECUTE FUNCTION ipam_dhcp_review_audit_key();
