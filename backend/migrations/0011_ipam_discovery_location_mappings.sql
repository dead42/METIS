CREATE TABLE IF NOT EXISTS ipam_discovery_location_mappings (
    id SERIAL PRIMARY KEY,
    data_source_id INTEGER NOT NULL REFERENCES external_data_sources(id) ON DELETE CASCADE,
    subnet CIDR NOT NULL,
    network_location TEXT NOT NULL REFERENCES ipam_locations(name) ON UPDATE CASCADE ON DELETE RESTRICT,
    UNIQUE (data_source_id, subnet, network_location)
);

ALTER TABLE ipam_discoveries ADD COLUMN IF NOT EXISTS location_status TEXT NOT NULL DEFAULT 'unverified';
ALTER TABLE ipam_discoveries ADD COLUMN IF NOT EXISTS network_location TEXT;
ALTER TABLE ipam_discoveries ADD COLUMN IF NOT EXISTS accepted_network_location TEXT;
UPDATE ipam_discoveries SET suggested_fields = suggested_fields - 'network_location'
WHERE suggested_fields ? 'network_location';
