"""Fields binding an active-scan review to the inventory seen before probing."""

SCAN_SNAPSHOT_FIELDS = (
    "id", "network", "network_location", "mac_address", "system_name",
    "device_type", "os", "description", "criticality", "security_zone",
)


def scan_inventory_snapshot(entry):
    """Return no snapshot when the inventory projection is incomplete."""
    if not isinstance(entry, dict) or any(field not in entry for field in SCAN_SNAPSHOT_FIELDS):
        return None
    return {field: entry[field] for field in SCAN_SNAPSHOT_FIELDS}
