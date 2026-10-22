from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional

VALID_DEVICE_TYPES = {'Server', 'Client', 'Router', 'Switch', 'Firewall', 'Access Point', 'Printer', 'Mobile Device'}
VALID_OS_TYPES = {'Windows', 'Linux', 'MacOS', 'Palo Alto', 'Cisco', 'Cisco IOS', 'Cisco IOS-XE', 'Cisco NX-OS', 'Junos', 'FortiOS', 'Arista EOS', 'Vsphere', 'Other'}
_DEVICE_TYPE_CI_MAP = {v.lower(): v for v in VALID_DEVICE_TYPES}
_OS_TYPE_CI_MAP = {v.lower(): v for v in VALID_OS_TYPES}
_UNKNOWN_SENTINELS = {'unknown', 'n/a', 'na', '-', '?', 'none', 'null'}


def _canonicalize_identity_value(key: str, value: Any) -> Any:
    if value is None or value == '':
        return None
    if not isinstance(value, str):
        return value
    stripped = value.strip()
    if not stripped:
        return None
    lowered = stripped.lower()
    if lowered in _UNKNOWN_SENTINELS:
        return None
    if key == 'device_type':
        return _DEVICE_TYPE_CI_MAP.get(lowered, stripped)
    if key == 'os':
        return _OS_TYPE_CI_MAP.get(lowered, stripped)
    if key == 'mac_address':
        return stripped.upper()
    return stripped


SCAN_LEVEL_DEFINITIONS = {
    'quick': {
        'label': 'Quick',
        'description': 'Fast triage for urgent but low-risk situations.',
        'max_enrich': 40,
        'batch_size': 5,
        'topology_max_nodes': 250,
    },
    'balanced': {
        'label': 'Balanced',
        'description': 'Default routine scan for everyday investigations.',
        'max_enrich': 100,
        'batch_size': 10,
        'topology_max_nodes': 500,
    },
    'deep': {
        'label': 'Deep',
        'description': 'Comprehensive scan for major incidents or high-value targets.',
        'max_enrich': 250,
        'batch_size': 15,
        'topology_max_nodes': 1000,
    },
}


def resolve_scan_level_config(scan_level: str | None, default_max_enrich: int | None = None) -> Dict[str, Any]:
    """Resolve the scan depth configuration for discovery scans."""
    normalized = (scan_level or 'balanced').strip().lower()
    config = SCAN_LEVEL_DEFINITIONS.get(normalized, SCAN_LEVEL_DEFINITIONS['balanced'])

    max_enrich = config['max_enrich']
    if default_max_enrich is not None:
        try:
            requested_max = int(default_max_enrich)
        except (TypeError, ValueError):
            requested_max = None
        if requested_max is not None and requested_max > 0:
            if normalized == 'quick':
                max_enrich = min(config['max_enrich'], requested_max)
            else:
                max_enrich = max(config['max_enrich'], min(requested_max, 500))

    return {
        **config,
        'key': normalized if normalized in SCAN_LEVEL_DEFINITIONS else 'balanced',
        'max_enrich': min(max_enrich, 500),
    }


def summarize_active_scan_device_identity(result: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Extract the most useful device metadata from a scan result payload.

    The active-scan collector can report identity fields in different shapes; this
    normalizes common names so they can safely enrich an IPAM entry without
    populating random or duplicate keys.
    """
    payload = result or {}
    if not isinstance(payload, dict):
        return {}

    candidates: list[Dict[str, Any]] = []
    seen: set[int] = set()
    stack: list[Any] = [payload]

    while stack:
        current = stack.pop()
        if not isinstance(current, dict):
            continue
        current_id = id(current)
        if current_id in seen:
            continue
        seen.add(current_id)
        candidates.append(current)

        for value in current.values():
            if isinstance(value, dict):
                stack.append(value)
            elif isinstance(value, list):
                for item in value:
                    if isinstance(item, dict):
                        stack.append(item)

    field_map = {
        'system_name': ('system_name', 'hostname', 'device_name', 'name'),
        'device_type': ('device_type', 'type', 'deviceClass'),
        'os': ('os', 'operating_system', 'os_family', 'os_version'),
        'description': ('description', 'summary', 'note', 'notes'),
        'mac_address': ('mac_address', 'mac', 'hardware_address'),
        'criticality': ('criticality', 'risk_level', 'priority'),
        'security_zone': ('security_zone', 'zone', 'network_zone'),
        'vendor': ('vendor', 'manufacturer'),
    }

    normalized: Dict[str, Any] = {}
    for candidate in candidates:
        for target_key, candidate_keys in field_map.items():
            for key in candidate_keys:
                value = candidate.get(key)
                if value in (None, '', 'unknown', 'n/a', 'na', 'none', 'null'):
                    continue
                canonical_value = _canonicalize_identity_value(target_key, value)
                if canonical_value is None:
                    continue
                if target_key not in normalized:
                    normalized[target_key] = canonical_value
                break

    if 'description' in normalized and 'vendor' in normalized:
        vendor = normalized['vendor']
        description = normalized['description']
        if vendor and vendor not in str(description):
            normalized['description'] = f"{description} | Vendor: {vendor}".strip(' | ')

    if 'system_name' in normalized and 'device_type' in normalized and 'os' in normalized:
        if isinstance(normalized['description'], str):
            summary = normalized['description']
            if normalized['device_type'] not in summary:
                normalized['description'] = f"{summary} | {normalized['device_type']}".strip(' | ')

    return normalized


def build_ipam_identity_update_from_scan_result(result: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Map a scan result payload into a safe IPAM update dictionary."""
    normalized = summarize_active_scan_device_identity(result)
    if not normalized:
        return {}

    updates: Dict[str, Any] = {}
    for key in ('system_name', 'device_type', 'os', 'description', 'mac_address', 'criticality', 'security_zone'):
        if key in normalized:
            updates[key] = normalized[key]

    if 'device_type' in updates:
        value = updates['device_type']
        if value not in VALID_DEVICE_TYPES:
            updates.pop('device_type', None)
    if 'os' in updates:
        value = updates['os']
        if value not in VALID_OS_TYPES:
            updates.pop('os', None)
    if 'description' in updates and isinstance(updates['description'], str):
        updates['description'] = updates['description'][:1000]
    if 'system_name' in updates and isinstance(updates['system_name'], str):
        updates['system_name'] = updates['system_name'][:200]
    if 'mac_address' in updates and isinstance(updates['mac_address'], str):
        updates['mac_address'] = updates['mac_address'][:17]

    return updates


def build_active_scan_profile(
    *,
    name: str,
    scope_type: str,
    scope: Dict[str, Any],
    schedule: Optional[Dict[str, Any]] = None,
    methods: Optional[Dict[str, Any]] = None,
    enabled: bool = True,
    rate_limit_per_second: int = 25,
    concurrency: int = 10,
    timeout_seconds: int = 30,
) -> Dict[str, Any]:
    """Build a normalized IPAM scan profile payload.

    Supported scope types:
      - subnet
      - device
      - device_type
      - device_set (legacy compatibility)

    Supported schedule frequencies:
      - hourly
      - daily
      - weekly
    """
    allowed_scope_types = {"subnet", "device", "device_type", "device_set"}
    if scope_type not in allowed_scope_types:
        raise ValueError(f"Unsupported scope_type: {scope_type}")

    normalized_scope: Dict[str, Any] = {}
    if scope_type == "subnet":
        subnet = (scope.get("subnet_cidr") or scope.get("cidr") or scope.get("subnet") or "").strip()
        if not subnet:
            raise ValueError("subnet scope requires subnet_cidr")
        normalized_scope["subnet_cidr"] = subnet

    elif scope_type == "device":
        device_id = scope.get("ipam_entry_id")
        if device_id is None:
            raise ValueError("device scope requires ipam_entry_id")
        normalized_scope["ipam_entry_id"] = int(device_id)

    elif scope_type == "device_type":
        device_type = (scope.get("device_type") or scope.get("type") or "").strip()
        if not device_type:
            raise ValueError("device_type scope requires a device_type value")
        normalized_scope["device_type"] = device_type

    elif scope_type == "device_set":
        include_ids = scope.get("include_device_ids") or []
        normalized_scope["include_device_ids"] = [int(x) for x in include_ids]

    schedule_payload = schedule or {}
    normalized_schedule = {
        "enabled": bool(schedule_payload.get("enabled", False)),
        "frequency": schedule_payload.get("frequency", "manual"),
    }

    if normalized_schedule["frequency"] == "hourly":
        normalized_schedule["interval_minutes"] = 60

    elif normalized_schedule["frequency"] == "daily":
        time_value = schedule_payload.get("time", "00:00")
        normalized_schedule["time"] = str(time_value)
        normalized_schedule["interval_minutes"] = 60 * 24

    elif normalized_schedule["frequency"] == "weekly":
        day = schedule_payload.get("day_of_week", "monday")
        time_value = schedule_payload.get("time", "00:00")
        normalized_schedule["day_of_week"] = str(day).lower()
        normalized_schedule["time"] = str(time_value)
        normalized_schedule["interval_minutes"] = 60 * 24 * 7

    elif normalized_schedule["frequency"] != "manual":
        normalized_schedule["frequency"] = "manual"

    methods_payload = methods or {
        "tcp_probe": True,
        "banner_grab": True,
        "snmp_probe": True,
        "snmp_community": "public",
        "dns_probe": True,
        "tls_probe": True,
        "udp_probe": True,
        "http_fingerprint": True,
        "topology_discovery": True,
    }

    profile = {
        "name": (name or "Active Scan").strip() or "Active Scan",
        "enabled": bool(enabled),
        "scope_type": scope_type,
        "scope": normalized_scope,
        "methods": methods_payload,
        "rate_limit_per_second": max(1, int(rate_limit_per_second)),
        "concurrency": max(1, int(concurrency)),
        "timeout_seconds": max(5, int(timeout_seconds)),
        "schedule": normalized_schedule,
    }

    profile["next_run_at"] = compute_next_run_at(profile["schedule"], now=datetime.utcnow())

    return profile


def compute_next_run_at(schedule: Optional[Dict[str, Any]], now: Optional[datetime] = None) -> Optional[datetime]:
    """Compute the next scheduled run time (naive UTC) for a profile's schedule config.

    Returns None when the schedule is disabled or set to manual trigger only.
    """
    schedule = schedule or {}
    if not schedule.get("enabled"):
        return None
    frequency = schedule.get("frequency", "manual")
    now_utc = now or datetime.utcnow()

    if frequency == "hourly":
        return now_utc + timedelta(minutes=60)

    if frequency == "daily":
        try:
            hh, mm = map(int, str(schedule.get("time", "00:00")).split(":"))
        except ValueError:
            hh, mm = 0, 0
        candidate = now_utc.replace(hour=hh, minute=mm, second=0, microsecond=0)
        if candidate <= now_utc:
            candidate += timedelta(days=1)
        return candidate

    if frequency == "weekly":
        weekday_map = {
            "monday": 0, "tuesday": 1, "wednesday": 2, "thursday": 3,
            "friday": 4, "saturday": 5, "sunday": 6,
        }
        weekday = weekday_map.get(str(schedule.get("day_of_week", "monday")).lower(), 0)
        try:
            hh, mm = map(int, str(schedule.get("time", "00:00")).split(":"))
        except ValueError:
            hh, mm = 0, 0
        candidate = now_utc.replace(hour=hh, minute=mm, second=0, microsecond=0)
        days_until = (weekday - candidate.weekday()) % 7
        if days_until == 0 and candidate <= now_utc:
            days_until = 7
        candidate += timedelta(days=days_until)
        return candidate

    return None


# ============================================================================
# ACTIVE SCAN TRUST LAYER — confidence scoring and evidence provenance
# ============================================================================

# Results at or above this confidence are auto-applied to IPAM records.
# Anything below is stored for analyst review before it touches device metadata.
ACTIVE_SCAN_AUTO_APPLY_THRESHOLD = 0.75

# Baseline confidence per scope type, reflecting how directly the scanned
# target was identified by the operator vs. inferred from a broad sweep.
_SCOPE_BASE_CONFIDENCE = {
    'device': 0.85,       # operator picked one exact IPAM entry
    'device_type': 0.5,   # inferred across a device class
    'subnet': 0.4,        # broad sweep across many hosts
    'device_set': 0.6,    # explicit list of devices
}


def evidence_for_probe(scope_type: str, method: str, ports_checked: list, open_ports: list,
                       banner_matched: bool = False, snmp_confirmed: bool = False,
                       dns_confirmed: bool = False, tls_confirmed: bool = False) -> Dict[str, Any]:
    """Build a confidence score + evidence/provenance record for one scan result.

    Confidence starts from the scope's base trust level and is nudged by how much
    corroborating signal the probe actually gathered. SNMP self-report and a resolved
    DNS PTR record / TLS certificate CN are first-party or admin-configured signals —
    much more trustworthy than an inferred port/banner guess — so they carry the
    largest boosts.
    """
    confidence = _SCOPE_BASE_CONFIDENCE.get(scope_type, 0.3)
    if open_ports:
        confidence += 0.05
    if banner_matched:
        confidence += 0.15
    if snmp_confirmed:
        confidence += 0.35
    if dns_confirmed:
        confidence += 0.2
    if tls_confirmed:
        confidence += 0.15
    confidence = round(min(confidence, 0.99), 2)

    evidence = {
        'source': 'metis_active_scan_engine',
        'scope_type': scope_type,
        'method': method,
        'ports_checked': ports_checked,
        'open_ports': open_ports,
        'banner_matched': banner_matched,
        'snmp_confirmed': snmp_confirmed,
        'dns_confirmed': dns_confirmed,
        'tls_confirmed': tls_confirmed,
        'collected_at': datetime.utcnow().isoformat() + 'Z',
    }
    return {'confidence': confidence, 'evidence': evidence}
