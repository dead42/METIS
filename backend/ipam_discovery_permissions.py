import json
import os
from typing import Callable, Dict, Iterable, Optional, Set, Tuple

IPAM_DISCOVERY_OPERATIONS = {
    "ipam_discovery_scan",
    "ipam_discovery_accept",
    "ipam_discovery_dismiss",
    "ipam_discovery_reenrich",
    "ipam_discovery_bulk",
}

DEFAULT_IPAM_DISCOVERY_ROLE_PERMISSIONS = {
    "admin": ["*"],
    "analyst": ["ipam_discovery_accept", "ipam_discovery_dismiss", "ipam_discovery_reenrich"],
}

ROLE_ENV_KEY = "IPAM_DISCOVERY_ROLE_PERMISSIONS_JSON"
TEAM_ENV_KEY = "IPAM_DISCOVERY_TEAM_PERMISSIONS_JSON"
USER_ENV_KEY = "IPAM_DISCOVERY_USER_PERMISSIONS_JSON"

ROLE_DB_KEY = "ipam_discovery_role_permissions_json"
TEAM_DB_KEY = "ipam_discovery_team_permissions_json"
USER_DB_KEY = "ipam_discovery_user_permissions_json"


def normalize_permission_values(values: Optional[Iterable[str]]) -> Set[str]:
    perms: Set[str] = set()
    for value in (values or []):
        v = str(value or "").strip().lower()
        if not v:
            continue
        if v == "*":
            perms.update(IPAM_DISCOVERY_OPERATIONS)
        elif v in IPAM_DISCOVERY_OPERATIONS:
            perms.add(v)
    return perms


def validate_permission_mapping(mapping: Dict[str, Iterable[str]], scope_name: str) -> Dict[str, Set[str]]:
    if not isinstance(mapping, dict):
        raise ValueError(f"{scope_name} must be a JSON object")

    normalized: Dict[str, Set[str]] = {}
    for key, values in mapping.items():
        norm_key = str(key or "").strip().lower()
        if not norm_key:
            continue
        if not isinstance(values, (list, tuple, set)):
            raise ValueError(f"{scope_name}.{norm_key} must be an array of operations")

        unknown = [
            str(v) for v in values
            if str(v or "").strip().lower() not in IPAM_DISCOVERY_OPERATIONS
            and str(v or "").strip().lower() != "*"
        ]
        if unknown:
            raise ValueError(
                f"{scope_name}.{norm_key} has invalid operations: {', '.join(sorted(unknown))}"
            )

        normalized[norm_key] = normalize_permission_values(values)
    return normalized


def serialize_permission_mapping(mapping: Dict[str, Set[str]]) -> Dict[str, list]:
    return {k: sorted(v) for k, v in sorted(mapping.items(), key=lambda item: item[0])}


def _load_permission_mapping_from_env(
    env_key: str,
    env_getter: Callable[[str, Optional[str]], Optional[str]],
) -> Tuple[Dict[str, Set[str]], Optional[str]]:
    raw = (env_getter(env_key, "") or "").strip()
    if not raw:
        return {}, None
    try:
        parsed = json.loads(raw)
        return validate_permission_mapping(parsed, env_key), None
    except Exception as exc:
        return {}, f"{env_key}: {exc}"


def resolve_permission_config(
    env_getter: Callable[[str, Optional[str]], Optional[str]] = os.getenv,
) -> Dict[str, object]:
    role_mapping, role_warning = _load_permission_mapping_from_env(ROLE_ENV_KEY, env_getter)
    team_mapping, team_warning = _load_permission_mapping_from_env(TEAM_ENV_KEY, env_getter)
    user_mapping, user_warning = _load_permission_mapping_from_env(USER_ENV_KEY, env_getter)

    warnings = [w for w in [role_warning, team_warning, user_warning] if w]
    return {
        "role_permissions": role_mapping,
        "team_permissions": team_mapping,
        "user_permissions": user_mapping,
        "warnings": warnings,
    }


def get_ipam_discovery_permissions(
    session_data,
    analyst_profile_fetcher: Optional[Callable[[int], Optional[dict]]] = None,
    env_getter: Callable[[str, Optional[str]], Optional[str]] = os.getenv,
) -> Set[str]:
    if getattr(session_data, "is_admin", False):
        return set(IPAM_DISCOVERY_OPERATIONS)

    analyst_profile = {}
    if analyst_profile_fetcher:
        fetched = analyst_profile_fetcher(getattr(session_data, "analyst_id", 0))
        analyst_profile = fetched or {}

    # Preserve checkbox behavior: if enabled, user gets full discovery ops.
    if bool((analyst_profile or {}).get("can_manage_ipam_discovery", False)):
        return set(IPAM_DISCOVERY_OPERATIONS)

    role_defaults = validate_permission_mapping(
        DEFAULT_IPAM_DISCOVERY_ROLE_PERMISSIONS,
        "DEFAULT_IPAM_DISCOVERY_ROLE_PERMISSIONS",
    )
    cfg = resolve_permission_config(env_getter)
    role_permissions = cfg["role_permissions"]
    team_permissions = cfg["team_permissions"]
    user_permissions = cfg["user_permissions"]

    role = "admin" if getattr(session_data, "is_admin", False) else str((analyst_profile or {}).get("role") or "analyst").strip().lower()
    team_name = str((analyst_profile or {}).get("team_name") or "").strip().lower()
    email = str(getattr(session_data, "email", "") or "").strip().lower()
    analyst_id = str(getattr(session_data, "analyst_id", "") or "").strip().lower()

    perms = set(role_defaults.get(role, role_defaults.get("analyst", set())))
    if role in role_permissions:
        perms = set(role_permissions[role])
    if team_name and team_name in team_permissions:
        perms = set(team_permissions[team_name])
    if analyst_id and analyst_id in user_permissions:
        perms = set(user_permissions[analyst_id])
    elif email and email in user_permissions:
        perms = set(user_permissions[email])

    return perms
