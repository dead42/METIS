"""
MITRE ATT&CK STIX Data Parser and Sync Engine

Downloads STIX 2.1 bundles from github.com/mitre-attack/attack-stix-data
and parses them into normalized PostgreSQL tables.
"""

import json
import os
import logging
import re
from datetime import datetime
from typing import Dict, List, Optional, Any, Tuple

import httpx

logger = logging.getLogger(__name__)

# GitHub raw content base URL for the STIX data repo
STIX_REPO_RAW = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master"
STIX_INDEX_URL = f"{STIX_REPO_RAW}/index.json"

# Local storage path inside the container
MITRE_DATA_DIR = os.environ.get("MITRE_DATA_DIR", "/app/data/mitre")

# STIX type mapping to ATT&CK object categories
STIX_TYPE_MAP = {
    "attack-pattern": "technique",
    "x-mitre-tactic": "tactic",
    "intrusion-set": "group",
    "malware": "software",
    "tool": "software",
    "course-of-action": "mitigation",
    "x-mitre-data-source": "datasource",
    "campaign": "campaign",
    "relationship": "relationship",
}


def _get_attack_id(obj: dict) -> Optional[str]:
    """Extract the ATT&CK ID (e.g., T1059, G0016) from a STIX object's external_references."""
    for ref in obj.get("external_references", []):
        if ref.get("source_name", "").startswith("mitre-attack") and ref.get("external_id"):
            return ref["external_id"]
    return None


def _get_attack_url(obj: dict) -> Optional[str]:
    """Extract the ATT&CK URL from external_references."""
    for ref in obj.get("external_references", []):
        if ref.get("source_name", "").startswith("mitre-attack") and ref.get("url"):
            return ref["url"]
    return None


def _get_tactic_shortname(phase_name: str) -> str:
    """Convert a kill chain phase name to its tactic shortname."""
    return phase_name.replace(" ", "-").lower()


def _get_tactic_ids_for_technique(obj: dict) -> List[str]:
    """Extract tactic shortnames for a technique from kill_chain_phases."""
    tactic_shortnames = []
    for phase in obj.get("kill_chain_phases", []):
        if phase.get("kill_chain_name") == "mitre-attack":
            tactic_shortnames.append(phase["phase_name"])
    return tactic_shortnames


def _stix_type_to_attack_type(stix_type: str) -> str:
    """Map STIX relationship source/target refs to ATT&CK object type strings."""
    mapping = {
        "attack-pattern": "technique",
        "intrusion-set": "group",
        "malware": "software",
        "tool": "software",
        "course-of-action": "mitigation",
        "x-mitre-data-source": "datasource",
        "x-mitre-data-component": "datacomponent",
        "x-mitre-detection-strategy": "detectionstrategy",
        "x-mitre-analytic": "analytic",
        "campaign": "campaign",
    }
    return mapping.get(stix_type, stix_type)


def download_stix_bundle(domain: str, version: Optional[str] = None) -> Tuple[dict, str]:
    """
    Download a STIX bundle for a given domain.
    
    Args:
        domain: 'enterprise-attack', 'ics-attack', or 'mobile-attack'
        version: Optional version string like '18.1'. If None, downloads latest.
    
    Returns:
        Tuple of (parsed bundle dict, version string)
    """
    if version:
        filename = f"{domain}-{version}.json"
    else:
        filename = f"{domain}.json"  # Latest always matches current release
    
    url = f"{STIX_REPO_RAW}/{domain}/{filename}"
    logger.info(f"Downloading MITRE ATT&CK STIX bundle from {url}")
    
    with httpx.Client(timeout=120.0, follow_redirects=True) as client:
        resp = client.get(url)
        resp.raise_for_status()
    
    bundle = resp.json()
    
    # Determine version from bundle spec_version or from the bundle itself
    bundle_version = version or "latest"
    # Try to get version from the x-mitre-version on the collection/identity objects
    for obj in bundle.get("objects", []):
        if obj.get("type") == "x-mitre-collection":
            bundle_version = obj.get("x_mitre_version", bundle_version)
            break
    
    # Save locally
    os.makedirs(MITRE_DATA_DIR, exist_ok=True)
    local_path = os.path.join(MITRE_DATA_DIR, filename)
    with open(local_path, 'w') as f:
        json.dump(bundle, f)
    logger.info(f"Saved STIX bundle to {local_path} ({len(bundle.get('objects', []))} objects)")
    
    return bundle, bundle_version


def load_local_bundle(domain: str) -> Optional[dict]:
    """Load a previously downloaded STIX bundle from local storage."""
    filename = f"{domain}.json"
    local_path = os.path.join(MITRE_DATA_DIR, filename)
    if not os.path.exists(local_path):
        return None
    with open(local_path, 'r') as f:
        return json.load(f)


# Supported domain folder names in the attack-stix-data repo
KNOWN_DOMAINS = {"enterprise-attack", "ics-attack", "mobile-attack"}


def scan_stix_directory(base_path: str, domains: Optional[List[str]] = None) -> List[Dict[str, Any]]:
    """
    Scan a directory tree for importable STIX bundles.

    Searches for the standard repo pattern: <domain>/<domain>.json
    Works regardless of nesting depth — handles cases like:
        base_path/enterprise-attack/enterprise-attack.json          (standard)
        base_path/enterprise-attack.json                            (flat)
        base_path/some/nested/repo/enterprise-attack/enterprise-attack.json  (deep)

    Args:
        base_path: Path to scan (repo root, or any parent directory)
        domains: Optional list to filter (e.g. ['enterprise-attack']).
                 If None, imports all found domains.

    Returns:
        List of dicts with keys: domain, path, version, object_count
    """
    base_path = os.path.realpath(base_path)
    if not os.path.isdir(base_path):
        raise FileNotFoundError(f"Directory not found: {base_path}")

    target_domains = set(domains) if domains else KNOWN_DOMAINS
    # Track found domains to avoid duplicates (prefer shallowest match)
    found_map: Dict[str, Dict[str, Any]] = {}

    # Walk the tree looking for domain bundle files
    for dirpath, dirnames, filenames in os.walk(base_path):
        # Skip .git directories
        dirnames[:] = [d for d in dirnames if d != '.git']

        dir_name = os.path.basename(dirpath)
        for domain in target_domains:
            if domain in found_map:
                continue
            bundle_name = f"{domain}.json"
            # Standard layout: directory named after domain contains the bundle
            if dir_name == domain and bundle_name in filenames:
                found_map[domain] = os.path.join(dirpath, bundle_name)
            # Flat layout: bundle sitting directly in this directory
            elif bundle_name in filenames and dir_name != domain:
                found_map[domain] = os.path.join(dirpath, bundle_name)

    # Now load metadata for each found bundle
    found: List[Dict[str, Any]] = []
    for domain, bundle_path in found_map.items():
        try:
            with open(bundle_path, 'r') as f:
                bundle = json.load(f)
            version = "unknown"
            for obj in bundle.get("objects", []):
                if obj.get("type") == "x-mitre-collection":
                    version = obj.get("x_mitre_version", version)
                    break
            found.append({
                "domain": domain,
                "path": bundle_path,
                "version": version,
                "object_count": len(bundle.get("objects", [])),
            })
        except (json.JSONDecodeError, OSError) as e:
            logger.warning(f"Skipping invalid bundle at {bundle_path}: {e}")

    logger.info(f"Directory scan of {base_path}: found {len(found)} domain bundles")
    return found


def import_from_directory(base_path: str, domains: Optional[List[str]] = None) -> Dict[str, Any]:
    """
    Import STIX bundles from a cloned attack-stix-data repo directory.

    Args:
        base_path: Path to the cloned repo root
        domains: Optional domain filter

    Returns:
        Dict mapping domain -> {version, parsed_counts, path}
    """
    bundles = scan_stix_directory(base_path, domains)
    if not bundles:
        raise FileNotFoundError(
            f"No STIX bundles found in {base_path}. Expected structure: "
            "<repo>/enterprise-attack/enterprise-attack.json"
        )

    results = {}
    for entry in bundles:
        domain = entry["domain"]
        logger.info(f"Importing {domain} from {entry['path']} (v{entry['version']}, {entry['object_count']} objects)")
        with open(entry["path"], 'r') as f:
            bundle = json.load(f)
        parsed = parse_stix_bundle(bundle, domain)
        results[domain] = {
            "version": entry["version"],
            "parsed": parsed,
            "path": entry["path"],
            "object_count": entry["object_count"],
        }

    return results


def parse_stix_bundle(bundle: dict, domain: str) -> Dict[str, List[dict]]:
    """
    Parse a STIX 2.1 bundle into categorized ATT&CK objects.
    
    Returns dict with keys: tactics, techniques, groups, software, mitigations,
    datasources, campaigns, relationships, technique_datasources
    """
    result = {
        "tactics": [],
        "techniques": [],
        "groups": [],
        "software": [],
        "mitigations": [],
        "datasources": [],
        "campaigns": [],
        "relationships": [],
        "technique_datasources": [],
    }
    
    # Build a STIX ID → ATT&CK ID lookup for relationship resolution
    stix_to_attack = {}
    stix_to_type = {}
    
    objects = bundle.get("objects", [])
    
    # First pass: build ID maps
    for obj in objects:
        stix_id = obj.get("id", "")
        stix_type = obj.get("type", "")
        attack_id = _get_attack_id(obj)
        if attack_id:
            stix_to_attack[stix_id] = attack_id
        stix_to_type[stix_id] = stix_type
    
    # Second pass: resolve the detection-strategy -> analytic -> log-source chain
    # (current ATT&CK data model; "detects" relationships point from a detection
    # strategy at a technique, and each analytic carries its own concrete log
    # source name/channel directly — x-mitre-data-component's x_mitre_data_source_ref
    # is no longer populated in current releases, so that older component -> data
    # -source link can't be used).
    # analytic stix_id -> list of {name, channel} log sources
    analytic_to_logsources = {}
    for obj in objects:
        if obj.get("type") != "x-mitre-analytic":
            continue
        sources = []
        for lsr in obj.get("x_mitre_log_source_references", []) or []:
            name = lsr.get("name")
            if name:
                sources.append({"name": name, "channel": lsr.get("channel", "")})
        if sources:
            analytic_to_logsources[obj.get("id", "")] = sources
    
    # detection-strategy ATT&CK ID (e.g. DET0455) -> list of {name, channel} log sources
    detstrategy_to_logsources = {}
    for obj in objects:
        if obj.get("type") != "x-mitre-detection-strategy":
            continue
        strategy_attack_id = _get_attack_id(obj)
        if not strategy_attack_id:
            continue
        sources = []
        for analytic_ref in obj.get("x_mitre_analytic_refs", []) or []:
            sources.extend(analytic_to_logsources.get(analytic_ref, []))
        if sources:
            detstrategy_to_logsources[strategy_attack_id] = sources
    
    # Third pass: categorize objects
    for obj in objects:
        stix_type = obj.get("type", "")
        
        # Skip revoked/deprecated unless we want to track them
        is_revoked = obj.get("revoked", False)
        is_deprecated = obj.get("x_mitre_deprecated", False)
        
        attack_id = _get_attack_id(obj)
        attack_url = _get_attack_url(obj)
        stix_id = obj.get("id", "")
        
        if stix_type == "x-mitre-tactic":
            if not attack_id:
                continue
            result["tactics"].append({
                "attack_id": attack_id,
                "stix_id": stix_id,
                "name": obj.get("name", ""),
                "shortname": obj.get("x_mitre_shortname", ""),
                "description": obj.get("description", ""),
                "url": attack_url,
                "domain": domain,
            })
        
        elif stix_type == "attack-pattern":
            if not attack_id:
                continue
            tactic_shortnames = _get_tactic_ids_for_technique(obj)
            is_sub = obj.get("x_mitre_is_subtechnique", False)
            parent_id = None
            if is_sub and "." in attack_id:
                parent_id = attack_id.split(".")[0]
            
            result["techniques"].append({
                "attack_id": attack_id,
                "stix_id": stix_id,
                "name": obj.get("name", ""),
                "description": obj.get("description", ""),
                "detection": obj.get("x_mitre_detection", ""),
                "url": attack_url,
                "platforms": obj.get("x_mitre_platforms", []),
                "tactic_ids": tactic_shortnames,
                "is_subtechnique": is_sub,
                "parent_id": parent_id,
                "domain": domain,
                "deprecated": is_deprecated,
                "revoked": is_revoked,
            })
        
        elif stix_type == "intrusion-set":
            if not attack_id:
                continue
            result["groups"].append({
                "attack_id": attack_id,
                "stix_id": stix_id,
                "name": obj.get("name", ""),
                "aliases": obj.get("aliases", []),
                "description": obj.get("description", ""),
                "url": attack_url,
                "domain": domain,
                "deprecated": is_deprecated,
                "revoked": is_revoked,
            })
        
        elif stix_type in ("malware", "tool"):
            if not attack_id:
                continue
            result["software"].append({
                "attack_id": attack_id,
                "stix_id": stix_id,
                "name": obj.get("name", ""),
                "software_type": stix_type,
                "aliases": obj.get("x_mitre_aliases", obj.get("aliases", [])),
                "description": obj.get("description", ""),
                "url": attack_url,
                "platforms": obj.get("x_mitre_platforms", []),
                "domain": domain,
                "deprecated": is_deprecated,
                "revoked": is_revoked,
            })
        
        elif stix_type == "course-of-action":
            if not attack_id:
                continue
            result["mitigations"].append({
                "attack_id": attack_id,
                "stix_id": stix_id,
                "name": obj.get("name", ""),
                "description": obj.get("description", ""),
                "url": attack_url,
                "domain": domain,
                "deprecated": is_deprecated,
                "revoked": is_revoked,
            })
        
        elif stix_type == "x-mitre-data-source":
            if not attack_id:
                continue
            result["datasources"].append({
                "attack_id": attack_id,
                "stix_id": stix_id,
                "name": obj.get("name", ""),
                "description": obj.get("description", ""),
                "url": attack_url,
                "domain": domain,
            })
        
        elif stix_type == "campaign":
            if not attack_id:
                continue
            result["campaigns"].append({
                "attack_id": attack_id,
                "stix_id": stix_id,
                "name": obj.get("name", ""),
                "aliases": obj.get("aliases", []),
                "description": obj.get("description", ""),
                "first_seen": obj.get("first_seen", ""),
                "last_seen": obj.get("last_seen", ""),
                "url": attack_url,
                "domain": domain,
                "deprecated": is_deprecated,
                "revoked": is_revoked,
            })
        
        elif stix_type == "relationship":
            source_ref = obj.get("source_ref", "")
            target_ref = obj.get("target_ref", "")
            rel_type = obj.get("relationship_type", "")
            
            source_attack_id = stix_to_attack.get(source_ref)
            target_attack_id = stix_to_attack.get(target_ref)
            
            if not source_attack_id or not target_attack_id:
                continue
            
            source_stix_type = stix_to_type.get(source_ref, "")
            target_stix_type = stix_to_type.get(target_ref, "")
            
            result["relationships"].append({
                "stix_id": stix_id,
                "source_type": _stix_type_to_attack_type(source_stix_type),
                "source_attack_id": source_attack_id,
                "target_type": _stix_type_to_attack_type(target_stix_type),
                "target_attack_id": target_attack_id,
                "relationship_type": rel_type,
                "description": obj.get("description", ""),
                "domain": domain,
            })
            
            # A "detects" relationship from a detection strategy targets a technique;
            # surface the strategy's concrete log sources (name/channel, gathered
            # from its analytics) as recommended log sources for that technique.
            if rel_type == "detects" and source_stix_type == "x-mitre-detection-strategy":
                for src in detstrategy_to_logsources.get(source_attack_id, []):
                    result["technique_datasources"].append({
                        "technique_attack_id": target_attack_id,
                        "name": src["name"],
                        "channel": src.get("channel", ""),
                        "domain": domain,
                    })
    
    # Dedupe technique_datasources pairs (same technique + log source name + channel)
    seen_pairs = set()
    deduped = []
    for td in result["technique_datasources"]:
        key = (td["technique_attack_id"], td["name"], td["channel"])
        if key not in seen_pairs:
            seen_pairs.add(key)
            deduped.append(td)
    result["technique_datasources"] = deduped
    
    logger.info(
        f"Parsed {domain}: {len(result['tactics'])} tactics, "
        f"{len(result['techniques'])} techniques, {len(result['groups'])} groups, "
        f"{len(result['software'])} software, {len(result['mitigations'])} mitigations, "
        f"{len(result['datasources'])} datasources, {len(result['campaigns'])} campaigns, "
        f"{len(result['relationships'])} relationships, "
        f"{len(result['technique_datasources'])} technique-datasource mappings"
    )
    return result


def get_available_versions() -> Dict[str, Any]:
    """Fetch the index.json from the STIX repo to list available versions."""
    try:
        with httpx.Client(timeout=30.0, follow_redirects=True) as client:
            resp = client.get(STIX_INDEX_URL)
            resp.raise_for_status()
        return resp.json()
    except Exception as e:
        logger.error(f"Failed to fetch MITRE ATT&CK version index: {e}")
        return {}
