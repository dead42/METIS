"""Seed a portable Enterprise ATT&CK catalog during fresh database initialization."""

import gzip
import json
import logging
import os
from typing import Any, Dict, List, Optional, Tuple

from psycopg2 import extras

from mitre_attack import parse_stix_bundle

logger = logging.getLogger(__name__)
PACKAGED_MITRE_PATH = os.path.join(
    os.path.dirname(__file__), "default_mitre_enterprise_v20.0.json.gz"
)
CATALOG_TABLES = (
    "mitre_tactics",
    "mitre_techniques",
    "mitre_groups",
    "mitre_software",
    "mitre_mitigations",
    "mitre_datasources",
    "mitre_campaigns",
    "mitre_relationships",
    "mitre_technique_datasources",
)


def _json(value: Any) -> Any:
    return extras.Json(value if value is not None else [])


def load_packaged_bundle(seed_path: str) -> Tuple[dict, str]:
    if not os.path.isfile(seed_path):
        raise FileNotFoundError(f"Packaged MITRE ATT&CK seed is missing: {seed_path}")
    try:
        with gzip.open(seed_path, "rt", encoding="utf-8") as seed_file:
            bundle = json.load(seed_file)
    except (OSError, EOFError, json.JSONDecodeError) as exc:
        raise ValueError(f"Unable to read packaged MITRE ATT&CK seed: {exc}") from exc

    if not isinstance(bundle, dict) or not isinstance(bundle.get("objects"), list):
        raise ValueError("Packaged MITRE ATT&CK seed is not a valid STIX bundle")

    version: Optional[str] = None
    for obj in bundle["objects"]:
        if obj.get("type") == "x-mitre-collection":
            version = obj.get("x_mitre_version")
            break
    if not version:
        raise ValueError("Packaged MITRE ATT&CK seed has no collection version")
    return bundle, str(version)


def seed_packaged_mitre(cursor, seed_path: Optional[str] = None) -> int:
    """Seed Enterprise ATT&CK only when every ATT&CK catalog table is empty.

    The caller supplies the database initialization cursor, so all inserts are
    part of the existing initialization transaction and advisory lock.
    """
    catalog_is_empty = True
    for table in CATALOG_TABLES:
        cursor.execute(f"SELECT 1 FROM {table} LIMIT 1")
        if cursor.fetchone():
            logger.info("Skipping packaged MITRE ATT&CK seed: %s is not empty", table)
            catalog_is_empty = False

    if not catalog_is_empty:
        return 0

    bundle, version = load_packaged_bundle(seed_path or PACKAGED_MITRE_PATH)
    parsed = parse_stix_bundle(bundle, "enterprise-attack")

    rows_by_table: Dict[str, List[Tuple[Any, ...]]] = {
        "mitre_tactics": [
            (t["attack_id"], t.get("stix_id"), t["name"], t.get("shortname", ""),
             t.get("description", ""), t.get("url", ""), "enterprise-attack")
            for t in parsed["tactics"]
        ],
        "mitre_techniques": [
            (t["attack_id"], t.get("stix_id"), t["name"], t.get("description", ""),
             t.get("detection", ""), t.get("url", ""), _json(t.get("platforms")),
             _json(t.get("tactic_ids")), t.get("is_subtechnique", False), t.get("parent_id"),
             "enterprise-attack", t.get("deprecated", False), t.get("revoked", False))
            for t in parsed["techniques"]
        ],
        "mitre_groups": [
            (g["attack_id"], g.get("stix_id"), g["name"], _json(g.get("aliases")),
             g.get("description", ""), g.get("url", ""), "enterprise-attack",
             g.get("deprecated", False), g.get("revoked", False))
            for g in parsed["groups"]
        ],
        "mitre_software": [
            (s["attack_id"], s.get("stix_id"), s["name"], s.get("software_type", "malware"),
             _json(s.get("aliases")), s.get("description", ""), s.get("url", ""),
             _json(s.get("platforms")), "enterprise-attack", s.get("deprecated", False),
             s.get("revoked", False))
            for s in parsed["software"]
        ],
        "mitre_mitigations": [
            (m["attack_id"], m.get("stix_id"), m["name"], m.get("description", ""),
             m.get("url", ""), "enterprise-attack", m.get("deprecated", False),
             m.get("revoked", False))
            for m in parsed["mitigations"]
        ],
        "mitre_datasources": [
            (d["attack_id"], d.get("stix_id"), d["name"], d.get("description", ""),
             d.get("url", ""), "enterprise-attack")
            for d in parsed["datasources"]
        ],
        "mitre_campaigns": [
            (c["attack_id"], c.get("stix_id"), c["name"], _json(c.get("aliases")),
             c.get("description", ""), c.get("first_seen", ""), c.get("last_seen", ""),
             c.get("url", ""), "enterprise-attack", c.get("deprecated", False),
             c.get("revoked", False))
            for c in parsed["campaigns"]
        ],
        "mitre_relationships": [
            (r.get("stix_id"), r["source_type"], r["source_attack_id"], r["target_type"],
             r["target_attack_id"], r["relationship_type"], r.get("description", ""),
             "enterprise-attack")
            for r in parsed["relationships"]
        ],
        "mitre_technique_datasources": [
            (td["technique_attack_id"], td["name"], td.get("channel", ""), "enterprise-attack")
            for td in parsed["technique_datasources"]
        ],
    }

    statements = {
        "mitre_tactics": "INSERT INTO mitre_tactics (attack_id, stix_id, name, shortname, description, url, domain) VALUES %s",
        "mitre_techniques": "INSERT INTO mitre_techniques (attack_id, stix_id, name, description, detection, url, platforms, tactic_ids, is_subtechnique, parent_id, domain, deprecated, revoked) VALUES %s",
        "mitre_groups": "INSERT INTO mitre_groups (attack_id, stix_id, name, aliases, description, url, domain, deprecated, revoked) VALUES %s",
        "mitre_software": "INSERT INTO mitre_software (attack_id, stix_id, name, software_type, aliases, description, url, platforms, domain, deprecated, revoked) VALUES %s",
        "mitre_mitigations": "INSERT INTO mitre_mitigations (attack_id, stix_id, name, description, url, domain, deprecated, revoked) VALUES %s",
        "mitre_datasources": "INSERT INTO mitre_datasources (attack_id, stix_id, name, description, url, domain) VALUES %s",
        "mitre_campaigns": "INSERT INTO mitre_campaigns (attack_id, stix_id, name, aliases, description, first_seen, last_seen, url, domain, deprecated, revoked) VALUES %s",
        "mitre_relationships": "INSERT INTO mitre_relationships (stix_id, source_type, source_attack_id, target_type, target_attack_id, relationship_type, description, domain) VALUES %s",
        "mitre_technique_datasources": "INSERT INTO mitre_technique_datasources (technique_attack_id, name, channel, domain) VALUES %s",
    }
    total = 0
    counts: Dict[str, int] = {}
    for table, rows in rows_by_table.items():
        if rows:
            extras.execute_values(cursor, statements[table], rows, page_size=500)
        counts[table] = len(rows)
        total += len(rows)

    cursor.execute(
        """INSERT INTO mitre_sync_log (version, domain, tactics_count, techniques_count,
           groups_count, software_count, mitigations_count, campaigns_count,
           relationships_count, status)
           VALUES (%s, 'enterprise-attack', %s, %s, %s, %s, %s, %s, %s, 'success')""",
        (version, counts["mitre_tactics"], counts["mitre_techniques"],
         counts["mitre_groups"], counts["mitre_software"], counts["mitre_mitigations"],
         counts["mitre_campaigns"], counts["mitre_relationships"]),
    )
    logger.info("Seeded packaged Enterprise ATT&CK v%s (%s catalog rows): %s", version, total, counts)
    return total
