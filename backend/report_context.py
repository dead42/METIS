"""Selection-scoped reporting facts shared by document, spreadsheet, and AI output."""

import json
import re
from collections import Counter
from datetime import datetime, timezone
from urllib.parse import urlsplit

from psycopg2.extras import RealDictCursor


TECHNIQUE_ID = re.compile(r"T\d{4}(?:\.\d{3})?", re.IGNORECASE | re.ASCII)
IOC_FIELDS = {"ip_addresses": "ip", "domains": "domain", "urls": "url", "file_hashes": "hash", "email_addresses": "email"}
CONTEXT_NOTE = (
    "Counts reflect only selected investigations and their linked records. "
    "Active linked rules are not proof of deployed detection coverage. "
    "Feedback counts are not false-positive rates, and IOC matches are not attribution."
)
ASSESSMENT_LIMITS = (
    "Business impact and containment: not assessed in this export. "
    "Case severity and workflow status are not evidence of impact, containment, or recovery."
)
NO_REVIEW_LESSONS = "No structured post-incident review findings are available in this export. Activity counts are not lessons learned."
NO_COMPLIANCE_EVIDENCE = (
    "Control applicability and effectiveness were not assessed. "
    "This report does not verify compliance with NIST CSF or ISO/IEC 27001."
)


def report_scope(conn, investigation_ids):
    ids = list(dict.fromkeys(investigation_ids))
    with conn.cursor() as cursor:
        cursor.execute("""
            SELECT COUNT(*), MIN(created_at)::date, MAX(created_at)::date
            FROM investigations WHERE id = ANY(%s)
        """, (ids,))
        found, first, last = cursor.fetchone()
    dates = str(first) if first == last and first else f"{first} to {last}" if first else "Not recorded"
    return ids, found, dates, datetime.now(timezone.utc).isoformat(timespec="seconds")


def leadership_facts(severity_counts, status_counts):
    high = severity_counts.get("High", 0) + severity_counts.get("Critical", 0)
    open_cases = status_counts.get("Open", 0) + status_counts.get("In Progress", 0)
    return (
        f"Cases recorded as High or Critical severity: {high}. "
        f"Cases marked Open or In Progress: {open_cases}.",
        "Suggested review: check open cases and recorded high-severity cases, and verify any "
        "impact or containment claims against the case evidence."
        if high or open_cases else
        "No open or high-severity cases were identified by these counts. Check the listed dispositions before making closure decisions.",
    )


def report_text(value):
    return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]", "", "" if value is None else str(value))


def report_ioc_groups(iocs):
    if isinstance(iocs, str):
        try:
            iocs = json.loads(iocs)
        except json.JSONDecodeError:
            return
    if isinstance(iocs, dict):
        for field, values in iocs.items():
            if isinstance(values, list):
                strings = [v.strip() for v in values if isinstance(v, str) and v.strip()]
                if strings:
                    yield field, strings


def matched_intel(cursor, cases):
    cases_by_value = {}
    for case in cases:
        for field, values in report_ioc_groups(case["iocs"]):
            ioc_type = IOC_FIELDS.get(field)
            if not ioc_type:
                continue
            for value in values:
                # URL paths can be case-sensitive.
                key = value if field == "urls" else value.lower()
                cases_by_value.setdefault((ioc_type, key), set()).add(case["id"])
    if not cases_by_value:
        return []
    cursor.execute("""
        WITH matched AS (
            SELECT report_id, jsonb_agg(DISTINCT jsonb_build_array(ioc_type, normalized)) AS matched_values
            FROM (
                SELECT report_id, ioc_type, CASE WHEN ioc_type = 'url' THEN trim(value)
                                      ELSE lower(trim(value)) END AS normalized
                FROM intel_report_iocs
            ) iocs
            JOIN unnest(%s::text[], %s::text[]) selected(kind, value)
              ON iocs.ioc_type = selected.kind AND iocs.normalized = selected.value
            GROUP BY report_id
        )
        SELECT ir.*, m.matched_values,
               (ap.first_name || ' ' || ap.last_name) AS created_by_name
        FROM matched m JOIN intel_reports ir ON ir.id = m.report_id
        LEFT JOIN analyst_profiles ap ON ap.id = ir.created_by
        ORDER BY ir.created_at DESC, ir.id
    """, (list(key[0] for key in cases_by_value), list(key[1] for key in cases_by_value)))
    reports = cursor.fetchall()
    for report in reports:
        report["matched_case_ids"] = sorted({
            case_id for value in report.pop("matched_values") for case_id in cases_by_value[tuple(value)]
        })
    return reports


def technique_ids(values):
    if not isinstance(values, list):
        return set()
    ids = set()
    for value in values:
        if isinstance(value, dict):
            value = value.get("technique_id") or value.get("attack_id") or value.get("id")
        if isinstance(value, str) and TECHNIQUE_ID.fullmatch(value.strip()):
            ids.add(value.strip().upper())
    return ids


def collect_report_context(conn, investigation_ids):
    with conn.cursor(cursor_factory=RealDictCursor) as cursor:
        cursor.execute("""
            SELECT id, severity, status, mitre_techniques, iocs
            FROM investigations WHERE id = ANY(%s)
        """, (investigation_ids,))
        cases = cursor.fetchall()
        cursor.execute("""
            SELECT l.investigation_id, l.rule_id, r.name, r.rule_type, r.status, l.link_type,
                   r.mitre_techniques,
                   COUNT(f.id) FILTER (WHERE f.event_type = 'true_positive') AS true_positives,
                   COUNT(f.id) FILTER (WHERE f.event_type = 'false_positive') AS false_positives,
                   COUNT(f.id) FILTER (WHERE f.event_type = 'benign_true_positive') AS benign_positives
            FROM rule_investigation_links l JOIN security_rules r ON r.id = l.rule_id
            LEFT JOIN rule_feedback_events f
                ON f.rule_id = l.rule_id AND f.investigation_id = l.investigation_id
            WHERE l.investigation_id = ANY(%s)
            GROUP BY l.id, r.id ORDER BY l.investigation_id, l.rule_id
        """, (investigation_ids,))
        rules = cursor.fetchall()

        cursor.execute("""
            WITH linked_hunts AS (
                SELECT hunt_id FROM hunt_investigation_links WHERE investigation_id = ANY(%s)
                UNION
                SELECT h.hunt_id FROM hunt_hypothesis_investigations l
                JOIN hunt_hypotheses h ON h.id = l.hypothesis_id WHERE l.investigation_id = ANY(%s)
            )
            SELECT h.id, h.title, h.status, COUNT(p.id) AS phases,
                   COUNT(p.id) FILTER (WHERE p.status = 'completed') AS completed
            FROM linked_hunts l JOIN hunt_operations h ON h.id = l.hunt_id
            LEFT JOIN hunt_phases p ON p.hunt_id = h.id
            WHERE NOT (COALESCE(h.tags, '[]'::jsonb) ? '_template')
            GROUP BY h.id ORDER BY h.id
        """, (investigation_ids, investigation_ids))
        hunts = cursor.fetchall()

        mapped = Counter(technique for case in cases for technique in technique_ids(case["mitre_techniques"]))
        active = {}
        for rule in rules:
            if rule["status"] == "active":
                for technique in technique_ids(rule["mitre_techniques"]):
                    active.setdefault(technique, set()).add(rule["rule_id"])
        cursor.execute("SELECT attack_id, name FROM mitre_techniques WHERE attack_id = ANY(%s)", (list(mapped),))
        names = {row["attack_id"]: row["name"] for row in cursor.fetchall()}
        intel = matched_intel(cursor, cases)

    return {
        "investigation_count": len(cases),
        "severity": Counter(case["severity"] for case in cases),
        "status": Counter(case["status"] for case in cases),
        "rules": rules,
        "hunts": hunts,
        "intel": intel,
        "techniques": [(technique, names.get(technique, ""), count, len(active.get(technique, ())))
                       for technique, count in sorted(mapped.items())],
    }


def context_tables(context, *, include_analytics=True):
    """Keep provenance and column definitions identical across output formats."""
    if include_analytics:
        yield "Selected case analytics", ("Metric", "Value"), [
            ("Investigations found", context["investigation_count"]),
            *((f"Severity: {name}", count) for name, count in sorted(context["severity"].items())),
            *((f"Status: {name}", count) for name, count in sorted(context["status"].items())),
        ]
    yield "Detection evidence", ("Case ID", "Rule ID", "Rule", "Type", "Status", "Link", "TP", "FP", "Benign TP"), [
        tuple(row[key] for key in ("investigation_id", "rule_id", "name", "rule_type", "status", "link_type",
                                   "true_positives", "false_positives", "benign_positives"))
        for row in context["rules"]
    ]
    yield "ATT&CK coverage", ("Technique ID", "Technique", "Mapped cases", "Active linked rules"), context["techniques"]
    yield "Hunt phase progress", ("Hunt ID", "Hunt", "Status", "Completed phases", "Total phases"), [
        tuple(row[key] for key in ("id", "title", "status", "completed", "phases")) for row in context["hunts"]
    ]
    yield "Intelligence provenance", ("Report ID", "Title", "Source", "TLP", "Confidence", "IOC-matched cases"), [
        (row["id"], row["title"], row["source_name"] or row["source_type"], row["tlp"], row["confidence"],
         ", ".join(map(str, row["matched_case_ids"]))) for row in context["intel"]
    ]


def summary_metrics(context):
    """Only numeric counts are allowed into the model, not stored analyst text."""
    return {
        "selected_investigations": context["investigation_count"],
        "high_or_critical_investigations": sum(context["severity"].get(level, 0) for level in ("High", "Critical")),
        "linked_detection_rules": len({row["rule_id"] for row in context["rules"]}),
        "case_linked_false_positive_events": sum(row["false_positives"] for row in context["rules"]),
        "mapped_attack_techniques": len(context["techniques"]),
        "techniques_with_no_active_linked_rule": sum(row[3] == 0 for row in context["techniques"]),
        "linked_hunts": len(context["hunts"]),
        "completed_hunt_phases": sum(row["completed"] for row in context["hunts"]),
        "total_hunt_phases": sum(row["phases"] for row in context["hunts"]),
        "ioc_matched_intelligence_reports": len(context["intel"]),
    }


def is_report_ai_provider(config):
    """The report brief uses whichever OpenAI-compatible provider the administrator configured.

    It sends only numeric counts about the selected cases. The address may be
    local or remote; it must be a plain http(s) URL without embedded credentials.
    """
    try:
        endpoint = urlsplit(config.get("base_url", ""))
    except ValueError:
        return False
    return (
        config.get("provider") == "openai"
        and bool(config.get("default_model"))
        and endpoint.scheme in ("http", "https")
        and bool(endpoint.hostname)
        and endpoint.username is None and endpoint.password is None
    )
