"""Read-only Security Onion queries over an Elasticsearch data source.

A data source carrying the ``security_onion`` capability is treated as a
Security Onion 2.4 grid. Everything here is a search: nothing is written to
the grid. The REST endpoints and the AI tools both call these functions, so
the integration behaves the same with AI on or off.

Layout this module relies on (verified against a live grid):
  Suricata alerts   logs-suricata.alerts-so*   event.dataset = suricata.alert
  Zeek logs         logs-zeek-so*              event.dataset = zeek.<type>
  Detections        so-detection               so_detection.*
"""

import ipaddress
import logging
import re
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

import httpx

logger = logging.getLogger(__name__)

CAPABILITY = "security_onion"
ALERT_INDEX = "logs-suricata.alerts-so*"
ZEEK_INDEX = "logs-zeek-so*"
DETECTION_INDEX = "so-detection"
TIME_RANGES = ("1h", "24h", "7d", "30d")
MAX_INDICATORS = 25
_DOMAIN = re.compile(r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$", re.IGNORECASE)


class SecurityOnionUnavailable(Exception):
    """The grid could not be queried; the message is safe to show to an analyst."""


def available_sources(ds_manager, require: Optional[str] = None):
    if not ds_manager:
        return []
    return [
        source for source in ds_manager.get_es_sources()
        if source.has_capability(CAPABILITY) and (not require or source.has_capability(require))
    ]


def select_source(ds_manager, source_id: Optional[int] = None):
    """Resolve a specific enabled grid, or preserve the legacy first-grid default."""
    sources = available_sources(ds_manager)
    if source_id is not None:
        return next((source for source in sources if source.source_id == source_id), None)
    return sources[0] if sources else None


def find_source(ds_manager, require: Optional[str] = None):
    """The first enabled data source marked as Security Onion, or None."""
    sources = available_sources(ds_manager, require)
    return sources[0] if sources else None


def classify_indicator(value: str) -> Optional[str]:
    """'ip' or 'domain' for values this module can search on, else None."""
    value = (value or "").strip()
    try:
        ipaddress.ip_address(value)
        return "ip"
    except ValueError:
        return "domain" if _DOMAIN.match(value) else None


def clean_indicators(values) -> Dict[str, List[str]]:
    """Split raw indicator strings into searchable IPs and domains, deduplicated and capped."""
    class IndicatorSet(dict):
        pass

    found = IndicatorSet(ip=[], domain=[])
    omitted = {"ip": set(), "domain": set()}
    for raw in values or []:
        value = str(raw).strip().lower()
        kind = classify_indicator(value)
        if kind and value not in found[kind]:
            if len(found[kind]) < MAX_INDICATORS:
                found[kind].append(value)
            else:
                omitted[kind].add(value)
    found.omitted = {kind: len(items) for kind, items in omitted.items()}
    return found


def _window(time_range):
    if time_range not in TIME_RANGES:
        raise ValueError(f"time_range must be one of {', '.join(TIME_RANGES)}")
    end = datetime.now(timezone.utc)
    amount = int(time_range[:-1])
    start = end - (timedelta(hours=amount) if time_range.endswith("h") else timedelta(days=amount))
    return {"start": start.isoformat(), "end": end.isoformat()}


def _time_filter(time_range: str, window=None) -> Dict[str, Any]:
    window = window or _window(time_range)
    return {"range": {"@timestamp": {"gte": window["start"], "lt": window["end"]}}}


def _provenance(source, time_range, window, index, indicators, result=None):
    aggregations = (result or {}).get("aggregations") or {}
    def truncated(value):
        if isinstance(value, dict):
            return bool(value.get("sum_other_doc_count", 0) or value.get("doc_count_error_upper_bound", 0)) or any(truncated(v) for v in value.values())
        if isinstance(value, list):
            return any(truncated(v) for v in value)
        return False
    return {
        "collection_run_id": str(uuid.uuid4()), "source_id": source.source_id,
        "source_name": source.name, "time_range": time_range, "window": window,
        "index": index, "indicators": indicators,
        "aggregations_truncated_or_approximate": truncated(aggregations),
        "retrieved_at": datetime.now(timezone.utc).isoformat(),
    }


async def _search(source, index: str, body: Dict[str, Any]) -> Dict[str, Any]:
    try:
        response = await source._get_client().post(
            f"{index}/_search",
            params={"ignore_unavailable": "false", "allow_no_indices": "false"},
            json=body,
        )
        response.raise_for_status()
        result = response.json()
        total = (result.get("hits") or {}).get("total")
        if (result.get("timed_out") or result.get("terminated_early")
                or (result.get("_shards") or {}).get("failed", 0)
                or isinstance(total, dict) and total.get("relation", "eq") != "eq"):
            raise SecurityOnionUnavailable("Security Onion returned incomplete results; retry the lookup.")
        return result
    except httpx.TimeoutException as exc:
        raise SecurityOnionUnavailable("Security Onion did not answer in time. Try a shorter time range.") from exc
    except httpx.HTTPStatusError as exc:
        status = exc.response.status_code
        if status in (401, 403):
            message = "The Security Onion account is not allowed to read this data."
        else:
            message = f"Security Onion rejected the query (HTTP {status})."
        logger.warning("Security Onion query on %s failed with HTTP %s", index, status)
        raise SecurityOnionUnavailable(message) from exc
    except (httpx.HTTPError, RuntimeError, ValueError) as exc:
        logger.warning("Security Onion query on %s failed: %s", index, type(exc).__name__)
        raise SecurityOnionUnavailable("Security Onion could not be reached.") from exc


def _total(result: Dict[str, Any]) -> int:
    total = (result.get("hits") or {}).get("total")
    return total.get("value", 0) if isinstance(total, dict) else int(total or 0)


def _buckets(result: Dict[str, Any], name: str) -> List[Dict[str, Any]]:
    return [
        {"key": bucket.get("key_as_string", bucket.get("key")), "count": bucket.get("doc_count", 0)}
        for bucket in ((result.get("aggregations") or {}).get(name) or {}).get("buckets", [])
    ]


def _get(doc: Dict[str, Any], dotted: str):
    value: Any = doc
    for part in dotted.split("."):
        if not isinstance(value, dict):
            return None
        value = value.get(part)
    return value


def _alert(hit: Dict[str, Any]) -> Dict[str, Any]:
    src = hit.get("_source") or {}
    return {
        "id": hit.get("_id"),
        "timestamp": src.get("@timestamp"),
        "rule_name": _get(src, "rule.name"),
        "rule_id": _get(src, "rule.uuid"),
        "category": _get(src, "rule.category"),
        "severity": _get(src, "event.severity_label") or _get(src, "rule.severity"),
        "action": _get(src, "rule.action"),
        "source_ip": _get(src, "source.ip"),
        "destination_ip": _get(src, "destination.ip"),
        "transport": _get(src, "network.transport"),
        "sensor": _get(src, "observer.name"),
    }


async def status(source) -> Dict[str, Any]:
    """Which Security Onion data is readable on this source right now."""
    result = await _search(source, "logs-*-so*", {
        "size": 0,
        "track_total_hits": False,
        "query": {"bool": {"filter": [_time_filter("7d")]}},
        "aggs": {"datasets": {"terms": {"field": "event.dataset", "size": 60}}},
    })
    datasets = {bucket["key"]: bucket["count"] for bucket in _buckets(result, "datasets")}
    zeek = sorted(name.split(".", 1)[1] for name in datasets if name.startswith("zeek."))
    detections = await _search(source, DETECTION_INDEX, {"size": 0, "track_total_hits": True})
    return {
        "source_id": source.source_id,
        "source_name": source.name,
        "alerts_last_7d": datasets.get("suricata.alert", 0),
        "zeek_log_types": zeek,
        "zeek_events_last_7d": sum(count for name, count in datasets.items() if name.startswith("zeek.")),
        "detections": _total(detections),
        "has_alerts": "suricata.alert" in datasets,
        "has_zeek": bool(zeek),
    }


async def alerts(source, ips: Optional[List[str]] = None, time_range: str = "7d", limit: int = 20, *, window=None) -> Dict[str, Any]:
    """Suricata alerts, optionally limited to those involving any of ``ips``."""
    window = window or _window(time_range)
    filters = [_time_filter(time_range, window), {"term": {"event.dataset": "suricata.alert"}}]
    if ips:
        filters.append({"bool": {"minimum_should_match": 1, "should": [
            {"terms": {"source.ip": ips}}, {"terms": {"destination.ip": ips}},
        ]}})
    result = await _search(source, ALERT_INDEX, {
        "size": max(1, min(int(limit), 100)),
        "track_total_hits": True,
        "query": {"bool": {"filter": filters}},
        "sort": [{"@timestamp": {"order": "desc"}}],
        "_source": ["@timestamp", "rule.name", "rule.uuid", "rule.category", "rule.severity", "rule.action",
                    "event.severity_label", "source.ip", "destination.ip", "network.transport", "observer.name"],
        "aggs": {
            "rules": {"terms": {"field": "rule.name", "size": 10}},
            "severity": {"terms": {"field": "event.severity_label", "size": 6}},
        },
    })
    return {
        "time_range": time_range,
        "total": _total(result),
        "top_rules": _buckets(result, "rules"),
        "by_severity": _buckets(result, "severity"),
        "alerts": [_alert(hit) for hit in (result.get("hits") or {}).get("hits", [])],
        "provenance": _provenance(source, time_range, window, ALERT_INDEX, ips or [], result),
        "returned_count": len((result.get("hits") or {}).get("hits", [])),
        "records_truncated": _total(result) > len((result.get("hits") or {}).get("hits", [])),
    }


async def host_activity(source, ip: str, time_range: str = "7d") -> Dict[str, Any]:
    """Zeek view of one address: log types seen, who it talked to, and what it resolved."""
    if classify_indicator(ip) != "ip":
        raise ValueError("A valid IP address is required")
    involved = {"bool": {"minimum_should_match": 1, "should": [
        {"term": {"source.ip": ip}}, {"term": {"destination.ip": ip}},
    ]}}
    window = _window(time_range)
    result = await _search(source, ZEEK_INDEX, {
        "size": 0,
        "track_total_hits": True,
        "query": {"bool": {"filter": [_time_filter(time_range, window), involved]}},
        "aggs": {
            "log_types": {"terms": {"field": "event.dataset", "size": 30}},
            "as_client": {
                "filter": {"bool": {"filter": [{"term": {"source.ip": ip}}, {"term": {"event.dataset": "zeek.conn"}}]}},
                "aggs": {
                    "peers": {"terms": {"field": "destination.ip", "size": 10}},
                    "ports": {"terms": {"field": "destination.port", "size": 10}},
                },
            },
            "as_server": {
                "filter": {"bool": {"filter": [{"term": {"destination.ip": ip}}, {"term": {"event.dataset": "zeek.conn"}}]}},
                "aggs": {"peers": {"terms": {"field": "source.ip", "size": 10}}},
            },
            "dns": {
                "filter": {"bool": {"filter": [{"term": {"source.ip": ip}}, {"term": {"event.dataset": "zeek.dns"}}]}},
                "aggs": {"queries": {"terms": {"field": "dns.query.name", "size": 10}}},
            },
            "seen": {"stats": {"field": "@timestamp"}},
        },
    })
    aggs = result.get("aggregations") or {}
    seen = aggs.get("seen") or {}

    def nested(parent: str, name: str) -> List[Dict[str, Any]]:
        return [
            {"key": bucket.get("key"), "count": bucket.get("doc_count", 0)}
            for bucket in ((aggs.get(parent) or {}).get(name) or {}).get("buckets", [])
        ]

    return {
        "ip": ip,
        "time_range": time_range,
        "total_events": _total(result),
        "log_types": _buckets(result, "log_types"),
        "contacted": nested("as_client", "peers"),
        "destination_ports": nested("as_client", "ports"),
        "contacted_by": nested("as_server", "peers"),
        "dns_queries": nested("dns", "queries"),
        "first_seen": seen.get("min_as_string"),
        "last_seen": seen.get("max_as_string"),
        "provenance": _provenance(source, time_range, window, ZEEK_INDEX, [ip], result),
    }


async def domain_activity(source, domain: str, time_range: str = "7d") -> Dict[str, Any]:
    """Which hosts resolved a domain, from Zeek DNS logs."""
    if classify_indicator(domain) != "domain":
        raise ValueError("A valid domain name is required")
    window = _window(time_range)
    result = await _search(source, ZEEK_INDEX, {
        "size": 0,
        "track_total_hits": True,
        "query": {"bool": {"filter": [
            _time_filter(time_range, window), {"term": {"event.dataset": "zeek.dns"}},
            {"term": {"dns.query.name": domain.lower()}},
        ]}},
        "aggs": {
            "clients": {"terms": {"field": "source.ip", "size": 10}},
            "seen": {"stats": {"field": "@timestamp"}},
        },
    })
    seen = (result.get("aggregations") or {}).get("seen") or {}
    return {
        "domain": domain.lower(),
        "time_range": time_range,
        "total_queries": _total(result),
        "queried_by": _buckets(result, "clients"),
        "first_seen": seen.get("min_as_string"),
        "last_seen": seen.get("max_as_string"),
        "provenance": _provenance(source, time_range, window, ZEEK_INDEX, [domain.lower()], result),
    }


async def connections(source, ip_a: str, ip_b: str, time_range: str = "7d", limit: int = 20) -> Dict[str, Any]:
    """Zeek connection records between two addresses, in either direction."""
    if classify_indicator(ip_a) != "ip" or classify_indicator(ip_b) != "ip":
        raise ValueError("Two valid IP addresses are required")
    pair = {"bool": {"minimum_should_match": 1, "should": [
        {"bool": {"filter": [{"term": {"source.ip": ip_a}}, {"term": {"destination.ip": ip_b}}]}},
        {"bool": {"filter": [{"term": {"source.ip": ip_b}}, {"term": {"destination.ip": ip_a}}]}},
    ]}}
    result = await _search(source, ZEEK_INDEX, {
        "size": max(1, min(int(limit), 100)),
        "track_total_hits": True,
        "query": {"bool": {"filter": [_time_filter(time_range), {"term": {"event.dataset": "zeek.conn"}}, pair]}},
        "sort": [{"@timestamp": {"order": "desc"}}],
        "_source": ["@timestamp", "source.ip", "source.port", "destination.ip", "destination.port",
                    "network.transport", "connection.state_description", "network.community_id",
                    "client.ip_bytes", "server.ip_bytes"],
        "aggs": {"ports": {"terms": {"field": "destination.port", "size": 10}}},
    })
    records = []
    for hit in (result.get("hits") or {}).get("hits", []):
        src = hit.get("_source") or {}
        records.append({
            "timestamp": src.get("@timestamp"),
            "source_ip": _get(src, "source.ip"), "source_port": _get(src, "source.port"),
            "destination_ip": _get(src, "destination.ip"), "destination_port": _get(src, "destination.port"),
            "transport": _get(src, "network.transport"),
            "state": _get(src, "connection.state_description"),
            "community_id": _get(src, "network.community_id"),
            "bytes_sent": _get(src, "client.ip_bytes"), "bytes_received": _get(src, "server.ip_bytes"),
        })
    return {
        "ip_a": ip_a, "ip_b": ip_b, "time_range": time_range,
        "source_name": source.name,
        "total": _total(result),
        "destination_ports": _buckets(result, "ports"),
        "connections": records,
    }


async def case_summary(source, indicators: Dict[str, List[str]], time_range: str = "7d") -> Dict[str, Any]:
    """Alerts and per-indicator Zeek activity for a case's IPs and domains."""
    ips, domains = indicators.get("ip") or [], indicators.get("domain") or []
    window = _window(time_range)
    summary: Dict[str, Any] = {
        "source_name": source.name, "time_range": time_range,
        "indicators": {"ip": ips, "domain": domains},
        "alerts": None, "hosts": [], "domains": [],
        "provenance": _provenance(source, time_range, window, ([ALERT_INDEX] if ips else []) + [ZEEK_INDEX], {"ip": ips, "domain": domains}),
        "indicators_omitted": getattr(indicators, "omitted", None),
    }
    if ips:
        summary["alerts"] = await alerts(source, ips=ips, time_range=time_range, limit=15, window=window)
        ip_filter = {"bool": {"minimum_should_match": 1, "should": [
            {"terms": {"source.ip": ips}}, {"terms": {"destination.ip": ips}},
        ]}}
        result = await _search(source, ZEEK_INDEX, {
            "size": 0, "track_total_hits": False,
            "query": {"bool": {"filter": [_time_filter(time_range, window), ip_filter]}},
            "aggs": {"per_ip": {"filters": {"filters": {
                ip: {"bool": {"minimum_should_match": 1, "should": [
                    {"term": {"source.ip": ip}}, {"term": {"destination.ip": ip}},
                ]}} for ip in ips
            }}}},
        })
        per_ip = (((result.get("aggregations") or {}).get("per_ip") or {}).get("buckets")) or {}
        summary["hosts"] = [{"ip": ip, "zeek_events": (per_ip.get(ip) or {}).get("doc_count", 0)} for ip in ips]
    if domains:
        result = await _search(source, ZEEK_INDEX, {
            "size": 0, "track_total_hits": False,
            "query": {"bool": {"filter": [
                _time_filter(time_range, window), {"term": {"event.dataset": "zeek.dns"}},
                {"terms": {"dns.query.name": domains}},
            ]}},
            "aggs": {"names": {"terms": {"field": "dns.query.name", "size": 200}}},
        })
        counts = {bucket["key"]: bucket["count"] for bucket in _buckets(result, "names")}
        summary["provenance"]["aggregations_truncated_or_approximate"] |= _provenance(source, time_range, window, ZEEK_INDEX, domains, result)["aggregations_truncated_or_approximate"]
        summary["domains"] = [{"domain": name, "dns_queries": counts.get(name, 0)} for name in domains]
    return summary


async def window_readiness(source, time_range: str = "7d") -> Dict[str, Any]:
    """Whether alert and Zeek data actually exist in the window, so an empty search is not read as 'no activity'."""
    window = _window(time_range)
    found: Dict[str, Any] = {"time_range": time_range, "window": window, "source_id": source.source_id, "source_name": source.name}
    errors = []
    for key, index in (("alerts", ALERT_INDEX), ("zeek", ZEEK_INDEX)):
        try:
            result = await _search(source, index, {
                "size": 0, "track_total_hits": True,
                "query": {"bool": {"filter": [_time_filter(time_range, window)]}},
                "aggs": {"newest": {"max": {"field": "@timestamp"}}},
            })
            found[f"{key}_events"] = _total(result)
            found[f"{key}_newest"] = ((result.get("aggregations") or {}).get("newest") or {}).get("value_as_string")
        except SecurityOnionUnavailable as exc:
            found[f"{key}_events"] = None
            found[f"{key}_error"] = str(exc)
            errors.append(exc)
    if len(errors) == 2:
        raise errors[0]
    return found


def observations_from_summary(summary: Dict[str, Any], limit: int = 20) -> List[Dict[str, Any]]:
    """Findings from a scope search worth keeping as hunt evidence: alert rules, and peers outside the scope."""
    scope = set((summary.get("indicators") or {}).get("ip") or [])
    alert_block = summary.get("alerts") or {}
    found: List[Dict[str, Any]] = []
    for rule in (alert_block.get("top_rules") or [])[:10]:
        if rule.get("key"):
            found.append({"kind": "alert_rule", "title": f"Suricata alert: {rule['key']}"[:200],
                          "content": f"{rule.get('count', 0)} alert(s) in the scope over {summary.get('time_range')}."})
    peers: Dict[str, int] = {}
    for alert in alert_block.get("alerts") or []:
        pair = (alert.get("source_ip"), alert.get("destination_ip"))
        if not any(ip in scope for ip in pair):
            continue
        for ip in pair:
            if ip and ip not in scope and classify_indicator(ip) == "ip":
                peers[ip] = peers.get(ip, 0) + 1
    for ip, count in sorted(peers.items(), key=lambda kv: -kv[1])[:limit]:
        found.append({"kind": "peer_ip", "ioc_type": "ip", "ioc_value": ip, "title": f"Alert peer {ip}"[:200],
                      "content": f"Seen with a scope host in {count} alert(s) over {summary.get('time_range')}."})
    return found


def hunt_result_from_collection(readiness: Dict[str, Any], summary: Dict[str, Any]) -> Dict[str, Any]:
    """Turn a scope search into a hunt detection result without reading missing data as 'no hits'."""
    ips = (summary.get("indicators") or {}).get("ip") or []
    domains = (summary.get("indicators") or {}).get("domain") or []
    alert_block = summary.get("alerts") or {}
    alert_total = int(alert_block.get("total") or 0)
    zeek_by_ip = {h["ip"]: int(h.get("zeek_events") or 0) for h in summary.get("hosts") or []}
    dns_by_name = {d["domain"]: int(d.get("dns_queries") or 0) for d in summary.get("domains") or []}
    hits = alert_total + sum(zeek_by_ip.values()) + sum(dns_by_name.values())

    alerts_events, zeek_events = readiness.get("alerts_events"), readiness.get("zeek_events")
    alerts_known, zeek_known = alerts_events is not None, zeek_events is not None
    has_alerts, has_zeek = bool(alerts_events), bool(zeek_events)
    # An IP can be seen in either dataset; a domain only in Zeek DNS.
    covered = (not ips or has_alerts or has_zeek) and (not domains or has_zeek)

    seen_ips = {ip for ip, count in zeek_by_ip.items() if count}
    for alert in alert_block.get("alerts") or []:
        seen_ips.update(ip for ip in (alert.get("source_ip"), alert.get("destination_ip")) if ip in ips)
    affected = [ip for ip in ips if ip in seen_ips]

    if hits:
        result_type = "hits_found"
    elif covered and alerts_known and zeek_known:
        result_type = "no_hits"
    else:
        result_type = "inconclusive"

    parts = [f"Collected automatically from {summary.get('source_name') or readiness.get('source_name')} over {summary.get('time_range')}."]
    parts.append(f"Scope: {len(ips)} IP(s), {len(domains)} domain(s).")
    if hits:
        found = []
        if alert_total:
            rules = ", ".join(r["key"] for r in (alert_block.get("top_rules") or [])[:3] if r.get("key"))
            found.append(f"{alert_total} Suricata alert(s)" + (f" (top rules: {rules})" if rules else ""))
        if sum(zeek_by_ip.values()):
            found.append(f"{sum(zeek_by_ip.values())} Zeek event(s) across {len(affected) or len(seen_ips)} IP(s)")
        if sum(dns_by_name.values()):
            found.append(f"{sum(dns_by_name.values())} DNS query(ies) for {sum(1 for c in dns_by_name.values() if c)} domain(s)")
        parts.append("Found " + "; ".join(found) + ".")
    elif result_type == "no_hits":
        parts.append("No alerts or Zeek activity for the scope while the source had data in this window.")
    else:
        parts.append("Not enough source data in this window to conclude anything; widen the time range or check sensor ingest.")
    for key, label in (("alerts", "Suricata alerts"), ("zeek", "Zeek logs")):
        if readiness.get(f"{key}_events") == 0:
            parts.append(f"No {label} were present in the window.")
        elif readiness.get(f"{key}_events") is None:
            parts.append(f"{label} could not be queried.")
    omitted = {k: v for k, v in (summary.get("indicators_omitted") or {}).items() if v}
    if omitted:
        parts.append(f"Scope capped at {MAX_INDICATORS} per type; omitted {omitted}.")

    window = readiness.get("window") or {}
    return {
        "result_type": result_type,
        "hit_count": hits,
        "time_range_start": window.get("start"),
        "time_range_end": window.get("end"),
        "affected_systems": affected,
        "notes": " ".join(parts),
        "collection": {
            "method": "security_onion",
            "source_id": readiness.get("source_id"), "source_name": readiness.get("source_name"),
            "time_range": summary.get("time_range"), "window": window,
            "indicators": {"ip": ips, "domain": domains},
            "alerts_total": alert_total, "zeek_events": sum(zeek_by_ip.values()), "dns_queries": sum(dns_by_name.values()),
            "readiness": {k: readiness.get(k) for k in ("alerts_events", "zeek_events", "alerts_newest", "zeek_newest", "alerts_error", "zeek_error")},
            "provenance": summary.get("provenance"),
            "observations": observations_from_summary(summary),
        },
    }
