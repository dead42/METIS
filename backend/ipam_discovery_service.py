"""
IPAM Discovery Service
Queries connected Elasticsearch data sources (Zeek, Suricata) to discover
devices/IPs not already in IPAM, enriches them with network context, and
stores them as suggestions for analyst review.
"""

import asyncio
import ipaddress
import json
import logging
import re
import time
from abc import ABC, abstractmethod
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional

import httpx

from scan_level_config import resolve_scan_level_config
from ipam_discovery_mapping_lock import DiscoveryMappingGuard, mapping_snapshot
from ipam_dhcp_identity import normalize_dhcp_mac
from ipam_freshness import trustworthy_observation_time
from ipam_passive_scope import reject_ipv4_mapped_scope

logger = logging.getLogger(__name__)

NETWORK_PAGE_SIZE = 500
NETWORK_MAX_PAGES_PER_FIELD_BATCH = 20
NETWORK_MAX_REQUESTS = 200
NETWORK_INDEX_BATCH_SIZE = 10


class DiscoveryResults(list):
    """List-compatible agent result with per-invocation diagnostics."""
    def __init__(self):
        super().__init__()
        self.errors = []
        self.truncations = []
        self.scope_errors = []
        self.scope_skipped_fields = []


def _check_discovery_response(data):
    if data.get("timed_out") or data.get("_shards", {}).get("failed", 0):
        raise RuntimeError("Elasticsearch returned a timed-out or partial search")
    return data["aggregations"]["unique_ips"]


def _normalize_host_ip(value) -> Optional[str]:
    """Normalize a bare IP or full-length host prefix; reject subnets."""
    text = str(value or "").strip()
    if not text:
        return None
    try:
        if "/" in text:
            network = ipaddress.ip_network(text, strict=True)
            if network.prefixlen != network.max_prefixlen:
                return None
            return str(network.network_address)
        return str(ipaddress.ip_address(text))
    except (ValueError, TypeError):
        return None


async def _discovery_schema(source):
    discover = getattr(source, "discover_schema_for_ipam", None) or source.discover_schema
    return await discover()


def _out_of_scope_ip_ranges(networks):
    """Return gaps in Elasticsearch's 128-bit IP space, including mapped IPv4."""
    mapped_start = 0xffff << 32
    mapped_end = mapped_start + (1 << 32) - 1
    max_ip = (1 << 128) - 1
    allowed = []
    for network in networks:
        start, end = int(network.network_address), int(network.broadcast_address)
        if network.version == 4:
            allowed.append((mapped_start + start, mapped_start + end))
        else:
            # Elasticsearch represents IPv4 as IPv4-mapped IPv6 internally.
            if start < mapped_start:
                allowed.append((start, min(end, mapped_start - 1)))
            if end > mapped_end:
                allowed.append((max(start, mapped_end + 1), end))
    merged = []
    for start, end in sorted(allowed):
        if merged and start <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(end, merged[-1][1]))
        else:
            merged.append((start, end))
    gaps = []
    cursor = 0
    for start, end in merged:
        if cursor < start:
            gaps.append((cursor, start - 1))
        cursor = end + 1
    if cursor <= max_ip:
        gaps.append((cursor, max_ip))
    return [(str(ipaddress.IPv6Address(start)), str(ipaddress.IPv6Address(end)))
            for start, end in gaps]


def _apply_topology_node_limit(nodes, links, max_nodes):
    """Cap final graph nodes, prioritizing known inventory and busy peers."""
    truncated = len(nodes) > max_nodes
    if not truncated:
        return nodes, links, False

    nodes.sort(key=lambda node: (
        node.get("networkStatus") != "known",
        -(node.get("connections") or 0),
        -(node.get("bytes") or 0),
        node.get("id", ""),
    ))
    nodes = nodes[:max_nodes]
    retained_ids = {node.get("id") for node in nodes}
    links = [link for link in links
             if link.get("source") in retained_ids
             and link.get("target") in retained_ids]
    return nodes, links, True


# ---------------------------------------------------------------------------
# Agent base & concrete implementations
# ---------------------------------------------------------------------------

def _topology_event_value(document: Dict[str, Any], field: str, default=None) -> Any:
    """Read an Elasticsearch field from either flattened or nested _source."""
    if field in document:
        return document[field]
    value: Any = document
    for part in field.split("."):
        if not isinstance(value, dict) or part not in value:
            return default
        value = value[part]
    return value

class DiscoveryAgent(ABC):
    """Base class for discovery agents."""

    name: str = "base"
    description: str = ""

    @abstractmethod
    async def discover(self, es_source, time_range: str = "7d",
                       existing_ips: set = None) -> List[Dict[str, Any]]:
        raise NotImplementedError

    @staticmethod
    def _parse_time_range(time_range: str) -> Optional[str]:
        """Convert '7d' style range to ES-compatible 'now-7d'."""
        m = re.match(r'^(\d+)([smhdwM])$', time_range)
        if not m:
            return None
        val, unit = int(m.group(1)), m.group(2)
        # Cap to reasonable maximums to prevent ES OOM/timeout
        max_vals = {
            's': 86400,   # 1 day
            'm': 43200,   # 30 days
            'h': 720,     # 30 days
            'd': 365,     # 1 year
            'w': 52,      # 1 year
            'M': 12,      # 1 year (months)
        }
        if val > max_vals.get(unit, 365):
            val = max_vals[unit]
        return f"now-{val}{unit}"

    @staticmethod
    def _is_valid_ip(ip_str: str) -> bool:
        """Check if string is a valid non-link-local, non-multicast IP."""
        try:
            ip = ipaddress.ip_address(ip_str)
            return (
                not ip.is_loopback
                and not ip.is_link_local
                and not ip.is_multicast
                and not ip.is_unspecified
                and str(ip) != "0.0.0.0"
                and str(ip) != "255.255.255.255"
            )
        except (ValueError, TypeError):
            return False

    @staticmethod
    def _ip_in_any_network(ip_str: str, existing_networks: set) -> bool:
        """Check for an explicit host record; subnet containers never match."""
        ip = _normalize_host_ip(ip_str)
        if not ip:
            return False
        return any(_normalize_host_ip(value) == ip for value in (existing_networks or ()))


class NetworkConnectionsAgent(DiscoveryAgent):
    """Queries Zeek connection logs and general network data for unique IPs."""

    name = "network_connections"
    description = "Discovers IPs from Zeek connection logs and network flow data"

    async def discover(self, es_source, time_range: str = "7d",
                       existing_ips: set = None,
                       allowed_networks: Optional[List[str]] = None) -> List[Dict[str, Any]]:
        existing_ips = existing_ips or set()
        client = es_source._get_client()
        networks = None
        if allowed_networks is not None:
            if not allowed_networks:
                raise ValueError("Scheduled discovery requires at least one approved CIDR")
            try:
                networks = [ipaddress.ip_network(value, strict=True)
                            for value in allowed_networks]
                for network in networks:
                    reject_ipv4_mapped_scope(network)
            except (TypeError, ValueError) as exc:
                raise ValueError("Scheduled discovery received an invalid approved CIDR") from exc
        excluded_ranges = _out_of_scope_ip_ranges(networks) if networks is not None else []

        # Find connection-type indices
        indices = await _discovery_schema(es_source)
        conn_indices = list(dict.fromkeys(
            idx["name"] for idx in indices
            if idx["data_type"] in ("network_connections", "network_metadata",
                                     "web_traffic", "firewall", "other")
            and idx["docs_count"] > 0
        ))
        ip_fields = ["source.ip", "destination.ip", "client.ip", "server.ip",
                      "id.orig_h", "id.resp_h", "host.ip"]
        result = DiscoveryResults()
        if not conn_indices:
            if networks is not None:
                result.scope_errors.append({"reason": "no_connection_indices"})
            return result

        gte = self._parse_time_range(time_range)

        discovered = {}
        requests = 0
        scoped_query_count = 0

        for batch_start in range(0, len(conn_indices), NETWORK_INDEX_BATCH_SIZE):
            batch = conn_indices[batch_start:batch_start + NETWORK_INDEX_BATCH_SIZE]
            index_pattern = ",".join(batch)
            scoped_fields = None
            if networks is not None:
                # CIDR range queries are safe only for fields Elasticsearch
                # actually maps as IPs. Never fall back to unscoped queries
                # for keyword/text fields such as legacy Zeek id.orig_h.
                try:
                    response = await client.get(
                        f"/{index_pattern}/_field_caps?fields={','.join(ip_fields)}"
                    )
                    response.raise_for_status()
                    field_caps = response.json().get("fields", {})
                    scoped_fields = set()
                    for field in ip_fields:
                        types = field_caps.get(field, {})
                        if set(types) == {"ip"} and types["ip"].get("searchable") is True \
                                and types["ip"].get("aggregatable") is True:
                            scoped_fields.add(field)
                        else:
                            result.scope_skipped_fields.append({
                                "indices": batch, "field": field,
                                "reason": "field_not_mapped_as_aggregatable_ip",
                            })
                except Exception as exc:
                    raise RuntimeError(
                        f"Could not verify IP field mappings for approved CIDR queries: {exc}"
                    ) from exc
            for field in ip_fields:
                if scoped_fields is not None and field not in scoped_fields:
                    continue
                if networks is not None:
                    scoped_query_count += 1
                body = {
                    "size": 0,
                    "query": {"bool": {"filter": [{"exists": {"field": field}}]}},
                    "aggs": {
                        "unique_ips": {
                            "composite": {
                                "size": NETWORK_PAGE_SIZE,
                                "sources": [{"ip": {"terms": {"field": field}}}],
                            },
                            "aggs": {
                                "first_seen": {"min": {"field": "@timestamp"}},
                                "last_seen": {"max": {"field": "@timestamp"}},
                            },
                        }
                    },
                }
                if networks is not None:
                    body["query"]["bool"]["filter"].append({
                        "bool": {
                            "should": [
                                {"range": {field: {
                                    "gte": str(network.network_address),
                                    "lte": str(network.broadcast_address),
                                }}} for network in networks
                            ],
                            "minimum_should_match": 1,
                        }
                    })
                    # A range query matches any value in a multivalued field.
                    # Exclude documents with any out-of-scope values before aggregation.
                    body["query"]["bool"]["must_not"] = [
                        {"range": {field: {"gte": start, "lte": end}}}
                        for start, end in excluded_ranges
                    ]
                if gte:
                    body["query"]["bool"]["filter"].append(
                        {"range": {"@timestamp": {"gte": gte}}}
                    )

                after = None
                seen_after_keys = set()
                for page in range(NETWORK_MAX_PAGES_PER_FIELD_BATCH):
                    if requests >= NETWORK_MAX_REQUESTS:
                        result.truncations.append({"field": field, "indices": batch,
                                                   "reason": "request_limit"})
                        break
                    if after is not None:
                        body["aggs"]["unique_ips"]["composite"]["after"] = after
                    try:
                        requests += 1
                        resp = await client.post(
                            f"/{index_pattern}/_search?expand_wildcards=all&allow_partial_search_results=false",
                            json=body,
                            timeout=httpx.Timeout(connect=5.0, read=30.0, write=5.0, pool=5.0),
                        )
                        resp.raise_for_status()
                        aggregation = _check_discovery_response(resp.json())
                        buckets = aggregation["buckets"]
                        next_after = aggregation.get("after_key")
                        if buckets and next_after:
                            if not isinstance(next_after, dict) or "ip" not in next_after:
                                raise ValueError("Invalid composite after_key")
                            encoded_after = json.dumps(next_after, sort_keys=True)
                            if encoded_after in seen_after_keys:
                                raise ValueError("Repeated composite after_key")
                            seen_after_keys.add(encoded_after)
                        for b in buckets:
                            ip_str = b.get("key", {}).get("ip", "")
                            if not self._is_valid_ip(ip_str) or self._ip_in_any_network(ip_str, existing_ips):
                                continue
                            if networks is not None:
                                try:
                                    address = ipaddress.ip_address(ip_str)
                                except ValueError:
                                    continue
                                if not any(address.version == network.version and address in network
                                           for network in networks):
                                    continue
                            count = b.get("doc_count", 0)
                            first = b.get("first_seen", {}).get("value_as_string")
                            last = b.get("last_seen", {}).get("value_as_string")
                            if ip_str in discovered:
                                discovered[ip_str]["times_seen"] += count
                                if first and (not discovered[ip_str]["first_seen"] or first < discovered[ip_str]["first_seen"]):
                                    discovered[ip_str]["first_seen"] = first
                                if last and (not discovered[ip_str]["last_seen"] or last > discovered[ip_str]["last_seen"]):
                                    discovered[ip_str]["last_seen"] = last
                            else:
                                discovered[ip_str] = {
                                    "ip_address": ip_str,
                                    "times_seen": count,
                                    "first_seen": first,
                                    "last_seen": last,
                                    "agent": self.name,
                                }
                        if not buckets:
                            break
                        if not next_after:
                            if len(buckets) >= NETWORK_PAGE_SIZE:
                                result.truncations.append({"field": field, "indices": batch,
                                                           "reason": "missing_after_key"})
                            break
                        after = next_after
                    except Exception as e:
                        logger.warning(f"[NetworkConnectionsAgent] field={field} error: {e}")
                        result.errors.append({"field": field, "indices": batch, "error": str(e)})
                        break
                else:
                    result.truncations.append({"field": field, "indices": batch,
                                               "reason": "page_limit"})

        result.extend(discovered.values())
        if networks is not None and scoped_query_count == 0:
            result.scope_errors.append({
                "indices": conn_indices, "reason": "no_supported_ip_fields",
            })
        return result


class IDSAlertsAgent(DiscoveryAgent):
    """Queries Suricata/IDS alert indices for IPs involved in security events."""

    name = "ids_alerts"
    description = "Discovers IPs from Suricata and IDS alert data"

    async def discover(self, es_source, time_range: str = "7d",
                       existing_ips: set = None) -> List[Dict[str, Any]]:
        existing_ips = existing_ips or set()
        client = es_source._get_client()

        indices = await _discovery_schema(es_source)
        alert_indices = [
            idx["name"] for idx in indices
            if idx["data_type"] in ("ids_alerts", "ids_metadata", "alerts")
            and idx["docs_count"] > 0
        ]
        if not alert_indices:
            return []

        result = DiscoveryResults()
        if len(alert_indices) > 10:
            result.truncations.append({"reason": "index_limit", "omitted_indices": alert_indices[10:]})
        index_pattern = ",".join(alert_indices[:10])
        gte = self._parse_time_range(time_range)
        ip_fields = ["source.ip", "destination.ip", "src_ip", "dst_ip",
                      "id.orig_h", "id.resp_h"]

        discovered = {}

        for field in ip_fields:
            body = {
                "size": 0,
                "query": {"bool": {"filter": [{"exists": {"field": field}}]}},
                "aggs": {
                    "unique_ips": {
                        "terms": {"field": field, "size": 500},
                        "aggs": {
                            "first_seen": {"min": {"field": "@timestamp"}},
                            "last_seen": {"max": {"field": "@timestamp"}},
                        },
                    }
                },
            }
            if gte:
                body["query"]["bool"]["filter"].append(
                    {"range": {"@timestamp": {"gte": gte}}}
                )
            try:
                resp = await client.post(
                    f"/{index_pattern}/_search?expand_wildcards=all&allow_partial_search_results=false",
                    json=body,
                    timeout=httpx.Timeout(connect=5.0, read=30.0, write=5.0, pool=5.0),
                )
                resp.raise_for_status()
                data = resp.json()
                aggregation = _check_discovery_response(data)
                if aggregation.get("sum_other_doc_count", 0) > 0:
                    result.truncations.append({"field": field, "reason": "terms_limit"})
                buckets = aggregation["buckets"]
                for b in buckets:
                    ip_str = b.get("key", "")
                    if not self._is_valid_ip(ip_str):
                        continue
                    if self._ip_in_any_network(ip_str, existing_ips):
                        continue
                    count = b.get("doc_count", 0)
                    first = b.get("first_seen", {}).get("value_as_string")
                    last = b.get("last_seen", {}).get("value_as_string")
                    if ip_str in discovered:
                        discovered[ip_str]["times_seen"] += count
                    else:
                        discovered[ip_str] = {
                            "ip_address": ip_str,
                            "times_seen": count,
                            "first_seen": first,
                            "last_seen": last,
                            "agent": self.name,
                        }
            except Exception as e:
                logger.warning(f"[IDSAlertsAgent] field={field} error: {e}")
                result.errors.append({"field": field, "indices": alert_indices[:10], "error": str(e)})

        result.extend(discovered.values())
        return result


class _FieldBasedDiscoveryAgent(DiscoveryAgent):
    """Generic discovery agent that finds unique IPs in a list of indices,
    aggregating across a configurable list of IP-bearing fields. Used for
    DNS / DHCP / auth / firewall discovery so each new agent is ~5 lines."""

    name = "field_based"
    description = ""
    data_types: tuple = ()
    ip_fields: tuple = ()

    async def discover(self, es_source, time_range: str = "7d",
                       existing_ips: set = None) -> List[Dict[str, Any]]:
        existing_ips = existing_ips or set()
        client = es_source._get_client()
        indices = await _discovery_schema(es_source)
        target_indices = [
            idx["name"] for idx in indices
            if idx["data_type"] in self.data_types and idx["docs_count"] > 0
        ]
        if not target_indices:
            return []

        result = DiscoveryResults()
        if len(target_indices) > 10:
            result.truncations.append({"reason": "index_limit", "omitted_indices": target_indices[10:]})
        index_pattern = ",".join(target_indices[:10])
        gte = self._parse_time_range(time_range)
        discovered = {}

        for field in self.ip_fields:
            body = {
                "size": 0,
                "query": {"bool": {"filter": [{"exists": {"field": field}}]}},
                "aggs": {"unique_ips": {
                    "terms": {"field": field, "size": 500},
                    "aggs": {
                        "first_seen": {"min": {"field": "@timestamp"}},
                        "last_seen": {"max": {"field": "@timestamp"}},
                    }}}
            }
            if gte:
                body["query"]["bool"]["filter"].append(
                    {"range": {"@timestamp": {"gte": gte}}})
            try:
                resp = await client.post(
                    f"/{index_pattern}/_search?expand_wildcards=all&allow_partial_search_results=false",
                    json=body,
                    timeout=httpx.Timeout(connect=5.0, read=20.0, write=5.0, pool=5.0),
                )
                resp.raise_for_status()
                data = resp.json()
                aggregation = _check_discovery_response(data)
                if aggregation.get("sum_other_doc_count", 0) > 0:
                    result.truncations.append({"field": field, "reason": "terms_limit"})
                for b in aggregation["buckets"]:
                    ip_str = b.get("key", "")
                    if not self._is_valid_ip(ip_str):
                        continue
                    if self._ip_in_any_network(ip_str, existing_ips):
                        continue
                    count = b.get("doc_count", 0)
                    first = b.get("first_seen", {}).get("value_as_string")
                    last = b.get("last_seen", {}).get("value_as_string")
                    if ip_str in discovered:
                        discovered[ip_str]["times_seen"] += count
                    else:
                        discovered[ip_str] = {
                            "ip_address": ip_str, "times_seen": count,
                            "first_seen": first, "last_seen": last, "agent": self.name,
                        }
            except Exception as e:
                logger.warning(f"[{self.name}] field={field} error: {e}")
                result.errors.append({"field": field, "indices": target_indices[:10], "error": str(e)})
        result.extend(discovered.values())
        return result


class DNSDiscoveryAgent(_FieldBasedDiscoveryAgent):
    """Discovers IPs from Zeek DNS logs (resolvers + answer A/AAAA records)."""
    name = "dns"
    description = "Discovers IPs from DNS query/answer fields"
    data_types = ("dns",)
    ip_fields = ("source.ip", "destination.ip", "id.orig_h", "id.resp_h",
                 "dns.resolved_ip", "dns.answers.data", "answers")


class DHCPDiscoveryAgent(_FieldBasedDiscoveryAgent):
    """Discovers IPs from DHCP lease/request indices."""
    name = "dhcp"
    description = "Discovers IPs from DHCP leases and requests"
    data_types = ("dhcp", "network_metadata")
    ip_fields = ("source.ip", "destination.ip",
                 "dhcp.client_ip", "dhcp.assigned_ip",
                 "client.ip", "host.ip")


class AuthDiscoveryAgent(_FieldBasedDiscoveryAgent):
    """Discovers IPs from Kerberos / LDAP / Windows authentication logs."""
    name = "authentication"
    description = "Discovers IPs from authentication and identity logs"
    data_types = ("authentication", "host_events")
    ip_fields = ("source.ip", "client.ip", "user.client.ip",
                 "winlog.event_data.IpAddress", "id.orig_h")


class FirewallDiscoveryAgent(_FieldBasedDiscoveryAgent):
    """Discovers IPs from firewall (Palo Alto / Fortinet / Checkpoint) logs."""
    name = "firewall"
    description = "Discovers IPs from firewall traffic logs"
    data_types = ("firewall",)
    ip_fields = ("source.ip", "destination.ip", "client.ip", "server.ip",
                 "src_ip", "dst_ip")


# ---------------------------------------------------------------------------
# Enrichment agents
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Well-known port/service/protocol reference data
# ---------------------------------------------------------------------------

PORT_SERVICE_MAP = {
    20: "FTP-Data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 67: "DHCP-Server", 68: "DHCP-Client", 69: "TFTP",
    80: "HTTP", 88: "Kerberos", 110: "POP3", 111: "RPCBind",
    123: "NTP", 135: "MS-RPC", 137: "NetBIOS-NS", 138: "NetBIOS-DGM",
    139: "NetBIOS-SSN", 143: "IMAP", 161: "SNMP", 162: "SNMP-Trap",
    179: "BGP", 389: "LDAP", 443: "HTTPS", 445: "SMB",
    464: "Kerberos-Change", 500: "IKE/IPsec", 514: "Syslog",
    520: "RIP", 523: "IBM-DB2", 636: "LDAPS", 993: "IMAPS",
    995: "POP3S", 1433: "MSSQL", 1521: "Oracle", 1812: "RADIUS",
    1813: "RADIUS-Acct", 2049: "NFS", 3306: "MySQL", 3389: "RDP",
    5060: "SIP", 5061: "SIP-TLS", 5432: "PostgreSQL", 5900: "VNC",
    5985: "WinRM", 5986: "WinRM-TLS", 6379: "Redis",
    8080: "HTTP-Proxy", 8443: "HTTPS-Alt", 8888: "HTTP-Alt",
    9200: "Elasticsearch", 9300: "ES-Transport", 27017: "MongoDB",
}

# Ports strongly associated with specific device roles
ROUTER_PORTS = {179, 520, 521, 1985, 2601, 2602, 2604, 2605,  # BGP, RIP, HSRP, Zebra
                500, 4500, 1701, 1723, 47}                      # IKE/IPsec, L2TP, PPTP, GRE
SWITCH_PORTS = {161, 162}  # SNMP (combined with other heuristics)
INFRASTRUCTURE_PORTS = {67, 68, 69, 123, 161, 162, 514, 1812, 1813, 2049}
SERVER_PORTS = {22, 25, 53, 80, 110, 143, 389, 443, 445, 636, 993, 995,
                1433, 1521, 3306, 3389, 5432, 8080, 8443, 9200}
PRINTER_PORTS = {515, 631, 9100}

# Known network infrastructure equipment manufacturers (OUI vendor prefixes)
# Used to identify routers, switches, APs, and firewalls from MAC OUI
NETWORK_VENDOR_ROUTER = {
    "cisco", "juniper", "arista", "mikrotik", "ubiquiti", "vyos",
    "palo alto", "fortinet", "fortigate", "sonicwall", "watchguard",
    "check point", "barracuda", "sophos", "peplink", "draytek",
    "cradlepoint", "sierra wireless", "netgear", "tp-link",
    "zyxel", "brocade", "a10 networks", "f5 networks",
}
NETWORK_VENDOR_SWITCH = {
    "cisco", "juniper", "arista", "aruba", "hewlett packard enterprise",
    "extreme networks", "dell networking", "brocade", "ruckus",
    "allied telesis", "netgear", "d-link", "tp-link", "zyxel",
    "ubiquiti", "mikrotik",
}
# Vendors that are ONLY networking equipment (not general purpose servers/PCs)
NETWORK_ONLY_VENDORS = {
    "cisco", "juniper", "arista", "mikrotik", "ubiquiti", "aruba",
    "fortinet", "fortigate", "palo alto", "sonicwall", "watchguard",
    "check point", "extreme networks", "allied telesis", "ruckus",
    "brocade", "draytek", "peplink", "cradlepoint", "vyos",
    "barracuda", "a10 networks", "f5 networks",
}
# ICMP types that indicate routing behavior
ROUTER_ICMP_TYPES = {"redirect", "time-exceeded", "destination-unreachable"}
# Multicast addresses used by routing protocols
ROUTER_MULTICAST = {
    "224.0.0.1",   # All hosts
    "224.0.0.2",   # All routers
    "224.0.0.5",   # OSPF all routers
    "224.0.0.6",   # OSPF DR
    "224.0.0.9",   # RIPv2
    "224.0.0.10",  # EIGRP
    "224.0.0.18",  # VRRP
    "224.0.0.102", # HSRP v2
    "224.0.0.251", # mDNS
    "224.0.0.252", # LLMNR
}

# User-agent to OS mapping patterns
UA_OS_PATTERNS = [
    (r'Windows NT 10\.0.*build[/ ](\d{5})', 'Windows', lambda m: f'Windows {"11" if int(m.group(1)) >= 22000 else "10"} (Build {m.group(1)})'),
    (r'Windows NT 10\.0', 'Windows', lambda m: 'Windows 10/11'),
    (r'Windows NT 6\.3', 'Windows', lambda m: 'Windows 8.1'),
    (r'Windows NT 6\.2', 'Windows', lambda m: 'Windows 8'),
    (r'Windows NT 6\.1', 'Windows', lambda m: 'Windows 7'),
    (r'Windows NT 6\.0', 'Windows', lambda m: 'Windows Vista'),
    (r'Windows NT 5\.1', 'Windows', lambda m: 'Windows XP'),
    (r'Windows Server', 'Windows', lambda m: 'Windows Server'),
    (r'Mac OS X (\d+[._]\d+[._]?\d*)', 'MacOS', lambda m: f'macOS {m.group(1).replace("_", ".")}'),
    (r'iPhone OS (\d+[._]\d+)', 'MacOS', lambda m: f'iOS {m.group(1).replace("_", ".")}'),
    (r'iPad.*OS (\d+[._]\d+)', 'MacOS', lambda m: f'iPadOS {m.group(1).replace("_", ".")}'),
    (r'Android (\d+\.?\d*)', 'Linux', lambda m: f'Android {m.group(1)}'),
    (r'CentOS', 'Linux', lambda m: 'CentOS Linux'),
    (r'Ubuntu[/ ](\d+\.\d+)', 'Linux', lambda m: f'Ubuntu {m.group(1)}'),
    (r'Fedora', 'Linux', lambda m: 'Fedora Linux'),
    (r'Red Hat|RHEL', 'Linux', lambda m: 'RHEL'),
    (r'Rocky', 'Linux', lambda m: 'Rocky Linux'),
    (r'Debian', 'Linux', lambda m: 'Debian Linux'),
    (r'Linux', 'Linux', lambda m: 'Linux'),
]

# HTTP Server header to OS mapping (server-side response headers)
SERVER_HEADER_OS_PATTERNS = [
    (r'Apache/[\d.]+\s*\(Ubuntu\)', 'Linux', lambda m: 'Ubuntu Linux'),
    (r'Apache/[\d.]+\s*\(Debian\)', 'Linux', lambda m: 'Debian Linux'),
    (r'Apache/[\d.]+\s*\(CentOS\)', 'Linux', lambda m: 'CentOS Linux'),
    (r'Apache/[\d.]+\s*\(Red Hat\)', 'Linux', lambda m: 'RHEL'),
    (r'Apache/[\d.]+\s*\(Fedora\)', 'Linux', lambda m: 'Fedora Linux'),
    (r'Apache/[\d.]+\s*\(Win\w*\)', 'Windows', lambda m: 'Windows (Apache)'),
    (r'Apache/[\d.]+\s*\(Unix\)', 'Linux', lambda m: 'Unix/Linux'),
    (r'Apache/([\d.]+)', 'Linux', lambda m: f'Linux (Apache {m.group(1)})'),
    (r'Microsoft-IIS/([\d.]+)', 'Windows', lambda m: f'Windows (IIS {m.group(1)})'),
    (r'Microsoft-HTTPAPI/([\d.]+)', 'Windows', lambda m: f'Windows (HTTP.sys {m.group(1)})'),
    (r'nginx/([\d.]+)', 'Linux', lambda m: f'Linux (nginx {m.group(1)})'),
    (r'nginx', 'Linux', lambda m: 'Linux (nginx)'),
    (r'lighttpd', 'Linux', lambda m: 'Linux (lighttpd)'),
    (r'OpenResty', 'Linux', lambda m: 'Linux (OpenResty)'),
    (r'Caddy', 'Linux', lambda m: 'Linux (Caddy)'),
    (r'MikroTik', 'Other', lambda m: 'MikroTik RouterOS'),
    (r'Cisco', 'Cisco', lambda m: 'Cisco IOS'),
    (r'ESXi', 'Linux', lambda m: 'VMware ESXi'),
    (r'AkamaiGHost', 'Linux', lambda m: 'Linux (Akamai)'),
    (r'cloudflare', 'Linux', lambda m: 'Linux (Cloudflare)'),
]

# SSH banner to OS mapping
SSH_OS_PATTERNS = [
    (r'OpenSSH.*?Ubuntu', 'Linux', 'Ubuntu Linux'),
    (r'OpenSSH.*?Debian', 'Linux', 'Debian Linux'),
    (r'OpenSSH.*?el\d', 'Linux', 'RHEL/CentOS'),
    (r'OpenSSH.*?fc\d', 'Linux', 'Fedora Linux'),
    (r'OpenSSH_for_Windows', 'Windows', 'Windows (OpenSSH)'),
    (r'Cisco', 'Cisco', 'Cisco IOS'),
    (r'ROSSSH', 'Other', 'MikroTik RouterOS'),
    (r'dropbear', 'Linux', 'Linux (Dropbear SSH)'),
    (r'OpenSSH', 'Linux', 'Linux'),
]


class EnrichmentAgent(ABC):
    """Base class for enrichment agents that add context to discovered IPs."""

    name: str = "base"

    @staticmethod
    def _find_indices(indices, data_types):
        """Find matching indices by data_type set.
        
        SecurityOnion puts all Zeek logs into a single index
        (.ds-logs-zeek-so-*) which classifies as 'network_metadata'.
        Include 'network_metadata' alongside specific types so
        enrichers search the right index."""
        return [
            idx["name"] for idx in indices
            if idx["data_type"] in data_types and idx["docs_count"] > 0
        ]

    @abstractmethod
    async def enrich(self, ip_address: str, es_source,
                     time_range: str = "7d") -> Dict[str, Any]:
        raise NotImplementedError


def _passive_mac_event_observation(aggregations, ip_address):
    """Return one MAC/time pair only when IP-filtered event buckets agree."""
    mac_times = {}
    truncated = False
    invalid_mac_seen = False
    for aggregate_name in ("mac_as_source", "mac_as_dest"):
        aggregate = aggregations.get(aggregate_name, {})
        for field_name in ("mac", "mac_orig", "mac_resp", "mac_zeek"):
            terms = aggregate.get(field_name, {})
            truncated = truncated or bool(terms.get("sum_other_doc_count", 0))
            for bucket in terms.get("buckets", []):
                raw_mac = bucket.get("key")
                mac = normalize_dhcp_mac(raw_mac)
                if not mac:
                    invalid_mac_seen = invalid_mac_seen or bool(raw_mac)
                    continue
                stamp = trustworthy_observation_time(
                    bucket.get("last_seen", {}).get("value_as_string"))
                mac_times.setdefault(mac, [])
                if stamp is not None:
                    mac_times[mac].append(stamp)
    if truncated or invalid_mac_seen or len(mac_times) != 1:
        return None
    mac, timestamps = next(iter(mac_times.items()))
    if not timestamps:
        return None
    return {
        "ip": ip_address,
        "mac_address": mac,
        "observed_at": max(timestamps).isoformat(),
        "provenance": "elasticsearch_event",
    }


class ConnectionProfileEnricher(EnrichmentAgent):
    """Enriches with connection profile: top ports, protocols, bytes, peer count,
    listening ports (as server), connecting ports (as client), and service mapping."""

    name = "connection_profile"

    async def enrich(self, ip_address: str, es_source,
                     time_range: str = "7d") -> Dict[str, Any]:
        client = es_source._get_client()
        indices = await es_source.discover_schema()
        conn_indices = [
            idx["name"] for idx in indices
            if idx["data_type"] in ("network_connections", "network_metadata")
            and idx["docs_count"] > 0
        ]
        if not conn_indices:
            return {}

        index_pattern = ",".join(conn_indices[:5])
        gte = DiscoveryAgent._parse_time_range(time_range)

        # Build query for this IP across multiple fields
        ip_queries = []
        for field in ["source.ip", "destination.ip", "id.orig_h", "id.resp_h"]:
            ip_queries.append({"term": {field: ip_address}})

        def mac_terms(field):
            return {
                "terms": {"field": field, "size": 20},
                "aggs": {"last_seen": {"max": {"field": "@timestamp"}}},
            }

        body = {
            "size": 0,
            "query": {
                "bool": {
                    "should": ip_queries,
                    "minimum_should_match": 1,
                    "filter": [],
                }
            },
            "aggs": {
                # Ports where this IP is the DESTINATION (listening / server ports)
                "listening_ports": {
                    "filter": {
                        "bool": {"should": [
                            {"term": {"destination.ip": ip_address}},
                            {"term": {"id.resp_h": ip_address}},
                            {"term": {"server.ip": ip_address}},
                        ], "minimum_should_match": 1}
                    },
                    "aggs": {
                        "ports": {"terms": {"field": "destination.port", "size": 20, "missing": -1}},
                        "ports_zeek": {"terms": {"field": "id.resp_p", "size": 20, "missing": -1}},
                        "unique_clients": {"cardinality": {"field": "source.ip"}},
                        "unique_clients_zeek": {"cardinality": {"field": "id.orig_h"}},
                    }
                },
                # Ports this IP connects TO (client ports)
                "connecting_ports": {
                    "filter": {
                        "bool": {"should": [
                            {"term": {"source.ip": ip_address}},
                            {"term": {"id.orig_h": ip_address}},
                            {"term": {"client.ip": ip_address}},
                        ], "minimum_should_match": 1}
                    },
                    "aggs": {
                        "ports": {"terms": {"field": "destination.port", "size": 20, "missing": -1}},
                        "ports_zeek": {"terms": {"field": "id.resp_p", "size": 20, "missing": -1}},
                        "unique_destinations": {"cardinality": {"field": "destination.ip"}},
                        "unique_destinations_zeek": {"cardinality": {"field": "id.resp_h"}},
                        "dest_subnets": {"terms": {"field": "destination.ip", "size": 200}},
                        "dest_subnets_zeek": {"terms": {"field": "id.resp_h", "size": 200}},
                    }
                },
                "protocols": {
                    "terms": {"field": "network.transport", "size": 10}
                },
                "protocols_zeek": {
                    "terms": {"field": "proto", "size": 10}
                },
                "total_bytes_in": {"sum": {"field": "source.bytes"}},
                "total_bytes_out": {"sum": {"field": "destination.bytes"}},
                "total_bytes_zeek_orig": {"sum": {"field": "client.bytes"}},
                "total_bytes_zeek_resp": {"sum": {"field": "server.bytes"}},
                # Zeek service field (application-layer protocol detected)
                "zeek_services": {
                    "terms": {"field": "service.keyword", "size": 20}
                },
                "zeek_services_alt": {
                    "terms": {"field": "network.protocol.keyword", "size": 20}
                },
                # MAC OUI (manufacturer) from Zeek conn — query both directions
                "oui_as_source": {
                    "filter": {
                        "bool": {"should": [
                            {"term": {"source.ip": ip_address}},
                            {"term": {"client.ip": ip_address}},
                        ], "minimum_should_match": 1}
                    },
                    "aggs": {
                        "oui": {"terms": {"field": "client.oui.keyword", "size": 5}},
                        "oui_src": {"terms": {"field": "source.oui.keyword", "size": 5}},
                    }
                },
                "oui_as_dest": {
                    "filter": {
                        "bool": {"should": [
                            {"term": {"destination.ip": ip_address}},
                            {"term": {"server.ip": ip_address}},
                            {"term": {"id.resp_h": ip_address}},
                        ], "minimum_should_match": 1}
                    },
                    "aggs": {
                        "oui": {"terms": {"field": "server.oui.keyword", "size": 5}},
                        "oui_dst": {"terms": {"field": "destination.oui.keyword", "size": 5}},
                    }
                },
                # MAC addresses from Zeek conn logs
                "mac_as_source": {
                    "filter": {
                        "bool": {"should": [
                            {"term": {"source.ip": ip_address}},
                            {"term": {"client.ip": ip_address}},
                            {"term": {"id.orig_h": ip_address}},
                        ], "minimum_should_match": 1}
                    },
                    "aggs": {
                        "mac": mac_terms("source.mac.keyword"),
                        "mac_orig": mac_terms("client.mac.keyword"),
                        "mac_zeek": mac_terms("orig_l2_addr.keyword"),
                    }
                },
                "mac_as_dest": {
                    "filter": {
                        "bool": {"should": [
                            {"term": {"destination.ip": ip_address}},
                            {"term": {"server.ip": ip_address}},
                            {"term": {"id.resp_h": ip_address}},
                        ], "minimum_should_match": 1}
                    },
                    "aggs": {
                        "mac": mac_terms("destination.mac.keyword"),
                        "mac_resp": mac_terms("server.mac.keyword"),
                        "mac_zeek": mac_terms("resp_l2_addr.keyword"),
                    }
                },
                # Connection state for TCP fingerprinting
                "conn_states": {
                    "terms": {"field": "connection.state.keyword", "size": 10}
                },
                # TLS/SSL certificate info for service/OS fingerprinting
                "tls_server_name": {
                    "filter": {
                        "bool": {"should": [
                            {"term": {"destination.ip": ip_address}},
                            {"term": {"server.ip": ip_address}},
                        ], "minimum_should_match": 1}
                    },
                    "aggs": {
                        "sni": {"terms": {"field": "tls.client.server_name.keyword", "size": 5}},
                        "sni_alt": {"terms": {"field": "server_name.keyword", "size": 5}},
                        "ja3s": {"terms": {"field": "tls.server.ja3s.keyword", "size": 5}},
                        "ja3s_alt": {"terms": {"field": "ja3s.keyword", "size": 5}},
                        "issuer": {"terms": {"field": "tls.server.issuer.keyword", "size": 5}},
                        "subject": {"terms": {"field": "tls.server.subject.keyword", "size": 5}},
                    }
                },
                "tls_client_ja3": {
                    "filter": {
                        "bool": {"should": [
                            {"term": {"source.ip": ip_address}},
                            {"term": {"client.ip": ip_address}},
                        ], "minimum_should_match": 1}
                    },
                    "aggs": {
                        "ja3": {"terms": {"field": "tls.client.ja3.keyword", "size": 5}},
                        "ja3_alt": {"terms": {"field": "ja3.keyword", "size": 5}},
                    }
                },
                # DNS queries made BY this IP (for hostname pattern analysis)
                "dns_queries": {
                    "filter": {
                        "bool": {"should": [
                            {"term": {"source.ip": ip_address}},
                            {"term": {"client.ip": ip_address}},
                            {"term": {"id.orig_h": ip_address}},
                        ], "minimum_should_match": 1}
                    },
                    "aggs": {
                        "queries": {"terms": {"field": "dns.question.name.keyword", "size": 10}},
                        "queries_alt": {"terms": {"field": "query.keyword", "size": 10}},
                    }
                },
                # DNS answers pointing TO this IP (reverse hostname resolution)
                "dns_answers": {
                    "filter": {
                        "bool": {"should": [
                            {"term": {"dns.resolved_ip": ip_address}},
                            {"term": {"dns.answers.data": ip_address}},
                        ], "minimum_should_match": 1}
                    },
                    "aggs": {
                        "names": {"terms": {"field": "dns.question.name.keyword", "size": 5}},
                    }
                },
            },
        }
        if gte:
            body["query"]["bool"]["filter"].append(
                {"range": {"@timestamp": {"gte": gte}}}
            )

        try:
            resp = await client.post(
                f"/{index_pattern}/_search?expand_wildcards=all&ignore_unavailable=true&allow_partial_search_results=false",
                json=body,
                timeout=httpx.Timeout(connect=5.0, read=30.0, write=5.0, pool=5.0),
            )
            resp.raise_for_status()
            data = resp.json()
            if data.get("timed_out") or data.get("_shards", {}).get("failed", 0):
                raise RuntimeError("Elasticsearch returned a timed-out or partial connection profile")
            aggs = data.get("aggregations", {})
            total_hits = data.get("hits", {}).get("total", {})
            if isinstance(total_hits, dict):
                total_hits = total_hits.get("value", 0)

            # --- Listening ports (this IP as server/responder) ---
            listen_agg = aggs.get("listening_ports", {})
            listen_count = listen_agg.get("doc_count", 0)
            listen_ports = {}
            for key in ("ports", "ports_zeek"):
                for b in listen_agg.get(key, {}).get("buckets", []):
                    try:
                        p = int(b["key"])
                    except (ValueError, TypeError):
                        continue
                    if p < 0:
                        continue
                    listen_ports[p] = listen_ports.get(p, 0) + b["doc_count"]
            listening = sorted(listen_ports.items(), key=lambda x: x[1], reverse=True)[:20]
            unique_clients = max(
                listen_agg.get("unique_clients", {}).get("value", 0),
                listen_agg.get("unique_clients_zeek", {}).get("value", 0),
            )

            # --- Connecting ports (this IP as client/originator) ---
            conn_agg = aggs.get("connecting_ports", {})
            conn_count = conn_agg.get("doc_count", 0)
            client_ports = {}
            for key in ("ports", "ports_zeek"):
                for b in conn_agg.get(key, {}).get("buckets", []):
                    try:
                        p = int(b["key"])
                    except (ValueError, TypeError):
                        continue
                    if p < 0:
                        continue
                    client_ports[p] = client_ports.get(p, 0) + b["doc_count"]
            connecting = sorted(client_ports.items(), key=lambda x: x[1], reverse=True)[:20]
            unique_destinations = max(
                conn_agg.get("unique_destinations", {}).get("value", 0),
                conn_agg.get("unique_destinations_zeek", {}).get("value", 0),
            )

            # Collect destination IPs to detect cross-subnet routing
            dest_ips = set()
            for key in ("dest_subnets", "dest_subnets_zeek"):
                for b in conn_agg.get(key, {}).get("buckets", []):
                    ip_val = b.get("key", "")
                    if DiscoveryAgent._is_valid_ip(ip_val):
                        dest_ips.add(ip_val)

            # Count unique /24 subnets this IP talks to (use /64 for IPv6)
            subnets_reached = set()
            for dip in dest_ips:
                try:
                    dip_obj = ipaddress.ip_address(dip)
                    prefix = 64 if isinstance(dip_obj, ipaddress.IPv6Address) else 24
                    subnets_reached.add(str(ipaddress.ip_network(f"{dip}/{prefix}", strict=False)))
                except ValueError:
                    pass

            # Combined top ports (for backward compat)
            all_ports = {}
            all_ports.update(listen_ports)
            for p, c in client_ports.items():
                all_ports[p] = all_ports.get(p, 0) + c
            top_ports = sorted(all_ports.items(), key=lambda x: x[1], reverse=True)[:10]

            # Merge protocols
            protos = {}
            for key in ("protocols", "protocols_zeek"):
                for b in aggs.get(key, {}).get("buckets", []):
                    p = b["key"]
                    protos[p] = protos.get(p, 0) + b["doc_count"]

            unique_peers = max(unique_clients, unique_destinations)

            bytes_in = max(
                aggs.get("total_bytes_in", {}).get("value", 0),
                aggs.get("total_bytes_zeek_orig", {}).get("value", 0),
            )
            bytes_out = max(
                aggs.get("total_bytes_out", {}).get("value", 0),
                aggs.get("total_bytes_zeek_resp", {}).get("value", 0),
            )

            # Detected application-layer services (Zeek service field)
            detected_services = set()
            for key in ("zeek_services", "zeek_services_alt"):
                for b in aggs.get(key, {}).get("buckets", []):
                    svc = b["key"].lower()
                    if svc and svc != "-":
                        detected_services.add(svc)

            # Map ports to service names
            services = []
            for port, count in listening:
                svc_name = PORT_SERVICE_MAP.get(port, f"port-{port}")
                # Also check detected_services
                services.append({
                    "port": port,
                    "service": svc_name,
                    "connections": count,
                    "direction": "listening",
                })
            for port, count in connecting[:10]:
                svc_name = PORT_SERVICE_MAP.get(port, f"port-{port}")
                services.append({
                    "port": port,
                    "service": svc_name,
                    "connections": count,
                    "direction": "connecting",
                })

            # Extract OUI (manufacturer) for this IP — check both directions
            oui_manufacturer = None
            for oui_key in ("oui_as_source", "oui_as_dest"):
                oui_agg = aggs.get(oui_key, {})
                for sub_key in ("oui", "oui_src", "oui_dst"):
                    for b in oui_agg.get(sub_key, {}).get("buckets", []):
                        if b.get("key"):
                            oui_manufacturer = b["key"]
                            break
                    if oui_manufacturer:
                        break
                if oui_manufacturer:
                    break

            # Bind a MAC to the same IP-filtered event bucket and retain that
            # bucket's explicit event time. Multiple observed MACs mean reuse
            # or ambiguity, so none may be chosen by result order.
            identity_observation = _passive_mac_event_observation(aggs, ip_address)
            mac_address = identity_observation.get("mac_address") if identity_observation else None

            # Infer traffic role with enhanced heuristics
            role, confidence, reason = self._infer_role(
                listening, connecting, unique_clients, unique_destinations,
                len(subnets_reached), total_hits, listen_count, conn_count,
                oui_vendor=oui_manufacturer, protocols=protos,
            )

            # Connection state distribution
            conn_states = {}
            for b in aggs.get("conn_states", {}).get("buckets", []):
                conn_states[b["key"]] = b["doc_count"]

            # TLS/SSL certificate data
            tls_data = {}
            tls_server_agg = aggs.get("tls_server_name", {})
            for sub_key in ("sni", "sni_alt"):
                for b in tls_server_agg.get(sub_key, {}).get("buckets", []):
                    if b.get("key"):
                        tls_data.setdefault("server_names", []).append(b["key"])
            for sub_key in ("ja3s", "ja3s_alt"):
                for b in tls_server_agg.get(sub_key, {}).get("buckets", []):
                    if b.get("key"):
                        tls_data.setdefault("ja3s_hashes", []).append(b["key"])
            for sub_key in ("issuer",):
                for b in tls_server_agg.get(sub_key, {}).get("buckets", []):
                    if b.get("key"):
                        tls_data.setdefault("issuers", []).append(b["key"])
            for sub_key in ("subject",):
                for b in tls_server_agg.get(sub_key, {}).get("buckets", []):
                    if b.get("key"):
                        tls_data.setdefault("subjects", []).append(b["key"])
            tls_client_agg = aggs.get("tls_client_ja3", {})
            for sub_key in ("ja3", "ja3_alt"):
                for b in tls_client_agg.get(sub_key, {}).get("buckets", []):
                    if b.get("key"):
                        tls_data.setdefault("ja3_hashes", []).append(b["key"])

            # DNS data from inline aggregations
            dns_hostnames_inline = []
            dns_answers_agg = aggs.get("dns_answers", {})
            for b in dns_answers_agg.get("names", {}).get("buckets", []):
                if b.get("key"):
                    dns_hostnames_inline.append(b["key"])
            dns_queries_inline = []
            dns_queries_agg = aggs.get("dns_queries", {})
            for sub_key in ("queries", "queries_alt"):
                for b in dns_queries_agg.get(sub_key, {}).get("buckets", []):
                    if b.get("key"):
                        dns_queries_inline.append(b["key"])

            # MAC anomaly detection
            mac_anomalies = []
            if mac_address:
                # Check locally-administered bit (indicates randomized MAC — mobile device)
                try:
                    first_octet = int(mac_address.replace(":", "").replace("-", "")[:2], 16)
                    if first_octet & 0x02:
                        mac_anomalies.append("randomized_mac")
                except (ValueError, IndexError):
                    pass
                # Check OUI mismatch: network vendor MAC but not a network device role
                if oui_manufacturer and role not in ("router", "switch", "firewall", "access_point"):
                    vendor_lower_check = oui_manufacturer.lower()
                    if any(v in vendor_lower_check for v in NETWORK_ONLY_VENDORS):
                        mac_anomalies.append("oui_role_mismatch")

            return {
                "total_connections": total_hits,
                "top_ports": [{"port": p, "count": c} for p, c in top_ports],
                "listening_ports": [{"port": p, "count": c, "service": PORT_SERVICE_MAP.get(p, "")} for p, c in listening],
                "connecting_to_ports": [{"port": p, "count": c, "service": PORT_SERVICE_MAP.get(p, "")} for p, c in connecting[:10]],
                "services": services,
                "detected_protocols": sorted(detected_services),
                "protocols": list(protos.keys()),
                "bytes_in": int(bytes_in),
                "bytes_out": int(bytes_out),
                "unique_clients": unique_clients,
                "unique_destinations": unique_destinations,
                "unique_peers": max(unique_clients, unique_destinations),
                "subnets_reached": len(subnets_reached),
                "inbound_connections": listen_count,
                "outbound_connections": conn_count,
                "mac_vendor": oui_manufacturer,
                "mac_address": mac_address,
                "identity_observation": identity_observation,
                "connection_states": conn_states,
                "traffic_profile": {
                    "role": role,
                    "confidence": confidence,
                    "reason": reason,
                },
                "tls": tls_data,
                "dns_hostnames": dns_hostnames_inline,
                "dns_top_queries": dns_queries_inline[:10],
                "mac_anomalies": mac_anomalies,
            }
        except Exception as e:
            logger.warning(f"[ConnectionProfileEnricher] {ip_address}: {e}")
            return {}

    @staticmethod
    def _infer_role(listening, connecting, unique_clients, unique_destinations,
                    subnets_reached, total_hits, listen_count, conn_count,
                    oui_vendor=None, protocols=None):
        """Enhanced heuristic role inference using directional traffic analysis,
        OUI vendor matching, and protocol fingerprinting."""
        listen_port_nums = {p for p, _ in listening[:10]}
        conn_port_nums = {p for p, _ in connecting[:10]}
        all_port_nums = listen_port_nums | conn_port_nums
        protocols = protocols or {}
        vendor_lower = (oui_vendor or "").lower().strip()

        # Check if vendor is a known networking equipment manufacturer
        is_network_vendor = any(v in vendor_lower for v in NETWORK_ONLY_VENDORS) if vendor_lower else False
        is_router_vendor = any(v in vendor_lower for v in NETWORK_VENDOR_ROUTER) if vendor_lower else False
        is_switch_vendor = any(v in vendor_lower for v in NETWORK_VENDOR_SWITCH) if vendor_lower else False

        # --- Router detection ---
        # 1) Routing protocol ports are definitive
        if all_port_nums & ROUTER_PORTS:
            return "router", 0.95, f"Routing protocol ports detected: {sorted(all_port_nums & ROUTER_PORTS)}"

        # 2) Known network vendor + ICMP traffic + multi-subnet = very likely router
        has_icmp = protocols.get("icmp", 0) > 0
        if is_network_vendor and subnets_reached >= 3:
            conf = 0.9 if has_icmp else 0.85
            return "router", conf, f"Network vendor ({oui_vendor}) bridges {subnets_reached} subnets{' with ICMP' if has_icmp else ''}"

        # 3) Known network vendor + gateway-like behavior (port 67 DHCP relay, many peers)
        if is_router_vendor and (listen_port_nums & {67, 68} or subnets_reached >= 2):
            return "router", 0.85, f"Network vendor ({oui_vendor}) with {'DHCP relay' if listen_port_nums & {67, 68} else f'{subnets_reached} subnets'}"

        # 4) Many subnets reached + high unique destinations = likely router
        if subnets_reached >= 5 and unique_destinations > 20:
            return "router", 0.8, f"Communicates across {subnets_reached} subnets with {unique_destinations} destinations"
        if subnets_reached >= 3 and listen_count > 0 and conn_count > 0 and unique_destinations > 10:
            conf = 0.75 if is_router_vendor else 0.7
            return "router", conf, f"Bridges {subnets_reached} subnets, both inbound ({listen_count}) and outbound ({conn_count}) traffic"

        # 5) Known network vendor + high traffic + limited server ports → likely router/firewall
        if is_network_vendor and total_hits > 100 and not (listen_port_nums & SERVER_PORTS - {22, 443, 53, 80}):
            return "router", 0.7, f"Network vendor ({oui_vendor}) with high traffic ({total_hits} connections), few server ports"

        # --- Switch detection ---
        # SNMP + network vendor + few server ports + limited subnets
        if listen_port_nums & SWITCH_PORTS and is_switch_vendor and subnets_reached <= 2:
            return "switch", 0.85, f"SNMP management ({oui_vendor}) with limited subnet reach"
        if listen_port_nums & SWITCH_PORTS and not listen_port_nums & SERVER_PORTS and subnets_reached <= 2:
            conf = 0.7 if is_switch_vendor else 0.6
            return "switch", conf, f"SNMP management interface with limited subnet reach{f' ({oui_vendor})' if oui_vendor else ''}"
        # Network vendor + only management ports (SSH/HTTPS) + low subnet reach
        if is_switch_vendor and listen_port_nums <= {22, 443, 161, 162, 80} and subnets_reached <= 2 and unique_clients > 0:
            return "switch", 0.65, f"Switch vendor ({oui_vendor}) with management-only ports"

        # --- Firewall detection (specific vendors) ---
        firewall_vendors = {"fortinet", "fortigate", "palo alto", "sonicwall",
                           "watchguard", "check point", "barracuda", "sophos"}
        if any(v in vendor_lower for v in firewall_vendors):
            return "firewall", 0.85, f"Firewall vendor ({oui_vendor})"

        # --- Wireless AP detection ---
        ap_vendors = {"aruba", "ruckus", "ubiquiti", "meraki"}
        if any(v in vendor_lower for v in ap_vendors) and subnets_reached <= 2 and not (listen_port_nums & SERVER_PORTS):
            return "access_point", 0.75, f"Wireless AP vendor ({oui_vendor})"

        # --- Printer detection ---
        if listen_port_nums & PRINTER_PORTS:
            return "printer", 0.8, f"Printer service ports: {sorted(listen_port_nums & PRINTER_PORTS)}"

        # --- Server detection ---
        if listen_port_nums & SERVER_PORTS and unique_clients > 5:
            return "server", 0.9, f"Serves on ports {sorted(listen_port_nums & SERVER_PORTS)} with {unique_clients} unique clients"
        if unique_clients > 10 and listen_count > conn_count * 2:
            return "server", 0.8, f"Primarily receives connections ({listen_count} in vs {conn_count} out) from {unique_clients} clients"
        if listen_port_nums & INFRASTRUCTURE_PORTS and unique_clients > 3:
            return "server", 0.75, f"Infrastructure service ports: {sorted(listen_port_nums & INFRASTRUCTURE_PORTS)}"

        # --- Client detection ---
        if conn_count > listen_count * 5 and unique_destinations > 3:
            return "client", 0.85, f"Primarily initiates connections ({conn_count} out vs {listen_count} in) to {unique_destinations} destinations"
        if listen_count == 0 and conn_count > 0:
            return "client", 0.8, f"Only outbound connections observed ({conn_count} connections)"
        if unique_clients <= 2 and unique_destinations > 3:
            return "client", 0.7, f"Few inbound peers ({unique_clients}) but reaches {unique_destinations} destinations"

        # --- Peer / Unknown ---
        if total_hits < 5:
            return "unknown", 0.3, "Insufficient traffic data"
        return "peer", 0.5, f"Mixed traffic pattern: {listen_count} inbound, {conn_count} outbound, {subnets_reached} subnets"


class OSFingerprintEnricher(EnrichmentAgent):
    """Fingerprints OS from HTTP user-agents, SSH banners, SSL/TLS data, and Zeek software logs."""

    name = "os_fingerprint"

    async def enrich(self, ip_address: str, es_source,
                     time_range: str = "7d") -> Dict[str, Any]:
        client = es_source._get_client()
        indices = await es_source.discover_schema()
        gte = DiscoveryAgent._parse_time_range(time_range)

        results = {
            "os_guesses": [],
            "user_agents": [],
            "server_headers": [],
            "ssh_banners": [],
            "tls_info": [],
            "certificates": [],
            "software_detected": [],
            "known_services": [],
        }

        # --- 1) HTTP User-Agent analysis ---
        http_indices = [
            idx["name"] for idx in indices
            if idx["data_type"] in ("web_traffic", "network_metadata")
            and idx["docs_count"] > 0
        ]
        if http_indices:
            http_pattern = ",".join(http_indices[:5])
            await self._analyze_user_agents(client, http_pattern,
                                             ip_address, gte, results)
            # --- 1b) HTTP Server response header analysis ---
            await self._analyze_http_servers(client, http_pattern,
                                              ip_address, gte, results)

        # --- 2) SSH banner / version analysis ---
        conn_indices = [
            idx["name"] for idx in indices
            if idx["data_type"] in ("network_connections", "network_metadata")
            and idx["docs_count"] > 0
        ]
        if conn_indices:
            await self._analyze_ssh_banners(client, ",".join(conn_indices[:5]),
                                             ip_address, gte, results)

        # --- 3) TLS/SSL certificate and JA3 analysis ---
        tls_indices = [
            idx["name"] for idx in indices
            if idx["data_type"] in ("web_traffic", "network_metadata")
            and idx["docs_count"] > 0
        ]
        if tls_indices:
            await self._analyze_tls(client, ",".join(tls_indices[:5]),
                                     ip_address, gte, results)
            # --- 3b) x509 certificate details ---
            await self._analyze_x509(client, ",".join(tls_indices[:5]),
                                      ip_address, gte, results)

        # --- 4) Zeek software.log / known services ---
        all_zeek = [
            idx["name"] for idx in indices
            if "zeek" in idx["name"].lower() and idx["docs_count"] > 0
        ]
        if all_zeek:
            zeek_pattern = ",".join(all_zeek[:10])
            await self._analyze_software_logs(client, zeek_pattern,
                                               ip_address, gte, results)
            # --- 4b) Known services ---
            await self._analyze_known_services(client, zeek_pattern,
                                                ip_address, gte, results)

        # Dedupe and rank OS guesses
        os_summary = self._summarize_os(results["os_guesses"])
        results["os_summary"] = os_summary

        return results

    async def _analyze_user_agents(self, client, index_pattern, ip_address, gte, results):
        ip_queries = [{"term": {f: ip_address}} for f in
                      ["source.ip", "id.orig_h", "client.ip"]]
        body = {
            "size": 0,
            "query": {"bool": {"should": ip_queries, "minimum_should_match": 1, "filter": []}},
            "aggs": {
                "user_agents": {"terms": {"field": "user_agent.original.keyword", "size": 10}},
                "user_agents_zeek": {"terms": {"field": "user_agent.keyword", "size": 10}},
            },
        }
        if gte:
            body["query"]["bool"]["filter"].append({"range": {"@timestamp": {"gte": gte}}})
        try:
            resp = await client.post(
                f"/{index_pattern}/_search?expand_wildcards=all&ignore_unavailable=true",
                json=body, timeout=httpx.Timeout(connect=5.0, read=15.0, write=5.0, pool=5.0),
            )
            resp.raise_for_status()
            aggs = resp.json().get("aggregations", {})
            seen_uas = {}
            for key in ("user_agents", "user_agents_zeek"):
                for b in aggs.get(key, {}).get("buckets", []):
                    ua = b["key"]
                    seen_uas[ua] = seen_uas.get(ua, 0) + b["doc_count"]
            top_uas = sorted(seen_uas.items(), key=lambda x: x[1], reverse=True)[:5]
            for ua_str, count in top_uas:
                results["user_agents"].append({"user_agent": ua_str, "count": count})
                for pattern, os_family, version_fn in UA_OS_PATTERNS:
                    m = re.search(pattern, ua_str, re.IGNORECASE)
                    if m:
                        results["os_guesses"].append({
                            "os_family": os_family,
                            "os_version": version_fn(m),
                            "confidence": 0.8,
                            "source": "HTTP User-Agent",
                            "evidence": ua_str[:100],
                        })
                        break
        except Exception as e:
            logger.warning(f"[OSFingerprint:UA] {ip_address}: {e}")

    async def _analyze_http_servers(self, client, index_pattern, ip_address, gte, results):
        """Analyze HTTP Server response headers for OS/software fingerprinting.
        Queries where this IP is the destination (server) in HTTP traffic."""
        ip_queries = [{"term": {f: ip_address}} for f in
                      ["destination.ip", "id.resp_h", "server.ip"]]
        body = {
            "size": 0,
            "query": {"bool": {"should": ip_queries, "minimum_should_match": 1, "filter": [
                {"bool": {"should": [
                    {"term": {"event.dataset": "zeek.http"}},
                    {"exists": {"field": "http.response.status_code"}},
                ], "minimum_should_match": 1}},
            ]}},
            "aggs": {
                "servers": {"terms": {"field": "http.response.headers.server.keyword", "size": 10}},
                "servers_alt": {"terms": {"field": "server.keyword", "size": 10}},
            },
        }
        if gte:
            body["query"]["bool"]["filter"].append({"range": {"@timestamp": {"gte": gte}}})
        try:
            resp = await client.post(
                f"/{index_pattern}/_search?expand_wildcards=all&ignore_unavailable=true",
                json=body, timeout=httpx.Timeout(connect=5.0, read=15.0, write=5.0, pool=5.0),
            )
            resp.raise_for_status()
            aggs = resp.json().get("aggregations", {})
            seen = {}
            for key in ("servers", "servers_alt"):
                for b in aggs.get(key, {}).get("buckets", []):
                    sv = b["key"]
                    seen[sv] = seen.get(sv, 0) + b["doc_count"]
            if not seen:
                # Fallback: parse from raw message for SecurityOnion zeek.http
                fb_body = {
                    "size": 20,
                    "_source": ["message"],
                    "query": {"bool": {
                        "should": ip_queries, "minimum_should_match": 1,
                        "filter": [{"term": {"event.dataset": "zeek.http"}}],
                    }},
                    "sort": [{"@timestamp": "desc"}],
                }
                if gte:
                    fb_body["query"]["bool"].setdefault("filter", [])
                    if isinstance(fb_body["query"]["bool"]["filter"], list):
                        fb_body["query"]["bool"]["filter"].append({"range": {"@timestamp": {"gte": gte}}})
                fb_resp = await client.post(
                    f"/{index_pattern}/_search?expand_wildcards=all&ignore_unavailable=true",
                    json=fb_body, timeout=httpx.Timeout(connect=5.0, read=10.0, write=5.0, pool=5.0),
                )
                fb_resp.raise_for_status()
                for hit in fb_resp.json().get("hits", {}).get("hits", []):
                    raw = hit.get("_source", {}).get("message", "")
                    if isinstance(raw, str) and raw.startswith("{"):
                        try:
                            msg = json.loads(raw)
                            sv = msg.get("server", "")
                            if sv:
                                seen[sv] = seen.get(sv, 0) + 1
                        except (json.JSONDecodeError, ValueError):
                            pass
            top_servers = sorted(seen.items(), key=lambda x: x[1], reverse=True)[:5]
            for sv_str, count in top_servers:
                results["server_headers"].append({"server": sv_str, "count": count})
                for pattern, os_family, version_fn in SERVER_HEADER_OS_PATTERNS:
                    m = re.search(pattern, sv_str, re.IGNORECASE)
                    if m:
                        results["os_guesses"].append({
                            "os_family": os_family,
                            "os_version": version_fn(m),
                            "confidence": 0.85,
                            "source": "HTTP Server Header",
                            "evidence": sv_str[:100],
                        })
                        break
        except Exception as e:
            logger.warning(f"[OSFingerprint:Server] {ip_address}: {e}")

    async def _analyze_ssh_banners(self, client, index_pattern, ip_address, gte, results):
        """Analyze SSH data. SecurityOnion may not have zeek.ssh dataset but we
        can check conn logs for port 22 traffic and parse raw message."""
        body = {
            "size": 10,
            "_source": ["client_header", "server_header", "hassh", "hasshServer",
                         "ssh.client", "ssh.server", "ssh.hassh", "ssh.hasshServer",
                         "source.ip", "destination.ip", "destination.port", "message"],
            "query": {
                "bool": {
                    "should": [
                        {"term": {"destination.ip": ip_address}},
                        {"term": {"source.ip": ip_address}},
                        {"term": {"server.ip": ip_address}},
                        {"term": {"client.ip": ip_address}},
                    ],
                    "minimum_should_match": 1,
                    "filter": [
                        {"bool": {"should": [
                            {"term": {"event.dataset": "zeek.ssh"}},
                            {"bool": {"must": [
                                {"term": {"event.dataset": "zeek.conn"}},
                                {"term": {"destination.port": 22}},
                            ]}},
                        ], "minimum_should_match": 1}}
                    ],
                }
            },
            "sort": [{"@timestamp": "desc"}],
        }
        if gte:
            body["query"]["bool"]["filter"].append({"range": {"@timestamp": {"gte": gte}}})
        try:
            resp = await client.post(
                f"/{index_pattern}/_search?expand_wildcards=all&ignore_unavailable=true",
                json=body, timeout=httpx.Timeout(connect=5.0, read=10.0, write=5.0, pool=5.0),
            )
            resp.raise_for_status()
            hits = resp.json().get("hits", {}).get("hits", [])
            seen_banners = set()
            for hit in hits:
                src = hit.get("_source", {})
                for banner_field in ("server_header", "ssh.server", "client_header", "ssh.client"):
                    banner = src.get(banner_field, "") or ""
                    if not banner:
                        # Try nested access
                        parts = banner_field.split(".")
                        val = src
                        for p in parts:
                            val = val.get(p, {}) if isinstance(val, dict) else ""
                        banner = val if isinstance(val, str) else ""
                    if banner and banner not in seen_banners:
                        seen_banners.add(banner)
                        results["ssh_banners"].append(banner)
                        for pattern, os_family, os_version in SSH_OS_PATTERNS:
                            if re.search(pattern, banner, re.IGNORECASE):
                                results["os_guesses"].append({
                                    "os_family": os_family,
                                    "os_version": os_version,
                                    "confidence": 0.75,
                                    "source": "SSH Banner",
                                    "evidence": banner[:100],
                                })
                                break
                # HASSH fingerprint
                for hf in ("hassh", "hasshServer", "ssh.hassh", "ssh.hasshServer"):
                    hv = src.get(hf, "")
                    if not hv and "." in hf:
                        parts = hf.split(".")
                        val = src
                        for p in parts:
                            val = val.get(p, {}) if isinstance(val, dict) else ""
                        hv = val if isinstance(val, str) else ""
                    if hv:
                        results.setdefault("hassh", [])
                        if hv not in [h["hash"] for h in results.get("hassh", [])]:
                            results["hassh"].append({"hash": hv, "field": hf})
        except Exception as e:
            logger.warning(f"[OSFingerprint:SSH] {ip_address}: {e}")

    async def _analyze_tls(self, client, index_pattern, ip_address, gte, results):
        """Analyze TLS/SSL data from Zeek SSL logs (SecurityOnion format).

        SecurityOnion stores SSL data with event.dataset=zeek.ssl.
        Fields: ssl.server_name (text), hash.ja3 / hash.ja4 (text).
        Keyword aggregation fields are NOT indexed, so we read docs directly.
        """
        body = {
            "size": 30,
            "_source": ["ssl.server_name", "hash.ja3", "hash.ja4",
                         "tls.version", "source.ip", "destination.ip",
                         "server.ip", "client.ip", "message"],
            "query": {
                "bool": {
                    "must": [
                        {"term": {"event.dataset": "zeek.ssl"}},
                    ],
                    "should": [
                        {"term": {"source.ip": ip_address}},
                        {"term": {"destination.ip": ip_address}},
                        {"term": {"server.ip": ip_address}},
                        {"term": {"client.ip": ip_address}},
                    ],
                    "minimum_should_match": 1,
                    "filter": [],
                }
            },
            "sort": [{"@timestamp": "desc"}],
        }
        if gte:
            body["query"]["bool"]["filter"].append({"range": {"@timestamp": {"gte": gte}}})
        try:
            resp = await client.post(
                f"/{index_pattern}/_search?expand_wildcards=all&ignore_unavailable=true",
                json=body, timeout=httpx.Timeout(connect=5.0, read=10.0, write=5.0, pool=5.0),
            )
            resp.raise_for_status()
            hits = resp.json().get("hits", {}).get("hits", [])

            server_names = {}
            ja3_hashes = set()
            ja4_hashes = set()
            tls_versions = set()
            cert_subjects = set()

            for hit in hits:
                src = hit.get("_source", {})
                # Extract from ECS fields first
                sn = src.get("ssl", {}).get("server_name", "")
                ja3 = src.get("hash", {}).get("ja3", "")
                ja4 = src.get("hash", {}).get("ja4", "")
                tls_ver = src.get("tls", {}).get("version", "")

                # Fallback: parse raw message for extra fields
                raw_msg = src.get("message", "")
                if isinstance(raw_msg, str) and raw_msg.startswith("{"):
                    try:
                        msg = json.loads(raw_msg)
                        if not sn:
                            sn = msg.get("server_name", "")
                        if not ja3:
                            ja3 = msg.get("ja3", "")
                        if not ja4:
                            ja4 = msg.get("ja4", "")
                        if not tls_ver:
                            tls_ver = msg.get("version", "")
                        subj = msg.get("subject", "") or msg.get("cert_subject", "")
                        if subj:
                            cert_subjects.add(subj)
                    except (json.JSONDecodeError, ValueError):
                        pass

                if sn:
                    server_names[sn] = server_names.get(sn, 0) + 1
                if ja3:
                    ja3_hashes.add(ja3)
                if ja4:
                    ja4_hashes.add(ja4)
                if tls_ver:
                    tls_versions.add(str(tls_ver))

            if server_names or ja3_hashes or cert_subjects or tls_versions:
                top_sn = sorted(server_names.items(), key=lambda x: x[1], reverse=True)[:15]
                results["tls_info"] = {
                    "tls_versions": sorted(tls_versions),
                    "ja3_hashes": sorted(ja3_hashes),
                    "ja4_hashes": sorted(ja4_hashes),
                    "cert_subjects": sorted(cert_subjects),
                    "server_names": [{"name": n, "count": c} for n, c in top_sn],
                }
                # OS hints from cert subjects — low confidence due to false positives
                # Exclude CA-like subjects and generic software vendor certs
                ca_keywords = {"root", "ca", "certificate authority", "intermediate",
                               "signing", "trust", "global", "sectigo", "digicert",
                               "comodo", "verisign", "letsencrypt", "isrg"}
                for subj in cert_subjects:
                    subj_lower = subj.lower()
                    # Skip CA/infrastructure certs
                    if any(kw in subj_lower for kw in ca_keywords):
                        continue
                    if "microsoft" in subj_lower or "windows" in subj_lower:
                        results["os_guesses"].append({
                            "os_family": "Windows", "os_version": "Windows",
                            "confidence": 0.35, "source": "TLS Certificate",
                            "evidence": subj[:100],
                        })
                    elif "apple" in subj_lower:
                        results["os_guesses"].append({
                            "os_family": "MacOS", "os_version": "macOS",
                            "confidence": 0.35, "source": "TLS Certificate",
                            "evidence": subj[:100],
                        })
        except Exception as e:
            logger.warning(f"[OSFingerprint:TLS] {ip_address}: {e}")

    async def _analyze_x509(self, client, index_pattern, ip_address, gte, results):
        """Correlate x509 certs to IP by matching SNI (from zeek.ssl) to SAN DNS (from zeek.x509), supporting wildcards."""
        try:
            # 1. Get all SNI values for this IP from zeek.ssl logs
            ssl_body = {
                "size": 30,
                "_source": ["ssl.server_name", "source.ip", "destination.ip", "server.ip", "client.ip", "message"],
                "query": {
                    "bool": {
                        "must": [
                            {"term": {"event.dataset": "zeek.ssl"}},
                        ],
                        "should": [
                            {"term": {"source.ip": ip_address}},
                            {"term": {"destination.ip": ip_address}},
                            {"term": {"server.ip": ip_address}},
                            {"term": {"client.ip": ip_address}},
                        ],
                        "minimum_should_match": 1,
                        "filter": [],
                    }
                },
                "sort": [{"@timestamp": "desc"}],
            }
            if gte:
                ssl_body["query"]["bool"]["filter"].append({"range": {"@timestamp": {"gte": gte}}})
            ssl_resp = await client.post(
                f"/{index_pattern}/_search?expand_wildcards=all&ignore_unavailable=true",
                json=ssl_body, timeout=httpx.Timeout(connect=5.0, read=10.0, write=5.0, pool=5.0),
            )
            ssl_resp.raise_for_status()
            ssl_hits = ssl_resp.json().get("hits", {}).get("hits", [])
            sni_set = set()
            for hit in ssl_hits:
                src = hit.get("_source", {})
                sni = src.get("ssl", {}).get("server_name", "")
                if not sni:
                    raw = src.get("message", "")
                    if isinstance(raw, str) and raw.startswith("{"):
                        try:
                            msg = json.loads(raw)
                            sni = msg.get("server_name", "")
                        except Exception:
                            pass
                if sni:
                    sni_set.add(sni)

            if not sni_set:
                return  # No SNI, can't correlate

            # 2. Get all x509 certs (zeek.x509) and match SAN DNS to SNI (wildcard support)
            x509_body = {
                "size": 30,
                "_source": True,
                "query": {
                    "bool": {
                        "must": [
                            {"term": {"event.dataset": "zeek.x509"}},
                        ],
                        "filter": [],
                    }
                },
                "sort": [{"@timestamp": "desc"}],
            }
            if gte:
                x509_body["query"]["bool"]["filter"].append({"range": {"@timestamp": {"gte": gte}}})
            x509_resp = await client.post(
                f"/{index_pattern}/_search?expand_wildcards=all&ignore_unavailable=true",
                json=x509_body, timeout=httpx.Timeout(connect=5.0, read=10.0, write=5.0, pool=5.0),
            )
            x509_resp.raise_for_status()
            x509_hits = x509_resp.json().get("hits", {}).get("hits", [])
            seen_serials = set()
            for hit in x509_hits:
                src = hit.get("_source", {})
                cert = {}
                # Try ECS-style nested fields first
                x509 = src.get("x509", {}) or {}
                cert_data = x509.get("certificate", {}) or {}
                issuer = cert_data.get("issuer", {})
                subject = cert_data.get("subject", {})

                if isinstance(issuer, dict):
                    cert["issuer"] = issuer.get("common_name", "") or issuer.get("organization", "")
                elif isinstance(issuer, str):
                    cert["issuer"] = issuer
                if isinstance(subject, dict):
                    cert["subject"] = subject.get("common_name", "") or subject.get("organization", "")
                elif isinstance(subject, str):
                    cert["subject"] = subject

                cert["not_before"] = cert_data.get("not_valid_before", "") or cert_data.get("not_before", "")
                cert["not_after"] = cert_data.get("not_valid_after", "") or cert_data.get("not_after", "")
                cert["key_alg"] = cert_data.get("key_algorithm", "") or cert_data.get("key_alg", "")
                cert["serial"] = cert_data.get("serial_number", "") or cert_data.get("serial", "")
                san = x509.get("san", {})
                if isinstance(san, dict):
                    cert["san_dns"] = san.get("dns", []) or []
                    cert["san_ip"] = san.get("ip", []) or []
                elif isinstance(san, list):
                    cert["san_dns"] = san
                    cert["san_ip"] = []

                # Fallback: parse raw message for SecurityOnion
                raw = src.get("message", "")
                if isinstance(raw, str) and raw.startswith("{"):
                    try:
                        msg = json.loads(raw)
                        if not cert.get("issuer"):
                            cert["issuer"] = msg.get("certificate.issuer", "") or msg.get("issuer", "")
                        if not cert.get("subject"):
                            cert["subject"] = msg.get("certificate.subject", "") or msg.get("subject", "")
                        if not cert.get("not_before"):
                            cert["not_before"] = msg.get("certificate.not_valid_before", "") or msg.get("not_valid_before", "")
                        if not cert.get("not_after"):
                            cert["not_after"] = msg.get("certificate.not_valid_after", "") or msg.get("not_valid_after", "")
                        if not cert.get("key_alg"):
                            cert["key_alg"] = msg.get("certificate.key_alg", "")
                        if not cert.get("serial"):
                            cert["serial"] = msg.get("certificate.serial", "") or msg.get("id", "")
                        if not cert.get("san_dns"):
                            san_dns = msg.get("san.dns", [])
                            if isinstance(san_dns, str):
                                san_dns = [s.strip() for s in san_dns.split(",") if s.strip()]
                            cert["san_dns"] = san_dns or []
                    except (json.JSONDecodeError, ValueError):
                        pass

                # Dedupe by serial (or subject+issuer if no serial)
                dedup_key = cert.get("serial") or f"{cert.get('subject','')}-{cert.get('issuer','')}"
                if not dedup_key or dedup_key in seen_serials:
                    continue
                seen_serials.add(dedup_key)

                # Wildcard match SAN DNS to any SNI
                san_dns_list = cert.get("san_dns", [])
                if not san_dns_list:
                    continue
                for san in san_dns_list:
                    # Convert wildcard SAN to regex
                    pattern = re.escape(san).replace(r"\*", ".*") + "$"
                    for sni in sni_set:
                        if re.match(pattern, sni, re.IGNORECASE):
                            # Check for expired certs
                            if cert.get("not_after"):
                                try:
                                    for fmt in ("%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%d %H:%M:%S"):
                                        try:
                                            expiry = datetime.strptime(str(cert["not_after"]), fmt)
                                            cert["expired"] = expiry < datetime.utcnow()
                                            cert["expiry_date"] = expiry.strftime("%Y-%m-%d")
                                            break
                                        except ValueError:
                                            continue
                                except Exception:
                                    pass
                            # Only add if we have meaningful data
                            if cert.get("subject") or cert.get("issuer") or cert.get("san_dns"):
                                results["certificates"].append(cert)
                            break  # Only need one SNI match per cert
        except Exception as e:
            logger.warning(f"[OSFingerprint:x509] {ip_address}: {e}")

    async def _analyze_software_logs(self, client, index_pattern, ip_address, gte, results):
        """Check for Zeek software.log entries and known_services for this IP."""
        body = {
            "size": 20,
            "_source": True,
            "query": {
                "bool": {
                    "should": [
                        {"term": {"host": ip_address}},
                        {"term": {"host.ip": ip_address}},
                        {"term": {"source.ip": ip_address}},
                        {"term": {"id.orig_h": ip_address}},
                        {"term": {"id.resp_h": ip_address}},
                    ],
                    "minimum_should_match": 1,
                    "filter": [],
                }
            },
            "sort": [{"@timestamp": "desc"}],
        }
        if gte:
            body["query"]["bool"]["filter"].append({"range": {"@timestamp": {"gte": gte}}})
        try:
            # Use software-related index patterns
            sw_pattern = index_pattern
            resp = await client.post(
                f"/{sw_pattern}/_search?expand_wildcards=all&ignore_unavailable=true",
                json=body, timeout=httpx.Timeout(connect=5.0, read=10.0, write=5.0, pool=5.0),
            )
            resp.raise_for_status()
            hits = resp.json().get("hits", {}).get("hits", [])
            seen_software = set()
            for hit in hits:
                src = hit.get("_source", {})
                idx_name = hit.get("_index", "").lower()
                # Zeek software.log fields
                sw_type = src.get("software_type", "") or src.get("type", "")
                sw_name = src.get("name", "") or src.get("software", "")
                sw_version = src.get("version", {})
                if isinstance(sw_version, dict):
                    major = sw_version.get("major", "")
                    minor = sw_version.get("minor", "")
                    sw_version = f"{major}.{minor}" if major else ""
                if sw_name and sw_name not in seen_software:
                    seen_software.add(sw_name)
                    results["software_detected"].append({
                        "name": sw_name,
                        "type": sw_type,
                        "version": str(sw_version),
                        "index": idx_name,
                    })
                    # OS inference from software
                    sw_lower = sw_name.lower()
                    if "windows" in sw_lower or "microsoft" in sw_lower:
                        results["os_guesses"].append({
                            "os_family": "Windows", "os_version": sw_name,
                            "confidence": 0.7, "source": "Zeek Software Log",
                            "evidence": f"{sw_name} {sw_version}",
                        })
                    elif "linux" in sw_lower or "ubuntu" in sw_lower or "centos" in sw_lower:
                        results["os_guesses"].append({
                            "os_family": "Linux", "os_version": sw_name,
                            "confidence": 0.7, "source": "Zeek Software Log",
                            "evidence": f"{sw_name} {sw_version}",
                        })
        except Exception as e:
            logger.warning(f"[OSFingerprint:Software] {ip_address}: {e}")

    async def _analyze_known_services(self, client, index_pattern, ip_address, gte, results):
        """Query Zeek known_services.log for dynamically detected services."""
        body = {
            "size": 30,
            "_source": True,
            "query": {
                "bool": {
                    "must": [{"term": {"event.dataset": "zeek.known_services"}}],
                    "should": [
                        {"term": {"source.ip": ip_address}},
                        {"term": {"destination.ip": ip_address}},
                        {"term": {"host.ip": ip_address}},
                        {"match_phrase": {"message": ip_address}},
                    ],
                    "minimum_should_match": 1,
                    "filter": [],
                }
            },
            "sort": [{"@timestamp": "desc"}],
        }
        if gte:
            body["query"]["bool"]["filter"].append({"range": {"@timestamp": {"gte": gte}}})
        try:
            resp = await client.post(
                f"/{index_pattern}/_search?expand_wildcards=all&ignore_unavailable=true",
                json=body, timeout=httpx.Timeout(connect=5.0, read=10.0, write=5.0, pool=5.0),
            )
            resp.raise_for_status()
            hits = resp.json().get("hits", {}).get("hits", [])
            seen_svcs = set()
            for hit in hits:
                src = hit.get("_source", {})
                port = src.get("destination.port", "") or src.get("port.num", "")
                proto = src.get("network.transport", "") or src.get("port.proto", "")
                svc = src.get("service", "") or ""
                # Fallback: parse message
                if not port:
                    raw = src.get("message", "")
                    if isinstance(raw, str) and raw.startswith("{"):
                        try:
                            msg = json.loads(raw)
                            port = msg.get("port_num", "") or msg.get("port.num", "")
                            proto = proto or msg.get("port_proto", "") or msg.get("port.proto", "")
                            svc = svc or msg.get("service", "")
                            if isinstance(svc, list):
                                svc = ", ".join(svc)
                        except (json.JSONDecodeError, ValueError):
                            pass
                dedup = f"{port}-{proto}-{svc}"
                if dedup in seen_svcs or not port:
                    continue
                seen_svcs.add(dedup)
                results["known_services"].append({
                    "port": str(port),
                    "protocol": str(proto).upper(),
                    "service": str(svc),
                })
        except Exception as e:
            logger.warning(f"[OSFingerprint:KnownSvc] {ip_address}: {e}")

    @staticmethod
    def _summarize_os(os_guesses):
        """Aggregate OS guesses into a ranked summary."""
        if not os_guesses:
            return {"os_family": "Unknown", "os_version": "Unknown", "confidence": 0, "sources": []}

        # Weight by confidence and count
        family_scores = {}
        version_scores = {}
        for g in os_guesses:
            fam = g["os_family"]
            ver = g["os_version"]
            conf = g.get("confidence", 0.5)
            family_scores[fam] = family_scores.get(fam, 0) + conf
            version_scores[ver] = version_scores.get(ver, 0) + conf

        best_family = max(family_scores, key=family_scores.get)
        # Pick best version within that family
        family_versions = {g["os_version"]: version_scores[g["os_version"]]
                          for g in os_guesses if g["os_family"] == best_family}
        best_version = max(family_versions, key=family_versions.get) if family_versions else best_family

        total_conf = min(family_scores[best_family] / max(len(os_guesses), 1), 0.95)

        sources = list({g["source"] for g in os_guesses if g["os_family"] == best_family})

        return {
            "os_family": best_family,
            "os_version": best_version,
            "confidence": round(total_conf, 2),
            "sources": sources,
            "all_guesses": os_guesses,
        }


class NetworkInferenceEnricher(EnrichmentAgent):
    """Infers network membership (subnet), gateway IP, and VLAN from traffic patterns."""

    name = "network_inference"

    @staticmethod
    def _ip_in_cidr(ip_str: str, cidr: str) -> bool:
        """Check if an IP address falls within a CIDR block."""
        try:
            return ipaddress.ip_address(ip_str) in ipaddress.ip_network(cidr, strict=False)
        except (ValueError, TypeError):
            return False

    async def enrich(self, ip_address: str, es_source,
                     time_range: str = "7d") -> Dict[str, Any]:
        client = es_source._get_client()
        indices = await es_source.discover_schema()
        conn_indices = [
            idx["name"] for idx in indices
            if idx["data_type"] in ("network_connections", "network_metadata")
            and idx["docs_count"] > 0
        ]
        if not conn_indices:
            return {}

        index_pattern = ",".join(conn_indices[:5])
        gte = DiscoveryAgent._parse_time_range(time_range)

        # Get all peer IPs to infer the local subnet
        ip_queries = [{"term": {f: ip_address}} for f in
                      ["source.ip", "destination.ip", "id.orig_h", "id.resp_h"]]
        body = {
            "size": 0,
            "query": {"bool": {"should": ip_queries, "minimum_should_match": 1, "filter": []}},
            "aggs": {
                "peer_ips_src": {"terms": {"field": "source.ip", "size": 500}},
                "peer_ips_dst": {"terms": {"field": "destination.ip", "size": 500}},
                "peer_ips_orig": {"terms": {"field": "id.orig_h", "size": 500}},
                "peer_ips_resp": {"terms": {"field": "id.resp_h", "size": 500}},
                # Check for VLAN fields
                "vlans": {"terms": {"field": "vlan", "size": 10}},
                "vlans_id": {"terms": {"field": "vlan_id", "size": 10}},
                "vlans_inner": {"terms": {"field": "inner_vlan", "size": 10}},
            },
        }
        if gte:
            body["query"]["bool"]["filter"].append({"range": {"@timestamp": {"gte": gte}}})

        try:
            resp = await client.post(
                f"/{index_pattern}/_search?expand_wildcards=all&ignore_unavailable=true",
                json=body, timeout=httpx.Timeout(connect=5.0, read=20.0, write=5.0, pool=5.0),
            )
            resp.raise_for_status()
            aggs = resp.json().get("aggregations", {})

            # Collect all peer IPs
            all_peers = set()
            for key in ("peer_ips_src", "peer_ips_dst", "peer_ips_orig", "peer_ips_resp"):
                for b in aggs.get(key, {}).get("buckets", []):
                    ip_val = b.get("key", "")
                    if DiscoveryAgent._is_valid_ip(ip_val) and ip_val != ip_address:
                        all_peers.add(ip_val)

            # Infer likely subnet
            try:
                target_ip = ipaddress.ip_address(ip_address)
            except ValueError:
                return {}

            # IPv6: skip the IPv4 /24-based heuristics — assume /64 (standard subnet)
            if isinstance(target_ip, ipaddress.IPv6Address):
                suggested_cidr = str(ipaddress.ip_network(f"{ip_address}/64", strict=False))
                local_peers = [p for p in all_peers if self._ip_in_cidr(p, suggested_cidr)]
                remote_subnets = {}
                return {
                    "suggested_cidr": suggested_cidr,
                    "local_peer_count": len(local_peers),
                    "remote_peer_count": len(all_peers) - len(local_peers),
                    "total_peers": len(all_peers),
                    "subnets_reached": [],
                    "is_likely_gateway": False,
                    "is_likely_external": False,
                }

            # Group peers by multiple prefix lengths to find best subnet match
            # Instead of hardcoding /24, try /24, /23, /22, /25, /26, /27, /28
            subnet_peers_24 = {}
            for peer in all_peers:
                try:
                    peer_ip = ipaddress.ip_address(peer)
                    subnet_24 = str(ipaddress.ip_network(f"{peer}/24", strict=False))
                    subnet_peers_24.setdefault(subnet_24, []).append(peer)
                except ValueError:
                    continue

            target_subnet_24 = str(ipaddress.ip_network(f"{ip_address}/24", strict=False))

            # Try to narrow down: if many peers share same /24, it's likely local
            local_peers = subnet_peers_24.get(target_subnet_24, [])
            remote_subnets = {s: ps for s, ps in subnet_peers_24.items() if s != target_subnet_24}

            # Adaptive network size detection based on peer density
            if len(local_peers) > 200:
                # Very dense — likely /23 or /22
                for prefix in [22, 23]:
                    candidate = str(ipaddress.ip_network(f"{ip_address}/{prefix}", strict=False))
                    peers_in = sum(1 for p in all_peers
                                   if self._ip_in_cidr(p, candidate))
                    if peers_in > len(local_peers) * 1.3:
                        suggested_cidr = candidate
                        local_peers = [p for p in all_peers if self._ip_in_cidr(p, candidate)]
                        break
                else:
                    suggested_cidr = target_subnet_24
            elif len(local_peers) > 20:
                suggested_cidr = target_subnet_24
            elif len(local_peers) > 5:
                # Sparse — try tighter subnets /25, /26, /27
                for prefix in [25, 26, 27]:
                    candidate = str(ipaddress.ip_network(f"{ip_address}/{prefix}", strict=False))
                    peers_in = sum(1 for p in local_peers if self._ip_in_cidr(p, candidate))
                    if peers_in >= len(local_peers) * 0.8:
                        suggested_cidr = candidate
                        break
                else:
                    suggested_cidr = target_subnet_24
            elif len(local_peers) > 0:
                suggested_cidr = f"{target_ip}/28"
                try:
                    suggested_cidr = str(ipaddress.ip_network(suggested_cidr, strict=False))
                except ValueError:
                    suggested_cidr = target_subnet_24
            else:
                suggested_cidr = target_subnet_24

            # Gateway detection: common gateway addresses (.1, .254, .129, .65)
            # across the detected subnet
            gateway_guess = None
            gateway_candidates = []
            gateway_octets = {1, 254, 129, 65}
            for peer in local_peers:
                try:
                    p_ip = ipaddress.ip_address(peer)
                    last_octet = int(str(p_ip).split(".")[-1])
                    if last_octet in gateway_octets:
                        gateway_candidates.append(peer)
                except (ValueError, IndexError):
                    pass
            if gateway_candidates:
                # Prefer .1, then .254
                for gw in gateway_candidates:
                    if gw.endswith(".1"):
                        gateway_guess = gw
                        break
                if not gateway_guess:
                    gateway_guess = gateway_candidates[0]

            # Detect VLANs from traffic
            vlans_seen = set()
            for key in ("vlans", "vlans_id", "vlans_inner"):
                for b in aggs.get(key, {}).get("buckets", []):
                    v = b.get("key")
                    if v and isinstance(v, (int, float)) and 1 <= v <= 4094:
                        vlans_seen.add(int(v))

            return {
                "suggested_network": suggested_cidr,
                "local_peers_count": len(local_peers),
                "remote_subnets_count": len(remote_subnets),
                "total_peers_seen": len(all_peers),
                "gateway_guess": gateway_guess,
                "vlans_detected": sorted(vlans_seen) if vlans_seen else [],
                "remote_subnets": sorted(remote_subnets.keys())[:10],
            }
        except Exception as e:
            logger.warning(f"[NetworkInference] {ip_address}: {e}")
            return {}


class NetworkDeviceEnricher(EnrichmentAgent):
    """Detects network infrastructure devices (routers, switches, firewalls, APs)
    using ICMP behavior, multicast/routing protocol participation, and traffic patterns
    visible in Zeek conn logs."""

    name = "network_device"

    async def enrich(self, ip_address: str, es_source,
                     time_range: str = "7d") -> Dict[str, Any]:
        client = es_source._get_client()
        indices = await es_source.discover_schema()
        conn_indices = self._find_indices(indices, {
            "network_connections", "network_metadata",
        })
        if not conn_indices:
            return {}

        index_pattern = ",".join(conn_indices[:5])
        gte = DiscoveryAgent._parse_time_range(time_range)

        results = {
            "icmp_activity": {},
            "multicast_destinations": [],
            "routing_signals": [],
            "device_class_hint": None,
            "device_class_confidence": 0,
        }

        await asyncio.gather(
            self._check_icmp(client, index_pattern, ip_address, gte, results),
            self._check_multicast(client, index_pattern, ip_address, gte, results),
            self._check_notice_logs(client, index_pattern, ip_address, gte, results),
        )

        # Synthesize signals into a device class hint
        self._classify(results)

        return results

    async def _check_icmp(self, client, index_pattern, ip_address, gte, results):
        """Check ICMP traffic patterns - routers generate specific ICMP types."""
        body = {
            "size": 10,
            "_source": ["network.transport", "source.ip", "destination.ip",
                         "icmp.type", "icmp.code", "message"],
            "query": {
                "bool": {
                    "must": [
                        {"term": {"network.transport": "icmp"}},
                    ],
                    "should": [
                        {"term": {"source.ip": ip_address}},
                        {"term": {"client.ip": ip_address}},
                    ],
                    "minimum_should_match": 1,
                    "filter": [],
                }
            },
            "sort": [{"@timestamp": "desc"}],
        }
        if gte:
            body["query"]["bool"]["filter"].append({"range": {"@timestamp": {"gte": gte}}})

        try:
            resp = await client.post(
                f"/{index_pattern}/_search?expand_wildcards=all&ignore_unavailable=true",
                json=body,
                timeout=httpx.Timeout(connect=5.0, read=10.0, write=5.0, pool=5.0),
            )
            resp.raise_for_status()
            data = resp.json()
            total = data.get("hits", {}).get("total", {})
            if isinstance(total, dict):
                total = total.get("value", 0)

            hits = data.get("hits", {}).get("hits", [])
            icmp_types = {}
            for hit in hits:
                src = hit.get("_source", {})
                icmp_type = src.get("icmp", {}).get("type", "")
                # Also check raw message for ICMP types
                if not icmp_type:
                    raw = src.get("message", "")
                    if isinstance(raw, str) and raw.startswith("{"):
                        try:
                            msg = json.loads(raw)
                            icmp_type = msg.get("icmp_type", "")
                        except (json.JSONDecodeError, ValueError):
                            pass
                if icmp_type:
                    icmp_types[str(icmp_type)] = icmp_types.get(str(icmp_type), 0) + 1

            results["icmp_activity"] = {
                "total_icmp": total,
                "types": icmp_types,
            }
        except Exception as e:
            logger.warning(f"[NetworkDevice:ICMP] {ip_address}: {e}")

    async def _check_multicast(self, client, index_pattern, ip_address, gte, results):
        """Check if this IP sends to routing protocol multicast addresses."""
        multicast_list = sorted(ROUTER_MULTICAST)
        body = {
            "size": 0,
            "query": {
                "bool": {
                    "must": [
                        {"terms": {"destination.ip": multicast_list}},
                    ],
                    "should": [
                        {"term": {"source.ip": ip_address}},
                        {"term": {"client.ip": ip_address}},
                    ],
                    "minimum_should_match": 1,
                    "filter": [],
                }
            },
            "aggs": {
                "mcast_dests": {"terms": {"field": "destination.ip", "size": 20}},
            },
        }
        if gte:
            body["query"]["bool"]["filter"].append({"range": {"@timestamp": {"gte": gte}}})

        try:
            resp = await client.post(
                f"/{index_pattern}/_search?expand_wildcards=all&ignore_unavailable=true",
                json=body,
                timeout=httpx.Timeout(connect=5.0, read=10.0, write=5.0, pool=5.0),
            )
            resp.raise_for_status()
            aggs = resp.json().get("aggregations", {})
            mcast = []
            mcast_label_map = {
                "224.0.0.2": "All Routers",
                "224.0.0.5": "OSPF All Routers",
                "224.0.0.6": "OSPF DR",
                "224.0.0.9": "RIPv2",
                "224.0.0.10": "EIGRP",
                "224.0.0.18": "VRRP",
                "224.0.0.102": "HSRPv2",
                "224.0.0.251": "mDNS",
                "224.0.0.252": "LLMNR",
            }
            for b in aggs.get("mcast_dests", {}).get("buckets", []):
                addr = b["key"]
                label = mcast_label_map.get(addr, addr)
                mcast.append({"address": addr, "label": label, "count": b["doc_count"]})

            results["multicast_destinations"] = mcast

            # Strong routing signals
            routing_addrs = {"224.0.0.2", "224.0.0.5", "224.0.0.6",
                            "224.0.0.9", "224.0.0.10", "224.0.0.18", "224.0.0.102"}
            for m in mcast:
                if m["address"] in routing_addrs:
                    results["routing_signals"].append(
                        f"Sends to {m['label']} ({m['address']}) x{m['count']}"
                    )
        except Exception as e:
            logger.warning(f"[NetworkDevice:Multicast] {ip_address}: {e}")

    async def _check_notice_logs(self, client, index_pattern, ip_address, gte, results):
        """Check Zeek notice.log for all notice types — security, routing, policy, etc."""
        body = {
            "size": 30,
            "_source": ["notice.note", "notice.msg", "notice.sub", "message", "event.dataset"],
            "query": {
                "bool": {
                    "must": [
                        {"term": {"event.dataset": "zeek.notice"}},
                    ],
                    "should": [
                        {"term": {"source.ip": ip_address}},
                        {"term": {"destination.ip": ip_address}},
                        {"match_phrase": {"message": ip_address}},
                    ],
                    "minimum_should_match": 1,
                    "filter": [],
                }
            },
            "sort": [{"@timestamp": "desc"}],
        }
        if gte:
            body["query"]["bool"]["filter"].append({"range": {"@timestamp": {"gte": gte}}})

        # Notice type → category mapping
        notice_categories = {
            "Scan::Port_Scan": "security", "Scan::Address_Scan": "security",
            "SSH::Password_Guessing": "security", "SSH::Login_By_Password_Guesser": "security",
            "SSH::Interesting_Hostname_Login": "security",
            "SSL::Invalid_Server_Cert": "security", "SSL::Certificate_Expired": "security",
            "SSL::Certificate_Expires_Soon": "security", "SSL::Certificate_Not_Valid_Yet": "security",
            "SSL::Weak_Cipher": "security", "SSL::Old_Version": "security",
            "HTTP::SQL_Injection_Attacker": "security", "HTTP::SQL_Injection_Victim": "security",
            "Signatures::Sensitive_Signature": "security", "Signatures::Multiple_Signatures": "security",
            "Intel::Notice": "security", "Notice::Tally": "policy",
            "Weird::Activity": "anomaly", "PacketFilter::Dropped_Packets": "system",
            "CaptureLoss::Too_Much_Loss": "system", "ProtocolDetector::Protocol_Found": "policy",
        }

        try:
            resp = await client.post(
                f"/{index_pattern}/_search?expand_wildcards=all&ignore_unavailable=true",
                json=body,
                timeout=httpx.Timeout(connect=5.0, read=10.0, write=5.0, pool=5.0),
            )
            resp.raise_for_status()
            hits = resp.json().get("hits", {}).get("hits", [])
            seen_notes = set()
            for hit in hits:
                src = hit.get("_source", {})
                note = src.get("notice", {}).get("note", "")
                msg = src.get("notice", {}).get("msg", "")
                sub = src.get("notice", {}).get("sub", "")
                if not note:
                    raw = src.get("message", "")
                    if isinstance(raw, str) and raw.startswith("{"):
                        try:
                            parsed = json.loads(raw)
                            note = parsed.get("note", "")
                            msg = parsed.get("msg", "")
                            sub = sub or parsed.get("sub", "")
                        except (json.JSONDecodeError, ValueError):
                            pass
                if note:
                    # Categorize
                    category = notice_categories.get(note, "")
                    if not category:
                        prefix = note.split("::")[0] if "::" in note else ""
                        if prefix in ("Scan", "SSH", "SSL", "HTTP", "Intel", "Signatures"):
                            category = "security"
                        elif prefix in ("Weird", "Anomaly"):
                            category = "anomaly"
                        else:
                            category = "other"
                    dedup = f"{note}:{msg[:50]}"
                    if dedup not in seen_notes:
                        seen_notes.add(dedup)
                        results.setdefault("notices", [])
                        results["notices"].append({
                            "note": note, "msg": str(msg)[:200],
                            "sub": str(sub)[:100] if sub else "",
                            "category": category,
                        })
        except Exception as e:
            logger.warning(f"[NetworkDevice:Notice] {ip_address}: {e}")

    @staticmethod
    def _classify(results):
        """Synthesize all signals into a device class hint."""
        score_router = 0.0
        reasons = []

        # Routing multicast participation is very strong signal
        routing_signals = results.get("routing_signals", [])
        if routing_signals:
            score_router += 0.4 * min(len(routing_signals), 3)
            reasons.extend(routing_signals)

        # ICMP behavior
        icmp = results.get("icmp_activity", {})
        icmp_total = icmp.get("total_icmp", 0)
        icmp_types = icmp.get("types", {})
        # ICMP types 3 (dest unreach), 5 (redirect), 11 (time exceeded) indicate routing
        router_icmp_codes = {"3", "5", "11"}
        for code in router_icmp_codes:
            if code in icmp_types:
                score_router += 0.2
                type_names = {"3": "dest-unreachable", "5": "redirect", "11": "time-exceeded"}
                reasons.append(f"ICMP type {code} ({type_names.get(code, 'unknown')}): {icmp_types[code]}x")
        if icmp_total > 50:
            score_router += 0.1
            reasons.append(f"High ICMP volume: {icmp_total}")

        if score_router >= 0.3:
            results["device_class_hint"] = "router"
            results["device_class_confidence"] = min(round(score_router, 2), 0.95)
            results["device_class_reasons"] = reasons


class DHCPEnricher(EnrichmentAgent):
    """Extracts hostname, MAC address, and manufacturer from DHCP logs and conn OUI data."""

    name = "dhcp"

    async def enrich(self, ip_address: str, es_source,
                     time_range: str = "7d") -> Dict[str, Any]:
        client = es_source._get_client()
        indices = await es_source.discover_schema()
        # DHCP data lives in the combined Zeek index (network_metadata)
        zeek_indices = self._find_indices(indices, {
            "network_metadata", "network_connections", "dns", "web_traffic"
        })
        if not zeek_indices:
            return {}

        index_pattern = ",".join(zeek_indices[:5])
        gte = DiscoveryAgent._parse_time_range(time_range)

        results = {
            "hostname": None,
            "mac_address": None,
            "mac_vendor": None,
            "domain": None,
            "dhcp_message_types": [],
        }

        # Query DHCP logs — SecurityOnion stores them in the combined Zeek index
        # with event.dataset=zeek.dhcp, client.address has the IP, host.mac has MAC
        body = {
            "size": 10,
            "_source": ["message", "client.address", "host.mac", "dhcp", "event.dataset"],
            "query": {
                "bool": {
                    "must": [
                        {"term": {"event.dataset": "zeek.dhcp"}},
                    ],
                    "should": [
                        {"term": {"client.address": ip_address}},
                        {"match_phrase": {"message": ip_address}},
                    ],
                    "minimum_should_match": 1,
                    "filter": [],
                }
            },
            "sort": [{"@timestamp": "desc"}],
        }
        if gte:
            body["query"]["bool"]["filter"].append({"range": {"@timestamp": {"gte": gte}}})

        try:
            resp = await client.post(
                f"/{index_pattern}/_search?expand_wildcards=all&ignore_unavailable=true",
                json=body,
                timeout=httpx.Timeout(connect=5.0, read=15.0, write=5.0, pool=5.0),
            )
            resp.raise_for_status()
            hits = resp.json().get("hits", {}).get("hits", [])

            for hit in hits:
                src = hit.get("_source", {})
                # Parse raw message JSON for rich DHCP fields
                raw_msg = src.get("message", "")
                try:
                    msg = json.loads(raw_msg) if isinstance(raw_msg, str) and raw_msg.startswith("{") else {}
                except (json.JSONDecodeError, ValueError):
                    msg = {}

                # Extract hostname
                hostname = msg.get("host_name", "")
                if hostname and not results["hostname"]:
                    results["hostname"] = hostname

                # Extract MAC
                mac = msg.get("mac", "") or src.get("host", {}).get("mac", "")
                if mac and not results["mac_address"]:
                    results["mac_address"] = mac

                # Extract OUI/vendor
                oui = msg.get("orig_mac_oui", "")
                if oui and not results["mac_vendor"]:
                    results["mac_vendor"] = oui

                # Extract domain
                domain = msg.get("domain", "")
                if domain and not results["domain"]:
                    results["domain"] = domain

                # Message types
                msg_types = msg.get("msg_types", [])
                if not isinstance(msg_types, list):
                    msg_types = [msg_types] if msg_types else []
                for mt in msg_types:
                    if mt and mt not in results["dhcp_message_types"]:
                        results["dhcp_message_types"].append(mt)

        except Exception as e:
            logger.warning(f"[DHCPEnricher] {ip_address}: {e}")

        # Also try to get OUI from conn logs if we don't have it yet
        if not results["mac_vendor"]:
            await self._get_oui_from_conn(client, index_pattern, ip_address, gte, results)

        # Clean up empty results
        return {k: v for k, v in results.items() if v}

    async def _get_oui_from_conn(self, client, index_pattern, ip_address, gte, results):
        """Extract OUI manufacturer from Zeek conn log raw messages."""
        body = {
            "size": 5,
            "_source": ["message", "client.oui"],
            "query": {
                "bool": {
                    "must": [
                        {"term": {"event.dataset": "zeek.conn"}},
                    ],
                    "should": [
                        {"term": {"source.ip": ip_address}},
                        {"term": {"client.ip": ip_address}},
                    ],
                    "minimum_should_match": 1,
                    "filter": [],
                }
            },
            "sort": [{"@timestamp": "desc"}],
        }
        if gte:
            body["query"]["bool"]["filter"].append({"range": {"@timestamp": {"gte": gte}}})
        try:
            resp = await client.post(
                f"/{index_pattern}/_search?expand_wildcards=all&ignore_unavailable=true",
                json=body,
                timeout=httpx.Timeout(connect=5.0, read=10.0, write=5.0, pool=5.0),
            )
            resp.raise_for_status()
            hits = resp.json().get("hits", {}).get("hits", [])
            for hit in hits:
                src = hit.get("_source", {})
                # Try structured field first
                oui = src.get("client", {}).get("oui", "")
                if oui:
                    results["mac_vendor"] = oui
                    return
                # Parse from raw message
                raw_msg = src.get("message", "")
                try:
                    msg = json.loads(raw_msg) if isinstance(raw_msg, str) and raw_msg.startswith("{") else {}
                except (json.JSONDecodeError, ValueError):
                    msg = {}
                oui = msg.get("orig_mac_oui", "")
                if oui:
                    results["mac_vendor"] = oui
                    return
        except Exception as e:
            logger.warning(f"[DHCPEnricher:OUI] {ip_address}: {e}")


class AlertEnricher(EnrichmentAgent):
    """Enriches with IDS/Suricata alert context."""

    name = "alerts"

    async def enrich(self, ip_address: str, es_source,
                     time_range: str = "7d") -> Dict[str, Any]:
        client = es_source._get_client()
        indices = await es_source.discover_schema()
        alert_indices = [
            idx["name"] for idx in indices
            if idx["data_type"] in ("ids_alerts", "ids_metadata", "alerts")
            and idx["docs_count"] > 0
        ]
        if not alert_indices:
            return {}

        index_pattern = ",".join(alert_indices[:5])
        gte = DiscoveryAgent._parse_time_range(time_range)

        ip_queries = []
        for field in ["source.ip", "destination.ip", "src_ip", "dst_ip",
                       "id.orig_h", "id.resp_h"]:
            ip_queries.append({"term": {field: ip_address}})

        body = {
            "size": 0,
            "query": {
                "bool": {
                    "should": ip_queries,
                    "minimum_should_match": 1,
                    "filter": [],
                }
            },
            "aggs": {
                "signatures": {
                    "terms": {"field": "alert.signature.keyword", "size": 10}
                },
                "signatures_alt": {
                    "terms": {"field": "rule.name.keyword", "size": 10}
                },
                "severities": {
                    "terms": {"field": "alert.severity", "size": 10}
                },
                "categories": {
                    "terms": {"field": "alert.category.keyword", "size": 10}
                },
            },
        }
        if gte:
            body["query"]["bool"]["filter"].append(
                {"range": {"@timestamp": {"gte": gte}}}
            )

        try:
            resp = await client.post(
                f"/{index_pattern}/_search?expand_wildcards=all&ignore_unavailable=true",
                json=body,
                timeout=httpx.Timeout(connect=5.0, read=15.0, write=5.0, pool=5.0),
            )
            resp.raise_for_status()
            data = resp.json()
            aggs = data.get("aggregations", {})
            total_hits = data.get("hits", {}).get("total", {})
            if isinstance(total_hits, dict):
                total_hits = total_hits.get("value", 0)

            sigs = {}
            for key in ("signatures", "signatures_alt"):
                for b in aggs.get(key, {}).get("buckets", []):
                    sigs[b["key"]] = sigs.get(b["key"], 0) + b["doc_count"]
            top_sigs = sorted(sigs.items(), key=lambda x: x[1], reverse=True)[:10]

            sevs = {}
            for b in aggs.get("severities", {}).get("buckets", []):
                sevs[str(b["key"])] = b["doc_count"]

            cats = [b["key"] for b in aggs.get("categories", {}).get("buckets", [])]

            return {
                "total_alerts": total_hits,
                "top_signatures": [{"signature": s, "count": c} for s, c in top_sigs],
                "severities": sevs,
                "categories": cats,
            }
        except Exception as e:
            logger.warning(f"[AlertEnricher] {ip_address}: {e}")
            return {}


class DNSEnricher(EnrichmentAgent):
    """Enriches with DNS hostname resolution and query behavior from Zeek DNS logs."""

    name = "dns"

    async def enrich(self, ip_address: str, es_source,
                     time_range: str = "7d") -> Dict[str, Any]:
        client = es_source._get_client()
        indices = await es_source.discover_schema()
        # DNS data is in the combined Zeek index (network_metadata) or a dedicated dns index
        dns_indices = self._find_indices(indices, {
            "dns", "network_metadata", "network_connections", "web_traffic"
        })
        if not dns_indices:
            return {}

        index_pattern = ",".join(dns_indices[:5])
        gte = DiscoveryAgent._parse_time_range(time_range)

        results = {
            "hostnames": [],
            "dns_query_count": 0,
            "top_queries": [],
            "dns_servers_used": [],
        }

        # --- 1) Reverse lookup: find DNS names that resolve TO this IP ---
        await self._find_hostnames(client, index_pattern, ip_address, gte, results)

        # --- 2) Forward analysis: what domains does this IP query? ---
        await self._analyze_queries(client, index_pattern, ip_address, gte, results)

        return results

    async def _find_hostnames(self, client, index_pattern, ip_address, gte, results):
        """Find hostnames that resolve to this IP via DNS answers."""
        # SecurityOnion Zeek DNS: dns.resolved_ip contains answer IPs
        # We need to search within the raw message since dns.resolved_ip
        # may not be consistently indexed as keyword
        body = {
            "size": 20,
            "_source": ["dns.query.name", "dns.resolved_ip", "dns.answers.name", "message"],
            "query": {
                "bool": {
                    "must": [
                        {"term": {"event.dataset": "zeek.dns"}},
                    ],
                    "should": [
                        {"term": {"dns.resolved_ip": ip_address}},
                        {"match_phrase": {"message": ip_address}},
                    ],
                    "minimum_should_match": 1,
                    "filter": [],
                }
            },
            "sort": [{"@timestamp": "desc"}],
        }
        if gte:
            body["query"]["bool"]["filter"].append({"range": {"@timestamp": {"gte": gte}}})

        try:
            resp = await client.post(
                f"/{index_pattern}/_search?expand_wildcards=all&ignore_unavailable=true",
                json=body,
                timeout=httpx.Timeout(connect=5.0, read=15.0, write=5.0, pool=5.0),
            )
            resp.raise_for_status()
            hits = resp.json().get("hits", {}).get("hits", [])
            hostnames = set()

            for hit in hits:
                src = hit.get("_source", {})
                # Check if this answer actually contains our IP
                resolved = src.get("dns", {}).get("resolved_ip", [])
                if not isinstance(resolved, list):
                    resolved = [resolved] if resolved else []
                # Also check dns.answers (nested array of objects)
                dns_answers = src.get("dns", {}).get("answers", [])
                if isinstance(dns_answers, list):
                    for ans in dns_answers:
                        if isinstance(ans, dict):
                            ans_data = ans.get("data", "")
                            if ans_data:
                                resolved.append(ans_data)
                        elif isinstance(ans, str):
                            resolved.append(ans)

                query_name = src.get("dns", {}).get("query", {}).get("name", "")

                # Also check raw message for IP in answers
                raw_msg = src.get("message", "")
                ip_in_answers = ip_address in resolved
                if not ip_in_answers and ip_address in str(raw_msg):
                    # Parse raw message to verify
                    try:
                        msg = json.loads(raw_msg) if isinstance(raw_msg, str) and raw_msg.startswith("{") else {}
                        # Zeek stores answers as comma-separated string or list
                        answers = msg.get("answers", [])
                        if isinstance(answers, str):
                            answers = [a.strip() for a in answers.split(",")]
                        elif not isinstance(answers, list):
                            answers = [str(answers)] if answers else []
                        if ip_address in answers:
                            ip_in_answers = True
                            if not query_name:
                                query_name = msg.get("query", "")
                    except (json.JSONDecodeError, ValueError):
                        pass

                if ip_in_answers and query_name:
                    hostnames.add(query_name)

            results["hostnames"] = sorted(hostnames)

        except Exception as e:
            logger.warning(f"[DNSEnricher:hostnames] {ip_address}: {e}")

    async def _analyze_queries(self, client, index_pattern, ip_address, gte, results):
        """Analyze what DNS queries this IP makes (reveals device behavior/OS)."""
        body = {
            "size": 50,
            "_source": ["dns.query.name", "destination.ip", "server.ip", "message"],
            "query": {
                "bool": {
                    "must": [
                        {"term": {"event.dataset": "zeek.dns"}},
                    ],
                    "should": [
                        {"term": {"source.ip": ip_address}},
                        {"term": {"client.ip": ip_address}},
                    ],
                    "minimum_should_match": 1,
                    "filter": [],
                }
            },
            "sort": [{"@timestamp": "desc"}],
        }
        if gte:
            body["query"]["bool"]["filter"].append({"range": {"@timestamp": {"gte": gte}}})

        try:
            resp = await client.post(
                f"/{index_pattern}/_search?expand_wildcards=all&ignore_unavailable=true",
                json=body,
                timeout=httpx.Timeout(connect=5.0, read=15.0, write=5.0, pool=5.0),
            )
            resp.raise_for_status()
            data = resp.json()
            total = data.get("hits", {}).get("total", {})
            if isinstance(total, dict):
                total = total.get("value", 0)
            results["dns_query_count"] = total

            hits = data.get("hits", {}).get("hits", [])
            query_counts = {}
            dns_servers = set()

            for hit in hits:
                src = hit.get("_source", {})
                query_name = src.get("dns", {}).get("query", {}).get("name", "")

                # If structured field is empty, try raw message
                if not query_name:
                    raw_msg = src.get("message", "")
                    try:
                        msg = json.loads(raw_msg) if isinstance(raw_msg, str) and raw_msg.startswith("{") else {}
                        query_name = msg.get("query", "")
                    except (json.JSONDecodeError, ValueError):
                        pass

                if query_name:
                    query_counts[query_name] = query_counts.get(query_name, 0) + 1

                # Track DNS servers used
                dns_srv = (src.get("destination", {}).get("ip") or
                          src.get("server", {}).get("ip", ""))
                if dns_srv and dns_srv != ip_address:
                    dns_servers.add(dns_srv)

            # Sort by frequency
            top = sorted(query_counts.items(), key=lambda x: x[1], reverse=True)[:20]
            results["top_queries"] = [{"domain": d, "count": c} for d, c in top]
            results["dns_servers_used"] = sorted(dns_servers)

        except Exception as e:
            logger.warning(f"[DNSEnricher:queries] {ip_address}: {e}")


class KerberosEnricher(EnrichmentAgent):
    """Extracts Kerberos realm names, principals, and auth results from zeek.kerberos."""

    name = "kerberos"

    async def enrich(self, ip_address: str, es_source,
                     time_range: str = "7d") -> Dict[str, Any]:
        client = es_source._get_client()
        indices = await es_source.discover_schema()
        idx = self._find_indices(indices, {"network_metadata"})
        if not idx:
            return {}
        index_pattern = ",".join(idx[:5])
        gte = DiscoveryAgent._parse_time_range(time_range)

        results = {
            "realms": [],
            "principals": [],
            "auth_results": {"success": 0, "failure": 0},
            "encryption_types": [],
            "service_principals": [],
        }

        body = {
            "size": 50,
            "_source": True,
            "query": {
                "bool": {
                    "must": [{"term": {"event.dataset": "zeek.kerberos"}}],
                    "should": [
                        {"term": {"source.ip": ip_address}},
                        {"term": {"destination.ip": ip_address}},
                        {"term": {"client.ip": ip_address}},
                        {"term": {"server.ip": ip_address}},
                        {"match_phrase": {"message": ip_address}},
                    ],
                    "minimum_should_match": 1,
                    "filter": [],
                }
            },
            "sort": [{"@timestamp": "desc"}],
        }
        if gte:
            body["query"]["bool"]["filter"].append({"range": {"@timestamp": {"gte": gte}}})

        try:
            resp = await client.post(
                f"/{index_pattern}/_search?expand_wildcards=all&ignore_unavailable=true",
                json=body, timeout=httpx.Timeout(connect=5.0, read=15.0, write=5.0, pool=5.0),
            )
            resp.raise_for_status()
            hits = resp.json().get("hits", {}).get("hits", [])
            realms = set()
            principals = set()
            svc_principals = set()
            enc_types = set()

            for hit in hits:
                src = hit.get("_source", {})
                # Try ECS fields
                krb = src.get("kerberos", {}) or {}
                realm = krb.get("realm", "")
                client_name = krb.get("client", "") or krb.get("cname", "")
                service = krb.get("service", "") or krb.get("sname", "")
                success = krb.get("success", None)
                cipher = krb.get("cipher", "") or krb.get("encryption_type", "")

                # Fallback: parse raw message
                raw = src.get("message", "")
                if isinstance(raw, str) and raw.startswith("{"):
                    try:
                        msg = json.loads(raw)
                        realm = realm or msg.get("realm", "")
                        client_name = client_name or msg.get("client", "") or msg.get("cname", "")
                        service = service or msg.get("service", "") or msg.get("sname", "")
                        if success is None:
                            success = msg.get("success", None)
                        cipher = cipher or msg.get("cipher", "") or msg.get("encryption_type", "")
                    except (json.JSONDecodeError, ValueError):
                        pass

                if realm:
                    realms.add(realm)
                if client_name:
                    principals.add(str(client_name)[:100])
                if service:
                    svc_principals.add(str(service)[:100])
                if cipher:
                    enc_types.add(str(cipher))

                if success is True:
                    results["auth_results"]["success"] += 1
                elif success is False:
                    results["auth_results"]["failure"] += 1

            results["realms"] = sorted(realms)
            results["principals"] = sorted(principals)[:20]
            results["service_principals"] = sorted(svc_principals)[:20]
            results["encryption_types"] = sorted(enc_types)

            if not realms and not principals:
                return {}
        except Exception as e:
            logger.warning(f"[KerberosEnricher] {ip_address}: {e}")

        return results


class SMBEnricher(EnrichmentAgent):
    """Extracts SMB share names, file paths, and dialect versions from zeek.smb_mapping/smb_files."""

    name = "smb"

    async def enrich(self, ip_address: str, es_source,
                     time_range: str = "7d") -> Dict[str, Any]:
        client = es_source._get_client()
        indices = await es_source.discover_schema()
        idx = self._find_indices(indices, {"network_metadata"})
        if not idx:
            return {}
        index_pattern = ",".join(idx[:5])
        gte = DiscoveryAgent._parse_time_range(time_range)

        results = {
            "shares": [],
            "files_accessed": [],
            "smb_dialect": "",
        }

        # Query smb_mapping for shares
        share_body = {
            "size": 30,
            "_source": True,
            "query": {
                "bool": {
                    "must": [{"bool": {"should": [
                        {"term": {"event.dataset": "zeek.smb_mapping"}},
                        {"term": {"event.dataset": "zeek.smb_files"}},
                    ], "minimum_should_match": 1}}],
                    "should": [
                        {"term": {"source.ip": ip_address}},
                        {"term": {"destination.ip": ip_address}},
                        {"match_phrase": {"message": ip_address}},
                    ],
                    "minimum_should_match": 1,
                    "filter": [],
                }
            },
            "sort": [{"@timestamp": "desc"}],
        }
        if gte:
            share_body["query"]["bool"]["filter"].append({"range": {"@timestamp": {"gte": gte}}})

        try:
            resp = await client.post(
                f"/{index_pattern}/_search?expand_wildcards=all&ignore_unavailable=true",
                json=share_body, timeout=httpx.Timeout(connect=5.0, read=15.0, write=5.0, pool=5.0),
            )
            resp.raise_for_status()
            hits = resp.json().get("hits", {}).get("hits", [])
            seen_shares = set()
            seen_files = set()

            for hit in hits:
                src = hit.get("_source", {})
                dataset = src.get("event", {}).get("dataset", "")
                share_path = ""
                file_name = ""
                dialect = ""

                # Try ECS fields
                smb = src.get("smb", {}) or {}
                share_path = smb.get("path", "") or smb.get("share_name", "")
                file_name = smb.get("filename", "") or smb.get("name", "")
                dialect = smb.get("dialect", "")

                # Fallback: parse raw message
                raw = src.get("message", "")
                if isinstance(raw, str) and raw.startswith("{"):
                    try:
                        msg = json.loads(raw)
                        share_path = share_path or msg.get("path", "") or msg.get("share_name", "")
                        file_name = file_name or msg.get("name", "") or msg.get("filename", "")
                        dialect = dialect or msg.get("dialect", "")
                    except (json.JSONDecodeError, ValueError):
                        pass

                if share_path and share_path not in seen_shares:
                    seen_shares.add(share_path)
                    results["shares"].append(share_path)
                if file_name and file_name not in seen_files and len(seen_files) < 15:
                    seen_files.add(file_name)
                    results["files_accessed"].append(str(file_name)[:150])
                if dialect and not results["smb_dialect"]:
                    results["smb_dialect"] = str(dialect)

            if not results["shares"] and not results["files_accessed"]:
                return {}
        except Exception as e:
            logger.warning(f"[SMBEnricher] {ip_address}: {e}")

        return results


class FileEnricher(EnrichmentAgent):
    """Extracts file hashes, MIME types, and sizes from zeek.file log."""

    name = "files"

    async def enrich(self, ip_address: str, es_source,
                     time_range: str = "7d") -> Dict[str, Any]:
        client = es_source._get_client()
        indices = await es_source.discover_schema()
        idx = self._find_indices(indices, {"network_metadata", "file_activity"})
        if not idx:
            return {}
        index_pattern = ",".join(idx[:5])
        gte = DiscoveryAgent._parse_time_range(time_range)

        results = {
            "files": [],
            "mime_types": {},
            "total_files": 0,
        }

        body = {
            "size": 40,
            "_source": True,
            "query": {
                "bool": {
                    "must": [{"bool": {"should": [
                        {"term": {"event.dataset": "zeek.file"}},
                        {"term": {"event.dataset": "zeek.pe"}},
                    ], "minimum_should_match": 1}}],
                    "should": [
                        {"term": {"source.ip": ip_address}},
                        {"term": {"destination.ip": ip_address}},
                        {"term": {"server.ip": ip_address}},
                        {"term": {"client.ip": ip_address}},
                        {"match_phrase": {"message": ip_address}},
                    ],
                    "minimum_should_match": 1,
                    "filter": [],
                }
            },
            "sort": [{"@timestamp": "desc"}],
        }
        if gte:
            body["query"]["bool"]["filter"].append({"range": {"@timestamp": {"gte": gte}}})

        try:
            resp = await client.post(
                f"/{index_pattern}/_search?expand_wildcards=all&ignore_unavailable=true",
                json=body, timeout=httpx.Timeout(connect=5.0, read=15.0, write=5.0, pool=5.0),
            )
            resp.raise_for_status()
            data = resp.json()
            total = data.get("hits", {}).get("total", {})
            results["total_files"] = total.get("value", 0) if isinstance(total, dict) else total

            hits = data.get("hits", {}).get("hits", [])
            seen_hashes = set()

            for hit in hits:
                src = hit.get("_source", {})
                file_info = {}

                # Try ECS fields
                file_data = src.get("file", {}) or {}
                file_info["mime_type"] = file_data.get("mime_type", "") or src.get("mime_type", "")
                file_info["size"] = file_data.get("size", 0) or src.get("file_size", 0)
                file_info["filename"] = file_data.get("name", "") or src.get("filename", "")

                hash_data = file_data.get("hash", {}) or src.get("hash", {}) or {}
                file_info["md5"] = hash_data.get("md5", "")
                file_info["sha1"] = hash_data.get("sha1", "")
                file_info["sha256"] = hash_data.get("sha256", "")

                # Fallback: parse raw message
                raw = src.get("message", "")
                if isinstance(raw, str) and raw.startswith("{"):
                    try:
                        msg = json.loads(raw)
                        file_info["mime_type"] = file_info["mime_type"] or msg.get("mime_type", "")
                        file_info["size"] = file_info["size"] or msg.get("total_bytes", 0) or msg.get("seen_bytes", 0)
                        file_info["filename"] = file_info["filename"] or msg.get("filename", "")
                        file_info["md5"] = file_info["md5"] or msg.get("md5", "")
                        file_info["sha1"] = file_info["sha1"] or msg.get("sha1", "")
                        file_info["sha256"] = file_info["sha256"] or msg.get("sha256", "")
                        file_info["source"] = msg.get("source", "")
                    except (json.JSONDecodeError, ValueError):
                        pass

                # Track MIME types
                mt = file_info.get("mime_type", "")
                if mt:
                    results["mime_types"][mt] = results["mime_types"].get(mt, 0) + 1

                # Only record files with hashes
                h = file_info.get("sha256") or file_info.get("sha1") or file_info.get("md5")
                if h and h not in seen_hashes:
                    seen_hashes.add(h)
                    results["files"].append(file_info)

            # Sort MIME types by count
            results["mime_types"] = dict(sorted(
                results["mime_types"].items(), key=lambda x: x[1], reverse=True
            ))

            if not results["files"] and not results["mime_types"]:
                return {}
        except Exception as e:
            logger.warning(f"[FileEnricher] {ip_address}: {e}")

        return results


class BeaconingEnricher(EnrichmentAgent):
    """Detects periodic beaconing behavior — connections at near-constant
    intervals to the same destination/port — indicative of C2 / malware."""

    name = "beaconing"

    async def enrich(self, ip_address: str, es_source,
                     time_range: str = "7d") -> Dict[str, Any]:
        client = es_source._get_client()
        indices = await es_source.discover_schema()
        idx = self._find_indices(indices, {"network_connections", "network_metadata"})
        if not idx:
            return {}
        index_pattern = ",".join(idx[:5])
        gte = DiscoveryAgent._parse_time_range(time_range)

        # Top destinations + per-destination hourly histogram of doc_count.
        # Beaconing = many evenly spaced bursts. We approximate by computing
        # the coefficient of variation (stddev/mean) over the per-bucket count.
        # Low CoV with many active buckets ⇒ beaconing candidate.
        body = {
            "size": 0,
            "query": {"bool": {"filter": [
                {"bool": {"should": [
                    {"term": {"source.ip": ip_address}},
                    {"term": {"id.orig_h": ip_address}},
                    {"term": {"client.ip": ip_address}},
                ], "minimum_should_match": 1}},
            ]}},
            "aggs": {
                "destinations": {
                    "terms": {"field": "destination.ip", "size": 20,
                              "min_doc_count": 12},
                    "aggs": {
                        "ports": {"terms": {"field": "destination.port", "size": 5}},
                        "hist": {
                            "date_histogram": {
                                "field": "@timestamp",
                                "fixed_interval": "1h",
                                "min_doc_count": 0,
                            }
                        },
                    },
                },
                "destinations_zeek": {
                    "terms": {"field": "id.resp_h", "size": 20, "min_doc_count": 12},
                    "aggs": {
                        "ports": {"terms": {"field": "id.resp_p", "size": 5}},
                        "hist": {
                            "date_histogram": {
                                "field": "@timestamp",
                                "fixed_interval": "1h",
                                "min_doc_count": 0,
                            }
                        },
                    },
                },
            },
        }
        if gte:
            body["query"]["bool"]["filter"].append(
                {"range": {"@timestamp": {"gte": gte}}})

        try:
            resp = await client.post(
                f"/{index_pattern}/_search?expand_wildcards=all&ignore_unavailable=true",
                json=body,
                timeout=httpx.Timeout(connect=5.0, read=20.0, write=5.0, pool=5.0),
            )
            resp.raise_for_status()
            data = resp.json()
            aggs = data.get("aggregations", {})
        except Exception as e:
            logger.warning(f"[BeaconingEnricher] {ip_address}: {e}")
            return {}

        suspects = []
        for key in ("destinations", "destinations_zeek"):
            for bucket in aggs.get(key, {}).get("buckets", []):
                dest_ip = bucket.get("key")
                hist_buckets = bucket.get("hist", {}).get("buckets", [])
                # Trim leading/trailing zeros to focus on the active window
                trimmed = list(hist_buckets)
                while trimmed and trimmed[0].get("doc_count", 0) == 0:
                    trimmed.pop(0)
                while trimmed and trimmed[-1].get("doc_count", 0) == 0:
                    trimmed.pop()
                if len(trimmed) < 6:
                    continue  # need at least 6 active hours of data
                counts = [b.get("doc_count", 0) for b in trimmed]
                active = [c for c in counts if c > 0]
                if len(active) < 6:
                    continue
                duty = len(active) / len(counts)  # fraction of hours with traffic
                mean = sum(counts) / len(counts)
                if mean <= 0:
                    continue
                var = sum((c - mean) ** 2 for c in counts) / len(counts)
                stddev = var ** 0.5
                cov = stddev / mean if mean else 999.0
                # Score: low CoV + high duty + many active hours = high confidence
                score = max(0.0, 1.0 - cov) * duty
                if score < 0.45:
                    continue
                ports = [p.get("key") for p in bucket.get("ports", {}).get("buckets", [])]
                suspects.append({
                    "destination": dest_ip,
                    "ports": [int(p) for p in ports if isinstance(p, (int, float))][:3],
                    "active_hours": len(active),
                    "total_hours": len(counts),
                    "duty_cycle": round(duty, 2),
                    "cov": round(cov, 3),
                    "confidence": round(min(score, 1.0), 2),
                    "doc_count": int(bucket.get("doc_count", 0)),
                })

        suspects.sort(key=lambda s: s["confidence"], reverse=True)
        # De-dupe identical destinations between ECS / zeek bucket sets
        seen = set()
        deduped = []
        for s in suspects:
            if s["destination"] in seen:
                continue
            seen.add(s["destination"])
            deduped.append(s)
        deduped = deduped[:5]

        return {
            "is_beaconing": bool(deduped),
            "max_confidence": deduped[0]["confidence"] if deduped else 0.0,
            "suspects": deduped,
        }


# ---------------------------------------------------------------------------
# Suggestion builder — infers IPAM field values from enrichment
# ---------------------------------------------------------------------------

def _build_suggestions_with_provenance(ip_address: str, enrichment: Dict[str, Any],
                                       source_id=None, source_name=None):
    """Build suggestions and record only the agents that produced each value."""
    suggested = {}

    # --- DHCP data (highest quality hostname & MAC info) ---
    dhcp_data = enrichment.get("dhcp", {})
    if dhcp_data.get("hostname"):
        suggested["system_name"] = dhcp_data["hostname"]
    if dhcp_data.get("mac_address"):
        suggested["mac_address"] = dhcp_data["mac_address"]
    if dhcp_data.get("mac_vendor"):
        suggested["hardware_vendor"] = dhcp_data["mac_vendor"]
    if dhcp_data.get("domain"):
        suggested["domain"] = dhcp_data["domain"]

    # --- System name from DNS (fallback if no DHCP hostname) ---
    dns_data = enrichment.get("dns", {})
    hostnames = dns_data.get("hostnames", [])
    if hostnames and "system_name" not in suggested:
        real_names = [h for h in hostnames if not h.endswith(".in-addr.arpa")]
        if real_names:
            suggested["system_name"] = min(real_names, key=len)
    if hostnames:
        suggested["dns_names"] = hostnames
    if dns_data.get("dns_servers_used"):
        suggested["dns_servers"] = dns_data["dns_servers_used"]

    # --- MAC vendor from connection profile (fallback if no DHCP) ---
    conn_data = enrichment.get("connection_profile", {})
    if conn_data.get("mac_vendor") and "hardware_vendor" not in suggested:
        suggested["hardware_vendor"] = conn_data["mac_vendor"]

    # --- OS from fingerprinting ---
    os_data = enrichment.get("os_fingerprint", {})
    os_summary = os_data.get("os_summary", {})
    if os_summary.get("os_family") and os_summary["os_family"] != "Unknown":
        suggested["os"] = os_summary["os_family"]
        suggested["os_version"] = os_summary.get("os_version", "")
        suggested["os_confidence"] = os_summary.get("confidence", 0)
        suggested["os_sources"] = os_summary.get("sources", [])

    # --- Network from inference ---
    net_data = enrichment.get("network_inference", {})
    if net_data.get("suggested_network"):
        suggested["suggested_network"] = net_data["suggested_network"]
    if net_data.get("gateway_guess"):
        suggested["gateway"] = net_data["gateway_guess"]
    if net_data.get("vlans_detected"):
        suggested["vlan"] = net_data["vlans_detected"][0]

    # --- Device type from traffic profile + cross-enricher fusion ---
    net_device = enrichment.get("network_device", {})
    profile = conn_data.get("traffic_profile", {})
    role = profile.get("role", "")
    role_agents = {"connection_profile"} if role else set()
    role_confidence = profile.get("confidence")
    listening_ports = conn_data.get("listening_ports", [])
    listen_port_nums = {p["port"] for p in listening_ports[:10]} if listening_ports else set()
    all_services = conn_data.get("services", [])
    detected_protocols = conn_data.get("detected_protocols", [])

    # Cross-enricher: if NetworkDeviceEnricher found strong routing signal, override
    device_hint = net_device.get("device_class_hint")
    device_hint_conf = net_device.get("device_class_confidence", 0)
    if device_hint == "router" and device_hint_conf >= 0.4 and role not in ("router",):
        role = "router"
        role_agents = {"network_device"}
        role_confidence = device_hint_conf
        profile = {**profile, "role": "router", "confidence": device_hint_conf,
                   "reason": "; ".join(net_device.get("device_class_reasons", [])[:3])}

    # Cross-enricher: if this IP is another device's gateway, it's a router
    if net_data.get("gateway_guess") == ip_address:
        role = "router"
        role_agents = {"network_inference"}
        # The builder assigns this branch a heuristic 0.9 internally, but the
        # gateway observation itself does not carry a field-level confidence.
        role_confidence = None
        profile = {**profile, "role": "router", "confidence": 0.9,
                   "reason": "Detected as default gateway for the local network"}

    # Cross-enricher: firewall/AP detection from _infer_role
    if role == "firewall":
        suggested["device_type"] = "Firewall"
    elif role == "access_point":
        suggested["device_type"] = "Access Point"

    # Build description parts
    desc_parts = []

    # Add hardware vendor if known
    if suggested.get("hardware_vendor"):
        desc_parts.append(f"Vendor: {suggested['hardware_vendor']}")

    if role == "router":
        suggested["device_type"] = "Router"
        desc_parts.append("Network routing device")
        if net_data.get("remote_subnets_count", 0) > 0:
            desc_parts.append(f"bridges {net_data['remote_subnets_count']} subnets")
        # Add routing signals
        routing_sigs = net_device.get("routing_signals", [])
        if routing_sigs:
            desc_parts.append(routing_sigs[0])  # Most significant signal
        # Add ICMP info
        icmp = net_device.get("icmp_activity", {})
        if icmp.get("total_icmp", 0) > 0:
            desc_parts.append(f"ICMP: {icmp['total_icmp']}")
    elif role == "switch":
        suggested["device_type"] = "Switch"
        desc_parts.append("Network switch (management interface)")
    elif role == "firewall":
        desc_parts.append("Network firewall/security appliance")
    elif role == "access_point":
        desc_parts.append("Wireless access point")
    elif role == "printer":
        suggested["device_type"] = "Printer"
        desc_parts.append("Network printer")
    elif role == "server":
        suggested["device_type"] = "Server"
        # More specific server type from ports
        if listen_port_nums & {80, 443, 8080, 8443}:
            desc_parts.append("Web server")
        if listen_port_nums & {22}:
            desc_parts.append("SSH")
        if listen_port_nums & {25, 110, 143, 993, 995}:
            desc_parts.append("Mail server")
        if listen_port_nums & {53}:
            desc_parts.append("DNS server")
        if listen_port_nums & {445, 139}:
            desc_parts.append("File sharing (SMB)")
        if listen_port_nums & {389, 636}:
            desc_parts.append("Directory services (LDAP)")
        if listen_port_nums & {88}:
            desc_parts.append("Kerberos / Domain Controller")
        if listen_port_nums & {3306, 5432, 1433, 1521}:
            db_names = []
            if 3306 in listen_port_nums: db_names.append("MySQL")
            if 5432 in listen_port_nums: db_names.append("PostgreSQL")
            if 1433 in listen_port_nums: db_names.append("MSSQL")
            if 1521 in listen_port_nums: db_names.append("Oracle")
            desc_parts.append(f"Database ({', '.join(db_names)})")
        if listen_port_nums & {3389}:
            desc_parts.append("RDP enabled")
        if listen_port_nums & {9200}:
            desc_parts.append("Elasticsearch")
        if not desc_parts or (len(desc_parts) == 1 and desc_parts[0].startswith("Vendor:")):
            svc_names = [s["service"] for s in all_services[:3] if s.get("direction") == "listening"]
            if svc_names:
                desc_parts.append(f"Services: {', '.join(svc_names)}")
            else:
                desc_parts.append("Server")
    elif role == "client":
        suggested["device_type"] = "Client"
    else:
        # Default to detected services
        if listen_port_nums:
            svc_names = [PORT_SERVICE_MAP.get(p, f"port-{p}") for p in sorted(listen_port_nums)[:5]]
            desc_parts.append(f"Ports: {', '.join(svc_names)}")

    # Add detected application protocols
    if detected_protocols:
        desc_parts.append(f"Protocols: {', '.join(detected_protocols[:5])}")

    # Add OS to description if known
    if os_summary.get("os_version") and os_summary["os_version"] != "Unknown":
        desc_parts.append(f"OS: {os_summary['os_version']}")

    # Add DHCP hostname if available
    if dhcp_data.get("hostname"):
        desc_parts.append(f"Hostname: {dhcp_data['hostname']}")

    # Add domain
    if dhcp_data.get("domain"):
        desc_parts.append(f"Domain: {dhcp_data['domain']}")

    # Alerts summary
    alert_data = enrichment.get("alerts", {})
    total_alerts = alert_data.get("total_alerts", 0)
    if total_alerts:
        alert_desc = f"{total_alerts} IDS alert(s)"
        top_sig = alert_data.get("top_signatures", [])
        if top_sig:
            alert_desc += f" — {top_sig[0]['signature']}"
        desc_parts.append(alert_desc)

    # Kerberos domain info
    krb_data = enrichment.get("kerberos", {})
    if krb_data.get("realms"):
        desc_parts.append(f"AD Realm: {', '.join(krb_data['realms'][:2])}")
        if "domain" not in suggested and krb_data["realms"]:
            suggested["domain"] = krb_data["realms"][0]

    # SMB share info
    smb_data = enrichment.get("smb", {})
    if smb_data.get("shares"):
        desc_parts.append(f"SMB Shares: {', '.join(smb_data['shares'][:3])}")

    # Security notices
    notices = enrichment.get("network_device", {}).get("notices", [])
    sec_notices = [n for n in notices if n.get("category") == "security"]
    if sec_notices:
        desc_parts.append(f"{len(sec_notices)} security notice(s): {sec_notices[0]['note']}")

    # Certificate warnings
    certs = enrichment.get("os_fingerprint", {}).get("certificates", [])
    expired = [c for c in certs if c.get("expired")]
    if expired:
        desc_parts.append(f"{len(expired)} expired cert(s)")

    if desc_parts:
        suggested["description"] = " | ".join(desc_parts)

    # This metadata describes the value produced in this invocation, not the
    # discovery's aggregate first/last seen times. Those timestamps need not
    # belong to the observations from which an individual field was inferred.
    provenance = {}

    def record(field, agents, confidence=None, kind="enrichment"):
        provenance[field] = {
            "value": suggested[field],
            "kind": kind,
            "agents": sorted(agents),
            "data_source_id": source_id if agents else None,
            "data_source_name": source_name if agents else None,
            "observed_at": None,
            "confidence": confidence,
        }

    if "system_name" in suggested:
        record("system_name", {"dhcp" if dhcp_data.get("hostname") else "dns"})
    for field in ("mac_address",):
        if field in suggested:
            record(field, {"dhcp"})
    if "hardware_vendor" in suggested:
        record("hardware_vendor", {"dhcp" if dhcp_data.get("mac_vendor") else "connection_profile"})
    if "domain" in suggested:
        record("domain", {"dhcp" if dhcp_data.get("domain") else "kerberos"})
    for field in ("dns_names", "dns_servers"):
        if field in suggested:
            record(field, {"dns"})
    for field, summary_field in (("os", "os_family"), ("os_version", "os_version"),
                                 ("os_confidence", "confidence"), ("os_sources", "sources")):
        if field in suggested:
            # Some fields are filled with builder defaults rather than values
            # supplied by the fingerprinting agent.
            has_value = summary_field in os_summary
            confidence = os_summary.get("confidence") if field == "os" else None
            if not isinstance(confidence, (int, float)) or isinstance(confidence, bool):
                confidence = None
            record(field, {"os_fingerprint"} if has_value else set(),
                   confidence, "enrichment" if has_value else "default")
    for field in ("suggested_network", "gateway", "vlan"):
        if field in suggested:
            record(field, {"network_inference"})
    if "device_type" in suggested:
        if not isinstance(role_confidence, (int, float)) or isinstance(role_confidence, bool):
            role_confidence = None
        record("device_type", role_agents, role_confidence)

    if "description" in suggested:
        desc_agents = set()
        if suggested.get("hardware_vendor"):
            desc_agents.update(provenance["hardware_vendor"]["agents"])
        if role in ("router", "switch", "firewall", "access_point", "printer", "server"):
            desc_agents.update(role_agents)
        if role == "router":
            if net_data.get("remote_subnets_count", 0) > 0:
                desc_agents.add("network_inference")
            if net_device.get("routing_signals") or net_device.get("icmp_activity", {}).get("total_icmp", 0) > 0:
                desc_agents.add("network_device")
        if role not in ("router", "switch", "firewall", "access_point", "printer", "server", "client") and listen_port_nums:
            desc_agents.add("connection_profile")
        if detected_protocols:
            desc_agents.add("connection_profile")
        if os_summary.get("os_version") and os_summary["os_version"] != "Unknown":
            desc_agents.add("os_fingerprint")
        if dhcp_data.get("hostname") or dhcp_data.get("domain"):
            desc_agents.add("dhcp")
        if total_alerts:
            desc_agents.add("alerts")
        if krb_data.get("realms"):
            desc_agents.add("kerberos")
        if smb_data.get("shares"):
            desc_agents.add("smb")
        if sec_notices:
            desc_agents.add("network_device")
        if expired:
            desc_agents.add("os_fingerprint")
        record("description", desc_agents)

    return suggested, provenance


def build_suggested_fields(ip_address: str, enrichment: Dict[str, Any]) -> Dict[str, Any]:
    """Infer suggested IPAM field values from all enrichment data."""
    return _build_suggestions_with_provenance(ip_address, enrichment)[0]


def _location_suggestion_provenance(value, source_id, source_name):
    """A mapped location is configuration-derived, not an enrichment result."""
    return {
        "value": value,
        "kind": "location_mapping",
        "agents": [],
        "data_source_id": source_id,
        "data_source_name": source_name,
        "observed_at": None,
        "confidence": None,
    }


# ---------------------------------------------------------------------------
# Main orchestrator
# ---------------------------------------------------------------------------

DISCOVERY_AGENTS = [NetworkConnectionsAgent(), IDSAlertsAgent(),
                    DNSDiscoveryAgent(), DHCPDiscoveryAgent(),
                    AuthDiscoveryAgent(), FirewallDiscoveryAgent()]
ENRICHMENT_AGENTS = [ConnectionProfileEnricher(), OSFingerprintEnricher(),
                     NetworkInferenceEnricher(), NetworkDeviceEnricher(),
                     DHCPEnricher(), AlertEnricher(), DNSEnricher(),
                     KerberosEnricher(), SMBEnricher(), FileEnricher(),
                     BeaconingEnricher()]


async def run_discovery(ds_manager, db_instance,
                        time_range: str = "7d",
                        max_enrich: int = 100,
                        scan_level: str = "balanced",
                        scope_by_source: Optional[Dict[int, List[str]]] = None) -> Dict[str, Any]:
    """Keep mappings stable through reconciliation and persistence."""
    guard = DiscoveryMappingGuard(db_instance)
    try:
        result = await _run_discovery(ds_manager, db_instance, guard, time_range, max_enrich,
                                      scan_level, scope_by_source)
        guard.check()
        return result
    finally:
        guard.close()


async def _run_discovery(ds_manager, db_instance, guard,
                        time_range: str = "7d",
                        max_enrich: int = 100,
                        scan_level: str = "balanced",
                        scope_by_source: Optional[Dict[int, List[str]]] = None) -> Dict[str, Any]:
    """
    Run all discovery agents across all enabled ES data sources, deduplicate
    against existing IPAM, enrich top results, and store in ipam_discoveries.

    Returns summary stats.
    """
    es_sources = ds_manager.get_es_sources()
    if not es_sources:
        return {"error": "No Elasticsearch data sources configured",
                "discovered": 0, "enriched": 0, "sources": 0,
                "source_errors": [], "agent_errors": [], "truncations": [],
                **({"scope_errors": [{"reason": "no_approved_sources"}]}
                   if scope_by_source is not None else {})}

    networks_by_source = None
    scheduled_scope = None
    if scope_by_source is not None:
        if not isinstance(scope_by_source, dict) or not scope_by_source:
            raise ValueError("Scheduled discovery requires administrator-approved source/CIDR scopes")
        try:
            networks_by_source = {
                int(source_id): [ipaddress.ip_network(value, strict=True) for value in cidrs]
                for source_id, cidrs in scope_by_source.items()
            }
        except (TypeError, ValueError) as exc:
            raise ValueError("Scheduled discovery received malformed source/CIDR scopes") from exc
        if any(not cidrs for cidrs in networks_by_source.values()):
            raise ValueError("Every scheduled source must have at least one approved CIDR")
        active_ids = {int(source.source_id) for source in es_sources}
        if active_ids != set(networks_by_source):
            raise ValueError("Scheduled discovery sources do not exactly match approved scopes")
        scheduled_scope = {
            "query_agent": NetworkConnectionsAgent.name,
            "approved_sources": [
                {"source_id": source_id, "cidrs": [str(network) for network in networks]}
                for source_id, networks in sorted(networks_by_source.items())
            ],
            "disabled_agents": [
                agent.name for agent in DISCOVERY_AGENTS
                if agent.name != NetworkConnectionsAgent.name
            ],
            "disabled_enrichers": [enricher.name for enricher in ENRICHMENT_AGENTS],
            "source_query_filter": "CIDR range filters on aggregatable Elasticsearch IP fields",
        }

    # Check each source once before running the agent fan-out. Without this
    # gate, an unreachable source can consume its connection timeout once per
    # agent and delay results from healthy sources.
    async def check_source(source):
        try:
            result = await asyncio.wait_for(source.test_connection(), timeout=8.0)
            if result.get('ok'):
                return source, None
            return source, result.get('error') or 'Connection test failed'
        except Exception as exc:
            return source, f'{type(exc).__name__}: {exc}'

    source_checks = await asyncio.gather(
        *(check_source(source) for source in es_sources),
        return_exceptions=False,
    )
    available_sources = [source for source, error in source_checks if not error]
    source_errors = [
        {'source_id': source.source_id, 'source_name': source.name, 'error': error}
        for source, error in source_checks if error
    ]
    if not available_sources:
        return {
            "error": "No Elasticsearch data sources are reachable",
            "discovered": 0,
            "enriched": 0,
            "sources": len(es_sources),
            "source_errors": source_errors,
            "unavailable_sources": source_errors,
            "agent_errors": [],
            "truncations": [],
            **({"scheduled_scope": scheduled_scope} if scheduled_scope is not None else {}),
        }

    host_locations = db_instance.get_ipam_host_locations()
    mappings = {}
    mapping_rows = db_instance.get_discovery_location_mappings()
    expected_mappings = mapping_snapshot(mapping_rows)
    for mapping in mapping_rows:
        mappings.setdefault(mapping["data_source_id"], []).append(
            (ipaddress.ip_network(mapping["subnet"]), mapping["network_location"]))

    def resolve_location(ip, source_id):
        address = ipaddress.ip_address(ip)
        locations = {location for subnet, location in mappings.get(source_id, [])
                     if address.version == subnet.version and address in subnet}
        if len(locations) == 1:
            return "mapped", next(iter(locations))
        return ("ambiguous" if locations else "unverified"), None

    agent_errors = []
    truncations = []
    scope_errors = []
    scope_skipped_fields = []

    all_discovered = {}  # (ip, source_id) -> observation
    inventory_matches = set()  # (ip, source_id) suppressed by exact IP and location
    inventory_observations = {}  # mapped exact hosts, separately identity-verified below

    # Phase 1: Discovery across all sources and agents
    for source in available_sources:
        agents = ([NetworkConnectionsAgent()] if networks_by_source is not None
                  else DISCOVERY_AGENTS)
        for agent in agents:
            try:
                kwargs = {"time_range": time_range, "existing_ips": set()}
                if networks_by_source is not None:
                    kwargs["allowed_networks"] = [
                        str(network) for network in networks_by_source[int(source.source_id)]
                    ]
                results = await agent.discover(source, **kwargs)
                context = {"source_id": source.source_id, "source_name": source.name,
                           "agent": agent.name}
                agent_errors.extend({**context, **error} for error in getattr(results, "errors", []))
                truncations.extend({**context, **item} for item in getattr(results, "truncations", []))
                scope_errors.extend({**context, **item}
                                    for item in getattr(results, "scope_errors", []))
                scope_skipped_fields.extend({**context, **item}
                                            for item in getattr(results, "scope_skipped_fields", []))
                for item in results:
                    ip = _normalize_host_ip(item["ip_address"])
                    if not ip:
                        continue
                    if networks_by_source is not None:
                        address = ipaddress.ip_address(ip)
                        if not any(address.version == network.version and address in network
                                   for network in networks_by_source[int(source.source_id)]):
                            continue
                    key = (ip, source.source_id)
                    location_status, network_location = resolve_location(ip, source.source_id)
                    if location_status == "mapped" and network_location in host_locations.get(ip, set()):
                        inventory_matches.add(key)
                        existing = inventory_observations.get(key)
                        if existing:
                            existing["times_seen"] += item.get("times_seen", 0)
                            if item.get("last_seen") and (
                                    not existing["last_seen"] or item["last_seen"] > existing["last_seen"]):
                                existing["last_seen"] = item["last_seen"]
                        else:
                            inventory_observations[key] = {
                                "ip_address": ip, "source_id": source.source_id,
                                "source_name": source.name, "network_location": network_location,
                                "times_seen": item.get("times_seen", 0),
                                # Discovery last_seen is display/review metadata only.
                                # Freshness uses the separate MAC-correlated event below.
                                "last_seen": item.get("last_seen"),
                            }
                        continue
                    if key in all_discovered:
                        existing = all_discovered[key]
                        existing["times_seen"] += item.get("times_seen", 0)
                        if item.get("first_seen") and (not existing["first_seen"] or item["first_seen"] < existing["first_seen"]):
                            existing["first_seen"] = item["first_seen"]
                        if item.get("last_seen") and (not existing["last_seen"] or item["last_seen"] > existing["last_seen"]):
                            existing["last_seen"] = item["last_seen"]
                    else:
                        all_discovered[key] = {
                            "ip_address": ip,
                            "times_seen": item.get("times_seen", 0),
                            "first_seen": item.get("first_seen"),
                            "last_seen": item.get("last_seen"),
                            "source_id": source.source_id,
                            "source_name": source.name,
                            "location_status": location_status,
                            "network_location": network_location,
                        }
            except Exception as e:
                logger.error(f"Discovery agent {agent.name} failed on source {source.name}: {e}")
                agent_errors.append({"source_id": source.source_id, "source_name": source.name,
                                     "agent": agent.name, "error": str(e)})

    matched_ips = {ip for ip, _ in inventory_matches}
    multi_location_ips = sorted(ip for ip in matched_ips if len(host_locations.get(ip, set())) > 1)
    location_counts = {"mapped": len(inventory_matches), "unverified": 0, "ambiguous": 0}
    for item in all_discovered.values():
        location_counts[item["location_status"]] += 1
    inventory_reconciliation = {
        "method": "exact_ip_and_mapped_location",
        "location_verified": True,
        "suppressed_observations": len(inventory_matches),
        "suppressed_ips": len(matched_ips),
        "multi_location_ips": len(multi_location_ips),
        "multi_location_examples": multi_location_ips[:20],
        "observation_location_counts": location_counts,
        "note": ("Only explicit host matches in a uniquely mapped location are suppressed. "
                 "Unverified and ambiguous observations are retained for review."),
    }

    level = resolve_scan_level_config(scan_level)
    inventory_observations_updated = 0
    enrichment_errors_local = []
    record_observation = getattr(db_instance, "record_ipam_passive_observation", None)
    if networks_by_source is None and inventory_observations and callable(record_observation):
        source_by_id = {source.source_id: source for source in available_sources}
        observation_budget = max(0, min(max_enrich, level["max_enrich"]))
        candidates = sorted(inventory_observations.values(),
                            key=lambda item: item["times_seen"], reverse=True)[:observation_budget]

        async def refresh_known_asset(item):
            source = source_by_id.get(item["source_id"])
            if source is None:
                return False
            try:
                profile = await ConnectionProfileEnricher().enrich(
                    item["ip_address"], source, time_range=time_range)
            except Exception as exc:
                enrichment_errors_local.append({
                    "ip": item["ip_address"], "source_id": item["source_id"],
                    "source_name": item["source_name"], "agent": "connection_profile",
                    "error": str(exc),
                })
                return False
            identity = profile.get("identity_observation") if isinstance(profile, dict) else None
            if (not isinstance(identity, dict) or identity.get("ip") != item["ip_address"]
                    or identity.get("provenance") != "elasticsearch_event"):
                return False
            persisted = record_observation({
                "ip": item["ip_address"], "data_source_id": item["source_id"],
                "data_source_name": item["source_name"],
                "network_location": item["network_location"],
                "mac_address": identity.get("mac_address"),
                "observed_at": identity.get("observed_at"),
            })
            if not isinstance(persisted, dict):
                raise RuntimeError("Passive asset observation returned an invalid result")
            return bool(persisted.get("updated"))

        recorded = await asyncio.gather(
            *(refresh_known_asset(item) for item in candidates), return_exceptions=True)
        for value in recorded:
            if isinstance(value, Exception):
                raise RuntimeError(f"Passive asset observation persistence failed: {value}") from value
            inventory_observations_updated += bool(value)

    if not all_discovered:
        return {"discovered": 0, "enriched": 0, "sources": len(available_sources),
                "source_errors": source_errors, "unavailable_sources": source_errors,
                "agent_errors": agent_errors, "truncations": truncations,
                "inventory_observations_updated": inventory_observations_updated,
                "enrichment_errors": enrichment_errors_local,
                "inventory_reconciliation": inventory_reconciliation,
                "message": "No new IPs found. Verify the source contains supported network or alert data for this time range.",
                **({"scope_errors": scope_errors,
                    "scope_skipped_fields": scope_skipped_fields}
                   if scheduled_scope is not None else {}),
                **({"scheduled_scope": scheduled_scope} if scheduled_scope is not None else {})}

    # Sort by times_seen descending, enrich top N
    sorted_ips = sorted(all_discovered.values(),
                        key=lambda x: x["times_seen"], reverse=True)
    to_enrich = ([] if networks_by_source is not None else
                 sorted_ips[: min(max_enrich, level['max_enrich'])])

    # Phase 2: Enrichment (parallel per IP, serial per enrichment agent)
    enriched_count = 0
    enrichment_errors = []

    async def enrich_one(item):
        nonlocal enriched_count
        ip = item["ip_address"]
        source = None
        for s in available_sources:
            if s.source_id == item["source_id"]:
                source = s
                break
        if not source:
            source = available_sources[0]

        enrichment = {}
        for enricher in ENRICHMENT_AGENTS:
            try:
                result = await enricher.enrich(ip, source, time_range=time_range)
                if result:
                    enrichment[enricher.name] = result
            except Exception as e:
                logger.warning(f"Enricher {enricher.name} failed for {ip}: {e}")
                enrichment_errors.append({"ip": ip, "source_id": source.source_id,
                                          "source_name": source.name, "agent": enricher.name,
                                          "error": str(e)})

        suggested_fields, provenance = _build_suggestions_with_provenance(
            ip, enrichment, source.source_id, source.name)
        if item["location_status"] == "mapped":
            suggested_fields["network_location"] = item["network_location"]
            provenance["network_location"] = _location_suggestion_provenance(
                item["network_location"], item["source_id"], item["source_name"])
        enrichment["suggestion_provenance"] = {"version": 1, "fields": provenance}

        guard.check()
        discovery_id = db_instance.upsert_ipam_discovery(
            ip_address=ip,
            data_source_id=item["source_id"],
            data_source_name=item["source_name"],
            first_seen=item.get("first_seen"),
            last_seen=item.get("last_seen"),
            times_seen=item.get("times_seen", 1),
            suggested_fields=suggested_fields,
            enrichment=enrichment,
            location_status=item["location_status"],
            network_location=item["network_location"],
            expected_location_mappings=expected_mappings,
        )
        if not discovery_id:
            raise RuntimeError(f"Failed to persist discovery for {ip} on source {item['source_id']}")
        candidate_type = suggested_fields.get("device_type")
        if candidate_type in {"Router", "Switch", "Firewall"}:
            network_device = enrichment.get("network_device", {}) or {}
            candidate_id = db_instance.upsert_ipam_device_candidate(
                host=ip,
                name=suggested_fields.get("system_name"),
                device_type=candidate_type,
                platform_hint=suggested_fields.get("os"),
                confidence=float(network_device.get("device_class_confidence") or 0.5),
                source="discovery",
                evidence={
                    "suggested_fields": suggested_fields,
                    "network_device": network_device,
                    "data_source": item.get("source_name"),
                },
            )
            if not candidate_id:
                raise RuntimeError(f"Failed to persist device candidate for {ip}")
        enriched_count += 1

    # Process in batches with scan-level controlled parallelism
    batch_size = level['batch_size']
    for i in range(0, len(to_enrich), batch_size):
        batch = to_enrich[i:i + batch_size]
        results = await asyncio.gather(*[enrich_one(item) for item in batch],
                                       return_exceptions=True)
        for idx, result in enumerate(results):
            if isinstance(result, Exception):
                ip = batch[idx]["ip_address"]
                logger.error(f"Discovery persistence failed for {ip}: {result}")
                raise RuntimeError(f"Discovery processing failed for {ip}: {result}") from result

    # Store remaining (non-enriched) discoveries without enrichment
    for item in sorted_ips[len(to_enrich):]:
        guard.check()
        provenance = {}
        if item["location_status"] == "mapped":
            provenance["network_location"] = _location_suggestion_provenance(
                item["network_location"], item["source_id"], item["source_name"])
        discovery_id = db_instance.upsert_ipam_discovery(
            ip_address=item["ip_address"],
            data_source_id=item["source_id"],
            data_source_name=item["source_name"],
            first_seen=item.get("first_seen"),
            last_seen=item.get("last_seen"),
            times_seen=item.get("times_seen", 1),
            suggested_fields=({"network_location": item["network_location"]}
                              if item["location_status"] == "mapped" else {}),
            enrichment={"suggestion_provenance": {"version": 1, "fields": provenance}},
            location_status=item["location_status"],
            network_location=item["network_location"],
            expected_location_mappings=expected_mappings,
        )
        if not discovery_id:
            raise RuntimeError(f"Failed to persist discovery for {item['ip_address']} on source {item['source_id']}")

    return {
        "discovered": len(all_discovered),
        "enriched": enriched_count,
        "sources": len(available_sources),
        "unavailable_sources": source_errors,
        "source_errors": source_errors,
        "agent_errors": agent_errors,
        "truncations": truncations,
        "inventory_reconciliation": inventory_reconciliation,
        "inventory_observations_updated": inventory_observations_updated,
        "enrichment_errors": enrichment_errors + enrichment_errors_local,
        "time_range": time_range,
        "timestamp": datetime.utcnow().isoformat(),
        **({"scope_errors": scope_errors,
            "scope_skipped_fields": scope_skipped_fields}
           if scheduled_scope is not None else {}),
        **({"scheduled_scope": scheduled_scope} if scheduled_scope is not None else {}),
    }


async def ingest_dhcp_leases(ds_manager, db_instance, time_range: str = "7d",
                             max_leases: int = 5000, fill_hostnames: bool = True,
                             actor: Dict[str, Any] = None) -> Dict[str, Any]:
    """Harvest source-specific DHCP evidence; never assume it is authoritative."""
    es_sources = ds_manager.get_es_sources()
    if not es_sources:
        return {"error": "No Elasticsearch data sources configured",
                "leases_found": 0, "matched_ipam_entries": 0, "macs_updated": 0,
                "hostnames_filled": 0, "review_required": 0, "review_counts": {},
                "observations": [], "source_errors": [], "truncations": [],
                "collection_complete": False}

    gte = DiscoveryAgent._parse_time_range(time_range)
    # Keep ingestion bounded even if a caller supplies an unexpectedly large value.
    try:
        lease_limit = max(0, min(int(max_leases), 5000))
    except (TypeError, ValueError):
        lease_limit = 5000
    if lease_limit == 0:
        return {
            "leases_found": 0, "matched_ipam_entries": 0, "macs_updated": 0,
            "hostnames_filled": 0, "sources": len(ds_manager.get_es_sources()),
            "source_errors": [], "truncations": [], "collection_complete": True,
            "review_required": 0, "review_counts": {}, "observations": [],
            "time_range": time_range,
        }

    # Keep contradictory values and identical IPs from different sources.
    # Only exact duplicate evidence from the same source is coalesced.
    leases: Dict[tuple, Dict[str, Any]] = {}
    source_errors = []
    truncations = []
    page_size = 500

    for source_index, source in enumerate(es_sources):
        if len(leases) >= lease_limit:
            truncations.append({"reason": "observation_limit", "limit": lease_limit,
                                "unqueried_sources": [s.name for s in es_sources[source_index:]]})
            break
        try:
            client = source._get_client()
            discover = getattr(source, "discover_schema_for_ipam", None) or source.discover_schema
            indices = await discover()
            candidates = [
                idx["name"] for idx in indices
                if idx.get("data_type") in ("dhcp", "network_metadata", "network_connections")
                and idx.get("docs_count", 0) > 0
            ]
            if not candidates:
                continue
            # Dedicated DHCP indices avoid missing sparse DHCP records behind
            # large connection indices returned first by size-ranked discovery.
            dedicated = [name for name in candidates if "dhcp" in name.lower()]
            if dedicated:
                selected = dedicated[:10]
            else:
                # Security Onion often stores all Zeek datasets in a combined
                # network-metadata stream. Prefer Zeek-named streams and avoid
                # unrelated network-connection indices where possible.
                combined = [name for name in candidates
                            if "zeek" in name.lower() or "securityonion" in name.lower()]
                selected = (combined or [name for name in candidates
                                         if name in {
                                             idx["name"] for idx in indices
                                             if idx.get("data_type") == "network_metadata"
                                             and idx.get("docs_count", 0) > 0
                                         }])[:10]
            if not selected:
                continue
            omitted = [name for name in candidates if name not in selected]
            if omitted:
                # We cannot prove that omitted indices contain no conflicting
                # DHCP evidence, even when a dedicated stream is preferred.
                truncations.append({"reason": "unqueried_indices",
                                    "source_id": getattr(source, "source_id", None),
                                    "source": source.name, "indices": omitted})
            index_pattern = ",".join(selected)
            offset = 0
            pages_read = 0
            while offset < lease_limit and len(leases) < lease_limit:
                size = min(page_size, lease_limit - len(leases))
                body = {
                    "size": size,
                    "from": offset,
                    "_source": [
                        "message", "client.address", "host.mac", "dhcp",
                        "zeek.dhcp.address.assigned", "zeek.dhcp.address.client",
                        "zeek.dhcp.address.requested", "zeek.dhcp.address.mac",
                        "zeek.dhcp.hostname", "zeek.dhcp.msg_types", "zeek.dhcp.msg_type",
                        "zeek.dhcp.message_type",
                        "zeek.dhcp.lease_state", "zeek.dhcp.state",
                        "@timestamp",
                    ],
                    "query": {"bool": {
                        "must": [{"term": {"event.dataset": "zeek.dhcp"}}],
                        "filter": [],
                    }},
                    "sort": [{"@timestamp": "desc"}, {"_id": "asc"}],
                }
                if gte:
                    body["query"]["bool"]["filter"].append(
                        {"range": {"@timestamp": {"gte": gte}}}
                    )

                resp = await client.post(
                    f"/{index_pattern}/_search?expand_wildcards=all&ignore_unavailable=true",
                    json=body,
                    timeout=httpx.Timeout(connect=5.0, read=45.0, write=5.0, pool=5.0),
                )
                resp.raise_for_status()
                payload = resp.json()
                if payload.get("timed_out") or payload.get("_shards", {}).get("failed", 0):
                    raise RuntimeError("Elasticsearch returned a timed-out or partial search")
                hits = payload.get("hits", {}).get("hits", [])
                if not hits:
                    break

                for hit in hits:
                    src = hit.get("_source", {}) or {}
                    raw_msg = src.get("message", "")
                    try:
                        msg = (raw_msg if isinstance(raw_msg, dict) else
                               json.loads(raw_msg) if isinstance(raw_msg, str) and raw_msg.startswith("{") else {})
                        if not isinstance(msg, dict):
                            msg = {}
                    except (json.JSONDecodeError, ValueError):
                        msg = {}

                    # Requested/client addresses are review evidence only, not
                    # proof that the server actually assigned that address.
                    ip, ip_field = next(((value, field) for field, value in (
                        ("message.assigned_addr", msg.get("assigned_addr")),
                        ("zeek.dhcp.address.assigned", _topology_event_value(src, "zeek.dhcp.address.assigned")),
                        ("dhcp.assigned_ip", _topology_event_value(src, "dhcp.assigned_ip")),
                        ("zeek.dhcp.address.client", _topology_event_value(src, "zeek.dhcp.address.client")),
                        ("client.address", _topology_event_value(src, "client.address")),
                        ("message.requested_addr", msg.get("requested_addr")),
                        ("zeek.dhcp.address.requested", _topology_event_value(src, "zeek.dhcp.address.requested")),
                        ("dhcp.requested_ip", _topology_event_value(src, "dhcp.requested_ip")),
                    ) if value), ("", None))
                    ip = ip.strip()[:200] if isinstance(ip, str) else str(ip)[:200]
                    if DiscoveryAgent._is_valid_ip(ip):
                        ip = str(ipaddress.ip_address(ip))

                    raw_mac, mac_field = next(((value, field) for field, value in (
                        ("message.mac", msg.get("mac")),
                        ("zeek.dhcp.address.mac", _topology_event_value(src, "zeek.dhcp.address.mac")),
                        ("dhcp.client.mac", _topology_event_value(src, "dhcp.client.mac")),
                        ("host.mac", _topology_event_value(src, "host.mac")),
                    ) if value), ("", None))
                    mac = _normalize_lease_mac(raw_mac)
                    invalid_mac = bool(raw_mac) and not mac
                    hostname = (
                        msg.get("host_name")
                        or _topology_event_value(src, "zeek.dhcp.hostname")
                        or _topology_event_value(src, "dhcp.hostname")
                        or ""
                    )
                    observed_at = _topology_event_value(src, "@timestamp") or ""
                    hostname = hostname.strip()[:200] or None if isinstance(hostname, str) else None
                    source_id = getattr(source, "source_id", None)
                    missing = object()
                    evidence_fields = (
                        "message.msg_types", "message.msg_type", "message.message_type",
                        "message.lease_state", "message.state", "zeek.dhcp.msg_types",
                        "zeek.dhcp.msg_type", "zeek.dhcp.message_type", "zeek.dhcp.lease_state",
                        "zeek.dhcp.state", "dhcp.message_type", "dhcp.lease_state", "dhcp.state",
                    )
                    message_evidence = {}
                    for field in evidence_fields:
                        value = (msg.get(field[8:], missing) if field.startswith("message.")
                                 else _topology_event_value(src, field, missing))
                        if value is not missing:
                            message_evidence[field] = value
                    if not (ip or raw_mac or hostname or message_evidence):
                        continue
                    key = (source_id, source.name, ip, mac, hostname, invalid_mac, ip_field, mac_field,
                           json.dumps(message_evidence, sort_keys=True))
                    existing = leases.get(key)
                    if existing:
                        previous_time = trustworthy_observation_time(existing.get("observed_at"))
                        current_time = trustworthy_observation_time(str(observed_at))
                        if previous_time is not None and (current_time is None or previous_time >= current_time):
                            continue
                        if previous_time is None and current_time is None:
                            continue
                    leases[key] = {
                        "ip": ip,
                        "mac": mac,
                        "hostname": hostname,
                        "data_source_id": source_id,
                        "source": source.name,
                        "observed_at": str(observed_at),
                        "invalid_mac": invalid_mac,
                        "raw_mac": str(raw_mac)[:100] if invalid_mac else None,
                        "ip_evidence_field": ip_field,
                        "mac_evidence_field": mac_field,
                        "dhcp_message_evidence": message_evidence,
                    }
                    if len(leases) >= lease_limit:
                        break

                offset += len(hits)
                pages_read += 1
                if len(hits) < size:
                    break
                if len(leases) >= lease_limit:
                    truncations.append({"reason": "observation_limit", "limit": lease_limit,
                                        "source_id": getattr(source, "source_id", None),
                                        "source": source.name})
                    break
                # Keep `from` pagination within Elasticsearch's usual shallow
                # paging window; our ingestion cap is 5,000 documents max.
                if pages_read * page_size >= lease_limit:
                    truncations.append({"reason": "source_page_limit", "limit": lease_limit,
                                        "source_id": getattr(source, "source_id", None),
                                        "source": source.name})
                    break
        except Exception as e:
            logger.warning(f"[dhcp-ingest] source '{source.name}' failed: {e}")
            source_errors.append({"source_id": getattr(source, "source_id", None),
                                  "source": source.name, "error": str(e)})

    applied = db_instance.apply_dhcp_lease_bindings(
        list(leases.values()), fill_hostnames=fill_hostnames, actor=actor,
        collection_complete=not (source_errors or truncations))
    logger.info(
        f"[dhcp-ingest] {len(leases)} lease binding(s) found; "
        f"{applied['matched']} matched IPAM entries, "
        f"{applied['macs_updated']} MAC(s) updated, {applied['hostnames_filled']} hostname(s) filled"
    )
    return {
        "leases_found": len(leases),
        "matched_ipam_entries": applied["matched"],
        "macs_updated": applied["macs_updated"],
        "hostnames_filled": applied["hostnames_filled"],
        "sources": len(es_sources),
        "source_errors": source_errors,
        "truncations": truncations,
        "collection_complete": not (source_errors or truncations),
        "review_required": applied["review_required"],
        "review_counts": applied["review_counts"],
        "observations": applied["observations"],
        "time_range": time_range,
    }


def _normalize_lease_mac(mac: str) -> str:
    return normalize_dhcp_mac(mac)


async def get_pair_communication(ds_manager, ip_a: str, ip_b: str,
                                 time_range: str = "7d", limit: int = 20) -> Dict[str, Any]:
    """Break down what two hosts actually exchange: services, ports, volume, timing.

    Answers the "what are they communicating?" question that edge thickness alone
    cannot, by aggregating the real flows between exactly this pair.
    """
    es_sources = ds_manager.get_es_sources()
    if not es_sources:
        return {"error": "No Elasticsearch data sources configured", "pair": [ip_a, ip_b]}

    gte = DiscoveryAgent._parse_time_range(time_range)
    result: Dict[str, Any] = {
        "pair": [ip_a, ip_b],
        "time_range": time_range,
        "total_connections": 0,
        "total_bytes": 0,
        "services": [],
        "ports": [],
        "protocols": [],
        "first_seen": None,
        "last_seen": None,
        "sources": [],
    }

    # Both directions matter: the pair is undirected from a topology standpoint.
    pair_filter = {
        "bool": {"should": [
            {"bool": {"must": [{"term": {"source.ip": ip_a}}, {"term": {"destination.ip": ip_b}}]}},
            {"bool": {"must": [{"term": {"source.ip": ip_b}}, {"term": {"destination.ip": ip_a}}]}},
            {"bool": {"must": [{"term": {"id.orig_h": ip_a}}, {"term": {"id.resp_h": ip_b}}]}},
            {"bool": {"must": [{"term": {"id.orig_h": ip_b}}, {"term": {"id.resp_h": ip_a}}]}},
        ], "minimum_should_match": 1}
    }

    service_totals: Dict[str, int] = {}
    port_totals: Dict[str, int] = {}
    protocol_totals: Dict[str, int] = {}

    for source in es_sources:
        try:
            client = source._get_client()
            indices = await source.discover_schema()
            candidates = [
                idx["name"] for idx in indices
                if idx["data_type"] in ("network_connections", "network_metadata", "web_traffic", "firewall")
                and idx.get("docs_count", 0) > 0
            ]
            if not candidates:
                continue
            index_pattern = ",".join(candidates[:10])

            body = {
                "size": 0,
                "query": {"bool": {"filter": [pair_filter]}},
                "aggs": {
                    "total_bytes": {"sum": {"field": "network.bytes"}},
                    "first_seen": {"min": {"field": "@timestamp"}},
                    "last_seen": {"max": {"field": "@timestamp"}},
                    "services": {"terms": {"field": "network.protocol", "size": limit}},
                    "ports": {"terms": {"field": "destination.port", "size": limit}},
                    "transports": {"terms": {"field": "network.transport", "size": 10}},
                },
            }
            if gte:
                body["query"]["bool"]["filter"].append({"range": {"@timestamp": {"gte": gte}}})

            resp = await client.post(
                f"/{index_pattern}/_search?expand_wildcards=all&ignore_unavailable=true",
                json=body,
                timeout=httpx.Timeout(connect=5.0, read=30.0, write=5.0, pool=5.0),
            )
            resp.raise_for_status()
            payload = resp.json()
            aggs = payload.get("aggregations", {})
            hits_total = payload.get("hits", {}).get("total", {})
            count = hits_total.get("value", 0) if isinstance(hits_total, dict) else (hits_total or 0)

            if not count:
                continue

            result["total_connections"] += count
            result["total_bytes"] += int(aggs.get("total_bytes", {}).get("value") or 0)
            result["sources"].append({"source": source.name, "connections": count})

            for key, target in (("services", service_totals), ("ports", port_totals),
                                ("transports", protocol_totals)):
                for bucket in aggs.get(key, {}).get("buckets", []):
                    name = str(bucket.get("key"))
                    target[name] = target.get(name, 0) + bucket.get("doc_count", 0)

            for field, agg_key in (("first_seen", "first_seen"), ("last_seen", "last_seen")):
                value = aggs.get(agg_key, {}).get("value_as_string")
                if not value:
                    continue
                current = result[field]
                if current is None:
                    result[field] = value
                elif field == "first_seen" and value < current:
                    result[field] = value
                elif field == "last_seen" and value > current:
                    result[field] = value
        except Exception as e:
            logger.warning(f"[pair-detail] source '{source.name}' failed: {e}")

    result["services"] = [{"name": k, "count": v} for k, v in
                          sorted(service_totals.items(), key=lambda x: x[1], reverse=True)[:limit]]
    result["ports"] = [{"port": k, "count": v} for k, v in
                       sorted(port_totals.items(), key=lambda x: x[1], reverse=True)[:limit]]
    result["protocols"] = [{"name": k, "count": v} for k, v in
                           sorted(protocol_totals.items(), key=lambda x: x[1], reverse=True)]
    logger.info(
        f"[pair-detail] {ip_a} <-> {ip_b}: {result['total_connections']} connections, "
        f"{len(result['services'])} service(s), {len(result['ports'])} port(s)"
    )
    return result


async def search_topology_events(ds_manager, source_ip: str, target_ip: str,
                                 time_range: str = "7d", port: Optional[int] = None,
                                 limit: int = 50) -> Dict[str, Any]:
    """Return bounded raw connection metadata for an observed IP pair.

    Only connection indices and recognized ECS/Zeek/Arkime endpoint fields
    are queried. The response preserves event provenance and reports sources
    whose schema/search is unavailable instead of implying full coverage.
    """
    try:
        ipaddress.ip_address(source_ip)
        ipaddress.ip_address(target_ip)
    except (ValueError, TypeError):
        return {"pair": [source_ip, target_ip], "events": [], "sources": [],
                "error": "Invalid IP address"}
    if port is not None and not 1 <= int(port) <= 65535:
        return {"pair": [source_ip, target_ip], "events": [], "sources": [],
                "error": "Port must be between 1 and 65535"}

    limit = min(max(int(limit), 1), 100)
    gte = DiscoveryAgent._parse_time_range(time_range)
    if not gte:
        return {"pair": [source_ip, target_ip], "events": [], "sources": [],
                "error": "Invalid time range"}

    events = []
    sources = []
    adapters = ds_manager.get_es_sources()
    if not adapters:
        return {"pair": [source_ip, target_ip], "time_range": time_range,
                "events": [], "sources": [], "supported": False,
                "message": "No Elasticsearch data sources configured"}

    field_sets = (
        ("source.ip", "destination.ip", "source.port", "destination.port", "network.transport", "network.bytes", "@timestamp"),
        ("id.orig_h", "id.resp_h", "id.orig_p", "id.resp_p", "proto", "orig_ip_bytes", "@timestamp"),
        ("srcIp", "dstIp", "srcPort", "dstPort", "protocol", "srcBytes", "firstPacket"),
    )
    for source in adapters:
        source_info = {"name": getattr(source, "name", "unknown"), "status": "unsupported",
                       "index_count": 0, "events_returned": 0}
        hits = []
        selected_fields = None
        try:
            indices = await source.discover_schema()
            candidates = [item["name"] for item in indices
                          if item.get("data_type") == "network_connections"
                          and item.get("docs_count", 0) > 0]
            if not candidates:
                sources.append(source_info)
                continue
            source_info["index_count"] = min(len(candidates), 10)
            index_pattern = ",".join(candidates[:10])
            client = source._get_client()
            field_map = await source.get_field_mappings(index_pattern)
            if not field_map:
                sources.append(source_info)
                continue
            for fields in field_sets:
                src_field, dst_field, src_port_field, dst_port_field, proto_field, bytes_field, ts_field = fields
                if not all(field in field_map for field in
                           (src_field, dst_field, src_port_field, dst_port_field, ts_field)):
                    continue
                filters = [{"bool": {"should": [
                    {"bool": {"filter": [{"term": {src_field: source_ip}},
                                             {"term": {dst_field: target_ip}}]}},
                    {"bool": {"filter": [{"term": {src_field: target_ip}},
                                             {"term": {dst_field: source_ip}}]}},
                ], "minimum_should_match": 1}}, {"range": {ts_field: {"gte": gte}}}]
                if port is not None:
                    filters.append({"bool": {"should": [
                        {"term": {src_port_field: int(port)}},
                        {"term": {dst_port_field: int(port)}},
                    ], "minimum_should_match": 1}})
                body = {"size": limit, "query": {"bool": {"filter": filters}},
                        "sort": [{ts_field: {"order": "desc", "unmapped_type": "date"}}],
                        "_source": list(fields)}
                selected_fields = fields
                try:
                    response = await client.post(
                        f"/{index_pattern}/_search?expand_wildcards=all&ignore_unavailable=true",
                        json=body,
                        timeout=httpx.Timeout(connect=5.0, read=20.0, write=5.0, pool=5.0))
                    if response.status_code >= 400:
                        source_info["status"] = "error"
                        source_info["error"] = f"Search returned HTTP {response.status_code}"
                        continue
                    payload = response.json()
                    hits = payload.get("hits", {}).get("hits", [])
                    if hits or response.status_code < 400:
                        source_info["status"] = "supported"
                        break
                except Exception:
                    source_info["status"] = "error"
                    source_info["error"] = "Search request failed"
                    continue
            if source_info["status"] == "error":
                sources.append(source_info)
                continue
            if source_info["status"] == "supported" and selected_fields is not None:
                for hit in hits:
                    document = hit.get("_source", {})
                    src_field, dst_field, src_port_field, dst_port_field, proto_field, bytes_field, ts_field = selected_fields
                    src = _topology_event_value(document, src_field)
                    dst = _topology_event_value(document, dst_field)
                    if isinstance(src, dict): src = src.get("ip")
                    if isinstance(dst, dict): dst = dst.get("ip")
                    events.append({
                        "timestamp": _topology_event_value(document, ts_field),
                        "source_ip": src,
                        "source_port": _topology_event_value(document, src_port_field),
                        "destination_ip": dst,
                        "destination_port": _topology_event_value(document, dst_port_field),
                        "protocol": _topology_event_value(document, proto_field),
                        "bytes": _topology_event_value(document, bytes_field),
                        "source": source_info["name"],
                        "index": hit.get("_index"),
                        "event_id": hit.get("_id"),
                    })
                source_info["events_returned"] = len(hits)
                source_info["truncated"] = len(hits) >= limit
            sources.append(source_info)
        except Exception as exc:
            source_info["status"] = "error"
            source_info["error"] = str(exc)[:200]
            sources.append(source_info)

    events.sort(key=lambda event: str(event.get("timestamp") or ""), reverse=True)
    return {"pair": [source_ip, target_ip], "time_range": time_range,
            "limit": limit, "port": port, "events": events[:limit],
            "sources": sources,
            "supported": any(item["status"] == "supported" for item in sources)}


async def search_topology_file_activity(ds_manager, ip_address: str,
                                        time_range: str = "7d",
                                        limit: int = 50) -> Dict[str, Any]:
    """Search file-event metadata for an IP; never returns file contents."""
    try:
        ipaddress.ip_address(ip_address)
    except (ValueError, TypeError):
        return {"ip": ip_address, "events": [], "sources": [],
                "error": "Invalid IP address"}
    limit = min(max(int(limit), 1), 100)
    gte = DiscoveryAgent._parse_time_range(time_range)
    if not gte:
        return {"ip": ip_address, "events": [], "sources": [],
                "error": "Invalid time range"}

    adapters = ds_manager.get_es_sources()
    if not adapters:
        return {"ip": ip_address, "time_range": time_range, "events": [],
                "sources": [], "supported": False,
                "message": "No Elasticsearch data sources configured"}
    variants = (
        ("source.ip", "destination.ip", "@timestamp"),
        ("id.orig_h", "id.resp_h", "@timestamp"),
        ("srcIp", "dstIp", "firstPacket"),
    )
    source_fields = ["@timestamp", "firstPacket", "source.ip", "destination.ip",
                     "id.orig_h", "id.resp_h", "srcIp", "dstIp", "file.name",
                     "filename", "name", "file.mime_type", "mime_type", "file.size",
                     "size", "md5", "sha1", "sha256", "protocol", "event.action"]
    events, sources = [], []
    for source in adapters:
        info = {"name": getattr(source, "name", "unknown"), "status": "unsupported",
                "index_count": 0, "events_returned": 0}
        hits = []
        selected_variant = None
        try:
            indices = await source.discover_schema()
            candidates = [item["name"] for item in indices
                          if item.get("data_type") == "file_activity"
                          and item.get("docs_count", 0) > 0]
            if not candidates:
                sources.append(info)
                continue
            info["index_count"] = min(len(candidates), 10)
            client = source._get_client()
            index_pattern = ",".join(candidates[:10])
            field_map = await source.get_field_mappings(index_pattern)
            if not field_map:
                sources.append(info)
                continue
            file_metadata_fields = {"file.name", "filename", "name", "file.mime_type",
                                    "mime_type", "file.size", "size", "md5", "sha1", "sha256"}
            if not file_metadata_fields.intersection(field_map):
                sources.append(info)
                continue
            for variant in variants:
                src_field, dst_field, ts_field = variant
                if not all(field in field_map for field in (src_field, dst_field, ts_field)):
                    continue
                body = {"size": limit, "query": {"bool": {"filter": [
                    {"bool": {"should": [
                        {"term": {src_field: ip_address}},
                        {"term": {dst_field: ip_address}},
                    ], "minimum_should_match": 1}},
                    {"range": {ts_field: {"gte": gte}}},
                ]}}, "sort": [{ts_field: {"order": "desc", "unmapped_type": "date"}}],
                    "_source": source_fields}
                try:
                    response = await client.post(
                        f"/{index_pattern}/_search?expand_wildcards=all&ignore_unavailable=true",
                        json=body,
                        timeout=httpx.Timeout(connect=5.0, read=20.0, write=5.0, pool=5.0))
                    if response.status_code >= 400:
                        info["status"] = "error"
                        info["error"] = f"Search returned HTTP {response.status_code}"
                        continue
                    hits = response.json().get("hits", {}).get("hits", [])
                    selected_variant = variant
                    info["status"] = "supported"
                    break
                except Exception:
                    info["status"] = "error"
                    info["error"] = "Search request failed"
                    continue
            if info["status"] == "error" and selected_variant is None:
                sources.append(info)
                continue
            if selected_variant:
                src_field, dst_field, ts_field = selected_variant
                for hit in hits:
                    doc = hit.get("_source", {})
                    src, dst = _topology_event_value(doc, src_field), _topology_event_value(doc, dst_field)
                    if isinstance(src, dict): src = src.get("ip")
                    if isinstance(dst, dict): dst = dst.get("ip")
                    events.append({
                        "timestamp": _topology_event_value(doc, ts_field) or _topology_event_value(doc, "@timestamp") or _topology_event_value(doc, "firstPacket"),
                        "source_ip": src, "destination_ip": dst,
                        "filename": _topology_event_value(doc, "file.name") or _topology_event_value(doc, "filename") or _topology_event_value(doc, "name"),
                        "mime_type": _topology_event_value(doc, "file.mime_type") or _topology_event_value(doc, "mime_type"),
                        "size": _topology_event_value(doc, "file.size") or _topology_event_value(doc, "size"),
                        "hashes": {key: _topology_event_value(doc, key) for key in ("md5", "sha1", "sha256") if _topology_event_value(doc, key)},
                        "protocol": _topology_event_value(doc, "protocol"), "action": _topology_event_value(doc, "event.action"),
                        "source": info["name"], "index": hit.get("_index"),
                        "event_id": hit.get("_id"),
                    })
                info["events_returned"] = len(hits)
                info["truncated"] = len(hits) >= limit
            sources.append(info)
        except Exception as exc:
            info["status"] = "error"
            info["error"] = str(exc)[:200]
            sources.append(info)
    events.sort(key=lambda event: str(event.get("timestamp") or ""), reverse=True)
    return {"ip": ip_address, "time_range": time_range, "limit": limit,
            "events": events[:limit], "sources": sources,
            "supported": any(item["status"] == "supported" for item in sources),
            "metadata_only": True}


async def re_enrich_ip(ds_manager, db_instance, discovery_id: int,
                        time_range: str = "7d") -> Dict[str, Any]:
    guard = DiscoveryMappingGuard(db_instance)
    try:
        result = await _re_enrich_ip(ds_manager, db_instance, discovery_id, guard, time_range)
        guard.check()
        return result
    finally:
        guard.close()


async def _re_enrich_ip(ds_manager, db_instance, discovery_id: int, guard,
                        time_range: str = "7d") -> Dict[str, Any]:
    """Re-run enrichment agents on a single existing discovery record."""
    expected_mappings = mapping_snapshot(db_instance.get_discovery_location_mappings())
    disc = db_instance.get_ipam_discovery_by_id(discovery_id)
    if not disc:
        return {"error": "Discovery not found"}

    ip = disc["ip_address"]
    es_sources = ds_manager.get_es_sources()
    if not es_sources:
        return {"error": "No Elasticsearch data sources configured"}

    source = None
    if disc.get("data_source_id"):
        for s in es_sources:
            if s.source_id == disc["data_source_id"]:
                source = s
                break
    if not source:
        source = es_sources[0]

    enrichment = {}
    for enricher in ENRICHMENT_AGENTS:
        try:
            result = await enricher.enrich(ip, source, time_range=time_range)
            if result:
                enrichment[enricher.name] = result
        except Exception as e:
            logger.warning(f"Re-enrich {enricher.name} failed for {ip}: {e}")

    enrichment_agent_names = list(enrichment)
    suggested_fields, provenance = _build_suggestions_with_provenance(
        ip, enrichment, source.source_id, source.name)
    if disc.get("location_status") == "mapped" and disc.get("network_location"):
        suggested_fields["network_location"] = disc["network_location"]
        provenance["network_location"] = _location_suggestion_provenance(
            disc["network_location"], disc.get("data_source_id"), disc.get("data_source_name"))
    enrichment["suggestion_provenance"] = {"version": 1, "fields": provenance}
    guard.check()
    discovery_saved = db_instance.upsert_ipam_discovery(
        ip_address=ip,
        data_source_id=disc.get("data_source_id"),
        data_source_name=disc.get("data_source_name", ""),
        first_seen=disc.get("first_seen"),
        last_seen=disc.get("last_seen"),
        times_seen=0,
        suggested_fields=suggested_fields,
        enrichment=enrichment,
        location_status=disc.get("location_status") or "unverified",
        network_location=disc.get("network_location"),
        expected_location_mappings=expected_mappings,
    )
    if not discovery_saved:
        raise RuntimeError(f"Failed to persist re-enrichment for discovery {discovery_id}")

    return {
        "message": f"Re-enriched {ip}",
        "discovery_id": discovery_id,
        "enrichment_agents": enrichment_agent_names,
    }


# ---------------------------------------------------------------------------
# Topology graph builder – queries ES for actual IP-to-IP connections
# ---------------------------------------------------------------------------

async def _build_ipam_only_topology(db_instance, max_nodes: int = 500,
                                    entries: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
    """Build a topology graph purely from IPAM entries when no ES sources are available.
    Return inventory nodes without inventing communication or adjacency links."""
    try:
        all_ipam = entries if entries is not None else db_instance.get_all_ipam_entries_basic(global_only=True)
    except Exception as e:
        logger.error(f"IPAM-only topology: failed to load entries: {e}")
        return {"nodes": [], "links": [], "error": "Failed to load IPAM entries"}

    if not all_ipam:
        return {"nodes": [], "links": [],
                "error": "No IPAM entries found. Add subnets and devices to IPAM first."}

    # Separate subnets (CIDR) and individual hosts
    subnets = []
    hosts = []
    subnet_map = {}  # CIDR str -> IPAM entry
    for entry in all_ipam:
        net = entry.get("network", "")
        if "/" in net:
            try:
                sn = ipaddress.ip_network(net, strict=False)
                subnets.append(sn)
                subnet_map[str(sn)] = entry
            except ValueError:
                pass
        elif net:
            try:
                ipaddress.ip_address(net)
                hosts.append(entry)
            except ValueError:
                pass

    # Sort subnets for longest-prefix match
    subnets.sort(key=lambda sn: (sn.network_address.packed, -sn.prefixlen))

    def find_best_subnet(ip_str):
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError:
            return None
        best, best_prefix = None, -1
        for sn in subnets:
            if ip_obj in sn and sn.prefixlen > best_prefix:
                best, best_prefix = sn, sn.prefixlen
                if best_prefix >= 32:
                    break
        return best

    # Map IPAM device_type to topology role
    def map_role(device_type):
        if not device_type:
            return "unknown", 0.5
        dt = device_type.lower()
        if "router" in dt: return "router", 0.9
        if "firewall" in dt: return "firewall", 0.9
        if "switch" in dt: return "switch", 0.85
        if "server" in dt: return "server", 0.85
        if "client" in dt or "workstation" in dt: return "client", 0.8
        if "printer" in dt: return "printer", 0.8
        if "mobile" in dt: return "client", 0.7
        if "access" in dt and "point" in dt: return "access_point", 0.85
        return "unknown", 0.5

    # Build nodes
    nodes = []
    ip_to_subnet = {}  # ip -> CIDR string
    subnet_nodes = {}  # CIDR str -> list of node IPs

    node_count_before_limit = len(hosts)
    for entry in hosts[:max_nodes]:
        ip = entry["network"]
        role, confidence = map_role(entry.get("device_type"))
        matched_sn = find_best_subnet(ip)
        subnet_cidr = str(matched_sn) if matched_sn else ""
        ip_to_subnet[ip] = subnet_cidr
        if subnet_cidr:
            subnet_nodes.setdefault(subnet_cidr, []).append(ip)

        sn_entry = subnet_map.get(subnet_cidr, {}) if subnet_cidr else {}
        node = {
            "id": ip,
            "label": entry.get("system_name") or ip,
            "ip": ip,
            "role": role,
            "roleConfidence": confidence,
            "deviceType": entry.get("device_type", ""),
            "os": entry.get("os", ""),
            "vendor": entry.get("description", ""),
            "subnet": subnet_cidr,
            "location": entry.get("network_location", "") or sn_entry.get("network_location", ""),
            "vlan": entry.get("vlan") or sn_entry.get("vlan"),
            "connections": 0,
            "bytes": 0,
            "uniqueDests": 0,
            "listenPorts": [],
            "hasElastic": entry.get("has_elastic", False),
            "hasHx": entry.get("has_hx", False),
            "hasSysmon": entry.get("has_sysmon", False),
            "hasVulnScan": entry.get("has_vuln_scan", False),
            "hasKtc": entry.get("has_ktc", False),
            "criticality": entry.get("criticality", "medium"),
            "securityZone": entry.get("security_zone", "internal"),
            "description": entry.get("description", ""),
            "macAddress": entry.get("mac_address", ""),
            "alertCount": 0,
            "inIPAM": True,
            "ipamEntryId": entry.get("id"),
            "_inventoryVersion": entry.get("topology_inventory_version"),
            "evidenceSources": ["manual_ipam"],
            "evidenceConfidence": 1.0,
            "observedAt": None,
            "hasDiscovery": False,
            "networkStatus": "known",
            "externalConnections": 0,
            "externalBytes": 0,
        }
        nodes.append(node)

    known_count = len(nodes)
    return {
        "nodes": nodes,
        "links": [],
        "time_range": "ipam-only",
        "timestamp": datetime.utcnow().isoformat(),
        "nodeCount": len(nodes),
        "nodeCountBeforeLimit": node_count_before_limit,
        "linkCount": 0,
        "linkCountBeforeLimit": 0,
        "knownCount": known_count,
        "discoveredCount": 0,
        "externalFiltered": 0,
        "ipamSubnets": len(subnets),
        "sources_queried": [],
        "totalHits": 0,
        "ipamOnly": True,
        "maxNodes": max_nodes,
        "truncated": node_count_before_limit > max_nodes,
        "diagnostics": {
            "completeness": "truncated" if node_count_before_limit > max_nodes else "complete",
            "nodeCountBeforeLimit": node_count_before_limit,
            "linkCountBeforeLimit": 0,
        },
        "warning": "Traffic data is unavailable; only IPAM inventory is shown. No device-to-device links were inferred.",
    }


async def _query_single_source(source, conn_indices, gte, max_nodes, timeout_seconds, lte=None,
                              target_ips=None):
    """Query a single ES data source for connection aggregation data.
    Returns (source_buckets, total_hits, source_name, error_or_None).
    `gte` and optional `lte` may be ES date-math strings (e.g. "now-7d") or
    ISO-8601 timestamps for a custom range."""
    client = source._get_client()
    index_pattern = ",".join(conn_indices)
    # Scope expensive terms aggregations to known inventory endpoints. Running
    # an unconstrained aggregation over every flow document can exceed proxy
    # timeouts even when the index itself is healthy.
    target_ips = list(dict.fromkeys(target_ips or []))
    if not target_ips:
        return ([], 0, getattr(source, 'name', 'unknown'), None)

    time_filter = {}
    if gte:
        time_range = {"gte": gte}
        if lte:
            time_range["lte"] = lte
        time_filter = {"range": {"@timestamp": time_range}}
    src_name = getattr(source, 'name', 'unknown')
    semaphore = asyncio.Semaphore(5)
    # One request per IP made a 500-device inventory issue 500 large ES
    # aggregations, commonly exceeding the frontend's 150-second timeout.
    # Query a bounded set of endpoints per request and aggregate both traffic
    # directions by endpoint in Elasticsearch instead.
    batch_size = 50

    async def split_batch(batch):
        midpoint = len(batch) // 2
        logger.warning(
            "Topology [%s]: retrying %d endpoints as smaller batches after Elasticsearch gateway timeout",
            src_name, len(batch))
        results = await asyncio.gather(
            query_batch(batch[:midpoint]), query_batch(batch[midpoint:]),
            return_exceptions=True)
        successful = [result for result in results
                      if not isinstance(result, Exception)]
        if not successful:
            raise RuntimeError("Smaller endpoint batches also failed")
        merged_buckets = []
        merged_hits = 0
        merged_relation = "eq"
        nested_failures = len(results) - len(successful)
        for endpoint_buckets, hits, relation, failures in successful:
            merged_buckets.extend(endpoint_buckets)
            merged_hits = max(merged_hits, hits)
            nested_failures += failures
            if relation == "gte":
                merged_relation = "gte"
        return merged_buckets, merged_hits, merged_relation, nested_failures

    async def query_batch(batch):
        filters = [
            {"bool": {"should": [
                {"terms": {"source.ip": batch}},
                {"terms": {"destination.ip": batch}},
            ], "minimum_should_match": 1}},
            {"exists": {"field": "source.ip"}},
            {"exists": {"field": "destination.ip"}},
        ]
        if time_filter:
            filters.append(time_filter)

        def grouped_endpoint_aggregation(ip_field, peer_field):
            return {
                "terms": {"field": ip_field, "size": len(batch)},
                "aggs": {
                    "destinations": {"terms": {"field": peer_field, "size": 50},
                        "aggs": {
                            "bytes_out": {"sum": {"field": "network.bytes"}},
                            "protocols": {"terms": {"field": "network.transport", "size": 5}},
                            "ports": {"terms": {"field": "destination.port", "size": 10}},
                        }},
                    "total_bytes": {"sum": {"field": "network.bytes"}},
                    "unique_dests": {"cardinality": {"field": peer_field}},
                    "dest_ports": {"terms": {"field": "destination.port", "size": 15}},
                },
            }

        body = {
            "size": 0,
            "query": {"bool": {"filter": filters}},
            "aggs": {
                "outbound": grouped_endpoint_aggregation("source.ip", "destination.ip"),
                "inbound": grouped_endpoint_aggregation("destination.ip", "source.ip"),
            },
        }
        try:
            async with semaphore:
                resp = await client.post(
                    f"/{index_pattern}/_search?expand_wildcards=all&ignore_unavailable=true",
                    json=body,
                    timeout=httpx.Timeout(connect=10.0, read=float(timeout_seconds),
                                          write=10.0, pool=10.0),
                )
        except httpx.TimeoutException:
            if len(batch) <= 1:
                raise
            return await split_batch(batch)
        if getattr(resp, "status_code", 200) in (502, 503, 504) and len(batch) > 1:
            return await split_batch(batch)
        resp.raise_for_status()
        data = resp.json()
        aggs = data.get("aggregations", {})
        endpoint_buckets = []
        for endpoint in aggs.get("outbound", {}).get("buckets", []):
            peers = endpoint.get("destinations", {}).get("buckets", [])
            if endpoint.get("doc_count", 0):
                endpoint_buckets.append({
                    "key": endpoint.get("key"),
                    "doc_count": endpoint.get("doc_count", 0),
                    "total_bytes": endpoint.get("total_bytes", {"value": 0}),
                    "unique_dests": endpoint.get("unique_dests", {"value": 0}),
                    "dest_ports": endpoint.get("dest_ports", {"buckets": []}),
                    "destinations": {"buckets": peers},
                })
        for endpoint in aggs.get("inbound", {}).get("buckets", []):
            target_ip = endpoint.get("key")
            for peer in endpoint.get("destinations", {}).get("buckets", []):
                endpoint_buckets.append({
                    "key": peer.get("key"),
                    "doc_count": peer.get("doc_count", 0),
                    "total_bytes": {"value": peer.get("bytes_out", {}).get("value", 0)},
                    "unique_dests": {"value": 1},
                    "dest_ports": {"buckets": peer.get("ports", {}).get("buckets", [])},
                    "destinations": {"buckets": [{**peer, "key": target_ip}]},
                })
        hits_info = data.get("hits", {}).get("total", {})
        relation = hits_info.get("relation", "eq") if isinstance(hits_info, dict) else "eq"
        hits = hits_info.get("value", 0) if isinstance(hits_info, dict) else hits_info
        return endpoint_buckets, int(hits or 0), relation, 0

    batches = [target_ips[offset:offset + batch_size]
               for offset in range(0, len(target_ips), batch_size)]
    try:
        results = await asyncio.gather(
            *(query_batch(batch) for batch in batches), return_exceptions=True)
        buckets = []
        total_hits = 0
        hits_relation = "eq"
        failed_batches = 0
        partial_failures = 0
        for result in results:
            if isinstance(result, Exception):
                failed_batches += 1
                continue
            endpoint_buckets, hits, relation, batch_failures = result
            buckets.extend(endpoint_buckets)
            partial_failures += batch_failures
            # Batch queries overlap only if the same document contains endpoints
            # from different batches; keep the count as a conservative maximum.
            total_hits = max(total_hits, hits)
            if relation == "gte":
                hits_relation = "gte"
        failures = failed_batches + partial_failures
        if failures:
            logger.warning("Topology query for '%s': %d of %d endpoint batches failed",
                           src_name, failures, len(batches))
        if not buckets and failed_batches == len(batches):
            raise RuntimeError("All endpoint-scoped telemetry batches failed")
        return (buckets, total_hits, hits_relation, src_name, None, failures)
    except Exception as e:
        logger.error(f"Topology ES query failed for source '{src_name}': {e}")
        return ([], 0, "eq", src_name, str(e), len(target_ips))


async def _query_ips_edges(source, conn_indices, gte, target_ips, timeout_seconds):
    """Supplemental topology query: for a specific list of IPs (typically IPAM
    entries that didn't survive the main top-N truncation), find their
    connection peers. Returns a list of edge tuples:
    (src_ip, dst_ip, conn_count, total_bytes, port_list, proto_list).
    """
    if not target_ips or not conn_indices:
        return []
    src_name = getattr(source, 'name', 'unknown')
    client = source._get_client()
    index_pattern = ",".join(conn_indices)
    edges_out = []

    # Two field-pair flavors: ECS (source.ip/destination.ip) and Zeek (id.orig_h/id.resp_h)
    # For each, query: target IP as source → list its destinations, target IP as dest → list its sources
    for ip_field, peer_field, byte_out_field, byte_in_field, port_field, proto_field in (
        ("source.ip", "destination.ip", "client.bytes", "server.bytes",
         "destination.port", "network.transport"),
        ("destination.ip", "source.ip", "server.bytes", "client.bytes",
         "destination.port", "network.transport"),
        ("id.orig_h", "id.resp_h", "orig_ip_bytes", "resp_ip_bytes",
         "id.resp_p", "proto"),
        ("id.resp_h", "id.orig_h", "resp_ip_bytes", "orig_ip_bytes",
         "id.resp_p", "proto"),
    ):
        body = {
            "size": 0,
            "query": {"bool": {"filter": [
                {"terms": {ip_field: target_ips}},
            ]}},
            "aggs": {
                "by_target": {
                    "terms": {"field": ip_field, "size": len(target_ips)},
                    "aggs": {
                        "peers": {
                            "terms": {"field": peer_field, "size": 100},
                            "aggs": {
                                "bytes_out": {"sum": {"field": byte_out_field}},
                                "bytes_in": {"sum": {"field": byte_in_field}},
                                "ports": {"terms": {"field": port_field, "size": 5}},
                                "protos": {"terms": {"field": proto_field, "size": 3}},
                            },
                        },
                    },
                },
            },
        }
        if gte:
            body["query"]["bool"]["filter"].append({"range": {"@timestamp": {"gte": gte}}})
        try:
            resp = await client.post(
                f"/{index_pattern}/_search?expand_wildcards=all&ignore_unavailable=true",
                json=body,
                timeout=httpx.Timeout(connect=10.0, read=float(timeout_seconds),
                                      write=10.0, pool=10.0),
            )
            if resp.status_code >= 400:
                logger.warning(f"[topo-supp:{src_name}] {ip_field} HTTP {resp.status_code}: {resp.text[:300]}")
                continue
            data = resp.json()
            hits_total = data.get("hits", {}).get("total", {})
            if isinstance(hits_total, dict):
                hits_total = hits_total.get("value", 0)
            tgt_buckets = data.get("aggregations", {}).get("by_target", {}).get("buckets", [])
            logger.info(f"[topo-supp:{src_name}] {ip_field}: {hits_total} hits, {len(tgt_buckets)} target buckets")
            for tb in tgt_buckets:
                tip = tb.get("key", "")
                if not tip:
                    continue
                for pb in tb.get("peers", {}).get("buckets", []):
                    pip = pb.get("key", "")
                    if not pip or pip == tip:
                        continue
                    conns = pb.get("doc_count", 0)
                    bytes_total = (int(pb.get("bytes_out", {}).get("value", 0)) +
                                   int(pb.get("bytes_in", {}).get("value", 0)))
                    ports = [p["key"] for p in pb.get("ports", {}).get("buckets", [])]
                    protos = [p["key"] for p in pb.get("protos", {}).get("buckets", [])]
                    # Direction: if ip_field is source-ish, edge goes target → peer
                    if ip_field in ("source.ip", "id.orig_h"):
                        edges_out.append((tip, pip, conns, bytes_total, ports, protos))
                    else:
                        edges_out.append((pip, tip, conns, bytes_total, ports, protos))
        except Exception as e:
            logger.warning(f"[topo-supp:{src_name}] {ip_field} query failed: {e}")
            continue
    logger.info(f"[topo-supp:{src_name}] resolved {len(edges_out)} edge candidates for "
                 f"{len(target_ips)} target IPs")
    return edges_out


async def expand_topology_neighbors(ds_manager, db_instance, seed_ip: str,
                                    time_range: str = "7d", start: Optional[str] = None,
                                    end: Optional[str] = None, max_neighbors: int = 50,
                                    timeout_seconds: int = 30) -> Dict[str, Any]:
    """Fetch a bounded, one-hop expansion around one exact IP using observed flows."""
    try:
        seed_ip = str(ipaddress.ip_address(seed_ip))
    except (ValueError, TypeError):
        raise ValueError("Invalid seed IP address")

    max_neighbors = min(max(int(max_neighbors), 1), 50)
    timeout_seconds = min(max(int(timeout_seconds), 5), 60)
    gte, lte = (start, end) if start and end else (DiscoveryAgent._parse_time_range(time_range), None)
    sources = ds_manager.get_es_sources() or []
    if not sources:
        return {"seed": seed_ip, "nodes": [], "links": [], "complete": False,
                "truncated": False, "sources": [],
                "warning": "No Elasticsearch data sources are configured; neighbor expansion is unavailable."}

    # Limit ES fan-out. ECS and Zeek are queried separately because their field
    # mappings differ; failures are retained as partial-source diagnostics.
    semaphore = asyncio.Semaphore(4)

    def capability(fields, name, types, require_search=False, require_agg=False):
        info = fields.get(name, {})
        return (info.get("type") in types
                and (not require_search or info.get("searchable"))
                and (not require_agg or info.get("aggregatable")))

    async def query_flavor(source, indices, flavor, features):
        if flavor == "ecs":
            target_field, peer_field = "source.ip", "destination.ip"
            outbound_bytes, inbound_bytes = "client.bytes", "server.bytes"
            port_field, proto_field = "destination.port", "network.transport"
        else:
            target_field, peer_field = "id.orig_h", "id.resp_h"
            outbound_bytes, inbound_bytes = "orig_ip_bytes", "resp_ip_bytes"
            port_field, proto_field = "id.resp_p", "proto"
        def peer_agg(ip_field, bytes_field):
            aggs = {}
            if features["timestamp"]:
                aggs["first_seen"] = {"min": {"field": "@timestamp"}}
                aggs["last_seen"] = {"max": {"field": "@timestamp"}}
            if features["bytes"]:
                aggs["reported_bytes"] = {"sum": {"field": bytes_field}}
            if features["ports"]:
                aggs["ports"] = {"terms": {"field": port_field, "size": 10}}
            if features["protocols"]:
                aggs["protocols"] = {"terms": {"field": proto_field, "size": 5}}
            return {"peers": {"terms": {"field": ip_field, "size": max_neighbors + 1},
                               **({"aggs": aggs} if aggs else {})}}

        async def run_direction(filter_field, aggregate_field, bytes_field):
            filters = [{"term": {filter_field: seed_ip}}]
            if gte and features["timestamp"]:
                time_filter = {"gte": gte}
                if lte:
                    time_filter["lte"] = lte
                filters.append({"range": {"@timestamp": time_filter}})
            body = {"size": 0, "query": {"bool": {"filter": filters}},
                    "aggs": peer_agg(aggregate_field, bytes_field)}
            async with semaphore:
                response = await source._get_client().post(
                    f"/{','.join(indices)}/_search?expand_wildcards=all&ignore_unavailable=true&allow_partial_search_results=false",
                    json=body,
                    timeout=httpx.Timeout(connect=5.0, read=float(timeout_seconds), write=5.0, pool=5.0),
                )
            response.raise_for_status()
            payload = response.json()
            if payload.get("timed_out") or payload.get("_shards", {}).get("failed", 0):
                raise RuntimeError("Elasticsearch returned a partial topology expansion")
            return payload.get("aggregations", {}).get("peers", {})

        directions = await asyncio.gather(
            run_direction(target_field, peer_field, outbound_bytes),
            run_direction(peer_field, target_field, inbound_bytes),
            return_exceptions=True,
        )
        edges = []
        truncated = False
        # Outbound target→peer; inbound peer→target. The graph remains an
        # observed-traffic projection and does not imply physical adjacency.
        for agg, outbound in zip(directions, (True, False)):
            if isinstance(agg, Exception):
                raise agg
            buckets = agg.get("buckets", [])
            truncated = truncated or bool(agg.get("sum_other_doc_count", 0))
            for bucket in buckets[:max_neighbors]:
                peer_ip = bucket.get("key")
                try:
                    peer_ip = str(ipaddress.ip_address(peer_ip))
                except (ValueError, TypeError):
                    continue
                if peer_ip == seed_ip or not ipaddress.ip_address(peer_ip).is_private:
                    continue
                edges.append({
                    "source": seed_ip if outbound else peer_ip,
                    "target": peer_ip if outbound else seed_ip,
                    "connections": int(bucket.get("doc_count", 0) or 0),
                    "bytes": int(bucket.get("reported_bytes", {}).get("value", 0) or 0),
                    "ports": [item.get("key") for item in bucket.get("ports", {}).get("buckets", [])],
                    "protocols": [item.get("key") for item in bucket.get("protocols", {}).get("buckets", [])],
                    "first_seen": bucket.get("first_seen", {}).get("value_as_string"),
                    "last_seen": bucket.get("last_seen", {}).get("value_as_string"),
                    "bytes_basis": "reported protocol byte counters; maximum across reciprocal observations and sources",
                })
        return edges, truncated

    async def query_source(source):
        name = getattr(source, "name", "unknown")
        try:
            discovered = await source.discover_schema()
            indices = [item["name"] for item in discovered
                       if item.get("data_type") in ("network_connections", "network_metadata")
                       and item.get("schema_type", "index") == "index"
                       and item.get("docs_count", 0) > 0]
            if not indices:
                return {"name": name, "status": "unsupported", "edges": [], "truncated": False,
                        "error": "No discovered connection indices"}
            index_coverage_truncated = len(indices) > 10
            indices = indices[:10]
            errors = []
            queries = []
            get_field_mappings = getattr(source, "get_field_mappings", None)
            if not get_field_mappings:
                return {"name": name, "status": "unsupported", "edges": [],
                        "truncated": index_coverage_truncated,
                        "error": "Source does not support Elasticsearch field capability checks"}

            for index in indices:
                fields = await get_field_mappings(index)
                if not fields:
                    errors.append(f"{index}: field capabilities unavailable")
                    continue
                timestamp_ok = capability(fields, "@timestamp", {"date", "date_nanos"},
                                          require_search=True, require_agg=True)
                if gte and not timestamp_ok:
                    errors.append(f"{index}: @timestamp is unavailable for the requested time filter")
                    continue
                supported_flavors = 0
                for flavor in ("ecs", "zeek"):
                    if flavor == "ecs":
                        target_field, peer_field = "source.ip", "destination.ip"
                        bytes_field, port_field, proto_field = "client.bytes", "destination.port", "network.transport"
                    else:
                        target_field, peer_field = "id.orig_h", "id.resp_h"
                        bytes_field, port_field, proto_field = "orig_ip_bytes", "id.resp_p", "proto"
                    ip_types = {"ip", "keyword", "constant_keyword", "wildcard"}
                    if not (capability(fields, target_field, ip_types, require_search=True)
                            and capability(fields, peer_field, ip_types,
                                           require_search=True, require_agg=True)):
                        continue
                    supported_flavors += 1
                    numeric_types = {"byte", "short", "integer", "long", "unsigned_long",
                                     "half_float", "float", "double", "scaled_float"}
                    inbound_bytes = "server.bytes" if flavor == "ecs" else "resp_ip_bytes"
                    features = {
                        "timestamp": timestamp_ok,
                        "bytes": (capability(fields, bytes_field, numeric_types, require_agg=True)
                                  and capability(fields, inbound_bytes, numeric_types, require_agg=True)),
                        "ports": capability(fields, port_field, ip_types | numeric_types,
                                             require_agg=True),
                        "protocols": capability(fields, proto_field,
                                                 {"keyword", "constant_keyword", "wildcard"},
                                                 require_agg=True),
                    }
                    queries.append((index, flavor, features))
                if not supported_flavors:
                    errors.append(f"{index}: no compatible ECS or Zeek connection IP fields")

            if not queries and not errors:
                errors.append("No discovered connection index has compatible ECS or Zeek IP fields")
            results = await asyncio.gather(
                *(query_flavor(source, [index], flavor, features)
                  for index, flavor, features in queries),
                return_exceptions=True,
            )
            edges = []
            truncated = index_coverage_truncated
            for result in results:
                if isinstance(result, Exception):
                    errors.append(str(result))
                    continue
                result_edges, result_truncated = result
                edges.extend(result_edges)
                truncated = truncated or result_truncated
            return {"name": name, "status": "partial" if errors else "supported",
                    "edges": edges, "truncated": truncated,
                    "error": "; ".join(errors) if errors else None}
        except Exception as exc:
            logger.warning("Topology expansion source %s failed: %s", name, exc)
            return {"name": name, "status": "error", "edges": [], "truncated": False,
                    "error": str(exc)}

    source_results = await asyncio.gather(*(query_source(source) for source in sources))
    ipam_by_ip = {}
    ipam_subnets = []
    try:
        for entry in db_instance.get_all_ipam_entries_basic(global_only=True) or []:
            network = entry.get("network", "")
            if "/" in str(network):
                try:
                    ipam_subnets.append(ipaddress.ip_network(network, strict=False))
                except ValueError:
                    continue
            else:
                try:
                    ipam_by_ip[str(ipaddress.ip_address(network))] = entry
                except (ValueError, TypeError):
                    continue
    except Exception as exc:
        logger.warning("Topology expansion could not enrich neighbors from IPAM: %s", exc)

    peer_ips = set()
    edge_map = {}
    for source_result in source_results:
        for edge in source_result["edges"]:
            peer = edge["target"] if edge["source"] == seed_ip else edge["source"]
            peer_ips.add(peer)
            if ipaddress.ip_address(edge["source"]) < ipaddress.ip_address(edge["target"]):
                canonical_source, canonical_target = edge["source"], edge["target"]
            else:
                canonical_source, canonical_target = edge["target"], edge["source"]
            key = (canonical_source, canonical_target)
            current = edge_map.setdefault(key, {**edge, "source": canonical_source,
                                                 "target": canonical_target,
                                                 "evidence_type": "observed",
                                                 "confidence": 0.8, "evidence_sources": []})
            current["connections"] = max(current["connections"], edge["connections"])
            current["bytes"] = max(current["bytes"], edge["bytes"])
            current["ports"] = sorted(set(current["ports"]) | set(edge["ports"]))
            current["protocols"] = sorted(set(current["protocols"]) | set(edge["protocols"]))
            seen_values = [value for value in (current.get("first_seen"), edge.get("first_seen")) if value]
            if seen_values:
                current["first_seen"] = min(seen_values)
            seen_values = [value for value in (current.get("last_seen"), edge.get("last_seen")) if value]
            if seen_values:
                current["last_seen"] = max(seen_values)
            event_time = trustworthy_observation_time(edge.get("last_seen"))
            previous = current.get("linkObservation")
            previous_time = trustworthy_observation_time(previous.get("lastObservedAt")) if previous else None
            if event_time and (previous_time is None or event_time > previous_time):
                current["linkObservation"] = {
                    "lastObservedAt": event_time.isoformat(),
                    "provenance": "elasticsearch_event",
                }
            if source_result["name"] not in current["evidence_sources"]:
                current["evidence_sources"].append(source_result["name"])
    truncated = any(item["truncated"] for item in source_results) or len(peer_ips) > max_neighbors
    peer_scores = {}
    for edge in edge_map.values():
        peer = edge["target"] if edge["source"] == seed_ip else edge["source"]
        peer_scores[peer] = max(peer_scores.get(peer, 0), edge.get("connections", 0))
    peer_list = sorted(peer_ips, key=lambda ip: (-peer_scores.get(ip, 0), ip))[:max_neighbors]
    nodes = []
    seed_identity = {}
    identity_sources = []
    enrichment_status = []
    # Reuse saved analyst-reviewed/discovery enrichment first. Live DNS/DHCP
    # requests are deliberately limited to the selected seed, never every peer.
    discovery = None
    try:
        lookup = getattr(db_instance, "get_ipam_discovery_by_ip", None)
        discovery = lookup(seed_ip) if lookup else None
        if discovery:
            saved = discovery.get("enrichment") or {}
            if isinstance(saved, str):
                try:
                    saved = json.loads(saved)
                except (TypeError, json.JSONDecodeError):
                    saved = {}
            dhcp = saved.get("dhcp") or {}
            dns = saved.get("dns") or {}
            if isinstance(dhcp, dict) and dhcp:
                seed_identity["dhcp"] = dhcp
                identity_sources.append("saved DHCP enrichment")
            if isinstance(dns, dict) and dns:
                seed_identity["dns"] = dns
                identity_sources.append("saved DNS enrichment")
    except Exception as exc:
        logger.warning("Topology expansion could not load saved identity for %s: %s", seed_ip, exc)

    saved_dhcp = seed_identity.get("dhcp", {})
    saved_dns = seed_identity.get("dns", {})
    need_live_dhcp = not (saved_dhcp.get("hostname") and saved_dhcp.get("mac_address"))
    need_live_dns = not saved_dns.get("hostnames")
    if (start and end) or not time_range or not (need_live_dhcp or need_live_dns):
        if start and end and (need_live_dhcp or need_live_dns):
            enrichment_status.append({"name": "live DNS/DHCP", "status": "skipped",
                                      "detail": "Live enrichers support relative ranges; custom-window results use saved enrichment only."})
        elif not time_range and (need_live_dhcp or need_live_dns):
            enrichment_status.append({"name": "live DNS/DHCP", "status": "skipped",
                                      "detail": "Live identity enrichment is skipped when the expansion has no time limit."})
    else:
        enrichers = []
        if need_live_dhcp:
            enrichers.append(("dhcp", DHCPEnricher()))
        if need_live_dns:
            enrichers.append(("dns", DNSEnricher()))
        live_sources = sources[:2]
        enrichment_semaphore = asyncio.Semaphore(2)

        async def enrich_seed(source, name, enricher):
            async with enrichment_semaphore:
                try:
                    result = await asyncio.wait_for(
                        enricher.enrich(seed_ip, source, time_range=time_range), timeout=20,
                    )
                    return name, result or None
                except Exception as exc:
                    return name, exc

        async def enrich_from_source(source):
            source_name = getattr(source, "name", "unknown")
            results = await asyncio.gather(
                *(enrich_seed(source, name, enricher) for name, enricher in enrichers)
            )
            for name, result in results:
                if isinstance(result, Exception):
                    enrichment_status.append({"name": f"{source_name}:{name}", "status": "error",
                                              "detail": str(result)[:240]})
                elif result:
                    existing = seed_identity.get(name, {})
                    seed_identity[name] = {**result, **existing}
                    identity_sources.append(f"live {name} ({source_name})")
                    enrichment_status.append({"name": f"{source_name}:{name}", "status": "supported"})
                else:
                    enrichment_status.append({"name": f"{source_name}:{name}", "status": "empty"})

        await asyncio.gather(*(enrich_from_source(source) for source in live_sources))
        if len(sources) > len(live_sources):
            enrichment_status.append({"name": "live DNS/DHCP", "status": "partial",
                                      "detail": "Only the first two configured Elasticsearch sources were queried."})

    for ip in [seed_ip, *peer_list]:
        entry = ipam_by_ip.get(ip, {})
        subnet = next((str(network) for network in ipam_subnets
                       if ipaddress.ip_address(ip) in network), "")
        if entry:
            device_type = entry.get("device_type", "")
            status = "known"
            label = entry.get("system_name") or ip
        else:
            status = "discovered" if subnet else "peer"
            device_type = ""
            label = ip
        role = "unknown"
        for candidate, values in (("router", ("router",)), ("firewall", ("firewall",)),
                                  ("switch", ("switch",)), ("server", ("server",)),
                                  ("client", ("client", "workstation")), ("printer", ("printer",))):
            if any(term in str(device_type).lower() for term in values):
                role = candidate
                break
        node = {"id": ip, "ip": ip, "label": label, "role": role,
                      "deviceType": device_type, "os": entry.get("os", ""),
                      "vendor": entry.get("description", ""), "subnet": subnet,
                      "location": entry.get("network_location", ""), "vlan": entry.get("vlan"),
                      "connections": 0, "bytes": 0, "uniqueDests": 0,
                      "listenPorts": [], "hasElastic": entry.get("has_elastic", False),
                      "hasHx": entry.get("has_hx", False), "alertCount": 0,
                      "inIPAM": bool(entry), "ipamEntryId": entry.get("id"),
                      "_inventoryVersion": entry.get("topology_inventory_version"),
                      "hasDiscovery": bool(discovery) if ip == seed_ip else False,
                      "networkStatus": status}
        if ip == seed_ip and seed_identity:
            dhcp = seed_identity.get("dhcp", {})
            dns = seed_identity.get("dns", {})
            hostnames = dns.get("hostnames", []) if isinstance(dns, dict) else []
            if isinstance(hostnames, str):
                hostnames = [hostnames]
            hostname = (dhcp.get("hostname") if isinstance(dhcp, dict) else None) or (hostnames[0] if hostnames else None)
            mac_address = (dhcp.get("mac_address") if isinstance(dhcp, dict) else None)
            if hostname and not entry:
                node["label"] = hostname
            node["hostname"] = hostname
            node["macAddress"] = mac_address
            node["dnsHostnames"] = hostnames
            node["identitySources"] = sorted(set(identity_sources))
            node["identityEvidence"] = {"dhcp": dhcp, "dns": dns}
        nodes.append(node)
    allowed_nodes = {node["id"] for node in nodes}
    links = [edge for edge in edge_map.values()
             if edge["source"] in allowed_nodes and edge["target"] in allowed_nodes]
    failed = any(item["status"] != "supported" for item in source_results)
    return {"seed": seed_ip, "nodes": nodes, "links": links,
            "complete": not (truncated or failed), "truncated": truncated,
            "identity_enrichment": {"seed_ip": seed_ip, "sources": enrichment_status},
            "sources": [{key: item[key] for key in ("name", "status", "truncated", "error")}
                        for item in source_results],
            "warning": "Some connection queries failed; results may be incomplete." if failed else None}


async def get_external_peers_for_ip(ds_manager, ip_address: str,
                                     time_range: str = "24h",
                                     limit: int = 200) -> Dict[str, Any]:
    """Return the list of external (public, non-private) IPs that the given
    internal IP communicates with, along with byte counts and ports.

    Used by the topology UI to drill into the External summary node.
    """
    try:
        ipaddress.ip_address(ip_address)
    except (ValueError, TypeError):
        return {"error": "Invalid IP address", "ip": ip_address, "peers": []}

    es_sources = ds_manager.get_es_sources()
    if not es_sources:
        return {"ip": ip_address, "peers": [], "total": 0,
                "error": "No Elasticsearch data sources configured"}

    gte = DiscoveryAgent._parse_time_range(time_range)
    peer_map = {}  # peer_ip -> {bytes, conns, ports:set, protos:set, sources:set}

    def _is_external(ip_str):
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except (ValueError, TypeError):
            return False
        if ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_multicast \
                or ip_obj.is_unspecified:
            return False
        return not ip_obj.is_private

    for source in es_sources:
        try:
            client = source._get_client()
            indices = await source.discover_schema()
            conn_indices = [
                idx["name"] for idx in indices
                if idx["data_type"] in ("network_connections", "network_metadata",
                                          "web_traffic", "firewall", "other")
                and idx["docs_count"] > 0
            ]
            if not conn_indices:
                logger.info(f"[ext-peers] {ip_address}: no conn indices for source {getattr(source,'name','?')}")
                continue
            index_pattern = ",".join(conn_indices[:5])
            logger.info(f"[ext-peers] {ip_address}: querying {len(conn_indices)} indices on source {getattr(source,'name','?')}")

            # Two passes: this IP as source (peers = destination), then as destination
            # Per flavor: (ip_field, peer_field, peer_field_alt, byte_out, byte_in, port_field, proto_field)
            for ip_field, peer_field, peer_field_alt, byte_out_f, byte_in_f, port_f, proto_f in (
                ("source.ip", "destination.ip", "id.resp_h", "client.bytes", "server.bytes", "destination.port", "network.transport"),
                ("destination.ip", "source.ip", "id.orig_h", "server.bytes", "client.bytes", "destination.port", "network.transport"),
                ("id.orig_h", "id.resp_h", "destination.ip", "orig_ip_bytes", "resp_ip_bytes", "id.resp_p", "proto"),
                ("id.resp_h", "id.orig_h", "source.ip", "resp_ip_bytes", "orig_ip_bytes", "id.resp_p", "proto"),
                # Malcolm / Arkime native field names
                ("srcIp", "dstIp", "dstIp", "srcBytes", "dstBytes", "dstPort", "protocol"),
                ("dstIp", "srcIp", "srcIp", "dstBytes", "srcBytes", "dstPort", "protocol"),
            ):
                peer_aggs = {
                    "bytes_out": {"sum": {"field": byte_out_f}},
                    "bytes_in": {"sum": {"field": byte_in_f}},
                    "ports": {"terms": {"field": port_f, "size": 10}},
                    "protos": {"terms": {"field": proto_f, "size": 5}},
                    "geo_country": {"terms": {"field": "destination.geo.country_iso_code", "size": 1}},
                    "geo_country_alt": {"terms": {"field": "destination.geo.country_name.keyword", "size": 1}},
                    "asn_num": {"terms": {"field": "destination.as.number", "size": 1}},
                    "asn_org": {"terms": {"field": "destination.as.organization.name.keyword", "size": 1}},
                }
                body = {
                    "size": 0,
                    "query": {"bool": {"filter": [
                        {"term": {ip_field: ip_address}},
                        {"bool": {"should": [
                            {"range": {"@timestamp": {"gte": gte}}},
                            {"range": {"firstPacket": {"gte": gte}}},
                        ], "minimum_should_match": 1}},
                    ]}},
                    "aggs": {
                        "peers": {
                            "terms": {"field": peer_field, "size": limit},
                            "aggs": peer_aggs,
                        },
                        "peers_alt": {
                            "terms": {"field": peer_field_alt, "size": limit},
                            "aggs": peer_aggs,
                        },
                    },
                }
                try:
                    resp = await client.post(
                        f"/{index_pattern}/_search?expand_wildcards=all&ignore_unavailable=true",
                        json=body,
                        timeout=httpx.Timeout(connect=10.0, read=30.0,
                                              write=10.0, pool=10.0),
                    )
                    if resp.status_code >= 400:
                        logger.warning(f"[ext-peers] {ip_field}->{peer_field} status={resp.status_code}: {resp.text[:300]}")
                        continue
                    res = resp.json()
                except Exception as q_err:
                    logger.warning(f"[ext-peers] query failed ({ip_field}->{peer_field}): {q_err}")
                    continue
                hits_total = res.get("hits", {}).get("total", {})
                if isinstance(hits_total, dict):
                    hits_total = hits_total.get("value", 0)
                bucket_count = sum(len(res.get("aggregations", {}).get(k, {}).get("buckets", []))
                                    for k in ("peers", "peers_alt"))
                logger.info(f"[ext-peers] {ip_address} {ip_field}->{peer_field}: {hits_total} hits, {bucket_count} buckets")
                for agg_key in ("peers", "peers_alt"):
                    for b in res.get("aggregations", {}).get(agg_key, {}).get("buckets", []):
                        peer = b.get("key", "")
                        if not peer or peer == "__none__" or peer == ip_address:
                            continue
                        if not _is_external(peer):
                            continue
                        rec = peer_map.setdefault(peer, {
                            "ip": peer, "bytes": 0, "connections": 0,
                            "ports": set(), "protocols": set(), "sources": set(),
                            "country": "", "asn": None, "asn_org": "",
                        })
                        rec["connections"] += int(b.get("doc_count", 0))
                        rec["bytes"] += (int(b.get("bytes_out", {}).get("value", 0)) +
                                          int(b.get("bytes_in", {}).get("value", 0)))
                        for pb in b.get("ports", {}).get("buckets", []):
                            try:
                                rec["ports"].add(int(pb["key"]))
                            except (ValueError, TypeError, KeyError):
                                pass
                        for pb in b.get("protos", {}).get("buckets", []):
                            k = pb.get("key")
                            if k:
                                rec["protocols"].add(str(k))
                        # Geo / ASN — first non-empty bucket wins
                        if not rec["country"]:
                            for gk in ("geo_country", "geo_country_alt"):
                                gb = b.get(gk, {}).get("buckets", [])
                                if gb and gb[0].get("key"):
                                    rec["country"] = str(gb[0]["key"])
                                    break
                        if rec["asn"] is None:
                            ab = b.get("asn_num", {}).get("buckets", [])
                            if ab and ab[0].get("key") is not None:
                                try:
                                    rec["asn"] = int(ab[0]["key"])
                                except (ValueError, TypeError):
                                    rec["asn"] = ab[0]["key"]
                        if not rec["asn_org"]:
                            ob = b.get("asn_org", {}).get("buckets", [])
                            if ob and ob[0].get("key"):
                                rec["asn_org"] = str(ob[0]["key"])
                        rec["sources"].add(getattr(source, "name", "es"))
        except Exception as e:
            logger.warning(f"External-peers query failed for source: {e}")
            continue

    peers = []
    for rec in peer_map.values():
        peers.append({
            "ip": rec["ip"],
            "bytes": rec["bytes"],
            "connections": rec["connections"],
            "ports": sorted(rec["ports"])[:10],
            "protocols": sorted(rec["protocols"]),
            "sources": sorted(rec["sources"]),
            "country": rec.get("country", ""),
            "asn": rec.get("asn"),
            "asnOrg": rec.get("asn_org", ""),
        })
    peers.sort(key=lambda r: (-r["bytes"], -r["connections"]))
    peers = peers[:limit]
    return {
        "ip": ip_address,
        "time_range": time_range,
        "total": len(peers),
        "peers": peers,
    }


async def run_topology_scan(ds_manager, db_instance,
                            time_range: str = "24h",
                            max_nodes: int = 500,
                            timeout_seconds: int = 120,
                            start: Optional[str] = None,
                            end: Optional[str] = None,
                            scan_level: str = "balanced") -> Dict[str, Any]:
    """
    Build a network topology graph from actual observed connections in Zeek
    conn.log data, enriched with IPAM + discovery metadata.

    Queries ALL configured Elasticsearch sources in parallel (fan-out),
    merges results, then enriches with IPAM + discovery data.

    When `start` and `end` (ISO-8601 strings) are both provided, they override
    `time_range` and bound the ES query to that absolute window.

    Returns {nodes: [...], links: [...], sources_queried: [...]} for the
    frontend force graph.
    """
    scan_started = time.perf_counter()
    stage_timings = {}
    build_started = None

    def add_timing_diagnostics(result):
        diagnostics = result.setdefault("diagnostics", {})
        if build_started is not None:
            stage_timings.setdefault(
                "buildMs", round((time.perf_counter() - build_started) * 1000, 2))
        diagnostics.setdefault(
            "completeness",
            "truncated" if result.get("truncated") else "complete")
        diagnostics.setdefault(
            "nodeCountBeforeLimit",
            result.get("nodeCountBeforeLimit", result.get("nodeCount", 0)))
        diagnostics.setdefault(
            "linkCountBeforeLimit",
            result.get("linkCountBeforeLimit", result.get("linkCount", 0)))
        diagnostics["stageTimings"] = dict(stage_timings)
        diagnostics["totalMs"] = round((time.perf_counter() - scan_started) * 1000, 2)
        return result

    # Scan level bounds the node budget: quick tightens, deep widens (capped at 2000)
    level = resolve_scan_level_config(scan_level)
    if level['key'] == 'quick':
        max_nodes = min(max_nodes, level['topology_max_nodes'])
    elif level['key'] == 'deep':
        max_nodes = min(max(max_nodes, level['topology_max_nodes']), 2000)

    es_sources = ds_manager.get_es_sources()
    if not es_sources:
        # --- IPAM-only topology mode: build graph from IPAM entries alone ---
        logger.info("Topology: No ES sources configured, building IPAM-only topology")
        result = await _build_ipam_only_topology(db_instance, max_nodes)
        return add_timing_diagnostics(result)

    if start and end:
        gte = start
        lte = end
    else:
        gte = DiscoveryAgent._parse_time_range(time_range)
        lte = None

    # Physical observations must be evaluated against the same window as
    # traffic. This prevents current LLDP/CDP state from appearing as fact in
    # an older topology view. Relative windows are converted to UTC timestamps
    # for the database query; custom windows remain ISO timestamps.
    physical_start = start if start and end else None
    physical_end = end if start and end else None
    if not physical_start:
        match = re.match(r'^now-(\d+)([smhdwM])$', str(gte or ''))
        if match:
            amount = int(match.group(1))
            unit = match.group(2)
            seconds = amount * {'s': 1, 'm': 60, 'h': 3600, 'd': 86400, 'w': 604800, 'M': 2592000}[unit]
            physical_start = datetime.utcnow() - timedelta(seconds=seconds)
            physical_end = datetime.utcnow()

    # Load exact IPAM endpoints before querying so Elasticsearch only
    # aggregates peers for known inventory devices.
    ipam_endpoint_ips = []
    try:
        for entry in db_instance.get_all_ipam_entries_basic(global_only=True):
            ip = entry.get("network", "")
            if ip and "/" not in ip and DiscoveryAgent._is_valid_ip(ip):
                ipam_endpoint_ips.append(ip)
    except Exception as e:
        logger.warning("Topology: unable to load IPAM endpoints for scoped query: %s", e)
    ipam_endpoint_ips = list(dict.fromkeys(ipam_endpoint_ips))

    # --- Phase 1: Fan-out queries across ES sources ---
    query_tasks = []
    source_details = []  # track which sources contributed

    # Discover schemas in parallel (F1)
    schema_started = time.perf_counter()
    schema_results = await asyncio.gather(
        *[source.discover_schema() for source in es_sources],
        return_exceptions=True
    )
    stage_timings["schemaMs"] = round(
        (time.perf_counter() - schema_started) * 1000, 2)

    for source, indices in zip(es_sources, schema_results):
        src_name = getattr(source, 'name', 'unknown')
        if isinstance(indices, Exception):
            logger.warning(f"Topology [{src_name}]: discover_schema failed: {indices}")
            source_details.append({"name": src_name, "index_count": 0, "hits": 0,
                                   "buckets": 0, "partial_failures": 0,
                                   "error": f"Schema discovery failed: {indices}"})
            continue

        conn_indices = [
            idx["name"] for idx in indices
            if idx.get("data_type") == "network_connections"
            and idx.get("schema_type", "index") == "index"
            and idx["docs_count"] > 0
        ]
        logger.info(f"Topology [{src_name}]: {len(conn_indices)} connection indices "
                     f"from {len(indices)} total")
        if not conn_indices:
            source_details.append({"name": src_name, "index_count": 0, "hits": 0,
                                   "buckets": 0,
                                   "error": "No discovered network connection indices"})
            logger.info("Topology [%s]: no discovered network connection indices", src_name)
            continue
        if not ipam_endpoint_ips:
            source_details.append({"name": src_name, "index_count": len(conn_indices),
                                   "hits": 0, "buckets": 0,
                                   "error": "No exact IPAM endpoints available to scope telemetry query"})
            continue

        # Read per-source timeout from query_config if available
        src_timeout = timeout_seconds
        try:
            qcfg = getattr(source, 'query_config', None) or {}
            if qcfg.get('topology_timeout_seconds'):
                src_timeout = min(max(30, int(qcfg['topology_timeout_seconds'])), 600)
        except Exception:
            pass

        logger.info(f"Topology [{src_name}]: querying {len(conn_indices)} indices, "
                     f"timeout={src_timeout}s")
        query_tasks.append(
            _query_single_source(source, conn_indices, gte, max_nodes, src_timeout,
                                 lte=lte, target_ips=ipam_endpoint_ips)
        )
        source_details.append({"name": src_name, "index_count": len(conn_indices)})

    # Execute all source queries in parallel
    query_started = time.perf_counter()
    query_results = await asyncio.gather(*query_tasks, return_exceptions=True)
    stage_timings["queryMs"] = round(
        (time.perf_counter() - query_started) * 1000, 2)
    build_started = time.perf_counter()

    # Merge results metadata from all sources
    total_hits_all = 0
    sources_queried = [dict(detail) for detail in source_details if "error" in detail]
    errors = [f"{detail['name']}: {detail['error']}" for detail in sources_queried]
    has_data = False
    normalized_results = []
    for result, detail in zip(query_results, [d for d in source_details if "error" not in d]):
        if isinstance(result, Exception):
            src_name = detail["name"]
            normalized_results.append(([], 0, "eq", src_name, str(result), 0))
        else:
            normalized_results.append(result)
    # Preserve a single result slot per submitted query; skipped sources remain
    # represented in source diagnostics but do not enter traffic merging.
    query_results = normalized_results
    queried_details = [d for d in source_details if "error" not in d]
    queried_source_names = [result[3] for result in query_results]

    for (buckets, hits, hits_relation, src_name, err, partial_failures), detail in zip(query_results, queried_details):
        detail["hits"] = hits
        detail["hits_relation"] = hits_relation
        detail["buckets"] = len(buckets)
        detail["partial_failures"] = partial_failures
        detail["error"] = err
        sources_queried.append(detail)
        if err:
            errors.append(f"{src_name}: {err}")
        else:
            if buckets:
                has_data = True
            total_hits_all += hits

    if not has_data:
        error_msg = "; ".join(errors) if errors else "No data returned from any source"
        logger.warning(f"Topology: no usable traffic data from ES sources, falling back to IPAM-only map ({error_msg})")
        ipam_only = await _build_ipam_only_topology(db_instance, max_nodes)
        if isinstance(ipam_only, dict):
            # Keep source diagnostics so the UI can still explain why the map
            # is synthetic even when ES data is unavailable.
            ipam_only["sources_queried"] = sources_queried
            ipam_only["totalHits"] = total_hits_all
            ipam_only["warning"] = error_msg
            ipam_only["diagnostics"] = {
                "completeness": "partial" if sources_queried else (
                    "truncated" if ipam_only.get("truncated") else "complete"),
                "nodeCountBeforeLimit": ipam_only.get(
                    "nodeCountBeforeLimit", ipam_only.get("nodeCount", 0)),
                "linkCountBeforeLimit": ipam_only.get(
                    "linkCountBeforeLimit", ipam_only.get("linkCount", 0)),
            }
            ipam_only["nodeCountBeforeLimit"] = ipam_only["diagnostics"]["nodeCountBeforeLimit"]
            ipam_only["linkCountBeforeLimit"] = ipam_only["diagnostics"]["linkCountBeforeLimit"]
        return add_timing_diagnostics(ipam_only)

    logger.info(f"Topology: {total_hits_all} total hits from {len(es_sources)} source(s)")

    # --- Phase 2: Build node and edge sets with per-source deduplication ---
    # When multiple ES sources observe the same traffic (e.g. Zeek + Suricata
    # on the same segment), we use MAX across sources for bytes/connections
    # to avoid double-counting, while taking the union of ports/protocols.
    all_ips = {}   # ip -> {connections, bytes, ports, unique_dests, is_source, is_dest, src_ports}
    edges = {}     # "src|dst" -> {source, target, bytes, connections, protocols, ports}
    ip_source_stats = {}   # ip -> {source_idx -> {connections, bytes, unique_dests}}
    edge_source_stats = {} # edge_key -> {source_idx -> {bytes, connections}}

    for source_idx, (buckets, hits, hits_relation, src_name, err, partial_failures) in enumerate(query_results):
        if err or not buckets:
            continue
        for src_b in buckets:
            src_ip = src_b.get("key", "")
            if not DiscoveryAgent._is_valid_ip(src_ip):
                continue
            if src_ip not in all_ips:
                all_ips[src_ip] = {"connections": 0, "bytes": 0, "ports": set(),
                                   "unique_dests": 0, "is_source": False, "is_dest": False,
                                   "src_ports": set()}
            if src_ip not in ip_source_stats:
                ip_source_stats[src_ip] = {}

            src_conns = src_b.get("doc_count", 0)
            src_bytes = int(src_b.get("total_bytes", {}).get("value", 0))
            src_udests = int(src_b.get("unique_dests", {}).get("value", 0))

            if source_idx not in ip_source_stats[src_ip]:
                ip_source_stats[src_ip][source_idx] = {"connections": 0, "bytes": 0, "unique_dests": 0}
            ip_source_stats[src_ip][source_idx]["connections"] = max(
                ip_source_stats[src_ip][source_idx]["connections"], src_conns)
            ip_source_stats[src_ip][source_idx]["bytes"] = max(
                ip_source_stats[src_ip][source_idx]["bytes"], src_bytes)
            ip_source_stats[src_ip][source_idx]["unique_dests"] = max(
                ip_source_stats[src_ip][source_idx]["unique_dests"], src_udests)

            all_ips[src_ip]["is_source"] = True
            for p in src_b.get("dest_ports", {}).get("buckets", []):
                try:
                    all_ips[src_ip]["src_ports"].add(int(p["key"]))
                except (ValueError, TypeError):
                    pass

            for dst_b in src_b.get("destinations", {}).get("buckets", []):
                dst_ip = dst_b.get("key", "")
                if not DiscoveryAgent._is_valid_ip(dst_ip):
                    continue
                if dst_ip not in all_ips:
                    all_ips[dst_ip] = {"connections": 0, "bytes": 0, "ports": set(),
                                       "unique_dests": 0, "is_source": False, "is_dest": False,
                                       "src_ports": set()}
                all_ips[dst_ip]["is_dest"] = True

                conn_count = dst_b.get("doc_count", 0)
                bytes_out = int(dst_b.get("bytes_out", {}).get("value", 0))
                bytes_in = int(dst_b.get("bytes_in", {}).get("value", 0))

                edge_protocols = [p["key"] for p in dst_b.get("protocols", {}).get("buckets", [])]
                edge_ports = [p["key"] for p in dst_b.get("ports", {}).get("buckets", [])]
                edge_services = [p["key"] for p in dst_b.get("services", {}).get("buckets", [])]
                edge_services += [p["key"] for p in dst_b.get("services_alt", {}).get("buckets", [])]
                for p in edge_ports:
                    try:
                        all_ips[dst_ip]["ports"].add(int(p))
                    except (ValueError, TypeError):
                        pass

                # Bidirectional edge key (use numeric IP comparison for consistent ordering)
                try:
                    src_ip_obj = ipaddress.ip_address(src_ip)
                    dst_ip_obj = ipaddress.ip_address(dst_ip)
                except ValueError:
                    continue  # Skip edges with invalid IPs
                if src_ip_obj < dst_ip_obj:
                    edge_key = f"{src_ip}|{dst_ip}"
                    edge_src, edge_tgt = src_ip, dst_ip
                else:
                    edge_key = f"{dst_ip}|{src_ip}"
                    edge_src, edge_tgt = dst_ip, src_ip
                if edge_key not in edges:
                    edges[edge_key] = {
                        "source": edge_src,
                        "target": edge_tgt,
                        "bytes": 0, "connections": 0,
                        "protocols": set(), "ports": set(),
                        "services": set(),
                        "source_indices": set(),
                    }
                if edge_key not in edge_source_stats:
                    edge_source_stats[edge_key] = {}
                if source_idx not in edge_source_stats[edge_key]:
                    edge_source_stats[edge_key][source_idx] = {"bytes": 0, "connections": 0}
                edge_source_stats[edge_key][source_idx]["bytes"] = max(
                    edge_source_stats[edge_key][source_idx]["bytes"], bytes_out + bytes_in)
                edge_source_stats[edge_key][source_idx]["connections"] = max(
                    edge_source_stats[edge_key][source_idx]["connections"], conn_count)
                edges[edge_key].setdefault("source_indices", set()).add(source_idx)
                edges[edge_key]["protocols"].update(edge_protocols)
                edges[edge_key].setdefault("services", set()).update(
                    s for s in edge_services if s)
                for p in edge_ports:
                    try:
                        edges[edge_key]["ports"].add(int(p))
                    except (ValueError, TypeError):
                        pass

    # Resolve per-source stats: use MAX across sources to avoid double-counting
    for ip, src_stats in ip_source_stats.items():
        if ip in all_ips:
            all_ips[ip]["connections"] = max(s["connections"] for s in src_stats.values())
            all_ips[ip]["bytes"] = max(s["bytes"] for s in src_stats.values())
            all_ips[ip]["unique_dests"] = max(s["unique_dests"] for s in src_stats.values())

    for edge_key, src_stats in edge_source_stats.items():
        if edge_key in edges:
            edges[edge_key]["bytes"] = max(s["bytes"] for s in src_stats.values())
            edges[edge_key]["connections"] = max(s["connections"] for s in src_stats.values())

    # Only keep IPs that participate in at least one edge (connected nodes only)
    connected_ips = set()
    for e_data in edges.values():
        connected_ips.add(e_data["source"])
        connected_ips.add(e_data["target"])
    all_ips = {ip: d for ip, d in all_ips.items() if ip in connected_ips}

    logger.info(f"Topology: {len(all_ips)} connected IPs, {len(edges)} edges")

    # --- Phase 3: Enrich nodes with IPAM + discovery data ---
    # Load all IPAM entries
    ipam_entries = {}  # exact IP -> entry
    try:
        all_ipam = db_instance.get_all_ipam_entries_basic(global_only=True)
        for entry in all_ipam:
            net = entry.get("network", "")
            if net and "/" not in net:
                ipam_entries[net] = entry
    except Exception:
        pass

    # Add IPAM-known hosts that had no observed traffic so the topology still
    # shows them (otherwise newly-added or quiet devices disappear from the view).
    # First, run a supplemental targeted ES query for any IPAM IPs that don't
    # yet have edges — the main aggregation truncates each source's destinations
    # to top-N, so quiet IPAM hosts often get dropped even when traffic exists.
    queried_ipam_ips = set(ipam_endpoint_ips)
    missing_ipam_ips = [ip for ip in ipam_entries.keys()
                        if ip not in connected_ips and ip not in queried_ipam_ips]
    if missing_ipam_ips and es_sources:
        # Prioritize IPs whose subnet already has at least one connected node,
        # since those are most likely to actually have traffic in this dataset.
        active_subnets_24 = set()
        for cip in connected_ips:
            try:
                obj = ipaddress.ip_address(cip)
                if isinstance(obj, ipaddress.IPv4Address):
                    active_subnets_24.add(str(ipaddress.ip_network(f"{cip}/24", strict=False)))
                else:
                    active_subnets_24.add(str(ipaddress.ip_network(f"{cip}/64", strict=False)))
            except Exception:
                pass

        def _priority(ip):
            try:
                obj = ipaddress.ip_address(ip)
                pfx = "/24" if isinstance(obj, ipaddress.IPv4Address) else "/64"
                return 0 if str(ipaddress.ip_network(f"{ip}{pfx}", strict=False)) in active_subnets_24 else 1
            except Exception:
                return 2

        missing_ipam_ips.sort(key=_priority)
        # Cap to avoid pathologically large filter clauses
        target_ips = missing_ipam_ips[:500]
        prio_count = sum(1 for ip in target_ips if _priority(ip) == 0)
        logger.info(f"Topology supplemental: targeting {len(target_ips)} IPAM IPs "
                     f"({prio_count} in active subnets); sample={target_ips[:10]}")
        supp_tasks = [
            _query_ips_edges(source, conn_indices_for_source, gte, target_ips,
                             timeout_seconds)
            for source, conn_indices_for_source in zip(es_sources, [
                [idx["name"] for idx in (s if not isinstance(s, Exception) else [])
                 if idx.get("data_type") == "network_connections"
                 and idx.get("schema_type", "index") == "index"
                 and idx.get("docs_count", 0) > 0]
                for s in schema_results
            ]) if conn_indices_for_source
        ]
        if supp_tasks:
            try:
                supp_results = await asyncio.gather(*supp_tasks, return_exceptions=True)
                for sr in supp_results:
                    if isinstance(sr, Exception) or not sr:
                        continue
                    for src_ip, dst_ip, conns, bytes_total, ports, protos in sr:
                        if not (DiscoveryAgent._is_valid_ip(src_ip) and
                                DiscoveryAgent._is_valid_ip(dst_ip)):
                            continue
                        for ip in (src_ip, dst_ip):
                            if ip not in all_ips:
                                all_ips[ip] = {"connections": 0, "bytes": 0,
                                               "ports": set(), "src_ports": set(),
                                               "is_source": False, "is_dest": False,
                                               "unique_dests": 0}
                        all_ips[src_ip]["is_source"] = True
                        all_ips[dst_ip]["is_dest"] = True
                        all_ips[src_ip]["connections"] += conns
                        all_ips[src_ip]["bytes"] += bytes_total
                        for p in ports:
                            try:
                                all_ips[dst_ip]["ports"].add(int(p))
                            except (ValueError, TypeError):
                                pass
                        try:
                            src_ip_obj = ipaddress.ip_address(src_ip)
                            dst_ip_obj = ipaddress.ip_address(dst_ip)
                        except ValueError:
                            continue
                        if src_ip_obj < dst_ip_obj:
                            edge_key = f"{src_ip}|{dst_ip}"
                            edge_src, edge_tgt = src_ip, dst_ip
                        else:
                            edge_key = f"{dst_ip}|{src_ip}"
                            edge_src, edge_tgt = dst_ip, src_ip
                        if edge_key not in edges:
                            edges[edge_key] = {"source": edge_src, "target": edge_tgt,
                                               "bytes": 0, "connections": 0,
                                               "protocols": set(), "ports": set(),
                                               "source_indices": set(),
                                               "supplemental_observed": True}
                        else:
                            edges[edge_key]["supplemental_observed"] = True
                        edges[edge_key]["bytes"] = max(edges[edge_key]["bytes"], bytes_total)
                        edges[edge_key]["connections"] = max(
                            edges[edge_key]["connections"], conns)
                        edges[edge_key]["protocols"].update(protos)
                        for p in ports:
                            try:
                                edges[edge_key]["ports"].add(int(p))
                            except (ValueError, TypeError):
                                pass
                # Refresh connected_ips set after supplemental edges
                for e_data in edges.values():
                    connected_ips.add(e_data["source"])
                    connected_ips.add(e_data["target"])
                logger.info(f"Topology supplemental: filled edges for "
                             f"{len(target_ips)} IPAM IPs, now {len(edges)} total edges")
            except Exception as supp_err:
                logger.warning(f"Topology supplemental IPAM query failed: {supp_err}")

    # Inject any IPAM-known hosts still without edges so they appear as
    # standalone nodes (so the catalog stays complete in the visualization).
    for ipam_ip in ipam_entries.keys():
        if ipam_ip not in all_ips:
            all_ips[ipam_ip] = {
                "connections": 0, "bytes": 0, "ports": set(),
                "src_ports": set(), "is_source": False, "is_dest": False,
                "unique_dests": 0,
            }

    if not all_ips:
        return add_timing_diagnostics({
            "nodes": [], "links": [], "time_range": time_range,
            "nodeCount": 0, "linkCount": 0,
            "nodeCountBeforeLimit": 0, "linkCountBeforeLimit": 0,
            "maxNodes": max_nodes, "truncated": False,
        })

    # Load discovery data (enrichment results)
    discovery_map = {}
    try:
        discoveries = db_instance.get_ipam_discoveries(limit=10000)
        for d in discoveries.get("entries", []):
            discovery_map[d["ip_address"]] = d
    except Exception:
        pass

    # Collect all known subnets from IPAM (CIDR entries) and build a sorted
    # index for efficient O(log N) subnet matching via binary search.
    known_subnets = []
    subnet_ipam_map = {}   # CIDR string -> IPAM entry for that subnet
    try:
        for entry in all_ipam:
            net = entry.get("network", "")
            if "/" in net:
                try:
                    sn = ipaddress.ip_network(net, strict=False)
                    known_subnets.append(sn)
                    subnet_ipam_map[str(sn)] = entry
                except ValueError:
                    pass
    except Exception:
        pass

    # Sort subnets by (network_address, -prefixlen) for longest-prefix-match
    # via binary search.  We'll use a simple sorted list + bisect approach.
    known_subnets.sort(key=lambda sn: (sn.network_address.packed, -sn.prefixlen))

    # Build a per-prefix-length dict { prefix_len: { network_address_int: subnet } }
    # for O(prefix_len_count) longest-prefix-match (33 lookups for IPv4, 129
    # for IPv6) instead of O(n) linear scan.
    _subnet_by_prefix_v4 = {}  # plen -> {int(network_address): subnet}
    _subnet_by_prefix_v6 = {}
    for sn in known_subnets:
        is_v4 = isinstance(sn.network_address, ipaddress.IPv4Address)
        bucket = _subnet_by_prefix_v4 if is_v4 else _subnet_by_prefix_v6
        bucket.setdefault(sn.prefixlen, {})[int(sn.network_address)] = sn

    def _find_best_subnet(ip_str):
        """Find the most-specific (longest prefix) IPAM subnet containing ip_str.
        Iterates from longest prefix to shortest and looks up the masked
        network address in O(1). Total ~33 (IPv4) or ~129 (IPv6) iterations
        regardless of subnet count."""
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError:
            return None
        is_v4 = isinstance(ip_obj, ipaddress.IPv4Address)
        bucket = _subnet_by_prefix_v4 if is_v4 else _subnet_by_prefix_v6
        if not bucket:
            return None
        ip_int = int(ip_obj)
        max_prefix = 32 if is_v4 else 128
        for plen in range(max_prefix, -1, -1):
            buck = bucket.get(plen)
            if not buck:
                continue
            mask = (~0) << (max_prefix - plen) & ((1 << max_prefix) - 1)
            net_int = ip_int & mask
            sn = buck.get(net_int)
            if sn is not None:
                return sn
        return None

    # --- IPAM-scoped network filtering ---
    # Classify IPs: "known" (explicit IPAM entry), "discovered" (within
    # an IPAM subnet but not listed), "peer" (private/internal IP outside
    # IPAM — likely an unmanaged internal segment), or "external" (public
    # Internet IP).  Only known + discovered + peer nodes are kept.
    RFC1918_RANGES = [
        ipaddress.ip_network("10.0.0.0/8"),
        ipaddress.ip_network("172.16.0.0/12"),
        ipaddress.ip_network("192.168.0.0/16"),
    ]
    # IPv6 private/internal ranges: ULA (fc00::/7) and link-local (fe80::/10).
    # Also treat any IPv6 ip.is_private (covers loopback, site-local, etc.) as internal.
    def _is_rfc1918(ip_str):
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except (ValueError, TypeError):
            return False
        if isinstance(ip_obj, ipaddress.IPv4Address):
            return any(ip_obj in rng for rng in RFC1918_RANGES)
        # IPv6: treat ULA, link-local, and other private ranges as internal "peer"
        return ip_obj.is_private

    ip_network_status = {}  # ip -> "known" | "discovered" | "peer" | "external"
    ip_matched_subnet = {}  # ip -> matching CIDR string
    external_ips = set()

    for ip in list(all_ips.keys()):
        # 1. Exact IPAM match → "known"
        if ip in ipam_entries:
            ip_network_status[ip] = "known"
            # Also find its most-specific subnet for grouping
            best_match = _find_best_subnet(ip)
            if best_match:
                ip_matched_subnet[ip] = str(best_match)
            continue

        # 2. Falls within an IPAM subnet → "discovered"
        best_match = _find_best_subnet(ip)
        if best_match:
            ip_network_status[ip] = "discovered"
            ip_matched_subnet[ip] = str(best_match)
        elif _is_rfc1918(ip):
            # 3. Private RFC1918 IP not in any IPAM subnet → "peer" (keep it)
            ip_network_status[ip] = "peer"
        else:
            # 4. Not in any IPAM network → "external"
            ip_network_status[ip] = "external"
            external_ips.add(ip)

    # Count external connections per internal node before removing externals
    external_conn_count = {}   # internal_ip -> count of external IPs it talks to
    external_conn_bytes = {}   # internal_ip -> total bytes with external IPs
    external_edge_protocols = set()  # global set for summary node
    external_edge_ports = set()      # global set for summary node
    # Per-internal-node protocol/port tracking for accurate summary edges
    per_node_ext_protocols = {}  # internal_ip -> set of protocols
    per_node_ext_ports = {}      # internal_ip -> set of ports
    for edge_key, e_data in edges.items():
        src, tgt = e_data["source"], e_data["target"]
        src_ext = src in external_ips
        tgt_ext = tgt in external_ips
        if src_ext and not tgt_ext:
            external_conn_count[tgt] = external_conn_count.get(tgt, 0) + 1
            external_conn_bytes[tgt] = external_conn_bytes.get(tgt, 0) + e_data["bytes"]
            external_edge_protocols.update(e_data["protocols"])
            external_edge_ports.update(e_data["ports"])
            per_node_ext_protocols.setdefault(tgt, set()).update(e_data["protocols"])
            per_node_ext_ports.setdefault(tgt, set()).update(e_data["ports"])
        elif tgt_ext and not src_ext:
            external_conn_count[src] = external_conn_count.get(src, 0) + 1
            external_conn_bytes[src] = external_conn_bytes.get(src, 0) + e_data["bytes"]
            external_edge_protocols.update(e_data["protocols"])
            external_edge_ports.update(e_data["ports"])
            per_node_ext_protocols.setdefault(src, set()).update(e_data["protocols"])
            per_node_ext_ports.setdefault(src, set()).update(e_data["ports"])

    # Remove external IPs from nodes
    total_before = len(all_ips)
    all_ips = {ip: d for ip, d in all_ips.items() if ip not in external_ips}

    # Remove edges where either end is external
    edges = {k: v for k, v in edges.items()
             if v["source"] not in external_ips and v["target"] not in external_ips}

    # Create an "External" summary node if any internal nodes talk to external IPs
    external_summary_node = None
    external_summary_edges = []
    if external_ips and external_conn_count:
        total_ext_bytes = sum(external_conn_bytes.values())
        total_ext_conns = sum(external_conn_count.values())
        external_summary_node = {
            "id": "__external__",
            "label": f"External ({len(external_ips)} IPs)",
            "ip": "__external__",
            "role": "external",
            "roleConfidence": 1.0,
            "deviceType": "External",
            "os": "",
            "vendor": "",
            "subnet": "",
            "location": "External",
            "vlan": None,
            "connections": total_ext_conns,
            "bytes": total_ext_bytes,
            "uniqueDests": len(external_ips),
            "listenPorts": sorted(external_edge_ports)[:10],
            "hasElastic": False,
            "hasHx": False,
            "alertCount": 0,
            "inIPAM": False,
            "hasDiscovery": False,
            "networkStatus": "external",
            "externalConnections": 0,
            "externalBytes": 0,
            "externalIpCount": len(external_ips),
            "externalProtocols": sorted(external_edge_protocols),
            "externalPorts": sorted(external_edge_ports)[:20],
        }
        # Create edges from each internal node with external connections to the summary node
        for internal_ip, ext_count in external_conn_count.items():
            ext_bytes = external_conn_bytes.get(internal_ip, 0)
            node_protos = sorted(per_node_ext_protocols.get(internal_ip, set()))
            node_ports = sorted(per_node_ext_ports.get(internal_ip, set()))
            external_summary_edges.append({
                "source": internal_ip,
                "target": "__external__",
                "bytes": ext_bytes,
                "connections": ext_count,
                "protocols": node_protos,
                "ports": node_ports[:5],
                "isExternalSummary": True,
                "evidence_type": "aggregated",
                "confidence": 0.65,
                "evidence_sources": ["external_summary_aggregation"],
            })

    logger.info(f"Topology IPAM filter: {total_before} total IPs → "
                f"{len(all_ips)} internal ({sum(1 for s in ip_network_status.values() if s == 'known')} known, "
                f"{sum(1 for s in ip_network_status.values() if s == 'discovered')} discovered), "
                f"{len(external_ips)} external removed, {len(edges)} edges remain")

    if not all_ips:
        logger.warning(
            "Topology: observed traffic did not map to IPAM-managed ranges; "
            "falling back to IPAM-only map"
        )
        ipam_only = await _build_ipam_only_topology(db_instance, max_nodes)
        if isinstance(ipam_only, dict):
            ipam_only["sources_queried"] = sources_queried
            ipam_only["totalHits"] = total_hits_all
            ipam_only["externalFiltered"] = len(external_ips)
            ipam_only["warning"] = (
                "No observed devices mapped to IPAM-managed ranges; "
                "showing IPAM-only topology."
            )
            ipam_only["diagnostics"] = {
                "completeness": "partial" if sources_queried else (
                    "truncated" if ipam_only.get("truncated") else "complete"),
                "nodeCountBeforeLimit": ipam_only.get(
                    "nodeCountBeforeLimit", ipam_only.get("nodeCount", 0)),
                "linkCountBeforeLimit": ipam_only.get(
                    "linkCountBeforeLimit", ipam_only.get("linkCount", 0)),
            }
            ipam_only["nodeCountBeforeLimit"] = ipam_only["diagnostics"]["nodeCountBeforeLimit"]
            ipam_only["linkCountBeforeLimit"] = ipam_only["diagnostics"]["linkCountBeforeLimit"]
        return add_timing_diagnostics(ipam_only)

    # Build node list
    nodes = []
    for ip, ip_data in all_ips.items():
        ipam = ipam_entries.get(ip, {})
        # For discovered devices, inherit metadata from their subnet's IPAM entry
        subnet_cidr = ip_matched_subnet.get(ip, "")
        subnet_ipam = subnet_ipam_map.get(subnet_cidr, {}) if subnet_cidr else {}

        disc = discovery_map.get(ip, {})
        enrichment = disc.get("enrichment", {})
        suggested = disc.get("suggested_fields", {})
        conn_profile = enrichment.get("connection_profile", {})
        traffic_profile = conn_profile.get("traffic_profile", {})
        net_device = enrichment.get("network_device", {})
        dhcp = enrichment.get("dhcp", {})
        dns = enrichment.get("dns", {})
        os_fp = enrichment.get("os_fingerprint", {})
        alerts = enrichment.get("alerts", {})

        # Determine device role (priority: IPAM exact > IPAM subnet > enrichment)
        device_type = (ipam.get("device_type")
                       or subnet_ipam.get("device_type")
                       or suggested.get("device_type") or "")
        role = traffic_profile.get("role", "")
        role_confidence = traffic_profile.get("confidence", 0)

        # NetworkDeviceEnricher override
        if net_device.get("device_class_hint") == "router" and net_device.get("device_class_confidence", 0) >= 0.4:
            if role != "router":
                role = "router"
                role_confidence = net_device["device_class_confidence"]

        # Map IPAM device_type to role if no enrichment role
        if not role and device_type:
            dt_lower = device_type.lower()
            if "router" in dt_lower:
                role = "router"
                role_confidence = 0.9
            elif "switch" in dt_lower:
                role = "switch"
                role_confidence = 0.85
            elif "server" in dt_lower:
                role = "server"
                role_confidence = 0.85
            elif "firewall" in dt_lower:
                role = "firewall"
                role_confidence = 0.9
            elif "client" in dt_lower or "workstation" in dt_lower:
                role = "client"
                role_confidence = 0.8

        # Traffic-based role inference when no other source provides a role
        if not role:
            listen_p = ip_data.get("ports", set())
            src_p = ip_data.get("src_ports", set())
            is_source = ip_data.get("is_source", False)
            is_dest = ip_data.get("is_dest", False)
            unique_dests = ip_data.get("unique_dests", 0)
            conns = ip_data.get("connections", 0)

            # Well-known server port mapping
            SERVER_PORT_ROLES = {
                53: ("dns_server", 0.75), 80: ("server", 0.6),
                443: ("server", 0.6), 22: ("server", 0.55),
                25: ("server", 0.55), 389: ("server", 0.6),
                636: ("server", 0.6), 3389: ("server", 0.55),
                445: ("server", 0.55), 3306: ("server", 0.55),
                5432: ("server", 0.55), 8080: ("server", 0.55),
                8443: ("server", 0.55),
            }

            # High fan-out source hitting many destinations → router/gateway
            if is_source and unique_dests >= 10 and conns >= 50:
                role = "router"
                role_confidence = 0.5
            # Primarily a destination listening on well-known ports → server
            elif is_dest and listen_p:
                low_ports = {p for p in listen_p if p < 1024}
                for known_port, (pr, pc) in SERVER_PORT_ROLES.items():
                    if known_port in listen_p:
                        role = pr
                        role_confidence = pc
                        break
                if not role and low_ports:
                    role = "server"
                    role_confidence = 0.45
            # Only initiates connections, never receives → client
            elif not role and is_source and not is_dest:
                role = "client"
                role_confidence = 0.5
            # Only receives, no low ports → peer/endpoint
            elif not role and is_dest and not is_source:
                role = "peer"
                role_confidence = 0.35

        # Determine name
        name = (ipam.get("system_name") or dhcp.get("hostname")
                or suggested.get("system_name") or "")
        # DNS hostnames as fallback
        if not name:
            dns_hostnames = dns.get("hostnames", [])
            if dns_hostnames:
                name = dns_hostnames[0]

        # OS info — prefer IPAM exact, then subnet, then fingerprint
        os_info = ipam.get("os") or subnet_ipam.get("os") or ""
        os_summary = os_fp.get("os_summary", {})
        if not os_info and os_summary.get("os_family"):
            os_info = os_summary.get("os_version") or os_summary["os_family"]

        # Vendor — prefer IPAM-provided info over MAC OUI for VMs & misidentified devices
        mac_vendor = (conn_profile.get("mac_vendor") or dhcp.get("mac_vendor")
                      or suggested.get("hardware_vendor") or "")
        # Check IPAM description/os for a more specific vendor/product name
        ipam_desc = ipam.get("description") or subnet_ipam.get("description") or ""
        ipam_os = ipam.get("os") or subnet_ipam.get("os") or ""
        vendor = mac_vendor

        # Check description first — short descriptions naming a specific product are highest quality
        desc_is_product = False
        if ipam_desc and len(ipam_desc) <= 80:
            desc_lower = ipam_desc.lower()
            # Skip if description just repeats the MAC vendor
            if not (mac_vendor and mac_vendor.lower() in desc_lower):
                # Check if description names a known vendor/product
                product_keywords = {"palo alto", "fortinet", "fortigate", "cisco", "juniper",
                                   "arista", "dell", "hp", "vmware", "esxi", "proxmox",
                                   "ubiquiti", "meraki", "sonicwall", "watchguard", "aruba",
                                   "ruckus", "f5", "checkpoint", "sophos", "barracuda",
                                   "netgear", "mikrotik", "pfSense", "opnsense"}
                if any(kw in desc_lower for kw in product_keywords):
                    vendor = ipam_desc
                    desc_is_product = True

        # If description wasn't a specific product, fall back to IPAM OS
        if not desc_is_product and ipam_os and ipam_os.lower() not in ("other", "unknown", "n/a", ""):
            vendor = ipam_os

        # Subnet membership (pre-computed during IPAM filtering)
        subnet = ip_matched_subnet.get(ip, "")

        # Monitoring status
        has_elastic = ipam.get("has_elastic", False)
        has_hx = ipam.get("has_hx", False)

        # Alert count
        alert_count = alerts.get("total_alerts", 0)

        # Severity & top techniques/signatures from AlertEnricher output
        severities = alerts.get("severities", {}) or {}
        # Suricata severity is 1=highest..3=lowest; lower number = more severe.
        max_severity = None
        if severities:
            try:
                max_severity = min(int(k) for k in severities.keys())
            except (ValueError, TypeError):
                max_severity = None
        top_signatures = (alerts.get("top_signatures") or [])[:3]

        # Beaconing summary
        beaconing = enrichment.get("beaconing", {}) or {}

        # Hostname (separate from label so the UI can render both)
        hostname = ""
        hostname_source = ""
        dns_hostnames_field = dns.get("hostnames") or []
        if dns_hostnames_field:
            hostname = dns_hostnames_field[0]
            hostname_source = "dns"
        elif dhcp.get("hostname"):
            hostname = dhcp.get("hostname")
            hostname_source = "dhcp"
        elif suggested.get("system_name"):
            hostname = suggested.get("system_name")
            hostname_source = "discovery"

        ipam_name = ipam.get("system_name") or ""
        normalized_names = {value.strip().rstrip(".").lower()
                            for value in (ipam_name, hostname) if value}
        identity_name_discrepancy = len(normalized_names) > 1
        identity_provenance = []
        if ipam_name:
            identity_provenance.append({"source": "manual_ipam", "value": ipam_name})
        if hostname:
            identity_provenance.append({"source": hostname_source, "value": hostname})

        # Source/dest traffic ratio (over connection participation)
        is_src = bool(ip_data.get("is_source"))
        is_dst = bool(ip_data.get("is_dest"))
        if is_src and is_dst:
            src_ratio = 0.5
            dst_ratio = 0.5
        elif is_src:
            src_ratio = 1.0
            dst_ratio = 0.0
        elif is_dst:
            src_ratio = 0.0
            dst_ratio = 1.0
        else:
            src_ratio = 0.0
            dst_ratio = 0.0

        # Risk score (0-100): criticality × 0.4 + alerts × 0.3 + external × 0.15 + beacon × 0.15
        criticality_str = (ipam.get("criticality") or "medium").lower()
        criticality_weight = {"critical": 1.0, "high": 0.75,
                              "medium": 0.5, "low": 0.25}.get(criticality_str, 0.5)
        # Alert risk: scale on max severity (1=>1.0, 2=>0.7, 3=>0.4) × log(count+1)/log(50)
        if max_severity == 1:
            sev_factor = 1.0
        elif max_severity == 2:
            sev_factor = 0.7
        elif max_severity == 3:
            sev_factor = 0.4
        else:
            sev_factor = 0.0
        import math as _math
        alert_risk = sev_factor * min(1.0, _math.log(alert_count + 1) / _math.log(50)) if alert_count else 0.0
        ext_count = external_conn_count.get(ip, 0)
        ext_bytes_v = external_conn_bytes.get(ip, 0)
        if ext_count:
            ext_risk = min(1.0, _math.log(ext_count + 1) / _math.log(500))
        else:
            ext_risk = 0.0
        beacon_risk = float(beaconing.get("max_confidence", 0.0) or 0.0) if beaconing.get("is_beaconing") else 0.0
        risk_score = round(
            (criticality_weight * 0.40 +
             alert_risk * 0.30 +
             ext_risk * 0.15 +
             beacon_risk * 0.15) * 100, 1
        )

        # Listening ports for service identification
        listen_ports = sorted(ip_data["ports"])[:10]

        # MAC address — prefer DHCP (most reliable), then connection profile, then IPAM
        mac_addr = (dhcp.get("mac_address") or conn_profile.get("mac_address")
                    or ipam.get("mac_address") or "")
        mac_vendor_str = mac_vendor  # already resolved above

        # MAC anomalies from connection profile enrichment
        mac_anomalies = conn_profile.get("mac_anomalies") or []

        evidence_sources = ["elasticsearch"]
        if ipam:
            evidence_sources.append("manual_ipam")
        if disc:
            evidence_sources.append("active_scan")
        evidence_confidence = max(
            float(role_confidence or 0.0),
            0.65 if ipam else 0.45,
            0.75 if disc else 0.0,
        )

        # Network classification
        net_status = ip_network_status.get(ip, "external")

        node = {
            "id": ip,
            "label": name or ip,
            "ip": ip,
            "role": role or "unknown",
            "roleConfidence": round(role_confidence, 2),
            "deviceType": device_type,
            "os": os_info,
            "vendor": vendor,
            "subnet": subnet,
            "location": ipam.get("network_location") or subnet_ipam.get("network_location", ""),
            "vlan": ipam.get("vlan") or subnet_ipam.get("vlan"),
            "connections": ip_data["connections"],
            "bytes": ip_data["bytes"],
            "uniqueDests": ip_data.get("unique_dests", 0),
            "listenPorts": listen_ports,
            "hasElastic": has_elastic,
            "hasHx": has_hx,
            "hasSysmon": ipam.get("has_sysmon", False),
            "hasVulnScan": ipam.get("has_vuln_scan", False),
            "hasKtc": ipam.get("has_ktc", False),
            "criticality": ipam.get("criticality", "medium"),
            "securityZone": ipam.get("security_zone", "internal"),
            "alertCount": alert_count,
            "topSignatures": top_signatures,
            "maxSeverity": max_severity,
            "isBeaconing": bool(beaconing.get("is_beaconing")),
            "beaconConfidence": round(float(beaconing.get("max_confidence", 0.0) or 0.0), 2),
            "beaconSuspects": (beaconing.get("suspects") or [])[:3],
            "hostname": hostname,
            "riskScore": risk_score,
            "sourceRatio": src_ratio,
            "destRatio": dst_ratio,
            "inIPAM": bool(ipam),
            "ipamEntryId": ipam.get("id") if ipam else None,
            "_inventoryVersion": ipam.get("topology_inventory_version"),
            "evidenceSources": evidence_sources,
            "evidenceConfidence": round(min(evidence_confidence, 1.0), 2),
            "observedAt": disc.get("last_seen"),
            "firstSeen": disc.get("first_seen"),
            "lastSeen": disc.get("last_seen"),
            "lastActiveScanAt": ipam.get("last_active_scan_at"),
            "scanConfidenceSummary": ipam.get("scan_confidence_summary"),
            "identityProvenance": identity_provenance,
            "identityNameDiscrepancy": identity_name_discrepancy,
            "vulnerabilityScanCoverage": bool(ipam.get("has_vuln_scan", False)),
            "hasDiscovery": bool(disc),
            "networkStatus": net_status,
            "externalConnections": external_conn_count.get(ip, 0),
            "externalBytes": external_conn_bytes.get(ip, 0),
            "macAddress": mac_addr,
            "macVendor": mac_vendor_str,
            "macAnomalies": mac_anomalies,
        }
        nodes.append(node)

    # --- Phase 4: Build link list ---
    links = []
    for edge_data in edges.values():
        source_names = []
        for src_idx in sorted(edge_data.get("source_indices", set())):
            if 0 <= src_idx < len(queried_source_names):
                source_name = queried_source_names[src_idx]
                if source_name:
                    source_names.append(source_name)

        if edge_data.get("logical"):
            evidence_type = "inferred"
            confidence = 0.45
            evidence_sources = ["ipam_gateway_inference"]
        else:
            evidence_type = "aggregated" if len(source_names) > 1 else "observed"
            conn_score = min((edge_data.get("connections", 0) or 0) / 500.0, 1.0)
            byte_score = min((edge_data.get("bytes", 0) or 0) / 1_000_000_000.0, 1.0)
            confidence = min(1.0, 0.35 + (0.45 * conn_score) + (0.20 * byte_score))
            if len(source_names) > 1:
                confidence = min(1.0, confidence + 0.1)
            confidence = round(confidence, 2)
            if source_names:
                evidence_sources = source_names
            elif edge_data.get("supplemental_observed"):
                evidence_sources = ["supplemental_ipam_query"]
            else:
                evidence_sources = []

        link = {
            "source": edge_data["source"],
            "target": edge_data["target"],
            "bytes": edge_data["bytes"],
            "connections": edge_data["connections"],
            "protocols": sorted(edge_data["protocols"]),
            "ports": sorted(edge_data["ports"])[:5],
            "services": sorted(edge_data.get("services", set()))[:5],
            "evidence_type": evidence_type,
            "confidence": confidence,
            "evidence_sources": evidence_sources,
        }
        if edge_data.get("logical"):
            link["logical"] = True
        links.append(link)

    # Sort links by traffic volume desc
    links.sort(key=lambda x: x["bytes"], reverse=True)

    # Add external summary node and edges
    if external_summary_node:
        nodes.append(external_summary_node)
        links.extend(external_summary_edges)

    known_count = sum(1 for n in nodes if n["networkStatus"] == "known")
    discovered_count = sum(1 for n in nodes if n["networkStatus"] == "discovered")
    peer_count = sum(1 for n in nodes if n["networkStatus"] == "peer")

    # Classify observed edges so the UI can filter layers. Anything synthesized or
    # inferred is "logical"; everything else came from real traffic observation.
    for link in links:
        if link.get("logical") or link.get("evidence_type") in (
            "ipam_subnet_inference", "external_summary_aggregation"
        ):
            link.setdefault("layer", "logical")
        else:
            link.setdefault("layer", "traffic")

    # LLDP/CDP adjacency is device self-reported and independent of traffic, so it
    # is merged as its own layer rather than competing with observed edges.
    physical_added = 0
    try:
        physical_links = db_instance.get_physical_links(
            active_only=True,
            observed_start=physical_start,
            observed_end=physical_end,
            global_only=True,
        )
    except Exception as phys_err:
        logger.warning(f"topology: physical link load failed: {phys_err}")
        physical_links = []
    if physical_links:
        entry_ip: Dict[int, str] = {}
        try:
            for entry in db_instance.get_all_ipam_entries_basic(global_only=True) or []:
                net = entry.get("network")
                if net and "/" not in net:
                    entry_ip[entry["id"]] = net
        except Exception as lookup_err:
            logger.warning(f"topology: entry IP lookup failed: {lookup_err}")
        node_ids = {n["id"] for n in nodes}
        skipped_offgraph = 0
        for pl in physical_links:
            src_ip = entry_ip.get(pl.get("src_ipam_entry_id"))
            dst_ip = entry_ip.get(pl.get("dst_ipam_entry_id"))
            if not src_ip or not dst_ip:
                continue
            if src_ip not in node_ids or dst_ip not in node_ids:
                skipped_offgraph += 1
                continue
            links.append({
                "source": src_ip,
                "target": dst_ip,
                "layer": "physical",
                "evidence_type": pl.get("evidence_type"),
                "confidence": float(pl.get("confidence") or 0.9),
                "srcInterface": pl.get("src_interface"),
                "dstInterface": pl.get("dst_interface"),
                "bytes": 0,
                "connections": 0,
                "protocols": [],
                "ports": [],
            })
            physical_added += 1
        logger.info(
            f"topology: merged {physical_added} physical link(s); "
            f"{skipped_offgraph} skipped (endpoint not in current graph)"
        )

    # Apply the node budget to the completed graph, not only the IPAM-only
    # fallback. Keep inventory devices first, then the highest-volume observed
    # peers; drop links whose endpoints were excluded.
    node_count_before_limit = len(nodes)
    link_count_before_limit = len(links)
    nodes, links, truncated = _apply_topology_node_limit(nodes, links, max_nodes)
    if truncated:
        logger.info("Topology: applied node limit %d (from %d nodes)",
                    max_nodes, node_count_before_limit)

    known_count = sum(1 for n in nodes if n.get("networkStatus") == "known")
    discovered_count = sum(1 for n in nodes if n.get("networkStatus") == "discovered")
    peer_count = sum(1 for n in nodes if n.get("networkStatus") == "peer")

    return add_timing_diagnostics({
        "nodes": nodes,
        "links": links,
        "physicalLinkCount": physical_added,
        "time_range": time_range,
        "timestamp": datetime.utcnow().isoformat(),
        "nodeCount": len(nodes),
        "nodeCountBeforeLimit": node_count_before_limit,
        "linkCount": len(links),
        "linkCountBeforeLimit": link_count_before_limit,
        "knownCount": known_count,
        "discoveredCount": discovered_count,
        "peerCount": peer_count,
        "externalFiltered": len(external_ips),
        "ipamSubnets": len(known_subnets),
        "sources_queried": sources_queried,
        "totalHits": total_hits_all,
        "maxNodes": max_nodes,
        "truncated": truncated,
        "nodeCountBeforeLimit": node_count_before_limit,
        "linkCountBeforeLimit": link_count_before_limit,
        "diagnostics": {
            "completeness": (
                "partial" if errors or any(
                    detail.get("partial_failures", 0) for detail in sources_queried
                ) else "truncated" if truncated else "complete"
            ),
            "nodeCountBeforeLimit": node_count_before_limit,
            "linkCountBeforeLimit": link_count_before_limit,
        },
    })
