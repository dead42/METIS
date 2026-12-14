"""Fresh, conservative inventory attribution for topology responses."""
import ipaddress
from datetime import datetime, timezone

from ipam_freshness import trustworthy_observation_time


def _host(value):
    try:
        interface = ipaddress.ip_interface(str(value).strip())
        if interface.network.prefixlen != interface.max_prefixlen:
            return None
        return str(interface.ip)
    except ValueError:
        return None


def bind_layer_inventory_versions(graph, entries):
    """Bind layer nodes to the inventory rows used to construct the graph."""
    versions = {entry.get("id"): entry.get("topology_inventory_version")
                for entry in entries or [] if isinstance(entry, dict)}
    for node in graph.get("nodes", []):
        if isinstance(node, dict) and node.get("kind") == "ipam_entry":
            ids = node.get("ipam_entry_ids")
            if isinstance(ids, list) and len(ids) == 1:
                node["_inventoryVersion"] = versions.get(ids[0])
    return graph


def attach_inventory_observations(graph, entries):
    """Recompute, never reuse graph-supplied inventory observation annotations."""
    if not isinstance(graph, dict):
        return graph
    by_ip = {}
    for entry in entries or []:
        if not isinstance(entry, dict):
            continue
        ip = _host(entry.get("network"))
        if ip:
            by_ip.setdefault(ip, []).append(entry)
    for node in graph.get("nodes", []):
        if not isinstance(node, dict):
            continue
        node.pop("inventoryObservation", None)
        version = node.pop("_inventoryVersion", None)
        if node.get("kind") == "ipam_entry":
            ip = _host(node.get("network"))
            ids = node.get("ipam_entry_ids")
            entry_id = ids[0] if isinstance(ids, list) and len(ids) == 1 else None
            location = None
        else:
            ip = _host(node.get("ip"))
            entry_id = node.get("ipamEntryId")
            location = node.get("location")
        rows = by_ip.get(ip, [])
        if len(rows) != 1 or isinstance(entry_id, bool) or entry_id is None:
            continue
        entry = rows[0]
        current_location = entry.get("network_location")
        if (not isinstance(version, str) or not version
                or version != entry.get("topology_inventory_version")
                or entry.get("id") != entry_id or not isinstance(current_location, str)
                or not current_location.strip()
                or (node.get("kind") != "ipam_entry" and location != current_location)):
            continue
        last = entry.get("last_observed_at")
        if isinstance(last, datetime):
            if last.tzinfo is None or last.utcoffset() is None:
                continue
            last = last.astimezone(timezone.utc).isoformat()
        if last is not None:
            parsed = trustworthy_observation_time(last)
            if parsed is None:
                continue
            last = parsed.isoformat()
        node["inventoryObservation"] = {
            "entryId": entry_id, "lastObservedAt": last,
            "provenance": "ipam_inventory_observation",
        }
    return graph


def strip_snapshot_observations(graph):
    """Snapshots contain no durable identity binding or verified event provenance."""
    if not isinstance(graph, dict):
        return graph
    for node in graph.get("nodes", []):
        if isinstance(node, dict):
            node.pop("inventoryObservation", None)
            node.pop("_inventoryVersion", None)
    for link in graph.get("links", []):
        if isinstance(link, dict):
            link.pop("linkObservation", None)
    return graph
