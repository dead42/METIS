"""Read-only projections for the IPAM Topology Lab preview."""

from __future__ import annotations

import ipaddress
from typing import Any, Dict, Iterable, List


VALID_TOPOLOGY_LAYERS = {"l1", "l2", "l3", "l4", "l7"}
PHYSICAL_EVIDENCE_TYPES = {"lldp", "cdp", "config", "manual"}
L2_INFERRED_EVIDENCE_TYPES = {"arp", "arp_inferred", "fdb", "fdb_inferred", "l2_inferred"}
OBSERVED_TRAFFIC_EVIDENCE_TYPES = {
    "aggregated", "conn", "flow", "flow_observed", "netflow", "observed", "suricata", "traffic", "zeek",
}
COMMON_SERVICE_NAMES = {
    22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 110: "pop3", 143: "imap",
    443: "https", 445: "smb", 502: "modbus", 1433: "mssql", 3306: "mysql", 3389: "rdp",
    5432: "postgresql", 6379: "redis", 8080: "http-alt", 27017: "mongodb",
}


def _matches_link_layer(link: Dict[str, Any], layer: str) -> bool:
    """Keep L1 confirmed and let L2 include only switching-level inference."""
    evidence_type = str(link.get("evidence_type") or "").lower()
    link_layer = str(link.get("link_layer") or "").lower()
    if evidence_type == "routing" or link_layer in {"l3", "routing", "logical"}:
        return False
    if layer == "l1":
        if evidence_type in L2_INFERRED_EVIDENCE_TYPES:
            return False
        if link_layer:
            return link_layer in {"l1", "physical"}
        return evidence_type in PHYSICAL_EVIDENCE_TYPES
    if link_layer:
        return link_layer in {"l1", "l2", "physical", "switching"}
    return evidence_type in PHYSICAL_EVIDENCE_TYPES | L2_INFERRED_EVIDENCE_TYPES


def _as_float(value: Any, default: float) -> float:
    try:
        return round(float(value), 2)
    except (TypeError, ValueError):
        return default


def _entry_node(entry: Dict[str, Any]) -> Dict[str, Any]:
    entry_id = entry.get("id")
    network = str(entry.get("network") or "")
    return {
        "id": f"entry:{entry_id}",
        "label": entry.get("system_name") or network or f"IPAM entry {entry_id}",
        "kind": "ipam_entry",
        "ipam_entry_ids": [entry_id] if entry_id is not None else [],
        "network": network or None,
        "device_type": entry.get("device_type"),
        "vlan": entry.get("vlan"),
        "source": "ipam",
        "evidence_type": "ipam_inventory",
        "provenance": "ipam_inventory",
        "confidence": 1.0,
        "first_seen": entry.get("created_at"),
        "last_seen": entry.get("updated_at"),
    }


def _link_endpoints(link: Dict[str, Any], entry_by_id: Dict[Any, Dict[str, Any]]) -> tuple[str | None, str | None]:
    source_id = link.get("src_ipam_entry_id", link.get("source_ipam_entry_id"))
    target_id = link.get("dst_ipam_entry_id", link.get("target_ipam_entry_id"))
    source = entry_by_id.get(source_id)
    target = entry_by_id.get(target_id)
    return (
        f"entry:{source_id}" if source else None,
        f"entry:{target_id}" if target else None,
    )


def _physical_graph(entries: List[Dict[str, Any]], physical_links: Iterable[Dict[str, Any]], interfaces: Iterable[Dict[str, Any]], layer: str) -> tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    entry_by_id = {entry.get("id"): entry for entry in entries}
    vlans_by_entry: Dict[Any, set[Any]] = {}
    for interface in interfaces:
        entry_id = interface.get("parent_entry_id", interface.get("ipam_entry_id"))
        vlan = interface.get("vlan")
        if entry_id is not None and vlan is not None:
            vlans_by_entry.setdefault(entry_id, set()).add(vlan)
    nodes: Dict[str, Dict[str, Any]] = {}
    links: List[Dict[str, Any]] = []
    for index, physical in enumerate(physical_links):
        if not _matches_link_layer(physical, layer):
            continue
        source, target = _link_endpoints(physical, entry_by_id)
        if not source or not target or source == target:
            continue
        nodes[source] = _entry_node(entry_by_id[physical.get("src_ipam_entry_id", physical.get("source_ipam_entry_id"))])
        nodes[target] = _entry_node(entry_by_id[physical.get("dst_ipam_entry_id", physical.get("target_ipam_entry_id"))])
        source_evidence = physical.get("evidence_type") or "physical_link"
        is_l2 = layer == "l2"
        source_entry_id = physical.get("src_ipam_entry_id", physical.get("source_ipam_entry_id"))
        target_entry_id = physical.get("dst_ipam_entry_id", physical.get("target_ipam_entry_id"))
        source_vlans = vlans_by_entry.get(source_entry_id, set())
        target_vlans = vlans_by_entry.get(target_entry_id, set())
        shared_vlans = sorted(source_vlans & target_vlans) or sorted(source_vlans | target_vlans)
        links.append({
            "id": f"{layer}:{source}:{target}:{source_evidence}:{index}",
            "source": source,
            "target": target,
            "label": " <-> ".join(filter(None, [physical.get("src_interface"), physical.get("dst_interface")])),
            "ipam_entry_ids": [physical.get("src_ipam_entry_id", physical.get("source_ipam_entry_id")), physical.get("dst_ipam_entry_id", physical.get("target_ipam_entry_id"))],
            "source_evidence": source_evidence,
            "evidence_type": "l2_physical_adjacency" if is_l2 else source_evidence,
            "confidence": min(_as_float(physical.get("confidence"), 0.6), 0.8) if is_l2 else _as_float(physical.get("confidence"), 0.6),
            "first_seen": physical.get("first_seen"),
            "last_seen": physical.get("last_seen"),
            "inferred": is_l2,
            "interface_labels": {
                "source": physical.get("src_interface"),
                "target": physical.get("dst_interface"),
            },
            "vlan_context": shared_vlans if is_l2 else [],
        })
    return list(nodes.values()), links


def _topology_candidate_graph(entries: List[Dict[str, Any]], candidates: Iterable[Dict[str, Any]]) -> tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    entry_by_id = {entry.get("id"): entry for entry in entries}
    entry_by_id_text = {str(entry_id): entry for entry_id, entry in entry_by_id.items() if entry_id is not None}
    nodes: Dict[str, Dict[str, Any]] = {}
    links: List[Dict[str, Any]] = []
    for candidate in candidates:
        evidence = candidate.get("evidence") or {}
        if isinstance(evidence, str):
            try:
                import json
                evidence = json.loads(evidence)
            except (TypeError, ValueError):
                evidence = {}
        if not isinstance(evidence, dict):
            continue
        local_entry_id = evidence.get("local_entry_id")
        entry = entry_by_id_text.get(str(local_entry_id))
        if not entry or candidate.get("id") is None:
            continue
        local_entry_id = entry.get("id")
        entry_node_id = f"entry:{local_entry_id}"
        candidate_node_id = f"candidate:{candidate['id']}"
        protocol = str(evidence.get("protocol") or "topology").lower()
        candidate_name = candidate.get("name") or candidate.get("host") or f"Candidate {candidate['id']}"
        candidate_evidence = {
            "protocol": protocol,
            "local_entry_id": local_entry_id,
            "local_port": evidence.get("local_port"),
            "remote_port": evidence.get("remote_port"),
            "unresolved_reason": "neighbor_not_found_in_ipam",
        }
        nodes[entry_node_id] = _entry_node(entry)
        nodes[candidate_node_id] = {
            "id": candidate_node_id,
            "label": candidate_name,
            "kind": "unresolved_neighbor",
            "ipam_entry_ids": [],
            "source": "topology_candidate",
            "evidence_type": protocol,
            "provenance": "topology_candidate",
            "evidence": candidate_evidence,
            "confidence": _as_float(candidate.get("confidence"), 0.7),
            "first_seen": candidate.get("first_seen"),
            "last_seen": candidate.get("last_seen"),
            "device_type": candidate.get("device_type"),
            "network": candidate.get("host") or None,
        }
        links.append({
            "id": f"l1:candidate:{candidate['id']}",
            "source": entry_node_id,
            "target": candidate_node_id,
            "label": " <-> ".join(filter(None, [evidence.get("local_port"), evidence.get("remote_port")])),
            "ipam_entry_ids": [local_entry_id],
            "source_evidence": "topology_candidate",
            "evidence_type": protocol,
            "provenance": "topology_candidate",
            "evidence": candidate_evidence,
            "confidence": _as_float(candidate.get("confidence"), 0.7),
            "first_seen": candidate.get("first_seen"),
            "last_seen": candidate.get("last_seen"),
            "inferred": True,
            "dashed": True,
        })
    return list(nodes.values()), links


def _entry_for_topology_node(node_id: Any, entries_by_id: Dict[str, Dict[str, Any]], entries_by_network: Dict[str, Dict[str, Any]]) -> Dict[str, Any] | None:
    value = str(node_id or "")
    return entries_by_id.get(value) or entries_by_network.get(value)


def _evidence_values(value: Any) -> set[str]:
    if isinstance(value, str):
        return {value.lower()}
    if isinstance(value, (list, tuple, set)):
        return {str(item).lower() for item in value if item}
    return set()


def _traffic_links(entries: List[Dict[str, Any]], topology: Dict[str, Any], entries_by_id: Dict[str, Dict[str, Any]] | None = None, entries_by_network: Dict[str, Dict[str, Any]] | None = None) -> List[Dict[str, Any]]:
    entries_by_id = entries_by_id or {str(entry.get("id")): entry for entry in entries if entry.get("id") is not None}
    entries_by_network = entries_by_network or {str(entry.get("network")): entry for entry in entries if entry.get("network")}
    projected: List[Dict[str, Any]] = []
    for index, link in enumerate(topology.get("links") or []):
        layer = str(link.get("layer") or link.get("link_layer") or "").lower()
        evidence_type = str(link.get("evidence_type") or "").lower()
        source_evidence = (
            _evidence_values(link.get("evidence_sources"))
            | _evidence_values(link.get("source_evidence"))
        )
        explicitly_observed = bool(link.get("observed") or link.get("traffic_observed"))
        approved_evidence = evidence_type in OBSERVED_TRAFFIC_EVIDENCE_TYPES or bool(
            source_evidence & OBSERVED_TRAFFIC_EVIDENCE_TYPES
        )
        if layer != "traffic" and not (approved_evidence and (explicitly_observed or evidence_type in OBSERVED_TRAFFIC_EVIDENCE_TYPES)):
            continue
        source = _entry_for_topology_node(link.get("source"), entries_by_id, entries_by_network)
        target = _entry_for_topology_node(link.get("target"), entries_by_id, entries_by_network)
        if not source or not target or source.get("id") == target.get("id"):
            continue
        evidence_type = link.get("evidence_type") or "observed_traffic"
        projected.append({
            "id": f"l4:entry:{source['id']}:entry:{target['id']}:{evidence_type}:{index}",
            "source": f"entry:{source['id']}",
            "target": f"entry:{target['id']}",
            "label": ", ".join(link.get("services") or link.get("protocols") or []),
            "ipam_entry_ids": [source["id"], target["id"]],
            "source_evidence": link.get("evidence_sources") or [],
            "evidence_type": evidence_type,
            "confidence": _as_float(link.get("confidence"), 0.4),
            "first_seen": link.get("first_seen"),
            "last_seen": link.get("last_seen") or topology.get("timestamp"),
            "connections": link.get("connections", 0),
            "bytes": link.get("bytes", 0),
            "protocols": link.get("protocols") or [],
            "ports": link.get("ports") or [],
            "services": link.get("services") or [],
            "inferred": False,
        })
    return projected


def _scan_ports(entry: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Normalize persisted active-scan port records without inventing peers."""
    raw_ports = entry.get("discovered_open_ports") or []
    if isinstance(raw_ports, dict):
        raw_ports = raw_ports.get("ports") or raw_ports.get("open_ports") or []
    if not isinstance(raw_ports, list):
        return []
    summary = entry.get("scan_confidence_summary") or {}
    ports: List[Dict[str, Any]] = []
    for raw_port in raw_ports:
        details = raw_port if isinstance(raw_port, dict) else {}
        value = details.get("port", details.get("number", raw_port))
        try:
            port = int(value)
        except (TypeError, ValueError):
            continue
        if not 1 <= port <= 65535:
            continue
        protocol = str(details.get("protocol") or "tcp").lower()
        service = details.get("service") or details.get("service_name") or COMMON_SERVICE_NAMES.get(port)
        summary_details = summary.get(str(port), summary.get(port, {})) if isinstance(summary, dict) else {}
        if isinstance(summary_details, dict):
            service = service or summary_details.get("service") or summary_details.get("service_name")
        ports.append({"port": port, "protocol": protocol, "service": service or f"port-{port}"})
    return sorted({(item["port"], item["protocol"], item["service"]): item for item in ports}.values(), key=lambda item: (item["port"], item["protocol"]))


def _scan_service_projection(entries: List[Dict[str, Any]], layer: str) -> tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    service_nodes: Dict[str, Dict[str, Any]] = {}
    links: List[Dict[str, Any]] = []
    for entry in entries:
        entry_id = entry.get("id")
        if entry_id is None:
            continue
        entry_node_id = f"entry:{entry_id}"
        for scan_port in _scan_ports(entry):
            service_key = f"{scan_port['protocol']}/{scan_port['port']}"
            service_id = f"scan-service:{service_key}"
            service_node = service_nodes.setdefault(service_id, {
                "id": service_id, "label": f"{scan_port['service']} ({service_key})", "kind": "scanned_service",
                "ipam_entry_ids": [], "source": "active_scan", "evidence_type": "scan_observed",
                "provenance": "inferred_service_exposure", "confidence": 0.7, "inferred": True,
            })
            if entry_id not in service_node["ipam_entry_ids"]:
                service_node["ipam_entry_ids"].append(entry_id)
            links.append({
                "id": f"{layer}:scan:{entry_id}:{service_key}", "source": entry_node_id, "target": service_id,
                "label": f"Scan observed {scan_port['protocol'].upper()} {scan_port['port']}",
                "ipam_entry_ids": [entry_id], "source_evidence": "active_scan", "evidence_type": "scan_observed",
                "provenance": "inferred_service_exposure", "confidence": 0.7,
                "first_seen": entry.get("last_active_scan_at"), "last_seen": entry.get("last_active_scan_at"),
                "protocols": [scan_port["protocol"]], "ports": [scan_port["port"]],
                "services": [scan_port["service"]], "inferred": True,
            })
    return list(service_nodes.values()), links


def _l3_graph(entries: List[Dict[str, Any]], physical_links: Iterable[Dict[str, Any]]) -> tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    nodes: Dict[str, Dict[str, Any]] = {}
    links: List[Dict[str, Any]] = []
    subnets_by_network: Dict[tuple[int, int, int], tuple[int, Dict[str, Any], ipaddress.IPv4Network | ipaddress.IPv6Network]] = {}
    prefix_lengths: Dict[int, List[int]] = {4: [], 6: []}
    for index, entry in enumerate(entries):
        network = str(entry.get("network") or "")
        if "/" in network:
            try:
                subnet = ipaddress.ip_network(network, strict=False)
            except ValueError:
                continue
            canonical_network = subnet.with_prefixlen
            subnet_node = _entry_node(entry)
            subnet_node.update({"id": f"subnet:{canonical_network}", "kind": "subnet", "label": entry.get("system_name") or network})
            nodes[subnet_node["id"]] = subnet_node
            key = (subnet.version, subnet.prefixlen, int(subnet.network_address))
            if key not in subnets_by_network:
                subnets_by_network[key] = (index, entry, subnet)
                prefix_lengths[subnet.version].append(subnet.prefixlen)
    for version in prefix_lengths:
        prefix_lengths[version].sort()
    for entry in entries:
        network = str(entry.get("network") or "")
        if not network or "/" in network:
            continue
        try:
            address = ipaddress.ip_address(network)
        except ValueError:
            continue
        matching = []
        for prefix in prefix_lengths[address.version]:
            key = (address.version, prefix, int(ipaddress.ip_network(f"{address}/{prefix}", strict=False).network_address))
            subnet_record = subnets_by_network.get(key)
            if subnet_record:
                matching.append(subnet_record)
        if not matching:
            continue
        _, subnet_entry, subnet = min(matching, key=lambda record: record[0])
        node = _entry_node(entry)
        nodes[node["id"]] = node
        canonical_network = subnet.with_prefixlen
        links.append({
            "id": f"l3:{node['id']}:subnet:{canonical_network}", "source": node["id"], "target": f"subnet:{canonical_network}",
            "label": "IPAM subnet membership", "ipam_entry_ids": [entry.get("id"), subnet_entry.get("id")],
            "source_evidence": "ipam", "evidence_type": "ipam_subnet_membership", "confidence": 0.95,
            "first_seen": entry.get("created_at"), "last_seen": entry.get("updated_at"), "inferred": False,
        })
    entry_by_id = {entry.get("id"): entry for entry in entries}
    for index, physical in enumerate(physical_links):
        if physical.get("evidence_type") != "routing":
            continue
        source, target = _link_endpoints(physical, entry_by_id)
        if not source or not target:
            continue
        for endpoint in (source, target):
            entry_id = int(endpoint.split(":", 1)[1])
            nodes.setdefault(endpoint, _entry_node(entry_by_id[entry_id]))
        links.append({
            "id": f"l3:routing:{index}", "source": source, "target": target,
            "label": "Observed routing adjacency", "ipam_entry_ids": [int(source.split(":", 1)[1]), int(target.split(":", 1)[1])],
            "source_evidence": "routing", "evidence_type": "routing", "confidence": _as_float(physical.get("confidence"), 0.7),
            "first_seen": physical.get("first_seen"), "last_seen": physical.get("last_seen"), "inferred": False,
        })
    return list(nodes.values()), links


# Human-readable intake bucket labels, mirroring the Topology Lab "Evidence &
# Intake" card. Each projected node/link is attributed to exactly one bucket so
# the counts sum to the number of evidence-bearing entities rather than double
# counting entities that carry several evidence hints.
_INTAKE_BUCKETS = ("import", "discovery", "scan", "config", "other")
_INTAKE_BUCKET_LABELS = {
    "import": "Excel / CSV import",
    "discovery": "Passive discovery",
    "scan": "Active scan + SNMP",
    "config": "Managed-device / config",
    "other": "Other evidence",
}


def _intake_bucket(*values: Any) -> str:
    """Classify one entity's evidence hints into a single intake bucket."""
    tokens = " ".join(str(value).lower() for value in values if value)
    if any(term in tokens for term in ("import", "excel", "csv", "ipam", "inventory", "manual")):
        return "import"
    if any(term in tokens for term in ("candidate", "passive", "discovery", "lldp", "cdp")):
        return "discovery"
    if any(term in tokens for term in ("scan", "snmp", "probe", "zeek", "traffic", "observed")):
        return "scan"
    if any(term in tokens for term in ("config", "managed", "routing", "subnet", "fdb", "arp")):
        return "config"
    return "other"


def _evidence_breakdown(nodes: Iterable[Dict[str, Any]], links: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Aggregate projected entities into ordered intake buckets for the panel."""
    counts: Dict[str, int] = {bucket: 0 for bucket in _INTAKE_BUCKETS}
    for entity in [*nodes, *links]:
        bucket = _intake_bucket(
            entity.get("source_evidence"),
            entity.get("source"),
            entity.get("provenance"),
            entity.get("evidence_type"),
        )
        counts[bucket] += 1
    return [
        {"bucket": bucket, "label": _INTAKE_BUCKET_LABELS[bucket], "count": counts[bucket]}
        for bucket in _INTAKE_BUCKETS
        if counts[bucket]
    ]


def build_layered_topology(
    layer: str,
    entries: Iterable[Dict[str, Any]],
    physical_links: Iterable[Dict[str, Any]],
    interfaces: Iterable[Dict[str, Any]],
    topology: Dict[str, Any] | None = None,
    topology_candidates: Iterable[Dict[str, Any]] = (),
) -> Dict[str, Any]:
    """Create one stable, evidence-bearing graph projection without writes."""
    if layer not in VALID_TOPOLOGY_LAYERS:
        raise ValueError(f"Unsupported topology layer: {layer}")
    entry_list = list(entries or [])
    physical_list = list(physical_links or [])
    candidate_list = list(topology_candidates or [])
    topology = topology or {}
    entries_by_id: Dict[str, Dict[str, Any]] = {}
    entries_by_network: Dict[str, Dict[str, Any]] = {}
    for entry in entry_list:
        if entry.get("id") is not None:
            entries_by_id.setdefault(str(entry["id"]), entry)
        if entry.get("network"):
            entries_by_network.setdefault(str(entry["network"]), entry)
    traffic_links = _traffic_links(entry_list, topology, entries_by_id, entries_by_network) if layer in {"l4", "l7"} else []
    if layer in {"l1", "l2"}:
        nodes, links = _physical_graph(entry_list, physical_list, interfaces, layer)
        if layer == "l1":
            candidate_nodes, candidate_links = _topology_candidate_graph(entry_list, candidate_list)
            existing_node_ids = {item["id"] for item in nodes}
            nodes.extend(node for node in candidate_nodes if node["id"] not in existing_node_ids)
            links.extend(candidate_links)
        message = (
            "L2 is an approximation from persisted LLDP/CDP adjacency, the bridge MAC forwarding table (FDB), and interface/VLAN metadata."
            if layer == "l2" else "Physical links are sourced from persisted LLDP, CDP, configuration, or related link evidence. Unresolved LLDP/CDP neighbors are shown as dashed topology candidates and are not confirmed IPAM links."
        )
    elif layer == "l3":
        nodes, links = _l3_graph(entry_list, physical_list)
        message = "Routing uses IPAM subnet membership and persisted routing adjacency where available."
    elif layer == "l4":
        links = traffic_links
        if links:
            node_ids = {endpoint for link in links for endpoint in (link["source"], link["target"])}
            nodes = [_entry_node(entry) for entry in entry_list if f"entry:{entry.get('id')}" in node_ids]
            message = "Observed service transport pairs are shown from traffic evidence; scan exposure is not communication."
        else:
            scan_nodes, scan_links = _scan_service_projection(entry_list, layer)
            nodes = [_entry_node(entry) for entry in entry_list] + scan_nodes
            links = scan_links
            message = "Traffic evidence is unavailable; IPAM inventory and active-scan service exposure are shown without host-to-host communication edges."
    else:
        service_nodes: Dict[str, Dict[str, Any]] = {}
        links = []
        entry_by_id = {entry.get("id"): entry for entry in entry_list}
        for traffic in traffic_links:
            observed_services = traffic.get("services") or [f"{protocol}/{port}" for protocol in traffic.get("protocols", []) for port in traffic.get("ports", [])]
            for service in observed_services:
                service_id = f"service:{service}"
                service_node = service_nodes.setdefault(service_id, {
                    "id": service_id, "label": service, "kind": "observed_service", "ipam_entry_ids": traffic["ipam_entry_ids"],
                    "source": "topology", "evidence_type": "observed_service_metadata", "confidence": traffic["confidence"],
                    "first_seen": traffic["first_seen"], "last_seen": traffic["last_seen"], "source_evidence": traffic["source_evidence"],
                })
                service_node["ipam_entry_ids"] = sorted({*service_node["ipam_entry_ids"], *traffic["ipam_entry_ids"]})
                service_node["source_evidence"] = sorted({
                    *service_node["source_evidence"], *traffic["source_evidence"]
                })
                service_node["confidence"] = max(service_node["confidence"], traffic["confidence"])
                seen_times = [value for value in (service_node["first_seen"], traffic["first_seen"]) if value]
                service_node["first_seen"] = min(seen_times) if seen_times else None
                seen_times = [value for value in (service_node["last_seen"], traffic["last_seen"]) if value]
                service_node["last_seen"] = max(seen_times) if seen_times else None
                links.append({
                    "id": f"l7:{traffic['id']}:{service}", "source": traffic["source"], "target": service_id,
                    "label": "Observed service use", "ipam_entry_ids": traffic["ipam_entry_ids"],
                    "source_evidence": traffic["source_evidence"], "evidence_type": "inferred_application_dependency",
                    "confidence": round(traffic["confidence"] * 0.7, 2), "first_seen": traffic["first_seen"],
                    "last_seen": traffic["last_seen"], "inferred": True,
                })
        scan_nodes, scan_links = _scan_service_projection(entry_list, layer)
        service_nodes.update({node["id"]: node for node in scan_nodes})
        links.extend(scan_links)
        entry_ids = {entry_id for node in service_nodes.values() for entry_id in node["ipam_entry_ids"]}
        observed_traffic = bool(traffic_links)
        nodes = [_entry_node(entry_by_id[entry_id]) for entry_id in entry_ids if entry_id in entry_by_id]
        if not observed_traffic:
            nodes = [_entry_node(entry) for entry in entry_list]
        nodes += list(service_nodes.values())
        message = (
            "Application dependencies are conservative inferences from observed service metadata; no dependency is shown without traffic evidence."
            if observed_traffic else
            "Traffic evidence is unavailable; active-scan service exposure is shown as inferred and does not claim application communication."
        )
    return {
        "layer": layer,
        "nodes": nodes,
        "links": links,
        "meta": {
            "read_only": True,
            "node_count": len(nodes),
            "link_count": len(links),
            "evidence_status": (
                "observed_traffic" if layer in {"l4", "l7"} and traffic_links
                else "scan_derived_exposure" if layer in {"l4", "l7"} and any(_scan_ports(entry) for entry in entry_list)
                else "inventory_only" if layer == "l4"
                else "inferred" if layer in {"l2", "l7"}
                else "observed_with_unresolved_candidates" if layer == "l1" and any(link.get("source_evidence") == "topology_candidate" for link in links)
                else "observed_or_inventory"
            ),
            "message": message,
            "empty_state": {
                "l1": "Run topology discovery with LLDP/CDP enabled or add managed physical links.",
                "l2": "Collect interface/VLAN, LLDP/CDP, and MAC forwarding-table (FDB) data from managed switches, and ensure learned MACs map to IPAM entries.",
                "l3": "Add IPAM subnet and host entries or collect routing adjacency from managed devices.",
                "l4": "Traffic is unavailable; IPAM inventory remains visible and active-scan ports represent exposure, not communication.",
                "l7": "Traffic is unavailable; active-scan services are inferred exposure and do not represent application dependencies.",
            }[layer],
            "interface_records_considered": len(list(interfaces or [])),
            "evidence_breakdown": _evidence_breakdown(nodes, links),
        },
    }