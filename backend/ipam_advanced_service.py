"""
IPAM advanced workflows service.

This module provides orchestration for:
- config upload/pull snapshots
- active scan job lifecycle (real TCP-probe + SNMP engine, not a placeholder)
- interface-level physical topology views

Active scanning only ever probes hosts that are already present in the IPAM
inventory (never arbitrary internet ranges), keeping it repo-safe while still
being a real network operation instead of synthetic scaffold data.
"""

from __future__ import annotations

import ipaddress
import logging
import re
import socket
import ssl
import time
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

import httpx
from ipam_dhcp_identity import normalize_dhcp_mac
from ipam_scan_snapshot import scan_inventory_snapshot

logger = logging.getLogger(__name__)
from cryptography import x509
from cryptography.x509.oid import NameOID

from scan_level_config import (
    ACTIVE_SCAN_AUTO_APPLY_THRESHOLD,
    build_ipam_identity_update_from_scan_result,
    compute_next_run_at,
    evidence_for_probe,
)

# Minimal fast sweep, available via methods_json.port_profile = "fast".
# 161 (SNMP) is UDP, not TCP — it is probed separately via a real SNMPv2c GET.
FAST_PROBE_PORTS = [21, 22, 23, 25, 53, 80, 135, 139, 443, 445, 3306, 3389,
                    5432, 8080, 8443, 9100]
# Default sweep: databases, management planes, and OT/ICS services included so
# analysts get maximum service visibility without opting in.
COMMON_PROBE_PORTS = sorted(set(FAST_PROBE_PORTS + [
    110, 143, 465, 502, 587, 623, 993, 995, 1433, 1521, 2049, 3268, 5000, 5900,
    5985, 5986, 6379, 8000, 8006, 9200, 11211, 27017,
]))
EXTENDED_PROBE_PORTS = COMMON_PROBE_PORTS
# Ports where a plaintext HTTP request yields a genuine "Server:" banner.
HTTP_BANNER_PORTS = {80, 8080, 8000, 5000}
# Safety cap so a broad subnet/device_type scope can never turn into a runaway scan.
# 256 comfortably covers a full /24 sweep (254 usable hosts) in one job.
MAX_TARGETS_PER_JOB = 256

# Minimal SNMPv2c OIDs used for unauthenticated (community-string) identity lookup.
SNMP_SYSDESCR_OID = "1.3.6.1.2.1.1.1.0"
SNMP_SYSOBJECTID_OID = "1.3.6.1.2.1.1.2.0"
SNMP_SYSUPTIME_OID = "1.3.6.1.2.1.1.3.0"
SNMP_SYSNAME_OID = "1.3.6.1.2.1.1.5.0"
SNMP_DEFAULT_COMMUNITY = "public"
SNMP_PORT = 161

# PDU types. GETNEXT/GETBULK drive table walks; plain GET only reads scalars.
SNMP_PDU_GET = 0xA0
SNMP_PDU_GETNEXT = 0xA1
SNMP_PDU_GETBULK = 0xA5

# Hard ceilings so a malformed agent can never spin a walk forever.
SNMP_WALK_MAX_ROWS = 512
SNMP_WALK_MAX_REQUESTS = 96

# LLDP-MIB (IEEE 802.1AB) — vendor-neutral neighbor discovery.
LLDP_REM_CHASSIS_ID = "1.0.8802.1.1.2.1.4.1.1.5"
LLDP_REM_PORT_ID = "1.0.8802.1.1.2.1.4.1.1.7"
LLDP_REM_PORT_DESC = "1.0.8802.1.1.2.1.4.1.1.8"
LLDP_REM_SYS_NAME = "1.0.8802.1.1.2.1.4.1.1.9"
LLDP_REM_SYS_DESC = "1.0.8802.1.1.2.1.4.1.1.10"
LLDP_LOC_PORT_ID = "1.0.8802.1.1.2.1.3.7.1.3"

# CISCO-CDP-MIB — Cisco neighbor discovery.
CDP_CACHE_ADDRESS = "1.3.6.1.4.1.9.9.23.1.2.1.1.4"
CDP_CACHE_DEVICE_ID = "1.3.6.1.4.1.9.9.23.1.2.1.1.6"
CDP_CACHE_DEVICE_PORT = "1.3.6.1.4.1.9.9.23.1.2.1.1.7"
CDP_CACHE_PLATFORM = "1.3.6.1.4.1.9.9.23.1.2.1.1.8"

# IF-MIB — interface inventory, state, and 64-bit counters.
IF_DESCR = "1.3.6.1.2.1.2.2.1.2"
IF_TYPE = "1.3.6.1.2.1.2.2.1.3"
IF_SPEED = "1.3.6.1.2.1.2.2.1.5"
IF_PHYS_ADDRESS = "1.3.6.1.2.1.2.2.1.6"
IF_ADMIN_STATUS = "1.3.6.1.2.1.2.2.1.7"
IF_OPER_STATUS = "1.3.6.1.2.1.2.2.1.8"
IF_NAME = "1.3.6.1.2.1.31.1.1.1.1"
IF_HIGH_SPEED = "1.3.6.1.2.1.31.1.1.1.15"
IF_ALIAS = "1.3.6.1.2.1.31.1.1.1.18"
IF_HC_IN_OCTETS = "1.3.6.1.2.1.31.1.1.1.6"
IF_HC_OUT_OCTETS = "1.3.6.1.2.1.31.1.1.1.10"

# BRIDGE-MIB — MAC forwarding database, maps learned MACs to bridge ports.
DOT1D_TP_FDB_PORT = "1.3.6.1.2.1.17.4.3.1.2"
DOT1D_BASE_PORT_IFINDEX = "1.3.6.1.2.1.17.1.4.1.2"

# IP-MIB ipNetToMediaPhysAddress — authoritative IP<->MAC from L3 devices.
IP_NET_TO_MEDIA_PHYS = "1.3.6.1.2.1.4.22.1.2"

# IP-FORWARD-MIB / RFC1213 next hops for real L3 adjacency.
IP_CIDR_ROUTE_NEXT_HOP = "1.3.6.1.2.1.4.24.4.1.4"
IP_ROUTE_NEXT_HOP = "1.3.6.1.2.1.4.21.1.7"

IF_ADMIN_OPER_STATUS_MAP = {1: "up", 2: "down", 3: "testing", 4: "unknown", 5: "dormant",
                            6: "notPresent", 7: "lowerLayerDown"}

# Enterprise-number prefixes (RFC1155 private enterprises) for common vendors,
# used to identify hardware from sysObjectID when sysDescr doesn't spell it out.
SNMP_VENDOR_OID_PREFIXES = {
    "1.3.6.1.4.1.9.": "Cisco",
    "1.3.6.1.4.1.2636.": "Juniper",
    "1.3.6.1.4.1.311.": "Microsoft",
    "1.3.6.1.4.1.11.": "HP",
    "1.3.6.1.4.1.674.": "Dell",
    "1.3.6.1.4.1.6027.": "Extreme Networks",
    "1.3.6.1.4.1.14988.": "MikroTik",
    "1.3.6.1.4.1.8072.": "Net-SNMP (Linux)",
}


def _snmp_vendor_from_object_id(object_id: str) -> Optional[str]:
    if not object_id:
        return None
    for prefix, vendor in SNMP_VENDOR_OID_PREFIXES.items():
        if object_id.startswith(prefix):
            return vendor
    return None


def _match_known_os(version_text: str, platform: Optional[str] = None) -> str:
    """Map a device-reported version string onto the IPAM OS vocabulary."""
    text = (version_text or "").lower()
    platform = (platform or "").lower()
    if platform == "esxi" or "esxi" in text or "vmware" in text:
        return "Vsphere"
    if platform == "panos" or "pan-os" in text or "palo alto" in text:
        return "Palo Alto"
    if "nx-os" in text or platform == "cisco_nxos":
        return "Cisco NX-OS"
    if "ios-xe" in text or "ios xe" in text:
        return "Cisco IOS-XE"
    if "ios" in text or platform == "cisco_ios":
        return "Cisco IOS"
    if "junos" in text:
        return "Junos"
    if "fortios" in text:
        return "FortiOS"
    if "arista" in text or "eos" in text:
        return "Arista EOS"
    if "pfsense" in text or "opnsense" in text or "freebsd" in text or platform == "pfsense":
        return "Other"
    if "openwrt" in text or "linux" in text or platform == "glinet":
        return "Linux"
    if "windows" in text:
        return "Windows"
    return "Other"


# Postgres text/JSONB columns hard-reject NUL bytes (and other C0 control chars
# tend to be junk/binary noise); scanned banners, hostnames, and cert CNs can
# contain them, so every decoded string is sanitized right at the source.
_CONTROL_CHAR_TABLE = {i: None for i in range(0, 32) if i not in (9, 10, 13)}


def _sanitize_text(value: Optional[str]) -> Optional[str]:
    if not value:
        return value
    return value.translate(_CONTROL_CHAR_TABLE)


class _RateLimiter:
    """Thread-safe token bucket limiting probe attempts per second.

    Shared across a job's worker pool so a profile's rate_limit_per_second is
    actually enforced instead of being bounded only by target/concurrency caps.
    """

    def __init__(self, rate_per_second: float):
        self.rate = max(0.5, float(rate_per_second))
        self.capacity = max(1.0, self.rate)
        self.tokens = self.capacity
        self.last_check = time.monotonic()
        self.lock = threading.Lock()

    def acquire(self) -> None:
        with self.lock:
            now = time.monotonic()
            elapsed = now - self.last_check
            self.last_check = now
            self.tokens = min(self.capacity, self.tokens + elapsed * self.rate)
            if self.tokens < 1:
                wait_time = (1 - self.tokens) / self.rate
                self.tokens = 0
            else:
                self.tokens -= 1
                wait_time = 0
        if wait_time > 0:
            time.sleep(wait_time)


def _snmp_encode_length(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    encoded = bytearray()
    while length > 0:
        encoded.insert(0, length & 0xFF)
        length >>= 8
    return bytes([0x80 | len(encoded)]) + bytes(encoded)


def _snmp_encode_integer(value: int) -> bytes:
    body = value.to_bytes((max(value.bit_length(), 1) + 8) // 8, "big", signed=True) if value else b"\x00"
    return b"\x02" + _snmp_encode_length(len(body)) + body


def _snmp_encode_octet_string(value: bytes) -> bytes:
    return b"\x04" + _snmp_encode_length(len(value)) + value


def _snmp_encode_null() -> bytes:
    return b"\x05\x00"


def _snmp_encode_oid_subid(n: int) -> bytes:
    if n == 0:
        return b"\x00"
    chunks = []
    while n > 0:
        chunks.insert(0, n & 0x7F)
        n >>= 7
    for i in range(len(chunks) - 1):
        chunks[i] |= 0x80
    return bytes(chunks)


def _snmp_encode_oid(oid: str) -> bytes:
    parts = [int(x) for x in oid.strip(".").split(".")]
    body = bytes([parts[0] * 40 + parts[1]])
    for p in parts[2:]:
        body += _snmp_encode_oid_subid(p)
    return b"\x06" + _snmp_encode_length(len(body)) + body


def _snmp_encode_sequence(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + _snmp_encode_length(len(body)) + body


def _snmp_build_get_request(community: str, oids: List[str], request_id: int,
                            pdu_type: int = SNMP_PDU_GET, max_repetitions: int = 0) -> bytes:
    """Build a minimal SNMPv2c request PDU. Stdlib-only BER encoding, no pysnmp dependency."""
    varbinds = b"".join(
        _snmp_encode_sequence(0x30, _snmp_encode_oid(oid) + _snmp_encode_null()) for oid in oids
    )
    if pdu_type == SNMP_PDU_GETBULK:
        # GETBULK reuses the error-status/error-index slots as non-repeaters/max-repetitions.
        counters = _snmp_encode_integer(0) + _snmp_encode_integer(max_repetitions)
    else:
        counters = _snmp_encode_integer(0) + _snmp_encode_integer(0)
    pdu_body = (
        _snmp_encode_integer(request_id)
        + counters
        + _snmp_encode_sequence(0x30, varbinds)
    )
    pdu = _snmp_encode_sequence(pdu_type, pdu_body)
    message_body = (
        _snmp_encode_integer(1)  # version: 1 == SNMPv2c
        + _snmp_encode_octet_string(community.encode("utf-8", errors="ignore"))
        + pdu
    )
    return _snmp_encode_sequence(0x30, message_body)


def _snmp_read_tlv(data: bytes, offset: int) -> Tuple[int, bytes, int]:
    tag = data[offset]
    offset += 1
    length_byte = data[offset]
    offset += 1
    if length_byte & 0x80:
        num_len_bytes = length_byte & 0x7F
        length = int.from_bytes(data[offset:offset + num_len_bytes], "big")
        offset += num_len_bytes
    else:
        length = length_byte
    value = data[offset:offset + length]
    offset += length
    return tag, value, offset


def _snmp_decode_oid(data: bytes) -> str:
    if not data:
        return ""
    first = data[0]
    parts = [first // 40, first % 40]
    n = 0
    for b in data[1:]:
        n = (n << 7) | (b & 0x7F)
        if not (b & 0x80):
            parts.append(n)
            n = 0
    return ".".join(str(p) for p in parts)


def _snmp_parse_varbinds(data: bytes) -> List[Tuple[str, int, bytes]]:
    """Parse a SNMPv2c response into ordered (oid, tag, raw_value) tuples.

    Order and raw bytes both matter: walks need the last OID to request the next
    row, and identifiers like LLDP chassis IDs are binary MACs that must not be
    lossily decoded as text.
    """
    _, message_body, _ = _snmp_read_tlv(data, 0)
    pos = 0
    _, _, pos = _snmp_read_tlv(message_body, pos)  # version
    _, _, pos = _snmp_read_tlv(message_body, pos)  # community
    _, pdu_body, pos = _snmp_read_tlv(message_body, pos)  # response PDU

    ppos = 0
    _, _, ppos = _snmp_read_tlv(pdu_body, ppos)  # request-id
    _, _, ppos = _snmp_read_tlv(pdu_body, ppos)  # error-status
    _, _, ppos = _snmp_read_tlv(pdu_body, ppos)  # error-index
    _, varbind_list_body, ppos = _snmp_read_tlv(pdu_body, ppos)

    varbinds: List[Tuple[str, int, bytes]] = []
    vpos = 0
    while vpos < len(varbind_list_body):
        _, vb_body, vpos = _snmp_read_tlv(varbind_list_body, vpos)
        bpos = 0
        _, oid_val, bpos = _snmp_read_tlv(vb_body, bpos)
        val_tag, val_val, bpos = _snmp_read_tlv(vb_body, bpos)
        varbinds.append((_snmp_decode_oid(oid_val), val_tag, val_val))
    return varbinds


def _snmp_decode_value(tag: int, raw: bytes) -> Any:
    if tag == 0x04:  # OCTET STRING
        return _sanitize_text(raw.decode(errors="ignore"))
    if tag == 0x06:  # OBJECT IDENTIFIER
        return _snmp_decode_oid(raw)
    if tag in (0x02, 0x41, 0x42, 0x43, 0x46):  # INTEGER / Counter / Gauge / TimeTicks / Counter64
        return int.from_bytes(raw, "big", signed=(tag == 0x02))
    if tag == 0x40:  # IpAddress
        return ".".join(str(b) for b in raw) if len(raw) == 4 else raw.hex()
    return raw.hex()


def _snmp_format_mac(raw: bytes) -> Optional[str]:
    if len(raw) != 6:
        return None
    return ":".join(f"{b:02X}" for b in raw)


def _snmp_octets_to_display(raw: bytes) -> str:
    """Render an OCTET STRING that may hold either text or a binary MAC."""
    mac = _snmp_format_mac(raw)
    if mac and not all(32 <= b < 127 for b in raw):
        return mac
    text = _sanitize_text(raw.decode(errors="ignore"))
    return (text or "").strip() or (mac or raw.hex())


def _snmp_parse_response(data: bytes) -> Dict[str, Any]:
    """Parse a minimal SNMPv2c GetResponse PDU into {oid: value}."""
    return {oid: _snmp_decode_value(tag, raw) for oid, tag, raw in _snmp_parse_varbinds(data)}


def _snmp_get(ip: str, community: str, oids: List[str], timeout: float) -> Dict[str, Any]:
    """Best-effort unauthenticated SNMPv2c GET. Returns {} on any failure/timeout."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        request_id = int(time.time()) & 0x7FFFFFFF
        packet = _snmp_build_get_request(community, oids, request_id)
        sock.sendto(packet, (ip, SNMP_PORT))
        data, _ = sock.recvfrom(4096)
        return _snmp_parse_response(data)
    except Exception:
        return {}
    finally:
        sock.close()


def _snmp_walk(ip: str, community: str, base_oid: str, timeout: float,
               rate_limiter: Optional["_RateLimiter"] = None,
               max_rows: int = SNMP_WALK_MAX_ROWS) -> List[Tuple[str, int, bytes]]:
    """Walk an SNMP table subtree via GETBULK, returning (oid, tag, raw) rows.

    Best-effort: any timeout or malformed response returns whatever was collected
    so a partially responsive agent still yields usable topology data.
    """
    results: List[Tuple[str, int, bytes]] = []
    prefix = base_oid.rstrip(".") + "."
    current = base_oid
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        for _ in range(SNMP_WALK_MAX_REQUESTS):
            if rate_limiter:
                rate_limiter.acquire()
            request_id = int(time.time() * 1000) & 0x7FFFFFFF
            packet = _snmp_build_get_request(
                community, [current], request_id, SNMP_PDU_GETBULK, max_repetitions=25
            )
            sock.sendto(packet, (ip, SNMP_PORT))
            data, _ = sock.recvfrom(65535)
            varbinds = _snmp_parse_varbinds(data)
            if not varbinds:
                break
            advanced = False
            for oid, tag, raw in varbinds:
                # 0x80/0x81/0x82 = noSuchObject / noSuchInstance / endOfMibView
                if tag in (0x80, 0x81, 0x82) or not oid.startswith(prefix):
                    return results
                results.append((oid, tag, raw))
                current = oid
                advanced = True
                if len(results) >= max_rows:
                    return results
            if not advanced:
                break
    except Exception:
        return results
    finally:
        sock.close()
    return results


def _snmp_walk_map(ip: str, community: str, base_oid: str, timeout: float,
                   rate_limiter: Optional["_RateLimiter"] = None) -> Dict[str, Any]:
    """Walk a table and return {row_index_suffix: decoded_value}."""
    prefix = base_oid.rstrip(".") + "."
    return {
        oid[len(prefix):]: _snmp_decode_value(tag, raw)
        for oid, tag, raw in _snmp_walk(ip, community, base_oid, timeout, rate_limiter)
    }


def _snmp_walk_raw_map(ip: str, community: str, base_oid: str, timeout: float,
                       rate_limiter: Optional["_RateLimiter"] = None) -> Dict[str, bytes]:
    """Walk a table and return {row_index_suffix: raw_octets} for binary identifiers."""
    prefix = base_oid.rstrip(".") + "."
    return {
        oid[len(prefix):]: raw
        for oid, tag, raw in _snmp_walk(ip, community, base_oid, timeout, rate_limiter)
    }


def _collect_interfaces(ip: str, community: str, timeout: float,
                        rate_limiter: Optional["_RateLimiter"] = None) -> Dict[str, Dict[str, Any]]:
    """Collect IF-MIB interface inventory keyed by ifIndex."""
    descrs = _snmp_walk_map(ip, community, IF_DESCR, timeout, rate_limiter)
    if not descrs:
        return {}
    names = _snmp_walk_map(ip, community, IF_NAME, timeout, rate_limiter)
    aliases = _snmp_walk_map(ip, community, IF_ALIAS, timeout, rate_limiter)
    admin = _snmp_walk_map(ip, community, IF_ADMIN_STATUS, timeout, rate_limiter)
    oper = _snmp_walk_map(ip, community, IF_OPER_STATUS, timeout, rate_limiter)
    high_speed = _snmp_walk_map(ip, community, IF_HIGH_SPEED, timeout, rate_limiter)
    speed = _snmp_walk_map(ip, community, IF_SPEED, timeout, rate_limiter)
    phys = _snmp_walk_raw_map(ip, community, IF_PHYS_ADDRESS, timeout, rate_limiter)
    in_octets = _snmp_walk_map(ip, community, IF_HC_IN_OCTETS, timeout, rate_limiter)
    out_octets = _snmp_walk_map(ip, community, IF_HC_OUT_OCTETS, timeout, rate_limiter)

    interfaces: Dict[str, Dict[str, Any]] = {}
    for ifindex, descr in descrs.items():
        name = (names.get(ifindex) or descr or "").strip()
        if not name:
            continue
        # ifHighSpeed is already Mbps; ifSpeed is bits/sec and only used as a fallback.
        mbps = high_speed.get(ifindex)
        if not mbps:
            raw_speed = speed.get(ifindex)
            mbps = int(raw_speed / 1_000_000) if isinstance(raw_speed, int) and raw_speed else None
        interfaces[ifindex] = {
            "ifindex": int(ifindex) if str(ifindex).isdigit() else None,
            "interface_name": name,
            "description": (aliases.get(ifindex) or descr or None),
            "admin_status": IF_ADMIN_OPER_STATUS_MAP.get(admin.get(ifindex)),
            "oper_status": IF_ADMIN_OPER_STATUS_MAP.get(oper.get(ifindex)),
            "speed_mbps": mbps if isinstance(mbps, int) and mbps > 0 else None,
            "mac_address": _snmp_format_mac(phys.get(ifindex, b"")),
            "in_octets": in_octets.get(ifindex),
            "out_octets": out_octets.get(ifindex),
        }
    return interfaces


def _collect_lldp_neighbors(ip: str, community: str, timeout: float,
                            rate_limiter: Optional["_RateLimiter"] = None) -> List[Dict[str, Any]]:
    """Collect LLDP remote neighbors (vendor-neutral physical adjacency)."""
    sys_names = _snmp_walk_map(ip, community, LLDP_REM_SYS_NAME, timeout, rate_limiter)
    if not sys_names:
        return []
    port_ids = _snmp_walk_raw_map(ip, community, LLDP_REM_PORT_ID, timeout, rate_limiter)
    port_descs = _snmp_walk_map(ip, community, LLDP_REM_PORT_DESC, timeout, rate_limiter)
    chassis_ids = _snmp_walk_raw_map(ip, community, LLDP_REM_CHASSIS_ID, timeout, rate_limiter)
    sys_descs = _snmp_walk_map(ip, community, LLDP_REM_SYS_DESC, timeout, rate_limiter)
    local_ports = _snmp_walk_raw_map(ip, community, LLDP_LOC_PORT_ID, timeout, rate_limiter)

    neighbors = []
    for suffix, remote_name in sys_names.items():
        # lldpRem* index is timeMark.lldpRemLocalPortNum.lldpRemIndex
        parts = suffix.split(".")
        local_port_num = parts[1] if len(parts) >= 2 else None
        local_raw = local_ports.get(local_port_num, b"") if local_port_num else b""
        neighbors.append({
            "local_port": _snmp_octets_to_display(local_raw) if local_raw else None,
            "local_port_num": local_port_num,
            "remote_system": (remote_name or "").strip() or None,
            "remote_port": _snmp_octets_to_display(port_ids.get(suffix, b"")) or port_descs.get(suffix),
            "remote_chassis_id": _snmp_octets_to_display(chassis_ids.get(suffix, b"")),
            "remote_sys_desc": sys_descs.get(suffix),
            "protocol": "lldp",
        })
    return neighbors


def _collect_cdp_neighbors(ip: str, community: str, timeout: float,
                           rate_limiter: Optional["_RateLimiter"] = None,
                           interfaces: Optional[Dict[str, Dict[str, Any]]] = None) -> List[Dict[str, Any]]:
    """Collect CDP cache entries (Cisco physical adjacency)."""
    device_ids = _snmp_walk_map(ip, community, CDP_CACHE_DEVICE_ID, timeout, rate_limiter)
    if not device_ids:
        return []
    device_ports = _snmp_walk_map(ip, community, CDP_CACHE_DEVICE_PORT, timeout, rate_limiter)
    platforms = _snmp_walk_map(ip, community, CDP_CACHE_PLATFORM, timeout, rate_limiter)
    addresses = _snmp_walk_raw_map(ip, community, CDP_CACHE_ADDRESS, timeout, rate_limiter)

    neighbors = []
    for suffix, remote_name in device_ids.items():
        # cdpCache* index is cdpCacheIfIndex.cdpCacheDeviceIndex
        ifindex = suffix.split(".")[0]
        local_name = None
        if interfaces and ifindex in interfaces:
            local_name = interfaces[ifindex].get("interface_name")
        raw_addr = addresses.get(suffix, b"")
        remote_ip = ".".join(str(b) for b in raw_addr) if len(raw_addr) == 4 else None
        neighbors.append({
            "local_port": local_name,
            "local_port_num": ifindex,
            "remote_system": (remote_name or "").strip() or None,
            "remote_port": device_ports.get(suffix),
            "remote_platform": platforms.get(suffix),
            "remote_ip": remote_ip,
            "protocol": "cdp",
        })
    return neighbors


def _collect_arp_table(ip: str, community: str, timeout: float,
                       rate_limiter: Optional["_RateLimiter"] = None) -> List[Dict[str, Any]]:
    """Collect ipNetToMediaPhysAddress (authoritative IP<->MAC from an L3 device)."""
    entries = []
    for suffix, raw in _snmp_walk_raw_map(ip, community, IP_NET_TO_MEDIA_PHYS, timeout, rate_limiter).items():
        # Index is ifIndex.a.b.c.d
        parts = suffix.split(".")
        if len(parts) < 5:
            continue
        mac = _snmp_format_mac(raw)
        if not mac:
            continue
        entries.append({
            "ifindex": parts[0],
            "ip": ".".join(parts[1:5]),
            "mac": mac,
        })
    return entries


def _collect_fdb(ip: str, community: str, timeout: float,
                 rate_limiter: Optional["_RateLimiter"] = None) -> List[Dict[str, Any]]:
    """Collect the bridge MAC forwarding database, mapping learned MACs to ports."""
    fdb = _snmp_walk_map(ip, community, DOT1D_TP_FDB_PORT, timeout, rate_limiter)
    if not fdb:
        return []
    port_to_ifindex = _snmp_walk_map(ip, community, DOT1D_BASE_PORT_IFINDEX, timeout, rate_limiter)
    entries = []
    for suffix, bridge_port in fdb.items():
        octets = suffix.split(".")
        if len(octets) != 6:
            continue
        try:
            mac = ":".join(f"{int(o):02X}" for o in octets)
        except ValueError:
            continue
        entries.append({
            "mac": mac,
            "bridge_port": bridge_port,
            "ifindex": port_to_ifindex.get(str(bridge_port)),
        })
    return entries


def _collect_routes(ip: str, community: str, timeout: float,
                    rate_limiter: Optional["_RateLimiter"] = None) -> List[Dict[str, Any]]:
    """Collect routing next hops for real L3 adjacency."""
    routes = _snmp_walk_map(ip, community, IP_CIDR_ROUTE_NEXT_HOP, timeout, rate_limiter)
    if not routes:
        routes = _snmp_walk_map(ip, community, IP_ROUTE_NEXT_HOP, timeout, rate_limiter)
    entries = []
    for suffix, next_hop in routes.items():
        if not next_hop or next_hop == "0.0.0.0":
            continue
        entries.append({
            "destination": suffix.split(".")[0:4] and ".".join(suffix.split(".")[0:4]),
            "next_hop": next_hop,
        })
    return entries


# Unauthenticated UDP identity services. These are the best hostname/model source
# for Windows, IoT, printers, and consumer gear that expose nothing over TCP.
NETBIOS_PORT = 137
MDNS_PORT = 5353
SSDP_PORT = 1900

# NetBIOS node-status query for the wildcard name "*" (first-level encoded).
_NETBIOS_WILDCARD_NAME = b"CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
# NetBIOS suffix 0x20 = File Server Service, 0x00 = Workstation.
_NETBIOS_USEFUL_SUFFIXES = {0x00, 0x20}


def _validate_netbios_response(data: bytes, peer, target: str):
    """Validate sender, transaction, answer type, and all name boundaries."""
    try:
        if (ipaddress.ip_address(peer[0]) != ipaddress.ip_address(target)
                or peer[1] != NETBIOS_PORT or len(data) < 57
                or data[:2] != b"\x82\x28"):
            return None
        flags = int.from_bytes(data[2:4], "big")
        if not flags & 0x8000 or flags & 0x7a0f or data[4:8] != b"\x00\x00\x00\x01":
            return None
        # This parser only accepts an uncompressed NetBIOS answer name.
        if (data[12:46] != b"\x20" + _NETBIOS_WILDCARD_NAME + b"\x00"
                or data[46:50] != b"\x00\x21\x00\x01"):
            return None
        length = int.from_bytes(data[54:56], "big")
        end = 56 + length
        if length < 1:
            return None
        mac_offset = 57 + 18 * data[56]
        if end > len(data) or mac_offset > end:
            return None
        return mac_offset, end
    except (ValueError, TypeError, IndexError):
        return None


def _netbios_mac_observation(data: bytes, peer, target: str, observed_at: str):
    """Extract an unauthenticated, corroborative NBSTAT unit ID."""
    bounds = _validate_netbios_response(data, peer, target)
    if not bounds:
        return None
    mac_offset, end = bounds
    if mac_offset + 6 > end:
        return None
    try:
        mac = normalize_dhcp_mac(data[mac_offset:mac_offset + 6].hex())
        if not mac:
            return None
        return {"source": "netbios_nbstat", "trust": "unauthenticated_corroborative",
                "mac_address": mac, "observed_at": observed_at}
    except (ValueError, TypeError, IndexError):
        return None


def _probe_netbios(ip: str, timeout: float) -> Dict[str, Any]:
    """NetBIOS node status request — yields Windows hostname and workgroup."""
    packet = (
        b"\x82\x28"          # transaction id
        b"\x00\x00"          # flags: query
        b"\x00\x01"          # qdcount
        b"\x00\x00\x00\x00\x00\x00"
        b"\x20" + _NETBIOS_WILDCARD_NAME + b"\x00"
        b"\x00\x21"          # type NBSTAT
        b"\x00\x01"          # class IN
    )
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(packet, (ip, NETBIOS_PORT))
        data, peer = sock.recvfrom(2048)
        observed_at = datetime.now(timezone.utc).isoformat()
        bounds = _validate_netbios_response(data, peer, ip)
        if not bounds:
            return {}
        names_end, _ = bounds
        # Header(12) + encoded name(34) + type/class/ttl/rdlength(10) = 56, then name count.
        offset = 56
        name_count = data[offset]
        offset += 1
        names = []
        for _ in range(name_count):
            if offset + 18 > names_end:
                return {}
            raw_name = data[offset:offset + 15].decode(errors="ignore").strip()
            suffix = data[offset + 15]
            flags = int.from_bytes(data[offset + 16:offset + 18], "big")
            is_group = bool(flags & 0x8000)
            offset += 18
            if raw_name:
                names.append({"name": _sanitize_text(raw_name), "suffix": suffix, "group": is_group})
        hostname = next(
            (n["name"] for n in names if not n["group"] and n["suffix"] in _NETBIOS_USEFUL_SUFFIXES),
            None,
        )
        workgroup = next((n["name"] for n in names if n["group"]), None)
        result: Dict[str, Any] = {}
        if hostname:
            result["hostname"] = hostname
        if workgroup:
            result["workgroup"] = workgroup
        if names:
            result["names"] = names[:10]
        observation = _netbios_mac_observation(data, peer, ip, observed_at)
        if observation:
            result["mac_observation"] = observation
        return result
    except Exception:
        return {}
    finally:
        sock.close()


def _probe_mdns(ip: str, timeout: float) -> Dict[str, Any]:
    """Unicast mDNS service enumeration — reveals device class for Apple/IoT/printers."""
    query_name = b"\x09_services\x07_dns-sd\x04_udp\x05local\x00"
    packet = (
        b"\x00\x00"          # transaction id (0 for mDNS)
        b"\x00\x00"          # flags: standard query
        b"\x00\x01"          # qdcount
        b"\x00\x00\x00\x00\x00\x00"
        + query_name
        + b"\x00\x0c"        # type PTR
        + b"\x00\x01"        # class IN
    )
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(packet, (ip, MDNS_PORT))
        data, _ = sock.recvfrom(4096)
        # Rather than fully decoding DNS name compression, extract readable service
        # labels: this is a fingerprint hint, not an authoritative record.
        services = set()
        # DNS wire format is length-prefixed, so "_ipp._tcp" appears as
        # b"\x04_ipp\x04_tcp" — the separator is a length byte, not a dot.
        for match in re.finditer(rb"_([a-zA-Z0-9\-]{2,20})[\x01-\x3f]_(tcp|udp)", data):
            services.add(f"_{match.group(1).decode(errors='ignore')}._{match.group(2).decode(errors='ignore')}")
        return {"services": sorted(services)[:15]} if services else {}
    except Exception:
        return {}
    finally:
        sock.close()


def _probe_ssdp(ip: str, timeout: float) -> Dict[str, Any]:
    """SSDP M-SEARCH — the SERVER header usually names the OS and product."""
    request = (
        "M-SEARCH * HTTP/1.1\r\n"
        "HOST: 239.255.255.250:1900\r\n"
        'MAN: "ssdp:discover"\r\n'
        "MX: 1\r\n"
        "ST: ssdp:all\r\n\r\n"
    ).encode()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(request, (ip, SSDP_PORT))
        data, _ = sock.recvfrom(4096)
        text = data.decode(errors="ignore")
        result: Dict[str, Any] = {}
        server = re.search(r"^SERVER:\s*(.+)$", text, re.MULTILINE | re.IGNORECASE)
        if server:
            result["server"] = _sanitize_text(server.group(1).strip())[:200]
        model = re.search(r"^X-.*MODEL.*:\s*(.+)$", text, re.MULTILINE | re.IGNORECASE)
        if model:
            result["model"] = _sanitize_text(model.group(1).strip())[:200]
        return result
    except Exception:
        return {}
    finally:
        sock.close()


def _probe_http_fingerprint(ip: str, port: int, timeout: float) -> Dict[str, Any]:
    """Fetch page title and favicon hash — a strong device-model fingerprint."""
    import hashlib

    scheme = "https" if port in (443, 8443) else "http"
    base = f"{scheme}://{ip}:{port}"
    result: Dict[str, Any] = {}
    try:
        with httpx.Client(verify=False, timeout=timeout, follow_redirects=True) as client:
            try:
                resp = client.get(base)
                server = resp.headers.get("server")
                if server:
                    result["server"] = _sanitize_text(server)[:200]
                title = re.search(r"<title[^>]*>(.*?)</title>", resp.text, re.IGNORECASE | re.DOTALL)
                if title:
                    cleaned = _sanitize_text(re.sub(r"\s+", " ", title.group(1)).strip())
                    if cleaned:
                        result["title"] = cleaned[:200]
            except Exception:
                pass
            try:
                fav = client.get(f"{base}/favicon.ico")
                if fav.status_code == 200 and fav.content:
                    result["favicon_md5"] = hashlib.md5(fav.content).hexdigest()
            except Exception:
                pass
    except Exception:
        return result
    return result


def _dns_ptr_lookup(ip: str) -> Optional[str]:
    """Best-effort reverse DNS lookup. Stdlib has no per-call timeout for this, but
    it runs inside the shared worker pool so a slow resolver only ties up one thread."""
    try:
        hostname, _, _ = socket.gethostbyaddr(ip)
        return _sanitize_text(hostname.strip()) or None
    except Exception:
        return None


def _tls_cert_details(ip: str, port: int, timeout: float) -> Dict[str, Any]:
    """Read TLS certificate metadata via an unverified handshake — metadata only,
    never used to trust the connection (cert validation is intentionally skipped)."""
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=ip) as ssock:
                der = ssock.getpeercert(binary_form=True)
                tls_version = ssock.version()
        if not der:
            return {}
        cert = x509.load_der_x509_certificate(der)
        cn_attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        issuer_attrs = cert.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)
        sans: List[str] = []
        try:
            ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
            sans = [_sanitize_text(n) for n in ext.value.get_values_for_type(x509.DNSName)]
        except Exception:
            sans = []
        return {
            "common_name": _sanitize_text(cn_attrs[0].value) if cn_attrs else None,
            "issuer": _sanitize_text(issuer_attrs[0].value) if issuer_attrs else None,
            "san_dns": sans[:20],
            "not_valid_after": cert.not_valid_after_utc.isoformat() if hasattr(cert, "not_valid_after_utc") else None,
            "serial": format(cert.serial_number, "x"),
            "tls_version": tls_version,
        }
    except Exception:
        return {}


def _tls_cert_common_name(ip: str, timeout: float) -> Optional[str]:
    """Certificate CN only, used as an identity signal."""
    return _tls_cert_details(ip, 443, timeout).get("common_name")



class IPAMAdvancedService:
    def __init__(self, db_handler):
        self.db = db_handler

    def collect_topology_data(self, ipam_entry_id: int, ip: str, community: str,
                              timeout: float, rate_limiter: Optional["_RateLimiter"] = None) -> Dict[str, Any]:
        """Walk SNMP topology tables for one device and persist interfaces + physical links.

        Returns a summary of what was collected so the scan job can report counts.
        Every stage is independently guarded: a device that exposes ifTable but not
        LLDP still yields useful interface inventory."""
        summary = {"interfaces": 0, "lldp_neighbors": 0, "cdp_neighbors": 0,
                   "arp_entries": 0, "fdb_entries": 0, "routes": 0, "links_written": 0}

        try:
            interfaces = _collect_interfaces(ip, community, timeout, rate_limiter)
        except Exception as e:
            logger.warning(f"[topology] interface collection failed for {ip}: {e}")
            interfaces = {}

        # MAC counts per interface come from the bridge FDB, so collect it before
        # writing interface rows to avoid a second update pass.
        try:
            fdb = _collect_fdb(ip, community, timeout, rate_limiter)
        except Exception as e:
            logger.warning(f"[topology] FDB collection failed for {ip}: {e}")
            fdb = []
        mac_counts: Dict[str, int] = {}
        for row in fdb:
            key = str(row.get("ifindex"))
            if key and key != "None":
                mac_counts[key] = mac_counts.get(key, 0) + 1
        summary["fdb_entries"] = len(fdb)

        for ifindex, iface in interfaces.items():
            if self.db.upsert_interface_enriched(
                ipam_entry_id=ipam_entry_id,
                interface_name=iface["interface_name"],
                ifindex=iface.get("ifindex"),
                description=iface.get("description"),
                admin_status=iface.get("admin_status"),
                oper_status=iface.get("oper_status"),
                speed_mbps=iface.get("speed_mbps"),
                mac_count=mac_counts.get(str(ifindex)),
                in_octets=iface.get("in_octets"),
                out_octets=iface.get("out_octets"),
            ):
                summary["interfaces"] += 1

        try:
            lldp = _collect_lldp_neighbors(ip, community, timeout, rate_limiter)
        except Exception as e:
            logger.warning(f"[topology] LLDP collection failed for {ip}: {e}")
            lldp = []
        try:
            cdp = _collect_cdp_neighbors(ip, community, timeout, rate_limiter, interfaces)
        except Exception as e:
            logger.warning(f"[topology] CDP collection failed for {ip}: {e}")
            cdp = []
        summary["lldp_neighbors"] = len(lldp)
        summary["cdp_neighbors"] = len(cdp)

        if lldp or cdp:
            resolver = self._build_entry_resolver()
            for neighbor in lldp + cdp:
                if self._persist_neighbor_link(ipam_entry_id, neighbor, resolver):
                    summary["links_written"] += 1

        # The bridge forwarding table is switching-layer evidence. Normalize the SNMP
        # rows (mac/bridge_port/ifindex) into the shape _persist_fdb_links expects and
        # record L2 adjacency for every MAC that resolves to a known IPAM entry.
        if fdb:
            ifname_by_index = {
                str(ifindex): iface.get("interface_name")
                for ifindex, iface in interfaces.items()
            }
            normalized_fdb = [
                {
                    "mac": row.get("mac"),
                    "interface": ifname_by_index.get(str(row.get("ifindex")))
                    or f"ifIndex-{row.get('ifindex')}"
                    if row.get("ifindex") is not None
                    else f"bridge-port-{row.get('bridge_port')}",
                    "vlan": None,
                    "type": "dynamic",
                }
                for row in fdb
            ]
            fdb_resolver = self._build_entry_resolver()
            fdb_links = self._persist_fdb_links(ipam_entry_id, normalized_fdb, fdb_resolver)
            summary["links_written"] += fdb_links

        try:
            arp = _collect_arp_table(ip, community, timeout, rate_limiter)
        except Exception as e:
            logger.warning(f"[topology] ARP collection failed for {ip}: {e}")
            arp = []
        summary["arp_entries"] = len(arp)
        if arp:
            self.db.batch_update_ipam_mac_addresses([(a["ip"], a["mac"]) for a in arp])

        try:
            routes = _collect_routes(ip, community, timeout, rate_limiter)
        except Exception as e:
            logger.warning(f"[topology] route collection failed for {ip}: {e}")
            routes = []
        summary["routes"] = len(routes)
        if routes:
            route_resolver = self._build_entry_resolver()
            route_links = self._persist_route_links(ipam_entry_id, routes, route_resolver, source="snmp")
            summary["links_written"] += route_links

        logger.info(
            f"[topology] {ip} collected: {summary['interfaces']} interfaces, "
            f"{summary['lldp_neighbors']} LLDP, {summary['cdp_neighbors']} CDP, "
            f"{summary['arp_entries']} ARP, {summary['fdb_entries']} FDB, "
            f"{summary['routes']} routes, {summary['links_written']} links written"
        )
        return summary

    def _build_entry_resolver(self) -> Dict[str, Dict[str, int]]:
        """Build name/IP/MAC lookup maps so neighbor reports can be tied to IPAM entries."""
        by_name: Dict[str, int] = {}
        by_ip: Dict[str, int] = {}
        by_mac: Dict[str, int] = {}
        try:
            for entry in self.db.get_all_ipam_entries_basic() or []:
                entry_id = entry.get("id")
                if not entry_id:
                    continue
                network = (entry.get("network") or "").strip()
                if network and "/" not in network:
                    by_ip[network] = entry_id
                name = (entry.get("system_name") or "").strip().lower()
                if name:
                    by_name[name] = entry_id
                    # LLDP often reports an FQDN where IPAM stores a short hostname.
                    by_name.setdefault(name.split(".")[0], entry_id)
                mac = (entry.get("mac_address") or "").strip().upper()
                if mac:
                    by_mac[mac] = entry_id
        except Exception as e:
            logger.warning(f"[topology] entry resolver build failed: {e}")
        return {"by_name": by_name, "by_ip": by_ip, "by_mac": by_mac}

    def _persist_neighbor_link(self, local_entry_id: int, neighbor: Dict[str, Any],
                               resolver: Dict[str, Dict[str, int]]) -> bool:
        """Resolve a discovered neighbor to an IPAM entry and store the physical link."""
        remote_name = (neighbor.get("remote_system") or "").strip()
        remote_ip = (neighbor.get("remote_ip") or "").strip()
        chassis = (neighbor.get("remote_chassis_id") or "").strip().upper()
        protocol = neighbor.get("protocol", "lldp")

        # CDP reports cdpCacheDeviceId, which is frequently a serial number (e.g.
        # "SN3000-K30-1") rather than a hostname. Matching a CDP neighbor by name or
        # chassis alone can silently cross-link the wrong device, so for CDP we only
        # accept an IP-verified match. Everything else is retained as a candidate.
        is_cdp = str(protocol).lower() == "cdp"

        remote_id = None
        if remote_ip:
            remote_id = resolver["by_ip"].get(remote_ip)
        if not remote_id and remote_name and not is_cdp:
            lowered = remote_name.lower()
            remote_id = resolver["by_name"].get(lowered) or resolver["by_name"].get(lowered.split(".")[0])
        if not remote_id and chassis and not is_cdp:
            remote_id = resolver["by_mac"].get(chassis)

        # Unresolvable neighbors are still real, but there is no second endpoint to
        # link to yet; retain them as onboarding candidates rather than a dangling link.
        if not remote_id or remote_id == local_entry_id:
            if remote_ip:
                remote_platform = str(neighbor.get("remote_platform") or "")
                inferred_type = "Router" if any(token in remote_platform.lower() for token in ("router", "firewall", "gateway")) else "Switch"
                self.db.upsert_ipam_device_candidate(
                    host=remote_ip,
                    name=remote_name or remote_ip,
                    device_type=inferred_type,
                    platform_hint=remote_platform or None,
                    confidence=0.7,
                    source="topology_neighbor",
                    evidence={
                        "protocol": protocol,
                        "local_entry_id": local_entry_id,
                        "local_port": neighbor.get("local_port"),
                        "remote_port": neighbor.get("remote_port"),
                        "remote_chassis_id": neighbor.get("remote_chassis_id"),
                    },
                )
            return False

        local_port = neighbor.get("local_port") or f"ifIndex-{neighbor.get('local_port_num')}"
        remote_port = neighbor.get("remote_port") or "unknown"
        return bool(self.db.upsert_physical_link(
            src_ipam_entry_id=local_entry_id,
            src_interface=str(local_port)[:200],
            dst_ipam_entry_id=remote_id,
            dst_interface=str(remote_port)[:200],
            evidence_type=protocol,
            # Neighbor protocols are device self-reported adjacency: highly reliable.
            confidence=0.95,
            active=True,
            metadata={
                "remote_system": remote_name,
                "remote_platform": neighbor.get("remote_platform"),
                "remote_sys_desc": neighbor.get("remote_sys_desc"),
                "remote_chassis_id": neighbor.get("remote_chassis_id"),
            },
        ))

    def _persist_fdb_links(self, local_entry_id: int, mac_table: List[Dict[str, Any]],
                           resolver: Dict[str, Dict[str, int]]) -> int:
        """Derive switching-layer adjacency from the bridge MAC forwarding table.

        Each learned MAC on a switch port is L2 evidence that the owning host is
        reachable through that port. Where the MAC resolves to a known IPAM entry
        we persist a switch<->host physical link under the ``fdb_inferred`` evidence
        type, which the L2 layer builder already recognizes. MACs that do not map to
        a known entry are skipped rather than guessed, keeping the layer honest.

        A single physical port can learn many MACs (e.g. an uplink to another switch),
        so links are de-duplicated per resolved endpoint and per port. Returns the
        number of distinct L2 links written."""
        if not mac_table:
            return 0
        by_mac = resolver.get("by_mac", {})
        seen: set[tuple[int, str]] = set()
        written = 0
        for row in mac_table:
            mac = (row.get("mac") or "").strip().upper()
            if not mac:
                continue
            remote_id = by_mac.get(mac)
            # Unresolved MAC, or the switch's own management MAC: no second endpoint.
            if not remote_id or remote_id == local_entry_id:
                continue
            port = str(row.get("interface") or "unknown")[:200]
            dedupe_key = (remote_id, port)
            if dedupe_key in seen:
                continue
            seen.add(dedupe_key)
            link_id = self.db.upsert_physical_link(
                src_ipam_entry_id=local_entry_id,
                src_interface=port,
                dst_ipam_entry_id=remote_id,
                dst_interface="(learned)",
                evidence_type="fdb_inferred",
                # Forwarding-table presence is strong but not a confirmed point-to-point
                # link (a port can front an entire downstream segment), so it sits below
                # LLDP/CDP self-reported adjacency.
                confidence=0.7,
                active=True,
                metadata={
                    "learned_mac": mac,
                    "vlan": row.get("vlan"),
                    "entry_type": row.get("type"),
                    "source": "mac_address_table",
                },
            )
            if link_id:
                written += 1
        return written

    def _persist_route_links(self, local_entry_id: int, routes: List[Dict[str, Any]],
                             resolver: Dict[str, Dict[str, int]], source: str = "snmp") -> int:
        """Persist observed routing next hops as L3 adjacency evidence.

        Each route's next hop is resolved to a known IPAM entry by management IP.
        Unresolved next hops (external gateways, or hosts not yet inventoried) are
        skipped rather than guessed, so ``_l3_graph`` only ever renders routing
        adjacency that is backed by a real observation. Links are stored under the
        ``routing`` evidence type, which the L3 layer builder already looks for.

        Routes are de-duplicated per resolved next-hop endpoint since many
        destination prefixes commonly share the same next hop. Returns the number
        of distinct L3 links written."""
        if not routes:
            return 0
        by_ip = resolver.get("by_ip", {})
        seen: set[int] = set()
        written = 0
        for route in routes:
            next_hop = (route.get("next_hop") or "").strip()
            if not next_hop or next_hop == "0.0.0.0":
                continue
            remote_id = by_ip.get(next_hop)
            # Unresolved next hop (e.g. an ISP gateway), or a route pointing back at
            # the device itself: no second IPAM endpoint to link to.
            if not remote_id or remote_id == local_entry_id:
                continue
            if remote_id in seen:
                continue
            seen.add(remote_id)
            link_id = self.db.upsert_physical_link(
                src_ipam_entry_id=local_entry_id,
                src_interface=str(route.get("interface") or "unknown")[:200],
                dst_ipam_entry_id=remote_id,
                dst_interface="(routed)",
                evidence_type="routing",
                # A routing table entry is the device's own forwarding decision, but it
                # is a logical L3 adjacency rather than a confirmed physical link, so it
                # sits alongside FDB-inferred evidence rather than at LLDP/CDP strength.
                confidence=0.7,
                active=True,
                metadata={
                    "destination": route.get("destination"),
                    "next_hop": next_hop,
                    "source": source,
                },
            )
            if link_id:
                written += 1
        return written

    def pull_managed_device(self, device_id: int, captured_by: str = None) -> Dict[str, Any]:
        """Connect to a managed device, store its config, and enrich IPAM/topology.

        Returns a result summary; failures are recorded on the device row so the UI
        can surface why a pull did not work.
        """
        import device_connectors

        device = self.db.get_managed_device(device_id)
        if not device:
            return {"success": False, "error": "Managed device not found"}
        if not device.get("enabled", True):
            return {"success": False, "error": "Device is disabled"}
        if not self.db.claim_managed_device_pull(device_id):
            return {"success": False, "error": "A config pull is already running for this device"}

        credential = self.db.resolve_managed_device_credential(device)
        if credential is not None and credential.get("secret") is None:
            self.db.record_managed_device_pull(
                device_id, "failed",
                error="Credential could not be decrypted (encryption key may have changed)",
            )
            return {"success": False, "error": "Credential could not be decrypted"}
        if credential is None and (device.get("credential_id") or device.get("ipam_entry_id")):
            self.db.record_managed_device_pull(
                device_id, "failed",
                error="No valid credential was available for this device",
            )
            return {"success": False, "error": "No valid credential was available for this device"}

        logger.info(f"[device-pull] starting pull for '{device['name']}' ({device['platform']} @ {device['host']})")
        result = device_connectors.pull_and_parse(
            platform=device["platform"],
            host=device["host"],
            port=device.get("port"),
            credential=credential,
            verify_tls=bool(device.get("verify_tls")),
        )

        if result.get("error"):
            logger.warning(f"[device-pull] '{device['name']}' failed: {result['error']}")
            self.db.record_managed_device_pull(device_id, "failed", error=result["error"])
            return {"success": False, "error": result["error"]}

        parsed = result["parsed"]
        raw_text = device_connectors.render_raw_config(result["raw"])

        # Resolve a missing device<->entry link up front so the config snapshot and
        # all parsed L2 evidence (interfaces, VLANs, neighbor links) are persisted
        # instead of silently dropped when the device has no ipam_entry_id.
        if not device.get("ipam_entry_id"):
            resolved_id = self._resolve_device_entry_id(device, parsed)
            if resolved_id:
                device["ipam_entry_id"] = resolved_id
                try:
                    if self.db.update_managed_device(device_id, ipam_entry_id=resolved_id):
                        logger.info(f"[device-pull] auto-linked managed device {device_id} to IPAM entry {resolved_id}")
                except Exception as e:
                    logger.warning(f"[device-pull] failed to persist device<->entry link: {e}")

        snapshot_id = None
        if device.get("ipam_entry_id") and raw_text:
            snapshot_id = self.db.create_ipam_config_snapshot(
                ipam_entry_id=device["ipam_entry_id"],
                source_type="pull",
                config_text=raw_text,
                captured_by=captured_by,
                vendor=device["platform"],
                model=parsed.get("model"),
                os_version=parsed.get("os_version"),
                notes=f"Automated pull from {device['host']}",
                parse_status="parsed",
                parse_errors=[],
                parsed_data=parsed,
                managed_device_id=device_id,
            )

        try:
            applied = self.apply_parsed_device_config(device, parsed)
        except Exception as exc:
            self.db.record_managed_device_pull(device_id, "failed", error=str(exc))
            raise
        summary = {
            "interfaces": len(parsed.get("interfaces", [])),
            "vlans": len(parsed.get("vlans", [])),
            "arp": len(parsed.get("arp", [])),
            "mac_table": len(parsed.get("mac_table", [])),
            "neighbors": len(parsed.get("neighbors", [])),
            "dhcp_leases": len(parsed.get("dhcp_leases", [])),
            "routes": len(parsed.get("routes", [])),
            **applied,
        }
        self.db.record_managed_device_pull(device_id, "success", error=None, summary=summary)
        logger.info(f"[device-pull] '{device['name']}' succeeded: {summary}")
        return {
            "success": True,
            "snapshot_id": snapshot_id,
            "summary": summary,
            "parsed": parsed,
        }

    def _resolve_device_entry_id(self, device: Dict[str, Any], parsed: Dict[str, Any]) -> Optional[int]:
        """Resolve a managed device to its IPAM entry by host IP or hostname.

        A managed device is often created without an explicit ipam_entry_id even
        though it clearly maps to a known entry (same management IP). Without that
        link, apply_parsed_device_config silently discards every interface, VLAN,
        and neighbor link it just parsed. Resolving here lets the persistence path
        run and keeps the collected L2 evidence."""
        resolver = self._build_entry_resolver()
        host = (device.get("host") or "").strip()
        if host and host in resolver["by_ip"]:
            return resolver["by_ip"][host]
        hostname = (parsed.get("hostname") or device.get("name") or "").strip().lower()
        if hostname:
            return resolver["by_name"].get(hostname) or resolver["by_name"].get(hostname.split(".")[0])
        return None

    def apply_parsed_device_config(self, device: Dict[str, Any], parsed: Dict[str, Any]) -> Dict[str, Any]:
        """Push parsed device config into IPAM inventory, interfaces, and physical links."""
        applied = {"interfaces_written": 0, "links_written": 0, "macs_updated": 0, "entry_updated": False}
        entry_id = device.get("ipam_entry_id")

        # Fallback self-heal for callers that did not resolve the link beforehand.
        if not entry_id:
            resolved_id = self._resolve_device_entry_id(device, parsed)
            if resolved_id:
                entry_id = resolved_id
                device["ipam_entry_id"] = resolved_id
                try:
                    if self.db.update_managed_device(device["id"], ipam_entry_id=resolved_id):
                        logger.info(f"[device-pull] auto-linked managed device {device['id']} to IPAM entry {resolved_id}")
                except Exception as e:
                    logger.warning(f"[device-pull] failed to persist device<->entry link: {e}")

        if entry_id:
            identity: Dict[str, Any] = {}
            if parsed.get("hostname"):
                identity["system_name"] = parsed["hostname"][:200]
            if parsed.get("os_version"):
                identity["os"] = _match_known_os(parsed["os_version"], device.get("platform"))
            if parsed.get("model"):
                identity["description"] = f"Model: {parsed['model']}"[:1000]
            if identity:
                try:
                    if self.db.update_ipam_entry(
                        entry_id=entry_id, **identity,
                        analyst_name="Config Pull", track_changes=True,
                    ):
                        applied["entry_updated"] = True
                except Exception as e:
                    logger.warning(f"[device-pull] IPAM identity update failed: {e}")

            for iface in parsed.get("interfaces", []):
                name = iface.get("name")
                if not name:
                    continue
                if iface.get("ip"):
                    self.db.upsert_device_subnet_suggestion(
                        managed_device_id=device["id"], observed_ip=iface["ip"],
                        observed_mac=iface.get("mac"), source_type="configuration",
                        observing_entry_id=entry_id,
                        evidence={"interface": name, "vlan": iface.get("vlan"), "platform": device.get("platform")},
                    )
                try:
                    if self.db.upsert_interface_enriched(
                        ipam_entry_id=entry_id,
                        interface_name=str(name)[:200],
                        description=iface.get("description"),
                        admin_status=iface.get("admin_status"),
                        oper_status=iface.get("oper_status"),
                        native_vlan=iface.get("vlan"),
                        ip_address=iface.get("ip"),
                        subnet_mask=iface.get("mask"),
                        vlan=iface.get("vlan"),
                        mac_address=iface.get("mac"),
                    ):
                        applied["interfaces_written"] += 1
                except Exception as e:
                    logger.warning(f"[device-pull] interface upsert failed for {name}: {e}")

            neighbors = parsed.get("neighbors", [])
            mac_table = parsed.get("mac_table", [])
            routes = parsed.get("routes", [])
            if neighbors or mac_table or routes:
                resolver = self._build_entry_resolver()
                for neighbor in neighbors:
                    # Config-derived adjacency is slightly less authoritative than a live
                    # LLDP walk, so it is stored under its own evidence type.
                    neighbor = {**neighbor, "protocol": "config"}
                    if self._persist_neighbor_link(entry_id, neighbor, resolver):
                        applied["links_written"] += 1
                # The bridge forwarding table (MAC address-table) is switching-layer
                # evidence: each learned MAC on a switch port maps that host to this
                # switch. Where the MAC resolves to a known IPAM entry we record an
                # L2 adjacency so the switching layer can render real endpoints.
                fdb_links = self._persist_fdb_links(entry_id, mac_table, resolver)
                applied["links_written"] += fdb_links
                applied["fdb_links_written"] = fdb_links
                # Routing table entries are L3 adjacency evidence: each resolvable next
                # hop maps this device to another known IPAM entry it routes through.
                route_links = self._persist_route_links(entry_id, routes, resolver, source="config")
                applied["links_written"] += route_links
                applied["route_links_written"] = route_links

        # ARP and DHCP leases are authoritative IP<->MAC bindings regardless of whether
        # the polled device itself is linked to an IPAM entry.
        mac_updates = []
        for row in parsed.get("arp", []):
            if row.get("ip") and row.get("mac"):
                mac_updates.append((row["ip"], row["mac"]))
                try:
                    self.db.upsert_managed_device_arp(
                        managed_device_id=device["id"],
                        ip=row["ip"],
                        mac=row["mac"],
                        interface=row.get("interface"),
                        ipam_entry_id=entry_id,
                    )
                    self.db.upsert_device_subnet_suggestion(
                        managed_device_id=device["id"], observed_ip=row["ip"],
                        observed_mac=row["mac"], source_type="arp",
                        observing_entry_id=entry_id,
                        evidence={"interface": row.get("interface"), "platform": device.get("platform")},
                    )
                except Exception as e:
                    logger.warning(f"[device-pull] ARP observation write failed: {e}")
        for lease in parsed.get("dhcp_leases", []):
            if lease.get("ip") and lease.get("mac"):
                mac_updates.append((lease["ip"], lease["mac"]))
        if mac_updates:
            applied["macs_updated"] = self.db.batch_update_ipam_mac_addresses(mac_updates) or 0

        return applied

    def upload_config_snapshot(
        self,
        ipam_entry_id: int,
        config_text: str,
        captured_by: Optional[str] = None,
        vendor: Optional[str] = None,
        model: Optional[str] = None,
        os_version: Optional[str] = None,
        notes: Optional[str] = None,
    ) -> Optional[int]:
        return self.db.create_ipam_config_snapshot(
            ipam_entry_id=ipam_entry_id,
            source_type="upload",
            config_text=config_text,
            captured_by=captured_by,
            vendor=vendor,
            model=model,
            os_version=os_version,
            notes=notes,
            parse_status="pending",
            parse_errors=[],
            parsed_data={},
        )

    def pull_config_snapshot(
        self,
        ipam_entry_id: int,
        captured_by: Optional[str] = None,
        notes: Optional[str] = None,
    ) -> Optional[int]:
        # Placeholder pull result so workflows and auditing are functional before
        # transport collectors (SSH/API/SNMP) are implemented.
        placeholder = (
            f"! pull-placeholder\n"
            f"! ipam_entry_id={ipam_entry_id}\n"
            f"! captured_at={datetime.utcnow().isoformat()}Z\n"
        )
        return self.db.create_ipam_config_snapshot(
            ipam_entry_id=ipam_entry_id,
            source_type="pull",
            config_text=placeholder,
            captured_by=captured_by,
            notes=notes,
            parse_status="pending",
            parse_errors=[],
            parsed_data={},
        )

    def start_scan_job(self, profile_id: Optional[int] = None, trigger_type: str = "manual") -> Optional[int]:
        return self.db.create_scan_job(
            profile_id=profile_id,
            trigger_type=trigger_type,
            status="queued",
            summary_json={"targets": 0, "methods": []},
            error_json={},
        )

    def complete_scan_job(self, job_id: int, summary: Optional[Dict[str, Any]] = None) -> bool:
        return self.db.update_scan_job(
            job_id,
            status="completed",
            finished_at=datetime.utcnow(),
            summary_json=summary or {"targets": 0, "methods": []},
        )

    def schedule_next_run(self, profile: Dict[str, Any]) -> None:
        """Advance a profile's next_run_at after a scheduled run has been dispatched."""
        next_run = compute_next_run_at(profile.get("schedule_json") or {})
        self.db.update_scan_profile(profile["id"], next_run_at=next_run)

    def _resolve_scan_targets(self, profile: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Resolve scan targets for a profile's scope.

        device/device_type/device_set scopes only ever probe hosts already present in
        IPAM. subnet scope sweeps the real address range (capped at MAX_TARGETS_PER_JOB)
        so "scan this subnet" behaves like an actual subnet scan — hosts without a
        matching IPAM entry are still probed and reported, just can't have identity
        auto-applied since there's no record to update.
        """
        if not profile:
            return []
        scope_type = profile.get("scope_type")
        scope = profile.get("scope_json") or {}
        targets: List[Dict[str, Any]] = []

        if scope_type == "device":
            entry_id = scope.get("ipam_entry_id")
            if entry_id:
                entry = self.db.get_ipam_entry(int(entry_id))
                if entry and entry.get("network") and "/" not in entry["network"]:
                    targets.append({"ipam_entry_id": entry["id"], "ip": entry["network"],
                                    "inventory_snapshot": scan_inventory_snapshot(entry)})

        elif scope_type == "device_type":
            device_type = scope.get("device_type")
            if device_type:
                matched = self.db.get_all_ipam_entries(device_type=device_type, limit=MAX_TARGETS_PER_JOB)
                for entry in (matched.get("entries", []) if isinstance(matched, dict) else []):
                    if entry.get("network") and "/" not in entry["network"]:
                        targets.append({"ipam_entry_id": entry["id"], "ip": entry["network"],
                                        "inventory_snapshot": scan_inventory_snapshot(entry)})

        elif scope_type == "device_set":
            for entry_id in (scope.get("include_device_ids") or [])[:MAX_TARGETS_PER_JOB]:
                entry = self.db.get_ipam_entry(int(entry_id))
                if entry and entry.get("network") and "/" not in entry["network"]:
                    targets.append({"ipam_entry_id": entry["id"], "ip": entry["network"],
                                    "inventory_snapshot": scan_inventory_snapshot(entry)})

        elif scope_type == "subnet":
            subnet_cidr = scope.get("subnet_cidr")
            if subnet_cidr:
                try:
                    network = ipaddress.ip_network(str(subnet_cidr), strict=False)
                except ValueError:
                    network = None
                if network is not None:
                    # Link already-known hosts to their IPAM entry by exact IP match,
                    # but sweep the real address range — "scan this subnet" should
                    # probe every host in it, not just ones already in inventory.
                    all_entries = self.db.get_all_ipam_entries(limit=5000)
                    entry_by_ip: Dict[str, Dict[str, Any]] = {}
                    for entry in (all_entries.get("entries", []) if isinstance(all_entries, dict) else []):
                        raw_ip = entry.get("network")
                        if not raw_ip or "/" in raw_ip:
                            continue
                        try:
                            if ipaddress.ip_address(raw_ip) in network:
                                entry_by_ip[raw_ip] = entry
                        except ValueError:
                            continue

                    host_addresses = list(network.hosts()) or [network.network_address]
                    for host_ip in host_addresses:
                        ip_str = str(host_ip)
                        entry = entry_by_ip.get(ip_str)
                        targets.append({"ipam_entry_id": entry["id"] if entry else None, "ip": ip_str,
                                        "inventory_snapshot": scan_inventory_snapshot(entry)})
                        if len(targets) >= MAX_TARGETS_PER_JOB:
                            break

        return self._filter_protected_targets(targets)[:MAX_TARGETS_PER_JOB]

    def _filter_protected_targets(self, targets: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Drop hosts flagged do_not_scan (OT/ICS/medical gear that can fault on probing)."""
        try:
            protected = set(self.db.get_do_not_scan_entry_ids())
        except Exception as e:
            logger.warning(f"[scan] do_not_scan lookup failed, proceeding unfiltered: {e}")
            return targets
        if not protected:
            return targets
        allowed = [t for t in targets if t.get("ipam_entry_id") not in protected]
        skipped = len(targets) - len(allowed)
        if skipped:
            logger.info(f"[scan] skipped {skipped} target(s) flagged do_not_scan")
        return allowed

    @staticmethod
    def _resolve_probe_ports(methods: Dict[str, Any]) -> List[int]:
        """Resolve the TCP port set for a scan: explicit list, named profile, or default."""
        custom = methods.get("ports")
        if isinstance(custom, (list, tuple)) and custom:
            ports = []
            for value in custom:
                try:
                    port = int(value)
                except (TypeError, ValueError):
                    continue
                if 1 <= port <= 65535:
                    ports.append(port)
            if ports:
                # Cap so a pasted 65k list can't turn one job into a full port scan.
                return sorted(set(ports))[:128]
        if str(methods.get("port_profile", "")).lower() == "fast":
            return FAST_PROBE_PORTS
        return COMMON_PROBE_PORTS

    @staticmethod
    def _probe_port(ip: str, port: int, timeout: float, grab_banner: bool,
                     rate_limiter: "_RateLimiter") -> Tuple[int, bool, Optional[str]]:
        """Single rate-limited TCP connect attempt. Optionally grabs a banner."""
        rate_limiter.acquire()
        try:
            with socket.create_connection((ip, port), timeout=timeout) as sock:
                banner = None
                if grab_banner:
                    try:
                        sock.settimeout(timeout)
                        if port in HTTP_BANNER_PORTS:
                            sock.sendall(f"HEAD / HTTP/1.0\r\nHost: {ip}\r\n\r\n".encode())
                            data = sock.recv(512)
                        elif port == 443:
                            # Plaintext read against a TLS port never yields a banner and just
                            # burns the timeout waiting — skip rather than pay that cost.
                            data = b""
                        else:
                            data = sock.recv(256)
                        if data:
                            banner = _sanitize_text(data.decode(errors="ignore").strip()[:200])
                    except Exception:
                        pass
                return port, True, banner
        except Exception:
            return port, False, None

    @staticmethod
    def _probe_snmp(ip: str, community: str, timeout: float, rate_limiter: "_RateLimiter") -> Dict[str, Any]:
        rate_limiter.acquire()
        return _snmp_get(ip, community, [SNMP_SYSDESCR_OID, SNMP_SYSNAME_OID, SNMP_SYSOBJECTID_OID, SNMP_SYSUPTIME_OID], timeout)

    @staticmethod
    def _probe_dns(ip: str, rate_limiter: "_RateLimiter") -> Optional[str]:
        rate_limiter.acquire()
        return _dns_ptr_lookup(ip)

    @staticmethod
    def _probe_tls(ip: str, timeout: float, rate_limiter: "_RateLimiter") -> Optional[str]:
        rate_limiter.acquire()
        return _tls_cert_common_name(ip, timeout)

    @staticmethod
    def _probe_udp_service(probe_fn, ip: str, timeout: float,
                          rate_limiter: "_RateLimiter") -> Dict[str, Any]:
        rate_limiter.acquire()
        # UDP identity services are slower to answer than a TCP connect, so give
        # them a floor rather than the tight per-port timeout.
        return probe_fn(ip, max(timeout, 1.5))

    @staticmethod
    def _probe_http_fp(ip: str, port: int, timeout: float,
                       rate_limiter: "_RateLimiter") -> Dict[str, Any]:
        rate_limiter.acquire()
        return _probe_http_fingerprint(ip, port, max(timeout, 3.0))

    @staticmethod
    def _infer_identity(open_ports: List[int], banners: Dict[str, str], snmp_data: Dict[str, Any],
                         ptr_hostname: Optional[str] = None, tls_cn: Optional[str] = None,
                         netbios: Optional[Dict[str, Any]] = None,
                         mdns: Optional[Dict[str, Any]] = None,
                         ssdp: Optional[Dict[str, Any]] = None,
                         http_fp: Optional[Dict[str, Any]] = None) -> Tuple[Dict[str, Any], bool, bool, bool]:
        """Evidence-based identity guess. Priority: SNMP self-report > DNS PTR >
        TLS cert CN > banner/port heuristics — each only fills gaps the higher-priority
        source didn't already answer."""
        identity: Dict[str, Any] = {}
        snmp_confirmed = False
        dns_confirmed = False
        tls_confirmed = False

        sys_descr = str(snmp_data.get(SNMP_SYSDESCR_OID, "") or "")
        sys_name = str(snmp_data.get(SNMP_SYSNAME_OID, "") or "")
        sys_object_id = str(snmp_data.get(SNMP_SYSOBJECTID_OID, "") or "")
        if sys_name.strip():
            identity["system_name"] = sys_name.strip()[:200]
            snmp_confirmed = True
        if sys_descr.strip():
            snmp_confirmed = True
            descr_lower = sys_descr.lower()
            if "cisco" in descr_lower:
                identity["vendor"] = "Cisco"
                identity["os"] = "Cisco IOS"
                identity.setdefault("device_type", "Router")
            elif "juniper" in descr_lower or "junos" in descr_lower:
                identity["vendor"] = "Juniper"
                identity["os"] = "Junos"
            elif "linux" in descr_lower:
                identity["os"] = "Linux"
            elif "windows" in descr_lower:
                identity["os"] = "Windows"
            identity["description"] = sys_descr.strip()[:250]
        if sys_object_id and "vendor" not in identity:
            vendor = _snmp_vendor_from_object_id(sys_object_id)
            if vendor:
                identity["vendor"] = vendor
                snmp_confirmed = True

        combined_lower = " ".join(banners.values()).lower()
        if "os" not in identity:
            if "cisco" in combined_lower:
                identity["vendor"] = "Cisco"
                identity["os"] = "Cisco IOS"
            elif "openssh" in combined_lower:
                identity["os"] = "Linux"
                match = re.search(r"(ubuntu|debian|centos|freebsd|fedora)", combined_lower)
                if match:
                    identity.setdefault("description", f"OpenSSH on {match.group(1).capitalize()}")
            elif 22 in open_ports and not combined_lower:
                identity["os"] = "Linux"
        if 3389 in open_ports and "os" not in identity:
            identity["os"] = "Windows"

        if "description" not in identity:
            for banner in banners.values():
                server_line = next((line for line in banner.splitlines() if line.lower().startswith("server:")), None)
                if server_line:
                    identity["description"] = server_line.strip()[:250]
                    break

        # DNS PTR — admin-configured hostname, a strong signal when SNMP didn't already answer.
        if ptr_hostname:
            dns_confirmed = True
            identity.setdefault("system_name", ptr_hostname[:200])

        # TLS certificate CN — corroborating hostname/description fallback.
        if tls_cn:
            tls_confirmed = True
            identity.setdefault("system_name", tls_cn[:200])
            identity.setdefault("description", f"TLS cert CN: {tls_cn}"[:250])

        # NetBIOS is authoritative for Windows hostnames and implies the OS.
        if netbios:
            if netbios.get("hostname"):
                identity.setdefault("system_name", netbios["hostname"][:200])
                dns_confirmed = True
            if netbios.get("workgroup"):
                identity.setdefault("description", f"Workgroup/domain: {netbios['workgroup']}"[:250])
            identity.setdefault("os", "Windows")

        # mDNS service types classify device role better than open ports alone.
        if mdns and mdns.get("services"):
            services = mdns["services"]
            if any("_ipp" in s or "_printer" in s or "_pdl-datastream" in s for s in services):
                identity.setdefault("device_type", "Printer")
            elif any("_airplay" in s or "_raop" in s or "_companion-link" in s for s in services):
                identity.setdefault("os", "MacOS")
            identity.setdefault("description", f"mDNS services: {', '.join(services[:5])}"[:250])

        # SSDP SERVER header commonly spells out the OS and product name.
        if ssdp:
            server = ssdp.get("server", "")
            if server:
                identity.setdefault("description", f"SSDP: {server}"[:250])
                lowered = server.lower()
                if "windows" in lowered:
                    identity.setdefault("os", "Windows")
                elif "linux" in lowered:
                    identity.setdefault("os", "Linux")
            if ssdp.get("model"):
                identity.setdefault("system_name", ssdp["model"][:200])

        if http_fp:
            if http_fp.get("title"):
                identity.setdefault("description", f"Web UI: {http_fp['title']}"[:250])
            elif http_fp.get("server"):
                identity.setdefault("description", f"HTTP Server: {http_fp['server']}"[:250])

        if "device_type" not in identity and identity.get("os") in ("Cisco IOS", "Junos"):
            identity["device_type"] = "Router"

        return identity, snmp_confirmed, dns_confirmed, tls_confirmed

    def execute_scan_job(self, job_id: int, profile_id: Optional[int] = None, trigger_type: str = "manual",
                          adhoc_profile: Optional[Dict[str, Any]] = None) -> bool:
        """Run a scan job through the real queued -> running -> completed/failed lifecycle.

        Probe attempts for every target are flattened into one task list and submitted
        to a single worker pool (bounded by profile concurrency) so wall-clock time scales
        with concurrency rather than with (targets x ports); a shared token-bucket rate
        limiter enforces the profile's rate_limit_per_second across all of those attempts.
        ``adhoc_profile`` lets one-off scans (e.g. topology right-click quick scan)
        run without first saving a persisted profile row.
        """
        if not job_id:
            return False

        job = self.db.get_scan_job(job_id)
        if not job or job.get("status") == "cancelled":
            return False

        profile = self.db.get_scan_profile(profile_id) if profile_id else adhoc_profile
        scope_type = profile.get("scope_type") if profile else None
        methods = (profile.get("methods_json") or {}) if profile else {"tcp_probe": True, "banner_grab": True}
        timeout_seconds = (profile.get("timeout_seconds") or 30) if profile else 30
        concurrency = max(1, min(int((profile.get("concurrency") or 10) if profile else 10), 20))
        rate_limit = float((profile.get("rate_limit_per_second") or 25) if profile else 25)

        if not self.db.update_scan_job(job_id, status="running", started_at=datetime.utcnow(), finished_at=None):
            return False

        try:
            targets = self._resolve_scan_targets(profile)
            # Surface the resolved target count on the running job immediately so the
            # Jobs tab shows live progress ("N targets queued") before the sweep
            # finishes and the final summary is written.
            try:
                self.db.update_scan_job(
                    job_id,
                    summary_json={"targets": len(targets), "methods": [], "phase": "scanning"},
                )
            except Exception:
                pass
            # Shorter per-attempt timeout than before: real parallelism (below) means this
            # is no longer multiplied by port count, so it can stay tight without starving
            # slow-but-reachable hosts.
            port_timeout = min(max(timeout_seconds / 20.0, 0.3), 1.2)
            tcp_enabled = bool(methods.get("tcp_probe", True))
            grab_banner = bool(methods.get("banner_grab", True))
            snmp_enabled = bool(methods.get("snmp_probe", True))
            snmp_community = str(methods.get("snmp_community") or SNMP_DEFAULT_COMMUNITY)
            dns_enabled = bool(methods.get("dns_probe", True))
            tls_enabled = bool(methods.get("tls_probe", True))
            # Physical-topology walks (LLDP/CDP/ifTable/ARP/FDB/routes) ride on the same
            # community string as the identity probe and follow it by default.
            topology_enabled = bool(methods.get("topology_discovery", snmp_enabled))
            udp_enabled = bool(methods.get("udp_probe", True))
            http_fp_enabled = bool(methods.get("http_fingerprint", True))
            probe_ports = self._resolve_probe_ports(methods)

            rate_limiter = _RateLimiter(rate_limit)
            state: Dict[str, Dict[str, Any]] = {
                t["ip"]: {"open_ports": [], "banners": {}, "snmp": {}, "ptr_hostname": None,
                          "tls_cn": None, "netbios": {}, "mdns": {}, "ssdp": {}, "http_fp": {}}
                for t in targets
            }
            cancelled = False

            if targets and (tcp_enabled or snmp_enabled or dns_enabled or tls_enabled or udp_enabled):
                with ThreadPoolExecutor(max_workers=concurrency) as pool:
                    futures: Dict[Any, Tuple[str, str]] = {}
                    if tcp_enabled:
                        for t in targets:
                            for port in probe_ports:
                                fut = pool.submit(self._probe_port, t["ip"], port, port_timeout, grab_banner, rate_limiter)
                                futures[fut] = ("tcp", t["ip"])
                    if snmp_enabled:
                        for t in targets:
                            fut = pool.submit(self._probe_snmp, t["ip"], snmp_community, port_timeout, rate_limiter)
                            futures[fut] = ("snmp", t["ip"])
                    if dns_enabled:
                        for t in targets:
                            fut = pool.submit(self._probe_dns, t["ip"], rate_limiter)
                            futures[fut] = ("dns", t["ip"])
                    if tls_enabled:
                        for t in targets:
                            fut = pool.submit(self._probe_tls, t["ip"], port_timeout, rate_limiter)
                            futures[fut] = ("tls", t["ip"])
                    if udp_enabled:
                        for t in targets:
                            for kind, fn in (("netbios", _probe_netbios), ("mdns", _probe_mdns), ("ssdp", _probe_ssdp)):
                                fut = pool.submit(self._probe_udp_service, fn, t["ip"], port_timeout, rate_limiter)
                                futures[fut] = (kind, t["ip"])

                    processed = 0
                    for future in as_completed(futures):
                        kind, ip = futures[future]
                        processed += 1
                        if processed % 25 == 0:
                            current = self.db.get_scan_job(job_id)
                            if current and current.get("status") == "cancelled":
                                cancelled = True
                                pool.shutdown(wait=False, cancel_futures=True)
                                break
                        try:
                            if kind == "tcp":
                                port, is_open, banner = future.result()
                                if is_open:
                                    state[ip]["open_ports"].append(port)
                                    if banner:
                                        state[ip]["banners"][str(port)] = banner
                            elif kind == "snmp":
                                snmp_data = future.result()
                                if snmp_data:
                                    state[ip]["snmp"] = snmp_data
                            elif kind == "dns":
                                hostname = future.result()
                                if hostname:
                                    state[ip]["ptr_hostname"] = hostname
                            elif kind == "tls":
                                cn = future.result()
                                if cn:
                                    state[ip]["tls_cn"] = cn
                            elif kind in ("netbios", "mdns", "ssdp"):
                                payload = future.result()
                                if payload:
                                    state[ip][kind] = payload
                        except Exception:
                            continue

            if cancelled:
                final_job = self.db.get_scan_job(job_id)
                if final_job and final_job.get("status") == "cancelled":
                    return True

            # HTTP fingerprinting runs second because it needs to know which web
            # ports actually answered, rather than probing every host blindly.
            web_ports = [80, 443, 8080, 8443, 8000, 5000]
            if http_fp_enabled:
                http_targets = [
                    (t["ip"], next((p for p in web_ports if p in state[t["ip"]]["open_ports"]), None))
                    for t in targets
                ]
                http_targets = [(ip, port) for ip, port in http_targets if port]
                if http_targets:
                    with ThreadPoolExecutor(max_workers=concurrency) as pool:
                        http_futures = {
                            pool.submit(self._probe_http_fp, ip, port, port_timeout, rate_limiter): ip
                            for ip, port in http_targets
                        }
                        for future in as_completed(http_futures):
                            ip = http_futures[future]
                            try:
                                payload = future.result()
                                if payload:
                                    state[ip]["http_fp"] = payload
                            except Exception:
                                continue

            counters = {"scanned": 0, "auto_applied": 0, "pending_review": 0, "no_signal": 0, "unregistered": 0, "dead_hosts": 0}
            topology_totals = {"interfaces": 0, "lldp_neighbors": 0, "cdp_neighbors": 0,
                               "arp_entries": 0, "fdb_entries": 0, "routes": 0, "links_written": 0}
            for target in targets:
                target_state = state[target["ip"]]
                has_signal = bool(
                    target_state["open_ports"] or target_state["banners"] or target_state["snmp"]
                    or target_state["ptr_hostname"] or target_state["tls_cn"]
                    or target_state["netbios"] or target_state["mdns"] or target_state["ssdp"]
                )

                # A silent address with no IPAM record and no response is just an unused
                # IP in the range — skip it rather than writing 250+ empty noise rows
                # per subnet sweep. Known entries are still recorded even if silent, so
                # "went dark" is visible on the device itself.
                if not target.get("ipam_entry_id") and not has_signal:
                    counters["scanned"] += 1
                    counters["dead_hosts"] += 1
                    continue

                identity_candidate, snmp_confirmed, dns_confirmed, tls_confirmed = self._infer_identity(
                    target_state["open_ports"], target_state["banners"], target_state["snmp"],
                    target_state["ptr_hostname"], target_state["tls_cn"],
                    {k: v for k, v in target_state["netbios"].items() if k != "mac_observation"},
                    target_state["mdns"], target_state["ssdp"],
                    target_state["http_fp"],
                )
                identity_update = build_ipam_identity_update_from_scan_result(identity_candidate) if identity_candidate else {}

                method_parts = []
                if tcp_enabled:
                    method_parts.append("tcp_probe")
                if target_state["snmp"]:
                    method_parts.append("snmp")
                if target_state["ptr_hostname"]:
                    method_parts.append("dns")
                if target_state["tls_cn"]:
                    method_parts.append("tls")
                if target_state["netbios"]:
                    method_parts.append("netbios")
                if target_state["mdns"]:
                    method_parts.append("mdns")
                if target_state["ssdp"]:
                    method_parts.append("ssdp")
                if target_state["http_fp"]:
                    method_parts.append("http")
                method_label = "+".join(method_parts) if method_parts else "tcp_probe"

                scoring = evidence_for_probe(
                    scope_type=scope_type or "subnet",
                    method=method_label,
                    ports_checked=probe_ports,
                    open_ports=target_state["open_ports"],
                    banner_matched=bool(target_state["banners"]),
                    snmp_confirmed=snmp_confirmed,
                    dns_confirmed=dns_confirmed,
                    tls_confirmed=tls_confirmed,
                )

                candidate_type = identity_update.get("device_type")
                if candidate_type in {"Router", "Switch", "Firewall"} and scoring["confidence"] >= 0.4:
                    self.db.upsert_ipam_device_candidate(
                        host=target["ip"],
                        name=identity_update.get("system_name"),
                        device_type=candidate_type,
                        platform_hint=identity_update.get("os"),
                        ipam_entry_id=target.get("ipam_entry_id"),
                        confidence=scoring["confidence"],
                        source="active_scan",
                        evidence={
                            "method": method_label,
                            "open_ports": target_state["open_ports"],
                            "banners": target_state["banners"],
                            "snmp": target_state["snmp"],
                        },
                    )

                review_status = "no_signal"
                if not target.get("ipam_entry_id"):
                    # Live host found during a subnet sweep with no matching IPAM entry —
                    # nothing to update, just surface it for an analyst to onboard.
                    review_status = "unregistered_host" if identity_update else "no_signal"
                    counters["unregistered" if identity_update else "no_signal"] += 1
                elif identity_update:
                    if scoring["confidence"] >= ACTIVE_SCAN_AUTO_APPLY_THRESHOLD:
                        review_status = "auto_applied"
                    else:
                        review_status = "pending_review"
                else:
                    counters["no_signal"] += 1

                mac_observation = target_state["netbios"].get("mac_observation")
                if mac_observation and target.get("ipam_entry_id") and review_status == "no_signal":
                    # Preserve a directly observed MAC for review even when no
                    # other identity field was inferred.
                    review_status = "pending_review"
                    counters["no_signal"] -= 1
                result_args = dict(
                    job_id=job_id,
                    method=method_label,
                    ipam_entry_id=target.get("ipam_entry_id"),
                    ip=target["ip"],
                    result_json={
                        "target": target["ip"],
                        "open_ports": target_state["open_ports"],
                        "identity_candidate": identity_update,
                        "inventory_snapshot": target.get("inventory_snapshot"),
                    },
                    raw_json={
                        "banners": target_state["banners"],
                        "snmp": target_state["snmp"],
                        "ptr_hostname": target_state["ptr_hostname"],
                        "tls_cn": target_state["tls_cn"],
                        "netbios": target_state["netbios"],
                        "mdns": target_state["mdns"],
                        "ssdp": target_state["ssdp"],
                        "http_fingerprint": target_state["http_fp"],
                        "trigger_type": trigger_type,
                    },
                    confidence=scoring["confidence"],
                    evidence_json=scoring["evidence"],
                )
                if mac_observation:
                    result_args["result_json"]["mac_observation"] = mac_observation
                if review_status == "auto_applied":
                    result_id, review_status = self.db.create_auto_applied_scan_result(**result_args)
                else:
                    result_id = self.db.create_scan_result(**result_args, review_status=review_status)
                if not result_id:
                    raise RuntimeError(f"Failed to store scan result for {target['ip']}")
                if review_status in ("auto_applied", "pending_review"):
                    counters[review_status] += 1
                counters["scanned"] += 1

                # Network-exposure telemetry is factual (not an identity attribution),
                # so it's recorded for every scanned target regardless of review_status.
                if target.get("ipam_entry_id"):
                    if not self.db.record_scan_telemetry(
                        target["ipam_entry_id"],
                        open_ports=target_state["open_ports"],
                        confidence_summary={
                            "confidence": scoring["confidence"],
                            "method": method_label,
                            "review_status": review_status,
                            "job_id": job_id,
                        },
                    ):
                        raise RuntimeError(f"Failed to record scan telemetry for {target['ip']}")

                    # Deep topology walk only pays off on SNMP-speaking infrastructure,
                    # so it is gated on an actual SNMP response to avoid wasting time
                    # on endpoints that will never answer these tables.
                    if topology_enabled and target_state["snmp"]:
                        collected = self.collect_topology_data(
                            ipam_entry_id=target["ipam_entry_id"],
                            ip=target["ip"],
                            community=snmp_community,
                            timeout=max(timeout_seconds / 10.0, 1.0),
                            rate_limiter=rate_limiter,
                        )
                        for key in topology_totals:
                            topology_totals[key] += collected.get(key, 0)

            summary = {
                "targets": len(targets),
                "scanned": counters["scanned"],
                "auto_applied": counters["auto_applied"],
                "pending_review": counters["pending_review"],
                "no_signal": counters["no_signal"],
                "unregistered": counters["unregistered"],
                "dead_hosts": counters["dead_hosts"],
                "target_cap_reached": len(targets) >= MAX_TARGETS_PER_JOB,
                "methods": [
                    m for m, on in (
                        ("tcp_probe", tcp_enabled), ("snmp_probe", snmp_enabled),
                        ("dns_probe", dns_enabled), ("tls_probe", tls_enabled),
                        ("udp_probe", udp_enabled), ("http_fingerprint", http_fp_enabled),
                    ) if on
                ],
                "rate_limit_per_second": rate_limit,
                "profile_id": profile_id,
                "trigger_type": trigger_type,
                "topology": topology_totals,
            }
            snmp_responsive_targets = sum(1 for target in targets if state[target["ip"]]["snmp"])
            summary["snmp_responsive_targets"] = snmp_responsive_targets
            if snmp_enabled and snmp_responsive_targets == 0 and targets:
                summary["topology_warning"] = (
                    "No targets answered SNMP. Verify the scan profile SNMP community and UDP/161 access; "
                    "managed-device SSH/API credentials are not used by active SNMP discovery."
                )
            logger.info(
                f"[scan] job {job_id} completed: {counters['scanned']} scanned, "
                f"{counters['auto_applied']} auto-applied, {counters['pending_review']} pending review, "
                f"{counters['unregistered']} unregistered, {topology_totals['links_written']} physical links"
            )
            return self.db.update_scan_job(
                job_id, status="completed", finished_at=datetime.utcnow(),
                summary_json=summary, error_json={},
            )
        except Exception as e:
            self.db.update_scan_job(
                job_id, status="failed", finished_at=datetime.utcnow(),
                error_json={"message": str(e)},
            )
            return False

    def approve_scan_result(self, result_id: int, reviewed_by: Optional[str] = None,
                            overrides: Optional[Dict[str, Any]] = None) -> bool:
        """Apply a pending identity candidate to IPAM and mark the result approved."""
        return self.db.approve_scan_result_identity(result_id, reviewed_by, overrides)

    def reject_scan_result(self, result_id: int, reviewed_by: Optional[str] = None) -> bool:
        """Dismiss a pending identity candidate without touching IPAM data."""
        return self.db.reject_scan_result_identity(result_id, reviewed_by)

    def batch_review_scan_results(self, result_ids: List[int], action: str,
                                  reviewed_by: Optional[str] = None) -> Dict[str, Any]:
        """Approve or reject many pending scan results in one call.

        Returns a per-id outcome so the caller can surface partial failures instead
        of the all-or-nothing behaviour of firing N independent HTTP requests.
        """
        if action not in ("approve", "reject"):
            raise ValueError("action must be 'approve' or 'reject'")
        succeeded: List[int] = []
        failed: List[int] = []
        # De-duplicate while preserving order so a repeated id is only processed once.
        seen = set()
        for rid in result_ids:
            if rid in seen:
                continue
            seen.add(rid)
            try:
                if action == "approve":
                    ok = self.approve_scan_result(rid, reviewed_by=reviewed_by)
                else:
                    ok = self.reject_scan_result(rid, reviewed_by=reviewed_by)
            except Exception as exc:  # one bad row must not abort the batch
                logger.error(f"batch_review_scan_results {action} failed for {rid}: {exc}")
                ok = False
            (succeeded if ok else failed).append(rid)
        return {
            "action": action,
            "succeeded": succeeded,
            "failed": failed,
            "succeeded_count": len(succeeded),
            "failed_count": len(failed),
        }

    def promote_scan_result(self, result_id: int, network_location: str,
                             overrides: Optional[Dict[str, Any]] = None,
                             reviewed_by: Optional[str] = None) -> Optional[int]:
        """Create a new IPAM entry from an unregistered-host scan result and link them.

        Only valid for results with no existing ipam_entry_id (i.e. a live host found
        during a subnet sweep that wasn't already tracked in IPAM).
        """
        result = self.db.get_scan_result(result_id)
        if not result or result.get("ipam_entry_id") or not result.get("ip"):
            return None

        identity_candidate = (result.get("result_json") or {}).get("identity_candidate") or {}
        overrides = overrides or {}

        # De-dup guard: if an IPAM entry already exists for this IP at the target
        # location, reconcile onto it instead of creating a duplicate record. This
        # covers the race where the same host was added (manually or via passive
        # discovery) between the sweep and this promotion.
        existing = self.db.get_ipam_entry_by_network(result["ip"], network_location)
        if existing and existing.get("id"):
            existing_id = existing["id"]
            identity_update = {
                key: (overrides.get(key) or identity_candidate.get(key))
                for key in ("system_name", "device_type", "os", "description")
            }
            identity_update = {k: v for k, v in identity_update.items() if v not in (None, "")}
            applied_at = None
            if identity_update and self.db.update_ipam_entry(
                entry_id=existing_id,
                **identity_update,
                analyst_name=reviewed_by or "Active Scan Review",
                track_changes=True,
            ):
                applied_at = datetime.utcnow()
            self.db.update_scan_result(
                result_id, review_status="approved", reviewed_by=reviewed_by,
                applied_at=applied_at, ipam_entry_id=existing_id,
            )
            return existing_id

        entry_id = self.db.create_ipam_entry(
            network=result["ip"],
            network_location=network_location,
            system_name=overrides.get("system_name") or identity_candidate.get("system_name"),
            device_type=overrides.get("device_type") or identity_candidate.get("device_type"),
            os=overrides.get("os") or identity_candidate.get("os"),
            description=overrides.get("description") or identity_candidate.get("description"),
            criticality=overrides.get("criticality") or "medium",
            security_zone=overrides.get("security_zone") or "internal",
            analyst_name=reviewed_by or "Active Scan Review",
            entry_origin="active_scan",
            origin_metadata={
                "scan_result_id": result_id,
                "scan_job_id": result.get("job_id"),
                "method": result.get("method"),
            },
        )
        if not entry_id:
            return None

        self.db.update_scan_result(
            result_id, review_status="approved", reviewed_by=reviewed_by,
            applied_at=datetime.utcnow(), ipam_entry_id=entry_id,
        )
        self.db.record_scan_telemetry(
            entry_id,
            open_ports=(result.get("result_json") or {}).get("open_ports") or [],
            confidence_summary={
                "confidence": result.get("confidence") or 0.0,
                "method": result.get("method"),
                "review_status": "approved",
                "job_id": result.get("job_id"),
            },
        )
        return entry_id

    def list_interface_links(self, ipam_entry_id: Optional[int] = None, active_only: bool = True) -> List[Dict[str, Any]]:
        return self.db.get_physical_links(ipam_entry_id=ipam_entry_id, active_only=active_only)
