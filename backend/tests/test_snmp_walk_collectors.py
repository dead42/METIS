"""SNMP walk engine + collector tests against a synthetic in-process SNMPv2c agent.

Lab gear has SNMP disabled, so correctness of the hand-rolled BER codec and the
GETBULK walk loop is proven here instead of against live devices.
"""

import pathlib
import socket
import sys
import threading
import unittest

BACKEND_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import ipam_advanced_service as svc


def _encode_response(request_id: int, varbinds: list) -> bytes:
    """Build a GetResponse PDU carrying (oid, tag, raw_value) triples."""
    body = b""
    for oid, tag, raw in varbinds:
        body += svc._snmp_encode_sequence(
            0x30,
            svc._snmp_encode_oid(oid) + svc._snmp_encode_sequence(tag, raw),
        )
    pdu_body = (
        svc._snmp_encode_integer(request_id)
        + svc._snmp_encode_integer(0)
        + svc._snmp_encode_integer(0)
        + svc._snmp_encode_sequence(0x30, body)
    )
    pdu = svc._snmp_encode_sequence(0xA2, pdu_body)
    message = (
        svc._snmp_encode_integer(1)
        + svc._snmp_encode_octet_string(b"public")
        + pdu
    )
    return svc._snmp_encode_sequence(0x30, message)


def _oid_sort_key(oid: str):
    return [int(p) for p in oid.split(".")]


class FakeSnmpAgent:
    """Minimal UDP SNMPv2c agent that answers GETBULK/GETNEXT from a fixed table."""

    def __init__(self, table: dict):
        # table: {oid: (tag, raw_bytes)}
        self.table = table
        self.ordered = sorted(table.keys(), key=_oid_sort_key)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.running = True
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while self.running:
            try:
                data, addr = self.sock.recvfrom(65535)
            except OSError:
                return
            try:
                requested = svc._snmp_parse_varbinds(data)
                if not requested:
                    continue
                start_oid = requested[0][0]
                following = [o for o in self.ordered if _oid_sort_key(o) > _oid_sort_key(start_oid)]
                chunk = following[:10]
                if chunk:
                    varbinds = [(o, self.table[o][0], self.table[o][1]) for o in chunk]
                else:
                    varbinds = [(start_oid, 0x82, b"")]  # endOfMibView
                self.sock.sendto(_encode_response(1, varbinds), addr)
            except Exception:
                continue

    def stop(self):
        self.running = False
        try:
            self.sock.close()
        except Exception:
            pass


class SnmpCodecTests(unittest.TestCase):
    def test_oid_encode_decode_roundtrip(self):
        for oid in ("1.3.6.1.2.1.1.1.0", svc.LLDP_REM_SYS_NAME, "1.3.6.1.4.1.9.9.23.1.2.1.1.6"):
            encoded = svc._snmp_encode_oid(oid)
            # Strip the tag/length header before decoding the body.
            decoded = svc._snmp_decode_oid(encoded[2:])
            self.assertEqual(decoded, oid)

    def test_mac_formatting_and_octet_display(self):
        self.assertEqual(svc._snmp_format_mac(b"\xaa\xbb\xcc\xdd\xee\xff"), "AA:BB:CC:DD:EE:FF")
        self.assertIsNone(svc._snmp_format_mac(b"\x01\x02"))
        # Binary MAC must render as a MAC, printable text must render as text.
        self.assertEqual(svc._snmp_octets_to_display(b"\x00\x1b\x21\x3c\x4d\x5e"), "00:1B:21:3C:4D:5E")
        self.assertEqual(svc._snmp_octets_to_display(b"Gi0/1"), "Gi0/1")

    def test_getbulk_request_encodes_max_repetitions(self):
        packet = svc._snmp_build_get_request("public", ["1.3.6.1.2.1.1"], 7,
                                             svc.SNMP_PDU_GETBULK, max_repetitions=25)
        self.assertIn(bytes([svc.SNMP_PDU_GETBULK]), packet)


class SnmpWalkTests(unittest.TestCase):
    def test_walk_collects_full_table_and_stops_at_subtree_end(self):
        table = {
            f"{svc.IF_DESCR}.1": (0x04, b"GigabitEthernet0/0"),
            f"{svc.IF_DESCR}.2": (0x04, b"GigabitEthernet0/1"),
            f"{svc.IF_DESCR}.3": (0x04, b"Vlan1"),
            # Outside the walked subtree; must not be returned.
            f"{svc.IF_TYPE}.1": (0x02, b"\x06"),
        }
        agent = FakeSnmpAgent(table)
        try:
            svc.SNMP_PORT_ORIGINAL = svc.SNMP_PORT
            svc.SNMP_PORT = agent.port
            rows = svc._snmp_walk("127.0.0.1", "public", svc.IF_DESCR, 2.0)
        finally:
            svc.SNMP_PORT = svc.SNMP_PORT_ORIGINAL
            agent.stop()

        self.assertEqual(len(rows), 3)
        values = [svc._snmp_decode_value(tag, raw) for _, tag, raw in rows]
        self.assertEqual(values, ["GigabitEthernet0/0", "GigabitEthernet0/1", "Vlan1"])

    def test_walk_map_indexes_by_row_suffix(self):
        table = {
            f"{svc.IF_DESCR}.10": (0x04, b"Eth1/10"),
            f"{svc.IF_DESCR}.11": (0x04, b"Eth1/11"),
        }
        agent = FakeSnmpAgent(table)
        try:
            original = svc.SNMP_PORT
            svc.SNMP_PORT = agent.port
            mapped = svc._snmp_walk_map("127.0.0.1", "public", svc.IF_DESCR, 2.0)
        finally:
            svc.SNMP_PORT = original
            agent.stop()
        self.assertEqual(mapped, {"10": "Eth1/10", "11": "Eth1/11"})

    def test_walk_returns_empty_when_agent_silent(self):
        # Unbound port: the walk must degrade to empty rather than raise.
        rows = svc._snmp_walk("127.0.0.1", "public", svc.IF_DESCR, 0.4)
        self.assertEqual(rows, [])


class CollectorTests(unittest.TestCase):
    def _run_with_agent(self, table, fn):
        agent = FakeSnmpAgent(table)
        original = svc.SNMP_PORT
        try:
            svc.SNMP_PORT = agent.port
            return fn()
        finally:
            svc.SNMP_PORT = original
            agent.stop()

    def test_collect_interfaces_merges_tables(self):
        table = {
            f"{svc.IF_DESCR}.1": (0x04, b"GigabitEthernet0/0"),
            f"{svc.IF_NAME}.1": (0x04, b"Gi0/0"),
            f"{svc.IF_ALIAS}.1": (0x04, b"uplink to core"),
            f"{svc.IF_ADMIN_STATUS}.1": (0x02, b"\x01"),
            f"{svc.IF_OPER_STATUS}.1": (0x02, b"\x01"),
            f"{svc.IF_HIGH_SPEED}.1": (0x42, b"\x03\xe8"),  # 1000 Mbps
            f"{svc.IF_PHYS_ADDRESS}.1": (0x04, b"\x00\x1b\x21\x3c\x4d\x5e"),
        }
        interfaces = self._run_with_agent(
            table, lambda: svc._collect_interfaces("127.0.0.1", "public", 2.0)
        )
        self.assertIn("1", interfaces)
        iface = interfaces["1"]
        self.assertEqual(iface["interface_name"], "Gi0/0")
        self.assertEqual(iface["description"], "uplink to core")
        self.assertEqual(iface["admin_status"], "up")
        self.assertEqual(iface["oper_status"], "up")
        self.assertEqual(iface["speed_mbps"], 1000)
        self.assertEqual(iface["mac_address"], "00:1B:21:3C:4D:5E")

    def test_collect_lldp_neighbors_maps_local_and_remote_ports(self):
        # lldpRem index is timeMark.localPortNum.remIndex
        table = {
            f"{svc.LLDP_REM_SYS_NAME}.0.5.1": (0x04, b"core-switch-01"),
            f"{svc.LLDP_REM_PORT_ID}.0.5.1": (0x04, b"Gi1/0/24"),
            f"{svc.LLDP_REM_CHASSIS_ID}.0.5.1": (0x04, b"\x00\x1b\x21\xaa\xbb\xcc"),
            f"{svc.LLDP_LOC_PORT_ID}.5": (0x04, b"Gi0/1"),
        }
        neighbors = self._run_with_agent(
            table, lambda: svc._collect_lldp_neighbors("127.0.0.1", "public", 2.0)
        )
        self.assertEqual(len(neighbors), 1)
        n = neighbors[0]
        self.assertEqual(n["remote_system"], "core-switch-01")
        self.assertEqual(n["remote_port"], "Gi1/0/24")
        self.assertEqual(n["local_port"], "Gi0/1")
        self.assertEqual(n["remote_chassis_id"], "00:1B:21:AA:BB:CC")
        self.assertEqual(n["protocol"], "lldp")

    def test_collect_cdp_neighbors_resolves_local_interface_name(self):
        table = {
            f"{svc.CDP_CACHE_DEVICE_ID}.3.1": (0x04, b"edge-router"),
            f"{svc.CDP_CACHE_DEVICE_PORT}.3.1": (0x04, b"FastEthernet0/1"),
            f"{svc.CDP_CACHE_PLATFORM}.3.1": (0x04, b"cisco WS-C2960"),
            f"{svc.CDP_CACHE_ADDRESS}.3.1": (0x04, bytes([10, 30, 100, 9])),
        }
        interfaces = {"3": {"interface_name": "Gi0/3"}}
        neighbors = self._run_with_agent(
            table,
            lambda: svc._collect_cdp_neighbors("127.0.0.1", "public", 2.0, None, interfaces),
        )
        self.assertEqual(len(neighbors), 1)
        n = neighbors[0]
        self.assertEqual(n["remote_system"], "edge-router")
        self.assertEqual(n["remote_port"], "FastEthernet0/1")
        self.assertEqual(n["local_port"], "Gi0/3")
        self.assertEqual(n["remote_ip"], "10.30.100.9")
        self.assertEqual(n["protocol"], "cdp")

    def test_collect_arp_table_parses_ifindex_and_ip(self):
        table = {
            f"{svc.IP_NET_TO_MEDIA_PHYS}.4.10.30.100.25": (0x04, b"\xde\xad\xbe\xef\x00\x01"),
        }
        arp = self._run_with_agent(
            table, lambda: svc._collect_arp_table("127.0.0.1", "public", 2.0)
        )
        self.assertEqual(arp, [{"ifindex": "4", "ip": "10.30.100.25", "mac": "DE:AD:BE:EF:00:01"}])

    def test_collect_fdb_maps_mac_to_ifindex(self):
        table = {
            f"{svc.DOT1D_TP_FDB_PORT}.0.27.33.60.77.94": (0x02, b"\x07"),
            f"{svc.DOT1D_BASE_PORT_IFINDEX}.7": (0x02, b"\x0b"),
        }
        fdb = self._run_with_agent(
            table, lambda: svc._collect_fdb("127.0.0.1", "public", 2.0)
        )
        self.assertEqual(len(fdb), 1)
        self.assertEqual(fdb[0]["mac"], "00:1B:21:3C:4D:5E")
        self.assertEqual(fdb[0]["bridge_port"], 7)
        self.assertEqual(fdb[0]["ifindex"], 11)


class ProbePortResolutionTests(unittest.TestCase):
    def test_default_profile_is_extended(self):
        resolved = svc.IPAMAdvancedService._resolve_probe_ports({})
        self.assertEqual(resolved, svc.COMMON_PROBE_PORTS)
        # Max-visibility default must include database and OT/ICS services.
        for port in (1433, 6379, 27017, 502, 623):
            self.assertIn(port, resolved)

    def test_fast_profile_is_smaller(self):
        fast = svc.IPAMAdvancedService._resolve_probe_ports({"port_profile": "fast"})
        self.assertEqual(fast, svc.FAST_PROBE_PORTS)
        self.assertLess(len(fast), len(svc.COMMON_PROBE_PORTS))

    def test_explicit_ports_are_sanitised_and_capped(self):
        resolved = svc.IPAMAdvancedService._resolve_probe_ports(
            {"ports": [443, 80, 80, "22", 0, 70000, "junk"]}
        )
        self.assertEqual(resolved, [22, 80, 443])

    def test_invalid_ports_fall_back_to_default(self):
        self.assertEqual(
            svc.IPAMAdvancedService._resolve_probe_ports({"ports": ["junk", 0]}),
            svc.COMMON_PROBE_PORTS,
        )


if __name__ == "__main__":
    unittest.main()
