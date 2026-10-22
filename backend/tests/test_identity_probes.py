"""Tests for the unauthenticated identity probes and their inference rules.

Covers NetBIOS/mDNS/SSDP/HTTP fingerprint parsing and, importantly, the priority
rules: higher-confidence sources (SNMP, DNS) must not be overwritten by weaker ones.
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


class FakeUdpResponder:
    """Answers a single UDP request with a canned payload."""

    def __init__(self, payload: bytes):
        self.payload = payload
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.running = True
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while self.running:
            try:
                _, addr = self.sock.recvfrom(4096)
                self.sock.sendto(self.payload, addr)
            except OSError:
                return

    def stop(self):
        self.running = False
        try:
            self.sock.close()
        except Exception:
            pass


def _build_netbios_response(names):
    """Build a minimal NBSTAT response carrying (name, suffix, is_group) tuples."""
    header = b"\x82\x28" + b"\x84\x00" + b"\x00\x00" + b"\x00\x01" + b"\x00\x00\x00\x00"
    encoded_name = b"\x20" + svc._NETBIOS_WILDCARD_NAME + b"\x00"
    rr = b"\x00\x21" + b"\x00\x01" + b"\x00\x00\x00\x00" + b"\x00\x65"
    body = bytes([len(names)])
    for name, suffix, is_group in names:
        body += name.ljust(15).encode()[:15]
        body += bytes([suffix])
        body += (b"\x84\x00" if is_group else b"\x04\x00")
    return header + encoded_name + rr + body


class NetbiosProbeTests(unittest.TestCase):
    def _probe_with(self, payload):
        responder = FakeUdpResponder(payload)
        original = svc.NETBIOS_PORT
        try:
            svc.NETBIOS_PORT = responder.port
            return svc._probe_netbios("127.0.0.1", 2.0)
        finally:
            svc.NETBIOS_PORT = original
            responder.stop()

    def test_extracts_hostname_and_workgroup(self):
        payload = _build_netbios_response([
            ("WORKSTATION1", 0x00, False),
            ("WORKGROUP", 0x00, True),
        ])
        result = self._probe_with(payload)
        self.assertEqual(result.get("hostname"), "WORKSTATION1")
        self.assertEqual(result.get("workgroup"), "WORKGROUP")

    def test_silent_host_returns_empty(self):
        self.assertEqual(svc._probe_netbios("127.0.0.1", 0.3), {})


class MdnsProbeTests(unittest.TestCase):
    def test_extracts_service_types(self):
        payload = b"\x00\x00\x84\x00" + b"\x00\x00\x00\x02" + b"\x00\x00\x00\x00"
        # DNS labels are length-prefixed: "_ipp" is 4 bytes, "_airplay" is 8.
        payload += b"\x04_ipp\x04_tcp\x05local\x00"
        payload += b"\x08_airplay\x04_tcp\x05local\x00"
        responder = FakeUdpResponder(payload)
        original = svc.MDNS_PORT
        try:
            svc.MDNS_PORT = responder.port
            result = svc._probe_mdns("127.0.0.1", 2.0)
        finally:
            svc.MDNS_PORT = original
            responder.stop()
        self.assertIn("_ipp._tcp", result.get("services", []))
        self.assertIn("_airplay._tcp", result.get("services", []))


class SsdpProbeTests(unittest.TestCase):
    def test_extracts_server_header(self):
        payload = (
            b"HTTP/1.1 200 OK\r\n"
            b"CACHE-CONTROL: max-age=1800\r\n"
            b"SERVER: Linux/3.14 UPnP/1.0 GLiNet/1.0\r\n"
            b"ST: upnp:rootdevice\r\n\r\n"
        )
        responder = FakeUdpResponder(payload)
        original = svc.SSDP_PORT
        try:
            svc.SSDP_PORT = responder.port
            result = svc._probe_ssdp("127.0.0.1", 2.0)
        finally:
            svc.SSDP_PORT = original
            responder.stop()
        self.assertIn("GLiNet", result.get("server", ""))


class IdentityInferenceTests(unittest.TestCase):
    def test_netbios_supplies_windows_hostname(self):
        identity, snmp_ok, dns_ok, tls_ok = svc.IPAMAdvancedService._infer_identity(
            open_ports=[445], banners={}, snmp_data={},
            netbios={"hostname": "FINANCE-PC", "workgroup": "CORP"},
        )
        self.assertEqual(identity["system_name"], "FINANCE-PC")
        self.assertEqual(identity["os"], "Windows")
        self.assertIn("CORP", identity["description"])
        self.assertTrue(dns_ok)

    def test_snmp_hostname_outranks_netbios(self):
        identity, _, _, _ = svc.IPAMAdvancedService._infer_identity(
            open_ports=[], banners={},
            snmp_data={svc.SNMP_SYSNAME_OID: "core-switch"},
            netbios={"hostname": "SHOULD-NOT-WIN"},
        )
        self.assertEqual(identity["system_name"], "core-switch")

    def test_dns_ptr_outranks_netbios(self):
        identity, _, _, _ = svc.IPAMAdvancedService._infer_identity(
            open_ports=[], banners={}, snmp_data={},
            ptr_hostname="host.lab.local",
            netbios={"hostname": "SHOULD-NOT-WIN"},
        )
        self.assertEqual(identity["system_name"], "host.lab.local")

    def test_mdns_printer_services_classify_device_type(self):
        identity, _, _, _ = svc.IPAMAdvancedService._infer_identity(
            open_ports=[9100], banners={}, snmp_data={},
            mdns={"services": ["_ipp._tcp", "_pdl-datastream._tcp"]},
        )
        self.assertEqual(identity["device_type"], "Printer")

    def test_mdns_apple_services_imply_macos(self):
        identity, _, _, _ = svc.IPAMAdvancedService._infer_identity(
            open_ports=[], banners={}, snmp_data={},
            mdns={"services": ["_airplay._tcp", "_raop._tcp"]},
        )
        self.assertEqual(identity["os"], "MacOS")

    def test_ssdp_server_header_sets_os(self):
        identity, _, _, _ = svc.IPAMAdvancedService._infer_identity(
            open_ports=[], banners={}, snmp_data={},
            ssdp={"server": "Linux/3.14 UPnP/1.0"},
        )
        self.assertEqual(identity["os"], "Linux")
        self.assertIn("SSDP", identity["description"])

    def test_http_title_used_as_description_when_nothing_better(self):
        identity, _, _, _ = svc.IPAMAdvancedService._infer_identity(
            open_ports=[80], banners={}, snmp_data={},
            http_fp={"title": "UniFi Network", "server": "nginx"},
        )
        self.assertIn("UniFi Network", identity["description"])

    def test_snmp_description_outranks_http_title(self):
        identity, _, _, _ = svc.IPAMAdvancedService._infer_identity(
            open_ports=[80], banners={},
            snmp_data={svc.SNMP_SYSDESCR_OID: "Cisco IOS Software"},
            http_fp={"title": "Should not replace"},
        )
        self.assertIn("Cisco IOS Software", identity["description"])

    def test_no_signals_yields_empty_identity(self):
        identity, snmp_ok, dns_ok, tls_ok = svc.IPAMAdvancedService._infer_identity(
            open_ports=[], banners={}, snmp_data={},
        )
        self.assertEqual(identity, {})
        self.assertFalse(snmp_ok or dns_ok or tls_ok)


if __name__ == "__main__":
    unittest.main()
