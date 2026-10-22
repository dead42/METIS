"""Parser tests for managed device config pull.

Uses realistic captured output shapes for each supported platform. Parsers are the
most fragile part of the pipeline, so each normalizes into the same contract:
hostname/model/os_version plus interfaces, vlans, arp, neighbors, routes, leases.
"""

import pathlib
import sys
import unittest

BACKEND_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import device_connectors as dc

CISCO_VERSION = """
Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.2(4)E7, RELEASE SOFTWARE
Model number                         : WS-C2960X-48FPD-L
System serial number                 : FOC1234X5YZ
"""

CISCO_RUNNING = """
hostname core-sw-01
!
interface GigabitEthernet1/0/1
 description Uplink to edge-router
 switchport access vlan 10
!
interface GigabitEthernet1/0/2
 description Spare port
 shutdown
!
interface Vlan10
 ip address 10.30.100.2 255.255.255.0
!
"""

CISCO_IF_BRIEF = """
Interface              IP-Address      OK? Method Status                Protocol
GigabitEthernet1/0/1   unassigned      YES unset  up                    up
GigabitEthernet1/0/2   unassigned      YES unset  administratively down down
Vlan10                 10.30.100.2     YES NVRAM  up                    up
"""

CISCO_VLAN = """
VLAN Name                             Status    Ports
---- -------------------------------- --------- -------------------------------
10   USERS                            active    Gi1/0/1
20   VOICE                            active    Gi1/0/3
"""

CISCO_ARP = """
Protocol  Address          Age (min)  Hardware Addr   Type   Interface
Internet  10.30.100.25            12   0011.2233.4455  ARPA   Vlan10
Internet  10.30.100.26             4   00aa.bbcc.ddee  ARPA   Vlan10
"""

CISCO_LLDP = """
------------------------------------------------
Local Intf: Gi1/0/1
Chassis id: 0011.2233.9999
Port id: Gi0/1
System Name: edge-router

------------------------------------------------
Local Intf: Gi1/0/5
Port id: eth0
System Name: esxi-host-01
"""

CISCO_CDP = """
-------------------------
Device ID: edge-router.lab.local
Entry address(es):
  IP address: 10.30.100.1
Platform: cisco ISR4331,  Capabilities: Router
Interface: GigabitEthernet1/0/1,  Port ID (outgoing port): GigabitEthernet0/0/1
"""

CISCO_IOS_MAC_TABLE = """
          Mac Address Table
-------------------------------------------

Vlan    Mac Address       Type        Ports
----    -----------       --------    -----
  10    0011.2233.4455    DYNAMIC     Gi1/0/1
  10    00aa.bbcc.ddee    DYNAMIC     Gi1/0/3
"""

# NX-OS prefixes each row with a "*" (primary) or "+" (vPC peer-link) marker
# column, and has extra age/secure/ntfy columns between type and port that IOS
# does not, so the naive IOS-shaped parse would silently drop every row.
CISCO_NXOS_MAC_TABLE = """
   VLAN     MAC Address      Type      age     Secure NTFY Ports
---------+-----------------+--------+---------+------+----+------------------
*  10      0011.2233.4455    dynamic   0         F      F    Eth1/1
+  10      00aa.bbcc.ddee    dynamic   0         F      F    Eth1/2
"""

OPENWRT_RELEASE = """
DISTRIB_ID='OpenWrt'
DISTRIB_RELEASE='21.02.3'
DISTRIB_TARGET='ath79/generic'
DISTRIB_DESCRIPTION='OpenWrt 21.02.3 r16554-1d4dea6d4f'
"""

OPENWRT_ADDR = """
1: lo    inet 127.0.0.1/8 scope host lo
2: br-lan    inet 192.168.8.1/24 brd 192.168.8.255 scope global br-lan
3: eth0    inet 10.30.100.50/24 brd 10.30.100.255 scope global eth0
"""

OPENWRT_NEIGH = """
192.168.8.101 dev br-lan lladdr aa:bb:cc:11:22:33 REACHABLE
192.168.8.102 dev br-lan lladdr aa:bb:cc:44:55:66 STALE
"""

OPENWRT_LEASES = """
1755012345 aa:bb:cc:11:22:33 192.168.8.101 laptop-01 01:aa:bb:cc:11:22:33
1755012999 aa:bb:cc:44:55:66 192.168.8.102 * 01:aa:bb:cc:44:55:66
"""

OPENWRT_ROUTES = """
default via 10.30.100.1 dev eth0 proto static
192.168.8.0/24 dev br-lan proto kernel scope link
10.0.0.0/8 via 10.30.100.254 dev eth0 proto static
"""

PFSENSE_CONFIG = """<?xml version="1.0"?>
<pfsense>
  <system>
    <hostname>fw-edge</hostname>
    <domain>lab.local</domain>
  </system>
  <interfaces>
    <wan>
      <if>em0</if>
      <descr>WAN</descr>
      <ipaddr>203.0.113.10</ipaddr>
      <subnet>29</subnet>
      <enable></enable>
    </wan>
    <lan>
      <if>em1</if>
      <descr>LAN</descr>
      <ipaddr>10.30.100.1</ipaddr>
      <subnet>24</subnet>
      <enable></enable>
    </lan>
  </interfaces>
  <dhcpd>
    <lan>
      <staticmap>
        <mac>00:1b:21:aa:bb:cc</mac>
        <ipaddr>10.30.100.50</ipaddr>
        <hostname>printer-01</hostname>
      </staticmap>
    </lan>
  </dhcpd>
</pfsense>
"""

PFSENSE_ARP = """
? (10.30.100.25) at 00:11:22:33:44:55 on em1 expires in 1200 seconds [ethernet]
? (10.30.100.26) at 00:aa:bb:cc:dd:ee on em1 expires in 900 seconds [ethernet]
"""

PFSENSE_IFCONFIG = """
em1: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> metric 0 mtu 1500
    inet 10.30.100.1 netmask 0xffffff00 broadcast 10.30.100.255
    ether 00:11:22:33:44:55
    status: active
em2: flags=8842<BROADCAST,RUNNING,SIMPLEX,MULTICAST> metric 0 mtu 1500
    ether 00:aa:bb:cc:dd:ee
    status: no carrier
"""

PFSENSE_ROUTES = """
Routing tables
Internet:
Destination        Gateway            Flags     Netif Expire
default            10.30.100.254      UGS       em1
10.30.100.0/24     link#2             U         em1
"""

ESXI_VERSION = """
   Product: VMware ESXi
   Version: 7.0.3
   Build: Releasebuild-19193900
"""

ESXI_HOSTNAME = """
   Domain Name: lab.local
   Fully Qualified Domain Name: esxi-01.lab.local
   Host Name: esxi-01
"""

ESXI_IFACE = """
Name  IPv4 Address   IPv4 Netmask   IPv4 Broadcast  Address Type  Gateway      DHCP DNS
----  -------------  -------------  --------------  ------------  -----------  --------
vmk0  10.30.100.60   255.255.255.0  10.30.100.255   STATIC        10.30.100.1     false
"""

ESXI_NICS = """
Name    PCI Device    Driver  Admin Status  Link Status  Speed  Duplex  MAC Address         MTU  Description
------  ------------  ------  ------------  -----------  -----  ------  -----------------   ---- -----------
vmnic0  0000:01:00.0  ixgbe   Up            Up           10000  Full    00:50:56:aa:bb:cc   1500 Intel
"""

PANOS_VERSION = """<response status="success"><result><system>
<hostname>pa-fw-01</hostname><model>PA-440</model><sw-version>11.0.2</sw-version>
</system></result></response>"""

PANOS_ARP = """<response status="success"><result><entries>
<entry><status>c</status><ip>10.30.100.30</ip><mac>00:1b:21:de:ad:01</mac><interface>ethernet1/1</interface></entry>
</entries></result></response>"""

PANOS_IFACE = """<response status="success"><result><ifnet>
<entry><name>ethernet1/1</name><ip>10.30.100.254/24</ip></entry>
<entry><name>ethernet1/2</name><ip>N/A</ip></entry>
</ifnet></result></response>"""


class MacNormalizationTests(unittest.TestCase):
    def test_normalizes_cisco_and_colon_forms(self):
        self.assertEqual(dc._normalize_mac("0011.2233.4455"), "00:11:22:33:44:55")
        self.assertEqual(dc._normalize_mac("aa:bb:cc:11:22:33"), "AA:BB:CC:11:22:33")
        self.assertEqual(dc._normalize_mac("00-1B-21-AA-BB-CC"), "00:1B:21:AA:BB:CC")

    def test_leaves_unparseable_value_recognisable(self):
        self.assertEqual(dc._normalize_mac("incomplete"), "INCOMPLETE")


class CiscoParserTests(unittest.TestCase):
    def setUp(self):
        self.parsed = dc.parse_cisco({
            "version": CISCO_VERSION,
            "running_config": CISCO_RUNNING,
            "interfaces": CISCO_IF_BRIEF,
            "vlans": CISCO_VLAN,
            "arp": CISCO_ARP,
            "lldp": CISCO_LLDP,
            "cdp": CISCO_CDP,
        })

    def test_identity(self):
        self.assertEqual(self.parsed["hostname"], "core-sw-01")
        self.assertEqual(self.parsed["model"], "WS-C2960X-48FPD-L")
        self.assertEqual(self.parsed["os_version"], "15.2(4)E7")

    def test_interfaces_with_description_vlan_and_ip(self):
        by_name = {i["name"]: i for i in self.parsed["interfaces"]}
        self.assertEqual(by_name["GigabitEthernet1/0/1"]["description"], "Uplink to edge-router")
        self.assertEqual(by_name["GigabitEthernet1/0/1"]["vlan"], 10)
        self.assertEqual(by_name["Vlan10"]["ip"], "10.30.100.2")
        self.assertEqual(by_name["Vlan10"]["mask"], "255.255.255.0")

    def test_interface_brief_discovers_interfaces_without_running_config(self):
        parsed = dc.parse_cisco({
            "running_config": "",
            "interfaces": CISCO_IF_BRIEF,
            "arp": CISCO_ARP,
        })
        by_name = {i["name"]: i for i in parsed["interfaces"]}
        self.assertEqual(by_name["GigabitEthernet1/0/1"]["oper_status"], "up")
        self.assertEqual(by_name["Vlan10"]["ip"], "10.30.100.2")
        self.assertEqual(len(parsed["arp"]), 2)

    def test_shutdown_interface_marked_admin_down(self):
        by_name = {i["name"]: i for i in self.parsed["interfaces"]}
        self.assertEqual(by_name["GigabitEthernet1/0/2"]["admin_status"], "down")
        self.assertEqual(by_name["GigabitEthernet1/0/1"]["admin_status"], "up")

    def test_vlans(self):
        self.assertEqual(self.parsed["vlans"], [{"id": 10, "name": "USERS"}, {"id": 20, "name": "VOICE"}])

    def test_arp_macs_normalized(self):
        macs = {a["ip"]: a["mac"] for a in self.parsed["arp"]}
        self.assertEqual(macs["10.30.100.25"], "00:11:22:33:44:55")
        self.assertEqual(macs["10.30.100.26"], "00:AA:BB:CC:DD:EE")

    def test_lldp_and_cdp_neighbors_both_captured(self):
        protocols = {n["protocol"] for n in self.parsed["neighbors"]}
        self.assertEqual(protocols, {"lldp", "cdp"})
        lldp = [n for n in self.parsed["neighbors"] if n["protocol"] == "lldp"]
        self.assertIn("edge-router", [n["remote_system"] for n in lldp])
        cdp = [n for n in self.parsed["neighbors"] if n["protocol"] == "cdp"][0]
        self.assertEqual(cdp["local_port"], "GigabitEthernet1/0/1")
        self.assertEqual(cdp["remote_port"], "GigabitEthernet0/0/1")
        self.assertEqual(cdp["remote_ip"], "10.30.100.1")


class CiscoMacTableParsingTests(unittest.TestCase):
    """cisco_nxos previously had no "mac_table" command at all, so parse_cisco
    (shared by cisco_ios and cisco_nxos) always returned an empty mac_table for
    NX-OS -- silently losing FDB-based L2 topology links for Nexus switches."""

    def test_nxos_platform_now_has_mac_table_command(self):
        self.assertIn("mac_table", dc.PLATFORM_COMMANDS["cisco_nxos"]["commands"])
        self.assertEqual(
            dc.PLATFORM_COMMANDS["cisco_nxos"]["commands"]["mac_table"],
            "show mac address-table",
        )

    def test_ios_mac_table_parses(self):
        parsed = dc.parse_cisco({"mac_table": CISCO_IOS_MAC_TABLE})
        self.assertEqual(len(parsed["mac_table"]), 2)
        by_mac = {row["mac"]: row for row in parsed["mac_table"]}
        self.assertEqual(by_mac["00:11:22:33:44:55"]["vlan"], 10)
        self.assertEqual(by_mac["00:11:22:33:44:55"]["interface"], "Gi1/0/1")
        self.assertEqual(by_mac["00:11:22:33:44:55"]["type"], "DYNAMIC")

    def test_nxos_mac_table_with_marker_column_parses(self):
        """NX-OS output has a leading */+ marker and extra columns that must not
        cause rows to be silently dropped."""
        parsed = dc.parse_cisco({"mac_table": CISCO_NXOS_MAC_TABLE})
        self.assertEqual(len(parsed["mac_table"]), 2)
        by_mac = {row["mac"]: row for row in parsed["mac_table"]}
        self.assertEqual(by_mac["00:11:22:33:44:55"]["vlan"], 10)
        self.assertEqual(by_mac["00:11:22:33:44:55"]["interface"], "Eth1/1")
        self.assertEqual(by_mac["00:AA:BB:CC:DD:EE"]["interface"], "Eth1/2")

    def test_nxos_end_to_end_pull_shape_includes_mac_table(self):
        """PLATFORM_PARSERS maps cisco_nxos -> parse_cisco; confirm the full
        pipeline (command lookup + parser) now yields mac_table rows."""
        parser = dc.PLATFORM_PARSERS["cisco_nxos"]
        parsed = parser({"mac_table": CISCO_NXOS_MAC_TABLE})
        self.assertEqual(len(parsed["mac_table"]), 2)


class OpenWrtParserTests(unittest.TestCase):
    def setUp(self):
        self.parsed = dc.parse_openwrt({
            "hostname": "gl-router\n",
            "version": OPENWRT_RELEASE,
            "interfaces": OPENWRT_ADDR,
            "arp": OPENWRT_NEIGH,
            "dhcp_leases": OPENWRT_LEASES,
            "routes": OPENWRT_ROUTES,
        })

    def test_identity(self):
        self.assertEqual(self.parsed["hostname"], "gl-router")
        self.assertIn("OpenWrt 21.02.3", self.parsed["os_version"])
        self.assertEqual(self.parsed["model"], "ath79/generic")

    def test_interfaces_exclude_loopback_prefix_parsed(self):
        by_name = {i["name"]: i for i in self.parsed["interfaces"]}
        self.assertEqual(by_name["br-lan"]["ip"], "192.168.8.1")
        self.assertEqual(by_name["br-lan"]["prefix_len"], 24)
        self.assertEqual(by_name["eth0"]["ip"], "10.30.100.50")

    def test_arp_and_leases(self):
        self.assertEqual(len(self.parsed["arp"]), 2)
        leases = {l["ip"]: l for l in self.parsed["dhcp_leases"]}
        self.assertEqual(leases["192.168.8.101"]["hostname"], "laptop-01")
        # "*" means the client supplied no hostname and must not be stored literally.
        self.assertIsNone(leases["192.168.8.102"]["hostname"])

    def test_routes_only_include_next_hops(self):
        next_hops = {r["next_hop"] for r in self.parsed["routes"]}
        self.assertEqual(next_hops, {"10.30.100.1", "10.30.100.254"})


class PfSenseParserTests(unittest.TestCase):
    def setUp(self):
        self.parsed = dc.parse_pfsense({
            "running_config": PFSENSE_CONFIG,
            "version": "2.7.2-RELEASE\n",
            "arp": PFSENSE_ARP,
            "interfaces": PFSENSE_IFCONFIG,
            "routes": PFSENSE_ROUTES,
            "hostname": "fw-edge\n",
        })

    def test_hostname_includes_domain(self):
        self.assertEqual(self.parsed["hostname"], "fw-edge.lab.local")

    def test_interfaces_from_config_xml(self):
        by_name = {i["name"]: i for i in self.parsed["interfaces"]}
        self.assertEqual(by_name["lan"]["ip"], "10.30.100.1")
        self.assertEqual(by_name["lan"]["physical"], "em1")
        self.assertEqual(by_name["lan"]["description"], "LAN")
        self.assertEqual(by_name["wan"]["admin_status"], "up")

    def test_static_dhcp_mappings(self):
        self.assertEqual(self.parsed["dhcp_leases"][0]["ip"], "10.30.100.50")
        self.assertEqual(self.parsed["dhcp_leases"][0]["mac"], "00:1B:21:AA:BB:CC")

    def test_arp(self):
        self.assertEqual(len(self.parsed["arp"]), 2)
        self.assertEqual(self.parsed["arp"][0]["interface"], "em1")

    def test_live_interfaces_and_routes(self):
        by_physical = {i["physical"]: i for i in self.parsed["interfaces"]}
        self.assertEqual(by_physical["em1"]["oper_status"], "up")
        self.assertEqual(by_physical["em1"]["prefix_len"], 24)
        self.assertEqual(by_physical["em2"]["oper_status"], "down")
        self.assertEqual(self.parsed["routes"][0]["next_hop"], "10.30.100.254")

    def test_malformed_xml_does_not_raise(self):
        parsed = dc.parse_pfsense({"running_config": "<pfsense><broken>"})
        self.assertEqual(parsed["interfaces"], [])


class EsxiParserTests(unittest.TestCase):
    def setUp(self):
        self.parsed = dc.parse_esxi({
            "version": ESXI_VERSION,
            "hostname": ESXI_HOSTNAME,
            "interfaces": ESXI_IFACE,
            "nics": ESXI_NICS,
            "arp": "10.30.100.61  00:50:56:11:22:33  vmk0",
        })

    def test_identity(self):
        self.assertEqual(self.parsed["hostname"], "esxi-01.lab.local")
        self.assertEqual(self.parsed["os_version"], "ESXi 7.0.3")
        self.assertEqual(self.parsed["model"], "VMware ESXi")

    def test_vmkernel_and_physical_nics(self):
        by_name = {i["name"]: i for i in self.parsed["interfaces"]}
        self.assertEqual(by_name["vmk0"]["ip"], "10.30.100.60")
        self.assertEqual(by_name["vmnic0"]["mac"], "00:50:56:AA:BB:CC")
        self.assertEqual(by_name["vmnic0"]["oper_status"], "up")


class PanosParserTests(unittest.TestCase):
    def setUp(self):
        self.parsed = dc.parse_panos({
            "version": PANOS_VERSION,
            "interfaces": PANOS_IFACE,
            "arp": PANOS_ARP,
        })

    def test_identity(self):
        self.assertEqual(self.parsed["hostname"], "pa-fw-01")
        self.assertEqual(self.parsed["model"], "PA-440")
        self.assertEqual(self.parsed["os_version"], "11.0.2")

    def test_interfaces_skip_na_addresses(self):
        by_name = {i["name"]: i for i in self.parsed["interfaces"]}
        self.assertEqual(by_name["ethernet1/1"]["ip"], "10.30.100.254")
        self.assertEqual(by_name["ethernet1/1"]["prefix_len"], 24)
        self.assertNotIn("ip", by_name["ethernet1/2"])

    def test_arp(self):
        self.assertEqual(self.parsed["arp"][0]["mac"], "00:1B:21:DE:AD:01")

    def test_malformed_xml_does_not_raise(self):
        parsed = dc.parse_panos({"version": "not xml at all"})
        self.assertIsNone(parsed["hostname"])


class PullGuardTests(unittest.TestCase):
    def test_unsupported_platform_is_rejected(self):
        result = dc.pull_and_parse("not_a_platform", "10.0.0.1", None, {"username": "x", "secret": "y"})
        self.assertIn("Unsupported platform", result["error"])

    def test_missing_credential_is_rejected_before_connecting(self):
        result = dc.pull_and_parse("cisco_ios", "10.0.0.1", None, None)
        self.assertEqual(result["error"], "No credential assigned to this device")

    def test_ssh_platform_requires_username(self):
        result = dc.pull_and_parse("cisco_ios", "10.0.0.1", None, {"secret": "pw"})
        self.assertEqual(result["error"], "Credential has no username")

    def test_api_platform_requires_key(self):
        result = dc.pull_and_parse("panos", "10.0.0.1", None, {"username": "admin"})
        self.assertEqual(result["error"], "Credential has no API key")

    def test_render_raw_config_skips_empty_sections(self):
        rendered = dc.render_raw_config({"version": "v1", "arp": "", "routes": "r"})
        self.assertIn("===== version =====", rendered)
        self.assertIn("===== routes =====", rendered)
        self.assertNotIn("===== arp =====", rendered)


if __name__ == "__main__":
    unittest.main()
