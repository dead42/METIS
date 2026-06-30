"""
IPAM Import Pipeline Test Suite
Runs inside the backend container: python ipam_import_test.py
Tests the column mapper, value parser, and field validator in isolation.
"""
import sys, csv, io, re, json
from typing import Optional, List

# ── Reproduce the exact map_header_cell() from main.py ─────────────────────────
def map_header_cell(col_name: str) -> Optional[str]:
    n = (col_name or '').strip().lower()
    if not n:
        return None
    if 'location' in n or 'site' in n:
        return 'network_location'
    # DNS before network/ip/address
    if 'dns' in n and 'primary' in n:
        return 'dns_primary'
    if 'dns' in n and 'secondary' in n:
        return 'dns_secondary'
    # Gateway before network/ip
    if any(k in n for k in ['gateway', 'default route', 'default gw']) or n == 'gw':
        return 'gateway'
    # DHCP before network/ip/address
    if n in ('dhcp', 'dhcp enabled', 'dhcp_enabled'):
        return 'dhcp_enabled'
    if 'dhcp' in n and 'start' in n:
        return 'dhcp_range_start'
    if 'dhcp' in n and 'end' in n:
        return 'dhcp_range_end'
    # MAC before network/address
    if 'mac' in n:
        return 'mac_address'
    # Description before network/ip ('description' contains 'ip')
    if 'description' in n or 'desc' in n:
        return 'description'
    # Operating System before system_name ('operating system' contains 'system')
    if 'operating' in n:
        return 'os'
    # Network/IP catch-all — only after all specific cases handled above
    if any(k in n for k in ['ip', 'address', 'cidr']) and 'location' not in n:
        return 'network'
    if 'network' in n and not any(k in n for k in ['name', 'host', 'system', 'location']):
        return 'network'
    if any(k in n for k in ['system', 'hostname', 'host', 'name', 'fqdn', 'asset']) and 'device' not in n and 'type' not in n:
        return 'system_name'
    if 'vlan' in n:
        return 'vlan'
    if 'interface' in n or n == 'int':
        return 'interface'
    if 'hash' in n and any(k in n for k in ['os', 'ios', 'firmware', 'image']):
        return 'os_hash'
    if 'baseline' in n and 'hash' in n:
        return 'baseline_os_hash'
    if 'os' in n or 'platform' in n:
        return 'os'
    if any(k in n for k in ['device', 'type']) and 'os' not in n:
        return 'device_type'
    if 'comment' in n or 'note' in n or 'remark' in n:
        return 'comments'
    if 'sysmon' in n:
        return 'has_sysmon'
    # 'vuln' only — 'scan' is a false match for "Scanner"
    if 'vuln' in n:
        return 'has_vuln_scan'
    if 'ktc' in n or 'known' in n:
        return 'has_ktc'
    if 'elastic' in n:
        return 'has_elastic'
    if n in ('hx', 'fireeye', 'trellix') or 'hx' in n.split():
        return 'has_hx'
    if 'critical' in n:
        return 'criticality'
    if 'zone' in n:
        return 'security_zone'
    return None


VALID_DEVICE_TYPES = {'Server', 'Client', 'Router', 'Switch', 'Firewall', 'Access Point', 'Printer', 'Mobile Device'}
VALID_OS_TYPES = {'Windows', 'Linux', 'MacOS', 'Palo Alto', 'Cisco', 'Cisco IOS', 'Cisco IOS-XE', 'Cisco NX-OS', 'Junos', 'FortiOS', 'Arista EOS', 'Vsphere', 'Other'}

PASS = "\033[92mPASS\033[0m"
FAIL = "\033[91mFAIL\033[0m"
WARN = "\033[93mWARN\033[0m"
INFO = "\033[94mINFO\033[0m"

results = []

def test(name, got, expected, note=""):
    ok = got == expected
    status = PASS if ok else FAIL
    msg = f"  [{status}] {name}"
    if not ok:
        msg += f"\n         expected: {expected!r}\n         got:      {got!r}"
    if note:
        msg += f"\n         note: {note}"
    print(msg)
    results.append((name, ok, note if not ok else ""))

def test_warn(name, got, expected_not=None, note=""):
    """Test that raises a WARN (not a hard fail) — expected mismatch, known bug."""
    ok = got == expected_not
    status = WARN if ok else PASS  # if we match the "bad" expected, it's a known bug → WARN
    msg = f"  [{status}] {name}"
    if ok:
        msg += f"\n         known bug: maps {got!r} instead of correct value"
    if note:
        msg += f"\n         note: {note}"
    print(msg)
    results.append((name, not ok, f"known bug: {note}" if ok else ""))


print("\n" + "="*70)
print("  IPAM IMPORT PIPELINE TEST SUITE")
print("="*70)

# ──────────────────────────────────────────────────────────────────────────────
print("\n[1] COLUMN HEADER MAPPING — Expected correct mappings")
# ──────────────────────────────────────────────────────────────────────────────
correct_headers = {
    # Standard template headers (from download_ipam_import_template)
    "Network/IP *":       "network",
    "System Name":        "system_name",
    "VLAN":               "vlan",
    "Interface":          "interface",
    "Device Type":        "device_type",
    "OS":                 "os",
    "OS/Firmware Hash":   "os_hash",
    "Baseline Hash":      "baseline_os_hash",
    "Description":        "description",
    "Elastic":            "has_elastic",
    "HX":                 "has_hx",
    "Sysmon":             "has_sysmon",
    "Vuln Scan":          "has_vuln_scan",
    "KTC":                "has_ktc",
    "Criticality":        "criticality",
    "Security Zone":      "security_zone",
    "MAC Address":        "mac_address",
    "Gateway":            "gateway",
    "DHCP":               "dhcp_enabled",
    "DHCP Start":         "dhcp_range_start",
    "DHCP End":           "dhcp_range_end",
    "DNS Primary":        "dns_primary",
    "DNS Secondary":      "dns_secondary",
    "Comments":           "comments",
}
for header, expected in correct_headers.items():
    test(f"  template header '{header}'", map_header_cell(header), expected)


# ──────────────────────────────────────────────────────────────────────────────
print("\n[2] COLUMN HEADER MAPPING — Real-world synonyms")
# ──────────────────────────────────────────────────────────────────────────────
synonyms = {
    "IP":                 "network",
    "IP Address":         "network",
    "IPv4":               "network",
    "Host IP":            "network",
    "Hostname":           "system_name",
    "Host Name":          "system_name",
    "FQDN":               "system_name",
    "Asset Name":         "system_name",
    "Network Location":   "network_location",
    "Site":               "network_location",
    "Location":           "network_location",
    "Owner":              None,            # not mapped — correct
    "Operating System":   "os",
    "Platform":           "os",
    "MAC":                "mac_address",
    "mac_address":        "mac_address",
    "GW":                 "gateway",
    "Notes":              "comments",
    "Remarks":            "comments",
}
for header, expected in synonyms.items():
    test(f"  synonym '{header}'", map_header_cell(header), expected)


# ──────────────────────────────────────────────────────────────────────────────
print("\n[3] COLUMN HEADER MAPPING — Known collision / priority bugs")
# ──────────────────────────────────────────────────────────────────────────────
# These are cases where the current ordering gives the WRONG answer

collision_bugs = {
    # Header                 expected (fixed)      same as expected (all now correct)
    "DNS Primary IP":        ("dns_primary",       "dns_primary"),      # FIXED: dns check before ip
    "DNS Secondary Address": ("dns_secondary",     "dns_secondary"),    # FIXED: dns check before address
    "Primary DNS":           ("dns_primary",       "dns_primary"),      # Correct
    "Secondary DNS":         ("dns_secondary",     "dns_secondary"),    # Correct
    "Gateway IP":            ("gateway",           "gateway"),          # FIXED: gateway check before ip
    "Management IP Address": ("network",           "network"),          # network is correct here
    "Network Name":          ("system_name",       "system_name"),      # FIXED: 'name' guard on network check
    "Scanner":               (None,                None),               # FIXED: 'scan' removed from vuln check
    "Risk Score":            (None,                None),               # correctly unmapped
    "Patch Status":          (None,                None),               # correctly unmapped
    "Asset Tag":             ("system_name",       "system_name"),      # 'asset' maps to system_name (acceptable)
    "Serial Number":         (None,                None),               # correctly unmapped
}

for header, (current_result, correct_result) in collision_bugs.items():
    got = map_header_cell(header)
    test(f"  '{header}'", got, correct_result)


# ──────────────────────────────────────────────────────────────────────────────
print("\n[4] VALUE VALIDATION — OS fuzzy matching")
# ──────────────────────────────────────────────────────────────────────────────
# What happens when a user enters a real-world OS string?
os_inputs = {
    "Windows":            ("Windows",       True),   # exact — OK
    "Windows Server":     ("Windows",       False),  # NOT in set — silently cleared
    "Windows Server 2022":("Windows",       False),  # NOT in set — silently cleared
    "Windows 10":         ("Windows",       False),  # NOT in set — silently cleared
    "Ubuntu 22.04":       ("Linux",         False),  # NOT in set — silently cleared
    "Ubuntu":             ("Linux",         False),  # NOT in set — silently cleared
    "CentOS 7":           ("Linux",         False),  # NOT in set — silently cleared
    "RHEL 8":             ("Linux",         False),  # NOT in set — silently cleared
    "Linux":              ("Linux",         True),   # exact — OK
    "Cisco IOS 15.1":     ("Cisco IOS",     False),  # NOT exact — silently cleared
    "Cisco IOS":          ("Cisco IOS",     True),   # exact — OK
    "ios":                ("Cisco IOS",     False),  # lowercase — silently cleared
    "Palo Alto":          ("Palo Alto",     True),   # exact — OK
    "PAN-OS":             ("Palo Alto",     False),  # NOT in set — silently cleared
    "FortiOS":            ("FortiOS",       True),   # exact — OK
    "Fortinet":           ("FortiOS",       False),  # NOT exact — silently cleared
}
print("  (values NOT in VALID_OS_TYPES attempt fuzzy correction in production; this section tests the VALID_OS_TYPES set only)")
for value, (expected_corrected, is_exact) in os_inputs.items():
    in_set = value in VALID_OS_TYPES
    status = PASS if is_exact == in_set else FAIL
    action = "kept (exact match)" if in_set else "needs fuzzy correction"
    print(f"  [{status}] OS '{value}' → {action}")
    results.append((f"OS value '{value}'", is_exact == in_set, "" if is_exact == in_set else f"'{value}' requires fuzzy correction"))


# ──────────────────────────────────────────────────────────────────────────────
print("\n[5] VALUE VALIDATION — Device Type fuzzy matching")
# ──────────────────────────────────────────────────────────────────────────────
dt_inputs = {
    "Server":       True,
    "server":       False,   # case-sensitive check — cleared
    "Windows Server": False, # NOT exact — cleared
    "Router":       True,
    "router":       False,   # cleared
    "Cisco Router": False,   # NOT exact — cleared
    "Firewall":     True,
    "FW":           False,   # NOT exact — cleared
    "Switch":       True,
    "L3 Switch":    False,   # cleared
    "Access Point": True,
    "AP":           False,   # cleared
    "Workstation":  False,   # NOT in set — cleared (should be Client)
    "Client":       True,
    "PC":           False,   # cleared
    "Laptop":       False,   # cleared
    "Printer":      True,
    "Mobile Device":True,
    "Phone":        False,   # cleared
}
print("  (device_type values not in set attempt fuzzy correction in production; this tests VALID_DEVICE_TYPES set only)")
for value, is_exact in dt_inputs.items():
    in_set = value in VALID_DEVICE_TYPES
    status = PASS if is_exact == in_set else FAIL
    action = "kept (exact match)" if in_set else "needs fuzzy correction"
    print(f"  [{status}] device_type '{value}' → {action}")
    results.append((f"device_type '{value}'", is_exact == in_set, "" if is_exact == in_set else f"'{value}' requires fuzzy correction"))


# ──────────────────────────────────────────────────────────────────────────────
print("\n[6] VALUE VALIDATION — IP address fields")
# ──────────────────────────────────────────────────────────────────────────────
import ipaddress
def validate_ip(v):
    try:
        ipaddress.ip_address(str(v).strip())
        return True
    except ValueError:
        return False

ip_tests = {
    "10.0.0.1":         True,
    "192.168.1.254":    True,
    "10.0.0.0/24":      False,  # CIDR not valid for ip_address() — gateway would be cleared
    "256.1.1.1":        False,
    "10.0.0.1 ":        True,   # trailing space stripped
    "not_an_ip":        False,
    "":                 False,
    "8.8.8.8":          True,
}
for val, expected in ip_tests.items():
    result = validate_ip(val)
    test(f"  IP field '{val}'", result, expected)


# ──────────────────────────────────────────────────────────────────────────────
print("\n[7] VALUE VALIDATION — MAC address format")
# ──────────────────────────────────────────────────────────────────────────────
MAC_RE = re.compile(r'^([0-9A-Fa-f]{2}[:\-]){5}[0-9A-Fa-f]{2}$')
mac_tests = {
    "AA:BB:CC:DD:EE:FF":  True,
    "aa:bb:cc:dd:ee:ff":  True,
    "AA-BB-CC-DD-EE-FF":  True,
    "AABBCCDDEEFF":       False,  # no separators — rejected
    "AA:BB:CC:DD:EE":     False,  # too short
    "AA:BB:CC:DD:EE:FF:00": False, # too long
    "ZZ:BB:CC:DD:EE:FF":  False,  # invalid hex
}
for val, expected in mac_tests.items():
    test(f"  MAC '{val}'", bool(MAC_RE.match(val)), expected)


# ──────────────────────────────────────────────────────────────────────────────
print("\n[8] VALUE VALIDATION — Boolean fields")
# ──────────────────────────────────────────────────────────────────────────────
def parse_bool(s):
    return s.lower() in ('yes', 'true', '1', 'y') if s else False

bool_tests = {
    "Yes":   True, "yes":  True, "YES":  True,
    "No":    False, "no":  False, "NO":  False,
    "True":  True, "False": False,
    "1":     True, "0":    False,
    "Y":     True, "N":    False,
    "":      False,
    "maybe": False,  # silently False — no warning raised
    "√":     False,  # checkbox symbol — silently False
    "x":     False,  # sometimes used as Yes — silently False
}
for val, expected in bool_tests.items():
    test(f"  bool '{val}'", parse_bool(val), expected)


# ──────────────────────────────────────────────────────────────────────────────
print("\n[9] TEMPLATE ROUNDTRIP — Headers from template map correctly")
# ──────────────────────────────────────────────────────────────────────────────
template_headers = ['Network/IP *', 'System Name', 'VLAN', 'Interface', 'Device Type', 'OS',
    'OS/Firmware Hash', 'Baseline Hash', 'Description', 'Elastic', 'HX', 'Sysmon',
    'Vuln Scan', 'KTC', 'Criticality', 'Security Zone', 'MAC Address', 'Gateway',
    'DHCP', 'DHCP Start', 'DHCP End', 'DNS Primary', 'DNS Secondary', 'Comments']

expected_fields = ['network', 'system_name', 'vlan', 'interface', 'device_type', 'os',
    'os_hash', 'baseline_os_hash', 'description', 'has_elastic', 'has_hx', 'has_sysmon',
    'has_vuln_scan', 'has_ktc', 'criticality', 'security_zone', 'mac_address', 'gateway',
    'dhcp_enabled', 'dhcp_range_start', 'dhcp_range_end', 'dns_primary', 'dns_secondary', 'comments']

all_mapped = True
for h, e in zip(template_headers, expected_fields):
    got = map_header_cell(h)
    ok = got == e
    if not ok:
        all_mapped = False
        print(f"  [{FAIL}] Template header '{h}' → got '{got}', expected '{e}'")
    results.append((f"template roundtrip '{h}'", ok, "" if ok else f"got {got!r} expected {e!r}"))
if all_mapped:
    print(f"  [{PASS}] All 24 template headers map correctly")


# ──────────────────────────────────────────────────────────────────────────────
print("\n[10] DUPLICATE COLUMN DETECTION")
# ──────────────────────────────────────────────────────────────────────────────
# What happens if both "IP" and "Network" appear in the same file?
# The last one wins silently — no warning is raised.
headers_with_dupe = ["IP", "Network Name", "Network", "VLAN"]
col_map = {}
for idx, h in enumerate(headers_with_dupe):
    m = map_header_cell(h)
    if m and m in col_map.values():
        pass  # no detection — overwritten silently
    if m:
        col_map[idx] = m
mapped_to_network = [i for i, f in col_map.items() if f == 'network']
test("  duplicate 'IP' and 'Network' both present — last wins silently (no warning)",
     len(mapped_to_network) > 1, True,
     note="column 0 ('IP') and column 2 ('Network') both map to 'network'; only last is used")


# ──────────────────────────────────────────────────────────────────────────────
print("\n[11] COMPLETELY WRONG DATA — Non-IP in network column")
# ──────────────────────────────────────────────────────────────────────────────
import ipaddress as _ia
def validate_network(v):
    try:
        _ia.ip_interface(str(v).strip())
        return True
    except:
        return False

garbage_networks = [
    ("hello world", False),
    ("server01", False),
    ("N/A", False),
    ("192.168.1.1", True),
    ("10.0.0.0/24", True),
    ("999.999.999.999", False),
    ("0.0.0.0", True),
    ("", False),
]
for val, expected in garbage_networks:
    test(f"  network '{val}'", validate_network(val), expected)


# ──────────────────────────────────────────────────────────────────────────────
print("\n[12] VLAN VALIDATION")
# ──────────────────────────────────────────────────────────────────────────────
def parse_vlan(v):
    try:
        vi = int(v)
        return vi if 1 <= vi <= 4094 else None
    except:
        return None

vlan_tests = {
    "100":   100,
    "1":     1,
    "4094":  4094,
    "0":     None,    # out of range
    "4095":  None,    # out of range
    "-1":    None,    # out of range
    "abc":   None,    # non-numeric
    "":      None,
    "VLAN 100": None, # text prefix — not parsed (parse_ipam_entry may extract it though)
    "100.0":  None,   # float-like
}
for val, expected in vlan_tests.items():
    test(f"  vlan '{val}'", parse_vlan(val), expected)


# ──────────────────────────────────────────────────────────────────────────────
# SUMMARY
# ──────────────────────────────────────────────────────────────────────────────
print("\n" + "="*70)
total = len(results)
passed = sum(1 for _, ok, _ in results if ok)
failed = sum(1 for _, ok, _ in results if not ok)
print(f"  RESULTS: {passed}/{total} passed   {failed} failed")
print("="*70)

failures = [(name, note) for name, ok, note in results if not ok]
if failures:
    print(f"\n  FAILURES ({len(failures)}):")
    for name, note in failures:
        print(f"    • {name}")
        if note:
            print(f"      → {note}")

print()
