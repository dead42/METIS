"""Managed device connectors: pull and parse configuration from real network devices.

Supports SSH-based platforms (Cisco IOS/NX-OS, OpenWrt/GL.iNet, pfSense, ESXi) and
HTTPS API platforms (PAN-OS). Every parser normalizes into the same shape so IPAM
and topology enrichment stay platform-agnostic:

    {hostname, model, os_version, interfaces[], vlans[], arp[], neighbors[],
     routes[], dhcp_leases[]}
"""

import logging
import re
import time
import socket
import xml.etree.ElementTree as ET
from typing import Any, Dict, List, Optional

import httpx

logger = logging.getLogger(__name__)

# Control chars break Postgres text/JSONB; device output regularly contains them.
_CONTROL_CHAR_RE = re.compile(r'[\x00-\x08\x0b\x0c\x0e-\x1f]')

SSH_TRANSPORT = "ssh"
HTTPS_TRANSPORT = "https_api"

# Per-platform command sets. Keys become the section names in the raw capture.
PLATFORM_COMMANDS: Dict[str, Dict[str, Any]] = {
    "cisco_ios": {
        "transport": SSH_TRANSPORT,
        "port": 22,
        "label": "Cisco IOS / IOS-XE",
        "commands": {
            "version": "show version",
            "running_config": "show running-config",
            "interfaces": "show ip interface brief",
            "vlans": "show vlan brief",
            "arp": "show ip arp",
            "lldp": "show lldp neighbors detail",
            "cdp": "show cdp neighbors detail",
            "mac_table": "show mac address-table",
        },
    },
    "cisco_nxos": {
        "transport": SSH_TRANSPORT,
        "port": 22,
        "label": "Cisco NX-OS",
        "commands": {
            "version": "show version",
            "running_config": "show running-config",
            "interfaces": "show ip interface brief",
            "vlans": "show vlan brief",
            "arp": "show ip arp",
            "lldp": "show lldp neighbors detail",
            "cdp": "show cdp neighbors detail",
            "mac_table": "show mac address-table",
        },
    },
    "glinet": {
        "transport": SSH_TRANSPORT,
        "port": 22,
        "label": "GL.iNet / OpenWrt",
        "commands": {
            "version": "cat /etc/openwrt_release",
            "running_config": "uci show network; uci show wireless",
            "interfaces": "ip -o addr show",
            "arp": "ip neigh show",
            "dhcp_leases": "cat /tmp/dhcp.leases",
            "routes": "ip route show",
            "hostname": "uname -n",
        },
    },
    "pfsense": {
        "transport": SSH_TRANSPORT,
        "port": 22,
        "label": "pfSense / OPNsense",
        "commands": {
            "running_config": "cat /conf/config.xml",
            "version": "cat /etc/version",
            "interfaces": "ifconfig -a",
            "arp": "arp -an",
            "routes": "netstat -rn",
            "hostname": "hostname",
        },
    },
    "esxi": {
        "transport": SSH_TRANSPORT,
        "port": 22,
        "label": "VMware ESXi",
        "commands": {
            "version": "esxcli system version get",
            "hostname": "esxcli system hostname get",
            "interfaces": "esxcli network ip interface ipv4 get",
            "nics": "esxcli network nic list",
            "vswitch": "esxcli network vswitch standard list",
            "arp": "esxcli network ip neighbor list",
            "vms": "vim-cmd vmsvc/getallvms",
        },
    },
    "generic_ssh": {
        "transport": SSH_TRANSPORT,
        "port": 22,
        "label": "Generic SSH",
        "commands": {
            "hostname": "hostname",
            "interfaces": "ip -o addr show 2>/dev/null || ifconfig -a",
            "routes": "ip route show 2>/dev/null || netstat -rn",
            "arp": "ip neigh show 2>/dev/null || arp -an",
        },
    },
    "panos": {
        "transport": HTTPS_TRANSPORT,
        "port": 443,
        "label": "Palo Alto (PAN-OS)",
        "api_calls": {
            "version": "<show><system><info></info></system></show>",
            "interfaces": "<show><interface>all</interface></show>",
            "arp": "<show><arp><entry name='all'/></arp></show>",
            "routes": "<show><routing><route></route></routing></show>",
        },
    },
}

SUPPORTED_PLATFORMS = sorted(PLATFORM_COMMANDS.keys())

PLATFORM_CREDENTIAL_TYPES = {
    "panos": {"api_token"},
    "cisco_ios": {"ssh_password", "ssh_key"},
    "cisco_nxos": {"ssh_password", "ssh_key"},
    "glinet": {"ssh_password", "ssh_key"},
    "pfsense": {"ssh_password", "ssh_key"},
    "esxi": {"ssh_password", "ssh_key"},
    "generic_ssh": {"ssh_password", "ssh_key"},
}


def validate_credential_compatibility(platform: str, cred_type: Optional[str]) -> Optional[str]:
    """Return a user-facing compatibility error, or None when the pair is valid."""
    if platform not in PLATFORM_COMMANDS:
        return f"Unsupported platform '{platform}'"
    allowed = PLATFORM_CREDENTIAL_TYPES.get(platform, set())
    if cred_type not in allowed:
        expected = ', '.join(sorted(allowed)) or 'a supported credential type'
        return f"{PLATFORM_COMMANDS[platform].get('label', platform)} requires {expected}"
    return None


def _clean(text: Optional[str]) -> str:
    if not text:
        return ""
    return _CONTROL_CHAR_RE.sub("", text)


def _empty_parsed() -> Dict[str, Any]:
    return {
        "hostname": None,
        "model": None,
        "os_version": None,
        "interfaces": [],
        "vlans": [],
        "arp": [],
        "mac_table": [],
        "neighbors": [],
        "routes": [],
        "dhcp_leases": [],
    }


# ---------------------------------------------------------------------------
# Transports
# ---------------------------------------------------------------------------

def run_ssh_commands(host: str, port: int, username: str, commands: Dict[str, str],
                     password: Optional[str] = None, private_key: Optional[str] = None,
                     key_passphrase: Optional[str] = None,
                     timeout: float = 20.0, interactive: bool = False) -> Dict[str, Any]:
    """Execute commands over SSH. Returns {outputs: {...}, error: str|None}.

    Host keys are accepted automatically: these are operator-registered devices on a
    managed network, and requiring pre-seeded known_hosts would make onboarding
    unusable. Credentials still come from the encrypted vault.
    """
    try:
        import paramiko
    except ImportError:
        return {"outputs": {}, "error": "paramiko is not installed in the backend image"}

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    outputs: Dict[str, str] = {}
    try:
        pkey = None
        if private_key:
            pkey = _load_private_key(private_key, key_passphrase)
            if pkey is None:
                return {"outputs": {}, "error": "Private key could not be parsed"}
        client.connect(
            hostname=host,
            port=port or 22,
            username=username,
            password=password if not pkey else None,
            pkey=pkey,
            timeout=timeout,
            banner_timeout=timeout,
            auth_timeout=timeout,
            look_for_keys=False,
            allow_agent=False,
        )
        if interactive:
            return _run_interactive_ssh_commands(client, commands, timeout)
        for key, command in commands.items():
            try:
                _, stdout, stderr = client.exec_command(command, timeout=timeout)
                out = stdout.read().decode(errors="ignore")
                if not out.strip():
                    out = stderr.read().decode(errors="ignore")
                outputs[key] = _clean(out)
            except Exception as cmd_err:
                logger.warning(f"[device-pull] {host} command '{key}' failed: {cmd_err}")
                outputs[key] = ""
        return {"outputs": outputs, "error": None}
    except Exception as e:
        return {"outputs": outputs, "error": f"{type(e).__name__}: {e}"}
    finally:
        try:
            client.close()
        except Exception:
            pass


def _run_interactive_ssh_commands(client, commands: Dict[str, str], timeout: float) -> Dict[str, Any]:
    """Run commands in one shell channel for network devices such as Cisco IOS."""
    channel = client.invoke_shell()
    channel.settimeout(1.0)

    def read_until_prompt() -> str:
        chunks = []
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                if channel.recv_ready():
                    chunks.append(channel.recv(65535).decode(errors="ignore"))
                    text = "".join(chunks)
                    tail = text.replace("\r", "").splitlines()
                    if tail and re.search(r"[>#]\s*$", tail[-1]):
                        return text
            except Exception:
                break
            time.sleep(0.05)
        return "".join(chunks)

    read_until_prompt()
    channel.send("terminal length 0\n")
    read_until_prompt()
    outputs = {}
    for key, command in commands.items():
        channel.send(command + "\n")
        raw = read_until_prompt().replace("\r", "")
        lines = raw.splitlines()
        if lines and lines[0].strip() == command:
            lines = lines[1:]
        while lines and re.search(r"[>#]\s*$", lines[-1]):
            lines.pop()
        outputs[key] = _clean("\n".join(lines).strip())
    if not any(value.strip() for value in outputs.values()):
        return {"outputs": outputs, "error": "Interactive SSH session returned no command output"}
    return {"outputs": outputs, "error": None}


def _load_private_key(private_key: str, passphrase: Optional[str]):
    import paramiko
    for key_cls in (paramiko.RSAKey, paramiko.Ed25519Key, paramiko.ECDSAKey, paramiko.DSSKey):
        try:
            import io
            return key_cls.from_private_key(io.StringIO(private_key), password=passphrase or None)
        except Exception:
            continue
    return None


def run_panos_api(host: str, port: int, api_key: str, calls: Dict[str, str],
                  verify_tls: bool = False, timeout: float = 20.0) -> Dict[str, Any]:
    """Run PAN-OS operational XML API commands."""
    outputs: Dict[str, str] = {}
    base = f"https://{host}:{port or 443}/api/"
    try:
        with httpx.Client(verify=verify_tls, timeout=timeout) as client:
            for key, cmd in calls.items():
                try:
                    resp = client.get(base, params={"type": "op", "cmd": cmd, "key": api_key})
                    resp.raise_for_status()
                    outputs[key] = _clean(resp.text)
                except Exception as call_err:
                    logger.warning(f"[device-pull] {host} PAN-OS call '{key}' failed: {call_err}")
                    outputs[key] = ""
        if not any(outputs.values()):
            return {"outputs": outputs, "error": "No response from PAN-OS API (check key/connectivity)"}
        return {"outputs": outputs, "error": None}
    except Exception as e:
        return {"outputs": outputs, "error": f"{type(e).__name__}: {e}"}


def test_connectivity(host: str, port: int, timeout: float = 6.0) -> Dict[str, Any]:
    """Cheap reachability probe used by the UI's Test Connection button."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return {"reachable": True, "error": None}
    except Exception as e:
        return {"reachable": False, "error": f"{type(e).__name__}: {e}"}


def test_authenticated_connection(platform: str, host: str, port: Optional[int],
                                   credential: Optional[Dict[str, Any]],
                                   verify_tls: bool = False, timeout: float = 10.0) -> Dict[str, Any]:
    """Validate the stored credential with one cheap platform-specific request."""
    spec = PLATFORM_COMMANDS.get(platform)
    if not spec:
        return {"authenticated": False, "error": f"Unsupported platform '{platform}'"}
    if not credential:
        return {"authenticated": False, "error": "No credential assigned"}
    compatibility_error = validate_credential_compatibility(platform, credential.get("cred_type"))
    if compatibility_error:
        return {"authenticated": False, "error": compatibility_error}

    if spec["transport"] == HTTPS_TRANSPORT:
        api_key = credential.get("secret")
        result = run_panos_api(
            host, port or spec.get("port", 443), api_key,
            {"version": spec["api_calls"]["version"]}, verify_tls, timeout,
        )
    else:
        test_commands = {
            "version": "cat /etc/version",
        } if platform == "pfsense" else {
            "connection_test": "echo METIS_CONNECTION_TEST",
        }
        result = run_ssh_commands(
            host, port or spec.get("port", 22), credential.get("username"),
            test_commands,
            password=credential.get("secret") if credential.get("cred_type") != "ssh_key" else None,
            private_key=credential.get("secret") if credential.get("cred_type") == "ssh_key" else None,
            key_passphrase=credential.get("extra_secret"), timeout=timeout,
            interactive=platform in {"cisco_ios", "cisco_nxos"},
        )
    if result.get("error"):
        return {"authenticated": False, "error": result["error"]}
    if not any(str(value or "").strip() for value in result.get("outputs", {}).values()):
        return {"authenticated": False, "error": "Authenticated but no command output was returned"}
    return {"authenticated": True, "error": None}


# ---------------------------------------------------------------------------
# Parsers
# ---------------------------------------------------------------------------

def parse_cisco(outputs: Dict[str, str]) -> Dict[str, Any]:
    parsed = _empty_parsed()
    version = outputs.get("version", "")
    running = outputs.get("running_config", "")

    m = re.search(r"^hostname\s+(\S+)", running, re.MULTILINE)
    if m:
        parsed["hostname"] = m.group(1)
    m = re.search(r"Model number\s*:\s*(\S+)|cisco\s+(\S+)\s+\(", version, re.IGNORECASE)
    if m:
        parsed["model"] = m.group(1) or m.group(2)
    m = re.search(r"Version\s+([\w.()]+)", version)
    if m:
        parsed["os_version"] = m.group(1)

    # Interfaces from running-config: description / IP / switchport VLAN per block.
    for block in re.split(r"\n(?=interface\s)", running):
        if not block.startswith("interface "):
            continue
        name = block.split("\n", 1)[0].replace("interface ", "").strip()
        iface: Dict[str, Any] = {"name": name}
        d = re.search(r"^\s*description\s+(.+)$", block, re.MULTILINE)
        if d:
            iface["description"] = d.group(1).strip()
        ip = re.search(r"^\s*ip address\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)", block, re.MULTILINE)
        if ip:
            iface["ip"] = ip.group(1)
            iface["mask"] = ip.group(2)
        va = re.search(r"switchport access vlan\s+(\d+)", block)
        if va:
            iface["vlan"] = int(va.group(1))
        if re.search(r"^\s*shutdown\s*$", block, re.MULTILINE):
            iface["admin_status"] = "down"
        else:
            iface["admin_status"] = "up"
        parsed["interfaces"].append(iface)

    # "show ip interface brief" is authoritative for interface discovery and
    # operational state. Running-config may be unavailable to read-only users.
    state_by_name = {}
    for line in outputs.get("interfaces", "").splitlines():
        parts = line.split()
        if len(parts) < 6 or not re.match(r"^[A-Za-z]", parts[0]) or parts[0] == "Interface":
            continue
        name, ip_address = parts[0], parts[1]
        status, protocol = parts[-2].lower(), parts[-1].lower()
        state_by_name[name] = {
            "ip": ip_address if ip_address.lower() != "unassigned" else None,
            "admin_status": "down" if "administratively down" in line.lower() else "up",
            "oper_status": "up" if protocol == "up" else "down",
        }

    interfaces_by_name = {iface["name"]: iface for iface in parsed["interfaces"]}
    for name, state in state_by_name.items():
        iface = interfaces_by_name.get(name)
        if iface is None:
            iface = {"name": name}
            parsed["interfaces"].append(iface)
            interfaces_by_name[name] = iface
        if state["ip"] and "ip" not in iface:
            iface["ip"] = state["ip"]
        iface["admin_status"] = state["admin_status"]
        iface["oper_status"] = state["oper_status"]

    for line in outputs.get("vlans", "").splitlines():
        m = re.match(r"^(\d+)\s+(\S+)\s+(active|suspended)", line)
        if m:
            parsed["vlans"].append({"id": int(m.group(1)), "name": m.group(2)})

    for line in outputs.get("arp", "").splitlines():
        m = re.search(r"(\d+\.\d+\.\d+\.\d+)\s+\S+\s+([0-9a-fA-F.]{14})\s+\S+\s+(\S+)", line)
        if m:
            parsed["arp"].append({
                "ip": m.group(1),
                "mac": _normalize_mac(m.group(2)),
                "interface": m.group(3),
            })

    for line in outputs.get("mac_table", "").splitlines():
        parts = line.split()
        # NX-OS prefixes each row with a "*" (primary) or "+" (vPC peer-link)
        # marker column that IOS does not have; strip it so both formats align
        # on vlan/mac/type, and take the last token as the port since NX-OS
        # has extra age/secure/ntfy columns between type and port that IOS lacks.
        if parts and parts[0] in ("*", "+"):
            parts = parts[1:]
        if len(parts) >= 4 and parts[0].isdigit() and re.fullmatch(r"[0-9a-fA-F.:-]{12,17}", parts[1]):
            parsed["mac_table"].append({
                "vlan": int(parts[0]),
                "mac": _normalize_mac(parts[1]),
                "type": parts[2],
                "interface": parts[-1],
            })

    parsed["neighbors"].extend(_parse_cisco_lldp(outputs.get("lldp", "")))
    parsed["neighbors"].extend(_parse_cisco_cdp(outputs.get("cdp", "")))
    return parsed


def _parse_cisco_lldp(text: str) -> List[Dict[str, Any]]:
    neighbors = []
    for block in re.split(r"-{5,}", text):
        local = re.search(r"Local Intf:\s*(\S+)", block)
        remote_port = re.search(r"Port id:\s*(\S+)", block)
        remote_sys = re.search(r"System Name:\s*(\S+)", block)
        if remote_sys:
            neighbors.append({
                "local_port": local.group(1) if local else None,
                "remote_system": remote_sys.group(1),
                "remote_port": remote_port.group(1) if remote_port else None,
                "protocol": "lldp",
            })
    return neighbors


def _parse_cisco_cdp(text: str) -> List[Dict[str, Any]]:
    neighbors = []
    for block in re.split(r"-{5,}", text):
        device = re.search(r"Device ID:\s*(\S+)", block)
        local = re.search(r"Interface:\s*(\S+?),", block)
        remote_port = re.search(r"Port ID \(outgoing port\):\s*(\S+)", block)
        platform = re.search(r"Platform:\s*([^,]+),", block)
        ip = re.search(r"IP(?:v4)? address:\s*(\d+\.\d+\.\d+\.\d+)", block)
        if device:
            neighbors.append({
                "local_port": local.group(1) if local else None,
                "remote_system": device.group(1),
                "remote_port": remote_port.group(1) if remote_port else None,
                "remote_platform": platform.group(1).strip() if platform else None,
                "remote_ip": ip.group(1) if ip else None,
                "protocol": "cdp",
            })
    return neighbors


def parse_openwrt(outputs: Dict[str, str]) -> Dict[str, Any]:
    """GL.iNet and other OpenWrt derivatives."""
    parsed = _empty_parsed()
    parsed["hostname"] = (outputs.get("hostname", "") or "").strip() or None
    release = outputs.get("version", "")
    m = re.search(r"DISTRIB_DESCRIPTION=['\"]?([^'\"\n]+)", release)
    if m:
        parsed["os_version"] = m.group(1).strip()
    m = re.search(r"DISTRIB_TARGET=['\"]?([^'\"\n]+)", release)
    if m:
        parsed["model"] = m.group(1).strip()

    # `ip -o addr show`: "2: br-lan    inet 192.168.8.1/24 brd ..."
    seen: Dict[str, Dict[str, Any]] = {}
    for line in outputs.get("interfaces", "").splitlines():
        m = re.match(r"^\d+:\s+(\S+)\s+inet\s+(\d+\.\d+\.\d+\.\d+)/(\d+)", line)
        if m:
            name = m.group(1)
            entry = seen.setdefault(name, {"name": name, "admin_status": "up"})
            entry["ip"] = m.group(2)
            entry["prefix_len"] = int(m.group(3))
    parsed["interfaces"] = list(seen.values())

    for line in outputs.get("arp", "").splitlines():
        m = re.match(r"^(\d+\.\d+\.\d+\.\d+)\s+dev\s+(\S+)\s+lladdr\s+([0-9a-fA-F:]{17})", line)
        if m:
            parsed["arp"].append({
                "ip": m.group(1), "interface": m.group(2), "mac": _normalize_mac(m.group(3)),
            })

    # /tmp/dhcp.leases: "<expiry> <mac> <ip> <hostname> <clientid>"
    for line in outputs.get("dhcp_leases", "").splitlines():
        parts = line.split()
        if len(parts) >= 4 and re.match(r"^[0-9a-fA-F:]{17}$", parts[1]):
            parsed["dhcp_leases"].append({
                "mac": _normalize_mac(parts[1]),
                "ip": parts[2],
                "hostname": None if parts[3] == "*" else parts[3],
            })

    for line in outputs.get("routes", "").splitlines():
        m = re.match(r"^(default|\d+\.\d+\.\d+\.\d+/\d+)\s+via\s+(\d+\.\d+\.\d+\.\d+)", line)
        if m:
            parsed["routes"].append({"destination": m.group(1), "next_hop": m.group(2)})
    return parsed


def parse_pfsense(outputs: Dict[str, str]) -> Dict[str, Any]:
    parsed = _empty_parsed()
    parsed["hostname"] = (outputs.get("hostname", "") or "").strip() or None
    parsed["os_version"] = (outputs.get("version", "") or "").strip() or None

    # pfSense stores its whole configuration as XML.
    config_xml = outputs.get("running_config", "")
    if "<pfsense>" in config_xml:
        try:
            root = ET.fromstring(config_xml)
            sys_el = root.find("system")
            if sys_el is not None:
                host_el = sys_el.find("hostname")
                domain_el = sys_el.find("domain")
                if host_el is not None and host_el.text:
                    parsed["hostname"] = host_el.text
                    if domain_el is not None and domain_el.text:
                        parsed["hostname"] = f"{host_el.text}.{domain_el.text}"
            ifaces_el = root.find("interfaces")
            if ifaces_el is not None:
                for child in ifaces_el:
                    iface = {"name": child.tag}
                    for field, key in (("if", "physical"), ("descr", "description"),
                                       ("ipaddr", "ip"), ("subnet", "prefix_len")):
                        el = child.find(field)
                        if el is not None and el.text:
                            iface[key] = int(el.text) if key == "prefix_len" and el.text.isdigit() else el.text
                    iface["admin_status"] = "up" if child.find("enable") is not None else "down"
                    parsed["interfaces"].append(iface)
            for lease in root.iter("staticmap"):
                mac_el, ip_el, host_el = lease.find("mac"), lease.find("ipaddr"), lease.find("hostname")
                if mac_el is not None and ip_el is not None:
                    parsed["dhcp_leases"].append({
                        "mac": _normalize_mac(mac_el.text or ""),
                        "ip": ip_el.text,
                        "hostname": host_el.text if host_el is not None else None,
                    })
        except ET.ParseError as e:
            logger.warning(f"[device-pull] pfSense config XML parse failed: {e}")

    # `ifconfig -a` reflects the live interface state and fills gaps when the
    # XML has no address or when a newly-created interface is not yet in it.
    ifconfig = outputs.get("interfaces", "") or ""
    blocks = list(re.finditer(r"(?m)^([A-Za-z0-9_.-]+): flags=", ifconfig))
    interfaces_by_physical = {
        iface.get("physical"): iface for iface in parsed["interfaces"] if iface.get("physical")
    }
    for index, match in enumerate(blocks):
        physical = match.group(1)
        end = blocks[index + 1].start() if index + 1 < len(blocks) else len(ifconfig)
        block = ifconfig[match.start():end]
        iface = interfaces_by_physical.get(physical)
        if iface is None:
            iface = {"name": physical, "physical": physical}
            parsed["interfaces"].append(iface)
            interfaces_by_physical[physical] = iface
        iface["admin_status"] = "up" if re.search(r"flags=.*\bUP\b", block.splitlines()[0]) else "down"
        iface["oper_status"] = "up" if re.search(r"status:\s*active", block, re.IGNORECASE) else "down"
        ip_match = re.search(r"(?m)^\s+inet\s+(\d+\.\d+\.\d+\.\d+)\s+netmask\s+(\S+)", block)
        if ip_match and "ip" not in iface:
            iface["ip"] = ip_match.group(1)
            netmask = ip_match.group(2)
            if netmask.lower().startswith("0x"):
                try:
                    iface["prefix_len"] = bin(int(netmask, 16)).count("1")
                except ValueError:
                    pass
            else:
                iface["mask"] = netmask
        mac_match = re.search(r"(?m)^\s+ether\s+([0-9a-fA-F:.-]{12,17})", block)
        if mac_match:
            iface["mac"] = _normalize_mac(mac_match.group(1))

    for line in outputs.get("arp", "").splitlines():
        m = re.search(r"\((\d+\.\d+\.\d+\.\d+)\) at ([0-9a-fA-F:.-]{12,17})(?: on (\S+))?", line)
        if m:
            parsed["arp"].append({
                "ip": m.group(1), "mac": _normalize_mac(m.group(2)), "interface": m.group(3),
            })

    for line in outputs.get("routes", "").splitlines():
        parts = line.split()
        if len(parts) >= 4 and (parts[0] == "default" or re.match(r"^\d+\.\d+\.\d+\.\d+(?:/\d+)?$", parts[0])):
            route = {"destination": parts[0], "next_hop": parts[1], "interface": parts[3]}
            parsed["routes"].append(route)
    return parsed


def parse_esxi(outputs: Dict[str, str]) -> Dict[str, Any]:
    parsed = _empty_parsed()
    host_out = outputs.get("hostname", "")
    # Prefer the FQDN: it is what will match DNS and IPAM system names.
    m = (re.search(r"Fully Qualified Domain Name:\s*(\S+)", host_out)
         or re.search(r"Host Name:\s*(\S+)", host_out))
    if m:
        parsed["hostname"] = m.group(1)
    version = outputs.get("version", "")
    m = re.search(r"Version:\s*(\S+)", version)
    if m:
        parsed["os_version"] = f"ESXi {m.group(1)}"
    parsed["model"] = "VMware ESXi"

    # `esxcli network ip interface ipv4 get` is a fixed-width table.
    for line in outputs.get("interfaces", "").splitlines():
        m = re.match(r"^(vmk\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)", line)
        if m:
            parsed["interfaces"].append({
                "name": m.group(1), "ip": m.group(2), "mask": m.group(3), "admin_status": "up",
            })
    # `esxcli network nic list` columns:
    # Name PCI Driver AdminStatus LinkStatus Speed Duplex MAC MTU Description
    for line in outputs.get("nics", "").splitlines():
        m = re.match(
            r"^(vmnic\d+)\s+\S+\s+\S+\s+(Up|Down)\s+(Up|Down)\s+(\S+)\s+\S+\s+([0-9a-fA-F:]{17})",
            line,
        )
        if m:
            speed = m.group(4)
            parsed["interfaces"].append({
                "name": m.group(1),
                "admin_status": m.group(2).lower(),
                "oper_status": m.group(3).lower(),
                "speed_mbps": int(speed) if speed.isdigit() else None,
                "mac": _normalize_mac(m.group(5)),
            })
    for line in outputs.get("arp", "").splitlines():
        m = re.search(r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F:]{17})", line)
        if m:
            parsed["arp"].append({"ip": m.group(1), "mac": _normalize_mac(m.group(2))})
    return parsed


def parse_panos(outputs: Dict[str, str]) -> Dict[str, Any]:
    parsed = _empty_parsed()
    try:
        info = outputs.get("version", "")
        if info:
            root = ET.fromstring(info)
            for tag, key in (("hostname", "hostname"), ("model", "model"), ("sw-version", "os_version")):
                el = root.find(f".//{tag}")
                if el is not None and el.text:
                    parsed[key] = el.text
    except ET.ParseError:
        pass

    try:
        iface_xml = outputs.get("interfaces", "")
        if iface_xml:
            root = ET.fromstring(iface_xml)
            for entry in root.findall(".//ifnet/entry"):
                name_el = entry.find("name")
                ip_el = entry.find("ip")
                if name_el is None or not name_el.text:
                    continue
                iface: Dict[str, Any] = {"name": name_el.text, "admin_status": "up"}
                if ip_el is not None and ip_el.text and ip_el.text != "N/A":
                    if "/" in ip_el.text:
                        addr, prefix = ip_el.text.split("/", 1)
                        iface["ip"] = addr
                        iface["prefix_len"] = int(prefix) if prefix.isdigit() else None
                    else:
                        iface["ip"] = ip_el.text
                parsed["interfaces"].append(iface)
    except (ET.ParseError, ValueError):
        pass

    try:
        arp_xml = outputs.get("arp", "")
        if arp_xml:
            root = ET.fromstring(arp_xml)
            for entry in root.findall(".//entries/entry"):
                ip_el, mac_el, if_el = entry.find("ip"), entry.find("mac"), entry.find("interface")
                if ip_el is not None and mac_el is not None and mac_el.text:
                    parsed["arp"].append({
                        "ip": ip_el.text,
                        "mac": _normalize_mac(mac_el.text),
                        "interface": if_el.text if if_el is not None else None,
                    })
    except ET.ParseError:
        pass
    return parsed


PLATFORM_PARSERS = {
    "cisco_ios": parse_cisco,
    "cisco_nxos": parse_cisco,
    "glinet": parse_openwrt,
    "generic_ssh": parse_openwrt,
    "pfsense": parse_pfsense,
    "esxi": parse_esxi,
    "panos": parse_panos,
}


def _normalize_mac(mac: str) -> str:
    """Normalize Cisco (aabb.ccdd.eeff) and colon forms to AA:BB:CC:DD:EE:FF."""
    if not mac:
        return ""
    hex_only = re.sub(r"[^0-9a-fA-F]", "", mac)
    if len(hex_only) != 12:
        return mac.upper()
    return ":".join(hex_only[i:i + 2] for i in range(0, 12, 2)).upper()


def pull_and_parse(platform: str, host: str, port: Optional[int], credential: Optional[Dict[str, Any]],
                   verify_tls: bool = False, timeout: float = 20.0) -> Dict[str, Any]:
    """Connect to one device, capture its config, and parse it into normalized data."""
    spec = PLATFORM_COMMANDS.get(platform)
    if not spec:
        return {"error": f"Unsupported platform '{platform}'", "raw": {}, "parsed": _empty_parsed()}
    if not credential:
        return {"error": "No credential assigned to this device", "raw": {}, "parsed": _empty_parsed()}

    effective_port = port or spec.get("port")
    if spec["transport"] == HTTPS_TRANSPORT:
        api_key = credential.get("secret")
        if not api_key:
            return {"error": "Credential has no API key", "raw": {}, "parsed": _empty_parsed()}
        result = run_panos_api(host, effective_port, api_key, spec["api_calls"], verify_tls, timeout)
    else:
        username = credential.get("username")
        if not username:
            return {"error": "Credential has no username", "raw": {}, "parsed": _empty_parsed()}
        cred_type = credential.get("cred_type")
        result = run_ssh_commands(
            host=host,
            port=effective_port,
            username=username,
            commands=spec["commands"],
            password=credential.get("secret") if cred_type != "ssh_key" else None,
            private_key=credential.get("secret") if cred_type == "ssh_key" else None,
            key_passphrase=credential.get("extra_secret"),
            timeout=timeout,
            interactive=platform in {"cisco_ios", "cisco_nxos"},
        )

    if result.get("error"):
        return {"error": result["error"], "raw": result.get("outputs", {}), "parsed": _empty_parsed()}

    parser = PLATFORM_PARSERS.get(platform, parse_openwrt)
    try:
        parsed = parser(result["outputs"])
    except Exception as e:
        logger.error(f"[device-pull] parse failed for {host} ({platform}): {e}")
        return {"error": f"Parse failed: {e}", "raw": result["outputs"], "parsed": _empty_parsed()}

    logger.info(
        f"[device-pull] {host} ({platform}) parsed: "
        f"{len(parsed['interfaces'])} interfaces, {len(parsed['vlans'])} vlans, "
        f"{len(parsed['arp'])} arp, {len(parsed['neighbors'])} neighbors, "
        f"{len(parsed['dhcp_leases'])} leases"
    )
    return {"error": None, "raw": result["outputs"], "parsed": parsed}


def render_raw_config(raw: Dict[str, str]) -> str:
    """Flatten captured sections into one stored config document."""
    chunks = []
    for key, value in (raw or {}).items():
        if not value:
            continue
        chunks.append(f"===== {key} =====\n{value.strip()}")
    return "\n\n".join(chunks)
