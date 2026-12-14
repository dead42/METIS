"""Normalization for untrusted DHCP identity evidence."""
import re


DHCP_ACK_FIELDS = frozenset({
    "message.msg_types", "message.msg_type", "message.message_type",
    "zeek.dhcp.msg_types", "zeek.dhcp.msg_type", "zeek.dhcp.message_type",
    "dhcp.message_type",
})
DHCP_STATE_FIELDS = frozenset({
    "message.lease_state", "message.state",
    "zeek.dhcp.lease_state", "zeek.dhcp.state",
    "dhcp.lease_state", "dhcp.state",
})
DHCP_ASSIGNED_FIELDS = frozenset({
    "message.assigned_addr", "zeek.dhcp.address.assigned", "dhcp.assigned_ip",
})
DHCP_CLIENT_MAC_FIELDS = frozenset({
    "message.mac", "zeek.dhcp.address.mac", "dhcp.client.mac",
})


def has_confirmed_dhcp_ack(evidence):
    """Only explicit, consistent DHCP message-type evidence can confirm an ACK."""
    if not isinstance(evidence, dict) or not evidence:
        return False
    names = {
        "1": "DISCOVER", "2": "OFFER", "3": "REQUEST", "4": "DECLINE",
        "5": "ACK", "6": "NAK", "7": "RELEASE", "8": "INFORM",
    }
    known = {"DISCOVER", "OFFER", "REQUEST", "ACK", "INFORM"}
    has_message_type = False
    for field, raw in evidence.items():
        if field in DHCP_STATE_FIELDS:
            values = raw if isinstance(raw, list) else [raw]
            if not values or any(
                not isinstance(value, str) or value.strip().upper() not in
                {"ACTIVE", "BOUND", "LEASED", "ASSIGNED", "ACK", "ACKNOWLEDGED"}
                for value in values
            ):
                return False
            continue
        if field not in DHCP_ACK_FIELDS:
            return False
        has_message_type = True
        values = raw if isinstance(raw, list) else [raw]
        if not values:
            return False
        normalized = []
        for value in values:
            if isinstance(value, bool) or not isinstance(value, (str, int)):
                return False
            text = str(value).strip().upper().replace("_", "").replace("-", "")
            if text.startswith("DHCP"):
                text = text[4:]
            text = names.get(text, text)
            if text not in known:
                return False
            normalized.append(text)
        if normalized[-1] != "ACK":
            return False
    return has_message_type


def normalize_dhcp_mac(mac):
    if not isinstance(mac, str):
        return ""
    value = mac.strip()
    if not re.fullmatch(r"(?:[0-9a-fA-F]{12}|(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}|[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4})", value):
        return ""
    hex_only = re.sub(r"[^0-9a-fA-F]", "", value)
    octets = [int(hex_only[i:i + 2], 16) for i in range(0, 12, 2)]
    if not any(octets) or all(octet == 0xFF for octet in octets) or octets[0] & 1:
        return ""
    return ":".join(hex_only[i:i + 2] for i in range(0, 12, 2)).upper()
