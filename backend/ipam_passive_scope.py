import ipaddress


_IPV4_MAPPED_NETWORK = ipaddress.IPv6Network("::ffff:0:0/96")


def reject_ipv4_mapped_scope(network):
    if network.version == 6 and network.subnet_of(_IPV4_MAPPED_NETWORK):
        raise ValueError("IPv4-mapped IPv6 CIDRs are unsupported; use IPv4 CIDRs instead")
