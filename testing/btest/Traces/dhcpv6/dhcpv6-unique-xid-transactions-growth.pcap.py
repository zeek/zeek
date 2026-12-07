#!/usr/bin/env python3
"""Generates a DHCPv6 trace with distinct transaction IDs to test max_tracked_transactions.

Emits 5 SOLICIT messages (trid 1..5), 1 ADVERTISE update for trid 5, and
5 more SOLICIT messages (trid 6..10) so a test with max_tracked_transactions=5
exercises capacity, in-place update at capacity, and FIFO eviction.

Written with Gemini 4 Hydrogen using Scapy.
"""

from pathlib import Path

from scapy.layers.dhcp6 import (
    DUID_LL,
    DHCP6_Advertise,
    DHCP6_Solicit,
    DHCP6OptClientId,
    DHCP6OptServerId,
)
from scapy.layers.inet6 import UDP, IPv6
from scapy.layers.l2 import Ether
from scapy.utils import wrpcap

BASE_TIME = 1_700_000_000.0
SERVER_MAC = "02:00:00:00:ff:01"
SERVER_IP = "fe80::1"
ALL_DHCP_RELAY_AGENTS_AND_SERVERS = "ff02::1:2"
MCAST_MAC = "33:33:00:01:00:02"


def make_solicit(index: int, trid: int):
    mac = f"02:00:00:00:00:{index:02x}"
    ip = f"fe80::200:ff:fe00:{index:02x}"
    return (
        Ether(src=mac, dst=MCAST_MAC)
        / IPv6(src=ip, dst=ALL_DHCP_RELAY_AGENTS_AND_SERVERS)
        / UDP(sport=546, dport=547)
        / DHCP6_Solicit(trid=trid)
        / DHCP6OptClientId(duid=DUID_LL(lladdr=mac))
    )


def make_advertise(index: int, trid: int):
    client_mac = f"02:00:00:00:00:{index:02x}"
    client_ip = f"fe80::200:ff:fe00:{index:02x}"
    return (
        Ether(src=SERVER_MAC, dst=client_mac)
        / IPv6(src=SERVER_IP, dst=client_ip)
        / UDP(sport=547, dport=546)
        / DHCP6_Advertise(trid=trid)
        / DHCP6OptServerId(duid=DUID_LL(lladdr=SERVER_MAC))
        / DHCP6OptClientId(duid=DUID_LL(lladdr=client_mac))
    )


def main() -> None:
    packets = [make_solicit(i, i) for i in range(1, 6)]
    packets.append(make_advertise(5, 5))
    packets.extend(make_solicit(i, i) for i in range(6, 11))

    for idx, pkt in enumerate(packets):
        pkt.time = BASE_TIME + idx * 0.001

    out_path = Path(__file__).with_suffix("")
    wrpcap(str(out_path), packets)


if __name__ == "__main__":
    main()
