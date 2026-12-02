#!/usr/bin/env python3
"""Generate UDP traffic to port 20000 that is not DNP3.

DNP3::ports includes 20000/udp, so the UDP analyzer is attached to this flow
by port. None of the datagrams starts with the DNP3 start octets 0x05 0x64,
so the analyzer should report dnp3_header_lacks_magic. The trace has one UDP
flow between 192.0.2.1:40000 and 192.0.2.2:20000 with three datagrams:

1. client: 16 octets of ASCII text.
2. server: 16 octets of ASCII text.
3. client: 16 octets of ASCII text.

Generated with the assistance of Claude (Anthropic, model claude-opus-5-5).
"""

from __future__ import annotations

import argparse
from pathlib import Path

from scapy.all import IP, UDP, Ether, wrpcap

CLIENT_IP = "192.0.2.1"
SERVER_IP = "192.0.2.2"
CLIENT_PORT = 40_000
DNP3_PORT = 20_000


def build_packets() -> list:
    """Return the three datagrams, one millisecond apart."""
    payloads = [
        (True, b"hello, not dnp3\n"),
        (False, b"still not dnp3\n\n"),
        (True, b"goodbye, no dnp3"),
    ]
    packets = []
    for i, (from_client, payload) in enumerate(payloads):
        if from_client:
            ip = IP(src=CLIENT_IP, dst=SERVER_IP)
            udp = UDP(sport=CLIENT_PORT, dport=DNP3_PORT)
        else:
            ip = IP(src=SERVER_IP, dst=CLIENT_IP)
            udp = UDP(sport=DNP3_PORT, dport=CLIENT_PORT)
        packet = (
            Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / ip / udp / payload
        )
        packet.time = 1_700_000_000 + i / 1000
        packets.append(packet)
    return packets


def main() -> None:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument(
        "output", nargs="?", type=Path, default=Path(__file__).with_suffix("")
    )
    args = parser.parse_args()
    wrpcap(str(args.output), build_packets())


if __name__ == "__main__":
    main()
