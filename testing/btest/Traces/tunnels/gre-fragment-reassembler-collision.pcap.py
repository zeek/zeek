#!/usr/bin/env python3
"""Generate a GRE trace whose outer reassembled packet contains an inner fragment.

The outer GRE packet is fragmented and reassembles into a GRE payload carrying
one inner IPv4 fragment with the same source, destination, and fragment ID as
the outer packet. This exercises nested fragment reassembler key reuse.

Written with OpenAI GPT-5 Codex using Scapy.
"""

from pathlib import Path

from scapy.all import GRE, IP, Ether, Raw, fragment, wrpcap

BASE_TIME = 1_700_000_000.0


def build_packets():
    inner_fragment = IP(
        src="10.85.50.1", dst="10.85.50.2", id=0x8550, flags="MF", proto=47
    ) / Raw(b"ABCDEFGH")

    outer_packet = (
        IP(src="10.85.50.1", dst="10.85.50.2", id=0x8550, proto=47)
        / GRE(proto=0x0800)
        / inner_fragment
    )

    packets = [
        Ether(src="02:00:00:85:50:01", dst="02:00:00:85:50:02") / packet_fragment
        for packet_fragment in fragment(outer_packet, fragsize=16)
    ]

    for index, packet in enumerate(packets):
        packet.time = BASE_TIME + index * 0.000001

    return packets


def main():
    wrpcap(str(Path(__file__).with_suffix("")), build_packets())


if __name__ == "__main__":
    main()
