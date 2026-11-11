#!/usr/bin/env python3
"""GRE trace where the same (src, dst, id) collision still completes a connection.

Like gre-fragment-reassembler-collision.pcap, the first outer GRE datagram is
fragmented and reassembles into a GRE payload carrying an inner IPv4 fragment
with the same source, destination, and fragment ID as the outer packet, which
exercises the nested fragment reassembler key reuse.

Unlike that trace, the inner datagram is a real UDP packet split across two
inner fragments: the first inner fragment rides inside the reassembled outer
datagram (triggering the collision), and the second inner fragment is delivered
by a following unfragmented GRE datagram. The inner reassembly therefore
completes and a tunneled UDP connection shows up in conn.log.

Fragment sizes are chosen so no outer or inner MF fragment is small enough to
trip excessively_small_fragment (IP total length stays >= 64 bytes).

Written with Claude (Opus 4.8) using Scapy.
"""

from pathlib import Path

from scapy.all import GRE, IP, UDP, Ether, Raw, fragment, wrpcap

BASE_TIME = 1_700_000_000.0

SRC = "10.85.50.1"
DST = "10.85.50.2"
FRAG_ID = 0x8550


def build_packets():
    # Inner UDP datagram, large enough to split into two fragments whose first
    # (MF) fragment still has an IP total length >= 64 bytes.
    inner = (
        IP(src=SRC, dst=DST, id=FRAG_ID)
        / UDP(sport=30000, dport=30001)
        / Raw(b"A" * 60)
    )
    inner_frags = fragment(inner, fragsize=48)
    assert len(inner_frags) == 2

    # First inner fragment carried by a fragmented outer GRE datagram. The outer
    # datagram reuses the inner (src, dst, id) tuple to exercise the collision.
    outer1 = (
        IP(src=SRC, dst=DST, id=FRAG_ID, proto=47) / GRE(proto=0x0800) / inner_frags[0]
    )

    # Second inner fragment carried by a single, unfragmented GRE datagram.
    outer2 = (
        IP(src=SRC, dst=DST, id=FRAG_ID, proto=47) / GRE(proto=0x0800) / inner_frags[1]
    )

    eth = Ether(src="02:00:00:85:50:01", dst="02:00:00:85:50:02")
    packets = [eth / f for f in fragment(outer1, fragsize=48)]
    packets.append(eth / outer2)

    for index, packet in enumerate(packets):
        packet.time = BASE_TIME + index * 0.000001

    return packets


def main():
    wrpcap(str(Path(__file__).with_suffix("")), build_packets())


if __name__ == "__main__":
    main()
