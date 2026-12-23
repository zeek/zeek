#!/usr/bin/env python3
"""IPv6 fragment trains reassembling just above and at the maximum payload size.

The trace holds two UDP datagrams between the same hosts, each split into
IPv6 fragments with its own fragment identification:

- Trigger (ID 1): the fragments carry a 65,600-byte UDP datagram, so the
  reassembled packet's payload exceeds the 16-bit IPv6 payload length field.
  Zeek must reject the reassembly with an oversized_reassembled_packet weird
  instead of analyzing it with a wrapped length. A UDP datagram this large
  cannot be represented without a jumbogram option, so its UDP length is set
  to 0 (as RFC 2675 does for jumbograms) and its checksum to 0; this part of
  the trace is intentionally malformed.
- Control (ID 2): a well-formed 65,535-byte UDP datagram, the largest IPv6
  payload without a jumbogram, with a valid UDP checksum. It must still
  reassemble.

Both payloads end in a marker so a signature can show whether the end of the
datagram reached content inspection.

Written with Claude Opus 5.5 using Scapy, based on the reproducer in #5911.
"""

import gzip
from pathlib import Path

from scapy.all import UDP, Ether, Raw, wrpcap
from scapy.layers.inet6 import IPv6, IPv6ExtHdrFragment

SRC_IP, DST_IP = "2001:db8::1", "2001:db8::2"
SRC_MAC, DST_MAC = "02:00:00:00:00:01", "02:00:00:00:00:02"
SPORT, DPORT = 40000, 12345

TRIGGER_ID, CONTROL_ID = 1, 2
TRIGGER_DATAGRAM = 65_600  # > 65,535
MAX_PAYLOAD = 65_535  # largest value of the IPv6 payload length field
IPV6_HEADER_LEN = 40
UDP_HEADER_LEN = 8
FRAGMENT_SIZE = 1_440  # multiple of 8; 40 + 8 + 1,440 = 1,488-byte frames

MARKER = b"EVIL-PAYLOAD-BEYOND-TRUNCATION--"
BASE_TIME = 1_700_000_000.0


def udp_data(size):
    """UDP data of the given size: filler followed by the marker."""
    return b"A" * (size - len(MARKER)) + MARKER


def trigger_datagram():
    # The reassembled UDP length cannot fit in 16 bits; set len and chksum
    # explicitly so Scapy does not try to compute them.
    udp = UDP(sport=SPORT, dport=DPORT, len=0, chksum=0)
    return bytes(udp) + udp_data(TRIGGER_DATAGRAM - UDP_HEADER_LEN)


def control_datagram():
    # Build the complete packet so Scapy computes the lengths and the UDP
    # checksum, then keep everything after the IPv6 header for fragmenting.
    data = udp_data(MAX_PAYLOAD - UDP_HEADER_LEN)
    packet = IPv6(src=SRC_IP, dst=DST_IP) / UDP(sport=SPORT, dport=DPORT) / Raw(data)
    raw = bytes(packet)
    assert len(raw) == IPV6_HEADER_LEN + MAX_PAYLOAD
    return raw[IPV6_HEADER_LEN:]


def fragment_train(frag_id, datagram):
    """Split a UDP datagram into IPv6 fragments of FRAGMENT_SIZE bytes."""
    packets = []
    for offset in range(0, len(datagram), FRAGMENT_SIZE):
        chunk = datagram[offset : offset + FRAGMENT_SIZE]
        last = offset + len(chunk) == len(datagram)
        packets.append(
            Ether(src=SRC_MAC, dst=DST_MAC)
            / IPv6(src=SRC_IP, dst=DST_IP)
            / IPv6ExtHdrFragment(
                id=frag_id, nh=17, offset=offset // 8, m=0 if last else 1
            )
            / Raw(chunk)
        )
    return packets


def main():
    packets = fragment_train(TRIGGER_ID, trigger_datagram())
    packets += fragment_train(CONTROL_ID, control_datagram())

    for index, p in enumerate(packets):
        p.time = BASE_TIME + index * 0.001

    # The payloads are highly repetitive, so write a reproducible gzip.
    with gzip.GzipFile(Path(__file__).with_suffix(".gz"), "wb", mtime=0) as f:
        wrpcap(f, packets)


if __name__ == "__main__":
    main()
