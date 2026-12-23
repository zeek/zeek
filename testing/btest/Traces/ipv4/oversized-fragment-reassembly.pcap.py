#!/usr/bin/env python3
"""IPv4 fragment trains reassembling just above and at the maximum datagram size.

The trace holds two UDP datagrams between the same hosts, each split into
IPv4 fragments with its own IP ID:

- Trigger (IP ID 1): the fragments carry 65,600 bytes of IP payload, so the
  reassembled datagram (20-byte header + payload) exceeds the 16-bit IPv4
  total length field. Zeek must reject the reassembly with an
  oversized_reassembled_packet weird instead of analyzing it with a wrapped
  length. A UDP datagram this large cannot be represented, so its UDP length
  is set to 0 and its checksum to 0 (no checksum, which IPv4 permits); this
  part of the trace is intentionally malformed.
- Control (IP ID 2): a well-formed 65,535-byte datagram, the largest legal
  IPv4 datagram, with a valid UDP checksum. It must still reassemble.

Both payloads end in a marker so a signature can show whether the end of the
datagram reached content inspection.

Written with Claude Opus 5.5 using Scapy, based on the reproducer in #5911.
"""

import gzip
from pathlib import Path

from scapy.all import IP, UDP, Ether, Raw, wrpcap

SRC_IP, DST_IP = "192.0.2.1", "192.0.2.2"
SRC_MAC, DST_MAC = "02:00:00:00:00:01", "02:00:00:00:00:02"
SPORT, DPORT = 40000, 12345

TRIGGER_ID, CONTROL_ID = 1, 2
TRIGGER_IP_PAYLOAD = 65_600  # 20 + 65,600 > 65,535
MAX_DATAGRAM = 65_535  # largest value of the IPv4 total length field
IP_HEADER_LEN = 20
UDP_HEADER_LEN = 8
FRAGMENT_SIZE = 1_480  # multiple of 8; 20 + 1,480 = 1,500-byte frames

MARKER = b"EVIL-PAYLOAD-BEYOND-TRUNCATION--"
BASE_TIME = 1_700_000_000.0


def udp_data(size):
    """UDP data of the given size: filler followed by the marker."""
    return b"A" * (size - len(MARKER)) + MARKER


def trigger_ip_payload():
    # The reassembled UDP length cannot fit in 16 bits; set len and chksum
    # explicitly so Scapy does not try to compute them.
    udp = UDP(sport=SPORT, dport=DPORT, len=0, chksum=0)
    return bytes(udp) + udp_data(TRIGGER_IP_PAYLOAD - UDP_HEADER_LEN)


def control_ip_payload():
    # Build the complete datagram so Scapy computes the lengths and the UDP
    # checksum, then keep everything after the IP header for fragmenting.
    data = udp_data(MAX_DATAGRAM - IP_HEADER_LEN - UDP_HEADER_LEN)
    datagram = IP(src=SRC_IP, dst=DST_IP) / UDP(sport=SPORT, dport=DPORT) / Raw(data)
    raw = bytes(datagram)
    assert len(raw) == MAX_DATAGRAM
    return raw[IP_HEADER_LEN:]


def fragment_train(ip_id, ip_payload):
    """Split an IP payload into IPv4 fragments of FRAGMENT_SIZE bytes."""
    packets = []
    for offset in range(0, len(ip_payload), FRAGMENT_SIZE):
        chunk = ip_payload[offset : offset + FRAGMENT_SIZE]
        last = offset + len(chunk) == len(ip_payload)
        packets.append(
            Ether(src=SRC_MAC, dst=DST_MAC)
            / IP(
                src=SRC_IP,
                dst=DST_IP,
                id=ip_id,
                proto=17,
                flags=0 if last else "MF",
                frag=offset // 8,
            )
            / Raw(chunk)
        )
    return packets


def main():
    packets = fragment_train(TRIGGER_ID, trigger_ip_payload())
    packets += fragment_train(CONTROL_ID, control_ip_payload())

    for index, p in enumerate(packets):
        p.time = BASE_TIME + index * 0.001

    # The payloads are highly repetitive, so write a reproducible gzip.
    with gzip.GzipFile(Path(__file__).with_suffix(".gz"), "wb", mtime=0) as f:
        wrpcap(f, packets)


if __name__ == "__main__":
    main()
