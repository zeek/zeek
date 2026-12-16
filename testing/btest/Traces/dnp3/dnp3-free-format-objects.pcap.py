#!/usr/bin/env python3
"""Generate DNP3/TCP traffic with free-format objects (qualifiers 0x4B, 0x5B, 0x6B).

With a free-format qualifier every object is preceded by its size in octets: one
octet for 0x4B, two for 0x5B and four for 0x6B. The data set objects (g85v1,
g86v1, g86v3, g87v1 and g88v1) take that size, so several of them fit in one
fragment. The trace has one DNP3/TCP connection per case between a master
(192.0.2.1, link address 1) and an outstation (192.0.2.2:20000, link address
10). Each connection carries one RESPONSE fragment with the objects of the case,
followed by a RESPONSE with binary inputs (g1v2, points 0-1) that shows the
connection is still parsed. Every frame has valid CRCs.

The cases, by source port:

41001  g88v1, qualifier 0x5B, two objects of 4 and 6 octets
41002  g87v1, qualifier 0x5B, two objects
41003  g88v1, qualifier 0x4B, two objects
41004  g88v1, qualifier 0x6B, two objects
41005  g86v3, qualifier 0x5B, two objects
41006  g88v1, qualifier 0x5B, one object, then g1v2 in the same fragment
41007  g86v1, qualifier 0x5B, two descriptor elements of the 5 octets the parser reads
41008  g86v1, qualifier 0x5B, two descriptor elements of 7 octets each
41009  g88v1, qualifier 0x17, one object with an index prefix, up to the end of the fragment
41010  g88v1, qualifier 0x5B, two objects of size 0
41011  g88v1, qualifier 0x5B, size 9 but only 4 octets in the fragment

Generated with the assistance of Claude (Anthropic, model claude-sonnet-5-5).
"""

from __future__ import annotations

import argparse
import struct
from pathlib import Path

from scapy.all import IP, TCP, Ether, wrpcap

MASTER_IP = "192.0.2.1"
OUTSTATION_IP = "192.0.2.2"
DNP3_PORT = 20_000
MASTER_ADDR = 1
OUTSTATION_ADDR = 10

CTRL_OUTSTATION_DATA = 0x44  # outstation -> master, primary, UNCONFIRMED_USER_DATA

# g1v2, qualifier 0x00, points 0-1, flags online with state 1.
G1V2_POINTS = bytes([0x01, 0x02, 0x00, 0x00, 0x01, 0x81, 0x81])


def dnp3_crc(data: bytes) -> bytes:
    """Return the 2-byte little-endian DNP3 CRC for a block of bytes."""
    crc = 0
    for value in data:
        crc ^= value
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA6BC if crc & 1 else crc >> 1
    return struct.pack("<H", (~crc) & 0xFFFF)


def link_frame(control: int, dest: int, src: int, user_data: bytes = b"") -> bytes:
    """Build one DNP3 link frame, with a CRC after the header and every block."""
    header = bytes([0x05, 0x64, 5 + len(user_data), control]) + struct.pack(
        "<HH", dest, src
    )
    out = bytearray(header + dnp3_crc(header))
    for offset in range(0, len(user_data), 16):
        block = user_data[offset : offset + 16]
        out += block + dnp3_crc(block)
    return bytes(out)


def response(seq: int, objects: bytes = b"") -> bytes:
    """An outstation RESPONSE in one fragment, IIN 0."""
    app = bytes([0xC0 | seq, 0x81, 0x00, 0x00]) + objects
    return link_frame(
        CTRL_OUTSTATION_DATA, MASTER_ADDR, OUTSTATION_ADDR, bytes([0xC0 | seq]) + app
    )


def sized(qualifier: int, payload: bytes, size: int | None = None) -> bytes:
    """One free-format object: its size prefix, as wide as the qualifier says, then the payload."""
    width = {0x4B: "<B", 0x5B: "<H", 0x6B: "<I"}[qualifier]
    return struct.pack(width, len(payload) if size is None else size) + payload


def free_format(group: int, variation: int, qualifier: int, *payloads: bytes) -> bytes:
    """A free-format object header (1-octet count), then each payload with its size prefix."""
    header = bytes([group, variation, qualifier, len(payloads)])
    return header + b"".join(sized(qualifier, payload) for payload in payloads)


def session(sport: int, segments: list[tuple[bool, bytes]], start: float) -> list:
    """A TCP connection carrying segments, each (from_master, payload), with ACKs and teardown."""
    to_out = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(
        src=MASTER_IP, dst=OUTSTATION_IP
    )
    to_master = Ether(src="02:00:00:00:00:02", dst="02:00:00:00:00:01") / IP(
        src=OUTSTATION_IP, dst=MASTER_IP
    )
    mseq, oseq = 1000, 5000

    pkts = [
        to_out / TCP(sport=sport, dport=DNP3_PORT, flags="S", seq=mseq),
        to_master
        / TCP(sport=DNP3_PORT, dport=sport, flags="SA", seq=oseq, ack=mseq + 1),
    ]
    mseq, oseq = mseq + 1, oseq + 1
    pkts.append(
        to_out / TCP(sport=sport, dport=DNP3_PORT, flags="A", seq=mseq, ack=oseq)
    )

    for from_master, payload in segments:
        if from_master:
            pkts.append(
                to_out
                / TCP(sport=sport, dport=DNP3_PORT, flags="PA", seq=mseq, ack=oseq)
                / payload
            )
            mseq += len(payload)
            pkts.append(
                to_master
                / TCP(sport=DNP3_PORT, dport=sport, flags="A", seq=oseq, ack=mseq)
            )
        else:
            pkts.append(
                to_master
                / TCP(sport=DNP3_PORT, dport=sport, flags="PA", seq=oseq, ack=mseq)
                / payload
            )
            oseq += len(payload)
            pkts.append(
                to_out
                / TCP(sport=sport, dport=DNP3_PORT, flags="A", seq=mseq, ack=oseq)
            )

    pkts.append(
        to_out / TCP(sport=sport, dport=DNP3_PORT, flags="FA", seq=mseq, ack=oseq)
    )
    pkts.append(
        to_master
        / TCP(sport=DNP3_PORT, dport=sport, flags="FA", seq=oseq, ack=mseq + 1)
    )
    pkts.append(
        to_out
        / TCP(sport=sport, dport=DNP3_PORT, flags="A", seq=mseq + 1, ack=oseq + 1)
    )

    for i, pkt in enumerate(pkts):
        pkt.time = start + i * 0.01
    return pkts


def cases() -> list[list[tuple[bool, bytes]]]:
    """The segments of each connection, in source port order."""
    two_snapshots = free_format(
        88, 1, 0x5B, b"\xa1\xa2\xa3\xa4", b"\xb1\xb2\xb3\xb4\xb5\xb6"
    )
    descriptor = bytes([0x05, 0x01, 0x02, 0x08, 0x00])
    out = [
        [(False, response(0, two_snapshots))],
        [
            (
                False,
                response(0, free_format(87, 1, 0x5B, b"\xa1\xa2\xa3\xa4", b"\xb1\xb2")),
            )
        ],
        [
            (
                False,
                response(
                    0, free_format(88, 1, 0x4B, b"\xa1\xa2\xa3\xa4", b"\xb1\xb2\xb3")
                ),
            )
        ],
        [
            (
                False,
                response(
                    0,
                    free_format(
                        88, 1, 0x6B, b"\xa1\xa2\xa3\xa4", b"\xb1\xb2\xb3\xb4\xb5"
                    ),
                ),
            )
        ],
        [
            (
                False,
                response(
                    0, free_format(86, 3, 0x5B, b"\xa1\xa2\xa3", b"\xb1\xb2\xb3\xb4")
                ),
            )
        ],
        [
            (
                False,
                response(
                    0, free_format(88, 1, 0x5B, b"\xa1\xa2\xa3\xa4") + G1V2_POINTS
                ),
            )
        ],
        [(False, response(0, free_format(86, 1, 0x5B, descriptor, descriptor)))],
        [
            (
                False,
                response(
                    0,
                    free_format(
                        86, 1, 0x5B, descriptor + b"\xee\xef", descriptor + b"\xfe\xff"
                    ),
                ),
            )
        ],
        # Index-prefixed (qualifier 0x17): not free-format, so the object runs to the end of the fragment.
        [
            (
                False,
                response(
                    0, bytes([88, 1, 0x17, 1, 0x07]) + b"\xa1\xa2\xa3\xa4\xa5\xa6"
                ),
            )
        ],
        [(False, response(0, free_format(88, 1, 0x5B, b"", b"")))],
        [
            (
                False,
                response(
                    0,
                    bytes([88, 1, 0x5B, 1]) + sized(0x5B, b"\xa1\xa2\xa3\xa4", size=9),
                ),
            )
        ],
    ]
    out = [segments + [(False, response(1, G1V2_POINTS))] for segments in out]
    return out


def build_packets() -> list:
    pkts = []
    for i, segments in enumerate(cases()):
        pkts += session(41_001 + i, segments, 1_700_000_000 + 10 * i)
    return pkts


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
