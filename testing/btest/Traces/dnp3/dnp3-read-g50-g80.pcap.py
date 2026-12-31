#!/usr/bin/env python3
"""Generate DNP3/TCP traffic with READ requests for g50v1 and g80v1.

The trace has four TCP connections between a master (192.0.2.1, link
address 1) and an outstation (192.0.2.2:20000, link address 10), one frame
per TCP segment. A READ request carries object headers only.

  41001  READ g50v1 (qualifier 0x07, count 1), answered with the time,
         then READ g30v2
  41002  READ g80v1 (qualifier 0x00, range 0-7), answered with an empty
         RESPONSE, then READ g30v2
  41003  READ g50v1, g60v2 and g60v3 in one request, answered with the
         time, then READ g30v2
  41004  WRITE g50v1 with a 6-octet time, answered with an empty RESPONSE,
         then READ g30v2

Every frame is well formed, with valid header and block CRCs.

Written with Grok 4.7 using Scapy.
"""

from pathlib import Path

from scapy.all import IP, TCP, Ether, Raw, wrpcap

MASTER_IP = "192.0.2.1"
OUTSTATION_IP = "192.0.2.2"
DNP3_PORT = 20_000
MASTER_ADDR = 1
OUTSTATION_ADDR = 10
BASE_TIME = 1_700_000_000.0

CTRL_MASTER_DATA = 0xC4  # master -> outstation, primary, UNCONFIRMED_USER_DATA
CTRL_OUTSTATION_DATA = 0x44  # outstation -> master, primary, UNCONFIRMED_USER_DATA

READ = 0x01
WRITE = 0x02

# g50v1, qualifier 0x07 (1-octet count), 1 item.
G50V1 = bytes([0x32, 0x01, 0x07, 0x01])
# g80v1, qualifier 0x00 (1-octet start and stop index), range 0-7.
G80V1 = bytes([0x50, 0x01, 0x00, 0x00, 0x07])
# g60v2 and g60v3, qualifier 0x06 (all objects, no range field).
G60V2 = bytes([0x3C, 0x02, 0x06])
G60V3 = bytes([0x3C, 0x03, 0x06])
# g30v2, qualifier 0x00, range 0-0.
G30V2 = bytes([0x1E, 0x02, 0x00, 0x00, 0x00])
# 48-bit DNP3 time, milliseconds since the epoch.
TIME = (1_700_000_000_000).to_bytes(6, "little")
# g30v2 value: flag 1, 16-bit analog 100.
ANALOG = G30V2 + bytes([0x01, 0x64, 0x00])


def dnp3_crc(data: bytes) -> bytes:
    """Return the 2-byte little-endian DNP3 CRC for a block of bytes."""
    crc = 0
    for value in data:
        crc ^= value
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA6BC if crc & 1 else crc >> 1
    return ((~crc) & 0xFFFF).to_bytes(2, "little")


def link_frame(control: int, dest: int, src: int, user_data: bytes = b"") -> bytes:
    """Build one DNP3 link frame, with a CRC after the header and every block."""
    header = (
        bytes([0x05, 0x64, 5 + len(user_data), control])
        + dest.to_bytes(2, "little")
        + src.to_bytes(2, "little")
    )
    out = bytearray(header + dnp3_crc(header))
    for offset in range(0, len(user_data), 16):
        block = user_data[offset : offset + 16]
        out += block + dnp3_crc(block)
    return bytes(out)


def request(seq: int, function_code: int, objects: bytes) -> bytes:
    """A master request in one fragment: transport FIR|FIN, application FIR|FIN."""
    app = bytes([0xC0 | (seq & 0x0F), function_code]) + objects
    return link_frame(
        CTRL_MASTER_DATA,
        OUTSTATION_ADDR,
        MASTER_ADDR,
        bytes([0xC0 | (seq & 0x3F)]) + app,
    )


def response(seq: int, objects: bytes = b"") -> bytes:
    """An outstation RESPONSE in one fragment, IIN 0."""
    app = bytes([0xC0 | (seq & 0x0F), 0x81, 0x00, 0x00]) + objects
    return link_frame(
        CTRL_OUTSTATION_DATA,
        MASTER_ADDR,
        OUTSTATION_ADDR,
        bytes([0xC0 | (seq & 0x3F)]) + app,
    )


def pkt(is_orig, sport, seq, ack, flags, payload=b""):
    if is_orig:
        src, dst, src_port, dst_port = MASTER_IP, OUTSTATION_IP, sport, DNP3_PORT
        eth_src, eth_dst = "02:00:00:00:00:01", "02:00:00:00:00:02"
    else:
        src, dst, src_port, dst_port = OUTSTATION_IP, MASTER_IP, DNP3_PORT, sport
        eth_src, eth_dst = "02:00:00:00:00:02", "02:00:00:00:00:01"
    p = (
        Ether(src=eth_src, dst=eth_dst)
        / IP(src=src, dst=dst)
        / TCP(sport=src_port, dport=dst_port, seq=seq, ack=ack, flags=flags)
    )
    if payload:
        p = p / Raw(payload)
    return p


def session(sport: int, segments: list[tuple[bool, bytes]]) -> list:
    """A TCP connection carrying segments, each (from_master, payload), with ACKs and teardown."""
    master_seq, outstation_seq = 1000, 5000
    packets = [
        pkt(True, sport, master_seq, 0, "S"),
        pkt(False, sport, outstation_seq, master_seq + 1, "SA"),
        pkt(True, sport, master_seq + 1, outstation_seq + 1, "A"),
    ]
    master_seq += 1
    outstation_seq += 1

    for from_master, payload in segments:
        if from_master:
            packets.append(pkt(True, sport, master_seq, outstation_seq, "PA", payload))
            master_seq += len(payload)
            packets.append(pkt(False, sport, outstation_seq, master_seq, "A"))
        else:
            packets.append(pkt(False, sport, outstation_seq, master_seq, "PA", payload))
            outstation_seq += len(payload)
            packets.append(pkt(True, sport, master_seq, outstation_seq, "A"))

    packets.append(pkt(True, sport, master_seq, outstation_seq, "FA"))
    master_seq += 1
    packets.append(pkt(False, sport, outstation_seq, master_seq, "FA"))
    outstation_seq += 1
    packets.append(pkt(True, sport, master_seq, outstation_seq, "A"))
    return packets


def exchange(
    seq: int, function_code: int, request_objects: bytes, response_objects: bytes
):
    return [
        (True, request(seq, function_code, request_objects)),
        (False, response(seq, response_objects)),
    ]


def build_packets() -> list:
    analog = exchange(1, READ, G30V2, ANALOG)
    return (
        session(
            41_001,
            exchange(0, READ, G50V1, G50V1 + TIME) + analog,
        )
        + session(
            41_002,
            exchange(0, READ, G80V1, b"") + analog,
        )
        + session(
            41_003,
            exchange(0, READ, G50V1 + G60V2 + G60V3, G50V1 + TIME) + analog,
        )
        + session(
            41_004,
            exchange(0, WRITE, G50V1 + TIME, b"") + analog,
        )
    )


def main() -> None:
    packets = build_packets()
    for index, packet in enumerate(packets):
        packet.time = BASE_TIME + index * 0.001
    wrpcap(str(Path(__file__).with_suffix("")), packets)


if __name__ == "__main__":
    main()
