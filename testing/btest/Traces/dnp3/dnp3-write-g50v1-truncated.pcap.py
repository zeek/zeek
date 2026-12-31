#!/usr/bin/env python3
"""Generate a DNP3/TCP WRITE of g50v1 that omits the 6-octet time.

The trace has one TCP connection between a master (192.0.2.1, link
address 1) and an outstation (192.0.2.2:20000, link address 10). The
WRITE carries the g50v1 object header (qualifier 0x07, count 1) and no
time object. A later READ of g30v2 shows that the analyzer keeps parsing
the connection after the truncated fragment.

Written with Grok 4.7 using Scapy.
"""

from pathlib import Path

from scapy.all import IP, TCP, Ether, Raw, wrpcap

MASTER_IP = "192.0.2.1"
OUTSTATION_IP = "192.0.2.2"
DNP3_PORT = 20_000
MASTER_ADDR = 1
OUTSTATION_ADDR = 10
MASTER_PORT = 41_005
BASE_TIME = 1_700_000_000.0

CTRL_MASTER_DATA = 0xC4
CTRL_OUTSTATION_DATA = 0x44

READ = 0x01
WRITE = 0x02

G50V1 = bytes([0x32, 0x01, 0x07, 0x01])
G30V2 = bytes([0x1E, 0x02, 0x00, 0x00, 0x00])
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


def pkt(is_orig, seq, ack, flags, payload=b""):
    if is_orig:
        src, dst, sport, dport = MASTER_IP, OUTSTATION_IP, MASTER_PORT, DNP3_PORT
        eth_src, eth_dst = "02:00:00:00:00:01", "02:00:00:00:00:02"
    else:
        src, dst, sport, dport = OUTSTATION_IP, MASTER_IP, DNP3_PORT, MASTER_PORT
        eth_src, eth_dst = "02:00:00:00:00:02", "02:00:00:00:00:01"
    p = (
        Ether(src=eth_src, dst=eth_dst)
        / IP(src=src, dst=dst)
        / TCP(sport=sport, dport=dport, seq=seq, ack=ack, flags=flags)
    )
    if payload:
        p = p / Raw(payload)
    return p


def build_packets() -> list:
    master_seq, outstation_seq = 1000, 5000
    packets = [
        pkt(True, master_seq, 0, "S"),
        pkt(False, outstation_seq, master_seq + 1, "SA"),
        pkt(True, master_seq + 1, outstation_seq + 1, "A"),
    ]
    master_seq += 1
    outstation_seq += 1

    for from_master, payload in (
        (True, request(0, WRITE, G50V1)),
        (False, response(0)),
        (True, request(1, READ, G30V2)),
        (False, response(1, ANALOG)),
    ):
        if from_master:
            packets.append(pkt(True, master_seq, outstation_seq, "PA", payload))
            master_seq += len(payload)
            packets.append(pkt(False, outstation_seq, master_seq, "A"))
        else:
            packets.append(pkt(False, outstation_seq, master_seq, "PA", payload))
            outstation_seq += len(payload)
            packets.append(pkt(True, master_seq, outstation_seq, "A"))

    packets.append(pkt(True, master_seq, outstation_seq, "FA"))
    master_seq += 1
    packets.append(pkt(False, outstation_seq, master_seq, "FA"))
    outstation_seq += 1
    packets.append(pkt(True, master_seq, outstation_seq, "A"))
    return packets


def main() -> None:
    packets = build_packets()
    for index, packet in enumerate(packets):
        packet.time = BASE_TIME + index * 0.001
    wrpcap(str(Path(__file__).with_suffix("")), packets)


if __name__ == "__main__":
    main()
