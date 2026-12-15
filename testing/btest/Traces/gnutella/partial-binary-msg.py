#!/usr/bin/env python3
"""Generate partial-binary-msg.pcapng.

One Gnutella 0.6 connection on 6346/tcp. Both sides complete the text
handshake, then the originator sends one complete 23-byte binary message
header (a ping with an empty payload) followed by the first 10 bytes of a
second header, and the connection closes. Zeek raises
gnutella_partial_binary_msg for the originator with those 10 bytes.

The first header's bytes are deliberately different from the partial ones,
so a reader that returns more than the received bytes is visible.

Generated with the help of Claude Opus 5.5.
"""

from pathlib import Path

from scapy.all import IP, TCP, Ether, Raw, wrpcapng

OUTDIR = Path(__file__).resolve().parent
ORIG = "10.0.0.1"
RESP = "10.0.0.2"
ORIG_MAC = "02:00:00:00:00:01"
RESP_MAC = "02:00:00:00:00:02"
ORIG_PORT = 40005
RESP_PORT = 6346


def pkt(from_orig, seq, ack, flags, payload=b""):
    if from_orig:
        ether = Ether(src=ORIG_MAC, dst=RESP_MAC)
        ip = IP(src=ORIG, dst=RESP, id=0x1234, flags="DF", ttl=64)
        tcp = TCP(sport=ORIG_PORT, dport=RESP_PORT, seq=seq, ack=ack, flags=flags)
    else:
        ether = Ether(src=RESP_MAC, dst=ORIG_MAC)
        ip = IP(src=RESP, dst=ORIG, id=0x1234, flags="DF", ttl=64)
        tcp = TCP(sport=RESP_PORT, dport=ORIG_PORT, seq=seq, ack=ack, flags=flags)
    tcp.window = 64240
    p = ether / ip / tcp
    if payload:
        p = p / Raw(load=payload)
    return p


# GUID (16 bytes), type 0x00 (ping), TTL 7, hops 0, payload length 0.
full_header = b"A" * 16 + bytes([0x00, 7, 0]) + (0).to_bytes(4, "little")
assert len(full_header) == 23
partial_header = b"B" * 10

exchange = [
    (True, b"GNUTELLA CONNECT/0.6\r\nUser-Agent: btest\r\n\r\n"),
    (False, b"GNUTELLA/0.6 200 OK\r\nUser-Agent: btest\r\n\r\n"),
    (True, b"GNUTELLA/0.6 200 OK\r\n\r\n"),
    (True, full_header),
    (True, partial_header),
]

oseq, rseq = 1000, 8000
packets = [
    pkt(True, oseq, 0, "S"),
    pkt(False, rseq, oseq + 1, "SA"),
    pkt(True, oseq + 1, rseq + 1, "A"),
]
oseq += 1
rseq += 1
for from_orig, payload in exchange:
    if from_orig:
        packets.append(pkt(True, oseq, rseq, "PA", payload))
        oseq += len(payload)
    else:
        packets.append(pkt(False, rseq, oseq, "PA", payload))
        rseq += len(payload)
packets.append(pkt(True, oseq, rseq, "FA"))
packets.append(pkt(False, rseq, oseq + 1, "FA"))
packets.append(pkt(True, oseq + 1, rseq + 1, "A"))

wrpcapng(str(OUTDIR / "partial-binary-msg.pcapng"), packets)
