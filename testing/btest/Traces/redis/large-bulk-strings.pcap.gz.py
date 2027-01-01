#!/usr/bin/env python3
"""Generate a Redis connection with bulk strings larger than 1 MiB.

The Redis analyzer retains at most 1 MiB of a bulk string. This has one such
value in each direction. Both contain data that looks like RESP, before and after
the 1 MiB mark, which must not get parsed as commands or replies.

Adapted from the script in https://github.com/zeek/zeek/issues/6145.
Generated with Claude Opus 5.6.
"""

import gzip
from pathlib import Path

from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.packet import Packet, Raw
from scapy.utils import PcapWriter

CLIENT = "192.0.2.1"
SERVER = "192.0.2.2"
MACS = {CLIENT: "02:00:00:00:00:01", SERVER: "02:00:00:00:00:02"}
PORTS = {CLIENT: 40_000, SERVER: 6379}
SEGMENT_SIZE = 1400
BASE_TIME = 1_700_000_000.0
MAX_SIZE = 1024 * 1024


def bulk(value: bytes) -> bytes:
    return b"$%d\r\n%s\r\n" % (len(value), value)


def command(*args: bytes) -> bytes:
    return b"*%d\r\n" % len(args) + b"".join(bulk(arg) for arg in args)


def large_value(injected: bytes) -> bytes:
    """Return a value over the limit with data injected around the limit."""
    return b"x" * 1000 + injected + b"x" * MAX_SIZE + injected + b"x" * 1000


class Connection:
    def __init__(self) -> None:
        self.packets: list[Packet] = []
        self.seq = {CLIENT: 1000, SERVER: 2000}
        self.add(CLIENT, "S")
        self.add(SERVER, "SA")
        self.add(CLIENT, "A")

    def add(self, src: str, flags: str, payload: bytes = b"") -> None:
        dst = SERVER if src == CLIENT else CLIENT
        packet = (
            Ether(src=MACS[src], dst=MACS[dst])
            / IP(src=src, dst=dst)
            / TCP(
                sport=PORTS[src],
                dport=PORTS[dst],
                flags=flags,
                seq=self.seq[src],
                ack=self.seq[dst] if "A" in flags else 0,
                window=65_535,
            )
        )
        if payload:
            packet = packet / Raw(load=payload)
        packet.time = BASE_TIME + len(self.packets) * 0.001
        self.packets.append(packet)
        self.seq[src] += len(payload) + (1 if "S" in flags or "F" in flags else 0)

    def send(self, src: str, data: bytes) -> None:
        for offset in range(0, len(data), SEGMENT_SIZE):
            self.add(src, "PA", data[offset : offset + SEGMENT_SIZE])

    def close(self) -> None:
        self.add(CLIENT, "FA")
        self.add(SERVER, "FA")
        self.add(CLIENT, "A")


def main() -> None:
    conn = Connection()

    conn.send(CLIENT, command(b"PING"))
    conn.send(SERVER, b"+PONG\r\n")

    # Too large reply
    conn.send(CLIENT, command(b"GET", b"big"))
    conn.send(SERVER, bulk(large_value(b"\r\n+INJECTED\r\n-ERR denied\r\n")))

    conn.send(CLIENT, command(b"SET", b"k2", b"v2"))
    conn.send(SERVER, b"+OK\r\n")

    # Too large request
    conn.send(
        CLIENT, command(b"SET", b"big2", large_value(b"\r\n" + command(b"INJECTED")))
    )
    conn.send(SERVER, b"+OK big2\r\n")

    conn.send(CLIENT, command(b"GET", b"k2"))
    conn.send(SERVER, bulk(b"v2"))

    conn.close()

    # Highly repetitive, so compress. Fix the header's time to be reproducible.
    with (
        open(Path(__file__).with_suffix(""), "wb") as f,
        gzip.GzipFile(filename="", fileobj=f, mode="wb", mtime=0) as gz,
    ):
        writer = PcapWriter(gz, linktype=1)
        writer.write(conn.packets)
        writer.flush()


if __name__ == "__main__":
    main()
