#!/usr/bin/env python3
"""Generate a Modbus/TCP trace for what the analyzer does with the first ADU after a TCP gap
(no dependencies).

    python3 modbus-tcp-gap-flush.pcap.py [OUT]   # default: modbus-tcp-gap-flush.pcap next to this script

Four connections from a client at 10.0.0.1 to a server at 10.0.0.2:502. On each, the client
sends Read Holding Registers requests (transaction id = address) and the server answers each
one; request 4 is lost whole, so the analyzer sees a TCP gap:

  port 40011  request 5 is the last request, then FIN: its ADU ends where the data after the
              gap ends
  port 40012  request 5 travels with the first 3 octets of request 6, whose other 9 octets are
              lost: a second gap while request 5 waits for the header after it
  port 40013  request 5 travels with the first 3 octets of request 6, then FIN
  port 40014  the same as 40013 without a FIN: the connection is still open at the end of the
              trace

On two more connections, request 4 is a Write Multiple Registers request (3 registers at
address 0) whose first 6 octets are lost. Its other 13 octets, 01 10 00 00 00 03 06 12 34 ...,
look like an MBAP header (protocol id 0, length 3, function code 0x12) whose announced ADU ends
after 9 octets, inside the tail, so they must not be taken as an ADU:

  port 40015  the requests after it follow
  port 40016  the client sends nothing after it, then FIN
  port 40017  request 5 is lost too (a second gap), then the requests after it follow

Written with the assistance of Claude (Anthropic, model claude-opus-5-5), reviewed by the author.
"""

import os
import struct
import sys


def csum(b):
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack(f"!{len(b) // 2}H", b))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def packet(src, dst, sport, dport, seq, ack, flags, payload=b""):
    tcp = (
        struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 65535, 0, 0)
        + payload
    )
    pseudo = struct.pack("!4s4sBBH", src, dst, 0, 6, len(tcp))
    tcp = tcp[:16] + struct.pack("!H", csum(pseudo + tcp)) + tcp[18:]
    ip = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 0, 0x4000, 64, 6, 0, src, dst
    )
    ip = ip[:10] + struct.pack("!H", csum(ip)) + ip[12:]
    return b"\x02\x00\x00\x00" + ip + tcp  # DLT_NULL, AF_INET


def mbap(tid, pdu, unit=1):
    return struct.pack("!HHHB", tid, 0, 1 + len(pdu), unit) + pdu


def connection(pkts, port, case):
    c, s = bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2])
    cs, ss = 1000, 5000
    pkts.append(packet(c, s, port, 502, cs, 0, 0x02))
    pkts.append(packet(s, c, 502, port, ss, cs + 1, 0x12))
    cs, ss = cs + 1, ss + 1
    pkts.append(packet(c, s, port, 502, cs, ss, 0x10))
    last = 5 if case == "last" else 7

    def req(tid):
        return mbap(tid, struct.pack("!BHH", 3, tid, 1))

    def resp(tid):
        return mbap(tid, struct.pack("!BBH", 3, 2, tid))

    def wmr(tid):  # Write Multiple Registers: 3 registers at address 0
        return mbap(
            tid, struct.pack("!BHHB", 16, 0, 3, 6) + bytes.fromhex("123456789abc")
        )

    def wmr_resp(tid):
        return mbap(tid, struct.pack("!BHH", 16, 0, 3))

    if case == "cut-header-eof":
        last = 4
    lost = {4, 5} if case == "cut-header-gap" else {4}

    tid = 0
    while tid <= last:
        if tid == 4 and case in ("cut-header", "cut-header-eof", "cut-header-gap"):
            r = wmr(4)
            cs += 6  # the MBAP header is lost
            pkts.append(packet(c, s, port, 502, cs, ss, 0x18, r[6:]))
            cs += len(r) - 6
            pkts.append(packet(s, c, 502, port, ss, cs, 0x18, wmr_resp(4)))
            ss += len(wmr_resp(4))
            tid += 1
            continue
        if tid == 5 and case in ("second-gap", "eof", "open"):
            # request 5 and the first 3 octets of request 6 in one segment
            seg = req(5) + req(6)[:3]
            pkts.append(packet(c, s, port, 502, cs, ss, 0x18, seg))
            cs += len(seg)
            if case != "second-gap":
                break  # nothing else from the client
            cs += len(req(6)) - 3  # the rest of request 6 is lost
            for t in (5, 6):
                pkts.append(packet(s, c, 502, port, ss, cs, 0x18, resp(t)))
                ss += len(resp(t))
            tid = 7
            continue
        r = req(tid)
        if tid not in lost:
            pkts.append(packet(c, s, port, 502, cs, ss, 0x18, r))
        cs += len(r)
        pkts.append(packet(s, c, 502, port, ss, cs, 0x18, resp(tid)))
        ss += len(resp(tid))
        tid += 1
    if case == "open":
        return
    pkts.append(packet(c, s, port, 502, cs, ss, 0x11))
    pkts.append(packet(s, c, 502, port, ss, cs + 1, 0x11))
    pkts.append(packet(c, s, port, 502, cs + 1, ss + 1, 0x10))


def main():
    out = (
        sys.argv[1]
        if len(sys.argv) > 1
        else os.path.join(
            os.path.dirname(os.path.abspath(__file__)), "modbus-tcp-gap-flush.pcap"
        )
    )
    pkts = []
    connection(pkts, 40011, "last")
    connection(pkts, 40012, "second-gap")
    connection(pkts, 40013, "eof")
    connection(pkts, 40014, "open")
    connection(pkts, 40015, "cut-header")
    connection(pkts, 40016, "cut-header-eof")
    connection(pkts, 40017, "cut-header-gap")
    with open(out, "wb") as f:
        f.write(
            struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 0)
        )  # LINKTYPE_NULL
        for i, p in enumerate(pkts):
            f.write(struct.pack("<IIII", 1700000000 + i, 0, len(p), len(p)) + p)


if __name__ == "__main__":
    main()
