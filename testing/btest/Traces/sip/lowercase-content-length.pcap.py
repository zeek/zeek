#!/usr/bin/env python3
"""
Generate lowercase-content-length.pcap with SIP messages using non-Title-Case
Content-Length / compact L headers and bodies, plus a multi-PDU datagram where
a subsequent message omits Content-Length.

Written with Gemini (Google) using Scapy.
"""

from pathlib import Path

from scapy.all import IP, UDP, Ether, Raw, wrpcap

CLIENT = "10.0.0.1"
SERVER = "10.0.0.2"
SIP_PORT = 5060
CLIENT_MAC = "02:00:00:00:00:01"
SERVER_MAC = "02:00:00:00:00:02"
BASE_TIME = 1_700_000_000.0


def main():
    body_req = b"v=0\r\no=-1\r\n"  # 11 bytes
    body_resp = b"v=0\r\no=-2\r\n"  # 11 bytes
    assert len(body_req) == 11
    assert len(body_resp) == 11

    invite = (
        f"INVITE sip:bob@{SERVER} SIP/2.0\r\n"
        f"Via: SIP/2.0/UDP {CLIENT}:5060;branch=z9hG4bK776\r\n"
        f"From: <sip:alice@{CLIENT}>;tag=1928301774\r\n"
        f"To: <sip:bob@{SERVER}>\r\n"
        f"Call-ID: a84b4c76e66710@{CLIENT}\r\n"
        f"CSeq: 1 INVITE\r\n"
        f"content-length: {len(body_req)}\r\n"
        f"\r\n"
    ).encode() + body_req

    ok_200 = (
        f"SIP/2.0 200 OK\r\n"
        f"Via: SIP/2.0/UDP {CLIENT}:5060;branch=z9hG4bK776\r\n"
        f"From: <sip:alice@{CLIENT}>;tag=1928301774\r\n"
        f"To: <sip:bob@{SERVER}>;tag=abc123\r\n"
        f"Call-ID: a84b4c76e66710@{CLIENT}\r\n"
        f"CSeq: 1 INVITE\r\n"
        f"l: {len(body_resp)}\r\n"
        f"\r\n"
    ).encode() + body_resp

    # Two SIP messages in one datagram: first has uppercase CONTENT-LENGTH with
    # a 10-byte body, second omits Content-Length and has no body.
    multi_pdu = (
        f"OPTIONS sip:bob@{SERVER} SIP/2.0\r\n"
        f"Via: SIP/2.0/UDP {CLIENT}:5060;branch=z9hG4bK777\r\n"
        f"Call-ID: b84b4c76e66711@{CLIENT}\r\n"
        f"CSeq: 2 OPTIONS\r\n"
        f"CONTENT-LENGTH: 10\r\n"
        f"\r\n"
        f"0123456789"
        f"OPTIONS sip:bob@{SERVER} SIP/2.0\r\n"
        f"Via: SIP/2.0/UDP {CLIENT}:5060;branch=z9hG4bK778\r\n"
        f"Call-ID: c84b4c76e66712@{CLIENT}\r\n"
        f"CSeq: 3 OPTIONS\r\n"
        f"\r\n"
    ).encode()

    packets = [
        Ether(src=CLIENT_MAC, dst=SERVER_MAC)
        / IP(src=CLIENT, dst=SERVER)
        / UDP(sport=5060, dport=SIP_PORT)
        / Raw(load=invite),
        Ether(src=SERVER_MAC, dst=CLIENT_MAC)
        / IP(src=SERVER, dst=CLIENT)
        / UDP(sport=SIP_PORT, dport=5060)
        / Raw(load=ok_200),
        Ether(src=CLIENT_MAC, dst=SERVER_MAC)
        / IP(src=CLIENT, dst=SERVER)
        / UDP(sport=5060, dport=SIP_PORT)
        / Raw(load=multi_pdu),
    ]

    for index, p in enumerate(packets):
        p.time = BASE_TIME + index * 0.001

    wrpcap(str(Path(__file__).with_suffix("")), packets)


if __name__ == "__main__":
    main()
