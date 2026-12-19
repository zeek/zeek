#!/usr/bin/env python3
"""LDAP SASL binds carrying NTLM NEGOTIATE messages, one per connection.

Both messages supply a domain and a workstation:

1. The domain ends past the payload, the workstation is valid.
2. Both strings are valid (control).

Written with claude-opus-5-5 using Scapy.
"""

from pathlib import Path

from scapy.all import IP, TCP, Ether, Raw, wrpcap
from scapy.asn1.asn1 import ASN1_STRING
from scapy.layers.ldap import (
    LDAP,
    LDAP_Authentication_SaslCredentials,
    LDAP_BindRequest,
)
from scapy.layers.ntlm import NTLM_NEGOTIATE, NTLM_VARIANT

CLIENT = "192.0.2.1"
SERVER = "192.0.2.2"
SERVER_PORT = 389
BASE_TIME = 1_700_000_000.0

FLAGS = "NEGOTIATE_OEM+NEGOTIATE_OEM_DOMAIN_SUPPLIED+NEGOTIATE_OEM_WORKSTATION_SUPPLIED"

MESSAGES = [
    # The domain announces 4 bytes at offset 36, past the payload's end.
    NTLM_NEGOTIATE(
        VARIANT=NTLM_VARIANT.NT_OR_2000,
        NegotiateFlags=FLAGS,
        DomainNameLen=4,
        DomainNameMaxLen=4,
        DomainNameBufferOffset=36,
        WorkstationName=b"WKS1",
    ),
    NTLM_NEGOTIATE(
        VARIANT=NTLM_VARIANT.NT_OR_2000,
        NegotiateFlags=FLAGS,
        WorkstationName=b"WKS2",
        DomainName=b"DOM2",
    ),
]


def bind_request(token):
    return bytes(
        LDAP(
            messageID=1,
            protocolOp=LDAP_BindRequest(
                authentication=LDAP_Authentication_SaslCredentials(
                    mechanism=ASN1_STRING(b"GSS-SPNEGO"),
                    credentials=ASN1_STRING(bytes(token)),
                )
            ),
        )
    )


def pkt(client_port, is_orig, seq, ack, flags, payload=b""):
    if is_orig:
        src, dst, sport, dport = CLIENT, SERVER, client_port, SERVER_PORT
        eth_src, eth_dst = "02:00:00:00:00:01", "02:00:00:00:00:02"
    else:
        src, dst, sport, dport = SERVER, CLIENT, SERVER_PORT, client_port
        eth_src, eth_dst = "02:00:00:00:00:02", "02:00:00:00:00:01"
    p = (
        Ether(src=eth_src, dst=eth_dst)
        / IP(src=src, dst=dst)
        / TCP(sport=sport, dport=dport, seq=seq, ack=ack, flags=flags)
    )
    if payload:
        p = p / Raw(payload)
    return p


def connection(client_port, token):
    request = bind_request(token)
    client_seq, server_seq = 1000, 2000
    packets = [
        pkt(client_port, True, client_seq, 0, "S"),
        pkt(client_port, False, server_seq, client_seq + 1, "SA"),
        pkt(client_port, True, client_seq + 1, server_seq + 1, "A"),
    ]
    client_seq += 1
    server_seq += 1

    packets.append(pkt(client_port, True, client_seq, server_seq, "PA", request))
    client_seq += len(request)

    packets.append(pkt(client_port, True, client_seq, server_seq, "FA"))
    client_seq += 1
    packets.append(pkt(client_port, False, server_seq, client_seq, "FA"))
    server_seq += 1
    packets.append(pkt(client_port, True, client_seq, server_seq, "A"))
    return packets


def main():
    packets = []
    for i, token in enumerate(MESSAGES):
        packets += connection(40001 + i, token)

    for index, p in enumerate(packets):
        p.time = BASE_TIME + index * 0.001

    wrpcap(str(Path(__file__).with_suffix("")), packets)


if __name__ == "__main__":
    main()
