#!/usr/bin/env python3
"""Generates a PCP (RFC 6887) TCP MAP request and successful response that
carry a THIRD_PARTY option.

A management host asks the gateway to create a mapping on behalf of a
different internal host (RFC 6887, 13.1). The request's client address is the
management host, while the THIRD_PARTY option names the internal host that the
mapping is for. The gateway grants the mapping with the requested lifetime and
echoes the processed THIRD_PARTY option in its response (RFC 6887, 7.3).

Written with claude-opus-5-5 using Scapy.
"""

from pathlib import Path

from scapy.all import (
    IP,
    UDP,
    BitField,
    ByteField,
    Ether,
    IntField,
    IP6Field,
    Packet,
    ShortField,
    StrFixedLenField,
    X3BytesField,
    wrpcap,
)

# The host sending the request, which is not the mapping's internal host.
REQUESTER = "192.168.1.50"
# The internal host the mapping is created for, named in THIRD_PARTY.
THIRD_PARTY_HOST = "192.168.1.100"
GATEWAY = "192.168.1.1"
EXTERNAL = "203.0.113.5"
REQUESTER_PORT = 54321
PCP_PORT = 5351
REQUESTER_MAC = "02:00:00:00:00:03"
GATEWAY_MAC = "02:00:00:00:00:02"

# PCP carries IPv4 addresses as IPv4-mapped IPv6 addresses (RFC 6887, 5).
REQUESTER_MAPPED = "::ffff:" + REQUESTER
THIRD_PARTY_MAPPED = "::ffff:" + THIRD_PARTY_HOST
EXTERNAL_MAPPED = "::ffff:" + EXTERNAL
ANY_IPV4_MAPPED = "::ffff:0.0.0.0"  # No external address preference.

INTERNAL_PORT = 8080
EXTERNAL_PORT = 18080
LIFETIME = 3600
EPOCH = 1234  # Gateway's seconds since start of epoch.
RESPONSE_DELAY = 0.001

# A fixed nonce keeps the output reproducible.
NONCE = bytes.fromhex("3132333435363738393a3b3c")

PCP_VERSION = 2
OPCODE_MAP = 1
PROTO_TCP = 6
RESULT_SUCCESS = 0
OPTION_THIRD_PARTY = 1
THIRD_PARTY_LENGTH = 16  # One IPv6 address, so no padding is needed.

BASE_TIME = 1_700_000_000.0


def map_fields():
    """MAP opcode-specific fields, shared by requests and responses."""
    return [
        StrFixedLenField("nonce", b"\x00" * 12, 12),
        ByteField("protocol", PROTO_TCP),
        X3BytesField("reserved_map", 0),
        ShortField("internal_port", 0),
        ShortField("external_port", 0),
        IP6Field("external_addr", ANY_IPV4_MAPPED),
    ]


class PCPMapRequest(Packet):
    name = "PCP Map Request"
    fields_desc = [
        ByteField("version", PCP_VERSION),
        BitField("response", 0, 1),
        BitField("opcode", OPCODE_MAP, 7),
        ShortField("reserved", 0),
        IntField("lifetime", 0),
        IP6Field("client_addr", REQUESTER_MAPPED),
        *map_fields(),
    ]


class PCPMapResponse(Packet):
    name = "PCP Map Response"
    fields_desc = [
        ByteField("version", PCP_VERSION),
        BitField("response", 1, 1),
        BitField("opcode", OPCODE_MAP, 7),
        ByteField("reserved", 0),
        ByteField("result_code", RESULT_SUCCESS),
        IntField("lifetime", 0),
        IntField("epoch", 0),
        StrFixedLenField("reserved_resp", b"\x00" * 12, 12),
        *map_fields(),
    ]


class PCPThirdPartyOption(Packet):
    """THIRD_PARTY option (RFC 6887, 13.1)."""

    name = "PCP THIRD_PARTY Option"
    fields_desc = [
        ByteField("code", OPTION_THIRD_PARTY),
        ByteField("reserved", 0),
        ShortField("length", THIRD_PARTY_LENGTH),
        IP6Field("internal_addr", THIRD_PARTY_MAPPED),
    ]


def build_packets():
    request = (
        Ether(src=REQUESTER_MAC, dst=GATEWAY_MAC)
        / IP(src=REQUESTER, dst=GATEWAY)
        / UDP(sport=REQUESTER_PORT, dport=PCP_PORT)
        / PCPMapRequest(
            lifetime=LIFETIME,
            nonce=NONCE,
            internal_port=INTERNAL_PORT,
            external_port=EXTERNAL_PORT,
        )
        / PCPThirdPartyOption()
    )
    response = (
        Ether(src=GATEWAY_MAC, dst=REQUESTER_MAC)
        / IP(src=GATEWAY, dst=REQUESTER)
        / UDP(sport=PCP_PORT, dport=REQUESTER_PORT)
        / PCPMapResponse(
            lifetime=LIFETIME,
            epoch=EPOCH,
            nonce=NONCE,
            internal_port=INTERNAL_PORT,
            external_port=EXTERNAL_PORT,
            external_addr=EXTERNAL_MAPPED,
        )
        / PCPThirdPartyOption()
    )
    request.time = BASE_TIME
    response.time = BASE_TIME + RESPONSE_DELAY
    return [request, response]


def main():
    packets = build_packets()
    wrpcap(str(Path(__file__).with_suffix("")), packets)


if __name__ == "__main__":
    main()
