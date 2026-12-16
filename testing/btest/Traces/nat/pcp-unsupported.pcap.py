#!/usr/bin/env python3
"""Generates PCP (RFC 6887) unsupported opcode and unsupported version
exchanges.

Each scenario uses its own client port, so each one is a separate connection:

1. Unknown opcode: the client sends a request with opcode 3 and opaque
   opcode data. The gateway doesn't understand the opcode, so it copies the
   request, sets the R bit, and returns UNSUPP_OPCODE (RFC 6887 8.2).
2. Known but unsupported opcode: the client sends a PEER request to a gateway
   that doesn't implement PEER. The gateway copies the PEER data from the
   request into an UNSUPP_OPCODE response, so it matches the request's nonce.
3. Bad unknown-opcode response: an opcode 3 response whose result code is
   NOT_AUTHORIZED rather than UNSUPP_OPCODE.
4. Version negotiation: the client sends a MAP request with a future
   version 3. The gateway answers with UNSUPP_VERSION and the version it does
   support (2), copying the rest of the request (RFC 6887 8.2 and 9). The
   client retries with version 2, and the gateway grants the mapping.
5. NAT-PMP request to a PCP-only gateway: the client sends a NAT-PMP MAP TCP
   request (version 0, opcode 2). The gateway treats this as a version
   mismatch and sends a 24-byte PCP UNSUPP_VERSION header, echoing opcode 2
   with the R bit set (RFC 6887 Appendix A). Because a NAT-PMP request is
   shorter than a PCP header, there's no request data left to copy.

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

CLIENT = "192.168.1.100"
GATEWAY = "192.168.1.1"
EXTERNAL = "203.0.113.5"
REMOTE_PEER = "198.51.100.10"
PCP_PORT = 5351
CLIENT_MAC = "02:00:00:00:00:01"
GATEWAY_MAC = "02:00:00:00:00:02"

# PCP carries IPv4 addresses as IPv4-mapped IPv6 addresses (RFC 6887, 5).
CLIENT_MAPPED = "::ffff:" + CLIENT
EXTERNAL_MAPPED = "::ffff:" + EXTERNAL
REMOTE_PEER_MAPPED = "::ffff:" + REMOTE_PEER
ANY_IPV4_MAPPED = "::ffff:0.0.0.0"

# One client port per scenario.
UNKNOWN_OPCODE_PORT = 42001
UNSUPPORTED_PEER_PORT = 42002
BAD_UNKNOWN_OPCODE_RESPONSE_PORT = 42003
VERSION_NEGOTIATION_PORT = 42004
NATPMP_TO_PCP_PORT = 42005

PCP_VERSION = 2
FUTURE_VERSION = 3
NATPMP_VERSION = 0

OPCODE_MAP = 1
OPCODE_PEER = 2
OPCODE_UNKNOWN = 3
NATPMP_OP_MAP_TCP = 2
PROTO_TCP = 6

RESULT_SUCCESS = 0
RESULT_UNSUPP_VERSION = 1
RESULT_NOT_AUTHORIZED = 2
RESULT_UNSUPP_OPCODE = 4

LIFETIME = 3600
ERROR_LIFETIME = 1800  # Long lifetime error (RFC 6887, 7.4).
EPOCH = 1234  # Gateway's seconds since start of epoch.

PEER_INTERNAL_PORT = 50000
PEER_EXTERNAL_PORT = 60000
REMOTE_PEER_PORT = 443
MAP_INTERNAL_PORT = 8080
MAP_EXTERNAL_PORT = 18080

# Fixed nonces keep the output reproducible; each request uses its own.
PEER_NONCE = bytes.fromhex("5152535455565758595a5b5c")
VERSION_NONCE = bytes.fromhex("6162636465666768696a6b6c")

# Opaque opcode data for the unknown opcode. The gateway echoes it back.
UNKNOWN_OPCODE_DATA = bytes.fromhex("000102030405060708090a0b0c0d0e0f")

BASE_TIME = 1_700_000_000.0
RESPONSE_DELAY = 0.001
SCENARIO_GAP = 0.01


class PCPRequestHeader(Packet):
    name = "PCP Request Header"
    fields_desc = [
        ByteField("version", PCP_VERSION),
        BitField("response", 0, 1),
        BitField("opcode", OPCODE_MAP, 7),
        ShortField("reserved", 0),
        IntField("lifetime", LIFETIME),
        IP6Field("client_addr", CLIENT_MAPPED),
    ]


class PCPResponseHeader(Packet):
    name = "PCP Response Header"
    fields_desc = [
        ByteField("version", PCP_VERSION),
        BitField("response", 1, 1),
        BitField("opcode", OPCODE_MAP, 7),
        ByteField("reserved", 0),
        ByteField("result_code", RESULT_SUCCESS),
        IntField("lifetime", 0),
        IntField("epoch", EPOCH),
        StrFixedLenField("reserved_resp", b"\x00" * 12, 12),
    ]


def map_fields():
    """MAP opcode data fields, which PEER extends."""
    return [
        StrFixedLenField("nonce", b"\x00" * 12, 12),
        ByteField("protocol", PROTO_TCP),
        X3BytesField("reserved", 0),
        ShortField("internal_port", 0),
        ShortField("external_port", 0),
        IP6Field("external_addr", ANY_IPV4_MAPPED),
    ]


class PCPMapData(Packet):
    name = "PCP MAP Opcode Data"
    fields_desc = map_fields()


class PCPPeerData(Packet):
    name = "PCP PEER Opcode Data"
    fields_desc = [
        *map_fields(),
        ShortField("remote_peer_port", 0),
        ShortField("reserved_peer", 0),
        IP6Field("remote_peer_addr", ANY_IPV4_MAPPED),
    ]


class PCPOpaqueData(Packet):
    """Opcode data for an opcode the gateway doesn't understand."""

    name = "PCP Opaque Opcode Data"
    fields_desc = [
        StrFixedLenField("data", UNKNOWN_OPCODE_DATA, len(UNKNOWN_OPCODE_DATA)),
    ]


class NATPMPMapRequest(Packet):
    name = "NAT-PMP Map Request"
    fields_desc = [
        ByteField("version", NATPMP_VERSION),
        ByteField("opcode", NATPMP_OP_MAP_TCP),
        ShortField("reserved", 0),
        ShortField("internal_port", 0),
        ShortField("external_port", 0),
        IntField("lifetime", 0),
    ]


def to_gateway(sport, message):
    return (
        Ether(src=CLIENT_MAC, dst=GATEWAY_MAC)
        / IP(src=CLIENT, dst=GATEWAY)
        / UDP(sport=sport, dport=PCP_PORT)
        / message
    )


def to_client(sport, message):
    return (
        Ether(src=GATEWAY_MAC, dst=CLIENT_MAC)
        / IP(src=GATEWAY, dst=CLIENT)
        / UDP(sport=PCP_PORT, dport=sport)
        / message
    )


def exchange(start, sport, request, response):
    req = to_gateway(sport, request)
    resp = to_client(sport, response)
    req.time = start
    resp.time = start + RESPONSE_DELAY
    return [req, resp]


def echo(request, result_code, version=PCP_VERSION):
    """Builds an error response from a request (RFC 6887 8.2).

    The gateway copies the request's opcode and everything after the header,
    sets the R bit and the result code, and fills in the lifetime and epoch.
    """
    return (
        PCPResponseHeader(
            version=version,
            opcode=request.opcode,
            result_code=result_code,
            lifetime=ERROR_LIFETIME,
        )
        / request.payload.copy()
    )


def build_packets():
    t = BASE_TIME
    packets = []

    # 1. Unknown opcode 3, echoed with UNSUPP_OPCODE.
    unknown = PCPRequestHeader(opcode=OPCODE_UNKNOWN) / PCPOpaqueData()
    packets += exchange(
        t, UNKNOWN_OPCODE_PORT, unknown, echo(unknown, RESULT_UNSUPP_OPCODE)
    )
    t += SCENARIO_GAP

    # 2. PEER request to a gateway that doesn't implement PEER.
    peer = PCPRequestHeader(opcode=OPCODE_PEER) / PCPPeerData(
        nonce=PEER_NONCE,
        internal_port=PEER_INTERNAL_PORT,
        external_port=PEER_EXTERNAL_PORT,
        remote_peer_port=REMOTE_PEER_PORT,
        remote_peer_addr=REMOTE_PEER_MAPPED,
    )
    packets += exchange(
        t, UNSUPPORTED_PEER_PORT, peer, echo(peer, RESULT_UNSUPP_OPCODE)
    )
    t += SCENARIO_GAP

    # 3. Unknown opcode 3, answered with a result other than UNSUPP_OPCODE.
    packets += exchange(
        t,
        BAD_UNKNOWN_OPCODE_RESPONSE_PORT,
        unknown,
        echo(unknown, RESULT_NOT_AUTHORIZED),
    )
    t += SCENARIO_GAP

    # 4. A version 3 MAP request, UNSUPP_VERSION with version 2, then the
    # version 2 retry.
    map_data = PCPMapData(
        nonce=VERSION_NONCE,
        internal_port=MAP_INTERNAL_PORT,
        external_port=MAP_EXTERNAL_PORT,
    )
    future = PCPRequestHeader(version=FUTURE_VERSION) / map_data
    packets += exchange(
        t,
        VERSION_NEGOTIATION_PORT,
        future,
        echo(future, RESULT_UNSUPP_VERSION, version=PCP_VERSION),
    )
    granted = map_data.copy()
    granted.external_addr = EXTERNAL_MAPPED
    packets += exchange(
        t + 2 * RESPONSE_DELAY,
        VERSION_NEGOTIATION_PORT,
        PCPRequestHeader() / map_data,
        PCPResponseHeader(lifetime=LIFETIME) / granted,
    )
    t += SCENARIO_GAP

    # 5. A NAT-PMP request to a PCP-only gateway, answered with a bare PCP
    # UNSUPP_VERSION header that echoes NAT-PMP's opcode 2 with R set.
    packets += exchange(
        t,
        NATPMP_TO_PCP_PORT,
        NATPMPMapRequest(
            internal_port=MAP_INTERNAL_PORT,
            external_port=MAP_EXTERNAL_PORT,
            lifetime=LIFETIME,
        ),
        PCPResponseHeader(
            opcode=NATPMP_OP_MAP_TCP,
            result_code=RESULT_UNSUPP_VERSION,
            lifetime=ERROR_LIFETIME,
        ),
    )

    return packets


def main():
    packets = build_packets()
    wrpcap(str(Path(__file__).with_suffix("")), packets)


if __name__ == "__main__":
    main()
