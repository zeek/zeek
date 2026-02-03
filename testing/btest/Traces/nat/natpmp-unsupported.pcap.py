#!/usr/bin/env python3
"""Generates NAT-PMP (RFC 6886) unsupported version and unsupported opcode
exchanges, plus a valid external address exchange as a control.

Each scenario uses its own client port, so each one is a separate connection:

1. Version fallback: a client sends a PCP MAP request, as RFC 6886 1.1
   recommends. The NAT-PMP-only gateway answers with the 8-byte Unsupported
   Version response (RFC 6886 3.5). The client then retries the same mapping
   using NAT-PMP, and the gateway grants it.
2. Unsupported opcode: the client sends a request with opcode 3. The gateway
   returns the entire request with the top bit of the opcode set (131) and the
   result code set to 5 (RFC 6886 3.5).
3. Control: a valid external address request (opcode 0) and response
   (opcode 128), which must not be treated as an unsupported opcode.
4. Bad version error: an opcode 0 response from the gateway whose result code
   is Network Failure rather than Unsupported Version.
5. Request opcode from the server: the gateway answers with opcode 5, which
   is in the request range (below 128).
6. Unknown version: the client sends a request with version 1, which is
   neither NAT-PMP nor PCP. The gateway answers with the Unsupported Version
   response.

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
    IPField,
    Packet,
    ShortField,
    StrFixedLenField,
    X3BytesField,
    wrpcap,
)

CLIENT = "192.168.1.100"
GATEWAY = "192.168.1.1"
EXTERNAL = "203.0.113.5"
NATPMP_PORT = 5351
CLIENT_MAC = "02:00:00:00:00:01"
GATEWAY_MAC = "02:00:00:00:00:02"

# PCP carries IPv4 addresses as IPv4-mapped IPv6 addresses (RFC 6887, 5).
CLIENT_MAPPED = "::ffff:" + CLIENT
ANY_IPV4_MAPPED = "::ffff:0.0.0.0"

# One client port per scenario.
FALLBACK_PORT = 41001
UNSUPPORTED_OPCODE_PORT = 41002
EXTERNAL_ADDR_PORT = 41003
BAD_VERSION_ERROR_PORT = 41004
SERVER_REQUEST_OPCODE_PORT = 41005
UNKNOWN_VERSION_PORT = 41006

NATPMP_VERSION = 0
PCP_VERSION = 2
UNKNOWN_VERSION = 1

OP_EXTERNAL_ADDR = 0
OP_MAP_TCP = 2
OP_UNKNOWN = 3
OP_FROM_SERVER_IN_REQUEST_RANGE = 5
RESPONSE_BIT = 0x80

RESULT_SUCCESS = 0
RESULT_UNSUPPORTED_VERSION = 1
RESULT_NETWORK_FAILURE = 3
RESULT_UNSUPPORTED_OPCODE = 5

PCP_OPCODE_MAP = 1
PROTO_TCP = 6
# Fixed nonces keep the output reproducible; each PCP request uses its own,
# so the second one isn't mistaken for a retransmission of the first.
FALLBACK_NONCE = bytes.fromhex("4142434445464748494a4b4c")
BAD_VERSION_ERROR_NONCE = bytes.fromhex("7172737475767778797a7b7c")

INTERNAL_PORT = 8080
EXTERNAL_PORT = 18080
LIFETIME = 3600
EPOCH = 1234  # Gateway's seconds since start of epoch.

# Opaque bytes following the unknown opcode. The gateway echoes them back.
UNKNOWN_OPCODE_DATA = bytes.fromhex("00112233445566778899aabb")

BASE_TIME = 1_700_000_000.0
RESPONSE_DELAY = 0.001
SCENARIO_GAP = 0.01


class NATPMPExternalAddrRequest(Packet):
    name = "NAT-PMP External Address Request"
    fields_desc = [
        ByteField("version", NATPMP_VERSION),
        ByteField("opcode", OP_EXTERNAL_ADDR),
    ]


class NATPMPExternalAddrResponse(Packet):
    name = "NAT-PMP External Address Response"
    fields_desc = [
        ByteField("version", NATPMP_VERSION),
        ByteField("opcode", OP_EXTERNAL_ADDR | RESPONSE_BIT),
        ShortField("result_code", RESULT_SUCCESS),
        IntField("epoch", 0),
        IPField("external_addr", EXTERNAL),
    ]


class NATPMPMapRequest(Packet):
    name = "NAT-PMP Map Request"
    fields_desc = [
        ByteField("version", NATPMP_VERSION),
        ByteField("opcode", OP_MAP_TCP),
        ShortField("reserved", 0),
        ShortField("internal_port", 0),
        ShortField("external_port", 0),
        IntField("lifetime", 0),
    ]


class NATPMPMapResponse(Packet):
    name = "NAT-PMP Map Response"
    fields_desc = [
        ByteField("version", NATPMP_VERSION),
        ByteField("opcode", OP_MAP_TCP | RESPONSE_BIT),
        ShortField("result_code", RESULT_SUCCESS),
        IntField("epoch", 0),
        ShortField("internal_port", 0),
        ShortField("external_port", 0),
        IntField("lifetime", 0),
    ]


class NATPMPResponseHeader(Packet):
    """The common response header: version, opcode, result code, and epoch.

    On its own with opcode 0 and result 1, this is the 8-byte Unsupported
    Version response (RFC 6886 3.5).
    """

    name = "NAT-PMP Response Header"
    fields_desc = [
        ByteField("version", NATPMP_VERSION),
        ByteField("opcode", OP_EXTERNAL_ADDR),
        ShortField("result_code", RESULT_UNSUPPORTED_VERSION),
        IntField("epoch", 0),
    ]


class NATPMPUnknownOpcodeMessage(Packet):
    """A request with an opcode the gateway doesn't support, or its echo.

    The gateway returns the request with the top bit of the opcode set and the
    result code (bytes 2-3, reserved in the request) set to 5 (RFC 6886 3.5).
    """

    name = "NAT-PMP Unknown Opcode Message"
    fields_desc = [
        ByteField("version", NATPMP_VERSION),
        ByteField("opcode", OP_UNKNOWN),
        ShortField("result_code", 0),
        StrFixedLenField("data", UNKNOWN_OPCODE_DATA, len(UNKNOWN_OPCODE_DATA)),
    ]


class PCPMapRequest(Packet):
    name = "PCP Map Request"
    fields_desc = [
        ByteField("version", PCP_VERSION),
        BitField("response", 0, 1),
        BitField("opcode", PCP_OPCODE_MAP, 7),
        ShortField("reserved", 0),
        IntField("lifetime", 0),
        IP6Field("client_addr", CLIENT_MAPPED),
        StrFixedLenField("nonce", b"\x00" * 12, 12),
        ByteField("protocol", PROTO_TCP),
        X3BytesField("reserved_map", 0),
        ShortField("internal_port", 0),
        ShortField("external_port", 0),
        IP6Field("external_addr", ANY_IPV4_MAPPED),
    ]


def to_gateway(sport, message):
    return (
        Ether(src=CLIENT_MAC, dst=GATEWAY_MAC)
        / IP(src=CLIENT, dst=GATEWAY)
        / UDP(sport=sport, dport=NATPMP_PORT)
        / message
    )


def to_client(sport, message):
    return (
        Ether(src=GATEWAY_MAC, dst=CLIENT_MAC)
        / IP(src=GATEWAY, dst=CLIENT)
        / UDP(sport=NATPMP_PORT, dport=sport)
        / message
    )


def exchange(start, sport, request, response):
    req = to_gateway(sport, request)
    resp = to_client(sport, response)
    req.time = start
    resp.time = start + RESPONSE_DELAY
    return [req, resp]


def pcp_map_request(nonce):
    return PCPMapRequest(
        lifetime=LIFETIME,
        nonce=nonce,
        internal_port=INTERNAL_PORT,
        external_port=EXTERNAL_PORT,
    )


def build_packets():
    t = BASE_TIME
    packets = []

    # 1. PCP request, NAT-PMP Unsupported Version, then the NAT-PMP retry.
    packets += exchange(
        t,
        FALLBACK_PORT,
        pcp_map_request(FALLBACK_NONCE),
        NATPMPResponseHeader(epoch=EPOCH),
    )
    packets += exchange(
        t + 2 * RESPONSE_DELAY,
        FALLBACK_PORT,
        NATPMPMapRequest(
            internal_port=INTERNAL_PORT,
            external_port=EXTERNAL_PORT,
            lifetime=LIFETIME,
        ),
        NATPMPMapResponse(
            epoch=EPOCH,
            internal_port=INTERNAL_PORT,
            external_port=EXTERNAL_PORT,
            lifetime=LIFETIME,
        ),
    )
    t += SCENARIO_GAP

    # 2. Unknown opcode 3, echoed back as opcode 131 with result 5.
    packets += exchange(
        t,
        UNSUPPORTED_OPCODE_PORT,
        NATPMPUnknownOpcodeMessage(),
        NATPMPUnknownOpcodeMessage(
            opcode=OP_UNKNOWN | RESPONSE_BIT,
            result_code=RESULT_UNSUPPORTED_OPCODE,
        ),
    )
    t += SCENARIO_GAP

    # 3. Control: a valid external address exchange.
    packets += exchange(
        t,
        EXTERNAL_ADDR_PORT,
        NATPMPExternalAddrRequest(),
        NATPMPExternalAddrResponse(epoch=EPOCH),
    )
    t += SCENARIO_GAP

    # 4. An opcode 0 response with a result other than Unsupported Version.
    packets += exchange(
        t,
        BAD_VERSION_ERROR_PORT,
        pcp_map_request(BAD_VERSION_ERROR_NONCE),
        NATPMPResponseHeader(result_code=RESULT_NETWORK_FAILURE, epoch=EPOCH),
    )
    t += SCENARIO_GAP

    # 5. The gateway answers with an opcode from the request range.
    packets += exchange(
        t,
        SERVER_REQUEST_OPCODE_PORT,
        NATPMPExternalAddrRequest(),
        NATPMPResponseHeader(
            opcode=OP_FROM_SERVER_IN_REQUEST_RANGE,
            result_code=RESULT_SUCCESS,
            epoch=EPOCH,
        ),
    )
    t += SCENARIO_GAP

    # 6. A request with an unknown version, answered with Unsupported Version.
    packets += exchange(
        t,
        UNKNOWN_VERSION_PORT,
        NATPMPExternalAddrRequest(version=UNKNOWN_VERSION),
        NATPMPResponseHeader(epoch=EPOCH),
    )

    return packets


def main():
    packets = build_packets()
    wrpcap(str(Path(__file__).with_suffix("")), packets)


if __name__ == "__main__":
    main()
