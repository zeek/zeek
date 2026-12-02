#!/usr/bin/env python3
"""
Generates a DCE-RPC trace with two pipelined calls on one presentation context
(lsarpc, context 5): opnum 3 (LsarQuerySecurityObject, call_id 2), then opnum 15
(LsarLookupSids, call_id 3), both sent before any response, answered in order.

The analyzer derives a response's opnum from the last request on the context,
so both responses are reported as opnum 15 instead of 3 and 15.

Written with Claude Sonnet 5.5 (Anthropic) using Scapy.
"""

import uuid
from pathlib import Path

from scapy.all import IP, TCP, Ether, Raw, wrpcap
from scapy.layers.dcerpc import (
    DceRpc5,
    DceRpc5AbstractSyntax,
    DceRpc5Bind,
    DceRpc5BindAck,
    DceRpc5Context,
    DceRpc5PortAny,
    DceRpc5Request,
    DceRpc5Response,
    DceRpc5Result,
    DceRpc5TransferSyntax,
)

CLIENT = "192.0.2.1"
SERVER = "192.0.2.2"
CLIENT_PORT = 40000
SERVER_PORT = 135
BASE_TIME = 1_700_000_000.0

NDR_UUID = uuid.UUID("8a885d04-1ceb-11c9-9fe8-08002b104860")
LSARPC_UUID = uuid.UUID("12345778-1234-abcd-ef00-0123456789ab")
CONT_ID = 5


def pkt(is_orig, seq, ack, flags, payload=b""):
    if is_orig:
        src, dst, sport, dport = CLIENT, SERVER, CLIENT_PORT, SERVER_PORT
        eth_src, eth_dst = "02:00:00:00:00:01", "02:00:00:00:00:02"
    else:
        src, dst, sport, dport = SERVER, CLIENT, SERVER_PORT, CLIENT_PORT
        eth_src, eth_dst = "02:00:00:00:00:02", "02:00:00:00:00:01"
    p = (
        Ether(src=eth_src, dst=eth_dst)
        / IP(src=src, dst=dst)
        / TCP(sport=sport, dport=dport, seq=seq, ack=ack, flags=flags)
    )
    if payload:
        p = p / Raw(payload)
    return p


def dce_rpc(ptype, call_id, body):
    return DceRpc5(ptype=ptype, pfc_flags=0x03, endian="little", call_id=call_id) / body


def build_bind():
    return dce_rpc(
        "bind",
        1,
        DceRpc5Bind(
            max_xmit_frag=4280,
            max_recv_frag=4280,
            assoc_group_id=0,
            context_elem=[
                DceRpc5Context(
                    cont_id=CONT_ID,
                    abstract_syntax=DceRpc5AbstractSyntax(
                        if_uuid=LSARPC_UUID, if_version=0
                    ),
                    transfer_syntaxes=[
                        DceRpc5TransferSyntax(if_uuid=NDR_UUID, if_version=2)
                    ],
                )
            ],
        ),
    )


def build_bind_ack():
    return dce_rpc(
        "bind_ack",
        1,
        DceRpc5BindAck(
            max_xmit_frag=4280,
            max_recv_frag=4280,
            assoc_group_id=0x12345678,
            sec_addr=DceRpc5PortAny(port_spec=b"\\pipe\\lsarpc\x00"),
            results=[
                DceRpc5Result(
                    result=0,
                    reason=0,
                    transfer_syntax=DceRpc5TransferSyntax(
                        if_uuid=NDR_UUID, if_version=2
                    ),
                )
            ],
        ),
    )


def build_request(call_id, opnum):
    return dce_rpc(
        "request",
        call_id,
        DceRpc5Request(alloc_hint=4, cont_id=CONT_ID, opnum=opnum) / Raw(b"\x00" * 4),
    )


def build_response(call_id):
    return dce_rpc(
        "response",
        call_id,
        DceRpc5Response(alloc_hint=4, cont_id=CONT_ID) / Raw(b"\x00" * 4),
    )


def build_packets():
    cseq, sseq = 1000, 2000
    packets = [
        pkt(True, cseq, 0, "S"),
        pkt(False, sseq, cseq + 1, "SA"),
        pkt(True, cseq + 1, sseq + 1, "A"),
    ]
    cseq += 1
    sseq += 1

    # (is_orig, PDU): both requests are sent before either response.
    pdus = [
        (True, build_bind()),
        (False, build_bind_ack()),
        (True, build_request(2, 3)),
        (True, build_request(3, 15)),
        (False, build_response(2)),
        (False, build_response(3)),
    ]
    for is_orig, pdu in pdus:
        data = bytes(pdu)
        if is_orig:
            packets.append(pkt(True, cseq, sseq, "PA", data))
            cseq += len(data)
        else:
            packets.append(pkt(False, sseq, cseq, "PA", data))
            sseq += len(data)

    packets.append(pkt(True, cseq, sseq, "FA"))
    cseq += 1
    packets.append(pkt(False, sseq, cseq, "FA"))
    sseq += 1
    packets.append(pkt(True, cseq, sseq, "A"))
    return packets


def main():
    packets = build_packets()
    for index, p in enumerate(packets):
        p.time = BASE_TIME + index * 0.001
    wrpcap(str(Path(__file__).with_suffix("")), packets)


if __name__ == "__main__":
    main()
