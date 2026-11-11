#!/usr/bin/env python3
"""
Generates a DCE-RPC trace where faulted calls leave opnum tracking state behind.

The trace binds context 5 to a private test UUID, sends one request that receives a normal
response later, then sends five more requests that each receive a FAULT. On the
current branch, those FAULT PDUs do not clear the (context_id, call_id) opnum
map entries. With DCE_RPC::max_opnum_map_size set to 5, the fifth faulted call
causes the map to clear before the delayed normal response arrives.

Written with OpenAI Codex using Scapy.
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
    DceRpc5Fault,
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
TEST_UUID = uuid.UUID("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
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
                        if_uuid=TEST_UUID, if_version=0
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
            sec_addr=DceRpc5PortAny(port_spec=b"\\pipe\\faulttest\x00"),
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


def build_fault(call_id):
    return dce_rpc(
        "fault",
        call_id,
        DceRpc5Fault(
            alloc_hint=0,
            cont_id=CONT_ID,
            status=0x1C010002,
        ),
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

    pdus = [
        (True, build_bind()),
        (False, build_bind_ack()),
        (True, build_request(2, 3)),
    ]

    for call_id, opnum in ((3, 0), (4, 1), (5, 2), (6, 4), (7, 5)):
        pdus.append((True, build_request(call_id, opnum)))
        pdus.append((False, build_fault(call_id)))

    pdus.append((False, build_response(2)))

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
