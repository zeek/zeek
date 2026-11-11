#!/usr/bin/env python3
"""
DCE-RPC fault PDUs that carry stub data, across two independent connections.

Covers the two fault-stub paths in the analyzer:

* Connection 1 (client port 40000): a spec-legal fault with status == 0 and
  stub data, i.e. a stub-defined exception. Exercises the dce_rpc_fault_stub
  event with a non-empty stub and raises no weird.

* Connection 2 (client port 40001): a fault with a non-zero status *and* stub
  data. The spec disallows this ("If a non-zero value is present, no stub data
  is allowed."), so this exercises the dce_rpc_fault_status_and_stub weird in
  addition to the dce_rpc_fault / dce_rpc_fault_stub events.

Each connection binds a context and issues one request so the
(context_id, call_id) opnum entry is tracked, then receives the fault that
pops it.

Written with Claude (Opus 4.8) using Scapy.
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
    DceRpc5Result,
    DceRpc5TransferSyntax,
)

CLIENT = "192.0.2.1"
SERVER = "192.0.2.2"
SERVER_PORT = 135
BASE_TIME = 1_700_000_000.0

CLIENT_ETH = "02:00:00:00:00:01"
SERVER_ETH = "02:00:00:00:00:02"

NDR_UUID = uuid.UUID("8a885d04-1ceb-11c9-9fe8-08002b104860")
TEST_UUID = uuid.UUID("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
CONT_ID = 1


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


def build_fault(call_id, status, stub):
    return dce_rpc(
        "fault",
        call_id,
        DceRpc5Fault(alloc_hint=len(stub), cont_id=CONT_ID, status=status),
    ) / Raw(stub)


def build_connection(client_port, pdus):
    def pkt(is_orig, seq, ack, flags, payload=b""):
        if is_orig:
            p = (
                Ether(src=CLIENT_ETH, dst=SERVER_ETH)
                / IP(src=CLIENT, dst=SERVER)
                / TCP(
                    sport=client_port, dport=SERVER_PORT, seq=seq, ack=ack, flags=flags
                )
            )
        else:
            p = (
                Ether(src=SERVER_ETH, dst=CLIENT_ETH)
                / IP(src=SERVER, dst=CLIENT)
                / TCP(
                    sport=SERVER_PORT, dport=client_port, seq=seq, ack=ack, flags=flags
                )
            )
        if payload:
            p = p / Raw(payload)
        return p

    cseq, sseq = 1000, 2000
    packets = [
        pkt(True, cseq, 0, "S"),
        pkt(False, sseq, cseq + 1, "SA"),
        pkt(True, cseq + 1, sseq + 1, "A"),
    ]
    cseq += 1
    sseq += 1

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


def build_packets():
    # Connection 1: spec-legal stub-defined exception (status == 0, with stub).
    conn1 = build_connection(
        40000,
        [
            (True, build_bind()),
            (False, build_bind_ack()),
            (True, build_request(2, 3)),
            (False, build_fault(2, status=0, stub=b"stub-exc")),
        ],
    )

    # Connection 2: non-zero status *and* stub, which the spec disallows.
    conn2 = build_connection(
        40001,
        [
            (True, build_bind()),
            (False, build_bind_ack()),
            (True, build_request(2, 7)),
            (False, build_fault(2, status=0x1C010002, stub=b"illegal!")),
        ],
    )

    return conn1 + conn2


def main():
    packets = build_packets()
    for index, p in enumerate(packets):
        p.time = BASE_TIME + index * 0.001
    wrpcap(str(Path(__file__).with_suffix("")), packets)


if __name__ == "__main__":
    main()
