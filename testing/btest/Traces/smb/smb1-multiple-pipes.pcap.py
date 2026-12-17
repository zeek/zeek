#!/usr/bin/env python3
r"""
Generate smb1-multiple-pipes.pcap with two SMB1 named pipes (\PIPE\lsarpc on
FID 0x4001 and \PIPE\srvsvc on FID 0x4002) multiplexed over one TCP connection.

Both pipes bind presentation context 0 to different RPC interfaces, then each
pipe issues a DCE-RPC request with opnum 15 (LsarLookupSids on lsarpc and
NetrShareEnum on srvsvc) followed by SMB1 CLOSE for both FIDs.

Written with Gemini (Google) using Scapy.
"""

import struct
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
from scapy.layers.netbios import NBTSession
from scapy.layers.smb import SMB_Header

CLIENT = "192.0.2.10"
SERVER = "192.0.2.20"
CLIENT_MAC = "02:00:00:00:00:10"
SERVER_MAC = "02:00:00:00:00:20"
CLIENT_PORT = 49152
SERVER_PORT = 445
BASE_TIME = 1_700_000_000.0

SMB_COM_CLOSE = 0x04
SMB_COM_TRANSACTION = 0x25
SMB_COM_TREE_CONNECT_ANDX = 0x75
TRANS_TRANSACT_NMPIPE = 0x0026

TID = 1
PID = 0xFEFF
UID = 1
FID_LSARPC = 0x4001
FID_SRVSVC = 0x4002

NDR_UUID = uuid.UUID("8a885d04-1ceb-11c9-9fe8-08002b104860")
LSARPC_UUID = uuid.UUID("12345778-1234-abcd-ef00-0123456789ab")
SRVSVC_UUID = uuid.UUID("4b324fc8-1670-01d3-1278-5a47bf6ee188")


def pkt(is_orig, seq, ack, flags, payload=b""):
    if is_orig:
        src, dst, sport, dport = CLIENT, SERVER, CLIENT_PORT, SERVER_PORT
        eth_src, eth_dst = CLIENT_MAC, SERVER_MAC
    else:
        src, dst, sport, dport = SERVER, CLIENT, SERVER_PORT, CLIENT_PORT
        eth_src, eth_dst = SERVER_MAC, CLIENT_MAC

    p = (
        Ether(src=eth_src, dst=eth_dst)
        / IP(src=src, dst=dst)
        / TCP(sport=sport, dport=dport, seq=seq, ack=ack, flags=flags)
    )
    if payload:
        p = p / Raw(load=payload)
    return p


def smb1_hdr(cmd, mid, is_resp=False, tid=TID):
    # SMB_Header Flags=0x18 (canonical/caseless) or 0x98 (reply)
    return SMB_Header(
        Command=cmd,
        Flags=0x98 if is_resp else 0x18,
        Flags2=0x0001,
        TID=tid,
        PIDLow=PID,
        UID=UID,
        MID=mid,
    )


def smb1_tree_connect_req(mid):
    # MS-CIFS 2.2.4.55.1: WordCount=4, AndXCommand=0xFF, PasswordLen=1
    data = b"\x00\\\\" + SERVER.encode() + b"\\IPC$\x00IPC\x00"
    body = struct.pack("<BBBHHHH", 4, 0xFF, 0, 0, 0, 1, len(data)) + data
    return bytes(
        NBTSession() / smb1_hdr(SMB_COM_TREE_CONNECT_ANDX, mid) / Raw(load=body)
    )


def smb1_tree_connect_resp(mid):
    # MS-CIFS 2.2.4.55.2: WordCount=3, AndXCommand=0xFF, OptionalSupport=1
    data = b"IPC\x00\x00"
    body = struct.pack("<BBBHHH", 3, 0xFF, 0, 0, 1, len(data)) + data
    return bytes(
        NBTSession()
        / smb1_hdr(SMB_COM_TREE_CONNECT_ANDX, mid, is_resp=True)
        / Raw(load=body)
    )


def smb1_trans_req(mid, fid, pipe_name, dce_payload):
    # MS-CIFS 2.2.4.33.1: WordCount = 14 + 2 setup words = 16
    name_bytes = pipe_name.encode() + b"\x00"
    # SMB header is 32 bytes; fixed Trans body is 1 + 28 + 4 + 2 = 35 bytes
    data_offset = 32 + 35 + len(name_bytes)
    byte_count = len(name_bytes) + len(dce_payload)
    body = (
        struct.pack(
            "<BHHHHBBHLHHHHHBBHHH",
            16,  # WordCount
            0,  # TotalParameterCount
            len(dce_payload),  # TotalDataCount
            0,  # MaxParameterCount
            4280,  # MaxDataCount
            0,  # MaxSetupCount
            0,  # Reserved1
            0,  # Flags
            0,  # Timeout
            0,  # Reserved2
            0,  # ParameterCount
            data_offset,  # ParameterOffset
            len(dce_payload),  # DataCount
            data_offset,  # DataOffset
            2,  # SetupCount
            0,  # Reserved3
            TRANS_TRANSACT_NMPIPE,  # Setup[0]
            fid,  # Setup[1]
            byte_count,  # ByteCount
        )
        + name_bytes
        + dce_payload
    )
    return bytes(NBTSession() / smb1_hdr(SMB_COM_TRANSACTION, mid) / Raw(load=body))


def smb1_trans_resp(mid, dce_payload):
    # MS-CIFS 2.2.4.33.2: WordCount = 10, SetupCount = 0
    # SMB header is 32 bytes; fixed Trans resp body is 1 + 20 + 2 = 23 bytes
    data_offset = 32 + 23
    body = (
        struct.pack(
            "<BHHHHHHHHHBBH",
            10,  # WordCount
            0,  # TotalParameterCount
            len(dce_payload),  # TotalDataCount
            0,  # Reserved1
            0,  # ParameterCount
            data_offset,  # ParameterOffset
            0,  # ParameterDisplacement
            len(dce_payload),  # DataCount
            data_offset,  # DataOffset
            0,  # DataDisplacement
            0,  # SetupCount
            0,  # Reserved2
            len(dce_payload),  # ByteCount
        )
        + dce_payload
    )
    return bytes(
        NBTSession() / smb1_hdr(SMB_COM_TRANSACTION, mid, is_resp=True) / Raw(load=body)
    )


def smb1_close_req(mid, fid):
    # MS-CIFS 2.2.4.5.1: WordCount=3, FID(H), LastTimeModified(L), ByteCount=0
    body = struct.pack("<BHLH", 3, fid, 0, 0)
    return bytes(NBTSession() / smb1_hdr(SMB_COM_CLOSE, mid) / Raw(load=body))


def smb1_close_resp(mid):
    # MS-CIFS 2.2.4.5.2: WordCount=0, ByteCount=0
    body = struct.pack("<BH", 0, 0)
    return bytes(
        NBTSession() / smb1_hdr(SMB_COM_CLOSE, mid, is_resp=True) / Raw(load=body)
    )


def dce_rpc(ptype, call_id, body):
    return bytes(
        DceRpc5(ptype=ptype, pfc_flags=0x03, endian="little", call_id=call_id) / body
    )


def build_bind(call_id, iface_uuid):
    return dce_rpc(
        "bind",
        call_id,
        DceRpc5Bind(
            max_xmit_frag=4280,
            max_recv_frag=4280,
            assoc_group_id=0,
            context_elem=[
                DceRpc5Context(
                    cont_id=0,
                    abstract_syntax=DceRpc5AbstractSyntax(
                        if_uuid=iface_uuid, if_version=0
                    ),
                    transfer_syntaxes=[
                        DceRpc5TransferSyntax(if_uuid=NDR_UUID, if_version=2)
                    ],
                )
            ],
        ),
    )


def build_bind_ack(call_id, port_spec):
    return dce_rpc(
        "bind_ack",
        call_id,
        DceRpc5BindAck(
            max_xmit_frag=4280,
            max_recv_frag=4280,
            assoc_group_id=0x12345678,
            sec_addr=DceRpc5PortAny(port_spec=port_spec),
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
        DceRpc5Request(alloc_hint=4, cont_id=0, opnum=opnum) / Raw(b"\x00" * 4),
    )


def build_response(call_id):
    return dce_rpc(
        "response",
        call_id,
        DceRpc5Response(alloc_hint=4, cont_id=0) / Raw(b"\x00" * 4),
    )


def build_packets():
    c_seq = 1000
    s_seq = 2000
    packets = [
        pkt(True, c_seq, 0, "S"),
        pkt(False, s_seq, c_seq + 1, "SA"),
        pkt(True, c_seq + 1, s_seq + 1, "A"),
    ]
    c_seq += 1
    s_seq += 1

    exchanges = [
        (smb1_tree_connect_req(1), smb1_tree_connect_resp(1)),
        # Bind lsarpc on FID 0x4001 (ctx 0)
        (
            smb1_trans_req(2, FID_LSARPC, "\\PIPE\\lsarpc", build_bind(1, LSARPC_UUID)),
            smb1_trans_resp(2, build_bind_ack(1, b"\\pipe\\lsarpc\x00")),
        ),
        # Bind srvsvc on FID 0x4002 (ctx 0)
        (
            smb1_trans_req(3, FID_SRVSVC, "\\PIPE\\srvsvc", build_bind(2, SRVSVC_UUID)),
            smb1_trans_resp(3, build_bind_ack(2, b"\\pipe\\srvsvc\x00")),
        ),
        # Request opnum 15 on lsarpc (FID 0x4001) -> LsarLookupSids
        (
            smb1_trans_req(4, FID_LSARPC, "\\PIPE\\lsarpc", build_request(3, 15)),
            smb1_trans_resp(4, build_response(3)),
        ),
        # Request opnum 15 on srvsvc (FID 0x4002) -> NetrShareEnum
        (
            smb1_trans_req(5, FID_SRVSVC, "\\PIPE\\srvsvc", build_request(4, 15)),
            smb1_trans_resp(5, build_response(4)),
        ),
        (smb1_close_req(6, FID_LSARPC), smb1_close_resp(6)),
        (smb1_close_req(7, FID_SRVSVC), smb1_close_resp(7)),
    ]

    for req_payload, resp_payload in exchanges:
        packets.append(pkt(True, c_seq, s_seq, "PA", req_payload))
        c_seq += len(req_payload)
        packets.append(pkt(False, s_seq, c_seq, "PA", resp_payload))
        s_seq += len(resp_payload)

    packets.append(pkt(True, c_seq, s_seq, "FA"))
    c_seq += 1
    packets.append(pkt(False, s_seq, c_seq, "FA"))
    s_seq += 1
    packets.append(pkt(True, c_seq, s_seq, "A"))

    for index, p in enumerate(packets):
        p.time = BASE_TIME + index * 0.001

    return packets


if __name__ == "__main__":
    wrpcap(str(Path(__file__).with_suffix("")), build_packets())
