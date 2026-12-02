# @TEST-DOC: Ensure that the DCE-RPC recognizes the fault PDU and removes the pending context_id, call_id entry from the opnum map.
#
# @TEST-EXEC: zeek -b -r $TRACES/dce-rpc/fault-opnum-map-leak.pcap %INPUT >out
#
# @TEST-EXEC: btest-diff out
# @TEST-EXEC: btest-diff-cut -m dce_rpc.log
# @TEST-EXEC: btest-diff-cut -m uid service history conn.log
# @TEST-EXEC: test ! -f weird.log

@load base/protocols/conn
@load base/protocols/dce-rpc
@load base/frameworks/notice/weird

redef DCE_RPC::max_opnum_map_size = 2;

event dce_rpc_bind(c: connection, fid: count, ctx_id: count, uuid: string, ver_major: count, ver_minor: count)
	{
	print fmt("dce_rpc_bind ctx_id=%d uuid=%s ver=%d.%d", ctx_id, uuid_to_string(uuid), ver_major, ver_minor);
	}

event dce_rpc_request(c: connection, fid: count, ctx_id: count, opnum: count, stub_len: count)
	{
	print fmt("dce_rpc_request ctx_id=%d opnum=%d stub_len=%d", ctx_id, opnum, stub_len);
	}

event dce_rpc_request_stub(c: connection, fid: count, ctx_id: count, opnum: count, stub: string)
	{
	print fmt("dce_rpc_request_stub ctx_id=%s opnum=%s len=%d stub=%s...%s", ctx_id, opnum, |stub|, stub[0:32], stub[-32:]);
	}

event dce_rpc_response(c: connection, fid: count, ctx_id: count, opnum: count, stub_len: count)
	{
	print fmt("dce_rpc_response ctx_id=%d opnum=%d stub_len=%d", ctx_id, opnum, stub_len);
	}

event dce_rpc_response_stub(c: connection, fid: count, ctx_id: count, opnum: count, stub: string)
	{
	print fmt("dce_rpc_response_stub ctx_id=%s opnum=%s len=%d stub=%s...%s", ctx_id, opnum, |stub|, stub[0:32], stub[-32:]);
	}

event dce_rpc_fault(c: connection, fid: count, ctx_id: count, opnum: count, status: count, stub_len: count)
	{
	print fmt("dce_rpc_fault ctx_id=%d opnum=%d status=0x%x stub_len=%d", ctx_id, opnum, status, stub_len);
	}

event dce_rpc_fault_stub(c: connection, fid: count, ctx_id: count, opnum: count, status: count, stub: string)
	{
	print fmt("dce_rpc_fault_stub ctx_id=%d opnum=%d status=0x%x len=%d stub=%s...%s", ctx_id, opnum, status, |stub|, stub[0:32], stub[-32:]);
	}
