# @TEST-DOC: Test DCE-RPC fault handling. No dce_rpc.log is produced as the dce-rpc/main.zeek doesn't handle the faults. That is for some other time. Note the explicit check for non-existence.
#
# @TEST-EXEC: zeek -b -r $TRACES/dce-rpc/fault-stub.pcap %INPUT >out
#
# @TEST-EXEC: btest-diff out
# @TEST-EXEC: test ! -f dce_rpc.log
# @TEST-EXEC: btest-diff-cut -m uid service history conn.log
# @TEST-EXEC: btest-diff-cut -m weird.log

@load base/protocols/conn
@load base/protocols/dce-rpc
@load base/frameworks/notice/weird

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
