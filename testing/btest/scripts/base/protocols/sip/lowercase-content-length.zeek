# @TEST-DOC: Verify case-insensitive Content-Length / L header handling and per-message reset in SIP.
#
# @TEST-EXEC: zeek -b -r $TRACES/sip/lowercase-content-length.pcap %INPUT >output
# @TEST-EXEC: btest-diff output
# @TEST-EXEC: btest-diff-cut -m uid service history conn.log
# @TEST-EXEC: btest-diff-cut -m method status_code request_body_len response_body_len sip.log
# @TEST-EXEC: btest-diff-cut -m cause analyzer_kind analyzer_name failure_reason analyzer_debug.log

@load base/protocols/conn
@load base/protocols/sip
@load frameworks/analyzer/debug-logging

event sip_request(c: connection, method: string, original_URI: string, version: string)
	{
	print fmt("req: %s %s", method, original_URI);
	}

event sip_reply(c: connection, version: string, code: count, reason: string)
	{
	print fmt("reply: %d %s", code, reason);
	}
