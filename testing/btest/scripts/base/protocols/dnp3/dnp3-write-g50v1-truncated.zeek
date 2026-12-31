# @TEST-DOC: A WRITE of g50v1 without the 6-octet time is reported with a weird, and a later READ on the same connection is still parsed.
#
# @TEST-EXEC: zeek -b -r $TRACES/dnp3/dnp3-write-g50v1-truncated.pcap %INPUT >output
# @TEST-EXEC: btest-diff output
#
# @TEST-EXEC: btest-diff-cut -m uid service history conn.log
# @TEST-EXEC: btest-diff-cut -m dnp3.log
# @TEST-EXEC: btest-diff-cut -m uid name addl source weird.log
# @TEST-EXEC: test ! -e analyzer.log

@load base/protocols/conn
@load base/protocols/dnp3
@load base/frameworks/notice/weird
@load base/frameworks/analyzer/logging

event dnp3_object_header(c: connection, is_orig: bool, obj_type: count, qua_field: count, number: count, rf_low: count, rf_high: count)
	{
	print c$id$orig_p, is_orig ? "request" : "response", fmt("0x%04x", obj_type), fmt("0x%02x", qua_field), number;
	}
