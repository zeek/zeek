# @TEST-DOC: A READ of g50v1 or g80v1 carries only the object header, so later headers in the same request and later requests on the connection are seen. A WRITE of g50v1 still carries the time.
#
# @TEST-EXEC: zeek -b -r $TRACES/dnp3/dnp3-read-g50-g80.pcap %INPUT >output
# @TEST-EXEC: btest-diff output
#
# @TEST-EXEC: btest-diff-cut -m uid service history conn.log
# @TEST-EXEC: btest-diff-cut -m dnp3.log
# @TEST-EXEC: test ! -e analyzer.log
# @TEST-EXEC: test ! -e weird.log

@load base/protocols/conn
@load base/protocols/dnp3
@load base/frameworks/notice/weird
@load base/frameworks/analyzer/logging

event dnp3_object_header(c: connection, is_orig: bool, obj_type: count, qua_field: count, number: count, rf_low: count, rf_high: count)
	{
	print c$id$orig_p, is_orig ? "request" : "response", fmt("0x%04x", obj_type), fmt("0x%02x", qua_field), number;
	}
