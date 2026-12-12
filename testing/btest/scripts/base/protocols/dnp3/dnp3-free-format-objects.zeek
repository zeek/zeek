# @TEST-DOC: Objects with a free-format qualifier (0x4B, 0x5B, 0x6B) are as long as their size prefix, so the data set objects can repeat in one fragment and the objects after them are seen.
#
# @TEST-EXEC: zeek -b -r $TRACES/dnp3/dnp3-free-format-objects.pcap %INPUT >output
# @TEST-EXEC: btest-diff output
#
# @TEST-EXEC: btest-diff-cut -m id.orig_p name weird.log
# @TEST-EXEC: test ! -e analyzer.log

@load base/protocols/dnp3
@load base/frameworks/analyzer/logging
@load base/frameworks/notice/weird

event dnp3_object_header(c: connection, is_orig: bool, obj_type: count, qua_field: count, number: count, rf_low: count, rf_high: count)
	{
	print c$id$orig_p, is_orig ? "request" : "response", fmt("0x%04x", obj_type), fmt("0x%02x", qua_field), number;
	}

event dnp3_debug_byte(c: connection, is_orig: bool, debug: string)
	{
	print c$id$orig_p, "debug", |debug|, bytestring_to_hexstr(debug);
	}
