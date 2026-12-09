# @TEST-DOC: Regression test for use-after-free a fragmented GRE packet contains an IP fragment with the same (src, dst, id) tuple. This only produces excessively_small_fragment in weird.log
#
# @TEST-EXEC: zeek -C -b -r $TRACES/tunnels/gre-fragment-reassembler-collision.pcap %INPUT >out
#
# @TEST-EXEC: btest-diff out
# @TEST-EXEC: btest-diff-cut -m weird.log

@load base/protocols/conn
@load base/frameworks/notice/weird

# XXX: This never produces any output for the outer GRE "connection",
#      so there's no output. See https://github.com/zeek/zeek/issues/3916
event new_connection(c: connection)
	{
	print "new_connection", c$uid, c$id$orig_h, c$id$orig_p, c$id$resp_h, c$id$resp_p;
	}
