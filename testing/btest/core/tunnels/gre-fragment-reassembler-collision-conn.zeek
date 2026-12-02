# @TEST-DOC: Regression test for use-after-free a fragmented GRE packet that contains an IP fragment with the same (src, dst, id) tuple. This produces a conn.log entry for the inner connection.
#
# @TEST-EXEC: zeek -C -b -r $TRACES/tunnels/gre-fragment-reassembler-collision-conn.pcap %INPUT >out
#
# @TEST-EXEC: btest-diff out
# @TEST-EXEC: btest-diff-cut -m uid id.orig_h id.orig_p id.resp_h id.resp_p proto service history tunnel_parents conn.log
# @TEST-EXEC: test ! -f weird.log

@load base/protocols/conn
@load base/frameworks/notice/weird

# XXX: This never produces any output for the outer GRE "connection".
#      See https://github.com/zeek/zeek/issues/3916
event new_connection(c: connection)
	{
	print "new_connection", c$uid, c$id$orig_h, c$id$orig_p, c$id$resp_h, c$id$resp_p;
	}
