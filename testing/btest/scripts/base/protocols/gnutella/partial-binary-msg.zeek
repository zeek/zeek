# @TEST-DOC: A connection that ends partway through a Gnutella binary message header raises gnutella_partial_binary_msg with only the bytes received.
#
# @TEST-EXEC: zeek -b -r $TRACES/gnutella/partial-binary-msg.pcapng %INPUT > out
# @TEST-EXEC: btest-diff out

event zeek_init() {
	Analyzer::register_for_port(Analyzer::ANALYZER_GNUTELLA, 6346/tcp);
}

# The analyzer only parses binary messages when this event has a handler.
event gnutella_binary_msg(c: connection, orig: bool, msg_type: count,
                          ttl: count, hops: count, msg_len: count,
                          payload: string, payload_len: count,
                          trunc: bool, complete: bool) {
	print "binary_msg", orig, msg_type, ttl, hops, msg_len;
}

event gnutella_partial_binary_msg(c: connection, orig: bool, msg: string, len: count) {
	print "partial_binary_msg", orig, msg, len, |msg|;
}
