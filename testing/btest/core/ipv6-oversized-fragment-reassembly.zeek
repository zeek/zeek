# @TEST-DOC: An IPv6 fragment train whose reassembled size exceeds the 16-bit IPv6 payload length field is rejected with an oversized_reassembled_packet weird instead of being analyzed with a wrapped length, while a maximum-size train still reassembles and reaches signature matching. Regression test for #5911.
#
# @TEST-EXEC: zcat <$TRACES/ipv6-oversized-fragment-reassembly.pcap.gz | zeek -b -r - %INPUT >out
# @TEST-EXEC: btest-diff out
# @TEST-EXEC: btest-diff-cut -m uid name addl source weird.log

@load base/frameworks/notice/weird
@load-sigs ./marker.sig

event new_packet(c: connection, p: pkt_hdr)
	{
	if ( p?$ip6 && p?$udp )
		print "new_packet", "ip6_plen", p$ip6$len;
	}

event signature_match(state: signature_state, msg: string, data: string)
	{
	print "signature_match", msg;
	}

event zeek_done()
	{
	local stats = get_conn_stats();
	print "num_fragments", stats$num_fragments, "max_fragments", stats$max_fragments;
	}

# @TEST-START-FILE marker.sig
signature marker-at-end-of-datagram {
	ip-proto == udp
	payload /.*EVIL-PAYLOAD-BEYOND-TRUNCATION/
	event "marker at end of datagram"
}
# @TEST-END-FILE
