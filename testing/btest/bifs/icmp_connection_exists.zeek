# @TEST-DOC: Look up one-way and paired ICMP connections by their connection ID (#4645).
#
# @TEST-EXEC: zeek -b -r $TRACES/icmp/icmp-destunreach-ip.pcap %INPUT
# @TEST-EXEC: zeek -b -r $TRACES/icmp/icmp-destunreach-no-context.pcap %INPUT
# @TEST-EXEC: zeek -b -r $TRACES/icmp/icmp-destunreach-udp.pcap %INPUT

# The IPv6 unreachable and neighbor advertisement use the same endpoints, in
# descending address order. Only the advertisement has a counterpart type.
# @TEST-EXEC: zeek -b -r $TRACES/icmp/icmp6-destunreach-ip6ext-udp.pcap %INPUT
# @TEST-EXEC: zeek -b -r $TRACES/icmp/icmp6-neighbor-advert.pcap %INPUT
#
# Both Echo requesters also sort after their responders.
# @TEST-EXEC: zeek -b -r $TRACES/communityid/icmp.pcap %INPUT
# @TEST-EXEC: zeek -b -r $TRACES/icmp/icmp6-ping.pcap %INPUT
#
# @TEST-EXEC: btest-diff-remove-abspath .stderr

global connections = 0;

event new_connection(c: connection)
	{
	++connections;
	assert connection_exists(c$id), fmt("%s does not exist (pcap %s)", c$id, split_string(packet_source()$path, /\//)[-1]);
	assert lookup_connection(c$id)$uid == c$uid;
	}

event zeek_done()
	{
	assert connections == 1;
	}
