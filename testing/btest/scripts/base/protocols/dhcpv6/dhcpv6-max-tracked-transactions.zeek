# @TEST-DOC: Test that DHCPv6::transactions entries are evicted when max_tracked_transactions is reached.
#
# @TEST-REQUIRES: ${SCRIPTS}/have-spicy
# @TEST-EXEC: zeek -b -r $TRACES/dhcpv6/dhcpv6-unique-xid-transactions-growth.pcap %INPUT >out
# @TEST-EXEC: btest-diff-cut -m dhcpv6.log
# @TEST-EXEC: btest-diff-cut -m weird.log
# @TEST-EXEC: btest-diff out

@load base/frameworks/notice/weird
@load base/protocols/dhcpv6

redef DHCPv6::max_tracked_transactions = 5;

module DHCPv6;

event zeek_done()
	{
	print "DHCPv6::transactions", |transactions|;
	print "DHCPv6::transactions_ordered", |transactions_ordered|;
	}
