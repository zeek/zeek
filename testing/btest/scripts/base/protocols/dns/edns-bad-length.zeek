# This test checks particular behavior of the default C++ parser which when it
# found a truncated EDNS option does not report anything else. This is not
# really needed and e.g., the deku parser handles this truncation more
# leniently, so instead of adjusting the deku parser, only run this test for
# the C++ parser.
#
# TODO: Actually test raised events should we switch to a more lenient parser.
# @TEST-REQUIRES: test -z "${ZEEK_DNS_RUST}"
#
# @TEST-EXEC: zeek -b -C -r $TRACES/dns/dns-edns-bad-length.pcap %INPUT > output
# @TEST-EXEC: test ! -s output
# @TEST-EXEC: grep -q 'EDNS_truncated_option' weird.log
# @TEST-EXEC: test "$(grep -c 'EDNS_truncated_option' weird.log)" = "1"
# @TEST-EXEC: btest-diff weird.log


@load base/frameworks/notice/weird
@load base/protocols/dns

redef dns_skip_all_addl = F;

event dns_A_reply(c: connection, msg: dns_msg, ans: dns_answer, a: addr)
	{
	print "A", a;
	}
