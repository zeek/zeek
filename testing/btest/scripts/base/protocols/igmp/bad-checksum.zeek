# @TEST-DOC: Test parsing of IGMP traffic with bad checksums
#
# @TEST-REQUIRES: have-spicy
# @TEST-EXEC: zeek -r $TRACES/igmp/igmp-bad-checksum.pcap %INPUT
# @TEST-EXEC: btest-diff weird.log

@load base/frameworks/notice/weird
