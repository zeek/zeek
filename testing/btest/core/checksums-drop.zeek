# @TEST-DOC: Packets with bad checksums are discarded by default, analyzed and flagged with CHECKSUM_REPORT, and not validated with -C.
#
# @TEST-EXEC: zeek -b -r $TRACES/chksums/localhost-bad-chksum.pcap %INPUT
# @TEST-EXEC: btest-diff-cut -m uid history orig_pkts resp_pkts conn_state conn.log
# @TEST-EXEC: btest-diff-cut -m uid name addl source weird.log
#
# @TEST-EXEC: zeek -b -r $TRACES/chksums/localhost-bad-chksum.pcap %INPUT PacketAnalyzer::checksum_policy=PacketAnalyzer::CHECKSUM_REPORT
# @TEST-EXEC: mv conn.log conn-report.log && mv weird.log weird-report.log
# @TEST-EXEC: btest-diff-cut -m uid history orig_pkts resp_pkts conn_state conn-report.log
# @TEST-EXEC: btest-diff-cut -m uid name addl source weird-report.log
#
# @TEST-EXEC: zeek -b -C -r $TRACES/chksums/localhost-bad-chksum.pcap %INPUT
# @TEST-EXEC: mv conn.log conn-ignore.log
# @TEST-EXEC: btest-diff-cut -m uid history orig_pkts resp_pkts conn_state conn-ignore.log
# @TEST-EXEC: test ! -f weird.log

@load base/protocols/conn
@load base/frameworks/notice/weird
