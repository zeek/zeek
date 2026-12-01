# @TEST-DOC: Without find-checksum-offloading loaded, PacketAnalyzer::AUTO behaves like REPORT_INVALID.
#
# @TEST-EXEC: zeek -b -r $TRACES/chksums/localhost-bad-chksum.pcap %INPUT >out
# @TEST-EXEC: btest-diff out

redef PacketAnalyzer::checksum_policy = PacketAnalyzer::AUTO;

event conn_weird(name: string, c: connection, addl: string)
	{
	print fmt("%s after %d packets", name, get_net_stats()$pkts_recvd);
	}
