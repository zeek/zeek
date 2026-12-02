# @TEST-DOC: The checksum offloading thresholds are tunable.
#
# 6 of the 10 packets in this trace have bad TCP checksums.
#
# @TEST-EXEC: zeek -b -r $TRACES/chksums/localhost-bad-chksum.pcap %INPUT >out-default
# @TEST-EXEC: btest-diff out-default
#
# @TEST-EXEC: zeek -b -r $TRACES/chksums/localhost-bad-chksum.pcap %INPUT ChecksumOffloading::bad_checksum_threshold=0.7 >out-high-threshold
# @TEST-EXEC: btest-diff out-high-threshold
#
# The first check runs before any bad checksum is seen; with a packet minimum,
# checks are rescheduled until enough packets arrived.
# @TEST-EXEC: zeek -b -r $TRACES/chksums/localhost-bad-chksum.pcap %INPUT ChecksumOffloading::check_interval=1usec ChecksumOffloading::min_packets=5 >out-min-packets
# @TEST-EXEC: btest-diff out-min-packets

@load base/misc/find-checksum-offloading

event reporter_warning(t: time, msg: string, location: string)
	{
	print fmt("warning after %d packets", get_net_stats()$pkts_recvd);
	}

event zeek_done()
	{
	print "done";
	}
