##! Discover cases where the local interface is sniffed and outbound packets
##! have checksum offloading.  Load this script to receive a notice if it's
##! likely that checksum offload effects are being seen on a live interface or
##! in a packet trace file.
##!
##! If :zeek:see:`PacketAnalyzer::checksum_policy` is
##! ``PacketAnalyzer::AUTO``, this script also switches the checksum policy
##! to ``PacketAnalyzer::IGNORE`` when it detects checksum offloading, or to
##! ``PacketAnalyzer::DROP_INVALID`` when it does not.

@load base/frameworks/notice

module ChecksumOffloading;

export {
	## The interval which is used for checking packet statistics
	## to see if checksum offloading is affecting analysis.
	const check_interval = 10secs &redef;

	## The fraction of received packets with a bad IP, TCP, or UDP checksum
	## above which checksum offloading is assumed. Each protocol is
	## checked independently.
	const bad_checksum_threshold = 0.05 &redef;

	## The minimum number of received packets before a decision is made.
	## Until then, the check is rescheduled every
	## :zeek:see:`ChecksumOffloading::check_interval`. A final check
	## always happens at :zeek:see:`zeek_done`, regardless of this value.
	const min_packets = 20 &redef;
}

# Keep track of how many bad checksums have been seen.
global bad_ip_checksums  = 0;
global bad_tcp_checksums = 0;
global bad_udp_checksums = 0;

# Track to see if this script is done so that messages aren't created multiple times.
global done = F;

global check: event();

function check_offloading(final: bool)
	{
	if ( done )
		return;

	local pkts_recvd = get_net_stats()$pkts_recvd;

	if ( pkts_recvd < min_packets && ! final )
		{
		# Keep scheduling this event until we've seen some lower threshold of
		# total packets.
		schedule check_interval { ChecksumOffloading::check() };
		return;
		}

	local bad_ip_checksum_pct = (pkts_recvd != 0) ? (bad_ip_checksums*1.0 / pkts_recvd*1.0) : 0;
	local bad_tcp_checksum_pct = (pkts_recvd != 0) ? (bad_tcp_checksums*1.0 / pkts_recvd*1.0) : 0;
	local bad_udp_checksum_pct = (pkts_recvd != 0) ? (bad_udp_checksums*1.0 / pkts_recvd*1.0) : 0;

	if ( bad_ip_checksum_pct  > bad_checksum_threshold ||
	     bad_tcp_checksum_pct > bad_checksum_threshold ||
	     bad_udp_checksum_pct > bad_checksum_threshold )
		{
		if ( PacketAnalyzer::checksum_policy == PacketAnalyzer::AUTO )
			{
			PacketAnalyzer::__set_checksum_policy(PacketAnalyzer::IGNORE);
			done = T;
			return;
			}

		local packet_src = reading_traces() ? "trace file likely has" : "interface is likely receiving";
		local bad_checksum_msg = (bad_ip_checksum_pct > 0.0) ? "IP" : "";
		if ( bad_tcp_checksum_pct > 0.0 )
			{
			if ( |bad_checksum_msg| > 0 )
				bad_checksum_msg += " and ";
			bad_checksum_msg += "TCP";
			}
		if ( bad_udp_checksum_pct > 0.0 )
			{
			if ( |bad_checksum_msg| > 0 )
				bad_checksum_msg += " and ";
			bad_checksum_msg += "UDP";
			}

		local message = fmt("Your %s invalid %s checksums, most likely from NIC checksum offloading.  Zeek still analyzes these packets unless 'PacketAnalyzer::checksum_policy' is set to 'PacketAnalyzer::DROP_INVALID'.  To skip checksum validation entirely, use the -C command-line option or set the 'PacketAnalyzer::checksum_policy' variable to 'PacketAnalyzer::IGNORE'.  Alternatively, disable checksum offloading by the network adapter to ensure Zeek analyzes the actual checksums that are transmitted.", packet_src, bad_checksum_msg);
		Reporter::warning(message);
		done = T;
		}
	else if ( PacketAnalyzer::checksum_policy == PacketAnalyzer::AUTO && ! final )
		{
		# No offloading, so invalid checksums are likely real.
		PacketAnalyzer::__set_checksum_policy(PacketAnalyzer::DROP_INVALID);
		done = T;
		}
	}

event ChecksumOffloading::check()
	{
	check_offloading(F);
	}

event zeek_init()
	{
	schedule check_interval { ChecksumOffloading::check() };
	}

event net_weird(name: string, addl: string)
	{
	if ( name == "bad_IP_checksum" )
		++bad_ip_checksums;
	}

event conn_weird(name: string, c: connection, addl: string)
	{
	if ( name == "bad_TCP_checksum" )
		++bad_tcp_checksums;
	else if ( name == "bad_UDP_checksum" )
		++bad_udp_checksums;
	}

event zeek_done()
	{
	check_offloading(T);
	}
