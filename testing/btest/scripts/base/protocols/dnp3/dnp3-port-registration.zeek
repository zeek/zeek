# @TEST-DOC: Each DNP3 port is registered for the analyzer of its transport, so the UDP analyzer looks at UDP traffic to port 20000 and reports traffic that is not DNP3.
#
# @TEST-EXEC: zeek -b -r $TRACES/dnp3/dnp3-udp-port-not-dnp3.pcap %INPUT >output
# @TEST-EXEC: btest-diff output

@load base/protocols/dnp3

event zeek_init() &priority=-5
	{
	print "DNP3_TCP", Analyzer::registered_ports(Analyzer::ANALYZER_DNP3_TCP);
	print "DNP3_UDP", Analyzer::registered_ports(Analyzer::ANALYZER_DNP3_UDP);
	}

event conn_weird(name: string, c: connection, addl: string, source: string)
	{
	print "conn_weird", name, c$id;
	}
