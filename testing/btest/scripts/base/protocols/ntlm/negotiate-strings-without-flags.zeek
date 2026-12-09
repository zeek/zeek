# @TEST-DOC: A NEGOTIATE that has a domain and a workstation without DOMAIN_SUPPLIED or WORKSTATION_SUPPLIED.
#
# @TEST-EXEC: zeek -b -r $TRACES/ntlm/smbtorture-negotiate.pcap %INPUT >out
# @TEST-EXEC: btest-diff out

@load base/protocols/ntlm
@load base/protocols/smb

event ntlm_negotiate(c: connection, negotiate: NTLM::Negotiate)
	{
	print fmt("domain=%s (flag %s) workstation=%s (flag %s)",
	          negotiate?$domain_name ? negotiate$domain_name : "-",
	          negotiate$flags$negotiate_oem_domain_supplied,
	          negotiate?$workstation ? negotiate$workstation : "-",
	          negotiate$flags$negotiate_oem_workstation_supplied);
	}

event conn_weird(name: string, c: connection, addl: string, source: string)
	{
	print fmt("weird %s %s", name, addl);
	}
