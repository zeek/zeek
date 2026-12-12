# @TEST-DOC: A NEGOTIATE whose supplied domain ends past the payload, and a valid control.
#
# @TEST-REQUIRES: have-spicy
# @TEST-EXEC: zeek -b -r $TRACES/ntlm/negotiate-out-of-bounds.pcap %INPUT >out
# @TEST-EXEC: btest-diff out

@load base/protocols/ldap
@load base/protocols/ntlm

event ntlm_negotiate(c: connection, negotiate: NTLM::Negotiate)
	{
	print fmt("%s domain=%s workstation=%s", c$id$orig_p,
	          negotiate?$domain_name ? negotiate$domain_name : "-",
	          negotiate?$workstation ? negotiate$workstation : "-");
	}

event conn_weird(name: string, c: connection, addl: string, source: string)
	{
	print fmt("%s weird %s%s", c$id$orig_p, name, addl == "" ? "" : " " + addl);
	}

event analyzer_violation_info(atype: AllAnalyzers::Tag, info: AnalyzerViolationInfo)
	{
	print fmt("%s violation %s", info$c$id$orig_p, info$reason);
	}
