# @TEST-DOC: Regression test for use-after-free
#
# @TEST-EXEC: zeek -b -r $TRACES/smtp/smtp-bdat-auth-reject-gap-uaf.pcap %INPUT >out
#
# @TEST-EXEC: btest-diff out
# @TEST-EXEC: btest-diff-cut -m uid service history missed_bytes conn.log
# @TEST-EXEC: btest-diff-cut -m smtp.log
# @TEST-EXEC: btest-diff-cut -m weird.log

@load base/protocols/conn
@load base/protocols/smtp

event smtp_request(c: connection, is_orig: bool, command: string, arg: string)
	{
	print "smtp_request", c$uid, is_orig, command, arg;
	}

event smtp_unexpected(c: connection, is_orig: bool, command: string, arg: string)
	{
	print "smtp_unexpected", c$uid, is_orig, command, arg;
	}
