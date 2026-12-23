# @TEST-DOC: Calls through mutable globals must use current function value.
# @TEST-REQUIRES: test "${ZEEK_USE_CPP}" != "1"
# @TEST-EXEC: zeek -b -O ZAM %INPUT >output
# @TEST-EXEC: btest-diff output

function truthy(a: count): bool { return T; }

global g = function(a: count): bool { return F; };
global h = truthy;

global check_port = is_tcp_port; # initialize to built-in that ZAM replaces
function replacement(p: port): bool { return F; }

event zeek_init()
	{
	print g(1);
	g = truthy;
	print g(1);

	print h(1);
	h = function(a: count): bool { return F; };
	print h(1);

	print check_port(80/tcp);
	check_port = replacement;
	print check_port(80/tcp);

	# ZAM also will special-case is_tcp_port BiF in a conditional.
	if ( check_port(80/tcp) )
		print "tcp";
	else
		print "replacement";
	}
