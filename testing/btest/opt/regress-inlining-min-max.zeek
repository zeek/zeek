# @TEST-DOC: Regression test for internal error when inlining min/max check
# @TEST-REQUIRES: test "${ZEEK_USE_CPP}" != "1"
#
# @TEST-EXEC: zeek -b -O ZAM %INPUT >output
# @TEST-EXEC: btest-diff output

# T means pass, F means fail.

function f(x: double): double
	{
	return x < 0.0 ? -x : x;
	}

event zeek_init()
	{
	# Min max optimization through ternary should not internal error
	local v = 2.5;
	local p = -3.1;
	print fmt("inline ternary: %s", (f(v) > f(p) ? f(v) : f(p)) == 3.1);

	# Also applies to if/else
	local r: double;
	if ( f(v) > f(p) )
		r = f(v);
	else
		r = f(p);

	print fmt("inline if/else: %s", r == 3.1);
	}
