# @TEST-DOC: Regression test for internal errors during min/max optimization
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

	# The comparison and the chosen arm must each perform their updates.
	local x = 2;
	local y = 4;
	print fmt("increment: %s", (++x > ++y ? ++x : ++y) == 6);
	print fmt("x after: %d y after: %d", x, y);

	print fmt("decrement: %s", (--x > --y ? --x : --y) == 4);
	print fmt("x after: %d y after: %d", x, y);

	print fmt("assignment: %s", ((x = 2) > (y = 3) ? (x = 2) : (y = 3)) == 3);

	# The short-circuit expressions are still present inside the indices.
	local a = T;
	local b = F;
	local values: table[bool] of int = { [T] = 2, [F] = 4 };
	print fmt("short-circuit AND: %s", (values[a && b] > 3 ? values[a && b] : 3) == 4);
	print fmt("short-circuit OR: %s", (values[a || b] < 3 ? values[a || b] : 3) == 2);

	# Compare nested expressions using their own tags.
	print fmt("nested inline: %s", (-f(v) > -f(p) ? -f(v) : -f(p)) == -2.5);

	x = 2;
	y = 4;
	print fmt("nested increment: %s", (-(++x) > -(++y) ? -(++x) : -(++y)) == -4);
	print fmt("x after: %d y after: %d", x, y);
	}
