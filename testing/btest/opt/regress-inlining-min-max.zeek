# @TEST-DOC: Regression test for internal errors during min/max optimization
# @TEST-REQUIRES: test "${ZEEK_USE_CPP}" != "1"
#
# @TEST-EXEC: zeek -b -O ZAM %INPUT >output
# @TEST-EXEC: btest-diff output
# @TEST-EXEC: zeek -b -O ZAM -O no-inline -O dump-xform --optimize-func='^short_circuit_(min|max)$' %INPUT >xform
# @TEST-EXEC: grep -Fq 'ZAM_minimum(' xform
# @TEST-EXEC: grep -Fq 'ZAM_maximum(' xform

# T means pass, F means fail.

function f(x: double): double
	{
	return x < 0.0 ? -x : x;
	}

function short_circuit_max(a: bool, b: bool, c: int): int
	{
	return ((a && !(b || c > 0)) ? 4 : 2) > 3 ? ((a && !(b || c > 0)) ? 4 : 2) : 3;
	}

function short_circuit_min(a: bool, b: bool): int
	{
	return ((a || b) ? 2 : 4) < 3 ? ((a || b) ? 2 : 4) : 3;
	}

function vector_and_is_distinct(a: vector of bool, b: vector of bool): bool
	{
	local first = a && b;
	local second = a && b;
	first[0] = T;
	return ! second[0];
	}

global rhs_calls = 0;

function short_circuit_rhs(): bool
	{
	++rhs_calls;
	return T;
	}

global default_calls = 0;

function table_default(key: bool): int
	{
	++default_calls;
	return 4;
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

	local a = T;
	local b = F;
	print fmt("short-circuit AND: %s", short_circuit_max(a, b, 0) == 4);
	print fmt("short-circuit OR: %s", short_circuit_min(a, b) == 2);
	print fmt("vector AND returns distinct objects: %s", vector_and_is_distinct(vector(T), vector(F)));

	# When the RHS is skipped, neither copy should call it. When the RHS
	# runs, both the comparison and the selected arm should call it.
	print fmt("short-circuit skipped RHS: %s", (((a || short_circuit_rhs()) ? 4 : 2) > 3 ?
		((a || short_circuit_rhs()) ? 4 : 2) : 3) == 4 && rhs_calls == 0);
	print fmt("short-circuit evaluated RHS: %s", (((a && short_circuit_rhs()) ? 4 : 2) > 3 ?
		((a && short_circuit_rhs()) ? 4 : 2) : 3) == 4 && rhs_calls == 2);

	# Even if the index matches, the two lookups can both invoke &default.
	local values: table[bool] of int &default=table_default;
	print fmt("short-circuit table default: %s", (values[a && b] > 3 ? values[a && b] : 3) == 4 && default_calls == 2);

	# Compare nested expressions using their own tags.
	print fmt("nested inline: %s", (-f(v) > -f(p) ? -f(v) : -f(p)) == -2.5);

	x = 2;
	y = 4;
	print fmt("nested increment: %s", (-(++x) > -(++y) ? -(++x) : -(++y)) == -4);
	print fmt("x after: %d y after: %d", x, y);
	}
