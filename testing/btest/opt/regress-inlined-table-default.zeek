# @TEST-DOC: Min/max optimization preserves table default calls inside inlined functions.
# @TEST-REQUIRES: test "${ZEEK_USE_CPP}" != "1"
#
# @TEST-EXEC: zeek -b -O ZAM %INPUT >output
# @TEST-EXEC: btest-diff output

global default_calls = 0;

function missing(k: count): count
	{
	++default_calls;
	print "table default called for key", k, "call", default_calls;
	return 3 + default_calls;
	}

global values: table[count] of count = { [0] = 5 } &default=missing;
global value_at: function(k: count): count;

# Define the caller first so the callee's body is checked before reduction.
function choose(k: count): count
	{
	return value_at(k) > 3 ? value_at(k) : 3;
	}

function value_at(k: count): count
	{
	return values[k];
	}

# Keep choose as a separate function while allowing value_at to be inlined.
function invoke(f: function(k: count): count, k: count): count
	{
	return f(k);
	}

event zeek_init()
	{
	print "table hit", invoke(choose, 0);
	print "table miss", invoke(choose, 1);
	}
