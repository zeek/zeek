# @TEST-DOC: Inlining must account for loop variables that reuse parameters.
# @TEST-REQUIRES: test "${ZEEK_USE_CPP}" != "1"
# @TEST-EXEC: zeek -b -O ZAM %INPUT >output
# @TEST-EXEC: btest-diff output

global tbl: table[string] of string = { ["k1"] = "v1" };
global vec: vector of string = vector("v1");

function value_shadows_param(name: string)
	{
	for ( k, name in tbl )
		print "function, value var:", name;
	}

function key_shadows_param(name: string)
	{
	for ( name, v in tbl )
		print "function, key var:", name;
	}

function vector_shadows_param(name: string)
	{
	for ( i, name in vec )
		print "function, vector var:", name;
	}

global go: event(name: string);

event go(name: string)
	{
	}

event go(name: string) &priority=-5
	{
	for ( k, name in tbl )
		print "event with 2 handlers:", name;
	}

event zeek_init()
	{
	value_shadows_param("param");
	key_shadows_param("param");
	vector_shadows_param("param");
	event go("param");
	}
