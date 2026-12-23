# @TEST-DOC: Duplicating a when must not track lambda temporaries as outer locals.
# @TEST-REQUIRES: test "${ZEEK_USE_CPP}" != "1"
# @TEST-EXEC: zeek -b -O ZAM %INPUT >output
# @TEST-EXEC: btest-diff output

type R: record {
	a: set[addr];
	b: set[addr];
};

function bad_when(a: addr, w: R): bool
	{
	local match = F;

	if ( w?$a && a in w$a )
		match = T;

	else
		when [w, a, match] ( a in w$b )
			{
			match = T;
			}

	return match;
	}

event zeek_init()
	{
	print "I ran!";
	}
