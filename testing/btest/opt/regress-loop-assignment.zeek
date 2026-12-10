# @TEST-DOC: Verify that an assignment after a loop reads the value produced by the loop.
# @TEST-REQUIRES: test "${ZEEK_USE_CPP}" != "1"
# @TEST-EXEC: zeek -b -O optimize-AST %INPUT >output
# @TEST-EXEC: btest-diff output

function format_elements(v: vector of string, enabled: bool): string
	{
	local s = "";
	if ( enabled )
		{
		s += "[";
		for ( i in v )
			s += v[i];
		s += "]";
		}

	return s;
	}

event zeek_init()
	{
	print format_elements(vector("a", "b"), T);
	print format_elements(vector(), T);
	print fmt("disabled: '%s'", format_elements(vector("a"), F));
	}
