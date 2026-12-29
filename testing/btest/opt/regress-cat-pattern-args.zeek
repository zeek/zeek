# @TEST-DOC: Regression test for ZAM cat() of pattern arguments overrunning its result buffer.
# @TEST-REQUIRES: test "${ZEEK_USE_CPP}" != "1"
# @TEST-EXEC: zeek -b -O ZAM -O keep-asserts %INPUT

# PatternCatArg reported only the pattern text as its maximum size while also
# rendering the two enclosing '/' characters, so the result buffer came up two
# bytes short per pattern argument. Six arguments exhaust the fixed slop of the
# Cat6 op and twelve exhaust the per-argument slop of CatN, at which point the
# rendering writes past the allocation. The patterns come from a BiF so that
# they stay runtime values rather than being folded into constant strings.

event zeek_init()
	{
	local p1 = string_to_pattern("a", F);
	local p2 = string_to_pattern("bb", F);
	local p3 = string_to_pattern("ccc", F);
	local p4 = string_to_pattern("dddd", F);
	local p5 = string_to_pattern("eeeee", F);
	local p6 = string_to_pattern("ffffff", F);

	local one_by_one = cat(p1) + cat(p2) + cat(p3) + cat(p4) + cat(p5) + cat(p6);

	assert cat(p1, p2, p3, p4, p5, p6) == one_by_one;
	assert cat(p1, p2, p3, p4, p5, p6, p1, p2, p3, p4, p5, p6) == one_by_one + one_by_one;
	}
