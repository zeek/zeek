# @TEST-EXEC: zeek -b %INPUT >out
# @TEST-EXEC: btest-diff out
# @TEST-EXEC: TEST_DIFF_CANONIFIER='$SCRIPTS/diff-canonifier | $SCRIPTS/diff-remove-abspath' btest-diff weird.log

@load base/frameworks/notice/weird

event zeek_init()
	{
	local a = "this is a test";
	local pat = /hi|es/;
	local pat2 = /aa|bb/;

	local b = find_all(a, pat);
	local b2 = find_all(a, pat2);

	for (i in b)
		print i;
	print "-------------------";
	print |b2|;

	# Test input string length limiting.
	local b3 = find_all(a, pat, 5);
	print |b3|;

	# A pattern that can match the empty string only returns its non-empty matches.
	print find_all("abcdef", /x*/);
	local b4 = find_all("axxbxc", /x*/);
	print |b4|, "xx" in b4, "x" in b4;
	}
