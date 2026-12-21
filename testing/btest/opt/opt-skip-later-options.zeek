# @TEST-DOC: --no-optimize-files and --no-optimize-funcs must only take their own argument, not that of a later long option.
# @TEST-REQUIRES: test "${ZEEK_USE_CPP}" != "1"
# @TEST-EXEC: zeek -b --no-optimize-files=nomatch --no-unused-warnings %INPUT
# @TEST-EXEC: zeek -b -O ZAM --optimize-files=opt-skip-later-options --no-optimize-files=nomatch --no-optimize-funcs=opt-skip-later-options %INPUT >output
# @TEST-EXEC: btest-diff output

# The first run used to crash, because --no-unused-warnings has no argument
# and was still treated as a --no-optimize-files pattern.
#
# In the second run the --no-optimize-funcs pattern used to be added as a
# file pattern too, which skipped this whole file and left nothing to compile.

function my_test()
	{
	print "my_test";
	}

event zeek_init()
	{
	my_test();
	print my_test;
	}
