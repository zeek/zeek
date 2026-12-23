# @TEST-DOC: Write the script profile even when initialization errors stop execution.
# @TEST-REQUIRES: test "${ZEEK_USE_CPP}" != "1"
# @TEST-REQUIRES: test "${ZEEK_ZAM}" != "1"
# @TEST-EXEC-FAIL: env -u ZEEK_ALLOW_INIT_ERRORS zeek -b --profile-scripts=profile %INPUT >output 2>&1
# @TEST-EXEC: grep -q 'errors occurred while initializing' output
# @TEST-EXEC: zeek-cut function ncall <profile | grep my_func >my-func
# @TEST-EXEC: btest-diff my-func

function my_func()
	{
	Reporter::error("hit a bug");
	}

event zeek_init()
	{
	my_func();
	}
