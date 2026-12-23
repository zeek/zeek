# @TEST-DOC: Reject uses before lifetime beginnings and uses without assignments.
# @TEST-REQUIRES: test "${ZEEK_USE_CPP}" != "1"
# @TEST-EXEC-FAIL: zeek -b -O ZAM %INPUT >output 2>&1
# @TEST-EXEC: btest-diff-remove-abspath output

event zeek_init()
	{
	local last_start: time;
	local i = 0;
	while ( ++i <= 10 )
		print last_start;

	last_start = network_time();
	print last_start;

	local straight_start: time;
	print straight_start;
	straight_start = network_time();
	print straight_start;

	local before_loop_start: time;
	print before_loop_start;
	i = 0;
	while ( ++i <= 10 )
		{
		before_loop_start = network_time();
		print before_loop_start;
		}

	local never_set_start: time;
	i = 0;
	while ( ++i <= 10 )
		print never_set_start;
	}
