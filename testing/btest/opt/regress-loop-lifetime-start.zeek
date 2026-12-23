# @TEST-DOC: Values in loops may be used before their first assignment.
# @TEST-REQUIRES: test "${ZEEK_USE_CPP}" != "1"
# @TEST-EXEC: zeek -b -O ZAM %INPUT >output 2>&1
# @TEST-EXEC: btest-diff output

event zeek_init()
	{
	local my_times: vector of interval;
	local last_start: time;

	while ( |my_times| < 5 )
		{
		local delta = 0 sec;
		if ( |my_times| > 0 )
			delta = network_time() - last_start;
		my_times += delta;
		last_start = network_time() + delta * 2 + 1 sec;
		}

	print my_times;

	local nested_times: vector of interval;
	local nested_start: time;

	while ( |nested_times| < 5 )
		{
		local nested_delta = 0 sec;
		local inner = 0;
		while ( ++inner <= |nested_times| )
			nested_delta = network_time() - nested_start;
		nested_times += nested_delta;
		nested_start = network_time() + nested_delta * 2 + 3 sec;
		}

	print nested_times;
	}
