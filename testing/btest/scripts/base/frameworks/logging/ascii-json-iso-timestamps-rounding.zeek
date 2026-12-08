# @TEST-DOC: A TS_ISO8601 fraction that rounds up to a full second carries into the next second.
#
# @TEST-EXEC: zeek -b %INPUT
# @TEST-EXEC: btest-diff test.log

redef LogAscii::use_json = T;
redef LogAscii::json_timestamps = JSON::TS_ISO8601;

module TEST;

export {
	redef enum Log::ID += { LOG };

	type Info: record {
		t: time &log;
	};
}

event zeek_init()
	{
	Log::create_stream(TEST::LOG, [$columns=Info, $path="test"]);

	local base = strptime("%Y-%m-%dT%H:%M:%SZ", "2026-12-07T15:13:17Z");

	# Rounds down and stays in its second.
	Log::write(TEST::LOG, [$t=base + 0.9999994 secs]);
	# Rounds up into the next second.
	Log::write(TEST::LOG, [$t=base + 0.9999996 secs]);
	# Rounds up across a year boundary.
	Log::write(TEST::LOG, [$t=strptime("%Y-%m-%dT%H:%M:%SZ", "2026-12-31T23:59:59Z") + 0.9999999 secs]);
	# Negative times that round up into the next second.
	Log::write(TEST::LOG, [$t=double_to_time(-0.0000001)]);
	Log::write(TEST::LOG, [$t=double_to_time(-1.0000001)]);
	}
