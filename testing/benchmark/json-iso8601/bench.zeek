# Benchmark for JSON timestamp formatting in the ASCII writer.
#
# Writes Bench::records records with four time fields to each of Bench::streams
# log streams, as JSON. Each stream has its own writer thread, so streams > 1
# formats timestamps on several threads at once. Timestamps advance by 2.5 us
# per record, the spacing of one log stream at 400K records/s.
#
# Usage:
#   zeek -b bench.zeek Bench::records=2000000 Bench::streams=1 \
#        LogAscii::json_timestamps=JSON::TS_ISO8601
#
# See run.sh for the comparison this directory's README reports.

module Bench;

export {
	const records = 2000000 &redef;
	const streams = 1 &redef;

	type Info: record {
		ts: time &log;
		start: time &log;
		last_seen: time &log;
		end: time &log;
		n: count &log;
	};
}

redef LogAscii::use_json = T;

global ids: vector of Log::ID;

redef enum Log::ID += { LOG0, LOG1, LOG2, LOG3, LOG4, LOG5, LOG6, LOG7 };

event zeek_init()
	{
	local all = vector(LOG0, LOG1, LOG2, LOG3, LOG4, LOG5, LOG6, LOG7);

	if ( streams < 1 || streams > |all| )
		Reporter::fatal(fmt("Bench::streams must be 1..%d", |all|));

	local i = 0;
	while ( i < streams )
		{
		Log::create_stream(all[i], Log::Stream($columns=Info, $path=fmt("bench%d", i)));
		ids += all[i];
		++i;
		}

	local t0 = 1796656397.0;
	local n = 0;
	while ( n < records )
		{
		local t = t0 + n * 0.0000025;
		local rec = Info($ts=double_to_time(t), $start=double_to_time(t - 12.345678),
		                 $last_seen=double_to_time(t - 0.25), $end=double_to_time(t + 0.000001),
		                 $n=n);

		for ( _, id in ids )
			Log::write(id, rec);

		++n;
		}
	}
