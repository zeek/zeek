# @TEST-DOC: A SumStat without $epoch_result still finishes its epochs when Zeek runs standalone: $epoch_finished is called and the results are reset, with and without $epoch_result and like in a cluster.
#
# @TEST-EXEC: zeek -b -C -r $TRACES/ssh/sshguess.pcap %INPUT >out
# @TEST-EXEC: zeek -b -C -r $TRACES/ssh/sshguess.pcap %INPUT with_epoch_result=T >out-with-epoch-result
# @TEST-EXEC: btest-diff out
# @TEST-EXEC: btest-diff out-with-epoch-result

@load base/frameworks/sumstats

const with_epoch_result = F &redef;

global epochs = 0;

event new_connection(c: connection)
	{
	SumStats::observe("conns", SumStats::Key(), SumStats::Observation($num=1));
	}

event zeek_init()
	{
	local ss = SumStats::SumStat($name="conns", $epoch=10sec,
	    $reducers=set(SumStats::Reducer($stream="conns", $apply=set(SumStats::SUM))),
	    $threshold=2.0,
	    $threshold_val(key: SumStats::Key, result: SumStats::Result) = { return result["conns"]$sum; },
	    $threshold_crossed(key: SumStats::Key, result: SumStats::Result) = { print fmt("threshold crossed with %.0f connections", result["conns"]$sum); },
	    $epoch_finished(ts: time) = { ++epochs; print fmt("epoch %d finished", epochs); });

	if ( with_epoch_result )
		ss$epoch_result = function(ts: time, key: SumStats::Key, result: SumStats::Result) { print fmt("epoch result: %.0f connections", result["conns"]$sum); };

	SumStats::create(ss);
	}
