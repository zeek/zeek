# With force_kill set, the reader must give the child its 200 ms grace period
# between SIGTERM and SIGKILL. The child's SIGTERM handler takes about 10 ms,
# so it only gets to write its marker if that grace period is honored.
#
# There is no SIGTERM / SIGKILL distinction on Windows. The raw reader directly
# calls TerminateJobObject() / TerminateProcess() which terminates bash without
# invoking the trap handler which is required.
# @TEST-REQUIRES: ! is-windows
#
# @TEST-EXEC: btest-bg-run zeek zeek -b %INPUT
# @TEST-EXEC: btest-bg-wait 15
# @TEST-EXEC: cat zeek/marker >out 2>&1 || echo "no marker" >out
# @TEST-EXEC: btest-diff out

redef exit_only_after_terminate = T;

global stop: event();

type Line: record {
	s: string;
};

event line(desc: Input::EventDescription, tpe: Input::Event, s: string)
	{
	Input::remove("child");
	schedule 1sec { stop() };
	}

event stop()
	{
	terminate();
	}

event zeek_init()
	{
	local cfg: table[string] of string = { ["force_kill"] = "1" };

	Input::add_event([$name="child",
	    $source="sh -c 'trap \"sleep 0.01; echo clean > marker; exit 0\" TERM; echo ready; while :; do sleep 1 & wait; done' |",
	    $reader=Input::READER_RAW, $mode=Input::STREAM, $fields=Line,
	    $ev=line, $want_record=F, $config=cfg]);
	}
