# @TEST-DOC: Test that the MsgThread of the raw reader yields from its Process() method. This is pretty fragile. Essentially, the test expects some event_queue_flush_point() events to happen between one_line() and Input::end_of_data() as an indication that the input reader yielded.
#
# @TEST-EXEC: zeek -b %INPUT
#
# @TEST-EXEC: btest-diff .stdout
# @TEST-EXEC: btest-diff-remove-abspath .stderr

redef exit_only_after_terminate = T;

redef Threading::max_process_messages = 3;

type OneLine: record {
	s: string;
};

global first_one_line_seen = F;
global event_queue_flush_points = 0;

event event_queue_flush_point()
	{
	if ( first_one_line_seen )
		++event_queue_flush_points;
	}

event one_line(desc: Input::EventDescription, e: Input::Event, s: string)
	{
	print "one_line", s;
	first_one_line_seen = T;

	# This blocks the event loop a bit, allowing the MsgThread
	# even more time to fill its out queue with more entries
	# while already processing the events for prior ones.
	sleep(5msec);
	}

event Input::end_of_data(name: string, source: string)
	{
	print "end_of_data", name, source;

	# Expect 4 or more event_queue_flush_points between the first
	# one_line() event and the end_of_data() event, indicating that
	# Process() has yielded a few times.
	if ( event_queue_flush_points < 4 )
		Reporter::fatal(fmt("not enough event_queue_flush_points: %s", event_queue_flush_points));

	print "end_of_data, saw four or more event_queue_flush_points";
	terminate();
	}

event zeek_init()
	{
	print "zeek_init";

	Input::add_event([
		$name="raw-read",
		$source="./raw_file",
		$reader=Input::READER_RAW,
		$mode=Input::MANUAL,
		$fields=OneLine,
		$ev=one_line,
		$want_record=F,
	]);

	# Block the event loop for a bit such that the input reader thread
	# started asynchronously during Input::add_event() has some time to
	# start consuming the file.
	sleep(50msec);
	}

event zeek_done()
	{
	print "zeek_done";
	}

# @TEST-START-FILE raw_file
a
b
c
d
e
f
g
h
i
j
k
l
m
last
# @TEST-END-FILE
