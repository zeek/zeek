# @TEST-DOC: Verify handling of a remotely supplied bloomfilter with an inconsistent BitVector serialization.
#
# @TEST-GROUP: broker
#
# @TEST-PORT: BROKER_PORT
#
# @TEST-EXEC: btest-bg-run recv "zeek -b ../recv.zeek >recv.out"
# @TEST-EXEC: btest-bg-run send "zeek -b ../send.zeek >send.out"
#
# @TEST-EXEC: btest-bg-wait 45
# @TEST-EXEC: btest-diff recv/recv.out
# @TEST-EXEC: btest-diff send/send.out

# @TEST-START-FILE send.zeek

redef exit_only_after_terminate = T;

global bloom_share: event(bf: Broker::Data);
global done: event(msg: string);

function craft_inconsistent_bloomfilter(): any
	{
	local hasher: vector of count = vector(0, 16, 12345, 67890);
	local bitvec: vector of count = vector(128, 1, 0);

	local bf: vector of any;
	bf[0] = 0;
	bf[1] = hasher;
	bf[2] = bitvec;

	local ty: vector of any;
	ty[0] = F;
	ty[1] = 7;

	local inner: vector of any;
	inner[0] = ty;
	inner[1] = bf;

	local outer: vector of any;
	outer[0] = "BloomFilterVal";
	outer[1] = inner;

	return outer;
	}

event terminate_later()
	{
	terminate();
	}

event zeek_init()
	{
	Broker::peer("127.0.0.1", to_port(getenv("BROKER_PORT")));
	}

event Broker::peer_added(endpoint: Broker::EndpointInfo, msg: string)
	{
	print "sender connected";
	Broker::publish("zeek/bloom", Broker::make_event(bloom_share, Broker::__data(craft_inconsistent_bloomfilter())));
	Broker::publish("zeek/bloom", Broker::make_event(done, "sent"));
	schedule 1sec { terminate_later() };
	}

# @TEST-END-FILE


# @TEST-START-FILE recv.zeek

redef exit_only_after_terminate = T;

global malformed_received = 0;

global bloom_share: event(bf: opaque of bloomfilter);
global done: event(msg: string);

event zeek_init()
	{
	Broker::subscribe("zeek/bloom");
	Broker::listen("127.0.0.1", to_port(getenv("BROKER_PORT")));
	}

event bloom_share(bf: opaque of bloomfilter)
	{
	++malformed_received;
	print "receiver accepted malformed bloomfilter";
	print bloomfilter_internal_state(bf);
	}

event done(msg: string)
	{
	print fmt("receiver done: %s", msg);
	print fmt("malformed bloomfilters received: %d", malformed_received);
	terminate();
	}

# @TEST-END-FILE
