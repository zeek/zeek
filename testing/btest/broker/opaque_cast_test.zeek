# @TEST-GROUP: broker
#
# @TEST-EXEC: zeek -b %INPUT >out
# @TEST-EXEC: btest-diff out

@load base/frameworks/broker

event zeek_init()
	{
	local k1: opaque of topk = topk_init(4);
	topk_add(k1, "a");
	topk_add(k1, "b");

	@pragma push ignore-deprecations
	local d = Broker::data(k1);
	@pragma pop ignore-deprecations
	print "d type:", type_name(d);

	# Casting the serialized payload to its actual opaque type must succeed.
	print "bad cast:", d ?as opaque of sha1;
	print "good cast:", d ?as opaque of topk;
	}
