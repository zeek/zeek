# @TEST-DOC: Initial demo how any values are converted with the broker-format serializer to any_vec.
#
# @TEST-REQUIRES: have-zeromq
#
# @TEST-GROUP: cluster-zeromq
#
# @TEST-PORT: XPUB_PORT
# @TEST-PORT: XSUB_PORT
# @TEST-PORT: LOG_PULL_PORT
#
# @TEST-EXEC: cp $FILES/zeromq/cluster-layout-no-logger.zeek cluster-layout.zeek
# @TEST-EXEC: cp $FILES/zeromq/test-bootstrap.zeek zeromq-test-bootstrap.zeek
#
# @TEST-EXEC: zeek --parse-only manager.zeek
# @TEST-EXEC: zeek --parse-only worker.zeek
#
# @TEST-EXEC: btest-bg-run manager "ZEEKPATH=$ZEEKPATH:.. && CLUSTER_NODE=manager zeek -b ../manager.zeek >out"
# @TEST-EXEC: btest-bg-run worker "ZEEKPATH=$ZEEKPATH:.. && CLUSTER_NODE=worker-1 zeek -b ../worker.zeek >out"
# @TEST-EXEC: btest-bg-wait 30
#
# @TEST-EXEC: btest-diff ./manager/out
# @TEST-EXEC: btest-diff ./worker/out


# @TEST-START-FILE common.zeek
@load ./zeromq-test-bootstrap

# This switches serialization of events to the broker-format re-implmementation.
redef Cluster::event_serializer = Cluster::EVENT_SERIALIZER_BROKER_FORMAT_BIN_V1;

global finish: event(name: string);

type MyRecord: record {
	c: count;
	oc: count &optional;
	s: string;
	a: addr;
	oa: addr &optional;
};

# An event that accepts an any value to demonstrate how they are deserialized
# and accessible to the scripting layer then.
global accept_any: event(what: string, v: any) &is_used;
# @TEST-END-FILE

# @TEST-START-FILE manager.zeek
@load ./common.zeek
# If a node comes up that isn't us, send it a finish event.
event Cluster::node_up(name: string, id: string)
	{
	print "node_up", name;
	}

# If the worker vanishes, finish the test.
event Cluster::node_down(name: string, id: string)
	{
	print "node_down", name;
	terminate();
	}

event accept_any(what: string, v: any)
	{
	print "accept_any", what, type_name(v), v;

	if ( what == "finish" )
		Cluster::publish(Cluster::worker_topic, finish, Cluster::node);
	}
# @TEST-END-FILE

# @TEST-START-FILE worker.zeek
@load ./common.zeek

event Cluster::node_up(name: string, id: string)
	{
	print "node_up", name;

	Cluster::publish(Cluster::manager_topic, accept_any, "count", 42);
	Cluster::publish(Cluster::manager_topic, accept_any, "int", -42);
	Cluster::publish(Cluster::manager_topic, accept_any, "enum-tcp", tcp);
	Cluster::publish(Cluster::manager_topic, accept_any, "enum-network-timestamp", EventMetadata::NETWORK_TIMESTAMP);

	local r1 = MyRecord($c=42, $s="fourty-two", $a=10.0.0.1);
	Cluster::publish(Cluster::manager_topic, accept_any, "my_record r1", r1);

	local r2 = MyRecord($c=42, $oc=4711, $s="fourty-two", $a=10.0.0.1, $oa=10.0.0.2);
	Cluster::publish(Cluster::manager_topic, accept_any, "my_record r2", r2);

	local s_set: set[string] = set("a", "b", "c");
	local sa_set: set[string, addr] = set(["work", 10.0.0.1], ["home", 192.168.0.1], ["localhost", 127.0.0.1]);
	Cluster::publish(Cluster::manager_topic, accept_any, "string_set", s_set);
	Cluster::publish(Cluster::manager_topic, accept_any, "string_addr_set", sa_set);

	local tbl1: table[string] of MyRecord = table(["a"] = r1, ["b"] = r2);
	local tbl2: table[count, string] of MyRecord = table([42, "fourty-two"] = r1, [4711, "four-seven-eleven"] = r2);
	Cluster::publish(Cluster::manager_topic, accept_any, "tbl1", tbl1);
	Cluster::publish(Cluster::manager_topic, accept_any, "tbl2", tbl2);

	Cluster::publish(Cluster::manager_topic, accept_any, "pattern1", /pattern1.*/);
	Cluster::publish(Cluster::manager_topic, accept_any, "pattern2", /^pattern1.*/i);

	# Signal completion to the manager.
	Cluster::publish(Cluster::manager_topic, accept_any, "finish", "finish");
	}

event finish(name: string) &is_used
	{
	terminate();
	}
# @TEST-END-FILE
