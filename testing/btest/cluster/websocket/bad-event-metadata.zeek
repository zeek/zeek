# @TEST-DOC: A WebSocket client sending events with malformed metadata. The events are rejected and the receiving Zeek keeps running.
#
# @TEST-REQUIRES: have-zeromq
# @TEST-REQUIRES: python3 -c 'import websockets.sync'
#
# @TEST-GROUP: cluster-zeromq
#
# @TEST-PORT: XPUB_PORT
# @TEST-PORT: XSUB_PORT
# @TEST-PORT: LOG_PULL_PORT
# @TEST-PORT: WEBSOCKET_PORT
#
# @TEST-EXEC: cp $FILES/zeromq/cluster-layout-simple.zeek cluster-layout.zeek
# @TEST-EXEC: cp $FILES/zeromq/test-bootstrap.zeek zeromq-test-bootstrap.zeek
# @TEST-EXEC: cp $FILES/ws/wstest.py .
#
# @TEST-EXEC: zeek -b --parse-only manager.zeek
# @TEST-EXEC: python3 -m py_compile client.py
#
# @TEST-EXEC: btest-bg-run manager "ZEEKPATH=$ZEEKPATH:.. && CLUSTER_NODE=manager zeek -b ../manager.zeek >out"
# @TEST-EXEC: btest-bg-run client "python3 ../client.py >out"
#
# @TEST-EXEC: btest-bg-wait 30
# @TEST-EXEC: btest-diff ./manager/out
# @TEST-EXEC: btest-diff ./manager/.stderr
# @TEST-EXEC: btest-diff ./client/out
# @TEST-EXEC: btest-diff ./client/.stderr

# @TEST-START-FILE manager.zeek
@load ./zeromq-test-bootstrap
redef exit_only_after_terminate = T;

global ping: event(msg: string, c: count) &is_used;
global pong: event(msg: string, c: count) &is_used;

event zeek_init()
	{
	Cluster::subscribe("/zeek/event/my_topic");
	Cluster::listen_websocket([$listen_addr=127.0.0.1, $listen_port=to_port(getenv("WEBSOCKET_PORT"))]);
	}

event ping(msg: string, n: count) &is_used
	{
	print fmt("got ping: %s, %s", msg, n);
	local e = Cluster::make_event(pong, msg, n);
	Cluster::publish("/zeek/event/my_topic", e);
	}

event Cluster::websocket_client_added(info: Cluster::EndpointInfo, subscriptions: string_vec)
	{
	print "Cluster::websocket_client_added", subscriptions;
	}

event Cluster::websocket_client_lost(info: Cluster::EndpointInfo, code: count, reason: string)
	{
	print "Cluster::websocket_client_lost";
	terminate();
	}
# @TEST-END-FILE


# @TEST-START-FILE client.py
import wstest

topic = "/zeek/event/my_topic"

def count(n):
    return {"@data-type": "count", "data": n}

def string(s):
    return {"@data-type": "string", "data": s}

def timestamp(ts):
    return {"@data-type": "timestamp", "data": ts}

def vector(*elements):
    return {"@data-type": "vector", "data": list(elements)}

def make_ping(metadata):
    ev = wstest.build_event_v1(topic, "ping", ["Hello", 42])
    if metadata is not None:
        ev["data"][2]["data"].append(metadata)
    return ev

# Event metadata is a vector of [count, value] vectors.
good_ts = timestamp("1970-01-01T01:42:42")
bad_metadata = {
    "scalar entry": vector(count(1)),
    "empty entry": vector(vector()),
    "entry of one element": vector(vector(count(1))),
    "entry of three elements": vector(vector(count(1), good_ts, good_ts)),
    "key is not a count": vector(vector(string("1"), good_ts)),
    "network timestamp is not a timestamp": vector(vector(count(1), count(2))),
    "good entry followed by scalar": vector(vector(count(1), good_ts), count(1)),
    "metadata is not a vector": count(1),
}

def send(tc, metadata):
    tc.send_json(make_ping(metadata))
    return tc.recv_json()

def run(ws_url):
    with wstest.connect("ws1", ws_url) as tc:
        print("Connected!")
        tc.hello_v1([topic])

        for name, metadata in bad_metadata.items():
            err = send(tc, metadata)
            print(name, err)
            assert err["type"] == "error"

            # The receiver still handles good events.
            pong = send(tc, vector(vector(count(1), good_ts)))
            ev_name, ev_args = pong["data"][2]["data"][:2]
            print("pong", ev_name, ev_args)

        # And events without metadata.
        pong = send(tc, None)
        print("pong", pong["data"][2]["data"][0])

if __name__ == "__main__":
    wstest.main(run, wstest.WS4_URL_V1)
# @TEST-END-FILE
