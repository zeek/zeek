# @TEST-DOC: Preserve nested unit fields and unit variables observed only by Zeek's optimized record conversion.
# @TEST-REQUIRES: have-spicy
# @TEST-EXEC: spicyz -c fields inner.spicy outer.spicy fields.evt
# @TEST-EXEC: grep -E '^ *::hilti::rt::Optional<.*> payload\{' fields_Inner.cc
# @TEST-EXEC: grep -F '$unobserved=(optimized out)' fields_Inner.cc
# @TEST-EXEC: spicyz -o fields.hlto inner.spicy outer.spicy fields.evt
# @TEST-EXEC: zeek -b -r $TRACES/http/post.pcap fields.hlto %INPUT >out
# @TEST-EXEC: btest-diff out

@load base/frameworks/analyzer

event zeek_init()
    {
    Analyzer::register_for_port(Analyzer::ANALYZER_FIELD_EXPORTS, 80/tcp);
    }

event Fields::message(x: Outer::Message)
    {
    print x$children[0]$payload, x$children[0]$marker$value, x$children[1]$payload, x$children[1]$marker$value;
    }

# @TEST-START-FILE inner.spicy
module Inner;

type Marker = struct { value: uint8; };

public type Child = unit {
    payload: uint8;
    var marker: Marker = [$value = uint8(42)];
};

public type Unobserved = unit { unobserved: uint8; };
# @TEST-END-FILE

# @TEST-START-FILE outer.spicy
module Outer;
import Inner;

public type Message = unit {
    children: Inner::Child[2];
};
# @TEST-END-FILE

# @TEST-START-FILE fields.evt
import Outer;

protocol analyzer FIELD_EXPORTS over TCP:
    parse originator with Outer::Message;

export Outer::Message;
on Outer::Message -> event Fields::message(self);
# @TEST-END-FILE
