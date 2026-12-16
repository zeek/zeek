# @TEST-DOC: The first ADU after a TCP gap is logged in order and is not lost: when its ADU ends where the data after the gap ends, when a second gap arrives while it waits for the next header, and when the connection ends while it waits.
#
# @TEST-EXEC: zeek -b -r $TRACES/modbus/modbus-tcp-gap-flush.pcap %INPUT
#
# @TEST-EXEC: btest-diff-cut -m modbus.log
# @TEST-EXEC: btest-diff-cut -m uid name weird.log
# @TEST-EXEC: test ! -e analyzer.log

@load base/protocols/modbus
@load base/frameworks/notice/weird
@load base/frameworks/analyzer/logging
