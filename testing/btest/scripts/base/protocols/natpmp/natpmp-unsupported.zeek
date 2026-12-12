# @TEST-DOC: Testing for various unsupported version/opcode scenarios via NATPMP.
#
# @TEST-REQUIRES: have-spicy
#
# @TEST-EXEC: zeek -r $TRACES/nat/natpmp-unsupported.pcap
# @TEST-EXEC: btest-diff-cut -m -d uid service conn.log
# @TEST-EXEC: btest-diff-cut -m nat-traversal.log
# @TEST-EXEC: btest-diff-cut -m weird.log
