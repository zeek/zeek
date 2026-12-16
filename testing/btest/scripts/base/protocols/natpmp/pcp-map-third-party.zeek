# @TEST-DOC: Test the Third Party option for PCP. The address in the option should end up as the internal address in the log.
#
# @TEST-REQUIRES: have-spicy
#
# @TEST-EXEC: zeek -r $TRACES/nat/pcp-map-third-party.pcap
# @TEST-EXEC: btest-diff-cut -m -d uid service conn.log
# @TEST-EXEC: btest-diff-cut -m nat-traversal.log
