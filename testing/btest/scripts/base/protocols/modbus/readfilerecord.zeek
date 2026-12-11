# @TEST-DOC: Ensure that handling of ReadFileRecord reqeusts and responses work
#
# @TEST-EXEC: zeek -C -r $TRACES/modbus/pac3220-fc20.pcap
# @TEST-EXEC: btest-diff-cut -m modbus.log
# @TEST-EXEC: test ! -f analyzer.log
