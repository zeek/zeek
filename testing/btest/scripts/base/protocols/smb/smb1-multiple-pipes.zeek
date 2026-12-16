# @TEST-DOC: Verify SMB1 named-pipe transactions route each FID to its own DCE-RPC analyzer.
#
# @TEST-EXEC: zeek -b -r $TRACES/smb/smb1-multiple-pipes.pcap %INPUT
# @TEST-EXEC: btest-diff-cut -m uid service history conn.log
# @TEST-EXEC: btest-diff-cut -m named_pipe endpoint operation dce_rpc.log

@load base/protocols/conn
@load base/protocols/smb
@load base/protocols/dce-rpc
