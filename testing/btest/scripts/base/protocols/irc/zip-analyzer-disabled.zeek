# @TEST-DOC: Test processing a ZIP file over IRC when the ZIP analyzer is disabled
#
# When the ZIP analyzer is disabled any zipped commands won't be unzipped, which
# results in the IRC analyzer reporting an `irc_invalid_command` weird.
#
# @TEST-EXEC: zeek -b -r $TRACES/irc-zip-bomb.pcap %INPUT
# @TEST-EXEC: grep -q "irc_invalid_command" weird.log

@load base/protocols/irc
@load base/frameworks/notice/weird

event zeek_init()
	{
	Analyzer::disable_analyzer(Analyzer::ANALYZER_ZIP);
	}
