# @TEST-DOC: Capture a chunked HTTP body!
#
# @TEST-EXEC: zeek -b -Cr $TRACES/http/zeek-logo-chunked-8000.pcap %INPUT
#
# @TEST-EXEC: btest-diff-cut -m http.log
# @TEST-EXEC: btest-diff-cut -m files.log
# @TEST-EXEC: btest-diff --binary extract_files/body-1

@load base/protocols/http
@load base/files/extract
@load base/frameworks/notice/weird
@load frameworks/files/hash-all-files

redef HTTP::enable_full_body_file_analysis = T;

event file_over_new_connection(f: fa_file, c: connection, is_orig: bool)
	{
	if ( ! is_orig && c?$http && c$http?$resp_body_fuid && f$id == c$http$resp_body_fuid )
		Files::add_analyzer(f, Files::ANALYZER_EXTRACT,
		                    [$extract_filename=fmt("body-%d", c$http$trans_depth)]);
	}
