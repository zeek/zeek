# @TEST-EXEC: zeek -b -Cr $TRACES/http/multipart.pcap %INPUT
#
# @TEST-EXEC: btest-diff-cut -m http.log
# @TEST-EXEC: btest-diff-cut -m files.log
#
# @TEST-EXEC: btest-diff ./extract_files/body-orig-1
# @TEST-EXEC: btest-diff ./extract_files/body-resp-1

@load base/protocols/http
@load base/files/extract
@load base/frameworks/notice/weird
@load frameworks/files/hash-all-files

redef HTTP::enable_full_body_file_analysis = T;

event file_over_new_connection(f: fa_file, c: connection, is_orig: bool)
	{
	local http = c$http;

	if ( http?$orig_body_fuid && f$id == http$orig_body_fuid )
		Files::add_analyzer(f, Files::ANALYZER_EXTRACT,
		                    [$extract_filename=fmt("body-orig-%d", http$trans_depth)]);

	if ( http?$resp_body_fuid && f$id == http$resp_body_fuid )
		Files::add_analyzer(f, Files::ANALYZER_EXTRACT,
		                    [$extract_filename=fmt("body-resp-%d", http$trans_depth)]);
	}
