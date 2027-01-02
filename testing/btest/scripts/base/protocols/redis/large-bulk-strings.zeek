# @TEST-DOC: Bulk strings over 1 MiB are truncated without losing track of commands and replies. Regression test for #6145.
#
# @TEST-REQUIRES: have-spicy
#
# @TEST-EXEC: zcat <$TRACES/redis/large-bulk-strings.pcap.gz | zeek -b -r - %INPUT
# @TEST-EXEC: btest-diff-cut -m cmd.name cmd.key cmd.value success reply.value redis.log
# @TEST-EXEC: btest-diff-cut -m name addl source weird.log
# @TEST-EXEC: test ! -f analyzer.log
#
# Lengths beyond the limit are not skipped.
# @TEST-EXEC: zcat <$TRACES/redis/large-bulk-strings.pcap.gz | zeek -b -r - %INPUT Redis::max_bulk_length=1048576
# @TEST-EXEC: mv weird.log weird-limit.log
# @TEST-EXEC: btest-diff-cut -m name addl source weird-limit.log

@load base/protocols/redis
@load base/frameworks/notice/weird
