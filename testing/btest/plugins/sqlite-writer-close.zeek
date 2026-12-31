# @TEST-DOC: The SQLite writer reports a failure to close its database, and stays quiet when closing works.
# @TEST-REQUIRES: has-writer Zeek::SQLiteWriter
# @TEST-GROUP: sqlite
#
# @TEST-EXEC: ${DIST}/auxil/zeek-aux/plugin-support/init-plugin -u . Testing SQLiteOpenStatement
# @TEST-EXEC: cp -r %DIR/sqlite-writer-close-plugin/* .
# @TEST-EXEC: ./configure --zeek-dist=${DIST} && make
# @TEST-EXEC: echo "== close works" >>output
# @TEST-EXEC: zeek -b %INPUT >>output 2>&1
# @TEST-EXEC: echo "== close fails" >>output
# @TEST-EXEC: ZEEK_PLUGIN_ACTIVATE="Testing::SQLiteOpenStatement" ZEEK_PLUGIN_PATH=$(pwd) zeek -b %INPUT >>output 2>&1
# @TEST-EXEC: btest-diff output

module Test;

export {
	redef enum Log::ID += { LOG };

	type Info: record {
		s: string &log;
	};
}

event zeek_init()
	{
	Log::create_stream(Test::LOG, [$columns=Info]);
	Log::remove_filter(Test::LOG, "default");
	Log::add_filter(Test::LOG, [$name="sqlite", $path="test", $writer=Log::WRITER_SQLITE,
	                            $config=table(["tablename"] = "test")]);
	Log::write(Test::LOG, [$s="hello"]);
	}
