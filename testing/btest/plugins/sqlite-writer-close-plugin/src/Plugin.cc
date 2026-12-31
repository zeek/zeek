
#include "Plugin.h"

#include "zeek/3rdparty/sqlite3.h"

namespace btest::plugin::Testing_SQLiteOpenStatement {
Plugin plugin;
}

using namespace btest::plugin::Testing_SQLiteOpenStatement;

namespace {

sqlite3_stmt* stmt = nullptr;

// SQLite runs this for every connection it opens. The statement stays open, so
// that the writer's sqlite3_close() returns SQLITE_BUSY.
int leave_statement_open(sqlite3* db, const char**, const struct sqlite3_api_routines*) {
    return sqlite3_prepare_v2(db, "SELECT 1", -1, &stmt, nullptr);
}

} // namespace

zeek::plugin::Configuration Plugin::Configure() {
    zeek::plugin::Configuration config;
    config.name = "Testing::SQLiteOpenStatement";
    config.description = "Makes closing SQLite connections fail";
    config.version.major = 1;
    config.version.minor = 0;
    config.version.patch = 0;
    return config;
}

void Plugin::InitPostScript() {
    zeek::plugin::Plugin::InitPostScript();
    sqlite3_auto_extension(reinterpret_cast<void (*)()>(leave_statement_open));
}

void Plugin::Done() {
    sqlite3_reset_auto_extension();

    // The writer is gone by now. Clean up the connection it couldn't close.
    sqlite3* db = sqlite3_db_handle(stmt);
    sqlite3_finalize(stmt);
    sqlite3_close(db);

    zeek::plugin::Plugin::Done();
}
