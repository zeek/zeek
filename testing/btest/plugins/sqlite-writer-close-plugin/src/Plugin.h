
#pragma once

#include "zeek/plugin/Plugin.h"

namespace btest::plugin::Testing_SQLiteOpenStatement {

class Plugin : public zeek::plugin::Plugin {
protected:
    void InitPostScript() override;
    void Done() override;

    // Overridden from plugin::Plugin.
    zeek::plugin::Configuration Configure() override;
};

extern Plugin plugin;

} // namespace btest::plugin::Testing_SQLiteOpenStatement
