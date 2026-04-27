// See the file "COPYING" in the main distribution directory for copyright.

#include "Plugin.h"

#include <memory>

#include "zeek/cluster/Component.h"
#include "zeek/cluster/serializer/broker-format/Serializer.h"

using namespace zeek::cluster;

namespace zeek::plugin::Broker_Format_Serializer {

using zeek::cluster::format::broker::bin::v1::detail::BrokerFormatBinV1_Serializer;

zeek::plugin::Configuration Plugin::Configure() {
    AddComponent(new EventSerializerComponent("BROKER_FORMAT_BIN_V1", []() -> std::unique_ptr<EventSerializer> {
        return std::make_unique<BrokerFormatBinV1_Serializer>();
    }));

    zeek::plugin::Configuration config;
    config.name = "Zeek::Broker_Format_Serializer";
    config.description = "Broker event serialization bin/v1 re-implemented in Zeek";
    return config;
}

Plugin plugin;

} // namespace zeek::plugin::Broker_Format_Serializer
