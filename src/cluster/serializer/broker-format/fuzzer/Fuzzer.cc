// See the file "COPYING" in the main distribution directory for copyright.
#include <memory>

#include "zeek/cluster/Event.h"
#include "zeek/cluster/Serializer.h"
#include "zeek/cluster/serializer/broker-format/Serializer.h"
#include "zeek/util-types.h"
#include "zeek/zeek-setup.h"

//
// Fuzz Broker Bin V1 deserialization.
//

static std::unique_ptr<zeek::cluster::EventSerializer> serializer;
size_t success = 0;
size_t fail = 0;

using zeek::cluster::format::broker::bin::v1::detail::BrokerFormatBinV1_Serializer;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    zeek::byte_buffer_span buf = zeek::byte_buffer_span(reinterpret_cast<const std::byte*>(data), size);
    auto result = serializer->UnserializeEvent(buf);
    if ( result.has_value() ) {
        ++success;
    }
    else
        ++fail;

    return 0;
}

extern "C" int LLVMFuzzerInitialize(int* argc, char*** argv) {
    zeek::Options options;
    options.bare_mode = true;
    options.deterministic_mode = true;
    options.ignore_checksums = true;
    options.abort_on_scripting_errors = true;
    options.dns_mode = zeek::detail::DNS_MgrMode::DNS_FAKE;
    options.scripts_to_load.emplace_back("misc/loaded-scripts");
    options.script_options_to_set.emplace_back("Log::default_writer=Log::WRITER_NONE");

    zeek::detail::setup(1, *argv, &options);

    serializer = std::make_unique<BrokerFormatBinV1_Serializer>();
    return 0;
}
