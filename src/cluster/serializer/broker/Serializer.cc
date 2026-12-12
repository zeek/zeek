// See the file "COPYING" in the main distribution directory for copyright.

#include "zeek/cluster/serializer/broker/Serializer.h"

#include <cinttypes>
#include <optional>

#include "zeek/DebugLogger.h"
#include "zeek/Desc.h"
#include "zeek/Event.h"
#include "zeek/EventRegistry.h"
#include "zeek/Func.h"
#include "zeek/Reporter.h"
#include "zeek/Type.h"
#include "zeek/broker/Data.h"
#include "zeek/cluster/Event.h"

#include "broker/data_envelope.hh"
#include "broker/error.hh"
#include "broker/format/json.hh"
#include "broker/zeek.hh"

#include "zeek/3rdparty/doctest.h"

using namespace zeek::cluster;

zeek::detail::EventMetadataVectorPtr detail::metadata_vector_from_broker_event(const broker::zeek::Event& ev) {
    const auto& broker_meta = ev.metadata();
    if ( broker_meta.empty() )
        return nullptr;

    auto meta = std::make_unique<zeek::detail::EventMetadataVector>();
    meta->reserve(broker_meta.size());

    for ( const auto& [id, v] : broker_meta ) {
        const auto* desc = zeek::event_registry->LookupMetadata(id);
        if ( ! desc ) {
            DBG_LOG(DBG_BROKER, "Ignoring event metadata %" PRId64 " value=%s", id,
                    broker::to_string(v.to_data()).c_str());
            continue;
        }

        auto d = v.to_data();
        auto val = zeek::Broker::detail::data_to_val(d, desc->Type().get());
        if ( ! val ) {
            zeek::reporter->Error("failure converting metadata '%s' to type %s", broker::to_string(v.to_data()).c_str(),
                                  obj_desc(desc->Type()).c_str());
            continue;
        }

        meta->emplace_back(id, val);
    }

    return meta;
}

std::optional<broker::zeek::Event> detail::to_broker_event(const zeek::cluster::Event& ev) {
    broker::vector xs;
    xs.reserve(ev.Args().size());

    for ( const auto& a : ev.Args() ) {
        if ( auto res = zeek::Broker::detail::val_to_data(a.get(), /*unwrap_broker_data=*/true) )
            xs.emplace_back(std::move(res.value()));
        else
            return std::nullopt;
    }

    // Convert metadata from the cluster::detail::Event event to broker's event metadata format.
    if ( const auto* meta = ev.Metadata(); meta != nullptr ) {
        broker::vector broker_meta;
        broker_meta.reserve(meta->size());

        for ( const auto& m : *meta ) {
            if ( auto res = zeek::Broker::detail::val_to_data(m.Val().get()); res.has_value() ) {
                broker::vector entry{static_cast<broker::count>(m.Id()), res.value()};
                broker_meta.emplace_back(std::move(entry));
            }
            else {
                // Just for sanity - we should never get here.
                zeek::reporter->Error("failure converting metadata '%s' to broker data",
                                      obj_desc_short(m.Val()).c_str());
            }
        }

        return broker::zeek::Event(ev.HandlerName(), xs, broker_meta);
    }

    return broker::zeek::Event(ev.HandlerName(), xs);
}

std::optional<zeek::cluster::Event> detail::to_zeek_event(const broker::zeek::Event& ev) {
    // The event may come from an untrusted source: Check its structure before
    // accessing any of its fields or metadata.
    if ( ! ev.valid() ) {
        zeek::reporter->Warning("received invalid broker Event: %s", broker::to_string(ev.as_data()).c_str());
        return std::nullopt;
    }

    auto&& name = ev.name();
    auto&& args = ev.args();

    zeek::Args vl;
    zeek::EventHandlerPtr handler = zeek::event_registry->Lookup(name);
    if ( handler == nullptr ) {
        zeek::reporter->Error("Failed to lookup handler for '%s'", std::string(name).c_str());
        return std::nullopt;
    }

    const auto& arg_types = handler->GetFunc()->GetType()->ParamList()->GetTypes();

    if ( arg_types.size() != args.size() ) {
        std::string event_name(name);
        zeek::reporter->Error("Unserialize error '%s' arg_types.size()=%zu and args.size()=%zu", event_name.c_str(),
                              arg_types.size(), args.size());

        return std::nullopt;
    }

    for ( size_t i = 0; i < args.size(); ++i ) {
        const auto& expected_type = arg_types[i];
        auto arg = args[i].to_data();
        // XXX: data_to_val() uses Broker::Data for `any` type parameters, exposing
        //      Broker::Data to the script-layer even if Broker isn't used.
        //
        //      This might be part of the API, but seems we could also use the concrete
        //      Val type if the serializer encodes that information in the message.
        auto val = zeek::Broker::detail::data_to_val(arg, expected_type.get());
        if ( val )
            vl.emplace_back(std::move(val));
        else {
            std::string event_name(name);
            auto got_type = args[i].get_type_name();
            std::string argstr = broker::to_string(arg);
            zeek::reporter
                ->Error("Unserialize error for event '%s': broker value '%s' type '%s' to Zeek type '%s' failed",
                        event_name.c_str(), argstr.c_str(), got_type, obj_desc(expected_type.get()).c_str());

            return std::nullopt;
        }
    }

    auto meta = cluster::detail::metadata_vector_from_broker_event(ev);
    return zeek::cluster::Event{handler, std::move(vl), std::move(meta)};
}

bool detail::BrokerBinV1_Serializer::SerializeEvent(byte_buffer& buf, const zeek::cluster::Event& event) {
    auto ev = to_broker_event(event);
    if ( ! ev )
        return false;

    // The produced broker::zeek::Event is already in bin::v1 format after
    // constructing it, so we can take the raw bytes directly rather than
    // going through encode() again.
    //
    // broker::format::bin::v1::encode(ev->move_data(), std::back_inserter(buf));
    assert(ev->raw()->shared_envelope() != nullptr);
    auto [raw, size] = ev->raw().shared_envelope()->raw_bytes();
    buf.insert(buf.begin(), raw, raw + size);
    return true;
}

std::optional<zeek::cluster::Event> detail::BrokerBinV1_Serializer::UnserializeEvent(byte_buffer_span buf) {
    auto r = broker::data_envelope::deserialize(broker::endpoint_id::nil(), broker::endpoint_id::nil(), 0, "",
                                                buf.data(), buf.size());
    if ( ! r )
        return std::nullopt;

    broker::zeek::Event ev(*r);
    return to_zeek_event(ev);
}


// Convert char to std::byte during push_back() so that
// we don't need to copy from std::vector<char> to a
// std::vector<std::byte> when rendering JSON.
template<typename T>
struct PushBackAdapter {
    explicit PushBackAdapter(T& c) : container(&c) {}
    using value_type = char;

    void push_back(char c) { container->push_back(static_cast<std::byte>(c)); }

    T* container;
};


bool detail::BrokerJsonV1_Serializer::SerializeEvent(byte_buffer& buf, const zeek::cluster::Event& event) {
    auto ev = to_broker_event(event);
    if ( ! ev )
        return false;

    auto push_back_adapter = PushBackAdapter(buf);
    broker::format::json::v1::encode(ev->move_data(), std::back_inserter(push_back_adapter));
    return true;
}

std::optional<zeek::cluster::Event> detail::BrokerJsonV1_Serializer::UnserializeEvent(byte_buffer_span buf) {
    broker::variant res;
    auto err =
        broker::format::json::v1::decode(std::string_view{reinterpret_cast<const char*>(buf.data()), buf.size()}, res);
    if ( err ) {
        zeek::reporter->Error("Decode error for JSON payload: '%s'",
                              err.message() ? err.message()->c_str() : "unknown");
        return std::nullopt;
    }

    broker::zeek::Event ev(std::move(res));
    return to_zeek_event(ev);
}

TEST_SUITE_BEGIN("cluster serializer broker");

TEST_CASE("roundtrip") {
    auto* handler = zeek::event_registry->Lookup("Supervisor::node_status");
    zeek::cluster::Event e{handler, zeek::Args{zeek::make_intrusive<zeek::StringVal>("TEST"), zeek::val_mgr->Count(42)},
                           nullptr};

    // Register network timestamp metadata. This is idempotent.
    auto nts = zeek::id::find_val<zeek::EnumVal>("EventMetadata::NETWORK_TIMESTAMP");
    REQUIRE(nts);
    bool registered = zeek::event_registry->RegisterMetadata(nts, zeek::base_type(zeek::TYPE_TIME));
    REQUIRE(registered);

    // Add network timestamp metadata to the event. In previous Zeek versions this happened magically under the hood.
    bool added = e.AddMetadata(nts, zeek::make_intrusive<zeek::TimeVal>(0.0));
    REQUIRE(added);

    zeek::byte_buffer buf;

    SUBCASE("json") {
        detail::BrokerJsonV1_Serializer serializer;
        std::string expected =
            R"({"@data-type":"vector","data":[{"@data-type":"count","data":1},{"@data-type":"count","data":1},{"@data-type":"vector","data":[{"@data-type":"string","data":"Supervisor::node_status"},{"@data-type":"vector","data":[{"@data-type":"string","data":"TEST"},{"@data-type":"count","data":42}]},{"@data-type":"vector","data":[{"@data-type":"vector","data":[{"@data-type":"count","data":1},{"@data-type":"timestamp","data":"1970-01-01T00:00:00.000"}]}]}]}]})";

        serializer.SerializeEvent(buf, e);

        CHECK_EQ(expected, std::string{reinterpret_cast<char*>(buf.data()), buf.size()});

        auto result = serializer.UnserializeEvent(buf);
        REQUIRE(result);
        CHECK_EQ(result->Handler(), handler);
        CHECK_EQ(result->HandlerName(), "Supervisor::node_status");
        CHECK_EQ(result->Args().size(), 2u);
        REQUIRE(result->Metadata());
        CHECK_EQ(result->Metadata()->size(), 1u);
    }

    SUBCASE("binary") {
        detail::BrokerBinV1_Serializer serializer;
        unsigned char expected_bytes[] = {0x0e, 0x03, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x00,
                                          0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x0e, 0x03, 0x05, 0x17, 0x53, 0x75,
                                          0x70, 0x65, 0x72, 0x76, 0x69, 0x73, 0x6f, 0x72, 0x3a, 0x3a, 0x6e, 0x6f, 0x64,
                                          0x65, 0x5f, 0x73, 0x74, 0x61, 0x74, 0x75, 0x73, 0x0e, 0x02, 0x05, 0x04, 0x54,
                                          0x45, 0x53, 0x54, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x2a, 0x0e,
                                          0x01, 0x0e, 0x02, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x09,
                                          0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
        std::byte* p = reinterpret_cast<std::byte*>(&expected_bytes[0]);
        zeek::byte_buffer expected{p, p + sizeof(expected_bytes)};

        serializer.SerializeEvent(buf, e);

        CHECK_EQ(expected, buf);

        auto result = serializer.UnserializeEvent(buf);
        REQUIRE(result);
        CHECK_EQ(result->Handler(), handler);
        CHECK_EQ(result->HandlerName(), "Supervisor::node_status");
        CHECK_EQ(result->Args().size(), 2u);
        REQUIRE(result->Metadata());
        CHECK_EQ(result->Metadata()->size(), 1u);
    }
}

TEST_CASE("invalid events") {
    auto* handler = zeek::event_registry->Lookup("Supervisor::node_status");
    REQUIRE(handler);

    const broker::vector args{std::string{"TEST"}, broker::count{42}};

    SUBCASE("binary") {
        detail::BrokerBinV1_Serializer serializer;

        // Broker does not stop us from building events with arbitrary metadata.
        auto list = [](std::initializer_list<broker::data> xs) { return broker::data{broker::vector(xs)}; };
        auto unserialize = [&](std::initializer_list<broker::data> meta) {
            broker::zeek::Event ev("Supervisor::node_status", args, broker::vector(meta));
            auto [raw, size] = ev.raw().shared_envelope()->raw_bytes();
            return serializer.UnserializeEvent({reinterpret_cast<const std::byte*>(raw), size});
        };

        const broker::data one{broker::count{1}};
        const broker::data two{broker::count{2}};
        const broker::data ts{broker::timestamp{}};

        // Metadata entries are [count, value] pairs.
        CHECK(unserialize({}));
        CHECK(unserialize({list({one, ts})}));

        CHECK_FALSE(unserialize({one}));
        CHECK_FALSE(unserialize({list({})}));
        CHECK_FALSE(unserialize({list({one})}));
        CHECK_FALSE(unserialize({list({one, ts, ts})}));
        CHECK_FALSE(unserialize({list({broker::data{std::string{"1"}}, ts})}));
        CHECK_FALSE(unserialize({list({one, two})}));
        CHECK_FALSE(unserialize({list({one, ts}), one}));
    }

    SUBCASE("json") {
        detail::BrokerJsonV1_Serializer serializer;

        auto unserialize = [&](const std::string& event_fields) {
            std::string json =
                R"({"@data-type":"vector","data":[{"@data-type":"count","data":1},{"@data-type":"count","data":1},{"@data-type":"vector","data":[)" +
                event_fields + "]}]}";
            return serializer.UnserializeEvent({reinterpret_cast<const std::byte*>(json.data()), json.size()});
        };

        const std::string name = R"({"@data-type":"string","data":"Supervisor::node_status"})";
        const std::string args_json =
            R"({"@data-type":"vector","data":[{"@data-type":"string","data":"TEST"},{"@data-type":"count","data":42}]})";
        const std::string count1 = R"({"@data-type":"count","data":1})";
        const std::string ts = R"({"@data-type":"timestamp","data":"1970-01-01T00:00:00.000"})";
        auto vec = [](const std::string& elements) { return R"({"@data-type":"vector","data":[)" + elements + "]}"; };
        auto with_meta = [&](const std::string& meta) { return name + "," + args_json + "," + meta; };

        CHECK(unserialize(name + "," + args_json));
        CHECK(unserialize(with_meta(vec(vec(count1 + "," + ts)))));
        CHECK(unserialize(with_meta(vec(""))));

        // Metadata that is not a list of [count, value] pairs.
        CHECK_FALSE(unserialize(with_meta(count1)));
        CHECK_FALSE(unserialize(with_meta(vec(count1))));
        CHECK_FALSE(unserialize(with_meta(vec(vec("")))));
        CHECK_FALSE(unserialize(with_meta(vec(vec(count1)))));
        CHECK_FALSE(unserialize(with_meta(vec(vec(count1 + "," + ts + "," + ts)))));
        CHECK_FALSE(unserialize(with_meta(vec(vec(ts + "," + ts)))));
        CHECK_FALSE(unserialize(with_meta(vec(vec(count1 + "," + count1)))));
        CHECK_FALSE(unserialize(with_meta(vec(vec(count1 + "," + ts) + "," + count1))));

        // Event fields of the wrong type.
        CHECK_FALSE(unserialize(count1 + "," + args_json));
        CHECK_FALSE(unserialize(name + "," + count1));
        CHECK_FALSE(unserialize(name));
    }
}
TEST_SUITE_END();
