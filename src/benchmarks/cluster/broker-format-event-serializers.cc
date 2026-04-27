// See the file "COPYING" in the main distribution directory for copyright.

#include <benchmark/benchmark.h>

#include "zeek/Event.h"
#include "zeek/EventHandler.h"
#include "zeek/EventRegistry.h"
#include "zeek/ID.h"
#include "zeek/IntrusivePtr.h"
#include "zeek/Reporter.h"
#include "zeek/Type.h"
#include "zeek/Val.h"
#include "zeek/cluster/Event.h"
#include "zeek/cluster/serializer/broker-format/Serializer.h"
#include "zeek/cluster/serializer/broker/Serializer.h"
#include "zeek/util-types.h"
#include "zeek/zeek-setup.h"


namespace {

// Using the broker library
using zeek::cluster::detail::BrokerBinV1_Serializer;

// The broker-format re-implementation.
using zeek::cluster::format::broker::bin::v1::detail::BrokerFormatBinV1_Serializer;

zeek::cluster::Event make_event_node_up() {
    auto eh = zeek::event_registry->Lookup("Cluster::node_up");

    zeek::Args args = {zeek::make_intrusive<zeek::StringVal>("worker-1"),
                       zeek::make_intrusive<zeek::StringVal>("ff8b006a-2df7-4161-9fc2-55a421fec9c7")};

    zeek::cluster::Event ev{eh, std::move(args), {}};
    return ev;
}

zeek::byte_buffer_span get_serialized_node_up() {
    static const char buf[] =
        "\016\003\002\000\000\000\000\000\000\000\001\002\000\000\000\000\000\000\000\001\016\002\005\020Cluster::node_"
        "up\016\002\005\010worker-1\005$ff8b006a-2df7-4161-9fc2-55a421fec9c7";

    return std::span{reinterpret_cast<const std::byte*>(buf), sizeof(buf) - 1};
}


void BrokerFormat_Serialize_NodeUp(benchmark::State& state) {
    BrokerFormatBinV1_Serializer serializer;
    zeek::cluster::Event ev = make_event_node_up();

    for ( auto _ : state ) {
        zeek::byte_buffer buf;
        auto result = serializer.SerializeEvent(buf, ev);
        benchmark::DoNotOptimize(result);
        benchmark::DoNotOptimize(buf.data());
        if ( ! result || buf.empty() )
            abort();
    }
}

void Broker_Serialize_NodeUp(benchmark::State& state) {
    BrokerBinV1_Serializer serializer;
    zeek::cluster::Event ev = make_event_node_up();


    for ( auto _ : state ) {
        zeek::byte_buffer buf;
        auto result = serializer.SerializeEvent(buf, ev);
        benchmark::DoNotOptimize(result);
        benchmark::DoNotOptimize(buf.data());
        if ( ! result || buf.empty() )
            abort();
    }
}

BENCHMARK(BrokerFormat_Serialize_NodeUp);
BENCHMARK(Broker_Serialize_NodeUp);

void BrokerFormat_Unserialize_NodeUp(benchmark::State& state) {
    BrokerFormatBinV1_Serializer serializer;

    zeek::byte_buffer_span orig_span = get_serialized_node_up();

    for ( auto _ : state ) {
        auto result = serializer.UnserializeEvent(zeek::byte_buffer_span{orig_span});
        benchmark::DoNotOptimize(result);
        if ( ! result )
            abort();
    }
}

void Broker_Unserialize_NodeUp(benchmark::State& state) {
    BrokerBinV1_Serializer serializer;

    zeek::byte_buffer_span orig_span = get_serialized_node_up();

    for ( auto _ : state ) {
        auto result = serializer.UnserializeEvent(zeek::byte_buffer_span{orig_span});
        benchmark::DoNotOptimize(result);
        if ( ! result )
            abort();
    }
}


BENCHMARK(BrokerFormat_Unserialize_NodeUp);
BENCHMARK(Broker_Unserialize_NodeUp);


/**
 * Create Cluster::table_change_infos() event by hand. This is used
 * by &publish_on_change internally and relatively complex. Two record
 * vals with nested vectors and values.
 */
zeek::cluster::Event make_table_change_infos() {
    auto event_handler = zeek::event_registry->Lookup("Cluster::table_change_infos");
    auto header_type = zeek::id::find_type<zeek::RecordType>("Cluster::TableChangeHeader");
    auto info_type = zeek::id::find_type<zeek::RecordType>("Cluster::TableChangeInfo");
    auto infos_type = zeek::id::find_type<zeek::VectorType>("Cluster::TableChangeInfos");
    auto any_vec_type = zeek::id::find_type<zeek::VectorType>("any_vec");

    // Cluster::TableChangeHeader
    auto header = zeek::make_intrusive<zeek::RecordVal>(header_type);
    header->Assign(0, zeek::make_intrusive<zeek::StringVal>("Test::table_identifier")); // id
    header->AssignTime(1, 1796299720);                                                  // ts
    header->Assign(2, zeek::make_intrusive<zeek::StringVal>("ff8b006a-2df7-4161-9fc2-55a421fec9c7"));

    // Cluster::TableChangeInfos, single entry
    auto infos = zeek::make_intrusive<zeek::VectorVal>(infos_type);
    auto info1 = zeek::make_intrusive<zeek::RecordVal>(info_type);
    info1->Assign(0, 0);              // change enum
    info1->AssignTime(1, 1796299720); // ts
    auto index1 = zeek::make_intrusive<zeek::VectorVal>(any_vec_type);
    index1->Append(zeek::val_mgr->Count(42));
    index1->Append(zeek::val_mgr->Count(4711));
    info1->Assign(2, index1);                                                 // change
    info1->Assign(3, zeek::make_intrusive<zeek::StringVal>("42-4711-value")); // value

    auto info2 = zeek::make_intrusive<zeek::RecordVal>(info_type);
    info2->Assign(0, 1);              // change enum
    info2->AssignTime(1, 1796299721); // ts
    auto index2 = zeek::make_intrusive<zeek::VectorVal>(any_vec_type);
    index2->Append(zeek::val_mgr->Count(4711));
    index2->Append(zeek::val_mgr->Count(42));
    info2->Assign(2, index2);                                                 // change
    info2->Assign(3, zeek::make_intrusive<zeek::StringVal>("4711-42-value")); // value

    infos->Append(info1);
    infos->Append(info2);

    zeek::Args args = {header, infos};
    zeek::cluster::Event ev{event_handler, std::move(args), {}};
    return ev;
}

zeek::byte_buffer_span get_serialized_table_change_infos() {
    static const char buf[] =
        "\016\003\002\000\000\000\000\000\000\000\001\002\000\000\000\000\000\000\000\001\016\002\005\033Cluster::"
        "table_change_infos\016\002\016\003\005\026Test::table_identifier\011\030\355\275\024\000\273\320\000\005$"
        "ff8b006a-2df7-4161-9fc2-55a421fec9c7\016\002\016\005\013\021TABLE_ELEMENT_"
        "NEW\011\030\355\275\024\000\273\320\000\016\002\002\000\000\000\000\000\000\000*"
        "\002\000\000\000\000\000\000\022g\005\01542-4711-value\000\016\005\013\025TABLE_ELEMENT_"
        "CHANGED\011\030\355\275\024<"
        "V\232\000\016\002\002\000\000\000\000\000\000\022g\002\000\000\000\000\000\000\000*\005\0154711-42-value\000";

    return std::span{reinterpret_cast<const std::byte*>(buf), sizeof(buf) - 1};
}

void BrokerFormat_Serialize_TableChangeInfos(benchmark::State& state) {
    BrokerFormatBinV1_Serializer serializer;
    zeek::cluster::Event ev = make_table_change_infos();


    for ( auto _ : state ) {
        zeek::byte_buffer buf;
        auto result = serializer.SerializeEvent(buf, ev);
        benchmark::DoNotOptimize(result);
        benchmark::DoNotOptimize(buf.data());
        if ( ! result || buf.empty() )
            abort();
    }
}

void Broker_Serialize_TableChangeInfos(benchmark::State& state) {
    BrokerBinV1_Serializer serializer;
    zeek::cluster::Event ev = make_table_change_infos();

    for ( auto _ : state ) {
        zeek::byte_buffer buf;
        auto result = serializer.SerializeEvent(buf, ev);
        benchmark::DoNotOptimize(result);
        benchmark::DoNotOptimize(buf.data());
        if ( ! result || buf.empty() )
            abort();
    }
}

BENCHMARK(BrokerFormat_Serialize_TableChangeInfos);
BENCHMARK(Broker_Serialize_TableChangeInfos);

void BrokerFormat_Unserialize_TableChangeInfos(benchmark::State& state) {
    BrokerFormatBinV1_Serializer serializer;

    zeek::byte_buffer_span orig_span = get_serialized_table_change_infos();

    for ( auto _ : state ) {
        auto result = serializer.UnserializeEvent(zeek::byte_buffer_span{orig_span});
        benchmark::DoNotOptimize(result);
        if ( ! result )
            abort();
    }
}

void Broker_Unserialize_TableChangeInfos(benchmark::State& state) {
    BrokerBinV1_Serializer serializer;

    zeek::byte_buffer_span orig_span = get_serialized_table_change_infos();

    for ( auto _ : state ) {
        auto result = serializer.UnserializeEvent(zeek::byte_buffer_span{orig_span});
        benchmark::DoNotOptimize(result);
        if ( ! result )
            abort();
    }
}

BENCHMARK(BrokerFormat_Unserialize_TableChangeInfos);
BENCHMARK(Broker_Unserialize_TableChangeInfos);

void selftest() {
    BrokerFormatBinV1_Serializer serializer;
    BrokerBinV1_Serializer broker_serializer;
    zeek::cluster::Event nu_ev = make_event_node_up();
    zeek::cluster::Event tci_ev = make_table_change_infos();
    zeek::byte_buffer buf;
    zeek::byte_buffer broker_buf;

    auto expected_nu_span = get_serialized_node_up();
    zeek::byte_buffer expected_nu = {expected_nu_span.begin(), expected_nu_span.end()};

    auto expected_tci_span = get_serialized_table_change_infos();
    zeek::byte_buffer expected_tci = {expected_tci_span.begin(), expected_tci_span.end()};

    // Check Cluster::node_up()
    serializer.SerializeEvent(buf, nu_ev);
    broker_serializer.SerializeEvent(broker_buf, nu_ev);

    if ( buf != expected_nu ) {
        fprintf(stderr, "node_up() buf wrongly serialized?\n");
        abort();
    }
    if ( buf != broker_buf ) {
        fprintf(stderr, "node_up() buf and broker_buf differ?\n");
        abort();
    }

    // Check Cluster::table_change_infos();
    buf.clear();
    broker_buf.clear();
    serializer.SerializeEvent(buf, tci_ev);
    broker_serializer.SerializeEvent(broker_buf, tci_ev);

    if ( buf != expected_tci ) {
        fprintf(stderr, "TableChangeInfos buf wrongly serialized?\n");
        abort();
    }
    if ( buf != broker_buf ) {
        fprintf(stderr, "TableChangeInfos buf and broker_buf differ?\n");
        abort();
    }
}

} // namespace

int main(int argc, char** argv) {
    zeek::Options options;
    options.bare_mode = true;
    options.deterministic_mode = true;
    options.ignore_checksums = true;
    options.abort_on_scripting_errors = true;
    options.dns_mode = zeek::detail::DNS_MgrMode::DNS_FAKE;
    options.script_options_to_set.emplace_back("Log::default_writer=Log::WRITER_NONE");
    zeek::detail::setup(1, argv, &options);

    selftest();

    ::benchmark::Initialize(&argc, argv);
    if ( ::benchmark::ReportUnrecognizedArguments(argc, argv) )
        return 1;
    ::benchmark::RunSpecifiedBenchmarks();

    return 0;
}
