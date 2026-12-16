// See the file "COPYING" in the main distribution directory for copyright.

// Input framework fuzzer.
//
// Feeds fuzzed file contents through the input framework into tables/sets,
// one variant per built-in reader (raw, ascii, binary, config, sqlite,
// benchmark). The fuzz input layout is:
//
//   byte 0: variant selector (see switch below)
//   bytes 1..: the content written to the temporary input file
//
// Lifecycle: each variant's stream is created ONCE (lazily) and kept for the
// lifetime of the process. Subsequent iterations rewrite the variant's input
// file and call Manager::ForceUpdate(), which asynchronously re-reads the
// file through the still-running reader thread. This keeps threads and file
// descriptors bounded (a stream-per-iteration design exhausts the process FD
// limit because reader MsgThreads are only reaped at termination), while
// still driving DoOpen/DoClose-free steady-state reading of arbitrary file
// content. The pump uses only public APIs (FindReadySources + Process +
// event_mgr.Drain), the same pattern as RunState's main loop.

#include <cstdio>
#include <cstring>
#include <unistd.h>

#include "zeek/Event.h"
#include "zeek/ID.h"
#include "zeek/RunState.h"
#include "zeek/Type.h"
#include "zeek/Val.h"
#include "zeek/input/Manager.h"
#include "zeek/input/input.bif.h"
#include "zeek/iosource/Manager.h"
#include "zeek/iosource/IOSource.h"
#include "zeek/util.h"
#include "zeek/fuzzers/fuzzer-setup.h"

using namespace zeek;

static int g_iteration = 0;
static std::string g_paths[8];
static bool g_ready[8] = {};
static std::string g_names[8];
static TableValPtr g_dests[8];

static RecordTypePtr make_record_type(const type_decl_list& fields) {
    // RecordType takes ownership of the list and its elements, so hand it a
    // deep copy (PList of raw TypeDecl pointers).
    auto* copy = new type_decl_list();
    for ( const auto* td : fields )
        copy->push_back(new TypeDecl(*td));
    return make_intrusive<RecordType>(copy);
}

static EnumValPtr find_enum(const char* name) {
    auto v = id::find_val<EnumVal>(name);
    if ( ! v )
        fprintf(stderr, "input-fuzzer: enum %s not found\n", name);
    return v;
}

static TableValPtr empty_config_table() {
    auto desc_rt = id::find_type<RecordType>("Input::TableDescription");
    auto config_type = cast_intrusive<TableType>(desc_rt->GetFieldType("config"));
    return make_intrusive<TableVal>(config_type);
}

static void pump(int rounds) {
    for ( int i = 0; i < rounds; ++i ) {
        zeek::iosource::Manager::ReadySources ready;
        zeek::iosource_mgr->FindReadySources(&ready);

        for ( const auto& src : ready ) {
            auto* iosrc = src.src;
            if ( ! iosrc )
                continue;
            if ( iosrc->ImplementsProcessFd() && src.fd != -1 )
                iosrc->ProcessFd(src.fd, src.flags);
            else
                iosrc->Process();
        }

        zeek::event_mgr.Drain();
    }
}

static bool write_content(const std::string& path, const std::string& content) {
    FILE* f = fopen(path.c_str(), "wb");
    if ( ! f )
        return false;
    size_t n = content.empty() ? 0 : fwrite(content.data(), 1, content.size(), f);
    fclose(f);
    return n == content.size();
}

static TableValPtr make_destination(const TypeListPtr& indices, const TypePtr& yield) {
    auto tt = make_intrusive<TableType>(indices, yield);
    return make_intrusive<TableVal>(tt);
}

static const char* reader_for(uint8_t variant) {
    switch ( variant ) {
        case 2: case 3: return "Input::READER_ASCII";
        case 4: return "Input::READER_CONFIG";
        case 5: return "Input::READER_SQLITE";
        case 6: return "Input::READER_BINARY";
        case 7: return "Input::READER_BENCHMARK";
        default: return "Input::READER_RAW";
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if ( size < 2 || size > 1024 * 1024 )
        return 0;

    uint8_t variant = data[0] % 8;
    std::string content(reinterpret_cast<const char*>(data) + 1, size - 1);

    auto desc_rt = id::find_type<RecordType>("Input::TableDescription");
    if ( ! desc_rt )
        return 0;

    if ( g_paths[variant].empty() ) {
        g_paths[variant] = util::fmt("/tmp/zeek-input-fuzz-%d-v%d.tbl", getpid(), variant);
        g_names[variant] = util::fmt("fuzz-stream-v%d", variant);
    }

    if ( ! write_content(g_paths[variant], content) )
        return 0;

    if ( g_ready[variant] ) {
        // Steady state: same stream, re-read the rewritten file. Clear the
        // destination table first so accumulated entries cannot grow the
        // process without bound across iterations.
        if ( g_dests[variant] )
            g_dests[variant]->RemoveAll();
        if ( ! zeek::input_mgr->ForceUpdate(g_names[variant]) )
            return 0;
    }
    else {
        // First use of this variant: create the stream.
        auto desc = make_intrusive<RecordVal>(desc_rt);
        auto str = new TypeDecl(util::copy_string("a"), zeek::base_type(TYPE_STRING));
        type_decl_list idx_fields;
        idx_fields.push_back(str);

        switch ( variant ) {
            case 1:
            case 3:
            case 6: {
                if ( variant == 3 )
                    idx_fields.push_back(new TypeDecl(util::copy_string("n"), zeek::base_type(TYPE_COUNT)));

                auto idx_rt = make_record_type(idx_fields);
                auto val_rt = make_record_type(idx_fields);

                auto indices = make_intrusive<TypeList>();
                for ( size_t i = 0; i < idx_fields.size(); ++i )
                    indices->Append(idx_fields[i]->type);

                // make_record_type deep-copies and indices holds refs; free originals.
                for ( auto* td : idx_fields )
                    delete td;

                auto destination = make_destination(indices, val_rt);

                desc->Assign(desc_rt->FieldOffset("destination"), destination);
                g_dests[variant] = destination;
                desc->Assign(desc_rt->FieldOffset("idx"), make_intrusive<TypeVal>(idx_rt, true));
                desc->Assign(desc_rt->FieldOffset("val"), make_intrusive<TypeVal>(val_rt, true));
                desc->Assign(desc_rt->FieldOffset("want_record"), val_mgr->True());
                break;
            }

            default: {
                auto idx_rt = make_record_type(idx_fields);
                // make_record_type deep-copies; free our originals.
                for ( auto* td : idx_fields )
                    delete td;

                auto indices = make_intrusive<TypeList>();
                indices->Append(zeek::base_type(TYPE_STRING));

                auto destination = make_destination(indices, nullptr);

                desc->Assign(desc_rt->FieldOffset("destination"), destination);
                g_dests[variant] = destination;
                desc->Assign(desc_rt->FieldOffset("idx"), make_intrusive<TypeVal>(idx_rt, true));
                desc->Assign(desc_rt->FieldOffset("want_record"), val_mgr->False());
                break;
            }
        }

        auto reader_val = find_enum(reader_for(variant));
        auto mode_val = find_enum("Input::MANUAL");
        if ( ! reader_val || ! mode_val )
            return 0;

        desc->Assign(desc_rt->FieldOffset("source"), make_intrusive<StringVal>(g_paths[variant]));
        desc->Assign(desc_rt->FieldOffset("name"), make_intrusive<StringVal>(g_names[variant]));
        desc->Assign(desc_rt->FieldOffset("reader"), reader_val);
        desc->Assign(desc_rt->FieldOffset("mode"), mode_val);
        desc->Assign(desc_rt->FieldOffset("config"), empty_config_table());

        zeek::input_mgr->CreateTableStream(desc.get());
        g_ready[variant] = true;
    }

    // Pump the dispatch loop so the reader thread's messages are processed.
    pump(20);

    zeek::detail::fuzzer_cleanup_one_input();
    return 0;
}
