// See the file "COPYING" in the main distribution directory for copyright.

// SQLite storage backend fuzzer.
//
// Storage backends persist script data keyed by attacker-influenceable keys
// and re-read database files written by (possibly untrusted) prior processes;
// src/storage/backend/sqlite/SQLite.cc, src/storage/Backend.cc and the JSON
// serializer were all 0%-covered in production. This harness opens a store
// (in-memory or file-backed), drives a fuzzed sequence of put/get/erase/
// getall/size operations, and for file-backed mode closes and re-opens the
// same database file so the read/parse path over existing content runs.
//
// Input layout:
//   byte 0: 0 = ":memory:" database, 1 = temp file database (with reopen)
//   byte 1: 0 = string keys/values, 1 = count keys/values
//   byte 2: number of operations (1..8)
//   then per operation:
//     byte 0: 0=put 1=get 2=erase 3=getall 4=size
//     key:  u16 length + bytes (string) / u64 (count)
//     val:  u16 length + bytes (string) / u64 (count)   [put only]
//     byte: expiration selector (put only; 0 = none, else +1 hour)

#include <cstdio>
#include <cstring>
#include <unistd.h>

#include "zeek/ID.h"
#include "zeek/Trigger.h"
#include "zeek/Type.h"
#include "zeek/Val.h"
#include "zeek/storage/Backend.h"
#include "zeek/storage/Manager.h"
#include "zeek/storage/ReturnCode.h"
#include "zeek/util.h"
#include "zeek/fuzzers/fuzzer-setup.h"

using namespace zeek;

static int iteration = 0;

struct Reader {
    const uint8_t* p;
    const uint8_t* end;
    bool u8(uint8_t* v) {
        if ( p >= end )
            return false;
        *v = *p++;
        return true;
    }
    bool u16(uint16_t* v) {
        if ( end - p < 2 )
            return false;
        *v = static_cast<uint16_t>((p[0] << 8) | p[1]);
        p += 2;
        return true;
    }
    bool u64(uint64_t* v) {
        if ( end - p < 8 )
            return false;
        memcpy(v, p, 8);
        p += 8;
        return true;
    }
    bool bytes(uint16_t n, std::string* out) {
        if ( static_cast<size_t>(end - p) < n )
            return false;
        out->assign(reinterpret_cast<const char*>(p), n);
        p += n;
        return true;
    }
};

// Build the options record DoOpen() reads by field name:
//   { sqlite: { database_path, table_name, busy_timeout, pragma_timeout,
//               pragma_wait_on_busy, pragma_commands } }
// constructed structurally so the harness does not depend on the policy
// script that declares Storage::Backend::SQLite::Options.
static RecordValPtr make_options(const std::string& path) {
    auto pragma_tt = make_intrusive<TableType>(
        [&] {
            auto l = make_intrusive<TypeList>();
            l->Append(zeek::base_type(TYPE_STRING));
            return l;
        }(),
        zeek::base_type(TYPE_STRING));
    auto pragma_tv = make_intrusive<TableVal>(pragma_tt);

    type_decl_list sqlite_fields;
    sqlite_fields.push_back(new TypeDecl(util::copy_string("database_path"), zeek::base_type(TYPE_STRING)));
    sqlite_fields.push_back(new TypeDecl(util::copy_string("table_name"), zeek::base_type(TYPE_STRING)));
    sqlite_fields.push_back(new TypeDecl(util::copy_string("busy_timeout"), zeek::base_type(TYPE_INTERVAL)));
    sqlite_fields.push_back(new TypeDecl(util::copy_string("pragma_timeout"), zeek::base_type(TYPE_INTERVAL)));
    sqlite_fields.push_back(new TypeDecl(util::copy_string("pragma_wait_on_busy"),
                                         zeek::base_type(TYPE_INTERVAL)));
    sqlite_fields.push_back(new TypeDecl(util::copy_string("pragma_commands"), pragma_tt));

    auto* sqlite_list = new type_decl_list();
    for ( const auto* td : sqlite_fields )
        sqlite_list->push_back(new TypeDecl(*td));
    auto sqlite_rt = make_intrusive<RecordType>(sqlite_list);
    // sqlite_fields originals were deep-copied into sqlite_list; free them.
    for ( const auto* td : sqlite_fields )
        delete td;

    auto sqlite_rv = make_intrusive<RecordVal>(sqlite_rt);
    sqlite_rv->Assign(0, make_intrusive<StringVal>(path));
    sqlite_rv->Assign(1, make_intrusive<StringVal>("fuzz"));
    sqlite_rv->Assign(2, make_intrusive<IntervalVal>(0.05));
    sqlite_rv->Assign(3, make_intrusive<IntervalVal>(0.05));
    sqlite_rv->Assign(4, make_intrusive<IntervalVal>(0.05));
    sqlite_rv->Assign(5, pragma_tv);

    auto ser_et = id::find_type<EnumType>("Storage::Serializer");
    auto ser_val = id::find_val<EnumVal>("Storage::STORAGE_SERIALIZER_JSON");
    if ( ! ser_et || ! ser_val )
        return nullptr;

    auto* outer_list = new type_decl_list();
    outer_list->push_back(new TypeDecl(util::copy_string("sqlite"), sqlite_rt));
    outer_list->push_back(new TypeDecl(util::copy_string("forced_sync"), zeek::base_type(TYPE_BOOL)));
    outer_list->push_back(new TypeDecl(util::copy_string("serializer"), ser_et));
    auto outer_rt = make_intrusive<RecordType>(outer_list);

    auto outer_rv = make_intrusive<RecordVal>(outer_rt);
    outer_rv->Assign(0, sqlite_rv);
    outer_rv->Assign(1, val_mgr->False());
    outer_rv->Assign(2, ser_val);
    return outer_rv;
}

static ValPtr make_key_or_val(const TypePtr& t, const std::string& s) {
    if ( t->Tag() == TYPE_COUNT )
        return val_mgr->Count(std::hash<std::string>{}(s));
    return make_intrusive<StringVal>(s);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if ( size < 8 || size > 256 * 1024 )
        return 0;

    Reader r{data, data + size};

    uint8_t mode, kt_sel, op_count;
    if ( ! r.u8(&mode) || ! r.u8(&kt_sel) || ! r.u8(&op_count) )
        return 0;

    std::string path;
    bool use_file = (mode % 2) == 1;
    if ( use_file ) {
        path = util::fmt("/tmp/zeek-storage-fuzz-%d-%d.db", getpid(), iteration++);
    }
    else {
        path = ":memory:";
        iteration++;
    }

    TypePtr key_type = (kt_sel % 2) ? zeek::base_type(TYPE_COUNT) : zeek::base_type(TYPE_STRING);
    TypePtr val_type = key_type;

    auto tag = zeek::storage_mgr->BackendMgr().GetComponentTag("sqlite");
    if ( ! tag )
        return 0;

    auto backend_res = zeek::storage_mgr->InstantiateBackend(tag);
    if ( ! backend_res )
        return 0;

    auto backend = std::move(*backend_res);
    auto handle = make_intrusive<storage::detail::BackendHandleVal>(backend);
    storage::OpenResultCallback open_cb(handle);

    auto options = make_options(path);
    if ( ! options )
        return 0;

    auto res = zeek::storage_mgr->OpenBackend(backend, &open_cb, options, key_type, val_type);
    if ( res.code == storage::ReturnCode::SUCCESS ) {
        storage::ResultCallback cb;

        for ( uint8_t op = 0; op < op_count && op < 8; ++op ) {
            uint8_t op_sel;
            if ( ! r.u8(&op_sel) )
                break;

            uint16_t klen;
            std::string key;
            if ( ! r.u16(&klen) || klen > 4096 || ! r.bytes(klen, &key) )
                break;

            switch ( op_sel % 5 ) {
                case 0: {  // put
                    uint16_t vlen;
                    std::string val;
                    uint8_t exp_sel;
                    if ( ! r.u16(&vlen) || vlen > 8192 || ! r.bytes(vlen, &val) || ! r.u8(&exp_sel) )
                        return 0;

                    auto k = make_key_or_val(key_type, key);
                    auto v = make_key_or_val(val_type, val);
                    (void)backend->Put(&cb, k, v, true, (exp_sel & 1) ? 3600.0 : 0.0);
                    break;
                }
                case 1: {  // get
                    auto k = make_key_or_val(key_type, key);
                    auto g = backend->Get(&cb, k);
                    (void)g.value;
                    break;
                }
                case 2: {  // erase
                    auto k = make_key_or_val(key_type, key);
                    (void)backend->Erase(&cb, k);
                    break;
                }
                case 3:  // getall
                    (void)backend->GetAll(&cb, 64);
                    break;
                default:  // size
                    (void)backend->Size(&cb);
                    break;
            }
        }
    }

    storage::ResultCallback close_cb;
    (void)zeek::storage_mgr->CloseBackend(backend, &close_cb);

    if ( use_file ) {
        // Re-open the same database file: exercises the read/parse path over
        // the content written during the first phase.
        auto backend2_res = zeek::storage_mgr->InstantiateBackend(tag);
        if ( backend2_res ) {
            auto backend2 = std::move(*backend2_res);
            auto handle2 = make_intrusive<storage::detail::BackendHandleVal>(backend2);
            storage::OpenResultCallback open_cb2(handle2);
            auto options2 = make_options(path);
            if ( ! options2 )
                return 0;
            auto res2 = zeek::storage_mgr->OpenBackend(backend2, &open_cb2, options2, key_type, val_type);
            if ( res2.code == storage::ReturnCode::SUCCESS ) {
                storage::ResultCallback cb2;
                (void)backend2->GetAll(&cb2, 64);
                (void)backend2->Size(&cb2);
                storage::ResultCallback close_cb2;
                (void)zeek::storage_mgr->CloseBackend(backend2, &close_cb2);
            }
        }
        unlink(path.c_str());
    }

    zeek::detail::fuzzer_cleanup_one_input();
    return 0;
}

