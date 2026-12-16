// See the file "COPYING" in the main distribution directory for copyright.

// Broker data conversion fuzzer.
//
// Broker cluster messages carry broker::data values received from untrusted
// peers; src/broker/Data.cc converts them to/from Zeek values (data_to_val,
// val_to_data), wraps them as Broker::Data records (make_data_val), supports
// script casts (DataVal::castTo/canCastTo) and threading-field conversions
// (data_to_threading_field). This harness constructs arbitrary broker::data
// trees from a compact TLV encoding and drives every conversion arm.
//
// TLV layout (consumed from the front, depth- and node-limited):
//   0  none                    8  port      (u16 num, u8 proto)
//   1  boolean   (u8)          9  timespan  (i64 nanos)
//   2  integer   (i64)        10  timestamp (i64 nanos)
//   3  count     (u64)        11  enum_value (u16 len + bytes)
//   4  real      (double)     12  set       (u16 n + children)
//   5  string    (u16 + b)    13  table     (u16 n + key/value pairs)
//   6  address   (16 bytes)   14  vector    (u16 n + children)
//   7  subnet    (addr + u8)
//   any other tag: none

#include <cstring>

#include "zeek/ID.h"
#include "zeek/Type.h"
#include "zeek/Val.h"
#include "zeek/broker/Data.h"
#include "zeek/threading/SerialTypes.h"
#include "zeek/fuzzers/fuzzer-setup.h"

using namespace zeek;

static constexpr int kMaxDepth = 6;
static constexpr int kMaxNodes = 1024;
static int nodes_left = kMaxNodes;

struct Reader {
    const uint8_t* p;
    const uint8_t* end;

    bool take(size_t n, const uint8_t** out) {
        if ( static_cast<size_t>(end - p) < n )
            return false;
        *out = p;
        p += n;
        return true;
    }

    bool u8(uint8_t* v) { return take(1, &p) ? (*v = p[-1]), true : false; }

    bool u16(uint16_t* v) {
        const uint8_t* b;
        if ( ! take(2, &b) )
            return false;
        *v = static_cast<uint16_t>((b[0] << 8) | b[1]);
        return true;
    }

    template<class T>
    bool pod(T* v) {
        const uint8_t* b;
        if ( ! take(sizeof(T), &b) )
            return false;
        memcpy(v, b, sizeof(T));
        return true;
    }
};

static bool build_data(broker::data& out, Reader& r, int depth) {
    if ( depth > kMaxDepth || nodes_left-- <= 0 )
        return false;

    uint8_t tag;
    if ( ! r.u8(&tag) )
        return false;

    switch ( tag % 15 ) {
        case 1: {
            uint8_t b;
            if ( ! r.u8(&b) )
                return false;
            out = static_cast<bool>(b & 1);
            return true;
        }
        case 2: {
            int64_t v;
            if ( ! r.pod(&v) )
                return false;
            out = static_cast<broker::integer>(v);
            return true;
        }
        case 3: {
            uint64_t v;
            if ( ! r.pod(&v) )
                return false;
            out = static_cast<broker::count>(v);
            return true;
        }
        case 4: {
            double v;
            if ( ! r.pod(&v) )
                return false;
            out = broker::real{v};
            return true;
        }
        case 5: {
            uint16_t n;
            if ( ! r.u16(&n) || n > 4096 )
                return false;
            const uint8_t* b;
            if ( ! r.take(n, &b) )
                return false;
            out = std::string(reinterpret_cast<const char*>(b), n);
            return true;
        }
        case 6: {
            const uint8_t* b;
            if ( ! r.take(16, &b) )
                return false;
            out = broker::address(reinterpret_cast<const uint32_t*>(b), broker::address::family::ipv6,
                                  broker::address::byte_order::network);
            return true;
        }
        case 7: {
            const uint8_t* b;
            if ( ! r.take(16, &b) )
                return false;
            uint8_t len;
            if ( ! r.u8(&len) )
                return false;
            broker::address addr(reinterpret_cast<const uint32_t*>(b), broker::address::family::ipv6,
                                 broker::address::byte_order::network);
            out = broker::subnet(addr, len % 129);
            return true;
        }
        case 8: {
            uint16_t num;
            uint8_t proto;
            if ( ! r.u16(&num) || ! r.u8(&proto) )
                return false;
            broker::port::protocol p;
            switch ( proto % 4 ) {
                case 0: p = broker::port::protocol::tcp; break;
                case 1: p = broker::port::protocol::udp; break;
                case 2: p = broker::port::protocol::icmp; break;
                default: p = broker::port::protocol::unknown; break;
            }
            out = broker::port(num, p);
            return true;
        }
        case 9: {
            int64_t v;
            if ( ! r.pod(&v) )
                return false;
            out = broker::timespan{v};
            return true;
        }
        case 10: {
            int64_t v;
            if ( ! r.pod(&v) )
                return false;
            out = broker::timestamp{broker::timespan{v}};
            return true;
        }
        case 11: {
            uint16_t n;
            if ( ! r.u16(&n) || n > 256 )
                return false;
            const uint8_t* b;
            if ( ! r.take(n, &b) )
                return false;
            out = broker::enum_value(std::string(reinterpret_cast<const char*>(b), n));
            return true;
        }
        case 12: {
            uint16_t n;
            if ( ! r.u16(&n) || n > 128 )
                return false;
            broker::set s;
            for ( uint16_t i = 0; i < n; ++i ) {
                broker::data child;
                if ( ! build_data(child, r, depth + 1) )
                    return false;
                s.insert(std::move(child));
            }
            out = std::move(s);
            return true;
        }
        case 13: {
            uint16_t n;
            if ( ! r.u16(&n) || n > 128 )
                return false;
            broker::table t;
            for ( uint16_t i = 0; i < n; ++i ) {
                broker::data k;
                broker::data v;
                if ( ! build_data(k, r, depth + 1) || ! build_data(v, r, depth + 1) )
                    return false;
                t.emplace(std::move(k), std::move(v));
            }
            out = std::move(t);
            return true;
        }
        case 14: {
            uint16_t n;
            if ( ! r.u16(&n) || n > 128 )
                return false;
            broker::vector v;
            v.reserve(n);
            for ( uint16_t i = 0; i < n; ++i ) {
                broker::data child;
                if ( ! build_data(child, r, depth + 1) )
                    return false;
                v.push_back(std::move(child));
            }
            out = std::move(v);
            return true;
        }
        default:
            out = broker::none{};
            return true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if ( size < 1 || size > 256 * 1024 )
        return 0;

    Reader r{data, data + size};
    nodes_left = kMaxNodes;

    broker::data d;
    if ( ! build_data(d, r, 0) )
        return 0;

    // Battery of target types for data_to_val / castTo.
    // Note: the TypeDecl ctor keeps the raw name pointer and the destructor
    // delete[]s it, so the names must be heap-allocated.
    type_decl_list rec_fields;
    rec_fields.push_back(new TypeDecl(util::copy_string("s"), zeek::base_type(TYPE_STRING)));
    rec_fields.push_back(new TypeDecl(util::copy_string("n"), zeek::base_type(TYPE_COUNT)));
    auto rec_list = new type_decl_list();
    for ( const auto* td : rec_fields )
        rec_list->push_back(new TypeDecl(*td));
    // rec_list holds deep copies; free our originals (nothing reads them after this).
    for ( const auto* td : rec_fields )
        delete td;
    auto rec_type = make_intrusive<RecordType>(rec_list);

    auto string_list = make_intrusive<TypeList>();
    string_list->Append(zeek::base_type(TYPE_STRING));

    auto set_of_string = make_intrusive<TableType>(string_list, nullptr);
    auto table_of_string = make_intrusive<TableType>(string_list, zeek::base_type(TYPE_STRING));
    auto vector_of_string = make_intrusive<VectorType>(zeek::base_type(TYPE_STRING));
    auto enum_type = id::find_type<EnumType>("Broker::DataType");

    Type* types[] = {
        zeek::base_type(TYPE_STRING).get(),   zeek::base_type(TYPE_COUNT).get(),
        zeek::base_type(TYPE_INT).get(),      zeek::base_type(TYPE_DOUBLE).get(),
        zeek::base_type(TYPE_BOOL).get(),     zeek::base_type(TYPE_TIME).get(),
        zeek::base_type(TYPE_INTERVAL).get(), zeek::base_type(TYPE_ADDR).get(),
        zeek::base_type(TYPE_SUBNET).get(),   zeek::base_type(TYPE_PORT).get(),
        zeek::base_type(TYPE_PATTERN).get(),  rec_type.get(),
        set_of_string.get(),                  table_of_string.get(),
        vector_of_string.get(),
    };
    if ( enum_type )
        types[std::size(types) - 1] = enum_type.get();

    for ( auto* t : types ) {
        ValPtr v = Broker::detail::data_to_val(d, t);
        if ( v )
            (void)Broker::detail::val_to_data(v.get());

        auto rv = Broker::detail::make_data_val(d);
        if ( ! rv )
            continue;

        auto* field0 = rv->GetField(0).get();
        if ( ! field0 || field0->GetType()->Tag() != TYPE_OPAQUE )
            continue;

        auto* dv = static_cast<Broker::detail::DataVal*>(field0->AsOpaqueVal());
        if ( dv->canCastTo(t) )
            (void)dv->castTo(t);
    }

    // Threading-field conversion (caller owns the result).
    auto* f = Broker::detail::data_to_threading_field(d);
    delete f;

    zeek::detail::fuzzer_cleanup_one_input();
    return 0;
}


