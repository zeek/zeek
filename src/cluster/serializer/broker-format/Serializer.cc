// See the file "COPYING" in the main distribution directory for copyright.

#include "zeek/cluster/serializer/broker-format/Serializer.h"

#include <netinet/in.h>
#include <chrono>
#include <cstddef>
#include <iterator>
#include <limits>
#include <memory>
#include <optional>
#include <stdexcept>

#include "zeek/EventRegistry.h"
#include "zeek/File.h"
#include "zeek/Func.h"
#include "zeek/ID.h" // id::index_vec
#include "zeek/IPAddr.h"
#include "zeek/IntrusivePtr.h"
#include "zeek/OpaqueVal.h"
#include "zeek/RE.h"
#include "zeek/Reporter.h"
#include "zeek/TraverseTypes.h"
#include "zeek/Type.h"
#include "zeek/Val.h"
#include "zeek/ValBuild.h"
#include "zeek/ValTraverse.h"
#include "zeek/cluster/Event.h"
#include "zeek/cluster/serializer/broker-format/3rdparty/ieee_754.hpp"
#include "zeek/net_util.h"
#include "zeek/util-types.h"


namespace zeek::cluster::format::broker::bin::v1::detail {

using TraversalCode = zeek::detail::TraversalCode;
using TraversalCode::TC_ABORTALL;
using TraversalCode::TC_CONTINUE;

namespace {

/**
 * Convenience helper.
 */
void encode_tag(variant_tag tag, zeek::byte_buffer& out) { out.push_back(static_cast<std::byte>(tag)); }

/**
 * Convenience helper.
 */
void encode_bytes(const std::byte* bytes, size_t len, zeek::byte_buffer& out) {
    out.insert(out.end(), bytes, bytes + len);
}

/**
 * Use varbyte encoding to compress sequence size on the wire.
 *
 * For 64 bit values, the encoded representation cannot get larger than 10
 * bytes. A scratch space of 16 bytes suffices as upper bound.
 */
void encode_varbyte(size_t value, zeek::byte_buffer& out) {
    // From format/bin/v1.h - we don't seem to have supported 64bit values,
    // ever, so we just outright abort here for now.
    if ( value > std::numeric_limits<uint32_t>::max() )
        throw std::range_error("encode_varbyte() with value > uint32_t max");

    auto x = static_cast<uint32_t>(value);
    while ( x > 0x7f ) {
        out.push_back(static_cast<std::byte>((static_cast<uint8_t>(x) & 0x7f) | 0x80));
        x >>= 7;
    }

    out.push_back(static_cast<std::byte>(static_cast<uint8_t>(x) & 0x7f));
}

/**
 * Copy a uint64_t value in network byte order without a tag to out.
 */
void encode_untagged_uint64(uint64_t u64val, zeek::byte_buffer& out) {
    uint64_t u64val_net = htonll(u64val);
    const std::byte* p = reinterpret_cast<std::byte*>(&u64val_net);
    encode_bytes(p, sizeof(uint64_t), out);
}

void encode_count(uint64_t val, zeek::byte_buffer& out) {
    encode_tag(variant_tag::count, out);
    encode_untagged_uint64(val, out);
}

/**
 * Integer in broker format is just an uin64_t with an integer tagged.
 */
void encode_integer(int64_t i64val, zeek::byte_buffer& out) {
    encode_tag(variant_tag::integer, out);
    encode_untagged_uint64(static_cast<uint64_t>(i64val), out);
}

/**
 * Encode the payload of a string.
 */
void encode_untagged_string(const std::byte* begin, const std::byte* end, zeek::byte_buffer& out) {
    assert(end >= begin);
    size_t len = end - begin;
    encode_varbyte(len, out);
    out.insert(out.end(), begin, end);
}

void encode_untagged_string(std::string_view s, zeek::byte_buffer& out) {
    encode_untagged_string(reinterpret_cast<const std::byte*>(s.data()),
                           reinterpret_cast<const std::byte*>(s.data() + s.size()), out);
}

/**
 * Add a tagged string into out with a variable length encoded length before.
 */
void encode_string(const std::byte* begin, const std::byte* end, zeek::byte_buffer& out) {
    encode_tag(variant_tag::string, out);
    encode_untagged_string(begin, end, out);
}

/**
 * Add a tagged string into out with a variable length encoded length before.
 */
void encode_string(const char* s, zeek::byte_buffer& out) {
    encode_string(reinterpret_cast<const std::byte*>(s), reinterpret_cast<const std::byte*>(s + strlen(s)), out);
}

/**
 * Add a tagged string into out with a variable length encoded length before.
 */
void encode_string(std::string_view s, zeek::byte_buffer& out) {
    encode_string(reinterpret_cast<const std::byte*>(s.data()), reinterpret_cast<const std::byte*>(s.data() + s.size()),
                  out);
}

/**
 * Put a vector tag and its length.
 */
void encode_vector_start(size_t len, zeek::byte_buffer& out) {
    encode_tag(variant_tag::vector, out);
    encode_varbyte(len, out);
}

/**
 * A sink to serialize a Zeek value.
 */
struct SerializerSink {
    SerializerSink(zeek::byte_buffer& out) : out(out) {}

    TraversalCode Bool(bool b) {
        encode_tag(variant_tag::boolean, out);
        out.push_back(static_cast<std::byte>(b));
        return TC_CONTINUE;
    }

    TraversalCode Int(zeek_int_t i) {
        encode_integer(i, out);
        return TC_CONTINUE;
    }

    TraversalCode Count(zeek_uint_t c) {
        encode_count(c, out);
        return TC_CONTINUE;
    }

    TraversalCode Double(double d) {
        // This uses the ieee_754.hpp file vendored from CAF to keep the
        // wireformat compatible.
        auto u64 = caf::detail::pack754(d);
        encode_tag(variant_tag::real, out);
        encode_untagged_uint64(u64, out);
        return TC_CONTINUE;
    }

    TraversalCode Time(std::chrono::sys_time<std::chrono::duration<double>> t) {
        encode_tag(variant_tag::timestamp, out);

        auto nanos = std::chrono::duration_cast<std::chrono::nanoseconds>(t.time_since_epoch());
        auto ns = static_cast<uint64_t>(nanos.count());
        encode_untagged_uint64(ns, out);
        return TC_CONTINUE;
    }

    TraversalCode Interval(std::chrono::duration<double> i) {
        encode_tag(variant_tag::timespan, out);
        auto nanos = std::chrono::duration_cast<std::chrono::nanoseconds>(i);
        auto ns = static_cast<uint64_t>(nanos.count());
        encode_untagged_uint64(ns, out);
        return TC_CONTINUE;
    }

    TraversalCode String(std::string_view sv) {
        encode_string(sv, out);
        return TC_CONTINUE;
    }

    TraversalCode Enum(const EnumType& et, zeek_int_t i, std::string_view enum_name) {
        encode_tag(variant_tag::enum_value, out);
        encode_untagged_string(enum_name, out);
        return TC_CONTINUE;
    }

    TraversalCode Pattern(const RE_Matcher& re) {
        encode_tag(variant_tag::vector, out);
        encode_varbyte(2, out);
        encode_string(re.PatternText(), out);
        encode_string(re.AnywherePatternText(), out);
        return TC_CONTINUE;
    }

    TraversalCode Addr(const IPAddr& a) {
        // Zeek's internal representation is the same as the broker format expects it:
        // IPv4 is is mapped to IPv6 and it's all in network byte order.
        encode_tag(variant_tag::address, out);
        std::byte buf[16];
        a.CopyIPv6(reinterpret_cast<uint32_t*>(&buf));
        encode_bytes(buf, 16, out);
        return TC_CONTINUE;
    }

    TraversalCode SubNet(const IPPrefix& p) {
        encode_tag(variant_tag::subnet, out);
        std::byte buf[16];
        p.Prefix().CopyIPv6(reinterpret_cast<uint32_t*>(&buf));
        encode_bytes(buf, 16, out);
        // Broker encodes the IPv6 subnetlength (96+IPv4 len)
        out.push_back(static_cast<std::byte>(p.LengthIPv6()));
        return TC_CONTINUE;
    }

    TraversalCode Port(uint16_t port, TransportProto proto) {
        encode_tag(variant_tag::port, out);
        uint16_t p16 = htons(port); // port is in host byte order

        const std::byte* p = reinterpret_cast<std::byte*>(&p16);
        encode_bytes(p, sizeof(uint16_t), out);

        uint8_t proto_uint = static_cast<uint8_t>(proto);
        out.push_back(static_cast<std::byte>(proto_uint));
        return TC_CONTINUE;
    }

    TraversalCode File(const File& f) {
        // XXX: filename as string and the receiver just opens the file?
        // This is crazy stuff. I don't think we should support this.
        encode_string(f.Name(), out);
        return TC_CONTINUE;
    }

    TraversalCode Func(const Func& f) {
        // This is annoying. TYPE_FUNC is serialized as a vector of the function's name
        // and another two nested vectors, the latter holding pairs describing the captures.
        // The pairs are themselves vectors of value followed by the internal type tag as
        // count, for whatever reason.
        //
        // This is also entangled and mixed between ZAM and non-ZAM variants, too.
        //
        // Seems it'd be nicer if we could use Frame as the serialization.
        //
        //     detail::FramePtr f = sf->CapturesToFrame()
        //
        // And then serialize in however way we think is reasonable. The Frame should
        // have IDsPtrs, too, so we can have names, maybe?
        //
        // And on the way back?
        //
        //     sf->CapturesFromFrame(detail::FramePtr&& f)


        // TODO: Func serialization not implemented.
        reporter->InternalWarning("Func serialization not implemented");
        return TC_ABORTALL;
    }

    TraversalCode Opaque(const OpaqueVal& ov) {
        // This will abort if the OpaqueVal wasn't registered properly.
        const auto& type_str = OpaqueMgr::mgr()->TypeID(&ov);

        // TODO: OpaqueVal serialization not implemented.
        reporter->InternalWarning("OpaqueVal serialization not implemented");
        return TC_ABORTALL;
    }

    TraversalCode None() {
        encode_tag(variant_tag::none, out);
        return TC_CONTINUE;
    }

    TraversalCode StartRecord(const RecordType& rt, size_t num_fields,
                              std::span<const TypeDecl* const> field_type_decls) {
        encode_vector_start(num_fields, out);
        return TC_CONTINUE;
    }

    TraversalCode RecordField(size_t offset, const Type& type, const TypeDecl&) {
        // Nothing to do per field.
        return TC_CONTINUE;
    }

    TraversalCode EndRecord() { return TC_CONTINUE; }

    TraversalCode StartTable(const TableType& tt, size_t entries, bool is_set) {
        encode_tag(is_set ? variant_tag::set : variant_tag::table, out);
        encode_varbyte(entries, out);

        return TC_CONTINUE;
    }

    TraversalCode StartTableKey(size_t key_size) {
        // XXX: Keys of size > 1 are wrapped with a vector, otherwise they aren't,
        // it would be a lot easier if we'd always wrap them.
        //
        // Also not sure how we would discriminate between
        // table[vector of count] of X and table[count, count] of X
        // probably never been an issue or nobody ever thought
        // about this?
        //
        // Why do we even do this? Why not just always encode
        // as a vector?
        if ( key_size > 1 )
            encode_vector_start(key_size, out);

        return TC_CONTINUE;
    }

    TraversalCode EndTableKey() {
        // Nothing to do.
        return TC_CONTINUE;
    }

    TraversalCode EndTable() {
        // Nothing to do.
        return TC_CONTINUE;
    }

    TraversalCode StartVector(const VectorType& vt, size_t entries) {
        encode_vector_start(entries, out);
        return TC_CONTINUE;
    }

    TraversalCode EndVector() {
        // Nothing to do.
        return TC_CONTINUE;
    }

    zeek::byte_buffer& out;
};


bool read_untagged_uint64(zeek::byte_buffer_span& s, uint64_t* res) {
    if ( s.size() < 8 )
        return false;

    // memcpy() into local variable to avoid unaligned access.
    uint64_t u64val;
    memcpy(&u64val, s.data(), sizeof(uint64_t));
    *res = ntohll(u64val);
    s = s.subspan(8);
    return true;
}

/**
 * Reads a varbyte and moves the span forward.
 *
 * The lowest bits are in the first byte, later bits
 * are shifted by n * 7. See broker/format/bin.cc
 */
bool read_varbyte(zeek::byte_buffer_span& s, size_t* res) {
    uint32_t value = 0;
    uint8_t cur = 0;
    int n = 0;

    do {
        if ( s.empty() )
            return false;

        cur = static_cast<uint8_t>(s[0]);
        s = s.subspan(1);
        value |= ((cur & 0x7fu) << (n * 7));
        ++n;
    } while ( cur & 0x80 && n <= 4 );

    // If the last byte still had the high-bit set, something was wrong.
    if ( cur & 0x80u )
        return false;

    *res = value;
    return true;
}

bool read_tag(zeek::byte_buffer_span& buffer_span, variant_tag* tag) {
    if ( buffer_span.empty() )
        return false;

    auto raw_tag = static_cast<uint8_t>(buffer_span[0]);

    if ( raw_tag > static_cast<uint8_t>(variant_tag::vector) )
        return false;

    *tag = static_cast<variant_tag>(raw_tag);
    buffer_span = buffer_span.subspan(1); // Consume the tag.
    return true;
}

/**
 * Read a string without tag and update sv to point at the bytes.
 */
bool read_untagged_string(zeek::byte_buffer_span& buffer_span, std::string_view* sv) {
    // read_varbyte() updates buffer_span
    size_t len = 0;
    if ( ! read_varbyte(buffer_span, &len) )
        return false;

    if ( buffer_span.size() < len )
        return false;

    *sv = {reinterpret_cast<const char*>(buffer_span.data()), len};
    buffer_span = buffer_span.subspan(len); // Consume the string.
    return true;
}

bool read_string(zeek::byte_buffer_span& buffer_span, std::string_view* sv) {
    variant_tag tag;
    if ( ! read_tag(buffer_span, &tag) )
        return false;

    if ( tag != variant_tag::string )
        return false;

    return read_untagged_string(buffer_span, sv);
}

/**
 * Read the vector/list tag and the varbyte encoded vector length.
 */
bool read_vector_start(zeek::byte_buffer_span& buffer_span, size_t* len) {
    variant_tag tag;
    if ( ! read_tag(buffer_span, &tag) )
        return false;

    if ( tag != variant_tag::vector )
        return false;

    if ( ! read_varbyte(buffer_span, len) )
        return false;

    return true;
}

// Limits for vector Reserve() calls to avoid OOMs when fuzzing.
constexpr size_t max_vec_reserve = 32;

// Consume the tag from the buffer and return true if it matches expected_tag.
bool consume_tag(zeek::byte_buffer_span& buffer_span, variant_tag expected_tag) {
    variant_tag tag;
    if ( ! read_tag(buffer_span, &tag) )
        return false;

    return tag == expected_tag;
}

struct SerializerSource {
    SerializerSource(zeek::byte_buffer_span buffer_span) : buffer_span(buffer_span) {}

    std::optional<bool> Bool() {
        if ( ! consume_tag(buffer_span, variant_tag::boolean) )
            return std::nullopt;

        if ( buffer_span.empty() )
            return std::nullopt;

        bool result = buffer_span[0] != std::byte{0};
        buffer_span = buffer_span.subspan(1); // consume the byte
        return result;
    }

    std::optional<zeek_int_t> Int() {
        if ( ! consume_tag(buffer_span, variant_tag::integer) )
            return std::nullopt;

        uint64_t val;
        if ( ! read_untagged_uint64(buffer_span, &val) )
            return std::nullopt;

        return static_cast<int64_t>(val);
    }

    std::optional<zeek_uint_t> Count() {
        if ( ! consume_tag(buffer_span, variant_tag::count) )
            return std::nullopt;

        uint64_t val;
        if ( ! read_untagged_uint64(buffer_span, &val) )
            return std::nullopt;

        return val;
    }

    std::optional<double> Double() {
        if ( ! consume_tag(buffer_span, variant_tag::real) )
            return std::nullopt;

        uint64_t u64val;
        if ( ! read_untagged_uint64(buffer_span, &u64val) )
            return std::nullopt;

        return caf::detail::unpack754(u64val);
    }

    std::optional<std::chrono::sys_time<std::chrono::duration<double>>> Time() {
        if ( ! consume_tag(buffer_span, variant_tag::timestamp) )
            return std::nullopt;

        uint64_t ns;
        if ( ! read_untagged_uint64(buffer_span, &ns) )
            return std::nullopt;

        auto nanos = std::chrono::nanoseconds(static_cast<int64_t>(ns));
        return std::chrono::sys_time<std::chrono::duration<double>>(nanos);
    }

    std::optional<std::chrono::duration<double>> Interval() {
        if ( ! consume_tag(buffer_span, variant_tag::timespan) )
            return std::nullopt;

        uint64_t ns;
        if ( ! read_untagged_uint64(buffer_span, &ns) )
            return std::nullopt;

        auto nanos = std::chrono::nanoseconds(static_cast<int64_t>(ns));
        return std::chrono::duration<double>(nanos);
    }

    std::optional<std::string_view> String() {
        std::string_view sv;
        if ( ! read_string(buffer_span, &sv) )
            return std::nullopt;

        return sv;
    }

    std::unique_ptr<RE_Matcher> Pattern() {
        size_t len;
        if ( ! read_vector_start(buffer_span, &len) )
            return nullptr;

        if ( len != 2 )
            return nullptr;

        std::string_view exact_sv;
        if ( ! read_string(buffer_span, &exact_sv) )
            return nullptr;

        std::string_view anywhere_sv;
        if ( ! read_string(buffer_span, &anywhere_sv) )
            return nullptr;

        // Need null terminated strings for RE_Matcher, so make
        // the extra because the protocol doesn't hold null
        // terminated strings. The annoying part is that RE_Matcher
        // copies the string again.
        std::string exact = std::string{exact_sv};
        std::string anywhere = std::string{anywhere_sv};

        return std::make_unique<RE_Matcher>(exact.c_str(), anywhere.c_str());
    }

    std::optional<std::variant<zeek_int_t, std::string_view>> Enum() {
        if ( ! consume_tag(buffer_span, variant_tag::enum_value) )
            return std::nullopt;

        std::string_view name;
        if ( ! read_untagged_string(buffer_span, &name) )
            return std::nullopt;

        return name;
    }

    std::optional<IPAddr> Addr() {
        if ( ! consume_tag(buffer_span, variant_tag::address) )
            return std::nullopt;

        if ( buffer_span.size() < 16 )
            return std::nullopt;

        // We used CopyIPv6() during serialization, so can initialize
        // that way, too.
        const auto* addr = reinterpret_cast<const in6_addr*>(buffer_span.data());
        buffer_span = buffer_span.subspan(16);
        return IPAddr(*addr);
    }

    std::optional<IPPrefix> SubNet() {
        if ( ! consume_tag(buffer_span, variant_tag::subnet) )
            return std::nullopt;

        if ( buffer_span.size() < 17 )
            return std::nullopt;

        int width = static_cast<int>(buffer_span[16]);
        if ( width > 128 )
            return std::nullopt;

        const auto* addr = reinterpret_cast<const in6_addr*>(buffer_span.data());
        buffer_span = buffer_span.subspan(17);
        return IPPrefix(*addr, width);
    }

    std::optional<std::pair<uint16_t, TransportProto>> Port() {
        if ( ! consume_tag(buffer_span, variant_tag::port) )
            return std::nullopt;

        // 3 bytes for ports.
        if ( buffer_span.size() < 3 )
            return std::nullopt;

        uint16_t u16val;
        memcpy(&u16val, buffer_span.data(), sizeof(uint16_t));
        auto proto = static_cast<TransportProto>(buffer_span[2]);
        buffer_span = buffer_span.subspan(3);
        return std::pair{ntohs(u16val), proto};
    }

    std::optional<size_t> StartVector() {
        size_t len;
        if ( ! read_vector_start(buffer_span, &len) )
            return std::nullopt;

        return len;
    }

    std::optional<std::pair<size_t, bool>> StartTable() {
        variant_tag tag;
        if ( ! read_tag(buffer_span, &tag) )
            return std::nullopt;

        if ( tag != variant_tag::table && tag != variant_tag::set )
            return std::nullopt;

        size_t entries;
        if ( ! read_varbyte(buffer_span, &entries) )
            return std::nullopt;

        return std::pair{entries, tag == variant_tag::set};
    }

    std::optional<size_t> StartTableKey() {
        if ( buffer_span.empty() )
            return std::nullopt;

        auto raw_tag = static_cast<uint8_t>(buffer_span[0]);
        // If there is a vector
        if ( raw_tag == static_cast<uint8_t>(variant_tag::vector) ) {
            size_t len;
            if ( ! read_vector_start(buffer_span, &len) )
                return std::nullopt;
            return len;
        }

        return 1;
    }

    std::optional<size_t> StartRecord() {
        size_t len;
        if ( ! read_vector_start(buffer_span, &len) )
            return std::nullopt;

        return len;
    }

    bool TryNone() {
        if ( buffer_span.empty() )
            return false;

        auto raw_tag = static_cast<uint8_t>(buffer_span[0]);

        if ( raw_tag != static_cast<uint8_t>(variant_tag::none) )
            return false;

        // Consume the none
        buffer_span = buffer_span.subspan(1);
        return true;
    }

    TypeTag PeekTag() {
        if ( buffer_span.empty() )
            return TYPE_ERROR;

        auto raw_tag = static_cast<uint8_t>(buffer_span[0]);

        if ( raw_tag > static_cast<uint8_t>(variant_tag::vector) )
            return TYPE_ERROR;

        auto tag = static_cast<variant_tag>(raw_tag);

        switch ( tag ) {
            case variant_tag::none: return TYPE_VOID;
            case variant_tag::boolean: return TYPE_BOOL;
            case variant_tag::count: return TYPE_COUNT;
            case variant_tag::integer: return TYPE_INT;
            case variant_tag::real: return TYPE_DOUBLE;
            case variant_tag::string: return TYPE_STRING;
            case variant_tag::address: return TYPE_ADDR;
            case variant_tag::subnet: return TYPE_SUBNET;
            case variant_tag::port: return TYPE_PORT;
            case variant_tag::timestamp: return TYPE_TIME;
            case variant_tag::timespan: return TYPE_INTERVAL;
            case variant_tag::enum_value: return TYPE_ENUM;
            case variant_tag::set:
            case variant_tag::table: return TYPE_TABLE;
            case variant_tag::vector: return TYPE_VECTOR;
            default: {
                reporter->InternalError("unhandled variant tag: %d", static_cast<int>(tag));
                return TYPE_ERROR;
            }
        }
    }

    zeek::byte_buffer_span buffer_span;
};

} // namespace

/**
 * Return the string representation of a given variant_tag.
 */
const char* variant_tag_name(variant_tag tag) {
    static const char* names[] = {
        "none",       // 0
        "boolean",    // 1
        "count",      // 2
        "integer",    // 3
        "real",       // 4
        "string",     // 5
        "address",    // 6
        "subnet",     // 7
        "port",       // 8
        "timestamp",  // 9
        "timespan",   // 10
        "enum_value", // 11
        "set",        // 12
        "table",      // 13
        "vector",     // 14
    };

    auto i = static_cast<size_t>(tag);
    if ( i >= std::size(names) )
        return "<invalid>";

    return names[i];
}


bool serialize(const zeek::ValPtr& val, zeek::byte_buffer& out) {
    auto sink = SerializerSink(out);
    if ( zeek::detail::traverse_val(val, sink) != zeek::detail::TC_CONTINUE )
        return false;

    return true;
}


ValPtr unserialize(zeek::byte_buffer_span buffer_span, const zeek::TypePtr& typ) {
    if ( buffer_span.empty() )
        return nullptr;

    SerializerSource source{buffer_span};
    return zeek::detail::build_val(typ, source);
}


bool BrokerFormatBinV1_Serializer::SerializeEvent(byte_buffer& buf, const cluster::Event& event) {
    SerializerSink sink{buf};

    // Write out protocol version an message type followed by a variable sized vector,
    // just the same thing that broker did, though protocol version and message type
    // could be irrelevant here because the cluster backend will use something like
    // a content-type, too.
    sink.StartVector(*id::index_vec, 3);
    sink.Count(1); // protocol version
    sink.Count(1); // message type

    // Vector is either 3 or 2 elements long, depending on whether
    // there is metadata attached or not.
    //
    // 0: Name
    // 1: Args as nested vector
    // 2: Optional metadata
    const auto* meta = event.Metadata();
    const size_t len = meta ? 3 : 2;

    sink.StartVector(*id::index_vec, len);

    // 0: Name
    sink.String(event.HandlerName());


    // 1: Inline encode the args vector because cluster.Event holds std::vector<ValPtr>
    //    rather than a VectorVal, so cannot use encode for the vector and instead
    sink.StartVector(*id::index_vec, event.Args().size());
    for ( const auto& a : event.Args() )
        if ( zeek::detail::traverse_val(a, sink) != TC_CONTINUE )
            return false;

    // 2: Metadata vector, if len == 3
    if ( meta ) {
        sink.StartVector(*id::index_vec, meta->size());

        // Every element in the meta vector is another vector of length two (a pair)
        // of the metadata identifier and its value.
        for ( const auto& m : *meta ) {
            sink.StartVector(*id::index_vec, 2);
            sink.Count(m.Id());
            if ( zeek::detail::traverse_val(m.Val(), sink) != TC_CONTINUE )
                return false;
        }
    }

    return true;
}

// Limits for reserve() calls to avoid OOMs when fuzzing.
constexpr size_t max_meta_reserve = 8;

std::optional<cluster::Event> BrokerFormatBinV1_Serializer::UnserializeEvent(byte_buffer_span buf) {
    // rv: result vector, rc: result count, rs: result string
    SerializerSource source(buf);

    auto rv = source.StartVector();
    if ( ! rv.has_value() )
        return std::nullopt;

    if ( *rv != 3 ) // expect vector with 3 elements top-level
        return std::nullopt;

    auto rc = source.Count();
    if ( ! rc.has_value() )
        return std::nullopt;

    const auto protocol_version = *rc;
    if ( protocol_version != 1 )
        return std::nullopt;

    rc = source.Count();
    if ( ! rc.has_value() )
        return std::nullopt;

    const auto message_type = *rc;
    if ( message_type != 1 ) // message_type 1 is event.
        return std::nullopt;

    rv = source.StartVector();

    if ( ! rv.has_value() )
        return std::nullopt;

    size_t len = *rv;
    if ( len < 2 )
        return std::nullopt;

    auto rs = source.String(); // read the event name
    if ( ! rs.has_value() )
        return std::nullopt;

    std::string_view event_name = *rs;
    zeek::EventHandlerPtr handler = zeek::event_registry->Lookup(event_name);
    if ( handler == nullptr )
        return std::nullopt;

    // That is strange, but can happen when fuzzing in bare mode. Saw this
    // when the fuzzer came up sending Spicy event handlers that might not
    // have a proper type yet because fuzzing runs in bare mode
    const auto& func_ptr = handler->GetFunc();
    if ( ! func_ptr ) {
        // zeek::reporter->Error("Failed to lookup handler for '%s' for remote event",
        // std::string(event_name).c_str());
        return std::nullopt;
    }

    const auto& arg_types = func_ptr->GetType()->ParamList()->GetTypes();

    // Parse args. Args are essentially a vector of any but we have
    // typing information from the event signature.
    rv = source.StartVector();
    if ( ! rv.has_value() )
        return std::nullopt;

    size_t args_len = *rv;

    if ( args_len != arg_types.size() ) {
        // zeek::reporter->Error("Unserialize error '%s' arg_types.size()=%zu and args.size()=%zu",
        // std::string(event_name).c_str(), arg_types.size(), args_len);
        return std::nullopt;
    }

    zeek::Args args;
    args.reserve(args_len);
    for ( size_t i = 0; i < args_len; i++ ) {
        ValPtr arg = zeek::detail::build_val(arg_types[i], source);
        if ( ! arg ) {
            // zeek::reporter->Error("Unserialize error for event '%s': arg %zu type %s failed",
            //                                  std::string(event_name).c_str(), i,
            //                                  zeek::obj_desc_short(arg_types[i]).c_str());
            return std::nullopt;
        }

        args.push_back(std::move(arg));
    }

    zeek::detail::EventMetadataVectorPtr meta;

    if ( len >= 3 ) {
        // Metadata attached.
        rv = source.StartVector();
        if ( ! rv.has_value() )
            return std::nullopt;

        size_t meta_len = *rv;

        // Every meta element is a vector (2 bytes) of a count (9 bytes)
        // plus at least 1 byte for the value, so can bail early if the
        // buffer isn't that large to avoid partly parsing the metadata
        // entries which can be slow for fuzzing.
        size_t min_bytes = meta_len * (2 + 9 + 1);

        if ( min_bytes > buf.size() )
            return std::nullopt;

        meta = std::make_unique<zeek::detail::EventMetadataVector>();

        // Protect from allocating more than max_meta_reserve elements
        // as the length might be tainted. Indeed, we should probably
        // short-circuit if it's anything alrger than 1000 or so.
        meta->reserve(std::min(meta_len, max_meta_reserve));

        for ( size_t i = 0; i < meta_len; i++ ) {
            // Every meta element is a vector of length two.
            rv = source.StartVector();

            if ( ! rv.has_value() )
                return std::nullopt;

            size_t mlen = *rv;
            if ( mlen != 2 )
                return std::nullopt;

            rc = source.Count();
            if ( ! rc )
                return std::nullopt;

            size_t meta_id = *rc;

            const auto* desc = zeek::event_registry->LookupMetadata(meta_id);
            if ( ! desc ) {
                zeek::detail::build_any(source); // read the value for the unknown value.
                continue;
            }

            ValPtr meta_value = zeek::detail::build_val(desc->Type(), source);
            if ( ! meta_value )
                return std::nullopt;

            meta->emplace_back(meta_id, meta_value);
        }
    }

    return zeek::cluster::Event{handler, std::move(args), std::move(meta)};
}


} // namespace zeek::cluster::format::broker::bin::v1::detail
