// See the file "COPYING" in the main distribution directory for copyright.

#pragma once

#include <chrono>
#include <span>

#include "zeek/Dict.h"
#include "zeek/TraverseTypes.h"
#include "zeek/Val.h"
#include "zeek/ZVal.h"
#include "zeek/net_util.h" // TransportProto, meh.


namespace zeek::detail {

/**
 * A traversal API for Zeek values.
 *
 * Design decision:
 *
 * This file started aligned with the AST TraversalCallback infrastructure
 * in Traverse.h, using virtual method dispatching. After back and forth with
 * some LLMs, steered towards CRTP and finally to C++20 concepts. So this is
 * consciously deviating from Traverse.h. Further, this prefers native C++
 * types whenever possible rather than Val.
 *
 * The "sink" term is also a bit new in Zeek. Essentially, think of the ValSink
 * concept as a consumer of Zeek value traversal. You implement the methods
 * as required by the concept or inherit from the ValSinkBase.
 *
 * The primary use-case for this traversal implementation is serialization,
 * conversion or hash computation for now. It's in the zeek::detail namespace
 * so it may well be changed to fit more use-cases in the future.
 */
template<class S>
concept ValSink = requires(S s, const Type& t, const EnumType& et, const RecordType& rt, const TableType& tt,
                           const VectorType& vt, std::span<const TypeDecl* const> field_type_decls,
                           const TypeDecl& field_decl, const IPAddr& ipaddr, const IPPrefix& ipprefix, const Func& fn,
                           const File& f, const OpaqueVal& ov, std::string_view sv, const RE_Matcher& re) {
    { s.Bool(bool{}) } -> std::same_as<TraversalCode>;
    { s.Int(zeek_int_t{}) } -> std::same_as<TraversalCode>;
    { s.Count(zeek_uint_t{}) } -> std::same_as<TraversalCode>;
    { s.Double(double{}) } -> std::same_as<TraversalCode>;
    { s.Time(std::chrono::sys_time<std::chrono::duration<double>>{}) } -> std::same_as<TraversalCode>;
    { s.Interval(std::chrono::duration<double>{}) } -> std::same_as<TraversalCode>;
    { s.String(sv) } -> std::same_as<TraversalCode>;
    { s.Enum(et, zeek_int_t{}, sv) } -> std::same_as<TraversalCode>;
    { s.Pattern(re) } -> std::same_as<TraversalCode>;
    { s.Addr(ipaddr) } -> std::same_as<TraversalCode>;
    { s.SubNet(ipprefix) } -> std::same_as<TraversalCode>;
    { s.Port(uint16_t{}, TransportProto{}) } -> std::same_as<TraversalCode>;
    { s.File(f) } -> std::same_as<TraversalCode>;
    { s.Func(fn) } -> std::same_as<TraversalCode>;
    { s.Opaque(ov) } -> std::same_as<TraversalCode>;
    { s.None() } -> std::same_as<TraversalCode>;
    { s.StartRecord(rt, size_t{}, field_type_decls) } -> std::same_as<TraversalCode>;
    { s.RecordField(size_t{}, t, field_decl) } -> std::same_as<TraversalCode>;
    { s.EndRecord() } -> std::same_as<TraversalCode>;
    { s.StartTable(tt, size_t{}, bool{}) } -> std::same_as<TraversalCode>;
    { s.StartTableKey(size_t{}) } -> std::same_as<TraversalCode>;
    { s.EndTableKey() } -> std::same_as<TraversalCode>;
    { s.EndTable() } -> std::same_as<TraversalCode>;
    { s.StartVector(vt, size_t{}) } -> std::same_as<TraversalCode>;
    { s.EndVector() } -> std::same_as<TraversalCode>;
};

/**
 * Base for easier implementation of one-off traversers.
 */
struct ValSinkBase {
    TraversalCode Bool(bool b) { return TC_CONTINUE; }
    TraversalCode Int(zeek_int_t i) { return TC_CONTINUE; }
    TraversalCode Count(zeek_uint_t c) { return TC_CONTINUE; }
    TraversalCode Double(double d) { return TC_CONTINUE; }
    TraversalCode Time(std::chrono::sys_time<std::chrono::duration<double>> t) { return TC_CONTINUE; }
    TraversalCode Interval(std::chrono::duration<double> i) { return TC_CONTINUE; }
    TraversalCode String(std::string_view sv) { return TC_CONTINUE; }
    TraversalCode Enum(const EnumType& et, zeek_int_t i, std::string_view enum_name) { return TC_CONTINUE; }
    TraversalCode Pattern(const RE_Matcher& re) { return TC_CONTINUE; }
    TraversalCode Addr(const IPAddr& a) { return TC_CONTINUE; }
    TraversalCode SubNet(const IPPrefix& p) { return TC_CONTINUE; }
    TraversalCode Port(uint16_t port, TransportProto proto) { return TC_CONTINUE; }
    TraversalCode File(const File& f) { return TC_CONTINUE; }
    TraversalCode Func(const Func& f) { return TC_CONTINUE; }
    TraversalCode Opaque(const OpaqueVal& ov) { return TC_CONTINUE; }
    TraversalCode None() { return TC_CONTINUE; }

    TraversalCode StartRecord(const RecordType& rt, size_t fields, std::span<const TypeDecl* const> field_type_decls) {
        return TC_CONTINUE;
    }

    TraversalCode RecordField(size_t offset, const Type& type, const TypeDecl&) { return TC_CONTINUE; }

    TraversalCode EndRecord() { return TC_CONTINUE; }

    TraversalCode StartTable(const TableType& tt, size_t entries, bool is_set) { return TC_CONTINUE; }
    TraversalCode StartTableKey(size_t key_size) { return TC_CONTINUE; }
    TraversalCode EndTableKey() { return TC_CONTINUE; }
    TraversalCode EndTable() { return TC_CONTINUE; }

    TraversalCode StartVector(const VectorType& vt, size_t entries) { return TC_CONTINUE; }
    TraversalCode EndVector() { return TC_CONTINUE; }
};

/**
 * Traverse a ZVal instance \a zval of type \a t using sink \a sink.
 *
 * @param t Type of the given zval
 * @param zval The ZVal instance
 * @param sink The traversal sink
 *
 * @return One of the TraversalCode values, usually TC_CONTINUE on success, TC_ABORTALL on error.
 */
template<class Sink>
    requires ValSink<Sink>
TraversalCode traverse_zval(const Type& t, ZVal zval, Sink& sink);

/**
 * Traverse a Val instance pointed at by \a v using callback \a sink.
 *
 * @param v Pointer to Val instance
 * @param sink The traversal sink
 *
 * @return One of the TraversalCode values, usually TC_CONTINUE on success, TC_ABORTALL on error.
 */
template<class Sink>
    requires ValSink<Sink>
TraversalCode traverse_val(const ValPtr& v, Sink& sink) {
    assert(v);
    const auto& t = v->GetType();
    auto zval = ZVal(v, t);
    auto result = traverse_zval(*t, zval, sink);
    ZVal::DeleteIfManaged(zval, t);
    return result;
}


// traverse_zval() implementation.
template<class Sink>
    requires ValSink<Sink>
TraversalCode traverse_zval(const Type& t, ZVal zval, Sink& sink) {
    switch ( t.Tag() ) {
        case TYPE_BOOL: {
            assert(zval.AsInt() == 1 || zval.AsInt() == 0);
            return sink.Bool(zval.AsInt() ? true : false);
        }
        case TYPE_INT: {
            return sink.Int(zval.AsInt());
        }
        case TYPE_COUNT: {
            return sink.Count(zval.AsCount());
        }
        case TYPE_DOUBLE: {
            return sink.Double(zval.AsDouble());
        }
        case TYPE_TIME: {
            auto t =
                std::chrono::sys_time<std::chrono::duration<double>>(std::chrono::duration<double>(zval.AsDouble()));
            return sink.Time(t);
        }
        case TYPE_INTERVAL: {
            auto i = std::chrono::duration<double>(zval.AsDouble());
            return sink.Interval(i);
        }
        case TYPE_STRING: {
            return sink.String(zval.AsString()->ToStdStringView());
        }
        case TYPE_ENUM: {
            const auto* et = t.AsEnumType();
            // XXX: This might be a bit slow because it does a std::map lookup,
            // but it's convenient to have access to the enum's fully-qualified
            // string representation. Also, Lookup() could be optimized internally
            // enum values with consecutive values via an array.
            const char* name = et->Lookup(zval.AsInt());
            auto sv = name ? std::string_view{name} : std::string_view{};
            return sink.Enum(*et, zval.AsInt(), sv);
        }
        case TYPE_PATTERN: {
            return sink.Pattern(*zval.AsPattern()->Get());
        }
        case TYPE_ADDR: {
            const auto& ip = zval.AsAddr()->Get();
            return sink.Addr(ip);
        }
        case TYPE_SUBNET: {
            const auto& subnet = zval.AsSubNet()->Get();
            return sink.SubNet(subnet);
        }
        case TYPE_PORT: {
            auto port = static_cast<uint16_t>(zval.AsCount() & ~PORT_SPACE_MASK);

            // XXX: That is kind of annoying, should extract the port/proto
            // fiddling to somewhere proper. Generic/dynamic transport proto
            // support infrastructure would also be nice.
            TransportProto proto = TRANSPORT_UNKNOWN;
            const auto mask = zval.AsCount() & PORT_SPACE_MASK;
            switch ( mask ) {
                case TCP_PORT_MASK: proto = TRANSPORT_TCP; break;
                case UDP_PORT_MASK: proto = TRANSPORT_UDP; break;
                case ICMP_PORT_MASK: proto = TRANSPORT_ICMP; break;
            }

            return sink.Port(port, proto);
        }
        case TYPE_FILE: {
            return sink.File(*zval.AsFile());
        }
        case TYPE_FUNC: {
            return sink.Func(*zval.AsFunc());
        }
        case TYPE_OPAQUE: {
            // Opaque's internals (OpaqueName() + ToListVal()) are not exposed
            // through the callback; the sink decides what to do.
            //
            // TODO: Decide what to do here. May also force something like
            // ov->ConvertToVectorVal() - that'd align with the old Broker
            // model how these were serialized, or actually pass the Sink
            // to an OpaqueVal member. Not sure, this is for later.
            const auto* ov = zval.AsOpaque();
            return sink.Opaque(*ov);
        }
        case TYPE_RECORD: {
            const auto* rv = zval.AsRecord();
            const auto& rt = rv->GetType<RecordType>();
            size_t num_fields = rv->NumFields();
            std::span<const TypeDecl* const> field_type_decls = {rt->Types()->begin(), rt->Types()->end()};

            if ( auto r = sink.StartRecord(*rt, num_fields, field_type_decls); r != TC_CONTINUE )
                return r;

            // Get const span over the internal ZValElement array.
            auto zvals = rv->GetZValElements();

            assert(num_fields <= zvals.size());
            assert(zvals.size() <= field_type_decls.size());

            for ( size_t i = 0; i < num_fields; i++ ) {
                // Call RecordField() always right before traversing the field.
                //
                // TODO: At some point, allow skipping individual fields: For example,
                // for converting to logging records, we would want to skip over
                // fields that do not have &log.
                const auto* td = field_type_decls[i];
                if ( auto r = sink.RecordField(i, *td->type, *td); r != TC_CONTINUE )
                    return r;

                const auto& field_element = zvals[i];

                if ( field_element.IsSet() ) {
                    const auto* field_type = td->type.get();
                    // If a record field has declared type any, the stored
                    // value must actually be backed by Val* such that we
                    // can determine the concrete type.
                    if ( field_type->Tag() == TYPE_ANY )
                        field_type = field_element->AsAny()->GetType().get();

                    if ( auto r = traverse_zval(*field_type, *field_element, sink); r != TC_CONTINUE )
                        return r;
                }
                else {
                    // Unset fields use None callback.
                    if ( auto r = sink.None(); r != TC_CONTINUE )
                        return r;
                }
            }

            return sink.EndRecord();
        }
        case TYPE_TABLE: {
            auto* tv = zval.AsTable();
            const auto& tt = tv->GetType<TableType>();
            const auto* dict = tv->AsTable();
            size_t key_size = tt->GetIndexTypes().size();
            bool is_set = tt->IsSet();

            if ( auto r = sink.StartTable(*tt, dict->Length(), is_set); r != TC_CONTINUE )
                return r;

            // Two callbacks per entry: first the key, then (for a table) the value.
            // Sets only emit keys.
            //
            // TODO: It'd be nice and probably more efficient if TableVal would
            // offer a native ZVal API and maybe even keep an immutable and
            // non-serialized version of the keys around (see also #5116).
            for ( const auto& te : *dict ) {
                if ( auto r = sink.StartTableKey(key_size); r != TC_CONTINUE )
                    return r;

                // TODO: Switch this to BorrowHashKey() if/when its PR lands (see #6159).
                auto vl = tv->RecreateIndex(*te.GetHashKey());

                for ( int i = 0; i < vl->Length(); i++ ) {
                    if ( auto r = traverse_val(vl->Idx(i), sink); r != TC_CONTINUE )
                        return r;
                }

                if ( auto r = sink.EndTableKey(); r != TC_CONTINUE )
                    return r;

                // Traverse the value unless this is a set.
                if ( ! is_set ) {
                    if ( auto r = traverse_val(te.value->GetVal(), sink); r != TC_CONTINUE )
                        return r;
                }
            }

            return sink.EndTable();
        }
        case TYPE_VECTOR: {
            auto* vv = zval.AsVector();
            const auto& vt = vv->GetType<VectorType>();
            size_t len = vv->Size();
            const auto& raw = vv->RawVec();
            const auto& raw_yield_type = vv->RawYieldType();
            const auto* raw_yield_types = vv->RawYieldTypes();

            if ( auto r = sink.StartVector(*vt, len); r != TC_CONTINUE )
                return r;

            for ( size_t i = 0; i < len; i++ ) {
                const std::optional<ZVal>& opt_zval = raw[i];

                if ( opt_zval.has_value() ) {
                    const auto& zval_type = raw_yield_types ? (*raw_yield_types)[i] : raw_yield_type;
                    if ( auto r = traverse_zval(*zval_type, opt_zval.value(), sink); r != TC_CONTINUE )
                        return r;
                }
                else {
                    // A hole!
                    if ( auto r = sink.None(); r != TC_CONTINUE )
                        return r;
                }
            }

            return sink.EndVector();
        }
        case TYPE_ANY:
        case TYPE_ERROR:
        case TYPE_LIST: // Only used for indexing.
        case TYPE_TYPE:
        case TYPE_VOID:
        default: {
            // The above shouldn't show up during value traversal.
            reporter->InternalError("traverse_zval: unhandled type tag: %d %s", static_cast<int>(t.Tag()),
                                    type_name(t.Tag()));
            return TC_ABORTALL;
        }
    }

    return TC_CONTINUE;
}

} // namespace zeek::detail
