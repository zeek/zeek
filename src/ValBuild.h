// See the file "COPYING" in the main distribution directory for copyright.

#pragma once

#include <algorithm>
#include <cassert>
#include <chrono>
#include <concepts>
#include <cstdint>
#include <memory>
#include <optional>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

#include "zeek/ID.h"
#include "zeek/IntrusivePtr.h"
#include "zeek/RE.h"
#include "zeek/Type.h"
#include "zeek/Val.h"
#include "zeek/ZVal.h"
#include "zeek/util-types.h"

namespace zeek::detail {

/**
 * A concept for a source from which to build Val instances. This is pull-based
 * and may be implemented by a deserializer, but could also be useful as a
 * primitive to implement conversions.
 *
 * The PeekTag() method is needed for wire-tag driven deserialization when
 * the destination type is unknown (TYPE_ANY). See the build_any() template
 * function in this file for how this is used.
 *
 * See also ValTraverse.h for the related ValSink concept and the related
 * traverse_val() and traverse_zval() template functions.
 *
 * This currently assumes a source can tell how many elements are in a vector or
 * table/set upfront. This works for the original Broker binary format. A future
 * extension could be a HasNext().
 *
 * The PeekTag() and build_any() logic is also fairly specific to the original
 * Broker binary format and may not be applicable to richer formats right now.
 * This is a conscious scope limitation at this point.
 */
template<class S>
concept ValSource = requires(S s) {
    { s.Bool() } -> std::same_as<std::optional<bool>>;
    { s.Int() } -> std::same_as<std::optional<zeek_int_t>>;
    { s.Count() } -> std::same_as<std::optional<zeek_uint_t>>;
    { s.Double() } -> std::same_as<std::optional<double>>;
    { s.Time() } -> std::same_as<std::optional<std::chrono::sys_time<std::chrono::duration<double>>>>;
    { s.Interval() } -> std::same_as<std::optional<std::chrono::duration<double>>>;
    { s.String() } -> std::same_as<std::optional<std::string_view>>;
    { s.Pattern() } -> std::same_as<std::unique_ptr<RE_Matcher>>;
    { s.Enum() } -> std::same_as<std::optional<std::variant<zeek_int_t, std::string_view>>>;
    { s.Addr() } -> std::same_as<std::optional<IPAddr>>;
    { s.SubNet() } -> std::same_as<std::optional<IPPrefix>>;
    { s.Port() } -> std::same_as<std::optional<std::pair<uint16_t, TransportProto>>>;
    // Returns the number of entries in the vector.
    { s.StartVector() } -> std::same_as<std::optional<size_t>>;
    // Returns number of entries and whether this is a set.
    { s.StartTable() } -> std::same_as<std::optional<std::pair<size_t, bool>>>;
    // Returns the number of record fields.
    { s.StartRecord() } -> std::same_as<std::optional<size_t>>;
    // Returns the number of indices for the table key.
    { s.StartTableKey() } -> std::same_as<std::optional<size_t>>;
    // Consume a none value (e.g. optional record field, or hole in vector)
    // and return true, else returns false.
    { s.TryNone() } -> std::same_as<bool>;
    // Peek at the next TypeTag that a source can provide. This is used by
    // build_any() for wire-tag driven decoding of any typed values.
    { s.PeekTag() } -> std::same_as<TypeTag>;
};

/**
 * Build a ZVal instance of type \a t using source \a source.
 *
 * @param t The type.
 * @param source The source from which to read.
 *
 * @return A new ZVal instance or std::nullopt on error.
 */
template<class Source>
    requires ValSource<Source>
std::optional<ZVal> build_zval(const TypePtr& t, Source& source);

/**
 * Build a value using \c PeekTag() to construct a Val instance with a
 * type as guided by the tag provided from the \a source.
 *
 * @return A pointer to a new Val instance, or nil on error.
 */
template<class Source>
    requires ValSource<Source>
ValPtr build_any(Source& source);

/**
 * A ZVal to Val helper that adopts the reference of managed values.
 * The default ToVal() increases the reference count for managed values
 * so it requires fiddling to keep it correct. Supposedly could do
 * std::move(zval)->ToVal() or similar that would do the right thing.
 */
inline ValPtr zval_to_val(const TypePtr& t, ZVal&& zval) {
    auto v = zval.ToVal(t);
    if ( ZVal::IsManagedType(t) ) {
        ZVal::DeleteManagedType(zval);
        zval.ClearManagedVal();
    }
    return v;
}

/**
 * Build a Val instance of type \a t using source \a source.
 *
 * @param t The type.
 * @param source The source from which to read.
 *
 * @return A pointer to a new Val instance, or nil on error.
 */
template<class Source>
    requires ValSource<Source>
ValPtr build_val(const TypePtr& t, Source& source) {
    if ( t->Tag() == TYPE_ANY )
        return build_any(source);

    auto ozval = build_zval(t, source);

    if ( ! ozval.has_value() )
        return nullptr;

    return zval_to_val(t, std::move(*ozval));
}

// Limits for vector Reserve() calls to avoid OOMs when fuzzing.
constexpr size_t max_vec_reserve = 32;


// build_zval() implementation
template<class Source>
    requires ValSource<Source>
std::optional<ZVal> build_zval(const TypePtr& t, Source& source) {
    switch ( t->Tag() ) {
        case TYPE_BOOL: {
            if ( auto r = source.Bool(); r.has_value() )
                return ZVal(*r);

            return std::nullopt;
        }
        case TYPE_INT: {
            if ( auto r = source.Int(); r.has_value() )
                return ZVal(*r);

            return std::nullopt;
        }
        case TYPE_COUNT: {
            if ( auto r = source.Count(); r.has_value() )
                return ZVal(*r);

            return std::nullopt;
        }
        case TYPE_DOUBLE: {
            if ( auto r = source.Double(); r.has_value() )
                return ZVal(*r);

            return std::nullopt;
        }
        case TYPE_TIME: {
            if ( auto r = source.Time(); r.has_value() ) {
                auto seconds = r->time_since_epoch().count();
                static_assert(std::same_as<decltype(seconds), double>); // just making sure
                return ZVal(seconds);
            }

            return std::nullopt;
        }
        case TYPE_INTERVAL: {
            if ( auto r = source.Interval(); r.has_value() ) {
                auto seconds = r->count(); // this is the raw count of a std::chrono::duration<double>
                static_assert(std::same_as<decltype(seconds), double>); // just making sure
                return ZVal(seconds);
            }

            return std::nullopt;
        }
        case TYPE_STRING: {
            if ( auto r = source.String(); r.has_value() ) {
                auto* sv = new StringVal(*r);
                return ZVal(sv);
            }

            return std::nullopt;
        }
        case TYPE_ENUM: {
            // This uses an optional<variant<...>> to allow enum values to
            // be transported as strings, but also zeek_int_t values. Strings
            // are safer, but this is a generic value builder, so zeek_int_t
            // seems acceptable for in-process uses for performance.
            if ( auto r = source.Enum(); r.has_value() ) {
                zeek_int_t enum_value;
                if ( r->index() == 0 ) {
                    enum_value = std::get<0>(*r);
                }
                else {
                    std::string name{std::get<1>(*r)};
                    auto enum_id = id::find(name);
                    if ( ! enum_id || ! enum_id->IsEnumConst() || ! same_type(enum_id->GetType(), t) )
                        return std::nullopt;

                    enum_value = enum_id->GetVal()->AsEnum();
                }

                if ( enum_value < 0 )
                    return std::nullopt;

                return ZVal(enum_value);
            }

            return std::nullopt;
        }
        case TYPE_PATTERN: {
            if ( std::unique_ptr<RE_Matcher> r = source.Pattern(); r != nullptr ) {
                auto* pattern_val = new PatternVal(r.release());
                return ZVal(pattern_val);
            }

            return std::nullopt;
        }
        case TYPE_ADDR: {
            if ( auto r = source.Addr(); r.has_value() ) {
                auto* addr_val = new AddrVal(*r);
                return ZVal(addr_val); // adopts ref
            }

            return std::nullopt;
        }
        case TYPE_SUBNET: {
            if ( auto r = source.SubNet(); r.has_value() ) {
                auto* subnet_val = new SubNetVal(*r);
                return ZVal(subnet_val); // adopts ref
            }

            return std::nullopt;
        }
        case TYPE_PORT: {
            if ( auto r = source.Port(); r.has_value() ) {
                auto [port, proto] = *r;
                zeek_uint_t masked = PortVal::Mask(port, proto);
                return ZVal(masked);
            }

            return std::nullopt;
        }
        case TYPE_FILE: { // NOLINT(bugprone-branch-clone)
            // TODO: Not yet implemented in the Serializer.
            return std::nullopt;
        }
        case TYPE_FUNC: {
            // TODO: Not yet implemented in the Serializer.
            return std::nullopt;
        }
        case TYPE_OPAQUE: {
            // TODO: Not yet implemented in the serializer and might
            // change the OpaqueVal API for this, too.
            return std::nullopt;
        }
        case TYPE_RECORD: {
            auto rr = source.StartRecord();
            auto rt = cast_intrusive<RecordType>(t);

            size_t num_fields = static_cast<size_t>(rt->NumFields());

            if ( ! rr.has_value() || num_fields != *rr )
                return std::nullopt;

            const auto* field_decls = rt->Types();

            // XXX: Make this use a ZVal or Append() API, but these are
            // protected today, so for now do it via the classic
            // RecordVal::Assign() using ValPtr instead.
            auto rv = make_intrusive<RecordVal>(rt, /*init_fields=*/true);

            for ( size_t i = 0; i < num_fields; ++i ) {
                // If there's a hole, skip the field. This may
                // leave non-&optional fields unset, but we do
                // the same on the serializer side and this only
                // results in non-fatal scripting errors when
                // the field is accessed.
                if ( source.TryNone() )
                    continue;

                const auto& field_type = rt->GetFieldType(i);

                auto zval = build_zval(field_type, source);
                if ( ! zval.has_value() )
                    return std::nullopt;

                rv->Assign(i, zval_to_val(field_type, std::move(*zval)));
            }

            return ZVal(rv.release());
        }
        case TYPE_TABLE: {
            auto tt = cast_intrusive<TableType>(t);
            const auto& indices = tt->GetIndices();
            const auto& itypes = indices->GetTypes();
            size_t nindices = tt->GetIndexTypes().size();
            bool is_table = tt->IsTable();

            auto rt = source.StartTable();

            if ( ! rt.has_value() )
                return std::nullopt;

            auto [entries, source_is_set] = *rt;

            // Source says set, type says table, or the inverse?
            if ( source_is_set == is_table )
                return std::nullopt;

            auto tv = make_intrusive<TableVal>(tt);

            for ( size_t i = 0; i < entries; i++ ) {
                ValPtr key;
                ValPtr val;

                auto key_len = source.StartTableKey();
                if ( ! key_len.has_value() || *key_len != nindices )
                    return std::nullopt;

                if ( nindices > 1 ) {
                    std::vector<ValPtr> index_vals;
                    index_vals.reserve(nindices);

                    for ( size_t j = 0; j < nindices; j++ ) {
                        auto jval = build_val(itypes[j], source);
                        if ( ! jval )
                            return std::nullopt;

                        index_vals.push_back(std::move(jval));
                    }

                    key = make_intrusive<ListVal>(indices, std::move(index_vals));
                }
                else if ( nindices == 1 ) {
                    // Don't wrap the key in a ListVal.
                    key = build_val(itypes[0], source);
                    if ( ! key )
                        return std::nullopt;
                }
                else {
                    reporter->InternalError("unreachable");
                }

                if ( is_table ) {
                    auto zval = build_zval(tt->Yield(), source);
                    if ( ! zval.has_value() )
                        return std::nullopt;

                    val = zval_to_val(tt->Yield(), std::move(*zval));
                }

                if ( ! tv->Assign(std::move(key), std::move(val)) )
                    return std::nullopt; // propagate typing issues
            }

            return ZVal(tv.release());
        }
        case TYPE_VECTOR: {
            auto rv = source.StartVector();

            if ( ! rv.has_value() )
                return std::nullopt;

            size_t entries = *rv;

            auto vt = cast_intrusive<VectorType>(t);
            auto vv = make_intrusive<VectorVal>(vt);
            vv->Reserve(std::min(max_vec_reserve, entries));

            const auto& yt = vt->Yield();

            for ( size_t i = 0; i < entries; i++ ) {
                if ( source.TryNone() )
                    continue;

                // Using ZVals here might be nice, but this constructs
                // yield_types properly for mixed vectors.
                auto val = build_val(yt, source);
                if ( ! val )
                    return std::nullopt;

                vv->Assign(i, std::move(val));
            }

            // Fill vector with holes at the end, if any.
            vv->Resize(entries);

            // Create a ZVal that adopts the reference.
            return ZVal(vv.release());
        }
        case TYPE_ANY: {
            auto any_val = build_any(source);
            if ( any_val ) {
                // Created values must always have a non-any type...
                assert(any_val->GetType()->Tag() != TYPE_ANY);
                // But kept as managed value (any_val) within a ZVal.
                return ZVal(any_val.release());
            }

            return std::nullopt;
        }
        case TYPE_LIST:  // ListVals do not really exist right now.
        case TYPE_TYPE:  // No Type() callback.
        case TYPE_VOID:  // Not a value.
        case TYPE_ERROR: // Not a value.
            break;
    }

    reporter->InternalError("unhandled val tag: %d", static_cast<int>(t->Tag()));
    return std::nullopt;
}

// build_any() implementation
template<class Source>
    requires ValSource<Source>
ValPtr build_any(Source& source) {
    // Let the source dictate the next type to build.
    const auto tag = source.PeekTag();

    switch ( tag ) {
        case TYPE_ADDR:
        case TYPE_BOOL:
        case TYPE_COUNT:
        case TYPE_DOUBLE:
        case TYPE_INT:
        case TYPE_INTERVAL:
        case TYPE_PORT:
        case TYPE_STRING:
        case TYPE_SUBNET:
        case TYPE_TIME: {
            // All atomic types can be constructed via build_zval()
            // and then wrapped in a Val with ToVal() using the
            // proper base type.
            const auto& t = base_type(tag);
            auto zval = build_zval(t, source);
            if ( ! zval )
                return nullptr;

            return zval_to_val(t, std::move(*zval));
        }
        case TYPE_ENUM: {
            // When working with any types, can only support
            // the full enum identifier.
            auto re = source.Enum();
            if ( ! re.has_value() )
                return nullptr;

            if ( re->index() != 1 )
                return nullptr;

            std::string name{std::get<1>(*re)};
            auto enum_id = id::find(name);
            if ( ! enum_id || ! enum_id->IsEnumConst() )
                return nullptr;

            return enum_id->GetVal();
        }
        case TYPE_VECTOR: {
            // If source gives TYPE_VECTOR, allocate a vector of any
            // as we cannot tell if it is pure.
            static const auto any_vec = id::find_type<VectorType>("any_vec");

            auto rv = source.StartVector();
            if ( ! rv ) {
                reporter->InternalWarning("build_any: source yielded TYPE_VECTOR, but StartVector() failed");
                return nullptr;
            }

            size_t entries = *rv;
            auto vec = make_intrusive<VectorVal>(any_vec);
            vec->Reserve(std::min(max_vec_reserve, entries));

            for ( size_t i = 0; i < entries; ++i ) {
                // Try to read a hole/none entry in the vector.
                if ( source.TryNone() ) {
                    // Skip a none value and treat it as a hole.
                    continue;
                }

                // Construct all contained values as anys.
                auto vec_element = build_any(source);
                if ( ! vec_element ) {
                    reporter->InternalWarning("build_any: failed element %zu", i);
                    return nullptr;
                }

                vec->Assign(i, std::move(vec_element));
            }

            // Fill vector with holes at the end, if any.
            vec->Resize(entries);

            return vec;
        }
        case TYPE_TABLE: {
            // A table tag is converted to a vector of any, either with
            // pairs of values if it is a table, or with just key values
            // if it is a set. The source indicates which one of the two
            // it is via source.StartTable(). Composite/multi index keys
            // create a nested vector of any value similar to what is done
            // for &publish_on_change.
            static const auto any_vec = id::find_type<VectorType>("any_vec");
            auto tr = source.StartTable();
            if ( ! tr ) {
                reporter->InternalWarning("build_any: source yielded TYPE_TABLE, but StartTable() failed");
                return nullptr;
            }

            auto [entries, is_set] = *tr;
            auto vec = make_intrusive<VectorVal>(any_vec);
            vec->Reserve(std::min(max_vec_reserve, (is_set ? 1 : 2) * entries));

            for ( size_t i = 0; i < entries; i++ ) {
                auto kr = source.StartTableKey();
                if ( ! kr )
                    return nullptr;

                auto key_len = *kr;

                ValPtr key;

                if ( key_len > 1 ) {
                    auto key_vec = make_intrusive<VectorVal>(any_vec);
                    key_vec->Reserve(std::min(max_vec_reserve, key_len));

                    for ( size_t j = 0; j < key_len; j++ ) {
                        auto kj = build_any(source);
                        if ( ! kj )
                            return nullptr;

                        key_vec->Append(std::move(kj));
                    }

                    key = std::move(key_vec);
                }
                else if ( key_len == 1 ) {
                    key = build_any(source);
                    if ( ! key )
                        return nullptr;
                }
                else {
                    reporter->InternalWarning("build_any: table key_len is 0");
                    return nullptr;
                }

                vec->Append(std::move(key));

                if ( ! is_set ) {
                    ValPtr value = build_any(source);
                    if ( ! value )
                        return nullptr;

                    vec->Append(std::move(value));
                }
            }

            return vec;
        }
        case TYPE_VOID: {
            // This should not happen. TYPE_VOID might be a hole or none
            // value, but they should only ever appear inside TYPE_VECTOR
            // where it's explicitly handled.
            reporter->InternalWarning("build_any: source yielded TYPE_VOID");
            return nullptr;
        }
        case TYPE_FILE:
        case TYPE_FUNC:
        case TYPE_LIST:
        case TYPE_OPAQUE:
        case TYPE_PATTERN:
        case TYPE_RECORD:
        case TYPE_TYPE: {
            // The broker-format source and the original Broker binary format
            // do not yield any of the above tags as all of them are serialized as
            // vectors (except for file, which is a string) for efficiency or are
            // otherwise not valid.
            //
            // So these are simply not supported right now and would need a bit
            // of extension of the ValSource concept (e.g. StartRecord() may need
            // to return the type name of the record to be constructed), but given
            // the current in-tree binary format doesn't support any of this, punt
            // on their design/implementation.
            reporter->InternalWarning("build_any: source yielded unsupported type tag %d %s", static_cast<int>(tag),
                                      type_name(tag));
            return nullptr;
        }
        case TYPE_ANY: {
            reporter->InternalWarning("build_any: source yielded TYPE_ANY");
            return nullptr;
        }
        case TYPE_ERROR: {
            // TYPE_ERROR means that no or an invalid TypeTag was found, stop.
            return nullptr;
        }
    }

    reporter->InternalError("build_any: should not be reached");
    return nullptr;
}

} // namespace zeek::detail
