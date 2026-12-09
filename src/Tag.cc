// See the file "COPYING" in the main distribution directory for copyright.

#include "zeek/Tag.h"

#include <cinttypes>

#include "zeek/Val.h"

namespace zeek {

const Tag Tag::Error;

Tag::Tag(type_t arg_type, subtype_t arg_subtype) : Tag(nullptr, arg_type, arg_subtype) {}

Tag::Tag(const EnumTypePtr& etype, type_t arg_type, subtype_t arg_subtype)
    : type(arg_type), subtype(arg_subtype), etype(etype) {
    assert(arg_type > 0);

    int64_t i = static_cast<int64_t>(static_cast<uint64_t>(type) | (static_cast<uint64_t>(subtype) << 31u));

    if ( etype )
        val = etype->GetEnumVal(i);
}

Tag::Tag(EnumValPtr arg_val) {
    assert(arg_val);

    val = std::move(arg_val);

    int64_t i = val->InternalInt();
    auto u = static_cast<uint64_t>(val->InternalInt());
    type = u & 0xffffffffu;
    subtype = (u >> 31u) & 0xffffffffu;
}

Tag::Tag(const Tag& other) {
    type = other.type;
    subtype = other.subtype;
    val = other.val;
    etype = other.etype;
}

Tag::Tag(Tag&& other) noexcept {
    type = other.type;
    subtype = other.subtype;
    val = std::move(other.val);
    etype = std::move(other.etype);
}

Tag::Tag() {
    val = nullptr;
    etype = nullptr;
}

Tag::~Tag() = default;

Tag& Tag::operator=(const Tag& other) {
    if ( this != &other ) {
        type = other.type;
        subtype = other.subtype;
        val = other.val;
        etype = other.etype;
    }

    return *this;
}

Tag& Tag::operator=(Tag&& other) noexcept {
    if ( this != &other ) {
        type = other.type;
        subtype = other.subtype;
        val = std::move(other.val);
        etype = std::move(other.etype);
    }

    return *this;
}

std::string Tag::AsString() const { return util::fmt("%" PRIu32 "/%" PRIu32, type, subtype); }

} // namespace zeek
