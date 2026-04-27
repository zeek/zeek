// See the file "COPYING" in the main distribution directory for copyright.
//
#include <zeek/IntrusivePtr.h>
#include <cstdint>
#include <iterator>
#include <span>
#include <vector>

#include "zeek/cluster/Serializer.h"

// A Val-based re-implementation of the Broker binary V1 format without going through
// the intermediate broker::data types.
namespace zeek {

class Val;
class Type;
using ValPtr = IntrusivePtr<Val>;
using TypePtr = IntrusivePtr<Type>;

using byte_buffer = std::vector<std::byte>;
using byte_buffer_span = std::span<const std::byte>;

namespace cluster {

namespace format::broker::bin::v1 {

/// A tag that discriminates the type of a @ref data or @ref variant object.
enum class variant_tag : uint8_t {
    none,          // 0
    boolean,       // 1
    count,         // 2
    integer,       // 3
    real,          // 4
    string,        // 5
    address,       // 6
    subnet,        // 7
    port,          // 8
    timestamp,     // 9
    timespan,      // 10
    enum_value,    // 11
    set,           // 12
    table,         // 13
    list,          // 14
    vector = list, // alias for backward compatibility
};

const char* variant_tag_name(variant_tag tag);

/**
 * Serialize value \a val into the the \a out iterator.
 */
bool serialize(const zeek::ValPtr& val, std::back_insert_iterator<zeek::byte_buffer> out);

/**
 * Unserialize a Val of type \a type from span \a s.
 */
ValPtr unserialize(zeek::byte_buffer_span buffer_span, const zeek::TypePtr& type);


} // namespace format::broker::bin::v1

namespace detail {

/**
 * Event serializer re-implementing the broker bin v1 format.
 */
class BrokerFormatBinV1_Serializer : public EventSerializer {
public:
    BrokerFormatBinV1_Serializer() : EventSerializer("broker-bin-v1") {}

    ~BrokerFormatBinV1_Serializer() override = default;

    bool SerializeEvent(byte_buffer& buf, const cluster::Event& event) override;

    std::optional<cluster::Event> UnserializeEvent(byte_buffer_span buf) override;
};

} // namespace detail

} // namespace cluster
} // namespace zeek
