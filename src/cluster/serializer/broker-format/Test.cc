// See the file "COPYING" in the main distribution directory for copyright.

#include "zeek/Desc.h"
#include "zeek/Event.h"
#include "zeek/EventRegistry.h"
#include "zeek/ID.h"
#include "zeek/IntrusivePtr.h"
#include "zeek/RE.h"
#include "zeek/Type.h"
#include "zeek/Val.h"
#include "zeek/broker/Data.h"
#include "zeek/cluster/Event.h"
#include "zeek/cluster/serializer/broker-format/Serializer.h"
#include "zeek/cluster/serializer/broker/Serializer.h"
#include "zeek/net_util.h"
#include "zeek/telemetry/Manager.h"
#include "zeek/telemetry/Opaques.h"
#include "zeek/util-types.h"
#include "zeek/util.h"

// Include the broker-library for the time being for ground truth testing.
// This should be removed once Broker is completely optional.
#include "broker/format/bin.hh"

#include "zeek/3rdparty/doctest.h"

/**
 * Right now this file contains just some tests to compare behavior of the
 * original Broker implementation and the new broker-format implementation
 * to avoid the worst regressions.
 */
namespace {

constexpr bool enable_print_hex = false;

void print_hex(const char* what, const zeek::byte_buffer& b) {
    if ( ! enable_print_hex )
        return;

    std::fprintf(stderr, "%-30s: ", what);
    for ( size_t i = 0; i < b.size(); i++ ) {
        std::fprintf(stderr, "%02x%s", static_cast<uint8_t>(b[i]), (i + 1 < b.size()) ? ":" : "");
    }

    std::fprintf(stderr, "\n");
}

/**
 * Helper to read a colon separated hex string as byte buffer for testing.
 */
zeek::byte_buffer from_hex(std::string_view hex) {
    zeek::byte_buffer result;

    size_t idx = 0;
    while ( idx < hex.size() ) {
        if ( idx + 1 == hex.size() )
            throw std::invalid_argument("invalid number of characters");

        int c1 = zeek::util::decode_hex(hex[idx]);
        int c2 = zeek::util::decode_hex(hex[idx + 1]);
        if ( c1 < 0 || c2 < 0 )
            throw std::invalid_argument("invalid hex char in string");

        result.push_back(static_cast<std::byte>(static_cast<uint8_t>(c1) << 4 | static_cast<uint8_t>(c2)));

        if ( idx + 2 < hex.size() ) {
            // If something follows after two hex chars, it must be a ':'
            if ( hex[idx + 2] != ':' || idx + 3 == hex.size() )
                throw std::invalid_argument("invalid hex string");
        }

        idx += 3;
    }

    return result;
}

TEST_CASE("from_hex self test") {
    SUBCASE("empty") {
        auto r = from_hex("");
        CHECK(r.size() == 0);
    }
    SUBCASE("single byte") {
        auto r = from_hex("aa");
        REQUIRE(r.size() == 1);
        CHECK_EQ(r[0], std::byte{0xaa});
    }

    SUBCASE("two bytes") {
        auto r = from_hex("aa:bb");
        REQUIRE(r.size() == 2);
        CHECK_EQ(r[0], std::byte{0xaa});
        CHECK_EQ(r[1], std::byte{0xbb});
    }

    SUBCASE("two bytes upper") {
        auto r = from_hex("AA:BB");
        REQUIRE(r.size() == 2);
        CHECK_EQ(r[0], std::byte{0xaa});
        CHECK_EQ(r[1], std::byte{0xbb});
    }

    SUBCASE("errors") {
        CHECK_THROWS_AS(from_hex("aa:"), std::invalid_argument);
        CHECK_THROWS_AS(from_hex(":"), std::invalid_argument);
        CHECK_THROWS_AS(from_hex("zz"), std::invalid_argument);
        CHECK_THROWS_AS(from_hex("a:b"), std::invalid_argument);
        CHECK_THROWS_AS(from_hex("a:bb"), std::invalid_argument);
        CHECK_THROWS_AS(from_hex(":bb:"), std::invalid_argument);
    }
}


} // namespace

TEST_SUITE_BEGIN("compare implementations");

using zeek::cluster::format::broker::bin::v1::detail::BrokerFormatBinV1_Serializer;
using zeek::cluster::format::broker::bin::v1::detail::serialize;

TEST_CASE("serialization") {
    zeek::byte_buffer buf;
    zeek::byte_buffer broker_buf;

    // Just some ready to use Val instances.
    auto T = zeek::val_mgr->True();
    auto F = zeek::val_mgr->False();
    auto COUNT_FORTY_TWO = zeek::val_mgr->Count(42);
    auto STRING_FORTY_TWO = zeek::make_intrusive<zeek::StringVal>("forty two");
    auto INT_FORTY_TWO = zeek::val_mgr->Int(42);
    auto INT_MINUS_FORTY_TWO = zeek::val_mgr->Int(-42);
    auto ANY_VEC = zeek::id::find_type<zeek::VectorType>("any_vec");
    auto TABLE_STRING_OF_STRING = zeek::id::find_type<zeek::TableType>("table_string_of_string");
    auto SUBNET_SET = zeek::id::find_type<zeek::TableType>("subnet_set");

    auto TCP_80 = zeek::val_mgr->Port(80, TRANSPORT_TCP);
    auto UDP_53 = zeek::val_mgr->Port(53, TRANSPORT_UDP);
    auto UDP_5353 = zeek::val_mgr->Port(5353, TRANSPORT_UDP);
    auto ICMP_42 = zeek::val_mgr->Port(42, TRANSPORT_ICMP);
    auto UNKNOWN_42 = zeek::val_mgr->Port(42, TRANSPORT_UNKNOWN);

    SUBCASE("bool true") {
        serialize(T, buf);

        auto bval = zeek::Broker::detail::val_to_data(T.get());
        broker::format::bin::v1::encode(*bval, std::back_inserter(broker_buf));

        print_hex("true non-broker", buf);
        print_hex("true broker", broker_buf);

        auto expected = from_hex("01:01");

        CHECK_EQ(buf, expected);
        CHECK_EQ(buf, broker_buf);
    }

    SUBCASE("bool false") {
        serialize(F, buf);

        auto bval = zeek::Broker::detail::val_to_data(F.get());
        broker::format::bin::v1::encode(*bval, std::back_inserter(broker_buf));

        print_hex("false non-broker", buf);
        print_hex("false broker", broker_buf);

        auto expected = from_hex("01:00");

        CHECK_EQ(buf, broker_buf);
        CHECK_EQ(buf, expected);
    }

    SUBCASE("count") {
        serialize(COUNT_FORTY_TWO, buf);

        auto bval = zeek::Broker::detail::val_to_data(COUNT_FORTY_TWO.get());
        broker::format::bin::v1::encode(*bval, std::back_inserter(broker_buf));

        print_hex("count non-broker", buf);
        print_hex("count broker", broker_buf);

        auto expected = from_hex("02:00:00:00:00:00:00:00:2a");

        CHECK_EQ(buf, broker_buf);
        CHECK_EQ(buf, expected);
    }

    SUBCASE("int") {
        serialize(INT_FORTY_TWO, buf);
        serialize(INT_MINUS_FORTY_TWO, buf);

        auto bval = zeek::Broker::detail::val_to_data(INT_FORTY_TWO.get());
        broker::format::bin::v1::encode(*bval, std::back_inserter(broker_buf));
        auto bvalneg = zeek::Broker::detail::val_to_data(INT_MINUS_FORTY_TWO.get());
        broker::format::bin::v1::encode(*bvalneg, std::back_inserter(broker_buf));

        print_hex("int non-broker", buf);
        print_hex("int broker", broker_buf);

        auto expected = from_hex("03:00:00:00:00:00:00:00:2a:03:ff:ff:ff:ff:ff:ff:ff:d6");

        CHECK_EQ(buf, broker_buf);
        CHECK_EQ(buf, expected);
    }

    SUBCASE("string") {
        serialize(STRING_FORTY_TWO, buf);

        auto bval = zeek::Broker::detail::val_to_data(STRING_FORTY_TWO.get());
        broker::format::bin::v1::encode(*bval, std::back_inserter(broker_buf));

        print_hex("string non-broker", buf);
        print_hex("string broker", broker_buf);

        auto expected = from_hex("05:09:66:6f:72:74:79:20:74:77:6f");

        CHECK_EQ(buf, broker_buf);
        CHECK_EQ(buf, expected);
    }

    SUBCASE("long string") {
        constexpr int n = 2048 + 17;
        std::string s;
        for ( int i = 0; i < n; i++ ) {
            s.append(i % 2 == 0 ? "a" : "b");
        }

        auto sv = zeek::make_intrusive<zeek::StringVal>(s);

        serialize(sv, buf);

        auto bval = zeek::Broker::detail::val_to_data(sv.get());
        broker::format::bin::v1::encode(*bval, std::back_inserter(broker_buf));

        // print_hex("long string non-broker", buf);
        // print_hex("long string broker", broker_buf);

        CHECK_EQ(buf, broker_buf);
    }

    SUBCASE("addr") {
        auto ipv4 = zeek::make_intrusive<zeek::AddrVal>("192.168.0.1");
        auto ipv6 = zeek::make_intrusive<zeek::AddrVal>("2606:4700:4700::1111");

        serialize(ipv4, buf);
        serialize(ipv6, buf);

        auto bval4 = zeek::Broker::detail::val_to_data(ipv4.get());
        auto bval6 = zeek::Broker::detail::val_to_data(ipv6.get());
        broker::format::bin::v1::encode(*bval4, std::back_inserter(broker_buf));
        broker::format::bin::v1::encode(*bval6, std::back_inserter(broker_buf));

        print_hex("ip non-broker", buf);
        print_hex("ip broker", broker_buf);

        auto expected = from_hex(
            "06:00:00:00:00:00:00:00:00:00:00:ff:ff:c0:a8:00:01:06:26:06:47:00:"
            "47:00:00:00:00:00:00:00:00:00:11:11");

        CHECK_EQ(buf, broker_buf);
        CHECK_EQ(buf, expected);
    }

    SUBCASE("subnet") {
        auto sn4 = zeek::make_intrusive<zeek::SubNetVal>("192.168.0.1/16");
        auto sn6 = zeek::make_intrusive<zeek::SubNetVal>("2606:4700:4700::1111/96");

        serialize(sn4, buf);
        serialize(sn6, buf);

        auto bval4 = zeek::Broker::detail::val_to_data(sn4.get());
        auto bval6 = zeek::Broker::detail::val_to_data(sn6.get());
        broker::format::bin::v1::encode(*bval4, std::back_inserter(broker_buf));
        broker::format::bin::v1::encode(*bval6, std::back_inserter(broker_buf));

        print_hex("subnet non-broker", buf);
        print_hex("subnet broker", broker_buf);

        auto expected = from_hex(
            "07:00:00:00:00:00:00:00:00:00:00:ff:ff:c0:a8:00:00:70:07:26:06:47:"
            "00:47:00:00:00:00:00:00:00:00:00:00:00:60");

        CHECK_EQ(buf, broker_buf);
        CHECK_EQ(buf, expected);
    }

    SUBCASE("port") {
        serialize(TCP_80, buf);
        serialize(UDP_53, buf);
        serialize(UDP_5353, buf);
        serialize(ICMP_42, buf);
        serialize(UNKNOWN_42, buf);

        auto btcp = zeek::Broker::detail::val_to_data(TCP_80.get());
        auto budp53 = zeek::Broker::detail::val_to_data(UDP_53.get());
        auto budp5353 = zeek::Broker::detail::val_to_data(UDP_5353.get());
        auto bicmp = zeek::Broker::detail::val_to_data(ICMP_42.get());
        auto bunknown = zeek::Broker::detail::val_to_data(UNKNOWN_42.get());

        broker::format::bin::v1::encode(*btcp, std::back_inserter(broker_buf));
        broker::format::bin::v1::encode(*budp53, std::back_inserter(broker_buf));
        broker::format::bin::v1::encode(*budp5353, std::back_inserter(broker_buf));
        broker::format::bin::v1::encode(*bicmp, std::back_inserter(broker_buf));
        broker::format::bin::v1::encode(*bunknown, std::back_inserter(broker_buf));

        print_hex("port non-broker", buf);
        print_hex("port broker", broker_buf);

        auto expected = from_hex("08:00:50:01:08:00:35:02:08:14:e9:02:08:00:2a:03:08:00:2a:00");

        CHECK_EQ(buf, broker_buf);
        CHECK_EQ(buf, expected);
    }

    SUBCASE("double") {
        auto d1 = zeek::make_intrusive<zeek::DoubleVal>(42.0);
        auto d2 = zeek::make_intrusive<zeek::DoubleVal>(12345678.0);
        serialize(d1, buf);
        serialize(d2, buf);

        auto bd1 = zeek::Broker::detail::val_to_data(d1.get());
        auto bd2 = zeek::Broker::detail::val_to_data(d2.get());
        broker::format::bin::v1::encode(*bd1, std::back_inserter(broker_buf));
        broker::format::bin::v1::encode(*bd2, std::back_inserter(broker_buf));

        print_hex("d1/d2 non-broker", buf);
        print_hex("d1/d2 broker", broker_buf);

        auto expected = from_hex("04:40:45:00:00:00:00:00:00:04:41:67:8c:29:c0:00:00:00");

        CHECK_EQ(buf, broker_buf);
        CHECK_EQ(buf, expected);
    }

    SUBCASE("time and interval") {
        auto ts = zeek::make_intrusive<zeek::TimeVal>(12345678.0);
        auto td = zeek::make_intrusive<zeek::IntervalVal>(42.0);

        serialize(ts, buf);
        serialize(td, buf);

        auto bts = zeek::Broker::detail::val_to_data(ts.get());
        auto btd = zeek::Broker::detail::val_to_data(td.get());
        broker::format::bin::v1::encode(*bts, std::back_inserter(broker_buf));
        broker::format::bin::v1::encode(*btd, std::back_inserter(broker_buf));

        print_hex("ts/td non-broker", buf);
        print_hex("ts/td broker", broker_buf);

        auto expected = from_hex("09:00:2b:dc:54:27:b3:8c:00:0a:00:00:00:09:c7:65:24:00");

        CHECK_EQ(buf, broker_buf);
        CHECK_EQ(buf, expected);
    }

    SUBCASE("negative time and interval") {
        auto ts = zeek::make_intrusive<zeek::TimeVal>(-1.0);
        auto td = zeek::make_intrusive<zeek::IntervalVal>(-42.0);

        serialize(ts, buf);
        serialize(td, buf);

        auto bts = zeek::Broker::detail::val_to_data(ts.get());
        auto btd = zeek::Broker::detail::val_to_data(td.get());
        broker::format::bin::v1::encode(*bts, std::back_inserter(broker_buf));
        broker::format::bin::v1::encode(*btd, std::back_inserter(broker_buf));

        print_hex("negative ts/td non-broker", buf);
        print_hex("negative ts/td broker", broker_buf);

        auto expected = from_hex("09:ff:ff:ff:ff:c4:65:36:00:0a:ff:ff:ff:f6:38:9a:dc:00");

        CHECK_EQ(buf, broker_buf);
        CHECK_EQ(buf, expected);
    }

    SUBCASE("pattern") {
        auto* m1 = new zeek::RE_Matcher("ab*c", ".*ab*c.*");
        auto* m2 = new zeek::RE_Matcher("abc", ".*abc.*");
        auto p1 = zeek::make_intrusive<zeek::PatternVal>(m1);
        auto p2 = zeek::make_intrusive<zeek::PatternVal>(m2);

        serialize(p1, buf);
        serialize(p2, buf);

        auto bp1 = zeek::Broker::detail::val_to_data(p1.get());
        auto bp2 = zeek::Broker::detail::val_to_data(p2.get());
        broker::format::bin::v1::encode(*bp1, std::back_inserter(broker_buf));
        broker::format::bin::v1::encode(*bp2, std::back_inserter(broker_buf));

        print_hex("pattern non-broker", buf);
        print_hex("pattern broker", broker_buf);

        // Two vectors containing two strings.
        auto expected = from_hex(
            "0e:02:05:04:61:62:2a:63:05:08:2e:2a:61:62:2a:63:2e:2a:"
            "0e:02:05:03:61:62:63:05:07:2e:2a:61:62:63:2e:2a");

        CHECK_EQ(buf, broker_buf);
        CHECK_EQ(buf, expected);
    }

    SUBCASE("empty vector") {
        auto vv = zeek::make_intrusive<zeek::VectorVal>(ANY_VEC);

        serialize(vv, buf);

        auto bval = zeek::Broker::detail::val_to_data(vv.get());
        broker::format::bin::v1::encode(*bval, std::back_inserter(broker_buf));

        print_hex("empty vector non-broker", buf);
        print_hex("empty vector broker", broker_buf);

        auto expected = from_hex("0e:00");

        CHECK_EQ(buf, broker_buf);
        CHECK_EQ(buf, expected);
    }

    SUBCASE("count vector") {
        auto vv = zeek::make_intrusive<zeek::VectorVal>(ANY_VEC);

        vv->Append(zeek::val_mgr->Count(42));
        vv->Append(zeek::val_mgr->Count(4711));

        serialize(vv, buf);

        auto bval = zeek::Broker::detail::val_to_data(vv.get());
        broker::format::bin::v1::encode(*bval, std::back_inserter(broker_buf));

        print_hex("count vector non-broker", buf);
        print_hex("count vector broker", broker_buf);

        auto expected = from_hex("0e:02:02:00:00:00:00:00:00:00:2a:02:00:00:00:00:00:00:12:67");

        CHECK_EQ(buf, broker_buf);
        CHECK_EQ(buf, expected);
    }

    SUBCASE("mixed vector") {
        auto vv_outer = zeek::make_intrusive<zeek::VectorVal>(ANY_VEC);
        auto vv_inner = zeek::make_intrusive<zeek::VectorVal>(ANY_VEC);

        vv_inner->Append(COUNT_FORTY_TWO);
        vv_inner->Append(STRING_FORTY_TWO);
        vv_inner->Append(COUNT_FORTY_TWO);

        vv_outer->Append(T);
        vv_outer->Append(F);
        vv_outer->Append(COUNT_FORTY_TWO);
        vv_outer->Append(std::move(vv_inner));
        vv_outer->Append(T);

        serialize(vv_outer, buf);

        auto bval = zeek::Broker::detail::val_to_data(vv_outer.get());
        broker::format::bin::v1::encode(*bval, std::back_inserter(broker_buf));

        print_hex("mixed vector non-broker", buf);
        print_hex("mixed vector broker", broker_buf);

        auto expected = from_hex(
            "0e:05:01:01:01:00:02:00:00:00:00:00:00:00:2a:0e:03:02:00:00:00:00:"
            "00:00:00:2a:05:09:66:6f:72:74:79:20:74:77:6f:02:00:00:00:00:00:00:"
            "00:2a:01:01");

        CHECK_EQ(buf, broker_buf);
        CHECK_EQ(buf, expected);
    }

    SUBCASE("empty table") {
        auto tbl = zeek::make_intrusive<zeek::TableVal>(TABLE_STRING_OF_STRING);
        serialize(tbl, buf);

        auto bval = zeek::Broker::detail::val_to_data(tbl.get());
        broker::format::bin::v1::encode(*bval, std::back_inserter(broker_buf));

        print_hex("empty table non-broker", buf);
        print_hex("empty table broker", broker_buf);

        auto expected = from_hex("0d:00");

        CHECK_EQ(buf, broker_buf);
        CHECK_EQ(buf, expected);
    }

    SUBCASE("table string of string") {
        auto tbl = zeek::make_intrusive<zeek::TableVal>(TABLE_STRING_OF_STRING);

        auto key1 = zeek::make_intrusive<zeek::StringVal>("key1");
        auto value1 = zeek::make_intrusive<zeek::StringVal>("value1");
        auto key2 = zeek::make_intrusive<zeek::StringVal>("key2");
        auto value2 = zeek::make_intrusive<zeek::StringVal>("value2");
        tbl->Assign(key1, value1);
        tbl->Assign(key2, value2);

        serialize(tbl, buf);

        auto bval = zeek::Broker::detail::val_to_data(tbl.get());
        broker::format::bin::v1::encode(*bval, std::back_inserter(broker_buf));

        auto expected = from_hex(
            "0d:02:05:04:6b:65:79:31:05:06:76:61:6c:75:65:31:05:04:6b:65:79:32:"
            "05:06:76:61:6c:75:65:32");

        print_hex("table string of string non-broker", buf);
        print_hex("table string of string broker", broker_buf);

        CHECK_EQ(buf, broker_buf);
        CHECK_EQ(buf, expected);
    }

    SUBCASE("table composite index") {
        // table[count, string] of string
        zeek::TypeListPtr tl = zeek::make_intrusive<zeek::TypeList>();
        tl->Append(zeek::base_type(zeek::TYPE_COUNT));
        tl->Append(zeek::base_type(zeek::TYPE_STRING));

        auto tt = zeek::make_intrusive<zeek::TableType>(tl, zeek::base_type(zeek::TYPE_STRING));
        auto tbl = zeek::make_intrusive<zeek::TableVal>(tt);

        auto key1 = zeek::make_intrusive<zeek::ListVal>(zeek::TYPE_ANY);
        key1->Append(zeek::val_mgr->Count(42));
        key1->Append(zeek::make_intrusive<zeek::StringVal>("key1"));
        auto value1 = zeek::make_intrusive<zeek::StringVal>("value1");

        auto key2 = zeek::make_intrusive<zeek::ListVal>(zeek::TYPE_ANY);
        key2->Append(zeek::val_mgr->Count(4242));
        key2->Append(zeek::make_intrusive<zeek::StringVal>("key2"));
        auto value2 = zeek::make_intrusive<zeek::StringVal>("value2");

        tbl->Assign(key1, value1);
        tbl->Assign(key2, value2);

        serialize(tbl, buf);

        auto bval = zeek::Broker::detail::val_to_data(tbl.get());
        broker::format::bin::v1::encode(*bval, std::back_inserter(broker_buf));

        print_hex("table composite index non-broker", buf);
        print_hex("table composite index broker", broker_buf);

        auto expected = from_hex(
            "0d:02:0e:02:02:00:00:00:00:00:00:00:2a:05:04:6b:65:79:31:05:06:76:"
            "61:6c:75:65:31:0e:02:02:00:00:00:00:00:00:10:92:05:04:6b:65:79:32:"
            "05:06:76:61:6c:75:65:32");

        CHECK_EQ(buf, broker_buf);
        CHECK_EQ(buf, expected);
    }

    SUBCASE("set subnet") {
        auto set = zeek::make_intrusive<zeek::TableVal>(SUBNET_SET);

        auto key1 = zeek::make_intrusive<zeek::SubNetVal>("192.168.0.1/16");
        auto key2 = zeek::make_intrusive<zeek::SubNetVal>("10.0.0.10/8");

        set->Assign(key1, nullptr);
        set->Assign(key2, nullptr);

        serialize(set, buf);

        auto bval = zeek::Broker::detail::val_to_data(set.get());
        broker::format::bin::v1::encode(*bval, std::back_inserter(broker_buf));

        print_hex("set subnet non-broker", buf);
        print_hex("set subnet broker", broker_buf);

        auto expected = from_hex(
            "0c:02:07:00:00:00:00:00:00:00:00:00:00:ff:ff:0a:00:00:00:68:07:00:"
            "00:00:00:00:00:00:00:00:00:ff:ff:c0:a8:00:00:70");

        CHECK_EQ(buf, broker_buf);
        CHECK_EQ(buf, expected);
    }

    SUBCASE("set composite") {
        // set[count, string]
        zeek::TypeListPtr tl = zeek::make_intrusive<zeek::TypeList>();
        tl->Append(zeek::base_type(zeek::TYPE_COUNT));
        tl->Append(zeek::base_type(zeek::TYPE_STRING));

        auto st = zeek::make_intrusive<zeek::TableType>(tl, /*yield=*/nullptr);
        auto set = zeek::make_intrusive<zeek::TableVal>(st);

        auto key1 = zeek::make_intrusive<zeek::ListVal>(zeek::TYPE_ANY);
        key1->Append(zeek::val_mgr->Count(42));
        key1->Append(zeek::make_intrusive<zeek::StringVal>("key1"));

        auto key2 = zeek::make_intrusive<zeek::ListVal>(zeek::TYPE_ANY);
        key2->Append(zeek::val_mgr->Count(4242));
        key2->Append(zeek::make_intrusive<zeek::StringVal>("key2"));

        set->Assign(key1, nullptr);
        set->Assign(key2, nullptr);

        serialize(set, buf);

        auto bval = zeek::Broker::detail::val_to_data(set.get());
        broker::format::bin::v1::encode(*bval, std::back_inserter(broker_buf));

        print_hex("set composite non-broker", buf);
        print_hex("set composite broker", broker_buf);

        auto expected = from_hex(
            "0c:02:0e:02:02:00:00:00:00:00:00:00:2a:05:04:6b:65:79:31:0e:02:02:"
            "00:00:00:00:00:00:10:92:05:04:6b:65:79:32");

        CHECK_EQ(buf, broker_buf);
        CHECK_EQ(buf, expected);
    }

    /* Not implemented
    SUBCASE("opaque sha256") {
        auto hash = zeek::make_intrusive<zeek::SHA256Val>();
        hash->Init();
        hash->Feed("AAAA", 4);

        CHECK(serialize(hash, buf));

        auto bval = zeek::Broker::detail::val_to_data(hash.get());
        broker::format::bin::v1::encode(*bval, std::back_inserter(broker_buf));

        print_hex("opaque sha256", buf);
        print_hex("opaque sha256", broker_buf);

        auto expected = from_hex(
            "0e:02:05:09:53:48:41:32:35:36:56:61:6c:0e:02:01:01:05:70:67:e6:09:"
            "6a:85:ae:67:bb:72:f3:6e:3c:3a:f5:4f:a5:7f:52:0e:51:8c:68:05:9b:ab:"
            "d9:83:1f:19:cd:e0:5b:20:00:00:00:00:00:00:00:41:41:41:41:00:00:00:"
            "00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:"
            "00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:"
            "00:00:00:00:00:00:00:00:00:00:00:00:00:04:00:00:00:20:00:00:00");

        CHECK_EQ(buf, broker_buf);
        CHECK_EQ(buf, expected);
    }
    */

    SUBCASE("record mime_match") {
        auto rt = zeek::id::find_type<zeek::RecordType>("mime_match");
        auto rec = zeek::make_intrusive<zeek::RecordVal>(rt);

        rec->Assign(0, 42);
        rec->Assign(1, zeek::make_intrusive<zeek::StringVal>("text/plain"));

        serialize(rec, buf);

        auto bval = zeek::Broker::detail::val_to_data(rec.get());
        broker::format::bin::v1::encode(*bval, std::back_inserter(broker_buf));

        print_hex("record mime_match", buf);
        print_hex("record mime_match", broker_buf);

        auto expected = from_hex("0e:02:03:00:00:00:00:00:00:00:2a:05:0a:74:65:78:74:2f:70:6c:61:69:6e");

        CHECK_EQ(buf, broker_buf);
        CHECK_EQ(buf, expected);
    }

    SUBCASE("record optional fields") {
        auto rt = zeek::id::find_type<zeek::RecordType>("endpoint");
        auto rec = zeek::make_intrusive<zeek::RecordVal>(rt);

        rec->Assign(0, 42);   // size
        rec->Assign(1, 0);    // state
        rec->Assign(4, 4711); // flow_label

        serialize(rec, buf);

        auto bval = zeek::Broker::detail::val_to_data(rec.get());
        broker::format::bin::v1::encode(*bval, std::back_inserter(broker_buf));

        print_hex("record optional fields", buf);
        print_hex("record optional fields", broker_buf);

        auto expected =
            from_hex("0e:06:02:00:00:00:00:00:00:00:2a:02:00:00:00:00:00:00:00:00:00:00:02:00:00:00:00:00:00:12:67:00");

        CHECK_EQ(buf, broker_buf);
        CHECK_EQ(buf, expected);
    }

    SUBCASE("opaque unimplemented") {
        auto handle = zeek::telemetry_mgr->CounterInstance("test", "counter", {}, "help", "1");
        auto counter = zeek::make_intrusive<zeek::CounterMetricVal>(handle);

        auto r = serialize(counter, buf);
        CHECK_FALSE(r);

        auto bval = zeek::Broker::detail::val_to_data(counter.get());
        CHECK_FALSE(bval.has_value());
    }
}

TEST_CASE("event roundtrip") {
    auto nts = zeek::id::find_val<zeek::EnumVal>("EventMetadata::NETWORK_TIMESTAMP");
    REQUIRE(nts);

    bool registered = zeek::event_registry->RegisterMetadata(nts, zeek::base_type(zeek::TYPE_TIME));
    REQUIRE(registered);

    auto node_up = zeek::event_registry->Lookup("Cluster::node_up");
    auto worker_name = zeek::make_intrusive<zeek::StringVal>("worker-42");
    auto worker_id = zeek::make_intrusive<zeek::StringVal>("ff8b006a-2df7-4161-9fc2-55a421fec9c7");

    zeek::cluster::detail::BrokerBinV1_Serializer broker_serializer;
    BrokerFormatBinV1_Serializer broker_format_serializer;

    zeek::byte_buffer broker_format_buf;
    zeek::byte_buffer broker_buf;

    SUBCASE("node_up") {
        REQUIRE(node_up);
        zeek::cluster::Event ev{node_up, {worker_name, worker_id}, nullptr};

        CHECK(broker_format_serializer.SerializeEvent(broker_format_buf, ev));
        CHECK(broker_serializer.SerializeEvent(broker_buf, ev));

        print_hex("node_up", broker_format_buf);
        print_hex("node_up", broker_buf);

        CHECK_EQ(broker_format_buf, broker_buf);
        CHECK(! broker_format_buf.empty());

        auto broker_format_event = broker_format_serializer.UnserializeEvent(broker_format_buf);
        REQUIRE(broker_format_event);
        CHECK_EQ(broker_format_event->Args().size(), 2UL);
        CHECK_FALSE(broker_format_event->Metadata());

        auto broker_event = broker_format_serializer.UnserializeEvent(broker_format_buf);
        REQUIRE(broker_event);
        CHECK_EQ(broker_event->Args().size(), 2UL);
        CHECK_FALSE(broker_event->Metadata());
    }

    SUBCASE("node_up with meta") {
        REQUIRE(node_up);

        // Make two elements of vector metadata.
        auto meta = zeek::detail::MakeEventMetadataVector(12345678.0);
        zeek::detail::MetadataEntry entry{1, zeek::make_intrusive<zeek::TimeVal>(12345678.123456)};
        meta->push_back(entry);

        zeek::cluster::Event event{node_up, {worker_name, worker_id}, std::move(meta)};

        CHECK(broker_format_serializer.SerializeEvent(broker_format_buf, event));
        CHECK(broker_serializer.SerializeEvent(broker_buf, event));

        print_hex("node_up meta", broker_format_buf);
        print_hex("node_up meta", broker_buf);

        CHECK_EQ(broker_format_buf, broker_buf);
        CHECK(! broker_format_buf.empty());

        auto broker_format_event = broker_format_serializer.UnserializeEvent(broker_format_buf);
        REQUIRE(broker_format_event);
        CHECK_EQ(broker_format_event->HandlerName(), "Cluster::node_up");
        CHECK_EQ(broker_format_event->Args().size(), 2UL);
        CHECK_EQ(broker_format_event->Metadata()->size(), 2UL);

        auto broker_event = broker_serializer.UnserializeEvent(broker_format_buf);
        REQUIRE(broker_event);
        CHECK_EQ(broker_event->HandlerName(), "Cluster::node_up");
        CHECK_EQ(broker_event->Args().size(), 2UL);
        CHECK_EQ(broker_event->Metadata()->size(), 2UL);
    }

    SUBCASE("table_change_infos") {
        // Deserializing this crashed previously because the any type deserialization
        // not preserving Val* for any values. Only using the BrokerFormat here.
        const char raw[] =
            "\016\003\002\000\000\000\000\000\000\000\001\002\000\000\000\000\000\000\000\001\016\002\005\033Cluster::"
            "table_change_infos\016\002\016\003\005\026Test::table_identifier\011\030\355\275\024\000\273\320\000\005$"
            "ff8b006a-2df7-4161-9fc2-55a421fec9c7\016\002\016\005\013\021TABLE_ELEMENT_"
            "NEW\011\030\355\275\024\000\273\320\000\016\004\002\000\000\000\000\000\000\000*"
            "\002\000\000\000\000\000\000\022g\002\000\000\000\000\000\000\022g\002\000\000\000\000\000\000\000*"
            "\005\01542-"
            "4711-value\000\016\005\013\025TABLE_ELEMENT_CHANGED\011\030\355\275\024<"
            "V\232\000\016\004\002\000\000\000\000\000\000\000*"
            "\002\000\000\000\000\000\000\022g\002\000\000\000\000\000\000\022g\002\000\000\000\000\000\000\000*"
            "\005\0154711-42-value\000";


        auto span = std::span{reinterpret_cast<const std::byte*>(raw), sizeof(raw) - 1};
        auto in = zeek::byte_buffer{span.begin(), span.end()};
        BrokerFormatBinV1_Serializer broker_format_serializer;

        auto broker_format_event = broker_format_serializer.UnserializeEvent(in);
        REQUIRE(broker_format_event);
        CHECK_EQ(broker_format_event->HandlerName(), "Cluster::table_change_infos");
        CHECK_EQ(broker_format_event->Args().size(), 2UL);

        // Now serialize the event again and ensure it produces the very
        // same bytes that we had given.
        zeek::byte_buffer out;
        REQUIRE(broker_format_serializer.SerializeEvent(out, *broker_format_event));

        print_hex("TableChangeInfos", out);

        CHECK_EQ(in, out);
    }
}

TEST_SUITE_END();


TEST_SUITE_BEGIN("unserialize");

// Just a few test cases that caused crashes or memory leaks during tests.

using zeek::cluster::format::broker::bin::v1::detail::unserialize;

TEST_CASE("count") {
    auto buf = from_hex("02:00:00:00:00:00:00:00:2a");
    auto result = unserialize(buf, zeek::base_type(zeek::TYPE_COUNT));
    CHECK(result != nullptr);
    CHECK(result->AsCount() == 42);
}

TEST_CASE("any vector with two subnets") {
    // subnet parsing was buggy
    auto buf = from_hex(
        "0e:02:"                                                 // vector of two
        "07:00:00:00:00:00:00:00:00:00:00:ff:ff:c0:a8:00:00:70:" // subnet1
        "07:26:06:47:00:47:00:00:00:00:00:00:00:00:00:00:00:60"  // subnet2
    );

    auto result = unserialize(buf, zeek::base_type(zeek::TYPE_ANY));
    CHECK(result != nullptr);

    auto desc = zeek::obj_desc_short(result);
    CHECK_EQ(desc, "[192.168.0.0/16, 2606:4700:4700::/96]");
}

TEST_CASE("count with any") {
    auto buf = from_hex("02:00:00:00:00:00:00:00:2a");
    auto result = unserialize(buf, zeek::base_type(zeek::TYPE_ANY));
    CHECK(result != nullptr);
    CHECK(result->AsCount() == 42);
}

TEST_CASE("vector of count") {
    // vector with two counts, 42 and 4711, network byte order.
    auto vt = zeek::make_intrusive<zeek::VectorType>(zeek::base_type(zeek::TYPE_COUNT));
    auto buf = from_hex("0e:02:02:00:00:00:00:00:00:00:2a:02:00:00:00:00:00:00:12:67");

    auto result = unserialize(buf, vt);
    CHECK(result != nullptr);
    CHECK(result->AsVectorVal()->Size() == 2);

    auto desc = zeek::obj_desc_short(result);
    CHECK_EQ(desc, "[42, 4711]");
}

TEST_CASE("deserialization vec any") {
    auto buf = from_hex("0e:02:02:00:00:00:00:00:00:00:2a:02:00:00:00:00:00:00:12:67");
    auto result = unserialize(buf, zeek::base_type(zeek::TYPE_ANY));
    REQUIRE(result != nullptr);

    auto desc = zeek::obj_desc_short(result);
    CHECK_EQ(desc, "[42, 4711]");
}

TEST_CASE("deserialization vec any with hole") {
    auto buf = from_hex(
        "0e:03:"                      // vec len 3
        "02:00:00:00:00:00:00:00:2a:" // count 42
        "00:"                         // none
        "02:00:00:00:00:00:00:12:67"  // count 4711
    );

    auto result = unserialize(buf, zeek::base_type(zeek::TYPE_ANY));
    REQUIRE(result != nullptr);

    auto desc = zeek::obj_desc_short(result);
    CHECK_EQ(desc, "[42, , 4711]");
}

TEST_CASE("deserialization vec any with hole mix") {
    auto buf = from_hex(
        "0e:04:"                      // vec len 3
        "01:01:"                      // bool T
        "02:00:00:00:00:00:00:00:2a:" // count 42
        "00:"                         // none
        "02:00:00:00:00:00:00:12:67"  // count 4711
    );

    auto result = unserialize(buf, zeek::base_type(zeek::TYPE_ANY));
    REQUIRE(result != nullptr);

    auto desc = zeek::obj_desc_short(result);
    CHECK_EQ(desc, "[T, 42, , 4711]");
}

TEST_CASE("deserialization set any") {
    auto buf = from_hex(
        "0c:02:"                       // set with 2 entries
        "02:00:00:00:00:00:00:00:2a:"  // count, 42
        "02:00:00:00:00:00:00:12:67"); // count, 4711
    auto result = unserialize(buf, zeek::base_type(zeek::TYPE_ANY));
    REQUIRE(result != nullptr);

    auto desc = zeek::obj_desc_short(result);
    CHECK_EQ(desc, "[42, 4711]");
}

TEST_CASE("deserialization table any") {
    auto buf = from_hex(
        "0d:02:"                       // table with 2 entries
        "02:00:00:00:00:00:00:00:2a:"  // count, 42
        "02:00:00:00:00:00:00:00:01:"  // count, 1 (value)
        "02:00:00:00:00:00:00:12:67:"  // count, 4711
        "02:00:00:00:00:00:00:00:02"); // count, 2 (value)
                                       //
    auto result = unserialize(buf, zeek::base_type(zeek::TYPE_ANY));
    REQUIRE(result != nullptr);

    auto desc = zeek::obj_desc_short(result);
    CHECK_EQ(desc, "[42, 1, 4711, 2]");
}

TEST_CASE("deserialization table any composite index") {
    auto buf = from_hex(
        "0d:02:"                       // set with 2 entries
        "0e:02:"                       // vector with 2 entries (composite index)
        "02:00:00:00:00:00:00:00:2a:"  // count 42
        "02:00:00:00:00:00:00:00:2b:"  // count 43
        "02:00:00:00:00:00:00:00:01:"  // count 1 (value)
        "0e:02:"                       // vector with 2 entries (composite index)
        "02:00:00:00:00:00:00:12:67:"  // count 4711
        "02:00:00:00:00:00:00:12:68:"  // count 4712
        "02:00:00:00:00:00:00:00:02"); // count 2 (value)

    auto result = unserialize(buf, zeek::base_type(zeek::TYPE_ANY));
    REQUIRE(result != nullptr);

    auto desc = zeek::obj_desc_short(result);
    CHECK_EQ(desc, "[[42, 43], 1, [4711, 4712], 2]");
}

TEST_CASE("deserialization table any composite index mixed types") {
    auto buf = from_hex(
        "0d:02:"                      // set with 2 entries
        "0e:02:"                      // vector with 2 entries (composite index)
        "02:00:00:00:00:00:00:00:2a:" // count 42
        "0a:00:00:00:00:00:0f:42:40:" // interval 1 msec
        "01:01:"                      // bool T
        "0e:02:"                      // vector with 2 entries (composite index)
        "02:00:00:00:00:00:00:12:67:" // count 4711
        "0a:00:00:00:00:00:1e:84:80:" // interval 2 msec
        "01:00");                     // bool F (value)

    auto result = unserialize(buf, zeek::base_type(zeek::TYPE_ANY));
    REQUIRE(result != nullptr);

    auto desc = zeek::obj_desc_short(result);
    CHECK_EQ(desc, "[[42, 1.0 msec], T, [4711, 2.0 msecs], F]");
}

TEST_SUITE_END();
