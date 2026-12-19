// See the file "COPYING" in the main distribution directory for copyright.

#include "zeek/threading/formatters/JSON.h"

#include "zeek/util.h"

#ifndef __STDC_LIMIT_MACROS
#define __STDC_LIMIT_MACROS
#endif

// NOLINTNEXTLINE(cppcoreguidelines-macro-usage)
#define RAPIDJSON_HAS_STDSTRING 1

#include <rapidjson/internal/ieee754.h>
#include <cerrno>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <ctime>

#include "zeek/Desc.h"
#include "zeek/threading/MsgThread.h"
#include "zeek/threading/formatters/detail/json.h"

namespace {

// Windows gmtime_r (via gmtime_s) rejects negative time_t values.
// Work around this by adding full 400-year Gregorian cycles to make
// the value non-negative, converting, then adjusting the year back.
// 400 Gregorian years = 146097 days (accounts for leap-year rules).
bool safe_gmtime(time_t ts, struct tm* result) {
    if ( gmtime_r(&ts, result) )
        return true;

#ifdef _MSC_VER
    if ( ts >= 0 )
        return false;

    constexpr int64_t kCycleYears = 400;
    constexpr int64_t kCycleSeconds = 146097LL * 86400LL;

    int cycles = 0;
    auto adjusted = static_cast<int64_t>(ts);
    while ( adjusted < 0 ) {
        adjusted += kCycleSeconds;
        ++cycles;
    }

    auto pos = static_cast<time_t>(adjusted);
    if ( ! gmtime_r(&pos, result) )
        return false;

    result->tm_year -= static_cast<int>(cycles * kCycleYears);
    return true;
#else
    return false;
#endif
}

} // namespace

namespace zeek::threading::formatter {

JSON::JSON(MsgThread* t, TimeFormat tf, bool arg_include_unset_fields, StringEscapePolicy string_escape_policy)
    : Formatter(t),
      timestamps(tf),
      include_unset_fields(arg_include_unset_fields),
      string_escape_policy(string_escape_policy) {
    // This is for the TSV escaping policy.
    desc.EnableUTF8();
    desc.EnableEscaping();
}

bool JSON::Describe(ODesc* desc, int num_fields, const Field* const* fields, Value** vals) const {
    rapidjson::StringBuffer buffer;
    zeek::json::detail::NullDoubleWriter writer(buffer);

    writer.StartObject();

    for ( int i = 0; i < num_fields; i++ ) {
        if ( vals[i]->present || include_unset_fields )
            BuildJSON(writer, vals[i], fields[i]->name);
    }

    writer.EndObject();
    desc->Add(buffer.GetString());

    return true;
}

bool JSON::Describe(ODesc* desc, Value* val, const std::string& name) const {
    if ( desc->IsBinary() ) {
        GetThread()->Error("json formatter: binary format not supported");
        return false;
    }

    if ( (! val->present && ! include_unset_fields) || name.empty() )
        return true;

    rapidjson::Document doc;
    rapidjson::StringBuffer buffer;
    zeek::json::detail::NullDoubleWriter writer(buffer);

    writer.StartObject();
    BuildJSON(writer, val, name);
    writer.EndObject();

    desc->Add(buffer.GetString());
    return true;
}

Value* JSON::ParseValue(const std::string& s, const std::string& name, TypeTag type, TypeTag subtype) const {
    GetThread()->Error("JSON formatter does not support parsing yet.");
    return nullptr;
}

void JSON::BuildJSON(zeek::json::detail::NullDoubleWriter& writer, Value* val, const std::string& name) const {
    if ( ! name.empty() )
        writer.Key(name);

    if ( ! val->present ) {
        writer.Null();
        return;
    }

    switch ( val->type ) {
        case TYPE_BOOL: writer.Bool(val->val.int_val != 0); break;

        case TYPE_INT: writer.Int64(val->val.int_val); break;

        case TYPE_COUNT: writer.Uint64(val->val.uint_val); break;

        case TYPE_PORT: writer.Uint64(val->val.port_val.port); break;

        case TYPE_SUBNET: writer.String(Formatter::Render(val->val.subnet_val)); break;

        case TYPE_ADDR: writer.String(Formatter::Render(val->val.addr_val)); break;

        case TYPE_DOUBLE:
        case TYPE_INTERVAL: writer.Double(val->val.double_val); break;

        case TYPE_TIME: {
            if ( timestamps == TS_ISO8601 ) {
                double integ;
                double frac = modf(val->val.double_val, &integ);

                if ( frac < 0 )
                    frac += 1;

                // Round here rather than when printing, so that a fraction that
                // rounds up to a full second carries into the next second instead
                // of printing as ".1000000".
                auto usecs = static_cast<int64_t>(std::nearbyint(fabs(frac) * 1000000));
                auto secs = static_cast<int64_t>(floor(val->val.double_val));

                if ( usecs >= 1000000 ) {
                    usecs -= 1000000;
                    ++secs;
                }

                // Consecutive timestamps mostly fall within the same second, so
                // format the date and time only when the second changes. This
                // also keeps gmtime_r(), which takes a process-wide lock in glibc,
                // off the per-value path.
                if ( iso8601_date.empty() || secs != iso8601_secs ) {
                    char buffer[40];
                    time_t the_time = static_cast<time_t>(secs);
                    struct tm t;

                    if ( ! safe_gmtime(the_time, &t) || ! strftime(buffer, sizeof(buffer), "%Y-%m-%dT%H:%M:%S", &t) ) {
                        iso8601_date.clear();
                        GetThread()->Error(
                            GetThread()->Fmt("json formatter: failure getting time: (%lf)", val->val.double_val));
                        // This was a failure, doesn't really matter what gets put here
                        // but it should probably stand out...
                        writer.String("2000-01-01T00:00:00.000000");
                        break;
                    }

                    iso8601_secs = secs;
                    iso8601_date = buffer;
                }

                // The date and time, then ".", six digits of microseconds and "Z".
                char buffer[48];
                size_t n = iso8601_date.size();
                memcpy(buffer, iso8601_date.data(), n);
                buffer[n] = '.';

                for ( int i = 6; i >= 1; --i ) {
                    buffer[n + i] = static_cast<char>('0' + usecs % 10);
                    usecs /= 10;
                }

                buffer[n + 7] = 'Z';
                writer.String(buffer, n + 8);
            }

            else if ( timestamps == TS_EPOCH )
                writer.Double(val->val.double_val);

            else if ( timestamps == TS_MILLIS ) {
                // ElasticSearch uses milliseconds for timestamps
                writer.Int64(static_cast<int64_t>(val->val.double_val * 1000));
            }
            else if ( timestamps == TS_MILLIS_UNSIGNED ) {
                // Without the cast through int64_t the resulting
                // uint64_t value is zero for negative timestamps
                // on arm64. This is UB territory, a negative value
                // cannot be represented in uint64_t and so the
                // compiler is free to do whatever. Prevent this by
                // casting through an int64_t.
                //
                // https://stackoverflow.com/a/55057221
                uint64_t v = static_cast<uint64_t>(static_cast<int64_t>(val->val.double_val * 1000));
                writer.Uint64(v);
            }

            break;
        }

        case TYPE_STRING: {
            std::string_view sv = {val->val.string_val.data, static_cast<size_t>(val->val.string_val.length)};

            switch ( string_escape_policy ) {
                case STRING_ESCAPE_POLICY_HEX: {
                    writer.String(util::escape_utf8(sv, util::ESCAPE_UNPRINTABLE_CONTROLS));
                    break;
                }
                case STRING_ESCAPE_POLICY_PUA: {
                    auto s = util::escape_string_for_json(sv, "\\udb80\\udc");
                    writer.RawValue(s.data(), s.size(), rapidjson::kStringType);
                    break;
                }
                case STRING_ESCAPE_POLICY_TSV: {
                    desc.Clear();
                    desc.Add(sv);

                    writer.String(desc.Description(), desc.Size());
                    break;
                }
                default: reporter->Warning("Unhandled string escape policy in JSON::BuildJSON"); break;
            }

            break;
        }

        case TYPE_ENUM:
        case TYPE_FILE:
        case TYPE_FUNC: {
            writer.String(util::escape_utf8({val->val.string_val.data, static_cast<size_t>(val->val.string_val.length)},
                                            util::ESCAPE_UNPRINTABLE_CONTROLS));
            break;
        }

        case TYPE_TABLE: {
            writer.StartArray();

            for ( zeek_int_t idx = 0; idx < val->val.set_val.size; idx++ )
                BuildJSON(writer, val->val.set_val.vals[idx]);

            writer.EndArray();
            break;
        }

        case TYPE_VECTOR: {
            writer.StartArray();

            for ( zeek_int_t idx = 0; idx < val->val.vector_val.size; idx++ )
                BuildJSON(writer, val->val.vector_val.vals[idx]);

            writer.EndArray();
            break;
        }

        default: reporter->Warning("Unhandled type in JSON::BuildJSON"); break;
    }
}

} // namespace zeek::threading::formatter
