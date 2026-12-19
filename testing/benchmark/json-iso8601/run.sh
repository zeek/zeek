#!/usr/bin/env bash
# Compare JSON timestamp formatting between Zeek builds.
#
#   ./run.sh RECORDS ZEEK_BINARY...
#
# For every binary, runs bench.zeek with 1 and 4 streams, once with TS_ISO8601 and
# once with TS_EPOCH (plain doubles, no date formatting) as a floor. Prints wall
# and user CPU seconds, each the median of three runs. Source the build's
# zeek-path-dev.sh first, or set ZEEKPATH, so the binaries find their scripts.

set -euo pipefail
records=$1
shift
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

median() { sort -n | sed -n 2p; }

printf '%-24s %-7s %-10s %7s %7s\n' binary streams timestamps wall_s user_s
for zeek in "$@"; do
    for streams in 1 4; do
        for ts in TS_ISO8601 TS_EPOCH; do
            : >"$work/times"
            for _ in 1 2 3; do
                TIMEFORMAT='%R %U'
                { time (cd "$work" && "$zeek" -b "$here/bench.zeek" Bench::records="$records" \
                    Bench::streams="$streams" LogAscii::json_timestamps=JSON::"$ts"); } 2>>"$work/times"
                rm -f "$work"/bench*.log
            done
            printf '%-24s %-7s %-10s %7s %7s\n' "$(basename "$zeek")" "$streams" "$ts" \
                "$(cut -d' ' -f1 "$work/times" | median)" "$(cut -d' ' -f2 "$work/times" | median)"
        done
    done
done
