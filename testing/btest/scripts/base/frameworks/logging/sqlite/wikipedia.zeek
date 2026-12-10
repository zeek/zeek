#
# @TEST-REQUIRES: which sqlite3
# @TEST-REQUIRES: has-writer Zeek::SQLiteWriter
# @TEST-GROUP: sqlite
#
# @TEST-EXEC: zeek -b -r $TRACES/wikipedia.pcap %INPUT Log::default_writer=Log::WRITER_SQLITE
# @TEST-EXEC: sqlite3 conn.sqlite 'select * from conn order by ts' | sort -n > conn.select
# @TEST-EXEC: sqlite3 http.sqlite 'select * from http order by ts' | sort -n > http.select
# @TEST-EXEC: TEST_DIFF_CANONIFIER="$TEST_DIFF_CANONIFIER | python3 normalize-floats.py" btest-diff conn.select
# @TEST-EXEC: TEST_DIFF_CANONIFIER="$TEST_DIFF_CANONIFIER | python3 normalize-floats.py" btest-diff http.select

@load base/protocols/http
@load base/protocols/dns
@load base/protocols/conn

# @TEST-START-FILE normalize-floats.py
# Normalize floats to 15 significant digits. Different sqlite3 CLI versions
# display floats with either 15 or 17 digits of precision.
import sys

for line in sys.stdin:
    fields = line.rstrip("\n").split("|")
    for i, f in enumerate(fields):
        try:
            v = float(f)
            short = f"{v:.15g}"
            if short != f"{v:.17g}":
                fields[i] = short
        except ValueError:
            pass
    print("|".join(fields))
# @TEST-END-FILE
