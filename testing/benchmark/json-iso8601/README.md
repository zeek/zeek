# JSON ISO 8601 timestamp benchmark

`bench.zeek` writes records with four `time` fields to JSON log streams through the
ASCII writer. Each stream has its own writer thread. `run.sh` runs it for each Zeek
binary given, on 1 and 4 streams, with `JSON::TS_ISO8601` and with `JSON::TS_EPOCH`.
`TS_EPOCH` writes doubles and formats no dates, so it shows the cost without ISO
8601 formatting.

```sh
. build/zeek-path-dev.sh
testing/benchmark/json-iso8601/run.sh 2000000 /path/to/zeek-before /path/to/zeek-after
```

## Results

`zeek-before` is master at 04d4317260 and `zeek-after` adds the cache. Both are
Release builds. Each run writes 2,000,000 records per stream, which is 8,000,000
timestamps per stream. The host had 12 cores (AMD EPYC 9R05) and ran Ubuntu 24.04,
GCC 13.3 and glibc 2.39. Values are seconds, the median of three runs.

| Binary | Streams | Timestamps | Wall | User CPU |
| --- | --- | --- | --- | --- |
| zeek-before | 1 | TS_ISO8601 | 5.51 | 5.96 |
| zeek-before | 1 | TS_EPOCH | 3.05 | 3.47 |
| zeek-before | 4 | TS_ISO8601 | 7.82 | 21.47 |
| zeek-before | 4 | TS_EPOCH | 8.81 | 11.68 |
| zeek-after | 1 | TS_ISO8601 | 4.80 | 4.92 |
| zeek-after | 1 | TS_EPOCH | 3.13 | 3.58 |
| zeek-after | 4 | TS_ISO8601 | 8.73 | 13.87 |
| zeek-after | 4 | TS_EPOCH | 9.53 | 12.48 |

The main thread builds every record in script, so wall time mostly measures that
loop. Compare user CPU, which includes the writer threads. With `TS_ISO8601`, user
CPU drops by 17% on 1 stream and by 35% on 4 streams.
