// See the file "COPYING" in the main distribution directory for copyright.

// Probabilistic data structure fuzzer.
//
// src/probabilistic (BitVector, CounterVector, Hasher, BloomFilter,
// CardinalityCounter, Topk) implements the probabilistic data structures used
// by intel/broker-facing script frameworks, fed with arbitrary keys and
// values. Everything in that directory was 0%-covered in production.
//
// The harness drives all six components with a fuzzed op stream:
//   byte 0: 0 = BasicBloomFilter, 1 = CountingBloomFilter,
//           2 = CardinalityCounter (HyperLogLog), 3 = TopkVal
// Bloom filters:
//   u16 cells (clamped 2..65535), u8 counter width (counting only; 1..32),
//   then ops: u8 (0=add 1=decrement 2=count 3=empty 4=merge 5=intersect
//   6=clone+internalstate), key (u16 + bytes). Merge/Intersect build a second
//   filter with identical parameters and the same keys.
// CardinalityCounter:
//   u8 b (buckets = 1<<b, clamped 2..16), then ops: u8 (0=add 1=size 2=merge),
//   u64 hash (add/merge); the merge path builds a second counter.
// TopkVal:
//   u16 size (clamped 1..4096), then ops: u8 (0=encounter 1=gettopk 2=count
//   3=epsilon), string (u16 + bytes).

#include <algorithm>
#include <cstring>
#include <memory>
#include <string>
#include <vector>

#include "zeek/Hash.h"
#include "zeek/Val.h"
#include "zeek/probabilistic/BloomFilter.h"
#include "zeek/probabilistic/CardinalityCounter.h"
#include "zeek/probabilistic/Hasher.h"
#include "zeek/probabilistic/Topk.h"
#include "zeek/fuzzers/fuzzer-setup.h"

using namespace zeek;

static constexpr size_t kMaxKey = 4096;

struct Reader {
    const uint8_t* p;
    const uint8_t* end;
    bool u8(uint8_t* v) {
        if ( p >= end )
            return false;
        *v = *p++;
        return true;
    }
    bool u16(uint16_t* v) {
        if ( end - p < 2 )
            return false;
        *v = static_cast<uint16_t>((p[0] << 8) | p[1]);
        p += 2;
        return true;
    }
    bool u64(uint64_t* v) {
        if ( end - p < 8 )
            return false;
        memcpy(v, p, 8);
        p += 8;
        return true;
    }
    bool key(std::string* out) {
        uint16_t n;
        if ( ! u16(&n) || n > kMaxKey )
            return false;
        if ( static_cast<size_t>(end - p) < n )
            return false;
        out->assign(reinterpret_cast<const char*>(p), n);
        p += n;
        return true;
    }
};

// ===== ops =====

static void bloom_ops(uint8_t variant, Reader& r) {
    uint16_t cells;
    if ( ! r.u16(&cells) )
        return;
    cells = std::clamp<uint16_t>(cells, 2, 65535);

    uint8_t width = 4;
    if ( variant == 1 && ! r.u8(&width) )
        return;
    width = std::clamp<uint8_t>(width, 1, 32);

    auto seed = probabilistic::detail::Hasher::MakeSeed("zeek-probabilistic-fuzzer", 24);
    probabilistic::detail::Hasher* hasher;
    if ( variant == 1 )
        hasher = new probabilistic::detail::DoubleHasher(3, seed);
    else
        hasher = new probabilistic::detail::DefaultHasher(3, seed);

    std::unique_ptr<probabilistic::BloomFilter> bf;
    if ( variant == 1 )
        bf.reset(new probabilistic::CountingBloomFilter(hasher, cells, width));
    else
        bf.reset(new probabilistic::BasicBloomFilter(hasher, cells));

    // A second, identical filter for merge/intersect.
    probabilistic::detail::Hasher* hasher2;
    if ( variant == 1 )
        hasher2 = new probabilistic::detail::DoubleHasher(3, seed);
    else
        hasher2 = new probabilistic::detail::DefaultHasher(3, seed);
    std::unique_ptr<probabilistic::BloomFilter> bf2;
    if ( variant == 1 )
        bf2.reset(new probabilistic::CountingBloomFilter(hasher2, cells, width));
    else
        bf2.reset(new probabilistic::BasicBloomFilter(hasher2, cells));

    std::vector<std::string> keys;
    for ( uint8_t i = 0; i < 64; ++i ) {
        uint8_t op;
        if ( ! r.u8(&op) )
            break;

        std::string key;
        if ( ! r.key(&key) )
            break;

        zeek::detail::HashKey hk(key.data(), key.size());
        keys.push_back(key);

        switch ( op % 7 ) {
            case 0: bf->Add(&hk); break;
            case 1: (void)bf->Decrement(&hk); break;
            case 2: (void)bf->Count(&hk); break;
            case 3: (void)bf->Empty(); break;
            case 4: (void)bf->Merge(bf2.get()); break;
            case 5: {
                auto* x = bf->Intersect(bf2.get());
                delete x;
                break;
            }
            default: {
                auto* c = bf->Clone();
                (void)c->InternalState();
                delete c;
                (void)bf2->Count(&hk);
                break;
            }
        }

        // Also exercise the second filter with every other key.
        if ( i % 2 == 0 ) {
            zeek::detail::HashKey hk2(keys.back().data(), keys.back().size());
            bf2->Add(&hk2);
        }
    }

    (void)bf->InternalState();
}

static void cardinality_ops(Reader& r) {
    uint8_t b;
    if ( ! r.u8(&b) )
        return;
    b = std::clamp<uint8_t>(b, 4, 16); // valid HLL sizes: 16, 32, 64, >= 128
    uint64_t buckets = 1ULL << b;

    probabilistic::detail::CardinalityCounter cc(buckets);
    probabilistic::detail::CardinalityCounter cc2(buckets);

    for ( uint8_t i = 0; i < 128; ++i ) {
        uint8_t op;
        if ( ! r.u8(&op) )
            break;

        switch ( op % 3 ) {
            case 0: {
                uint64_t h;
                if ( ! r.u64(&h) )
                    return;
                cc.AddElement(h);
                break;
            }
            case 1: {
                uint64_t h;
                if ( ! r.u64(&h) )
                    return;
                cc2.AddElement(h);
                break;
            }
            default: {
                (void)cc.Size();
                (void)cc.Merge(&cc2);
                break;
            }
        }
    }

    (void)cc.Size();
}

static void topk_ops(Reader& r) {
    uint16_t size;
    if ( ! r.u16(&size) )
        return;
    size = std::clamp<uint16_t>(size, 1, 4096);

    probabilistic::detail::TopkVal topk(size);

    // GetTopK/GetCount/GetEpsilon require the value type to be established by
    // a first Encountered() call (the internal CompositeHash is created there);
    // querying before that dereferences a null TypeList. Gate query ops on it.
    bool have_enc = false;

    for ( uint8_t i = 0; i < 64; ++i ) {
        uint8_t op;
        if ( ! r.u8(&op) )
            break;

        std::string s;
        if ( ! r.key(&s) )
            break;

        switch ( op % 4 ) {
            case 0:
                topk.Encountered(make_intrusive<StringVal>(s));
                have_enc = true;
                break;
            case 1: {
                if ( ! have_enc )
                    break;
                auto v = topk.GetTopK(static_cast<int>(std::min<uint16_t>(size, 8)));
                (void)v;
                break;
            }
            case 2: {
                if ( ! have_enc )
                    break;
                auto sv = make_intrusive<StringVal>(s);
                (void)topk.GetCount(sv.get());
                break;
            }
            default: {
                if ( ! have_enc )
                    break;
                auto sv = make_intrusive<StringVal>(s);
                (void)topk.GetEpsilon(sv.get());
                break;
            }
        }
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if ( size < 4 || size > 256 * 1024 )
        return 0;

    Reader r{data, data + size};

    uint8_t variant;
    if ( ! r.u8(&variant) )
        return 0;

    switch ( variant % 4 ) {
        case 0:
        case 1: bloom_ops(variant % 4, r); break;
        case 2: cardinality_ops(r); break;
        default: topk_ops(r); break;
    }

    zeek::detail::fuzzer_cleanup_one_input();
    return 0;
}


