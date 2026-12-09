// See the file "COPYING" in the main distribution directory for copyright.

// A simple but fast data structure for sets of integers.
// Only supported operations are insert, remove and membership test.
//
// It's implemented via a bitmap so the memory usage increases linearly
// with max(set).

#pragma once

#include <cstring>
#include <vector>

namespace zeek::detail {

class IntSet {
public:
    // n is a hint for the value of the largest integer.
    explicit IntSet(unsigned int n = 1);
    ~IntSet() = default;

    void Insert(unsigned int i);
    void Remove(unsigned int i);
    bool Contains(unsigned int i) const;

private:
    std::vector<bool> set;
};

inline IntSet::IntSet(unsigned int n) { set.resize(n); }

inline void IntSet::Insert(unsigned int i) {
    if ( i >= set.size() )
        set.resize(i + 1);

    set[i] = true;
}

inline void IntSet::Remove(unsigned int i) {
    if ( i >= set.size() )
        set.resize(i + 1);
    else
        set[i] = false;
}

inline bool IntSet::Contains(unsigned int i) const { return i < set.size() ? set[i] : false; }

} // namespace zeek::detail
