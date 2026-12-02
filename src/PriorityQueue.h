// See the file "COPYING" in the main distribution directory for copyright.

#pragma once

#include <cmath>
#include <cstdint>

namespace zeek::detail {

class PriorityQueue;

class PQ_Element {
public:
    explicit PQ_Element(double t) : time(t) {}
    virtual ~PQ_Element() = default;

    double Time() const { return time; }

    int Offset() const { return offset; }
    void SetOffset(int off) { offset = off; }

    void MinimizeTime() { time = -HUGE_VAL; }

protected:
    PQ_Element() = default;
    double time = 0.0;
    int offset = -1;
};

class PriorityQueue {
public:
    explicit PriorityQueue(std::size_t initial_size = 16);
    ~PriorityQueue();

    // Returns the top of queue, or nil if the queue is empty.
    PQ_Element* Top() const {
        if ( heap_size == 0 )
            return nullptr;

        return heap[0];
    }

    // Removes (and returns) top of queue.  Returns nil if the queue
    // is empty.
    PQ_Element* Remove();

    // Removes element e.  Returns e, or nullptr if e wasn't in the queue.
    // Note that e will be modified via MinimizeTime().
    PQ_Element* Remove(PQ_Element* e);

    // Add a new element to the queue.  Returns false on failure (not enough
    // memory to add the element), true on success.
    bool Add(PQ_Element* e);

    std::size_t Size() const { return heap_size; }
    std::size_t PeakSize() const { return peak_heap_size; }
    uint64_t CumulativeNum() const { return cumulative_num; }

protected:
    bool Resize(std::size_t new_size);

    void BubbleUp(std::size_t bin);
    void BubbleDown(std::size_t bin);

    std::size_t Parent(std::size_t bin) const { return bin >> 1u; }

    std::size_t LeftChild(std::size_t bin) const { return bin << 1u; }

    std::size_t RightChild(std::size_t bin) const { return LeftChild(bin) + 1; }

    void SetElement(std::size_t bin, PQ_Element* e) {
        heap[bin] = e;
        e->SetOffset(bin);
    }

    void Swap(std::size_t bin1, std::size_t bin2) {
        PQ_Element* t = heap[bin1];
        SetElement(bin1, heap[bin2]);
        SetElement(bin2, t);
    }

    PQ_Element** heap = nullptr;
    std::size_t heap_size = 0;
    std::size_t peak_heap_size = 0;
    std::size_t max_heap_size = 0;
    uint64_t cumulative_num = 0;
};

} // namespace zeek::detail
