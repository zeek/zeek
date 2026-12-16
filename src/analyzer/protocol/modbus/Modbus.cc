// See the file "COPYING" in the main distribution directory for copyright.

#include "zeek/analyzer/protocol/modbus/Modbus.h"

#include "zeek/analyzer/protocol/tcp/TCP_Reassembler.h"
#include "zeek/net_util.h"

namespace zeek::analyzer::modbus {

namespace {

// Offset of the first plausible Modbus/TCP ADU in d: protocol id 0, a length
// the MBAP allows (2..254) and a nonzero function code, followed either by the
// end of d or by another plausible MBAP header where the announced ADU ends.
// Modbus has no start marker, so this is a heuristic. A Modbus/TCP ADU is
// normally one TCP segment, so a gap usually removes whole ADUs and the data
// after it starts with a header whose ADU ends where the delivered data ends.
// Otherwise the next header is checked, which keeps the tail of a request cut
// by the gap (for example 01 03 00 00 00 0a, a read of 10 registers at
// address 0) from being taken as a header. Returns -1 if there is no
// candidate. Sets need_more if the first candidate's ADU, or the header after
// it, is not complete in d yet; the caller then waits for more data.
int ResyncOffset(const u_char* d, int len, bool& need_more) {
    auto plausible = [d, len](int i) {
        auto mbap_len = extract_uint16(d + i + 4);
        auto proto = extract_uint16(d + i + 2);
        return proto == 0 && mbap_len >= 2 && mbap_len <= 254 && (d[i + 7] & 0x7f) != 0;
    };

    need_more = false;

    for ( int i = 0; i + 8 <= len; ++i ) {
        if ( ! plausible(i) )
            continue;
        int next = i + 6 + extract_uint16(d + i + 4);
        if ( next == len ) // the ADU ends where the delivered data ends
            return i;
        if ( next + 8 > len ) {
            need_more = true;
            return i;
        }
        if ( plausible(next) )
            return i;
    }

    return -1;
}

// Whether the len octets at d can begin a plausible MBAP header: the checks
// of ResyncOffset on the fields that are present.
bool HeaderPrefixPlausible(const u_char* d, int len) {
    if ( (len > 2 && d[2] != 0) || (len > 3 && d[3] != 0) )
        return false;
    if ( len > 5 ) {
        auto l = extract_uint16(d + 4);
        if ( l < 2 || l > 254 )
            return false;
    }
    return len <= 7 || (d[7] & 0x7f) != 0;
}

} // namespace

ModbusTCP_Analyzer::ModbusTCP_Analyzer(Connection* c) : TCP_ApplicationAnalyzer("MODBUS", c) {
    interp = new binpac::ModbusTCP::ModbusTCP_Conn(this);
}

ModbusTCP_Analyzer::~ModbusTCP_Analyzer() { delete interp; }

void ModbusTCP_Analyzer::Done() {
    TCP_ApplicationAnalyzer::Done();

    FlushHeld(true);
    FlushHeld(false);
    interp->FlowEOF(true);
    interp->FlowEOF(false);
}

void ModbusTCP_Analyzer::FlushHeld(bool orig) {
    // After a gap, pending starts at the candidate header found so far (see
    // DeliverStream). When no more data can confirm it, deliver its ADU if it
    // is complete and the octets after it can begin a header. A request cut by
    // the gap whose tail looks like a header announcing a shorter ADU is still
    // rejected, unless fewer than three octets follow that ADU.
    if ( ! resync[orig] )
        return;

    std::string& p = pending[orig];
    if ( p.size() >= 8 ) {
        const auto* d = reinterpret_cast<const u_char*>(p.data());
        size_t adu = 6 + extract_uint16(d + 4);
        bool need_more = false;
        if ( ResyncOffset(d, static_cast<int>(p.size()), need_more) == 0 && adu <= p.size() &&
             HeaderPrefixPlausible(d + adu, static_cast<int>(p.size() - adu)) ) {
            resync[orig] = false;
            std::string held(p, 0, adu);
            p.clear();
            const auto* b = reinterpret_cast<const u_char*>(held.data());
            interp->NewData(orig, b, b + held.size());
        }
    }

    p.clear();
}

void ModbusTCP_Analyzer::DeliverStream(int len, const u_char* data, bool orig) {
    TCP_ApplicationAnalyzer::DeliverStream(len, data, orig);

    if ( resync[orig] ) {
        std::string& p = pending[orig];
        p.append(reinterpret_cast<const char*>(data), len);
        bool need_more = false;
        int i = ResyncOffset(reinterpret_cast<const u_char*>(p.data()), static_cast<int>(p.size()), need_more);
        if ( i < 0 ) {
            if ( p.size() > 7 ) // keep what may still begin a header
                p.erase(0, p.size() - 7);
            return;
        }

        if ( need_more ) { // wait until the header after the candidate arrives
            p.erase(0, i);
            return;
        }

        resync[orig] = false; // back in sync
        std::string from(p, i);
        p.clear();
        const auto* b = reinterpret_cast<const u_char*>(from.data());
        interp->NewData(orig, b, b + from.size());
        return;
    }

    interp->NewData(orig, data, data + len);
}

void ModbusTCP_Analyzer::Undelivered(uint64_t seq, int len, bool orig) {
    TCP_ApplicationAnalyzer::Undelivered(seq, len, orig);

    // A second gap while a candidate is held: what would confirm it is lost.
    FlushHeld(orig);

    interp->NewGap(orig, len);

    // The PDU being parsed cannot be completed: drop it and resynchronize.
    // Without this its remaining fields are taken from the data after the gap,
    // and the flow stays misaligned, waiting for lengths read from the middle
    // of later ADUs, without a weird or a violation.
    (orig ? interp->upflow() : interp->downflow())->discard_pdu();
    resync[orig] = true;
    pending[orig].clear();
    Weird("modbus_gap_resync");
}

void ModbusTCP_Analyzer::EndpointEOF(bool is_orig) {
    TCP_ApplicationAnalyzer::EndpointEOF(is_orig);
    FlushHeld(is_orig);
    interp->FlowEOF(is_orig);
}

} // namespace zeek::analyzer::modbus
