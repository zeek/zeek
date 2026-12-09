// See the file "COPYING" in the main distribution directory for copyright.

// DNP3 was initially used over serial links; it defined its own application
// layer, transport layer, and data link layer. This hierarchy cannot be
// mapped to the TCP/IP stack directly. As a result, all three DNP3 layers
// are packed together as a single application layer payload over the TCP
// layer. Each DNP3 packet in the application layer may look like this DNP3
// Packet:
//
//    DNP3 Link Layer | DNP3 Transport Layer | DNP3 Application Layer
//
//    (This hierarchy can be viewed in the Wireshark visually.)
//
// === Background on DNP3
//
// 1. Basic structure of DNP3 Protocol over serial links. This information
//    can be found in detail in
//
//        DNP3 Specification Volume 2, Part 1 Basic, Application Layer
//        DNP3 Specification Volume 4, Data Link Layer
//
//    Traditionally, the DNP3 Application Layer in serial links contains a
//    "DNP3 Application Layer Fragment". The data that is parsed by the end
//    device and then executed. As the "DNP3 Application Layer Fragment" can
//    be long (>255 bytes), it may be truncated and carried in different
//    DNP3 Application Layer of more than one DNP3 packets.
//
//    So we may find a long DNP3 Application Layer Fragment to be transmitted in the following
//    format
//
//        DNP3 Packet #1 : DNP3 Link Layer | DNP3 Transport Layer | DNP3 Application Layer #1
//        DNP3 Packet #2 : DNP3 Link Layer | DNP3 Transport Layer | DNP3 Application Layer #2
//        ....
//        DNP3 Packet #n : DNP3 Link Layer | DNP3 Transport Layer | DNP3 Application Layer #n
//
//    So to get the whole DNP3 application layer fragment, we concatenate
//    each DNP3 Application Layer Data into a logic DNP3 Application Layer
//    Fragment:
//
//       DNP3 Application Layer #1 + DNP3 Application Layer #2 + ... + DNP3 Application Layer #n
//
// 2. Packing DNP3 Network Packet into TCP/IP stack
//
// We will call the original DNP3 Link Layer, Transport Layer and Application
// Layer used in serial link as Pseudo Link Layer, Pseudo Transport Layer and
// Pseudo Application Layer.
//
// For a long DNP3 application layer fragment, we may find it transmitted
// over IP network in the following format:
//
// clang-format off
//
//     Network Packet #1 : TCP Header | DNP3 Pseudo Link Layer | DNP3 Pseudo Transport Layer | DNP3 Pseudo Application Layer #1
//     Network Packet #2 : TCP Header | DNP3 Pseudo Link Layer | DNP3 Pseudo Transport Layer | DNP3 Pseudo Application Layer #2
//     ....
//     Network Packet #n : TCP Header | DNP3 Pseudo Link Layer | DNP3 Pseudo Transport Layer | DNP3 Pseudo Application Layer #n
//
// clang-format on
//
// === Challenges of Writing DNP3 Analyzer on Binpac ===
//
// The detailed structure of the DNP3 Link Layer is:
//
//     0x05 0x64 Len Ctrl Dest_LSB Dest_MSB Src_LSB Src_MSB CRC_LSB CRC_MSB
//
//     Each field is a byte; LSB: least significant byte; MSB: most significant byte.
//
//     "Len" indicates the length of the byte stream right after this field
//     (excluding CRC fields) in the current DNP3 packet.
//
// Since "Len" is of size one byte, the largest length it can represent is
// 255 bytes. The largest DNP3 Application Layer size is "255 - 5 + size of
// all CRC fields". "minus 5" is coming from the 5 bytes after "Len" field in
// the DNP3 Link Layer, i.e. Ctrl Dest_LSB Dest_MSB Src_LSB Src_MSB Hence,
// the largest size of a DNP3 Packet (DNP3 Data Link Layer : DNP3 Transport
// Layer : DNP3 Application Layer) can only be 292 bytes.
//
// The "Len" field indicates the length of of a single chunk of DNP3 Pseudo
// Application Layer data instead of the whole DNP3 Application Layer
// Fragment. However, we can not know the whole length of the DNP3
// Application Layer Fragment (which Binpac would normally need) until all
// chunks of Pseudo Application Layer Data are received.
//
// We hence exploit the internal flow_buffer class used in Binpac to buffer
// the application layer data until all chunk are received, which does
// require a bit of internal knowledge of the generated code.
//
// The binpac analyzer parses the DNP3 Application Layer Fragment. However,
// we manually add the original Pseudo Link Layer data as an additional
// header before the DNP3 Application Fragment. This helps to know how many
// bytes are in the current chunk of DNP3 application layer data (not the
// whole Application Layer Fragment).
//
// Graphically, the procedure is:
//
// DNP3 Packet :  DNP3 Pseudo Data Link Layer : DNP3 Pseudo Transport Layer : DNP3 Pseudo
// Application Layer
//                                   ||                                    ||
//                                   || (length field)                     || (original payload byte
//                                   stream)
//                                   \/                                    \/
//                DNP3 Additional Header              :                  Reassembled DNP3 Pseudo
//                Application Layer Data
//                                                   ||
//                                                   \/
//                                            Binpac DNP3 Analyzer
//
// Also see: https://www.dnp.org/Portals/0/AboutUs/DNP3%20Primer%20Rev%20A.pdf

#include "zeek/analyzer/protocol/dnp3/DNP3.h"

#include "zeek/Reporter.h"
#include "zeek/analyzer/protocol/dnp3/consts.bif.h"

constexpr unsigned int PSEUDO_LENGTH_INDEX = 2;        // index of len field of DNP3 Pseudo Link Layer
constexpr unsigned int PSEUDO_CONTROL_FIELD_INDEX = 3; // index of ctrl field of DNP3 Pseudo Link Layer
constexpr unsigned int PSEUDO_TRANSPORT_INDEX = 10;    // index of DNP3 Pseudo Transport Layer
constexpr unsigned int PSEUDO_APP_LAYER_INDEX = 11;    // index of first DNP3 app-layer byte.
constexpr unsigned int PSEUDO_TRANSPORT_LEN = 1;       // length of DNP3 Transport Layer
constexpr unsigned int PSEUDO_LINK_LAYER_LEN = 8;      // length of DNP3 Pseudo Link Layer

namespace zeek::analyzer::dnp3 {
namespace detail {

bool DNP3_Base::crc_table_initialized = false;
unsigned int DNP3_Base::crc_table[256];

DNP3_Base::DNP3_Base(analyzer::Analyzer* arg_analyzer) {
    analyzer = arg_analyzer;
    interp = new binpac::DNP3::DNP3_Conn(analyzer);

    ClearEndpointState(true);
    ClearEndpointState(false);

    if ( ! crc_table_initialized )
        PrecomputeCRCTable();
}

DNP3_Base::~DNP3_Base() { delete interp; }

bool DNP3_Base::ProcessData(int len, const u_char* data, bool orig) {
    Endpoint* endp = orig ? &orig_state : &resp_state;

    while ( len ) {
        if ( endp->in_hdr ) {
            if ( endp->resync && endp->buffer_len == 0 ) {
                // After a gap the data may start mid-frame: skip to the next
                // 0x05 0x64 (or a final 0x05 that the next chunk may complete).
                int i = 0;
                while ( i < len && ! (data[i] == 0x05 && (i + 1 == len || data[i + 1] == 0x64)) )
                    ++i;
                data += i;
                len -= i;

                if ( ! SkipResyncBytes(endp, i) )
                    return false;

                if ( ! len )
                    return true;
            }

            // We're parsing the DNP3 header and link layer, get that in full.
            int res = AddToBuffer(endp, PSEUDO_APP_LAYER_INDEX, &data, &len);

            if ( res == 0 )
                return true;

            if ( res < 0 )
                return false;

            if ( endp->resync ) {
                // AddToBuffer succeeds only after filling the 11-byte link,
                // checksum, and transport prefix, so these indexes are in bounds.
                // A LENGTH below 5 is not a frame and would make AddToBuffer
                // fail below, stopping the analyzer instead of rescanning.
                unsigned int crc = CalcCRC(PSEUDO_LINK_LAYER_LEN, endp->buffer);
                if ( endp->buffer[0] != 0x05 || endp->buffer[1] != 0x64 || endp->buffer[PSEUDO_LENGTH_INDEX] < 5 ||
                     endp->buffer[PSEUDO_LINK_LAYER_LEN] != (crc & 0xff) ||
                     endp->buffer[PSEUDO_LINK_LAYER_LEN + 1] != (crc & 0xff00) >> 8 ) {
                    // Not a frame header: rescan from its second octet.
                    if ( ! SkipResyncBytes(endp, 1) )
                        return false;

                    u_char rest[PSEUDO_APP_LAYER_INDEX];
                    int n = endp->buffer_len - 1;
                    memcpy(rest, endp->buffer + 1, n);
                    endp->buffer_len = 0;
                    if ( ! ProcessData(n, rest, orig) )
                        return false;
                    continue;
                }
                endp->resync = false; // back in sync
            }

            // The first two bytes must always be 0x0564.
            if ( endp->buffer[0] != 0x05 || endp->buffer[1] != 0x64 ) {
                analyzer->Weird("dnp3_header_lacks_magic");
                return false;
            }

            // Make sure header checksum is correct.
            if ( ! CheckCRC(PSEUDO_LINK_LAYER_LEN, endp->buffer, endp->buffer + PSEUDO_LINK_LAYER_LEN, "header") ) {
                analyzer->AnalyzerViolation("broken_checksum");
                return false;
            }

            // A LENGTH below 5 cannot describe a frame: the header fields
            // after LENGTH count 5 octets. Endpoints reject such a header;
            // reading on would take the next frame's first octet as the
            // transport header. Rescan from its second octet, as after a gap.
            if ( endp->buffer[PSEUDO_LENGTH_INDEX] < 5 ) {
                analyzer->Weird("dnp3_link_length_too_small");
                endp->resync = true;
                endp->resync_bytes = 0;
                if ( ! SkipResyncBytes(endp, 1) )
                    return false;

                u_char rest[PSEUDO_APP_LAYER_INDEX];
                int n = endp->buffer_len - 1;
                memcpy(rest, endp->buffer + 1, n);
                endp->buffer_len = 0;
                if ( ! ProcessData(n, rest, orig) )
                    return false;
                continue;
            }

            // If the checksum works out, we're pretty certainly DNP3.
            analyzer->AnalyzerConfirmation();

            // DNP3 packets without transport and application
            // layers can happen, we ignore them. Such a frame is only
            // PSEUDO_TRANSPORT_INDEX octets long, so the last octet we
            // buffered is the first octet of the next frame: keep it and
            // continue with the rest of the input. The frame carries no
            // transport data, so it doesn't affect an application
            // fragment being reassembled from several frames.
            if ( (endp->buffer[PSEUDO_LENGTH_INDEX] + 3) == static_cast<char>(PSEUDO_LINK_LAYER_LEN) ) {
                endp->buffer[0] = endp->buffer[PSEUDO_TRANSPORT_INDEX];
                endp->buffer_len = 1;
                continue;
            }

            // Double check the direction in case the first
            // received packet is a response.
            u_char ctrl = endp->buffer[PSEUDO_CONTROL_FIELD_INDEX];

            if ( orig != static_cast<bool>(ctrl & 0x80u) )
                analyzer->Weird("dnp3_unexpected_flow_direction");

            // Update state.
            endp->pkt_length = endp->buffer[PSEUDO_LENGTH_INDEX];
            endp->tpflags = endp->buffer[PSEUDO_TRANSPORT_INDEX];
            endp->in_hdr = false; // Now parsing application layer.

            // The transport rules are applied once the whole frame has been
            // read and its CRCs checked (ParseAppLayer): an endpoint's link
            // layer drops a frame with a bad CRC before its transport
            // function sees it.
        }

        if ( ! endp->in_hdr ) {
            if ( endp->pkt_length <= 0 ) {
                analyzer->Weird("dnp3_negative_or_zero_length_link_layer");
                return false;
            }

            // We're parsing the DNP3 application layer, get that
            // in full now as well. We calculate the number of
            // raw bytes the application layer consists of from
            // the packet length by determining how much 16-byte
            // chunks fit in there, and then add 2 bytes CRC for
            // each.
            int n = PSEUDO_APP_LAYER_INDEX + (endp->pkt_length - 5) + ((endp->pkt_length - 5) / 16) * 2 +
                    2 * (((endp->pkt_length - 5) % 16 == 0) ? 0 : 1) - 1;

            int res = AddToBuffer(endp, n, &data, &len);

            if ( res == 0 )
                return true;

            if ( res < 0 )
                return false;

            // Parse the application layer data.
            if ( ! ParseAppLayer(endp) )
                return false;

            // Done with this packet, prepare for next.
            endp->buffer_len = 0;
            endp->in_hdr = true;
        }
    }

    return true;
}

bool DNP3_Base::SkipResyncBytes(Endpoint* endp, int n) {
    // The budget covers a whole resync episode, so repeated gaps without a
    // valid header in between cannot keep a non-DNP3 stream attached.
    endp->resync_bytes += n;

    if ( endp->resync_bytes <= MAX_RESYNC_BYTES )
        return true;

    // A weird, not a violation: TCP_ApplicationAnalyzer drops violations on
    // connections that had a gap, and resync only happens after one.
    analyzer->Weird("dnp3_resync_failed");
    return false; // the caller then skips the rest of the connection
}

int DNP3_Base::AddToBuffer(Endpoint* endp, int target_len, const u_char** data, int* len) {
    if ( ! target_len )
        return 1;

    if ( *len < 0 ) {
        reporter->AnalyzerError(analyzer, "dnp3 negative input length: %d", *len);
        return -1;
    }

    if ( target_len < endp->buffer_len ) {
        reporter->AnalyzerError(analyzer, "dnp3 invalid target length: %d - %d", target_len, endp->buffer_len);
        return -1;
    }

    int to_copy = min(*len, target_len - endp->buffer_len);

    if ( endp->buffer_len + to_copy > MAX_BUFFER_SIZE ) {
        reporter->AnalyzerError(analyzer, "dnp3 buffer length exceeded: %d + %d", endp->buffer_len, to_copy);
        return -1;
    }

    memcpy(endp->buffer + endp->buffer_len, *data, to_copy);
    *data += to_copy;
    *len -= to_copy;
    endp->buffer_len += to_copy;

    if ( endp->buffer_len == target_len )
        return 1;

    return 0;
}

bool DNP3_Base::ParseAppLayer(Endpoint* endp) {
    bool orig = (endp == &orig_state);
    binpac::DNP3::DNP3_Flow* flow = orig ? interp->upflow() : interp->downflow();

    // The frame's user data: the transport octet and the application octets,
    // in blocks of up to 16 octets, each followed by its CRC.
    const u_char* data = endp->buffer + PSEUDO_TRANSPORT_INDEX;
    const int len = endp->pkt_length - 5;
    const u_char* end = endp->buffer + endp->buffer_len;

    // Check every block first. An endpoint's link layer drops a frame with a
    // bad CRC, so such a frame must neither change the fragment being
    // reassembled nor stop the analysis: only this frame is lost.
    for ( int off = 0, i = 0; off < len; off += 16, i += 18 ) {
        int n = min(len - off, 16);

        if ( data + i + n + 2 > end ) {
            reporter->AnalyzerError(analyzer, "dnp3 app layer parsing overflow %d - %d", endp->buffer_len, n);
            return false;
        }

        if ( ! CheckCRC(n, data + i, data + i + n, "app_chunk") )
            return true;
    }

    // Apply the transport function's rules (IEEE 1815, clause 8), the way
    // endpoints do. Where they differ, prefer the reading that keeps a
    // request a lenient endpoint would accept: logging a request a stricter
    // endpoint drops is better than missing one an endpoint executes.
    const bool fir = endp->tpflags & 0x40;
    const bool fin = endp->tpflags & 0x80;
    const int seq = endp->tpflags & 0x3f;
    const int app_len = len - static_cast<int>(PSEUDO_TRANSPORT_LEN);
    const uint16_t dst = static_cast<uint16_t>(endp->buffer[4]) | static_cast<uint16_t>(endp->buffer[5] << 8);
    const uint16_t src = static_cast<uint16_t>(endp->buffer[6]) | static_cast<uint16_t>(endp->buffer[7] << 8);

    if ( fir ) {
        // A FIR segment starts a new fragment, dropping a partial one.
        if ( endp->in_fragment ) {
            analyzer->Weird("dnp3_transport_fragment_restarted");
            DiscardFragment(orig);
        }

        endp->need_fir = false;
        endp->in_fragment = true;
        endp->fragment_len = 0;
        endp->fragment_src = src;
        endp->fragment_dst = dst;

        // The fragment's PDU starts with the link header of its first frame.
        interp->NewData(orig, endp->buffer, endp->buffer + PSEUDO_LINK_LAYER_LEN);
    }

    else if ( endp->need_fir )
        // It continues a fragment cut by a gap or dropped as oversized.
        return true;

    else if ( ! endp->in_fragment ) {
        analyzer->Weird("dnp3_first_application_layer_chunk_missing");
        return true;
    }

    else if ( seq != endp->next_seq ) {
        // Not the next segment (a repeat or a stray one): ignore it and keep
        // the fragment and the expected sequence number, as opendnp3 does.
        analyzer->Weird("dnp3_transport_sequence_mismatch");
        return true;
    }

    else if ( src != endp->fragment_src || dst != endp->fragment_dst ) {
        // Ignore a continuation from or to other link addresses, as opendnp3
        // does.
        analyzer->Weird("dnp3_transport_address_mismatch");
        return true;
    }

    endp->next_seq = static_cast<uint32_t>(seq + 1) & 0x3f;

    // It appears Application Layer Fragments should range between 2k and 4k
    // in size. Zeek's default limit of 100k should be more than sufficient to
    // cover normal uses, and capping prevents resource exhaustion in face of
    // abnormal traffic. Like an endpoint whose buffer is full, drop the
    // fragment and wait for the next one, rather than stopping the analysis.
    //
    // If you see this triggering on benign DNP3 traffic in the wild,
    // please report to upstream!
    if ( BifConst::DNP3::max_application_layer_fragment_size > 0 &&
         static_cast<size_t>(endp->fragment_len) + static_cast<size_t>(app_len) >
             BifConst::DNP3::max_application_layer_fragment_size ) {
        analyzer->LimitReachedWeird("dnp3_max_application_layer_fragment_size_exceeded",
                                    BifConst::DNP3::max_application_layer_fragment_size);
        DiscardFragment(orig);
        endp->need_fir = true;
        return true;
    }

    // Pass on to BinPAC, without the transport octet and the CRCs. A segment
    // may carry no application octets: it still advances the sequence number
    // and, with FIN, completes the fragment.
    auto* fb = flow->flow_buffer();
    int skip = PSEUDO_TRANSPORT_LEN;

    for ( int off = 0, i = 0; off < len; off += 16, i += 18 ) {
        int n = min(len - off, 16);

        if ( n > skip )
            fb->BufferData(data + i + skip, data + i + n);

        skip = 0;
    }

    endp->fragment_len += app_len;

    if ( fin ) {
        if ( endp->fragment_len == 0 ) {
            // Only segments without application octets: nothing to parse.
            analyzer->Weird("dnp3_empty_application_fragment");
            DiscardFragment(orig);
        }
        else {
            // A fragment that does not parse (e.g., too short for its
            // application header): report it and drop only this fragment,
            // rather than stopping the analysis of the connection.
            try {
                fb->FinishBuffer();
                flow->FlowEOF();
                endp->in_fragment = false;
                endp->fragment_len = 0;
            } catch ( const binpac::Exception& e ) {
                analyzer->Weird("dnp3_application_fragment_parse_error", e.what());
                DiscardFragment(orig);
            }
        }
    }

    return true;
}

void DNP3_Base::ClearEndpointState(bool orig) {
    Endpoint* endp = orig ? &orig_state : &resp_state;
    binpac::DNP3::DNP3_Flow* flow = orig ? interp->upflow() : interp->downflow();

    endp->in_hdr = true;
    endp->buffer_len = 0;
    endp->pkt_length = 0;
    endp->tpflags = 0;
    endp->in_fragment = false;
    endp->fragment_len = 0;
}

void DNP3_Base::DiscardFragment(bool orig) {
    auto* flow = orig ? interp->upflow() : interp->downflow();
    flow->discard_pdu();

    Endpoint* endp = orig ? &orig_state : &resp_state;
    endp->in_fragment = false;
    endp->fragment_len = 0;
}

void DNP3_Base::DiscardFlowBuffer(bool orig) {
    auto* flow = orig ? Interpreter()->upflow() : Interpreter()->downflow();
    flow->flow_buffer()->DiscardData();
}

bool DNP3_Base::CheckCRC(int len, const u_char* data, const u_char* crc16, const char* where) {
    unsigned int crc = CalcCRC(len, data);

    if ( crc16[0] == (crc & 0xffu) && crc16[1] == (crc & 0xff00u) >> 8u )
        return true;

    analyzer->Weird(util::fmt("dnp3_corrupt_%s_checksum", where));
    return false;
}

void DNP3_Base::PrecomputeCRCTable() {
    for ( unsigned int i = 0; i < 256; i++ ) {
        unsigned int crc = i;

        for ( unsigned int j = 0; j < 8; ++j ) {
            if ( crc & 0x0001u )
                crc = (crc >> 1u) ^ 0xA6BCu; // Generating polynomial.
            else
                crc >>= 1u;
        }

        crc_table[i] = crc;
    }
}

unsigned int DNP3_Base::CalcCRC(int len, const u_char* data) {
    unsigned int crc = 0x0000;

    for ( int i = 0; i < len; i++ ) {
        unsigned int index = (crc ^ data[i]) & 0xFFu;
        crc = crc_table[index] ^ (crc >> 8u);
    }

    return ~crc & 0xFFFFu;
}

} // namespace detail
DNP3_TCP_Analyzer::DNP3_TCP_Analyzer(Connection* c) : DNP3_Base(this), TCP_ApplicationAnalyzer("DNP3_TCP", c) {}

void DNP3_TCP_Analyzer::Done() {
    TCP_ApplicationAnalyzer::Done();

    Interpreter()->FlowEOF(true);
    Interpreter()->FlowEOF(false);
}

void DNP3_TCP_Analyzer::DeliverStream(int len, const u_char* data, bool orig) {
    TCP_ApplicationAnalyzer::DeliverStream(len, data, orig);

    try {
        if ( ! ProcessData(len, data, orig) )
            SetSkip(true);
    }

    catch ( const binpac::Exception& e ) {
        DiscardFlowBuffer(orig);
        SetSkip(true);
        throw;
    }
}

void DNP3_TCP_Analyzer::Undelivered(uint64_t seq, int len, bool orig) {
    TCP_ApplicationAnalyzer::Undelivered(seq, len, orig);
    Interpreter()->NewGap(orig, len);

    // The partial frame cannot be completed: drop it, resynchronize on the
    // next start bytes, and skip frames until one starts a new application
    // fragment. Without this, the bytes after the gap are appended to the
    // partial frame, a CRC or the magic fails (or the fragment's first chunk
    // is missing), and the analyzer is skipped for the rest of the
    // connection: a long-lived SCADA connection then goes unanalyzed after a
    // single lost segment.
    // NewGap above resets binpac's buffer, but not the PDU it was parsing:
    // drop that too, or the next fragment would be parsed as the rest of it.
    Endpoint& endp = orig ? orig_state : resp_state;
    const bool already_resyncing = endp.resync;
    ClearEndpointState(orig);
    DiscardFragment(orig);
    endp.resync = true;
    endp.need_fir = true;

    // Report once per resynchronization episode, not once for every gap while
    // synchronization is still pending. The skip budget is per episode too.
    if ( ! already_resyncing ) {
        endp.resync_bytes = 0;
        Weird("dnp3_gap_resync");
    }
}

void DNP3_TCP_Analyzer::EndpointEOF(bool is_orig) {
    TCP_ApplicationAnalyzer::EndpointEOF(is_orig);
    Interpreter()->FlowEOF(is_orig);
}

DNP3_UDP_Analyzer::DNP3_UDP_Analyzer(Connection* c) : DNP3_Base(this), Analyzer("DNP3_UDP", c) {}

void DNP3_UDP_Analyzer::DeliverPacket(int len, const u_char* data, bool orig, uint64_t seq, const IP_Hdr* ip,
                                      int caplen) {
    Analyzer::DeliverPacket(len, data, orig, seq, ip, caplen);

    try {
        if ( ! ProcessData(len, data, orig) )
            SetSkip(true);
    }

    catch ( const binpac::Exception& e ) {
        DiscardFlowBuffer(orig);
        SetSkip(true);
        throw;
    }
}

} // namespace zeek::analyzer::dnp3
