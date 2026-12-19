// See the file "COPYING" in the main distribution directory for copyright.

#include "zeek/packet_analysis/protocol/ip/IP.h"

#include <netinet/in.h>
#include <algorithm>

#include "zeek/Discard.h"
#include "zeek/Event.h"
#include "zeek/Frag.h"
#include "zeek/IP.h"
#include "zeek/NetVar.h"
#include "zeek/PacketFilter.h"
#include "zeek/RunState.h"
#include "zeek/TunnelEncapsulation.h"
#include "zeek/packet_analysis/protocol/ip/IPBasedAnalyzer.h"
#include "zeek/session/Manager.h"

using namespace zeek::packet_analysis::IP;

IPAnalyzer::IPAnalyzer() : zeek::packet_analysis::Analyzer("IP") {
    discarder = new zeek::detail::Discarder();
    if ( ! discarder->IsActive() ) {
        delete discarder;
        discarder = nullptr;
    }
}

IPAnalyzer::~IPAnalyzer() { delete discarder; }

bool IPAnalyzer::AnalyzePacket(size_t len, const uint8_t* data, Packet* packet) {
    // Check to make sure we have enough data left for an IP header to be here. Note we only
    // check ipv4 here. We'll check ipv6 later once we determine we have an ipv6 header.
    if ( len < sizeof(struct ip) ) {
        Weird("truncated_IP", packet);
        return false;
    }

    int32_t hdr_size = static_cast<int32_t>(data - packet->data);

    // Cast the current data pointer to an IP header pointer so we can use it to get some
    // data about the header.
    auto ip = reinterpret_cast<const struct ip*>(data);
    uint32_t protocol = ip->ip_v;
    std::shared_ptr<IP_Hdr> ip_hdr;

    if ( protocol == 4 ) {
        ip_hdr = std::make_shared<IP_Hdr>(ip, false, false, len);
        packet->l3_proto = L3_IPV4;
    }
    else if ( protocol == 6 ) {
        if ( len < sizeof(struct ip6_hdr) ) {
            Weird("truncated_IP", packet);
            return false;
        }

        ip_hdr = std::make_shared<IP_Hdr>(reinterpret_cast<const ip6_hdr*>(data), false, len, nullptr, false);
        packet->l3_proto = L3_IPV6;
    }
    else {
        Weird("unknown_ip_version", packet);
        return false;
    }

    // TotalLen() returns the full length of the IP portion of the packet, including
    // the IP header and payload.
    uint32_t total_len = ip_hdr->TotalLen();
    if ( total_len == 0 ) {
        // TCP segmentation offloading can zero out the ip_len field.
        Weird("ip_hdr_len_zero", packet);

        if ( zeek::detail::checksum_policy != BifEnum::PacketAnalyzer::ChecksumPolicy::CHECKSUM_DROP )
            // Cope with the zero'd out ip_len field by using the caplen.
            total_len = packet->cap_len - hdr_size;
        else
            // If this is caused by segmentation offloading, the checksum will
            // also be incorrect. If bad checksums are dropped - just bail here.
            return false;
    }

    if ( packet->len < total_len + hdr_size ) {
        Weird("truncated_IP_len", packet);
        return false;
    }

    // For both of these it is safe to pass ip_hdr because the presence
    // is guaranteed for the functions that pass data to us.
    uint16_t ip_hdr_len = ip_hdr->HdrLen();
    if ( ip_hdr_len > total_len ) {
        Weird("invalid_IP_header_size", packet);
        return false;
    }

    if ( ip_hdr_len > len ) {
        Weird("internally_truncated_header", packet);
        return false;
    }

    const struct ip* ip4 = ip_hdr->IP4_Hdr();

    if ( ip4 ) {
        if ( ip_hdr_len < sizeof(struct ip) ) {
            Weird("IPv4_min_header_size", packet);
            return false;
        }
    }
    else {
        if ( ip_hdr_len < sizeof(struct ip6_hdr) ) {
            Weird("IPv6_min_header_size", packet);
            return false;
        }
    }

    // If we got here, the IP_Hdr is most likely valid and safe to use.
    packet->ip_hdr = std::move(ip_hdr);

    // If there's an encapsulation stack in this packet, meaning this packet is part of a chain
    // of tunnels, make sure to store the IP header in the last flow in the stack so it can be
    // used by previous analyzers as we return up the chain.
    if ( packet->encap ) {
        if ( auto* ec = packet->encap->Last() )
            ec->ip_hdr = packet->ip_hdr;
    }

    // Ignore if packet matches packet filter.
    zeek::detail::PacketFilter* packet_filter = packet_mgr->GetPacketFilter(false);
    if ( packet_filter && packet_filter->Match(packet->ip_hdr, total_len, len) )
        return false;

    if ( ! packet->l3_checksummed &&
         zeek::detail::checksum_policy != BifEnum::PacketAnalyzer::ChecksumPolicy::CHECKSUM_IGNORE && ip4 &&
         ! IPBasedAnalyzer::GetIgnoreChecksumsNets()->Contains(packet->ip_hdr->IPHeaderSrcAddr()) &&
         zeek::detail::in_cksum(reinterpret_cast<const uint8_t*>(ip4), ip_hdr_len) != 0xffff ) {
        CountBadChecksum(ChecksumType::IPv4);
        Weird("bad_IP_checksum", packet);
        if ( zeek::detail::checksum_policy == BifEnum::PacketAnalyzer::ChecksumPolicy::CHECKSUM_DROP )
            return false;
    }

    if ( discarder && discarder->NextPacket(packet->ip_hdr, total_len, len) )
        return false;


    // Store this off so that it can be reset back to the original value before returning from
    // this method.
    size_t orig_cap_len = packet->cap_len;

    if ( packet->ip_hdr->IsFragment() ) {
        packet->dump_packet = true; // always record fragments

        if ( len < total_len ) {
            Weird("incompletely_captured_fragment", packet);

            // Don't try to reassemble, that's doomed.
            // Discard all except the first fragment (which
            // is useful in analyzing header-only traces)
            if ( packet->ip_hdr->FragOffset() != 0 )
                return false;
        }
        else {
            zeek::detail::FragReassembler* f =
                zeek::detail::fragment_mgr->NextFragment(run_state::processing_start_time, packet->ip_hdr,
                                                         packet->data + hdr_size);

            // Fragment reassembly rejected, remove reassembler.
            if ( f->Rejected() ) {
                zeek::detail::fragment_mgr->Remove(f);
                return true;
            }

            std::shared_ptr<IP_Hdr> ih = f->ReassembledPkt();

            if ( ! ih )
                // It didn't reassemble into anything yet.
                return true;

            // We fully reassembled a fragment, so remove the FragReassembler
            // instance from the manager's map. This is done to avoid re-using
            // the very same completed reassembler when there's tunneled
            // fragmented packets that match the same (src, dst, id).
            //
            // Note that mixing fragmented IP packets with the same key across
            // tunnel depths is most likely unwanted. There's an open issue
            // to make fragment reassembly ConnKey aware: #4871
            zeek::detail::fragment_mgr->Remove(f);
            f = nullptr;

            ip4 = ih->IP4_Hdr();

            // Switch the stored ip header over to the one from the
            // fragmented packet.
            packet->ip_hdr = std::move(ih);

            // Keep the reassembled packet alive until the next packet is processed.
            //
            // If this packet was created via IPTunnel::build_inner_packet(), it
            // is freed as soon as the recursive packet analysis returns and
            // because packet->ip_hdr set above is the only reference keeping
            // the reassembled buffer alive, we pin it also in the packet manager
            // to keep it from being freed so that the pointers in the
            // analyzer_stack remain valid.
            zeek::packet_mgr->TrackReassembledHeader(packet->ip_hdr);

            len = total_len = packet->ip_hdr->TotalLen();
            ip_hdr_len = packet->ip_hdr->HdrLen();

            if ( ip_hdr_len > total_len ) {
                Weird("invalid_IP_header_size", packet);
                return false;
            }

            packet->cap_len = total_len + hdr_size;
            // Assumes reassembled packet has wire length == capture length.
            packet->len = packet->cap_len;
        }
    }

    // We stop building the chain when seeing IPPROTO_ESP so if it's
    // there, it's always the last.
    if ( packet->ip_hdr->LastHeader() == IPPROTO_ESP ) {
        packet->dump_packet = true;
        if ( esp_packet )
            event_mgr.Enqueue(esp_packet, packet->ip_hdr->ToPktHdrVal());

        // Can't do more since upper-layer payloads are going to be encrypted.
        packet->cap_len = orig_cap_len;
        return true;
    }

    // We stop building the chain when seeing IPPROTO_MOBILITY so it's always
    // last if present.
    if ( packet->ip_hdr->LastHeader() == IPPROTO_MOBILITY ) {
        packet->dump_packet = true;

        if ( zeek::detail::checksum_policy != BifEnum::PacketAnalyzer::ChecksumPolicy::CHECKSUM_IGNORE &&
             mobility_header_checksum(packet->ip_hdr.get()) != 0xffff ) {
            CountBadChecksum(ChecksumType::Mobility);
            Weird("bad_MH_checksum", packet);
            if ( zeek::detail::checksum_policy == BifEnum::PacketAnalyzer::ChecksumPolicy::CHECKSUM_DROP ) {
                packet->cap_len = orig_cap_len;
                return false;
            }
        }

        if ( mobile_ipv6_message )
            event_mgr.Enqueue(mobile_ipv6_message, packet->ip_hdr->ToPktHdrVal());

        if ( packet->ip_hdr->NextProto() != IPPROTO_NONE )
            Weird("mobility_piggyback", packet);

        packet->cap_len = orig_cap_len;
        return true;
    }

    // Set the data pointer to match the payload from the IP header. This makes sure that it's also
    // pointing at the reassembled data for a fragmented packet.
    data = packet->ip_hdr->Payload();
    len -= ip_hdr_len;

    if ( packet->ip_hdr->PayloadLen() != 0 )
        len = std::min<size_t>(len, packet->ip_hdr->PayloadLen());

    // Session analysis assumes that the header size stored in the packet does not include the IP
    // header size. There are two reasons for this: 1) Packet::ToRawPktHdrVal() wants to look at the
    // IP header for reporting, and 2) The VXLAN analyzer uses the header position to create the
    // next packet in the tunnel chain. Once the TCP/UDP work is done and the VXLAN analyzer can
    // move into packet analysis, this can change, but for now we leave it as it is.

    bool return_val = true;
    int proto = packet->ip_hdr->NextProto();

    packet->proto = proto;

    // Double check the lengths one more time before forwarding this on.
    if ( total_len < packet->ip_hdr->HdrLen() ) {
        Weird("bogus_IP_header_lengths", packet);
        packet->cap_len = orig_cap_len;
        return false;
    }

    // If the next protocol is a tunneled type, set the tunnel_type field in the packet to IP
    // so that it gets handled correctly.
    if ( proto == IPPROTO_IPV4 || proto == IPPROTO_IPV6 )
        packet->tunnel_type = BifEnum::Tunnel::IP;

    if ( proto == IPPROTO_NONE ) {
        // If the packet is encapsulated in Teredo, then it was a bubble and
        // the Teredo analyzer may have raised an event for that, else we're
        // not sure the reason for the No Next header in the packet.
        if ( ! (packet->encap && packet->encap->LastType() == BifEnum::Tunnel::TEREDO) ) {
            Weird("ipv6_no_next", packet);
            return_val = false;
        }
    }
    else {
        packet->proto = proto;

        // For everything else, pass it on to another analyzer. If there's no one to handle
        // that, it'll report a Weird.
        return_val = ForwardPacket(len, data, packet, proto);
    }

    packet->cap_len = orig_cap_len;
    return return_val;
}

ParseResult zeek::packet_analysis::IP::ParsePacket(int caplen, const u_char* const pkt, int proto,
                                                   std::shared_ptr<zeek::IP_Hdr>& inner) {
    if ( proto == IPPROTO_IPV6 ) {
        if ( caplen < static_cast<int>(sizeof(struct ip6_hdr)) )
            return ParseResult::CAPLEN_TOO_SMALL;

        const struct ip6_hdr* ip6 = reinterpret_cast<const ip6_hdr*>(pkt);
        inner = std::make_shared<zeek::IP_Hdr>(ip6, false, caplen);
        if ( (ip6->ip6_ctlun.ip6_un2_vfc & 0xF0) != 0x60 )
            return ParseResult::BAD_PROTOCOL;
    }

    else if ( proto == IPPROTO_IPV4 ) {
        if ( caplen < static_cast<int>(sizeof(struct ip)) )
            return ParseResult::BAD_PROTOCOL;

        const struct ip* ip4 = reinterpret_cast<const struct ip*>(pkt);
        inner = std::make_shared<zeek::IP_Hdr>(ip4, false, false, caplen);
        if ( ip4->ip_v != 4 )
            return ParseResult::BAD_PROTOCOL;
    }
    else {
        return ParseResult::BAD_PROTOCOL;
    }

    if ( static_cast<uint32_t>(caplen) != inner->TotalLen() )
        return static_cast<uint32_t>(caplen) < inner->TotalLen() ? ParseResult::CAPLEN_TOO_SMALL :
                                                                   ParseResult::CAPLEN_TOO_LARGE;

    return ParseResult::OK;
}
