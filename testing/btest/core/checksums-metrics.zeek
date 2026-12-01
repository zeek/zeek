# @TEST-DOC: Verifies get_checksum_stats() BIF and zeek_net_bad_checksums_total telemetry metric across failure, pass, drop, and ignore modes.
#
# 1. Corrupted checksum fixtures (IPv4)
# @TEST-EXEC: zeek -b -r $TRACES/chksums/ip4-bad-chksum.pcap %INPUT >out-ipv4
# @TEST-EXEC: zeek -b -r $TRACES/chksums/ip4-tcp-bad-chksum.pcap %INPUT >out-tcp
# @TEST-EXEC: zeek -b -r $TRACES/chksums/ip4-udp-bad-chksum.pcap %INPUT >out-udp
# @TEST-EXEC: zeek -b -r $TRACES/chksums/ip4-icmp-bad-chksum.pcap %INPUT >out-icmp
# @TEST-EXEC: zeek -b -r $TRACES/chksums/mip6-bad-mh-chksum.pcap %INPUT >out-mobility
#
# 2. Corrupted checksum fixtures (IPv6)
# @TEST-EXEC: zeek -b -r $TRACES/chksums/ip6-tcp-bad-chksum.pcap %INPUT >out-ipv6-tcp
# @TEST-EXEC: zeek -b -r $TRACES/chksums/ip6-udp-bad-chksum.pcap %INPUT >out-ipv6-udp
# @TEST-EXEC: zeek -b -r $TRACES/chksums/ip6-icmp6-bad-chksum.pcap %INPUT >out-ipv6-icmp
#
# 3. Valid checksum fixtures (all counters remain zero)
# @TEST-EXEC: zeek -b -r $TRACES/chksums/ip4-tcp-good-chksum.pcap %INPUT >out-good
#
# 4. Ignored checksums (-C and ignore_checksums_nets -> all counters remain zero)
# @TEST-EXEC: zeek -b -C -r $TRACES/chksums/ip4-tcp-bad-chksum.pcap %INPUT >out-cli-ignore
# @TEST-EXEC: zeek -b -r $TRACES/chksums/localhost-bad-chksum.pcap "ignore_checksums_nets += {192.168.0.0/16}" %INPUT >out-subnet-ignore
#
# 5. Active drop mode (counters increment even when packets are dropped)
# @TEST-EXEC: zeek -b -r $TRACES/chksums/ip4-tcp-bad-chksum.pcap %INPUT drop_bad_checksums=T >out-drop
#
# 6. Standalone BIF verification (without loading policy/misc/stats or telemetry)
# @TEST-EXEC: zeek -b -r $TRACES/chksums/ip4-tcp-bad-chksum.pcap test-bif-bare.zeek >out-bif-bare
#
# 7. Baseline comparisons
# @TEST-EXEC: btest-diff out-ipv4
# @TEST-EXEC: btest-diff out-tcp
# @TEST-EXEC: btest-diff out-udp
# @TEST-EXEC: btest-diff out-icmp
# @TEST-EXEC: btest-diff out-mobility
# @TEST-EXEC: btest-diff out-ipv6-tcp
# @TEST-EXEC: btest-diff out-ipv6-udp
# @TEST-EXEC: btest-diff out-ipv6-icmp
# @TEST-EXEC: btest-diff out-good
# @TEST-EXEC: btest-diff out-cli-ignore
# @TEST-EXEC: btest-diff out-subnet-ignore
# @TEST-EXEC: btest-diff out-drop
# @TEST-EXEC: btest-diff out-bif-bare

@load policy/misc/stats

redef running_under_test = T;

event zeek_done() {
    local cs = get_checksum_stats();
    print fmt("bif: bad_ipv4=%d bad_tcp=%d bad_udp=%d bad_icmp=%d bad_mobility=%d",
              cs$bad_ipv4, cs$bad_tcp, cs$bad_udp, cs$bad_icmp, cs$bad_mobility);

    local metrics = Telemetry::collect_metrics("zeek", "net_bad_checksums_total");
    local counts: table[string] of double = table();

    for ( i in metrics ) {
        local m = metrics[i];
        if ( m$opts$name == "zeek_net_bad_checksums_total" &&
             m$opts$metric_type == Telemetry::COUNTER && |m$label_values| > 0 )
            counts[m$label_values[0]] = m$value;
    }

    local checksum_types = vector(
        "ipv4", "tcp", "udp", "icmp", "mobility"
    );

    for ( i in checksum_types ) {
        local checksum_type = checksum_types[i];
        local val = checksum_type in counts ? counts[checksum_type] : 0.0;
        print fmt("telemetry: %s = %0.0f", checksum_type, val);
    }
}

# @TEST-START-FILE test-bif-bare.zeek
event zeek_done() {
    local cs = get_checksum_stats();
    print fmt("bare bif: bad_ipv4=%d bad_tcp=%d bad_udp=%d bad_icmp=%d bad_mobility=%d",
              cs$bad_ipv4, cs$bad_tcp, cs$bad_udp, cs$bad_icmp, cs$bad_mobility);
}
# @TEST-END-FILE
