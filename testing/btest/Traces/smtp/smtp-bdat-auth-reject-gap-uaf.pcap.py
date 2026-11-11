#!/usr/bin/env python3
"""SMTP BDAT use-after-free: rejected pipelined AUTH + content gap + 354 recovery.

Variant of smtp-bdat-mail-reject-gap-uaf.pcap.py that reaches the same
MIME_Mail use-after-free through a delayed AUTH rejection instead of a
rejected MAIL. The client pipelines AUTH, MAIL, "BDAT <n> LAST" and the
first chunk bytes, allocating the MIME_Mail and the borrowing
SMTP_BDAT_Analyzer. A delayed 535 reply to AUTH moves the SMTP state out of
BDAT; an acknowledged one-byte gap in the responder stream then reaches
Undelivered() in a state that (before the fix) skipped transaction cleanup.
A following 354 recovery reply runs BeginData(), which freed and replaced the
mail while leaving the BDAT object alive. The next chunk line is then
delivered through the freed mail pointer. Authentication and a CHUNKING
advertisement are not prerequisites for the parser paths exercised here.

Written with claude-opus-4-8 using Scapy.
"""

from pathlib import Path

from scapy.all import IP, TCP, Ether, Raw, wrpcap

CLIENT = "192.0.2.1"
SERVER = "192.0.2.2"
CLIENT_PORT = 40000
SERVER_PORT = 25
BASE_TIME = 1_700_000_000.0


def main():
    packets = []
    cseq, sseq = 1000, 2000

    def seg(is_orig, payload, flags="PA"):
        nonlocal cseq, sseq
        if is_orig:
            src, dst, sport, dport = CLIENT, SERVER, CLIENT_PORT, SERVER_PORT
            eth_src, eth_dst = "02:00:00:00:00:01", "02:00:00:00:00:02"
            seq, ack = cseq, sseq
        else:
            src, dst, sport, dport = SERVER, CLIENT, SERVER_PORT, CLIENT_PORT
            eth_src, eth_dst = "02:00:00:00:00:02", "02:00:00:00:00:01"
            seq, ack = sseq, cseq
        p = (
            Ether(src=eth_src, dst=eth_dst)
            / IP(src=src, dst=dst)
            / TCP(sport=sport, dport=dport, seq=seq, ack=ack, flags=flags)
        )
        if payload:
            p = p / Raw(payload)
        packets.append(p)
        n = len(payload)
        if is_orig:
            cseq += n
        else:
            sseq += n

    def ack(is_orig):
        seg(is_orig, b"", flags="A")

    # Handshake.
    packets.append(_bare(CLIENT, SERVER, CLIENT_PORT, SERVER_PORT, cseq, 0, "S"))
    cseq += 1
    packets.append(_bare(SERVER, CLIENT, SERVER_PORT, CLIENT_PORT, sseq, cseq, "SA"))
    sseq += 1
    ack(True)

    # Banner.
    seg(False, b"220 mail.example.com ESMTP\r\n")
    ack(True)

    # Client EHLO, then pipelines AUTH and the mail transaction before any
    # reply beyond the banner. The AUTH reply is what gets delayed below.
    seg(True, b"EHLO client.example.com\r\n")
    seg(True, b"AUTH LOGIN\r\n")
    seg(True, b"MAIL FROM:<sender@example.com>\r\n")
    seg(True, b"RCPT TO:<rcpt@example.com>\r\n")
    seg(True, b"BDAT 10000 LAST\r\n")
    # First chunk bytes: a complete MIME line, delivered into the first mail.
    seg(True, b"X-First: aaaaaaaa\r\n")
    ack(False)

    # Server replies now arrive. 250 to EHLO, then the delayed 535 to AUTH.
    seg(False, b"250-mail.example.com\r\n250 PIPELINING\r\n")
    seg(False, b"535 5.7.8 authentication failed\r\n")
    ack(True)

    # One-byte acknowledged gap in the responder stream: skip a sequence
    # number without emitting a segment, and have the client ack past it.
    sseq += 1
    ack(True)

    # 354 recovery reply. In GAP_RECOVERY this runs BeginData(), which tears
    # down and rebuilds the mail transaction.
    seg(False, b"354 go ahead\r\n")
    ack(True)

    # Remaining chunk bytes: another complete MIME line. Routed to the still
    # active BDAT object, reaching the (freed, pre-fix) mail via Deliver().
    seg(True, b"X-Second: bbbbbbbb\r\n")
    ack(False)

    # Teardown, closed by the client.
    seg(True, b"", flags="FA")
    cseq += 1
    seg(False, b"", flags="FA")
    sseq += 1
    ack(True)

    for index, p in enumerate(packets):
        p.time = BASE_TIME + index * 0.001

    wrpcap(str(Path(__file__).with_suffix("")), packets)


def _bare(src, dst, sport, dport, seq, ackno, flags):
    eth_src = "02:00:00:00:00:01" if src == CLIENT else "02:00:00:00:00:02"
    eth_dst = "02:00:00:00:00:02" if src == CLIENT else "02:00:00:00:00:01"
    return (
        Ether(src=eth_src, dst=eth_dst)
        / IP(src=src, dst=dst)
        / TCP(sport=sport, dport=dport, seq=seq, ack=ackno, flags=flags)
    )


if __name__ == "__main__":
    main()
