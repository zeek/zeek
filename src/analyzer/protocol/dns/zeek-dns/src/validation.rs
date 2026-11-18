//! Semantic validation for DNS resource records.
//!
//! Each validator takes a parsed record (or EDNS option) and returns
//! diagnostics describing any issues found. Callers decide how to handle
//! each diagnostic -- emit a Zeek weird, suppress the event, or both.
//!
//! Entry points:
//!
//! - [`validate_rr`] -- general RR validation (depth, NXDOMAIN, TXT/SPF
//!   string counts, LOC length, SVCB aliasmode).
//! - [`validate_dynamic_prereq`] -- RFC 2136 prerequisite checks.
//! - [`validate_dynamic_update_rr`] -- RFC 2136 update-section checks.
//! - [`validate_edns_ecs`] -- EDNS Client Subnet (option 8) checks.

use deku::DekuEnumExt;
use smallvec::SmallVec;

use crate::{
    CappedCharacterStrings, EdnsOption, RDType, RDataLOC, Resource, ResourceRecord, SvcParamValue,
};

pub const MAX_NSEC_BITMAPS: usize = 256;

const DNS_RCODE_NXDOMAIN: u8 = 3;
const RDTYPE_SIG: u16 = 24;
const RDTYPE_DNAME: u16 = 39;
pub(crate) const DNS_CLASS_NONE: u16 = 254;
pub(crate) const DNS_CLASS_ANY: u16 = 255;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u64)]
pub enum AnswerSection {
    Answer = 1,
    Authority = 2,
    Additional = 3,
    Prerequisites = 4,
    Updates = 5,
}

impl From<AnswerSection> for u64 {
    fn from(s: AnswerSection) -> Self {
        s as Self
    }
}

pub struct ValidationConfig {
    pub max_depth: usize,
}

impl Default for ValidationConfig {
    fn default() -> Self {
        Self { max_depth: 20 }
    }
}

#[derive(Debug, PartialEq, strum::IntoStaticStr)]
pub enum Diagnostic {
    #[strum(serialize = "DNS_max_compression_chain_depth_exceeded")]
    DepthExceeded,
    #[strum(serialize = "DNS_label_forward_compress_offset")]
    ForwardCompressOffset,
    #[strum(serialize = "DNS_nxdomain_with_non_cname_answer")]
    NxdomainNonCnameAnswer { rr_type: u16 },
    #[strum(serialize = "DNS_TXT_too_many_character_strings")]
    TxtTooManyStrings { total: usize },
    #[strum(serialize = "DNS_SPF_too_many_character_strings")]
    SpfTooManyStrings { total: usize },
    #[strum(serialize = "dns_invalid_loc_length")]
    InvalidLocLength,
    #[strum(serialize = "DNS_SVCB_wrong_length")]
    SvcbWrongLength,
    #[strum(serialize = "DNS_SVCB_aliasmode_with_params")]
    SvcbAliasmodeWithParams,
    #[strum(serialize = "DNS_SVCB_alpn_length_invalid")]
    SvcbAlpnLengthInvalid,
    #[strum(serialize = "DNS_SVCB_port_length_invalid")]
    SvcbPortLengthInvalid,
    #[strum(serialize = "EDNS_truncated_option")]
    EdnsTruncatedOption,
    #[strum(serialize = "EDNS_ECS_invalid_option_len")]
    EdnsEcsInvalidLen,
    #[strum(serialize = "EDNS_ECS_invalid_addr_v4_prefix")]
    EdnsEcsInvalidV4Prefix { bits: u8 },
    #[strum(serialize = "EDNS_ECS_invalid_addr_v4")]
    EdnsEcsInvalidV4Addr { src_bits: u8, have_bits: usize },
    #[strum(serialize = "EDNS_ECS_invalid_addr_v6_prefix")]
    EdnsEcsInvalidV6Prefix { bits: u8 },
    #[strum(serialize = "EDNS_ECS_invalid_addr_v6")]
    EdnsEcsInvalidV6Addr { src_bits: u8, have_bits: usize },
    #[strum(serialize = "DNS_NSEC_too_many_type_bitmaps")]
    NsecTooManyBitmaps { total: usize },
    #[strum(serialize = "DNS_NSEC3_too_many_type_bitmaps")]
    Nsec3TooManyBitmaps { total: usize },
    #[strum(serialize = "DNS_dynamic_update_prereq_nonzero_ttl")]
    DynPrereqNonzeroTtl { ttl: u32 },
    #[strum(serialize = "DNS_dynamic_update_invalid_prereq")]
    DynInvalidPrereq,
    #[strum(serialize = "DNS_dynamic_update_invalid_update")]
    DynInvalidUpdate,
}

impl Diagnostic {
    /// Whether this diagnostic means the corresponding event cannot be
    /// constructed (insufficient fields), as opposed to merely reporting
    /// unusual data alongside an event that still fires.
    #[must_use]
    pub fn suppresses_event(&self) -> bool {
        matches!(
            self,
            Self::SvcbWrongLength
                | Self::InvalidLocLength
                | Self::EdnsEcsInvalidLen
                | Self::EdnsEcsInvalidV4Prefix { .. }
                | Self::EdnsEcsInvalidV4Addr { .. }
                | Self::EdnsEcsInvalidV6Prefix { .. }
                | Self::EdnsEcsInvalidV6Addr { .. }
                | Self::DynPrereqNonzeroTtl { .. }
                | Self::DynInvalidPrereq
                | Self::DynInvalidUpdate
        )
    }
}

#[must_use]
pub fn validate_rr(
    rr: &ResourceRecord,
    packet: &[u8],
    section: AnswerSection,
    rcode: u8,
    config: &ValidationConfig,
) -> SmallVec<[Diagnostic; 1]> {
    let mut ds = SmallVec::new();
    match rr.name.resolve(packet, config.max_depth) {
        crate::ResolvedName::DepthExceeded(_) => ds.push(Diagnostic::DepthExceeded),
        crate::ResolvedName::ForwardPointer(_) => ds.push(Diagnostic::ForwardCompressOffset),
        crate::ResolvedName::Complete(_) => {}
    }

    if section == AnswerSection::Answer && rcode == DNS_RCODE_NXDOMAIN {
        let ty = rr.ty.deku_id().unwrap_or(0);
        if !matches!(rr.ty, RDType::Cname | RDType::Rrsig)
            && !matches!(ty, RDTYPE_DNAME | RDTYPE_SIG)
        {
            ds.push(Diagnostic::NxdomainNonCnameAnswer { rr_type: ty });
        }
    }

    let Some(res) = rr.res.as_ref() else {
        return ds;
    };
    match res {
        Resource::Txt(CappedCharacterStrings::Truncated { total, .. }) => {
            ds.push(Diagnostic::TxtTooManyStrings { total: *total });
        }
        Resource::Spf(CappedCharacterStrings::Truncated { total, .. }) => {
            ds.push(Diagnostic::SpfTooManyStrings { total: *total });
        }
        Resource::Loc(RDataLOC::Invalid(_)) => {
            ds.push(Diagnostic::InvalidLocLength);
        }
        Resource::Svcb(s) if s.too_short => {
            ds.push(Diagnostic::SvcbWrongLength);
        }
        Resource::Svcb(s) => {
            if s.priority == 0 && !s.params.is_empty() {
                ds.push(Diagnostic::SvcbAliasmodeWithParams);
            }
            for p in &s.params {
                match (p.key, &p.value) {
                    (1, SvcParamValue::Raw(_)) => ds.push(Diagnostic::SvcbAlpnLengthInvalid),
                    (3, SvcParamValue::Raw(_)) => ds.push(Diagnostic::SvcbPortLengthInvalid),
                    _ => {}
                }
            }
        }
        Resource::Nsec(n) => {
            let total = nsec_bitmap_count(&n.type_bitmaps);
            if total > MAX_NSEC_BITMAPS {
                ds.push(Diagnostic::NsecTooManyBitmaps { total });
            }
        }
        Resource::Nsec3(n) => {
            let total = nsec_bitmap_count(&n.type_bitmaps);
            if total > MAX_NSEC_BITMAPS {
                ds.push(Diagnostic::Nsec3TooManyBitmaps { total });
            }
        }
        _ => {}
    }
    ds
}

#[must_use]
pub fn validate_dynamic_prereq(rr: &ResourceRecord, zclass: u16) -> SmallVec<[Diagnostic; 1]> {
    let mut ds = SmallVec::new();
    if rr.ttl != 0 {
        ds.push(Diagnostic::DynPrereqNonzeroTtl { ttl: rr.ttl });
        return ds;
    }
    if !((rr.class == DNS_CLASS_ANY || rr.class == DNS_CLASS_NONE) && rr.rdlen == 0)
        && rr.class != zclass
    {
        ds.push(Diagnostic::DynInvalidPrereq);
    }
    ds
}

#[must_use]
pub fn validate_dynamic_update_rr(
    rr: &ResourceRecord,
    packet: &[u8],
    zclass: u16,
    config: &ValidationConfig,
) -> SmallVec<[Diagnostic; 1]> {
    if rr.class == DNS_CLASS_ANY && rr.ttl == 0 && rr.rdlen == 0 {
        return SmallVec::new();
    }
    if !((rr.class == DNS_CLASS_NONE && rr.ttl == 0) || rr.class == zclass) {
        return smallvec::smallvec![Diagnostic::DynInvalidUpdate];
    }
    validate_rr(rr, packet, AnswerSection::Updates, 0, config)
}

#[must_use]
pub fn validate_edns_ecs(opt: &EdnsOption) -> SmallVec<[Diagnostic; 1]> {
    if opt.data.len() <= 4 {
        return smallvec::smallvec![Diagnostic::EdnsEcsInvalidLen];
    }
    let family = u16::from_be_bytes([opt.data[0], opt.data[1]]);
    let src_pfx = opt.data[2];
    let addr_bytes = &opt.data[4..];
    match family {
        1 => {
            if src_pfx > 32 {
                return smallvec::smallvec![Diagnostic::EdnsEcsInvalidV4Prefix { bits: src_pfx }];
            }
            let need_bytes = usize::from(src_pfx).div_ceil(8);
            if need_bytes > addr_bytes.len() {
                return smallvec::smallvec![Diagnostic::EdnsEcsInvalidV4Addr {
                    src_bits: src_pfx,
                    have_bits: addr_bytes.len() * 8,
                }];
            }
        }
        2 => {
            if src_pfx > 128 {
                return smallvec::smallvec![Diagnostic::EdnsEcsInvalidV6Prefix { bits: src_pfx }];
            }
            let need_bytes = usize::from(src_pfx).div_ceil(8);
            if need_bytes > addr_bytes.len() {
                return smallvec::smallvec![Diagnostic::EdnsEcsInvalidV6Addr {
                    src_bits: src_pfx,
                    have_bits: addr_bytes.len() * 8,
                }];
            }
        }
        _ => {}
    }
    SmallVec::new()
}

fn nsec_bitmap_count(raw: &[u8]) -> usize {
    let mut total = 0;
    let mut pos = 0;
    while pos + 2 <= raw.len() {
        let bmlen: usize = raw[pos + 1].into();
        if bmlen == 0 || pos + 2 + bmlen > raw.len() {
            break;
        }
        total += 1;
        pos += 2 + bmlen;
    }
    total
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use simple_dns::{
        CLASS, Name, Packet, RCODE,
        rdata::{A, RData},
    };
    use std::net::Ipv4Addr;

    use super::*;
    use crate::Message;

    fn build_reply_answers(rcode: RCODE, answers: Vec<simple_dns::ResourceRecord<'_>>) -> Vec<u8> {
        let mut pkt = Packet::new_reply(0x1234);
        *pkt.rcode_mut() = rcode;
        pkt.answers = answers;
        pkt.build_bytes_vec_compressed().unwrap()
    }

    fn validate_answer(pkt: &[u8]) -> Vec<Diagnostic> {
        validate_answer_with(pkt, &ValidationConfig::default())
    }

    fn validate_answer_with(pkt: &[u8], config: &ValidationConfig) -> Vec<Diagnostic> {
        let msg = Message::try_from(pkt).unwrap();
        let rcode = msg.header.flags.rcode();
        msg.answer
            .items()
            .iter()
            .flat_map(|rr| validate_rr(rr, pkt, AnswerSection::Answer, rcode, config))
            .collect()
    }

    // -- DepthExceeded / ForwardCompressOffset --
    // Compression pointer chains require specific byte layouts that
    // simple_dns doesn't expose, so these use raw packets.

    #[test]
    fn depth_exceeded() {
        // Backward pointer chain embedded in answer1's rdata bytes.
        // resolve() reads raw packet bytes, so pointer targets at any offset work.
        // Answer2 name at offset 31: ptr->28, ptr(28)->27, root(27) = 2 hops.
        #[rustfmt::skip]
        let pkt: &[u8] = &[
            0x00, 0x01, 0x80, 0x00, // id, flags (response)
            0x00, 0x00, 0x00, 0x02, // qdcount=0, ancount=2
            0x00, 0x00, 0x00, 0x00, // nscount=0, arcount=0
            // Answer 1 at offset 12
            0x01, 0x61, 0x01, 0x62, 0x00, // name "a.b"
            0x00, 0x01, 0x00, 0x01,       // type A, class IN
            0x00, 0x00, 0x00, 0x00,       // ttl
            0x00, 0x04,                   // rdlen=4
            0x00, 0xC0, 0x1B, 0x00,       // rdata: [root, ptr->27, pad]
            // Answer 2 at offset 31
            0xC0, 0x1C,                   // name: ptr->28
            0x00, 0x01, 0x00, 0x01,       // type A, class IN
            0x00, 0x00, 0x00, 0x00,       // ttl
            0x00, 0x04,                   // rdlen=4
            0x01, 0x02, 0x03, 0x04,
        ];
        assert_eq!(
            validate_answer_with(pkt, &ValidationConfig { max_depth: 0 }),
            [Diagnostic::DepthExceeded]
        );
    }

    #[test]
    fn forward_compress_offset() {
        // Answer name is a self-referencing pointer (offset == current position).
        #[rustfmt::skip]
        let pkt: &[u8] = &[
            0x00, 0x01, 0x80, 0x00, // id, flags (response)
            0x00, 0x00, 0x00, 0x01, // qdcount=0, ancount=1
            0x00, 0x00, 0x00, 0x00, // nscount=0, arcount=0
            // Answer at offset 12
            0xC0, 0x0C,             // name: ptr->12 (self-reference)
            0x00, 0x01, 0x00, 0x01, // type A, class IN
            0x00, 0x00, 0x00, 0x00, // ttl
            0x00, 0x04,             // rdlen=4
            0x01, 0x02, 0x03, 0x04,
        ];
        assert_eq!(validate_answer(pkt), [Diagnostic::ForwardCompressOffset]);
    }

    #[test]
    fn depth_within_limit() {
        // Same layout as depth_exceeded but with max_depth=3 (chain is 2 hops).
        #[rustfmt::skip]
        let pkt: &[u8] = &[
            0x00, 0x01, 0x80, 0x00,
            0x00, 0x00, 0x00, 0x02,
            0x00, 0x00, 0x00, 0x00,
            0x01, 0x61, 0x01, 0x62, 0x00,
            0x00, 0x01, 0x00, 0x01,
            0x00, 0x00, 0x00, 0x00,
            0x00, 0x04,
            0x00, 0xC0, 0x1B, 0x00,
            0xC0, 0x1C,
            0x00, 0x01, 0x00, 0x01,
            0x00, 0x00, 0x00, 0x00,
            0x00, 0x04,
            0x01, 0x02, 0x03, 0x04,
        ];
        assert_eq!(
            validate_answer_with(pkt, &ValidationConfig { max_depth: 3 }),
            []
        );
    }

    // -- NxdomainNonCnameAnswer --

    fn a_record(name: &str) -> simple_dns::ResourceRecord<'_> {
        simple_dns::ResourceRecord::new(
            Name::new_unchecked(name),
            CLASS::IN,
            0,
            RData::A(A::from(Ipv4Addr::from([1, 2, 3, 4]))),
        )
    }

    #[test]
    fn nxdomain_with_a_record() {
        let pkt = build_reply_answers(RCODE::NameError, vec![a_record("x")]);
        assert_eq!(
            validate_answer(&pkt),
            [Diagnostic::NxdomainNonCnameAnswer { rr_type: 1 }]
        );
    }

    #[test]
    fn nxdomain_with_cname_is_ok() {
        let pkt = build_reply_answers(
            RCODE::NameError,
            vec![simple_dns::ResourceRecord::new(
                Name::new_unchecked("x"),
                CLASS::IN,
                0,
                RData::CNAME(Name::new_unchecked("y").into()),
            )],
        );
        assert_eq!(validate_answer(&pkt), []);
    }

    #[test]
    fn nxdomain_with_rrsig_is_ok() {
        // RRSIG (46) is allowed in NXDOMAIN answers.
        let mut rrsig_rdata = vec![0u8; 18];
        rrsig_rdata.push(0x00); // signer name: root
        let mut pkt = packet_with_raw_rr(46, &rrsig_rdata);
        // Patch rcode to NXDOMAIN (3) in flags byte at offset 3.
        pkt[3] |= 3;
        assert_eq!(validate_answer(&pkt), []);
    }

    #[test]
    fn noerror_with_a_record_is_ok() {
        let pkt = build_reply_answers(RCODE::NoError, vec![a_record("x")]);
        assert_eq!(validate_answer(&pkt), []);
    }

    // -- TxtTooManyStrings / SpfTooManyStrings --
    // simple_dns TXT can't produce 258 character strings in one record,
    // so we build the rdata by hand and patch it into a simple_dns packet.

    fn packet_with_raw_rr(ty: u16, rdata: &[u8]) -> Vec<u8> {
        // Build a minimal reply with one answer RR using raw bytes.
        let mut pkt = vec![
            0x12, 0x34, 0x80, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
            0x00, // root name
        ];
        pkt.extend(ty.to_be_bytes());
        pkt.extend(1u16.to_be_bytes()); // class IN
        pkt.extend(0u32.to_be_bytes()); // ttl
        pkt.extend(u16::try_from(rdata.len()).unwrap().to_be_bytes());
        pkt.extend(rdata);
        pkt
    }

    #[test]
    fn txt_too_many_strings() {
        let rdata = vec![0x00; crate::MAX_CHARACTER_STRINGS + 1];
        let pkt = packet_with_raw_rr(16, &rdata);
        assert_eq!(
            validate_answer(&pkt),
            [Diagnostic::TxtTooManyStrings {
                total: crate::MAX_CHARACTER_STRINGS + 1
            }]
        );
    }

    #[test]
    fn txt_at_limit_is_ok() {
        let rdata = vec![0x00; crate::MAX_CHARACTER_STRINGS];
        let pkt = packet_with_raw_rr(16, &rdata);
        assert_eq!(validate_answer(&pkt), []);
    }

    #[test]
    fn spf_too_many_strings() {
        let rdata = vec![0x00; crate::MAX_CHARACTER_STRINGS + 1];
        let pkt = packet_with_raw_rr(99, &rdata);
        assert_eq!(
            validate_answer(&pkt),
            [Diagnostic::SpfTooManyStrings {
                total: crate::MAX_CHARACTER_STRINGS + 1
            }]
        );
    }

    // -- InvalidLocLength --

    #[test]
    fn loc_invalid_length() {
        // LOC with rdlen=4 (should be 16) -- patch a valid LOC packet.
        let pkt = packet_with_raw_rr(29, &[0; 4]);
        assert_eq!(validate_answer(&pkt), [Diagnostic::InvalidLocLength]);
    }

    #[test]
    fn loc_valid_length_is_ok() {
        let pkt = packet_with_raw_rr(29, &[0; 16]);
        assert_eq!(validate_answer(&pkt), []);
    }

    // -- SvcbAliasmodeWithParams --

    #[test]
    fn svcb_aliasmode_with_params() {
        // priority=0 (aliasmode), target=root, one param (key=0, len=0)
        let pkt = packet_with_raw_rr(64, &[0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
        assert_eq!(validate_answer(&pkt), [Diagnostic::SvcbAliasmodeWithParams]);
    }

    #[test]
    fn svcb_servicemode_with_params_is_ok() {
        // priority=1 (servicemode), target=root, one param
        let pkt = packet_with_raw_rr(64, &[0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00]);
        assert_eq!(validate_answer(&pkt), []);
    }

    // -- EdnsTruncatedOption --
    // Truncation is now detected in cxx.rs via `edns.options()` return value,
    // not through `validate_rr`. The truncation flag test lives in lib.rs.

    // -- EdnsEcs* --

    fn ecs_option(data: &[u8]) -> crate::EdnsOption {
        crate::EdnsOption {
            code: 8,
            length: u16::try_from(data.len()).unwrap(),
            data: data.to_vec(),
        }
    }

    #[test]
    fn edns_ecs_invalid_len() {
        let opt = ecs_option(&[0x00, 0x01, 0x20]);
        assert_eq!(validate_edns_ecs(&opt)[..], [Diagnostic::EdnsEcsInvalidLen]);
    }

    #[test]
    fn edns_ecs_invalid_v4_prefix() {
        let opt = ecs_option(&[0x00, 0x01, 33, 0x00, 1, 2, 3, 4]);
        assert_eq!(
            validate_edns_ecs(&opt)[..],
            [Diagnostic::EdnsEcsInvalidV4Prefix { bits: 33 }]
        );
    }

    #[test]
    fn edns_ecs_invalid_v4_addr() {
        let opt = ecs_option(&[0x00, 0x01, 24, 0x00, 1, 2]);
        assert_eq!(
            validate_edns_ecs(&opt)[..],
            [Diagnostic::EdnsEcsInvalidV4Addr {
                src_bits: 24,
                have_bits: 16
            }]
        );
    }

    #[test]
    fn edns_ecs_valid_v4_is_ok() {
        let opt = ecs_option(&[0x00, 0x01, 24, 0x00, 1, 2, 3]);
        assert_eq!(validate_edns_ecs(&opt)[..], []);
    }

    #[test]
    fn edns_ecs_invalid_v6_prefix() {
        let mut data = vec![0x00, 0x02, 129, 0x00];
        data.extend([0u8; 16]);
        let opt = ecs_option(&data);
        assert_eq!(
            validate_edns_ecs(&opt)[..],
            [Diagnostic::EdnsEcsInvalidV6Prefix { bits: 129 }]
        );
    }

    #[test]
    fn edns_ecs_invalid_v6_addr() {
        let opt = ecs_option(&[0x00, 0x02, 24, 0x00, 1, 2]);
        assert_eq!(
            validate_edns_ecs(&opt)[..],
            [Diagnostic::EdnsEcsInvalidV6Addr {
                src_bits: 24,
                have_bits: 16
            }]
        );
    }

    // -- NsecTooManyBitmaps / Nsec3TooManyBitmaps --
    // These need > 256 bitmap windows, which requires raw construction.

    fn nsec_bitmaps(num_windows: usize) -> Vec<u8> {
        let mut bitmaps = Vec::new();
        for i in 0..num_windows {
            bitmaps.push(u8::try_from(i % 256).unwrap());
            bitmaps.push(1);
            bitmaps.push(0xFF);
        }
        bitmaps
    }

    #[test]
    fn nsec_too_many_bitmaps() {
        let mut rdata = vec![0x00]; // next domain name: root
        rdata.extend(nsec_bitmaps(MAX_NSEC_BITMAPS + 1));
        let pkt = packet_with_raw_rr(47, &rdata);
        assert_eq!(
            validate_answer(&pkt),
            [Diagnostic::NsecTooManyBitmaps {
                total: MAX_NSEC_BITMAPS + 1
            }]
        );
    }

    #[test]
    fn nsec_at_limit_is_ok() {
        let mut rdata = vec![0x00];
        rdata.extend(nsec_bitmaps(MAX_NSEC_BITMAPS));
        let pkt = packet_with_raw_rr(47, &rdata);
        assert_eq!(validate_answer(&pkt), []);
    }

    #[test]
    fn nsec3_too_many_bitmaps() {
        let mut rdata = vec![0x01, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00];
        rdata.extend(nsec_bitmaps(MAX_NSEC_BITMAPS + 1));
        let pkt = packet_with_raw_rr(50, &rdata);
        assert_eq!(
            validate_answer(&pkt),
            [Diagnostic::Nsec3TooManyBitmaps {
                total: MAX_NSEC_BITMAPS + 1
            }]
        );
    }

    // -- Dynamic update diagnostics --
    // simple_dns Packet::new_reply hardcodes opcode=0 and the header
    // is private, so we patch the opcode bits in the serialized bytes.

    fn dynamic_update_packet(prereqs: &[Vec<u8>], updates: &[Vec<u8>]) -> Vec<u8> {
        let mut pkt = vec![0x12, 0x34];
        // flags: opcode=5 (UPDATE), QR=0
        pkt.extend(0x2800u16.to_be_bytes());
        pkt.extend(1u16.to_be_bytes()); // qdcount=1
        pkt.extend(u16::try_from(prereqs.len()).unwrap().to_be_bytes());
        pkt.extend(u16::try_from(updates.len()).unwrap().to_be_bytes());
        pkt.extend(0u16.to_be_bytes()); // arcount=0
        // zone question: root, type SOA(6), class IN(1)
        pkt.push(0x00);
        pkt.extend(6u16.to_be_bytes());
        pkt.extend(1u16.to_be_bytes());
        for p in prereqs {
            pkt.extend(p);
        }
        for u in updates {
            pkt.extend(u);
        }
        pkt
    }

    fn raw_rr(ty: u16, class: u16, ttl: u32, rdata: &[u8]) -> Vec<u8> {
        let mut r = vec![0x00]; // root name
        r.extend(ty.to_be_bytes());
        r.extend(class.to_be_bytes());
        r.extend(ttl.to_be_bytes());
        r.extend(u16::try_from(rdata.len()).unwrap().to_be_bytes());
        r.extend(rdata);
        r
    }

    fn validate_prereq(raw_prereqs: &[Vec<u8>], zclass: u16) -> Vec<Vec<Diagnostic>> {
        let pkt = dynamic_update_packet(raw_prereqs, &[]);
        let msg = Message::try_from(pkt.as_slice()).unwrap();
        msg.answer
            .items()
            .iter()
            .map(|rr| validate_dynamic_prereq(rr, zclass).into_vec())
            .collect()
    }

    fn validate_update(raw_updates: &[Vec<u8>], zclass: u16) -> Vec<Vec<Diagnostic>> {
        let pkt = dynamic_update_packet(&[], raw_updates);
        let msg = Message::try_from(pkt.as_slice()).unwrap();
        msg.authority
            .items()
            .iter()
            .map(|rr| {
                validate_dynamic_update_rr(rr, &pkt, zclass, &ValidationConfig::default())
                    .into_vec()
            })
            .collect()
    }

    #[test]
    fn dyn_prereq_nonzero_ttl() {
        assert_eq!(
            validate_prereq(&[raw_rr(1, 1, 100, &[])], 1),
            [[Diagnostic::DynPrereqNonzeroTtl { ttl: 100 }]]
        );
    }

    #[test]
    fn dyn_invalid_prereq() {
        assert_eq!(
            validate_prereq(&[raw_rr(1, 3, 0, &[])], 1),
            [[Diagnostic::DynInvalidPrereq]]
        );
    }

    #[test]
    fn dyn_valid_prereq_class_any_is_ok() {
        assert_eq!(validate_prereq(&[raw_rr(1, 255, 0, &[])], 1), [vec![]]);
    }

    #[test]
    fn dyn_invalid_update() {
        assert_eq!(
            validate_update(&[raw_rr(1, 3, 100, &[])], 1),
            [[Diagnostic::DynInvalidUpdate]]
        );
    }

    #[test]
    fn dyn_valid_delete_is_ok() {
        assert_eq!(validate_update(&[raw_rr(1, 255, 0, &[])], 1), [vec![]]);
    }

    // -- suppresses_event --

    #[test]
    fn suppresses_event_structural() {
        assert!(Diagnostic::InvalidLocLength.suppresses_event());
        assert!(Diagnostic::EdnsEcsInvalidLen.suppresses_event());
        assert!(Diagnostic::DynInvalidPrereq.suppresses_event());
        assert!(Diagnostic::DynInvalidUpdate.suppresses_event());
    }

    #[test]
    fn suppresses_event_observational() {
        assert!(!Diagnostic::DepthExceeded.suppresses_event());
        assert!(!Diagnostic::NxdomainNonCnameAnswer { rr_type: 1 }.suppresses_event());
        assert!(!Diagnostic::EdnsTruncatedOption.suppresses_event());
        assert!(!Diagnostic::SvcbAliasmodeWithParams.suppresses_event());
        assert!(!Diagnostic::TxtTooManyStrings { total: 300 }.suppresses_event());
    }
}
