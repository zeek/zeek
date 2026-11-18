use std::borrow::Cow;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::sync::OnceLock;

use deku::DekuEnumExt;
use strum::EnumCount;
use time::Duration;
use zeek_analyzer::{Analyzer as _, enqueue};

use crate::validation::{
    AnswerSection, DNS_CLASS_ANY, Diagnostic, MAX_NSEC_BITMAPS, ValidationConfig,
    validate_dynamic_prereq, validate_dynamic_update_rr, validate_edns_ecs, validate_rr,
};
use crate::{
    ERR_INVALID_NAME, ERR_LABEL_LEN_GT_PKT, Message, Name, RDType, Resource, ResourceRecord,
};

use zeek_ffi::{Addr, AnalyzerHandle, Val, ValInterface};
use zeek_record_derive::IntoRecord;

struct Config {
    skip_auth: bool,
    skip_addl: bool,
    max_depth: usize,
    max_queries: usize,
}

static CONFIG: OnceLock<Config> = OnceLock::new();

fn config() -> &'static Config {
    CONFIG.get_or_init(|| {
        let find_bool = |name| {
            let vp = zeek_ffi::zeek::id::find_val(name);
            unsafe { &*vp.get() }.as_bool()
        };
        let find_count = |name| {
            let vp = zeek_ffi::zeek::id::find_val(name);
            let count = unsafe { &*vp.get() }.as_count();
            usize::try_from(count).expect(name)
        };
        Config {
            skip_auth: find_bool("dns_skip_all_auth"),
            skip_addl: find_bool("dns_skip_all_addl"),
            max_depth: find_count("dns_max_compression_chain_depth"),
            max_queries: find_count("dns_max_queries"),
        }
    })
}

#[derive(Clone, Copy, strum::IntoStaticStr, strum::EnumCount)]
#[repr(u8)]
enum Event {
    #[strum(serialize = "dns_message")]
    Message,
    #[strum(serialize = "dns_end")]
    End,
    #[strum(serialize = "dns_dynamic_update")]
    DynamicUpdate,
    #[strum(serialize = "dns_dynamic_update_pre")]
    DynamicUpdatePre,
    #[strum(serialize = "dns_dynamic_update_del")]
    DynamicUpdateDel,
    #[strum(serialize = "dns_request")]
    Request,
    #[strum(serialize = "dns_rejected")]
    Rejected,
    #[strum(serialize = "dns_query_reply")]
    QueryReply,
    #[strum(serialize = "dns_A_reply")]
    AReply,
    #[strum(serialize = "dns_AAAA_reply")]
    AaaaReply,
    #[strum(serialize = "dns_A6_reply")]
    A6Reply,
    #[strum(serialize = "dns_NS_reply")]
    NsReply,
    #[strum(serialize = "dns_PTR_reply")]
    PtrReply,
    #[strum(serialize = "dns_CNAME_reply")]
    CnameReply,
    #[strum(serialize = "dns_MX_reply")]
    MxReply,
    #[strum(serialize = "dns_SOA_reply")]
    SoaReply,
    #[strum(serialize = "dns_SRV_reply")]
    SrvReply,
    #[strum(serialize = "dns_WKS_reply")]
    WksReply,
    #[strum(serialize = "dns_HINFO_reply")]
    HinfoReply,
    #[strum(serialize = "dns_CAA_reply")]
    CaaReply,
    #[strum(serialize = "dns_NAPTR_reply")]
    NaptrReply,
    #[strum(serialize = "dns_SSHFP")]
    Sshfp,
    #[strum(serialize = "dns_LOC")]
    Loc,
    #[strum(serialize = "dns_DS")]
    Ds,
    #[strum(serialize = "dns_RRSIG")]
    Rrsig,
    #[strum(serialize = "dns_DNSKEY")]
    Dnskey,
    #[strum(serialize = "dns_NSEC")]
    Nsec,
    #[strum(serialize = "dns_NSEC3")]
    Nsec3,
    #[strum(serialize = "dns_NSEC3PARAM")]
    Nsec3param,
    #[strum(serialize = "dns_SVCB")]
    Svcb,
    #[strum(serialize = "dns_HTTPS")]
    Https,
    #[strum(serialize = "dns_EDNS_addl")]
    EdnsAddl,
    #[strum(serialize = "dns_EDNS_cookie")]
    EdnsCookie,
    #[strum(serialize = "dns_EDNS_ecs")]
    EdnsEcs,
    #[strum(serialize = "dns_EDNS_tcp_keepalive")]
    EdnsTcpKeepalive,
    #[strum(serialize = "dns_TSIG_addl")]
    TsigAddl,
    #[strum(serialize = "dns_TKEY")]
    Tkey,
    #[strum(serialize = "dns_BINDS")]
    Binds,
    #[strum(serialize = "dns_unknown_reply")]
    UnknownReply,
    #[strum(serialize = "dns_TXT_reply")]
    TxtReply,
    #[strum(serialize = "dns_SPF_reply")]
    SpfReply,
}

impl zeek_analyzer::AnalyzerEvent for Event {
    const COUNT: usize = <Self as EnumCount>::COUNT;

    fn index(self) -> usize {
        self as usize
    }

    fn name(self) -> &'static str {
        self.into()
    }
}

#[derive(Clone, Copy, strum::IntoStaticStr)]
enum DnsViolation {
    #[strum(serialize = "DNS_Conn_count_too_large")]
    ConnCountTooLarge,
}

enum DnsWeird {
    UnknownOpcode(u8),
    ConnCountTooLarge { total: usize, limit: usize },
    Diagnostic(Diagnostic),
}

impl From<Diagnostic> for DnsWeird {
    fn from(d: Diagnostic) -> Self {
        Self::Diagnostic(d)
    }
}

impl From<DnsWeird> for zeek_analyzer::Weird {
    fn from(w: DnsWeird) -> Self {
        match w {
            DnsWeird::UnknownOpcode(opcode) => {
                Self::WithData("DNS_unknown_opcode", opcode.to_string())
            }
            DnsWeird::ConnCountTooLarge { total, limit } => {
                Self::Limit("DNS_Conn_count_too_large", total, limit)
            }
            DnsWeird::Diagnostic(d) => {
                let name: &'static str = (&d).into();
                match d {
                    Diagnostic::DepthExceeded => Self::Limit(name, config().max_depth + 1, 0),
                    Diagnostic::NxdomainNonCnameAnswer { rr_type } => {
                        Self::WithData(name, rr_type.to_string())
                    }
                    Diagnostic::TxtTooManyStrings { total }
                    | Diagnostic::SpfTooManyStrings { total } => {
                        Self::Limit(name, total, crate::MAX_CHARACTER_STRINGS)
                    }
                    Diagnostic::EdnsEcsInvalidV4Prefix { bits }
                    | Diagnostic::EdnsEcsInvalidV6Prefix { bits } => {
                        Self::WithData(name, format!("{bits} bits"))
                    }
                    Diagnostic::EdnsEcsInvalidV4Addr {
                        src_bits,
                        have_bits,
                    }
                    | Diagnostic::EdnsEcsInvalidV6Addr {
                        src_bits,
                        have_bits,
                    } => {
                        Self::WithData(name, format!("need {src_bits} bits, have {have_bits} bits"))
                    }
                    Diagnostic::NsecTooManyBitmaps { total }
                    | Diagnostic::Nsec3TooManyBitmaps { total } => {
                        Self::Limit(name, total, MAX_NSEC_BITMAPS)
                    }
                    Diagnostic::DynPrereqNonzeroTtl { ttl } => {
                        Self::WithData(name, ttl.to_string())
                    }
                    Diagnostic::InvalidLocLength
                    | Diagnostic::SvcbWrongLength
                    | Diagnostic::SvcbAliasmodeWithParams
                    | Diagnostic::SvcbAlpnLengthInvalid
                    | Diagnostic::SvcbPortLengthInvalid
                    | Diagnostic::ForwardCompressOffset
                    | Diagnostic::EdnsTruncatedOption
                    | Diagnostic::EdnsEcsInvalidLen
                    | Diagnostic::DynInvalidPrereq
                    | Diagnostic::DynInvalidUpdate => Self::Simple(name),
                }
            }
        }
    }
}

#[cxx::bridge(namespace = "zeek_dns")]
mod ffi {
    #[namespace = "zeek::analyzer"]
    unsafe extern "C++" {
        include!("zeek/analyzer/Analyzer.h");
        type Analyzer = zeek_ffi::zeek::analyzer::Analyzer;
    }

    extern "Rust" {
        type Message;

        fn parse_message(data: &[u8]) -> Result<Box<Message>>;

        fn parse_and_raise(
            data: &[u8],
            analyzer: Pin<&mut Analyzer>,
            is_query: bool,
            is_netbios: bool,
        ) -> Result<()>;
    }
}

fn parse_message(data: &[u8]) -> Result<Box<Message>, String> {
    Message::parse(data)
        .map(Box::new)
        .map_err(|e| e.to_string())
}

#[derive(IntoRecord)]
#[zeek_record("dns_msg")]
#[allow(clippy::struct_excessive_bools)]
struct DnsMsg {
    id: u16,
    opcode: u8,
    rcode: u8,
    #[zeek(rename = "QR")]
    qr: bool,
    #[zeek(rename = "AA")]
    aa: bool,
    #[zeek(rename = "TC")]
    tc: bool,
    #[zeek(rename = "RD")]
    rd: bool,
    #[zeek(rename = "RA")]
    ra: bool,
    #[zeek(rename = "Z")]
    z: u64,
    #[zeek(rename = "AD")]
    ad: bool,
    #[zeek(rename = "CD")]
    cd: bool,
    num_queries: u16,
    num_answers: u16,
    num_auth: u16,
    num_addl: u16,
    is_netbios: bool,
}

#[derive(IntoRecord)]
#[zeek_record("dns_answer")]
struct DnsAnswer<'a> {
    answer_type: u64,
    query: Cow<'a, [u8]>,
    qtype: u16,
    qclass: u16,
    #[zeek(rename = "TTL")]
    ttl: Duration,
}

#[derive(IntoRecord)]
#[zeek_record("dns_edns_additional")]
struct DnsEdnsAdditional<'a> {
    query: Cow<'a, [u8]>,
    qtype: u64,
    t: u16,
    payload_size: u16,
    extended_rcode: u32,
    version: u32,
    z_field: u32,
    #[zeek(rename = "TTL")]
    ttl: Duration,
    is_query: u64,
}

#[derive(IntoRecord)]
#[zeek_record("dns_soa")]
struct DnsSoa<'a> {
    mname: Cow<'a, [u8]>,
    rname: Cow<'a, [u8]>,
    serial: u32,
    refresh: Duration,
    retry: Duration,
    expire: Duration,
    minimum: Duration,
}

#[derive(IntoRecord)]
#[zeek_record("dns_naptr_rr")]
struct DnsNaptrRr<'a> {
    order: u16,
    preference: u16,
    flags: Cow<'a, [u8]>,
    service: Cow<'a, [u8]>,
    regexp: Cow<'a, [u8]>,
    replacement: Cow<'a, [u8]>,
}

#[derive(IntoRecord)]
#[zeek_record("dns_loc_rr")]
struct DnsLocRr<'a> {
    query: Cow<'a, [u8]>,
    answer_type: u64,
    version: u8,
    size: u8,
    horiz_pre: u8,
    vert_pre: u8,
    latitude: u32,
    longitude: u32,
    altitude: u32,
    is_query: u64,
}

#[derive(IntoRecord)]
#[zeek_record("dns_binds_rr")]
struct DnsBindsRr<'a> {
    query: Cow<'a, [u8]>,
    answer_type: u64,
    algorithm: u32,
    key_id: u64,
    removal_flag: u64,
    complete_flag: u8,
    is_query: u64,
}

#[derive(IntoRecord)]
#[zeek_record("dns_ds_rr")]
struct DnsDsRr<'a> {
    query: Cow<'a, [u8]>,
    answer_type: u64,
    key_tag: u16,
    algorithm: u8,
    digest_type: u8,
    digest_val: Cow<'a, [u8]>,
    is_query: u64,
}

#[derive(IntoRecord)]
#[zeek_record("dns_rrsig_rr")]
struct DnsRrsigRr<'a> {
    query: Cow<'a, [u8]>,
    answer_type: u64,
    type_covered: u16,
    algorithm: u8,
    labels: u8,
    orig_ttl: Duration,
    sig_exp: time::OffsetDateTime,
    sig_incep: time::OffsetDateTime,
    key_tag: u16,
    signer_name: Cow<'a, [u8]>,
    signature: Cow<'a, [u8]>,
    is_query: u64,
}

#[derive(IntoRecord)]
#[zeek_record("dns_dnskey_rr")]
struct DnsDnskeyRr<'a> {
    query: Cow<'a, [u8]>,
    answer_type: u64,
    flags: u16,
    protocol: u8,
    algorithm: u8,
    public_key: Cow<'a, [u8]>,
    is_query: u64,
}

#[derive(IntoRecord)]
#[zeek_record("dns_nsec3_rr")]
struct DnsNsec3Rr<'a> {
    query: Cow<'a, [u8]>,
    answer_type: u64,
    nsec_flags: u8,
    nsec_hash_algo: u8,
    nsec_iter: u16,
    nsec_salt_len: u8,
    nsec_salt: Cow<'a, [u8]>,
    nsec_hlen: u8,
    nsec_hash: Cow<'a, [u8]>,
    #[zeek(val)]
    bitmaps: Val<'a>,
    is_query: u64,
}

#[derive(IntoRecord)]
#[zeek_record("dns_nsec3param_rr")]
struct DnsNsec3paramRr<'a> {
    query: Cow<'a, [u8]>,
    answer_type: u64,
    nsec_flags: u8,
    nsec_hash_algo: u8,
    nsec_iter: u16,
    nsec_salt_len: u8,
    nsec_salt: Cow<'a, [u8]>,
    is_query: u64,
}

#[derive(IntoRecord)]
#[zeek_record("dns_tsig_additional")]
struct DnsTsigAdditional<'a> {
    query: Cow<'a, [u8]>,
    qtype: u64,
    alg_name: Cow<'a, [u8]>,
    sig: Cow<'a, [u8]>,
    time_signed: time::OffsetDateTime,
    fudge: time::OffsetDateTime,
    orig_id: u16,
    rr_error: u16,
    is_query: u64,
}

#[derive(IntoRecord)]
#[zeek_record("dns_tkey")]
struct DnsTkey<'a> {
    query: Cow<'a, [u8]>,
    qtype: u64,
    alg_name: Cow<'a, [u8]>,
    inception: time::OffsetDateTime,
    expiration: time::OffsetDateTime,
    mode: u16,
    rr_error: u16,
    key_data: Cow<'a, [u8]>,
    is_query: u64,
}

#[derive(IntoRecord)]
#[zeek_record("dns_svcb_param")]
struct DnsSvcbParam<'a> {
    key: u16,
    #[zeek(val)]
    mandatory: Option<Val<'a>>,
    #[zeek(val)]
    alpn: Option<Val<'a>>,
    #[zeek(val)]
    p: Option<Val<'a>>,
    #[zeek(val)]
    hint: Option<Val<'a>>,
    #[zeek(val)]
    ech: Option<Val<'a>>,
    #[zeek(val)]
    raw: Option<Val<'a>>,
}

#[derive(IntoRecord)]
#[zeek_record("dns_edns_ecs")]
struct DnsEdnsEcs<'a> {
    family: Cow<'a, [u8]>,
    source_prefix_len: u8,
    scope_prefix_len: u8,
    #[zeek(val)]
    address: Val<'a>,
}

#[derive(IntoRecord)]
#[zeek_record("dns_svcb_rr")]
struct DnsSvcbRr<'a> {
    svc_priority: u16,
    target_name: Cow<'a, [u8]>,
    #[zeek(val)]
    svc_params: Option<Val<'a>>,
}

#[derive(IntoRecord)]
#[zeek_record("dns_edns_cookie")]
struct DnsEdnsCookie<'a> {
    client_cookie: Cow<'a, [u8]>,
    server_cookie: Option<Cow<'a, [u8]>>,
}

#[derive(IntoRecord)]
#[zeek_record("dns_edns_tcp_keepalive")]
struct DnsEdnsTcpKeepalive {
    keepalive_timeout_omitted: bool,
    keepalive_timeout: u64,
}

struct Ctx<'a> {
    handle: AnalyzerHandle<'a>,
    msg: &'a Message,
    packet: &'a [u8],
    is_query: bool,
    hdr: Val<'a>,
}

impl<'a> zeek_analyzer::Analyzer<'a> for Ctx<'a> {
    type Event = Event;
    type Violation = DnsViolation;
    type Weird = DnsWeird;

    fn handle(&mut self) -> &mut AnalyzerHandle<'a> {
        &mut self.handle
    }
}

impl<'a> Ctx<'a> {
    fn answer(&self, rr: &'a ResourceRecord, section: AnswerSection) -> Val<'a> {
        DnsAnswer {
            answer_type: section.into(),
            query: rr
                .name
                .resolve(self.packet, config().max_depth)
                .as_bytes()
                .into(),
            qtype: rr.ty.deku_id().unwrap_or(0),
            qclass: rr.class,
            ttl: Duration::seconds(rr.ttl.into()),
        }
        .into()
    }

    fn edns(&self, rr: &'a ResourceRecord, section: AnswerSection) -> Val<'a> {
        let ercode = (rr.ttl >> 24) & 0xff;
        DnsEdnsAdditional {
            query: rr
                .name
                .resolve(self.packet, config().max_depth)
                .as_bytes()
                .into(),
            qtype: section.into(),
            t: rr.ty.deku_id().unwrap_or(0),
            payload_size: rr.class,
            extended_rcode: (ercode << 4) | u32::from(self.msg.header.flags.rcode()),
            version: (rr.ttl >> 16) & 0xff,
            z_field: rr.ttl & 0xffff,
            ttl: Duration::seconds(rr.ttl.into()),
            is_query: self.is_query.into(),
        }
        .into()
    }

    fn resolve_checked(&mut self, name: &'a Name) -> &'a [u8] {
        let resolved = name.resolve(self.packet, config().max_depth);
        match &resolved {
            crate::ResolvedName::DepthExceeded(_) => {
                self.weird(Diagnostic::DepthExceeded.into());
            }
            crate::ResolvedName::ForwardPointer(_) => {
                self.weird(Diagnostic::ForwardCompressOffset.into());
            }
            crate::ResolvedName::Complete(_) => {}
        }
        resolved.as_bytes()
    }

    fn emit_and_check(&mut self, diagnostics: impl IntoIterator<Item = Diagnostic>) -> bool {
        let mut suppress = false;
        for d in diagnostics {
            suppress |= d.suppresses_event();
            self.weird(d.into());
        }
        suppress
    }

    fn validate_and_raise(&mut self, rr: &'a ResourceRecord, section: AnswerSection, rcode: u8) {
        let ds = validate_rr(
            rr,
            self.packet,
            section,
            rcode,
            &ValidationConfig {
                max_depth: config().max_depth,
            },
        );
        if !self.emit_and_check(ds) {
            self.raise_rr(rr, section);
        }
    }

    fn raise_query(&mut self) {
        let rcode = self.msg.header.flags.rcode();

        for q in self.msg.questions.items() {
            self.raise_question(q);
        }

        for rr in self.msg.answer.items() {
            self.validate_and_raise(rr, AnswerSection::Answer, rcode);
        }

        self.handle.confirm();

        if !config().skip_auth {
            for rr in self.msg.authority.items() {
                self.validate_and_raise(rr, AnswerSection::Authority, rcode);
            }
        }

        if !config().skip_addl {
            for rr in self.msg.additional.items() {
                self.validate_and_raise(rr, AnswerSection::Additional, rcode);
            }
        }

        // Surface name-parse errors that `BestEffort` swallowed during parsing.
        for err in [
            self.msg.questions.error(),
            self.msg.answer.error(),
            self.msg.authority.error(),
            self.msg.additional.error(),
        ]
        .into_iter()
        .flatten()
        {
            match ParseError::from_str(err) {
                ParseError::LabelLenGtPkt => self.handle.weird(ERR_LABEL_LEN_GT_PKT, ""),
                ParseError::InvalidName => self.handle.weird(ERR_INVALID_NAME, ""),
                ParseError::Other(_) => {}
            }
        }
    }

    fn raise_dynamic_update(&mut self) -> Result<(), String> {
        let msg = self.msg;

        if msg.questions.items().len() != 1 {
            return Err(format!(
                "dynamic update: expected 1 zone, got {}",
                msg.questions.items().len()
            ));
        }

        let zone = &msg.questions.items()[0];
        if zone.qtype != 6 {
            return Err(format!(
                "dynamic update: zone type {} is not SOA",
                zone.qtype
            ));
        }

        let zclass = zone.qclass;

        for rr in msg.answer.items() {
            if self.emit_and_check(validate_dynamic_prereq(rr, zclass)) {
                continue;
            }
            enqueue!(
                self.handle,
                Event::DynamicUpdatePre,
                [&self.hdr, &self.answer(rr, AnswerSection::Prerequisites)],
            );
        }

        for rr in msg.authority.items() {
            if self.emit_and_check(validate_dynamic_update_rr(
                rr,
                self.packet,
                zclass,
                &ValidationConfig {
                    max_depth: config().max_depth,
                },
            )) {
                continue;
            }
            if rr.class == DNS_CLASS_ANY && rr.ttl == 0 && rr.rdlen == 0 {
                enqueue!(
                    self.handle,
                    Event::DynamicUpdateDel,
                    [&self.hdr, &self.answer(rr, AnswerSection::Updates)],
                );
            } else {
                self.raise_rr(rr, AnswerSection::Updates);
            }
        }

        let zone_name = self.resolve_checked(&zone.qname);
        enqueue!(
            self.handle,
            Event::DynamicUpdate,
            [
                &self.hdr,
                &Val::String(zone_name.into()),
                &Val::from(zclass),
            ],
        );

        self.handle.confirm();

        if !config().skip_addl {
            for rr in msg.additional.items() {
                self.validate_and_raise(rr, AnswerSection::Additional, 0);
            }
        }

        Ok(())
    }

    fn raise_question(&mut self, q: &'a crate::Question) {
        let event = if !self.msg.header.flags.qr() {
            Event::Request
        } else if self.msg.header.ancount == 0
            && self.msg.header.nscount == 0
            && self.msg.header.arcount == 0
        {
            Event::Rejected
        } else {
            Event::QueryReply
        };

        let lowered = self.resolve_checked(&q.qname);
        let original = q.qname.resolve_original(self.packet, config().max_depth);

        enqueue!(
            self.handle,
            event,
            [
                &self.hdr,
                &Val::String(lowered.into()),
                &Val::from(q.qtype),
                &Val::from(q.qclass),
                &Val::String(original.into()),
            ],
        );
    }

    fn raise_rr(&mut self, rr: &'a ResourceRecord, section: AnswerSection) {
        let Some(res) = rr.res.as_ref() else {
            if rr.ty == RDType::Edns {
                enqueue!(
                    self.handle,
                    Event::EdnsAddl,
                    [&self.hdr, &self.edns(rr, section)]
                );
            }
            return;
        };
        match res {
            Resource::A(addr) => self.raise_a(rr, section, *addr),
            Resource::Aaaa(addr) => self.raise_aaaa(rr, section, addr),
            Resource::Rname(name) => self.raise_rname(rr, section, name),
            Resource::Mx(mx) => self.raise_mx(rr, section, mx),
            Resource::Soa(soa) => self.raise_soa(rr, section, soa),
            Resource::Srv(srv) => self.raise_srv(rr, section, srv),
            Resource::Txt(cs) => self.raise_txt_like(rr, section, cs.strings(), Event::TxtReply),
            Resource::Spf(cs) => self.raise_txt_like(rr, section, cs.strings(), Event::SpfReply),
            Resource::Wks(_) => {
                enqueue!(
                    self.handle,
                    Event::WksReply,
                    [&self.hdr, &self.answer(rr, section)]
                );
            }
            Resource::Hinfo(h) => self.raise_hinfo(rr, section, h),
            Resource::Caa(c) => self.raise_caa(rr, section, c),
            Resource::Naptr(n) => self.raise_naptr(rr, section, n),
            Resource::Sshfp(s) => self.raise_sshfp(rr, section, s),
            Resource::Loc(crate::RDataLOC::Valid { .. }) => self.raise_loc(rr, section, res),
            Resource::Loc(crate::RDataLOC::Invalid(_)) => {}
            Resource::Binds(b) => self.raise_binds(rr, section, b),
            Resource::Ds(d) => self.raise_ds(rr, section, d),
            Resource::Rrsig(r) => self.raise_rrsig(rr, section, r),
            Resource::Dnskey(d) => self.raise_dnskey(rr, section, d),
            Resource::Nsec(n) => self.raise_nsec(rr, section, n),
            Resource::Nsec3(n) => self.raise_nsec3(rr, section, n),
            Resource::Nsec3param(n) => self.raise_nsec3param(rr, section, n),
            Resource::Svcb(s) => self.raise_svcb(rr, section, s),
            Resource::Edns(edns) => self.raise_edns(rr, section, edns),
            Resource::Tsig(t) => self.raise_tsig(rr, section, t),
            Resource::Tkey(t) => self.raise_tkey(rr, section, t),
            Resource::Rdata(_) => {
                enqueue!(
                    self.handle,
                    Event::UnknownReply,
                    [&self.hdr, &self.answer(rr, section)]
                );
            }
        }
    }

    fn raise_a(&mut self, rr: &'a ResourceRecord, section: AnswerSection, addr: [u8; 4]) {
        enqueue!(
            self.handle,
            Event::AReply,
            [
                &self.hdr,
                &self.answer(rr, section),
                &Val::Addr(Addr::new(Ipv4Addr::from(addr).into())),
            ],
        );
    }

    fn raise_aaaa(&mut self, rr: &'a ResourceRecord, section: AnswerSection, addr: &[u8; 16]) {
        let event = if rr.ty == RDType::Aaaa {
            Event::AaaaReply
        } else {
            Event::A6Reply
        };
        enqueue!(
            self.handle,
            event,
            [
                &self.hdr,
                &self.answer(rr, section),
                &Val::Addr(Addr::new(Ipv6Addr::from(*addr).into())),
            ],
        );
    }

    fn raise_rname(&mut self, rr: &'a ResourceRecord, section: AnswerSection, name: &'a Name) {
        let event = match rr.ty {
            RDType::NS => Event::NsReply,
            RDType::Ptr => Event::PtrReply,
            _ => Event::CnameReply,
        };
        let resolved = self.resolve_checked(name);
        enqueue!(
            self.handle,
            event,
            [
                &self.hdr,
                &self.answer(rr, section),
                &Val::String(resolved.into()),
            ],
        );
    }

    fn raise_mx(&mut self, rr: &'a ResourceRecord, section: AnswerSection, mx: &'a crate::RDataMX) {
        let name = self.resolve_checked(&mx.name);
        enqueue!(
            self.handle,
            Event::MxReply,
            [
                &self.hdr,
                &self.answer(rr, section),
                &Val::String(name.into()),
                &Val::from(mx.preference),
            ],
        );
    }

    fn raise_soa(
        &mut self,
        rr: &'a ResourceRecord,
        section: AnswerSection,
        soa: &'a crate::RDataSOA,
    ) {
        let mname = self.resolve_checked(&soa.mname).into();
        let rname = self.resolve_checked(&soa.rname).into();
        let ans = self.answer(rr, section);
        let soa = DnsSoa {
            mname,
            rname,
            serial: soa.serial,
            refresh: Duration::seconds(soa.refresh.into()),
            retry: Duration::seconds(soa.retry.into()),
            expire: Duration::seconds(soa.expire.into()),
            minimum: Duration::seconds(soa.minimum.into()),
        }
        .into();
        enqueue!(self.handle, Event::SoaReply, [&self.hdr, &ans, &soa],);
    }

    fn raise_srv(
        &mut self,
        rr: &'a ResourceRecord,
        section: AnswerSection,
        srv: &'a crate::RDataSRV,
    ) {
        let target = self.resolve_checked(&srv.target);
        enqueue!(
            self.handle,
            Event::SrvReply,
            [
                &self.hdr,
                &self.answer(rr, section),
                &Val::String(target.into()),
                &Val::from(srv.priority),
                &Val::from(srv.weight),
                &Val::from(srv.port),
            ],
        );
    }

    fn raise_hinfo(
        &mut self,
        rr: &'a ResourceRecord,
        section: AnswerSection,
        h: &crate::RDataHINFO,
    ) {
        enqueue!(
            self.handle,
            Event::HinfoReply,
            [
                &self.hdr,
                &self.answer(rr, section),
                &Val::String(h.cpu.data.as_slice().into()),
                &Val::String(h.os.data.as_slice().into()),
            ],
        );
    }

    fn raise_caa(&mut self, rr: &'a ResourceRecord, section: AnswerSection, c: &crate::RDataCAA) {
        enqueue!(
            self.handle,
            Event::CaaReply,
            [
                &self.hdr,
                &self.answer(rr, section),
                &Val::from(c.flags),
                &Val::String(c.tag.data.as_slice().into()),
                &Val::String(c.value.as_slice().into()),
            ],
        );
    }

    fn raise_naptr(
        &mut self,
        rr: &'a ResourceRecord,
        section: AnswerSection,
        n: &'a crate::RDataNAPTR,
    ) {
        let replacement = self.resolve_checked(&n.replacement).into();
        let ans = self.answer(rr, section);
        let naptr = DnsNaptrRr {
            order: n.order,
            preference: n.preference,
            flags: n.flags.data.as_slice().into(),
            service: n.services.data.as_slice().into(),
            regexp: n.regexp.data.as_slice().into(),
            replacement,
        }
        .into();
        enqueue!(self.handle, Event::NaptrReply, [&self.hdr, &ans, &naptr],);
    }

    fn raise_sshfp(
        &mut self,
        rr: &'a ResourceRecord,
        section: AnswerSection,
        s: &crate::RDataSSHFP,
    ) {
        enqueue!(
            self.handle,
            Event::Sshfp,
            [
                &self.hdr,
                &self.answer(rr, section),
                &Val::from(s.algorithm),
                &Val::from(s.digest_type),
                &Val::String(s.fingerprint.as_slice().into()),
            ],
        );
    }

    fn raise_loc(&mut self, rr: &'a ResourceRecord, section: AnswerSection, res: &Resource) {
        let Resource::Loc(crate::RDataLOC::Valid {
            version,
            size,
            horiz_pre,
            vert_pre,
            latitude,
            longitude,
            altitude,
        }) = res
        else {
            return;
        };
        let query = self.resolve_checked(&rr.name).into();
        let ans = self.answer(rr, section);
        let loc = DnsLocRr {
            query,
            answer_type: section.into(),
            version: *version,
            size: *size,
            horiz_pre: *horiz_pre,
            vert_pre: *vert_pre,
            latitude: *latitude,
            longitude: *longitude,
            altitude: *altitude,
            is_query: self.is_query.into(),
        }
        .into();
        enqueue!(self.handle, Event::Loc, [&self.hdr, &ans, &loc],);
    }

    fn raise_binds(
        &mut self,
        rr: &'a ResourceRecord,
        section: AnswerSection,
        b: &crate::RDataBINDS,
    ) {
        let query = self.resolve_checked(&rr.name).into();
        let ans = self.answer(rr, section);
        let binds = DnsBindsRr {
            query,
            answer_type: section.into(),
            algorithm: (b.algo_keyid_rflag >> 24) & 0xff,
            key_id: ((b.algo_keyid_rflag >> 8) & 0xffff).into(),
            removal_flag: (b.algo_keyid_rflag & 0xff).into(),
            complete_flag: b.complete_flag,
            is_query: self.is_query.into(),
        }
        .into();
        enqueue!(self.handle, Event::Binds, [&self.hdr, &ans, &binds],);
    }

    fn raise_ds(&mut self, rr: &'a ResourceRecord, section: AnswerSection, d: &crate::RDataDS) {
        let query = self.resolve_checked(&rr.name).into();
        enqueue!(
            self.handle,
            Event::Ds,
            [
                &self.hdr,
                &self.answer(rr, section),
                &DnsDsRr {
                    query,
                    answer_type: section.into(),
                    key_tag: d.key_tag,
                    algorithm: d.algorithm,
                    digest_type: d.digest_type,
                    digest_val: d.digest.as_slice().into(),
                    is_query: self.is_query.into(),
                }
                .into(),
            ],
        );
    }

    fn raise_rrsig(
        &mut self,
        rr: &'a ResourceRecord,
        section: AnswerSection,
        r: &'a crate::RDataRRSIG,
    ) {
        let query = self.resolve_checked(&rr.name).into();
        let signer_name = self.resolve_checked(&r.signer_name).into();
        enqueue!(
            self.handle,
            Event::Rrsig,
            [
                &self.hdr,
                &self.answer(rr, section),
                &DnsRrsigRr {
                    query,
                    answer_type: section.into(),
                    type_covered: r.type_covered,
                    algorithm: r.algorithm,
                    labels: r.labels,
                    orig_ttl: Duration::seconds(r.original_ttl.into()),
                    sig_exp: time::OffsetDateTime::from_unix_timestamp(r.sig_expiration.into())
                        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH),
                    sig_incep: time::OffsetDateTime::from_unix_timestamp(r.sig_inception.into())
                        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH),
                    key_tag: r.key_tag,
                    signer_name,
                    signature: r.signature.as_slice().into(),
                    is_query: self.is_query.into(),
                }
                .into(),
            ],
        );
    }

    fn raise_dnskey(
        &mut self,
        rr: &'a ResourceRecord,
        section: AnswerSection,
        d: &crate::RDataDNSKEY,
    ) {
        let query = self.resolve_checked(&rr.name).into();
        enqueue!(
            self.handle,
            Event::Dnskey,
            [
                &self.hdr,
                &self.answer(rr, section),
                &DnsDnskeyRr {
                    query,
                    answer_type: section.into(),
                    flags: d.flags,
                    protocol: d.protocol,
                    algorithm: d.algorithm,
                    public_key: d.public_key.as_slice().into(),
                    is_query: self.is_query.into(),
                }
                .into(),
            ],
        );
    }

    fn raise_nsec(
        &mut self,
        rr: &'a ResourceRecord,
        section: AnswerSection,
        n: &'a crate::RDataNSEC,
    ) {
        let next = self.resolve_checked(&n.next_name);
        enqueue!(
            self.handle,
            Event::Nsec,
            [
                &self.hdr,
                &self.answer(rr, section),
                &Val::String(next.into()),
                &Val::Vec(nsec_bitmap_vals(&n.type_bitmaps)),
            ],
        );
    }

    fn raise_nsec3(
        &mut self,
        rr: &'a ResourceRecord,
        section: AnswerSection,
        n: &crate::RDataNSEC3,
    ) {
        let query = self.resolve_checked(&rr.name).into();
        enqueue!(
            self.handle,
            Event::Nsec3,
            [
                &self.hdr,
                &self.answer(rr, section),
                &DnsNsec3Rr {
                    query,
                    answer_type: section.into(),
                    nsec_flags: n.flags,
                    nsec_hash_algo: n.hash_algorithm,
                    nsec_iter: n.iterations,
                    nsec_salt_len: n.salt_length,
                    nsec_salt: n.salt.as_slice().into(),
                    nsec_hlen: n.hash_length,
                    nsec_hash: n.next_hashed_owner.as_slice().into(),
                    bitmaps: Val::Vec(nsec_bitmap_vals(&n.type_bitmaps)),
                    is_query: self.is_query.into(),
                }
                .into(),
            ],
        );
    }

    fn raise_nsec3param(
        &mut self,
        rr: &'a ResourceRecord,
        section: AnswerSection,
        n: &crate::RDataNSEC3PARAM,
    ) {
        let query = self.resolve_checked(&rr.name).into();
        enqueue!(
            self.handle,
            Event::Nsec3param,
            [
                &self.hdr,
                &self.answer(rr, section),
                &DnsNsec3paramRr {
                    query,
                    answer_type: section.into(),
                    nsec_flags: n.flags,
                    nsec_hash_algo: n.hash_algorithm,
                    nsec_iter: n.iterations,
                    nsec_salt_len: n.salt_length,
                    nsec_salt: n.salt.as_slice().into(),
                    is_query: self.is_query.into(),
                }
                .into(),
            ],
        );
    }

    fn raise_svcb(
        &mut self,
        rr: &'a ResourceRecord,
        section: AnswerSection,
        s: &'a crate::RDataSVCB,
    ) {
        let event = if rr.ty == RDType::Https {
            Event::Https
        } else {
            Event::Svcb
        };

        let target = self.resolve_checked(&s.target);
        let target_name = if target.is_empty() {
            b".".as_slice()
        } else {
            target
        }
        .into();

        let svc_params = if s.params.is_empty() {
            None
        } else {
            Some(Val::Vec(s.params.iter().map(svc_param_to_val).collect()))
        };

        enqueue!(
            self.handle,
            event,
            [
                &self.hdr,
                &self.answer(rr, section),
                &DnsSvcbRr {
                    svc_priority: s.priority,
                    target_name,
                    svc_params,
                }
                .into(),
            ],
        );
    }

    fn raise_edns(
        &mut self,
        rr: &'a ResourceRecord,
        section: AnswerSection,
        edns: &crate::RDataEDNS,
    ) {
        enqueue!(
            self.handle,
            Event::EdnsAddl,
            [&self.hdr, &self.edns(rr, section)]
        );
        let (options, truncated) = edns.options();
        self.raise_edns_options(&options, truncated);
    }

    fn raise_tsig(
        &mut self,
        rr: &'a ResourceRecord,
        section: AnswerSection,
        t: &'a crate::RDataTSIG,
    ) {
        let query = self.resolve_checked(&rr.name).into();
        let alg_name = self.resolve_checked(&t.algorithm).into();
        let time_nanos = i128::from(u32::from_be_bytes([
            t.time_signed[0],
            t.time_signed[1],
            t.time_signed[2],
            t.time_signed[3],
        ])) * 1_000_000_000
            + i128::from(u16::from_be_bytes([t.time_signed[4], t.time_signed[5]])) * 1_000_000;

        enqueue!(
            self.handle,
            Event::TsigAddl,
            [
                &self.hdr,
                &DnsTsigAdditional {
                    query,
                    qtype: section.into(),
                    alg_name,
                    sig: t.mac.as_slice().into(),
                    time_signed: time::OffsetDateTime::from_unix_timestamp_nanos(time_nanos)
                        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH),
                    fudge: time::OffsetDateTime::from_unix_timestamp(t.fudge.into())
                        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH),
                    orig_id: t.original_id,
                    rr_error: t.error,
                    is_query: self.is_query.into(),
                }
                .into(),
            ],
        );
    }

    fn raise_tkey(
        &mut self,
        rr: &'a ResourceRecord,
        section: AnswerSection,
        t: &'a crate::RDataTKEY,
    ) {
        let query = self.resolve_checked(&rr.name).into();
        let alg_name = self.resolve_checked(&t.algorithm).into();
        enqueue!(
            self.handle,
            Event::Tkey,
            [
                &self.hdr,
                &DnsTkey {
                    query,
                    qtype: section.into(),
                    alg_name,
                    inception: time::OffsetDateTime::from_unix_timestamp(t.inception.into())
                        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH),
                    expiration: time::OffsetDateTime::from_unix_timestamp(t.expiration.into())
                        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH),
                    mode: t.mode,
                    rr_error: t.error,
                    key_data: t.key_data.as_slice().into(),
                    is_query: self.is_query.into(),
                }
                .into(),
            ],
        );
    }

    fn raise_txt_like(
        &mut self,
        rr: &ResourceRecord,
        section: AnswerSection,
        strings: &[crate::CharacterString],
        event: Event,
    ) {
        enqueue!(
            self.handle,
            event,
            [
                &self.hdr,
                &self.answer(rr, section),
                &Val::Vec(
                    strings
                        .iter()
                        .map(|s| Val::String(s.data.as_slice().into()))
                        .collect(),
                ),
            ],
        );
    }

    fn raise_edns_options(&mut self, options: &[crate::EdnsOption], truncated: bool) {
        for opt in options {
            match opt.code {
                8 => {
                    if !self.emit_and_check(validate_edns_ecs(opt)) {
                        let family = u16::from_be_bytes([opt.data[0], opt.data[1]]);
                        let addr_bytes = &opt.data[4..];

                        let (family_str, addr) = match family {
                            1 => {
                                let mut buf = [0u8; 4];
                                let n = addr_bytes.len().min(4);
                                buf[..n].copy_from_slice(&addr_bytes[..n]);
                                ("v4", Val::Addr(Addr::new(Ipv4Addr::from(buf).into())))
                            }
                            2 => {
                                let mut buf = [0u8; 16];
                                let n = addr_bytes.len().min(16);
                                buf[..n].copy_from_slice(&addr_bytes[..n]);
                                ("v6", Val::Addr(Addr::new(Ipv6Addr::from(buf).into())))
                            }
                            _ => continue,
                        };

                        enqueue!(
                            self.handle,
                            Event::EdnsEcs,
                            [
                                &self.hdr,
                                &DnsEdnsEcs {
                                    family: family_str.as_bytes().into(),
                                    source_prefix_len: opt.data[2],
                                    scope_prefix_len: opt.data[3],
                                    address: addr,
                                }
                                .into(),
                            ],
                        );
                    }
                }
                10 => {
                    let len = opt.data.len();
                    if len != 8 && !(16..=40).contains(&len) {
                        continue;
                    }
                    let server_cookie = if len > 8 {
                        Some((&opt.data[8..]).into())
                    } else {
                        None
                    };
                    enqueue!(
                        self.handle,
                        Event::EdnsCookie,
                        [
                            &self.hdr,
                            &DnsEdnsCookie {
                                client_cookie: opt.data[..8].into(),
                                server_cookie,
                            }
                            .into(),
                        ],
                    );
                }
                11 => {
                    let len = opt.data.len();
                    if len != 0 && len != 2 {
                        continue;
                    }
                    enqueue!(
                        self.handle,
                        Event::EdnsTcpKeepalive,
                        [
                            &self.hdr,
                            &DnsEdnsTcpKeepalive {
                                keepalive_timeout_omitted: len == 0,
                                keepalive_timeout: if len == 2 {
                                    u16::from_be_bytes([opt.data[0], opt.data[1]]).into()
                                } else {
                                    0
                                },
                            }
                            .into(),
                        ],
                    );
                }
                _ => {}
            }
        }
        if truncated {
            self.weird(Diagnostic::EdnsTruncatedOption.into());
        }
    }
}

enum ParseError {
    LabelLenGtPkt,
    InvalidName,
    Other(String),
}

impl From<deku::DekuError> for ParseError {
    fn from(e: deku::DekuError) -> Self {
        match &e {
            deku::DekuError::Parse(s) if &**s == ERR_LABEL_LEN_GT_PKT => Self::LabelLenGtPkt,
            deku::DekuError::Parse(s) if &**s == ERR_INVALID_NAME => Self::InvalidName,
            _ => Self::Other(e.to_string()),
        }
    }
}

impl ParseError {
    fn from_str(s: &str) -> Self {
        if s.contains(ERR_LABEL_LEN_GT_PKT) {
            Self::LabelLenGtPkt
        } else if s.contains(ERR_INVALID_NAME) {
            Self::InvalidName
        } else {
            Self::Other(s.to_owned())
        }
    }
}

fn parse_and_raise(
    data: &[u8],
    analyzer: Pin<&mut ffi::Analyzer>,
    is_query: bool,
    is_netbios: bool,
) -> Result<(), String> {
    let msg = match Message::parse(data) {
        Ok(msg) => msg,
        Err(e) => {
            let mut handle = AnalyzerHandle::new(analyzer);
            match ParseError::from(e) {
                ParseError::LabelLenGtPkt => handle.weird(ERR_LABEL_LEN_GT_PKT, ""),
                ParseError::InvalidName => handle.weird(ERR_INVALID_NAME, ""),
                ParseError::Other(s) => return Err(s),
            }
            return Ok(());
        }
    };

    let h = &msg.header;
    let f = &h.flags;
    let hdr = DnsMsg {
        id: h.id,
        opcode: f.opcode(),
        rcode: f.rcode(),
        qr: f.qr(),
        aa: f.aa(),
        tc: f.tc(),
        rd: f.rd(),
        ra: f.ra(),
        z: u64::from(f.cd()) | (u64::from(f.ad()) << 1) | (u64::from(f.z()) << 2),
        ad: f.ad(),
        cd: f.cd(),
        num_queries: h.qdcount,
        num_answers: h.ancount,
        num_auth: h.nscount,
        num_addl: h.arcount,
        is_netbios,
    }
    .into();

    let mut ctx = Ctx {
        handle: AnalyzerHandle::new(analyzer),
        msg: &msg,
        packet: data,
        is_query,
        hdr,
    };

    let opcode = msg.header.flags.opcode();
    if opcode != 0 && opcode != 4 && opcode != 5 && !is_netbios {
        ctx.weird(DnsWeird::UnknownOpcode(opcode));
        return Ok(());
    }

    enqueue!(
        ctx.handle,
        Event::Message,
        [
            &Val::from(is_query),
            &ctx.hdr,
            &Val::from(data.len() as u64),
        ],
    );

    let max_queries = config().max_queries;
    let qdcount: usize = msg.header.qdcount.into();
    if max_queries > 0 && qdcount > max_queries {
        ctx.violation(DnsViolation::ConnCountTooLarge);
        ctx.weird(DnsWeird::ConnCountTooLarge {
            total: qdcount,
            limit: max_queries,
        });
        return Ok(());
    }

    let is_dynamic_update = msg.header.flags.opcode() == 5 && !is_netbios;

    if is_dynamic_update {
        ctx.raise_dynamic_update()?;
    } else {
        ctx.raise_query();
    }

    enqueue!(ctx.handle, Event::End, [&ctx.hdr]);

    Ok(())
}

fn svc_param_to_val(p: &crate::SvcParam) -> Val<'_> {
    use base64::Engine;

    let mut rec = DnsSvcbParam {
        key: p.key,
        mandatory: None,
        alpn: None,
        p: None,
        hint: None,
        ech: None,
        raw: None,
    };
    match &p.value {
        crate::SvcParamValue::Mandatory(keys) => {
            rec.mandatory = Some(Val::Vec(
                keys.iter().map(|k| Val::Count((*k).into())).collect(),
            ));
        }
        crate::SvcParamValue::Alpn(ids) => {
            rec.alpn = Some(Val::Vec(
                ids.iter()
                    .map(|s| Val::String(s.data.as_slice().into()))
                    .collect(),
            ));
        }
        crate::SvcParamValue::NoDefaultAlpn(_) => {}
        crate::SvcParamValue::Port(ps) => {
            if let Some(&port) = ps.first() {
                rec.p = Some(Val::Count(port.into()));
            }
        }
        crate::SvcParamValue::Ipv4Hint(addrs) => {
            rec.hint = Some(Val::Vec(
                addrs
                    .iter()
                    .map(|a| Val::Addr(Addr::new(Ipv4Addr::from(*a).into())))
                    .collect(),
            ));
        }
        crate::SvcParamValue::Ipv6Hint(addrs) => {
            rec.hint = Some(Val::Vec(
                addrs
                    .iter()
                    .map(|a| Val::Addr(Addr::new(Ipv6Addr::from(*a).into())))
                    .collect(),
            ));
        }
        crate::SvcParamValue::Ech(data) => {
            let b64 = base64::engine::general_purpose::STANDARD.encode(data);
            rec.ech = Some(Val::String(b64.into_bytes().into()));
        }
        crate::SvcParamValue::Raw(data) => {
            rec.raw = Some(Val::String(data.as_slice().into()));
        }
    }
    rec.into()
}

fn nsec_bitmap_vals(raw: &[u8]) -> Vec<Val<'_>> {
    let mut bitmaps = Vec::new();
    let mut pos = 0;
    while pos + 2 <= raw.len() {
        let bmlen: usize = raw[pos + 1].into();
        if bmlen == 0 || pos + 2 + bmlen > raw.len() {
            break;
        }
        if bitmaps.len() < MAX_NSEC_BITMAPS {
            bitmaps.push(Val::String(raw[pos + 2..pos + 2 + bmlen].into()));
        }
        pos += 2 + bmlen;
    }
    bitmaps
}
