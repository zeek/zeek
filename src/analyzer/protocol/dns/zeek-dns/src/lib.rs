//! DNS message parser built on [`deku`].
//!
//! Parses raw DNS wire format (RFC 1035 and extensions) into a [`Message`]
//! containing [`Header`], [`Question`]s, and [`ResourceRecord`]s with typed
//! [`Resource`] data for each supported record type.
//!
//! Name compression (RFC 1035 Section 4.1.4) is handled lazily: [`Name`]
//! stores a packet offset and is resolved on demand via
//! [`Name::resolve`], with a configurable depth limit to bound
//! compression chains.
//!
//! The [`validation`] module provides per-record validation functions that
//! check semantic constraints and return [`Diagnostic`](validation::Diagnostic)
//! values.
//!
//! When the `cxx` feature is enabled, the [`cxx`] module provides C++ FFI
//! bindings for use as a Zeek analyzer.

use std::cell::OnceCell;
use std::io::{Read, Seek, SeekFrom};

use bitfield_struct::bitfield;
use deku::{
    DekuError, DekuRead, DekuReader,
    ctx::{Endian, Order},
    reader::Reader,
};

pub mod validation;

#[cfg(feature = "cxx")]
pub mod cxx;

/// DNS over TCP allows up to a 2-byte length prefix (RFC 1035 Section 4.2.2),
/// so no message can exceed 65535 bytes.
const MAX_DNS_PACKET_SIZE: usize = 65535;

/// Smallest possible `Question`: 1-byte root name + 2 qtype + 2 qclass.
const MIN_QUESTION_SIZE: usize = 5;

/// Smallest possible `ResourceRecord`: 1-byte root name + 2 type + 2 class +
/// 4 TTL + 2 rdlength (with rdlength=0).
const MIN_RR_SIZE: usize = 11;

/// Cap a header-declared count to the maximum number of items that could
/// actually fit in the remaining packet bytes, preventing a malicious count
/// field from triggering oversized pre-allocation.
fn cap_count(declared: u16, byte_offset: usize, min_item_size: usize) -> usize {
    let remaining = MAX_DNS_PACKET_SIZE.saturating_sub(byte_offset);
    (declared as usize).min(remaining / min_item_size)
}

#[derive(Debug, PartialEq)]
pub struct BestEffort<T>(pub Result<Vec<T>, String>);

impl<T> BestEffort<T> {
    #[must_use]
    pub fn items(&self) -> &[T] {
        match &self.0 {
            Ok(items) => items,
            Err(_) => &[],
        }
    }

    #[must_use]
    pub fn error(&self) -> Option<&str> {
        match &self.0 {
            Ok(_) => None,
            Err(e) => Some(e),
        }
    }
}

impl<T> DekuReader<'_, (Endian, usize)> for BestEffort<T>
where
    T: for<'b> DekuReader<'b, Endian>,
{
    fn from_reader_with_ctx<R: Read + Seek>(
        reader: &mut Reader<R>,
        (endian, count): (Endian, usize),
    ) -> Result<Self, DekuError> {
        let mut items = Vec::with_capacity(count);
        for _ in 0..count {
            match T::from_reader_with_ctx(reader, endian) {
                Ok(item) => items.push(item),
                Err(e) => return Ok(Self(Err(e.to_string()))),
            }
        }
        Ok(Self(Ok(items)))
    }
}

#[derive(DekuRead, Debug, PartialEq)]
#[deku(endian = "big")]
pub struct Message {
    pub header: Header,

    // Sections use `BestEffort` to tolerate truncated packets; only the
    // header above is strictly required.
    #[deku(ctx = "cap_count(header.qdcount, deku::byte_offset, MIN_QUESTION_SIZE)")]
    pub questions: BestEffort<Question>,

    #[deku(ctx = "cap_count(header.ancount, deku::byte_offset, MIN_RR_SIZE)")]
    pub answer: BestEffort<ResourceRecord>,

    #[deku(ctx = "cap_count(header.nscount, deku::byte_offset, MIN_RR_SIZE)")]
    pub authority: BestEffort<ResourceRecord>,

    #[deku(ctx = "cap_count(header.arcount, deku::byte_offset, MIN_RR_SIZE)")]
    pub additional: BestEffort<ResourceRecord>,
}

impl Message {
    /// Parse tolerating trailing bytes left over when `BestEffort` swallows
    /// a mid-section error. The derived `TryFrom` rejects unconsumed input.
    ///
    /// # Errors
    ///
    /// Returns `DekuError` on malformed input.
    pub fn parse(data: &[u8]) -> Result<Self, DekuError> {
        use deku::DekuContainerRead;
        let mut cursor = std::io::Cursor::new(data);
        let (_, msg) = Self::from_reader((&mut cursor, 0))?;
        Ok(msg)
    }
}

// RFC 1035 Section 4.1.1: header flags, MSB0 bit order.
#[bitfield(u16)]
#[derive(PartialEq)]
pub struct Flags {
    #[bits(4)]
    pub rcode: u8,
    pub cd: bool,
    pub ad: bool,
    pub z: bool,
    pub ra: bool,
    pub rd: bool,
    pub tc: bool,
    pub aa: bool,
    #[bits(4)]
    pub opcode: u8,
    pub qr: bool,
}

// Manual DekuReader: `Flags` uses `bitfield-struct`'s `#[bitfield(u16)]` which
// is incompatible with deku derive; read a raw `u16` and convert via `From`.
impl DekuReader<'_, Endian> for Flags {
    fn from_reader_with_ctx<R: Read + Seek>(
        reader: &mut Reader<R>,
        endian: Endian,
    ) -> Result<Self, DekuError> {
        let raw = u16::from_reader_with_ctx(reader, endian)?;
        Ok(Flags::from(raw))
    }
}

#[derive(DekuRead, Default, Debug, PartialEq)]
#[deku(ctx = "endian: Endian", endian = "endian")]
pub struct Header {
    pub id: u16,
    pub flags: Flags,
    pub qdcount: u16,
    pub ancount: u16,
    pub nscount: u16,
    pub arcount: u16,
}

#[derive(DekuRead, Debug, PartialEq)]
#[deku(ctx = "endian: Endian", endian = "endian")]
pub struct Question {
    pub qname: Name,
    pub qtype: u16,
    pub qclass: u16,
}

// RFC 1035 Section 4.1.2: label header byte.
#[bitfield(u8)]
#[derive(PartialEq)]
pub struct LabelByte {
    #[bits(6)]
    len: u8,
    // RFC 1035 Section 4.1.4: tag 0b11 denotes a compression pointer.
    #[bits(2)]
    pub tag: u8,
}

const POINTER_TAG: u8 = 0b11;

// Lazy name: stores the byte offset into the packet rather than copying label data.
// Resolve against the original packet buffer after parsing.
#[derive(Debug, Default)]
pub struct Name {
    pub offset: u16,
    pub wire_len: u8,
    resolved: OnceCell<ResolvedName>,
}

impl PartialEq for Name {
    fn eq(&self, other: &Self) -> bool {
        self.offset == other.offset && self.wire_len == other.wire_len
    }
}

#[derive(Debug, PartialEq)]
pub enum ResolvedName {
    Complete(Vec<u8>),
    DepthExceeded(Vec<u8>),
    ForwardPointer(Vec<u8>),
}

impl ResolvedName {
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Complete(n) | Self::DepthExceeded(n) | Self::ForwardPointer(n) => n,
        }
    }
}

impl Name {
    #[must_use]
    pub fn resolve(&self, packet: &[u8], max_depth: usize) -> &ResolvedName {
        self.resolved.get_or_init(|| {
            let mut name = Vec::with_capacity(255);
            let mut pos = self.offset as usize;
            let mut compression_depth = 0;

            loop {
                let hdr = LabelByte::from(packet[pos]);

                if hdr.tag() == POINTER_TAG {
                    let target = ((hdr.len() as usize) << 8) | packet[pos + 1] as usize;
                    if target >= pos {
                        return ResolvedName::ForwardPointer(name);
                    }
                    compression_depth += 1;
                    if compression_depth > max_depth {
                        return ResolvedName::DepthExceeded(name);
                    }
                    pos = target;
                    continue;
                }

                let len = hdr.len() as usize;
                if len == 0 {
                    return ResolvedName::Complete(name);
                }

                if !name.is_empty() {
                    name.push(b'.');
                }
                name.extend(
                    packet[pos + 1..pos + 1 + len]
                        .iter()
                        .map(u8::to_ascii_lowercase),
                );
                pos += 1 + len;
            }
        })
    }

    #[must_use]
    pub fn resolve_original(&self, packet: &[u8], max_depth: usize) -> Vec<u8> {
        let mut name = Vec::with_capacity(255);
        let mut pos = self.offset as usize;
        let mut compression_depth = 0;

        loop {
            let hdr = LabelByte::from(packet[pos]);

            if hdr.tag() == POINTER_TAG {
                let target = ((hdr.len() as usize) << 8) | packet[pos + 1] as usize;
                if target >= pos {
                    return name;
                }
                compression_depth += 1;
                if compression_depth > max_depth {
                    return name;
                }
                pos = target;
                continue;
            }

            let len = hdr.len() as usize;
            if len == 0 {
                return name;
            }

            if !name.is_empty() {
                name.push(b'.');
            }
            name.extend_from_slice(&packet[pos + 1..pos + 1 + len]);
            pos += 1 + len;
        }
    }
}

pub(crate) const ERR_LABEL_LEN_GT_PKT: &str = "DNS_label_len_gt_pkt";
pub(crate) const ERR_INVALID_NAME: &str = "dns_invalid_name";

impl DekuReader<'_, Endian> for Name {
    fn from_reader_with_ctx<R: Read + Seek>(
        reader: &mut Reader<R>,
        _endian: Endian,
    ) -> Result<Self, DekuError> {
        let start = reader.bits_read / 8;

        loop {
            let mut buf = [0u8; 1];
            reader
                .read_bytes(1, &mut buf, Order::Msb0)
                .map_err(|_| DekuError::Parse(ERR_INVALID_NAME))?;
            let hdr = LabelByte::from(buf[0]);

            if hdr.tag() == POINTER_TAG {
                reader
                    .read_bytes(1, &mut buf, Order::Msb0)
                    .map_err(|_| DekuError::Parse(ERR_INVALID_NAME))?;
                break;
            }

            let len = hdr.len() as usize;
            if len == 0 {
                break;
            }

            let mut skip = [0u8; 63];
            reader
                .read_bytes(len, &mut skip[..len], Order::Msb0)
                .map_err(|_| DekuError::Parse(ERR_LABEL_LEN_GT_PKT))?;
        }

        let wire_len = (reader.bits_read / 8 - start)
            .try_into()
            .map_err(|_| DekuError::Parse("name wire length overflow"))?;
        let offset = start
            .try_into()
            .map_err(|_| DekuError::Parse("name offset overflow"))?;

        Ok(Name {
            offset,
            wire_len,
            resolved: OnceCell::new(),
        })
    }
}

#[derive(DekuRead, Debug, PartialEq)]
#[deku(ctx = "endian: Endian", endian = "endian")]
pub struct ResourceRecord {
    pub name: Name,

    pub ty: RDType,

    pub class: u16,
    pub ttl: u32, // TODO(bbannier): convert in Spicy with `cast<interval>($$)`.
    pub rdlen: u16,

    #[deku(cond = "*rdlen > 0", ctx = "*ty, *rdlen")]
    pub res: Option<Resource>,
}

#[derive(DekuRead, Debug, PartialEq)]
#[deku(
    ctx = "endian: Endian, ty: RDType, num_bytes: u16",
    endian = "endian",
    id = "ty"
)]
pub enum Resource {
    #[deku(id_pat = "RDType::NS | RDType::Cname | RDType::Ptr")]
    Rname(Name),

    #[deku(id = "RDType::A")]
    A([u8; 4]), // IPv4 address

    #[deku(id = "RDType::Aaaa")]
    Aaaa([u8; 16]), // IPv6 address

    #[deku(id = "RDType::MX")]
    Mx(RDataMX),

    #[deku(id = "RDType::Soa")]
    Soa(RDataSOA),

    #[deku(id = "RDType::Wks")]
    Wks(#[deku(count = "num_bytes")] Vec<u8>),

    #[deku(id = "RDType::Srv")]
    Srv(RDataSRV),

    #[deku(id = "RDType::Txt")]
    Txt(#[deku(ctx = "num_bytes")] CappedCharacterStrings),

    #[deku(id = "RDType::Spf")]
    Spf(#[deku(ctx = "num_bytes")] CappedCharacterStrings),

    #[deku(id = "RDType::Hinfo")]
    Hinfo(Box<RDataHINFO>),

    #[deku(id = "RDType::Loc")]
    Loc(#[deku(ctx = "num_bytes")] RDataLOC),

    #[deku(id = "RDType::Sshfp")]
    Sshfp(#[deku(ctx = "num_bytes")] RDataSSHFP),

    #[deku(id = "RDType::Caa")]
    Caa(#[deku(ctx = "num_bytes")] Box<RDataCAA>),

    #[deku(id = "RDType::Naptr")]
    Naptr(Box<RDataNAPTR>),

    #[deku(id = "RDType::Ds")]
    Ds(#[deku(ctx = "num_bytes")] RDataDS),

    #[deku(id = "RDType::Rrsig")]
    Rrsig(#[deku(ctx = "num_bytes")] Box<RDataRRSIG>),

    #[deku(id = "RDType::Dnskey")]
    Dnskey(#[deku(ctx = "num_bytes")] RDataDNSKEY),

    #[deku(id = "RDType::Nsec")]
    Nsec(#[deku(ctx = "num_bytes")] RDataNSEC),

    #[deku(id = "RDType::Nsec3")]
    Nsec3(#[deku(ctx = "num_bytes")] Box<RDataNSEC3>),

    #[deku(id = "RDType::Nsec3param")]
    Nsec3param(RDataNSEC3PARAM),

    #[deku(id_pat = "RDType::Svcb | RDType::Https")]
    Svcb(#[deku(ctx = "num_bytes")] RDataSVCB),

    #[deku(id = "RDType::Binds")]
    Binds(RDataBINDS),

    #[deku(id = "RDType::Edns")]
    Edns(#[deku(ctx = "num_bytes")] RDataEDNS),

    #[deku(id = "RDType::Tsig")]
    Tsig(Box<RDataTSIG>),

    #[deku(id = "RDType::Tkey")]
    Tkey(Box<RDataTKEY>),

    #[deku(id_pat = "_")]
    Rdata(#[deku(count = "num_bytes")] Vec<u8>),
}

#[derive(DekuRead, Debug, Clone, Copy, PartialEq)]
#[deku(ctx = "endian: Endian", endian = "endian", id_type = "u16")]
pub enum RDType {
    #[deku(id = 1)]
    A,
    #[deku(id = 2)]
    NS,
    #[deku(id = 3)]
    MD,
    #[deku(id = 4)]
    MF,
    #[deku(id = 5)]
    Cname,
    #[deku(id = 6)]
    Soa,
    #[deku(id = 7)]
    MB,
    #[deku(id = 8)]
    MG,
    #[deku(id = 9)]
    MR,
    #[deku(id = 10)]
    Null,
    #[deku(id = 11)]
    Wks,
    #[deku(id = 12)]
    Ptr,
    #[deku(id = 13)]
    Hinfo,
    #[deku(id = 14)]
    Minfo,
    #[deku(id = 15)]
    MX,
    #[deku(id = 16)]
    Txt,
    #[deku(id = 28)]
    Aaaa,
    #[deku(id = 29)]
    Loc,
    #[deku(id = 32)]
    Nbs,
    #[deku(id = 33)]
    Srv,
    #[deku(id = 35)]
    Naptr,
    #[deku(id = 38)]
    A6,
    #[deku(id = 41)]
    Edns,
    #[deku(id = 43)]
    Ds,
    #[deku(id = 44)]
    Sshfp,
    #[deku(id = 46)]
    Rrsig,
    #[deku(id = 47)]
    Nsec,
    #[deku(id = 48)]
    Dnskey,
    #[deku(id = 50)]
    Nsec3,
    #[deku(id = 51)]
    Nsec3param,
    #[deku(id = 64)]
    Svcb,
    #[deku(id = 65)]
    Https,
    #[deku(id = 99)]
    Spf,
    #[deku(id = 249)]
    Tkey,
    #[deku(id = 250)]
    Tsig,
    #[deku(id = 257)]
    Caa,

    #[deku(id = 65534)]
    Binds,

    #[deku(id_pat = "_")]
    Other,
}

#[derive(DekuRead, Debug, PartialEq)]
#[deku(ctx = "endian: Endian", endian = "endian")]
pub struct RDataMX {
    pub preference: u16,
    pub name: Name,
}

#[derive(DekuRead, Debug, PartialEq)]
#[deku(ctx = "endian: Endian", endian = "endian")]
pub struct RDataSOA {
    pub mname: Name,

    pub rname: Name,

    pub serial: u32,
    pub refresh: u32, // TODO(bbannier): `cast<interval>($$)`.
    pub retry: u32,   // TODO(bbannier): `cast<interval>($$)`.
    pub expire: u32,  // TODO(bbannier): `cast<interval>($$)`.
    pub minimum: u32, // TODO(bbannier): `cast<interval>($$)`.
}

#[derive(DekuRead, Debug, PartialEq)]
#[deku(ctx = "endian: Endian", endian = "endian")]
pub struct RDataSRV {
    pub priority: u16,
    pub weight: u16,
    pub port: u16,

    pub target: Name,
}

#[derive(DekuRead, Debug, PartialEq)]
#[deku(ctx = "endian: Endian", endian = "endian")]
pub struct RDataHINFO {
    pub cpu: CharacterString,
    pub os: CharacterString,
}

#[derive(DekuRead, Debug, PartialEq)]
#[deku(
    ctx = "endian: Endian, num_bytes: u16",
    endian = "endian",
    id = "num_bytes"
)]
pub enum RDataLOC {
    #[deku(id = "16")]
    Valid {
        version: u8,
        size: u8,
        horiz_pre: u8,
        vert_pre: u8,
        latitude: u32,
        longitude: u32,
        altitude: u32,
    },
    #[deku(id_pat = "_")]
    Invalid(#[deku(count = "num_bytes")] Vec<u8>),
}

#[derive(DekuRead, Debug, PartialEq)]
#[deku(ctx = "endian: Endian, num_bytes: u16", endian = "endian")]
pub struct RDataSSHFP {
    pub algorithm: u8,
    pub digest_type: u8,
    #[deku(count = "num_bytes - 2")]
    pub fingerprint: Vec<u8>,
}

#[derive(DekuRead, Debug, PartialEq)]
#[deku(ctx = "endian: Endian, num_bytes: u16", endian = "endian")]
pub struct RDataCAA {
    pub flags: u8,
    pub tag: CharacterString,
    #[deku(count = "num_bytes - 2 - u16::from(tag.len)")]
    pub value: Vec<u8>,
}

#[derive(DekuRead, Debug, PartialEq)]
#[deku(ctx = "endian: Endian", endian = "endian")]
pub struct RDataNAPTR {
    pub order: u16,
    pub preference: u16,
    pub flags: CharacterString,
    pub services: CharacterString,
    pub regexp: CharacterString,
    pub replacement: Name,
}

#[derive(DekuRead, Debug, PartialEq)]
#[deku(ctx = "endian: Endian, num_bytes: u16", endian = "endian")]
pub struct RDataDS {
    pub key_tag: u16,
    pub algorithm: u8,
    pub digest_type: u8,
    #[deku(count = "num_bytes - 4")]
    pub digest: Vec<u8>,
}

#[derive(DekuRead, Debug, PartialEq)]
#[deku(ctx = "endian: Endian, num_bytes: u16", endian = "endian")]
pub struct RDataRRSIG {
    pub type_covered: u16,
    pub algorithm: u8,
    pub labels: u8,
    pub original_ttl: u32,
    pub sig_expiration: u32,
    pub sig_inception: u32,
    pub key_tag: u16,
    pub signer_name: Name,
    #[deku(count = "num_bytes as usize - 18 - signer_name.wire_len as usize")]
    pub signature: Vec<u8>,
}

#[derive(DekuRead, Debug, PartialEq)]
#[deku(ctx = "endian: Endian, num_bytes: u16", endian = "endian")]
pub struct RDataDNSKEY {
    pub flags: u16,
    pub protocol: u8,
    pub algorithm: u8,
    #[deku(count = "num_bytes - 4")]
    pub public_key: Vec<u8>,
}

#[derive(DekuRead, Debug, PartialEq)]
#[deku(ctx = "endian: Endian, num_bytes: u16", endian = "endian")]
pub struct RDataNSEC {
    pub next_name: Name,
    #[deku(count = "num_bytes as usize - next_name.wire_len as usize")]
    pub type_bitmaps: Vec<u8>,
}

#[derive(DekuRead, Debug, PartialEq)]
#[deku(ctx = "endian: Endian, num_bytes: u16", endian = "endian")]
pub struct RDataNSEC3 {
    pub hash_algorithm: u8,
    pub flags: u8,
    pub iterations: u16,
    pub salt_length: u8,
    #[deku(count = "salt_length")]
    pub salt: Vec<u8>,
    pub hash_length: u8,
    #[deku(count = "hash_length")]
    pub next_hashed_owner: Vec<u8>,
    #[deku(count = "num_bytes as usize - 6 - *salt_length as usize - *hash_length as usize")]
    pub type_bitmaps: Vec<u8>,
}

#[derive(DekuRead, Debug, PartialEq)]
#[deku(ctx = "endian: Endian", endian = "endian")]
pub struct RDataNSEC3PARAM {
    pub hash_algorithm: u8,
    pub flags: u8,
    pub iterations: u16,
    pub salt_length: u8,
    #[deku(count = "salt_length")]
    pub salt: Vec<u8>,
}

#[derive(DekuRead, Debug, PartialEq)]
#[deku(ctx = "endian: Endian", endian = "endian")]
pub struct RDataBINDS {
    pub algo_keyid_rflag: u32,
    pub complete_flag: u8,
}

#[derive(Debug, PartialEq)]
pub struct RDataSVCB {
    pub priority: u16,
    pub target: Name,
    pub params: Vec<SvcParam>,
    pub too_short: bool,
}

impl DekuReader<'_, (Endian, u16)> for RDataSVCB {
    fn from_reader_with_ctx<R: deku::no_std_io::Read + deku::no_std_io::Seek>(
        reader: &mut deku::reader::Reader<R>,
        (endian, num_bytes): (Endian, u16),
    ) -> Result<Self, DekuError> {
        if num_bytes < 3 {
            <Vec<u8>>::from_reader_with_ctx(
                reader,
                (deku::ctx::Limit::new_count(num_bytes as usize), endian),
            )?;
            return Ok(Self {
                priority: 0,
                target: Name::default(),
                params: Vec::new(),
                too_short: true,
            });
        }
        let priority = u16::from_reader_with_ctx(reader, endian)?;
        let target = Name::from_reader_with_ctx(reader, endian)?;
        let params_bytes = (num_bytes as usize).saturating_sub(2 + target.wire_len as usize);
        let params = <Vec<SvcParam>>::from_reader_with_ctx(
            reader,
            (
                deku::ctx::Limit::new_byte_size(deku::ctx::ByteSize(params_bytes)),
                endian,
            ),
        )?;
        Ok(Self {
            priority,
            target,
            params,
            too_short: false,
        })
    }
}

#[derive(Debug, PartialEq)]
pub struct SvcParam {
    pub key: u16,
    pub value_len: u16,
    pub value: SvcParamValue,
}

impl DekuReader<'_, Endian> for SvcParam {
    fn from_reader_with_ctx<R: deku::no_std_io::Read + deku::no_std_io::Seek>(
        reader: &mut deku::reader::Reader<R>,
        endian: Endian,
    ) -> Result<Self, DekuError> {
        let key = u16::from_reader_with_ctx(reader, endian)?;
        let value_len = u16::from_reader_with_ctx(reader, endian)?;
        let raw = <Vec<u8>>::from_reader_with_ctx(
            reader,
            (deku::ctx::Limit::new_count(value_len as usize), endian),
        )?;
        let value = SvcParamValue::try_from_raw(key, &raw).unwrap_or(SvcParamValue::Raw(raw));
        Ok(Self {
            key,
            value_len,
            value,
        })
    }
}

#[derive(DekuRead, Debug, PartialEq)]
#[deku(
    ctx = "endian: Endian, key: u16, value_len: u16",
    endian = "endian",
    id = "key"
)]
pub enum SvcParamValue {
    #[deku(id = "0")]
    Mandatory(#[deku(bytes_read = "value_len")] Vec<u16>),

    #[deku(id = "1")]
    Alpn(#[deku(bytes_read = "value_len")] Vec<CharacterString>),

    #[deku(id = "2")]
    NoDefaultAlpn(#[deku(count = "value_len")] Vec<u8>),

    #[deku(id = "3")]
    Port(#[deku(bytes_read = "value_len")] Vec<u16>),

    #[deku(id = "4")]
    Ipv4Hint(#[deku(bytes_read = "value_len")] Vec<[u8; 4]>),

    #[deku(id = "5")]
    Ech(#[deku(count = "value_len")] Vec<u8>),

    #[deku(id = "6")]
    Ipv6Hint(#[deku(bytes_read = "value_len")] Vec<[u8; 16]>),

    #[deku(id_pat = "_")]
    Raw(#[deku(count = "value_len")] Vec<u8>),
}

impl SvcParamValue {
    fn try_from_raw(key: u16, raw: &[u8]) -> Option<Self> {
        use std::io::Cursor;
        let mut reader = deku::reader::Reader::new(Cursor::new(raw));
        let len = u16::try_from(raw.len()).ok()?;
        Self::from_reader_with_ctx(&mut reader, (Endian::Big, key, len)).ok()
    }
}

#[derive(DekuRead, Debug, PartialEq)]
#[deku(ctx = "endian: Endian, num_bytes: u16", endian = "endian")]
pub struct RDataEDNS {
    #[deku(count = "num_bytes")]
    pub data: Vec<u8>,
}

impl RDataEDNS {
    #[must_use]
    pub fn options(&self) -> (Vec<EdnsOption>, bool) {
        use deku::DekuReader;
        let total_bits = self.data.len() * 8;
        if total_bits == 0 {
            return (Vec::new(), false);
        }
        let mut reader = deku::reader::Reader::new(std::io::Cursor::new(&self.data));
        let mut options = Vec::new();
        while reader.bits_read < total_bits {
            match EdnsOption::from_reader_with_ctx(&mut reader, deku::ctx::Endian::Big) {
                Ok(opt) => options.push(opt),
                Err(_) => return (options, true),
            }
        }
        (options, false)
    }
}

#[derive(DekuRead, Debug, PartialEq)]
#[deku(ctx = "endian: Endian", endian = "endian")]
pub struct EdnsOption {
    pub code: u16,
    pub length: u16,
    #[deku(count = "length")]
    pub data: Vec<u8>,
}

#[derive(DekuRead, Debug, PartialEq)]
#[deku(ctx = "endian: Endian", endian = "endian")]
pub struct RDataTSIG {
    pub algorithm: Name,
    pub time_signed: [u8; 6],
    pub fudge: u16,
    pub mac_size: u16,
    #[deku(count = "mac_size")]
    pub mac: Vec<u8>,
    pub original_id: u16,
    pub error: u16,
    pub other_len: u16,
    #[deku(count = "other_len")]
    pub other_data: Vec<u8>,
}

#[derive(DekuRead, Debug, PartialEq)]
#[deku(ctx = "endian: Endian", endian = "endian")]
pub struct RDataTKEY {
    pub algorithm: Name,
    pub inception: u32,
    pub expiration: u32,
    pub mode: u16,
    pub error: u16,
    pub key_size: u16,
    #[deku(count = "key_size")]
    pub key_data: Vec<u8>,
    pub other_size: u16,
    #[deku(count = "other_size")]
    pub other_data: Vec<u8>,
}

#[derive(DekuRead, Debug, PartialEq)]
#[deku(ctx = "endian: Endian", endian = "endian")]
pub struct CharacterString {
    pub len: u8,
    #[deku(count = "len")]
    pub data: Vec<u8>,
}

pub const MAX_CHARACTER_STRINGS: usize = 257;

#[derive(Debug, PartialEq)]
pub enum CappedCharacterStrings {
    All(Vec<CharacterString>),
    Truncated {
        strings: Vec<CharacterString>,
        total: usize,
    },
}

impl CappedCharacterStrings {
    #[must_use]
    pub fn strings(&self) -> &[CharacterString] {
        match self {
            Self::All(s) => s,
            Self::Truncated { strings, .. } => strings,
        }
    }
}

// Manual DekuReader: enforces `MAX_CHARACTER_STRINGS` cap mid-parse, then
// skips remaining bytes while counting the total. Deku derive cannot express
// "read up to N items then skip the rest."
impl DekuReader<'_, (Endian, u16)> for CappedCharacterStrings {
    fn from_reader_with_ctx<R: Read + Seek>(
        reader: &mut Reader<R>,
        (endian, num_bytes): (Endian, u16),
    ) -> Result<Self, DekuError> {
        let start = reader.bits_read;
        let end = start + num_bytes as usize * 8;
        let mut strings = Vec::new();
        while reader.bits_read < end && strings.len() < MAX_CHARACTER_STRINGS {
            strings.push(CharacterString::from_reader_with_ctx(reader, endian)?);
        }
        if reader.bits_read >= end {
            return Ok(CappedCharacterStrings::All(strings));
        }
        let mut total = strings.len();
        while reader.bits_read < end {
            let len_byte = u8::from_reader_with_ctx(reader, endian)?;
            reader.seek(SeekFrom::Current(len_byte.into()))?;
            total += 1;
        }
        Ok(CappedCharacterStrings::Truncated { strings, total })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use insta::assert_debug_snapshot;
    use simple_dns::{
        CLASS, Name, Packet, PacketFlag, QTYPE, Question, ResourceRecord,
        rdata::TXT,
        rdata::{A, NS, RData},
    };
    use std::net::Ipv4Addr;

    use super::*;

    fn build_v27_packet() -> Vec<u8> {
        let mut pkt = simple_dns::Packet::new_reply(0x6465);
        pkt.set_flags(PacketFlag::AUTHORITATIVE_ANSWER | PacketFlag::RECURSION_AVAILABLE);

        let qname = "us.v27.distributed.net";
        let auth = "v27.distributed.net";
        pkt.questions.push(Question::new(
            Name::new_unchecked(qname),
            QTYPE::TYPE(simple_dns::TYPE::A),
            CLASS::IN.into(),
            false,
        ));

        let answer_ips: [Ipv4Addr; 8] = [
            [206, 109, 64, 186].into(),
            [216, 1, 205, 81].into(),
            [205, 149, 163, 211].into(),
            [134, 53, 131, 135].into(),
            [134, 53, 131, 192].into(),
            [128, 104, 18, 148].into(),
            [204, 152, 186, 139].into(),
            [63, 77, 33, 226].into(),
        ];
        for ip in answer_ips {
            pkt.answers.push(ResourceRecord::new(
                Name::new_unchecked(qname),
                CLASS::IN,
                900,
                RData::A(A::from(ip)),
            ));
        }

        let ns_names = ["ns1", "ns2", "ns3", "ns6"];
        for ns in ns_names {
            pkt.name_servers.push(
                ResourceRecord::new(
                    Name::new_unchecked(auth),
                    CLASS::IN,
                    900,
                    RData::NS(NS(Name::new_unchecked(&format!("{ns}.{auth}")))),
                )
                .into_owned(),
            );
        }
        for ns in ["ns1", "ns2", "ns3"] {
            pkt.name_servers.push(
                ResourceRecord::new(
                    Name::new_unchecked(auth),
                    CLASS::IN,
                    900,
                    RData::NS(NS(Name::new_unchecked(&format!("{ns}.best.com")))),
                )
                .into_owned(),
            );
        }

        let glue: &[(&str, Ipv4Addr, u32)] = &[
            ("ns1.v27.distributed.net", [209, 98, 32, 14].into(), 14400),
            ("ns2.v27.distributed.net", [64, 9, 167, 166].into(), 14400),
            ("ns3.v27.distributed.net", [216, 1, 205, 81].into(), 14400),
            (
                "ns6.v27.distributed.net",
                [205, 149, 163, 211].into(),
                14400,
            ),
            ("ns1.best.com", [209, 24, 149, 41].into(), 191_660),
            ("ns2.best.com", [209, 157, 102, 11].into(), 113_908),
            ("ns3.best.com", [209, 24, 149, 42].into(), 113_908),
        ];
        for &(name, ip, ttl) in glue {
            pkt.additional_records.push(ResourceRecord::new(
                Name::new_unchecked(name),
                CLASS::IN,
                ttl,
                RData::A(A::from(ip)),
            ));
        }

        pkt.build_bytes_vec_compressed().unwrap()
    }

    #[test]
    fn message() {
        env_logger::init();

        let packet = build_v27_packet();
        assert_debug_snapshot!(Message::try_from(packet.as_slice()).unwrap());
    }

    #[test]
    fn name_resolve() {
        let packet = build_v27_packet();
        let msg = Message::try_from(packet.as_slice()).unwrap();

        assert_eq!(
            msg.questions.items()[0]
                .qname
                .resolve(&packet, 20)
                .as_bytes(),
            b"us.v27.distributed.net"
        );

        assert_eq!(
            msg.answer.items()[0].name.resolve(&packet, 20).as_bytes(),
            b"us.v27.distributed.net"
        );

        assert_eq!(
            msg.authority.items()[0]
                .name
                .resolve(&packet, 20)
                .as_bytes(),
            b"v27.distributed.net"
        );
    }

    #[test]
    fn svcb_params() {
        let data: [u8; 277] = [
            0xf7, 0x4b, 0x81, 0xa0, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x04, 0x64,
            0x65, 0x66, 0x6f, 0x02, 0x69, 0x65, 0x00, 0x00, 0x41, 0x00, 0x01, 0xc0, 0x0c, 0x00,
            0x41, 0x00, 0x01, 0x00, 0x00, 0x06, 0xff, 0x00, 0xe5, 0x00, 0x01, 0x00, 0x00, 0x04,
            0x00, 0x04, 0xd5, 0x6c, 0x6c, 0x65, 0x00, 0x05, 0x00, 0xc2, 0x00, 0xc0, 0xfe, 0x0d,
            0x00, 0x3c, 0x6a, 0x00, 0x20, 0x00, 0x20, 0xae, 0x63, 0x5f, 0x6d, 0x48, 0x1e, 0x13,
            0x6f, 0x97, 0x27, 0x54, 0x7c, 0x3d, 0x78, 0x21, 0x23, 0xeb, 0x6f, 0x68, 0xff, 0x08,
            0x53, 0x26, 0x03, 0x32, 0xb0, 0xdb, 0x33, 0xa0, 0xce, 0xca, 0x4a, 0x00, 0x04, 0x00,
            0x01, 0x00, 0x01, 0x00, 0x0d, 0x63, 0x6f, 0x76, 0x65, 0x72, 0x2e, 0x64, 0x65, 0x66,
            0x6f, 0x2e, 0x69, 0x65, 0x00, 0x00, 0xfe, 0x0d, 0x00, 0x3c, 0x47, 0x00, 0x20, 0x00,
            0x20, 0xf0, 0x89, 0xe6, 0xc9, 0xb3, 0xbb, 0xfd, 0xf8, 0x90, 0xa8, 0x30, 0x37, 0xd1,
            0xbb, 0x3a, 0xcd, 0x4e, 0x13, 0x12, 0x47, 0x07, 0x63, 0x71, 0x31, 0x3a, 0x05, 0x4e,
            0x9a, 0x92, 0x0f, 0x71, 0x6a, 0x00, 0x04, 0x00, 0x01, 0x00, 0x01, 0x00, 0x0d, 0x63,
            0x6f, 0x76, 0x65, 0x72, 0x2e, 0x64, 0x65, 0x66, 0x6f, 0x2e, 0x69, 0x65, 0x00, 0x00,
            0xfe, 0x0d, 0x00, 0x3c, 0x22, 0x00, 0x20, 0x00, 0x20, 0xee, 0x02, 0x2d, 0x9e, 0xfd,
            0x4c, 0xa2, 0x31, 0x25, 0x7b, 0xdb, 0x84, 0x5d, 0x77, 0x05, 0x0a, 0x3b, 0x9f, 0xcf,
            0xee, 0x99, 0x75, 0x97, 0x08, 0x8e, 0x1d, 0xc9, 0xd9, 0xcd, 0x7e, 0x3a, 0x05, 0x00,
            0x04, 0x00, 0x01, 0x00, 0x01, 0x00, 0x0d, 0x63, 0x6f, 0x76, 0x65, 0x72, 0x2e, 0x64,
            0x65, 0x66, 0x6f, 0x2e, 0x69, 0x65, 0x00, 0x00, 0x00, 0x06, 0x00, 0x10, 0x2a, 0x00,
            0xc6, 0xc0, 0x00, 0x00, 0x01, 0x16, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
            0x00, 0x00, 0x29, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        let msg = Message::try_from(&data[..]).unwrap();
        assert_eq!(msg.answer.items().len(), 1);
        let res = msg.answer.items()[0].res.as_ref().unwrap();
        match res {
            Resource::Svcb(s) => {
                assert_eq!(s.priority, 1);
                assert_ne!(s.params, []);
            }
            other => panic!("expected Svcb, got {other:?}"),
        }
    }

    fn build_reply(question: (&str, u16), answers: &[simple_dns::ResourceRecord]) -> Vec<u8> {
        let mut pkt = Packet::new_reply(0x1234);
        pkt.questions.push(Question::new(
            Name::new_unchecked(question.0),
            QTYPE::TYPE(question.1.into()),
            CLASS::IN.into(),
            false,
        ));
        pkt.answers.extend(answers.iter().cloned());
        pkt.build_bytes_vec_compressed().unwrap()
    }

    #[test]
    fn txt_character_strings() {
        let txt = TXT::new()
            .with_string("hi")
            .unwrap()
            .with_string("there")
            .unwrap()
            .with_string("ok")
            .unwrap();
        let rr = ResourceRecord::new(Name::new_unchecked("a.b"), CLASS::IN, 60, RData::TXT(txt));
        let data = build_reply(("a.b", 16), &[rr]);
        let msg = Message::try_from(data.as_slice()).unwrap();
        let res = msg.answer.items()[0].res.as_ref().unwrap();
        match res {
            Resource::Txt(cs) => {
                let strings: Vec<&[u8]> = cs.strings().iter().map(|s| s.data.as_slice()).collect();
                assert_eq!(strings, [b"hi".as_slice(), b"there", b"ok"]);
                assert!(matches!(cs, CappedCharacterStrings::All(_)));
            }
            other => panic!("expected Txt, got {other:?}"),
        }
    }

    // Append a raw OPT record manually since simple-dns's OPT API uses
    // `Packet::opt_mut` which serializes differently from a wire OPT RR.
    fn build_edns_reply(opt_rdata: &[u8]) -> Vec<u8> {
        let mut pkt = Packet::new_reply(0x1234);
        pkt.questions.push(Question::new(
            Name::new_unchecked("a.b"),
            QTYPE::TYPE(simple_dns::TYPE::A),
            CLASS::IN.into(),
            false,
        ));
        let mut data = pkt.build_bytes_vec().unwrap();
        let arcount = u16::from_be_bytes([data[10], data[11]]) + 1;
        data[10..12].copy_from_slice(&arcount.to_be_bytes());
        data.push(0x00); // root name
        data.extend_from_slice(&41u16.to_be_bytes()); // type OPT
        data.extend_from_slice(&4096u16.to_be_bytes()); // class = UDP payload size
        data.extend_from_slice(&0u32.to_be_bytes()); // TTL
        data.extend_from_slice(&u16::try_from(opt_rdata.len()).unwrap().to_be_bytes());
        data.extend_from_slice(opt_rdata);
        data
    }

    #[test]
    fn edns_options_valid() {
        let opt_rdata = {
            let mut v = Vec::new();
            v.extend_from_slice(&10u16.to_be_bytes()); // option code
            v.extend_from_slice(&8u16.to_be_bytes()); // option length
            v.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]); // option data
            v
        };
        let data = build_edns_reply(&opt_rdata);
        let msg = Message::try_from(data.as_slice()).unwrap();
        let res = msg.additional.items()[0].res.as_ref().unwrap();
        match res {
            Resource::Edns(edns) => {
                let (options, truncated) = edns.options();
                assert!(!truncated);
                assert_eq!(options.len(), 1);
                assert_eq!(options[0].code, 10);
                assert_eq!(options[0].data.len(), 8);
            }
            other => panic!("expected Edns, got {other:?}"),
        }
    }

    #[test]
    fn edns_options_truncated() {
        // Single incomplete byte as option data triggers truncation.
        let data = build_edns_reply(&[0x00]);
        let msg = Message::try_from(data.as_slice()).unwrap();
        let res = msg.additional.items()[0].res.as_ref().unwrap();
        match res {
            Resource::Edns(edns) => {
                let (options, truncated) = edns.options();
                assert!(truncated);
                assert_eq!(options, []);
            }
            other => panic!("expected Edns, got {other:?}"),
        }
    }

    #[test]
    fn edns_options_empty() {
        let edns = RDataEDNS { data: vec![] };
        let (options, truncated) = edns.options();
        assert!(!truncated);
        assert_eq!(options, []);
    }

    #[test]
    fn txt_character_strings_truncated() {
        let count = MAX_CHARACTER_STRINGS + 3;
        let mut txt = TXT::new();
        for _ in 0..count {
            txt.add_string("x").unwrap();
        }
        let rr = ResourceRecord::new(Name::new_unchecked("a.b"), CLASS::IN, 60, RData::TXT(txt));
        let data = build_reply(("a.b", 16), &[rr]);
        let msg = Message::try_from(data.as_slice()).unwrap();
        let res = msg.answer.items()[0].res.as_ref().unwrap();
        match res {
            Resource::Txt(cs) => {
                assert!(matches!(cs, CappedCharacterStrings::Truncated { .. }));
                assert_eq!(cs.strings().len(), MAX_CHARACTER_STRINGS);
                if let CappedCharacterStrings::Truncated { total, .. } = cs {
                    assert_eq!(*total, count);
                }
            }
            other => panic!("expected Txt, got {other:?}"),
        }
    }

    #[test]
    fn name_forward_compress_offset() {
        let rr = ResourceRecord::new(
            Name::new_unchecked("a.b"),
            CLASS::IN,
            0,
            RData::A(A::from(std::net::Ipv4Addr::UNSPECIFIED)),
        );
        let mut data = build_reply(("a.b", 1), &[rr]);
        let ans_offset = data.len()
            - 4 // rdata (4 bytes for A record)
            - 2 // rdlength
            - 4 // TTL
            - 2 // class
            - 2 // type
            - 2; // name (compression pointer)
        let ptr = 0xC000 | u16::try_from(ans_offset).unwrap();
        data[ans_offset..ans_offset + 2].copy_from_slice(&ptr.to_be_bytes());
        let msg = Message::try_from(data.as_slice()).unwrap();
        let resolved = msg.answer.items()[0].name.resolve(&data, 20);
        assert!(matches!(resolved, ResolvedName::ForwardPointer(_)));
    }

    #[test]
    fn cap_count_limits_preallocation() {
        // Well within remaining bytes: declared count is returned as-is.
        assert_eq!(cap_count(3, 12, MIN_RR_SIZE), 3);

        // Declared count exceeds what fits: capped to remaining / min_item_size.
        let near_end = MAX_DNS_PACKET_SIZE - 20;
        assert_eq!(cap_count(u16::MAX, near_end, MIN_RR_SIZE), 20 / MIN_RR_SIZE);

        // Offset at or past packet size: zero remaining bytes, zero items.
        assert_eq!(cap_count(100, MAX_DNS_PACKET_SIZE, MIN_RR_SIZE), 0);
        assert_eq!(cap_count(100, MAX_DNS_PACKET_SIZE + 1, MIN_RR_SIZE), 0);
    }

    #[test]
    fn invalid_name_label_len_gt_pkt() {
        // Packet 1 from dns-invalid-names.pcap: label claims 3 bytes but only 1 remains.
        let data: &[u8] = &[
            0x22, 0x22, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x61,
        ];
        let msg = Message::parse(data).expect("BestEffort should swallow name parse error");
        assert!(msg.questions.error().is_some());
    }

    #[test]
    fn svcb_too_short_rdlen() {
        #[rustfmt::skip]
        let data: &[u8] = &[
            0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
            0x03, 0x77, 0x77, 0x77, 0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65,
            0x03, 0x63, 0x6f, 0x6d, 0x00, 0x00, 0x40, 0x00, 0x01,
            0xc0, 0x0c, 0x00, 0x40, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c,
            0x00, 0x02, 0x00, 0x01, // rdlen=2, rdata=0x00 0x01
            0x00, 0x00, 0x29, 0x04, 0xd0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        let msg = Message::try_from(data).expect("should parse despite short SVCB");
        assert_eq!(msg.answer.items().len(), 1);
        match msg.answer.items()[0].res.as_ref() {
            Some(Resource::Svcb(s)) => assert!(s.too_short),
            other => panic!("expected Svcb, got {other:?}"),
        }
    }
}
