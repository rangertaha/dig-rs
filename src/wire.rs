//! DNS wire format: names, types, classes, headers, records and messages
//! (RFC 1035, RFC 6891 for EDNS0).

use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use crate::Error;
use crate::rdata::RData;

/// Shorthand for results with the crate's [`Error`].
pub type Result<T> = std::result::Result<T, Error>;

fn malformed(what: &str) -> Error {
    Error::Malformed(what.to_string())
}

/// A domain name, stored as its labels without the root label.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Name {
    labels: Vec<Vec<u8>>,
}

impl Name {
    /// The root name, `.`.
    pub fn root() -> Name {
        Name::default()
    }

    /// A name from its labels, checking the length limits.
    pub fn from_labels(labels: Vec<Vec<u8>>) -> Result<Name> {
        let mut total = 1;
        for l in &labels {
            if l.is_empty() {
                return Err(Error::Syntax("empty label".into()));
            }
            if l.len() > 63 {
                return Err(Error::Syntax("label too long".into()));
            }
            total += l.len() + 1;
        }
        if total > 255 {
            return Err(Error::Syntax("name too long".into()));
        }
        Ok(Name { labels })
    }

    /// Parses a name in presentation format. A trailing dot is optional, so
    /// every name is taken as absolute. Handles `\.` and `\DDD` escapes.
    pub fn parse(text: &str) -> Result<Name> {
        if text == "." || text.is_empty() {
            return Ok(Name::root());
        }
        let bytes = text.as_bytes();
        let mut labels = Vec::new();
        let mut cur = Vec::new();
        let mut i = 0;
        while i < bytes.len() {
            let c = bytes[i];
            match c {
                b'.' => {
                    if cur.is_empty() {
                        return Err(Error::Syntax(format!("empty label in '{text}'")));
                    }
                    labels.push(std::mem::take(&mut cur));
                }
                b'\\' => {
                    i += 1;
                    let Some(&n) = bytes.get(i) else {
                        return Err(Error::Syntax(format!("bad escape in '{text}'")));
                    };
                    if n.is_ascii_digit() {
                        let digits = bytes
                            .get(i..i + 3)
                            .filter(|d| d.iter().all(u8::is_ascii_digit));
                        let Some(d) = digits else {
                            return Err(Error::Syntax(format!("bad escape in '{text}'")));
                        };
                        let v = (d[0] - b'0') as u32 * 100
                            + (d[1] - b'0') as u32 * 10
                            + (d[2] - b'0') as u32;
                        if v > 255 {
                            return Err(Error::Syntax(format!("bad escape in '{text}'")));
                        }
                        cur.push(v as u8);
                        i += 2;
                    } else {
                        cur.push(n);
                    }
                }
                _ => cur.push(c),
            }
            i += 1;
        }
        if !cur.is_empty() {
            labels.push(cur);
        }
        Name::from_labels(labels).map_err(|e| Error::Syntax(format!("'{text}': {e}")))
    }

    /// The labels, leftmost first, without the root label.
    pub fn labels(&self) -> &[Vec<u8>] {
        &self.labels
    }

    /// True for `.`.
    pub fn is_root(&self) -> bool {
        self.labels.is_empty()
    }

    /// Number of labels, not counting the root.
    pub fn label_count(&self) -> usize {
        self.labels.len()
    }

    /// The name with its leftmost label removed, or `None` for the root.
    pub fn parent(&self) -> Option<Name> {
        if self.labels.is_empty() {
            None
        } else {
            Some(Name {
                labels: self.labels[1..].to_vec(),
            })
        }
    }

    /// True when `self` equals `other` or is below it, ignoring ASCII case.
    pub fn is_subdomain_of(&self, other: &Name) -> bool {
        if other.labels.len() > self.labels.len() {
            return false;
        }
        let skip = self.labels.len() - other.labels.len();
        self.labels[skip..]
            .iter()
            .zip(&other.labels)
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
    }

    /// Case-insensitive comparison, as DNS names compare.
    pub fn eq_ignore_case(&self, other: &Name) -> bool {
        self.labels.len() == other.labels.len() && self.is_subdomain_of(other)
    }

    /// The name in lower case, for use as a map key.
    pub fn to_lowercase(&self) -> Name {
        Name {
            labels: self.labels.iter().map(|l| l.to_ascii_lowercase()).collect(),
        }
    }

    /// The reverse lookup name for an address: `in-addr.arpa.` for IPv4 and
    /// nibbles under `ip6.arpa.` for IPv6.
    pub fn reverse(addr: IpAddr) -> Name {
        let mut labels: Vec<Vec<u8>> = Vec::new();
        match addr {
            IpAddr::V4(a) => {
                for o in a.octets().iter().rev() {
                    labels.push(o.to_string().into_bytes());
                }
                labels.push(b"in-addr".to_vec());
            }
            IpAddr::V6(a) => {
                for o in a.octets().iter().rev() {
                    labels.push(format!("{:x}", o & 0xf).into_bytes());
                    labels.push(format!("{:x}", o >> 4).into_bytes());
                }
                labels.push(b"ip6".to_vec());
            }
        }
        labels.push(b"arpa".to_vec());
        Name { labels }
    }

    /// Length of the name on the wire, uncompressed.
    pub fn wire_len(&self) -> usize {
        self.labels.iter().map(|l| l.len() + 1).sum::<usize>() + 1
    }

    /// Canonical wire form (lower case, uncompressed), as used for DNSSEC.
    pub fn to_canonical_wire(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.wire_len());
        for l in &self.labels {
            out.push(l.len() as u8);
            out.extend(l.iter().map(u8::to_ascii_lowercase));
        }
        out.push(0);
        out
    }
}

impl FromStr for Name {
    type Err = Error;
    fn from_str(s: &str) -> Result<Name> {
        Name::parse(s)
    }
}

impl fmt::Display for Name {
    /// Absolute name with a trailing dot, escaped the way BIND prints it.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.labels.is_empty() {
            return f.write_str(".");
        }
        let mut s = String::new();
        for l in &self.labels {
            for &c in l {
                match c {
                    b'"' | b'(' | b')' | b'.' | b';' | b'\\' | b'@' | b'$' => {
                        s.push('\\');
                        s.push(c as char);
                    }
                    0x21..=0x7e => s.push(c as char),
                    _ => s.push_str(&format!("\\{c:03}")),
                }
            }
            s.push('.');
        }
        f.write_str(&s)
    }
}

macro_rules! code_table {
    ($ty:ident, $prefix:literal, [$(($c:ident, $v:expr, $s:literal)),* $(,)?]) => {
        impl $ty {
            $(#[allow(missing_docs)] pub const $c: $ty = $ty($v);)*

            /// The mnemonic, if this code has one.
            pub fn mnemonic(self) -> Option<&'static str> {
                match self.0 {
                    $($v => Some($s),)*
                    _ => None,
                }
            }

            fn from_mnemonic(s: &str) -> Option<$ty> {
                $(if s.eq_ignore_ascii_case($s) { return Some($ty($v)); })*
                None
            }
        }

        impl fmt::Display for $ty {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                match self.mnemonic() {
                    Some(m) => f.write_str(m),
                    None => write!(f, "{}{}", $prefix, self.0),
                }
            }
        }

        impl FromStr for $ty {
            type Err = Error;
            fn from_str(s: &str) -> Result<$ty> {
                if let Some(t) = $ty::from_mnemonic(s) {
                    return Ok(t);
                }
                let n = s.len().min($prefix.len());
                if s.len() > $prefix.len() && s[..n].eq_ignore_ascii_case($prefix) {
                    if let Ok(v) = s[$prefix.len()..].parse::<u16>() {
                        return Ok($ty(v));
                    }
                }
                Err(Error::Syntax(format!("unknown {}: {s}", stringify!($ty).to_lowercase())))
            }
        }
    };
}

/// A resource record type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RType(pub u16);

code_table!(
    RType,
    "TYPE",
    [
        (A, 1, "A"),
        (NS, 2, "NS"),
        (MD, 3, "MD"),
        (MF, 4, "MF"),
        (CNAME, 5, "CNAME"),
        (SOA, 6, "SOA"),
        (MB, 7, "MB"),
        (MG, 8, "MG"),
        (MR, 9, "MR"),
        (NULL, 10, "NULL"),
        (WKS, 11, "WKS"),
        (PTR, 12, "PTR"),
        (HINFO, 13, "HINFO"),
        (MINFO, 14, "MINFO"),
        (MX, 15, "MX"),
        (TXT, 16, "TXT"),
        (RP, 17, "RP"),
        (AFSDB, 18, "AFSDB"),
        (X25, 19, "X25"),
        (ISDN, 20, "ISDN"),
        (RT, 21, "RT"),
        (NSAP, 22, "NSAP"),
        (NSAP_PTR, 23, "NSAP-PTR"),
        (SIG, 24, "SIG"),
        (KEY, 25, "KEY"),
        (PX, 26, "PX"),
        (GPOS, 27, "GPOS"),
        (AAAA, 28, "AAAA"),
        (LOC, 29, "LOC"),
        (NXT, 30, "NXT"),
        (EID, 31, "EID"),
        (NIMLOC, 32, "NIMLOC"),
        (SRV, 33, "SRV"),
        (ATMA, 34, "ATMA"),
        (NAPTR, 35, "NAPTR"),
        (KX, 36, "KX"),
        (CERT, 37, "CERT"),
        (A6, 38, "A6"),
        (DNAME, 39, "DNAME"),
        (SINK, 40, "SINK"),
        (OPT, 41, "OPT"),
        (APL, 42, "APL"),
        (DS, 43, "DS"),
        (SSHFP, 44, "SSHFP"),
        (IPSECKEY, 45, "IPSECKEY"),
        (RRSIG, 46, "RRSIG"),
        (NSEC, 47, "NSEC"),
        (DNSKEY, 48, "DNSKEY"),
        (DHCID, 49, "DHCID"),
        (NSEC3, 50, "NSEC3"),
        (NSEC3PARAM, 51, "NSEC3PARAM"),
        (TLSA, 52, "TLSA"),
        (SMIMEA, 53, "SMIMEA"),
        (HIP, 55, "HIP"),
        (NINFO, 56, "NINFO"),
        (RKEY, 57, "RKEY"),
        (TALINK, 58, "TALINK"),
        (CDS, 59, "CDS"),
        (CDNSKEY, 60, "CDNSKEY"),
        (OPENPGPKEY, 61, "OPENPGPKEY"),
        (CSYNC, 62, "CSYNC"),
        (ZONEMD, 63, "ZONEMD"),
        (SVCB, 64, "SVCB"),
        (HTTPS, 65, "HTTPS"),
        (DSYNC, 66, "DSYNC"),
        (SPF, 99, "SPF"),
        (UINFO, 100, "UINFO"),
        (UID, 101, "UID"),
        (GID, 102, "GID"),
        (UNSPEC, 103, "UNSPEC"),
        (NID, 104, "NID"),
        (L32, 105, "L32"),
        (L64, 106, "L64"),
        (LP, 107, "LP"),
        (EUI48, 108, "EUI48"),
        (EUI64, 109, "EUI64"),
        (TKEY, 249, "TKEY"),
        (TSIG, 250, "TSIG"),
        (IXFR, 251, "IXFR"),
        (AXFR, 252, "AXFR"),
        (MAILB, 253, "MAILB"),
        (MAILA, 254, "MAILA"),
        (ANY, 255, "ANY"),
        (URI, 256, "URI"),
        (CAA, 257, "CAA"),
        (AVC, 258, "AVC"),
        (DOA, 259, "DOA"),
        (AMTRELAY, 260, "AMTRELAY"),
        (RESINFO, 261, "RESINFO"),
        (WALLET, 262, "WALLET"),
        (TA, 32768, "TA"),
        (DLV, 32769, "DLV"),
    ]
);

/// A resource record class.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Class(pub u16);

code_table!(
    Class,
    "CLASS",
    [
        (IN, 1, "IN"),
        (CH, 3, "CH"),
        (HS, 4, "HS"),
        (NONE, 254, "NONE"),
        (ANY, 255, "ANY"),
    ]
);

impl Class {
    /// Parses a class, also taking the long names CHAOS and HESIOD.
    pub fn parse(s: &str) -> Result<Class> {
        if s.eq_ignore_ascii_case("CHAOS") {
            Ok(Class::CH)
        } else if s.eq_ignore_ascii_case("HESIOD") {
            Ok(Class::HS)
        } else {
            s.parse()
        }
    }
}

/// Response codes, including the extended ones carried in EDNS.
pub mod rcode {
    #![allow(missing_docs)]
    pub const NOERROR: u16 = 0;
    pub const FORMERR: u16 = 1;
    pub const SERVFAIL: u16 = 2;
    pub const NXDOMAIN: u16 = 3;
    pub const NOTIMP: u16 = 4;
    pub const REFUSED: u16 = 5;
    pub const BADVERS: u16 = 16;
    pub const BADCOOKIE: u16 = 23;

    /// The name dig prints for an rcode.
    pub fn name(code: u16) -> String {
        let s = match code {
            0 => "NOERROR",
            1 => "FORMERR",
            2 => "SERVFAIL",
            3 => "NXDOMAIN",
            4 => "NOTIMP",
            5 => "REFUSED",
            6 => "YXDOMAIN",
            7 => "YXRRSET",
            8 => "NXRRSET",
            9 => "NOTAUTH",
            10 => "NOTZONE",
            16 => "BADVERS",
            23 => "BADCOOKIE",
            _ => return format!("RESERVED{code}"),
        };
        s.to_string()
    }
}

/// The name dig prints for an opcode.
pub fn opcode_name(code: u8) -> String {
    match code {
        0 => "QUERY".into(),
        1 => "IQUERY".into(),
        2 => "STATUS".into(),
        4 => "NOTIFY".into(),
        5 => "UPDATE".into(),
        n => format!("RESERVED{n}"),
    }
}

/// The fixed 12-byte message header.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Header {
    pub id: u16,
    /// Response flag.
    pub qr: bool,
    pub opcode: u8,
    /// Authoritative answer.
    pub aa: bool,
    /// Truncated.
    pub tc: bool,
    /// Recursion desired.
    pub rd: bool,
    /// Recursion available.
    pub ra: bool,
    /// The reserved Z bit.
    pub z: bool,
    /// Authentic data.
    pub ad: bool,
    /// Checking disabled.
    pub cd: bool,
    /// The low four bits of the response code.
    pub rcode: u8,
}

impl Header {
    fn flags(&self) -> u16 {
        (self.qr as u16) << 15
            | ((self.opcode as u16 & 0xf) << 11)
            | (self.aa as u16) << 10
            | (self.tc as u16) << 9
            | (self.rd as u16) << 8
            | (self.ra as u16) << 7
            | (self.z as u16) << 6
            | (self.ad as u16) << 5
            | (self.cd as u16) << 4
            | (self.rcode as u16 & 0xf)
    }

    fn from_flags(id: u16, f: u16) -> Header {
        Header {
            id,
            qr: f & 0x8000 != 0,
            opcode: ((f >> 11) & 0xf) as u8,
            aa: f & 0x0400 != 0,
            tc: f & 0x0200 != 0,
            rd: f & 0x0100 != 0,
            ra: f & 0x0080 != 0,
            z: f & 0x0040 != 0,
            ad: f & 0x0020 != 0,
            cd: f & 0x0010 != 0,
            rcode: (f & 0xf) as u8,
        }
    }
}

/// A question: name, type and class.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Question {
    pub name: Name,
    pub qtype: RType,
    pub qclass: Class,
}

/// A resource record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub name: Name,
    pub rtype: RType,
    pub class: Class,
    pub ttl: u32,
    pub rdata: RData,
}

impl Record {
    /// A record of class IN.
    pub fn new(name: Name, ttl: u32, rdata: RData) -> Record {
        Record {
            name,
            rtype: rdata.rtype(),
            class: Class::IN,
            ttl,
            rdata,
        }
    }
}

/// EDNS option codes (RFC 6891 and later).
pub mod option {
    #![allow(missing_docs)]
    pub const LLQ: u16 = 1;
    pub const UL: u16 = 2;
    pub const NSID: u16 = 3;
    pub const DAU: u16 = 5;
    pub const DHU: u16 = 6;
    pub const N3U: u16 = 7;
    pub const CLIENT_SUBNET: u16 = 8;
    pub const EXPIRE: u16 = 9;
    pub const COOKIE: u16 = 10;
    pub const TCP_KEEPALIVE: u16 = 11;
    pub const PADDING: u16 = 12;
    pub const CHAIN: u16 = 13;
    pub const KEY_TAG: u16 = 14;
    pub const EDE: u16 = 15;
    pub const CLIENT_TAG: u16 = 16;
    pub const SERVER_TAG: u16 = 17;
    pub const REPORT_CHANNEL: u16 = 18;
    pub const ZONEVERSION: u16 = 19;
}

/// One EDNS option: a code and its raw value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EdnsOption {
    pub code: u16,
    pub data: Vec<u8>,
}

/// The EDNS0 OPT pseudo-record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Edns {
    /// Largest UDP payload the sender can take.
    pub udp_size: u16,
    /// Upper eight bits of the extended rcode.
    pub ext_rcode: u8,
    pub version: u8,
    /// DNSSEC OK.
    pub dnssec_ok: bool,
    /// Flag bits other than DO (the "MBZ" bits).
    pub z: u16,
    pub options: Vec<EdnsOption>,
}

impl Default for Edns {
    fn default() -> Edns {
        Edns {
            udp_size: 1232,
            ext_rcode: 0,
            version: 0,
            dnssec_ok: false,
            z: 0,
            options: Vec::new(),
        }
    }
}

impl Edns {
    /// The first option with this code.
    pub fn option(&self, code: u16) -> Option<&[u8]> {
        self.options
            .iter()
            .find(|o| o.code == code)
            .map(|o| o.data.as_slice())
    }
}

/// An EDNS Client Subnet value (RFC 7871).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientSubnet {
    pub addr: IpAddr,
    pub source_prefix: u8,
    pub scope_prefix: u8,
}

impl ClientSubnet {
    /// Parses `addr[/prefix]`. A bare `0` means 0.0.0.0/0. Without a prefix
    /// the full address length is used.
    pub fn parse(s: &str) -> Result<ClientSubnet> {
        let (a, p) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };
        let addr: IpAddr = if a == "0" {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        } else if let Ok(ip) = a.parse() {
            ip
        } else {
            // dig accepts a short IPv4 prefix such as 10 or 192.168.
            let parts: Vec<&str> = a.trim_end_matches('.').split('.').collect();
            if parts.len() > 4 || parts.iter().any(|p| p.parse::<u8>().is_err()) {
                return Err(Error::Syntax(format!("invalid subnet: {s}")));
            }
            let mut o = [0u8; 4];
            for (i, p) in parts.iter().enumerate() {
                o[i] = p.parse().unwrap_or(0);
            }
            IpAddr::V4(Ipv4Addr::from(o))
        };
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match p {
            Some(p) => p.parse::<u8>().ok().filter(|&p| p <= max),
            None if a == "0" => Some(0),
            None => Some(max),
        }
        .ok_or_else(|| Error::Syntax(format!("invalid prefix length: {s}")))?;
        Ok(ClientSubnet {
            addr,
            source_prefix: prefix,
            scope_prefix: 0,
        })
    }

    /// Encodes the option value, with the address cut to the prefix.
    pub fn to_bytes(&self) -> Vec<u8> {
        let (family, octets): (u16, Vec<u8>) = match self.addr {
            IpAddr::V4(a) => (1, a.octets().to_vec()),
            IpAddr::V6(a) => (2, a.octets().to_vec()),
        };
        let n = (self.source_prefix as usize).div_ceil(8);
        let mut out = family.to_be_bytes().to_vec();
        out.push(self.source_prefix);
        out.push(self.scope_prefix);
        let mut addr = octets[..n.min(octets.len())].to_vec();
        if !self.source_prefix.is_multiple_of(8)
            && let Some(last) = addr.last_mut()
        {
            *last &= 0xffu8 << (8 - self.source_prefix % 8);
        }
        out.extend(addr);
        out
    }

    /// Decodes an option value.
    pub fn from_bytes(b: &[u8]) -> Option<ClientSubnet> {
        if b.len() < 4 {
            return None;
        }
        let family = u16::from_be_bytes([b[0], b[1]]);
        let rest = &b[4..];
        let addr = match family {
            1 if rest.len() <= 4 => {
                let mut o = [0u8; 4];
                o[..rest.len()].copy_from_slice(rest);
                IpAddr::V4(Ipv4Addr::from(o))
            }
            2 if rest.len() <= 16 => {
                let mut o = [0u8; 16];
                o[..rest.len()].copy_from_slice(rest);
                IpAddr::V6(Ipv6Addr::from(o))
            }
            _ => return None,
        };
        Some(ClientSubnet {
            addr,
            source_prefix: b[2],
            scope_prefix: b[3],
        })
    }
}

/// A DNS message.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Message {
    pub header: Header,
    pub questions: Vec<Question>,
    pub answers: Vec<Record>,
    pub authority: Vec<Record>,
    /// Additional records, not counting the OPT record.
    pub additional: Vec<Record>,
    /// The OPT record, if any.
    pub edns: Option<Edns>,
}

impl Message {
    /// A standard query for one name, with recursion desired.
    pub fn query(name: Name, qtype: RType, qclass: Class) -> Message {
        Message {
            header: Header {
                rd: true,
                ..Header::default()
            },
            questions: vec![Question {
                name,
                qtype,
                qclass,
            }],
            ..Message::default()
        }
    }

    /// The full response code, combining the header and EDNS bits.
    pub fn rcode(&self) -> u16 {
        let ext = self.edns.as_ref().map_or(0, |e| e.ext_rcode as u16);
        (ext << 4) | self.header.rcode as u16
    }

    /// Sets the response code, spreading it over the header and EDNS.
    pub fn set_rcode(&mut self, code: u16) {
        self.header.rcode = (code & 0xf) as u8;
        if let Some(e) = self.edns.as_mut() {
            e.ext_rcode = (code >> 4) as u8;
        }
    }

    /// Record counts as dig prints them: question, answer, authority,
    /// additional (including OPT).
    pub fn counts(&self) -> [usize; 4] {
        [
            self.questions.len(),
            self.answers.len(),
            self.authority.len(),
            self.additional.len() + self.edns.is_some() as usize,
        ]
    }

    /// Encodes the message, compressing names where RFC 1035 allows.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::default();
        let c = self.counts();
        w.u16(self.header.id);
        w.u16(self.header.flags());
        for n in c {
            w.u16(n as u16);
        }
        for q in &self.questions {
            w.name(&q.name, true);
            w.u16(q.qtype.0);
            w.u16(q.qclass.0);
        }
        for r in self
            .answers
            .iter()
            .chain(&self.authority)
            .chain(&self.additional)
        {
            w.record(r);
        }
        if let Some(e) = &self.edns {
            w.buf.push(0);
            w.u16(RType::OPT.0);
            w.u16(e.udp_size);
            w.buf.push(e.ext_rcode);
            w.buf.push(e.version);
            w.u16((e.dnssec_ok as u16) << 15 | (e.z & 0x7fff));
            let mut data = Vec::new();
            for o in &e.options {
                data.extend(o.code.to_be_bytes());
                data.extend((o.data.len() as u16).to_be_bytes());
                data.extend(&o.data);
            }
            w.u16(data.len() as u16);
            w.buf.extend(data);
        }
        w.buf
    }

    /// Decodes a message.
    pub fn from_bytes(buf: &[u8]) -> Result<Message> {
        if buf.len() < 12 {
            return Err(malformed("message shorter than its header"));
        }
        let mut r = Reader::new(buf);
        let id = r.u16()?;
        let flags = r.u16()?;
        let qd = r.u16()?;
        let an = r.u16()?;
        let ns = r.u16()?;
        let ar = r.u16()?;
        let mut m = Message {
            header: Header::from_flags(id, flags),
            ..Message::default()
        };
        for _ in 0..qd {
            let name = r.name()?;
            let qtype = RType(r.u16()?);
            let qclass = Class(r.u16()?);
            m.questions.push(Question {
                name,
                qtype,
                qclass,
            });
        }
        for (count, section) in [(an, 0), (ns, 1), (ar, 2)] {
            for _ in 0..count {
                let name = r.name()?;
                let rtype = RType(r.u16()?);
                let class = r.u16()?;
                let ttl = r.u32()?;
                let len = r.u16()? as usize;
                let start = r.pos;
                if start + len > buf.len() {
                    return Err(malformed("record data runs past the end"));
                }
                if rtype == RType::OPT {
                    if section != 2 || m.edns.is_some() {
                        return Err(malformed("unexpected OPT record"));
                    }
                    m.edns = Some(parse_opt(class, ttl, &buf[start..start + len])?);
                    r.pos = start + len;
                    continue;
                }
                let rdata = RData::decode(rtype, buf, start, len)?;
                r.pos = start + len;
                let rec = Record {
                    name,
                    rtype,
                    class: Class(class),
                    ttl,
                    rdata,
                };
                match section {
                    0 => m.answers.push(rec),
                    1 => m.authority.push(rec),
                    _ => m.additional.push(rec),
                }
            }
        }
        Ok(m)
    }
}

fn parse_opt(class: u16, ttl: u32, data: &[u8]) -> Result<Edns> {
    let mut options = Vec::new();
    let mut i = 0;
    while i < data.len() {
        if i + 4 > data.len() {
            return Err(malformed("short EDNS option"));
        }
        let code = u16::from_be_bytes([data[i], data[i + 1]]);
        let len = u16::from_be_bytes([data[i + 2], data[i + 3]]) as usize;
        let v = data
            .get(i + 4..i + 4 + len)
            .ok_or_else(|| malformed("short EDNS option"))?;
        options.push(EdnsOption {
            code,
            data: v.to_vec(),
        });
        i += 4 + len;
    }
    let flags = ttl as u16;
    Ok(Edns {
        udp_size: class,
        ext_rcode: (ttl >> 24) as u8,
        version: (ttl >> 16) as u8,
        dnssec_ok: flags & 0x8000 != 0,
        z: flags & 0x7fff,
        options,
    })
}

/// Reads big-endian values and names from a message.
pub(crate) struct Reader<'a> {
    pub buf: &'a [u8],
    pub pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Reader<'a> {
        Reader { buf, pos: 0 }
    }

    pub fn bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        let s = self
            .buf
            .get(self.pos..self.pos + n)
            .ok_or_else(|| malformed("unexpected end of data"))?;
        self.pos += n;
        Ok(s)
    }

    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.bytes(1)?[0])
    }

    pub fn u16(&mut self) -> Result<u16> {
        let b = self.bytes(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    pub fn u32(&mut self) -> Result<u32> {
        let b = self.bytes(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// A name, following compression pointers.
    pub fn name(&mut self) -> Result<Name> {
        let mut labels = Vec::new();
        let mut p = self.pos;
        let mut jumps = 0;
        let mut end = None;
        let mut total = 1;
        loop {
            let len = *self
                .buf
                .get(p)
                .ok_or_else(|| malformed("name runs past the end"))? as usize;
            match len & 0xc0 {
                0x00 if len == 0 => {
                    p += 1;
                    break;
                }
                0x00 => {
                    let l = self
                        .buf
                        .get(p + 1..p + 1 + len)
                        .ok_or_else(|| malformed("name runs past the end"))?;
                    total += len + 1;
                    if total > 255 {
                        return Err(malformed("name too long"));
                    }
                    labels.push(l.to_vec());
                    p += 1 + len;
                }
                0xc0 => {
                    let lo = *self
                        .buf
                        .get(p + 1)
                        .ok_or_else(|| malformed("name runs past the end"))?
                        as usize;
                    if end.is_none() {
                        end = Some(p + 2);
                    }
                    jumps += 1;
                    if jumps > 64 {
                        return Err(malformed("compression loop"));
                    }
                    p = (len & 0x3f) << 8 | lo;
                }
                _ => return Err(malformed("bad label type")),
            }
        }
        self.pos = end.unwrap_or(p);
        Ok(Name { labels })
    }
}

/// Builds a message, remembering where names were written for compression.
#[derive(Default)]
pub(crate) struct Writer {
    pub buf: Vec<u8>,
    names: HashMap<Vec<Vec<u8>>, u16>,
}

impl Writer {
    pub fn u16(&mut self, v: u16) {
        self.buf.extend(v.to_be_bytes());
    }

    pub fn u32(&mut self, v: u32) {
        self.buf.extend(v.to_be_bytes());
    }

    pub fn name(&mut self, name: &Name, compress: bool) {
        let labels = name.labels();
        for i in 0..labels.len() {
            let key: Vec<Vec<u8>> = labels[i..].iter().map(|l| l.to_ascii_lowercase()).collect();
            if compress && let Some(&off) = self.names.get(&key) {
                self.u16(0xc000 | off);
                return;
            }
            if self.buf.len() < 0x3fff {
                self.names.entry(key).or_insert(self.buf.len() as u16);
            }
            self.buf.push(labels[i].len() as u8);
            self.buf.extend(&labels[i]);
        }
        self.buf.push(0);
    }

    fn record(&mut self, r: &Record) {
        self.name(&r.name, true);
        self.u16(r.rtype.0);
        self.u16(r.class.0);
        self.u32(r.ttl);
        let len_at = self.buf.len();
        self.u16(0);
        r.rdata.encode(self);
        let len = (self.buf.len() - len_at - 2) as u16;
        self.buf[len_at..len_at + 2].copy_from_slice(&len.to_be_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn name_parse_and_display() {
        let n = Name::parse("www.Example.com").unwrap();
        assert_eq!(n.to_string(), "www.Example.com.");
        assert_eq!(n.label_count(), 3);
        assert_eq!(Name::parse(".").unwrap().to_string(), ".");
        assert_eq!(Name::parse("").unwrap(), Name::root());
        let e = Name::parse(r"a\.b.c\032d").unwrap();
        assert_eq!(e.labels()[0], b"a.b");
        assert_eq!(e.to_string(), r"a\.b.c\032d.");
        assert!(Name::parse("a..b").is_err());
        assert!(Name::parse(r"a\").is_err());
        assert!(Name::parse(r"a\999").is_err());
        assert!(Name::parse(r"a\12").is_err());
        assert!(Name::parse(&"a".repeat(64)).is_err());
        assert!(Name::parse(&vec!["abcdefgh"; 40].join(".")).is_err());
        let special = Name::from_labels(vec![b"@$;()\"".to_vec(), vec![0x7f]]).unwrap();
        assert_eq!(special.to_string(), r#"\@\$\;\(\)\".\127."#);
        assert_eq!(
            "x.y".parse::<Name>().unwrap().parent().unwrap().to_string(),
            "y."
        );
        assert!(Name::root().parent().is_none());
    }

    #[test]
    fn name_relations() {
        let a = Name::parse("WWW.example.com").unwrap();
        let b = Name::parse("example.COM.").unwrap();
        assert!(a.is_subdomain_of(&b));
        assert!(!b.is_subdomain_of(&a));
        assert!(a.is_subdomain_of(&Name::root()));
        assert!(b.eq_ignore_case(&Name::parse("Example.com").unwrap()));
        assert_eq!(a.to_lowercase().to_string(), "www.example.com.");
        assert_eq!(a.wire_len(), 17);
        assert_eq!(b.to_canonical_wire(), b"\x07example\x03com\x00");
    }

    #[test]
    fn reverse_names() {
        let v4 = Name::reverse("192.0.2.1".parse().unwrap());
        assert_eq!(v4.to_string(), "1.2.0.192.in-addr.arpa.");
        let v6 = Name::reverse("2001:db8::1".parse().unwrap());
        assert_eq!(
            v6.to_string(),
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa."
        );
    }

    #[test]
    fn types_and_classes() {
        assert_eq!("mx".parse::<RType>().unwrap(), RType::MX);
        assert_eq!("TYPE65534".parse::<RType>().unwrap(), RType(65534));
        assert_eq!(RType(65534).to_string(), "TYPE65534");
        assert_eq!(RType::NSAP_PTR.to_string(), "NSAP-PTR");
        assert!("bogus".parse::<RType>().is_err());
        assert!("TYPE".parse::<RType>().is_err());
        assert!("TYPEx".parse::<RType>().is_err());
        assert_eq!(Class::parse("chaos").unwrap(), Class::CH);
        assert_eq!(Class::parse("hesiod").unwrap(), Class::HS);
        assert_eq!(Class::parse("class3").unwrap(), Class::CH);
        assert_eq!(Class(7).to_string(), "CLASS7");
        assert!(Class::parse("xx").is_err());
        assert_eq!(rcode::name(3), "NXDOMAIN");
        assert_eq!(rcode::name(16), "BADVERS");
        assert_eq!(rcode::name(12), "RESERVED12");
        assert_eq!(opcode_name(5), "UPDATE");
        assert_eq!(opcode_name(9), "RESERVED9");
        for c in 0..11 {
            assert!(!rcode::name(c).starts_with("RESERVED"));
        }
        for c in [0, 1, 2, 4] {
            assert!(!opcode_name(c).starts_with("RESERVED"));
        }
    }

    #[test]
    fn message_round_trip() {
        let mut q = Message::query(Name::parse("example.com").unwrap(), RType::A, Class::IN);
        q.header.id = 0x1234;
        q.header.ad = true;
        q.edns = Some(Edns {
            dnssec_ok: true,
            options: vec![EdnsOption {
                code: option::NSID,
                data: vec![],
            }],
            ..Edns::default()
        });
        let b = q.to_bytes();
        let back = Message::from_bytes(&b).unwrap();
        assert_eq!(back, q);
        assert_eq!(back.counts(), [1, 0, 0, 1]);

        let mut r = back.clone();
        r.header.qr = true;
        r.answers.push(Record::new(
            Name::parse("example.com").unwrap(),
            300,
            RData::A("192.0.2.1".parse().unwrap()),
        ));
        r.answers.push(Record::new(
            Name::parse("example.com").unwrap(),
            300,
            RData::Ns(Name::parse("ns.example.com").unwrap()),
        ));
        r.set_rcode(rcode::BADVERS);
        let b = r.to_bytes();
        // The owner of the second answer is a pointer to the question.
        assert!(b.windows(2).any(|w| w == [0xc0, 12]));
        let back = Message::from_bytes(&b).unwrap();
        assert_eq!(back, r);
        assert_eq!(back.rcode(), rcode::BADVERS);
    }

    #[test]
    fn malformed_messages() {
        assert!(Message::from_bytes(&[0; 5]).is_err());
        // One question whose name runs past the end.
        let mut b = vec![0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 5, b'a'];
        assert!(Message::from_bytes(&b).is_err());
        // A pointer loop.
        b.truncate(12);
        b.extend([0xc0, 12, 0, 1, 0, 1]);
        assert!(Message::from_bytes(&b).is_err());
        // Bad label type.
        b.truncate(12);
        b.extend([0x80, 0, 0, 1, 0, 1]);
        assert!(Message::from_bytes(&b).is_err());
        // Record data longer than the message.
        let mut b = vec![0, 1, 0x80, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        b.extend([0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 9, 1]);
        assert!(Message::from_bytes(&b).is_err());
        // OPT in the answer section.
        let mut b = vec![0, 1, 0x80, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        b.extend([0, 0, 41, 4, 0, 0, 0, 0, 0, 0, 0]);
        assert!(Message::from_bytes(&b).is_err());
        // Short EDNS option.
        let mut b = vec![0, 1, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        b.extend([0, 0, 41, 4, 0, 0, 0, 0, 0, 0, 2, 0, 3]);
        assert!(Message::from_bytes(&b).is_err());
    }

    #[test]
    fn client_subnet() {
        let s = ClientSubnet::parse("192.0.2.77/24").unwrap();
        assert_eq!(s.to_bytes(), vec![0, 1, 24, 0, 192, 0, 2]);
        assert_eq!(
            ClientSubnet::from_bytes(&s.to_bytes())
                .unwrap()
                .addr
                .to_string(),
            "192.0.2.0"
        );
        let z = ClientSubnet::parse("0").unwrap();
        assert_eq!(z.to_bytes(), vec![0, 1, 0, 0]);
        let odd = ClientSubnet::parse("10.255.0.0/9").unwrap();
        assert_eq!(odd.to_bytes(), vec![0, 1, 9, 0, 10, 0x80]);
        let v6 = ClientSubnet::parse("2001:db8::/32").unwrap();
        assert_eq!(v6.to_bytes(), vec![0, 2, 32, 0, 0x20, 0x01, 0x0d, 0xb8]);
        assert_eq!(ClientSubnet::parse("10").unwrap().source_prefix, 32);
        assert_eq!(ClientSubnet::parse("1.2.3.4").unwrap().source_prefix, 32);
        assert!(ClientSubnet::parse("1.2.3.4/33").is_err());
        assert!(ClientSubnet::parse("nope").is_err());
        assert!(ClientSubnet::from_bytes(&[0, 3, 0, 0]).is_none());
        assert!(ClientSubnet::from_bytes(&[0]).is_none());
        let back = ClientSubnet::from_bytes(&v6.to_bytes()).unwrap();
        assert_eq!(back.addr.to_string(), "2001:db8::");
    }
}
