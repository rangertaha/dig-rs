//! Record data for the common record types, including the DNSSEC ones.
//! Types without their own variant are kept as raw bytes.

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::Error;
use crate::wire::{Name, RType, Reader, Result, Writer};

/// SOA record data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Soa {
    pub mname: Name,
    pub rname: Name,
    pub serial: u32,
    pub refresh: u32,
    pub retry: u32,
    pub expire: u32,
    pub minimum: u32,
}

/// DS and CDS record data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ds {
    pub key_tag: u16,
    pub algorithm: u8,
    pub digest_type: u8,
    pub digest: Vec<u8>,
}

/// DNSKEY and CDNSKEY record data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dnskey {
    pub flags: u16,
    pub protocol: u8,
    pub algorithm: u8,
    pub public_key: Vec<u8>,
}

impl Dnskey {
    /// The key tag (RFC 4034 appendix B).
    pub fn key_tag(&self) -> u16 {
        let mut w = Writer::default();
        RData::Dnskey(self.clone()).encode(&mut w);
        let data = w.buf;
        if self.algorithm == 1 {
            let n = data.len();
            if n < 4 {
                return 0;
            }
            return u16::from_be_bytes([data[n - 3], data[n - 2]]);
        }
        let mut ac: u32 = 0;
        for (i, &b) in data.iter().enumerate() {
            ac += if i & 1 == 1 {
                b as u32
            } else {
                (b as u32) << 8
            };
        }
        ac += (ac >> 16) & 0xffff;
        (ac & 0xffff) as u16
    }
}

/// RRSIG record data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rrsig {
    pub type_covered: RType,
    pub algorithm: u8,
    pub labels: u8,
    pub original_ttl: u32,
    pub expiration: u32,
    pub inception: u32,
    pub key_tag: u16,
    pub signer: Name,
    pub signature: Vec<u8>,
}

/// NSEC3 record data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Nsec3 {
    pub hash_algorithm: u8,
    pub flags: u8,
    pub iterations: u16,
    pub salt: Vec<u8>,
    pub next_hashed: Vec<u8>,
    pub types: Vec<RType>,
}

/// NSEC3PARAM record data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Nsec3Param {
    pub hash_algorithm: u8,
    pub flags: u8,
    pub iterations: u16,
    pub salt: Vec<u8>,
}

/// TLSA and SMIMEA record data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tlsa {
    pub usage: u8,
    pub selector: u8,
    pub matching_type: u8,
    pub data: Vec<u8>,
}

/// SVCB and HTTPS record data (RFC 9460). Parameters are kept raw, in wire
/// order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Svcb {
    pub priority: u16,
    pub target: Name,
    pub params: Vec<(u16, Vec<u8>)>,
}

/// LOC record data (RFC 1876), in its wire encoding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Loc {
    pub version: u8,
    pub size: u8,
    pub horiz_pre: u8,
    pub vert_pre: u8,
    pub latitude: u32,
    pub longitude: u32,
    pub altitude: u32,
}

/// NAPTR record data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Naptr {
    pub order: u16,
    pub preference: u16,
    pub flags: Vec<u8>,
    pub services: Vec<u8>,
    pub regexp: Vec<u8>,
    pub replacement: Name,
}

/// Record data, by type.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub enum RData {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Ns(Name),
    Cname(Name),
    Ptr(Name),
    Dname(Name),
    Mx {
        preference: u16,
        exchange: Name,
    },
    Kx {
        preference: u16,
        exchanger: Name,
    },
    Soa(Soa),
    Txt(Vec<Vec<u8>>),
    Spf(Vec<Vec<u8>>),
    Hinfo {
        cpu: Vec<u8>,
        os: Vec<u8>,
    },
    Rp {
        mbox: Name,
        txt: Name,
    },
    Afsdb {
        subtype: u16,
        hostname: Name,
    },
    Srv {
        priority: u16,
        weight: u16,
        port: u16,
        target: Name,
    },
    Naptr(Naptr),
    Caa {
        flags: u8,
        tag: Vec<u8>,
        value: Vec<u8>,
    },
    Ds(Ds),
    Cds(Ds),
    Dnskey(Dnskey),
    Cdnskey(Dnskey),
    Rrsig(Rrsig),
    Nsec {
        next: Name,
        types: Vec<RType>,
    },
    Nsec3(Nsec3),
    Nsec3Param(Nsec3Param),
    Tlsa(Tlsa),
    Smimea(Tlsa),
    Sshfp {
        algorithm: u8,
        fp_type: u8,
        fingerprint: Vec<u8>,
    },
    Uri {
        priority: u16,
        weight: u16,
        target: Vec<u8>,
    },
    Openpgpkey(Vec<u8>),
    Svcb(Svcb),
    Https(Svcb),
    Loc(Loc),
    Zonemd {
        serial: u32,
        scheme: u8,
        hash_algorithm: u8,
        digest: Vec<u8>,
    },
    Csync {
        serial: u32,
        flags: u16,
        types: Vec<RType>,
    },
    /// Any other type, as raw bytes.
    Unknown {
        rtype: RType,
        data: Vec<u8>,
    },
}

fn bad(t: RType) -> Error {
    Error::Malformed(format!("bad {t} record data"))
}

fn char_string(r: &mut Reader<'_>) -> Result<Vec<u8>> {
    let n = r.u8()? as usize;
    Ok(r.bytes(n)?.to_vec())
}

fn put_char_string(w: &mut Writer, s: &[u8]) {
    let s = &s[..s.len().min(255)];
    w.buf.push(s.len() as u8);
    w.buf.extend(s);
}

/// Decodes an NSEC-style type bitmap.
pub fn decode_type_bitmap(data: &[u8]) -> Option<Vec<RType>> {
    let mut types = Vec::new();
    let mut i = 0;
    let mut last_window = None;
    while i < data.len() {
        let window = *data.get(i)?;
        let len = *data.get(i + 1)? as usize;
        if len == 0 || len > 32 || last_window.is_some_and(|w| w >= window) {
            return None;
        }
        last_window = Some(window);
        let bits = data.get(i + 2..i + 2 + len)?;
        for (j, &b) in bits.iter().enumerate() {
            for k in 0..8 {
                if b & (0x80 >> k) != 0 {
                    types.push(RType((window as u16) << 8 | (j * 8 + k) as u16));
                }
            }
        }
        i += 2 + len;
    }
    Some(types)
}

/// Encodes a type bitmap for NSEC, NSEC3 and CSYNC.
pub fn encode_type_bitmap(types: &[RType]) -> Vec<u8> {
    let mut sorted: Vec<u16> = types.iter().map(|t| t.0).collect();
    sorted.sort_unstable();
    sorted.dedup();
    let mut out = Vec::new();
    let mut i = 0;
    while i < sorted.len() {
        let window = (sorted[i] >> 8) as u8;
        let mut bits = [0u8; 32];
        let mut len = 0;
        while i < sorted.len() && (sorted[i] >> 8) as u8 == window {
            let low = (sorted[i] & 0xff) as usize;
            bits[low / 8] |= 0x80 >> (low % 8);
            len = low / 8 + 1;
            i += 1;
        }
        out.push(window);
        out.push(len as u8);
        out.extend(&bits[..len]);
    }
    out
}

impl RData {
    /// The record type this data belongs to.
    pub fn rtype(&self) -> RType {
        match self {
            RData::A(_) => RType::A,
            RData::Aaaa(_) => RType::AAAA,
            RData::Ns(_) => RType::NS,
            RData::Cname(_) => RType::CNAME,
            RData::Ptr(_) => RType::PTR,
            RData::Dname(_) => RType::DNAME,
            RData::Mx { .. } => RType::MX,
            RData::Kx { .. } => RType::KX,
            RData::Soa(_) => RType::SOA,
            RData::Txt(_) => RType::TXT,
            RData::Spf(_) => RType::SPF,
            RData::Hinfo { .. } => RType::HINFO,
            RData::Rp { .. } => RType::RP,
            RData::Afsdb { .. } => RType::AFSDB,
            RData::Srv { .. } => RType::SRV,
            RData::Naptr(_) => RType::NAPTR,
            RData::Caa { .. } => RType::CAA,
            RData::Ds(_) => RType::DS,
            RData::Cds(_) => RType::CDS,
            RData::Dnskey(_) => RType::DNSKEY,
            RData::Cdnskey(_) => RType::CDNSKEY,
            RData::Rrsig(_) => RType::RRSIG,
            RData::Nsec { .. } => RType::NSEC,
            RData::Nsec3(_) => RType::NSEC3,
            RData::Nsec3Param(_) => RType::NSEC3PARAM,
            RData::Tlsa(_) => RType::TLSA,
            RData::Smimea(_) => RType::SMIMEA,
            RData::Sshfp { .. } => RType::SSHFP,
            RData::Uri { .. } => RType::URI,
            RData::Openpgpkey(_) => RType::OPENPGPKEY,
            RData::Svcb(_) => RType::SVCB,
            RData::Https(_) => RType::HTTPS,
            RData::Loc(_) => RType::LOC,
            RData::Zonemd { .. } => RType::ZONEMD,
            RData::Csync { .. } => RType::CSYNC,
            RData::Unknown { rtype, .. } => *rtype,
        }
    }

    /// The data as raw bytes, without name compression.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::default();
        self.encode_with(&mut w, false);
        w.buf
    }

    /// Decodes record data of type `t` at `msg[start..start + len]`. Names
    /// may point back into the rest of `msg`.
    pub fn decode(t: RType, msg: &[u8], start: usize, len: usize) -> Result<RData> {
        let end = start + len;
        let mut r = Reader {
            buf: &msg[..end],
            pos: start,
        };
        let rest = |r: &mut Reader<'_>| -> Result<Vec<u8>> {
            let n = end - r.pos;
            Ok(r.bytes(n)?.to_vec())
        };
        let rd = match t {
            RType::A => {
                let b = r.bytes(4)?;
                RData::A(Ipv4Addr::new(b[0], b[1], b[2], b[3]))
            }
            RType::AAAA => {
                let b: [u8; 16] = r.bytes(16)?.try_into().map_err(|_| bad(t))?;
                RData::Aaaa(Ipv6Addr::from(b))
            }
            RType::NS => RData::Ns(r.name()?),
            RType::CNAME => RData::Cname(r.name()?),
            RType::PTR => RData::Ptr(r.name()?),
            RType::DNAME => RData::Dname(r.name()?),
            RType::MX => RData::Mx {
                preference: r.u16()?,
                exchange: r.name()?,
            },
            RType::KX => RData::Kx {
                preference: r.u16()?,
                exchanger: r.name()?,
            },
            RType::SOA => RData::Soa(Soa {
                mname: r.name()?,
                rname: r.name()?,
                serial: r.u32()?,
                refresh: r.u32()?,
                retry: r.u32()?,
                expire: r.u32()?,
                minimum: r.u32()?,
            }),
            RType::TXT | RType::SPF => {
                let mut strings = Vec::new();
                while r.pos < end {
                    strings.push(char_string(&mut r)?);
                }
                if strings.is_empty() {
                    return Err(bad(t));
                }
                if t == RType::TXT {
                    RData::Txt(strings)
                } else {
                    RData::Spf(strings)
                }
            }
            RType::HINFO => RData::Hinfo {
                cpu: char_string(&mut r)?,
                os: char_string(&mut r)?,
            },
            RType::RP => RData::Rp {
                mbox: r.name()?,
                txt: r.name()?,
            },
            RType::AFSDB => RData::Afsdb {
                subtype: r.u16()?,
                hostname: r.name()?,
            },
            RType::SRV => RData::Srv {
                priority: r.u16()?,
                weight: r.u16()?,
                port: r.u16()?,
                target: r.name()?,
            },
            RType::NAPTR => RData::Naptr(Naptr {
                order: r.u16()?,
                preference: r.u16()?,
                flags: char_string(&mut r)?,
                services: char_string(&mut r)?,
                regexp: char_string(&mut r)?,
                replacement: r.name()?,
            }),
            RType::CAA => {
                let flags = r.u8()?;
                let tag = char_string(&mut r)?;
                if tag.is_empty() {
                    return Err(bad(t));
                }
                RData::Caa {
                    flags,
                    tag,
                    value: rest(&mut r)?,
                }
            }
            RType::DS | RType::CDS => {
                let ds = Ds {
                    key_tag: r.u16()?,
                    algorithm: r.u8()?,
                    digest_type: r.u8()?,
                    digest: rest(&mut r)?,
                };
                if t == RType::DS {
                    RData::Ds(ds)
                } else {
                    RData::Cds(ds)
                }
            }
            RType::DNSKEY | RType::CDNSKEY => {
                let k = Dnskey {
                    flags: r.u16()?,
                    protocol: r.u8()?,
                    algorithm: r.u8()?,
                    public_key: rest(&mut r)?,
                };
                if t == RType::DNSKEY {
                    RData::Dnskey(k)
                } else {
                    RData::Cdnskey(k)
                }
            }
            RType::RRSIG => RData::Rrsig(Rrsig {
                type_covered: RType(r.u16()?),
                algorithm: r.u8()?,
                labels: r.u8()?,
                original_ttl: r.u32()?,
                expiration: r.u32()?,
                inception: r.u32()?,
                key_tag: r.u16()?,
                signer: r.name()?,
                signature: rest(&mut r)?,
            }),
            RType::NSEC => {
                let next = r.name()?;
                let types = decode_type_bitmap(&rest(&mut r)?).ok_or_else(|| bad(t))?;
                RData::Nsec { next, types }
            }
            RType::NSEC3 => {
                let hash_algorithm = r.u8()?;
                let flags = r.u8()?;
                let iterations = r.u16()?;
                let salt = char_string(&mut r)?;
                let next_hashed = char_string(&mut r)?;
                let types = decode_type_bitmap(&rest(&mut r)?).ok_or_else(|| bad(t))?;
                RData::Nsec3(Nsec3 {
                    hash_algorithm,
                    flags,
                    iterations,
                    salt,
                    next_hashed,
                    types,
                })
            }
            RType::NSEC3PARAM => RData::Nsec3Param(Nsec3Param {
                hash_algorithm: r.u8()?,
                flags: r.u8()?,
                iterations: r.u16()?,
                salt: char_string(&mut r)?,
            }),
            RType::TLSA | RType::SMIMEA => {
                let x = Tlsa {
                    usage: r.u8()?,
                    selector: r.u8()?,
                    matching_type: r.u8()?,
                    data: rest(&mut r)?,
                };
                if t == RType::TLSA {
                    RData::Tlsa(x)
                } else {
                    RData::Smimea(x)
                }
            }
            RType::SSHFP => RData::Sshfp {
                algorithm: r.u8()?,
                fp_type: r.u8()?,
                fingerprint: rest(&mut r)?,
            },
            RType::URI => RData::Uri {
                priority: r.u16()?,
                weight: r.u16()?,
                target: rest(&mut r)?,
            },
            RType::OPENPGPKEY => RData::Openpgpkey(rest(&mut r)?),
            RType::SVCB | RType::HTTPS => {
                let priority = r.u16()?;
                let target = r.name()?;
                let mut params = Vec::new();
                while r.pos < end {
                    let key = r.u16()?;
                    let n = r.u16()? as usize;
                    params.push((key, r.bytes(n)?.to_vec()));
                }
                let s = Svcb {
                    priority,
                    target,
                    params,
                };
                if t == RType::SVCB {
                    RData::Svcb(s)
                } else {
                    RData::Https(s)
                }
            }
            RType::LOC => {
                let version = r.u8()?;
                if version != 0 {
                    // Other versions have no defined layout; keep them raw.
                    r.pos = start;
                    return Ok(RData::Unknown {
                        rtype: t,
                        data: rest(&mut r)?,
                    });
                }
                RData::Loc(Loc {
                    version,
                    size: r.u8()?,
                    horiz_pre: r.u8()?,
                    vert_pre: r.u8()?,
                    latitude: r.u32()?,
                    longitude: r.u32()?,
                    altitude: r.u32()?,
                })
            }
            RType::ZONEMD => RData::Zonemd {
                serial: r.u32()?,
                scheme: r.u8()?,
                hash_algorithm: r.u8()?,
                digest: rest(&mut r)?,
            },
            RType::CSYNC => {
                let serial = r.u32()?;
                let flags = r.u16()?;
                let types = decode_type_bitmap(&rest(&mut r)?).ok_or_else(|| bad(t))?;
                RData::Csync {
                    serial,
                    flags,
                    types,
                }
            }
            _ => RData::Unknown {
                rtype: t,
                data: rest(&mut r)?,
            },
        };
        if r.pos != end {
            return Err(bad(t));
        }
        Ok(rd)
    }

    pub(crate) fn encode(&self, w: &mut Writer) {
        self.encode_with(w, true)
    }

    fn encode_with(&self, w: &mut Writer, compress: bool) {
        match self {
            RData::A(a) => w.buf.extend(a.octets()),
            RData::Aaaa(a) => w.buf.extend(a.octets()),
            RData::Ns(n) | RData::Cname(n) | RData::Ptr(n) => w.name(n, compress),
            RData::Dname(n) => w.name(n, false),
            RData::Mx {
                preference,
                exchange,
            } => {
                w.u16(*preference);
                w.name(exchange, compress);
            }
            RData::Kx {
                preference,
                exchanger,
            } => {
                w.u16(*preference);
                w.name(exchanger, false);
            }
            RData::Soa(s) => {
                w.name(&s.mname, compress);
                w.name(&s.rname, compress);
                for v in [s.serial, s.refresh, s.retry, s.expire, s.minimum] {
                    w.u32(v);
                }
            }
            RData::Txt(strings) | RData::Spf(strings) => {
                for s in strings {
                    put_char_string(w, s);
                }
            }
            RData::Hinfo { cpu, os } => {
                put_char_string(w, cpu);
                put_char_string(w, os);
            }
            RData::Rp { mbox, txt } => {
                w.name(mbox, false);
                w.name(txt, false);
            }
            RData::Afsdb { subtype, hostname } => {
                w.u16(*subtype);
                w.name(hostname, false);
            }
            RData::Srv {
                priority,
                weight,
                port,
                target,
            } => {
                w.u16(*priority);
                w.u16(*weight);
                w.u16(*port);
                w.name(target, false);
            }
            RData::Naptr(n) => {
                w.u16(n.order);
                w.u16(n.preference);
                put_char_string(w, &n.flags);
                put_char_string(w, &n.services);
                put_char_string(w, &n.regexp);
                w.name(&n.replacement, false);
            }
            RData::Caa { flags, tag, value } => {
                w.buf.push(*flags);
                put_char_string(w, tag);
                w.buf.extend(value);
            }
            RData::Ds(d) | RData::Cds(d) => {
                w.u16(d.key_tag);
                w.buf.push(d.algorithm);
                w.buf.push(d.digest_type);
                w.buf.extend(&d.digest);
            }
            RData::Dnskey(k) | RData::Cdnskey(k) => {
                w.u16(k.flags);
                w.buf.push(k.protocol);
                w.buf.push(k.algorithm);
                w.buf.extend(&k.public_key);
            }
            RData::Rrsig(s) => {
                w.u16(s.type_covered.0);
                w.buf.push(s.algorithm);
                w.buf.push(s.labels);
                w.u32(s.original_ttl);
                w.u32(s.expiration);
                w.u32(s.inception);
                w.u16(s.key_tag);
                w.name(&s.signer, false);
                w.buf.extend(&s.signature);
            }
            RData::Nsec { next, types } => {
                w.name(next, false);
                w.buf.extend(encode_type_bitmap(types));
            }
            RData::Nsec3(n) => {
                w.buf.push(n.hash_algorithm);
                w.buf.push(n.flags);
                w.u16(n.iterations);
                put_char_string(w, &n.salt);
                put_char_string(w, &n.next_hashed);
                w.buf.extend(encode_type_bitmap(&n.types));
            }
            RData::Nsec3Param(n) => {
                w.buf.push(n.hash_algorithm);
                w.buf.push(n.flags);
                w.u16(n.iterations);
                put_char_string(w, &n.salt);
            }
            RData::Tlsa(t) | RData::Smimea(t) => {
                w.buf.extend([t.usage, t.selector, t.matching_type]);
                w.buf.extend(&t.data);
            }
            RData::Sshfp {
                algorithm,
                fp_type,
                fingerprint,
            } => {
                w.buf.extend([*algorithm, *fp_type]);
                w.buf.extend(fingerprint);
            }
            RData::Uri {
                priority,
                weight,
                target,
            } => {
                w.u16(*priority);
                w.u16(*weight);
                w.buf.extend(target);
            }
            RData::Openpgpkey(k) => w.buf.extend(k),
            RData::Svcb(s) | RData::Https(s) => {
                w.u16(s.priority);
                w.name(&s.target, false);
                for (k, v) in &s.params {
                    w.u16(*k);
                    w.u16(v.len() as u16);
                    w.buf.extend(v);
                }
            }
            RData::Loc(l) => {
                w.buf.extend([l.version, l.size, l.horiz_pre, l.vert_pre]);
                w.u32(l.latitude);
                w.u32(l.longitude);
                w.u32(l.altitude);
            }
            RData::Zonemd {
                serial,
                scheme,
                hash_algorithm,
                digest,
            } => {
                w.u32(*serial);
                w.buf.extend([*scheme, *hash_algorithm]);
                w.buf.extend(digest);
            }
            RData::Csync {
                serial,
                flags,
                types,
            } => {
                w.u32(*serial);
                w.u16(*flags);
                w.buf.extend(encode_type_bitmap(types));
            }
            RData::Unknown { data, .. } => w.buf.extend(data),
        }
    }
}

#[cfg(test)]
pub(crate) fn tests_samples() -> Vec<RData> {
    tests::samples()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::base64_decode;

    fn n(s: &str) -> Name {
        Name::parse(s).unwrap()
    }

    pub(crate) fn samples() -> Vec<RData> {
        vec![
            RData::A("192.0.2.1".parse().unwrap()),
            RData::Aaaa("2001:db8::1".parse().unwrap()),
            RData::Ns(n("ns1.example.com")),
            RData::Cname(n("www.example.com")),
            RData::Ptr(n("host.example.com")),
            RData::Dname(n("example.net")),
            RData::Mx { preference: 10, exchange: n("mail.example.com") },
            RData::Kx { preference: 5, exchanger: n("kx.example.com") },
            RData::Soa(Soa {
                mname: n("ns1.example.com"),
                rname: n("hostmaster.example.com"),
                serial: 2026121501,
                refresh: 7200,
                retry: 3600,
                expire: 1209600,
                minimum: 300,
            }),
            RData::Txt(vec![b"v=spf1 -all".to_vec(), b"quote\" back\\ \x01".to_vec()]),
            RData::Spf(vec![b"v=spf1 -all".to_vec()]),
            RData::Hinfo { cpu: b"PDP-11".to_vec(), os: b"UNIX".to_vec() },
            RData::Rp { mbox: n("admin.example.com"), txt: n("txt.example.com") },
            RData::Afsdb { subtype: 1, hostname: n("afs.example.com") },
            RData::Srv { priority: 0, weight: 5, port: 5060, target: n("sip.example.com") },
            RData::Naptr(Naptr {
                order: 100,
                preference: 10,
                flags: b"S".to_vec(),
                services: b"SIP+D2U".to_vec(),
                regexp: b"".to_vec(),
                replacement: n("_sip._udp.example.com"),
            }),
            RData::Caa { flags: 0, tag: b"issue".to_vec(), value: b"letsencrypt.org".to_vec() },
            RData::Ds(Ds { key_tag: 2371, algorithm: 13, digest_type: 2, digest: vec![0xab; 32] }),
            RData::Cds(Ds { key_tag: 1, algorithm: 8, digest_type: 1, digest: vec![0x12; 20] }),
            RData::Dnskey(Dnskey {
                flags: 257,
                protocol: 3,
                algorithm: 13,
                public_key: base64_decode(
                    "mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ==",
                )
                .unwrap(),
            }),
            RData::Cdnskey(Dnskey { flags: 0, protocol: 3, algorithm: 0, public_key: vec![0] }),
            RData::Rrsig(Rrsig {
                type_covered: RType::A,
                algorithm: 13,
                labels: 2,
                original_ttl: 300,
                expiration: 1_800_000_000,
                inception: 1_700_000_000,
                key_tag: 2371,
                signer: n("example.com"),
                signature: vec![7; 64],
            }),
            RData::Nsec { next: n("b.example.com"), types: vec![RType::A, RType::RRSIG, RType::NSEC, RType::CAA] },
            RData::Nsec3(Nsec3 {
                hash_algorithm: 1,
                flags: 1,
                iterations: 0,
                salt: vec![],
                next_hashed: vec![0x55; 20],
                types: vec![RType::NS, RType::DS, RType::RRSIG],
            }),
            RData::Nsec3Param(Nsec3Param { hash_algorithm: 1, flags: 0, iterations: 10, salt: vec![0xaa, 0xbb] }),
            RData::Tlsa(Tlsa { usage: 3, selector: 1, matching_type: 1, data: vec![0x01; 32] }),
            RData::Smimea(Tlsa { usage: 3, selector: 0, matching_type: 0, data: vec![0x02; 4] }),
            RData::Sshfp { algorithm: 4, fp_type: 2, fingerprint: vec![0xfe; 32] },
            RData::Uri { priority: 10, weight: 1, target: b"https://example.com/".to_vec() },
            RData::Openpgpkey(vec![1, 2, 3, 4, 5]),
            RData::Svcb(Svcb { priority: 0, target: n("svc.example.com"), params: vec![] }),
            RData::Https(Svcb {
                priority: 1,
                target: Name::root(),
                params: vec![
                    (1, b"\x02h3\x02h2".to_vec()),
                    (3, vec![0x01, 0xbb]),
                    (4, vec![192, 0, 2, 1, 192, 0, 2, 2]),
                ],
            }),
            RData::Loc(Loc {
                version: 0,
                size: 0x12,
                horiz_pre: 0x16,
                vert_pre: 0x13,
                latitude: 2_282_284_648,
                longitude: 1_708_169_648,
                altitude: 10_003_000,
            }),
            RData::Zonemd { serial: 2026121501, scheme: 1, hash_algorithm: 1, digest: vec![0x0f; 48] },
            RData::Csync { serial: 66, flags: 3, types: vec![RType::A, RType::NS, RType::AAAA] },
            RData::Unknown { rtype: RType(65534), data: vec![0x0a, 0, 0, 1] },
        ]
    }

    #[test]
    fn round_trip_all_types() {
        for rd in samples() {
            let bytes = rd.to_bytes();
            let back = RData::decode(rd.rtype(), &bytes, 0, bytes.len()).unwrap();
            assert_eq!(back, rd, "{}", rd.rtype());
        }
    }

    #[test]
    fn bad_rdata() {
        assert!(RData::decode(RType::A, &[1, 2, 3], 0, 3).is_err());
        assert!(RData::decode(RType::A, &[1, 2, 3, 4, 5], 0, 5).is_err());
        assert!(RData::decode(RType::TXT, &[], 0, 0).is_err());
        assert!(RData::decode(RType::CAA, &[0, 0], 0, 2).is_err());
        assert!(RData::decode(RType::NSEC, &[0, 0, 0], 0, 3).is_err());
        assert!(RData::decode(RType::AAAA, &[0; 4], 0, 4).is_err());
        // LOC version 1 is kept raw.
        let rd = RData::decode(RType::LOC, &[1, 2, 3], 0, 3).unwrap();
        assert_eq!(
            rd,
            RData::Unknown {
                rtype: RType::LOC,
                data: vec![1, 2, 3]
            }
        );
    }

    #[test]
    fn type_bitmaps() {
        let types = vec![RType::A, RType::MX, RType::CAA, RType(1234)];
        let bm = encode_type_bitmap(&types);
        assert_eq!(decode_type_bitmap(&bm).unwrap(), types);
        assert!(decode_type_bitmap(&[0, 0]).is_none());
        assert!(decode_type_bitmap(&[0, 1]).is_none());
        assert!(decode_type_bitmap(&[1, 1, 0x40, 0, 1, 0x40]).is_none());
        assert_eq!(decode_type_bitmap(&[]).unwrap(), vec![]);
    }

    #[test]
    fn key_tags() {
        let RData::Dnskey(k) = &samples()[19] else {
            panic!()
        };
        assert_eq!(k.key_tag(), 2371);
        let rsamd5 = Dnskey {
            flags: 256,
            protocol: 3,
            algorithm: 1,
            public_key: vec![1, 2, 3, 4, 5],
        };
        assert_eq!(rsamd5.key_tag(), 0x0304);
    }
}
