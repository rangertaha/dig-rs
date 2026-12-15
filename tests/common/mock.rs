//! A small authoritative and recursive DNS server for tests, over UDP and
//! TCP on loopback. Its data is fixed, so dig and dig-rs see the same
//! replies.
//!
//! 127.0.0.1 acts as a recursive server and as the root: with RD set it
//! answers everything; without RD it refers names under example.test to
//! ns1/ns2.example.test (127.0.0.2 and 127.0.0.3), which answer
//! authoritatively. The extra addresses are optional; +trace tests need them.
//!
//! Special names under example.test:
//! timeout (no reply), servfail, refused, tc (always truncated over UDP),
//! big (too large for 512 bytes), ede (REFUSED with an EDE option),
//! alias (CNAME to www).

#![allow(dead_code)]

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use dig_rs::codec::{base64_decode, hex_decode};
use dig_rs::rdata::{Dnskey, Ds, Loc, Naptr, Nsec3, Nsec3Param, RData, Rrsig, Soa, Svcb, Tlsa};
use dig_rs::wire::{Class, Edns, EdnsOption, Message, Name, RType, Record, option, rcode};

pub const SERVER_COOKIE: [u8; 16] = *b"mock-server-ck16";

fn n(s: &str) -> Name {
    Name::parse(s).unwrap()
}

fn rec(name: &str, ttl: u32, rd: RData) -> Record {
    Record::new(n(name), ttl, rd)
}

fn soa() -> Record {
    rec(
        "example.test",
        3600,
        RData::Soa(Soa {
            mname: n("ns1.example.test"),
            rname: n("hostmaster.example.test"),
            serial: 2026121501,
            refresh: 7200,
            retry: 3600,
            expire: 1209600,
            minimum: 30,
        }),
    )
}

fn key() -> Dnskey {
    Dnskey {
        flags: 257,
        protocol: 3,
        algorithm: 13,
        public_key: base64_decode(
            "mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ==",
        )
        .unwrap(),
    }
}

fn sig(covered: RType, labels: u8) -> RData {
    RData::Rrsig(Rrsig {
        type_covered: covered,
        algorithm: 13,
        labels,
        original_ttl: 300,
        expiration: 1_800_000_000,
        inception: 1_765_000_000,
        key_tag: 2371,
        signer: n("example.test"),
        signature: (0..64u8).collect(),
    })
}

/// The zone, as (owner, record) pairs.
pub fn zone() -> Vec<Record> {
    let ex = "example.test";
    let mut v = vec![
        soa(),
        rec(ex, 3600, RData::Ns(n("ns1.example.test"))),
        rec(ex, 3600, RData::Ns(n("ns2.example.test"))),
        rec(
            "ns1.example.test",
            3600,
            RData::A(Ipv4Addr::new(127, 0, 0, 2)),
        ),
        rec(
            "ns2.example.test",
            3600,
            RData::A(Ipv4Addr::new(127, 0, 0, 3)),
        ),
        rec(
            ex,
            300,
            RData::Mx {
                preference: 10,
                exchange: n("mail.example.test"),
            },
        ),
        rec(
            ex,
            300,
            RData::Mx {
                preference: 20,
                exchange: n("mail2.example.test"),
            },
        ),
        rec(ex, 300, RData::Txt(vec![b"v=spf1 -all".to_vec()])),
        rec(
            ex,
            300,
            RData::Txt(vec![
                b"quote \" and \\ slash".to_vec(),
                b"tab\there \xc3\xa9".to_vec(),
            ]),
        ),
        rec(ex, 300, RData::Spf(vec![b"v=spf1 -all".to_vec()])),
        rec(
            ex,
            300,
            RData::Caa {
                flags: 0,
                tag: b"issue".to_vec(),
                value: b"letsencrypt.org".to_vec(),
            },
        ),
        rec(
            ex,
            300,
            RData::Hinfo {
                cpu: b"PDP-11".to_vec(),
                os: b"UNIX".to_vec(),
            },
        ),
        rec(
            ex,
            300,
            RData::Rp {
                mbox: n("admin.example.test"),
                txt: n("info.example.test"),
            },
        ),
        rec(
            ex,
            300,
            RData::Afsdb {
                subtype: 1,
                hostname: n("afs.example.test"),
            },
        ),
        rec(
            ex,
            300,
            RData::Kx {
                preference: 5,
                exchanger: n("kx.example.test"),
            },
        ),
        rec(ex, 300, RData::Dnskey(key())),
        rec(
            ex,
            300,
            RData::Dnskey(Dnskey {
                flags: 256,
                ..key()
            }),
        ),
        rec(ex, 300, RData::Cdnskey(key())),
        rec(
            ex,
            300,
            RData::Ds(Ds {
                key_tag: 2371,
                algorithm: 13,
                digest_type: 2,
                digest: hex_decode(
                    "1F987CC6583E92DF0890718C42B5EE4E2D8C9F3ACFC2C7E5D8A0C1B5F2E3A4B6",
                )
                .unwrap(),
            }),
        ),
        rec(
            ex,
            300,
            RData::Cds(Ds {
                key_tag: 2371,
                algorithm: 13,
                digest_type: 1,
                digest: vec![0xab; 20],
            }),
        ),
        rec(
            ex,
            300,
            RData::Nsec {
                next: n("alias.example.test"),
                types: vec![
                    RType::A,
                    RType::NS,
                    RType::SOA,
                    RType::MX,
                    RType::TXT,
                    RType::RRSIG,
                    RType::NSEC,
                    RType::DNSKEY,
                    RType::CAA,
                ],
            },
        ),
        rec(
            ex,
            300,
            RData::Nsec3Param(Nsec3Param {
                hash_algorithm: 1,
                flags: 0,
                iterations: 0,
                salt: vec![],
            }),
        ),
        rec(
            "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom.example.test",
            300,
            RData::Nsec3(Nsec3 {
                hash_algorithm: 1,
                flags: 1,
                iterations: 0,
                salt: vec![0xca, 0xfe],
                next_hashed: (1..21u8).collect(),
                types: vec![RType::A, RType::RRSIG],
            }),
        ),
        rec(
            ex,
            300,
            RData::Sshfp {
                algorithm: 4,
                fp_type: 2,
                fingerprint: (0..32u8).collect(),
            },
        ),
        rec(ex, 300, RData::Openpgpkey((0..90u8).collect())),
        rec(
            ex,
            300,
            RData::Zonemd {
                serial: 2026121501,
                scheme: 1,
                hash_algorithm: 1,
                digest: (0..48u8).collect(),
            },
        ),
        rec(
            ex,
            300,
            RData::Csync {
                serial: 2026121501,
                flags: 3,
                types: vec![RType::A, RType::NS, RType::AAAA],
            },
        ),
        rec(
            ex,
            300,
            RData::Loc(Loc {
                version: 0,
                size: 0x33,
                horiz_pre: 0x33,
                vert_pre: 0x13,
                latitude: 0x8000_0000 + (37 * 3600 + 22 * 60 + 26) * 1000,
                longitude: 0x8000_0000 - (122 * 3600 + 60 + 47) * 1000,
                altitude: 10_003_000,
            }),
        ),
        rec(
            ex,
            300,
            RData::Https(Svcb {
                priority: 1,
                target: Name::root(),
                params: vec![
                    (1, b"\x02h3\x02h2".to_vec()),
                    (3, vec![0x01, 0xbb]),
                    (4, vec![192, 0, 2, 1, 192, 0, 2, 2]),
                    (6, hex_decode("20010db8000000000000000000000001").unwrap()),
                ],
            }),
        ),
        rec(
            ex,
            300,
            RData::Svcb(Svcb {
                priority: 0,
                target: n("svc.example.test"),
                params: vec![],
            }),
        ),
        rec(
            ex,
            300,
            RData::Unknown {
                rtype: RType(65534),
                data: vec![0x0a, 0, 0, 1, 0xff],
            },
        ),
        rec(
            ex,
            300,
            RData::Uri {
                priority: 10,
                weight: 1,
                target: b"https://www.example.test/".to_vec(),
            },
        ),
        rec(
            "_sip._udp.example.test",
            300,
            RData::Srv {
                priority: 0,
                weight: 5,
                port: 5060,
                target: n("sip.example.test"),
            },
        ),
        rec(
            ex,
            300,
            RData::Naptr(Naptr {
                order: 100,
                preference: 10,
                flags: b"S".to_vec(),
                services: b"SIP+D2U".to_vec(),
                regexp: b"".to_vec(),
                replacement: n("_sip._udp.example.test"),
            }),
        ),
        rec(
            "_443._tcp.www.example.test",
            300,
            RData::Tlsa(Tlsa {
                usage: 3,
                selector: 1,
                matching_type: 1,
                data: (0..32u8).collect(),
            }),
        ),
        rec(
            "smime.example.test",
            300,
            RData::Smimea(Tlsa {
                usage: 3,
                selector: 0,
                matching_type: 0,
                data: (0..40u8).collect(),
            }),
        ),
        rec(
            "www.example.test",
            300,
            RData::A(Ipv4Addr::new(192, 0, 2, 1)),
        ),
        rec(
            "www.example.test",
            300,
            RData::A(Ipv4Addr::new(192, 0, 2, 2)),
        ),
        rec(
            "www.example.test",
            300,
            RData::Aaaa("2001:db8::1".parse().unwrap()),
        ),
        rec("www.example.test", 300, sig(RType::A, 3)),
        rec(
            "alias.example.test",
            300,
            RData::Cname(n("www.example.test")),
        ),
        rec("old.example.test", 300, RData::Dname(n("example.test"))),
        rec(
            "zero.example.test",
            0,
            RData::A(Ipv4Addr::new(192, 0, 2, 9)),
        ),
        rec(
            "1.2.0.192.in-addr.arpa",
            3600,
            RData::Ptr(n("www.example.test")),
        ),
        rec(
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa",
            3600,
            RData::Ptr(n("www.example.test")),
        ),
        rec(
            "tc.example.test",
            300,
            RData::A(Ipv4Addr::new(192, 0, 2, 3)),
        ),
    ];
    for i in 0..40 {
        v.push(rec(
            "big.example.test",
            300,
            RData::Txt(vec![
                format!("record number {i:02} with some padding text").into_bytes(),
            ]),
        ));
    }
    let mut ch = Record::new(n("version.bind"), 0, RData::Txt(vec![b"mock 1.0".to_vec()]));
    ch.class = Class::CH;
    v.push(ch);
    v
}

/// The reply to `q` received on `local`.
pub fn answer(q: &Message, local: IpAddr, tcp: bool) -> Option<Message> {
    let mut r = Message {
        header: q.header.clone(),
        questions: q.questions.clone(),
        ..Message::default()
    };
    r.header.qr = true;
    r.header.ad = false;
    r.header.tc = false;
    r.header.ra = local == IpAddr::V4(Ipv4Addr::LOCALHOST);
    r.header.aa = false;
    r.header.z = false;
    let mut udp_limit = 512usize;
    if let Some(e) = &q.edns {
        udp_limit = (e.udp_size as usize).max(512);
        let mut re = Edns {
            udp_size: 1232,
            ..Edns::default()
        };
        re.dnssec_ok = e.dnssec_ok;
        for o in &e.options {
            match o.code {
                option::COOKIE if o.data.len() >= 8 => {
                    let mut c = o.data[..8].to_vec();
                    c.extend(SERVER_COOKIE);
                    re.options.push(EdnsOption {
                        code: option::COOKIE,
                        data: c,
                    });
                }
                option::NSID => re.options.push(EdnsOption {
                    code: option::NSID,
                    data: b"mock".to_vec(),
                }),
                option::CLIENT_SUBNET => {
                    let mut d = o.data.clone();
                    if d.len() >= 4 {
                        d[3] = d[2];
                    }
                    re.options.push(EdnsOption {
                        code: option::CLIENT_SUBNET,
                        data: d,
                    });
                }
                option::EXPIRE => re.options.push(EdnsOption {
                    code: option::EXPIRE,
                    data: 3600u32.to_be_bytes().to_vec(),
                }),
                _ => {}
            }
        }
        r.edns = Some(re);
        if e.version > 0 {
            r.set_rcode(rcode::BADVERS);
            return Some(r);
        }
    }
    if q.header.opcode != 0 {
        r.set_rcode(rcode::NOTIMP);
        return Some(r);
    }
    let Some(question) = q.questions.first() else {
        r.set_rcode(rcode::FORMERR);
        return Some(r);
    };
    let qname = question.name.to_lowercase().to_string();
    let ex = n("example.test");
    match qname.as_str() {
        "timeout.example.test." => return None,
        "servfail.example.test." => {
            r.set_rcode(rcode::SERVFAIL);
            return Some(r);
        }
        "refused.example.test." => {
            r.set_rcode(rcode::REFUSED);
            return Some(r);
        }
        "ede.example.test." => {
            r.set_rcode(rcode::REFUSED);
            if let Some(e) = r.edns.as_mut() {
                let mut d = 18u16.to_be_bytes().to_vec();
                d.extend(b"not for you");
                e.options.push(EdnsOption {
                    code: option::EDE,
                    data: d,
                });
            }
            return Some(r);
        }
        _ => {}
    }
    let root_server = local == IpAddr::V4(Ipv4Addr::LOCALHOST);
    if question.name.is_root() && question.qtype == RType::NS {
        r.header.aa = true;
        r.answers
            .push(rec(".", 518400, RData::Ns(n("a.root.test"))));
        r.additional
            .push(rec("a.root.test", 518400, RData::A(Ipv4Addr::LOCALHOST)));
        return Some(finish(r, q, tcp, udp_limit));
    }
    if root_server && !q.header.rd && question.name.is_subdomain_of(&ex) {
        // A referral from the root to example.test.
        let z = zone();
        r.authority.extend(
            z.iter()
                .filter(|x| x.name == ex && x.rtype == RType::NS)
                .cloned(),
        );
        r.additional.extend(
            z.iter()
                .filter(|x| x.name.label_count() == 3 && x.name.labels()[0].starts_with(b"ns"))
                .cloned(),
        );
        return Some(finish(r, q, tcp, udp_limit));
    }
    let data = zone();
    let mut name = question.name.clone();
    let mut chain = 0;
    loop {
        let here: Vec<&Record> = data
            .iter()
            .filter(|x| {
                x.name.eq_ignore_case(&name)
                    && (x.class == question.qclass || question.qclass == Class::ANY)
            })
            .collect();
        let want_sig = q.edns.as_ref().is_some_and(|e| e.dnssec_ok);
        let hits: Vec<Record> = here
            .iter()
            .filter(|x| {
                x.rtype == question.qtype
                    || question.qtype == RType::ANY
                    || (want_sig
                        && matches!(&x.rdata, RData::Rrsig(s) if s.type_covered == question.qtype))
            })
            .map(|x| (*x).clone())
            .collect();
        if !hits.is_empty() {
            r.answers.extend(hits);
            break;
        }
        if let Some(c) = here.iter().find(|x| x.rtype == RType::CNAME)
            && chain < 8
        {
            r.answers.push((*c).clone());
            if let RData::Cname(t) = &c.rdata {
                name = t.clone();
            }
            chain += 1;
            continue;
        }
        if r.answers.is_empty() {
            let exists = data.iter().any(|x| x.name.is_subdomain_of(&name));
            if question.name.is_subdomain_of(&ex) || question.name.to_string().ends_with("arpa.") {
                if !exists {
                    r.set_rcode(rcode::NXDOMAIN);
                }
                if question.name.is_subdomain_of(&ex) {
                    r.authority.push(soa());
                }
            } else if !exists {
                r.set_rcode(rcode::NXDOMAIN);
            }
        }
        break;
    }
    r.header.aa = question.name.is_subdomain_of(&ex) && (!root_server || q.header.rd);
    if question.qtype == RType::NS && !r.answers.is_empty() {
        let z = zone();
        r.additional.extend(
            z.iter()
                .filter(|x| {
                    x.name.label_count() == 3
                        && x.name.labels()[0].starts_with(b"ns")
                        && x.name.is_subdomain_of(&ex)
                })
                .cloned(),
        );
    }
    Some(finish(r, q, tcp, udp_limit))
}

fn finish(mut r: Message, q: &Message, tcp: bool, limit: usize) -> Message {
    let qname = q
        .questions
        .first()
        .map(|x| x.name.to_lowercase().to_string())
        .unwrap_or_default();
    if !tcp && (qname == "tc.example.test." || r.to_bytes().len() > limit) {
        r.header.tc = true;
        r.answers.clear();
        r.authority.clear();
        r.additional.clear();
    }
    r
}

/// A running mock server. Stops when dropped.
pub struct Mock {
    pub port: u16,
    /// True when 127.0.0.2 and 127.0.0.3 are served too.
    pub delegation: bool,
    stop: Arc<AtomicBool>,
}

impl Drop for Mock {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

fn serve_udp(sock: UdpSocket, stop: Arc<AtomicBool>) {
    sock.set_read_timeout(Some(Duration::from_millis(100))).ok();
    let local = sock
        .local_addr()
        .map(|a| a.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let mut buf = [0u8; 65535];
    while !stop.load(Ordering::SeqCst) {
        let Ok((len, from)) = sock.recv_from(&mut buf) else {
            continue;
        };
        let Ok(q) = Message::from_bytes(&buf[..len]) else {
            continue;
        };
        if let Some(r) = answer(&q, local, false) {
            let _ = sock.send_to(&r.to_bytes(), from);
        }
    }
}

fn serve_tcp_conn(mut s: TcpStream, local: IpAddr) {
    s.set_read_timeout(Some(Duration::from_secs(10))).ok();
    loop {
        let mut len = [0u8; 2];
        if s.read_exact(&mut len).is_err() {
            return;
        }
        let mut buf = vec![0u8; u16::from_be_bytes(len) as usize];
        if s.read_exact(&mut buf).is_err() {
            return;
        }
        let Ok(q) = Message::from_bytes(&buf) else {
            return;
        };
        match answer(&q, local, true) {
            Some(r) => {
                let b = r.to_bytes();
                let mut out = (b.len() as u16).to_be_bytes().to_vec();
                out.extend(b);
                if s.write_all(&out).is_err() {
                    return;
                }
            }
            // Hold the connection open without answering.
            None => thread::sleep(Duration::from_secs(10)),
        }
    }
}

fn serve_tcp(l: TcpListener, stop: Arc<AtomicBool>) {
    l.set_nonblocking(true).ok();
    let local = l
        .local_addr()
        .map(|a| a.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    while !stop.load(Ordering::SeqCst) {
        match l.accept() {
            Ok((s, _)) => {
                s.set_nonblocking(false).ok();
                thread::spawn(move || serve_tcp_conn(s, local));
            }
            Err(_) => thread::sleep(Duration::from_millis(10)),
        }
    }
}

/// Binds UDP and TCP on one free port on 127.0.0.1, and on 127.0.0.2 and
/// 127.0.0.3 when the system allows it.
pub fn start() -> Mock {
    for _ in 0..50 {
        let Ok(udp) = UdpSocket::bind("127.0.0.1:0") else {
            continue;
        };
        let port = udp.local_addr().unwrap().port();
        let Ok(tcp) = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], port))) else {
            continue;
        };
        let mut extra = Vec::new();
        for last in [2u8, 3] {
            let a = SocketAddr::from(([127, 0, 0, last], port));
            if let (Ok(u), Ok(t)) = (UdpSocket::bind(a), TcpListener::bind(a)) {
                extra.push((u, t));
            }
        }
        let delegation = extra.len() == 2;
        let stop = Arc::new(AtomicBool::new(false));
        for (u, t) in std::iter::once((udp, tcp)).chain(extra) {
            let s1 = stop.clone();
            let s2 = stop.clone();
            thread::spawn(move || serve_udp(u, s1));
            thread::spawn(move || serve_tcp(t, s2));
        }
        return Mock {
            port,
            delegation,
            stop,
        };
    }
    panic!("could not bind a mock DNS server");
}
