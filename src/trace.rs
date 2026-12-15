//! +trace (follow delegations down from the root) and +nssearch (ask every
//! authoritative server for the zone's SOA).

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use crate::args::{Global, Lookup, Opts};
use crate::client::Client;
use crate::dig::{Runner, Server, addr_text, build_query, message_text, short_text};
use crate::rdata::RData;
use crate::wire::{Message, Name, RType, Record};

/// Most delegations to follow before giving up.
const MAX_STEPS: usize = 32;

fn quiet_client(servers: &[Server], o: &Opts, g: &Global) -> Client {
    let mut c = Client::new(servers.iter().map(|s| s.addr).collect());
    c.options.timeout = Duration::from_secs(o.timeout as u64);
    c.options.tries = o.tries;
    c.options.tcp = o.tcp;
    c.options.bind = g.bind;
    c
}

/// Addresses for name servers: glue from `additional` first, then lookups
/// through the first servers for names without glue.
fn addresses(
    ns: &[Name],
    additional: &[Record],
    resolvers: &[Server],
    o: &Opts,
    g: &Global,
) -> Vec<Server> {
    let want = |ip: &IpAddr| match ip {
        IpAddr::V4(_) => !g.ipv6_only || g.ipv4_only,
        IpAddr::V6(_) => !g.ipv4_only || g.ipv6_only,
    };
    let mut out = Vec::new();
    for n in ns {
        let mut ips: Vec<IpAddr> = additional
            .iter()
            .filter(|r| r.name.eq_ignore_case(n))
            .filter_map(|r| match &r.rdata {
                RData::A(a) => Some(IpAddr::V4(*a)),
                RData::Aaaa(a) => Some(IpAddr::V6(*a)),
                _ => None,
            })
            .filter(want)
            .collect();
        if ips.is_empty() {
            ips = resolve_name(n, resolvers, o, g)
                .into_iter()
                .filter(want)
                .collect();
        }
        // IPv4 first, as most hosts can reach it.
        ips.sort_by_key(|ip| ip.is_ipv6());
        for ip in ips {
            out.push(Server {
                addr: SocketAddr::new(ip, g.port),
                label: n.to_string().trim_end_matches('.').to_string(),
            });
        }
    }
    out
}

/// A and AAAA addresses of `name`, asked of `resolvers` with recursion.
pub fn resolve_name(name: &Name, resolvers: &[Server], o: &Opts, g: &Global) -> Vec<IpAddr> {
    let client = quiet_client(resolvers, o, g);
    let mut out = Vec::new();
    let types: &[RType] = if g.ipv4_only {
        &[RType::A]
    } else if g.ipv6_only {
        &[RType::AAAA]
    } else {
        &[RType::A, RType::AAAA]
    };
    for &t in types {
        if let Ok(r) = client.lookup(name, t) {
            for rec in &r.message.answers {
                match &rec.rdata {
                    RData::A(a) => out.push(IpAddr::V4(*a)),
                    RData::Aaaa(a) => out.push(IpAddr::V6(*a)),
                    _ => {}
                }
            }
        }
    }
    out
}

fn ns_of(recs: &[Record], owner: Option<&Name>) -> Vec<Name> {
    recs.iter()
        .filter(|r| owner.is_none_or(|o| r.name.eq_ignore_case(o)))
        .filter_map(|r| match &r.rdata {
            RData::Ns(n) => Some(n.clone()),
            _ => None,
        })
        .collect()
}

/// A referral: the NS records in the authority section for a zone below
/// `zone` that contains `name`.
fn referral(m: &Message, name: &Name, zone: &Name) -> Option<(Name, Vec<Name>)> {
    if !m.answers.is_empty() {
        return None;
    }
    let cut = m.authority.iter().find(|r| {
        r.rtype == RType::NS
            && name.is_subdomain_of(&r.name)
            && r.name.is_subdomain_of(zone)
            && !r.name.eq_ignore_case(zone)
    })?;
    let owner = cut.name.clone();
    let ns = ns_of(&m.authority, Some(&owner));
    Some((owner, ns))
}

fn print_step(
    r: &mut Runner<'_>,
    m: &Message,
    o: &Opts,
    size: usize,
    from: &Server,
    ms: Duration,
    g: &Global,
) -> io::Result<()> {
    let mut o = o.clone();
    o.question = false;
    r.write(&message_text(m, &o, false, None))?;
    let t = if g.usec {
        format!("{} usec", ms.as_micros())
    } else {
        format!("{} ms", ms.as_millis())
    };
    r.write(&format!(
        ";; Received {size} bytes from {}({}) in {t}\n\n",
        addr_text(&from.addr),
        from.label
    ))
}

/// Runs a +trace lookup. Returns false when a step got no reply.
pub fn trace(
    r: &mut Runner<'_>,
    l: &Lookup,
    g: &Global,
    name: &Name,
    servers: &[Server],
) -> io::Result<bool> {
    let o = &l.opts;
    // The root servers, from the first server.
    let mut root = l.clone();
    root.rtype = Some(RType::NS);
    root.class = Some(l.qclass());
    root.opts.recurse = true;
    let q = build_query(&root, &Name::root());
    let Some((resp, label)) = r.send(&q, servers, o, g, ".", None)? else {
        return Ok(false);
    };
    let first = Server {
        addr: resp.server,
        label,
    };
    print_step(r, &resp.message, o, resp.size, &first, resp.elapsed, g)?;
    let mut ns = ns_of(&resp.message.answers, Some(&Name::root()));
    let mut glue = resp.message.additional.clone();
    let mut zone = Name::root();
    for _ in 0..MAX_STEPS {
        if ns.is_empty() {
            r.write(";; no name servers to follow\n")?;
            return Ok(false);
        }
        let targets = addresses(&ns, &glue, servers, o, g);
        if targets.is_empty() {
            r.write(&format!(
                ";; couldn't get address for '{}': not found\n",
                ns[0]
            ))?;
            return Ok(false);
        }
        let q = build_query(l, name);
        let Some((resp, label)) = r.send(&q, &targets, o, g, &l.name, None)? else {
            return Ok(false);
        };
        let from = Server {
            addr: resp.server,
            label,
        };
        print_step(r, &resp.message, o, resp.size, &from, resp.elapsed, g)?;
        match referral(&resp.message, name, &zone) {
            Some((cut, next)) => {
                zone = cut;
                ns = next;
                glue = resp.message.additional.clone();
            }
            None => return Ok(true),
        }
    }
    r.write(";; too many delegations\n")?;
    Ok(false)
}

/// Runs a +nssearch lookup: the zone's NS set from the first servers, then
/// the SOA from each of them without recursion.
pub fn nssearch(
    r: &mut Runner<'_>,
    l: &Lookup,
    g: &Global,
    name: &Name,
    servers: &[Server],
) -> io::Result<()> {
    let o = &l.opts;
    let mut ns_lookup = l.clone();
    ns_lookup.rtype = Some(RType::NS);
    ns_lookup.opts.recurse = true;
    let q = build_query(&ns_lookup, name);
    let Some((resp, _)) = r.send(&q, servers, o, g, &l.name, None)? else {
        return Ok(());
    };
    let ns = ns_of(&resp.message.answers, Some(name));
    if ns.is_empty() {
        r.write(&format!(";; {name} has no NS records\n"))?;
        return Ok(());
    }
    let targets = addresses(&ns, &resp.message.additional, servers, o, g);
    let mut soa = l.clone();
    soa.rtype = Some(RType::SOA);
    soa.opts.recurse = false;
    for t in targets {
        let q = build_query(&soa, name);
        let c = quiet_client(std::slice::from_ref(&t), o, g);
        match c.query(&q) {
            Ok(resp) => {
                let mut m = resp.message.clone();
                m.answers.retain(|a| a.rtype == RType::SOA);
                if m.answers.is_empty() {
                    r.write(&format!(
                        ";; {} is not authoritative for {name}\n",
                        t.addr.ip()
                    ))?;
                }
                r.write(&short_text(&m, o, &resp.server, resp.elapsed, g.usec))?;
            }
            Err(e) => r.write(&format!(
                ";; communications error to {}: {e}\n",
                addr_text(&t.addr)
            ))?,
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::Class;

    fn n(s: &str) -> Name {
        Name::parse(s).unwrap()
    }

    #[test]
    fn referrals() {
        let mut m = Message::query(n("www.example.com"), RType::A, Class::IN);
        m.authority
            .push(Record::new(n("com"), 1, RData::Ns(n("a.gtld"))));
        m.authority
            .push(Record::new(n("com"), 1, RData::Ns(n("b.gtld"))));
        let (cut, ns) = referral(&m, &n("www.example.com"), &Name::root()).unwrap();
        assert_eq!(cut, n("com"));
        assert_eq!(ns.len(), 2);
        // Not below the current zone: no progress, so not a referral.
        assert!(referral(&m, &n("www.example.com"), &n("com")).is_none());
        m.answers.push(Record::new(
            n("www.example.com"),
            1,
            RData::A("192.0.2.1".parse().unwrap()),
        ));
        assert!(referral(&m, &n("www.example.com"), &Name::root()).is_none());
    }

    #[test]
    fn glue_addresses() {
        let g = Global {
            port: 5300,
            ..Global::default()
        };
        let glue = vec![
            Record::new(n("ns1.test"), 1, RData::Aaaa("::1".parse().unwrap())),
            Record::new(n("ns1.test"), 1, RData::A("127.0.0.1".parse().unwrap())),
            Record::new(n("other.test"), 1, RData::A("127.0.0.9".parse().unwrap())),
        ];
        let s = addresses(&[n("ns1.test")], &glue, &[], &Opts::default(), &g);
        assert_eq!(s.len(), 2);
        assert_eq!(s[0].addr, "127.0.0.1:5300".parse().unwrap());
        assert_eq!(s[0].label, "ns1.test");
        let g6 = Global {
            ipv6_only: true,
            ..g
        };
        assert_eq!(
            addresses(&[n("ns1.test")], &glue, &[], &Opts::default(), &g6).len(),
            1
        );
    }
}
