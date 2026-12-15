//! Runs parsed lookups and prints the replies the way dig does.

use std::io::{self, BufRead, Write};
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::time::Duration;

use crate::Error;
use crate::args::{Config, Global, Lookup, Opts, parse_batch_line};
use crate::client::{self, Client, Event, Response, Transport};
use crate::codec::hex_lower;
use crate::text::{self, Style};
use crate::wire::{
    ClientSubnet, Edns, EdnsOption, Message, Name, Record, opcode_name, option, rcode,
};

/// Exit status: a bad command line.
pub const EXIT_USAGE: i32 = 1;
/// Exit status: the batch file could not be opened.
pub const EXIT_BATCH: i32 = 8;
/// Exit status: no reply.
pub const EXIT_NO_REPLY: i32 = 9;
/// Exit status: an internal error, such as a server name that does not
/// resolve.
pub const EXIT_INTERNAL: i32 = 10;

/// A server to query: its address and the text it was given as.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Server {
    pub addr: SocketAddr,
    pub label: String,
}

/// `addr#port` as dig prints addresses.
pub fn addr_text(a: &SocketAddr) -> String {
    format!("{}#{}", a.ip(), a.port())
}

/// Resolves server names to addresses, keeping only the families allowed
/// by -4 and -6. A name that does not resolve is an error.
pub fn resolve_servers(names: &[String], g: &Global) -> Result<Vec<Server>, String> {
    let mut out = Vec::new();
    for name in names {
        let addrs: Vec<SocketAddr> = match name.parse::<IpAddr>() {
            Ok(ip) => vec![SocketAddr::new(ip, g.port)],
            Err(_) => (name.as_str(), g.port)
                .to_socket_addrs()
                .map_err(|_| format!("couldn't get address for '{name}': not found"))?
                .collect(),
        };
        for addr in addrs {
            let ok = match addr.ip() {
                IpAddr::V4(_) => !g.ipv6_only || g.ipv4_only,
                IpAddr::V6(_) => !g.ipv4_only || g.ipv6_only,
            };
            if ok && !out.iter().any(|s: &Server| s.addr == addr) {
                out.push(Server {
                    addr,
                    label: name.clone(),
                });
            }
        }
    }
    if out.is_empty() {
        return Err(format!(
            "couldn't get address for '{}': not found",
            names.join(" ")
        ));
    }
    Ok(out)
}

/// Builds the query message for a lookup.
pub fn build_query(l: &Lookup, name: &Name) -> Message {
    let o = &l.opts;
    let mut q = Message::query(name.clone(), l.qtype(), l.qclass());
    q.header.id = o.qid.unwrap_or_else(client::random_id);
    q.header.rd = o.recurse;
    q.header.aa = o.aa;
    q.header.ad = o.ad;
    q.header.cd = o.cd;
    q.header.ra = o.ra;
    q.header.tc = o.tc;
    q.header.z = o.z;
    q.header.opcode = o.opcode;
    if o.header_only {
        q.questions.clear();
    }
    let want_edns =
        o.edns.is_some() || o.dnssec || o.nsid || o.subnet.is_some() || !o.ednsopts.is_empty();
    if want_edns {
        let mut e = Edns {
            udp_size: o.bufsize,
            version: o.edns.unwrap_or(0),
            dnssec_ok: o.dnssec,
            z: o.edns_flags,
            ..Edns::default()
        };
        if o.nsid {
            e.options.push(EdnsOption {
                code: option::NSID,
                data: vec![],
            });
        }
        if let Some(s) = &o.subnet {
            e.options.push(EdnsOption {
                code: option::CLIENT_SUBNET,
                data: s.to_bytes(),
            });
        }
        if o.cookie {
            let c = o.cookie_value.clone().unwrap_or_else(client::client_cookie);
            e.options.push(EdnsOption {
                code: option::COOKIE,
                data: c,
            });
        }
        if o.expire {
            e.options.push(EdnsOption {
                code: option::EXPIRE,
                data: vec![],
            });
        }
        if o.keepalive {
            e.options.push(EdnsOption {
                code: option::TCP_KEEPALIVE,
                data: vec![],
            });
        }
        e.options.extend(o.ednsopts.iter().cloned());
        q.edns = Some(e);
    }
    q
}

/// The text of an Extended DNS Error code (RFC 8914).
pub fn ede_text(code: u16) -> Option<&'static str> {
    const T: [&str; 31] = [
        "Other",
        "Unsupported DNSKEY Algorithm",
        "Unsupported DS Digest Type",
        "Stale Answer",
        "Forged Answer",
        "DNSSEC Indeterminate",
        "DNSSEC Bogus",
        "Signature Expired",
        "Signature Not Yet Valid",
        "DNSKEY Missing",
        "RRSIGs Missing",
        "No Zone Key Bit Set",
        "NSEC Missing",
        "Cached Error",
        "Not Ready",
        "Blocked",
        "Censored",
        "Filtered",
        "Prohibited",
        "Stale NXDOMAIN Answer",
        "Not Authoritative",
        "Not Supported",
        "No Reachable Authority",
        "Network Error",
        "Invalid Data",
        "Signature Expired before Valid",
        "Too Early",
        "Unsupported NSEC3 Iterations Value",
        "Unable to conform to policy",
        "Synthesized",
        "Invalid Query Type",
    ];
    T.get(code as usize).copied()
}

fn hex_spaced(d: &[u8]) -> String {
    d.iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}

fn printable(d: &[u8]) -> String {
    d.iter()
        .map(|&b| {
            if (0x20..0x7f).contains(&b) {
                b as char
            } else {
                '.'
            }
        })
        .collect()
}

/// One EDNS option as dig prints it in the OPT pseudosection, without the
/// leading `; `.
pub fn option_text(o: &EdnsOption, sent_cookie: Option<&[u8]>) -> String {
    let d = &o.data;
    match o.code {
        option::NSID if d.is_empty() => "NSID:".into(),
        option::NSID => format!("NSID: {} (\"{}\")", hex_spaced(d), printable(d)),
        option::COOKIE => {
            let status = match sent_cookie {
                Some(c) if d.len() >= 8 && d[..8] == c[..c.len().min(8)] => {
                    if d.len() > 8 {
                        " (good)"
                    } else {
                        " (echoed)"
                    }
                }
                Some(_) => " (bad)",
                None => "",
            };
            format!("COOKIE: {}{status}", hex_lower(d))
        }
        option::CLIENT_SUBNET => match ClientSubnet::from_bytes(d) {
            Some(s) => format!(
                "CLIENT-SUBNET: {}/{}/{}",
                s.addr, s.source_prefix, s.scope_prefix
            ),
            None => format!("CLIENT-SUBNET: {}", hex_spaced(d)),
        },
        option::EXPIRE if d.len() == 4 => {
            let v = u32::from_be_bytes([d[0], d[1], d[2], d[3]]);
            format!("EXPIRE: {v} ({})", text::duration(v, true))
        }
        option::EXPIRE => "EXPIRE:".into(),
        option::TCP_KEEPALIVE if d.len() == 2 => {
            let v = u16::from_be_bytes([d[0], d[1]]);
            format!("TCP-KEEPALIVE: {}.{} secs", v / 10, v % 10)
        }
        option::TCP_KEEPALIVE => "TCP-KEEPALIVE:".into(),
        option::PADDING => format!("PADDING: ({} bytes)", d.len()),
        option::EDE if d.len() >= 2 => {
            let code = u16::from_be_bytes([d[0], d[1]]);
            let mut s = format!("EDE: {code}");
            if let Some(t) = ede_text(code) {
                s.push_str(&format!(" ({t})"));
            }
            if d.len() > 2 {
                s.push_str(&format!(": ({})", String::from_utf8_lossy(&d[2..])));
            }
            s
        }
        code => {
            let name = match code {
                option::LLQ => "LLQ".to_string(),
                option::DAU => "DAU".to_string(),
                option::DHU => "DHU".to_string(),
                option::N3U => "N3U".to_string(),
                option::CHAIN => "CHAIN".to_string(),
                option::KEY_TAG => "KEY-TAG".to_string(),
                option::CLIENT_TAG => "CLIENT-TAG".to_string(),
                option::SERVER_TAG => "SERVER-TAG".to_string(),
                option::REPORT_CHANNEL => "REPORT-CHANNEL".to_string(),
                option::ZONEVERSION => "ZONEVERSION".to_string(),
                n => format!("OPT={n}"),
            };
            if d.is_empty() {
                format!("{name}:")
            } else {
                format!("{name}: {} (\"{}\")", hex_spaced(d), printable(d))
            }
        }
    }
}

fn flags_text(m: &Message) -> String {
    let h = &m.header;
    let mut s = String::new();
    for (on, name) in [
        (h.qr, "qr"),
        (h.aa, "aa"),
        (h.tc, "tc"),
        (h.rd, "rd"),
        (h.ra, "ra"),
        (h.ad, "ad"),
        (h.cd, "cd"),
    ] {
        if on {
            s.push(' ');
            s.push_str(name);
        }
    }
    if h.z {
        s.push_str("; MBZ: 0x4");
    }
    s
}

/// Prints a message (a reply, or the query for +qr) the way dig does,
/// apart from the statistics footer. `sent_cookie` is the client cookie of
/// the query, to check the one in the reply.
pub fn message_text(m: &Message, o: &Opts, is_query: bool, sent_cookie: Option<&[u8]>) -> String {
    let style = o.style();
    let mut s = String::new();
    if o.comments {
        s.push_str(if is_query {
            ";; Sending:\n"
        } else {
            ";; Got answer:\n"
        });
        s.push_str(&format!(
            ";; ->>HEADER<<- opcode: {}, status: {}, id: {}\n",
            opcode_name(m.header.opcode),
            rcode::name(m.rcode()),
            m.header.id
        ));
        let c = m.counts();
        s.push_str(&format!(
            ";; flags:{}; QUERY: {}, ANSWER: {}, AUTHORITY: {}, ADDITIONAL: {}\n",
            flags_text(m),
            c[0],
            c[1],
            c[2],
            c[3]
        ));
        if !is_query && m.header.rd && !m.header.ra {
            s.push_str(";; WARNING: recursion requested but not available\n");
        }
        if !is_query
            && o.edns.is_some()
            && m.edns.is_none()
            && (m.rcode() == rcode::FORMERR || m.rcode() == rcode::NOTIMP)
        {
            s.push_str(&format!(
                "\n;; WARNING: EDNS query returned status {} - retry with '+noedns'\n",
                rcode::name(m.rcode())
            ));
        }
        s.push('\n');
        if let Some(e) = &m.edns {
            s.push_str(";; OPT PSEUDOSECTION:\n");
            s.push_str(&format!("; EDNS: version: {}, flags:", e.version));
            if e.dnssec_ok {
                s.push_str(" do");
            }
            if e.z != 0 {
                s.push_str(&format!("; MBZ: 0x{:04x}", e.z));
            }
            s.push_str(&format!("; udp: {}\n", e.udp_size));
            let sent = if is_query { None } else { sent_cookie };
            for opt in &e.options {
                s.push_str(&format!("; {}\n", option_text(opt, sent)));
            }
        }
    }
    if o.question && !m.questions.is_empty() {
        if o.comments {
            s.push_str(";; QUESTION SECTION:\n");
        }
        for q in &m.questions {
            s.push_str(&text::question(q, &style));
            s.push('\n');
        }
        if o.comments {
            s.push('\n');
        }
    }
    for (show, name, recs) in [
        (o.answer, "ANSWER", &m.answers),
        (o.authority, "AUTHORITY", &m.authority),
        (o.additional, "ADDITIONAL", &m.additional),
    ] {
        if !show || recs.is_empty() {
            continue;
        }
        if o.comments {
            s.push_str(&format!(";; {name} SECTION:\n"));
        }
        for r in recs.iter() {
            s.push_str(&text::record(r, &style));
            s.push('\n');
        }
        if o.comments {
            s.push('\n');
        }
    }
    s
}

/// One line per answer record for +short: the record data, the type in
/// front for +trace and +nssearch, and the server with +identify.
pub fn short_text(
    m: &Message,
    o: &Opts,
    from: &SocketAddr,
    elapsed: Duration,
    usec: bool,
) -> String {
    let style = Style {
        multiline: false,
        ..o.style()
    };
    let mut s = String::new();
    for r in &m.answers {
        if o.nssearch {
            s.push_str(&format!("{} ", r.rtype));
        }
        s.push_str(&text::rdata(&r.rdata, &style));
        if o.identify {
            s.push_str(&format!(
                " from server {} in {}.",
                from.ip(),
                time_text(elapsed, usec)
            ));
        }
        s.push('\n');
    }
    s
}

fn time_text(d: Duration, usec: bool) -> String {
    if usec {
        format!("{} usec", d.as_micros())
    } else {
        format!("{} ms", d.as_millis())
    }
}

/// The local time as dig prints it after `;; WHEN:`.
pub fn when_now() -> String {
    #[cfg(unix)]
    {
        // SAFETY: time() and localtime_r() fill the structs passed in, and
        // strftime() writes at most buf.len() bytes.
        unsafe {
            let t = libc::time(std::ptr::null_mut());
            let mut tm: libc::tm = std::mem::zeroed();
            if !libc::localtime_r(&t, &mut tm).is_null() {
                let mut buf = [0u8; 128];
                let fmt = c"%a %b %d %H:%M:%S %Z %Y";
                let n = libc::strftime(buf.as_mut_ptr().cast(), buf.len(), fmt.as_ptr(), &tm);
                if n > 0 {
                    return String::from_utf8_lossy(&buf[..n]).into_owned();
                }
            }
        }
    }
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let ts = text::timestamp(secs as u32);
    format!(
        "{}-{}-{} {}:{}:{} UTC",
        &ts[..4],
        &ts[4..6],
        &ts[6..8],
        &ts[8..10],
        &ts[10..12],
        &ts[12..]
    )
}

/// The statistics footer.
pub fn stats_text(r: &Response, label: &str, usec: bool, when: &str) -> String {
    let t = if usec {
        format!("{} usec", r.elapsed.as_micros())
    } else {
        format!("{} msec", r.elapsed.as_millis())
    };
    format!(
        ";; Query time: {t}\n;; SERVER: {}({label}) ({})\n;; WHEN: {when}\n;; MSG SIZE  rcvd: {}\n\n",
        addr_text(&r.server),
        r.transport,
        r.size
    )
}

/// Runs lookups and writes dig's output.
pub struct Runner<'a> {
    pub out: &'a mut dyn Write,
    pub err: &'a mut dyn Write,
    /// The arguments as typed, for the header comment.
    pub cmdline: String,
    /// Program name and version for the header comment.
    pub version: String,
    /// Servers to use when a lookup names none (from resolv.conf).
    pub default_servers: Vec<String>,
    header_done: bool,
    /// The worst exit status so far.
    pub exit: i32,
}

impl<'a> Runner<'a> {
    pub fn new(
        out: &'a mut dyn Write,
        err: &'a mut dyn Write,
        cmdline: String,
        default_servers: Vec<String>,
    ) -> Self {
        Runner {
            out,
            err,
            cmdline,
            version: format!("dig-rs {}", env!("CARGO_PKG_VERSION")),
            default_servers,
            header_done: false,
            exit: 0,
        }
    }

    /// Runs the command line's lookups, then the batch file's, and returns
    /// the exit status.
    pub fn run(&mut self, config: &mut Config) -> io::Result<i32> {
        for w in &config.warnings {
            writeln!(self.err, "{w}")?;
        }
        let lookups = std::mem::take(&mut config.lookups);
        let batch_only = lookups.is_empty();
        for l in &lookups {
            self.lookup(l, &config.global)?;
        }
        if let Some(path) = config.global.batch.clone() {
            let reader: Box<dyn BufRead> = if path == "-" {
                Box::new(io::BufReader::new(io::stdin()))
            } else {
                match std::fs::File::open(&path) {
                    Ok(f) => Box::new(io::BufReader::new(f)),
                    Err(e) => {
                        let msg = e.to_string();
                        let msg = msg.split(" (os error").next().unwrap_or(&msg).to_string();
                        writeln!(self.err, "{path}: {msg}")?;
                        writeln!(self.err, "dig-rs: couldn't open specified batch file")?;
                        return Ok(EXIT_BATCH);
                    }
                }
            };
            for line in reader.lines() {
                let line = line?;
                let before = config.warnings.len();
                let lookups = match parse_batch_line(&line, config) {
                    Ok(l) => l,
                    Err(e) => {
                        writeln!(self.err, "{e}")?;
                        self.exit = self.exit.max(EXIT_USAGE);
                        continue;
                    }
                };
                if batch_only && !self.header_done {
                    // The header comment shows the first batch line.
                    self.cmdline = line.trim().to_string();
                }
                for w in &config.warnings[before..] {
                    writeln!(self.err, "{w}")?;
                }
                for l in &lookups {
                    self.lookup(l, &config.global)?;
                }
            }
        }
        Ok(self.exit)
    }

    fn header(&mut self, g: &Global, found: Option<usize>) -> io::Result<()> {
        if self.header_done {
            return Ok(());
        }
        self.header_done = true;
        if g.cmd && !g.short && !g.json {
            write!(
                self.out,
                "\n; <<>> {} <<>> {}\n",
                self.version, self.cmdline
            )?;
            if let Some(n) = found {
                writeln!(
                    self.out,
                    "; ({n} server{} found)",
                    if n == 1 { "" } else { "s" }
                )?;
            }
            writeln!(self.out, ";; global options: +cmd")?;
        }
        Ok(())
    }

    /// Runs one lookup and prints its result.
    pub fn lookup(&mut self, l: &Lookup, g: &Global) -> io::Result<()> {
        let given = !l.servers.is_empty();
        let names = if given {
            l.servers.clone()
        } else {
            self.default_servers.clone()
        };
        let servers = match resolve_servers(&names, g) {
            Ok(s) => s,
            Err(e) => {
                writeln!(self.err, "dig-rs: {e}")?;
                self.exit = self.exit.max(EXIT_INTERNAL);
                return Ok(());
            }
        };
        let name = match Name::parse(&l.name) {
            Ok(n) => n,
            Err(e) => {
                writeln!(self.err, "dig-rs: '{}' is not a legal name ({e})", l.name)?;
                self.exit = self.exit.max(EXIT_INTERNAL);
                return Ok(());
            }
        };
        let found = given.then_some(servers.len());
        if l.opts.trace {
            self.header(g, found)?;
            let ok = crate::trace::trace(self, l, g, &name, &servers)?;
            if !ok {
                self.exit = self.exit.max(EXIT_NO_REPLY);
            }
            return Ok(());
        }
        if l.opts.nssearch {
            self.header(g, found)?;
            crate::trace::nssearch(self, l, g, &name, &servers)?;
            return Ok(());
        }
        let mut query = build_query(l, &name);
        let sent_cookie = query
            .edns
            .as_ref()
            .and_then(|e| e.option(option::COOKIE))
            .map(<[u8]>::to_vec);
        if l.opts.qr && !g.json {
            self.header(g, found)?;
            let mut o = l.opts.clone();
            o.comments = true;
            write!(self.out, "{}", message_text(&query, &o, true, None))?;
            writeln!(self.out, ";; QUERY SIZE: {}\n", query.to_bytes().len())?;
        }
        let mut reply = self.send(&query, &servers, &l.opts, g, &l.name, found)?;
        // On BADVERS, dig retries with the version the server offers.
        while let Some((r, _)) = &reply {
            let (Some(qe), Some(re)) = (query.edns.as_ref(), r.message.edns.as_ref()) else {
                break;
            };
            if r.message.rcode() != rcode::BADVERS || re.version >= qe.version {
                break;
            }
            let v = re.version;
            writeln!(self.out, ";; BADVERS, retrying with EDNS version {v}.")?;
            if let Some(e) = query.edns.as_mut() {
                e.version = v;
            }
            reply = self.send(&query, &servers, &l.opts, g, &l.name, found)?;
        }
        match reply {
            Some((r, label)) => {
                if g.json {
                    let v = crate::json::response(&query, &r, &label);
                    writeln!(
                        self.out,
                        "{}",
                        serde_json::to_string_pretty(&v).unwrap_or_default()
                    )?;
                } else {
                    self.print_reply(&r, &label, l, g, sent_cookie.as_deref(), found)?;
                }
            }
            None => {
                self.exit = self.exit.max(EXIT_NO_REPLY);
            }
        }
        Ok(())
    }

    /// Sends `query` to each server in turn and returns the first reply,
    /// printing dig's error lines on the way. `None` when nothing answered.
    pub fn send(
        &mut self,
        query: &Message,
        servers: &[Server],
        o: &Opts,
        g: &Global,
        qname: &str,
        found: Option<usize>,
    ) -> io::Result<Option<(Response, String)>> {
        let mut client = Client::new(servers.iter().map(|s| s.addr).collect());
        // dig sends ANY queries over TCP.
        let any = query
            .questions
            .first()
            .is_some_and(|q| q.qtype == crate::wire::RType::ANY);
        client.options.tcp = o.tcp || any;
        client.options.ignore_tc = o.ignore_tc;
        client.options.timeout = Duration::from_secs(o.timeout as u64);
        client.options.tries = o.tries;
        client.options.bind = g.bind;
        client.options.next_on_servfail = !o.fail;
        let mut lines: Vec<(bool, String)> = Vec::new();
        let label_of = |a: &SocketAddr| {
            servers
                .iter()
                .find(|s| s.addr == *a)
                .map(|s| s.label.clone())
                .unwrap_or_default()
        };
        let result = client.query_with(query, &mut |ev| match ev {
            Event::Failed {
                server,
                transport: Transport::Tcp,
                error,
            } => {
                lines.push((
                    false,
                    format!(
                        ";; Connection to {}({}) for {qname} failed: {error}.",
                        addr_text(server),
                        label_of(server)
                    ),
                ));
                lines.push((false, ";; no servers could be reached".into()));
            }
            Event::Failed { server, error, .. } => lines.push((
                true,
                format!(";; communications error to {}: {error}", addr_text(server)),
            )),
            Event::Truncated { .. } => {
                lines.push((false, ";; Truncated, retrying in TCP mode.".into()))
            }
        });
        let mut udp_failed = false;
        let tcp_last = lines
            .last()
            .is_some_and(|(udp, l)| !udp && l.starts_with(";; no servers"));
        for (udp, line) in &lines {
            udp_failed |= *udp;
            if g.json {
                writeln!(self.err, "{line}")?;
            } else {
                writeln!(self.out, "{line}")?;
            }
        }
        match result {
            Ok(r) => {
                let label = label_of(&r.server);
                Ok(Some((r, label)))
            }
            Err(Error::ServFail(r)) => {
                let label = label_of(&r.server);
                Ok(Some((*r, label)))
            }
            Err(e) => {
                if g.json {
                    let v = serde_json::json!({ "query": crate::json::question(query), "error": e.to_string() });
                    writeln!(
                        self.out,
                        "{}",
                        serde_json::to_string_pretty(&v).unwrap_or_default()
                    )?;
                    return Ok(None);
                }
                if tcp_last {
                    return Ok(None);
                }
                if udp_failed || !o.tcp {
                    self.header(g, found)?;
                }
                if !matches!(e, Error::Timeout | Error::Io(_) | Error::NoServers) {
                    writeln!(self.out, ";; Got bad packet: {e}")?;
                }
                writeln!(self.out, ";; no servers could be reached")?;
                Ok(None)
            }
        }
    }

    fn print_reply(
        &mut self,
        r: &Response,
        label: &str,
        l: &Lookup,
        g: &Global,
        sent_cookie: Option<&[u8]>,
        found: Option<usize>,
    ) -> io::Result<()> {
        self.header(g, found)?;
        let o = &l.opts;
        if g.short {
            write!(
                self.out,
                "{}",
                short_text(&r.message, o, &r.server, r.elapsed, g.usec)
            )?;
            return Ok(());
        }
        write!(
            self.out,
            "{}",
            message_text(&r.message, o, false, sent_cookie)
        )?;
        if o.stats {
            write!(self.out, "{}", stats_text(r, label, g.usec, &when_now()))?;
        } else if o.identify {
            writeln!(
                self.out,
                ";; Received {} bytes from {}({label}) in {}\n",
                r.size,
                addr_text(&r.server),
                time_text(r.elapsed, g.usec)
            )?;
        }
        Ok(())
    }

    /// Writes text to the output stream.
    pub fn write(&mut self, s: &str) -> io::Result<()> {
        self.out.write_all(s.as_bytes())
    }
}

/// Records of one section with the given style, one per line.
pub fn records_text(recs: &[Record], style: &Style) -> String {
    recs.iter().map(|r| text::record(r, style) + "\n").collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::args::Opts;
    use crate::rdata::RData;
    use crate::wire::{Class, RType};

    fn reply() -> Message {
        let mut q = Message::query(Name::parse("example.com").unwrap(), RType::A, Class::IN);
        q.header.id = 7;
        q.header.qr = true;
        q.edns = Some(Edns {
            udp_size: 512,
            ..Edns::default()
        });
        q.answers.push(Record::new(
            Name::parse("example.com").unwrap(),
            60,
            RData::A("192.0.2.1".parse().unwrap()),
        ));
        q
    }

    #[test]
    fn reply_text() {
        let t = message_text(&reply(), &Opts::default(), false, None);
        assert_eq!(
            t,
            ";; Got answer:\n;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 7\n\
             ;; flags: qr rd; QUERY: 1, ANSWER: 1, AUTHORITY: 0, ADDITIONAL: 1\n\
             ;; WARNING: recursion requested but not available\n\n\
             ;; OPT PSEUDOSECTION:\n; EDNS: version: 0, flags:; udp: 512\n\
             ;; QUESTION SECTION:\n;example.com.\t\t\tIN\tA\n\n\
             ;; ANSWER SECTION:\nexample.com.\t\t60\tIN\tA\t192.0.2.1\n\n"
        );
        let o = Opts {
            comments: false,
            question: false,
            ..Opts::default()
        };
        assert_eq!(
            message_text(&reply(), &o, false, None),
            "example.com.\t\t60\tIN\tA\t192.0.2.1\n"
        );
    }

    #[test]
    fn short_lines() {
        let from: SocketAddr = "192.0.2.53:53".parse().unwrap();
        let o = Opts {
            identify: true,
            ..Opts::default()
        };
        let s = short_text(&reply(), &o, &from, Duration::from_millis(3), false);
        assert_eq!(s, "192.0.2.1 from server 192.0.2.53 in 3 ms.\n");
        let o = Opts {
            nssearch: true,
            ..Opts::default()
        };
        assert_eq!(
            short_text(&reply(), &o, &from, Duration::ZERO, true),
            "A 192.0.2.1\n"
        );
    }

    #[test]
    fn option_texts() {
        let o = |code, data: &[u8]| {
            option_text(
                &EdnsOption {
                    code,
                    data: data.to_vec(),
                },
                None,
            )
        };
        assert_eq!(o(option::NSID, b"ns1"), "NSID: 6e 73 31 (\"ns1\")");
        assert_eq!(
            o(option::CLIENT_SUBNET, &[0, 1, 24, 0, 192, 0, 2]),
            "CLIENT-SUBNET: 192.0.2.0/24/0"
        );
        assert_eq!(o(option::CLIENT_SUBNET, &[0, 9]), "CLIENT-SUBNET: 00 09");
        assert_eq!(
            o(option::EXPIRE, &[0, 0, 0x0e, 0x10]),
            "EXPIRE: 3600 (1 hour)"
        );
        assert_eq!(o(option::EXPIRE, &[]), "EXPIRE:");
        assert_eq!(
            o(option::TCP_KEEPALIVE, &[0, 25]),
            "TCP-KEEPALIVE: 2.5 secs"
        );
        assert_eq!(o(option::TCP_KEEPALIVE, &[]), "TCP-KEEPALIVE:");
        assert_eq!(o(option::PADDING, &[0; 4]), "PADDING: (4 bytes)");
        assert_eq!(o(option::EDE, &[0, 18]), "EDE: 18 (Prohibited)");
        assert_eq!(o(option::EDE, &[0, 99, b'x']), "EDE: 99: (x)");
        assert_eq!(o(65001, &[1, b'a']), "OPT=65001: 01 61 (\".a\")");
        assert_eq!(o(option::DAU, &[]), "DAU:");
        for c in [1, 6, 7, 13, 14, 16, 17, 18, 19] {
            assert!(!o(c, &[]).starts_with("OPT="));
        }
        let c = EdnsOption {
            code: option::COOKIE,
            data: vec![1; 24],
        };
        assert!(option_text(&c, Some(&[1; 8])).ends_with("(good)"));
        let c = EdnsOption {
            code: option::COOKIE,
            data: vec![1; 8],
        };
        assert!(option_text(&c, Some(&[1; 8])).ends_with("(echoed)"));
        assert!(option_text(&c, Some(&[2; 8])).ends_with("(bad)"));
        assert!(option_text(&c, None).ends_with("0101"));
        assert_eq!(ede_text(30), Some("Invalid Query Type"));
        assert_eq!(ede_text(31), None);
    }

    #[test]
    fn queries() {
        let a: Vec<String> = "+dnssec +nsid +subnet=10.0.0.0/8 +expire +keepalive +ednsopt=65001:00 +noad +cd +aa +qid=5 +header-only x"
            .split_whitespace()
            .map(String::from)
            .collect();
        let crate::args::Action::Run(c) = crate::args::parse(&a).unwrap() else {
            panic!()
        };
        let q = build_query(&c.lookups[0], &Name::parse("x").unwrap());
        assert_eq!(q.header.id, 5);
        assert!(q.questions.is_empty() && q.header.cd && q.header.aa && !q.header.ad);
        let e = q.edns.unwrap();
        assert!(e.dnssec_ok);
        assert_eq!(e.options.len(), 6);
        let a: Vec<String> = vec!["+noedns".into(), "x".into()];
        let crate::args::Action::Run(c) = crate::args::parse(&a).unwrap() else {
            panic!()
        };
        assert!(build_query(&c.lookups[0], &Name::root()).edns.is_none());
    }

    #[test]
    fn servers() {
        let g = Global {
            port: 5300,
            ..Global::default()
        };
        let s =
            resolve_servers(&["127.0.0.1".into(), "::1".into(), "127.0.0.1".into()], &g).unwrap();
        assert_eq!(s.len(), 2);
        assert_eq!(addr_text(&s[1].addr), "::1#5300");
        let g4 = Global {
            ipv4_only: true,
            ..Global::default()
        };
        assert_eq!(
            resolve_servers(&["127.0.0.1".into(), "::1".into()], &g4)
                .unwrap()
                .len(),
            1
        );
        assert!(resolve_servers(&["::1".into()], &g4).is_err());
        assert!(resolve_servers(&["no-such-host.invalid".into()], &g).is_err());
        assert!(!when_now().is_empty());
    }
}
