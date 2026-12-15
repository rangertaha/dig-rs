//! dig's command line: `@server`, names, types, classes, `-` flags and
//! `+` options, in any order, with several lookups on one line.
//!
//! Options before the first name are global and copied into every lookup;
//! options after a name apply to that lookup only, as in dig.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use crate::wire::{Class, ClientSubnet, EdnsOption, Name, RType, option};

/// Per-lookup settings: what to send and what to print.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opts {
    // Query flags.
    pub recurse: bool,
    pub aa: bool,
    pub ad: bool,
    pub cd: bool,
    pub ra: bool,
    pub tc: bool,
    pub z: bool,
    pub qid: Option<u16>,
    pub opcode: u8,
    pub header_only: bool,
    // EDNS.
    /// EDNS version, or `None` for +noedns.
    pub edns: Option<u8>,
    pub edns_flags: u16,
    pub dnssec: bool,
    pub bufsize: u16,
    pub cookie: bool,
    pub cookie_value: Option<Vec<u8>>,
    pub nsid: bool,
    pub expire: bool,
    pub keepalive: bool,
    pub subnet: Option<ClientSubnet>,
    pub ednsopts: Vec<EdnsOption>,
    // Transport.
    pub tcp: bool,
    pub ignore_tc: bool,
    /// Seconds to wait for a reply.
    pub timeout: u32,
    /// UDP attempts per server.
    pub tries: u32,
    /// Stop at a SERVFAIL reply rather than trying the next server.
    pub fail: bool,
    // Display.
    pub comments: bool,
    pub question: bool,
    pub answer: bool,
    pub authority: bool,
    pub additional: bool,
    pub stats: bool,
    pub identify: bool,
    pub qr: bool,
    pub ttlid: bool,
    pub ttlunits: bool,
    pub class: bool,
    pub multiline: bool,
    pub rrcomments: Option<bool>,
    pub crypto: bool,
    pub split: Option<usize>,
    pub unknownformat: bool,
    pub expandaaaa: bool,
    pub onesoa: bool,
    // Modes.
    pub trace: bool,
    pub nssearch: bool,
}

impl Default for Opts {
    fn default() -> Opts {
        Opts {
            recurse: true,
            aa: false,
            ad: true,
            cd: false,
            ra: false,
            tc: false,
            z: false,
            qid: None,
            opcode: 0,
            header_only: false,
            edns: Some(0),
            edns_flags: 0,
            dnssec: false,
            bufsize: 1232,
            cookie: true,
            cookie_value: None,
            nsid: false,
            expire: false,
            keepalive: false,
            subnet: None,
            ednsopts: Vec::new(),
            tcp: false,
            ignore_tc: false,
            timeout: 5,
            tries: 3,
            fail: true,
            comments: true,
            question: true,
            answer: true,
            authority: true,
            additional: true,
            stats: true,
            identify: false,
            qr: false,
            ttlid: true,
            ttlunits: false,
            class: true,
            multiline: false,
            rrcomments: None,
            crypto: true,
            split: None,
            unknownformat: false,
            expandaaaa: false,
            onesoa: false,
            trace: false,
            nssearch: false,
        }
    }
}

impl Opts {
    /// The record style these options ask for.
    pub fn style(&self) -> crate::text::Style {
        crate::text::Style {
            ttl: self.ttlid,
            class: self.class,
            ttl_units: self.ttlunits,
            multiline: self.multiline,
            rr_comments: self.rrcomments,
            crypto: self.crypto,
            split: self.split,
            unknown_format: self.unknownformat,
            expand_aaaa: self.expandaaaa,
        }
    }
}

/// One query to make.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lookup {
    /// The name as given (or built by -x).
    pub name: String,
    pub rtype: Option<RType>,
    pub class: Option<Class>,
    /// Servers given with @ for this lookup, or the global ones.
    pub servers: Vec<String>,
    pub opts: Opts,
    local_servers: bool,
}

impl Lookup {
    fn empty() -> Lookup {
        Lookup {
            name: String::new(),
            rtype: None,
            class: None,
            servers: Vec::new(),
            opts: Opts::default(),
            local_servers: false,
        }
    }

    /// The query type, A unless given (NS for the root with no type).
    pub fn qtype(&self) -> RType {
        self.rtype.unwrap_or(RType::A)
    }

    /// The query class, IN unless given.
    pub fn qclass(&self) -> Class {
        self.class.unwrap_or(Class::IN)
    }
}

/// Settings that apply to the whole run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Global {
    pub port: u16,
    pub ipv4_only: bool,
    pub ipv6_only: bool,
    pub bind: Option<SocketAddr>,
    pub batch: Option<String>,
    /// Print the header comment and global options line (+cmd).
    pub cmd: bool,
    /// Print only the record data (+short).
    pub short: bool,
    /// Times in microseconds (-u).
    pub usec: bool,
    /// JSON output (--json).
    pub json: bool,
    /// Skip ~/.digrc (-r).
    pub no_rc: bool,
}

impl Default for Global {
    fn default() -> Global {
        Global {
            port: 53,
            ipv4_only: false,
            ipv6_only: false,
            bind: None,
            batch: None,
            cmd: true,
            short: false,
            usec: false,
            json: false,
            no_rc: false,
        }
    }
}

/// What the command line asks for.
#[derive(Debug, PartialEq, Eq)]
pub enum Action {
    /// Run these lookups.
    Run(Box<Config>),
    Help,
    Version,
    /// Print the man page (hidden).
    Man,
    /// Print a completion script for this shell (hidden).
    Completions(String),
}

/// A parsed command line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    pub global: Global,
    /// Defaults for lookups added later, such as from a batch file.
    pub defaults: Lookup,
    pub lookups: Vec<Lookup>,
    /// Warnings to print on stderr, such as an ignored type.
    pub warnings: Vec<String>,
}

/// A bad command line. dig prints the message and its usage and exits 1.
#[derive(Debug, PartialEq, Eq)]
pub struct UsageError(pub String);

impl std::fmt::Display for UsageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

const PLUS_OPTIONS: &[&str] = &[
    "aaflag",
    "aaonly",
    "additional",
    "adflag",
    "all",
    "answer",
    "authority",
    "badcookie",
    "besteffort",
    "bufsize",
    "cdflag",
    "class",
    "cmd",
    "coflag",
    "comments",
    "cookie",
    "crypto",
    "defname",
    "dns64prefix",
    "dnssec",
    "domain",
    "edns",
    "ednsflags",
    "ednsnegotiation",
    "ednsopt",
    "expandaaaa",
    "expire",
    "fail",
    "header-only",
    "http-plain",
    "http-plain-get",
    "https",
    "https-get",
    "identify",
    "idn",
    "idnin",
    "idnout",
    "ignore",
    "keepalive",
    "keepopen",
    "mapped",
    "multiline",
    "ndots",
    "nsid",
    "nssearch",
    "onesoa",
    "opcode",
    "padding",
    "proxy",
    "proxy-plain",
    "qid",
    "qr",
    "question",
    "raflag",
    "rdflag",
    "recurse",
    "retry",
    "rrcomments",
    "search",
    "short",
    "showbadcookie",
    "showbadvers",
    "showsearch",
    "sigchase",
    "split",
    "stats",
    "subnet",
    "tcflag",
    "tcp",
    "time",
    "timeout",
    "tls",
    "tls-ca",
    "tls-certfile",
    "tls-hostname",
    "tls-keyfile",
    "topdown",
    "trace",
    "tries",
    "trusted-key",
    "ttlid",
    "ttlunits",
    "unexpected",
    "unknownformat",
    "vc",
    "yaml",
    "zflag",
];

/// Resolves an abbreviated +option name: an exact name, one of dig's short
/// flag names, or a prefix of exactly one option.
fn resolve(word: &str) -> Option<&'static str> {
    let alias = match word {
        "aa" => Some("aaflag"),
        "ad" => Some("adflag"),
        "cd" => Some("cdflag"),
        "ra" => Some("raflag"),
        "rd" => Some("rdflag"),
        "ttl" => Some("ttlid"),
        "z" => Some("zflag"),
        _ => None,
    };
    if alias.is_some() {
        return alias;
    }
    if let Some(&o) = PLUS_OPTIONS.iter().find(|&&o| o == word) {
        return Some(o);
    }
    let mut hits = PLUS_OPTIONS
        .iter()
        .filter(|o| !word.is_empty() && o.starts_with(word));
    match (hits.next(), hits.next()) {
        (Some(&o), None) => Some(o),
        _ => None,
    }
}

fn num<T: std::str::FromStr>(opt: &str, v: Option<&str>) -> Result<T, UsageError> {
    v.and_then(|v| v.parse().ok())
        .ok_or_else(|| UsageError(format!("Invalid value for +{opt}: {}", v.unwrap_or(""))))
}

fn edns_option_code(s: &str) -> Option<u16> {
    let named = [
        ("LLQ", option::LLQ),
        ("UL", option::UL),
        ("NSID", option::NSID),
        ("DAU", option::DAU),
        ("DHU", option::DHU),
        ("N3U", option::N3U),
        ("ECS", option::CLIENT_SUBNET),
        ("CLIENT-SUBNET", option::CLIENT_SUBNET),
        ("EXPIRE", option::EXPIRE),
        ("COOKIE", option::COOKIE),
        ("KEEPALIVE", option::TCP_KEEPALIVE),
        ("TCP-KEEPALIVE", option::TCP_KEEPALIVE),
        ("PADDING", option::PADDING),
        ("CHAIN", option::CHAIN),
        ("KEY-TAG", option::KEY_TAG),
        ("EDE", option::EDE),
        ("CLIENT-TAG", option::CLIENT_TAG),
        ("SERVER-TAG", option::SERVER_TAG),
        ("REPORT-CHANNEL", option::REPORT_CHANNEL),
        ("ZONEVERSION", option::ZONEVERSION),
    ];
    if let Some((_, c)) = named.iter().find(|(n, _)| n.eq_ignore_ascii_case(s)) {
        return Some(*c);
    }
    s.parse().ok()
}

/// Applies one +option (without the +) to `l` and `g`.
pub fn plus_option(arg: &str, l: &mut Lookup, g: &mut Global) -> Result<(), UsageError> {
    let invalid = || UsageError(format!("Invalid option: +{arg}"));
    let (key, value) = match arg.split_once('=') {
        Some((k, v)) => (k, Some(v)),
        None => (arg, None),
    };
    let (state, word) = match key.strip_prefix("no") {
        Some(rest) if resolve(key).is_none() => (false, rest),
        _ => (true, key),
    };
    let name = resolve(word).ok_or_else(invalid)?;
    let o = &mut l.opts;
    match name {
        "aaflag" | "aaonly" => o.aa = state,
        "adflag" => o.ad = state,
        "cdflag" => o.cd = state,
        "raflag" => o.ra = state,
        "tcflag" => o.tc = state,
        "zflag" => o.z = state,
        "rdflag" | "recurse" => o.recurse = state,
        "additional" => o.additional = state,
        "answer" => o.answer = state,
        "authority" => o.authority = state,
        "question" => o.question = state,
        "comments" => o.comments = state,
        "stats" => o.stats = state,
        "identify" => o.identify = state,
        "qr" => o.qr = state,
        "class" => o.class = state,
        "ttlid" => o.ttlid = state,
        "ttlunits" => {
            o.ttlunits = state;
            if state {
                o.ttlid = true;
            }
        }
        "multiline" => o.multiline = state,
        "rrcomments" => o.rrcomments = Some(state),
        "crypto" => o.crypto = state,
        "unknownformat" => o.unknownformat = state,
        "expandaaaa" => o.expandaaaa = state,
        "onesoa" => o.onesoa = state,
        "cmd" => g.cmd = state,
        "all" => {
            o.question = state;
            o.answer = state;
            o.authority = state;
            o.additional = state;
            o.comments = state;
            o.stats = state;
            g.cmd = state;
        }
        "short" => {
            g.short = state;
            if state {
                g.cmd = false;
                o.question = false;
                o.answer = true;
                o.authority = false;
                o.additional = false;
                o.comments = false;
                o.stats = false;
                o.rrcomments = Some(false);
            }
        }
        "tcp" | "vc" => o.tcp = state,
        "ignore" => o.ignore_tc = state,
        "fail" => o.fail = state,
        "time" | "timeout" => o.timeout = num::<u32>(name, value)?.max(1),
        "tries" => o.tries = num::<u32>(name, value)?.max(1),
        "retry" => o.tries = num::<u32>(name, value)?.saturating_add(1),
        "bufsize" => {
            o.bufsize = match value {
                None => 1232,
                v => num::<u16>(name, v)?,
            };
            if state && o.edns.is_none() {
                o.edns = Some(0);
            }
        }
        "edns" => {
            o.edns = if state {
                Some(match value {
                    None => 0,
                    v => num::<u8>(name, v)?,
                })
            } else {
                None
            }
        }
        "ednsflags" => {
            o.edns_flags = match value {
                Some(v) if v.starts_with("0x") => {
                    u16::from_str_radix(&v[2..], 16).map_err(|_| invalid())?
                }
                v if state => num::<u16>(name, v)?,
                _ => 0,
            } & 0x7fff;
        }
        "ednsopt" => {
            if !state {
                o.ednsopts.clear();
            } else {
                let v = value.ok_or_else(invalid)?;
                let (code, data) = match v.split_once(':') {
                    Some((c, d)) => (c, crate::codec::hex_decode(d).ok_or_else(invalid)?),
                    None => (v, Vec::new()),
                };
                let code = edns_option_code(code).ok_or_else(invalid)?;
                o.ednsopts.push(EdnsOption { code, data });
            }
        }
        "dnssec" => o.dnssec = state,
        "nsid" => o.nsid = state,
        "expire" => o.expire = state,
        "keepalive" => o.keepalive = state,
        "cookie" => {
            o.cookie = state;
            o.cookie_value = match value {
                Some(v) if state => {
                    let c = crate::codec::hex_decode(v).filter(|c| c.len() >= 8 && c.len() <= 40);
                    Some(c.ok_or_else(invalid)?)
                }
                _ => None,
            };
        }
        "subnet" => {
            o.subnet = match value {
                Some(v) if state => Some(ClientSubnet::parse(v).map_err(|_| invalid())?),
                None if state => return Err(invalid()),
                _ => None,
            };
        }
        "qid" => o.qid = if state { Some(num(name, value)?) } else { None },
        "opcode" => {
            o.opcode = if !state {
                0
            } else {
                match value.map(str::to_ascii_uppercase).as_deref() {
                    Some("QUERY") => 0,
                    Some("IQUERY") => 1,
                    Some("STATUS") => 2,
                    Some("NOTIFY") => 4,
                    Some("UPDATE") => 5,
                    _ => num::<u8>(name, value)
                        .ok()
                        .filter(|&n| n < 16)
                        .ok_or_else(invalid)?,
                }
            }
        }
        "header-only" => o.header_only = state,
        "split" => {
            o.split = if state {
                match value {
                    None => None,
                    v => Some(num::<usize>(name, v)?),
                }
            } else {
                Some(0)
            }
        }
        "trace" => {
            o.trace = state;
            if state {
                o.recurse = false;
                o.identify = true;
                o.comments = false;
                o.rrcomments = Some(false);
                o.stats = false;
                o.additional = false;
                o.authority = true;
                o.question = false;
                o.dnssec = true;
            }
        }
        "nssearch" => {
            o.nssearch = state;
            if state {
                o.recurse = true;
                o.identify = true;
                o.stats = false;
                o.comments = false;
                o.additional = false;
                o.authority = false;
                o.question = false;
                l.rtype = Some(RType::NS);
                g.short = true;
            }
        }
        // Search lists, IDN and connection reuse do not change what a single
        // query to a given server looks like; they are accepted and ignored.
        "search" | "defname" | "showsearch" | "domain" | "ndots" | "idn" | "idnin" | "idnout"
        | "keepopen" | "besteffort" | "badcookie" | "showbadcookie" | "showbadvers"
        | "ednsnegotiation" | "mapped" | "unexpected" | "topdown" | "sigchase" | "trusted-key" => {}
        _ => {
            return Err(UsageError(format!("+{name} is not supported by dig-rs")));
        }
    }
    Ok(())
}

/// The reverse lookup name for -x, also taking a partial IPv4 address
/// such as `10.1` as dig does.
pub fn reverse_name(addr: &str) -> Option<Name> {
    if let Ok(ip) = addr.parse::<IpAddr>() {
        return Some(Name::reverse(ip));
    }
    let parts: Vec<&str> = addr.split('.').collect();
    if parts.len() > 4 || parts.iter().any(|p| p.parse::<u8>().is_err()) {
        return None;
    }
    let mut labels: Vec<Vec<u8>> = parts
        .iter()
        .rev()
        .map(|p| p.parse::<u8>().unwrap_or(0).to_string().into_bytes())
        .collect();
    labels.push(b"in-addr".to_vec());
    labels.push(b"arpa".to_vec());
    Name::from_labels(labels).ok()
}

fn parse_bind(v: &str) -> Option<SocketAddr> {
    let (addr, port) = match v.rsplit_once('#') {
        Some((a, p)) => (a, p.parse().ok()?),
        None => (v, 0),
    };
    let ip: IpAddr = addr.parse().ok()?;
    Some(SocketAddr::new(ip, port))
}

/// Parses tokens into lookups. Used for the command line (with `cmdline`
/// true) and for each line of a batch file.
struct Parser<'a> {
    global: &'a mut Global,
    defaults: Lookup,
    lookups: Vec<Lookup>,
    current: Option<usize>,
    warnings: Vec<String>,
    action: Option<Action>,
    cmdline: bool,
}

impl Parser<'_> {
    fn cur(&mut self) -> &mut Lookup {
        match self.current {
            Some(i) => &mut self.lookups[i],
            None => &mut self.defaults,
        }
    }

    fn add(&mut self, name: String) {
        let mut l = self.defaults.clone();
        l.name = name;
        self.lookups.push(l);
        self.current = Some(self.lookups.len() - 1);
    }

    fn set_type(&mut self, t: RType) {
        let l = self.cur();
        if l.rtype.is_some() && !l.opts.nssearch {
            self.warnings.push(";; Warning, extra type option".into());
        }
        self.cur().rtype = Some(t);
    }

    fn set_class(&mut self, c: Class) {
        if self.cur().class.is_some() {
            self.warnings.push(";; Warning, extra class option".into());
        }
        self.cur().class = Some(c);
    }

    fn tokens(&mut self, args: &[String]) -> Result<(), UsageError> {
        let mut i = 0;
        while i < args.len() {
            let a = &args[i];
            i += 1;
            if let Some(server) = a.strip_prefix('@') {
                if server.is_empty() {
                    return Err(UsageError(format!("Invalid option: {a}")));
                }
                let local = self.current.is_some();
                let l = self.cur();
                // A server after a name replaces the global ones for that
                // lookup.
                if local && !l.local_servers {
                    l.servers.clear();
                    l.local_servers = true;
                }
                if l.servers.iter().all(|s| s != server) {
                    l.servers.push(server.to_string());
                }
            } else if let Some(opt) = a.strip_prefix('+') {
                let g = &mut *self.global;
                let l = match self.current {
                    Some(i) => &mut self.lookups[i],
                    None => &mut self.defaults,
                };
                plus_option(opt, l, g)?;
            } else if let Some(long) = a.strip_prefix("--").filter(|_| self.cmdline) {
                match long {
                    "json" => self.global.json = true,
                    "help" => self.action = Some(Action::Help),
                    "version" => self.action = Some(Action::Version),
                    "man" => self.action = Some(Action::Man),
                    "completions" => {
                        let shell = args
                            .get(i)
                            .ok_or_else(|| UsageError("--completions needs a shell".into()))?;
                        i += 1;
                        self.action = Some(Action::Completions(shell.clone()));
                    }
                    _ => return Err(UsageError(format!("Invalid option: {a}"))),
                }
            } else if a.len() > 1 && a.starts_with('-') {
                i = self.dash(a, args, i)?;
            } else {
                self.word(a);
            }
        }
        Ok(())
    }

    /// One `-` flag, possibly with its value attached (`-p53`). Returns the
    /// index of the next argument.
    fn dash(&mut self, a: &str, args: &[String], mut i: usize) -> Result<usize, UsageError> {
        for (pos, c) in a[1..].char_indices() {
            let takes_value = matches!(c, 'b' | 'c' | 'f' | 'k' | 'p' | 'q' | 't' | 'x' | 'y');
            if !takes_value {
                match c {
                    '4' => self.global.ipv4_only = true,
                    '6' => self.global.ipv6_only = true,
                    'h' => self.action = Some(Action::Help),
                    'v' => self.action = Some(Action::Version),
                    'u' => self.global.usec = true,
                    'r' => self.global.no_rc = true,
                    'm' | 'i' => {}
                    _ => return Err(UsageError(format!("Invalid option: {a}"))),
                }
                continue;
            }
            let rest = &a[1 + pos + c.len_utf8()..];
            let value = if !rest.is_empty() {
                rest.to_string()
            } else if let Some(v) = args.get(i) {
                i += 1;
                v.clone()
            } else {
                return Err(UsageError(format!("Option -{c} requires an argument")));
            };
            match c {
                'b' => {
                    let b = parse_bind(&value)
                        .ok_or_else(|| UsageError(format!("invalid address {value}")))?;
                    self.global.bind = Some(b);
                }
                'c' => match Class::parse(&value) {
                    Ok(cl) => self.set_class(cl),
                    Err(_) => self
                        .warnings
                        .push(format!(";; Warning, ignoring invalid class {value}")),
                },
                'f' => self.global.batch = Some(value),
                'k' | 'y' => {
                    return Err(UsageError(format!(
                        "-{c} (TSIG) is not supported by dig-rs"
                    )));
                }
                'p' => {
                    self.global.port = value
                        .parse()
                        .map_err(|_| UsageError(format!("Invalid port number: {value}")))?;
                }
                'q' => self.add(value),
                't' => {
                    if value.len() > 4 && value[..5].eq_ignore_ascii_case("ixfr=") {
                        return Err(UsageError("IXFR is not supported by dig-rs".into()));
                    }
                    match value.parse::<RType>() {
                        Ok(t) => self.set_type(t),
                        Err(_) => self
                            .warnings
                            .push(format!(";; Warning, ignoring invalid type {value}")),
                    }
                }
                'x' => {
                    let n = reverse_name(&value)
                        .ok_or_else(|| UsageError(format!("Invalid IP address {value}")))?;
                    self.add(n.to_string());
                    let l = self.cur();
                    l.rtype = Some(RType::PTR);
                    l.class = Some(Class::IN);
                }
                _ => unreachable!(),
            }
            break;
        }
        Ok(i)
    }

    /// A bare word: a type or class if the current lookup has none yet, or
    /// else a name that starts a new lookup.
    fn word(&mut self, a: &str) {
        if let Ok(t) = a.parse::<RType>() {
            self.set_type(t);
            return;
        }
        if let Ok(c) = Class::parse(a) {
            self.set_class(c);
            return;
        }
        self.add(a.to_string());
    }
}

/// Parses dig's command line (without the program name).
pub fn parse(args: &[String]) -> Result<Action, UsageError> {
    parse_with_rc(args, None)
}

/// Like [`parse`], first applying the options from a `.digrc` file's text.
pub fn parse_with_rc(args: &[String], rc: Option<&str>) -> Result<Action, UsageError> {
    let mut global = Global::default();
    let no_rc = args.iter().any(|a| a == "-r");
    let mut p = Parser {
        global: &mut global,
        defaults: Lookup::empty(),
        lookups: Vec::new(),
        current: None,
        warnings: Vec::new(),
        action: None,
        cmdline: true,
    };
    if let (Some(rc), false) = (rc, no_rc) {
        let toks: Vec<String> = rc.split_whitespace().map(String::from).collect();
        p.tokens(&toks)?;
        p.lookups.clear();
        p.current = None;
    }
    p.tokens(args)?;
    if let Some(a) = p.action.take() {
        return Ok(a);
    }
    let mut lookups = p.lookups;
    let defaults = p.defaults;
    let warnings = p.warnings;
    if lookups.is_empty() && global.batch.is_none() {
        let mut l = defaults.clone();
        l.name = ".".into();
        if l.rtype.is_none() {
            l.rtype = Some(RType::NS);
        }
        lookups.push(l);
    }
    Ok(Action::Run(Box::new(Config {
        global,
        defaults,
        lookups,
        warnings,
    })))
}

/// Lookups from one line of a batch file, using the command line's
/// settings as defaults.
pub fn parse_batch_line(line: &str, config: &mut Config) -> Result<Vec<Lookup>, UsageError> {
    let toks: Vec<String> = line.split_whitespace().map(String::from).collect();
    let mut p = Parser {
        global: &mut config.global,
        defaults: config.defaults.clone(),
        lookups: Vec::new(),
        current: None,
        warnings: Vec::new(),
        action: None,
        cmdline: false,
    };
    p.tokens(&toks)?;
    let mut lookups = p.lookups;
    if lookups.is_empty() {
        let mut l = p.defaults;
        l.name = ".".into();
        if l.rtype.is_none() {
            l.rtype = Some(RType::NS);
        }
        lookups.push(l);
    }
    config.warnings.extend(p.warnings);
    Ok(lookups)
}

/// The default servers from resolv.conf text: every `nameserver` line,
/// or the local host when there are none.
pub fn resolv_conf_servers(text: &str) -> Vec<String> {
    let mut out: Vec<String> = text
        .lines()
        .filter_map(|l| {
            let mut w = l.split_whitespace();
            (w.next() == Some("nameserver")).then(|| w.next()).flatten()
        })
        .map(|s| s.split('%').next().unwrap_or(s).to_string())
        .collect();
    if out.is_empty() {
        out.push(Ipv4Addr::LOCALHOST.to_string());
        out.push("::1".into());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(args: &str) -> Config {
        let a: Vec<String> = args.split_whitespace().map(String::from).collect();
        match parse(&a).unwrap() {
            Action::Run(c) => *c,
            other => panic!("{other:?}"),
        }
    }

    fn err(args: &str) -> String {
        let a: Vec<String> = args.split_whitespace().map(String::from).collect();
        parse(&a).unwrap_err().0
    }

    #[test]
    fn defaults_to_root_ns() {
        let c = run("");
        assert_eq!(c.lookups.len(), 1);
        assert_eq!(c.lookups[0].name, ".");
        assert_eq!(c.lookups[0].qtype(), RType::NS);
        let c = run("mx");
        assert_eq!(c.lookups[0].qtype(), RType::MX);
    }

    #[test]
    fn names_types_classes() {
        let c = run("example.com mx ch");
        let l = &c.lookups[0];
        assert_eq!(
            (l.name.as_str(), l.qtype(), l.qclass()),
            ("example.com", RType::MX, Class::CH)
        );
        let c = run("example.com mx google.com ns other.org");
        assert_eq!(c.lookups.len(), 3);
        assert_eq!(c.lookups[1].qtype(), RType::NS);
        assert_eq!(c.lookups[2].qtype(), RType::A);
        // A type before any name applies to every lookup.
        let c = run("txt a.example b.example");
        assert!(c.lookups.iter().all(|l| l.qtype() == RType::TXT));
        let c = run("example.com mx ns");
        assert_eq!(c.lookups[0].qtype(), RType::NS);
        assert_eq!(c.warnings, vec![";; Warning, extra type option"]);
        let c = run("-t aaaa -c chaos -q mx");
        assert_eq!(c.lookups[0].name, "mx");
        assert_eq!(c.lookups[0].qtype(), RType::AAAA);
        assert_eq!(c.lookups[0].qclass(), Class::CH);
        let c = run("-t bogus -c bogus x");
        assert_eq!(c.warnings.len(), 2);
        let c = run("x in ch");
        assert_eq!(c.warnings, vec![";; Warning, extra class option"]);
        let c = run("-tmx -p5353 x");
        assert_eq!(c.lookups[0].qtype(), RType::MX);
        assert_eq!(c.global.port, 5353);
    }

    #[test]
    fn servers_global_and_local() {
        let c = run("@1.1.1.1 a.example b.example @9.9.9.9");
        assert_eq!(c.lookups[0].servers, vec!["1.1.1.1"]);
        assert_eq!(c.lookups[1].servers, vec!["9.9.9.9"]);
        let c = run("@1.1.1.1 @8.8.8.8 a.example");
        assert_eq!(c.lookups[0].servers.len(), 2);
        assert!(err("@ x").contains("Invalid option"));
    }

    #[test]
    fn plus_options_global_and_local() {
        let c = run("+tcp a.example +notcp b.example +short");
        assert!(!c.lookups[0].opts.tcp);
        assert!(c.lookups[1].opts.tcp);
        let c = run("a.example +tcp b.example");
        assert!(c.lookups[0].opts.tcp);
        assert!(!c.lookups[1].opts.tcp);
        let c = run("x +short");
        assert!(c.global.short);
        assert!(!c.global.cmd);
        let c = run("+norec +noad +time=2 +tries=0 +retry=4 +bufsize=4096 +edns=1 x");
        let o = &c.lookups[0].opts;
        assert!(!o.recurse && !o.ad);
        assert_eq!(
            (o.timeout, o.tries, o.bufsize, o.edns),
            (2, 5, 4096, Some(1))
        );
        let c = run("+noall +answer +nocmd x");
        let o = &c.lookups[0].opts;
        assert!(o.answer && !o.question && !o.comments && !o.stats && !c.global.cmd);
        let c =
            run("+all +nottlid +noclass +ttlunits +multiline +norrcomments +nocrypto +split=10 x");
        let o = &c.lookups[0].opts;
        assert!(o.ttlid && !o.class && o.multiline && !o.crypto);
        assert_eq!((o.split, o.rrcomments), (Some(10), Some(false)));
        let c =
            run("+nosplit +nsid +dnssec +cd +aa +nocookie +subnet=10.0.0.0/8 +expire +keepalive x");
        let o = &c.lookups[0].opts;
        assert_eq!(o.split, Some(0));
        assert!(o.nsid && o.dnssec && o.cd && o.aa && !o.cookie && o.expire && o.keepalive);
        assert_eq!(o.subnet.as_ref().unwrap().source_prefix, 8);
        let c = run(
            "+cookie=0102030405060708 +qid=7 +opcode=notify +ednsflags=0x80 +ednsopt=nsid +ednsopt=65001:abcd x",
        );
        let o = &c.lookups[0].opts;
        assert_eq!(
            o.cookie_value.as_deref(),
            Some(&[1, 2, 3, 4, 5, 6, 7, 8][..])
        );
        assert_eq!((o.qid, o.opcode, o.edns_flags), (Some(7), 4, 0x80));
        assert_eq!(o.ednsopts.len(), 2);
        assert_eq!(
            o.ednsopts[1],
            EdnsOption {
                code: 65001,
                data: vec![0xab, 0xcd]
            }
        );
        let c = run(
            "+ednsopt=3 +noednsopt +noedns +opcode=2 +noopcode +ignore +nofail +identify +qr x",
        );
        let o = &c.lookups[0].opts;
        assert!(
            o.ednsopts.is_empty()
                && o.edns.is_none()
                && o.ignore_tc
                && !o.fail
                && o.identify
                && o.qr
        );
        assert_eq!(o.opcode, 0);
        let c = run(
            "+noedns +bufsize=512 +unknownformat +expandaaaa +onesoa +header-only +vc +search +nosubnet x",
        );
        let o = &c.lookups[0].opts;
        assert_eq!(o.edns, Some(0));
        assert!(o.unknownformat && o.expandaaaa && o.onesoa && o.header_only && o.tcp);
        let c = run(
            "+nocdflag +zflag +raflag +tcflag +noaaflag +bufsize +edns +ednsflags=3 +noednsflags +noqid x",
        );
        let o = &c.lookups[0].opts;
        assert!(o.z && o.ra && o.tc && !o.cd);
        assert_eq!((o.bufsize, o.edns_flags, o.qid), (1232, 0, None));
        let c = run("+split +opcode=15 +nocookie=1 x");
        assert_eq!(c.lookups[0].opts.split, None);
        assert_eq!(c.lookups[0].opts.opcode, 15);
    }

    #[test]
    fn trace_and_nssearch() {
        let c = run("+trace example.com");
        let o = &c.lookups[0].opts;
        assert!(o.trace && o.dnssec && !o.recurse && o.identify && !o.additional);
        let c = run("+nssearch example.com");
        assert!(c.lookups[0].opts.nssearch);
        assert_eq!(c.lookups[0].qtype(), RType::NS);
        assert!(c.global.short);
    }

    #[test]
    fn bad_options() {
        assert_eq!(err("+bogus"), "Invalid option: +bogus");
        assert_eq!(err("+n"), "Invalid option: +n");
        assert!(err("+time=x").contains("Invalid value"));
        assert!(err("+tls x").contains("not supported"));
        assert!(err("+yaml x").contains("not supported"));
        assert!(err("+cookie=12").contains("Invalid option"));
        assert!(err("+subnet").contains("Invalid option"));
        assert!(err("+subnet=bad").contains("Invalid option"));
        assert!(err("+ednsopt").contains("Invalid option"));
        assert!(err("+ednsopt=x").contains("Invalid option"));
        assert!(err("+ednsopt=3:zz").contains("Invalid option"));
        assert!(err("+opcode=99").contains("Invalid option"));
        assert!(err("+ednsflags=0xzz").contains("Invalid option"));
        assert!(err("-Z").contains("Invalid option: -Z"));
        assert!(err("-p").contains("requires an argument"));
        assert!(err("-p 99999").contains("Invalid port"));
        assert!(err("-x 1.2.3.x").contains("Invalid IP"));
        assert!(err("-k file").contains("TSIG"));
        assert!(err("-b nothing").contains("invalid address"));
        assert!(err("-t ixfr=1 x").contains("IXFR"));
        assert!(err("--bogus").contains("Invalid option"));
        assert!(err("--completions").contains("needs a shell"));
    }

    #[test]
    fn dash_flags_and_actions() {
        let c = run("-4 -6 -u -r -m -b 127.0.0.1#5000 -f batch.txt");
        assert!(c.global.ipv4_only && c.global.ipv6_only && c.global.usec && c.global.no_rc);
        assert_eq!(c.global.bind, Some("127.0.0.1:5000".parse().unwrap()));
        assert_eq!(c.global.batch.as_deref(), Some("batch.txt"));
        assert!(c.lookups.is_empty());
        let a =
            |s: &str| parse(&s.split_whitespace().map(String::from).collect::<Vec<_>>()).unwrap();
        assert_eq!(a("-h"), Action::Help);
        assert_eq!(a("--help"), Action::Help);
        assert_eq!(a("-v"), Action::Version);
        assert_eq!(a("--version"), Action::Version);
        assert_eq!(a("--man"), Action::Man);
        assert_eq!(a("--completions zsh"), Action::Completions("zsh".into()));
        let c = run("--json x");
        assert!(c.global.json);
        let c = run("-b ::1 x");
        assert_eq!(c.global.bind, Some("[::1]:0".parse().unwrap()));
    }

    #[test]
    fn reverse_lookups() {
        let c = run("-x 192.0.2.1 +short");
        assert_eq!(c.lookups[0].name, "1.2.0.192.in-addr.arpa.");
        assert_eq!(c.lookups[0].qtype(), RType::PTR);
        assert_eq!(
            reverse_name("10.1").unwrap().to_string(),
            "1.10.in-addr.arpa."
        );
        assert!(reverse_name("1.2.3.4.5").is_none());
        assert!(
            reverse_name("2001:db8::1")
                .unwrap()
                .to_string()
                .ends_with("ip6.arpa.")
        );
    }

    #[test]
    fn abbreviations() {
        assert_eq!(resolve("ans"), Some("answer"));
        assert_eq!(resolve("rec"), Some("recurse"));
        assert_eq!(resolve("ad"), Some("adflag"));
        assert_eq!(resolve("ttl"), Some("ttlid"));
        assert_eq!(resolve("time"), Some("time"));
        assert_eq!(resolve("ns"), None);
        assert_eq!(resolve(""), None);
    }

    #[test]
    fn digrc_and_batch() {
        let a: Vec<String> = vec!["x".into()];
        let Action::Run(c) = parse_with_rc(&a, Some("+short +tcp ignored.name")).unwrap() else {
            panic!()
        };
        assert!(c.global.short && c.lookups[0].opts.tcp);
        assert_eq!(c.lookups.len(), 1);
        let a: Vec<String> = vec!["-r".into(), "x".into()];
        let Action::Run(c) = parse_with_rc(&a, Some("+short")).unwrap() else {
            panic!()
        };
        assert!(!c.global.short);

        let mut c = run("+tcp -f file");
        let ls = parse_batch_line("a.example mx +notcp b.example", &mut c).unwrap();
        assert_eq!(ls.len(), 2);
        assert!(!ls[0].opts.tcp && ls[1].opts.tcp);
        assert_eq!(ls[0].qtype(), RType::MX);
        // A blank line is a lookup of the root, as in dig.
        assert_eq!(parse_batch_line("   ", &mut c).unwrap()[0].name, ".");
        let ls = parse_batch_line("+short", &mut c).unwrap();
        assert_eq!(ls[0].name, ".");
        assert!(parse_batch_line("+bogus", &mut c).is_err());
        // Long options are not read from batch files.
        assert!(parse_batch_line("--json", &mut c).is_err());
    }

    #[test]
    fn resolv_conf() {
        let s =
            resolv_conf_servers("# c\nnameserver 192.0.2.53\nsearch x\nnameserver fe80::1%eth0\n");
        assert_eq!(s, vec!["192.0.2.53", "fe80::1"]);
        assert_eq!(resolv_conf_servers(""), vec!["127.0.0.1", "::1"]);
    }
}
