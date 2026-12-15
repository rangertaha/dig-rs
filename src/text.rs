//! Presentation format: records and record data as BIND's dig prints them.

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::codec::{base32hex, base64, hex_upper};
use crate::rdata::{Dnskey, Loc, RData, Svcb};
use crate::wire::{RType, Record};

/// How records are printed. The defaults match dig's defaults.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Style {
    /// Print the TTL column.
    pub ttl: bool,
    /// Print the class column.
    pub class: bool,
    /// TTLs as units, such as 1h30m.
    pub ttl_units: bool,
    /// Long records over several lines with comments (+multiline).
    pub multiline: bool,
    /// Per-record comments, such as DNSKEY key ids. `None` means on with
    /// +multiline and off otherwise.
    pub rr_comments: Option<bool>,
    /// Print keys and signatures (+crypto).
    pub crypto: bool,
    /// Width of hex and base64 chunks. `None` is dig's default (56, or 44
    /// with +multiline), `Some(0)` means no splitting.
    pub split: Option<usize>,
    /// Print every record in RFC 3597 form (+unknownformat).
    pub unknown_format: bool,
    /// Print AAAA addresses in full (+expandaaaa).
    pub expand_aaaa: bool,
}

impl Default for Style {
    fn default() -> Style {
        Style {
            ttl: true,
            class: true,
            ttl_units: false,
            multiline: false,
            rr_comments: None,
            crypto: true,
            split: None,
            unknown_format: false,
            expand_aaaa: false,
        }
    }
}

impl Style {
    fn comments(&self) -> bool {
        self.rr_comments.unwrap_or(self.multiline)
    }

    /// Chunk width for hex and base64, 0 for none.
    fn width(&self) -> usize {
        match self.split {
            Some(w) => w.div_ceil(4) * 4,
            None if self.multiline => 44,
            None => 56,
        }
    }

    /// Columns for TTL, class, type and data, as in dig.
    fn columns(&self) -> [usize; 4] {
        if self.multiline || (!self.ttl && !self.class) {
            [24, 24, 24, 32]
        } else if !self.ttl || !self.class {
            [24, 24, 32, 40]
        } else {
            [24, 32, 40, 48]
        }
    }

    fn linebreak(&self) -> String {
        if self.multiline {
            let col = self.columns()[3];
            format!("\n{}", "\t".repeat(col / 8))
        } else {
            " ".to_string()
        }
    }
}

/// Moves `col` to at least `to` with tabs and spaces, the way BIND lines
/// up record fields: always at least one blank.
fn indent(out: &mut String, col: &mut usize, to: usize) {
    let to = to.max(*col + 1);
    let tabs = to / 8 - *col / 8;
    let mut from = *col;
    if tabs > 0 {
        out.push_str(&"\t".repeat(tabs));
        from = to / 8 * 8;
    }
    out.push_str(&" ".repeat(to - from));
    *col = to;
}

/// Width of text for column counting (characters after the last newline).
fn advance(col: &mut usize, s: &str) {
    match s.rfind('\n') {
        Some(i) => {
            *col = 0;
            for c in s[i + 1..].chars() {
                *col = if c == '\t' {
                    (*col / 8 + 1) * 8
                } else {
                    *col + 1
                };
            }
        }
        None => *col += s.chars().count(),
    }
}

/// A full record line, without a newline.
pub fn record(r: &Record, style: &Style) -> String {
    let cols = style.columns();
    let mut out = r.name.to_string();
    let mut col = out.len();
    if style.ttl {
        indent(&mut out, &mut col, cols[0]);
        let t = ttl(r.ttl, style.ttl_units);
        advance(&mut col, &t);
        out.push_str(&t);
    }
    if style.class {
        indent(&mut out, &mut col, cols[1]);
        let c = class_text(r.class, style);
        advance(&mut col, &c);
        out.push_str(&c);
    }
    indent(&mut out, &mut col, cols[2]);
    let t = type_text(r.rtype, style);
    advance(&mut col, &t);
    out.push_str(&t);
    indent(&mut out, &mut col, cols[3]);
    out.push_str(&rdata(&r.rdata, style));
    out
}

/// A question line: `;name`, class and type.
pub fn question(q: &crate::wire::Question, style: &Style) -> String {
    let cols = style.columns();
    let mut out = format!(";{}", q.name);
    // BIND counts columns from the name, not the semicolon, and always
    // shows the class here.
    let mut col = out.len() - 1;
    indent(&mut out, &mut col, cols[1]);
    let c = class_text(q.qclass, style);
    advance(&mut col, &c);
    out.push_str(&c);
    indent(&mut out, &mut col, cols[2]);
    out.push_str(&type_text(q.qtype, style));
    out
}

fn class_text(c: crate::wire::Class, style: &Style) -> String {
    if style.unknown_format {
        format!("CLASS{}", c.0)
    } else {
        c.to_string()
    }
}

fn type_text(t: RType, style: &Style) -> String {
    if style.unknown_format {
        format!("TYPE{}", t.0)
    } else {
        t.to_string()
    }
}

/// A TTL as a number, or with units (`1h30m`) for +ttlunits.
pub fn ttl(secs: u32, units: bool) -> String {
    if units {
        duration(secs, false)
    } else {
        secs.to_string()
    }
}

/// A duration in weeks, days, hours, minutes and seconds: short (`1w2d`) or
/// long (`1 week 2 days`), as BIND prints TTLs.
pub fn duration(secs: u32, verbose: bool) -> String {
    let parts = [
        (secs / 604800, "w", "week"),
        (secs / 86400 % 7, "d", "day"),
        (secs / 3600 % 24, "h", "hour"),
        (secs / 60 % 60, "m", "minute"),
        (secs % 60, "s", "second"),
    ];
    let mut out: Vec<String> = Vec::new();
    for (n, short, long) in parts {
        if n == 0 {
            continue;
        }
        if verbose {
            out.push(format!("{n} {long}{}", if n == 1 { "" } else { "s" }));
        } else {
            out.push(format!("{n}{short}"));
        }
    }
    if out.is_empty() {
        return if verbose {
            "0 seconds".into()
        } else {
            "0s".into()
        };
    }
    out.join(if verbose { " " } else { "" })
}

/// A character string in quotes, escaped as BIND does.
pub fn quoted(s: &[u8]) -> String {
    let mut out = String::from("\"");
    for &c in s {
        match c {
            b'"' | b'\\' => {
                out.push('\\');
                out.push(c as char);
            }
            0x20..=0x7e => out.push(c as char),
            _ => out.push_str(&format!("\\{c:03}")),
        }
    }
    out.push('"');
    out
}

/// An IPv6 address the way BIND's inet_ntop prints it, including the
/// `::a.b.c.d` form for embedded IPv4.
pub fn ipv6(a: &Ipv6Addr) -> String {
    let w = a.segments();
    // Longest run of two or more zero words, first one wins.
    let (mut best, mut best_len) = (None, 0);
    let mut i = 0;
    while i < 8 {
        if w[i] == 0 {
            let start = i;
            while i < 8 && w[i] == 0 {
                i += 1;
            }
            if i - start > best_len {
                best = Some(start);
                best_len = i - start;
            }
        } else {
            i += 1;
        }
    }
    if best_len < 2 {
        best = None;
    }
    let mut out = String::new();
    let mut i = 0;
    while i < 8 {
        if let Some(b) = best
            && i >= b
            && i < b + best_len
        {
            if i == b {
                out.push(':');
            }
            i += 1;
            continue;
        }
        if i != 0 {
            out.push(':');
        }
        if i == 6 && best == Some(0) && (best_len == 6 || (best_len == 5 && w[5] == 0xffff)) {
            let o = a.octets();
            out.push_str(&Ipv4Addr::new(o[12], o[13], o[14], o[15]).to_string());
            return out;
        }
        out.push_str(&format!("{:x}", w[i]));
        i += 1;
    }
    if best.is_some_and(|b| b + best_len == 8) {
        out.push(':');
    }
    out
}

fn chunked(s: &str, width: usize, sep: &str) -> String {
    if width == 0 {
        return s.to_string();
    }
    let v: Vec<&str> = s
        .as_bytes()
        .chunks(width)
        .map(|c| std::str::from_utf8(c).unwrap_or_default())
        .collect();
    v.join(sep)
}

fn types(list: &[RType]) -> String {
    list.iter()
        .map(|t| t.to_string())
        .collect::<Vec<_>>()
        .join(" ")
}

/// DNSSEC algorithm mnemonics, for comments.
pub fn algorithm_name(alg: u8) -> String {
    match alg {
        1 => "RSAMD5".into(),
        2 => "DH".into(),
        3 => "DSA".into(),
        5 => "RSASHA1".into(),
        6 => "NSEC3DSA".into(),
        7 => "NSEC3RSASHA1".into(),
        8 => "RSASHA256".into(),
        10 => "RSASHA512".into(),
        12 => "ECCGOST".into(),
        13 => "ECDSAP256SHA256".into(),
        14 => "ECDSAP384SHA384".into(),
        15 => "ED25519".into(),
        16 => "ED448".into(),
        253 => "PRIVATEDNS".into(),
        254 => "PRIVATEOID".into(),
        n => n.to_string(),
    }
}

/// Hex or base64 data after the fixed fields: split into chunks and, with
/// +multiline, wrapped in parentheses on lines of their own.
fn blob(fixed: String, data: &str, style: &Style) -> String {
    let lb = style.linebreak();
    let width = style.width();
    if style.multiline {
        format!("{fixed} ({lb}{} )", chunked(data, width, &lb))
    } else {
        format!("{fixed} {}", chunked(data, width, " "))
    }
}

fn dnskey(k: &Dnskey, style: &Style) -> String {
    let fixed = format!("{} {} {}", k.flags, k.protocol, k.algorithm);
    let tag = k.key_tag();
    if !style.crypto {
        return format!("{fixed} [key id = {tag}]");
    }
    let lb = style.linebreak();
    let key = chunked(&base64(&k.public_key), style.width(), &lb);
    let mut out = fixed;
    if style.multiline {
        out.push_str(" (");
    }
    out.push_str(&lb);
    out.push_str(&key);
    if style.comments() {
        out.push_str(&lb);
    } else if style.multiline {
        out.push(' ');
    }
    if style.multiline {
        out.push(')');
    }
    if style.comments() {
        let kind = if k.flags & 1 != 0 { "KSK" } else { "ZSK" };
        out.push_str(&format!(" ; {kind}"));
        if k.flags & 0x80 != 0 {
            out.push_str("; revoked");
        }
        out.push_str(&format!(
            "; alg = {} ; key id = {tag}",
            algorithm_name(k.algorithm)
        ));
    }
    out
}

fn svcb(s: &Svcb) -> String {
    let mut out = format!("{} {}", s.priority, s.target);
    for (key, v) in &s.params {
        out.push(' ');
        out.push_str(&svc_param(*key, v));
    }
    out
}

fn svc_key(key: u16) -> String {
    match key {
        0 => "mandatory".into(),
        1 => "alpn".into(),
        2 => "no-default-alpn".into(),
        3 => "port".into(),
        4 => "ipv4hint".into(),
        5 => "ech".into(),
        6 => "ipv6hint".into(),
        7 => "dohpath".into(),
        8 => "ohttp".into(),
        n => format!("key{n}"),
    }
}

/// Escapes a value for a quoted SvcParam, escaping commas in alpn ids too.
fn svc_escape(v: &[u8], comma: bool) -> String {
    let mut out = String::new();
    for &c in v {
        match c {
            b',' if comma => out.push_str("\\\\,"),
            b'"' | b'\\' => {
                out.push('\\');
                out.push(c as char);
            }
            0x21..=0x7e => out.push(c as char),
            _ => out.push_str(&format!("\\{c:03}")),
        }
    }
    out
}

fn svc_param(key: u16, v: &[u8]) -> String {
    let name = svc_key(key);
    let value = match key {
        0 if v.len().is_multiple_of(2) => v
            .chunks(2)
            .map(|c| svc_key(u16::from_be_bytes([c[0], c[1]])))
            .collect::<Vec<_>>()
            .join(","),
        1 => {
            let mut ids = Vec::new();
            let mut i = 0;
            while i < v.len() {
                let n = v[i] as usize;
                let Some(id) = v.get(i + 1..i + 1 + n) else {
                    return format!("{name}=\"{}\"", svc_escape(v, false));
                };
                ids.push(svc_escape(id, true));
                i += 1 + n;
            }
            format!("\"{}\"", ids.join(","))
        }
        2 if v.is_empty() => return name,
        3 if v.len() == 2 => u16::from_be_bytes([v[0], v[1]]).to_string(),
        4 if v.len().is_multiple_of(4) && !v.is_empty() => v
            .chunks(4)
            .map(|c| Ipv4Addr::new(c[0], c[1], c[2], c[3]).to_string())
            .collect::<Vec<_>>()
            .join(","),
        5 => base64(v),
        6 if v.len().is_multiple_of(16) && !v.is_empty() => v
            .chunks(16)
            .map(|c| ipv6(&Ipv6Addr::from(<[u8; 16]>::try_from(c).unwrap_or_default())))
            .collect::<Vec<_>>()
            .join(","),
        8 if v.is_empty() => return name,
        _ if v.is_empty() => return name,
        _ => format!("\"{}\"", svc_escape(v, false)),
    };
    format!("{name}={value}")
}

fn loc_size(b: u8) -> String {
    let mant = (b >> 4) as u64;
    let exp = (b & 0xf) as u32;
    if exp >= 2 {
        format!("{}", mant * 10u64.pow(exp - 2))
    } else {
        format!("0.{:02}", mant * 10u64.pow(exp))
    }
}

fn loc(l: &Loc) -> String {
    let coord = |v: u32, pos: char, neg: char| {
        let (hemi, mut x) = if v > 0x8000_0000 {
            (pos, v - 0x8000_0000)
        } else {
            (neg, 0x8000_0000 - v)
        };
        let ms = x % 1000;
        x /= 1000;
        let s = x % 60;
        x /= 60;
        let m = x % 60;
        let d = x / 60;
        format!("{d} {m} {s}.{ms:03} {hemi}")
    };
    let (below, alt) = if l.altitude < 10_000_000 {
        (true, 10_000_000 - l.altitude)
    } else {
        (false, l.altitude - 10_000_000)
    };
    format!(
        "{} {} {}{}.{:02}m {}m {}m {}m",
        coord(l.latitude, 'N', 'S'),
        coord(l.longitude, 'E', 'W'),
        if below { "-" } else { "" },
        alt / 100,
        alt % 100,
        loc_size(l.size),
        loc_size(l.horiz_pre),
        loc_size(l.vert_pre)
    )
}

/// RFC 3597 form: `\# length hex`.
pub fn unknown(data: &[u8], style: &Style) -> String {
    if data.is_empty() {
        return "\\# 0".to_string();
    }
    let fixed = format!("\\# {}", data.len());
    if style.multiline {
        let lb = style.linebreak();
        return format!(
            "{fixed} ( {} )",
            chunked(&hex_upper(data), style.width(), &lb)
        );
    }
    blob(fixed, &hex_upper(data), style)
}

fn soa(s: &crate::rdata::Soa, style: &Style) -> String {
    let nums = [s.serial, s.refresh, s.retry, s.expire, s.minimum];
    if !style.multiline {
        let n: Vec<String> = nums.iter().map(u32::to_string).collect();
        return format!("{} {} {}", s.mname, s.rname, n.join(" "));
    }
    let lb = style.linebreak();
    let names = ["serial", "refresh", "retry", "expire", "minimum"];
    let mut out = format!("{} {} ({lb}", s.mname, s.rname);
    for (i, n) in nums.iter().enumerate() {
        if style.comments() {
            out.push_str(&format!("{n:<10} ; {}", names[i]));
            if i > 0 {
                out.push_str(&format!(" ({})", duration(*n, true)));
            }
            out.push_str(&lb);
        } else {
            out.push_str(&n.to_string());
            if i < 4 {
                out.push_str(&lb);
            }
        }
    }
    out.push(')');
    out
}

/// Record data in presentation format.
pub fn rdata(rd: &RData, style: &Style) -> String {
    if style.unknown_format {
        return unknown(&rd.to_bytes(), style);
    }
    match rd {
        RData::A(a) => a.to_string(),
        RData::Aaaa(a) if style.expand_aaaa => a
            .segments()
            .iter()
            .map(|s| format!("{s:04x}"))
            .collect::<Vec<_>>()
            .join(":"),
        RData::Aaaa(a) => ipv6(a),
        RData::Ns(n) | RData::Cname(n) | RData::Ptr(n) | RData::Dname(n) => n.to_string(),
        RData::Mx {
            preference,
            exchange,
        } => format!("{preference} {exchange}"),
        RData::Kx {
            preference,
            exchanger,
        } => format!("{preference} {exchanger}"),
        RData::Afsdb { subtype, hostname } => format!("{subtype} {hostname}"),
        RData::Soa(s) => soa(s, style),
        RData::Txt(v) | RData::Spf(v) => v.iter().map(|s| quoted(s)).collect::<Vec<_>>().join(" "),
        RData::Hinfo { cpu, os } => format!("{} {}", quoted(cpu), quoted(os)),
        RData::Rp { mbox, txt } => format!("{mbox} {txt}"),
        RData::Srv {
            priority,
            weight,
            port,
            target,
        } => format!("{priority} {weight} {port} {target}"),
        RData::Naptr(n) => format!(
            "{} {} {} {} {} {}",
            n.order,
            n.preference,
            quoted(&n.flags),
            quoted(&n.services),
            quoted(&n.regexp),
            n.replacement
        ),
        RData::Caa { flags, tag, value } => {
            format!("{flags} {} {}", String::from_utf8_lossy(tag), quoted(value))
        }
        RData::Ds(d) | RData::Cds(d) => {
            let fixed = format!("{} {} {}", d.key_tag, d.algorithm, d.digest_type);
            if d.digest.is_empty() {
                return fixed;
            }
            blob(fixed, &hex_upper(&d.digest), style)
        }
        RData::Dnskey(k) | RData::Cdnskey(k) => dnskey(k, style),
        RData::Rrsig(s) => {
            let lb = style.linebreak();
            let mut out = format!(
                "{} {} {} {}",
                s.type_covered, s.algorithm, s.labels, s.original_ttl
            );
            if style.multiline {
                out.push_str(" (");
            }
            out.push_str(&lb);
            out.push_str(&format!(
                "{} {} {} {}",
                timestamp(s.expiration),
                timestamp(s.inception),
                s.key_tag,
                s.signer
            ));
            if style.crypto {
                out.push_str(&lb);
                out.push_str(&chunked(&base64(&s.signature), style.width(), &lb));
            } else {
                out.push_str(" [omitted]");
            }
            if style.multiline {
                out.push_str(" )");
            }
            out
        }
        RData::Nsec { next, types: t } => {
            if t.is_empty() {
                next.to_string()
            } else {
                format!("{next} {}", types(t))
            }
        }
        RData::Nsec3(n) => {
            let lb = style.linebreak();
            let mut out = format!(
                "{} {} {} {}",
                n.hash_algorithm,
                n.flags,
                n.iterations,
                salt(&n.salt)
            );
            if style.multiline {
                out.push_str(" (");
            }
            out.push_str(&lb);
            out.push_str(&base32hex(&n.next_hashed));
            if !n.types.is_empty() {
                out.push_str(&lb);
                out.push_str(&types(&n.types));
            }
            if style.multiline {
                out.push_str(" )");
            }
            out
        }
        RData::Nsec3Param(n) => format!(
            "{} {} {} {}",
            n.hash_algorithm,
            n.flags,
            n.iterations,
            salt(&n.salt)
        ),
        RData::Tlsa(t) | RData::Smimea(t) => blob(
            format!("{} {} {}", t.usage, t.selector, t.matching_type),
            &hex_upper(&t.data),
            style,
        ),
        RData::Sshfp {
            algorithm,
            fp_type,
            fingerprint,
        } => blob(
            format!("{algorithm} {fp_type}"),
            &hex_upper(fingerprint),
            style,
        ),
        RData::Uri {
            priority,
            weight,
            target,
        } => format!("{priority} {weight} {}", quoted(target)),
        RData::Openpgpkey(k) => {
            let lb = style.linebreak();
            let key = chunked(&base64(k), style.width(), &lb);
            if style.multiline {
                format!("({lb}{key} )")
            } else {
                key
            }
        }
        RData::Svcb(s) | RData::Https(s) => svcb(s),
        RData::Loc(l) => loc(l),
        RData::Zonemd {
            serial,
            scheme,
            hash_algorithm,
            digest,
        } => blob(
            format!("{serial} {scheme} {hash_algorithm}"),
            &hex_upper(digest),
            style,
        ),
        RData::Csync {
            serial,
            flags,
            types: t,
        } => {
            if t.is_empty() {
                format!("{serial} {flags}")
            } else {
                format!("{serial} {flags} {}", types(t))
            }
        }
        RData::Unknown { data, .. } => unknown(data, style),
    }
}

fn salt(s: &[u8]) -> String {
    if s.is_empty() {
        "-".into()
    } else {
        hex_upper(s)
    }
}

/// An RRSIG time as YYYYMMDDHHMMSS in UTC.
pub fn timestamp(t: u32) -> String {
    let secs = t as i64;
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}{m:02}{d:02}{:02}{:02}{:02}",
        rem / 3600,
        rem / 60 % 60,
        rem % 60
    )
}

/// Days since 1970-01-01 to a calendar date (Howard Hinnant's algorithm).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{Class, Name, Question};

    fn rec(name: &str, ttl: u32, rd: RData) -> Record {
        Record::new(Name::parse(name).unwrap(), ttl, rd)
    }

    #[test]
    fn columns_match_dig() {
        let s = Style::default();
        let r = rec(
            "example.com",
            298,
            RData::A("104.20.23.154".parse().unwrap()),
        );
        assert_eq!(record(&r, &s), "example.com.\t\t298\tIN\tA\t104.20.23.154");
        let long = rec(
            "ck0pojmg874ljref7efn8430qvit8bsm.com",
            900,
            RData::A("1.2.3.4".parse().unwrap()),
        );
        assert_eq!(
            record(&long, &s),
            "ck0pojmg874ljref7efn8430qvit8bsm.com. 900 IN A\t1.2.3.4"
        );
        let m = Style {
            multiline: true,
            ..Style::default()
        };
        assert_eq!(record(&r, &m), "example.com.\t\t298 IN A 104.20.23.154");
        let bare = Style {
            ttl: false,
            class: false,
            ..Style::default()
        };
        assert_eq!(record(&r, &bare), "example.com.\t\tA\t104.20.23.154");
        let units = Style {
            ttl_units: true,
            ..Style::default()
        };
        let soa_ttl = rec("com", 881, RData::A("1.2.3.4".parse().unwrap()));
        assert_eq!(record(&soa_ttl, &units), "com.\t\t\t14m41s\tIN\tA\t1.2.3.4");
        let q = Question {
            name: Name::parse("example.com").unwrap(),
            qtype: RType::A,
            qclass: Class::IN,
        };
        assert_eq!(question(&q, &s), ";example.com.\t\t\tIN\tA");
        let noclass = Style {
            class: false,
            ..Style::default()
        };
        assert_eq!(question(&q, &noclass), ";example.com.\t\tIN\tA");
    }

    #[test]
    fn durations() {
        assert_eq!(duration(10000, true), "2 hours 46 minutes 40 seconds");
        assert_eq!(duration(604800, true), "1 week");
        assert_eq!(duration(0, true), "0 seconds");
        assert_eq!(duration(0, false), "0s");
        assert_eq!(duration(694861, false), "1w1d1h1m1s");
        assert_eq!(ttl(60, false), "60");
    }

    #[test]
    fn ipv6_forms() {
        for (a, s) in [
            ("2001:db8::1", "2001:db8::1"),
            ("::1", "::1"),
            ("::", "::"),
            ("::ffff:192.0.2.1", "::ffff:192.0.2.1"),
            ("::192.0.2.1", "::192.0.2.1"),
            ("2001:db8:0:1:0:0:0:1", "2001:db8:0:1::1"),
            ("2001:0:0:1:0:0:0:1", "2001:0:0:1::1"),
            ("2001:db8:1:1:1:1:0:1", "2001:db8:1:1:1:1:0:1"),
            ("1::", "1::"),
        ] {
            assert_eq!(ipv6(&a.parse().unwrap()), s, "{a}");
        }
    }

    #[test]
    fn strings_and_times() {
        assert_eq!(quoted(b"a\"b\\c\x01\xff ;"), r#""a\"b\\c\001\255 ;""#);
        assert_eq!(timestamp(0), "19700101000000");
        assert_eq!(timestamp(1_800_000_000), "20270115080000");
        assert_eq!(timestamp(951_782_400), "20000229000000");
        assert_eq!(algorithm_name(13), "ECDSAP256SHA256");
        assert_eq!(algorithm_name(200), "200");
    }

    #[test]
    fn every_type_has_text() {
        let s = Style::default();
        for rd in crate::rdata::tests_samples() {
            let t = rdata(&rd, &s);
            assert!(!t.is_empty());
            let m = rdata(
                &rd,
                &Style {
                    multiline: true,
                    ..Style::default()
                },
            );
            assert!(!m.is_empty());
            let u = rdata(
                &rd,
                &Style {
                    unknown_format: true,
                    ..Style::default()
                },
            );
            assert!(u.starts_with("\\# "));
        }
    }

    #[test]
    fn loc_text() {
        let l = Loc {
            version: 0,
            size: 0x33,
            horiz_pre: 0x33,
            vert_pre: 0x13,
            latitude: 0x8000_0000 + ((37 * 3600 + 22 * 60 + 26) * 1000),
            longitude: 0x8000_0000 - ((122 * 3600 + 60 + 47) * 1000),
            altitude: 10_003_000,
        };
        assert_eq!(loc(&l), "37 22 26.000 N 122 1 47.000 W 30.00m 30m 30m 10m");
        let below = Loc {
            altitude: 9_999_800,
            size: 0x10,
            ..l
        };
        assert!(loc(&below).contains("-2.00m 0.01m"));
    }

    #[test]
    fn svc_params() {
        assert_eq!(svc_param(0, &[0, 1, 0, 4]), "mandatory=alpn,ipv4hint");
        assert_eq!(svc_param(1, b"\x02h2\x03a,b"), "alpn=\"h2,a\\\\,b\"");
        assert_eq!(svc_param(1, b"\x05h2"), "alpn=\"\\005h2\"");
        assert_eq!(svc_param(2, b""), "no-default-alpn");
        assert_eq!(svc_param(3, &[1, 187]), "port=443");
        assert_eq!(svc_param(5, b"ab"), "ech=YWI=");
        assert_eq!(svc_param(6, &[0; 16]), "ipv6hint=::");
        assert_eq!(svc_param(7, b"/q{?dns}"), "dohpath=\"/q{?dns}\"");
        assert_eq!(svc_param(8, b""), "ohttp");
        assert_eq!(svc_param(999, b""), "key999");
        assert_eq!(svc_param(999, b"x\"y"), "key999=\"x\\\"y\"");
    }

    #[test]
    fn indent_rules() {
        let mut s = String::new();
        let mut col = 31;
        indent(&mut s, &mut col, 32);
        assert_eq!(s, "\t");
        let mut s = String::new();
        let mut col = 37;
        indent(&mut s, &mut col, 24);
        assert_eq!(s, " ");
        let mut col = 0;
        advance(&mut col, "ab\n\t\tc");
        assert_eq!(col, 17);
    }
}
