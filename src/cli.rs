//! Usage text, and a clap description of the command line used only to
//! generate the man page and shell completions. dig's syntax (@server,
//! +options, words in any order) is parsed by `dig_rs::args`.

use clap::{Arg, ArgAction, Command};

pub const USAGE: &str = "\
Usage:  dig-rs [@global-server] [domain] [q-type] [q-class] {q-opt}
            {global-d-opt} host [@local-server] {local-d-opt}
            [ host [@local-server] {local-d-opt} [...]]
Where:  domain   is in the Domain Name System
        q-class  is one of (in,hs,ch,...) [default: in]
        q-type   is one of (a,any,mx,ns,soa,hinfo,txt,...) [default:a]
        q-opt    is one of:
                 -4                  (use IPv4 query transport only)
                 -6                  (use IPv6 query transport only)
                 -b address[#port]   (bind to source address/port)
                 -c class            (specify query class)
                 -f filename         (batch mode)
                 -p port             (specify port number)
                 -q name             (specify query name)
                 -r                  (do not read ~/.digrc)
                 -t type             (specify query type)
                 -u                  (display times in usec instead of msec)
                 -x dot-notation     (shortcut for reverse lookups)
                 --json              (print each reply as JSON)
        d-opt    is of the form +keyword[=value], where keyword is:
                 +[no]aaflag         (Set AA flag in query (+[no]aaflag))
                 +[no]additional     (Control display of additional section)
                 +[no]adflag         (Set AD flag in query (default on))
                 +[no]all            (Set or clear all display flags)
                 +[no]answer         (Control display of answer section)
                 +[no]authority      (Control display of authority section)
                 +bufsize[=###]      (Set EDNS0 Max UDP packet size)
                 +[no]cdflag         (Set checking disabled flag in query)
                 +[no]class          (Control display of class in records)
                 +[no]cmd            (Control display of command line -
                                      global option)
                 +[no]comments       (Control display of packet header
                                      and section name comments)
                 +[no]cookie[=###]   (Add a COOKIE option to the request)
                 +[no]crypto         (Control display of cryptographic
                                      fields in records)
                 +[no]dnssec         (Request DNSSEC records)
                 +[no]edns[=###]     (Set EDNS version) [0]
                 +ednsflags=###      (Set undefined EDNS flag bits)
                 +ednsopt=###[:value] (Send specified EDNS option)
                 +noednsopt          (Clear list of +ednsopt options)
                 +[no]expandaaaa     (Expand AAAA records)
                 +[no]expire         (Request time to expire)
                 +[no]fail           (Don't try next server on SERVFAIL)
                 +[no]header-only    (Send query without a question section)
                 +[no]identify       (ID responders in short answers)
                 +[no]ignore         (Don't revert to TCP for TC responses.)
                 +[no]keepalive      (Request EDNS TCP keepalive)
                 +[no]multiline      (Print records in an expanded format)
                 +[no]nsid           (Request Name Server ID)
                 +[no]nssearch       (Search all authoritative nameservers)
                 +[no]opcode=###     (Set the opcode of the request)
                 +qid=###            (Specify the query ID to use when sending
                                      queries)
                 +[no]qr             (Print question before sending)
                 +[no]question       (Control display of question section)
                 +[no]raflag         (Set RA flag in query (+[no]raflag))
                 +[no]rdflag         (Recursive mode (+[no]recurse))
                 +[no]recurse        (Recursive mode (+[no]rdflag))
                 +retry=###          (Set number of UDP retries) [2]
                 +[no]rrcomments     (Control display of per-record comments)
                 +[no]short          (Display nothing except short
                                      form of answers - global option)
                 +[no]split=##       (Split hex/base64 fields into chunks)
                 +[no]stats          (Control display of statistics)
                 +subnet=addr        (Set edns-client-subnet option)
                 +[no]tcflag         (Set TC flag in query (+[no]tcflag))
                 +[no]tcp            (TCP mode (+[no]vc))
                 +timeout=###        (Set query timeout) [5]
                 +[no]trace          (Trace delegation down from root [implies
                                      +dnssec])
                 +tries=###          (Set number of UDP attempts) [3]
                 +[no]ttlid          (Control display of ttls in records)
                 +[no]ttlunits       (Display TTLs in human-readable units)
                 +[no]unknownformat  (Print RDATA in RFC 3597 \"unknown\" format)
                 +[no]vc             (TCP mode (+[no]tcp))
                 +[no]zflag          (Set Z flag in query)
        global d-opts and servers (before host name) affect all queries.
        local d-opts and servers (after host name) affect only that lookup.
        -h                           (print help and exit)
        -v                           (print version and exit)
";

macro_rules! compatibility {
    () => {
        "dig-rs takes dig's command line: @server, names, types and classes in any \
order, -x for reverse lookups, -f batch files and +options. Options before the first \
name apply to every lookup, options after a name to that lookup only. +options may be \
shortened as long as they stay unambiguous.

Output follows BIND 9.20's dig: the header comment, the HEADER and flags lines, the OPT \
pseudosection, the sections and the statistics footer, with the same column layout and \
record formats. The version in the header comment reads dig-rs.

Not supported: TSIG (-k, -y), zone transfers (AXFR, IXFR), DNS over TLS, HTTPS and \
QUIC, +yaml, +padding and PROXY headers. Search lists (+search, +domain, +ndots) and \
IDN conversion are accepted and ignored.

--json prints each reply as a JSON object instead of dig's text."
    };
}

pub const COMPATIBILITY: &str = compatibility!();

pub const EXIT_STATUS: &str = "0 a reply was received (whatever its status), 1 usage error, \
8 the batch file could not be opened, 9 no reply from any server, 10 internal error such \
as a server name that does not resolve.";

/// The command line as clap sees it, for the man page and completions.
pub fn command() -> Command {
    let flag = |name: &'static str, short: char, help: &'static str| {
        Arg::new(name)
            .short(short)
            .action(ArgAction::SetTrue)
            .help(help)
    };
    let value = |name: &'static str, short: char, v: &'static str, help: &'static str| {
        Arg::new(name)
            .short(short)
            .value_name(v)
            .action(ArgAction::Append)
            .help(help)
    };
    Command::new("dig-rs")
        .version(env!("CARGO_PKG_VERSION"))
        .about("DNS lookup utility with dig's command line and output")
        .long_about(
            "Sends DNS queries over UDP or TCP and prints the replies the way BIND's dig does. \
             Arguments are @server, names, types, classes, -flags and +options, in any order.",
        )
        .disable_help_flag(true)
        .disable_version_flag(true)
        .arg(
            Arg::new("query").value_name("ARGS").num_args(0..).help(
                "@server, name, type, class and +options (see OPTIONS and the +options list)",
            ),
        )
        .arg(flag("ipv4", '4', "Use IPv4 only"))
        .arg(flag("ipv6", '6', "Use IPv6 only"))
        .arg(value(
            "bind",
            'b',
            "ADDRESS[#PORT]",
            "Source address for queries",
        ))
        .arg(value("class", 'c', "CLASS", "Query class (default IN)"))
        .arg(value(
            "file",
            'f',
            "FILE",
            "Batch mode: read lookups from FILE, one line each",
        ))
        .arg(value("port", 'p', "PORT", "Server port (default 53)"))
        .arg(value(
            "name",
            'q',
            "NAME",
            "Query name, even if it looks like a type or class",
        ))
        .arg(flag("norc", 'r', "Do not read ~/.digrc"))
        .arg(value("type", 't', "TYPE", "Query type (default A)"))
        .arg(flag("usec", 'u', "Print times in microseconds"))
        .arg(value(
            "reverse",
            'x',
            "ADDRESS",
            "Reverse lookup: PTR for an IPv4 or IPv6 address",
        ))
        .arg(flag("help", 'h', "Print help"))
        .arg(flag("version", 'v', "Print version"))
        .arg(
            Arg::new("json")
                .long("json")
                .action(ArgAction::SetTrue)
                .help("Print each reply as JSON"),
        )
        .after_long_help(concat!("Compatibility with dig:\n\n", compatibility!()))
}

#[cfg(test)]
mod tests {
    #[test]
    fn command_is_valid() {
        super::command().debug_assert();
    }
}
