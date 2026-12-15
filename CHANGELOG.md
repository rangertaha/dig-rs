# Changelog

All notable changes to this project are kept here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-15

### Added

- DNS lookups over UDP and TCP with dig's command line: @server, name, type
  and class in any order, -x reverse lookups (IPv4, partial IPv4 and IPv6),
  -4, -6, -b, -c, -p, -q, -t, -u, -r, and several lookups on one line with
  global and per-lookup options.
- Batch mode with -f (a file or - for stdin), and ~/.digrc unless -r.
- Output matching BIND 9.20's dig: the header comment, the HEADER and flags
  lines, the OPT pseudosection (COOKIE, NSID, CLIENT-SUBNET, EXPIRE,
  TCP-KEEPALIVE, EDE and other options), the sections in dig's columns and
  the statistics footer.
- Display options +short, +[no]all, +answer, +authority, +additional,
  +question, +comments, +stats, +cmd, +identify, +multiline, +rrcomments,
  +ttlid, +ttlunits, +class, +crypto, +split, +unknownformat, +expandaaaa
  and +qr.
- Query options +[no]recurse, +aaflag, +adflag, +cdflag, +raflag, +tcflag,
  +zflag, +qid, +opcode and +header-only.
- EDNS0 with +bufsize, +edns, +noedns, +ednsflags, +dnssec, +cookie, +nsid,
  +subnet, +expire, +keepalive and +ednsopt, and a retry with the server's
  version on BADVERS.
- +tcp, +ignore, +time, +tries, +retry and +fail; TCP fallback when a UDP
  reply is truncated; ANY queries over TCP as dig sends them.
- +trace from the root servers and +nssearch over a zone's name servers.
- Record data for A, AAAA, NS, CNAME, PTR, DNAME, MX, KX, SOA, TXT, SPF,
  HINFO, RP, AFSDB, SRV, NAPTR, CAA, DS, CDS, DNSKEY, CDNSKEY, RRSIG, NSEC,
  NSEC3, NSEC3PARAM, TLSA, SMIMEA, SSHFP, URI, OPENPGPKEY, SVCB, HTTPS, LOC,
  ZONEMD and CSYNC, and RFC 3597 form for other types.
- dig's exit codes: 0, 1 usage, 8 batch file, 9 no reply, 10 internal error.
- --json output, one object per lookup.
- A library crate: wire format, typed record data, dig's presentation
  format and a client with retries, several servers and TCP fallback.
- A mock DNS server for the tests, e2e tests against it, a comparison with
  BIND's dig (scripts/compare.sh and tests/compare.rs) and ignored live
  tests.
- .deb, .rpm and tarballs for x86_64 and aarch64, all with a static musl
  binary, a man page and bash, zsh and fish completions.

[Unreleased]: https://github.com/rangertaha/dig-rs/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/rangertaha/dig-rs/releases/tag/v0.1.0
