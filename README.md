# dig-rs

[![Build](https://github.com/rangertaha/dig-rs/actions/workflows/release.yml/badge.svg)](https://github.com/rangertaha/dig-rs/actions/workflows/release.yml)
[![Coverage](https://img.shields.io/endpoint?url=https://rangertaha.github.io/dig-rs/coverage.json)](https://rangertaha.github.io/dig-rs/)
[![Release](https://img.shields.io/github/v/release/rangertaha/dig-rs)](https://github.com/rangertaha/dig-rs/releases/latest)
[![crates.io](https://img.shields.io/crates/v/dig-rs.svg)](https://crates.io/crates/dig-rs)
[![Docs](https://img.shields.io/badge/docs-site-blue.svg)](https://rangertaha.github.io/dig-rs/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Rust 1.88+](https://img.shields.io/badge/rust-1.88%2B-orange.svg)](https://www.rust-lang.org)
[![Dependencies](https://deps.rs/repo/github/rangertaha/dig-rs/status.svg)](https://deps.rs/repo/github/rangertaha/dig-rs)
[![Downloads](https://img.shields.io/github/downloads/rangertaha/dig-rs/total)](https://github.com/rangertaha/dig-rs/releases)
[![Stars](https://img.shields.io/github/stars/rangertaha/dig-rs)](https://github.com/rangertaha/dig-rs/stargazers)

A Rust rewrite of BIND's `dig`. It sends DNS queries over UDP or TCP and prints the replies the way dig does, so scripts and habits built around dig carry over (see [Compared with dig](#compared-with-dig)). It is also a library crate with a small query API, meant as the base for other DNS tools.

* dig's command line: `@server`, name, type and class in any order, `-x` reverse lookups, `-4`/`-6`, `-p`, `-t`, `-c`, `-q`, `-b`, `-u`, `-f` batch files and several lookups on one line
* `+options` for display (`+short`, `+noall`, `+answer`, `+multiline`, `+ttlunits`, `+nottlid`, `+noclass`, `+identify`, ...), flags (`+norecurse`, `+cdflag`, `+adflag`, ...) and transport (`+tcp`, `+ignore`, `+time`, `+tries`, `+retry`)
* EDNS0 with `+bufsize`, `+edns`, `+dnssec`, `+cookie`, `+nsid`, `+subnet`, `+expire`, `+ednsopt`
* `+trace` from the root and `+nssearch` over a zone's name servers
* Common record types, including DNSKEY, DS, RRSIG, NSEC, NSEC3, TLSA, SSHFP, SVCB/HTTPS and LOC, printed as dig prints them
* TCP fallback when a UDP reply is truncated
* dig's exit codes: 0, 1 usage, 8 batch file, 9 no reply, 10 internal error
* `--json` output

![dig-rs querying example.com](docs/images/query.png)

## Requirements

* [Rust](https://www.rust-lang.org/tools/install) 1.88 or newer (edition 2024)

## Installation

Download the `.deb`, `.rpm` or tarball for x86_64 or aarch64 from the
[Releases](https://github.com/rangertaha/dig-rs/releases) page. All of them
hold a static binary, so they install on any distribution release. They
include the man page and bash, zsh and fish completions.

```bash
sudo dpkg -i dig-rs_0.1.0-1_amd64.deb      # or _arm64.deb
# or
sudo rpm -i dig-rs-0.1.0-1.x86_64.rpm      # or .aarch64.rpm
```

From crates.io:

```bash
cargo install dig-rs
```

From source:

```bash
git clone https://github.com/rangertaha/dig-rs
cd dig-rs
cargo build --release
```

## Usage

The default output, with the server from `/etc/resolv.conf` or one given with `@`:

```
$ dig-rs @1.1.1.1 example.com aaaa

; <<>> dig-rs 0.1.0 <<>> @1.1.1.1 example.com aaaa
; (1 server found)
;; global options: +cmd
;; Got answer:
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 15909
;; flags: qr rd ra ad; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 1

;; OPT PSEUDOSECTION:
; EDNS: version: 0, flags:; udp: 1232
;; QUESTION SECTION:
;example.com.			IN	AAAA

;; ANSWER SECTION:
example.com.		179	IN	AAAA	2606:4700:10::ac42:93f3
example.com.		179	IN	AAAA	2606:4700:10::6814:179a

;; Query time: 23 msec
;; SERVER: 1.1.1.1#53(1.1.1.1) (UDP)
;; WHEN: Tue Dec 15 13:20:33 UTC 2026
;; MSG SIZE  rcvd: 96

```

Only the data, and a reverse lookup:

```
$ dig-rs example.com mx +short
0 .
$ dig-rs -x 8.8.8.8 +short
dns.google.
```

DNSSEC records:

```
$ dig-rs example.com ds +dnssec +noall +answer
example.com.		86400	IN	DS	2371 13 2 C988EC423E3880EB8DD8A46FE06CA230EE23F35B578D64E78B29C3E1 C83D245A
example.com.		86400	IN	RRSIG	DS 13 2 86400 20261219013633 20261212002633 65344 com. mP2kD1yRLa0+Ms3q+eFQ5kpxvA6FuI77buqz87rruz2Ru9oa1PzKr1aX wd0J6xVtSAbIHqQek8ocQ+G5Vz6zCQ==
```

Several lookups on one line, with options for each, or from a file with `-f`:

```
$ dig-rs example.com +noall +answer example.com aaaa +noall +answer
example.com.		195	IN	A	104.20.23.154
example.com.		195	IN	A	172.66.147.243
example.com.		135	IN	AAAA	2606:4700:10::6814:179a
example.com.		135	IN	AAAA	2606:4700:10::ac42:93f3
```

The SOA from each of a zone's name servers:

```
$ dig-rs example.com +nssearch
SOA elliott.ns.cloudflare.com. dns.cloudflare.com. 2422151317 10000 2400 604800 1800 from server 108.162.192.162 in 21 ms.
SOA elliott.ns.cloudflare.com. dns.cloudflare.com. 2422151317 10000 2400 604800 1800 from server 172.64.32.162 in 22 ms.
...
```

Following the delegations down from the root:

![dig-rs +trace](docs/images/trace.png)

JSON, one object per lookup:

```
$ dig-rs example.com --json
{
  "query": {
    "name": "example.com.",
    "type": "A",
    "class": "IN"
  },
  "server": "1.1.1.1#53",
  "server_name": "1.1.1.1",
  "transport": "UDP",
  "query_time_ms": 68,
  "msg_size": 72,
  "response": {
    "id": 62609,
    "opcode": "QUERY",
    "status": "NOERROR",
    "flags": ["qr", "rd", "ra", "ad"],
    "question": [...],
    "answer": [
      {
        "name": "example.com.",
        "type": "A",
        "class": "IN",
        "ttl": 54,
        "data": "104.20.23.154"
      },
      ...
```

`dig-rs -h` lists every option and `man dig-rs` describes them.

### As a library

```rust
use dig_rs::client::Client;
use dig_rs::wire::{Name, RType};

let client = Client::new(vec!["1.1.1.1:53".parse().unwrap()]);
let reply = client.lookup(&Name::parse("example.com").unwrap(), RType::MX).unwrap();
for r in &reply.message.answers {
    println!("{}", dig_rs::text::record(r, &Default::default()));
}
```

`wire` encodes and decodes messages, `rdata` holds typed record data,
`text` prints records in dig's format and `client` sends queries with
retries, several servers and TCP fallback.

## Compared with dig

dig-rs was written from dig's man page and its observed output. The
comparison script starts the test suite's mock DNS server on loopback, runs
BIND 9.20's dig and dig-rs with the same arguments against it, and diffs
stdout and the exit status, with query ids, times, dates and cookies
masked:

```bash
make compare
```

Last run: 95 of 97 cases the same and 2 known differences (below). The
cases cover every record type above in default, `+multiline`, `+nocrypto`
and `+unknownformat` form, the display, flag and EDNS options, truncation,
timeouts, refused connections, SERVFAIL, NXDOMAIN, BADVERS, batch files and
usage errors. `cargo test` runs a shorter list of the same comparison when
dig is installed.

The same query with each tool:

| dig-rs | dig |
|---|---|
| ![dig-rs](docs/images/compare-dig-rs.png) | ![dig](docs/images/compare-dig.png) |

Differences:

* The header comment says `dig-rs 0.1.0` instead of the BIND version, and
  `-v` prints `dig-rs 0.1.0`.
* `+trace` and `+nssearch` take name server addresses from glue, or look
  them up through the server given with `@`. dig uses the system resolver,
  so the two can differ on private or test zones. `+trace` asks the name
  servers in the order the referral lists them; dig picks one at random.
* `-b` sets the source address for UDP only.
* Search lists (`+search`, `+domain`, `+ndots`) and IDN conversion are
  accepted and ignored; names are always taken as absolute.
* Not supported, and an error if given: TSIG (`-k`, `-y`), zone transfers
  (AXFR, IXFR), DNS over TLS, HTTPS and QUIC, `+yaml`, `+padding` and PROXY
  headers.
* `+qr` prints the query once, not once per retry.
* `--json` is new.

## Documentation

The docs site at https://rangertaha.github.io/dig-rs/ goes live once Pages
publishes from a version tag. The library API is documented on
[docs.rs](https://docs.rs/dig-rs). See also
[CONTRIBUTING.md](CONTRIBUTING.md) and the [CHANGELOG](CHANGELOG.md).

## TODO

* Zone transfers (AXFR, IXFR)
* DNS over TLS, HTTPS and QUIC
* TSIG (`-k`, `-y`)
* DNSSEC validation
* `+yaml` output
* Search lists and `+ndots`
* A `-b` source address for TCP
* `+padding` and PROXY headers

## License

MIT, see [LICENSE](LICENSE).
