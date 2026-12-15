//! End-to-end tests: the dig-rs binary and the library against the mock
//! DNS server on loopback.

mod common;

use std::process::Command;
use std::time::Duration;

use assert_cmd::cargo::cargo_bin;
use common::mock;
use dig_rs::Error;
use dig_rs::client::{Client, Options, Transport, exchange};
use dig_rs::wire::{Class, Message, Name, RType, rcode};

struct Out {
    code: i32,
    stdout: String,
    stderr: String,
}

fn dig(m: &mock::Mock, args: &str) -> Out {
    let mut cmd = Command::new(cargo_bin("dig-rs"));
    cmd.arg("@127.0.0.1").arg("-p").arg(m.port.to_string());
    cmd.args(args.split_whitespace());
    run(cmd)
}

fn run(mut cmd: Command) -> Out {
    // Keep a user's ~/.digrc out of the tests.
    cmd.env("HOME", std::env::temp_dir().join("dig-rs-no-home"));
    let o = cmd.output().unwrap();
    Out {
        code: o.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
    }
}

fn bare(args: &[&str]) -> Out {
    let mut cmd = Command::new(cargo_bin("dig-rs"));
    cmd.args(args);
    run(cmd)
}

#[test]
fn full_output() {
    let m = mock::start();
    let o = dig(&m, "www.example.test");
    assert_eq!(o.code, 0);
    let s = &o.stdout;
    assert!(s.starts_with(&format!(
        "\n; <<>> dig-rs {} <<>> @127.0.0.1 -p {}",
        env!("CARGO_PKG_VERSION"),
        m.port
    )));
    assert!(s.contains("; (1 server found)\n;; global options: +cmd\n;; Got answer:\n"));
    assert!(s.contains(";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: "));
    assert!(
        s.contains(";; flags: qr aa rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 1\n")
    );
    assert!(s.contains("; EDNS: version: 0, flags:; udp: 1232\n; COOKIE: "));
    assert!(s.contains(" (good)\n;; QUESTION SECTION:\n;www.example.test.\t\tIN\tA\n\n"));
    assert!(s.contains(";; ANSWER SECTION:\nwww.example.test.\t300\tIN\tA\t192.0.2.1\n"));
    assert!(s.contains(&format!(
        ";; SERVER: 127.0.0.1#{}(127.0.0.1) (UDP)\n",
        m.port
    )));
    assert!(s.contains(";; MSG SIZE  rcvd: "));
    assert!(s.ends_with("\n\n"));
}

#[test]
fn short_and_identify() {
    let m = mock::start();
    let o = dig(&m, "www.example.test +short");
    assert_eq!(o.stdout, "192.0.2.1\n192.0.2.2\n");
    let o = dig(&m, "alias.example.test +short");
    assert_eq!(o.stdout, "www.example.test.\n192.0.2.1\n192.0.2.2\n");
    let o = dig(&m, "www.example.test +short +identify");
    assert!(o.stdout.starts_with("192.0.2.1 from server 127.0.0.1 in "));
    let o = dig(&m, "-u www.example.test +short +identify");
    assert!(o.stdout.contains(" usec."));
}

#[test]
fn error_statuses() {
    let m = mock::start();
    let o = dig(&m, "nope.example.test");
    assert_eq!(o.code, 0);
    assert!(o.stdout.contains("status: NXDOMAIN"));
    assert!(
        o.stdout
            .contains(";; AUTHORITY SECTION:\nexample.test.\t\t3600\tIN\tSOA\tns1.example.test.")
    );
    let o = dig(&m, "servfail.example.test");
    assert_eq!(o.code, 0);
    assert!(o.stdout.contains("status: SERVFAIL"));
    let o = dig(&m, "refused.example.test +norecurse");
    assert!(o.stdout.contains("status: REFUSED"));
    let o = dig(&m, "ede.example.test");
    assert!(o.stdout.contains("; EDE: 18 (Prohibited): (not for you)\n"));
}

#[test]
fn timeouts_exit_9() {
    let m = mock::start();
    let o = dig(&m, "timeout.example.test +time=1 +tries=2");
    assert_eq!(o.code, 9);
    let line = format!(
        ";; communications error to 127.0.0.1#{}: timed out\n",
        m.port
    );
    assert_eq!(o.stdout.matches(&line).count(), 2);
    assert!(o.stdout.ends_with(";; no servers could be reached\n"));
    let o = dig(&m, "timeout.example.test +time=1 +tcp +tries=1");
    assert_eq!(o.code, 9);
    assert!(o.stdout.contains("failed: timed out."));
}

#[test]
fn closed_port() {
    let o = bare(&["@127.0.0.1", "-p", "1", "x.test", "+time=1", "+tries=1"]);
    assert_eq!(o.code, 9);
    assert!(
        o.stdout
            .contains(";; communications error to 127.0.0.1#1: connection refused")
    );
    let o = bare(&["@127.0.0.1", "-p", "1", "x.test", "+tcp", "+tries=2"]);
    assert_eq!(o.code, 9);
    assert_eq!(
        o.stdout
            .matches(
                ";; Connection to 127.0.0.1#1(127.0.0.1) for x.test failed: connection refused."
            )
            .count(),
        2
    );
    assert!(!o.stdout.contains("<<>>"));
}

#[test]
fn truncation_falls_back_to_tcp() {
    let m = mock::start();
    let o = dig(&m, "tc.example.test");
    assert!(
        o.stdout
            .starts_with(";; Truncated, retrying in TCP mode.\n")
    );
    assert!(o.stdout.contains("(TCP)"));
    assert!(o.stdout.contains("192.0.2.3"));
    let o = dig(&m, "tc.example.test +ignore");
    assert!(o.stdout.contains(";; flags: qr aa tc rd ra;"));
    assert!(o.stdout.contains("(UDP)"));
    let o = dig(&m, "big.example.test txt +noedns +short");
    assert!(
        o.stdout
            .starts_with(";; Truncated, retrying in TCP mode.\n")
    );
    assert_eq!(o.stdout.lines().count(), 41);
    let o = dig(&m, "www.example.test +tcp");
    assert!(o.stdout.contains("(TCP)"));
    let o = dig(&m, "example.test any +nostats +noall +answer");
    assert!(
        o.stdout
            .contains("IN\tLOC\t37 22 26.000 N 122 1 47.000 W 30.00m 30m 30m 10m")
    );
}

#[test]
fn reverse_and_multiple() {
    let m = mock::start();
    let o = dig(&m, "-x 192.0.2.1 +short");
    assert_eq!(o.stdout, "www.example.test.\n");
    let o = dig(&m, "-x 2001:db8::1 +noall +answer");
    assert!(o.stdout.contains("ip6.arpa. 3600 IN PTR www.example.test."));
    let o = dig(&m, "www.example.test example.test mx +short");
    assert_eq!(
        o.stdout,
        "192.0.2.1\n192.0.2.2\n10 mail.example.test.\n20 mail2.example.test.\n"
    );
    let o = dig(&m, "version.bind txt chaos +short");
    assert_eq!(o.stdout, "\"mock 1.0\"\n");
}

#[test]
fn edns_options() {
    let m = mock::start();
    let o = dig(&m, "www.example.test +nsid +subnet=192.0.2.0/24 +expire");
    assert!(o.stdout.contains("; NSID: 6d 6f 63 6b (\"mock\")\n"));
    assert!(o.stdout.contains("; CLIENT-SUBNET: 192.0.2.0/24/24\n"));
    assert!(o.stdout.contains("; EXPIRE: 3600 (1 hour)\n"));
    let o = dig(&m, "www.example.test +edns=1");
    assert!(
        o.stdout
            .starts_with(";; BADVERS, retrying with EDNS version 0.\n")
    );
    assert!(o.stdout.contains("status: NOERROR"));
    let o = dig(&m, "www.example.test +noedns");
    assert!(!o.stdout.contains("OPT PSEUDOSECTION"));
    let o = dig(&m, "www.example.test +dnssec +noall +answer +multiline");
    assert!(
        o.stdout
            .contains("RRSIG A 13 3 300 (\n\t\t\t\t20270115080000 ")
    );
    let o = dig(&m, "www.example.test +qr +nocookie");
    assert!(o.stdout.contains(";; Sending:\n"));
    assert!(o.stdout.contains(";; QUERY SIZE: "));
    let o = dig(&m, "www.example.test +opcode=notify +noall +comments");
    assert!(o.stdout.contains("status: NOTIMP"));
}

#[test]
fn json_output() {
    let m = mock::start();
    let o = dig(&m, "--json www.example.test");
    assert_eq!(o.code, 0);
    let v: serde_json::Value = serde_json::from_str(&o.stdout).unwrap();
    assert_eq!(v["response"]["status"], "NOERROR");
    assert_eq!(v["response"]["answer"][1]["data"], "192.0.2.2");
    assert_eq!(v["transport"], "UDP");
    let o = dig(&m, "--json timeout.example.test +time=1 +tries=1");
    assert_eq!(o.code, 9);
    let v: serde_json::Value = serde_json::from_str(&o.stdout).unwrap();
    assert_eq!(v["error"], "timed out");
    assert!(o.stderr.contains("timed out"));
}

#[test]
fn batch_files() {
    let m = mock::start();
    let dir = std::env::temp_dir().join(format!("dig-rs-batch-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let f = dir.join("batch");
    std::fs::write(
        &f,
        "www.example.test +short\nexample.test mx +short\n+bogus\n",
    )
    .unwrap();
    let o = dig(&m, &format!("-f {}", f.display()));
    assert_eq!(o.code, 1);
    assert!(o.stdout.contains("192.0.2.1\n"));
    assert!(o.stdout.contains("10 mail.example.test.\n"));
    assert!(o.stderr.contains("Invalid option: +bogus"));
    let o = dig(&m, &format!("-f {}", dir.join("missing").display()));
    assert_eq!(o.code, 8);
    assert!(o.stderr.contains("couldn't open specified batch file"));
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn digrc_is_read_unless_r() {
    let m = mock::start();
    let home = std::env::temp_dir().join(format!("dig-rs-home-{}", std::process::id()));
    std::fs::create_dir_all(&home).unwrap();
    std::fs::write(home.join(".digrc"), "+short\n").unwrap();
    let base = |extra: &[&str]| {
        let mut c = Command::new(cargo_bin("dig-rs"));
        c.args(["@127.0.0.1", "-p", &m.port.to_string(), "www.example.test"])
            .args(extra);
        c.env("HOME", &home);
        String::from_utf8_lossy(&c.output().unwrap().stdout).into_owned()
    };
    assert_eq!(base(&[]), "192.0.2.1\n192.0.2.2\n");
    assert!(base(&["-r"]).contains(";; ANSWER SECTION:"));
    std::fs::remove_dir_all(&home).ok();
}

#[test]
fn usage_help_version_man() {
    let o = bare(&["+bogus"]);
    assert_eq!(o.code, 1);
    assert!(
        o.stderr
            .starts_with("Invalid option: +bogus\nUsage:  dig-rs")
    );
    let o = bare(&["-h"]);
    assert_eq!(o.code, 0);
    assert!(o.stdout.starts_with("Usage:  dig-rs"));
    let o = bare(&["-v"]);
    assert_eq!(o.stderr, format!("dig-rs {}\n", env!("CARGO_PKG_VERSION")));
    let o = bare(&["--man"]);
    assert!(o.stdout.contains(".TH dig-rs"));
    assert!(o.stdout.contains(".SH COMPATIBILITY"));
    assert!(o.stdout.contains("+[no]trace"));
    for sh in ["bash", "zsh", "fish"] {
        let o = bare(&["--completions", sh]);
        assert_eq!(o.code, 0);
        assert!(o.stdout.contains("dig-rs"));
    }
    let o = bare(&["--completions", "nosh"]);
    assert_eq!(o.code, 1);
    let o = bare(&["@no-such-host.invalid", "x.test"]);
    assert_eq!(o.code, 10);
    assert!(
        o.stderr
            .contains("couldn't get address for 'no-such-host.invalid'")
    );
    let o = bare(&["@127.0.0.1", "a..b"]);
    assert_eq!(o.code, 10);
}

#[test]
fn trace_and_nssearch() {
    let m = mock::start();
    if !m.delegation {
        eprintln!("127.0.0.2 and 127.0.0.3 not available, skipping");
        return;
    }
    let o = dig(&m, "www.example.test +trace");
    assert_eq!(o.code, 0, "{}", o.stdout);
    assert!(o.stdout.contains(".\t\t\t518400\tIN\tNS\ta.root.test.\n"));
    assert!(o.stdout.contains("(a.root.test) in "));
    assert!(
        o.stdout
            .contains("example.test.\t\t3600\tIN\tNS\tns1.example.test.\n")
    );
    assert!(o.stdout.contains(&format!(
        ";; Received 213 bytes from 127.0.0.2#{}(ns1.example.test) in ",
        m.port
    )));
    let o = dig(&m, "example.test +nssearch");
    let lines: Vec<&str> = o.stdout.lines().collect();
    assert_eq!(lines.len(), 2);
    assert!(lines[0].starts_with("SOA ns1.example.test. hostmaster.example.test. 2026121501 7200 3600 1209600 30 from server 127.0.0.2 in "));
    let o = dig(&m, "nope.example.test +trace");
    assert!(o.stdout.contains("IN\tSOA\tns1.example.test."));
}

#[test]
fn library_client() {
    let m = mock::start();
    let server = format!("127.0.0.1:{}", m.port).parse().unwrap();
    let c = Client::new(vec![server]);
    let r = c
        .lookup(&Name::parse("www.example.test").unwrap(), RType::A)
        .unwrap();
    assert_eq!(r.message.answers.len(), 2);
    assert_eq!(r.transport, Transport::Udp);

    // Truncated over UDP: the client switches to TCP.
    let r = c
        .lookup(&Name::parse("tc.example.test").unwrap(), RType::A)
        .unwrap();
    assert_eq!(r.transport, Transport::Tcp);

    // A single exchange keeps the truncated reply.
    let mut q = Message::query(Name::parse("tc.example.test").unwrap(), RType::A, Class::IN);
    q.header.id = 4242;
    let r = exchange(&q, server, Transport::Udp, Duration::from_secs(2), None).unwrap();
    assert!(r.message.header.tc);

    // No reply.
    let quick = Client {
        servers: vec![server],
        options: Options {
            timeout: Duration::from_millis(300),
            tries: 1,
            ..Options::default()
        },
    };
    let e = quick
        .lookup(&Name::parse("timeout.example.test").unwrap(), RType::A)
        .unwrap_err();
    assert!(matches!(e, Error::Timeout));

    // SERVFAIL from the first server, an answer from the second.
    let both = Client {
        servers: vec![server, server],
        options: Options {
            next_on_servfail: true,
            ..Options::default()
        },
    };
    let r = both
        .query(&Message::query(
            Name::parse("servfail.example.test").unwrap(),
            RType::A,
            Class::IN,
        ))
        .unwrap();
    assert_eq!(r.message.rcode(), rcode::SERVFAIL);
    let tcp = Client {
        servers: vec![server],
        options: Options {
            tcp: true,
            ..Options::default()
        },
    };
    let r = tcp
        .lookup(&Name::parse("example.test").unwrap(), RType::MX)
        .unwrap();
    assert_eq!(r.transport, Transport::Tcp);
    assert_eq!(r.message.answers.len(), 2);
}
