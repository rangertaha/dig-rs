//! Side by side with BIND's dig: both run against the mock server and their
//! output must match once query ids, times, dates, cookies and the version
//! in the header comment are masked. Skipped when dig is not installed.
//! scripts/compare.sh runs a longer list of cases.

mod common;

use std::process::Command;

use assert_cmd::cargo::cargo_bin;
use common::mock;

fn dig_available() -> bool {
    Command::new("dig")
        .arg("-v")
        .output()
        .is_ok_and(|o| o.status.success())
}

fn mask(s: &str) -> String {
    s.lines()
        .map(|l| {
            if l.starts_with("; <<>> ") {
                let rest = l.splitn(3, "<<>>").nth(2).unwrap_or("");
                format!("; <<>> VERSION <<>>{rest}")
            } else if let Some(i) = l.find(", id: ") {
                format!("{}, id: ID", &l[..i])
            } else if l.starts_with(";; Query time: ") {
                ";; Query time: T".into()
            } else if l.starts_with(";; WHEN: ") {
                ";; WHEN: DATE".into()
            } else if let Some(rest) = l.strip_prefix("; COOKIE: ") {
                format!(
                    "; COOKIE: C{}",
                    rest.split_once(' ')
                        .map(|(_, s)| format!(" {s}"))
                        .unwrap_or_default()
                )
            } else if let Some(i) = l.rfind(" in ").filter(|_| l.ends_with(" ms.")) {
                format!("{} in T ms.", &l[..i])
            } else {
                l.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn run(prog: &std::path::Path, port: u16, args: &str) -> (String, i32) {
    let o = Command::new(prog)
        .args(["-r", "@127.0.0.1", "-p", &port.to_string()])
        .args(args.split_whitespace())
        .output()
        .unwrap();
    (
        mask(&String::from_utf8_lossy(&o.stdout)),
        o.status.code().unwrap_or(-1),
    )
}

#[test]
fn matches_bind_dig() {
    if !dig_available() {
        eprintln!("dig not installed, skipping");
        return;
    }
    let m = mock::start();
    let rs = cargo_bin("dig-rs");
    let dig = std::path::PathBuf::from("dig");
    let cases = [
        "www.example.test",
        "www.example.test aaaa",
        "example.test any",
        "alias.example.test",
        "nope.example.test",
        "servfail.example.test",
        "refused.example.test",
        "ede.example.test",
        "version.bind txt chaos",
        "example.test mx +short",
        "www.example.test +short +identify",
        "example.test soa +multiline",
        "example.test dnskey +multiline",
        "example.test dnskey +nocrypto",
        "example.test ds",
        "www.example.test +dnssec +multiline",
        "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom.example.test nsec3",
        "_443._tcp.www.example.test tlsa +multiline",
        "example.test https",
        "example.test loc",
        "example.test type65534",
        "example.test a +unknownformat",
        "_sip._udp.example.test srv",
        "example.test naptr",
        "example.test caa",
        "example.test soa +ttlunits",
        "www.example.test +nottlid +noclass",
        "www.example.test +noall +answer +authority",
        "www.example.test +nsid +subnet=192.0.2.0/24",
        "www.example.test +noedns",
        "www.example.test +edns=1",
        "www.example.test +tcp",
        "tc.example.test",
        "tc.example.test +ignore",
        "big.example.test txt +noedns",
        "-x 192.0.2.1",
        "-x 2001:db8::1 +short",
        "www.example.test example.test mx alias.example.test +short",
        "www.example.test +qr +nocookie",
    ];
    let mut bad = Vec::new();
    for c in cases {
        let a = run(&dig, m.port, c);
        let b = run(&rs, m.port, c);
        if a != b {
            bad.push(format!(
                "dig {c}\n--- dig (exit {})\n{}\n--- dig-rs (exit {})\n{}",
                a.1, a.0, b.1, b.0
            ));
        }
    }
    assert!(
        bad.is_empty(),
        "{} of {} cases differ:\n{}",
        bad.len(),
        cases.len(),
        bad.join("\n\n")
    );
}
