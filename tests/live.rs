//! Queries over the internet through the system's resolver. Ignored by
//! default; run sparingly with: cargo test --test live -- --ignored

use std::process::Command;

use assert_cmd::cargo::cargo_bin;

fn dig(args: &[&str]) -> (i32, String) {
    let o = Command::new(cargo_bin("dig-rs"))
        .arg("-r")
        .args(args)
        .output()
        .unwrap();
    (
        o.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&o.stdout).into_owned(),
    )
}

#[test]
#[ignore]
fn example_com() {
    let (code, out) = dig(&["example.com"]);
    assert_eq!(code, 0);
    assert!(out.contains("status: NOERROR"));
    assert!(out.contains("example.com.\t\t"));
    assert!(out.contains("\tIN\tA\t"));
}

#[test]
#[ignore]
fn reverse_lookup() {
    let (code, out) = dig(&["-x", "8.8.8.8", "+short"]);
    assert_eq!(code, 0);
    assert_eq!(out, "dns.google.\n");
}

#[test]
#[ignore]
fn dnssec_and_tcp() {
    let (code, out) = dig(&[
        "example.com",
        "dnskey",
        "+dnssec",
        "+tcp",
        "+multiline",
        "+noall",
        "+answer",
    ]);
    assert_eq!(code, 0);
    assert!(out.contains("; KSK; alg = "));
}
