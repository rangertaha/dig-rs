#!/usr/bin/env bash
# Black-box comparison with BIND's dig. Starts the test suite's mock DNS
# server on loopback, runs dig and dig-rs with the same arguments against
# it, and diffs stdout and the exit status. Query ids, times, dates,
# cookies and the version in the header comment are masked.
#
# Usage: scripts/compare.sh            (all cases)
#        scripts/compare.sh -v         (also print the diffs)
set -u

RS="${RS_BIN:-./target/release/dig-rs}"
MOCK="${MOCK_BIN:-./target/release/examples/mockdns}"
ORIG="${ORIG_BIN:-dig}"
verbose=0
[ "${1:-}" = "-v" ] && verbose=1

if ! command -v "$ORIG" >/dev/null 2>&1; then
    echo "dig not found, skipping comparison"
    exit 0
fi
for b in "$RS" "$MOCK"; do
    if [ ! -x "$b" ]; then
        echo "$b not found: cargo build --release --examples"
        exit 2
    fi
done

tmp="$(mktemp -d)"
coproc MOCKSRV { "$MOCK"; }
read -r port <&"${MOCKSRV[0]}"
trap 'kill "$MOCKSRV_PID" 2>/dev/null; rm -rf "$tmp"' EXIT

printf 'www.example.test\nexample.test mx +short\n\n-x 192.0.2.1\n' > "$tmp/batch"

norm() {
    sed -E \
        -e 's/^; <<>> (DiG [^ ]+|dig-rs [^ ]+) <<>>/; <<>> VERSION <<>>/' \
        -e 's/(status: [A-Z0-9]+, id: )[0-9]+/\1ID/' \
        -e 's/^;; Query time: [0-9]+ (msec|usec)/;; Query time: T/' \
        -e 's/^;; WHEN: .*/;; WHEN: DATE/' \
        -e 's/^; COOKIE: [0-9a-f]+/; COOKIE: C/' \
        -e 's/ in [0-9]+ ms\.?$/ in T ms/' \
        -e 's/ in [0-9]+ ms$/ in T ms/'
}

S="@127.0.0.1 -p $port"
cases=(
    "$S www.example.test"
    "$S www.example.test aaaa"
    "$S example.test any"
    "$S alias.example.test"
    "$S nope.example.test"
    "$S example.test ptr"
    "$S servfail.example.test"
    "$S refused.example.test"
    "$S ede.example.test"
    "$S version.bind txt chaos"
    "$S example.test mx +short"
    "$S www.example.test +short +identify"
    "$S example.test txt +noall +answer"
    "$S example.test soa +multiline"
    "$S example.test soa +multiline +norrcomments"
    "$S example.test dnskey"
    "$S example.test dnskey +multiline"
    "$S example.test dnskey +nocrypto"
    "$S example.test dnskey +rrcomments"
    "$S example.test ds"
    "$S example.test ds +multiline"
    "$S example.test cds"
    "$S example.test cdnskey"
    "$S example.test nsec"
    "$S 0p9mhaveqvm6t7vbl5lop2u3t2rp3tom.example.test nsec3"
    "$S 0p9mhaveqvm6t7vbl5lop2u3t2rp3tom.example.test nsec3 +multiline"
    "$S example.test nsec3param"
    "$S www.example.test a +dnssec"
    "$S www.example.test a +dnssec +multiline"
    "$S www.example.test a +dnssec +nocrypto"
    "$S example.test sshfp"
    "$S example.test sshfp +multiline"
    "$S _443._tcp.www.example.test tlsa"
    "$S _443._tcp.www.example.test tlsa +multiline"
    "$S smime.example.test smimea"
    "$S example.test openpgpkey"
    "$S example.test zonemd"
    "$S example.test csync"
    "$S example.test loc"
    "$S example.test https"
    "$S example.test svcb"
    "$S example.test type65534"
    "$S example.test type65534 +multiline"
    "$S example.test a +unknownformat"
    "$S example.test uri"
    "$S _sip._udp.example.test srv"
    "$S example.test naptr"
    "$S example.test caa"
    "$S example.test hinfo"
    "$S example.test rp"
    "$S example.test afsdb"
    "$S example.test kx"
    "$S example.test spf"
    "$S old.example.test dname"
    "$S zero.example.test +ttlunits"
    "$S example.test soa +ttlunits"
    "$S www.example.test aaaa +expandaaaa"
    "$S www.example.test +nottlid"
    "$S www.example.test +noclass"
    "$S www.example.test +nottlid +noclass"
    "$S www.example.test +nocomments"
    "$S www.example.test +noquestion"
    "$S www.example.test +nostats"
    "$S www.example.test +nocmd"
    "$S www.example.test +noall"
    "$S www.example.test +noall +answer +authority"
    "$S www.example.test +norecurse"
    "$S www.example.test +nsid"
    "$S www.example.test +subnet=192.0.2.0/24"
    "$S www.example.test +expire"
    "$S www.example.test +noedns"
    "$S www.example.test +nocookie"
    "$S www.example.test +edns=1"
    "$S www.example.test +bufsize=4096"
    "$S www.example.test +cd +noad"
    "$S www.example.test +tcp"
    "$S www.example.test +vc +short"
    "$S tc.example.test"
    "$S tc.example.test +ignore"
    "$S big.example.test txt +noedns"
    "$S big.example.test txt +noedns +ignore +noall +comments"
    "$S example.test ns"
    "$S -x 192.0.2.1"
    "$S -x 2001:db8::1 +short"
    "$S -t mx -q example.test"
    "$S www.example.test example.test mx alias.example.test +short"
    "$S www.example.test +noall +answer example.test mx"
    "$S -f $tmp/batch +nostats"
    "$S www.example.test +qr +nocookie"
    "$S timeout.example.test +time=1 +tries=1"
    "$S timeout.example.test +time=1 +retry=1"
    "@127.0.0.1 -p 1 www.example.test +time=1 +tries=1"
    "@127.0.0.1 -p 1 www.example.test +tcp +time=1"
    "$S www.example.test +bogus"
    "$S -f /nonexistent/batch"
    "$S www.example.test +trace"
    "$S example.test +nssearch"
)

# Known, intended differences (see README). Output is not compared for
# these: dig looks up name server addresses through the system resolver,
# which does not know the mock's names; dig-rs uses glue and the server
# given with @.
known=" www.example.test +trace | example.test +nssearch "

same=0
known_diff=0
diffs=0
for c in "${cases[@]}"; do
    # shellcheck disable=SC2086
    "$ORIG" -r $c >"$tmp/a" 2>/dev/null; ea=$?
    # shellcheck disable=SC2086
    "$RS" -r $c >"$tmp/b" 2>/dev/null; eb=$?
    a="$(norm <"$tmp/a")"
    b="$(norm <"$tmp/b")"
    if [ "$a" = "$b" ] && [ "$ea" = "$eb" ]; then
        same=$((same + 1))
    elif [[ "$known" == *" ${c#"$S "} "* ]]; then
        known_diff=$((known_diff + 1))
        echo "KNOWN: dig $c (exit $ea vs $eb)"
    else
        diffs=$((diffs + 1))
        echo "DIFF: dig $c (exit $ea vs $eb)"
        if [ "$verbose" = 1 ]; then
            diff <(printf '%s\n' "$a") <(printf '%s\n' "$b") | sed 's/^/    /'
        fi
    fi
done
echo "$same the same, $known_diff known differences, $diffs different, of ${#cases[@]} cases"
[ "$diffs" = 0 ]
