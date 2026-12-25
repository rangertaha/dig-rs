# Contributing

Thanks for taking a look. Bug reports and small focused pull requests are welcome.

## Build and test

```bash
make build        # cargo build --release
make test         # unit, e2e and comparison tests
make e2e          # end-to-end tests against the mock DNS server
make compare      # black-box diff against BIND's dig (if installed)
make check        # everything CI runs
```

The tests start a mock DNS server on loopback (`tests/common/mock.rs`), so
they need no network. The `+trace` tests also use 127.0.0.2 and 127.0.0.3
and are skipped where those can't be bound. A few live queries are ignored
by default; run them sparingly:

```bash
cargo test --test live -- --ignored
```

You can also run the tools directly:

```bash
cargo run -- example.com mx +short
cargo run --example mockdns      # prints the port it listens on
```

## Code style

Run these before opening a pull request:

```bash
cargo fmt
cargo clippy --all-targets -- -D warnings
```

Keep pull requests small and focused on one change. Update CHANGELOG.md when the
change is user-facing.

## Clean-room rule

dig-rs is written from dig's man page and its observed output. Do not copy or
translate code from BIND. The comparison script runs both programs against the
same server and diffs the output; it never reads BIND's source.

## Releases

1. Bump `version` in `Cargo.toml` and add a section to `CHANGELOG.md`.
2. Commit.
3. Tag `vX.Y.Z` (matching the Cargo.toml version) and push the tag.
4. Start the release: `gh workflow run release.yml --ref vX.Y.Z`

The release workflow builds the `.deb`, `.rpm` and a
static tarball and attaches them to a GitHub Release.

## Code of conduct

This project follows the [Code of Conduct](CODE_OF_CONDUCT.md).
