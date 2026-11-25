# Contributing

Thanks for helping. The most useful contributions are new or corrected **rules**.

## Adding or fixing a rule

Rules live in [`rules/rules.toml`](rules/rules.toml) and are compiled into the binary.
A minimal rule:

```toml
[[rule]]
id = "my-crate"                # unique, a-z 0-9 and -
crate = "my-crate"             # exact crates.io name
title = "What the crate is"
reference = "https://docs.rs/my-crate"
algorithms = [
  { name = "X25519", primitive = "key-agree", status = "quantum-vulnerable" },
]
examples = [{ version = "1.4.2" }]
```

Optional fields:

| Field | Use |
|---|---|
| `versions` | `">=1.2.0, <2.0.0"`: comparisons with full versions only |
| `features_all` / `features_any` / `features_none` | match on the Cargo features enabled for the crate |
| `group` | rules in one group are tried in file order, first match wins (all must target the same crate) |
| `status` | the verdict for the project; defaults to the worst algorithm status |
| `category = "tls"` | shows the finding in the "TLS key exchange" headline |
| `basis` | `compiled` (default): the crate provides the algorithms; `configured`: its version and features make it use them by default, as with a TLS library's key exchange groups |
| `linked = true` | the crate is a build-dependency whose output is linked into the binary (vendored C libraries such as `openssl-src`) |
| `note`, `fix` | one or two sentences each |
| `advisory` | `{ id = "CVE-...", url = "https://..." }` |

Algorithm fields: `name`, `primitive` (CycloneDX 1.6 values such as `signature`, `kem`,
`key-agree`, `ae`, `hash`, `mac`, `kdf`), `status`, and optionally `functions`,
`parameter_set`, `nist_level` (0-6), `basis` (overrides the rule's) and `versions`
(list the algorithm only for some versions of the crate; the rule then needs an
explicit `status`).

### Examples are required

`examples` are test cases: the crate version, the features Cargo enabled (as
`cargo metadata` lists them, including `default`), and whether the rule applies.
Every rule needs one that matches. A rule with `versions` or `features_*` also needs
one with `matches = false`, ideally on the other side of the condition:

```toml
examples = [
  { version = "0.23.46", features = ["aws_lc_rs", "default", "prefer-post-quantum", "std"] },
  { version = "0.23.46", features = ["aws_lc_rs", "std"], matches = false },
]
```

Examples are checked against the whole rule set, so group order counts: a
`matches = false` case passes when an earlier rule in the group wins. Use versions
and feature sets that exist; the crates.io index (`https://index.crates.io/`) lists
both. `cargo test` fails on a missing or failing example, and `cargo cbom --check-rules`
runs them (with `--rules my-rules.toml`, yours too).

Please:

1. **Check the claim in the crate's published source**, not only its docs, and name the
   version you checked in the note ("checked in 1.2.3"). Version-specific behavior is
   what makes this tool useful, and also what goes stale.
2. Keep notes short and factual.
3. Add examples (above). For behavior that depends on how crates are combined, add a
   fixture test as well (see below).
4. If the rule decides a TLS verdict for a popular crate, add a probe to
   [`ci/probes.toml`](ci/probes.toml).

You can try a rule without rebuilding: `cargo cbom --rules my-rules.toml`.

## Tests

```sh
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --all --check
```

Integration tests run the binary on saved `cargo metadata` output in
`tests/fixtures/`, so they need no network. To add a fixture, create a small probe
project, then:

```sh
cargo metadata --format-version 1 --manifest-path probe/Cargo.toml > metadata.json
python3 tests/fixtures/make_fixture.py metadata.json > tests/fixtures/NAME.json
```

The script keeps only the fields cargo-cbom reads and removes local paths (name the
probe directory `p_something` so its path is replaced too). `tests/schema/` holds the
official CycloneDX 1.6 JSON schemas used to validate every generated CBOM.

## Upstream check

[`.github/workflows/upstream.yml`](.github/workflows/upstream.yml) runs every Monday
and on demand. [`ci/check_upstream.py`](ci/check_upstream.py) resolves each probe in
[`ci/probes.toml`](ci/probes.toml) against the newest crates.io releases, compares the
TLS rules cargo-cbom reports with the probe's `expect` list, and checks that every
feature a rule matches on still exists upstream. On drift it opens an issue (or
comments on the open one). To run it locally (needs network access):

```sh
cargo build --release
python3 ci/check_upstream.py --bin target/release/cargo-cbom
```

## Code

- Rust 1.86 or later (the MSRV is checked in CI).
- New dependencies need a good reason; the tool should stay quick to install.
- By contributing you agree that your work is dual-licensed under MIT and Apache-2.0.
