# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [0.1.1] - 2026-11-25

### Fixed

- Vendored OpenSSL was missed. `openssl-src` is a build-dependency of `openssl-sys`,
  so a scan of normal dependencies never reached it, and projects using `openssl`
  with the `vendored` feature were told that no TLS library was found. Rules can now
  mark such crates `linked = true`, and they are scanned as shipped code.
- rustls findings listed only part of what each provider offers. They now include the
  classical fallback groups and the certificate signature algorithms, with
  ML-DSA-44/65/87 for aws-lc-rs from rustls 0.23.44 (where ML-DSA certificates were
  enabled by default). Key exchange verdicts are unchanged.
- OpenSSL key exchange groups now follow the default group lists in the sources
  (X448, P-521, FFDHE, and SecP256r1MLKEM768 and curveSM2MLKEM768 from OpenSSL 4.0).
- `rustls-pq-preferred` and `rustls-pq-not-preferred` no longer include rustls 0.24
  pre-releases in their version range (the 0.24 rule already took precedence).

### Added

- Rule examples: every built-in rule has test cases that `cargo test` runs, and rules
  with version or feature conditions also have a case where they must not match.
  `cargo cbom --check-rules` runs them, including those in `--rules` files.
- Analysis basis: findings and algorithms in the JSON carry `basis` (`configured` or
  `compiled`), and CBOM crypto assets record it as CycloneDX `evidence.identity`
  (technique `manifest-analysis`, confidence 0.9 or 0.5).
- Rule algorithms can be limited to some crate versions (`versions`) and set their own
  `basis`.
- Weekly upstream check: probe projects resolved against the newest crates.io
  releases must keep their expected TLS verdicts, and every feature a rule matches on
  must still exist upstream. Drift opens an issue.
- Fixtures for a two-member workspace (feature unification compiles both rustls
  providers) and for vendored OpenSSL.

### Changed

- The text report groups algorithms by primitive and wraps long lists.
- CBOM crypto assets merge `cryptoFunctions` from every crate that lists them.
- The published crate no longer includes `tests/schema/README.md`.

## [0.1.0] - 2026-11-24

### Added

- `cargo cbom` subcommand that walks the resolved dependency graph from
  `cargo metadata` (host target by default; `--target`, `--all-targets`), with
  dev-dependencies and build-time code as opt-in scopes.
- Feature- and version-aware rules (85 rules, 70 crates), including rustls provider
  and `prefer-post-quantum` detection, ureq, BoringSSL, vendored and system OpenSSL,
  JWT/JOSE crates, and NIST post-quantum crates.
- Text report with a "TLS key exchange" headline, dependency paths and fixes.
- Findings JSON and deterministic CycloneDX 1.6 CBOM output.
- `--fail-on` policy gate with exit codes 0, 1 and 2.
- `--rules` to add or override rules, `--list-rules`, `--metadata` for saved
  `cargo metadata` output.
