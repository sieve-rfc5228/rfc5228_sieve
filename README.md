# `rfc5228_sieve`

[![CI](https://github.com/sieve-rfc5228/rfc5228_sieve/actions/workflows/ci.yml/badge.svg)](https://github.com/sieve-rfc5228/rfc5228_sieve/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/rfc5228_sieve.svg)](https://crates.io/crates/rfc5228_sieve)
[![docs.rs](https://docs.rs/rfc5228_sieve/badge.svg)](https://docs.rs/rfc5228_sieve)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/sieve-rfc5228/rfc5228_sieve/badge)](https://scorecard.dev/viewer/?uri=github.com/sieve-rfc5228/rfc5228_sieve)
[![MSRV 1.85.0](https://img.shields.io/badge/MSRV-1.85.0-blue.svg)](https://blog.rust-lang.org/2025/02/20/Rust-1.85.0.html)
[![License: Apache-2.0 OR MIT](https://img.shields.io/badge/license-Apache--2.0%20OR%20MIT-blue.svg)](LICENSE-APACHE)

`rfc5228_sieve` is a standalone implementation of the [RFC 5228](https://datatracker.ietf.org/doc/html/rfc5228) Sieve email filtering language and companion IETF extensions, dual-licensed under `Apache-2.0 OR MIT`. It exists to give Rust mail servers, filters, and tooling an embeddable, permissively licensed Sieve engine with `foxcpp/go-sieve`-inspired decoupling, a public spanned AST for save-time policy linting, `#![forbid(unsafe_code)]`, hard compile-time and runtime resource budgets, and a zero-dependency core build option.

## Key Features

- **RFC 5228 & Extensions:** Derived strictly from IETF RFCs with modular Cargo feature gates; `--no-default-features` builds core RFC 5228 + RFC 4790 with **zero** external runtime dependencies, and `ext-zero-dep` adds `copy`, `subaddress`, `relational`, `variables`, `ihave`, `body`, `spamtest`/`virustest`, and pure-Rust `date`/`index` with **zero** external runtime dependencies.
- **Embeddable, `go-sieve`-Inspired Decoupling:** Clean `lexer` -> public `ast` -> `compiler` -> `interp` pipeline integrated via `?Sized` `MessageView` and `ActionSink` traits (supporting both static dispatch and `&dyn` trait objects), plus `CustomTest` / `CustomAction` host hooks.
- **Public Spanned AST & `Visitor`:** Exact `Span { line, col, start, end }` locations and short-circuiting `ast::Visitor` for save-time linting and `Policy` enforcement (`Capabilities`, `forbid_command`, `forbid_test`).
- **ReDoS & Glob-DoS Resistance:** Non-backtracking segment-decomposition `:matches` matcher ($O(n \cdot m)$ worst case, sub-microsecond on 4 KiB adversarial wildcard bombs) and NFA/DFA-bounded `regex` (`ext-regex`).
- **Hard DoS Budgets & Option A Transactional Keep:** Explicit `ParseLimits` and `Limits` caps (`max_steps`, `max_actions`, split `max_header_match_bytes` / `max_body_match_bytes`, expansion/variable caps) with `VecActionSink` staging and Option A terminal `Action::Keep { implicit: true }`.

## Quick Start

```rust
use rfc5228_sieve::{
    parse, Compiler, MessageView, OwnedAction, ParseLimits, Policy, VecActionSink,
};

struct SimpleMsg<'a>(&'a [(&'a str, &'a str)], u64);

impl MessageView for SimpleMsg<'_> {
    fn size_bytes(&self) -> u64 { self.1 }
    fn envelope_from(&self) -> Option<&str> { Some("sender@example.com") }
    fn envelope_to(&self) -> Option<&str> { Some("user@example.com") }
    fn header_values(&self, name: &str, f: &mut dyn FnMut(&str) -> bool) {
        for (k, v) in self.0 {
            if k.eq_ignore_ascii_case(name) && !f(v) { break; }
        }
    }
}

fn main() -> Result<(), Box<dyn core::error::Error>> {
    let ast = parse(
        r#"require "fileinto"; if header :is "Subject" "Alert" { fileinto "Alerts"; }"#,
        &ParseLimits::default(),
    )?;
    let script = Compiler::new(Policy::default()).compile(&ast)?;
    let mut sink = VecActionSink::default();
    let outcome = script.run(&SimpleMsg(&[("Subject", "Alert")], 512), &mut sink)?;
    assert!(!outcome.implicit_keep);
    assert!(matches!(
        sink.actions.as_slice(),
        [OwnedAction::FileInto { mailbox, copy: false }] if mailbox == "Alerts"
    ));
    Ok(())
}
```

## RFC Compliance Summary

| Specification | Capability / Scope | Feature Flag | Status (`0.1.0`) |
|---|---|---|---|
| **RFC 5228** | Core commands, tests, `fileinto`, `encoded-character`, `envelope`, `i;octet`, `i;ascii-casemap` | *(core)* | Supported |
| **RFC 4790** | `comparator-i;ascii-numeric` (arbitrary-length $O(n)$) | *(core)* | Supported |
| **RFC 3894** | `copy` (`:copy` on `fileinto` / `redirect`) | `ext-copy` | Supported |
| **RFC 5233** | `subaddress` (`:user`, `:detail`) | `ext-subaddress` | Supported |
| **RFC 5231** | `relational` (`:value`, `:count`) | `ext-relational` | Supported |
| **RFC 5229** | `variables` (`set`, `${name}`, `${0}`..`${9}`, modifiers) | `ext-variables` | Supported |
| **RFC 5463** | `ihave` (`ihave` test, `error` action) | `ext-ihave` | Supported |
| **RFC 5173** | `body` (`:raw`, `:content`, `:text`) | `ext-body` | Supported |
| **RFC 5235** | `spamtest`, `spamtestplus`, `virustest` | `ext-spam-virus` | Supported |
| **RFC 5260** | `date`, `index` (pure-Rust CFWS/calendar, frozen `EvalClock`) | `ext-date` | Supported |
| **`draft-ietf-sieve-regex`** | `regex` (`:regex`, `:quoteregex`) | `ext-regex` | Supported |

See [`docs/rfc-matrix.md`](docs/rfc-matrix.md) for the complete section-by-section conformance matrix and deferred extensions (`> 0.1.0`).

## Security Guarantees

- `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`, checked integer arithmetic, and UTF-8-safe `str::get` slicing throughout.
- **Zero Runtime I/O & Zero Crypto:** No network, DNS, filesystem, process, or cryptographic operations; encrypted MIME payloads (S/MIME, PGP/MIME, PQC-CMS) remain opaque bytes.
- **Redacted Diagnostics & Memory Hygiene:** `RuntimeError` (`Display`, `Debug`, `core::error::Error`) never emits email headers, bodies, addresses, or variable values. `CompiledScript` is immutable (`Send + Sync`), per-run scratch state drops on exit (with optional `zeroize` wiping), and keyed `SipHash` maps prevent HashDoS. Sieve string comparators are **not constant-time** and must not compare secrets or MACs.

See [`SECURITY.md`](SECURITY.md) and [`docs/security-and-limits.md`](docs/security-and-limits.md) for the full threat model, `Limits::default()` table, and vulnerability reporting instructions.

## Ecosystem Comparison

| Project | Language | License | Architecture & Focus | Key Differentiator |
|---|---|---|---|---|
| **`rfc5228_sieve`** | Rust (`#![forbid(unsafe_code)]`) | `Apache-2.0 OR MIT` | Standalone embeddable library; zero-dep core + `ext-zero-dep` options | Public spanned AST + `Visitor`, hard DoS budgets, linear-time `:matches`, RFC conformance matrix |
| **`foxcpp/go-sieve`** | Go | `MIT` | Standalone library (`lexer`, `parser`, `interp`) | Mature Go ergonomics and interface decoupling; inspiration for `rfc5228_sieve` layout |
| **Stalwart `sieve`** | Rust | `AGPL-3.0` | Broad extension suite in the Stalwart monorepo | Extensive RFC coverage tightly integrated with an AGPL mail-server ecosystem |
| **`sieve-kit`** | Rust | `MIT OR Apache-2.0` | Synchronous `Filterable` rule-evaluation engine | Lightweight rule engine for email filtering |

## Documentation

- [`docs/architecture.md`](docs/architecture.md) — Pipeline stages, module graph, `?Sized` traits, and Option A implicit keep
- [`docs/rfc-matrix.md`](docs/rfc-matrix.md) — Section-by-section RFC 5228 and companion extension compliance
- [`docs/embedding-guide.md`](docs/embedding-guide.md) — `MessageView`, `ActionSink`, `VecActionSink` staging, and Cargo features
- [`docs/ast-linting-and-policy.md`](docs/ast-linting-and-policy.md) — Save-time AST `Visitor` linting and `Policy` rules
- [`docs/custom-extensions.md`](docs/custom-extensions.md) — Registering `CustomTest` and `CustomAction` host extensions
- [`docs/security-and-limits.md`](docs/security-and-limits.md) — Threat model, `Limits::default()` reference, and rule-ordering advice
- [`docs/migrating-from-go-sieve.md`](docs/migrating-from-go-sieve.md) — Concept mapping from `foxcpp/go-sieve`

## License & Contributions

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or <https://www.apache.org/licenses/LICENSE-2.0>)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or <https://opensource.org/licenses/MIT>)

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this work by you, as defined in the Apache-2.0 license, shall be dual-licensed as above, without any additional terms or conditions. See [`CONTRIBUTING.md`](CONTRIBUTING.md) for RFC conformance and verification guidelines.
