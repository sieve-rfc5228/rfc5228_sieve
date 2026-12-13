# Contributing to `rfc5228_sieve`

Thank you for your interest in contributing to `rfc5228_sieve`.

## RFC Conformance & License Requirements

`rfc5228_sieve` is an independent implementation dual-licensed under `Apache-2.0 OR MIT`:

1. **Derive behavior strictly from IETF RFCs:** All grammar, comparators, extensions, and edge cases must come from RFC 5228 and its companion extension RFCs (or original test cases you author).
2. **No third-party code copying:** Never copy, paste, translate, or adapt source code, comments, or test fixtures from `sieve-rs`, `go-sieve`, or any copyleft (`GPL`, `AGPL`, `LGPL`) project.
3. **Permissive dependencies only:** Every dependency must pass `deny.toml` (`Apache-2.0`, `MIT`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `Unicode-3.0`).
4. **SPDX License Header:** Every Rust source file (`.rs`) must start with:
   ```rust
   // SPDX-License-Identifier: Apache-2.0 OR MIT
   ```
5. **Apache-2.0 Section 5 Contribution Notice:** Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in `rfc5228_sieve` shall be dual-licensed under `Apache-2.0 OR MIT`, without any additional terms or conditions.

## Engineering & Security Standards

- `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`, and `#![deny(rustdoc::broken_intra_doc_links)]` apply to all library code.
- Never call `unwrap()`, `expect()`, or `panic!()` on untrusted script or message data in library code.
- Use `checked_*` / `saturating_*` arithmetic and `str::get(...)` instead of unchecked slice indexing.
- Never include raw email headers, bodies, addresses, or variable values in `RuntimeError` output.
- Do not include personal information, private hostnames/domains, or real email data in code, tests, docs, commits, or pull requests.

## Pre-PR Verification Checklist

Before opening a pull request, ensure all of the following pass cleanly:

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --no-default-features -- -D warnings
cargo clippy --all-targets --no-default-features --features ext-zero-dep -- -D warnings
cargo clippy --all-targets --all-features -- -D warnings
cargo test --no-default-features --locked
cargo test --no-default-features --features ext-zero-dep --locked
cargo test --all-features --locked
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features
cargo deny check
```
