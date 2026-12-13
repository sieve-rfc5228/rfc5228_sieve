# Changelog

All notable changes to `rfc5228_sieve` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - Unreleased

Initial release of `rfc5228_sieve` targeting Rust Edition `2024` and MSRV `1.85.0`, dual-licensed under `Apache-2.0 OR MIT` with `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`, and `#![deny(rustdoc::broken_intra_doc_links)]`.

### Added

- **RFC 5228 Core & RFC 4790 Engine (Zero Runtime Dependencies):**
  - Lexer and LL(1) recursive-descent parser (`parse`) producing a spanned public AST (`ast::Script`, `Command`, `Test`, `Argument`, `Span`) with `ParseLimits` budgets, dot-unstuffing `text:` strings, and checked `K`/`M`/`G` integer units.
  - Short-circuiting `ast::Visitor` and `walk_*` helpers plus `Script::required_capabilities()` for save-time linting and policy enforcement.
  - `Policy` (`Policy::limits()`, `Capabilities` (`minimal`, `rfc5228_core`, `all_compiled`), `forbid_command`, `forbid_test`, `Limits` budgets), `Compiler::compile_source`, and immutable `CompiledScript: Send + Sync` enforcing `ParseLimits` during compilation, `require` ordering, Stage-2 `encoded-character` decoding (preserving literal capability strings per RFC 5228 §2.4.2.4, surrogate/`> 0x10FFFF` rejection), and `CompiledScript::enabled_capabilities()`.
  - Core tests (`true`, `false`, `not`, `allof`, `anyof`, `header`, `address`, `envelope` including `MAIL FROM:<>`, `exists`, strict `size :over`/`:under`) and actions (`keep`, `discard`, `fileinto`, `redirect`, `stop`) with strict RFC 5321/5228 validation for `redirect` `addr-spec`s and `fileinto` mailbox names.
  - Built-in comparators (`i;octet`, `i;ascii-casemap`, zero-overflow $O(n)$ RFC 4790 `i;ascii-numeric`) and linear-time budgeted non-backtracking `:matches` glob matching.
  - `?Sized`-compatible `MessageView` and `ActionSink` traits, `VecActionSink` transactional staging, Option A terminal `Action::Keep { implicit: true }`, and redacted `LexError` / `ParseError` / `CompileError` / `CompileSourceError` / `RuntimeError` diagnostics.
- **Modular Cargo-Gated RFC Extensions:**
  - `ext-copy` (RFC 3894): `:copy` modifier on `fileinto` and `redirect`.
  - `ext-subaddress` (RFC 5233): `:user` and `:detail` with configurable `Policy::subaddress_separator`.
  - `ext-relational` (RFC 5231): `:value` and `:count` (`gt`, `ge`, `lt`, `le`, `eq`, `ne`).
  - `ext-variables` (RFC 5229): `set`, single-pass `${name}` and `${0}`..`${9}` expansion, RFC 5229 §4.1 modifier precedence (`:lower`, `:upper`, `:lowerfirst`, `:upperfirst`, `:quotewildcard`, `:quoteregex`, `:length`), strict byte/capture accounting, and optional `zeroize` feature scrubbing (`OwnedAction`, `CustomArg`, `SieveBytes`, `Mailbox`, unfolded headers, variable/capture buffers, and regex temporaries).
  - `ext-ihave` (RFC 5463): `ihave` test (respecting `forbid_command`/`forbid_test` with compile-time dead-branch guarding) and redacted `error` action.
  - `ext-body` (RFC 5173): `body` test (`:raw`, `:content`, `:text`) with fail-closed RFC 2045 MIME `type/subtype` normalization keeping encrypted MIME parts (`S/MIME`, `PGP/MIME`, `PQC-CMS`) opaque.
  - `ext-spam-virus` (RFC 5235): `spamtest`, `spamtestplus` (`:percent`), and `virustest`.
  - `ext-date` (RFC 5260): Pure-Rust zero-dependency RFC 5322/2822 CFWS parser and Hinnant/MJD calendar (`date`, `currentdate` with frozen `EvalClock`, per-header `:index` and `:last`).
  - `ext-regex` (`draft-ietf-sieve-regex`): Linear-time finite-automata `:regex` matching with strict POSIX/escape handling, inline mode-flag guards, and compiled NFA/DFA and runtime regex caps.
  - `ext-zero-dep` convenience feature enabling all zero-dependency extensions without `regex`.
- **Host Custom Extensions:**
  - `CustomTest` and `CustomAction` traits with Stage-2-decoded `validate()`, `EvalContext`, `CustomArg`, `ActionError`, and interpreter-metered `ActionSink` enforcement.
- **Documentation, Examples, Tests, Benchmarks, Supply Chain & Fuzzing:**
  - Guides under `docs/` (`architecture.md`, `rfc-matrix.md`, `embedding-guide.md`, `ast-linting-and-policy.md`, `custom-extensions.md`, `security-and-limits.md`, `migrating-from-go-sieve.md`), explicit `Cargo.toml` `include` allowlist, and `all-features = true` metadata for `docs.rs`.
  - Runnable examples (`basic_filter`, `ast_lint_refusal`, `custom_actions`), conformance/security/DoS/property test suites, Criterion benchmarks (`benches/eval_bench.rs`), and 6 `cargo-fuzz` targets (`fuzz_lexer`, `fuzz_parser`, `fuzz_ast_structured`, `fuzz_glob`, `fuzz_interp`, `fuzz_regex`).
  - SHA-pinned GitHub Actions CI, `cargo-deny`, `cargo-audit` (root and `fuzz/`), CodeQL (`build-mode: none`), `gitleaks`, OpenSSF Scorecard, SLSA provenance, CycloneDX SBOMs, and `crates.io` OIDC Trusted Publishing release workflow.
