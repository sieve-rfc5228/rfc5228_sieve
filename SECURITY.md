# Security Policy

## Threat Model

`rfc5228_sieve` parses and evaluates untrusted Sieve scripts against untrusted email messages (including arbitrary binary, malformed UTF-8, and encrypted MIME payloads). The threat model assumes automated vulnerability discovery and continuous fuzzing targeting:

1. Algorithmic complexity and parser denial-of-service (deep nesting, exponential `:matches` wildcards, pathological regexes, integer overflows, UTF-8 boundary panics, variable-expansion amplification, and header/body scan floods).
2. Host telemetry and cross-request memory leaks (exposing email headers, OTPs, password-reset links, bodies, or variable contents via logs or shared state).
3. Software supply-chain compromise (unpinned CI actions, leaked registry tokens, or copyleft/unvetted transitive dependencies).

## Security Invariants

1. **Zero `unsafe` Code:** `#![forbid(unsafe_code)]` is enforced at the crate root.
2. **Linear-Time Matching:** `ext-regex` uses Rust's finite-automata `regex` crate with explicit pattern, NFA/PikeVM, and lazy-DFA byte caps; built-in `:matches` uses a non-backtracking segment-decomposition algorithm ($O(n \cdot m)$ worst-case time, $O(m)$ space).
3. **Bounded Resources & Checked Arithmetic:** Every parse, compile, variable expansion, `:index`, header/body scan, and evaluation step enforces `Limits` budgets and `checked_*` / `saturating_*` integer arithmetic, with UTF-8-safe slicing (`str::get`).
4. **Strict Capability Allowlisting:** Extensions and optional RFC capabilities (`fileinto`, `envelope`, `encoded-character`, `comparator-i;ascii-numeric`, etc.) are denied unless explicitly enabled in `Policy` and declared in `require`.
5. **Redacted Diagnostics & Zero Cross-Run State:** `RuntimeError` (`Display`, `Debug`, and `core::error::Error`) never includes email header values, body snippets, envelope addresses, variable contents, or interpolated `error "..."` payloads. `CompiledScript` is immutable (`Send + Sync`), per-run scratch state drops on return, and `--features zeroize` wipes variable slots, match captures, Stage-3 expansion intermediates, `set` modifier intermediates, parsed `Mailbox` values, `SieveBytes`, and unfolded headers on overwrite and drop.
6. **HashDoS Protection & Non-Constant-Time Comparator Notice:** Script- and message-keyed maps use Rust's seeded SipHash `std::collections::HashMap`. Sieve string comparators (`i;octet`, `i;ascii-casemap`, `:matches`, `regex`) are **not constant-time**; hosts must never use Sieve scripts to compare cryptographic secrets, API keys, or MACs.
7. **Zero Runtime I/O & Zero Cryptography (Opaque Encrypted MIME):** The crate performs no network, filesystem, process, or cryptographic operations. Encrypted MIME payloads (`application/pkcs7-mime`, `application/x-pkcs7-mime`, `multipart/encrypted`, `application/pgp-encrypted`, and `application/cms` — covering S/MIME, OpenPGP, and PQC-CMS / ML-KEM `KEMRecipientInfo` payloads) are treated strictly as opaque bytes and skipped by `body :text` even if a host omits `is_encrypted: true`.

## Supported Versions

| Version | Security Support |
|---|---|
| `0.1.x` | Supported (active minor release line) |

## Reporting a Vulnerability

**Do not open a public GitHub issue for security vulnerabilities.**

Report suspected vulnerabilities privately via **GitHub Private Vulnerability Reporting** under the repository's **Security -> Advisories -> Report a vulnerability** page (`https://github.com/sieve-rfc5228/rfc5228_sieve/security/advisories/new`).

Please include:
- The affected crate version or commit SHA and enabled Cargo feature flags.
- A minimal Sieve script and/or message input reproducing the issue (synthetic test data only).
- A brief description of the security impact (e.g., DoS/CPU spike, parser differential, policy bypass, or information leak).

### Disclosure Process and Response Targets

- **Acknowledgement:** Within 3–5 business days.
- **Initial Triage & Severity Assessment:** Within 14 calendar days, including confirmation of whether the report reproduces on supported `0.1.x` versions.
- **Remediation & Status Updates:** We aim to provide progress updates at least every 14 calendar days while developing and verifying a patch and regression tests.
- **Coordinated Disclosure:** We follow a coordinated disclosure target of **90 calendar days** from initial report (or earlier by mutual agreement once a patched release and advisory are ready). Critical actively exploited issues may be patched and disclosed on an accelerated schedule.
- **Advisory & Credit:** A GitHub Security Advisory (and RustSec advisory where applicable) will be published alongside the fixed release, crediting the reporter unless anonymity is requested.

## Supply-Chain & Release Integrity Controls

- **Least-Privilege SHA-Pinned CI/CD:** All GitHub Actions workflows enforce top-level `permissions: {}` and pin external actions to full 40-character commit SHAs, refreshed weekly by Dependabot.
- **Automated Auditing & SAST:** CI runs `cargo-deny` (permissive licenses + RustSec advisories), `cargo-audit`, GitHub CodeQL (Rust), `gitleaks`, and OpenSSF Scorecard.
- **Zero Long-Lived Registry Tokens:** Releases publish to `crates.io` via OpenID Connect (OIDC) Trusted Publishing (`rust-lang/crates-io-auth-action`) gated by a protected `release` environment requiring explicit maintainer approval.
- **Crypto-Agile Signing, SBOM & Provenance:** Commits and tags use SSH Ed25519 signatures (crypto-agile toward NIST FIPS 203/204/205 ML-KEM/ML-DSA/SLH-DSA), and GitHub Releases attach automated CycloneDX SBOMs, SHA-256/SHA-512 checksums, and GitHub SLSA Build Provenance attestations alongside `crates.io` OIDC Trusted Publishing.

## NIST SSDF (`SP 800-218`) Engineering Alignment

*(Informational engineering practice mapping only — this crate makes no claim of formal third-party FIPS, FedRAMP, or SSDF certification.)*

| NIST SSDF Practice | Description | Concrete Control in `rfc5228_sieve` |
|---|---|---|
| **PO.1 / PO.3** | Define security requirements and toolchains | `docs/design.md` threat bounds, `Limits`, MSRV `1.85.0` pin, `#![forbid(unsafe_code)]`, `deny.toml` license/advisory policy. |
| **PS.1 / PS.2** | Protect code and release integrity | Protected branch/tag rules, SHA-pinned workflows (`permissions: {}`), SSH Ed25519 signed commits/tags, OIDC Trusted Publishing, SLSA Build Provenance, SHA-256/512 checksums. |
| **PS.3** | Archive and verify release artifacts | Immutable GitHub Release tarballs, checksums, SLSA attestations, and `crates.io` checksum verification. |
| **PW.4 / PW.7 / PW.8** | Produce well-secured software | Zero-`unsafe` pure Rust, zero-dep core/`ext-zero-dep` option, `clippy -D warnings`, CodeQL, `proptest`, `cargo-fuzz` targets, `tests/adversarial_dos.rs`. |
| **RV.1 / RV.2** | Identify, triage, and remediate flaws | GitHub Private Vulnerability Reporting, scheduled `cargo-audit`, Dependabot, and OpenSSF Scorecard. |
