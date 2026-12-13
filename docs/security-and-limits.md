# Security Architecture and Resource Limits

`rfc5228_sieve` treats both user-supplied Sieve scripts and incoming email messages as untrusted, potentially adversarial inputs. This guide documents the crate's internal security invariants, every field in [`ParseLimits`](design.md#43-policy-capabilities-parselimits-and-limits-srcpolicyrs) and [`Limits`](design.md#43-policy-capabilities-parselimits-and-limits-srcpolicyrs), operational guidance for rule ordering and failure fallback, and diagnostic redaction requirements.

---

## 1. Crate-Internal Security Invariants

1. **Zero `unsafe` Code:** `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`, and `#![deny(rustdoc::broken_intra_doc_links)]` are enforced at the crate root.
2. **Zero Panics on Untrusted Input:** Library code avoids `unwrap()`, `expect()`, `panic!()`, and unchecked byte slicing (`&s[a..b]`). Size, span, and index arithmetic uses `checked_*` / `saturating_*`, and substring extraction uses `str::get(...)`.
3. **Zero I/O & Zero Cryptography:** The crate performs no network calls, DNS lookups, filesystem access, process spawning, or cryptographic operations.
4. **Encrypted MIME Opacity (Defense-in-Depth):** Encrypted MIME payloads (`application/pkcs7-mime`, `application/x-pkcs7-mime`, `multipart/encrypted`, `application/pgp-encrypted`, and `application/cms` — covering S/MIME, OpenPGP, and PQC-CMS / ML-KEM `KEMRecipientInfo` payloads) are treated strictly as opaque octets without attempting decryption. `body :text` skips parts marked `is_encrypted == true` **and** skips recognized opaque encrypted content types even if a host omits `is_encrypted: true`, while `body :raw` safely inspects raw bytes without assuming valid UTF-8.
5. **Immutable Scripts, Per-Run Isolation & `zeroize` Scrubbing:** `CompiledScript` is strictly immutable (`Send + Sync`) and message-free. Interpreter scratch state (variables, match captures, step counter) is allocated per `run()` call and dropped on return. Enabling `--features zeroize` scrubs variable slots, match captures, Stage-3 expansion intermediates, `set` modifier intermediates, parsed `Mailbox`es, `SieveBytes`, and unfolded headers on overwrite and drop.
6. **HashDoS Protection & Non-Constant-Time Comparator Notice:** Script- and message-keyed maps use `std::collections::HashMap` (seeded SipHash-1-3). **Sieve string comparators (`i;octet`, `i;ascii-casemap`, `:matches`, `:regex`) are NOT constant-time**; hosts must never use Sieve scripts to compare cryptographic secrets, API keys, or MACs.

---

## 2. Complete `Limits::default()` Reference

Both `ParseLimits` and `Limits` are `#[non_exhaustive]` and implement `Default` plus chainable `with_*` builders.

### Parse-Stage Budgets (`ParseLimits`)

| Field | Default | Threat Mitigated | Error Returned |
|---|---|---|---|
| `parse.max_script_bytes` | `64 * 1024` (64 KiB) | Oversized script upload / lexer memory spike | `ParseErrorKind::ScriptTooLarge` |
| `parse.max_tokens` | `16_384` | Token-flood scripts (e.g., 100k `;` or punctuation/identifier tokens; comments are bounded by `max_script_bytes`) | `ParseErrorKind::TokenLimitExceeded` |
| `parse.max_nesting_depth` | `32` | Stack overflow via nested `if`/`allof`/`anyof`/`not` | `ParseErrorKind::NestingTooDeep` |
| `parse.max_commands` | `512` | Giant linear scripts | `ParseErrorKind::CommandLimitExceeded` |
| `parse.max_string_bytes` | `16 * 1024` (16 KiB) | Oversized quoted or `text:` string literals | `ParseErrorKind::StringTooLarge` |
| `parse.max_list_items` | `256` | Giant string-list or test-list literals | `ParseErrorKind::ListTooLarge` |

### Compile & Runtime Budgets (`Limits`)

| Field | Default | Threat Mitigated | Error Returned |
|---|---|---|---|
| `max_variables` | `64` | Variable table bloat (RFC 5229) | `RuntimeErrorKind::VariableLimitExceeded` |
| `max_variable_bytes` | `4 * 1024` (4 KiB) | Single-variable memory amplification | `RuntimeErrorKind::VariableTooLarge` |
| `max_total_variable_bytes` | `64 * 1024` (64 KiB) | Combined heap exhaustion across variables | `RuntimeErrorKind::TotalVariableLimitExceeded` |
| `max_expanded_string_bytes` | `16 * 1024` (16 KiB) | Single-argument `${a}` repetition OOM outside `set` | `RuntimeErrorKind::ExpandedStringTooLarge` |
| `max_total_expansion_bytes` | `256 * 1024` (256 KiB) | Multi-argument / `StringList` Stage-3 expansion OOM | `RuntimeErrorKind::ExpandedStringTooLarge` |
| `max_regexes` | `64` | Excessive static regex compilation cost (`ext-regex`) | `CompileErrorKind::RegexLimitExceeded` |
| `max_runtime_regexes` | `8` | Per-message dynamic `${var}` regex compilation CPU/RAM DoS | `RuntimeErrorKind::RegexLimitExceeded` |
| `max_regex_pattern_bytes` | `1024` (1 KiB) | Huge regex pattern strings | `CompileErrorKind::RegexTooLarge` / `RuntimeErrorKind::RegexTooLarge` |
| `max_regex_compiled_bytes` | `256 * 1024` (256 KiB) | Compiled NFA/PikeVM memory explosion | `CompileErrorKind::RegexTooLarge` / `RuntimeErrorKind::RegexTooLarge` |
| `max_regex_dfa_bytes` | `256 * 1024` (256 KiB) | Lazy DFA memory explosion | `CompileErrorKind::RegexTooLarge` / `RuntimeErrorKind::RegexTooLarge` |
| `max_match_pattern_bytes` | `1024` (1 KiB) | Oversized `:matches` wildcard patterns | `CompileErrorKind::InvalidArguments` / `RuntimeErrorKind::MatchPatternTooLarge` |
| `max_header_match_bytes` | `128 * 1024` (128 KiB) | Pathological `:matches` / `:regex` header scan (above Postfix's 100 KiB default) | `RuntimeErrorKind::MatchSubjectTooLarge` |
| `max_body_match_bytes` | `512 * 1024` (512 KiB) | Pathological `:matches` / `:regex` body scan | `RuntimeErrorKind::MatchSubjectTooLarge` |
| `max_header_index` | `1_024` | `:index N :last` OOM / unbounded header scan (RFC 5260) | `CompileErrorKind::InvalidIndex` |
| `max_steps` | `10_000` | CPU spin across commands, tests, comparisons, and 4 KiB scan chunks | `RuntimeErrorKind::StepLimitExceeded` |
| `max_actions` | `64` | Action-flood spam toward `ActionSink` (explicit actions only) | `RuntimeErrorKind::ActionLimitExceeded` |

---

## 3. Matching Complexity, Fail-Closed Subject Caps, and Step Metering

### Non-Backtracking `:matches` and NFA/DFA `:regex`

- **`:matches` Glob Engine:** Uses non-greedy segment decomposition ($P = S_0 * S_1 * \dots * S_k$) with hoisted KMP `lps` tables, an incremental rolling casemap ring buffer (avoiding $O(N^2)$ rescans), and leftmost-earliest intermediate scanning instead of recursive backtracking. Worst-case complexity is $O(n \cdot m)$ time and $O(m)$ auxiliary memory with zero recursion, and every `?`-interleaved segment scan and KMP loop charges `Limits::max_steps`, defeating wildcard bombs such as `*a*a*a*a*a*a*b` against `aaaaaaaaaaaaaaaaaaaaac`.
- **`:regex` Engine (`ext-regex`):** Uses Rust's finite-automata `regex` crate configured via `RegexBuilder` with `.size_limit(limits.max_regex_compiled_bytes)` and `.dfa_size_limit(limits.max_regex_dfa_bytes)`, guaranteeing linear-time matching in subject length without catastrophic backtracking. Under `ComparatorKind::Octet`, inline `(?...)` mode flags (other than `(?:...)`) are rejected, POSIX `[:...:]` classes are matched strictly, ASCII-casemap ranges preserve escape boundaries, and capture truncation runs post-lossy UTF-8 conversion against `max_capture_bytes`.

### Split `max_header_match_bytes` / `max_body_match_bytes` & Fail-Closed Behavior

To prevent an attacker from padding an email header or body so that `:matches` or `:regex` silently skips or misses a pattern:

- Header, address, and envelope subjects evaluated by `:matches` or `:regex` are checked against `Limits::max_header_match_bytes` (`128 KiB` default).
- Body and MIME part subjects evaluated by `body :matches` or `body :regex` are checked against `Limits::max_body_match_bytes` (`512 KiB` default).
- Exceeding either cap **fails closed** with `RuntimeErrorKind::MatchSubjectTooLarge` rather than truncating silently and returning `false`.

### Per-4 KiB Step Metering

`:is` and `:contains` run in streaming $O(n)$ time with zero heap allocation and are not bounded by `max_header_match_bytes` / `max_body_match_bytes`. However, **every** evaluation loop—including `:is`, `:contains`, `:matches`, `:regex`, `:value`, `:count`, and `:index`—charges `Limits::max_steps` per command, per test, per `(subject, key)` comparison, and per **4 KiB chunk** scanned. Large messages therefore cannot cause unmetered CPU spins.

---

## 4. RFC 5228 §2.10.6 Rollback & Rule-Ordering Guidance

Per RFC 5228 §2.10.6, when `CompiledScript::run` returns `Err(RuntimeError)` (including `MatchSubjectTooLarge` or `StepLimitExceeded`), the interpreter emits no terminal implicit keep; the embedding host discards its staged `VecActionSink` buffer and applies **fallback implicit keep** to avoid silently dropping mail on engine errors.

Because a `RuntimeError` falls back to keeping the message in the inbox, operators deploying scripts with `discard;` rules should follow two operational rules:

1. **Enforce MTA Header Caps `<= max_header_match_bytes`:** Ensure your inbound MTA header-size limit is at or below `Limits::max_header_match_bytes` (default `128 KiB`)—or raise `max_header_match_bytes` above your MTA cap—so hostile oversized headers cannot trigger `MatchSubjectTooLarge` to bypass later filter rules.
2. **Place `spamtest` / `virustest` / `:is` `discard;` Rules First:** Put cheap, bounded checks (`spamtest`, `virustest`, `header :is`, `size :over`) **before** expensive `:matches` or `:regex` rules over untrusted headers or message bodies. That way, known spam or malware is discarded deterministically before a subsequent `:matches` / `:regex` rule can hit `MatchSubjectTooLarge` or `StepLimitExceeded`.

---

## 5. Diagnostic Redaction & `Action` `Debug` Warning

### Strict `RuntimeError` Redaction

`RuntimeError` (`Display`, `Debug`, and `core::error::Error`) **never** exposes:

- Email header names/values or MIME body octets/snippets
- Envelope sender or recipient addresses
- RFC 5229 variable values or `${0}`..`${9}` match captures
- Runtime-interpolated regex pattern strings
- Interpolated `error "..."` message text from RFC 5463

`RuntimeError` emits only the static `RuntimeErrorKind` category, the offending source `Span` (`line:col`), and numeric limits or static host `ActionError::code` identifiers.

### `Action` `Debug` Warning

Unlike `RuntimeError`, `Action<'a>` and `OwnedAction` carry runtime-evaluated targets (`FileInto::mailbox`, `Redirect::address`, `Custom::args`), which can contain untrusted header or body substrings captured via `ext-variables`. **Never** log `{action:?}` or `{owned_action:?}` verbatim in production host telemetry.

---

## 6. Stage-2 / Stage-3 Expansion & `:index` Safety

- **Stage-2 (`encoded-character`):** Rejects surrogates (`0xD800..=0xDFFF`) and code points `> 0x10FFFF` at compile time (`CompileErrorKind::InvalidEncodedCharacter`). Malformed sequences stay literal text per RFC 5228 §2.4.2.4.
- **Stage-3 (`variables`):** Single-pass non-recursive expansion only (`${a}` containing `${b}` never expands `${b}`). Every expanded argument—not just `set`—is pre-checked against `max_expanded_string_bytes` (`16 KiB`) and `max_total_expansion_bytes` (`256 KiB`) before allocating past the cap.
- **RFC 5260 `:index` & Date Bounds (`ext-date`):** `:index N` is validated at compile time (`1 <= N <= max_header_index`, default `1024`). `:index N :last` uses a bounded ring buffer rather than pre-allocating from untrusted `N`. `date` rejects 4+ digit years `< 1900` per RFC 5322 §3.3, constrains zone-adjusted formatted years to `0..=9999`, and rejects negative Modified Julian Day values (`mjd < 0`, pre-1858-11-17) for `:julian` so negative or out-of-range outputs cannot bypass `i;ascii-numeric` or ISO-8601 comparisons.
- **Address, Body, & Action Target Hardening:**
  - **RFC 5322 `address` / `envelope`:** Rejects non-CFWS trailing tokens after `>`, restricts `obs-route` strictly to `obs-domain-list` (no quoted strings), enforces `phrase` validity before `<` and `:` (no bare `@`), rejects CR/LF/NUL/CTL in quoted strings, enforces RFC 5322 `dtext` in domain literals, re-quotes non-dot-atom `localpart`s in `:all`, and recovers across malformed items with a bounded cap.
  - **`redirect` & `fileinto` Targets:** `redirect` targets must be a strict single RFC 5321/5322 `addr-spec` (no CR/LF/NUL/CTL, whitespace, display names, angle brackets, or multiple addresses), and `fileinto` mailbox names reject `\0`, `\r`, and `\n`—enforced at compile time for static literals and at runtime after Stage-3 expansion (`RuntimeErrorKind::InvalidActionArgument`).
  - **Encrypted MIME Opacity (`ext-body`):** `BodyPart::is_opaque_encrypted` and `body :content` share a normalized MIME `type/subtype` parser that strips `;...` parameters and bounded RFC 5322 `(...)` comments, trims ASCII whitespace around `/`, and enforces the RFC 6838 §4.2 255-byte limit so obfuscated types (e.g., `application / pkcs7-mime`, `application/cms (smime)`, `multipart / encrypted`) always remain opaque.

---

## 7. Supply-Chain Crypto-Agility

Although `rfc5228_sieve` executes zero cryptography at runtime, its release pipeline enforces crypto-agile supply-chain controls:

- **Automated CycloneDX SBOM & Checksums:** Releases generate CycloneDX SBOMs (`rfc5228_sieve.cdx.json`) alongside quantum-resistant `SHA-256` and `SHA-512` checksums.
- **Provenance & OIDC Publishing:** GitHub Releases attach SLSA Build Provenance attestations and publish via `crates.io` OIDC Trusted Publishing (zero long-lived registry tokens in CI secrets).
- **Crypto-Agile Signing:** Commits and tags use SSH Ed25519 signatures, keeping signing decoupled for migration toward NIST FIPS 203/204/205 (ML-KEM, ML-DSA, SLH-DSA) standards. See [`SECURITY.md`](../SECURITY.md) for the complete NIST SSDF (`SP 800-218`) mapping.
