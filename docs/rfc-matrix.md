# RFC Compliance Matrix

This matrix documents `rfc5228_sieve` conformance against [RFC 5228](https://datatracker.ietf.org/doc/html/rfc5228) and companion IETF Sieve extension specifications for the `0.1.0` release.

All protocol grammar, evaluation semantics, and edge cases are derived from the IETF specifications. Optional extensions are gated by Cargo features and host [`Policy`](design.md#43-policy-capabilities-parselimits-and-limits-srcpolicyrs) capability toggles.

---

## Summary by Specification

| Specification | Capability / Scope | Cargo Feature | Default | Status (`0.1.0`) |
|---|---|---|---|---|
| **RFC 5228** | Base Sieve language, core tests, core actions, `fileinto`, `encoded-character`, `envelope` | *(always enabled)* | Yes | Supported |
| **RFC 4790** | `comparator-i;ascii-numeric` | *(always enabled)* | Yes | Supported |
| **RFC 3894** | `copy` (`:copy` on `fileinto` and `redirect`) | `ext-copy` | Yes | Supported |
| **RFC 5233** | `subaddress` (`:user`, `:detail`) | `ext-subaddress` | Yes | Supported |
| **RFC 5231** | `relational` (`:value`, `:count`) | `ext-relational` | Yes | Supported |
| **RFC 5229** | `variables` (`set`, `${name}`, `${0}`..`${9}`, modifiers) | `ext-variables` | Yes | Supported |
| **RFC 5463** | `ihave` (`ihave` test, `error` action) | `ext-ihave` | Yes | Supported |
| **RFC 5173** | `body` (`:raw`, `:content`, `:text`) | `ext-body` | Yes | Supported |
| **RFC 5235** | `spamtest`, `spamtestplus`, `virustest` | `ext-spam-virus` | Yes | Supported |
| **RFC 5260** | `date`, `index` (`date`, `currentdate`, `:index`, `:last`) | `ext-date` | Yes | Supported |
| **`draft-ietf-sieve-regex`** | `regex` (`:regex`, `:quoteregex`) | `ext-regex` | Yes | Supported |
| **RFC 5051** | `comparator-i;unicode-casemap` | — | — | Deferred (`> 0.1.0`) |
| **RFC 5230** | `vacation` | — | — | Deferred (`> 0.1.0`) |
| **RFC 5429** | `reject`, `ereject` | — | — | Deferred (`> 0.1.0`) |
| **RFC 5232** | `imap4flags` | — | — | Deferred (`> 0.1.0`) |
| **RFC 6609 / RFC 5435** | `include`, `enotify` | — | — | Deferred (`> 0.1.0`) |

> **Zero-Dependency Builds:**
> - `--no-default-features` compiles core RFC 5228 + RFC 4790 with **zero** external runtime dependencies.
> - `--no-default-features --features ext-zero-dep` enables `ext-copy`, `ext-subaddress`, `ext-relational`, `ext-variables`, `ext-ihave`, `ext-body`, `ext-spam-virus`, and `ext-date` (which uses a pure-Rust `#![forbid(unsafe_code)]` RFC 5322/2822 parser and civil-calendar implementation) with **zero** external runtime dependencies.

---

## Core RFC 5228 Section-by-Section Coverage

| RFC Section | Requirement | Status | Implementation & Edge-Case Notes |
|---|---|---|---|
| **§2.1–2.3** | Lexical structure: whitespace, `# ...` hash comments, `/* ... */` bracketed comments, ASCII identifiers, `:tag` arguments | Supported | Unterminated comments return `LexErrorKind::UnterminatedComment` with start `Span`. |
| **§2.4.1** | Numbers with `K`, `M`, `G` binary suffixes (`1024`, `1024^2`, `1024^3`) | Supported | Checked `u64` multiplication; overflow returns `LexErrorKind::NumberOverflow`. |
| **§2.4.2** | Quoted strings (`\\`, `\"`, `\x -> x`) and multi-line `text:` strings with dot-unstuffing | Supported | `text:` header strips trailing whitespace and optional `#` comment; leading `..` unstuffs to `.`; terminates on `.` line. |
| **§2.4.2.2** | Header folding and whitespace trimming | Supported | Unfolds `CRLF` + `WSP` and trims leading/trailing ASCII whitespace before header comparison. |
| **§2.4.2.4** | `"encoded-character"` (`${hex:...}`, `${unicode:...}`) | Supported | Must be declared via `require "encoded-character";`; otherwise `${hex:...}` / `${unicode:...}` stay literal. Syntactically malformed sequences (e.g., `${hex:400}`, `${Unicode:Cool}`) stay literal. Leading zeros stripped (`${UnICoDE:0000040}` -> `@`). Surrogates (`0xD800..=0xDFFF`) and scalars `> 0x10FFFF` fail compile with `CompileErrorKind::InvalidEncodedCharacter`. Non-UTF-8 `${hex:...}` octets are preserved for `i;octet` / `body :raw` and rejected in UTF-8-only contexts. |
| **§2.5–2.6** | String lists (`["a", "b"]`), tagged arguments, positional arguments | Supported | Enforces `ParseLimits::max_list_items` (default `256`). |
| **§2.7.1–2.7.2** | Match types `:is`, `:contains`, `:matches` (`*`, `?`, `\`) | Supported | `:matches` uses non-backtracking non-greedy segment decomposition ($O(n \cdot m)$ worst case, zero recursion). |
| **§2.7.3** | Comparators `"comparator-i;octet"` and `"comparator-i;ascii-casemap"` | Supported | Built in without mandatory `require` (also accepted in `require`). `i;ascii-casemap` is the default and folds ASCII `A..=Z` only. |
| **§2.7.4** | Address parts `:all`, `:localpart`, `:domain` | Supported | Parses RFC 5322 address-lists, display-names, quoted local-parts, comments, `<angle-addr>`, and `Group: ...;` syntax. |
| **§2.10.2** | Implicit keep semantics | Supported | Starts `true`; canceled by `keep`, `discard`, `fileinto` (without `:copy`), `redirect` (without `:copy`), or cancelling `CustomAction`. Emits `Action::Keep { implicit: true }` once on normal/`stop;` completion when still `true` (exempt from `Limits::max_actions`) and sets `ExecutionOutcome::implicit_keep = true`. |
| **§2.10.6** | Transactional delivery & failure fallback | Supported | Host stages actions via `ActionSink` / `VecActionSink` and commits only on `Ok(outcome)`; on `Err(RuntimeError)`, discards staged actions and falls back to implicit keep. |
| **§3.1–3.2** | `require`, ordering rules, cumulative declarations, `if` / `elsif` / `else` | Supported | `require` must precede all non-`require` commands (`CompileErrorKind::MisplacedRequire`). Capability strings are case-sensitive. |
| **§3.3** | `stop;` control command | Supported | Halts execution immediately, preserves `implicit_keep` state, sets `ExecutionOutcome::stopped = true`. |
| **§4.1** | `fileinto` action | Supported | Requires `"fileinto"` in `require` and `Capabilities::fileinto`. |
| **§4.2–4.4** | `redirect`, `keep`, `discard` actions | Supported | Always available unless blocked via `Policy::forbid_command`. |
| **§5.1** | `address` test | Supported | Supports `:all`, `:localpart`, `:domain` (plus `:user`, `:detail` under `ext-subaddress`). |
| **§5.2–5.3** | `allof`, `anyof` composite tests | Supported | Short-circuit left-to-right boolean evaluation. |
| **§5.4** | `envelope` test | Supported | Requires `"envelope"` in `require`. Evaluates `"from"` and `"to"` (ASCII case-insensitive); `MAIL FROM:<>` (`envelope_from() == Some("")`) matches `envelope :is "from" ""`. |
| **§5.5–5.6** | `exists`, `false`, `true`, `not` tests | Supported | `exists` inspects header presence in `MessageView::header_values`. |
| **§5.7** | `header` test | Supported | Evaluates unfolded, trimmed header values in top-to-bottom order. |
| **§5.9** | `size` test (`:over`, `:under`) | Supported | Strictly `size > N` for `:over` and `size < N` for `:under` (`size == N` is `false` for both). |

---

## Companion RFC Extension Coverage

| Specification | Capability Name(s) | Feature Flag | Status | Supported Surface & Semantic Notes |
|---|---|---|---|---|
| **RFC 4790** | `"comparator-i;ascii-numeric"` | *(core)* | Supported | Must be declared in `require`. Compares arbitrary-length leading ASCII digit runs in $O(n)$ with zero integer overflow; strings with no leading ASCII digit sort as $+\infty$ (equal to each other, greater than all numbers). |
| **RFC 3894** | `"copy"` | `ext-copy` | Supported | `:copy` modifier on `fileinto` and `redirect` leaves `implicit_keep` unchanged (`true` if still `true`). |
| **RFC 5233** | `"subaddress"` | `ext-subaddress` | Supported | Adds `:user` and `:detail` to `address` and `envelope`. Splits at the first occurrence of `Policy::subaddress_separator` (default `'+'`). When the separator is absent, `:user` yields the full local-part and `:detail` produces no match. |
| **RFC 5231** | `"relational"` | `ext-relational` | Supported | Adds `:value "<rel>"` and `:count "<rel>"` (`"gt"`, `"ge"`, `"lt"`, `"le"`, `"eq"`, `"ne"`). Valid across `header`, `address`, `envelope`, `date`, `currentdate`, `spamtest`, `spamtestplus`, and `virustest` where defined. |
| **RFC 5229** | `"variables"` | `ext-variables` | Supported | `set` command; single-pass non-recursive `${name}` and `${0}`..`${9}` expansion (ASCII case-insensitive variable names); modifiers `:lower`, `:upper` (prec. 40), `:lowerfirst`, `:upperfirst` (prec. 30), `:quotewildcard`, `:quoteregex` (prec. 20, `:quoteregex` requires both `"variables"` and `"regex"`), `:length` (prec. 10). `:encodeurl` (RFC 5435 `enotify`) is deferred. Bounded by `max_variables`, `max_variable_bytes`, `max_total_variable_bytes`, `max_expanded_string_bytes`, `max_total_expansion_bytes`. Optional `zeroize` feature wipes slots on overwrite/drop. |
| **RFC 5463** | `"ihave"` | `ext-ihave` | Supported | `ihave` test checks `Policy` capabilities at compile time; false branches compile as unreachable `Dead` IR without failing on unknown commands/tests inside the guarded block. Allows `"comparator-*"`; rejects `"encoded-character"` and `"variables"` per RFC 5463 §3.1 with `CompileErrorKind::InvalidIhaveCapability`. `error "..."` halts with redacted `RuntimeErrorKind::ScriptError`. |
| **RFC 5173** | `"body"` | `ext-body` | Supported | `body` test with `:raw`, `:content` (supports `"type/subtype"` and `"type/*"`), and `:text` (default). `:text` skips `BodyPart` entries where `is_encrypted == true` or `text == None`, keeping S/MIME, PGP/MIME, and PQC-CMS parts opaque. |
| **RFC 5235** | `"spamtest"`, `"spamtestplus"`, `"virustest"` | `ext-spam-virus` | Supported | Reads `MessageView::spam_score()` and `MessageView::virus_status()`, supporting `:percent` on `spamtestplus` and `:value` / `:count` relational matching when `relational` is also required. |
| **RFC 5260** | `"date"`, `"index"` | `ext-date` | Supported | Pure-Rust zero-dep RFC 5322/2822 CFWS parser + checked `i64` Hinnant calendar & MJD math. Supports `:zone`, `:originalzone`, all 13 `date-part` selectors (`year`, `month`, `day`, `date`, `julian`, `hour`, `minute`, `second`, `time`, `iso8601`, `std11`, `zone`, `weekday`), `Received:` final `;` splitting, `currentdate` via frozen `EvalClock` (`RuntimeErrorKind::MissingTimestamp` if unavailable), 1-based `:index N` (`1 <= N <= max_header_index`), and `:last` via bounded ring buffer. |
| **`draft-ietf-sieve-regex`** | `"regex"` | `ext-regex` | Supported | `:regex` match type using finite-automata `regex` crate. Static regexes are pre-compiled at compile time (`max_regexes`); runtime-interpolated regexes (`ext-variables`) are bounded by `max_runtime_regexes`, `max_regex_pattern_bytes`, `max_regex_compiled_bytes`, and `max_regex_dfa_bytes`. Supports `${0}`..`${9}` capture groups when `"variables"` is active. |

---

## Deferred Capabilities (`> 0.1.0`)

The following capabilities are intentionally omitted from `0.1.0` and will fail `require` with `CompileErrorKind::UnsupportedCapability` (or evaluate `ihave` to `false`):

- **`comparator-i;unicode-casemap` (RFC 5051):** Deferred to avoid shipping large Unicode collation tables in `0.1.0`.
- **`vacation` (RFC 5230):** Requires persistent duplicate-responder tracking across deliveries, outside a stateless, zero-I/O filtering engine.
- **`reject` / `ereject` (RFC 5429):** Planned for evaluation post-`0.1.0`.
- **`imap4flags` (RFC 5232):** Planned for evaluation post-`0.1.0`.
- **`include` (RFC 6609) & `enotify` (RFC 5435):** External script storage and outbound notification transport sit outside the zero-I/O core boundary.
