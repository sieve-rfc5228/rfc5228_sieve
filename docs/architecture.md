# Architecture Overview

`rfc5228_sieve` is a standalone, zero-I/O Sieve engine (Rust Edition `2024`, MSRV `1.85.0`, `#![forbid(unsafe_code)]`). It separates script parsing, static inspection, policy compilation, and message evaluation into an acyclic module pipeline.

---

## 1. Module Dependency Graph & Pipeline

```text
span, error
    │
    ▼
  lexer ──► ast ──► parser
                      │
                      ▼
               policy, traits
                      │
                      ▼
       comparator, address, ext/*
                      │
                      ▼
                  compiler ──► interp ──► lib (public facade)
```

| Stage | Public Entry Point | Responsibility |
|---|---|---|
| **Lex & Parse** | `parse(source, &ParseLimits)` | Tokenizes comments, numbers (`K`/`M`/`G`), quoted/multi-line `text:` strings with dot-unstuffing, and builds a spanned `ast::Script` bounded by `ParseLimits`. |
| **Static Lint** *(optional)* | `ast::Visitor`, `Script::required_capabilities` | Lets hosts walk commands, tests, arguments, and `require` declarations at save time with exact `Span { line, col, start, end }` locations. |
| **Compile** | `Compiler::new(policy).compile(&ast)` | Enforces `require` ordering, `Capabilities`, `Policy::forbid_command` / `forbid_test`, Stage-2 `encoded-character`, `ihave` dead-branch guarding, `:index` bounds, and static `ext-regex` compilation into an immutable `CompiledScript: Send + Sync`. |
| **Evaluate** | `CompiledScript::run` / `run_at` | Runs per-message evaluation against a `?Sized` `MessageView`, captures `EvalClock` once at entry, meters `Limits::max_steps`, handles Stage-3 `variables`, emits typed `Action<'_>` events to `?Sized` `ActionSink`, and drops (or zeroizes) per-run scratch state on exit. |

---

## 2. Exact 3-Stage String Pipeline

When `encoded-character` (RFC 5228 §2.4.2.4) and `variables` (RFC 5229) are both active, string processing runs in three strict stages:

1. **Stage 1 (`lexer`):** Unescapes `\\`, `\"`, and `\x` in quoted strings (`\$` becomes `$`), strips `text:` header comments, and performs RFC 5228 dot-unstuffing (`..` -> `.`).
2. **Stage 2 (`compiler`, if `"encoded-character"` is required):** Expands valid `${hex:...}` and `${unicode:...}` sequences (stripping leading zeros, rejecting surrogates `0xD800..=0xDFFF` and scalars `> 0x10FFFF`, keeping syntactically malformed sequences literal). Non-UTF-8 `${hex:...}` octets stay intact via internal `SieveBytes` for `i;octet` and `body :raw`, while UTF-8-only contexts fail cleanly at compile time.
3. **Stage 3 (`interp`, if `"variables"` is required):** Performs single-pass, non-recursive `${name}` and `${0}`..`${9}` expansion bounded by `max_expanded_string_bytes` (`16 KiB`) and `max_total_expansion_bytes` (`256 KiB`), applying `set` modifiers in RFC 5229 §4.1 precedence order.

---

## 3. Host Decoupling (`?Sized` Traits) & `EvalClock`

`CompiledScript::run` and `run_at` accept `M: MessageView + ?Sized` and `S: ActionSink + ?Sized`, with blanket implementations for `&T` and `&mut T`. Callers can use zero-overhead static dispatch or `&dyn MessageView` / `&mut dyn ActionSink` interchangeably.

For RFC 5260 `currentdate` and default `date` timezone fallback, `run()` freezes `EvalClock` once at invocation entry from `MessageView::current_timestamp_utc()` and `default_timezone_offset_minutes()`, while `run_at()` accepts an explicit `EvalClock`. If `currentdate` executes without a timestamp (`None`), evaluation fails closed with `RuntimeErrorKind::MissingTimestamp`.

---

## 4. Option A Implicit Keep & Transactional Staging

Implicit keep starts `true` on every run and is canceled by `keep`, `discard`, non-`:copy` `fileinto` / `redirect`, or a cancelling `CustomAction` (`cancels_implicit_keep`).

Under **Option A**:

- When a script ends normally or via `stop;` with `implicit_keep == true`, `CompiledScript::run` emits **`Action::Keep { implicit: true }`** once to `ActionSink` and sets `ExecutionOutcome::implicit_keep = true` (observability-only).
- Terminal `Action::Keep { implicit: true }` is **exempt** from `Limits::max_actions`, preventing scripts with `max_actions` `:copy` actions from aborting at EOF.
- On `Err(RuntimeError)`, no implicit keep is emitted; hosts using `VecActionSink` discard staged `OwnedAction`s and apply fallback keep per RFC 5228 §2.10.6.

---

## 5. Pure-Rust Feature Architecture & Performance

| Build Profile | Enabled Extensions | External Runtime Dependencies |
|---|---|---|
| `--no-default-features` | RFC 5228 core + RFC 4790 (`i;ascii-numeric`) | **Zero** |
| `--no-default-features --features ext-zero-dep` | Core + `copy`, `subaddress`, `relational`, `variables`, `ihave`, `body`, `spamtest`/`virustest`, `date`/`index` | **Zero** |
| Default | `ext-zero-dep` + `ext-regex` | `regex` |
| `--features zeroize` | Adds `zeroize` wiping on overwrite/drop for variables, captures, expansion/modifier buffers, `OwnedAction`, `CustomArg`, `SieveBytes`, `Mailbox`, and unfolded headers (runtime-interpolated `:regex` pattern/subject buffers are scrubbed, while `regex` crate automaton internals remain unscrubbed) | `regex`, `zeroize` |

`ext-date` implements RFC 5322/2822 CFWS parsing and Hinnant civil-calendar/MJD arithmetic in pure, `#![forbid(unsafe_code)]` Rust (`src/ext/date.rs`) with zero external runtime crates (differentially tested against `jiff` in `[dev-dependencies]`).

### Representative Benchmark Baseline (`benches/eval_bench.rs`)

Measured with Criterion (`--warm-up-time 0.1 --measurement-time 0.3`):

- Parse + compile core script: ~9.78 µs
- Core evaluation throughput: ~2.00 µs
- `:matches` normal glob: ~366.5 ns
- `:matches` 4 KiB adversarial wildcard (`*a*a*a*a*a*a*b` vs 4,096 `a`s + `c`): ~748.0 ns
- `ext-regex` evaluation: ~328.4 ns
- `ext-variables` capture + expansion: ~1.38 µs
- `ext-date` / `currentdate` evaluation: ~544.3 ns

---

## 6. Security Boundaries

- **No I/O or Runtime Cryptography:** Encrypted MIME payloads (S/MIME, PGP/MIME, PQC-CMS) remain opaque bytes (`BodyPart::is_encrypted`).
- **Fail-Closed Subject Caps & Step Metering:** `:matches` and `:regex` enforce `max_header_match_bytes` (`128 KiB`) and `max_body_match_bytes` (`512 KiB`) with `RuntimeErrorKind::MatchSubjectTooLarge`, and all loops meter `max_steps` per comparison and per 4 KiB scanned chunk.
- **Redaction Boundary:** `RuntimeError` never leaks headers, bodies, addresses, variable values, or `error "..."` payloads. `Action` / `OwnedAction` carry runtime-evaluated targets, so hosts must never log `{action:?}` verbatim.
- **HashDoS & Timing Notice:** Script/message maps use seeded SipHash `HashMap`; Sieve comparators are **not constant-time**.
