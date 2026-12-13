# Migrating from `foxcpp/go-sieve`

`rfc5228_sieve` adopts modular pipeline ergonomics inspired by `foxcpp/go-sieve` (MIT)—clean separation between lexer, public AST, policy-validated compiler, and decoupled message/action interfaces—while implementing all RFC 5228 and companion extension semantics from scratch in safe Rust (`#![forbid(unsafe_code)]`, Rust Edition `2024`, MSRV `1.85.0`).

This guide maps `go-sieve` concepts, types, and behavioral conventions to their equivalents in `rfc5228_sieve`.

---

## 1. Concept Mapping at a Glance

| `foxcpp/go-sieve` Concept | `rfc5228_sieve` Equivalent | Key Difference in `rfc5228_sieve` |
|---|---|---|
| `lexer` + `parser` (`Parse`) | `rfc5228_sieve::parse(&str, &ParseLimits)` | Enforces hard `ParseLimits` (`max_script_bytes`, `max_tokens`, `max_nesting_depth`, `max_commands`, `max_string_bytes`, `max_list_items`) and returns `ast::Script` with exact `Span { line, col, start, end }`. |
| Inspecting Go AST slices | `ast::Visitor<B>` + `walk_*` + `Script::required_capabilities()` | Short-circuiting `ControlFlow<B>` traversal for save-time policy linting. |
| `interp.Options` / extension allowlist | `Policy` + `Capabilities` + `Limits` | Explicit `Capabilities` toggles, `forbid_command` / `forbid_test`, and hard compile/runtime `Limits` with `Default` budgets. |
| `interp.Script` (`Compile`) | `Compiler::new(policy).compile(&ast)` -> `CompiledScript` | Strictly immutable `Send + Sync`; pre-compiles static regexes (`ext-regex`) and evaluates `ihave` dead branches at compile time. |
| `interp.Message` interface | `MessageView` trait (`?Sized`) | Supports both static dispatch and `&dyn MessageView`; adds optional `body_raw`, `body_parts` (with `BodyPart::is_encrypted`), `spam_score`, `virus_status`, and timestamp/timezone hooks. |
| `interp.Policy` action callbacks | `ActionSink` trait (`?Sized`) + `VecActionSink` | Receives typed `Action<'_>` events; `VecActionSink` stages `OwnedAction`s for RFC 5228 §2.10.6 transactional commit. |
| Implicit keep flag on runtime state | Option A: `Action::Keep { implicit: true }` + `ExecutionOutcome::implicit_keep` | Emits `Action::Keep { implicit: true }` once to `ActionSink` on normal/`stop;` exit when still active (exempt from `max_actions`); `outcome.implicit_keep` is observability-only. |
| `interp.Runtime` / `Execute` | `CompiledScript::run` / `CompiledScript::run_at` | Fresh per-run state (with optional `zeroize` wiping), step metering (`max_steps`), and strictly redacted `RuntimeError`. |
| Custom commands / tests | `CustomTest` & `CustomAction` traits | Compile-time `validate(&[ast::Argument])` and runtime `evaluate`/`execute` using static `ActionError { code }`. |

---

## 2. Pipeline: Parse, Lint, Compile, Run

In `go-sieve`, parsing and loading often flow into `interp.Compile`:

```rust
use rfc5228_sieve::{
    parse, Compiler, MessageView, ParseLimits, Policy, VecActionSink,
};
# let script_source = r#"keep;"#;
# struct DummyMsg;
# impl MessageView for DummyMsg {
#     fn size_bytes(&self) -> u64 { 100 }
#     fn envelope_from(&self) -> Option<&str> { Some("a@example.com") }
#     fn envelope_to(&self) -> Option<&str> { Some("b@example.com") }
#     fn header_values(&self, _: &str, _: &mut dyn FnMut(&str) -> bool) {}
# }
# let msg = DummyMsg;

let ast = parse(script_source, &ParseLimits::default())?;
// Optional: inspect `ast` with `ast::Visitor` or `ast.required_capabilities()`

let policy = Policy::default(); // or Policy::restricted()
let compiled = Compiler::new(policy).compile(&ast)?;

// `compiled` is immutable and `Send + Sync`: cache once, run across many messages.
let mut sink = VecActionSink::default();
let outcome = compiled.run(&msg, &mut sink)?;
# assert!(!outcome.implicit_keep);
# Ok::<(), Box<dyn core::error::Error>>(())
```

---

## 3. Mapping `Message` to `MessageView`

`go-sieve`'s `Message` interface provides size, envelope addresses, header lookup, and optional extension methods. In `rfc5228_sieve`, implement `MessageView`:

1. **Headers (`header_values`):** Instead of returning `([]string, error)`, `header_values(&self, name: &str, f: &mut dyn FnMut(&str) -> bool)` streams matching header values in top-to-bottom order and stops early if `f` returns `false`. The engine automatically unfolds `CRLF + WSP` and trims leading/trailing ASCII whitespace.
2. **Envelope Null Reverse-Path:** Return `Some("")` from `envelope_from()` for `MAIL FROM:<>` bounces, and `None` only if envelope data is unavailable.
3. **Body & Encrypted MIME Parts (`ext-body`):** Implement `body_raw()` for `:raw` and `body_parts()` yielding `BodyPart<'_>` for `:content` / `:text`. Mark encrypted MIME payloads with `.with_encrypted(true)` so `:text` skips ciphertext safely.
4. **Frozen Clock for `currentdate` (`ext-date`):** `CompiledScript::run` captures `current_timestamp_utc()` and `default_timezone_offset_minutes()` once at entry (or pass an explicit `EvalClock` to `run_at`).

---

## 4. Mapping Action Callbacks & Implicit Keep

In `go-sieve`, the host implements action methods (e.g., `Keep`, `FileInto`, `Redirect`, `Discard`) and checks whether implicit keep remains active.

In `rfc5228_sieve`:

- All actions flow into `ActionSink::emit(&mut self, action: Action<'_>) -> Result<(), ActionError>`.
- **Option A Implicit Keep:** If no action canceled implicit keep (`keep`, `discard`, non-`:copy` `fileinto`, non-`:copy` `redirect`, or cancelling `CustomAction`), `CompiledScript::run` automatically emits `Action::Keep { implicit: true }` into your `ActionSink` at the end of execution and sets `outcome.implicit_keep = true` for telemetry. **Do not** trigger a second inbox delivery from `outcome.implicit_keep`.
- **Transactional Rollback (RFC 5228 §2.10.6):** Buffer actions with `VecActionSink` and commit them only when `run()` returns `Ok(outcome)`. On `Err(RuntimeError)`, discard `sink.actions` and perform fallback keep.

---

## 5. Custom Extensions (`CustomTest` & `CustomAction`)

Where `go-sieve` attaches custom commands/tests via extension structs or `Extension` interfaces, `rfc5228_sieve` separates compile-time validation from runtime execution via `CustomTest` and `CustomAction` registered on `Policy`:

- `validate(&self, args: &[ast::Argument]) -> Result<(), ActionError>` runs inside `Compiler::compile` and attaches the call-site `Span` automatically on error.
- `CustomAction::cancels_implicit_keep(&self, args: &[CustomArg]) -> bool` declares whether the action cancels implicit keep (checked against Stage-3 expanded arguments).
- `CustomAction::execute` receives a metered `&mut dyn ActionSink` wrapper that enforces `Limits::max_actions` and `implicit_keep` transitions automatically.

See [custom-extensions.md](custom-extensions.md) for complete examples.

---

## 6. Resource Limits and Redacted Errors

Unlike traditional Sieve engines that rely mainly on external process timeouts or memory limits, `rfc5228_sieve` enforces bounded resource budgets by default (`Limits::default()`):

- **Glob & Regex Safety:** `:matches` uses a non-backtracking $O(n \cdot m)$ matcher; `:regex` uses `regex::RegexBuilder` with compiled NFA/DFA byte caps and a `max_runtime_regexes` (`8`) cap.
- **Subject Caps:** `:matches` and `:regex` fail closed with `RuntimeErrorKind::MatchSubjectTooLarge` when headers exceed `max_header_match_bytes` (`128 KiB`) or bodies exceed `max_body_match_bytes` (`512 KiB`).
- **Step Metering:** `max_steps` (`10,000`) meters commands, tests, comparisons, and every 4 KiB scanned.
- **Redacted `RuntimeError`:** Never logs header values, body snippets, variable contents, or interpolated `error "..."` payloads. Host rejections use static `ActionError { code: &'static str }` codes. (Do **not** log `Action` `Debug` output verbatim, as evaluated `Action` targets can contain header captures.)

See [security-and-limits.md](security-and-limits.md) for the full table of defaults and operational guidance.
