# Embedding Guide

`rfc5228_sieve` is a pure, zero-I/O Sieve engine (Rust Edition `2024`, MSRV `1.85.0`, `#![forbid(unsafe_code)]`). It decouples script parsing and evaluation from mail storage, MIME parsing, networking, and delivery execution through two `?Sized`-compatible traits: [`MessageView`](design.md#45-host-integration-traits-srctraitsrs) and [`ActionSink`](design.md#45-host-integration-traits-srctraitsrs).

---

## 1. Choosing Cargo Features

Select only the capabilities your host supports:

```toml
# Minimal zero-dependency RFC 5228 + RFC 4790 core
rfc5228_sieve = { version = "0.1", default-features = false }

# Full zero-dependency suite (copy, subaddress, relational, variables, ihave, body, spam/virus, date/index)
rfc5228_sieve = { version = "0.1", default-features = false, features = ["ext-zero-dep"] }

# Default build (ext-zero-dep + ext-regex)
rfc5228_sieve = "0.1"

# Security-hardened build that wipes variable and capture buffers on overwrite/drop
rfc5228_sieve = { version = "0.1", features = ["zeroize"] }
```

Notably, `ext-date` (RFC 5260 `date`, `currentdate`, `index`) is implemented in pure Rust inside the crate with zero external runtime dependencies, so `ext-zero-dep` adds no third-party crates. Only `ext-regex` (`regex`) and `zeroize` (`zeroize`) pull external runtime dependencies.

---

## 2. Lifecycle: Parse, Lint, Compile Once, Run Concurrently

A Sieve script flows through four stages:

1. **Parse (`parse`)** — Tokenizes and builds a spanned `ast::Script` bounded by `ParseLimits`.
2. **Optional Save-Time Lint (`ast::Visitor`)** — Inspects AST commands, `require` capabilities, and arguments when a user saves a filter (see [ast-linting-and-policy.md](ast-linting-and-policy.md)).
3. **Compile (`Compiler::new(policy).compile(&ast)`)** — Validates `require` ordering, capability allowlists, argument syntax, `encoded-character` scalars, `ihave` dead branches, and static regexes into an immutable `CompiledScript`.
4. **Evaluate (`CompiledScript::run` / `run_at`)** — Evaluates the script against a `MessageView` and records actions into an `ActionSink`.

Because `CompiledScript` is strictly immutable and implements `Send + Sync`, you can cache one `Arc<CompiledScript>` per user or domain and evaluate thousands of concurrent deliveries across worker tasks without locks or cross-message state retention.

---

## 3. Implementing `MessageView`

`MessageView` exposes read-only message metadata, headers, and optional MIME parts/scores:

```rust
use rfc5228_sieve::{BodyPart, MessageView, SpamScore, VirusStatus};

struct HostMessage<'a> {
    size: u64,
    mail_from: Option<&'a str>,
    rcpt_to: Option<&'a str>,
    headers: &'a [(&'a str, &'a str)],
    raw_body: &'a [u8],
    parts: &'a [BodyPart<'a>],
    received_at: Option<i64>,
    tz_offset_min: i16,
}

impl MessageView for HostMessage<'_> {
    fn size_bytes(&self) -> u64 {
        self.size
    }

    fn envelope_from(&self) -> Option<&str> {
        self.mail_from
    }

    fn envelope_to(&self) -> Option<&str> {
        self.rcpt_to
    }

    fn header_values(&self, name: &str, f: &mut dyn FnMut(&str) -> bool) {
        for (k, v) in self.headers {
            if k.eq_ignore_ascii_case(name) && !f(v) {
                break;
            }
        }
    }

    fn body_raw(&self) -> &[u8] {
        self.raw_body
    }

    fn body_parts(&self, f: &mut dyn FnMut(BodyPart<'_>) -> bool) {
        for &part in self.parts {
            if !f(part) {
                break;
            }
        }
    }

    fn received_timestamp_utc(&self) -> Option<i64> {
        self.received_at
    }

    fn default_timezone_offset_minutes(&self) -> i16 {
        self.tz_offset_min
    }

    fn spam_score(&self) -> Option<SpamScore> {
        None
    }

    fn virus_status(&self) -> Option<VirusStatus> {
        None
    }
}
```

### Critical `MessageView` Contracts

- **SMTP Null Reverse-Path (`MAIL FROM:<>`):** `envelope_from()` **must** return `Some("")` for bounces (`MAIL FROM:<>`), and `None` only when envelope information is unavailable. Otherwise `if envelope :is "from" ""` (RFC 5228 §5.4) will fail to match bounce messages.
- **Header Order and Unfolding:** `header_values` must yield matching headers in top-to-bottom message order and stop early when `f(val)` returns `false`. The engine automatically unfolds `CRLF + WSP` and trims leading/trailing ASCII whitespace per RFC 5228 §2.4.2.2, charging `Limits::max_steps` on every yielded value.
- **Encrypted MIME Opacity (`BodyPart`):** Never attempt to decrypt S/MIME (`application/pkcs7-mime`), PGP/MIME (`multipart/encrypted`), or PQC-CMS payloads inside `MessageView`. Mark encrypted parts with `BodyPart::new(ct, raw).with_encrypted(true)` (which keeps `text: None`) so `body :text` skips ciphertext safely while `body :raw` still sees raw octets without assuming UTF-8.
- **Frozen Clock for `currentdate`:** `CompiledScript::run` captures `current_timestamp_utc()` (which defaults to `received_timestamp_utc()`) and `default_timezone_offset_minutes()` once at entry so a script never observes midnight rollover mid-run. For deterministic replay or testing, call `CompiledScript::run_at(&msg, &mut sink, EvalClock::utc(ts).with_local_offset_minutes(offset))`. If `currentdate` executes when no timestamp is available (`None`), evaluation fails closed with `RuntimeErrorKind::MissingTimestamp`.

---

## 4. Implementing `ActionSink` and Transactional Delivery (Option A)

### How Implicit Keep Works

`rfc5228_sieve` uses **Option A** implicit keep semantics:

1. If a script reaches normal completion (or `stop;`) with `implicit_keep` still `true`, `CompiledScript::run` emits **`Action::Keep { implicit: true }`** once into `ActionSink` and sets `ExecutionOutcome::implicit_keep = true`.
2. `ExecutionOutcome::implicit_keep` is **observability-only**. Because `Action::Keep { implicit: true }` has already been emitted to your `ActionSink`, **do not** perform an additional default inbox delivery when `outcome.implicit_keep` is `true`—that would double-deliver.
3. Terminal `Action::Keep { implicit: true }` is **exempt** from `Limits::max_actions`, so scripts executing `max_actions` `:copy` actions cannot spuriously abort at EOF.

### Transactional Staging with `VecActionSink`

Per RFC 5228 §2.10.6, actions should take effect atomically only if script execution succeeds without runtime errors. Use the built-in `VecActionSink` (or your own staging buffer) and commit only when `run()` returns `Ok(outcome)`:

```rust
use rfc5228_sieve::{
    parse, Compiler, MessageView, OwnedAction, ParseLimits, Policy, VecActionSink,
};

fn evaluate_and_deliver(
    source: &str,
    msg: &dyn MessageView,
) -> Result<(), Box<dyn core::error::Error>> {
    let ast = parse(source, &ParseLimits::default())?;
    let script = Compiler::new(Policy::default()).compile(&ast)?;

    let mut sink = VecActionSink::default();
    match script.run(msg, &mut sink) {
        Ok(_outcome) => {
            // Commit staged actions in emission order.
            // Note: if implicit keep applied, OwnedAction::Keep { implicit: true }
            // is already included in `sink.actions`.
            for action in &sink.actions {
                match action {
                    OwnedAction::Keep { .. } => deliver_to_inbox(msg),
                    OwnedAction::Discard => drop_message(msg),
                    OwnedAction::FileInto { mailbox, .. } => deliver_to_mailbox(msg, mailbox),
                    OwnedAction::Redirect { address, .. } => forward_to(msg, address),
                    OwnedAction::Custom { name, args } => run_host_action(msg, name, args),
                    _ => {}
                }
            }
        }
        Err(runtime_err) => {
            // Discard staged `sink.actions` on RuntimeError and apply fallback keep.
            // `runtime_err` is strictly redacted and safe to log.
            log_redacted_error(&runtime_err);
            deliver_to_inbox(msg);
        }
    }
    Ok(())
}
# fn deliver_to_inbox(_: &dyn MessageView) {}
# fn drop_message(_: &dyn MessageView) {}
# fn deliver_to_mailbox(_: &dyn MessageView, _: &str) {}
# fn forward_to(_: &dyn MessageView, _: &str) {}
# fn run_host_action(_: &dyn MessageView, _: &str, _: &[rfc5228_sieve::CustomArg]) {}
# fn log_redacted_error(_: &rfc5228_sieve::RuntimeError) {}
```

### Rejecting Actions Mid-Execution

If a custom `ActionSink` cannot accept an action (for example, an invalid redirect quota or disallowed mailbox syntax discovered only after variable expansion), return `Err(ActionError { code: "static_reason_code" })`. Execution aborts with `RuntimeErrorKind::ActionRejected { code }`. Keep `code` strictly static and machine-readable—never embed header, mailbox, or message contents in `ActionError::code`.

---

## 5. Static vs. Dynamic Dispatch (`?Sized`)

`CompiledScript::run` and `run_at` accept:

```rust,ignore
pub fn run<M, S>(&self, msg: &M, sink: &mut S) -> Result<ExecutionOutcome, RuntimeError>
where
    M: MessageView + ?Sized,
    S: ActionSink + ?Sized,
```

Together with blanket implementations `impl<T: MessageView + ?Sized> MessageView for &T` and `impl<T: ActionSink + ?Sized> ActionSink for &mut T`, callers can choose freely:

- **Zero-monomorphization-overhead trait objects:** Pass `msg: &dyn MessageView` and `sink: &mut dyn ActionSink` directly (`script.run(msg, sink)`).
- **Concrete static dispatch:** Pass `&MyMsg` and `&mut VecActionSink` directly with full inlining.

---

## 6. Security Warning on `Action` `Debug` Output

While `RuntimeError` (`Display`, `Debug`, `core::error::Error`) is strictly redacted, **`Action<'a>` and `OwnedAction` carry evaluated target strings** (`FileInto::mailbox`, `Redirect::address`, `Custom::args`), which can originate from untrusted message headers via `ext-variables` captures (`${1}`).

> **Warning:** Do **not** log `{action:?}` or `{sink:?}` verbatim in production telemetry or crash dumps. Emit only action variant names/counts or explicitly scrubbed identifiers.
