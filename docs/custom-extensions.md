# Custom Host Extensions

In addition to built-in RFC 5228 and companion IETF extensions, embedding applications can register domain-specific tests and actions on [`Policy`](design.md#43-policy-capabilities-parselimits-and-limits-srcpolicyrs) using the [`CustomTest`](design.md#45-host-integration-traits-srctraitsrs) and [`CustomAction`](design.md#45-host-integration-traits-srctraitsrs) traits.

Custom extensions participate in the full compile-time `require` / `ihave` / argument-validation pipeline and the runtime step-budget, action-budget, implicit-keep, and redacted-error guarantees.

---

## 1. Traits and Data Model Overview

| Type / Trait | Role |
|---|---|
| `CustomTest` | `Send + Sync` trait implementing `name`, compile-time `validate`, and runtime `evaluate`. |
| `CustomAction` | `Send + Sync` trait implementing `name`, `cancels_implicit_keep`, compile-time `validate`, and runtime `execute`. |
| `ast::Argument` | Stage-2 (`encoded-character`) decoded AST arguments (`Tag`, `String`, `StringList`, `Number`) passed to `validate` at compile time. |
| `CustomArg` | Stage-2/3 evaluated arguments (`Tag`, `String`, `StringList`, `Number`) passed to `evaluate` / `execute` at runtime. |
| `EvalContext<'a>` | Read-only runtime context (`message: &'a dyn MessageView`, `clock: Option<EvalClock>`). Custom extensions can access non-header host metadata via `ctx.message.extension()`. |
| `ActionError` | Static redacted error (`ActionError { pub code: &'static str }`) returned on validation or execution failure. |

---

## 2. Implementing a `CustomTest`

`CustomTest::validate` runs during `Compiler::compile`, receiving Stage-2 (`encoded-character`) decoded `ast::Argument` values (when `"encoded-character"` is required, `${hex:...}` and `${unicode:...}` are decoded before `validate()` runs, while tags, numbers, and source spans are preserved). Note that Stage-3 (`variables`) expansion (`${name}`, `${0}`..`${9}`) runs per message at runtime, so `validate()` still sees literal `${...}` variable references and custom tests must also validate `CustomArg` values inside `evaluate()`. If validation fails, return `Err(ActionError { code: "..." })`; the compiler attaches the call-site `Span` and produces `CompileErrorKind::InvalidCustomExtension`.

At runtime, `CustomTest::evaluate` receives `EvalContext<'_>` and Stage-3 expanded `CustomArg` values, returning `Ok(bool)` or `Err(ActionError { code: "..." })` (mapped to `RuntimeErrorKind::CustomExtensionFailed { code }`).

```rust
use rfc5228_sieve::ast;
use rfc5228_sieve::{ActionError, CustomArg, CustomTest, EvalContext};

struct SenderInDomainTest;

impl CustomTest for SenderInDomainTest {
    fn name(&self) -> &str {
        "x_sender_domain"
    }

    fn validate(&self, args: &[ast::Argument]) -> Result<(), ActionError> {
        match args {
            [ast::Argument::String(s)] if !s.value.is_empty() => Ok(()),
            _ => Err(ActionError {
                code: "x_sender_domain_expected_single_string",
            }),
        }
    }

    fn evaluate(&self, ctx: &EvalContext<'_>, args: &[CustomArg]) -> Result<bool, ActionError> {
        let Some(CustomArg::String(expected_domain)) = args.first() else {
            return Err(ActionError {
                code: "x_sender_domain_bad_runtime_arg",
            });
        };
        let Some(from) = ctx.message.envelope_from() else {
            return Ok(false);
        };
        Ok(from
            .rsplit_once('@')
            .is_some_and(|(_, dom)| dom.eq_ignore_ascii_case(expected_domain)))
    }
}
```

---

## 3. Implementing a `CustomAction`

A `CustomAction` defines:

1. `name(&self) -> &str` — ASCII case-insensitive Sieve command identifier.
2. `validate(&self, args: &[ast::Argument]) -> Result<(), ActionError>` — Compile-time argument syntax/arity check on Stage-2 (`encoded-character`) decoded `ast::Argument` values (before runtime `variables` expansion; always re-validate `CustomArg` values inside `execute()` when `"variables"` may be enabled).
3. `cancels_implicit_keep(&self, args: &[CustomArg]) -> bool` — Whether executing this action cancels RFC 5228 implicit keep (e.g., `true` for a delivery/quarantine action, `false` for non-delivery tagging such as adding a label or log marker).
4. `execute(&self, ctx: &EvalContext<'_>, args: &[CustomArg], sink: &mut dyn ActionSink) -> Result<(), ActionError>` — Runs the action by emitting `Action::Custom { name, args }` (or other actions) through the provided `sink`.

### Interpreter-Metered `ActionSink` Wrapper

Notice that `execute` receives `sink: &mut dyn ActionSink`, which is an **interpreter-metered wrapper** around the host's `ActionSink`:

- Every `sink.emit(...)` call increments the run's action count and enforces `Limits::max_actions` (`RuntimeErrorKind::ActionLimitExceeded`).
- The interpreter enforces `implicit_keep` transitions based on `cancels_implicit_keep(args)` and forwards accepted `Action::Custom { name, args }` events to the host's `ActionSink`.
- Always emit actions through `sink.emit(...)` rather than performing side effects directly inside `execute`, preserving RFC 5228 §2.10.6 transactional staging (`VecActionSink`).

```rust
use rfc5228_sieve::ast;
use rfc5228_sieve::{
    Action, ActionError, ActionSink, CustomAction, CustomArg, EvalContext,
};

struct QuarantineAction;

impl CustomAction for QuarantineAction {
    fn name(&self) -> &str {
        "x_quarantine"
    }

    fn cancels_implicit_keep(&self, args: &[CustomArg]) -> bool {
        // Preserve implicit keep if `:copy` is passed; otherwise cancel it.
        !args.iter().any(|a| matches!(a, CustomArg::Tag(t) if t.eq_ignore_ascii_case("copy")))
    }

    fn validate(&self, args: &[ast::Argument]) -> Result<(), ActionError> {
        match args {
            [ast::Argument::String(_)] => Ok(()),
            [ast::Argument::Tag(tag), ast::Argument::String(_)]
                if tag.name.eq_ignore_ascii_case("copy") =>
            {
                Ok(())
            }
            _ => Err(ActionError {
                code: "x_quarantine_invalid_args",
            }),
        }
    }

    fn execute(
        &self,
        _ctx: &EvalContext<'_>,
        args: &[CustomArg],
        sink: &mut dyn ActionSink,
    ) -> Result<(), ActionError> {
        sink.emit(Action::Custom {
            name: self.name(),
            args,
        })
    }
}
```

---

## 4. Registering on `Policy` and `require` Gating

Register custom extensions on `Policy` with an optional `capability` name:

- **`Some("vnd.example.quarantine")`**: The capability is added to the policy's allowed capability set. Scripts **must** declare `require "vnd.example.quarantine";` (or guard usage with `if ihave "vnd.example.quarantine"`) before calling the extension, or compilation fails with `CompileErrorKind::CapabilityNotRequired`.
- **`None`**: The custom test or action is available unconditionally without a `require` declaration.

```rust
use rfc5228_sieve::{parse, Compiler, OwnedAction, ParseLimits, Policy, VecActionSink};
# struct SenderInDomainTest;
# impl rfc5228_sieve::CustomTest for SenderInDomainTest {
#     fn name(&self) -> &str { "x_sender_domain" }
#     fn validate(&self, _: &[rfc5228_sieve::ast::Argument]) -> Result<(), rfc5228_sieve::ActionError> { Ok(()) }
#     fn evaluate(&self, _: &rfc5228_sieve::EvalContext<'_>, _: &[rfc5228_sieve::CustomArg]) -> Result<bool, rfc5228_sieve::ActionError> { Ok(true) }
# }
# struct QuarantineAction;
# impl rfc5228_sieve::CustomAction for QuarantineAction {
#     fn name(&self) -> &str { "x_quarantine" }
#     fn cancels_implicit_keep(&self, _: &[rfc5228_sieve::CustomArg]) -> bool { true }
#     fn validate(&self, _: &[rfc5228_sieve::ast::Argument]) -> Result<(), rfc5228_sieve::ActionError> { Ok(()) }
#     fn execute(&self, _: &rfc5228_sieve::EvalContext<'_>, args: &[rfc5228_sieve::CustomArg], sink: &mut dyn rfc5228_sieve::ActionSink) -> Result<(), rfc5228_sieve::ActionError> {
#         sink.emit(rfc5228_sieve::Action::Custom { name: self.name(), args })
#     }
# }

let policy = Policy::default()
    .register_custom_test(Some("vnd.example.sender-domain"), SenderInDomainTest)
    .register_custom_action(Some("vnd.example.quarantine"), QuarantineAction);

let src = r#"
    require ["vnd.example.sender-domain", "vnd.example.quarantine"];
    if x_sender_domain "untrusted.example" {
        x_quarantine "phishing";
    }
"#;

let ast = parse(src, &ParseLimits::default())?;
let script = Compiler::new(policy).compile(&ast)?;
let mut sink = VecActionSink::default();
# struct DummyMsg;
# impl rfc5228_sieve::MessageView for DummyMsg {
#     fn size_bytes(&self) -> u64 { 100 }
#     fn envelope_from(&self) -> Option<&str> { Some("a@untrusted.example") }
#     fn envelope_to(&self) -> Option<&str> { Some("u@example.com") }
#     fn header_values(&self, _: &str, _: &mut dyn FnMut(&str) -> bool) {}
# }
let outcome = script.run(&DummyMsg, &mut sink)?;
assert!(!outcome.implicit_keep);
assert!(matches!(
    sink.actions.as_slice(),
    [OwnedAction::Custom { name, .. }] if name == "x_quarantine"
));
# Ok::<(), Box<dyn core::error::Error>>(())
```

---

## 5. Redaction and Safety Rules for Custom Extensions

1. **Static `ActionError::code` Only:** `ActionError.code` is `&'static str` and is surfaced verbatim in `RuntimeErrorKind::ActionRejected { code }` and `RuntimeErrorKind::CustomExtensionFailed { code }`. Use static machine-readable identifiers (e.g., `"x_quarantine_invalid_args"`) and never leak dynamic strings or message data.
2. **Respect `Action` `Debug` Redaction:** `Action::Custom { name, args }` contains evaluated `CustomArg` values, which may carry header/body captures from `ext-variables`. Never log `{action:?}` verbatim in production telemetry.
3. **Avoid Side Effects in `evaluate` / `execute`:** Keep `CustomTest::evaluate` read-only and emit actions only via `sink.emit(...)` so a later `RuntimeError` cleanly rolls back `VecActionSink` without partial side effects.
4. **No Blocking I/O Inside `evaluate` / `execute`:** Prefer pre-populating host data onto your `MessageView` implementation and committing emitted `OwnedAction::Custom` records after `CompiledScript::run` returns `Ok(outcome)`.
