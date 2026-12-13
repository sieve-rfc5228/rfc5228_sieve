# AST Linting and Policy Enforcement

`rfc5228_sieve` separates parsing (`parse`) from policy validation and compilation (`Compiler::compile`) and exposes a complete, spanned public AST (`rfc5228_sieve::ast`) plus a short-circuiting `Visitor` trait. This lets embedding applications reject disallowed constructs, enforce organization-specific rules, and surface exact `line:col` diagnostics when a user saves a script—before any message is ever processed.

---

## 1. Save-Time Validation Pipeline

When a user uploads or updates a Sieve script, run three layers of validation:

1. **Syntax & Parse Budgets (`parse(source, &limits.parse)`):** Rejects lexical errors, syntax errors, oversized scripts (`64 KiB` default), token floods (`16,384` default), deep nesting (`32` default), oversized strings (`16 KiB`), and giant lists (`256`).
2. **Static AST Inspection (`ast::Visitor` / `Script::required_capabilities`):** Enforces domain-specific rules (e.g., disallowing external `redirect` domains, rejecting empty `fileinto` mailbox names, auditing capability requests) with exact `Span` locations.
3. **Policy & Semantic Compilation (`Compiler::new(policy).compile(&script)`):** Enforces `Policy` capabilities, `forbid_command` / `forbid_test`, `require` ordering, `encoded-character` scalar checks, `ihave` capability rules, `:index` bounds, and regex compile budgets.

---

## 2. Configuring `Policy` and `Capabilities`

`Policy` controls what capabilities, commands, tests, and limits are accepted during `Compiler::compile`:

```rust
use rfc5228_sieve::{Capabilities, Compiler, Limits, Policy};

let caps = Capabilities::rfc5228_core()
    .with_copy(true)
    .with_subaddress(true)
    .with_variables(true)
    .with_relational(true);

let policy = Policy::default()
    .with_capabilities(caps)
    .with_limits(Limits::default().with_max_steps(5_000).with_max_actions(16))
    .forbid_command("redirect")
    .forbid_test("body")
    .with_subaddress_separator('+');

let compiler = Compiler::new(policy);
```

### Capability Presets

- `Capabilities::minimal()` — Enables only mandatory built-in core (`comparator-i;octet` and `comparator-i;ascii-casemap`). Denies `fileinto`, `envelope`, `encoded-character`, `comparator-i;ascii-numeric`, and all extensions.
- `Capabilities::rfc5228_core()` — Enables full RFC 5228 + RFC 4790 core (`fileinto`, `encoded-character`, `envelope`, `comparator-i;ascii-numeric`, plus built-in comparators).
- `Capabilities::all_compiled()` — Enables all capabilities compiled into the build via enabled Cargo feature flags.
- `Policy::restricted()` — Uses `Capabilities::minimal()` and `Limits::default()`.

### Blocking Specific Commands or Tests

`Policy::forbid_command("redirect")` and `Policy::forbid_test("body")` perform ASCII case-insensitive matching against command/test identifiers at compile time, returning `CompileErrorKind::ForbiddenCommand` or `CompileErrorKind::ForbiddenTest` with the offending `Span`.

---

## 3. Walking the AST with `ast::Visitor`

`ast::Visitor<B = ()>` traverses `Script`, `Block`, `Command`, `Test`, `Argument`, and `StringLiteral` nodes using `core::ops::ControlFlow<B>`. Returning `ControlFlow::Break(err)` halts traversal immediately at the first violation; returning `ControlFlow::Continue(())` keeps walking.

### Example: Blocking External Redirects and Empty `fileinto` Targets

```rust
use core::ops::ControlFlow;
use rfc5228_sieve::ast::{self, Argument, Command, Visitor};
use rfc5228_sieve::{parse, ParseLimits, Span};

#[derive(Debug)]
struct LintViolation {
    message: &'static str,
    span: Span,
}

struct MailPolicyLinter<'a> {
    allowed_redirect_domain: &'a str,
}

impl Visitor<LintViolation> for MailPolicyLinter<'_> {
    fn visit_command(&mut self, cmd: &Command) -> ControlFlow<LintViolation> {
        if cmd.name_eq_ignore_ascii_case("redirect") {
            for arg in &cmd.args {
                if let Argument::String(lit) = arg {
                    let allowed_suffix = format!("@{}", self.allowed_redirect_domain);
                    if !lit.value.to_ascii_lowercase().ends_with(&allowed_suffix) {
                        return ControlFlow::Break(LintViolation {
                            message: "external redirects are disabled by policy",
                            span: lit.span,
                        });
                    }
                }
            }
        }

        if cmd.name_eq_ignore_ascii_case("fileinto") {
            for arg in &cmd.args {
                if let Argument::String(lit) = arg {
                    if lit.value.trim().is_empty() {
                        return ControlFlow::Break(LintViolation {
                            message: "fileinto mailbox name must not be empty",
                            span: lit.span,
                        });
                    }
                }
            }
        }

        ast::walk_command(self, cmd)
    }
}

fn lint_script(source: &str) -> Result<(), String> {
    let script = parse(source, &ParseLimits::default()).map_err(|e| e.to_string())?;
    let mut linter = MailPolicyLinter {
        allowed_redirect_domain: "example.com",
    };
    if let ControlFlow::Break(v) = linter.visit_script(&script) {
        return Err(format!("{}:{}: {}", v.span.line, v.span.col, v.message));
    }
    Ok(())
}
```

To collect all violations instead of stopping on the first one, use `Visitor<()>` and accumulate diagnostics into a `Vec<LintViolation>` inside your visitor struct while returning `ControlFlow::Continue(())`.

---

## 4. Inspecting `require` vs. `ihave` Capabilities

`Script::required_capabilities()` yields `(&str, Span)` pairs from leading `require` commands without running the full compiler. Note that `Script::required_capabilities()` only inspects leading `require` commands—it does **not** discover capabilities guarded by `if ihave "..."` blocks, and `require` capability strings are never Stage-2 decoded (`encoded-character`).

To audit the full set of capabilities actually active on a compiled script (the union of `require`-declared and `ihave`-proven capabilities), call `CompiledScript::enabled_capabilities()` after compilation:

```rust
use rfc5228_sieve::{parse, Compiler, ParseLimits, Policy};

let script = parse(
    r#"
    require ["fileinto", "ihave"];
    if ihave "copy" { fileinto :copy "Archive"; }
    "#,
    &ParseLimits::default(),
)?;

for (cap, span) in script.required_capabilities() {
    println!("requires `{cap}` at {}:{}", span.line, span.col);
}

let compiled = Compiler::new(Policy::default()).compile(&script)?;
// Includes both `require` ("fileinto", "ihave") and `ihave`-proven ("copy") capabilities.
let enabled = compiled.enabled_capabilities();
assert!(enabled.contains(&"copy"));
# Ok::<(), rfc5228_sieve::CompileSourceError>(())
```

### `ihave` Dead-Branch Behavior (RFC 5463)

Inside `if ihave "cap" { ... }` (and statically false `allof`/`anyof`/`not` expressions involving `ihave`), `parse()` still enforces full lexical and grammatical validity, while `Compiler::compile` checks `cap` against `Policy`:

- If `cap` is supported and enabled in `Policy`, the branch compiles normally with `cap` enabled inside that branch (and recorded in `CompiledScript::enabled_capabilities()`).
- If `cap` is unsupported or disabled by `Policy`, the guarded branch compiles to an unreachable dead IR node without failing on `UnknownCommand` or `UnknownTest` inside that branch.
- Per RFC 5463 §3.1, passing syntax-altering capabilities (`"encoded-character"` or `"variables"`) to `ihave` is rejected at compile time with `CompileErrorKind::InvalidIhaveCapability`.

---

## 5. String Literal Semantics in the AST

Per RFC 5228 §2.4.2 and §2.4.2.4, `StringLiteral::value` reflects **Stage 1 (lexical unescaping)** only:

- Quoted strings have `\\`, `\"`, and `\x` unescaped (`\$` becomes `$`).
- Multi-line `text:` strings have trailing header comments stripped and RFC 5228 dot-unstuffing applied.
- **Stage 2 (`encoded-character`)** (`${hex:...}`, `${unicode:...}`) runs later in `Compiler::compile` only if `"encoded-character"` is required.
- **Stage 3 (`variables`)** (`${name}`, `${0}`..`${9}`) runs per message in `CompiledScript::run` only if `"variables"` is required.

> **Security Warning — Save-Time AST `Visitor` Bypass via `encoded-character` and `variables`:**  
> Because Stage 2 (`encoded-character`) and Stage 3 (`variables`) run **after** `parse()`, **both** extensions bypass naive string checks in a Stage-1 AST `Visitor`. For example:
> - With `"encoded-character"`, `redirect "${hex:75}ser@evil.example";` or `fileinto "${unicode:00}Box";` still appears as raw `${hex:...}` / `${unicode:...}` text in `ast::StringLiteral::value` during AST `Visitor` traversal.
> - With `"variables"`, `redirect "${target}";` contains only the unexpanded `${target}` placeholder in the AST rather than the runtime address.
>
> In environments where `"encoded-character"` or `"variables"` is enabled in `Policy`, **never rely solely on Stage-1 AST `Visitor` string inspection** for security policy enforcement. Pair AST linting with `Policy` restrictions (e.g., `forbid_command`), `Compiler` checks (built-in `redirect`/`fileinto` validation runs post-Stage-2 at compile time and post-Stage-3 at runtime), and a runtime `ActionSink` check returning `ActionError { code: "..." }` on disallowed evaluated targets.
