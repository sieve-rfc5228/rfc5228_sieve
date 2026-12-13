# `rfc5228_sieve` Design Specification

> **Status:** Implemented Specification (`0.1.0`)  
> **License:** `Apache-2.0 OR MIT`  
> **MSRV / Edition:** Rust `1.85.0` / Edition `2024`  
> **Crate Guarantees:** `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`, `#![deny(rustdoc::broken_intra_doc_links)]`

---

## 1. Overview & Architectural Principles

`rfc5228_sieve` is a standalone implementation of the RFC 5228 Sieve email filtering language and its companion IETF extensions. Its modular pipeline (`lexer` -> public `ast` -> `compiler` -> `interp`) and host decoupling draw ergonomic inspiration from `foxcpp/go-sieve` (MIT), while all protocol grammar, evaluation semantics, and edge cases are derived strictly from IETF RFCs without copying code, comments, or fixtures from any third-party implementation.

### Hard Engineering & Security Invariants

1. **Zero `unsafe` Code:** `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`, and `#![deny(rustdoc::broken_intra_doc_links)]` are enforced at the crate root.
2. **Zero Panics on Untrusted Input:** Library code never calls `unwrap()`, `expect()`, `panic!()`, or unchecked slice indexing (`&s[a..b]`) on script or message input. All integer arithmetic for sizes, spans, and indices uses `checked_*` or `saturating_*` operations; substring extraction uses `str::get(...)`.
3. **Zero I/O & Zero Cryptography:** The crate performs no network calls, DNS lookups, filesystem access, process spawning, or cryptographic operations. Encrypted MIME payloads (such as S/MIME `application/pkcs7-mime`, `multipart/encrypted`, or PQC-CMS parts) are treated strictly as opaque bytes without decryption attempts.
4. **Immutable Compiled Scripts & Per-Run Isolation:** `CompiledScript` is strictly immutable and implements `Send + Sync`. One compiled script can evaluate concurrently across thousands of threads/tasks without locks or cross-message state retention. Per-run interpreter scratch state (variables, match captures, step counter) is allocated fresh per `run()` call and dropped on exit (with optional `zeroize` wiping via `Zeroizing<String>` per slot).
5. **Strictly Redacted Runtime Diagnostics:** `RuntimeError` (`Display`, `Debug`, and `core::error::Error`) never exposes email header values, body snippets, envelope addresses, variable values, runtime regex patterns, or interpolated `error "..."` payloads. Only source `Span`, static error category, and numeric limits are emitted.
6. **HashDoS Protection & Non-Constant-Time Disclosure:** All script- or message-keyed maps use Rust's default `std::collections::HashMap` (seeded SipHash-1-3). Sieve string comparators (`i;octet`, `i;ascii-casemap`, `:matches`, `regex`) are **not constant-time**; embedding hosts must never use Sieve scripts to compare cryptographic secrets, API keys, or MACs.
7. **Zero-Dependency Core & Extension Option:** Compiling with `--no-default-features` builds the complete RFC 5228 core engine with **zero external runtime dependencies**. Enabling `ext-zero-dep` adds all zero-dependency extensions—including `copy`, `subaddress`, `relational`, `variables`, `ihave`, `body`, `spamtest`/`virustest`, and `date`/`index`—with **zero external runtime dependencies**.

---

## 2. Module Boundaries & Data Flow

The crate is organized as a strictly acyclic dependency graph:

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

| Module | Responsibility |
|---|---|
| `src/lib.rs` | Crate root attributes (`forbid(unsafe_code)`, `deny(missing_docs)`), public re-exports, top-level `parse()` function, and rustdoc quick start. |
| `src/span.rs` | `Span { line, col, start, end }` (1-based `line` and `col`, UTF-8 byte offsets `start` and `end`) and `Span::merge`. |
| `src/error.rs` | Structured, redacted error types: `LexError`, `ParseError`, `CompileError`, `RuntimeError`, `ActionError`, their `*Kind` enums, `fmt::Display`, and `core::error::Error` impls. |
| `src/lexer.rs` | RFC 5228 tokenizer: ASCII identifiers, `:tag` arguments, quoted strings, `/* ... */` bracketed comments, `# ...` hash comments, `text:` multi-line strings with dot-unstuffing, and checked `K`/`M`/`G` integer units. |
| `src/ast.rs` | Public spanned AST (`Script`, `Block`, `Command`, `Test`, `TestArg`, `Argument`, `Ident`, `Tag`, `StringLiteral`, `StringKind`, `NumberLiteral`, `SizeUnit`), convenience inspection helpers, `Visitor<B = ()>`, and `walk_*` traversal functions. |
| `src/parser.rs` | Recursive-descent LL(1) parser enforcing `ParseLimits` (`max_script_bytes`, `max_tokens`, `max_nesting_depth`, `max_commands`, `max_string_bytes`, `max_list_items`). |
| `src/policy.rs` | Host policy configuration: `Policy`, `Capabilities`, `ParseLimits`, `Limits`, forbidden command/test sets, subaddress separator, and custom extension registries. |
| `src/traits.rs` | `?Sized`-compatible host traits and data models: `MessageView`, `ActionSink`, `VecActionSink`, `Action`, `OwnedAction`, `BodyPart`, `SpamScore`, `VirusStatus`, `EvalClock`, `CustomTest`, `CustomAction`, `CustomArg`, `EvalContext`. |
| `src/comparator.rs` | Built-in comparators (`i;octet`, `i;ascii-casemap`, zero-overflow RFC 4790 `i;ascii-numeric`) and the linear/non-backtracking `:matches` glob matcher. |
| `src/address.rs` | RFC 5322 / RFC 5228 email address-list and group extraction (`:all`, `:localpart`, `:domain`, and `:user`/`:detail` under `ext-subaddress`). |
| `src/compiler.rs` | `Compiler` and immutable `CompiledScript`: `require` ordering and capability validation, Stage-2 `encoded-character` expansion, `ihave` dead-branch guarding, static regex pre-compilation, and argument/tag validation. |
| `src/interp.rs` | Deterministic evaluator, `ExecutionOutcome`, `ExecutionMetrics`, implicit-keep state machine, frozen evaluation clock capture, step/action/expansion budgets, and per-run scratch drop/zeroize. |
| `src/ext/mod.rs` | Feature-gated extension dispatch modules: `body`, `copy`, `date`, `ihave`, `regex`, `relational`, `spam_virus`, `subaddress`, `variables`. |

---

## 3. Cargo Feature Flags & Dependency Policy

Heavy or externally backed capabilities are gated behind Cargo features so minimal hosts can opt out cleanly. `ext-date` is implemented in pure, `#![forbid(unsafe_code)]` Rust inside `src/ext/date.rs` with zero runtime dependencies (and differentially tested against `jiff` in `[dev-dependencies]` only), leaving `regex` (`ext-regex`) as the sole external runtime dependency in default builds.

| Feature | Default | RFC(s) | External Runtime Dependencies | Notes |
|---|---|---|---|---|
| *(none / `--no-default-features`)* | Always on | RFC 5228, RFC 4790 | **Zero** | Core commands, tests, `fileinto`, `encoded-character`, `envelope`, `i;octet`, `i;ascii-casemap`, `i;ascii-numeric`. |
| `ext-copy` | Yes | RFC 3894 | **Zero** | `:copy` modifier on `fileinto` and `redirect`. |
| `ext-subaddress` | Yes | RFC 5233 | **Zero** | `:user` and `:detail` address parts with configurable separator. |
| `ext-relational` | Yes | RFC 5231 | **Zero** | `:value` and `:count` match types (`gt`, `ge`, `lt`, `le`, `eq`, `ne`). |
| `ext-variables` | Yes | RFC 5229 | **Zero** | `set`, single-pass `${name}` and `${0}`..`${9}` expansion, string modifiers. |
| `ext-ihave` | Yes | RFC 5463 | **Zero** | `ihave` test (safe compile-time dead-branch guarding) and `error` action. |
| `ext-body` | Yes | RFC 5173 | **Zero** | `body` test (`:raw`, `:content`, `:text`) via `MessageView`. |
| `ext-spam-virus` | Yes | RFC 5235 | **Zero** | `spamtest`, `spamtestplus`, and `virustest` via `MessageView`. |
| `ext-date` | Yes | RFC 5260 | **Zero** | Pure-Rust RFC 5322/2822 CFWS parser + fixed-offset calendar/MJD math (`date`, `currentdate`, `:index`, `:last`). |
| `ext-zero-dep` | Convenience | All 8 above | **Zero** | Enables all zero-dependency RFC extensions without `regex`. |
| `ext-regex` | Yes | `draft-ietf-sieve-regex` | `regex` (`MIT OR Apache-2.0`) | Linear-time NFA/DFA `:regex` matching with compiled size and DFA bounds. |
| `zeroize` | No | *(Security)* | `zeroize` (`Apache-2.0 OR MIT`) | Wipes per-run variable slots and match captures on overwrite and drop (`Zeroizing<String>`). |

```toml
[package]
name = "rfc5228_sieve"
version = "0.1.0"
edition = "2024"
rust-version = "1.85.0"
license = "Apache-2.0 OR MIT"

[features]
default = [
    "ext-copy",
    "ext-subaddress",
    "ext-relational",
    "ext-variables",
    "ext-ihave",
    "ext-body",
    "ext-spam-virus",
    "ext-date",
    "ext-regex",
]
ext-zero-dep = [
    "ext-copy",
    "ext-subaddress",
    "ext-relational",
    "ext-variables",
    "ext-ihave",
    "ext-body",
    "ext-spam-virus",
    "ext-date",
]
ext-copy = []
ext-subaddress = []
ext-relational = []
ext-variables = []
ext-ihave = []
ext-body = []
ext-spam-virus = []
ext-date = []
ext-regex = ["dep:regex"]
zeroize = ["dep:zeroize"]
```

### Permissive License Allowlist (`deny.toml`)

All runtime and dev dependencies must strictly satisfy `Apache-2.0`, `MIT`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, or `Unicode-3.0`. Copyleft licenses (`GPL`, `AGPL`, `LGPL`) are forbidden and blocked by `cargo-deny`. `Cargo.toml` omits the `authors` field.

---

## 4. Exact Public Rust API

### 4.1 Top-Level Entry Point & `Span`

```rust,ignore
// SPDX-License-Identifier: Apache-2.0 OR MIT

/// Parses a Sieve script into a spanned AST without validating host capabilities or executing it.
pub fn parse(source: &str, limits: &ParseLimits) -> Result<ast::Script, ParseError>;

/// Half-open UTF-8 byte span and 1-based line/column start position within a Sieve script.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Span {
    /// 1-based line number of the first byte.
    pub line: u32,
    /// 1-based Unicode scalar column of the first byte on `line`.
    pub col: u32,
    /// Inclusive UTF-8 byte offset in the source string.
    pub start: usize,
    /// Exclusive UTF-8 byte offset in the source string.
    pub end: usize,
}

impl Span {
    /// Returns a span covering from the start of `self` to the end of `other`.
    #[must_use]
    pub fn merge(self, other: Self) -> Self;
}
```

### 4.2 Public Spanned AST & `Visitor` (`src/ast.rs`)

The AST captures the exact parsed structure for save-time policy inspection, static linting, and formatting checks before compilation. Per RFC 5228 §2.4.2 and §2.4.2.4, Stage-1 backslash unescaping (`\$` -> `$`) completes during lexing before Stage-2 `encoded-character` and Stage-3 `variables` evaluate, so `StringLiteral` carries no hidden escape-offset state.

```rust,ignore
// SPDX-License-Identifier: Apache-2.0 OR MIT

use core::ops::ControlFlow;

/// Root AST node representing a parsed Sieve script.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Script {
    /// Top-level sequence of commands in source order.
    pub commands: Vec<Command>,
    /// Span covering the full script.
    pub span: Span,
}

/// Brace-delimited `{ ... }` sequence of commands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    /// Commands enclosed in braces.
    pub commands: Vec<Command>,
    /// Span covering `{` through `}`.
    pub span: Span,
}

/// A Sieve command (`identifier *argument [test / test-list] (";" / block)`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Command {
    /// Command identifier (case-insensitive per RFC 5228).
    pub name: Ident,
    /// Positional and tagged arguments preceding any test or block.
    pub args: Vec<Argument>,
    /// Optional trailing test or test-list (e.g., for `if` and `elsif`).
    pub test_arg: Option<TestArg>,
    /// Optional trailing `{ ... }` block.
    pub block: Option<Block>,
    /// Full span from command name through `;` or `}`.
    pub span: Span,
}

/// A single test or parenthesized test-list passed to a command or composite test.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TestArg {
    /// A single test (`if header ...`).
    Single(Box<Test>),
    /// A parenthesized comma-separated list of tests (`allof (test1, test2)`).
    List {
        /// Ordered tests inside parentheses.
        items: Vec<Test>,
        /// Span covering `(` through `)`.
        span: Span,
    },
}

/// A Sieve test (`identifier *argument [test / test-list]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Test {
    /// Test identifier (case-insensitive per RFC 5228).
    pub name: Ident,
    /// Tagged and positional arguments.
    pub args: Vec<Argument>,
    /// Optional nested test or test-list (used by `not`, `allof`, `anyof`).
    pub test_arg: Option<TestArg>,
    /// Span covering the test expression.
    pub span: Span,
}

/// A command or test argument.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Argument {
    /// `:tag` argument (e.g., `:is`, `:over`, `:comparator`).
    Tag(Tag),
    /// Single string literal (`"..."` or `text:...`).
    String(StringLiteral),
    /// Bracketed list of string literals (`["a", "b"]`).
    StringList {
        /// Ordered string literals.
        items: Vec<StringLiteral>,
        /// Span covering `[` through `]`.
        span: Span,
    },
    /// Non-negative integer literal with optional binary unit (`K`, `M`, `G`).
    Number(NumberLiteral),
}

/// ASCII identifier (`[A-Za-z_][A-Za-z0-9_]*`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ident {
    /// Original identifier text as written in source.
    pub text: String,
    /// Source span.
    pub span: Span,
}

/// Tagged argument without its leading `:`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tag {
    /// Tag name without the leading colon.
    pub name: String,
    /// Source span including the leading colon.
    pub span: Span,
}

/// Lexical representation of a string literal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StringKind {
    /// Double-quoted string (`"..."`).
    Quoted,
    /// Multi-line `text:` string terminated by a dot line.
    Multiline,
}

/// Lexically unescaped string literal ready for Stage-2 (`encoded-character`) processing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StringLiteral {
    /// Unescaped UTF-8 string value (Stage 1 complete).
    pub value: String,
    /// Quoted vs. multi-line form.
    pub kind: StringKind,
    /// Source span of the literal token.
    pub span: Span,
}

/// Binary quantifier suffix on a Sieve number (RFC 5228 §2.4.2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SizeUnit {
    /// No unit suffix (multiplier 1).
    None,
    /// `K` / `k` (1024).
    Kibi,
    /// `M` / `m` (1024 * 1024).
    Mebi,
    /// `G` / `g` (1024 * 1024 * 1024).
    Gibi,
}

/// Non-negative integer literal with optional binary suffix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NumberLiteral {
    /// Checked byte/numeric value after applying `unit`.
    pub value: u64,
    /// Unit suffix present in source.
    pub unit: SizeUnit,
    /// Source span.
    pub span: Span,
}

impl Script {
    /// Iterates capability strings declared across leading `require` commands.
    pub fn required_capabilities(&self) -> impl Iterator<Item = (&str, Span)>;
}

impl Command {
    /// Case-insensitive ASCII check on the command identifier.
    #[must_use]
    pub fn name_eq_ignore_ascii_case(&self, expected: &str) -> bool;

    /// Returns `true` if `args` contains `:tag` (case-insensitive).
    #[must_use]
    pub fn has_tag(&self, tag: &str) -> bool;
}

/// Short-circuiting AST visitor for static inspection and save-time policy linting.
pub trait Visitor<B = ()> {
    /// Visits the root script. Default calls [`walk_script`].
    fn visit_script(&mut self, script: &Script) -> ControlFlow<B> {
        walk_script(self, script)
    }
    /// Visits a `{ ... }` block. Default calls [`walk_block`].
    fn visit_block(&mut self, block: &Block) -> ControlFlow<B> {
        walk_block(self, block)
    }
    /// Visits a command. Default calls [`walk_command`].
    fn visit_command(&mut self, cmd: &Command) -> ControlFlow<B> {
        walk_command(self, cmd)
    }
    /// Visits a test expression. Default calls [`walk_test`].
    fn visit_test(&mut self, test: &Test) -> ControlFlow<B> {
        walk_test(self, test)
    }
    /// Visits an argument. Default calls [`walk_argument`].
    fn visit_argument(&mut self, arg: &Argument) -> ControlFlow<B> {
        walk_argument(self, arg)
    }
    /// Visits a string literal. Default returns `ControlFlow::Continue(())`.
    fn visit_string(&mut self, _lit: &StringLiteral) -> ControlFlow<B> {
        ControlFlow::Continue(())
    }
}

/// Walks all commands of a [`Script`].
pub fn walk_script<V: Visitor<B> + ?Sized, B>(v: &mut V, script: &Script) -> ControlFlow<B>;
/// Walks all commands of a [`Block`].
pub fn walk_block<V: Visitor<B> + ?Sized, B>(v: &mut V, block: &Block) -> ControlFlow<B>;
/// Walks a [`Command`]'s arguments, trailing test/test-list, and block.
pub fn walk_command<V: Visitor<B> + ?Sized, B>(v: &mut V, cmd: &Command) -> ControlFlow<B>;
/// Walks a [`Test`]'s arguments and nested test/test-list.
pub fn walk_test<V: Visitor<B> + ?Sized, B>(v: &mut V, test: &Test) -> ControlFlow<B>;
/// Walks an [`Argument`], visiting contained [`StringLiteral`] items.
pub fn walk_argument<V: Visitor<B> + ?Sized, B>(v: &mut V, arg: &Argument) -> ControlFlow<B>;
```

### 4.3 `Policy`, `Capabilities`, `ParseLimits`, and `Limits` (`src/policy.rs`)

`ParseLimits` and `Limits` are `#[non_exhaustive]` and implement `Default` plus chainable `with_*` builders so future DoS budgets can be added in `0.x` / `1.x` without breaking SemVer. `Policy` and `Compiler` implement both `Clone` and `Debug` (printing registered custom extension names cleanly without exposing internal closures).

```rust,ignore
// SPDX-License-Identifier: Apache-2.0 OR MIT

/// Host-enabled Sieve capability allowlist enforced at compile time and for `ihave`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capabilities {
    // Explicit boolean toggles for RFC 5228 core-optional & extension capabilities.
    // Built-in core (`comparator-i;octet`, `comparator-i;ascii-casemap`) is always recognized.
}

impl Capabilities {
    /// Only mandatory built-in core (`i;octet`, `i;ascii-casemap`). Denies `fileinto`, `envelope`, `encoded-character`, etc.
    #[must_use]
    pub fn minimal() -> Self;

    /// Full RFC 5228 + RFC 4790 core (`fileinto`, `encoded-character`, `envelope`, `comparator-i;ascii-numeric`).
    #[must_use]
    pub fn rfc5228_core() -> Self;

    /// All capabilities compiled into this build via enabled Cargo features.
    #[must_use]
    pub fn all_compiled() -> Self;

    /// Builder toggles for each capability (unavailable Cargo features remain disabled).
    #[must_use] pub fn with_fileinto(self, enabled: bool) -> Self;
    #[must_use] pub fn with_encoded_character(self, enabled: bool) -> Self;
    #[must_use] pub fn with_envelope(self, enabled: bool) -> Self;
    #[must_use] pub fn with_ascii_numeric(self, enabled: bool) -> Self;
    #[must_use] pub fn with_copy(self, enabled: bool) -> Self;
    #[must_use] pub fn with_subaddress(self, enabled: bool) -> Self;
    #[must_use] pub fn with_relational(self, enabled: bool) -> Self;
    #[must_use] pub fn with_variables(self, enabled: bool) -> Self;
    #[must_use] pub fn with_ihave(self, enabled: bool) -> Self;
    #[must_use] pub fn with_body(self, enabled: bool) -> Self;
    #[must_use] pub fn with_spam_virus(self, enabled: bool) -> Self;
    #[must_use] pub fn with_regex(self, enabled: bool) -> Self;
    #[must_use] pub fn with_date_index(self, enabled: bool) -> Self;

    /// Returns `true` if `cap` (case-sensitive per RFC 5228 §3.2) is both compiled and enabled.
    #[must_use]
    pub fn contains_name(&self, cap: &str) -> bool;
}

/// Resource bounds enforced during lexical analysis and parsing.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParseLimits {
    /// Maximum script source length in bytes.
    pub max_script_bytes: usize,
    /// Maximum lexical tokens accepted per script.
    pub max_tokens: usize,
    /// Maximum combined nesting depth of `{ ... }` blocks and `not`/`allof`/`anyof` tests.
    pub max_nesting_depth: usize,
    /// Maximum total commands across the entire script.
    pub max_commands: usize,
    /// Maximum byte length of a single string literal.
    pub max_string_bytes: usize,
    /// Maximum number of items in a string-list or test-list.
    pub max_list_items: usize,
}

impl Default for ParseLimits {
    fn default() -> Self;
}

impl ParseLimits {
    /// Chainable builder setters for each parse budget.
    #[must_use] pub fn with_max_script_bytes(mut self, v: usize) -> Self;
    #[must_use] pub fn with_max_tokens(mut self, v: usize) -> Self;
    #[must_use] pub fn with_max_nesting_depth(mut self, v: usize) -> Self;
    #[must_use] pub fn with_max_commands(mut self, v: usize) -> Self;
    #[must_use] pub fn with_max_string_bytes(mut self, v: usize) -> Self;
    #[must_use] pub fn with_max_list_items(mut self, v: usize) -> Self;
}

/// Combined parse, compile, and execution resource budgets.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Parse-stage budgets.
    pub parse: ParseLimits,
    /// Maximum distinct runtime variables (RFC 5229).
    pub max_variables: usize,
    /// Maximum byte length of any single variable value (RFC 5229).
    pub max_variable_bytes: usize,
    /// Maximum combined byte length across all stored variables per run.
    pub max_total_variable_bytes: usize,
    /// Maximum byte length of any single Stage-3 variable-expanded string literal.
    pub max_expanded_string_bytes: usize,
    /// Maximum cumulative expanded bytes allocated across all Stage-3 expansions per run.
    pub max_total_expansion_bytes: usize,
    /// Maximum static compiled regular expressions per script (`ext-regex`).
    pub max_regexes: usize,
    /// Maximum runtime-interpolated regex compilations per `run()` (`ext-regex`).
    pub max_runtime_regexes: usize,
    /// Maximum UTF-8 byte length of a single regex pattern string.
    pub max_regex_pattern_bytes: usize,
    /// Maximum compiled NFA/PikeVM size passed to `regex::RegexBuilder::size_limit`.
    pub max_regex_compiled_bytes: usize,
    /// Maximum lazy DFA size passed to `regex::RegexBuilder::dfa_size_limit`.
    pub max_regex_dfa_bytes: usize,
    /// Maximum `:matches` glob pattern byte length.
    pub max_match_pattern_bytes: usize,
    /// Maximum header/envelope/address subject byte length evaluated by `:matches` or `:regex`.
    pub max_header_match_bytes: usize,
    /// Maximum body/part subject byte length evaluated by `body :matches` or `body :regex`.
    pub max_body_match_bytes: usize,
    /// Maximum 1-based `:index N` value permitted at compile time (RFC 5260).
    pub max_header_index: usize,
    /// Maximum evaluation steps per `run()` (commands, test evaluations, comparisons, and 4 KiB scan chunks).
    pub max_steps: usize,
    /// Maximum explicit script actions emitted to `ActionSink` per `run()` (terminal implicit keep is exempt).
    pub max_actions: usize,
}

impl Default for Limits {
    fn default() -> Self;
}

impl Limits {
    /// Chainable builder setters (`with_parse`, `with_max_variables`, `with_max_steps`, etc.).
    #[must_use] pub fn with_parse(mut self, v: ParseLimits) -> Self;
    #[must_use] pub fn with_max_variables(mut self, v: usize) -> Self;
    #[must_use] pub fn with_max_variable_bytes(mut self, v: usize) -> Self;
    #[must_use] pub fn with_max_total_variable_bytes(mut self, v: usize) -> Self;
    #[must_use] pub fn with_max_expanded_string_bytes(mut self, v: usize) -> Self;
    #[must_use] pub fn with_max_total_expansion_bytes(mut self, v: usize) -> Self;
    #[must_use] pub fn with_max_regexes(mut self, v: usize) -> Self;
    #[must_use] pub fn with_max_runtime_regexes(mut self, v: usize) -> Self;
    #[must_use] pub fn with_max_regex_pattern_bytes(mut self, v: usize) -> Self;
    #[must_use] pub fn with_max_regex_compiled_bytes(mut self, v: usize) -> Self;
    #[must_use] pub fn with_max_regex_dfa_bytes(mut self, v: usize) -> Self;
    #[must_use] pub fn with_max_match_pattern_bytes(mut self, v: usize) -> Self;
    #[must_use] pub fn with_max_header_match_bytes(mut self, v: usize) -> Self;
    #[must_use] pub fn with_max_body_match_bytes(mut self, v: usize) -> Self;
    #[must_use] pub fn with_max_header_index(mut self, v: usize) -> Self;
    #[must_use] pub fn with_max_steps(mut self, v: usize) -> Self;
    #[must_use] pub fn with_max_actions(mut self, v: usize) -> Self;
}

/// Host compilation and execution policy.
#[derive(Clone, Debug)]
pub struct Policy {
    // capabilities, limits, forbidden commands/tests (normalized ASCII lowercase),
    // subaddress separator (default '+'), custom tests & actions (`Arc<dyn CustomTest/CustomAction>`).
}

impl Default for Policy {
    /// Defaults to `Capabilities::all_compiled()`, `Limits::default()`, and subaddress separator `'+'`.
    fn default() -> Self;
}

impl Policy {
    /// Minimal policy (`Capabilities::minimal()`, `Limits::default()`).
    #[must_use]
    pub fn restricted() -> Self;

    /// Replaces the enabled capability set.
    #[must_use]
    pub fn with_capabilities(mut self, capabilities: Capabilities) -> Self;

    /// Replaces the resource limits.
    #[must_use]
    pub fn with_limits(mut self, limits: Limits) -> Self;

    /// Blocks a command (e.g., `"redirect"`) at compile time with `CompileErrorKind::ForbiddenCommand`.
    #[must_use]
    pub fn forbid_command(mut self, name: impl Into<String>) -> Self;

    /// Blocks a test (e.g., `"body"`) at compile time with `CompileErrorKind::ForbiddenTest`.
    #[must_use]
    pub fn forbid_test(mut self, name: impl Into<String>) -> Self;

    /// Configures the subaddress detail separator character (default `'+'`; no-op if `ext-subaddress` is disabled).
    #[must_use]
    pub fn with_subaddress_separator(mut self, sep: char) -> Self;

    /// Registers a custom host test and its capability name (`require`-gated if `capability` is `Some`).
    #[must_use]
    pub fn register_custom_test(
        mut self,
        capability: Option<&str>,
        test: impl CustomTest + 'static,
    ) -> Self;

    /// Registers a custom host action and its capability name (`require`-gated if `capability` is `Some`).
    #[must_use]
    pub fn register_custom_action(
        mut self,
        capability: Option<&str>,
        action: impl CustomAction + 'static,
    ) -> Self;
}
```

#### Concrete `Limits::default()` Values

| Field | Default Value | Protects Against | Error Returned |
|---|---|---|---|
| `parse.max_script_bytes` | `64 * 1024` (64 KiB) | Oversized script upload / lexer memory spike | `ParseErrorKind::ScriptTooLarge` |
| `parse.max_tokens` | `16_384` | Token-flood scripts (e.g., 100k `;`) | `ParseErrorKind::TokenLimitExceeded` |
| `parse.max_nesting_depth` | `32` | Stack overflow via nested `if`/`allof`/`anyof`/`not` | `ParseErrorKind::NestingTooDeep` |
| `parse.max_commands` | `512` | Giant linear scripts | `ParseErrorKind::CommandLimitExceeded` |
| `parse.max_string_bytes` | `16 * 1024` (16 KiB) | Huge literal or `text:` strings | `ParseErrorKind::StringTooLarge` |
| `parse.max_list_items` | `256` | Giant string-list or test-list literals | `ParseErrorKind::ListTooLarge` |
| `max_variables` | `64` | Variable table bloat (RFC 5229) | `RuntimeErrorKind::VariableLimitExceeded` |
| `max_variable_bytes` | `4 * 1024` (4 KiB) | Single-variable memory amplification | `RuntimeErrorKind::VariableTooLarge` |
| `max_total_variable_bytes` | `64 * 1024` (64 KiB) | Total heap exhaustion across variables | `RuntimeErrorKind::TotalVariableLimitExceeded` |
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

> **Fail-Closed Subject Cap & Step Metering:** `:matches` and `:regex` fail closed with `RuntimeErrorKind::MatchSubjectTooLarge` when a header exceeds `max_header_match_bytes` (`128 KiB`) or a body/part exceeds `max_body_match_bytes` (`512 KiB`), preventing padding-based filter bypasses. `:is` and `:contains` run in streaming $O(n)$ time with zero allocation, and **all** header/body/comparison loops—including `:is`, `:contains`, and `:index`—charge `max_steps` per `(header/part, key)` comparison and per 4 KiB chunk scanned so large messages cannot cause unmetered CPU spins.

### 4.4 `Compiler`, `CompiledScript`, `EvalClock`, and `ExecutionOutcome` (`src/compiler.rs`, `src/interp.rs`)

```rust,ignore
// SPDX-License-Identifier: Apache-2.0 OR MIT

/// Validates a parsed [`ast::Script`] against a [`Policy`] and builds an immutable [`CompiledScript`].
#[derive(Clone, Debug)]
pub struct Compiler {
    policy: Policy,
}

impl Compiler {
    /// Creates a compiler configured with `policy`.
    #[must_use]
    pub fn new(policy: Policy) -> Self;

    /// Compiles `script` into an immutable, `Send + Sync` [`CompiledScript`].
    pub fn compile(&self, script: &ast::Script) -> Result<CompiledScript, CompileError>;
}

/// Deterministic clock snapshot passed to [`CompiledScript::run_at`] for RFC 5260 `currentdate`.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EvalClock {
    /// Seconds since Unix epoch (UTC).
    pub now_utc: i64,
    /// Host/user default local timezone offset in minutes from UTC (`-1439..=1439`), used when
    /// `currentdate` or `date` omits `:zone` and `:originalzone`. Defaults to `0` (`+0000`).
    pub local_offset_minutes: i16,
}

impl EvalClock {
    /// Creates a frozen UTC clock with `local_offset_minutes = 0`.
    #[must_use]
    pub fn utc(now_utc: i64) -> Self;

    /// Sets the local timezone offset in minutes (clamped to `-1439..=1439`).
    #[must_use]
    pub fn with_local_offset_minutes(mut self, minutes: i16) -> Self;
}

/// Immutable, message-free compiled Sieve script (`Send + Sync`).
#[derive(Debug)]
pub struct CompiledScript {
    // Pre-validated IR, pre-compiled static regexes, declared capabilities, and policy limits.
}

impl CompiledScript {
    /// Evaluates the script against `msg`, emitting delivery actions into `sink`.
    ///
    /// Captures `msg.current_timestamp_utc()` and `msg.default_timezone_offset_minutes()` once at entry
    /// for `currentdate` (RFC 5260).
    pub fn run<M, S>(&self, msg: &M, sink: &mut S) -> Result<ExecutionOutcome, RuntimeError>
    where
        M: MessageView + ?Sized,
        S: ActionSink + ?Sized;

    /// Evaluates the script with an explicit frozen [`EvalClock`] for `currentdate` and default `date` zone.
    pub fn run_at<M, S>(
        &self,
        msg: &M,
        sink: &mut S,
        clock: EvalClock,
    ) -> Result<ExecutionOutcome, RuntimeError>
    where
        M: MessageView + ?Sized,
        S: ActionSink + ?Sized;

    /// Returns the deduplicated capability strings declared via `require`.
    #[must_use]
    pub fn required_capabilities(&self) -> &[String];

    /// Returns the execution and resource limits attached to this script.
    #[must_use]
    pub fn limits(&self) -> &Limits;
}

/// Summary returned after successful [`CompiledScript::run`] execution.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecutionOutcome {
    /// Observability flag: `true` if RFC 5228 implicit keep remained active at script termination.
    ///
    /// Note: when `true`, `Action::Keep { implicit: true }` has **already** been emitted to `ActionSink`.
    /// Hosts must not perform a duplicate inbox delivery based solely on this field.
    pub implicit_keep: bool,
    /// `true` if execution terminated via `stop;`.
    pub stopped: bool,
    /// Resource usage counters for observability and metering.
    pub metrics: ExecutionMetrics,
}

/// Resource counters recorded during a single [`CompiledScript::run`] invocation.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecutionMetrics {
    /// Total evaluation steps consumed against `Limits::max_steps`.
    pub steps_executed: usize,
    /// Total actions emitted to `ActionSink` (including terminal implicit keep, if emitted).
    pub actions_emitted: usize,
    /// Peak variable storage in bytes during the run (`0` without `ext-variables`).
    pub peak_variable_bytes: usize,
}
```

### 4.5 Host Integration Traits (`src/traits.rs`)

Both `MessageView` and `ActionSink` are accepted via `?Sized` trait bounds (`M: MessageView + ?Sized`, `S: ActionSink + ?Sized`), with blanket implementations for `&T` and `&mut T` so both static dispatch and `&dyn MessageView` / `&mut dyn ActionSink` compose effortlessly.

```rust,ignore
// SPDX-License-Identifier: Apache-2.0 OR MIT

/// Read-only view of an email message supplied by the embedding host.
pub trait MessageView {
    /// Total RFC 5322 message size in octets (used by the `size` test).
    fn size_bytes(&self) -> u64;

    /// SMTP `MAIL FROM` reverse-path address.
    ///
    /// Hosts **must** return `Some("")` for the SMTP null reverse-path (`MAIL FROM:<>`)
    /// so `if envelope :is "from" ""` matches bounces per RFC 5228 §5.4, and `None` only
    /// when envelope information is unavailable.
    fn envelope_from(&self) -> Option<&str>;

    /// SMTP `RCPT TO` forward-path address, if available.
    fn envelope_to(&self) -> Option<&str>;

    /// Invokes `f` with each header value matching `name` (ASCII case-insensitive) in top-to-bottom order.
    ///
    /// Returning `false` from `f` stops iteration early (supporting short-circuit matching).
    /// The engine automatically unfolds CRLF+WSP and trims leading/trailing ASCII whitespace per RFC 5228 §2.4.2.2,
    /// charging `Limits::max_steps` on every yielded value.
    fn header_values(&self, name: &str, f: &mut dyn FnMut(&str) -> bool);

    /// Raw un-decoded message body octets (used by `body :raw`). Defaults to empty.
    fn body_raw(&self) -> &[u8] {
        &[]
    }

    /// Invokes `f` for each MIME body part (used by `body :content` and `body :text`).
    ///
    /// Returning `false` from `f` stops iteration early. Defaults to no-op.
    fn body_parts(&self, _f: &mut dyn FnMut(BodyPart<'_>) -> bool) {}

    /// Message arrival/received timestamp as seconds since Unix epoch (UTC), if known.
    fn received_timestamp_utc(&self) -> Option<i64> {
        None
    }

    /// Current wall-clock timestamp as seconds since Unix epoch (UTC) for `currentdate`.
    ///
    /// Captured once at the start of `CompiledScript::run`. Defaults to `received_timestamp_utc()`.
    fn current_timestamp_utc(&self) -> Option<i64> {
        self.received_timestamp_utc()
    }

    /// Host/user default local timezone offset in minutes from UTC (`-1439..=1439`) for RFC 5260
    /// `date` / `currentdate` when neither `:zone` nor `:originalzone` is specified. Defaults to `0` (`+0000`).
    fn default_timezone_offset_minutes(&self) -> i16 {
        0
    }

    /// Host-supplied spam score for RFC 5235 `spamtest` / `spamtestplus`.
    fn spam_score(&self) -> Option<SpamScore> {
        None
    }

    /// Host-supplied virus scan status for RFC 5235 `virustest`.
    fn virus_status(&self) -> Option<VirusStatus> {
        None
    }

    /// Optional type-erased host metadata exposed to [`CustomTest`] and [`CustomAction`]
    /// via [`EvalContext::message`]. Defaults to `None`.
    fn extension(&self) -> Option<&dyn core::any::Any> {
        None
    }
}

impl<T: MessageView + ?Sized> MessageView for &T { /* delegates to (**self) */ }

/// A decoded MIME body part exposed to RFC 5173 `body` tests.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BodyPart<'a> {
    /// Normalized MIME `type/subtype` (e.g., `"text/plain"`, `"application/pkcs7-mime"`).
    pub content_type: &'a str,
    /// Decoded part octets (empty or raw ciphertext if encrypted).
    pub raw: &'a [u8],
    /// Plain-text UTF-8 representation for `body :text`, or `None` for non-text / encrypted parts.
    pub text: Option<&'a str>,
    /// `true` when the part is encrypted/opaque (e.g., S/MIME, PGP/MIME, PQC-CMS); skipped by `:text`.
    pub is_encrypted: bool,
}

impl<'a> BodyPart<'a> {
    /// Constructs a non-encrypted `BodyPart` with `text: None`.
    #[must_use]
    pub fn new(content_type: &'a str, raw: &'a [u8]) -> Self;
    /// Sets plain-text representation for `body :text`.
    #[must_use]
    pub fn with_text(mut self, text: Option<&'a str>) -> Self;
    /// Marks this MIME part as encrypted/opaque (automatically clearing `text` if `true`).
    #[must_use]
    pub fn with_encrypted(mut self, encrypted: bool) -> Self;
}

/// Host-supplied spam classification (RFC 5235).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SpamScore {
    /// Integer spam value (`0` = not tested, `1`..=`10` = clean to definite spam).
    pub value: u8,
    /// Optional `:percent` value (`0`..=`100`) for `spamtestplus`.
    pub percent: Option<u8>,
}

/// Host-supplied virus classification (RFC 5235).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct VirusStatus {
    /// Integer virus value (`0` = not tested, `1` = clean, `2`..=`5` = infection severity).
    pub value: u8,
}

/// Delivery or control action emitted during script execution.
///
/// # Security Warning (`Debug`)
/// `Action`'s `Debug` output may contain mailbox names, redirect addresses, or interpolated
/// custom arguments originating from message headers. Do **not** log `{action:?}` verbatim
/// in production host telemetry.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action<'a> {
    /// Keep the message in the default mailbox (`implicit = true` when triggered by implicit keep).
    Keep {
        /// `true` if emitted automatically by RFC 5228 §2.10.2 implicit keep.
        implicit: bool,
    },
    /// Silently discard the message.
    Discard,
    /// Deliver to the named mailbox (`copy = true` when `:copy` is specified).
    FileInto {
        /// Target mailbox name.
        mailbox: &'a str,
        /// Whether `:copy` preserved implicit keep.
        copy: bool,
    },
    /// Forward to the target address (`copy = true` when `:copy` is specified).
    Redirect {
        /// Destination email address.
        address: &'a str,
        /// Whether `:copy` preserved implicit keep.
        copy: bool,
    },
    /// Host-registered custom action invocation.
    Custom {
        /// Normalized lowercase custom action name.
        name: &'a str,
        /// Evaluated arguments passed to the custom action.
        args: &'a [CustomArg],
    },
}

impl Action<'_> {
    /// Converts borrowed slices into an [`OwnedAction`] for transactional buffering.
    #[must_use]
    pub fn to_owned(&self) -> OwnedAction;
}

/// Owned counterpart of [`Action`] for staging actions until `CompiledScript::run` returns `Ok(_)`.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnedAction {
    /// Keep the message in the default mailbox.
    Keep {
        /// `true` if triggered by implicit keep.
        implicit: bool,
    },
    /// Silently discard the message.
    Discard,
    /// Deliver to the named mailbox.
    FileInto {
        /// Target mailbox name.
        mailbox: String,
        /// Whether `:copy` preserved implicit keep.
        copy: bool,
    },
    /// Forward to the target address.
    Redirect {
        /// Destination email address.
        address: String,
        /// Whether `:copy` preserved implicit keep.
        copy: bool,
    },
    /// Host-registered custom action invocation.
    Custom {
        /// Normalized lowercase custom action name.
        name: String,
        /// Evaluated arguments passed to the custom action.
        args: Vec<CustomArg>,
    },
}

/// Host-returned rejection for an [`ActionSink::emit`] or custom extension failure (redacted).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ActionError {
    /// Static machine-readable reason code (never include message content).
    pub code: &'static str,
}

/// Receives typed actions produced by [`CompiledScript::run`].
///
/// # Transactional Semantics (RFC 5228 §2.10.6)
/// Hosts **should** buffer emitted actions in memory (e.g., via [`VecActionSink`]) and commit
/// them only after `run()` returns `Ok(outcome)`. On `Err(RuntimeError)`, discard the staged
/// buffer and apply fallback implicit keep.
pub trait ActionSink {
    /// Handles a single emitted Sieve action, returning `Err(ActionError)` to abort execution.
    fn emit(&mut self, action: Action<'_>) -> Result<(), ActionError>;
}

impl<T: ActionSink + ?Sized> ActionSink for &mut T { /* delegates to (**self) */ }

/// Built-in buffering [`ActionSink`] storing [`OwnedAction`]s for transactional commit.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct VecActionSink {
    /// Staged actions in emission order.
    pub actions: Vec<OwnedAction>,
}

/// Evaluated argument passed to [`CustomTest`] or [`CustomAction`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CustomArg {
    /// `:tag` name (without leading colon).
    Tag(String),
    /// Expanded string value.
    String(String),
    /// Expanded list of string values.
    StringList(Vec<String>),
    /// Checked integer value.
    Number(u64),
}

/// Read-only runtime context exposed to custom host extensions.
#[non_exhaustive]
pub struct EvalContext<'a> {
    /// Host message view.
    pub message: &'a dyn MessageView,
    /// Frozen evaluation clock snapshot if available.
    pub clock: Option<EvalClock>,
}

/// Host-defined Sieve test registered on [`Policy`].
pub trait CustomTest: Send + Sync {
    /// ASCII case-insensitive test identifier.
    fn name(&self) -> &str;
    /// Validates arguments at compile time; the compiler attaches the call-site [`Span`].
    fn validate(&self, args: &[ast::Argument]) -> Result<(), ActionError>;
    /// Evaluates the test at runtime; the interpreter attaches the call-site [`Span`] on error.
    fn evaluate(&self, ctx: &EvalContext<'_>, args: &[CustomArg]) -> Result<bool, ActionError>;
}

/// Host-defined Sieve action registered on [`Policy`].
pub trait CustomAction: Send + Sync {
    /// ASCII case-insensitive action identifier.
    fn name(&self) -> &str;
    /// Whether executing this action with `args` cancels RFC 5228 implicit keep.
    fn cancels_implicit_keep(&self, args: &[CustomArg]) -> bool;
    /// Validates arguments at compile time; the compiler attaches the call-site [`Span`].
    fn validate(&self, args: &[ast::Argument]) -> Result<(), ActionError>;
    /// Executes the action through an interpreter-metered [`ActionSink`] wrapper enforcing
    /// `Limits::max_actions` and `implicit_keep` invariants.
    fn execute(
        &self,
        ctx: &EvalContext<'_>,
        args: &[CustomArg],
        sink: &mut dyn ActionSink,
    ) -> Result<(), ActionError>;
}
```

---

## 5. Redacted Error Model (`src/error.rs`)

### Redaction Contract

`RuntimeError` (`Display`, `Debug`, and `core::error::Error`) **must never** contain raw email header values, body octets/snippets, envelope addresses, variable values, runtime-interpolated regex patterns, or interpolated `error "..."` message strings. Errors report only *what* failed, *where* (`Span` with 1-based `line:col`), and *which numeric budget* was exceeded. All public error types (`LexError`, `ParseError`, `CompileError`, `RuntimeError`, `ActionError`) implement `fmt::Display` and `core::error::Error`. `tests/diagnostics_spans.rs` and `tests/adversarial_dos.rs` verify redaction using canary secrets injected into headers, bodies, and variables.

```rust,ignore
// SPDX-License-Identifier: Apache-2.0 OR MIT

/// Lexer failure category.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LexErrorKind {
    /// Source exceeds `ParseLimits::max_script_bytes`.
    ScriptTooLarge,
    /// Token count exceeds `ParseLimits::max_tokens`.
    TokenLimitExceeded,
    /// Single string literal exceeds `ParseLimits::max_string_bytes`.
    StringTooLarge,
    /// Unterminated `"..."` quoted string.
    UnterminatedString,
    /// Unterminated `/* ... */` bracketed comment.
    UnterminatedComment,
    /// Unterminated `text:` multi-line string (missing terminating `.` line).
    UnterminatedMultilineText,
    /// Invalid character on the `text:` header line after optional whitespace/`#` comment.
    InvalidMultilineHeader,
    /// Integer literal or `K`/`M`/`G` unit multiplier overflowed `u64`.
    NumberOverflow,
    /// Unexpected character or malformed `:tag` / identifier token.
    UnexpectedCharacter,
}

/// Lexer error with exact source span.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LexError {
    /// Specific lexical failure kind.
    pub kind: LexErrorKind,
    /// Source location of the error.
    pub span: Span,
}

/// Parser failure category.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ParseErrorKind {
    /// Underlying lexical failure.
    Lex(LexErrorKind),
    /// Script exceeds `ParseLimits::max_script_bytes`.
    ScriptTooLarge,
    /// Token count exceeds `ParseLimits::max_tokens`.
    TokenLimitExceeded,
    /// Block or test nesting depth exceeds `ParseLimits::max_nesting_depth`.
    NestingTooDeep,
    /// Total command count exceeds `ParseLimits::max_commands`.
    CommandLimitExceeded,
    /// String literal exceeds `ParseLimits::max_string_bytes`.
    StringTooLarge,
    /// String-list or test-list exceeds `ParseLimits::max_list_items`.
    ListTooLarge,
    /// Unexpected token or missing delimiter (`;`, `}`, `)`, `]`, `,`).
    UnexpectedToken,
    /// Unexpected end of input while parsing a command, list, or block.
    UnexpectedEof,
}

/// Syntax error returned by [`parse`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    /// Specific syntax failure kind.
    pub kind: ParseErrorKind,
    /// Source location of the error.
    pub span: Span,
}

/// Compile-time validation failure category.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CompileErrorKind {
    /// `require` appeared after a non-`require` command (RFC 5228 §3.2).
    MisplacedRequire,
    /// Capability requested in `require` is unsupported or disabled by `Policy`.
    UnsupportedCapability,
    /// Command or test used without declaring its capability in `require`.
    CapabilityNotRequired,
    /// Unknown command name outside an unsatisfied `ihave` guard.
    UnknownCommand,
    /// Unknown test name outside an unsatisfied `ihave` guard.
    UnknownTest,
    /// Command blocked by `Policy::forbid_command`.
    ForbiddenCommand,
    /// Test blocked by `Policy::forbid_test`.
    ForbiddenTest,
    /// Unknown or unsupported `:comparator` name.
    UnsupportedComparator,
    /// Invalid or conflicting tagged/positional arguments, or missing `;` / block.
    InvalidArguments,
    /// Duplicate mutually exclusive tag (e.g., `:is` + `:contains`, `:over` + `:under`).
    ConflictingTags,
    /// Invalid `${unicode:...}` surrogate (`0xD800..=0xDFFF`), scalar `> 0x10FFFF`, or raw octets in UTF-8 context.
    InvalidEncodedCharacter,
    /// Invalid, zero, negative, or out-of-budget (`> max_header_index`) `:index` value (RFC 5260).
    InvalidIndex,
    /// Static regex failed compilation (`ext-regex`).
    InvalidRegex,
    /// Number of static regexes in script exceeded `Limits::max_regexes`.
    RegexLimitExceeded,
    /// Regex pattern or compiled automaton exceeded `Limits`.
    RegexTooLarge,
    /// Conflicting or invalid `set` variable modifier, or invalid variable name (RFC 5229).
    InvalidVariableModifier,
    /// `ihave` passed a syntax-altering capability (`"encoded-character"` or `"variables"`) forbidden by RFC 5463 §3.1.
    InvalidIhaveCapability,
    /// Host `CustomTest::validate` or `CustomAction::validate` rejected arguments.
    InvalidCustomExtension,
}

/// Compilation error returned by [`Compiler::compile`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompileError {
    /// Specific compile-time failure kind.
    pub kind: CompileErrorKind,
    /// Source span of the offending command, test, or argument.
    pub span: Span,
    /// Optional bounded script-level context (e.g., capability or command identifier; never message data).
    pub detail: Option<String>,
}

/// Runtime evaluation failure category (strictly redacted).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RuntimeErrorKind {
    /// Evaluation steps exceeded `Limits::max_steps`.
    StepLimitExceeded,
    /// Explicit emitted action count exceeded `Limits::max_actions`.
    ActionLimitExceeded,
    /// Distinct variable count exceeded `Limits::max_variables`.
    VariableLimitExceeded,
    /// Single variable value exceeded `Limits::max_variable_bytes`.
    VariableTooLarge,
    /// Combined variable storage exceeded `Limits::max_total_variable_bytes`.
    TotalVariableLimitExceeded,
    /// Stage-3 variable expansion exceeded `Limits::max_expanded_string_bytes` or `Limits::max_total_expansion_bytes`.
    ExpandedStringTooLarge,
    /// Runtime-interpolated regex pattern exceeded `Limits::max_regex_pattern_bytes` or compiled limits.
    RegexTooLarge,
    /// Runtime-interpolated regex count exceeded `Limits::max_runtime_regexes`.
    RegexLimitExceeded,
    /// Runtime-interpolated regex had invalid syntax (pattern text redacted).
    InvalidRuntimeRegex,
    /// `:matches` glob pattern exceeded `Limits::max_match_pattern_bytes`.
    MatchPatternTooLarge,
    /// Subject value evaluated against `:matches` or `:regex` exceeded `max_header_match_bytes` or `max_body_match_bytes`.
    MatchSubjectTooLarge,
    /// Script executed the RFC 5463 `error` action (message text redacted).
    ScriptError,
    /// `currentdate` executed without a host timestamp (`MessageView::current_timestamp_utc` returned `None`).
    MissingTimestamp,
    /// Host `ActionSink::emit` returned `Err(ActionError)`.
    ActionRejected {
        /// Static code returned by the host's `ActionError`.
        code: &'static str,
    },
    /// Host `CustomTest` or `CustomAction` returned an error.
    CustomExtensionFailed {
        /// Static failure code from the host extension.
        code: &'static str,
    },
}

/// Redacted runtime error returned by [`CompiledScript::run`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeError {
    /// Specific runtime failure kind.
    pub kind: RuntimeErrorKind,
    /// Source span of the command or test where execution halted.
    pub span: Span,
}
```

---

## 6. Core RFC Semantics & Hardening Algorithms

### 6.1 Exact 3-Stage String Processing Pipeline

When `encoded-character` (RFC 5228 §2.4.2.4) and `variables` (RFC 5229) interact, stages **must** run in strict order:

1. **Stage 1 — Lexical Stage (`lexer`):**
   - Double-quoted strings: unescape `\\` -> `\`, `\"` -> `"`, and any other `\x` -> `x` per RFC 5228 §2.4.2 (including `\$` -> `$`, which **does not** suppress Stage 2/3 expansion).
   - Multi-line `text:` strings: strip trailing whitespace and optional `# ...` comment on the `text:` header line (CRLF or LF), apply RFC 5228 dot-unstuffing (leading `..` becomes `.`), and terminate on a line containing strictly `.` followed by CRLF/LF (or EOF when valid per RFC 5228 §2.4.2).
2. **Stage 2 — `encoded-character` Stage (`compiler`, only if `"encoded-character"` was required):**
   - Without `require "encoded-character";`, `${hex:...}` and `${unicode:...}` remain literal text.
   - When required, scan `${hex:...}` and `${unicode:...}` sequences (case-insensitive prefix, whitespace-separated tokens):
     - Per RFC 5228 §2.4.2.4, syntactically malformed sequences (unclosed `${hex:40`, odd-length hex `"${hex:400}"`, non-hex tokens `"${Unicode:Cool}"`) **must remain literal text** rather than failing compilation.
     - `${hex:<hex-pairs>}` decodes valid two-digit hex octets.
     - `${unicode:<1+ hex digits>}` strips arbitrary leading `'0'`s (so `"${UnICoDE:0000040}"` -> `"@"`) and parses the scalar value, **failing compilation** with `CompileErrorKind::InvalidEncodedCharacter` only if a syntactically valid hex scalar falls in `0xD800..=0xDFFF` (UTF-16 surrogate) or `> 0x10FFFF`.
   - **Raw Octet Safety:** Because `${hex:...}` can produce arbitrary non-UTF-8 octets (valid in `i;octet` and `body :raw`), Stage 2 produces an internal `SieveBytes` (`Utf8(String)` or `Raw(Vec<u8>)`). Contexts requiring valid UTF-8 (capability names, header names, `:matches` under `i;ascii-casemap`, variable names, regex patterns) reject non-UTF-8 `Raw` values at compile time with `CompileErrorKind::InvalidEncodedCharacter`.
3. **Stage 3 — `variables` Stage (`interp`, only if `"variables"` was required):**
   - Performs **single-pass, non-recursive** expansion of `${name}` and match variables `${0}`..`${9}` (unknown/unpopulated variables expand to `""`). Expanding `${a}` whose value contains `${b}` **never** expands `${b}`.
   - Variable names are matched ASCII case-insensitively (`${Foo}` == `${foo}`).
   - **Bounded Expansion:** Every Stage-3 expansion (including arguments to `fileinto`, `redirect`, `header`, `StringList`, and `CustomAction`) checks `Limits::max_expanded_string_bytes` (`16 KiB`) and `Limits::max_total_expansion_bytes` (`256 KiB`) **before** allocating past the cap, preventing OOM amplification. Under `--features zeroize`, every variable and capture slot uses `Zeroizing<String>` so values are wiped on overwrite and drop.
   - `set` modifiers apply in strict **RFC 5229 §4.1** precedence order (highest applied first; `:length` applied last):

| Precedence | Modifiers | Mutual Exclusivity / Gating |
|---|---|---|
| `40` (highest) | `:lower`, `:upper` | Mutually exclusive at compile time (RFC 5229 §4.1) |
| `30` | `:lowerfirst`, `:upperfirst` | Mutually exclusive at compile time (RFC 5229 §4.1) |
| `20` | `:quotewildcard`, `:quoteregex` | Mutually exclusive at compile time; `:quoteregex` requires **both** `"variables"` and `"regex"` (`draft-ietf-sieve-regex`) |
| `10` (lowest) | `:length` | Returns decimal character count as ASCII string (RFC 5229 §4.1) |

*(Note: `:encodeurl` belongs to RFC 5435 `enotify`, which is deferred past `0.1.0`, and is omitted here.)*

### 6.2 RFC 5228 §2.10.2 Implicit Keep State Machine

Implicit keep starts `true` on every `CompiledScript::run()` invocation and transitions strictly according to RFC 5228 §2.10.2 and RFC 3894 (`copy`):

| Initial State | Action Executed | Resulting `implicit_keep` | Emitted to `ActionSink` |
|---|---|---|---|
| `true` | `keep;` | `false` | `Action::Keep { implicit: false }` |
| `true` | `discard;` | `false` | `Action::Discard` |
| `true` | `fileinto "Box";` | `false` | `Action::FileInto { mailbox: "Box", copy: false }` |
| `true` | `fileinto :copy "Box";` | **`true`** | `Action::FileInto { mailbox: "Box", copy: true }` |
| `true` | `redirect "a@b";` | `false` | `Action::Redirect { address: "a@b", copy: false }` |
| `true` | `redirect :copy "a@b";` | **`true`** | `Action::Redirect { address: "a@b", copy: true }` |
| `true` | `stop;` | **`true`** | Halts script; triggers end-of-script implicit keep |
| `false` | `keep;` | `false` | `Action::Keep { implicit: false }` |
| `true` | Script ends normally (or via `stop;`) | `true` | `Action::Keep { implicit: true }` + `ExecutionOutcome.implicit_keep = true` |
| `false` | Script ends normally (or via `stop;`) | `false` | *(no extra action)* + `ExecutionOutcome.implicit_keep = false` |

- **Explicit API & Budget Contract:** When a script finishes normally or via `stop;` with `implicit_keep == true`, `CompiledScript::run` emits `Action::Keep { implicit: true }` once into `ActionSink` and sets `ExecutionOutcome.implicit_keep = true` (observability-only; hosts must not double-deliver). `Limits::max_actions` caps **explicit** script actions only; the single terminal `Action::Keep { implicit: true }` is **exempt** from `max_actions` so `max_actions` `:copy` commands cannot falsely abort at EOF (total `ActionSink` invocations are strictly bounded at `max_actions + 1`).
- **Transactional Rollback & Rule-Ordering Guidance (RFC 5228 §2.10.6):** On `Err(RuntimeError)`, no implicit keep is emitted to `ActionSink`; the host discards its buffered actions (e.g., `VecActionSink`) and applies fallback keep. Because runtime errors (`MatchSubjectTooLarge`, `StepLimitExceeded`) fall back to implicit keep, operators running `discard;` scripts should enforce MTA header size limits `<= max_header_match_bytes` and place `spamtest`/`virustest`/`:is` `discard;` rules before `:matches`/`:regex` rules.

### 6.3 Linear / Non-Backtracking `:matches` Glob Algorithm (With `?` and `*` Captures)

Naive recursive wildcard matching takes $O(2^n)$ time on adversarial patterns such as `*a*a*a*a*a*a*b` against `aaaaaaaaaaaaaaaaaaaaac`. `rfc5228_sieve` eliminates backtracking entirely using **non-greedy segment decomposition**:

1. Parse the pattern into literal/`?` segments separated by `*` wildcards:
   $$P = S_0 \mathbin{*} S_1 \mathbin{*} \dots \mathbin{*} S_k$$
   preserving empty segments between consecutive `**` stars. Each `?` inside any segment $S_j$ records its exact unit offset within $S_j$. Units are Unicode scalar values (`char`) under `i;ascii-casemap` and raw bytes (`u8`) under `i;octet`.
2. **Zero `*` case ($k = 0$):** Match `S_0` directly against the full subject (`len(subject) == len(S_0)`).
3. **General case ($k \ge 1$):**
   - Anchor `S_0` at the start of the subject (prefix match).
   - Anchor `S_k` at the end of the subject (suffix match, non-overlapping with `S_0`).
   - For each intermediate segment $S_j$ ($1 \le j < k$), scan forward from the current cursor for the **leftmost-earliest** occurrence of $S_j$ inside the remaining bounds before `S_k`'s start.
   - Because each `*` consumes the shortest possible span before $S_j$, leftmost-earliest scanning matches RFC 5229 §3.2 non-greedy `*` semantics exactly.
   - **RFC 5229 §3.2 Captures (`${0}`..`${9}`):** Whenever `ext-variables` captures are active, emit one capture string per wildcard (`?` and `*`) in strict **left-to-right pattern order**: `${0}` = full matched subject, `${1}`..`${9}` = matched `?` characters inside $S_0$, then `*` #1, then `?` characters inside $S_1$, and so on through $S_k$ (consecutive `**` stars assign `""` to earlier stars and the remaining span to the last star before the next segment/suffix).
4. **Complexity:** Worst-case $O(n \cdot m)$ time, $O(m)$ auxiliary memory, zero recursion, zero exponential blowup.

### 6.4 Zero-Overflow `i;ascii-numeric` (RFC 4790)

- Extract the leading contiguous run of ASCII digits (`0..=9`) from each operand.
- If an operand has **no** leading ASCII digit, it represents $+\infty$ (strictly greater than every numeric string, and equal to any other non-numeric string).
- Strip leading `'0'` bytes from each digit slice (an all-zero slice normalizes to `"0"`).
- Compare lengths first (`len_a.cmp(&len_b)`), then lexicographically (`digits_a.cmp(digits_b)`).
- Runs in $O(n)$ time and $O(1)$ space with zero integer parsing and zero overflow on arbitrarily long numbers.

### 6.5 `ihave` (RFC 5463) Compile-Time Guarding

- Inside `if ihave "cap" { ... }` (and statically false `allof`/`anyof`/`not` expressions involving `ihave`):
  - `parse()` validates full lexical and grammatical structure (`command`, `test`, `;`, `{ ... }`).
  - During `Compiler::compile`, if `ihave` resolves to `false` against `Policy::capabilities`, the guarded branch compiles to an unreachable `Dead` IR node without failing on `UnknownCommand` or `UnknownTest` inside that branch.
  - Per **RFC 5463 §3.1**, `ihave` **allows** `"comparator-*"` capabilities and **rejects** syntax/grammar-altering extensions (`"encoded-character"`, `"variables"`) at compile time with `CompileErrorKind::InvalidIhaveCapability`. `ihave` accepts no `:comparator` or match-type tags.
  - The RFC 5463 `error "..."` command halts execution with `RuntimeErrorKind::ScriptError` (message text redacted from `RuntimeError`).

### 6.6 `date`, `currentdate`, and `index` (RFC 5260) — Pure-Rust Zero-Dep Design

- **`:index` (RFC 5260 §6):** `:index N` is strictly 1-based (`1 <= N <= Limits::max_header_index`, default `1024`); `0`, negative values, or values exceeding `max_header_index` fail at compile time with `CompileErrorKind::InvalidIndex`. `:index N :last` counts backwards from the bottom-most matching header using a bounded ring buffer (never `VecDeque::with_capacity(N)` from untrusted `N`).
- **Pure-Rust RFC 5322/2822 Parser & Calendar (`src/ext/date.rs`):**
  - Implements `#![forbid(unsafe_code)]` RFC 5322/2822 parsing with explicit DoS bounds (1 KiB header slice cap, max CFWS nested-comment depth `16`), supporting nested CFWS comments between tokens, `obs-zone` (`UT`/`GMT`/`EST`..`PDT` and military zones as `-0000`), `-0000`, 2-/3-digit obsolete years, leap second `60`, and `Received:` final unquoted/uncommented `;` splitting per RFC 5260 §4.1.
  - Uses checked `i64` Howard Hinnant civil-calendar arithmetic (`days_from_civil` / `civil_from_days`), Modified Julian Day (`unix_days + 40_587`), weekday (`0` = Sunday..`6` = Saturday), fixed `±HHMM` `:zone` arithmetic, `:originalzone`, and all 13 RFC 5260 §5.1 `date-part` selectors (`year`, `month`, `day`, `date`, `julian`, `hour`, `minute`, `second`, `time`, `iso8601`, `std11`, `zone`, `weekday`).
  - Differential-tested in `[dev-dependencies]` against `jiff` across randomized dates, leap years, and offsets.
- **`currentdate` Frozen Clock:** Captures `MessageView::current_timestamp_utc()` and `default_timezone_offset_minutes()` (or `EvalClock` from `run_at`) once at `run()` entry. If `current_timestamp_utc()` returns `None` when `currentdate` executes, `run()` fails closed with `RuntimeErrorKind::MissingTimestamp`.

### 6.7 Core `envelope`, `header`, `address`, `size`, `subaddress`, and `body` Semantics

- **`envelope` (RFC 5228 §5.4):** Recognizes `"from"` and `"to"` (ASCII case-insensitive; other parts evaluate to `false`). Null reverse-path `MAIL FROM:<>` (`envelope_from() == Some("")`) matches `envelope :is "from" ""`.
- **`header` (RFC 5228 §2.4.2.2 & §5.7):** Engine unfolds CRLF+WSP and trims leading/trailing ASCII whitespace from yielded header values before comparison.
- **`address` (RFC 5228 §5.1 & §2.7.4) & `subaddress` (RFC 5233):** Extracts every mailbox across RFC 5322 address-lists (display-names, quoted local-parts, comments, `<angle-addr>`, and `Group: a@b, c@d;` groups). Under `subaddress`, splits localparts at the first `Policy::subaddress_separator` (default `'+'`); when absent, `:user` yields localpart and `:detail` produces no match.
- **`size` (RFC 5228 §5.9):** Strictly `size > N` for `:over` and `size < N` for `:under` (`size == N` is `false` for both).
- **`body` (RFC 5173) & Encrypted MIME Opacity:** `:raw` inspects `body_raw()` as opaque bytes; `:content "type/subtype"` inspects decoded `BodyPart`s (`type/*` wildcards supported); `:text` inspects only parts with `is_encrypted == false` and `text == Some(...)`, safely skipping encrypted S/MIME, PGP/MIME, and PQC-CMS parts.

### 6.8 Supply-Chain & Crypto Boundary

`rfc5228_sieve` executes zero cryptography at runtime, while its repository and release pipeline follow PQC-agile NIST SSDF practices: SHA-pinned GitHub Actions (`permissions: {}`), SSH Ed25519 signed commits/tags, `crates.io` OIDC Trusted Publishing (`release` environment with required approval), GitHub SLSA Build Provenance attestations, SHA-256/SHA-512 release checksums, SBOM artifacts, `cargo-deny`, `cargo-audit`, CodeQL, `gitleaks`, and OpenSSF Scorecard.

---

## 7. RFC 5228 & Extension Compliance Table

| Specification | Capability / Feature | Feature Flag | 0.1.0 Target Status | Notes |
|---|---|---|---|---|
| **RFC 5228 §2** | Lexical structure, comments (`#`, `/* */`), `text:` dot-unstuffing, `K`/`M`/`G` units | *(core)* | Supported | Checked `u64` arithmetic; exact `Span`. |
| **RFC 5228 §2.4.2.4** | `"encoded-character"` (`${hex:...}`, `${unicode:...}`) | *(core)* | Supported | Requires `require`; rejects surrogates & `> 0x10FFFF`. |
| **RFC 5228 §2.7.1–2.7.2** | `:is`, `:contains`, `:matches` (`*`, `?`, `\`) | *(core)* | Supported | Linear non-backtracking `:matches` with `?` & `*` captures. |
| **RFC 5228 §2.7.3** | `"comparator-i;octet"`, `"comparator-i;ascii-casemap"` | *(core)* | Supported | `i;ascii-casemap` is default. |
| **RFC 5228 §2.7.4** | Address parts `:all`, `:localpart`, `:domain` | *(core)* | Supported | Full RFC 5322 address-list & group extraction. |
| **RFC 5228 §2.10.2** | Implicit keep & explicit `keep` / `discard` / `redirect` / `stop` | *(core)* | Supported | Full state machine; terminal implicit keep exempt from `max_actions`. |
| **RFC 5228 §3** | `require` ordering, `if` / `elsif` / `else` | *(core)* | Supported | `require` must precede other commands. |
| **RFC 5228 §4.1** | `"fileinto"` | *(core)* | Supported | Must be declared in `require`. |
| **RFC 5228 §5.1–5.9** | Tests: `address`, `allof`, `anyof`, `envelope`, `exists`, `false`, `header`, `not`, `size`, `true` | *(core)* | Supported | `"envelope"` requires `require "envelope";`. |
| **RFC 4790** | `"comparator-i;ascii-numeric"` | *(core)* | Supported | Requires `require`; arbitrary-length $O(n)$ comparison. |
| **RFC 3894** | `"copy"` (`:copy` on `fileinto` / `redirect`) | `ext-copy` | Supported | Preserves implicit keep. |
| **RFC 5233** | `"subaddress"` (`:user`, `:detail`) | `ext-subaddress` | Supported | Configurable separator on `Policy` (default `+`). |
| **RFC 5231** | `"relational"` (`:value`, `:count` with `gt`/`ge`/`lt`/`le`/`eq`/`ne`) | `ext-relational` | Supported | |
| **RFC 5229** | `"variables"` (`set`, `${name}`, `${0}`..`${9}`, modifiers) | `ext-variables` | Supported | Single-pass non-recursive; strict expansion & byte caps. |
| **RFC 5463** | `"ihave"` (`ihave` test, `error` action) | `ext-ihave` | Supported | Allows `comparator-*`; rejects `encoded-character`/`variables`; redacted `ScriptError`. |
| **RFC 5173** | `"body"` (`:raw`, `:content`, `:text`) | `ext-body` | Supported | Encrypted MIME parts treated as opaque bytes. |
| **RFC 5235** | `"spamtest"`, `"spamtestplus"`, `"virustest"` | `ext-spam-virus` | Supported | Host-supplied scores via `MessageView`. |
| **RFC 5260** | `"date"`, `"index"` (`date`, `currentdate`, `:index`, `:last`) | `ext-date` | Supported | Pure-Rust zero-dep RFC 5322/2822 parser; 1-based `:index`; frozen `EvalClock`. |
| **`draft-ietf-sieve-regex`** | `"regex"` (`:regex`, `:quoteregex`) | `ext-regex` | Supported | Finite-automata `regex` crate with size/DFA & runtime regex caps. |
| **Host Extensions** | Custom tests & custom actions | *(core)* | Supported | Typed `CustomTest` / `CustomAction` traits via metered `ActionSink`. |
| **RFC 5051** | `"comparator-i;unicode-casemap"` | — | Deferred (`> 0.1.0`) | Omitted in `0.1.0` to avoid Unicode collation table bloat. |
| **RFC 5230** | `"vacation"` | — | Deferred (`> 0.1.0`) | Requires persistent responder state outside crate scope. |
| **RFC 5429** | `"reject"`, `"ereject"` | — | Deferred (`> 0.1.0`) | Planned for post-`0.1.0` evaluation. |
| **RFC 5232** | `"imap4flags"` | — | Deferred (`> 0.1.0`) | Planned for post-`0.1.0` evaluation. |
| **RFC 6609 / 5435** | `"include"`, `"enotify"` | — | Deferred (`> 0.1.0`) | External storage/notification outside zero-I/O core. |

---

## 8. Minimal Embedding Example

```rust
use rfc5228_sieve::{
    parse, Compiler, MessageView, OwnedAction, ParseLimits, Policy, VecActionSink,
};

struct SimpleMsg<'a>(&'a [(&'a str, &'a str)], u64);
impl MessageView for SimpleMsg<'_> {
    fn size_bytes(&self) -> u64 { self.1 }
    fn envelope_from(&self) -> Option<&str> { Some("sender@example.com") }
    fn envelope_to(&self) -> Option<&str> { Some("user@example.com") }
    fn header_values(&self, name: &str, f: &mut dyn FnMut(&str) -> bool) {
        for (k, v) in self.0 {
            if k.eq_ignore_ascii_case(name) && !f(v) { break; }
        }
    }
}

fn main() -> Result<(), Box<dyn core::error::Error>> {
    let ast = parse(
        r#"require "fileinto"; if header :is "Subject" "Alert" { fileinto "Alerts"; }"#,
        &ParseLimits::default(),
    )?;
    let script = Compiler::new(Policy::default()).compile(&ast)?;
    let mut sink = VecActionSink::default();
    let outcome = script.run(&SimpleMsg(&[("Subject", "Alert")], 512), &mut sink)?;
    assert!(!outcome.implicit_keep);
    assert!(matches!(sink.actions.as_slice(), [OwnedAction::FileInto { mailbox, copy: false }] if mailbox == "Alerts"));
    Ok(())
}
```

---

## 9. Key Design Decisions

| Decision | Approved Resolution |
|---|---|
| **Implicit Keep Emission** | Emit `Action::Keep { implicit: true }` into `ActionSink` + set `outcome.implicit_keep = true` (observability-only). Terminal implicit keep is exempt from `Limits::max_actions`; `VecActionSink` supports RFC 5228 §2.10.6 transactional staging. |
| **`ext-date` (RFC 5260) Backend** | Pure-Rust, `#![forbid(unsafe_code)]`, zero-dependency RFC 5322/2822 CFWS parser and Hinnant/MJD integer math in `src/ext/date.rs` (`ext-date` included in `ext-zero-dep`; differentially tested against `jiff` in `[dev-dependencies]`). |
| **Subject Caps & Missing Clock** | Fail closed (`RuntimeErrorKind::MatchSubjectTooLarge` and `MissingTimestamp`), with split `max_header_match_bytes` (`128 KiB`) and `max_body_match_bytes` (`512 KiB`) plus per-4 KiB step metering on all scans. |
| **Rust Edition & MSRV** | Rust Edition `2024` / MSRV `1.85.0` (`core::error::Error`, Edition 2024 RPIT lifetime capture, `#[non_exhaustive]` on evolving enums/configs). |
