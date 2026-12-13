// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Public spanned Abstract Syntax Tree (AST) and visitor traversal helpers for Sieve scripts.

use core::ops::ControlFlow;

use crate::span::Span;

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
    ///
    /// Note: this AST helper only inspects leading `require` commands; it does not evaluate
    /// compile-time `ihave` capability guards (see
    /// [`CompiledScript::enabled_capabilities`](crate::CompiledScript::enabled_capabilities)).
    pub fn required_capabilities(&self) -> impl Iterator<Item = (&str, Span)> {
        self.commands
            .iter()
            .take_while(|cmd| cmd.name_eq_ignore_ascii_case("require"))
            .flat_map(|cmd| cmd.args.iter())
            .flat_map(|arg| match arg {
                Argument::String(lit) => core::slice::from_ref(lit).iter(),
                Argument::StringList { items, .. } => items.iter(),
                Argument::Tag(_) | Argument::Number(_) => [].iter(),
            })
            .map(|lit| (lit.value.as_str(), lit.span))
    }
}

impl Command {
    /// Case-insensitive ASCII check on the command identifier.
    #[must_use]
    pub fn name_eq_ignore_ascii_case(&self, expected: &str) -> bool {
        self.name.text.eq_ignore_ascii_case(expected)
    }

    /// Returns `true` if `args` contains `:tag` (case-insensitive).
    #[must_use]
    pub fn has_tag(&self, tag: &str) -> bool {
        let tag = tag.strip_prefix(':').unwrap_or(tag);
        self.args.iter().any(|arg| match arg {
            Argument::Tag(t) => t.name.eq_ignore_ascii_case(tag),
            _ => false,
        })
    }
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
pub fn walk_script<V: Visitor<B> + ?Sized, B>(v: &mut V, script: &Script) -> ControlFlow<B> {
    for cmd in &script.commands {
        v.visit_command(cmd)?;
    }
    ControlFlow::Continue(())
}

/// Walks all commands of a [`Block`].
pub fn walk_block<V: Visitor<B> + ?Sized, B>(v: &mut V, block: &Block) -> ControlFlow<B> {
    for cmd in &block.commands {
        v.visit_command(cmd)?;
    }
    ControlFlow::Continue(())
}

/// Walks a [`Command`]'s arguments, trailing test/test-list, and block.
pub fn walk_command<V: Visitor<B> + ?Sized, B>(v: &mut V, cmd: &Command) -> ControlFlow<B> {
    for arg in &cmd.args {
        v.visit_argument(arg)?;
    }
    if let Some(test_arg) = &cmd.test_arg {
        walk_test_arg(v, test_arg)?;
    }
    if let Some(block) = &cmd.block {
        v.visit_block(block)?;
    }
    ControlFlow::Continue(())
}

/// Walks a [`Test`]'s arguments and nested test/test-list.
pub fn walk_test<V: Visitor<B> + ?Sized, B>(v: &mut V, test: &Test) -> ControlFlow<B> {
    for arg in &test.args {
        v.visit_argument(arg)?;
    }
    if let Some(test_arg) = &test.test_arg {
        walk_test_arg(v, test_arg)?;
    }
    ControlFlow::Continue(())
}

/// Walks an [`Argument`], visiting contained [`StringLiteral`] items.
pub fn walk_argument<V: Visitor<B> + ?Sized, B>(v: &mut V, arg: &Argument) -> ControlFlow<B> {
    match arg {
        Argument::Tag(_) | Argument::Number(_) => ControlFlow::Continue(()),
        Argument::String(lit) => v.visit_string(lit),
        Argument::StringList { items, .. } => {
            for lit in items {
                v.visit_string(lit)?;
            }
            ControlFlow::Continue(())
        }
    }
}

fn walk_test_arg<V: Visitor<B> + ?Sized, B>(v: &mut V, test_arg: &TestArg) -> ControlFlow<B> {
    match test_arg {
        TestArg::Single(test) => v.visit_test(test),
        TestArg::List { items, .. } => {
            for test in items {
                v.visit_test(test)?;
            }
            ControlFlow::Continue(())
        }
    }
}
