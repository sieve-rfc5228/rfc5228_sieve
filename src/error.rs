// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Structured, redacted error types for lexical analysis, parsing, compilation, and execution.

use core::fmt;

use crate::span::Span;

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

impl fmt::Display for LexErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::ScriptTooLarge => "script exceeds maximum byte length",
            Self::TokenLimitExceeded => "script exceeds maximum token count",
            Self::StringTooLarge => "string literal exceeds maximum byte length",
            Self::UnterminatedString => "unterminated quoted string",
            Self::UnterminatedComment => "unterminated bracketed comment",
            Self::UnterminatedMultilineText => "unterminated multi-line text string",
            Self::InvalidMultilineHeader => "invalid character on text: header line",
            Self::NumberOverflow => "integer literal overflows u64",
            Self::UnexpectedCharacter => "unexpected character in script",
        };
        f.write_str(msg)
    }
}

/// Lexer error with exact source span.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LexError {
    /// Specific lexical failure kind.
    pub kind: LexErrorKind,
    /// Source location of the error.
    pub span: Span,
}

impl fmt::Display for LexError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "lexical error at {}: {}", self.span, self.kind)
    }
}

impl core::error::Error for LexError {}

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

impl fmt::Display for ParseErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Lex(kind) => kind.fmt(f),
            Self::ScriptTooLarge => f.write_str("script exceeds maximum byte length"),
            Self::TokenLimitExceeded => f.write_str("script exceeds maximum token count"),
            Self::NestingTooDeep => f.write_str("block or test nesting exceeds maximum depth"),
            Self::CommandLimitExceeded => f.write_str("script exceeds maximum command count"),
            Self::StringTooLarge => f.write_str("string literal exceeds maximum byte length"),
            Self::ListTooLarge => f.write_str("list exceeds maximum item count"),
            Self::UnexpectedToken => f.write_str("unexpected token"),
            Self::UnexpectedEof => f.write_str("unexpected end of input"),
        }
    }
}

/// Syntax error returned by `parse`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    /// Specific syntax failure kind.
    pub kind: ParseErrorKind,
    /// Source location of the error.
    pub span: Span,
}

impl From<LexError> for ParseError {
    fn from(err: LexError) -> Self {
        let kind = match err.kind {
            LexErrorKind::ScriptTooLarge => ParseErrorKind::ScriptTooLarge,
            LexErrorKind::TokenLimitExceeded => ParseErrorKind::TokenLimitExceeded,
            LexErrorKind::StringTooLarge => ParseErrorKind::StringTooLarge,
            other => ParseErrorKind::Lex(other),
        };
        Self {
            kind,
            span: err.span,
        }
    }
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "parse error at {}: {}", self.span, self.kind)
    }
}

impl core::error::Error for ParseError {}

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
    /// AST exceeded a `Policy::limits().parse` resource budget during compilation.
    ParseLimitExceeded,
    /// Host `CustomTest::validate` or `CustomAction::validate` rejected arguments.
    InvalidCustomExtension,
}

impl fmt::Display for CompileErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::MisplacedRequire => "require must precede all non-require commands",
            Self::UnsupportedCapability => "unsupported or policy-disabled capability",
            Self::CapabilityNotRequired => "capability not declared via require",
            Self::UnknownCommand => "unknown command",
            Self::UnknownTest => "unknown test",
            Self::ForbiddenCommand => "command forbidden by policy",
            Self::ForbiddenTest => "test forbidden by policy",
            Self::UnsupportedComparator => "unsupported comparator",
            Self::InvalidArguments => "invalid command or test arguments",
            Self::ConflictingTags => "conflicting tagged arguments",
            Self::InvalidEncodedCharacter => "invalid encoded-character sequence",
            Self::InvalidIndex => "invalid or out-of-range header index",
            Self::InvalidRegex => "invalid static regular expression",
            Self::RegexLimitExceeded => "static regular expression count exceeds limit",
            Self::RegexTooLarge => "regular expression exceeds size limit",
            Self::InvalidVariableModifier => "invalid variable name or modifier",
            Self::InvalidIhaveCapability => "invalid capability in ihave test",
            Self::ParseLimitExceeded => "script AST exceeds policy parse limit",
            Self::InvalidCustomExtension => "custom extension validation failed",
        };
        f.write_str(msg)
    }
}

/// Compilation error returned by `Compiler::compile`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompileError {
    /// Specific compile-time failure kind.
    pub kind: CompileErrorKind,
    /// Source span of the offending command, test, or argument.
    pub span: Span,
    /// Optional bounded script-level context (e.g., capability or command identifier; never message data).
    pub detail: Option<String>,
}

impl fmt::Display for CompileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.detail {
            Some(detail) => write!(
                f,
                "compile error at {}: {} ({detail})",
                self.span, self.kind
            ),
            None => write!(f, "compile error at {}: {}", self.span, self.kind),
        }
    }
}

impl core::error::Error for CompileError {}

/// Error returned by [`Compiler::compile_source`](crate::Compiler::compile_source).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompileSourceError {
    /// Lexical or syntax failure returned by [`parse`](crate::parse).
    Parse(ParseError),
    /// Semantic or policy validation failure returned by [`Compiler::compile`](crate::Compiler::compile).
    Compile(CompileError),
}

impl From<ParseError> for CompileSourceError {
    fn from(err: ParseError) -> Self {
        Self::Parse(err)
    }
}

impl From<CompileError> for CompileSourceError {
    fn from(err: CompileError) -> Self {
        Self::Compile(err)
    }
}

impl fmt::Display for CompileSourceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Parse(err) => err.fmt(f),
            Self::Compile(err) => err.fmt(f),
        }
    }
}

impl core::error::Error for CompileSourceError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Parse(err) => Some(err),
            Self::Compile(err) => Some(err),
        }
    }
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
    /// Dynamic `redirect` address or `fileinto` mailbox failed validation after variable expansion.
    InvalidActionArgument,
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

impl fmt::Display for RuntimeErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StepLimitExceeded => f.write_str("evaluation step limit exceeded"),
            Self::ActionLimitExceeded => f.write_str("emitted action limit exceeded"),
            Self::VariableLimitExceeded => f.write_str("variable count limit exceeded"),
            Self::VariableTooLarge => f.write_str("variable value exceeds maximum byte length"),
            Self::TotalVariableLimitExceeded => {
                f.write_str("total variable storage exceeds maximum byte length")
            }
            Self::ExpandedStringTooLarge => {
                f.write_str("expanded string exceeds maximum byte length")
            }
            Self::RegexTooLarge => f.write_str("runtime regular expression exceeds size limit"),
            Self::RegexLimitExceeded => f.write_str("runtime regular expression limit exceeded"),
            Self::InvalidRuntimeRegex => f.write_str("invalid runtime regular expression"),
            Self::MatchPatternTooLarge => f.write_str("match pattern exceeds maximum byte length"),
            Self::MatchSubjectTooLarge => f.write_str("match subject exceeds maximum byte length"),
            Self::ScriptError => f.write_str("script raised error action"),
            Self::MissingTimestamp => f.write_str("currentdate requires a host timestamp"),
            Self::InvalidActionArgument => f.write_str("invalid action argument"),
            Self::ActionRejected { code } => write!(f, "action rejected by host sink ({code})"),
            Self::CustomExtensionFailed { code } => {
                write!(f, "custom extension failed ({code})")
            }
        }
    }
}

/// Redacted runtime error returned by `CompiledScript::run`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeError {
    /// Specific runtime failure kind.
    pub kind: RuntimeErrorKind,
    /// Source span of the command or test where execution halted.
    pub span: Span,
}

impl fmt::Display for RuntimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "runtime error at {}: {}", self.span, self.kind)
    }
}

impl core::error::Error for RuntimeError {}
