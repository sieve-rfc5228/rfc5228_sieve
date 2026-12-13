// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Sieve AST validator and compiler producing an immutable, `Send + Sync` [`CompiledScript`].

use core::fmt;
use std::collections::HashSet;
use std::sync::Arc;

use crate::address::{AddressPart, is_valid_fileinto_mailbox, is_valid_redirect_addr_spec};
use crate::ast::{Argument, Block, Command, Ident, StringLiteral, Test, TestArg};
use crate::comparator::{ComparatorKind, MatchType, SieveBytes};
use crate::error::{CompileError, CompileErrorKind, CompileSourceError};
#[cfg(feature = "ext-ihave")]
use crate::policy::Capabilities;
use crate::policy::{Limits, Policy};
use crate::span::Span;
use crate::traits::{CustomAction, CustomArg, CustomTest};

#[cfg(feature = "ext-body")]
use crate::ext::body::{BodyTransform, CAPABILITY_BODY};
#[cfg(feature = "ext-copy")]
use crate::ext::copy::{CAPABILITY_COPY, validate_copy_tag};
#[cfg(feature = "ext-date")]
use crate::ext::date::{DatePart, ZoneMode, parse_zone_arg};
#[cfg(feature = "ext-ihave")]
use crate::ext::ihave::{CAPABILITY_IHAVE, eval_ihave};
#[cfg(feature = "ext-regex")]
use crate::ext::regex::{CAPABILITY_REGEX, CompiledRegex};
#[cfg(feature = "ext-relational")]
use crate::ext::relational::{CAPABILITY_RELATIONAL, RelationalMatch, RelationalOp};
#[cfg(feature = "ext-spam-virus")]
use crate::ext::spam_virus::{CAPABILITY_SPAMTEST, CAPABILITY_SPAMTESTPLUS, CAPABILITY_VIRUSTEST};
#[cfg(feature = "ext-subaddress")]
use crate::ext::subaddress::SubaddressPart;
#[cfg(feature = "ext-variables")]
use crate::ext::variables::{
    CAPABILITY_VARIABLES, Modifier, validate_modifiers, validate_variable_name,
};

/// Validates a parsed [`ast::Script`](crate::ast::Script) against a [`Policy`] and builds
/// an immutable [`CompiledScript`].
#[derive(Clone, Debug)]
pub struct Compiler {
    policy: Policy,
}

impl Compiler {
    /// Creates a compiler configured with `policy`.
    #[must_use]
    pub fn new(policy: Policy) -> Self {
        Self { policy }
    }

    /// Parses `source` under `self.policy.limits().parse` and compiles the resulting AST.
    ///
    /// Prefer this over separate [`parse`](crate::parse) + [`Compiler::compile`] calls when
    /// handling untrusted scripts so parse-stage resource budgets cannot be bypassed.
    pub fn compile_source(&self, source: &str) -> Result<CompiledScript, CompileSourceError> {
        let ast = crate::parser::parse(source, &self.policy.limits().parse)?;
        Ok(self.compile(&ast)?)
    }

    /// Compiles `script` into an immutable, `Send + Sync` [`CompiledScript`].
    pub fn compile(&self, script: &crate::ast::Script) -> Result<CompiledScript, CompileError> {
        let parse_limits = self.policy.limits().parse;
        if script.commands.len() > parse_limits.max_tokens {
            return Err(compile_err(
                CompileErrorKind::ParseLimitExceeded,
                script.commands.first().map_or(script.span, |c| c.span),
                Some("max_tokens"),
            ));
        }
        if script.commands.len() > parse_limits.max_commands {
            return Err(compile_err(
                CompileErrorKind::ParseLimitExceeded,
                script.commands.first().map_or(script.span, |c| c.span),
                Some("max_commands"),
            ));
        }

        let mut state = CompileState {
            policy: &self.policy,
            required_set: HashSet::new(),
            proven_set: HashSet::new(),
            required_list: Vec::new(),
            proven_list: Vec::new(),
            has_encoded_char: false,
            has_variables: false,
            static_regex_count: 0,
            command_count: 0,
            nesting_depth: 0,
            ast_bytes: 0,
            ast_items: 0,
        };
        state.check_script_bytes(script.span)?;

        let mut iter = script.commands.iter().peekable();
        while let Some(cmd) = iter.peek() {
            if !cmd.name_eq_ignore_ascii_case("require") {
                break;
            }
            let Some(req_cmd) = iter.next() else {
                break;
            };
            state.compile_require(req_cmd)?;
        }

        let remaining: Vec<&Command> = iter.collect();
        let commands = state.compile_command_slice(&remaining, false)?;

        Ok(CompiledScript {
            commands,
            required_capabilities: state.required_list,
            proven_capabilities: state.proven_list,
            limits: *self.policy.limits(),
            subaddress_separator: self.policy.subaddress_separator(),
            has_variables: state.has_variables,
            script_span: script.span,
        })
    }
}

/// Immutable, message-free compiled Sieve script (`Send + Sync`).
#[derive(Debug)]
pub struct CompiledScript {
    pub(crate) commands: Vec<IrCommand>,
    pub(crate) required_capabilities: Vec<String>,
    pub(crate) proven_capabilities: Vec<String>,
    pub(crate) limits: Limits,
    pub(crate) subaddress_separator: char,
    #[allow(dead_code)]
    pub(crate) has_variables: bool,
    pub(crate) script_span: Span,
}

impl CompiledScript {
    /// Returns the deduplicated capability strings declared via `require`.
    #[must_use]
    pub fn required_capabilities(&self) -> &[String] {
        &self.required_capabilities
    }

    /// Returns the deduplicated union of capabilities declared via `require` and
    /// capabilities proven supported via compile-time `ihave` guards.
    #[must_use]
    pub fn enabled_capabilities(&self) -> Vec<&str> {
        let mut caps: Vec<&str> = self
            .required_capabilities
            .iter()
            .map(String::as_str)
            .collect();
        for cap in &self.proven_capabilities {
            if !caps.contains(&cap.as_str()) {
                caps.push(cap.as_str());
            }
        }
        caps
    }

    /// Returns the execution and resource limits attached to this script.
    #[must_use]
    pub fn limits(&self) -> &Limits {
        &self.limits
    }
}

#[derive(Clone)]
pub(crate) struct CustomActionHandle(pub(crate) Arc<dyn CustomAction>);

impl fmt::Debug for CustomActionHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("CustomAction").field(&self.0.name()).finish()
    }
}

#[derive(Clone)]
pub(crate) struct CustomTestHandle(pub(crate) Arc<dyn CustomTest>);

impl fmt::Debug for CustomTestHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("CustomTest").field(&self.0.name()).finish()
    }
}

#[derive(Debug, Clone)]
pub(crate) enum MatchSpec {
    Core(MatchType),
    #[cfg(feature = "ext-relational")]
    Relational(RelationalMatch),
    #[cfg(feature = "ext-regex")]
    Regex,
}

#[derive(Debug, Clone)]
pub(crate) enum CompiledKey {
    Bytes(SieveBytes),
    #[cfg(feature = "ext-regex")]
    StaticRegex(CompiledRegex),
    #[cfg(feature = "ext-variables")]
    Template(SieveBytes),
}

#[cfg(feature = "ext-date")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct IndexSpec {
    pub(crate) index: usize,
    pub(crate) last: bool,
}

#[cfg(feature = "ext-date")]
#[derive(Debug, Clone)]
pub(crate) enum CompiledZone {
    Mode(ZoneMode),
    #[cfg(feature = "ext-variables")]
    Dynamic(String),
}

#[cfg(feature = "ext-date")]
#[derive(Debug, Clone)]
pub(crate) enum CompiledDatePart {
    Static(DatePart),
    #[cfg(feature = "ext-variables")]
    Dynamic(String),
}

#[cfg(feature = "ext-body")]
#[derive(Debug, Clone)]
pub(crate) enum CompiledBodyTransform {
    Raw,
    Content(Vec<String>),
    Text,
}

#[derive(Debug, Clone)]
pub(crate) enum IrCommand {
    Keep {
        span: Span,
    },
    Discard {
        span: Span,
    },
    Stop {
        span: Span,
    },
    FileInto {
        mailbox: String,
        copy: bool,
        span: Span,
    },
    Redirect {
        address: String,
        copy: bool,
        span: Span,
    },
    #[cfg(feature = "ext-variables")]
    Set {
        name: String,
        value: String,
        modifiers: Vec<Modifier>,
        span: Span,
    },
    #[cfg(feature = "ext-ihave")]
    Error {
        message: String,
        span: Span,
    },
    If {
        branches: Vec<(IrTest, Vec<IrCommand>)>,
        else_branch: Option<Vec<IrCommand>>,
    },
    Custom {
        args: Vec<CustomArg>,
        handler: CustomActionHandle,
        span: Span,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SizeKind {
    Over,
    Under,
}

#[derive(Debug, Clone)]
pub(crate) enum IrTest {
    True {
        span: Span,
    },
    False {
        span: Span,
    },
    Not {
        inner: Box<IrTest>,
        span: Span,
    },
    AllOf {
        tests: Vec<IrTest>,
        span: Span,
    },
    AnyOf {
        tests: Vec<IrTest>,
        span: Span,
    },
    Exists {
        headers: Vec<String>,
        span: Span,
    },
    Size {
        kind: SizeKind,
        limit: u64,
        span: Span,
    },
    Header {
        comparator: ComparatorKind,
        match_spec: MatchSpec,
        #[cfg(feature = "ext-date")]
        index: Option<IndexSpec>,
        headers: Vec<String>,
        keys: Vec<CompiledKey>,
        span: Span,
    },
    Address {
        part: AddressPart,
        comparator: ComparatorKind,
        match_spec: MatchSpec,
        #[cfg(feature = "ext-date")]
        index: Option<IndexSpec>,
        headers: Vec<String>,
        keys: Vec<CompiledKey>,
        span: Span,
    },
    Envelope {
        part: AddressPart,
        comparator: ComparatorKind,
        match_spec: MatchSpec,
        envelope_parts: Vec<String>,
        keys: Vec<CompiledKey>,
        span: Span,
    },
    #[cfg(feature = "ext-variables")]
    StringTest {
        comparator: ComparatorKind,
        match_spec: MatchSpec,
        sources: Vec<String>,
        keys: Vec<CompiledKey>,
        span: Span,
    },
    #[cfg(feature = "ext-body")]
    Body {
        comparator: ComparatorKind,
        match_spec: MatchSpec,
        transform: CompiledBodyTransform,
        keys: Vec<CompiledKey>,
        span: Span,
    },
    #[cfg(feature = "ext-spam-virus")]
    SpamTest {
        comparator: ComparatorKind,
        match_spec: MatchSpec,
        percent: bool,
        keys: Vec<CompiledKey>,
        span: Span,
    },
    #[cfg(feature = "ext-spam-virus")]
    VirusTest {
        comparator: ComparatorKind,
        match_spec: MatchSpec,
        keys: Vec<CompiledKey>,
        span: Span,
    },
    #[cfg(feature = "ext-date")]
    Date {
        comparator: ComparatorKind,
        match_spec: MatchSpec,
        index: Option<IndexSpec>,
        zone: CompiledZone,
        header_name: String,
        date_part: CompiledDatePart,
        keys: Vec<CompiledKey>,
        span: Span,
    },
    #[cfg(feature = "ext-date")]
    CurrentDate {
        comparator: ComparatorKind,
        match_spec: MatchSpec,
        zone: CompiledZone,
        date_part: CompiledDatePart,
        keys: Vec<CompiledKey>,
        span: Span,
    },
    Custom {
        args: Vec<CustomArg>,
        handler: CustomTestHandle,
        span: Span,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConstEval {
    Dynamic,
    #[cfg(feature = "ext-ihave")]
    IhaveTrue,
    #[cfg(feature = "ext-ihave")]
    IhaveFalse,
}

struct CompileState<'a> {
    policy: &'a Policy,
    required_set: HashSet<String>,
    proven_set: HashSet<String>,
    required_list: Vec<String>,
    proven_list: Vec<String>,
    has_encoded_char: bool,
    has_variables: bool,
    #[cfg_attr(not(feature = "ext-regex"), allow(dead_code))]
    static_regex_count: usize,
    command_count: usize,
    nesting_depth: usize,
    ast_bytes: usize,
    ast_items: usize,
}

impl CompileState<'_> {
    fn is_required(&self, cap: &str) -> bool {
        self.required_set.contains(cap) || self.proven_set.contains(cap)
    }

    fn is_builtin_required(&self, cap: &str) -> bool {
        self.is_required(cap) && self.policy.has_builtin_capability(cap)
    }

    fn count_ast_bytes(&mut self, bytes: usize, span: Span) -> Result<(), CompileError> {
        self.ast_bytes = self.ast_bytes.saturating_add(bytes);
        if self.ast_bytes > self.policy.limits().parse.max_script_bytes {
            return Err(compile_err(
                CompileErrorKind::ParseLimitExceeded,
                span,
                Some("max_script_bytes"),
            ));
        }
        Ok(())
    }

    fn count_ast_items(&mut self, items: usize, span: Span) -> Result<(), CompileError> {
        self.ast_items = self.ast_items.saturating_add(items);
        if self.ast_items > self.policy.limits().parse.max_tokens {
            return Err(compile_err(
                CompileErrorKind::ParseLimitExceeded,
                span,
                Some("max_tokens"),
            ));
        }
        Ok(())
    }

    fn count_ast_ident(&mut self, ident: &Ident) -> Result<(), CompileError> {
        self.count_ast_items(1, ident.span)?;
        self.count_ast_bytes(ident.text.len(), ident.span)
    }

    fn check_script_bytes(&self, span: Span) -> Result<(), CompileError> {
        if span.end.saturating_sub(span.start) > self.policy.limits().parse.max_script_bytes {
            return Err(compile_err(
                CompileErrorKind::ParseLimitExceeded,
                span,
                Some("max_script_bytes"),
            ));
        }
        Ok(())
    }

    fn count_command(&mut self, span: Span) -> Result<(), CompileError> {
        self.command_count = self.command_count.saturating_add(1);
        if self.command_count > self.policy.limits().parse.max_commands {
            return Err(compile_err(
                CompileErrorKind::ParseLimitExceeded,
                span,
                Some("max_commands"),
            ));
        }
        Ok(())
    }

    fn enter_depth(&mut self, span: Span) -> Result<(), CompileError> {
        self.nesting_depth = self.nesting_depth.saturating_add(1);
        if self.nesting_depth > self.policy.limits().parse.max_nesting_depth {
            return Err(compile_err(
                CompileErrorKind::ParseLimitExceeded,
                span,
                Some("max_nesting_depth"),
            ));
        }
        Ok(())
    }

    fn exit_depth(&mut self) {
        self.nesting_depth = self.nesting_depth.saturating_sub(1);
    }

    fn check_args_limits(
        &mut self,
        args: &[Argument],
        parent_span: Span,
    ) -> Result<(), CompileError> {
        let parse_limits = self.policy.limits().parse;
        self.count_ast_items(args.len(), parent_span)?;
        for arg in args {
            match arg {
                Argument::Tag(tag) => {
                    self.count_ast_bytes(tag.name.len(), tag.span)?;
                }
                Argument::String(lit) => {
                    self.count_ast_bytes(lit.value.len(), lit.span)?;
                    if lit.value.len() > parse_limits.max_string_bytes {
                        return Err(compile_err(
                            CompileErrorKind::ParseLimitExceeded,
                            lit.span,
                            Some("max_string_bytes"),
                        ));
                    }
                }
                Argument::StringList { items, span } => {
                    if items.len() > parse_limits.max_list_items {
                        return Err(compile_err(
                            CompileErrorKind::ParseLimitExceeded,
                            *span,
                            Some("max_list_items"),
                        ));
                    }
                    self.count_ast_items(items.len(), *span)?;
                    for lit in items {
                        self.count_ast_bytes(lit.value.len(), lit.span)?;
                        if lit.value.len() > parse_limits.max_string_bytes {
                            return Err(compile_err(
                                CompileErrorKind::ParseLimitExceeded,
                                lit.span,
                                Some("max_string_bytes"),
                            ));
                        }
                    }
                }
                Argument::Number(_) => {}
            }
        }
        Ok(())
    }

    fn check_test_list_len(&self, items: &[Test], span: Span) -> Result<(), CompileError> {
        if items.len() > self.policy.limits().parse.max_list_items {
            return Err(compile_err(
                CompileErrorKind::ParseLimitExceeded,
                span,
                Some("max_list_items"),
            ));
        }
        Ok(())
    }

    fn check_dead_test_arg_limits(&mut self, test_arg: &TestArg) -> Result<(), CompileError> {
        match test_arg {
            TestArg::Single(inner) => {
                let _ = self.compile_test_inner(inner, true)?;
                Ok(())
            }
            TestArg::List { items, span } => self.compile_dead_test_list(items, *span),
        }
    }

    fn compile_dead_test_list(
        &mut self,
        items: &[Test],
        list_span: Span,
    ) -> Result<(), CompileError> {
        self.check_test_list_len(items, list_span)?;
        for item in items {
            let _ = self.compile_test_inner(item, true)?;
        }
        Ok(())
    }

    fn compile_require(&mut self, cmd: &Command) -> Result<(), CompileError> {
        self.count_ast_ident(&cmd.name)?;
        self.count_command(cmd.span)?;
        self.check_args_limits(&cmd.args, cmd.span)?;
        if self.policy.is_command_forbidden("require") {
            return Err(compile_err(
                CompileErrorKind::ForbiddenCommand,
                cmd.span,
                Some("require"),
            ));
        }
        if cmd.test_arg.is_some() || cmd.block.is_some() || cmd.args.len() != 1 {
            return Err(compile_err(
                CompileErrorKind::InvalidArguments,
                cmd.span,
                Some("require"),
            ));
        }
        let Some(arg) = cmd.args.first() else {
            return Err(compile_err(
                CompileErrorKind::InvalidArguments,
                cmd.span,
                Some("require"),
            ));
        };

        let cap_lits: Vec<&StringLiteral> = match arg {
            Argument::String(lit) => vec![lit],
            Argument::StringList { items, .. } => items.iter().collect(),
            Argument::Tag(_) | Argument::Number(_) => {
                return Err(compile_err(
                    CompileErrorKind::InvalidArguments,
                    cmd.span,
                    Some("require"),
                ));
            }
        };

        for lit in cap_lits {
            // RFC 5228 §2.4.2.4: capability strings in `require` are not Stage-2 decoded.
            let cap = decode_utf8(lit, false)?;
            if !self.policy.has_capability(&cap) {
                return Err(compile_err(
                    CompileErrorKind::UnsupportedCapability,
                    lit.span,
                    Some(&cap),
                ));
            }
            if self.required_set.insert(cap.clone()) {
                if self.policy.has_builtin_capability(&cap) {
                    match cap.as_str() {
                        "encoded-character" => self.has_encoded_char = true,
                        "variables" => self.has_variables = true,
                        _ => {}
                    }
                }
                self.required_list.push(cap);
            }
        }
        Ok(())
    }

    fn compile_block(&mut self, block: &Block, dead: bool) -> Result<Vec<IrCommand>, CompileError> {
        self.enter_depth(block.span)?;
        let refs: Vec<&Command> = block.commands.iter().collect();
        let res = self.compile_command_slice(&refs, dead);
        self.exit_depth();
        res
    }

    fn compile_command_slice(
        &mut self,
        cmds: &[&Command],
        dead: bool,
    ) -> Result<Vec<IrCommand>, CompileError> {
        let cap = if dead {
            0
        } else {
            cmds.len().min(self.policy.limits().parse.max_commands)
        };
        let mut out = Vec::with_capacity(cap);
        let mut idx = 0usize;

        while idx < cmds.len() {
            let Some(&cmd) = cmds.get(idx) else {
                break;
            };
            self.count_ast_ident(&cmd.name)?;
            let name_lower = cmd.name.text.to_ascii_lowercase();

            if name_lower == "require" {
                return Err(compile_err(
                    CompileErrorKind::MisplacedRequire,
                    cmd.span,
                    Some("require"),
                ));
            }

            if dead {
                if name_lower == "if" {
                    let (_, consumed) = self.compile_if_chain(cmds, idx, true)?;
                    idx = idx.saturating_add(consumed);
                } else {
                    self.count_command(cmd.span)?;
                    self.check_args_limits(&cmd.args, cmd.span)?;
                    if let Some(ref ta) = cmd.test_arg {
                        self.check_dead_test_arg_limits(ta)?;
                    }
                    if let Some(ref block) = cmd.block {
                        let _ = self.compile_block(block, true)?;
                    }
                    idx = idx.saturating_add(1);
                }
                continue;
            }

            if name_lower == "if" {
                let (if_cmd, consumed) = self.compile_if_chain(cmds, idx, false)?;
                out.push(if_cmd);
                idx = idx.saturating_add(consumed);
                continue;
            }

            self.count_command(cmd.span)?;
            self.check_args_limits(&cmd.args, cmd.span)?;

            if self.policy.is_command_forbidden(&name_lower) {
                return Err(compile_err(
                    CompileErrorKind::ForbiddenCommand,
                    cmd.span,
                    Some(&name_lower),
                ));
            }

            match name_lower.as_str() {
                "elsif" | "else" => {
                    return Err(compile_err(
                        CompileErrorKind::InvalidArguments,
                        cmd.span,
                        Some(&name_lower),
                    ));
                }
                "keep" => {
                    require_plain_command(cmd, "keep")?;
                    out.push(IrCommand::Keep { span: cmd.span });
                    idx = idx.saturating_add(1);
                }
                "discard" => {
                    require_plain_command(cmd, "discard")?;
                    out.push(IrCommand::Discard { span: cmd.span });
                    idx = idx.saturating_add(1);
                }
                "stop" => {
                    require_plain_command(cmd, "stop")?;
                    out.push(IrCommand::Stop { span: cmd.span });
                    idx = idx.saturating_add(1);
                }
                "fileinto" => {
                    out.push(self.compile_fileinto(cmd)?);
                    idx = idx.saturating_add(1);
                }
                "redirect" => {
                    out.push(self.compile_redirect(cmd)?);
                    idx = idx.saturating_add(1);
                }
                #[cfg(feature = "ext-variables")]
                "set" => {
                    out.push(self.compile_set(cmd)?);
                    idx = idx.saturating_add(1);
                }
                #[cfg(feature = "ext-ihave")]
                "error" => {
                    out.push(self.compile_error_cmd(cmd)?);
                    idx = idx.saturating_add(1);
                }
                _ => {
                    if let Some(entry) = self.policy.custom_action(&name_lower) {
                        if let Some(ref cap) = entry.capability {
                            if !self.is_required(cap) {
                                return Err(compile_err(
                                    CompileErrorKind::CapabilityNotRequired,
                                    cmd.span,
                                    Some(cap),
                                ));
                            }
                        }
                        if cmd.test_arg.is_some() || cmd.block.is_some() {
                            return Err(compile_err(
                                CompileErrorKind::InvalidArguments,
                                cmd.span,
                                Some(&name_lower),
                            ));
                        }
                        let decoded_ast_args = self.decode_ast_args(&cmd.args)?;
                        if let Err(err) = entry.handler.validate(&decoded_ast_args) {
                            return Err(compile_err(
                                CompileErrorKind::InvalidCustomExtension,
                                cmd.span,
                                Some(err.code),
                            ));
                        }
                        let args = ast_args_to_custom_args(decoded_ast_args);
                        out.push(IrCommand::Custom {
                            args,
                            handler: CustomActionHandle(Arc::clone(&entry.handler)),
                            span: cmd.span,
                        });
                        idx = idx.saturating_add(1);
                    } else {
                        return Err(compile_err(
                            CompileErrorKind::UnknownCommand,
                            cmd.span,
                            Some(&name_lower),
                        ));
                    }
                }
            }
        }

        Ok(out)
    }

    fn compile_if_chain(
        &mut self,
        cmds: &[&Command],
        start: usize,
        dead: bool,
    ) -> Result<(IrCommand, usize), CompileError> {
        let Some(&if_cmd) = cmds.get(start) else {
            return Err(compile_err(
                CompileErrorKind::InvalidArguments,
                Span::new(1, 1, 0, 0),
                Some("if"),
            ));
        };

        self.count_command(if_cmd.span)?;
        self.check_args_limits(&if_cmd.args, if_cmd.span)?;
        if !dead && self.policy.is_command_forbidden("if") {
            return Err(compile_err(
                CompileErrorKind::ForbiddenCommand,
                if_cmd.span,
                Some("if"),
            ));
        }

        let mut branches = Vec::new();
        #[cfg_attr(not(feature = "ext-ihave"), allow(unused_mut))]
        let mut prior_guaranteed_true = dead;

        let (test, body, eval) =
            self.compile_conditional_branch(if_cmd, "if", prior_guaranteed_true)?;
        if !dead {
            branches.push((test, body));
        }
        #[cfg(feature = "ext-ihave")]
        if eval == ConstEval::IhaveTrue {
            prior_guaranteed_true = true;
        }
        #[cfg(not(feature = "ext-ihave"))]
        let _ = eval;

        let mut idx = start.saturating_add(1);
        let mut else_branch = None;

        while let Some(&next) = cmds.get(idx) {
            if next.name_eq_ignore_ascii_case("elsif") {
                self.count_ast_ident(&next.name)?;
                self.count_command(next.span)?;
                self.check_args_limits(&next.args, next.span)?;
                if !dead && self.policy.is_command_forbidden("elsif") {
                    return Err(compile_err(
                        CompileErrorKind::ForbiddenCommand,
                        next.span,
                        Some("elsif"),
                    ));
                }
                let (test, body, eval) =
                    self.compile_conditional_branch(next, "elsif", prior_guaranteed_true)?;
                if !prior_guaranteed_true {
                    branches.push((test, body));
                }
                #[cfg(feature = "ext-ihave")]
                if eval == ConstEval::IhaveTrue {
                    prior_guaranteed_true = true;
                }
                #[cfg(not(feature = "ext-ihave"))]
                let _ = eval;
                idx = idx.saturating_add(1);
            } else if next.name_eq_ignore_ascii_case("else") {
                self.count_ast_ident(&next.name)?;
                self.count_command(next.span)?;
                self.check_args_limits(&next.args, next.span)?;
                if !dead && self.policy.is_command_forbidden("else") {
                    return Err(compile_err(
                        CompileErrorKind::ForbiddenCommand,
                        next.span,
                        Some("else"),
                    ));
                }
                if !dead && (!next.args.is_empty() || next.test_arg.is_some()) {
                    return Err(compile_err(
                        CompileErrorKind::InvalidArguments,
                        next.span,
                        Some("else"),
                    ));
                }
                if dead {
                    if let Some(ref ta) = next.test_arg {
                        self.check_dead_test_arg_limits(ta)?;
                    }
                }
                let Some(ref block) = next.block else {
                    if dead {
                        idx = idx.saturating_add(1);
                        break;
                    }
                    return Err(compile_err(
                        CompileErrorKind::InvalidArguments,
                        next.span,
                        Some("else"),
                    ));
                };
                let body = self.compile_block(block, prior_guaranteed_true)?;
                if !prior_guaranteed_true {
                    else_branch = Some(body);
                }
                idx = idx.saturating_add(1);
                break;
            } else {
                break;
            }
        }

        Ok((
            IrCommand::If {
                branches,
                else_branch,
            },
            idx.saturating_sub(start),
        ))
    }

    fn compile_conditional_branch(
        &mut self,
        cmd: &Command,
        name: &str,
        dead: bool,
    ) -> Result<(IrTest, Vec<IrCommand>, ConstEval), CompileError> {
        if dead {
            if let Some(ref ta) = cmd.test_arg {
                self.check_dead_test_arg_limits(ta)?;
            }
            if let Some(ref block) = cmd.block {
                let _ = self.compile_block(block, true)?;
            }
            return Ok((
                IrTest::False { span: cmd.span },
                Vec::new(),
                ConstEval::Dynamic,
            ));
        }

        if !cmd.args.is_empty() {
            return Err(compile_err(
                CompileErrorKind::InvalidArguments,
                cmd.span,
                Some(name),
            ));
        }
        let Some(TestArg::Single(ref test)) = cmd.test_arg else {
            return Err(compile_err(
                CompileErrorKind::InvalidArguments,
                cmd.span,
                Some(name),
            ));
        };
        let Some(ref block) = cmd.block else {
            return Err(compile_err(
                CompileErrorKind::InvalidArguments,
                cmd.span,
                Some(name),
            ));
        };

        let (ir_test, eval, _proven) = self.compile_test_inner(test, false)?;
        #[cfg(feature = "ext-ihave")]
        let body_dead = eval == ConstEval::IhaveFalse;
        #[cfg(not(feature = "ext-ihave"))]
        let body_dead = false;

        let ir_body = self.compile_block(block, body_dead)?;

        Ok((ir_test, ir_body, eval))
    }

    fn compile_fileinto(&self, cmd: &Command) -> Result<IrCommand, CompileError> {
        if !self.is_builtin_required("fileinto") {
            return Err(compile_err(
                CompileErrorKind::CapabilityNotRequired,
                cmd.span,
                Some("fileinto"),
            ));
        }
        let (copy, lit) = self.parse_delivery_args(cmd, "fileinto")?;
        let mailbox = decode_utf8(lit, self.has_encoded_char)?;
        #[cfg(feature = "ext-variables")]
        let is_template = self.has_variables && mailbox.contains("${");
        #[cfg(not(feature = "ext-variables"))]
        let is_template = false;
        if !is_template && !is_valid_fileinto_mailbox(&mailbox) {
            return Err(compile_err(
                CompileErrorKind::InvalidArguments,
                lit.span,
                Some("fileinto"),
            ));
        }
        Ok(IrCommand::FileInto {
            mailbox,
            copy,
            span: cmd.span,
        })
    }

    fn compile_redirect(&self, cmd: &Command) -> Result<IrCommand, CompileError> {
        let (copy, lit) = self.parse_delivery_args(cmd, "redirect")?;
        let address = decode_utf8(lit, self.has_encoded_char)?;
        #[cfg(feature = "ext-variables")]
        let is_template = self.has_variables && address.contains("${");
        #[cfg(not(feature = "ext-variables"))]
        let is_template = false;
        if !is_template && !is_valid_redirect_addr_spec(&address) {
            return Err(compile_err(
                CompileErrorKind::InvalidArguments,
                lit.span,
                Some("redirect"),
            ));
        }
        Ok(IrCommand::Redirect {
            address,
            copy,
            span: cmd.span,
        })
    }

    fn parse_delivery_args<'a>(
        &self,
        cmd: &'a Command,
        name: &str,
    ) -> Result<(bool, &'a StringLiteral), CompileError> {
        if cmd.test_arg.is_some() || cmd.block.is_some() {
            return Err(compile_err(
                CompileErrorKind::InvalidArguments,
                cmd.span,
                Some(name),
            ));
        }

        #[cfg(feature = "ext-copy")]
        let mut seen_copy = false;
        #[cfg(not(feature = "ext-copy"))]
        let seen_copy = false;
        #[cfg(feature = "ext-copy")]
        let mut idx = 0usize;
        #[cfg(not(feature = "ext-copy"))]
        let idx = 0usize;

        #[cfg(feature = "ext-copy")]
        while let Some(Argument::Tag(tag)) = cmd.args.get(idx) {
            if tag.name.eq_ignore_ascii_case("copy") {
                validate_copy_tag(&mut seen_copy, self.is_builtin_required(CAPABILITY_COPY))
                    .map_err(|kind| compile_err(kind, tag.span, Some(CAPABILITY_COPY)))?;
                idx = idx.saturating_add(1);
                continue;
            }
            return Err(compile_err(
                CompileErrorKind::InvalidArguments,
                tag.span,
                Some(name),
            ));
        }

        #[cfg(not(feature = "ext-copy"))]
        if let Some(Argument::Tag(tag)) = cmd.args.get(idx) {
            return Err(compile_err(
                CompileErrorKind::InvalidArguments,
                tag.span,
                Some(name),
            ));
        }

        let rest = cmd.args.get(idx..).unwrap_or(&[]);
        if rest.len() != 1 {
            return Err(compile_err(
                CompileErrorKind::InvalidArguments,
                cmd.span,
                Some(name),
            ));
        }
        let Some(Argument::String(lit)) = rest.first() else {
            return Err(compile_err(
                CompileErrorKind::InvalidArguments,
                cmd.span,
                Some(name),
            ));
        };
        Ok((seen_copy, lit))
    }

    #[cfg(feature = "ext-variables")]
    fn compile_set(&self, cmd: &Command) -> Result<IrCommand, CompileError> {
        if !self.is_builtin_required(CAPABILITY_VARIABLES) {
            return Err(compile_err(
                CompileErrorKind::CapabilityNotRequired,
                cmd.span,
                Some(CAPABILITY_VARIABLES),
            ));
        }
        if cmd.test_arg.is_some() || cmd.block.is_some() {
            return Err(compile_err(
                CompileErrorKind::InvalidArguments,
                cmd.span,
                Some("set"),
            ));
        }

        let mut raw_mods = Vec::new();
        let mut idx = 0usize;
        #[cfg_attr(not(feature = "ext-copy"), allow(clippy::never_loop))]
        while let Some(Argument::Tag(tag)) = cmd.args.get(idx) {
            let Some(m) = Modifier::from_tag(&tag.name) else {
                return Err(compile_err(
                    CompileErrorKind::InvalidVariableModifier,
                    tag.span,
                    Some(&tag.name),
                ));
            };
            raw_mods.push((m, tag.span));
            idx = idx.saturating_add(1);
        }

        let mods_only: Vec<Modifier> = raw_mods.iter().map(|&(m, _)| m).collect();
        let modifiers = validate_modifiers(&mods_only, self.is_builtin_required("regex"))
            .map_err(|kind| compile_err(kind, cmd.span, Some("set")))?;

        let positional = cmd.args.get(idx..).unwrap_or(&[]);
        if positional.len() != 2 {
            return Err(compile_err(
                CompileErrorKind::InvalidArguments,
                cmd.span,
                Some("set"),
            ));
        }
        let (Some(Argument::String(name_lit)), Some(Argument::String(val_lit))) =
            (positional.first(), positional.get(1))
        else {
            return Err(compile_err(
                CompileErrorKind::InvalidArguments,
                cmd.span,
                Some("set"),
            ));
        };

        let raw_name = decode_utf8(name_lit, self.has_encoded_char)?;
        let name = validate_variable_name(&raw_name)
            .map_err(|kind| compile_err(kind, name_lit.span, Some(&raw_name)))?;
        let value = decode_utf8(val_lit, self.has_encoded_char)?;

        Ok(IrCommand::Set {
            name,
            value,
            modifiers,
            span: cmd.span,
        })
    }

    #[cfg(feature = "ext-ihave")]
    fn compile_error_cmd(&self, cmd: &Command) -> Result<IrCommand, CompileError> {
        if !self.is_builtin_required(CAPABILITY_IHAVE) {
            return Err(compile_err(
                CompileErrorKind::CapabilityNotRequired,
                cmd.span,
                Some(CAPABILITY_IHAVE),
            ));
        }
        if cmd.test_arg.is_some() || cmd.block.is_some() || cmd.args.len() != 1 {
            return Err(compile_err(
                CompileErrorKind::InvalidArguments,
                cmd.span,
                Some("error"),
            ));
        }
        let Some(Argument::String(lit)) = cmd.args.first() else {
            return Err(compile_err(
                CompileErrorKind::InvalidArguments,
                cmd.span,
                Some("error"),
            ));
        };
        let message = decode_utf8(lit, self.has_encoded_char)?;
        Ok(IrCommand::Error {
            message,
            span: cmd.span,
        })
    }

    fn compile_test_inner(
        &mut self,
        test: &Test,
        dead: bool,
    ) -> Result<(IrTest, ConstEval, Vec<String>), CompileError> {
        self.enter_depth(test.span)?;
        let res = self.compile_test_body(test, dead);
        self.exit_depth();
        res
    }

    fn compile_test_body(
        &mut self,
        test: &Test,
        dead: bool,
    ) -> Result<(IrTest, ConstEval, Vec<String>), CompileError> {
        self.count_ast_ident(&test.name)?;
        self.check_args_limits(&test.args, test.span)?;

        if dead {
            if let Some(ref ta) = test.test_arg {
                self.check_dead_test_arg_limits(ta)?;
            }
            return Ok((
                IrTest::False { span: test.span },
                ConstEval::Dynamic,
                Vec::new(),
            ));
        }

        let name_lower = test.name.text.to_ascii_lowercase();
        if self.policy.is_test_forbidden(&name_lower) {
            return Err(compile_err(
                CompileErrorKind::ForbiddenTest,
                test.span,
                Some(&name_lower),
            ));
        }

        match name_lower.as_str() {
            "true" => {
                require_empty_test(test, "true")?;
                Ok((
                    IrTest::True { span: test.span },
                    ConstEval::Dynamic,
                    Vec::new(),
                ))
            }
            "false" => {
                require_empty_test(test, "false")?;
                Ok((
                    IrTest::False { span: test.span },
                    ConstEval::Dynamic,
                    Vec::new(),
                ))
            }
            "not" => {
                if !test.args.is_empty() {
                    return Err(compile_err(
                        CompileErrorKind::InvalidArguments,
                        test.span,
                        Some("not"),
                    ));
                }
                let Some(TestArg::Single(ref inner)) = test.test_arg else {
                    return Err(compile_err(
                        CompileErrorKind::InvalidArguments,
                        test.span,
                        Some("not"),
                    ));
                };
                let (ir_inner, inner_eval, _inner_proven) =
                    self.compile_test_inner(inner, false)?;
                #[cfg(feature = "ext-ihave")]
                let eval = match inner_eval {
                    ConstEval::IhaveTrue => ConstEval::IhaveFalse,
                    ConstEval::IhaveFalse => ConstEval::IhaveTrue,
                    ConstEval::Dynamic => ConstEval::Dynamic,
                };
                #[cfg(not(feature = "ext-ihave"))]
                let eval = inner_eval;
                Ok((
                    IrTest::Not {
                        inner: Box::new(ir_inner),
                        span: test.span,
                    },
                    eval,
                    Vec::new(),
                ))
            }
            "allof" => self.compile_allof(test),
            "anyof" => self.compile_anyof(test),
            "exists" => Ok((self.compile_exists(test)?, ConstEval::Dynamic, Vec::new())),
            "size" => Ok((self.compile_size(test)?, ConstEval::Dynamic, Vec::new())),
            "header" => Ok((self.compile_header(test)?, ConstEval::Dynamic, Vec::new())),
            "address" => Ok((self.compile_address(test)?, ConstEval::Dynamic, Vec::new())),
            "envelope" => Ok((self.compile_envelope(test)?, ConstEval::Dynamic, Vec::new())),
            #[cfg(feature = "ext-ihave")]
            "ihave" => self.compile_ihave(test),
            #[cfg(feature = "ext-variables")]
            "string" => Ok((
                self.compile_string_test(test)?,
                ConstEval::Dynamic,
                Vec::new(),
            )),
            #[cfg(feature = "ext-body")]
            "body" => Ok((self.compile_body(test)?, ConstEval::Dynamic, Vec::new())),
            #[cfg(feature = "ext-spam-virus")]
            "spamtest" => Ok((self.compile_spamtest(test)?, ConstEval::Dynamic, Vec::new())),
            #[cfg(feature = "ext-spam-virus")]
            "virustest" => Ok((
                self.compile_virustest(test)?,
                ConstEval::Dynamic,
                Vec::new(),
            )),
            #[cfg(feature = "ext-date")]
            "date" => Ok((self.compile_date(test)?, ConstEval::Dynamic, Vec::new())),
            #[cfg(feature = "ext-date")]
            "currentdate" => Ok((
                self.compile_currentdate(test)?,
                ConstEval::Dynamic,
                Vec::new(),
            )),
            _ => {
                if let Some(entry) = self.policy.custom_test(&name_lower) {
                    if let Some(ref cap) = entry.capability {
                        if !self.is_required(cap) {
                            return Err(compile_err(
                                CompileErrorKind::CapabilityNotRequired,
                                test.span,
                                Some(cap),
                            ));
                        }
                    }
                    if test.test_arg.is_some() {
                        return Err(compile_err(
                            CompileErrorKind::InvalidArguments,
                            test.span,
                            Some(&name_lower),
                        ));
                    }
                    let decoded_ast_args = self.decode_ast_args(&test.args)?;
                    if let Err(err) = entry.handler.validate(&decoded_ast_args) {
                        return Err(compile_err(
                            CompileErrorKind::InvalidCustomExtension,
                            test.span,
                            Some(err.code),
                        ));
                    }
                    let args = ast_args_to_custom_args(decoded_ast_args);
                    Ok((
                        IrTest::Custom {
                            args,
                            handler: CustomTestHandle(Arc::clone(&entry.handler)),
                            span: test.span,
                        },
                        ConstEval::Dynamic,
                        Vec::new(),
                    ))
                } else {
                    Err(compile_err(
                        CompileErrorKind::UnknownTest,
                        test.span,
                        Some(&name_lower),
                    ))
                }
            }
        }
    }

    fn compile_allof(
        &mut self,
        test: &Test,
    ) -> Result<(IrTest, ConstEval, Vec<String>), CompileError> {
        if !test.args.is_empty() {
            return Err(compile_err(
                CompileErrorKind::InvalidArguments,
                test.span,
                Some("allof"),
            ));
        }
        let Some(TestArg::List {
            ref items,
            span: list_span,
        }) = test.test_arg
        else {
            return Err(compile_err(
                CompileErrorKind::InvalidArguments,
                test.span,
                Some("allof"),
            ));
        };
        self.check_test_list_len(items, list_span)?;

        let mut compiled = Vec::with_capacity(items.len());
        #[cfg_attr(not(feature = "ext-ihave"), allow(unused_mut))]
        let mut short_circuited_false = false;
        let mut all_ihave_true = true;

        for item in items {
            if short_circuited_false {
                let _ = self.compile_test_inner(item, true)?;
                continue;
            }
            let (ir, eval, _item_proven) = self.compile_test_inner(item, false)?;

            #[cfg(feature = "ext-ihave")]
            match eval {
                ConstEval::IhaveFalse => {
                    short_circuited_false = true;
                    all_ihave_true = false;
                    if !compiled.is_empty() {
                        compiled.push(IrTest::False { span: item.span });
                    }
                    continue;
                }
                ConstEval::IhaveTrue => {}
                ConstEval::Dynamic => {
                    all_ihave_true = false;
                }
            }
            #[cfg(not(feature = "ext-ihave"))]
            {
                let _ = eval;
                all_ihave_true = false;
            }
            compiled.push(ir);
        }

        #[cfg(feature = "ext-ihave")]
        if short_circuited_false {
            let out_test = if compiled.is_empty() {
                IrTest::False { span: test.span }
            } else {
                IrTest::AllOf {
                    tests: compiled,
                    span: test.span,
                }
            };
            return Ok((out_test, ConstEval::IhaveFalse, Vec::new()));
        }
        #[cfg(feature = "ext-ihave")]
        if all_ihave_true && !items.is_empty() {
            return Ok((
                IrTest::True { span: test.span },
                ConstEval::IhaveTrue,
                Vec::new(),
            ));
        }
        #[cfg(not(feature = "ext-ihave"))]
        let _ = (short_circuited_false, all_ihave_true);

        Ok((
            IrTest::AllOf {
                tests: compiled,
                span: test.span,
            },
            ConstEval::Dynamic,
            Vec::new(),
        ))
    }

    fn compile_anyof(
        &mut self,
        test: &Test,
    ) -> Result<(IrTest, ConstEval, Vec<String>), CompileError> {
        if !test.args.is_empty() {
            return Err(compile_err(
                CompileErrorKind::InvalidArguments,
                test.span,
                Some("anyof"),
            ));
        }
        let Some(TestArg::List {
            ref items,
            span: list_span,
        }) = test.test_arg
        else {
            return Err(compile_err(
                CompileErrorKind::InvalidArguments,
                test.span,
                Some("anyof"),
            ));
        };
        self.check_test_list_len(items, list_span)?;

        let mut compiled = Vec::with_capacity(items.len());
        #[cfg_attr(not(feature = "ext-ihave"), allow(unused_mut))]
        let mut short_circuited_true = false;
        let mut all_ihave_false = !items.is_empty();

        for item in items {
            if short_circuited_true {
                let _ = self.compile_test_inner(item, true)?;
                continue;
            }
            let (ir, eval, _item_proven) = self.compile_test_inner(item, false)?;
            #[cfg(feature = "ext-ihave")]
            match eval {
                ConstEval::IhaveTrue => {
                    short_circuited_true = true;
                    all_ihave_false = false;
                    if !compiled.is_empty() {
                        compiled.push(IrTest::True { span: item.span });
                    }
                    continue;
                }
                ConstEval::IhaveFalse => {}
                ConstEval::Dynamic => {
                    all_ihave_false = false;
                }
            }
            #[cfg(not(feature = "ext-ihave"))]
            {
                let _ = eval;
                all_ihave_false = false;
            }
            compiled.push(ir);
        }

        #[cfg(feature = "ext-ihave")]
        if short_circuited_true {
            let out_test = if compiled.is_empty() {
                IrTest::True { span: test.span }
            } else {
                IrTest::AnyOf {
                    tests: compiled,
                    span: test.span,
                }
            };
            return Ok((out_test, ConstEval::IhaveTrue, Vec::new()));
        }
        #[cfg(feature = "ext-ihave")]
        if all_ihave_false {
            return Ok((
                IrTest::False { span: test.span },
                ConstEval::IhaveFalse,
                Vec::new(),
            ));
        }
        #[cfg(not(feature = "ext-ihave"))]
        let _ = (short_circuited_true, all_ihave_false);

        Ok((
            IrTest::AnyOf {
                tests: compiled,
                span: test.span,
            },
            ConstEval::Dynamic,
            Vec::new(),
        ))
    }

    #[cfg(feature = "ext-ihave")]
    fn compile_ihave(
        &mut self,
        test: &Test,
    ) -> Result<(IrTest, ConstEval, Vec<String>), CompileError> {
        if !self.is_builtin_required(CAPABILITY_IHAVE) {
            return Err(compile_err(
                CompileErrorKind::CapabilityNotRequired,
                test.span,
                Some(CAPABILITY_IHAVE),
            ));
        }
        if test.test_arg.is_some() || test.args.len() != 1 {
            return Err(compile_err(
                CompileErrorKind::InvalidArguments,
                test.span,
                Some("ihave"),
            ));
        }
        let Some(arg) = test.args.first() else {
            return Err(compile_err(
                CompileErrorKind::InvalidArguments,
                test.span,
                Some("ihave"),
            ));
        };
        let caps = self.decode_string_list_utf8(arg, "ihave")?;
        let supported = eval_ihave(&caps, &Capabilities::minimal(), |cap| {
            self.policy.has_capability(cap)
        })
        .map_err(|kind| compile_err(kind, test.span, Some("ihave")))?;

        if supported {
            for cap in &caps {
                if self.proven_set.insert(cap.clone()) && !self.required_set.contains(cap) {
                    self.proven_list.push(cap.clone());
                }
            }
            Ok((IrTest::True { span: test.span }, ConstEval::IhaveTrue, caps))
        } else {
            Ok((
                IrTest::False { span: test.span },
                ConstEval::IhaveFalse,
                Vec::new(),
            ))
        }
    }

    fn compile_exists(&self, test: &Test) -> Result<IrTest, CompileError> {
        if test.test_arg.is_some() || test.args.len() != 1 {
            return Err(compile_err(
                CompileErrorKind::InvalidArguments,
                test.span,
                Some("exists"),
            ));
        }
        let Some(arg) = test.args.first() else {
            return Err(compile_err(
                CompileErrorKind::InvalidArguments,
                test.span,
                Some("exists"),
            ));
        };
        let headers = self.decode_string_list_utf8(arg, "exists")?;
        Ok(IrTest::Exists {
            headers,
            span: test.span,
        })
    }

    fn compile_size(&self, test: &Test) -> Result<IrTest, CompileError> {
        if test.test_arg.is_some() {
            return Err(compile_err(
                CompileErrorKind::InvalidArguments,
                test.span,
                Some("size"),
            ));
        }

        let mut kind: Option<SizeKind> = None;
        let mut limit: Option<u64> = None;

        for arg in &test.args {
            match arg {
                Argument::Tag(tag) => {
                    if limit.is_some() {
                        return Err(compile_err(
                            CompileErrorKind::InvalidArguments,
                            tag.span,
                            Some("size"),
                        ));
                    }
                    let next_kind = match tag.name.to_ascii_lowercase().as_str() {
                        "over" => SizeKind::Over,
                        "under" => SizeKind::Under,
                        _ => {
                            return Err(compile_err(
                                CompileErrorKind::InvalidArguments,
                                tag.span,
                                Some("size"),
                            ));
                        }
                    };
                    if kind.is_some() {
                        return Err(compile_err(
                            CompileErrorKind::ConflictingTags,
                            tag.span,
                            Some("size"),
                        ));
                    }
                    kind = Some(next_kind);
                }
                Argument::Number(num) => {
                    if limit.is_some() {
                        return Err(compile_err(
                            CompileErrorKind::InvalidArguments,
                            num.span,
                            Some("size"),
                        ));
                    }
                    limit = Some(num.value);
                }
                Argument::String(_) | Argument::StringList { .. } => {
                    return Err(compile_err(
                        CompileErrorKind::InvalidArguments,
                        arg_span(arg),
                        Some("size"),
                    ));
                }
            }
        }

        match (kind, limit) {
            (Some(kind), Some(limit)) => Ok(IrTest::Size {
                kind,
                limit,
                span: test.span,
            }),
            _ => Err(compile_err(
                CompileErrorKind::InvalidArguments,
                test.span,
                Some("size"),
            )),
        }
    }

    fn compile_header(&mut self, test: &Test) -> Result<IrTest, CompileError> {
        if test.test_arg.is_some() {
            return Err(compile_err(
                CompileErrorKind::InvalidArguments,
                test.span,
                Some("header"),
            ));
        }
        let parsed = self.parse_test_args(
            &test.args,
            TestTagOptions {
                allow_address_part: false,
                allow_subaddress: false,
                allow_relational: true,
                allow_regex: true,
                allow_index: true,
                allow_zone: false,
                allow_originalzone: false,
                allow_body_transform: false,
                allow_percent: false,
            },
            "header",
        )?;
        if parsed.positional.len() != 2 {
            return Err(compile_err(
                CompileErrorKind::InvalidArguments,
                test.span,
                Some("header"),
            ));
        }
        let (Some(hdr_arg), Some(key_arg)) = (parsed.positional.first(), parsed.positional.get(1))
        else {
            return Err(compile_err(
                CompileErrorKind::InvalidArguments,
                test.span,
                Some("header"),
            ));
        };
        let headers = self.decode_string_list_utf8(hdr_arg, "header")?;
        let keys = self.compile_keys(key_arg, parsed.comparator, &parsed.match_spec, "header")?;
        Ok(IrTest::Header {
            comparator: parsed.comparator,
            match_spec: parsed.match_spec,
            #[cfg(feature = "ext-date")]
            index: parsed.index,
            headers,
            keys,
            span: test.span,
        })
    }

    fn compile_address(&mut self, test: &Test) -> Result<IrTest, CompileError> {
        if test.test_arg.is_some() {
            return Err(compile_err(
                CompileErrorKind::InvalidArguments,
                test.span,
                Some("address"),
            ));
        }
        let parsed = self.parse_test_args(
            &test.args,
            TestTagOptions {
                allow_address_part: true,
                allow_subaddress: true,
                allow_relational: true,
                allow_regex: true,
                allow_index: true,
                allow_zone: false,
                allow_originalzone: false,
                allow_body_transform: false,
                allow_percent: false,
            },
            "address",
        )?;
        if parsed.positional.len() != 2 {
            return Err(compile_err(
                CompileErrorKind::InvalidArguments,
                test.span,
                Some("address"),
            ));
        }
        let (Some(hdr_arg), Some(key_arg)) = (parsed.positional.first(), parsed.positional.get(1))
        else {
            return Err(compile_err(
                CompileErrorKind::InvalidArguments,
                test.span,
                Some("address"),
            ));
        };
        let headers = self.decode_string_list_utf8(hdr_arg, "address")?;
        let keys = self.compile_keys(key_arg, parsed.comparator, &parsed.match_spec, "address")?;
        Ok(IrTest::Address {
            part: parsed.address_part.unwrap_or(AddressPart::All),
            comparator: parsed.comparator,
            match_spec: parsed.match_spec,
            #[cfg(feature = "ext-date")]
            index: parsed.index,
            headers,
            keys,
            span: test.span,
        })
    }

    fn compile_envelope(&mut self, test: &Test) -> Result<IrTest, CompileError> {
        if !self.is_builtin_required("envelope") {
            return Err(compile_err(
                CompileErrorKind::CapabilityNotRequired,
                test.span,
                Some("envelope"),
            ));
        }
        if test.test_arg.is_some() {
            return Err(compile_err(
                CompileErrorKind::InvalidArguments,
                test.span,
                Some("envelope"),
            ));
        }
        let parsed = self.parse_test_args(
            &test.args,
            TestTagOptions {
                allow_address_part: true,
                allow_subaddress: true,
                allow_relational: true,
                allow_regex: true,
                allow_index: false,
                allow_zone: false,
                allow_originalzone: false,
                allow_body_transform: false,
                allow_percent: false,
            },
            "envelope",
        )?;
        if parsed.positional.len() != 2 {
            return Err(compile_err(
                CompileErrorKind::InvalidArguments,
                test.span,
                Some("envelope"),
            ));
        }
        let (Some(part_arg), Some(key_arg)) = (parsed.positional.first(), parsed.positional.get(1))
        else {
            return Err(compile_err(
                CompileErrorKind::InvalidArguments,
                test.span,
                Some("envelope"),
            ));
        };
        let envelope_parts = self.decode_string_list_utf8(part_arg, "envelope")?;
        for env_part in &envelope_parts {
            #[cfg(feature = "ext-variables")]
            if self.has_variables && env_part.contains("${") {
                continue;
            }
            if !(env_part.eq_ignore_ascii_case("from") || env_part.eq_ignore_ascii_case("to")) {
                return Err(compile_err(
                    CompileErrorKind::InvalidArguments,
                    arg_span(part_arg),
                    Some("envelope"),
                ));
            }
        }
        let keys = self.compile_keys(key_arg, parsed.comparator, &parsed.match_spec, "envelope")?;
        Ok(IrTest::Envelope {
            part: parsed.address_part.unwrap_or(AddressPart::All),
            comparator: parsed.comparator,
            match_spec: parsed.match_spec,
            envelope_parts,
            keys,
            span: test.span,
        })
    }

    #[cfg(feature = "ext-variables")]
    fn compile_string_test(&mut self, test: &Test) -> Result<IrTest, CompileError> {
        if !self.is_builtin_required(CAPABILITY_VARIABLES) {
            return Err(compile_err(
                CompileErrorKind::CapabilityNotRequired,
                test.span,
                Some(CAPABILITY_VARIABLES),
            ));
        }
        if test.test_arg.is_some() {
            return Err(compile_err(
                CompileErrorKind::InvalidArguments,
                test.span,
                Some("string"),
            ));
        }
        let parsed = self.parse_test_args(
            &test.args,
            TestTagOptions {
                allow_address_part: false,
                allow_subaddress: false,
                allow_relational: true,
                allow_regex: true,
                allow_index: false,
                allow_zone: false,
                allow_originalzone: false,
                allow_body_transform: false,
                allow_percent: false,
            },
            "string",
        )?;
        if parsed.positional.len() != 2 {
            return Err(compile_err(
                CompileErrorKind::InvalidArguments,
                test.span,
                Some("string"),
            ));
        }
        let (Some(src_arg), Some(key_arg)) = (parsed.positional.first(), parsed.positional.get(1))
        else {
            return Err(compile_err(
                CompileErrorKind::InvalidArguments,
                test.span,
                Some("string"),
            ));
        };
        let sources = self.decode_string_list_utf8(src_arg, "string")?;
        let keys = self.compile_keys(key_arg, parsed.comparator, &parsed.match_spec, "string")?;
        Ok(IrTest::StringTest {
            comparator: parsed.comparator,
            match_spec: parsed.match_spec,
            sources,
            keys,
            span: test.span,
        })
    }

    #[cfg(feature = "ext-body")]
    fn compile_body(&mut self, test: &Test) -> Result<IrTest, CompileError> {
        if !self.is_builtin_required(CAPABILITY_BODY) {
            return Err(compile_err(
                CompileErrorKind::CapabilityNotRequired,
                test.span,
                Some(CAPABILITY_BODY),
            ));
        }
        if test.test_arg.is_some() {
            return Err(compile_err(
                CompileErrorKind::InvalidArguments,
                test.span,
                Some("body"),
            ));
        }
        let parsed = self.parse_test_args(
            &test.args,
            TestTagOptions {
                allow_address_part: false,
                allow_subaddress: false,
                allow_relational: true,
                allow_regex: true,
                allow_index: false,
                allow_zone: false,
                allow_originalzone: false,
                allow_body_transform: true,
                allow_percent: false,
            },
            "body",
        )?;
        if parsed.positional.len() != 1 {
            return Err(compile_err(
                CompileErrorKind::InvalidArguments,
                test.span,
                Some("body"),
            ));
        }
        let Some(key_arg) = parsed.positional.first() else {
            return Err(compile_err(
                CompileErrorKind::InvalidArguments,
                test.span,
                Some("body"),
            ));
        };
        let keys = self.compile_keys(key_arg, parsed.comparator, &parsed.match_spec, "body")?;
        let transform = match parsed.body_transform.unwrap_or(BodyTransform::Text) {
            BodyTransform::Raw => CompiledBodyTransform::Raw,
            BodyTransform::Content(pats) => CompiledBodyTransform::Content(pats),
            BodyTransform::Text => CompiledBodyTransform::Text,
        };
        Ok(IrTest::Body {
            comparator: parsed.comparator,
            match_spec: parsed.match_spec,
            transform,
            keys,
            span: test.span,
        })
    }

    #[cfg(feature = "ext-spam-virus")]
    fn compile_spamtest(&mut self, test: &Test) -> Result<IrTest, CompileError> {
        if !(self.is_builtin_required(CAPABILITY_SPAMTEST)
            || self.is_builtin_required(CAPABILITY_SPAMTESTPLUS))
        {
            return Err(compile_err(
                CompileErrorKind::CapabilityNotRequired,
                test.span,
                Some(CAPABILITY_SPAMTEST),
            ));
        }
        if test.test_arg.is_some() {
            return Err(compile_err(
                CompileErrorKind::InvalidArguments,
                test.span,
                Some("spamtest"),
            ));
        }
        let parsed = self.parse_test_args(
            &test.args,
            TestTagOptions {
                allow_address_part: false,
                allow_subaddress: false,
                allow_relational: true,
                allow_regex: true,
                allow_index: false,
                allow_zone: false,
                allow_originalzone: false,
                allow_body_transform: false,
                allow_percent: true,
            },
            "spamtest",
        )?;
        if parsed.positional.len() != 1 {
            return Err(compile_err(
                CompileErrorKind::InvalidArguments,
                test.span,
                Some("spamtest"),
            ));
        }
        let Some(key_arg) = parsed.positional.first() else {
            return Err(compile_err(
                CompileErrorKind::InvalidArguments,
                test.span,
                Some("spamtest"),
            ));
        };
        let keys = self.compile_keys(key_arg, parsed.comparator, &parsed.match_spec, "spamtest")?;
        Ok(IrTest::SpamTest {
            comparator: parsed.comparator,
            match_spec: parsed.match_spec,
            percent: parsed.percent,
            keys,
            span: test.span,
        })
    }

    #[cfg(feature = "ext-spam-virus")]
    fn compile_virustest(&mut self, test: &Test) -> Result<IrTest, CompileError> {
        if !self.is_builtin_required(CAPABILITY_VIRUSTEST) {
            return Err(compile_err(
                CompileErrorKind::CapabilityNotRequired,
                test.span,
                Some(CAPABILITY_VIRUSTEST),
            ));
        }
        if test.test_arg.is_some() {
            return Err(compile_err(
                CompileErrorKind::InvalidArguments,
                test.span,
                Some("virustest"),
            ));
        }
        let parsed = self.parse_test_args(
            &test.args,
            TestTagOptions {
                allow_address_part: false,
                allow_subaddress: false,
                allow_relational: true,
                allow_regex: true,
                allow_index: false,
                allow_zone: false,
                allow_originalzone: false,
                allow_body_transform: false,
                allow_percent: false,
            },
            "virustest",
        )?;
        if parsed.positional.len() != 1 {
            return Err(compile_err(
                CompileErrorKind::InvalidArguments,
                test.span,
                Some("virustest"),
            ));
        }
        let Some(key_arg) = parsed.positional.first() else {
            return Err(compile_err(
                CompileErrorKind::InvalidArguments,
                test.span,
                Some("virustest"),
            ));
        };
        let keys =
            self.compile_keys(key_arg, parsed.comparator, &parsed.match_spec, "virustest")?;
        Ok(IrTest::VirusTest {
            comparator: parsed.comparator,
            match_spec: parsed.match_spec,
            keys,
            span: test.span,
        })
    }

    #[cfg(feature = "ext-date")]
    fn compile_date(&mut self, test: &Test) -> Result<IrTest, CompileError> {
        if !self.is_builtin_required("date") {
            return Err(compile_err(
                CompileErrorKind::CapabilityNotRequired,
                test.span,
                Some("date"),
            ));
        }
        if test.test_arg.is_some() {
            return Err(compile_err(
                CompileErrorKind::InvalidArguments,
                test.span,
                Some("date"),
            ));
        }
        let parsed = self.parse_test_args(
            &test.args,
            TestTagOptions {
                allow_address_part: false,
                allow_subaddress: false,
                allow_relational: true,
                allow_regex: true,
                allow_index: true,
                allow_zone: true,
                allow_originalzone: true,
                allow_body_transform: false,
                allow_percent: false,
            },
            "date",
        )?;
        if parsed.positional.len() != 3 {
            return Err(compile_err(
                CompileErrorKind::InvalidArguments,
                test.span,
                Some("date"),
            ));
        }
        let (Some(Argument::String(hdr_lit)), Some(Argument::String(part_lit)), Some(key_arg)) = (
            parsed.positional.first(),
            parsed.positional.get(1),
            parsed.positional.get(2),
        ) else {
            return Err(compile_err(
                CompileErrorKind::InvalidArguments,
                test.span,
                Some("date"),
            ));
        };
        let header_name = decode_utf8(hdr_lit, self.has_encoded_char)?;
        let date_part = self.compile_date_part(part_lit)?;
        let keys = self.compile_keys(key_arg, parsed.comparator, &parsed.match_spec, "date")?;
        Ok(IrTest::Date {
            comparator: parsed.comparator,
            match_spec: parsed.match_spec,
            index: parsed.index,
            zone: parsed.zone.unwrap_or(CompiledZone::Mode(ZoneMode::Default)),
            header_name,
            date_part,
            keys,
            span: test.span,
        })
    }

    #[cfg(feature = "ext-date")]
    fn compile_currentdate(&mut self, test: &Test) -> Result<IrTest, CompileError> {
        if !self.is_builtin_required("date") {
            return Err(compile_err(
                CompileErrorKind::CapabilityNotRequired,
                test.span,
                Some("date"),
            ));
        }
        if test.test_arg.is_some() {
            return Err(compile_err(
                CompileErrorKind::InvalidArguments,
                test.span,
                Some("currentdate"),
            ));
        }
        let parsed = self.parse_test_args(
            &test.args,
            TestTagOptions {
                allow_address_part: false,
                allow_subaddress: false,
                allow_relational: true,
                allow_regex: true,
                allow_index: false,
                allow_zone: true,
                allow_originalzone: false,
                allow_body_transform: false,
                allow_percent: false,
            },
            "currentdate",
        )?;
        if parsed.positional.len() != 2 {
            return Err(compile_err(
                CompileErrorKind::InvalidArguments,
                test.span,
                Some("currentdate"),
            ));
        }
        let (Some(Argument::String(part_lit)), Some(key_arg)) =
            (parsed.positional.first(), parsed.positional.get(1))
        else {
            return Err(compile_err(
                CompileErrorKind::InvalidArguments,
                test.span,
                Some("currentdate"),
            ));
        };
        let date_part = self.compile_date_part(part_lit)?;
        let keys = self.compile_keys(
            key_arg,
            parsed.comparator,
            &parsed.match_spec,
            "currentdate",
        )?;
        Ok(IrTest::CurrentDate {
            comparator: parsed.comparator,
            match_spec: parsed.match_spec,
            zone: parsed.zone.unwrap_or(CompiledZone::Mode(ZoneMode::Default)),
            date_part,
            keys,
            span: test.span,
        })
    }

    #[cfg(feature = "ext-date")]
    fn compile_date_part(&self, lit: &StringLiteral) -> Result<CompiledDatePart, CompileError> {
        let s = decode_utf8(lit, self.has_encoded_char)?;
        #[cfg(feature = "ext-variables")]
        if self.has_variables && s.contains("${") {
            return Ok(CompiledDatePart::Dynamic(s));
        }
        let Some(part) = DatePart::parse(&s) else {
            return Err(compile_err(
                CompileErrorKind::InvalidArguments,
                lit.span,
                Some(&s),
            ));
        };
        Ok(CompiledDatePart::Static(part))
    }

    fn parse_test_args<'a>(
        &self,
        args: &'a [Argument],
        opts: TestTagOptions,
        context: &str,
    ) -> Result<ParsedTestArgs<'a>, CompileError> {
        let mut comparator: Option<ComparatorKind> = None;
        let mut match_spec: Option<MatchSpec> = None;
        let mut address_part: Option<AddressPart> = None;
        #[cfg(feature = "ext-date")]
        let mut index_num: Option<usize> = None;
        #[cfg(feature = "ext-date")]
        let mut index_last = false;
        #[cfg(feature = "ext-date")]
        let mut zone: Option<CompiledZone> = None;
        #[cfg(feature = "ext-body")]
        let mut body_transform: Option<BodyTransform> = None;
        #[cfg(feature = "ext-spam-virus")]
        let mut percent = false;

        let mut idx = 0usize;

        while let Some(arg) = args.get(idx) {
            let Argument::Tag(tag) = arg else {
                break;
            };
            let tag_lower = tag.name.to_ascii_lowercase();
            match tag_lower.as_str() {
                "is" => {
                    if match_spec.is_some() {
                        return Err(compile_err(
                            CompileErrorKind::ConflictingTags,
                            tag.span,
                            Some(context),
                        ));
                    }
                    match_spec = Some(MatchSpec::Core(MatchType::Is));
                    idx = idx.saturating_add(1);
                }
                "contains" => {
                    if match_spec.is_some() {
                        return Err(compile_err(
                            CompileErrorKind::ConflictingTags,
                            tag.span,
                            Some(context),
                        ));
                    }
                    match_spec = Some(MatchSpec::Core(MatchType::Contains));
                    idx = idx.saturating_add(1);
                }
                "matches" => {
                    if match_spec.is_some() {
                        return Err(compile_err(
                            CompileErrorKind::ConflictingTags,
                            tag.span,
                            Some(context),
                        ));
                    }
                    match_spec = Some(MatchSpec::Core(MatchType::Matches));
                    idx = idx.saturating_add(1);
                }
                #[cfg(feature = "ext-regex")]
                "regex" if opts.allow_regex => {
                    if !self.is_builtin_required(CAPABILITY_REGEX) {
                        return Err(compile_err(
                            CompileErrorKind::CapabilityNotRequired,
                            tag.span,
                            Some(CAPABILITY_REGEX),
                        ));
                    }
                    if match_spec.is_some() {
                        return Err(compile_err(
                            CompileErrorKind::ConflictingTags,
                            tag.span,
                            Some(context),
                        ));
                    }
                    match_spec = Some(MatchSpec::Regex);
                    idx = idx.saturating_add(1);
                }
                #[cfg(feature = "ext-relational")]
                "value" | "count" if opts.allow_relational => {
                    if !self.is_builtin_required(CAPABILITY_RELATIONAL) {
                        return Err(compile_err(
                            CompileErrorKind::CapabilityNotRequired,
                            tag.span,
                            Some(CAPABILITY_RELATIONAL),
                        ));
                    }
                    if match_spec.is_some() {
                        return Err(compile_err(
                            CompileErrorKind::ConflictingTags,
                            tag.span,
                            Some(context),
                        ));
                    }
                    let Some(Argument::String(op_lit)) = args.get(idx.saturating_add(1)) else {
                        return Err(compile_err(
                            CompileErrorKind::InvalidArguments,
                            tag.span,
                            Some(context),
                        ));
                    };
                    let op_str = decode_utf8(op_lit, self.has_encoded_char)?;
                    let Some(op) = RelationalOp::from_name(&op_str) else {
                        return Err(compile_err(
                            CompileErrorKind::InvalidArguments,
                            op_lit.span,
                            Some(&op_str),
                        ));
                    };
                    let rel = if tag_lower == "value" {
                        RelationalMatch::Value(op)
                    } else {
                        RelationalMatch::Count(op)
                    };
                    match_spec = Some(MatchSpec::Relational(rel));
                    idx = idx.saturating_add(2);
                }
                "comparator" => {
                    if comparator.is_some() {
                        return Err(compile_err(
                            CompileErrorKind::ConflictingTags,
                            tag.span,
                            Some(context),
                        ));
                    }
                    let Some(Argument::String(comp_lit)) = args.get(idx.saturating_add(1)) else {
                        return Err(compile_err(
                            CompileErrorKind::InvalidArguments,
                            tag.span,
                            Some(context),
                        ));
                    };
                    let comp_name = decode_utf8(comp_lit, self.has_encoded_char)?;
                    let Some(kind) = ComparatorKind::from_name(&comp_name) else {
                        return Err(compile_err(
                            CompileErrorKind::UnsupportedComparator,
                            comp_lit.span,
                            Some(&comp_name),
                        ));
                    };
                    if kind == ComparatorKind::AsciiNumeric
                        && !self.is_builtin_required("comparator-i;ascii-numeric")
                    {
                        return Err(compile_err(
                            CompileErrorKind::CapabilityNotRequired,
                            comp_lit.span,
                            Some("comparator-i;ascii-numeric"),
                        ));
                    }
                    comparator = Some(kind);
                    idx = idx.saturating_add(2);
                }
                "all" if opts.allow_address_part => {
                    if address_part.is_some() {
                        return Err(compile_err(
                            CompileErrorKind::ConflictingTags,
                            tag.span,
                            Some(context),
                        ));
                    }
                    address_part = Some(AddressPart::All);
                    idx = idx.saturating_add(1);
                }
                "localpart" if opts.allow_address_part => {
                    if address_part.is_some() {
                        return Err(compile_err(
                            CompileErrorKind::ConflictingTags,
                            tag.span,
                            Some(context),
                        ));
                    }
                    address_part = Some(AddressPart::Localpart);
                    idx = idx.saturating_add(1);
                }
                "domain" if opts.allow_address_part => {
                    if address_part.is_some() {
                        return Err(compile_err(
                            CompileErrorKind::ConflictingTags,
                            tag.span,
                            Some(context),
                        ));
                    }
                    address_part = Some(AddressPart::Domain);
                    idx = idx.saturating_add(1);
                }
                #[cfg(feature = "ext-subaddress")]
                "user" | "detail" if opts.allow_address_part && opts.allow_subaddress => {
                    if !self.is_builtin_required("subaddress") {
                        return Err(compile_err(
                            CompileErrorKind::CapabilityNotRequired,
                            tag.span,
                            Some("subaddress"),
                        ));
                    }
                    if address_part.is_some() {
                        return Err(compile_err(
                            CompileErrorKind::ConflictingTags,
                            tag.span,
                            Some(context),
                        ));
                    }
                    let sub_part = if tag_lower == "user" {
                        let _ = SubaddressPart::User;
                        AddressPart::User
                    } else {
                        let _ = SubaddressPart::Detail;
                        AddressPart::Detail
                    };
                    address_part = Some(sub_part);
                    idx = idx.saturating_add(1);
                }
                #[cfg(feature = "ext-date")]
                "index" if opts.allow_index => {
                    if !self.is_builtin_required("index") {
                        return Err(compile_err(
                            CompileErrorKind::CapabilityNotRequired,
                            tag.span,
                            Some("index"),
                        ));
                    }
                    if index_num.is_some() {
                        return Err(compile_err(
                            CompileErrorKind::ConflictingTags,
                            tag.span,
                            Some(context),
                        ));
                    }
                    let Some(Argument::Number(num)) = args.get(idx.saturating_add(1)) else {
                        return Err(compile_err(
                            CompileErrorKind::InvalidIndex,
                            tag.span,
                            Some(context),
                        ));
                    };
                    let max_idx = self.policy.limits().max_header_index as u64;
                    if num.value == 0 || num.value > max_idx {
                        return Err(compile_err(
                            CompileErrorKind::InvalidIndex,
                            num.span,
                            Some(context),
                        ));
                    }
                    let Ok(val_usize) = usize::try_from(num.value) else {
                        return Err(compile_err(
                            CompileErrorKind::InvalidIndex,
                            num.span,
                            Some(context),
                        ));
                    };
                    index_num = Some(val_usize);
                    idx = idx.saturating_add(2);
                }
                #[cfg(feature = "ext-date")]
                "last" if opts.allow_index => {
                    if !self.is_builtin_required("index") {
                        return Err(compile_err(
                            CompileErrorKind::CapabilityNotRequired,
                            tag.span,
                            Some("index"),
                        ));
                    }
                    if index_last {
                        return Err(compile_err(
                            CompileErrorKind::ConflictingTags,
                            tag.span,
                            Some(context),
                        ));
                    }
                    index_last = true;
                    idx = idx.saturating_add(1);
                }
                #[cfg(feature = "ext-date")]
                "zone" if opts.allow_zone => {
                    if zone.is_some() {
                        return Err(compile_err(
                            CompileErrorKind::ConflictingTags,
                            tag.span,
                            Some(context),
                        ));
                    }
                    let Some(Argument::String(zone_lit)) = args.get(idx.saturating_add(1)) else {
                        return Err(compile_err(
                            CompileErrorKind::InvalidArguments,
                            tag.span,
                            Some(context),
                        ));
                    };
                    let zone_str = decode_utf8(zone_lit, self.has_encoded_char)?;
                    #[cfg(feature = "ext-variables")]
                    let parsed_zone = if self.has_variables && zone_str.contains("${") {
                        CompiledZone::Dynamic(zone_str)
                    } else {
                        let Some((offset_minutes, minus_zero)) = parse_zone_arg(&zone_str) else {
                            return Err(compile_err(
                                CompileErrorKind::InvalidArguments,
                                zone_lit.span,
                                Some(&zone_str),
                            ));
                        };
                        CompiledZone::Mode(ZoneMode::Fixed {
                            offset_minutes,
                            minus_zero,
                        })
                    };
                    #[cfg(not(feature = "ext-variables"))]
                    let parsed_zone = {
                        let Some((offset_minutes, minus_zero)) = parse_zone_arg(&zone_str) else {
                            return Err(compile_err(
                                CompileErrorKind::InvalidArguments,
                                zone_lit.span,
                                Some(&zone_str),
                            ));
                        };
                        CompiledZone::Mode(ZoneMode::Fixed {
                            offset_minutes,
                            minus_zero,
                        })
                    };
                    zone = Some(parsed_zone);
                    idx = idx.saturating_add(2);
                }
                #[cfg(feature = "ext-date")]
                "originalzone" if opts.allow_originalzone => {
                    if zone.is_some() {
                        return Err(compile_err(
                            CompileErrorKind::ConflictingTags,
                            tag.span,
                            Some(context),
                        ));
                    }
                    zone = Some(CompiledZone::Mode(ZoneMode::Original));
                    idx = idx.saturating_add(1);
                }
                #[cfg(feature = "ext-body")]
                "raw" if opts.allow_body_transform => {
                    if body_transform.is_some() {
                        return Err(compile_err(
                            CompileErrorKind::ConflictingTags,
                            tag.span,
                            Some(context),
                        ));
                    }
                    body_transform = Some(BodyTransform::Raw);
                    idx = idx.saturating_add(1);
                }
                #[cfg(feature = "ext-body")]
                "text" if opts.allow_body_transform => {
                    if body_transform.is_some() {
                        return Err(compile_err(
                            CompileErrorKind::ConflictingTags,
                            tag.span,
                            Some(context),
                        ));
                    }
                    body_transform = Some(BodyTransform::Text);
                    idx = idx.saturating_add(1);
                }
                #[cfg(feature = "ext-body")]
                "content" if opts.allow_body_transform => {
                    if body_transform.is_some() {
                        return Err(compile_err(
                            CompileErrorKind::ConflictingTags,
                            tag.span,
                            Some(context),
                        ));
                    }
                    let Some(ct_arg) = args.get(idx.saturating_add(1)) else {
                        return Err(compile_err(
                            CompileErrorKind::InvalidArguments,
                            tag.span,
                            Some(context),
                        ));
                    };
                    let patterns = self.decode_string_list_utf8(ct_arg, context)?;
                    body_transform = Some(BodyTransform::Content(patterns));
                    idx = idx.saturating_add(2);
                }
                #[cfg(feature = "ext-spam-virus")]
                "percent" if opts.allow_percent => {
                    if !self.is_builtin_required(CAPABILITY_SPAMTESTPLUS) {
                        return Err(compile_err(
                            CompileErrorKind::CapabilityNotRequired,
                            tag.span,
                            Some(CAPABILITY_SPAMTESTPLUS),
                        ));
                    }
                    if percent {
                        return Err(compile_err(
                            CompileErrorKind::ConflictingTags,
                            tag.span,
                            Some(context),
                        ));
                    }
                    percent = true;
                    idx = idx.saturating_add(1);
                }
                _ => {
                    return Err(compile_err(
                        CompileErrorKind::InvalidArguments,
                        tag.span,
                        Some(context),
                    ));
                }
            }
        }

        let _ = (
            opts.allow_relational,
            opts.allow_regex,
            opts.allow_subaddress,
            opts.allow_index,
            opts.allow_zone,
            opts.allow_originalzone,
            opts.allow_body_transform,
            opts.allow_percent,
        );

        #[cfg(feature = "ext-date")]
        let index = match (index_num, index_last) {
            (Some(index), last) => Some(IndexSpec { index, last }),
            (None, true) => {
                return Err(compile_err(
                    CompileErrorKind::InvalidArguments,
                    args.first().map_or(Span::new(1, 1, 0, 0), arg_span),
                    Some(context),
                ));
            }
            (None, false) => None,
        };

        let comparator = comparator.unwrap_or(ComparatorKind::AsciiCasemap);
        let match_spec = match_spec.unwrap_or(MatchSpec::Core(MatchType::Is));

        match &match_spec {
            MatchSpec::Core(mt) => {
                if !comparator.supports_match_type(*mt) {
                    return Err(compile_err(
                        CompileErrorKind::InvalidArguments,
                        args.first().map_or(Span::new(1, 1, 0, 0), arg_span),
                        Some(context),
                    ));
                }
            }
            #[cfg(feature = "ext-relational")]
            MatchSpec::Relational(_) => {}
            #[cfg(feature = "ext-regex")]
            MatchSpec::Regex => {
                if comparator == ComparatorKind::AsciiNumeric {
                    return Err(compile_err(
                        CompileErrorKind::UnsupportedComparator,
                        args.first().map_or(Span::new(1, 1, 0, 0), arg_span),
                        Some(context),
                    ));
                }
            }
        }

        let positional = args.get(idx..).unwrap_or(&[]);
        if positional.iter().any(|a| matches!(a, Argument::Tag(_))) {
            return Err(compile_err(
                CompileErrorKind::InvalidArguments,
                positional.first().map_or(Span::new(1, 1, 0, 0), arg_span),
                Some(context),
            ));
        }

        Ok(ParsedTestArgs {
            comparator,
            match_spec,
            address_part,
            #[cfg(feature = "ext-date")]
            index,
            #[cfg(feature = "ext-date")]
            zone,
            #[cfg(feature = "ext-body")]
            body_transform,
            #[cfg(feature = "ext-spam-virus")]
            percent,
            positional,
        })
    }

    fn decode_string_list_utf8(
        &self,
        arg: &Argument,
        context: &str,
    ) -> Result<Vec<String>, CompileError> {
        match arg {
            Argument::String(lit) => Ok(vec![decode_utf8(lit, self.has_encoded_char)?]),
            Argument::StringList { items, .. } => {
                let mut out = Vec::with_capacity(items.len());
                for lit in items {
                    out.push(decode_utf8(lit, self.has_encoded_char)?);
                }
                Ok(out)
            }
            Argument::Tag(_) | Argument::Number(_) => Err(compile_err(
                CompileErrorKind::InvalidArguments,
                arg_span(arg),
                Some(context),
            )),
        }
    }

    fn compile_keys(
        &mut self,
        arg: &Argument,
        comparator: ComparatorKind,
        match_spec: &MatchSpec,
        context: &str,
    ) -> Result<Vec<CompiledKey>, CompileError> {
        let lits: Vec<&StringLiteral> = match arg {
            Argument::String(lit) => vec![lit],
            Argument::StringList { items, .. } => items.iter().collect(),
            Argument::Tag(_) | Argument::Number(_) => {
                return Err(compile_err(
                    CompileErrorKind::InvalidArguments,
                    arg_span(arg),
                    Some(context),
                ));
            }
        };

        let mut out = Vec::with_capacity(lits.len());
        let limits = self.policy.limits();

        for lit in lits {
            let bytes = decode_stage2(lit, self.has_encoded_char)?;

            #[cfg(feature = "ext-variables")]
            if self.has_variables && bytes.as_bytes().windows(2).any(|w| w == b"${") {
                out.push(CompiledKey::Template(bytes));
                continue;
            }

            if comparator == ComparatorKind::AsciiCasemap && bytes.as_str().is_none() {
                let reject_non_utf8 = match match_spec {
                    MatchSpec::Core(MatchType::Is | MatchType::Contains | MatchType::Matches) => {
                        true
                    }
                    #[cfg(feature = "ext-relational")]
                    MatchSpec::Relational(RelationalMatch::Value(_)) => true,
                    #[cfg(feature = "ext-relational")]
                    MatchSpec::Relational(RelationalMatch::Count(_)) => false,
                    #[cfg(feature = "ext-regex")]
                    MatchSpec::Regex => true,
                };
                if reject_non_utf8 {
                    return Err(compile_err(
                        CompileErrorKind::InvalidEncodedCharacter,
                        lit.span,
                        Some("non-utf8 key under i;ascii-casemap"),
                    ));
                }
            }

            match match_spec {
                MatchSpec::Core(MatchType::Matches) => {
                    if bytes.len() > limits.max_match_pattern_bytes {
                        return Err(compile_err(
                            CompileErrorKind::InvalidArguments,
                            lit.span,
                            Some("pattern exceeds max_match_pattern_bytes"),
                        ));
                    }
                    out.push(CompiledKey::Bytes(bytes));
                }
                #[cfg(feature = "ext-regex")]
                MatchSpec::Regex => {
                    let next_count = self.static_regex_count.saturating_add(1);
                    if next_count > limits.max_regexes {
                        return Err(compile_err(
                            CompileErrorKind::RegexLimitExceeded,
                            lit.span,
                            Some(context),
                        ));
                    }
                    self.static_regex_count = next_count;
                    let compiled = CompiledRegex::compile(bytes.as_bytes(), comparator, limits)
                        .map_err(|err| {
                            compile_err(err.to_compile_error_kind(), lit.span, Some(context))
                        })?;
                    out.push(CompiledKey::StaticRegex(compiled));
                }
                _ => {
                    out.push(CompiledKey::Bytes(bytes));
                }
            }
        }
        Ok(out)
    }

    fn decode_ast_args(&self, args: &[Argument]) -> Result<Vec<Argument>, CompileError> {
        let mut out = Vec::with_capacity(args.len());
        for arg in args {
            match arg {
                Argument::Tag(tag) => out.push(Argument::Tag(tag.clone())),
                Argument::Number(num) => out.push(Argument::Number(*num)),
                Argument::String(lit) => {
                    let value = decode_utf8(lit, self.has_encoded_char)?;
                    out.push(Argument::String(StringLiteral {
                        value,
                        kind: lit.kind,
                        span: lit.span,
                    }));
                }
                Argument::StringList { items, span } => {
                    let mut decoded_items = Vec::with_capacity(items.len());
                    for lit in items {
                        let value = decode_utf8(lit, self.has_encoded_char)?;
                        decoded_items.push(StringLiteral {
                            value,
                            kind: lit.kind,
                            span: lit.span,
                        });
                    }
                    out.push(Argument::StringList {
                        items: decoded_items,
                        span: *span,
                    });
                }
            }
        }
        Ok(out)
    }
}

fn ast_args_to_custom_args(args: Vec<Argument>) -> Vec<CustomArg> {
    let mut out = Vec::with_capacity(args.len());
    for arg in args {
        match arg {
            Argument::Tag(tag) => out.push(CustomArg::Tag(tag.name)),
            Argument::String(lit) => out.push(CustomArg::String(lit.value)),
            Argument::StringList { items, .. } => {
                out.push(CustomArg::StringList(
                    items.into_iter().map(|lit| lit.value).collect(),
                ));
            }
            Argument::Number(num) => out.push(CustomArg::Number(num.value)),
        }
    }
    out
}

struct TestTagOptions {
    allow_address_part: bool,
    allow_subaddress: bool,
    allow_relational: bool,
    allow_regex: bool,
    allow_index: bool,
    allow_zone: bool,
    allow_originalzone: bool,
    allow_body_transform: bool,
    allow_percent: bool,
}

struct ParsedTestArgs<'a> {
    comparator: ComparatorKind,
    match_spec: MatchSpec,
    address_part: Option<AddressPart>,
    #[cfg(feature = "ext-date")]
    index: Option<IndexSpec>,
    #[cfg(feature = "ext-date")]
    zone: Option<CompiledZone>,
    #[cfg(feature = "ext-body")]
    body_transform: Option<BodyTransform>,
    #[cfg(feature = "ext-spam-virus")]
    percent: bool,
    positional: &'a [Argument],
}

fn require_plain_command(cmd: &Command, name: &str) -> Result<(), CompileError> {
    if !cmd.args.is_empty() || cmd.test_arg.is_some() || cmd.block.is_some() {
        return Err(compile_err(
            CompileErrorKind::InvalidArguments,
            cmd.span,
            Some(name),
        ));
    }
    Ok(())
}

fn require_empty_test(test: &Test, name: &str) -> Result<(), CompileError> {
    if !test.args.is_empty() || test.test_arg.is_some() {
        return Err(compile_err(
            CompileErrorKind::InvalidArguments,
            test.span,
            Some(name),
        ));
    }
    Ok(())
}

fn arg_span(arg: &Argument) -> Span {
    match arg {
        Argument::Tag(t) => t.span,
        Argument::String(s) => s.span,
        Argument::StringList { span, .. } => *span,
        Argument::Number(n) => n.span,
    }
}

fn compile_err(kind: CompileErrorKind, span: Span, detail: Option<&str>) -> CompileError {
    CompileError {
        kind,
        span,
        detail: detail.map(truncate_detail),
    }
}

fn truncate_detail(s: &str) -> String {
    const MAX_DETAIL_BYTES: usize = 64;
    if s.len() <= MAX_DETAIL_BYTES {
        return s.to_owned();
    }
    let mut end = MAX_DETAIL_BYTES;
    while end > 0 && !s.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    s.get(..end).unwrap_or("").to_owned()
}

fn decode_utf8(lit: &StringLiteral, encoded_char: bool) -> Result<String, CompileError> {
    decode_stage2(lit, encoded_char)?.into_utf8().map_err(|_| {
        compile_err(
            CompileErrorKind::InvalidEncodedCharacter,
            lit.span,
            Some("raw non-utf8 octets in utf-8 context"),
        )
    })
}

/// Applies Stage-2 `encoded-character` expansion (RFC 5228 §2.4.2.4) when `encoded_char` is `true`.
pub(crate) fn decode_stage2(
    lit: &StringLiteral,
    encoded_char: bool,
) -> Result<SieveBytes, CompileError> {
    if !encoded_char || !lit.value.contains("${") {
        return Ok(SieveBytes::Utf8(lit.value.clone()));
    }

    let bytes = lit.value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0usize;

    while let Some(&b) = bytes.get(idx) {
        if b == b'$' && bytes.get(idx.saturating_add(1)) == Some(&b'{') {
            let content_start = idx.saturating_add(2);
            if let Some(after_open) = bytes.get(content_start..) {
                let prefix_len = if strip_ascii_prefix_ignore_case(after_open, b"hex:").is_some() {
                    Some(4usize)
                } else if strip_ascii_prefix_ignore_case(after_open, b"unicode:").is_some() {
                    Some(8usize)
                } else {
                    None
                };
                if let Some(plen) = prefix_len {
                    let mut p = content_start.saturating_add(plen);
                    while let Some(&ch) = bytes.get(p) {
                        if ch.is_ascii_hexdigit() || matches!(ch, b' ' | b'\t' | b'\r' | b'\n') {
                            p = p.saturating_add(1);
                        } else {
                            break;
                        }
                    }
                    if bytes.get(p) == Some(&b'}') {
                        if let Some(inner) = bytes.get(content_start..p) {
                            if try_decode_encoded_seq(inner, lit.span, &mut out)? {
                                idx = p.saturating_add(1);
                                continue;
                            }
                        }
                    }
                }
            }
        }
        out.push(b);
        idx = idx.saturating_add(1);
    }

    Ok(SieveBytes::from_vec(out))
}

fn try_decode_encoded_seq(
    inner: &[u8],
    span: Span,
    out: &mut Vec<u8>,
) -> Result<bool, CompileError> {
    if let Some(rest) = strip_ascii_prefix_ignore_case(inner, b"hex:") {
        let Some(tokens) = split_hex_tokens(rest) else {
            return Ok(false);
        };
        if tokens.is_empty() || tokens.iter().any(|t| t.is_empty() || t.len() > 2) {
            return Ok(false);
        }
        for tok in tokens {
            let byte = if tok.len() == 1 {
                let Some(&lo) = tok.first() else {
                    return Ok(false);
                };
                hex_val(lo)
            } else {
                let (Some(&hi), Some(&lo)) = (tok.first(), tok.get(1)) else {
                    return Ok(false);
                };
                (hex_val(hi) << 4) | hex_val(lo)
            };
            out.push(byte);
        }
        return Ok(true);
    }

    if let Some(rest) = strip_ascii_prefix_ignore_case(inner, b"unicode:") {
        let Some(tokens) = split_hex_tokens(rest) else {
            return Ok(false);
        };
        if tokens.is_empty() {
            return Ok(false);
        }
        for tok in tokens {
            let trimmed = trim_leading_zeros(tok);
            if trimmed.len() > 6 {
                return Err(compile_err(
                    CompileErrorKind::InvalidEncodedCharacter,
                    span,
                    Some("unicode scalar exceeds 0x10FFFF"),
                ));
            }
            let mut val: u32 = 0;
            for &digit in trimmed {
                val = (val << 4) | u32::from(hex_val(digit));
            }
            if (0xD800..=0xDFFF).contains(&val) || val > 0x10_FFFF {
                return Err(compile_err(
                    CompileErrorKind::InvalidEncodedCharacter,
                    span,
                    Some("invalid unicode scalar"),
                ));
            }
            let Some(ch) = char::from_u32(val) else {
                return Err(compile_err(
                    CompileErrorKind::InvalidEncodedCharacter,
                    span,
                    Some("invalid unicode scalar"),
                ));
            };
            let mut buf = [0u8; 4];
            out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
        }
        return Ok(true);
    }

    Ok(false)
}

fn strip_ascii_prefix_ignore_case<'a>(slice: &'a [u8], prefix: &[u8]) -> Option<&'a [u8]> {
    let head = slice.get(..prefix.len())?;
    if head.eq_ignore_ascii_case(prefix) {
        slice.get(prefix.len()..)
    } else {
        None
    }
}

fn split_hex_tokens(slice: &[u8]) -> Option<Vec<&[u8]>> {
    let mut tokens = Vec::new();
    let mut start: Option<usize> = None;

    for (idx, &b) in slice.iter().enumerate() {
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            if let Some(s) = start.take() {
                if let Some(tok) = slice.get(s..idx) {
                    tokens.push(tok);
                }
            }
        } else if b.is_ascii_hexdigit() {
            if start.is_none() {
                start = Some(idx);
            }
        } else {
            return None;
        }
    }

    if let Some(s) = start {
        if let Some(tok) = slice.get(s..) {
            tokens.push(tok);
        }
    }

    Some(tokens)
}

fn trim_leading_zeros(slice: &[u8]) -> &[u8] {
    match slice.iter().position(|&b| b != b'0') {
        Some(pos) => slice.get(pos..).unwrap_or(&[]),
        None => &[],
    }
}

fn hex_val(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::parse;
    use crate::policy::ParseLimits;

    const _: () = {
        fn assert_send_sync<T: Send + Sync>() {}
        let _ = assert_send_sync::<CompiledScript>;
    };

    #[test]
    fn encoded_character_rules() {
        let ast = parse(
            r#"
            require "encoded-character";
            if header :is "Subject" "\${hex:40}" { keep; }
            if header :is "Subject" "${UnICoDE:0000040}" { keep; }
            if header :is "Subject" "${hex:400}" { keep; }
            if header :is "Subject" "${Unicode:Cool}" { keep; }
            if header :is :comparator "i;octet" "X-Raw" "${hex:ff}" { keep; }
            "#,
            &ParseLimits::default(),
        )
        .expect("parse");
        let compiled = Compiler::new(Policy::default())
            .compile(&ast)
            .expect("compile");
        assert_eq!(compiled.required_capabilities(), &["encoded-character"]);
    }

    #[test]
    fn encoded_character_rejects_surrogate_and_overflow() {
        for bad in ["${unicode:D800}", "${unicode:DFFF}", "${unicode:110000}"] {
            let src = format!(
                r#"require "encoded-character"; if header :is "Subject" "{bad}" {{ keep; }}"#
            );
            let ast = parse(&src, &ParseLimits::default()).expect("parse");
            let err = Compiler::new(Policy::default())
                .compile(&ast)
                .expect_err("must reject invalid unicode scalar");
            assert_eq!(err.kind, CompileErrorKind::InvalidEncodedCharacter);
        }
    }

    #[test]
    fn compile_source_and_compile_enforce_policy_parse_limits() {
        // compile_source uses Policy::limits().parse directly.
        let tight_policy = Policy::default().with_limits(
            Limits::default().with_parse(ParseLimits::default().with_max_nesting_depth(1)),
        );
        let src_err = Compiler::new(tight_policy.clone())
            .compile_source("if true { if true { keep; } }")
            .expect_err("compile_source must enforce nesting depth");
        assert!(matches!(src_err, CompileSourceError::Parse(_)));

        // Direct Compiler::compile with a leniently parsed AST must ALSO enforce Policy::limits().parse.
        let deep_ast =
            parse("if true { if true { keep; } }", &ParseLimits::default()).expect("parse");
        let err = Compiler::new(tight_policy)
            .compile(&deep_ast)
            .expect_err("compile must enforce max_nesting_depth");
        assert_eq!(err.kind, CompileErrorKind::ParseLimitExceeded);

        // max_commands across require + if/elsif/else + blocks
        let cmd_policy = Policy::default()
            .with_limits(Limits::default().with_parse(ParseLimits::default().with_max_commands(3)));
        let cmd_ast = parse(
            r#"require "fileinto"; if true { keep; } else { discard; }"#,
            &ParseLimits::default(),
        )
        .expect("parse");
        let err = Compiler::new(cmd_policy)
            .compile(&cmd_ast)
            .expect_err("compile must enforce max_commands");
        assert_eq!(err.kind, CompileErrorKind::ParseLimitExceeded);

        // max_list_items for StringList and TestArg::List
        let list_policy = Policy::default().with_limits(
            Limits::default().with_parse(ParseLimits::default().with_max_list_items(2)),
        );
        let str_list_ast = parse(
            r#"if header :is "Subject" ["a", "b", "c"] { keep; }"#,
            &ParseLimits::default(),
        )
        .expect("parse");
        let err = Compiler::new(list_policy.clone())
            .compile(&str_list_ast)
            .expect_err("compile must enforce max_list_items on StringList");
        assert_eq!(err.kind, CompileErrorKind::ParseLimitExceeded);

        let test_list_ast = parse(
            "if allof (true, false, true) { keep; }",
            &ParseLimits::default(),
        )
        .expect("parse");
        let err = Compiler::new(list_policy)
            .compile(&test_list_ast)
            .expect_err("compile must enforce max_list_items on TestArg::List");
        assert_eq!(err.kind, CompileErrorKind::ParseLimitExceeded);

        // max_string_bytes
        let str_policy = Policy::default().with_limits(
            Limits::default().with_parse(ParseLimits::default().with_max_string_bytes(3)),
        );
        let str_ast = parse(
            r#"if header :is "Subj" "abcd" { keep; }"#,
            &ParseLimits::default(),
        )
        .expect("parse");
        let err = Compiler::new(str_policy)
            .compile(&str_ast)
            .expect_err("compile must enforce max_string_bytes");
        assert_eq!(err.kind, CompileErrorKind::ParseLimitExceeded);

        // max_script_bytes
        let bytes_policy = Policy::default().with_limits(
            Limits::default().with_parse(ParseLimits::default().with_max_script_bytes(4)),
        );
        let bytes_ast = parse("keep;", &ParseLimits::default()).expect("parse");
        let err = Compiler::new(bytes_policy)
            .compile(&bytes_ast)
            .expect_err("compile must enforce max_script_bytes");
        assert_eq!(err.kind, CompileErrorKind::ParseLimitExceeded);
    }

    #[test]
    fn custom_extensions_receive_stage2_decoded_ast_args_in_validate() {
        use crate::ast;
        use crate::traits::{ActionError, ActionSink, EvalContext};

        struct ExpectDecodedTest;
        impl CustomTest for ExpectDecodedTest {
            fn name(&self) -> &str {
                "x_decoded_test"
            }

            fn validate(&self, args: &[ast::Argument]) -> Result<(), ActionError> {
                match args {
                    [
                        ast::Argument::String(s),
                        ast::Argument::StringList { items, .. },
                    ] if s.value == "@" && items.len() == 1 && items[0].value == "Hi" => Ok(()),
                    _ => Err(ActionError::new("not_decoded")),
                }
            }

            fn evaluate(
                &self,
                _ctx: &EvalContext<'_>,
                _args: &[CustomArg],
            ) -> Result<bool, ActionError> {
                Ok(true)
            }
        }

        struct ExpectDecodedAction;
        impl CustomAction for ExpectDecodedAction {
            fn name(&self) -> &str {
                "x_decoded_act"
            }

            fn cancels_implicit_keep(&self, _args: &[CustomArg]) -> bool {
                false
            }

            fn validate(&self, args: &[ast::Argument]) -> Result<(), ActionError> {
                match args {
                    [ast::Argument::Tag(t), ast::Argument::String(s)]
                        if t.name == "tag" && s.value == "@" =>
                    {
                        Ok(())
                    }
                    _ => Err(ActionError::new("not_decoded")),
                }
            }

            fn execute(
                &self,
                _ctx: &EvalContext<'_>,
                _args: &[CustomArg],
                _sink: &mut dyn ActionSink,
            ) -> Result<(), ActionError> {
                Ok(())
            }
        }

        let policy = Policy::default()
            .register_custom_test(None, ExpectDecodedTest)
            .register_custom_action(None, ExpectDecodedAction);

        let compiled = Compiler::new(policy.clone())
            .compile_source(
                r#"
                require "encoded-character";
                if x_decoded_test "${hex:40}" ["${hex:48 69}"] {
                    x_decoded_act :tag "${unicode:40}";
                }
                "#,
            )
            .expect("validate should see Stage-2 decoded strings");
        assert_eq!(compiled.required_capabilities(), &["encoded-character"]);

        // Invalid encoded-character fails BEFORE CustomTest::validate or CustomAction::validate.
        let err_bad = Compiler::new(policy)
            .compile_source(
                r#"
                require "encoded-character";
                if x_decoded_test "${unicode:D800}" ["ok"] { keep; }
                "#,
            )
            .expect_err("must reject invalid unicode before validate");
        assert!(matches!(
            err_bad,
            CompileSourceError::Compile(CompileError {
                kind: CompileErrorKind::InvalidEncodedCharacter,
                ..
            })
        ));
    }

    #[test]
    fn static_redirect_and_fileinto_validation() {
        for valid_redir in [
            r#"redirect "alice@example.com";"#,
            r#"redirect "alice+sieve@sub.example.org";"#,
            r#"redirect "postmaster@[192.0.2.1]";"#,
            r#"redirect "\"a@b\"@example.com";"#,
        ] {
            Compiler::new(Policy::default())
                .compile_source(valid_redir)
                .expect("valid redirect addr-spec");
        }

        for bad_redir in [
            r#"redirect "";"#,
            r#"redirect "alice";"#,
            r#"redirect "@example.com";"#,
            r#"redirect "alice@";"#,
            r#"redirect "a@b@example.com";"#,
            r#"redirect "<alice@example.com>";"#,
            r#"redirect "Alice <alice@example.com>";"#,
            r#"redirect "alice@example.com, bob@example.com";"#,
            r#"redirect "alice@example.com; bob@example.com";"#,
            r#"redirect "alice@example.com bob@example.com";"#,
            r#"require "encoded-character"; redirect "alice@example.com${hex:0d 0a}Bcc: evil@x.com";"#,
            r#"require "encoded-character"; redirect "alice@example.com${hex:00}";"#,
        ] {
            let err = Compiler::new(Policy::default())
                .compile_source(bad_redir)
                .expect_err("invalid static redirect must fail compile");
            assert!(
                matches!(
                    err,
                    CompileSourceError::Compile(CompileError {
                        kind: CompileErrorKind::InvalidArguments,
                        ..
                    })
                ),
                "unexpected error for {bad_redir}: {err:?}"
            );
        }

        for bad_fileinto in [
            r#"require ["encoded-character", "fileinto"]; fileinto "A${hex:00}B";"#,
            r#"require ["encoded-character", "fileinto"]; fileinto "A${hex:0d}B";"#,
            r#"require ["encoded-character", "fileinto"]; fileinto "A${hex:0a}B";"#,
        ] {
            let err = Compiler::new(Policy::default())
                .compile_source(bad_fileinto)
                .expect_err("invalid static fileinto must fail compile");
            assert!(matches!(
                err,
                CompileSourceError::Compile(CompileError {
                    kind: CompileErrorKind::InvalidArguments,
                    ..
                })
            ));
        }

        #[cfg(feature = "ext-variables")]
        {
            Compiler::new(Policy::default())
                .compile_source(
                    r#"require ["variables", "fileinto"]; redirect "${target}"; fileinto "${box}";"#,
                )
                .expect("dynamic variable templates defer validation to runtime");
        }
    }

    #[cfg(feature = "ext-ihave")]
    #[test]
    fn enabled_capabilities_unions_require_and_ihave_and_respects_forbid() {
        let compiled = Compiler::new(Policy::default())
            .compile_source(
                r#"
                require ["ihave", "fileinto"];
                if ihave ["fileinto", "envelope"] {
                    if envelope :is "from" "a@b.com" { fileinto "Inbox"; }
                }
                if ihave "nonexistent-cap" {
                    unknown_cmd;
                }
                "#,
            )
            .expect("compile with ihave");
        assert_eq!(compiled.required_capabilities(), &["ihave", "fileinto"]);
        assert_eq!(
            compiled.enabled_capabilities(),
            vec!["ihave", "fileinto", "envelope"]
        );

        // Forbidden command disables capability in both `require` and `ihave`.
        let no_fileinto = Policy::default().forbid_command("fileinto");
        let err = Compiler::new(no_fileinto.clone())
            .compile_source(r#"require "fileinto";"#)
            .expect_err("require must reject forbidden fileinto");
        assert!(matches!(
            err,
            CompileSourceError::Compile(CompileError {
                kind: CompileErrorKind::UnsupportedCapability,
                ..
            })
        ));

        let ihave_no_fileinto = Compiler::new(no_fileinto)
            .compile_source(
                r#"
                require "ihave";
                if ihave "fileinto" {
                    fileinto "ShouldBeDead";
                } else {
                    keep;
                }
                "#,
            )
            .expect("ihave fileinto must evaluate false when fileinto is forbidden");
        assert_eq!(ihave_no_fileinto.enabled_capabilities(), vec!["ihave"]);
    }

    #[test]
    fn ascii_casemap_rejects_non_utf8_across_all_match_types() {
        #[cfg_attr(
            not(any(feature = "ext-relational", feature = "ext-regex")),
            allow(unused_mut)
        )]
        let mut scripts = vec![
            r#"require "encoded-character"; if header :is "Subject" "${hex:ff}" { keep; }"#,
            r#"require "encoded-character"; if header :contains "Subject" "${hex:ff}" { keep; }"#,
            r#"require "encoded-character"; if header :matches "Subject" "${hex:ff}" { keep; }"#,
        ];
        #[cfg(feature = "ext-relational")]
        scripts.push(
            r#"require ["encoded-character", "relational"]; if header :value "eq" "Subject" "${hex:ff}" { keep; }"#,
        );
        #[cfg(feature = "ext-regex")]
        scripts.push(
            r#"require ["encoded-character", "regex"]; if header :regex "Subject" "${hex:ff}" { keep; }"#,
        );

        for src in scripts {
            let err = Compiler::new(Policy::default())
                .compile_source(src)
                .expect_err("non-utf8 key under i;ascii-casemap must fail");
            assert!(
                matches!(
                    err,
                    CompileSourceError::Compile(CompileError {
                        kind: CompileErrorKind::InvalidEncodedCharacter,
                        ..
                    })
                ),
                "unexpected error for {src}: {err:?}"
            );
        }

        // i;octet still allows raw non-UTF-8 octets in :is / :contains / :matches.
        Compiler::new(Policy::default())
            .compile_source(
                r#"
                require "encoded-character";
                if header :comparator "i;octet" :is "Subject" "${hex:ff}" { keep; }
                if header :comparator "i;octet" :contains "Subject" "${hex:ff}" { keep; }
                if header :comparator "i;octet" :matches "Subject" "${hex:ff}" { keep; }
                "#,
            )
            .expect("i;octet allows raw octets");
    }
}
