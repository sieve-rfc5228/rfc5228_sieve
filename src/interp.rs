// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Deterministic Sieve interpreter with step/action budgets and redacted runtime diagnostics.

use core::ops::ControlFlow;
#[cfg(feature = "ext-variables")]
use std::borrow::Cow;
#[cfg(all(feature = "ext-regex", feature = "ext-variables"))]
use std::collections::HashMap;
#[cfg(feature = "ext-relational")]
use std::collections::HashSet;

use crate::address::{
    AddressPart, for_each_mailbox, is_valid_fileinto_mailbox, is_valid_redirect_addr_spec,
    parse_single_addr_spec,
};
use crate::comparator::{
    ComparatorKind, GlobBudgetExceeded, MatchByteLimits, MatchError, MatchType,
    PreparedMatchSubject, SieveBytes, evaluate_match, evaluate_match_budgeted_prepared,
    truncate_utf8_at_most,
};
#[cfg(feature = "ext-body")]
use crate::compiler::CompiledBodyTransform;
#[cfg(feature = "ext-date")]
use crate::compiler::{CompiledDatePart, CompiledZone, IndexSpec};
use crate::compiler::{CompiledKey, CompiledScript, IrCommand, IrTest, MatchSpec, SizeKind};
use crate::error::{RuntimeError, RuntimeErrorKind};
use crate::policy::Limits;
use crate::span::Span;
use crate::traits::{
    Action, ActionError, ActionSink, CustomArg, EvalClock, EvalContext, MessageView,
};

#[cfg(feature = "ext-body")]
use crate::ext::body::{BodyTransform, CompiledContentPatterns, extract_part_subject};
#[cfg(feature = "ext-copy")]
use crate::ext::copy::cancels_implicit_keep;
#[cfg(all(feature = "ext-date", feature = "ext-variables"))]
use crate::ext::date::parse_zone_arg;
#[cfg(feature = "ext-date")]
use crate::ext::date::{
    DatePart, ZoneMode, extract_header_date_slice, format_currentdate, parse_rfc5322_datetime,
};
#[cfg(feature = "ext-ihave")]
use crate::ext::ihave::error_action_runtime_kind;
#[cfg(feature = "ext-regex")]
use crate::ext::regex::CompiledRegex;
#[cfg(feature = "ext-relational")]
use crate::ext::relational::{
    RelationalMatch, RelationalOp, eval_relational_count, eval_relational_value,
};
#[cfg(feature = "ext-spam-virus")]
use crate::ext::spam_virus::{spam_score_to_string, virus_status_to_string};
#[cfg(feature = "ext-variables")]
use crate::ext::variables::{VariableStore, apply_modifiers};

const SCAN_STEP_CHUNK_BYTES: usize = 4096;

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

impl CompiledScript {
    /// Evaluates the script against `msg`, emitting delivery actions into `sink`.
    ///
    /// Captures `msg.current_timestamp_utc()` and `msg.default_timezone_offset_minutes()` once at entry
    /// for `currentdate` (RFC 5260).
    pub fn run<M, S>(&self, msg: &M, sink: &mut S) -> Result<ExecutionOutcome, RuntimeError>
    where
        M: MessageView + ?Sized,
        S: ActionSink + ?Sized,
    {
        let clock = msg.current_timestamp_utc().map(|now_utc| {
            EvalClock::utc(now_utc).with_local_offset_minutes(msg.default_timezone_offset_minutes())
        });
        self.run_inner(msg, sink, clock)
    }

    /// Evaluates the script with an explicit frozen [`EvalClock`] for `currentdate` and default `date` zone.
    pub fn run_at<M, S>(
        &self,
        msg: &M,
        sink: &mut S,
        clock: EvalClock,
    ) -> Result<ExecutionOutcome, RuntimeError>
    where
        M: MessageView + ?Sized,
        S: ActionSink + ?Sized,
    {
        self.run_inner(msg, sink, Some(clock))
    }

    fn run_inner<M, S>(
        &self,
        msg: &M,
        sink: &mut S,
        clock: Option<EvalClock>,
    ) -> Result<ExecutionOutcome, RuntimeError>
    where
        M: MessageView + ?Sized,
        S: ActionSink + ?Sized,
    {
        let msg_ref: &M = msg;
        let msg_dyn: &dyn MessageView = &msg_ref;
        let mut sink_ref: &mut S = sink;
        let sink_dyn: &mut dyn ActionSink = &mut sink_ref;

        #[cfg(feature = "ext-variables")]
        let vars = if self.has_variables {
            Some(VariableStore::new())
        } else {
            None
        };

        let mut vm = Vm {
            msg: msg_dyn,
            sink: sink_dyn,
            limits: &self.limits,
            clock,
            subaddress_separator: self.subaddress_separator,
            implicit_keep: true,
            stopped: false,
            steps_executed: 0,
            nesting_depth: 0,
            explicit_actions_emitted: 0,
            actions_emitted: 0,
            #[cfg(feature = "ext-variables")]
            vars,
            #[cfg(feature = "ext-variables")]
            total_expanded_bytes: 0,
            #[cfg(all(feature = "ext-regex", feature = "ext-variables"))]
            runtime_regexes_compiled: 0,
            #[cfg(all(feature = "ext-regex", feature = "ext-variables"))]
            runtime_regex_cache: HashMap::new(),
        };

        let _ = vm.exec_block(&self.commands)?;

        if vm.implicit_keep {
            vm.sink
                .emit(Action::Keep { implicit: true })
                .map_err(|err| RuntimeError {
                    kind: RuntimeErrorKind::ActionRejected { code: err.code },
                    span: self.script_span,
                })?;
            vm.actions_emitted = vm.actions_emitted.saturating_add(1);
        }

        #[cfg(feature = "ext-variables")]
        let peak_variable_bytes = vm.vars.as_ref().map_or(0, VariableStore::peak_bytes);
        #[cfg(not(feature = "ext-variables"))]
        let peak_variable_bytes = 0;

        Ok(ExecutionOutcome {
            implicit_keep: vm.implicit_keep,
            stopped: vm.stopped,
            metrics: ExecutionMetrics {
                steps_executed: vm.steps_executed,
                actions_emitted: vm.actions_emitted,
                peak_variable_bytes,
            },
        })
    }
}

struct ScrubString(String);

impl ScrubString {
    fn as_str(&self) -> &str {
        &self.0
    }
}

#[cfg(feature = "zeroize")]
impl Drop for ScrubString {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.0.zeroize();
    }
}

struct ScrubBytes(Vec<u8>);

impl ScrubBytes {
    #[cfg(feature = "ext-variables")]
    fn as_slice(&self) -> &[u8] {
        &self.0
    }
}

#[cfg(feature = "zeroize")]
impl Drop for ScrubBytes {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.0.zeroize();
    }
}

struct ScrubVecString(Vec<String>);

impl ScrubVecString {
    fn as_slice(&self) -> &[String] {
        &self.0
    }

    #[cfg(feature = "ext-variables")]
    fn into_vec(mut self) -> Vec<String> {
        core::mem::take(&mut self.0)
    }
}

#[cfg(feature = "zeroize")]
impl Drop for ScrubVecString {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        for s in &mut self.0 {
            s.zeroize();
        }
    }
}

struct ScrubCustomArgs(Vec<CustomArg>);

impl ScrubCustomArgs {
    fn as_slice(&self) -> &[CustomArg] {
        &self.0
    }
}

#[cfg(feature = "zeroize")]
impl Drop for ScrubCustomArgs {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        for arg in &mut self.0 {
            match arg {
                CustomArg::Tag(s) | CustomArg::String(s) => s.zeroize(),
                CustomArg::StringList(list) => {
                    for s in list {
                        s.zeroize();
                    }
                }
                CustomArg::Number(_) => {}
            }
        }
    }
}

enum HeaderCow<'a> {
    Borrowed(&'a str),
    Owned(ScrubString),
}

impl HeaderCow<'_> {
    fn as_str(&self) -> &str {
        match self {
            Self::Borrowed(s) => s,
            Self::Owned(s) => s.as_str(),
        }
    }

    fn as_bytes(&self) -> &[u8] {
        self.as_str().as_bytes()
    }

    #[cfg(feature = "ext-variables")]
    fn len(&self) -> usize {
        self.as_str().len()
    }

    #[cfg(feature = "ext-date")]
    fn into_scrub_string(self) -> ScrubString {
        match self {
            Self::Borrowed(s) => ScrubString(s.to_owned()),
            Self::Owned(s) => s,
        }
    }
}

enum KeyBytes<'a> {
    Borrowed(&'a [u8]),
    #[cfg(feature = "ext-variables")]
    Owned(ScrubBytes),
}

impl KeyBytes<'_> {
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Borrowed(b) => b,
            #[cfg(feature = "ext-variables")]
            Self::Owned(b) => b.as_slice(),
        }
    }
}

enum PreparedKey<'a> {
    Bytes(KeyBytes<'a>),
    #[cfg(feature = "ext-regex")]
    StaticRegex(&'a CompiledRegex),
    #[cfg(all(feature = "ext-regex", feature = "ext-variables"))]
    RuntimeRegex(CompiledRegex),
}

enum MatchAttempt {
    NoMatch,
    Matched(Option<ScrubVecString>),
}

struct Vm<'a> {
    msg: &'a dyn MessageView,
    sink: &'a mut dyn ActionSink,
    limits: &'a Limits,
    clock: Option<EvalClock>,
    subaddress_separator: char,
    implicit_keep: bool,
    stopped: bool,
    steps_executed: usize,
    nesting_depth: usize,
    explicit_actions_emitted: usize,
    actions_emitted: usize,
    #[cfg(feature = "ext-variables")]
    vars: Option<VariableStore>,
    #[cfg(feature = "ext-variables")]
    total_expanded_bytes: usize,
    #[cfg(all(feature = "ext-regex", feature = "ext-variables"))]
    runtime_regexes_compiled: usize,
    #[cfg(all(feature = "ext-regex", feature = "ext-variables"))]
    runtime_regex_cache: HashMap<(ComparatorKind, SieveBytes), CompiledRegex>,
}

impl Vm<'_> {
    fn enter_nesting(&mut self, span: Span) -> Result<(), RuntimeError> {
        self.nesting_depth = self.nesting_depth.saturating_add(1);
        if self.nesting_depth > self.limits.parse.max_nesting_depth {
            return Err(RuntimeError {
                kind: RuntimeErrorKind::StepLimitExceeded,
                span,
            });
        }
        Ok(())
    }

    fn exit_nesting(&mut self) {
        self.nesting_depth = self.nesting_depth.saturating_sub(1);
    }
    fn charge_steps(&mut self, steps: usize, span: Span) -> Result<(), RuntimeError> {
        let next = self.steps_executed.saturating_add(steps);
        if next > self.limits.max_steps {
            return Err(RuntimeError {
                kind: RuntimeErrorKind::StepLimitExceeded,
                span,
            });
        }
        self.steps_executed = next;
        Ok(())
    }

    fn charge_scan_bytes(&mut self, byte_len: usize, span: Span) -> Result<(), RuntimeError> {
        let chunks = byte_len / SCAN_STEP_CHUNK_BYTES;
        self.charge_steps(1usize.saturating_add(chunks), span)
    }

    fn expand_str<'s>(
        &mut self,
        input: &'s str,
        span: Span,
    ) -> Result<HeaderCow<'s>, RuntimeError> {
        #[cfg(feature = "ext-variables")]
        if let Some(ref vars) = self.vars {
            let cow = vars
                .expand_string(
                    input,
                    &mut self.total_expanded_bytes,
                    self.limits.max_expanded_string_bytes,
                    self.limits.max_total_expansion_bytes,
                )
                .map_err(|kind| RuntimeError { kind, span })?;
            return Ok(match cow {
                Cow::Borrowed(s) => HeaderCow::Borrowed(s),
                Cow::Owned(s) => HeaderCow::Owned(ScrubString(s)),
            });
        }
        let _ = span;
        Ok(HeaderCow::Borrowed(input))
    }

    fn expand_string_list(
        &mut self,
        list: &[String],
        span: Span,
    ) -> Result<ScrubVecString, RuntimeError> {
        let mut out = ScrubVecString(Vec::with_capacity(list.len()));
        for item in list {
            let expanded = self.expand_str(item, span)?;
            out.0.push(expanded.as_str().to_owned());
        }
        Ok(out)
    }

    fn expand_custom_args(
        &mut self,
        args: &[CustomArg],
        span: Span,
    ) -> Result<ScrubCustomArgs, RuntimeError> {
        let mut out = ScrubCustomArgs(Vec::with_capacity(args.len()));
        for arg in args {
            match arg {
                CustomArg::Tag(t) => out.0.push(CustomArg::Tag(t.clone())),
                CustomArg::String(s) => {
                    let expanded = self.expand_str(s, span)?;
                    out.0.push(CustomArg::String(expanded.as_str().to_owned()));
                }
                CustomArg::StringList(list) => {
                    let mut expanded_list = self.expand_string_list(list, span)?;
                    out.0
                        .push(CustomArg::StringList(core::mem::take(&mut expanded_list.0)));
                }
                CustomArg::Number(n) => out.0.push(CustomArg::Number(*n)),
            }
        }
        Ok(out)
    }

    fn prepare_keys<'k>(
        &mut self,
        keys: &'k [CompiledKey],
        comparator: ComparatorKind,
        match_spec: &MatchSpec,
        #[cfg_attr(not(feature = "ext-variables"), allow(unused_variables))] span: Span,
    ) -> Result<Vec<PreparedKey<'k>>, RuntimeError> {
        let mut out = Vec::with_capacity(keys.len());
        for key in keys {
            match key {
                CompiledKey::Bytes(b) => {
                    out.push(PreparedKey::Bytes(KeyBytes::Borrowed(b.as_bytes())));
                }
                #[cfg(feature = "ext-regex")]
                CompiledKey::StaticRegex(re) => {
                    out.push(PreparedKey::StaticRegex(re));
                }
                #[cfg(feature = "ext-variables")]
                CompiledKey::Template(tmpl) => {
                    let expanded = if let Some(ref vars) = self.vars {
                        vars.expand_bytes(
                            tmpl,
                            &mut self.total_expanded_bytes,
                            self.limits.max_expanded_string_bytes,
                            self.limits.max_total_expansion_bytes,
                        )
                        .map_err(|kind| RuntimeError { kind, span })?
                    } else {
                        tmpl.clone()
                    };
                    #[cfg(feature = "ext-regex")]
                    if matches!(match_spec, MatchSpec::Regex) {
                        let cache_key = (comparator, expanded);
                        if let Some(cached) = self.runtime_regex_cache.get(&cache_key).cloned() {
                            self.charge_steps(1, span)?;
                            out.push(PreparedKey::RuntimeRegex(cached));
                            continue;
                        }
                        let next_re = self.runtime_regexes_compiled.saturating_add(1);
                        if next_re > self.limits.max_runtime_regexes {
                            return Err(RuntimeError {
                                kind: RuntimeErrorKind::RegexLimitExceeded,
                                span,
                            });
                        }
                        self.runtime_regexes_compiled = next_re;
                        self.charge_scan_bytes(cache_key.1.as_bytes().len(), span)?;
                        let compiled =
                            CompiledRegex::compile(cache_key.1.as_bytes(), comparator, self.limits)
                                .map_err(|err| RuntimeError {
                                    kind: err.to_runtime_error_kind(),
                                    span,
                                })?;
                        self.runtime_regex_cache.insert(cache_key, compiled.clone());
                        out.push(PreparedKey::RuntimeRegex(compiled));
                        continue;
                    }
                    let _ = (comparator, match_spec);
                    let owned_bytes = ScrubBytes(expanded.as_bytes().to_vec());
                    out.push(PreparedKey::Bytes(KeyBytes::Owned(owned_bytes)));
                }
            }
        }
        let _ = (comparator, match_spec);
        Ok(out)
    }

    fn record_captures(
        &mut self,
        captures: Option<ScrubVecString>,
        span: Span,
    ) -> Result<(), RuntimeError> {
        #[cfg(feature = "ext-variables")]
        if let Some(caps) = captures {
            if let Some(ref mut vars) = self.vars {
                vars.set_captures_checked(caps.into_vec(), self.limits)
                    .map_err(|kind| RuntimeError { kind, span })?;
            }
        }
        #[cfg(not(feature = "ext-variables"))]
        let _ = (captures, span);
        Ok(())
    }

    fn emit_explicit(&mut self, action: Action<'_>, span: Span) -> Result<(), RuntimeError> {
        let next_explicit = self.explicit_actions_emitted.saturating_add(1);
        if next_explicit > self.limits.max_actions {
            return Err(RuntimeError {
                kind: RuntimeErrorKind::ActionLimitExceeded,
                span,
            });
        }
        self.sink.emit(action).map_err(|err| RuntimeError {
            kind: RuntimeErrorKind::ActionRejected { code: err.code },
            span,
        })?;
        self.explicit_actions_emitted = next_explicit;
        self.actions_emitted = self.actions_emitted.saturating_add(1);
        Ok(())
    }

    fn exec_block(&mut self, cmds: &[IrCommand]) -> Result<ControlFlow<()>, RuntimeError> {
        for cmd in cmds {
            match self.exec_command(cmd)? {
                ControlFlow::Continue(()) => {}
                ControlFlow::Break(()) => return Ok(ControlFlow::Break(())),
            }
        }
        Ok(ControlFlow::Continue(()))
    }

    fn exec_nested_block(
        &mut self,
        cmds: &[IrCommand],
        fallback_span: Span,
    ) -> Result<ControlFlow<()>, RuntimeError> {
        let span = cmds.first().map_or(fallback_span, cmd_span);
        self.enter_nesting(span)?;
        let res = self.exec_block(cmds);
        self.exit_nesting();
        res
    }

    fn exec_command(&mut self, cmd: &IrCommand) -> Result<ControlFlow<()>, RuntimeError> {
        match cmd {
            IrCommand::Keep { span } => {
                self.charge_steps(1, *span)?;
                self.emit_explicit(Action::Keep { implicit: false }, *span)?;
                self.implicit_keep = false;
                Ok(ControlFlow::Continue(()))
            }
            IrCommand::Discard { span } => {
                self.charge_steps(1, *span)?;
                self.emit_explicit(Action::Discard, *span)?;
                self.implicit_keep = false;
                Ok(ControlFlow::Continue(()))
            }
            IrCommand::Stop { span } => {
                self.charge_steps(1, *span)?;
                self.stopped = true;
                Ok(ControlFlow::Break(()))
            }
            IrCommand::FileInto {
                mailbox,
                copy,
                span,
            } => {
                self.charge_steps(1, *span)?;
                let expanded = self.expand_str(mailbox, *span)?;
                if !is_valid_fileinto_mailbox(expanded.as_str()) {
                    return Err(RuntimeError {
                        kind: RuntimeErrorKind::InvalidActionArgument,
                        span: *span,
                    });
                }
                self.emit_explicit(
                    Action::FileInto {
                        mailbox: expanded.as_str(),
                        copy: *copy,
                    },
                    *span,
                )?;
                if cancels_keep(*copy) {
                    self.implicit_keep = false;
                }
                Ok(ControlFlow::Continue(()))
            }
            IrCommand::Redirect {
                address,
                copy,
                span,
            } => {
                self.charge_steps(1, *span)?;
                let expanded = self.expand_str(address, *span)?;
                if !is_valid_redirect_addr_spec(expanded.as_str()) {
                    return Err(RuntimeError {
                        kind: RuntimeErrorKind::InvalidActionArgument,
                        span: *span,
                    });
                }
                self.emit_explicit(
                    Action::Redirect {
                        address: expanded.as_str(),
                        copy: *copy,
                    },
                    *span,
                )?;
                if cancels_keep(*copy) {
                    self.implicit_keep = false;
                }
                Ok(ControlFlow::Continue(()))
            }
            #[cfg(feature = "ext-variables")]
            IrCommand::Set {
                name,
                value,
                modifiers,
                span,
            } => {
                self.charge_steps(1, *span)?;
                let expanded = self.expand_str(value, *span)?;
                self.charge_scan_bytes(expanded.len(), *span)?;
                let modified = apply_modifiers(
                    modifiers,
                    expanded.as_str(),
                    &mut self.total_expanded_bytes,
                    self.limits.max_expanded_string_bytes,
                    self.limits.max_total_expansion_bytes,
                )
                .map_err(|kind| RuntimeError { kind, span: *span })?;
                if let Some(ref mut vars) = self.vars {
                    vars.set(name, modified, self.limits)
                        .map_err(|kind| RuntimeError { kind, span: *span })?;
                }
                Ok(ControlFlow::Continue(()))
            }
            #[cfg(feature = "ext-ihave")]
            IrCommand::Error { message, span } => {
                self.charge_steps(1, *span)?;
                let _scrub = self.expand_str(message, *span)?;
                Err(RuntimeError {
                    kind: error_action_runtime_kind(),
                    span: *span,
                })
            }
            IrCommand::If {
                branches,
                else_branch,
            } => {
                let mut last_span = Span::new(1, 1, 0, 0);
                for (test, body) in branches {
                    let span = test_span(test);
                    last_span = span;
                    self.charge_steps(1, span)?;
                    if self.eval_test(test)? {
                        return self.exec_nested_block(body, span);
                    }
                }
                if let Some(else_cmds) = else_branch {
                    return self.exec_nested_block(else_cmds, last_span);
                }
                Ok(ControlFlow::Continue(()))
            }
            IrCommand::Custom {
                args,
                handler,
                span,
            } => {
                self.charge_steps(1, *span)?;
                let expanded_args = self.expand_custom_args(args, *span)?;
                let ctx = EvalContext::new(self.msg, self.clock);
                let mut metered = MeteredSink {
                    inner: self.sink,
                    explicit_actions_emitted: self.explicit_actions_emitted,
                    actions_emitted: self.actions_emitted,
                    max_actions: self.limits.max_actions,
                    limit_exceeded: false,
                    rejected: None,
                    emitted_cancels_keep: false,
                };
                let res = handler
                    .0
                    .execute(&ctx, expanded_args.as_slice(), &mut metered);
                self.explicit_actions_emitted = metered.explicit_actions_emitted;
                self.actions_emitted = metered.actions_emitted;

                if metered.limit_exceeded {
                    return Err(RuntimeError {
                        kind: RuntimeErrorKind::ActionLimitExceeded,
                        span: *span,
                    });
                }
                if let Some(err) = metered.rejected {
                    return Err(RuntimeError {
                        kind: RuntimeErrorKind::ActionRejected { code: err.code },
                        span: *span,
                    });
                }
                if let Err(err) = res {
                    return Err(RuntimeError {
                        kind: RuntimeErrorKind::CustomExtensionFailed { code: err.code },
                        span: *span,
                    });
                }
                if metered.emitted_cancels_keep
                    || handler.0.cancels_implicit_keep(expanded_args.as_slice())
                {
                    self.implicit_keep = false;
                }
                Ok(ControlFlow::Continue(()))
            }
        }
    }

    fn eval_test(&mut self, test: &IrTest) -> Result<bool, RuntimeError> {
        let span = test_span(test);
        self.enter_nesting(span)?;
        let res = self.eval_test_inner(test, span);
        self.exit_nesting();
        res
    }

    fn eval_test_inner(&mut self, test: &IrTest, span: Span) -> Result<bool, RuntimeError> {
        self.charge_steps(1, span)?;
        match test {
            IrTest::True { .. } => Ok(true),
            IrTest::False { .. } => Ok(false),
            IrTest::Not { inner, .. } => Ok(!self.eval_test(inner)?),
            IrTest::AllOf { tests, .. } => {
                for sub in tests {
                    if !self.eval_test(sub)? {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
            IrTest::AnyOf { tests, .. } => {
                for sub in tests {
                    if self.eval_test(sub)? {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
            IrTest::Exists { headers, span } => {
                let expanded = self.expand_string_list(headers, *span)?;
                self.eval_exists(expanded.as_slice(), *span)
            }
            IrTest::Size { kind, limit, .. } => {
                let sz = self.msg.size_bytes();
                Ok(match kind {
                    SizeKind::Over => sz > *limit,
                    SizeKind::Under => sz < *limit,
                })
            }
            IrTest::Header {
                comparator,
                match_spec,
                #[cfg(feature = "ext-date")]
                index,
                headers,
                keys,
                span,
            } => {
                let expanded_headers = self.expand_string_list(headers, *span)?;
                #[cfg(feature = "ext-date")]
                let idx = *index;
                #[cfg(not(feature = "ext-date"))]
                let idx = ();
                self.eval_header(
                    *comparator,
                    match_spec,
                    idx,
                    expanded_headers.as_slice(),
                    keys,
                    *span,
                )
            }
            IrTest::Address {
                part,
                comparator,
                match_spec,
                #[cfg(feature = "ext-date")]
                index,
                headers,
                keys,
                span,
            } => {
                let expanded_headers = self.expand_string_list(headers, *span)?;
                #[cfg(feature = "ext-date")]
                let idx = *index;
                #[cfg(not(feature = "ext-date"))]
                let idx = ();
                self.eval_address(
                    *part,
                    *comparator,
                    match_spec,
                    idx,
                    expanded_headers.as_slice(),
                    keys,
                    *span,
                )
            }
            IrTest::Envelope {
                part,
                comparator,
                match_spec,
                envelope_parts,
                keys,
                span,
            } => {
                let expanded_parts = self.expand_string_list(envelope_parts, *span)?;
                self.eval_envelope(
                    *part,
                    *comparator,
                    match_spec,
                    expanded_parts.as_slice(),
                    keys,
                    *span,
                )
            }
            #[cfg(feature = "ext-variables")]
            IrTest::StringTest {
                comparator,
                match_spec,
                sources,
                keys,
                span,
            } => {
                let expanded_sources = self.expand_string_list(sources, *span)?;
                self.eval_string_test(
                    *comparator,
                    match_spec,
                    expanded_sources.as_slice(),
                    keys,
                    *span,
                )
            }
            #[cfg(feature = "ext-body")]
            IrTest::Body {
                comparator,
                match_spec,
                transform,
                keys,
                span,
            } => self.eval_body(*comparator, match_spec, transform, keys, *span),
            #[cfg(feature = "ext-spam-virus")]
            IrTest::SpamTest {
                comparator,
                match_spec,
                percent,
                keys,
                span,
            } => {
                let score_opt = self.msg.spam_score();
                let tested = score_opt.is_some_and(|s| s.value > 0);
                let score = ScrubString(spam_score_to_string(score_opt, *percent));
                self.eval_single_value(
                    *comparator,
                    match_spec,
                    score.as_str().as_bytes(),
                    usize::from(tested),
                    keys,
                    *span,
                )
            }
            #[cfg(feature = "ext-spam-virus")]
            IrTest::VirusTest {
                comparator,
                match_spec,
                keys,
                span,
            } => {
                let status_opt = self.msg.virus_status();
                let tested = status_opt.is_some_and(|v| v.value > 0);
                let status = ScrubString(virus_status_to_string(status_opt));
                self.eval_single_value(
                    *comparator,
                    match_spec,
                    status.as_str().as_bytes(),
                    usize::from(tested),
                    keys,
                    *span,
                )
            }
            #[cfg(feature = "ext-date")]
            IrTest::Date {
                comparator,
                match_spec,
                index,
                zone,
                header_name,
                date_part,
                keys,
                span,
            } => self.eval_date(
                *comparator,
                match_spec,
                *index,
                zone,
                header_name,
                date_part,
                keys,
                *span,
            ),
            #[cfg(feature = "ext-date")]
            IrTest::CurrentDate {
                comparator,
                match_spec,
                zone,
                date_part,
                keys,
                span,
            } => self.eval_currentdate(*comparator, match_spec, zone, date_part, keys, *span),
            IrTest::Custom {
                args,
                handler,
                span,
            } => {
                let expanded_args = self.expand_custom_args(args, *span)?;
                let ctx = EvalContext::new(self.msg, self.clock);
                handler
                    .0
                    .evaluate(&ctx, expanded_args.as_slice())
                    .map_err(|err| RuntimeError {
                        kind: RuntimeErrorKind::CustomExtensionFailed { code: err.code },
                        span: *span,
                    })
            }
        }
    }

    fn eval_exists(&mut self, headers: &[String], span: Span) -> Result<bool, RuntimeError> {
        for hdr in headers {
            self.charge_steps(1, span)?;
            let mut found = false;
            let mut err: Option<RuntimeError> = None;
            let mut steps = self.steps_executed;
            let max_steps = self.limits.max_steps;

            self.msg.header_values(hdr, &mut |val| {
                let cost = 1usize.saturating_add(val.len() / SCAN_STEP_CHUNK_BYTES);
                let next = steps.saturating_add(cost);
                if next > max_steps {
                    err = Some(RuntimeError {
                        kind: RuntimeErrorKind::StepLimitExceeded,
                        span,
                    });
                    return false;
                }
                steps = next;
                found = true;
                false
            });
            self.steps_executed = steps;
            if let Some(e) = err {
                return Err(e);
            }
            if !found {
                return Ok(false);
            }
        }
        Ok(true)
    }

    #[cfg(all(feature = "ext-date", feature = "ext-relational"))]
    fn count_indexed_headers(
        &mut self,
        headers: &[String],
        idx_spec: IndexSpec,
        span: Span,
    ) -> Result<usize, RuntimeError> {
        let mut steps = self.steps_executed;
        let max_steps = self.limits.max_steps;
        let mut matched_headers = 0usize;
        let mut err: Option<RuntimeError> = None;

        for hdr in dedup_ascii_case_insensitive(headers) {
            steps = steps.saturating_add(1);
            if steps > max_steps {
                self.steps_executed = steps;
                return Err(RuntimeError {
                    kind: RuntimeErrorKind::StepLimitExceeded,
                    span,
                });
            }
            let mut hdr_total = 0usize;
            self.msg.header_values(hdr, &mut |_| {
                let next = steps.saturating_add(1);
                if next > max_steps {
                    err = Some(RuntimeError {
                        kind: RuntimeErrorKind::StepLimitExceeded,
                        span,
                    });
                    return false;
                }
                steps = next;
                hdr_total = hdr_total.saturating_add(1);
                hdr_total < idx_spec.index
            });
            if let Some(e) = err {
                self.steps_executed = steps;
                return Err(e);
            }
            if hdr_total >= idx_spec.index {
                matched_headers = matched_headers.saturating_add(1);
            }
        }

        self.steps_executed = steps;
        Ok(matched_headers)
    }

    #[cfg(feature = "ext-date")]
    fn collect_single_indexed_header(
        &mut self,
        hdr: &str,
        idx_spec: IndexSpec,
        max_unfold_bytes: usize,
        span: Span,
    ) -> Result<Option<ScrubString>, RuntimeError> {
        let mut steps = self.steps_executed;
        let max_steps = self.limits.max_steps;
        let mut err: Option<RuntimeError> = None;

        let target = if idx_spec.last {
            let mut total = 0usize;
            self.msg.header_values(hdr, &mut |_| {
                let next = steps.saturating_add(1);
                if next > max_steps {
                    err = Some(RuntimeError {
                        kind: RuntimeErrorKind::StepLimitExceeded,
                        span,
                    });
                    return false;
                }
                steps = next;
                total = total.saturating_add(1);
                true
            });
            if let Some(e) = err {
                self.steps_executed = steps;
                return Err(e);
            }
            if total < idx_spec.index {
                self.steps_executed = steps;
                return Ok(None);
            }
            total.saturating_sub(idx_spec.index).saturating_add(1)
        } else {
            idx_spec.index
        };

        let mut seen = 0usize;
        let mut selected: Option<ScrubString> = None;

        self.msg.header_values(hdr, &mut |raw_val| {
            let next = steps.saturating_add(1);
            if next > max_steps {
                err = Some(RuntimeError {
                    kind: RuntimeErrorKind::StepLimitExceeded,
                    span,
                });
                return false;
            }
            steps = next;
            seen = seen.saturating_add(1);
            if seen == target {
                let scan_chunks = raw_val.len() / SCAN_STEP_CHUNK_BYTES;
                let next_scan = steps.saturating_add(scan_chunks);
                if next_scan > max_steps {
                    err = Some(RuntimeError {
                        kind: RuntimeErrorKind::StepLimitExceeded,
                        span,
                    });
                    return false;
                }
                steps = next_scan;
                let unfolded_res = unfold_and_trim_header_bounded(raw_val, max_unfold_bytes)
                    .map_err(|kind| RuntimeError { kind, span });
                match unfolded_res {
                    Ok(cow) => selected = Some(cow.into_scrub_string()),
                    Err(e) => err = Some(e),
                }
                return false;
            }
            true
        });
        if let Some(e) = err {
            self.steps_executed = steps;
            return Err(e);
        }

        self.steps_executed = steps;
        Ok(selected)
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_header(
        &mut self,
        comparator: ComparatorKind,
        match_spec: &MatchSpec,
        #[cfg(feature = "ext-date")] index: Option<IndexSpec>,
        #[cfg(not(feature = "ext-date"))] _index: (),
        headers: &[String],
        keys: &[CompiledKey],
        span: Span,
    ) -> Result<bool, RuntimeError> {
        let capture = self.is_capture_enabled();
        let prepared = self.prepare_keys(keys, comparator, match_spec, span)?;

        #[cfg(feature = "ext-relational")]
        if let MatchSpec::Relational(RelationalMatch::Count(op)) = match_spec {
            #[cfg(feature = "ext-date")]
            if let Some(idx_spec) = index {
                let count = self.count_indexed_headers(headers, idx_spec, span)?;
                return self.eval_count_keys(*op, comparator, count, &prepared, span);
            }
            let mut count = 0usize;
            for hdr in dedup_ascii_case_insensitive(headers) {
                self.charge_steps(1, span)?;
                let mut steps = self.steps_executed;
                let max_steps = self.limits.max_steps;
                let mut err: Option<RuntimeError> = None;
                self.msg.header_values(hdr, &mut |raw_val| {
                    let cost = 1usize.saturating_add(raw_val.len() / SCAN_STEP_CHUNK_BYTES);
                    let next = steps.saturating_add(cost);
                    if next > max_steps {
                        err = Some(RuntimeError {
                            kind: RuntimeErrorKind::StepLimitExceeded,
                            span,
                        });
                        return false;
                    }
                    steps = next;
                    count = count.saturating_add(1);
                    true
                });
                self.steps_executed = steps;
                if let Some(e) = err {
                    return Err(e);
                }
            }
            return self.eval_count_keys(*op, comparator, count, &prepared, span);
        }

        #[cfg(feature = "ext-date")]
        if let Some(idx_spec) = index {
            for hdr in headers {
                self.charge_steps(1, span)?;
                let Some(unfolded) = self.collect_single_indexed_header(
                    hdr,
                    idx_spec,
                    self.limits.max_header_match_bytes,
                    span,
                )?
                else {
                    continue;
                };
                let mut steps = self.steps_executed;
                let attempt = eval_subject_against_keys(
                    unfolded.as_str().as_bytes(),
                    &prepared,
                    comparator,
                    match_spec,
                    self.limits,
                    self.limits.max_header_match_bytes,
                    capture,
                    &mut steps,
                    span,
                );
                self.steps_executed = steps;
                if let MatchAttempt::Matched(caps) = attempt? {
                    self.record_captures(caps, span)?;
                    return Ok(true);
                }
            }
            return Ok(false);
        }

        for hdr in headers {
            self.charge_steps(1, span)?;
            let mut matched_caps: Option<Option<ScrubVecString>> = None;
            let mut err: Option<RuntimeError> = None;
            let mut steps = self.steps_executed;
            let limits = self.limits;

            self.msg.header_values(hdr, &mut |raw_val| {
                let scan_cost = 1usize.saturating_add(raw_val.len() / SCAN_STEP_CHUNK_BYTES);
                let next = steps.saturating_add(scan_cost);
                if next > limits.max_steps {
                    err = Some(RuntimeError {
                        kind: RuntimeErrorKind::StepLimitExceeded,
                        span,
                    });
                    return false;
                }
                steps = next;

                let unfolded =
                    match unfold_and_trim_header_bounded(raw_val, limits.max_header_match_bytes) {
                        Ok(cow) => cow,
                        Err(kind) => {
                            err = Some(RuntimeError { kind, span });
                            return false;
                        }
                    };

                match eval_subject_against_keys(
                    unfolded.as_bytes(),
                    &prepared,
                    comparator,
                    match_spec,
                    limits,
                    limits.max_header_match_bytes,
                    capture,
                    &mut steps,
                    span,
                ) {
                    Ok(MatchAttempt::Matched(caps)) => {
                        matched_caps = Some(caps);
                        false
                    }
                    Ok(MatchAttempt::NoMatch) => true,
                    Err(e) => {
                        err = Some(e);
                        false
                    }
                }
            });

            self.steps_executed = steps;
            if let Some(e) = err {
                return Err(e);
            }
            if let Some(caps) = matched_caps {
                self.record_captures(caps, span)?;
                return Ok(true);
            }
        }
        Ok(false)
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_address(
        &mut self,
        part: AddressPart,
        comparator: ComparatorKind,
        match_spec: &MatchSpec,
        #[cfg(feature = "ext-date")] index: Option<IndexSpec>,
        #[cfg(not(feature = "ext-date"))] _index: (),
        headers: &[String],
        keys: &[CompiledKey],
        span: Span,
    ) -> Result<bool, RuntimeError> {
        let capture = self.is_capture_enabled();
        let sep = self.subaddress_separator;
        let prepared = self.prepare_keys(keys, comparator, match_spec, span)?;

        #[cfg(feature = "ext-relational")]
        if let MatchSpec::Relational(RelationalMatch::Count(op)) = match_spec {
            let unique_headers = dedup_ascii_case_insensitive(headers);
            #[cfg(feature = "ext-date")]
            if let Some(idx_spec) = index {
                let mut count = 0usize;
                for hdr in unique_headers {
                    self.charge_steps(1, span)?;
                    let Some(unfolded) = self.collect_single_indexed_header(
                        hdr,
                        idx_spec,
                        self.limits.max_header_match_bytes,
                        span,
                    )?
                    else {
                        continue;
                    };
                    let mut steps = self.steps_executed;
                    let max_steps = self.limits.max_steps;
                    let stream_res = for_each_mailbox(unfolded.as_str(), |mb| {
                        let mb_next = steps.saturating_add(1);
                        if mb_next > max_steps {
                            return Err(RuntimeError {
                                kind: RuntimeErrorKind::StepLimitExceeded,
                                span,
                            });
                        }
                        steps = mb_next;
                        if mb.extract_part_scrubbed(part, sep).is_some() {
                            count = count.saturating_add(1);
                        }
                        Ok(ControlFlow::Continue(()))
                    });
                    self.steps_executed = steps;
                    stream_res?;
                }
                return self.eval_count_keys(*op, comparator, count, &prepared, span);
            }
            let mut count = 0usize;
            for hdr in unique_headers {
                self.charge_steps(1, span)?;
                let mut steps = self.steps_executed;
                let limits = self.limits;
                let mut err: Option<RuntimeError> = None;
                self.msg.header_values(hdr, &mut |raw_val| {
                    let cost = 1usize.saturating_add(raw_val.len() / SCAN_STEP_CHUNK_BYTES);
                    let next = steps.saturating_add(cost);
                    if next > limits.max_steps {
                        err = Some(RuntimeError {
                            kind: RuntimeErrorKind::StepLimitExceeded,
                            span,
                        });
                        return false;
                    }
                    steps = next;
                    let unfolded = match unfold_and_trim_header_bounded(
                        raw_val,
                        limits.max_header_match_bytes,
                    ) {
                        Ok(cow) => cow,
                        Err(kind) => {
                            err = Some(RuntimeError { kind, span });
                            return false;
                        }
                    };
                    if let Err(e) = for_each_mailbox(unfolded.as_str(), |mb| {
                        let mb_next = steps.saturating_add(1);
                        if mb_next > limits.max_steps {
                            return Err(RuntimeError {
                                kind: RuntimeErrorKind::StepLimitExceeded,
                                span,
                            });
                        }
                        steps = mb_next;
                        if mb.extract_part_scrubbed(part, sep).is_some() {
                            count = count.saturating_add(1);
                        }
                        Ok(ControlFlow::Continue(()))
                    }) {
                        err = Some(e);
                        return false;
                    }
                    true
                });
                self.steps_executed = steps;
                if let Some(e) = err {
                    return Err(e);
                }
            }
            return self.eval_count_keys(*op, comparator, count, &prepared, span);
        }

        #[cfg(feature = "ext-date")]
        if let Some(idx_spec) = index {
            for hdr in headers {
                self.charge_steps(1, span)?;
                let Some(unfolded) = self.collect_single_indexed_header(
                    hdr,
                    idx_spec,
                    self.limits.max_header_match_bytes,
                    span,
                )?
                else {
                    continue;
                };
                let mut steps = self.steps_executed;
                let limits = self.limits;
                let mut matched_caps: Option<Option<ScrubVecString>> = None;
                let stream_res = for_each_mailbox(unfolded.as_str(), |mb| {
                    let mb_next = steps.saturating_add(1);
                    if mb_next > limits.max_steps {
                        return Err(RuntimeError {
                            kind: RuntimeErrorKind::StepLimitExceeded,
                            span,
                        });
                    }
                    steps = mb_next;
                    let Some(subject) = mb.extract_part_scrubbed(part, sep) else {
                        return Ok(ControlFlow::Continue(()));
                    };
                    match eval_subject_against_keys(
                        subject.as_bytes(),
                        &prepared,
                        comparator,
                        match_spec,
                        limits,
                        limits.max_header_match_bytes,
                        capture,
                        &mut steps,
                        span,
                    )? {
                        MatchAttempt::Matched(caps) => {
                            matched_caps = Some(caps);
                            Ok(ControlFlow::Break(()))
                        }
                        MatchAttempt::NoMatch => Ok(ControlFlow::Continue(())),
                    }
                });
                self.steps_executed = steps;
                stream_res?;
                if let Some(caps) = matched_caps {
                    self.record_captures(caps, span)?;
                    return Ok(true);
                }
            }
            return Ok(false);
        }

        for hdr in headers {
            self.charge_steps(1, span)?;
            let mut matched_caps: Option<Option<ScrubVecString>> = None;
            let mut err: Option<RuntimeError> = None;
            let mut steps = self.steps_executed;
            let limits = self.limits;

            self.msg.header_values(hdr, &mut |raw_val| {
                let scan_cost = 1usize.saturating_add(raw_val.len() / SCAN_STEP_CHUNK_BYTES);
                let next = steps.saturating_add(scan_cost);
                if next > limits.max_steps {
                    err = Some(RuntimeError {
                        kind: RuntimeErrorKind::StepLimitExceeded,
                        span,
                    });
                    return false;
                }
                steps = next;

                let unfolded =
                    match unfold_and_trim_header_bounded(raw_val, limits.max_header_match_bytes) {
                        Ok(cow) => cow,
                        Err(kind) => {
                            err = Some(RuntimeError { kind, span });
                            return false;
                        }
                    };

                if let Err(e) = for_each_mailbox(unfolded.as_str(), |mb| {
                    let mb_next = steps.saturating_add(1);
                    if mb_next > limits.max_steps {
                        return Err(RuntimeError {
                            kind: RuntimeErrorKind::StepLimitExceeded,
                            span,
                        });
                    }
                    steps = mb_next;
                    let Some(subject) = mb.extract_part_scrubbed(part, sep) else {
                        return Ok(ControlFlow::Continue(()));
                    };
                    match eval_subject_against_keys(
                        subject.as_bytes(),
                        &prepared,
                        comparator,
                        match_spec,
                        limits,
                        limits.max_header_match_bytes,
                        capture,
                        &mut steps,
                        span,
                    )? {
                        MatchAttempt::Matched(caps) => {
                            matched_caps = Some(caps);
                            Ok(ControlFlow::Break(()))
                        }
                        MatchAttempt::NoMatch => Ok(ControlFlow::Continue(())),
                    }
                }) {
                    err = Some(e);
                    return false;
                }
                matched_caps.is_none()
            });

            self.steps_executed = steps;
            if let Some(e) = err {
                return Err(e);
            }
            if let Some(caps) = matched_caps {
                self.record_captures(caps, span)?;
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn eval_envelope(
        &mut self,
        part: AddressPart,
        comparator: ComparatorKind,
        match_spec: &MatchSpec,
        envelope_parts: &[String],
        keys: &[CompiledKey],
        span: Span,
    ) -> Result<bool, RuntimeError> {
        let capture = self.is_capture_enabled();
        let sep = self.subaddress_separator;
        let prepared = self.prepare_keys(keys, comparator, match_spec, span)?;

        #[cfg(feature = "ext-relational")]
        if let MatchSpec::Relational(RelationalMatch::Count(op)) = match_spec {
            let mut count = 0usize;
            for env_part in dedup_ascii_case_insensitive(envelope_parts) {
                self.charge_steps(1, span)?;
                let raw_opt = if env_part.eq_ignore_ascii_case("from") {
                    self.msg.envelope_from()
                } else if env_part.eq_ignore_ascii_case("to") {
                    self.msg.envelope_to()
                } else {
                    None
                };
                let Some(raw_addr) = raw_opt else {
                    continue;
                };
                self.charge_scan_bytes(raw_addr.len(), span)?;
                let unfolded =
                    unfold_and_trim_header_bounded(raw_addr, self.limits.max_header_match_bytes)
                        .map_err(|kind| RuntimeError { kind, span })?;
                let trimmed = unfolded.as_str();
                if trimmed.is_empty() || trimmed == "<>" {
                    continue;
                }
                if let Some(mb) = parse_single_addr_spec(trimmed) {
                    if mb.extract_part_scrubbed(part, sep).is_some() {
                        count = count.saturating_add(1);
                    }
                } else if extract_unqualified_postmaster(trimmed, part).is_some() {
                    count = count.saturating_add(1);
                }
            }
            return self.eval_count_keys(*op, comparator, count, &prepared, span);
        }

        for env_part in envelope_parts {
            self.charge_steps(1, span)?;
            let raw_opt = if env_part.eq_ignore_ascii_case("from") {
                self.msg.envelope_from()
            } else if env_part.eq_ignore_ascii_case("to") {
                self.msg.envelope_to()
            } else {
                None
            };

            let Some(raw_addr) = raw_opt else {
                continue;
            };
            self.charge_scan_bytes(raw_addr.len(), span)?;

            let unfolded =
                unfold_and_trim_header_bounded(raw_addr, self.limits.max_header_match_bytes)
                    .map_err(|kind| RuntimeError { kind, span })?;
            let trimmed = unfolded.as_str();
            if trimmed.is_empty() || trimmed == "<>" {
                if part == AddressPart::Detail {
                    continue;
                }
                let mut steps = self.steps_executed;
                let attempt = eval_subject_against_keys(
                    b"",
                    &prepared,
                    comparator,
                    match_spec,
                    self.limits,
                    self.limits.max_header_match_bytes,
                    capture,
                    &mut steps,
                    span,
                );
                self.steps_executed = steps;
                if let MatchAttempt::Matched(caps) = attempt? {
                    self.record_captures(caps, span)?;
                    return Ok(true);
                }
                continue;
            }

            if let Some(mb) = parse_single_addr_spec(trimmed) {
                let Some(subject) = mb.extract_part_scrubbed(part, sep) else {
                    continue;
                };
                let mut steps = self.steps_executed;
                let attempt = eval_subject_against_keys(
                    subject.as_bytes(),
                    &prepared,
                    comparator,
                    match_spec,
                    self.limits,
                    self.limits.max_header_match_bytes,
                    capture,
                    &mut steps,
                    span,
                );
                self.steps_executed = steps;
                if let MatchAttempt::Matched(caps) = attempt? {
                    self.record_captures(caps, span)?;
                    return Ok(true);
                }
            } else if let Some(postmaster) = extract_unqualified_postmaster(trimmed, part) {
                let mut steps = self.steps_executed;
                let attempt = eval_subject_against_keys(
                    postmaster.as_bytes(),
                    &prepared,
                    comparator,
                    match_spec,
                    self.limits,
                    self.limits.max_header_match_bytes,
                    capture,
                    &mut steps,
                    span,
                );
                self.steps_executed = steps;
                if let MatchAttempt::Matched(caps) = attempt? {
                    self.record_captures(caps, span)?;
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    #[cfg(feature = "ext-variables")]
    fn eval_string_test(
        &mut self,
        comparator: ComparatorKind,
        match_spec: &MatchSpec,
        sources: &[String],
        keys: &[CompiledKey],
        span: Span,
    ) -> Result<bool, RuntimeError> {
        let capture = self.is_capture_enabled();
        let prepared = self.prepare_keys(keys, comparator, match_spec, span)?;

        #[cfg(feature = "ext-relational")]
        if let MatchSpec::Relational(RelationalMatch::Count(op)) = match_spec {
            return self.eval_count_keys(*op, comparator, sources.len(), &prepared, span);
        }

        for src in sources {
            self.charge_scan_bytes(src.len(), span)?;
            let mut steps = self.steps_executed;
            let attempt = eval_subject_against_keys(
                src.as_bytes(),
                &prepared,
                comparator,
                match_spec,
                self.limits,
                self.limits.max_header_match_bytes,
                capture,
                &mut steps,
                span,
            );
            self.steps_executed = steps;
            if let MatchAttempt::Matched(caps) = attempt? {
                self.record_captures(caps, span)?;
                return Ok(true);
            }
        }
        Ok(false)
    }

    #[cfg(feature = "ext-body")]
    fn eval_body(
        &mut self,
        comparator: ComparatorKind,
        match_spec: &MatchSpec,
        transform: &CompiledBodyTransform,
        keys: &[CompiledKey],
        span: Span,
    ) -> Result<bool, RuntimeError> {
        // RFC 5173 §6: `body` never modifies match variables `${0}`..`${9}`.
        let capture = false;
        let prepared = self.prepare_keys(keys, comparator, match_spec, span)?;

        let runtime_transform = match transform {
            CompiledBodyTransform::Raw => {
                #[cfg(feature = "ext-relational")]
                if let MatchSpec::Relational(RelationalMatch::Count(op)) = match_spec {
                    self.charge_steps(1, span)?;
                    return self.eval_count_keys(*op, comparator, 1, &prepared, span);
                }
                let raw = self.msg.body_raw();
                self.charge_scan_bytes(raw.len(), span)?;
                let mut steps = self.steps_executed;
                let attempt = eval_subject_against_keys(
                    raw,
                    &prepared,
                    comparator,
                    match_spec,
                    self.limits,
                    self.limits.max_body_match_bytes,
                    capture,
                    &mut steps,
                    span,
                );
                self.steps_executed = steps;
                return Ok(matches!(attempt?, MatchAttempt::Matched(_)));
            }
            CompiledBodyTransform::Content(pats) => {
                let expanded = self.expand_string_list(pats, span)?;
                self.charge_steps(expanded.as_slice().len().max(1), span)?;
                let compiled = CompiledContentPatterns::compile(expanded.as_slice());
                drop(expanded);
                RuntimeBodyTransform::Content(compiled)
            }
            CompiledBodyTransform::Text => RuntimeBodyTransform::Text,
        };

        #[cfg(feature = "ext-relational")]
        if let MatchSpec::Relational(RelationalMatch::Count(op)) = match_spec {
            let mut count = 0usize;
            let mut steps = self.steps_executed;
            let max_steps = self.limits.max_steps;
            let mut err: Option<RuntimeError> = None;

            self.msg.body_parts(&mut |part| {
                let pattern_cost = match &runtime_transform {
                    RuntimeBodyTransform::Content(compiled) => compiled.pattern_count(),
                    RuntimeBodyTransform::Text => 0,
                };
                let ct_chunks = part.content_type.len() / SCAN_STEP_CHUNK_BYTES;
                let part_cost = 1usize
                    .saturating_add(ct_chunks)
                    .saturating_add(pattern_cost);
                let next_part = steps.saturating_add(part_cost);
                if next_part > max_steps {
                    err = Some(RuntimeError {
                        kind: RuntimeErrorKind::StepLimitExceeded,
                        span,
                    });
                    return false;
                }
                steps = next_part;
                if extract_runtime_part_subject(&part, &runtime_transform).is_some() {
                    count = count.saturating_add(1);
                }
                true
            });
            self.steps_executed = steps;
            if let Some(e) = err {
                return Err(e);
            }
            return self.eval_count_keys(*op, comparator, count, &prepared, span);
        }

        let mut matched = false;
        let mut err: Option<RuntimeError> = None;
        let mut steps = self.steps_executed;
        let limits = self.limits;

        self.msg.body_parts(&mut |part| {
            let pattern_cost = match &runtime_transform {
                RuntimeBodyTransform::Content(compiled) => compiled.pattern_count(),
                RuntimeBodyTransform::Text => 0,
            };
            let ct_chunks = part.content_type.len() / SCAN_STEP_CHUNK_BYTES;
            let part_cost = 1usize
                .saturating_add(ct_chunks)
                .saturating_add(pattern_cost);
            let next_part = steps.saturating_add(part_cost);
            if next_part > limits.max_steps {
                err = Some(RuntimeError {
                    kind: RuntimeErrorKind::StepLimitExceeded,
                    span,
                });
                return false;
            }
            steps = next_part;

            let Some(subject) = extract_runtime_part_subject(&part, &runtime_transform) else {
                return true;
            };
            let chunk_cost = subject.len() / SCAN_STEP_CHUNK_BYTES;
            let next_scan = steps.saturating_add(chunk_cost);
            if next_scan > limits.max_steps {
                err = Some(RuntimeError {
                    kind: RuntimeErrorKind::StepLimitExceeded,
                    span,
                });
                return false;
            }
            steps = next_scan;

            match eval_subject_against_keys(
                subject,
                &prepared,
                comparator,
                match_spec,
                limits,
                limits.max_body_match_bytes,
                capture,
                &mut steps,
                span,
            ) {
                Ok(MatchAttempt::Matched(caps)) => {
                    drop(caps);
                    matched = true;
                    false
                }
                Ok(MatchAttempt::NoMatch) => true,
                Err(e) => {
                    err = Some(e);
                    false
                }
            }
        });

        self.steps_executed = steps;
        if let Some(e) = err {
            return Err(e);
        }
        Ok(matched)
    }

    #[cfg(feature = "ext-spam-virus")]
    fn eval_single_value(
        &mut self,
        comparator: ComparatorKind,
        match_spec: &MatchSpec,
        subject: &[u8],
        count_value: usize,
        keys: &[CompiledKey],
        span: Span,
    ) -> Result<bool, RuntimeError> {
        let capture = self.is_capture_enabled();
        let prepared = self.prepare_keys(keys, comparator, match_spec, span)?;

        #[cfg(feature = "ext-relational")]
        if let MatchSpec::Relational(RelationalMatch::Count(op)) = match_spec {
            return self.eval_count_keys(*op, comparator, count_value, &prepared, span);
        }
        #[cfg(not(feature = "ext-relational"))]
        let _ = count_value;

        let mut steps = self.steps_executed;
        let attempt = eval_subject_against_keys(
            subject,
            &prepared,
            comparator,
            match_spec,
            self.limits,
            self.limits.max_header_match_bytes,
            capture,
            &mut steps,
            span,
        );
        self.steps_executed = steps;
        if let MatchAttempt::Matched(caps) = attempt? {
            self.record_captures(caps, span)?;
            return Ok(true);
        }
        Ok(false)
    }

    #[cfg(feature = "ext-date")]
    #[allow(clippy::too_many_arguments)]
    fn eval_date(
        &mut self,
        comparator: ComparatorKind,
        match_spec: &MatchSpec,
        index: Option<IndexSpec>,
        zone: &CompiledZone,
        header_name: &str,
        date_part: &CompiledDatePart,
        keys: &[CompiledKey],
        span: Span,
    ) -> Result<bool, RuntimeError> {
        let hdr = self.expand_str(header_name, span)?;
        let Some(part) = self.resolve_date_part(date_part, span)? else {
            return Ok(false);
        };
        let Some(zone_mode) = self.resolve_zone_mode(zone, span)? else {
            return Ok(false);
        };
        let clock = self.clock.unwrap_or_else(|| {
            EvalClock::utc(0).with_local_offset_minutes(self.msg.default_timezone_offset_minutes())
        });
        let capture = self.is_capture_enabled();
        let prepared = self.prepare_keys(keys, comparator, match_spec, span)?;

        // RFC 5260 §4: unindexed `date` defaults to `:index 1`.
        let effective_index = index.unwrap_or(IndexSpec {
            index: 1,
            last: false,
        });
        let selected = self.collect_single_indexed_header(
            hdr.as_str(),
            effective_index,
            self.limits.max_header_match_bytes,
            span,
        )?;

        let formatted = if let Some(ref unfolded) = selected {
            if let Some(slice) = extract_header_date_slice(hdr.as_str(), unfolded.as_str()) {
                if let Some(parsed) = parse_rfc5322_datetime(slice) {
                    parsed.format_part(part, zone_mode, clock).map(ScrubString)
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };

        #[cfg(feature = "ext-relational")]
        if let MatchSpec::Relational(RelationalMatch::Count(op)) = match_spec {
            let count = usize::from(formatted.is_some());
            return self.eval_count_keys(*op, comparator, count, &prepared, span);
        }

        let Some(formatted_str) = formatted else {
            return Ok(false);
        };

        let mut steps = self.steps_executed;
        let attempt = eval_subject_against_keys(
            formatted_str.as_str().as_bytes(),
            &prepared,
            comparator,
            match_spec,
            self.limits,
            self.limits.max_header_match_bytes,
            capture,
            &mut steps,
            span,
        );
        self.steps_executed = steps;
        if let MatchAttempt::Matched(caps) = attempt? {
            self.record_captures(caps, span)?;
            return Ok(true);
        }
        Ok(false)
    }

    #[cfg(feature = "ext-date")]
    fn eval_currentdate(
        &mut self,
        comparator: ComparatorKind,
        match_spec: &MatchSpec,
        zone: &CompiledZone,
        date_part: &CompiledDatePart,
        keys: &[CompiledKey],
        span: Span,
    ) -> Result<bool, RuntimeError> {
        let Some(clock) = self.clock else {
            return Err(RuntimeError {
                kind: RuntimeErrorKind::MissingTimestamp,
                span,
            });
        };
        let Some(part) = self.resolve_date_part(date_part, span)? else {
            return Ok(false);
        };
        let Some(zone_mode) = self.resolve_zone_mode(zone, span)? else {
            return Ok(false);
        };
        let formatted = format_currentdate(clock, part, zone_mode).map(ScrubString);
        let capture = self.is_capture_enabled();
        let prepared = self.prepare_keys(keys, comparator, match_spec, span)?;

        #[cfg(feature = "ext-relational")]
        if let MatchSpec::Relational(RelationalMatch::Count(op)) = match_spec {
            let count = usize::from(formatted.is_some());
            return self.eval_count_keys(*op, comparator, count, &prepared, span);
        }

        let Some(text) = formatted else {
            return Ok(false);
        };
        let mut steps = self.steps_executed;
        let attempt = eval_subject_against_keys(
            text.as_str().as_bytes(),
            &prepared,
            comparator,
            match_spec,
            self.limits,
            self.limits.max_header_match_bytes,
            capture,
            &mut steps,
            span,
        );
        self.steps_executed = steps;
        if let MatchAttempt::Matched(caps) = attempt? {
            self.record_captures(caps, span)?;
            return Ok(true);
        }
        Ok(false)
    }

    #[cfg(feature = "ext-date")]
    fn resolve_date_part(
        &mut self,
        date_part: &CompiledDatePart,
        #[cfg_attr(not(feature = "ext-variables"), allow(unused_variables))] span: Span,
    ) -> Result<Option<DatePart>, RuntimeError> {
        match date_part {
            CompiledDatePart::Static(p) => Ok(Some(*p)),
            #[cfg(feature = "ext-variables")]
            CompiledDatePart::Dynamic(tmpl) => {
                let s = self.expand_str(tmpl, span)?;
                Ok(DatePart::parse(s.as_str()))
            }
        }
    }

    #[cfg(feature = "ext-date")]
    fn resolve_zone_mode(
        &mut self,
        zone: &CompiledZone,
        #[cfg_attr(not(feature = "ext-variables"), allow(unused_variables))] span: Span,
    ) -> Result<Option<ZoneMode>, RuntimeError> {
        match zone {
            CompiledZone::Mode(m) => Ok(Some(*m)),
            #[cfg(feature = "ext-variables")]
            CompiledZone::Dynamic(tmpl) => {
                let s = self.expand_str(tmpl, span)?;
                Ok(
                    parse_zone_arg(s.as_str()).map(|(offset_minutes, minus_zero)| {
                        ZoneMode::Fixed {
                            offset_minutes,
                            minus_zero,
                        }
                    }),
                )
            }
        }
    }

    #[cfg(feature = "ext-relational")]
    fn eval_count_keys(
        &mut self,
        op: RelationalOp,
        comparator: ComparatorKind,
        count: usize,
        keys: &[PreparedKey<'_>],
        span: Span,
    ) -> Result<bool, RuntimeError> {
        for key in keys {
            self.charge_steps(1, span)?;
            match key {
                PreparedKey::Bytes(key_bytes)
                    if eval_relational_count(op, comparator, count, key_bytes.as_slice()) =>
                {
                    return Ok(true);
                }
                PreparedKey::Bytes(_) => {}
                #[cfg(feature = "ext-regex")]
                _ => {}
            }
        }
        Ok(false)
    }

    fn is_capture_enabled(&self) -> bool {
        #[cfg(feature = "ext-variables")]
        {
            self.vars.is_some()
        }
        #[cfg(not(feature = "ext-variables"))]
        {
            false
        }
    }
}

#[cfg(feature = "ext-body")]
enum RuntimeBodyTransform {
    Content(CompiledContentPatterns),
    Text,
}

#[cfg(feature = "ext-body")]
fn extract_runtime_part_subject<'a>(
    part: &crate::traits::BodyPart<'a>,
    transform: &RuntimeBodyTransform,
) -> Option<&'a [u8]> {
    match transform {
        RuntimeBodyTransform::Content(compiled) => {
            compiled.matches(part.content_type).then_some(part.raw)
        }
        RuntimeBodyTransform::Text => extract_part_subject(part, &BodyTransform::Text),
    }
}

#[cfg(feature = "ext-regex")]
enum PreparedRegexSubject<'a> {
    Str(HeaderCow<'a>),
    RawBytes(&'a [u8]),
}

fn remaining_steps(limits: &Limits, steps: usize) -> usize {
    limits.max_steps.saturating_sub(steps)
}

fn sieve_bytes_to_capped_captures(
    raw_caps: &[SieveBytes],
    max_variable_bytes: usize,
) -> ScrubVecString {
    let mut caps = ScrubVecString(Vec::with_capacity(raw_caps.len()));
    for sb in raw_caps {
        let s = match sb.as_str() {
            Some(valid) => String::from(truncate_utf8_at_most(valid, max_variable_bytes)),
            None => {
                let lossy = ScrubString(String::from_utf8_lossy(sb.as_bytes()).into_owned());
                String::from(truncate_utf8_at_most(lossy.as_str(), max_variable_bytes))
            }
        };
        caps.0.push(s);
    }
    caps
}

#[cfg(feature = "ext-relational")]
struct AsciiInsensitiveStr<'a>(&'a str);

#[cfg(feature = "ext-relational")]
impl PartialEq for AsciiInsensitiveStr<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.0.eq_ignore_ascii_case(other.0)
    }
}

#[cfg(feature = "ext-relational")]
impl Eq for AsciiInsensitiveStr<'_> {}

#[cfg(feature = "ext-relational")]
impl core::hash::Hash for AsciiInsensitiveStr<'_> {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        for b in self.0.as_bytes() {
            state.write_u8(b.to_ascii_lowercase());
        }
        state.write_u8(0xff);
    }
}

#[cfg(feature = "ext-relational")]
fn dedup_ascii_case_insensitive(names: &[String]) -> Vec<&str> {
    let mut seen = HashSet::with_capacity(names.len());
    let mut out = Vec::with_capacity(names.len());
    for name in names {
        if seen.insert(AsciiInsensitiveStr(name.as_str())) {
            out.push(name.as_str());
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn eval_subject_against_keys(
    subject: &[u8],
    keys: &[PreparedKey<'_>],
    comparator: ComparatorKind,
    match_spec: &MatchSpec,
    limits: &Limits,
    max_subject_bytes: usize,
    capture: bool,
    steps: &mut usize,
    span: Span,
) -> Result<MatchAttempt, RuntimeError> {
    let prepared_match_subject = if matches!(match_spec, MatchSpec::Core(MatchType::Matches))
        && comparator == ComparatorKind::AsciiCasemap
        && !keys.is_empty()
    {
        if subject.len() > max_subject_bytes {
            return Err(RuntimeError {
                kind: RuntimeErrorKind::MatchSubjectTooLarge,
                span,
            });
        }
        match core::str::from_utf8(subject) {
            Ok(text) => PreparedMatchSubject::Utf8 {
                text,
                is_ascii: text.is_ascii(),
            },
            Err(_) => PreparedMatchSubject::Raw(subject),
        }
    } else {
        PreparedMatchSubject::Raw(subject)
    };

    #[cfg(feature = "ext-regex")]
    let prepared_regex_subject = if matches!(match_spec, MatchSpec::Regex) && !keys.is_empty() {
        if subject.len() > max_subject_bytes {
            return Err(RuntimeError {
                kind: RuntimeErrorKind::MatchSubjectTooLarge,
                span,
            });
        }
        match core::str::from_utf8(subject) {
            Ok(s) => Some(PreparedRegexSubject::Str(HeaderCow::Borrowed(s))),
            Err(_) if comparator == ComparatorKind::AsciiCasemap => {
                let lossy = ScrubString(String::from_utf8_lossy(subject).into_owned());
                if lossy.as_str().len() > max_subject_bytes {
                    return Err(RuntimeError {
                        kind: RuntimeErrorKind::MatchSubjectTooLarge,
                        span,
                    });
                }
                Some(PreparedRegexSubject::Str(HeaderCow::Owned(lossy)))
            }
            Err(_) => Some(PreparedRegexSubject::RawBytes(subject)),
        }
    } else {
        None
    };

    for key in keys {
        match match_spec {
            MatchSpec::Core(mt) => {
                let key_bytes = match key {
                    PreparedKey::Bytes(b) => b.as_slice(),
                    #[cfg(feature = "ext-regex")]
                    _ => continue,
                };

                if *mt == MatchType::Matches {
                    let next = steps.saturating_add(1);
                    if next > limits.max_steps {
                        return Err(RuntimeError {
                            kind: RuntimeErrorKind::StepLimitExceeded,
                            span,
                        });
                    }
                    *steps = next;

                    let initial_budget = remaining_steps(limits, *steps)
                        .saturating_add(1)
                        .saturating_mul(SCAN_STEP_CHUNK_BYTES);
                    let mut work_budget = initial_budget;
                    let outcome = evaluate_match_budgeted_prepared(
                        comparator,
                        *mt,
                        prepared_match_subject,
                        key_bytes,
                        MatchByteLimits {
                            max_pattern_bytes: limits.max_match_pattern_bytes,
                            max_subject_bytes,
                            max_capture_bytes: limits.max_variable_bytes,
                        },
                        capture,
                        &mut work_budget,
                    )
                    .map_err(|GlobBudgetExceeded| {
                        *steps = limits.max_steps;
                        RuntimeError {
                            kind: RuntimeErrorKind::StepLimitExceeded,
                            span,
                        }
                    })?
                    .map_err(|e| map_match_error(e, span))?;

                    let consumed_work = initial_budget.saturating_sub(work_budget);
                    let work_steps = consumed_work.saturating_sub(1) / SCAN_STEP_CHUNK_BYTES;
                    let next_work = steps.saturating_add(work_steps);
                    if next_work > limits.max_steps {
                        *steps = limits.max_steps;
                        return Err(RuntimeError {
                            kind: RuntimeErrorKind::StepLimitExceeded,
                            span,
                        });
                    }
                    *steps = next_work;

                    if outcome.matched {
                        if capture {
                            let caps = sieve_bytes_to_capped_captures(
                                &outcome.captures,
                                limits.max_variable_bytes,
                            );
                            return Ok(MatchAttempt::Matched(Some(caps)));
                        }
                        return Ok(MatchAttempt::Matched(None));
                    }
                    continue;
                }

                let chunk_cost = if *mt == MatchType::Is {
                    if comparator == ComparatorKind::AsciiNumeric {
                        subject.len().max(key_bytes.len()) / SCAN_STEP_CHUNK_BYTES
                    } else {
                        subject.len().min(key_bytes.len()) / SCAN_STEP_CHUNK_BYTES
                    }
                } else {
                    subject.len() / SCAN_STEP_CHUNK_BYTES
                };
                let next = steps.saturating_add(1usize.saturating_add(chunk_cost));
                if next > limits.max_steps {
                    return Err(RuntimeError {
                        kind: RuntimeErrorKind::StepLimitExceeded,
                        span,
                    });
                }
                *steps = next;

                let outcome = evaluate_match(
                    comparator,
                    *mt,
                    subject,
                    key_bytes,
                    limits.max_match_pattern_bytes,
                    max_subject_bytes,
                    limits.max_variable_bytes,
                    false,
                )
                .map_err(|e| map_match_error(e, span))?;
                if outcome.matched {
                    return Ok(MatchAttempt::Matched(None));
                }
            }
            #[cfg(feature = "ext-relational")]
            MatchSpec::Relational(RelationalMatch::Value(op)) => {
                let key_bytes = match key {
                    PreparedKey::Bytes(b) => b.as_slice(),
                    #[cfg(feature = "ext-regex")]
                    _ => continue,
                };
                let chunk_cost = if comparator == ComparatorKind::AsciiNumeric {
                    subject.len().max(key_bytes.len()) / SCAN_STEP_CHUNK_BYTES
                } else {
                    subject.len().min(key_bytes.len()) / SCAN_STEP_CHUNK_BYTES
                };
                let next = steps.saturating_add(1usize.saturating_add(chunk_cost));
                if next > limits.max_steps {
                    return Err(RuntimeError {
                        kind: RuntimeErrorKind::StepLimitExceeded,
                        span,
                    });
                }
                *steps = next;

                if eval_relational_value(*op, comparator, subject, key_bytes) {
                    return Ok(MatchAttempt::Matched(None));
                }
            }
            #[cfg(feature = "ext-relational")]
            MatchSpec::Relational(RelationalMatch::Count(_)) => {}
            #[cfg(feature = "ext-regex")]
            MatchSpec::Regex => {
                let re = match key {
                    PreparedKey::StaticRegex(re) => *re,
                    #[cfg(all(feature = "ext-regex", feature = "ext-variables"))]
                    PreparedKey::RuntimeRegex(re) => re,
                    _ => continue,
                };
                let chunk_cost = subject.len() / SCAN_STEP_CHUNK_BYTES;
                let next = steps.saturating_add(1usize.saturating_add(chunk_cost));
                if next > limits.max_steps {
                    return Err(RuntimeError {
                        kind: RuntimeErrorKind::StepLimitExceeded,
                        span,
                    });
                }
                *steps = next;

                match prepared_regex_subject.as_ref() {
                    Some(PreparedRegexSubject::Str(prepared_str)) => {
                        match re.eval_prepared_str(
                            prepared_str.as_str(),
                            max_subject_bytes,
                            limits.max_variable_bytes,
                            capture,
                        ) {
                            Ok(Some(raw_caps)) => {
                                if !capture {
                                    return Ok(MatchAttempt::Matched(None));
                                }
                                let caps = sieve_bytes_to_capped_captures(
                                    &raw_caps,
                                    limits.max_variable_bytes,
                                );
                                return Ok(MatchAttempt::Matched(Some(caps)));
                            }
                            Ok(None) => {}
                            Err(err) => {
                                return Err(RuntimeError {
                                    kind: err.to_runtime_error_kind(),
                                    span,
                                });
                            }
                        }
                    }
                    Some(PreparedRegexSubject::RawBytes(raw)) => {
                        match re.eval(raw, max_subject_bytes, limits.max_variable_bytes, capture) {
                            Ok(Some(caps)) => {
                                return Ok(MatchAttempt::Matched(if capture {
                                    Some(ScrubVecString(caps))
                                } else {
                                    None
                                }));
                            }
                            Ok(None) => {}
                            Err(err) => {
                                return Err(RuntimeError {
                                    kind: err.to_runtime_error_kind(),
                                    span,
                                });
                            }
                        }
                    }
                    None => {}
                }
            }
        }
    }
    Ok(MatchAttempt::NoMatch)
}

fn extract_unqualified_postmaster(trimmed: &str, part: AddressPart) -> Option<&str> {
    let bare = trimmed
        .strip_prefix('<')
        .and_then(|s| s.strip_suffix('>'))
        .unwrap_or(trimmed);
    if !bare.eq_ignore_ascii_case("postmaster") {
        return None;
    }
    match part {
        AddressPart::All | AddressPart::Localpart | AddressPart::User => Some(bare),
        AddressPart::Domain | AddressPart::Detail => None,
    }
}

fn cmd_span(cmd: &IrCommand) -> Span {
    match cmd {
        IrCommand::Keep { span }
        | IrCommand::Discard { span }
        | IrCommand::Stop { span }
        | IrCommand::FileInto { span, .. }
        | IrCommand::Redirect { span, .. }
        | IrCommand::Custom { span, .. } => *span,
        #[cfg(feature = "ext-variables")]
        IrCommand::Set { span, .. } => *span,
        #[cfg(feature = "ext-ihave")]
        IrCommand::Error { span, .. } => *span,
        IrCommand::If {
            branches,
            else_branch,
        } => branches
            .first()
            .map(|(test, _)| test_span(test))
            .or_else(|| {
                else_branch
                    .as_ref()
                    .and_then(|cmds| cmds.first().map(cmd_span))
            })
            .unwrap_or_else(|| Span::new(1, 1, 0, 0)),
    }
}

fn cancels_keep(copy: bool) -> bool {
    #[cfg(feature = "ext-copy")]
    {
        cancels_implicit_keep(copy)
    }
    #[cfg(not(feature = "ext-copy"))]
    {
        let _ = copy;
        true
    }
}

struct MeteredSink<'a> {
    inner: &'a mut dyn ActionSink,
    explicit_actions_emitted: usize,
    actions_emitted: usize,
    max_actions: usize,
    limit_exceeded: bool,
    rejected: Option<ActionError>,
    emitted_cancels_keep: bool,
}

impl ActionSink for MeteredSink<'_> {
    fn emit(&mut self, action: Action<'_>) -> Result<(), ActionError> {
        if self.limit_exceeded {
            return Err(ActionError::new("action_limit_exceeded"));
        }
        if let Some(err) = self.rejected {
            return Err(err);
        }
        if matches!(action, Action::Keep { implicit: true }) {
            let err = ActionError::new("invalid_implicit_keep");
            self.rejected = Some(err);
            return Err(err);
        }

        let next_explicit = self.explicit_actions_emitted.saturating_add(1);
        if next_explicit > self.max_actions {
            self.limit_exceeded = true;
            return Err(ActionError::new("action_limit_exceeded"));
        }

        let cancels = match action {
            Action::Keep { implicit: false } | Action::Discard => true,
            Action::FileInto { copy, .. } | Action::Redirect { copy, .. } => !copy,
            _ => false,
        };

        if let Err(err) = self.inner.emit(action) {
            self.rejected = Some(err);
            return Err(err);
        }
        self.explicit_actions_emitted = next_explicit;
        self.actions_emitted = self.actions_emitted.saturating_add(1);
        if cancels {
            self.emitted_cancels_keep = true;
        }
        Ok(())
    }
}

fn test_span(test: &IrTest) -> Span {
    match test {
        IrTest::True { span }
        | IrTest::False { span }
        | IrTest::Not { span, .. }
        | IrTest::AllOf { span, .. }
        | IrTest::AnyOf { span, .. }
        | IrTest::Exists { span, .. }
        | IrTest::Size { span, .. }
        | IrTest::Header { span, .. }
        | IrTest::Address { span, .. }
        | IrTest::Envelope { span, .. }
        | IrTest::Custom { span, .. } => *span,
        #[cfg(feature = "ext-variables")]
        IrTest::StringTest { span, .. } => *span,
        #[cfg(feature = "ext-body")]
        IrTest::Body { span, .. } => *span,
        #[cfg(feature = "ext-spam-virus")]
        IrTest::SpamTest { span, .. } | IrTest::VirusTest { span, .. } => *span,
        #[cfg(feature = "ext-date")]
        IrTest::Date { span, .. } | IrTest::CurrentDate { span, .. } => *span,
    }
}

fn map_match_error(err: MatchError, span: Span) -> RuntimeError {
    let kind = match err {
        MatchError::PatternTooLarge | MatchError::InvalidUtf8 => {
            RuntimeErrorKind::MatchPatternTooLarge
        }
        MatchError::SubjectTooLarge => RuntimeErrorKind::MatchSubjectTooLarge,
        MatchError::UnsupportedMatchType => RuntimeErrorKind::StepLimitExceeded,
    };
    RuntimeError { kind, span }
}

/// Unfolds RFC 5322/5228 `CRLF + WSP` and trims leading/trailing ASCII whitespace (`SP`, `HTAB`, `CR`, `LF`),
/// failing closed before allocating past `max_bytes`.
fn unfold_and_trim_header_bounded(
    raw: &str,
    max_bytes: usize,
) -> Result<HeaderCow<'_>, RuntimeErrorKind> {
    let is_ws = |c: char| matches!(c, ' ' | '\t' | '\r' | '\n');
    let trimmed = raw.trim_matches(is_ws);
    if !trimmed.contains("\r\n") {
        if trimmed.len() > max_bytes {
            return Err(RuntimeErrorKind::MatchSubjectTooLarge);
        }
        return Ok(HeaderCow::Borrowed(trimmed));
    }

    let bytes = trimmed.as_bytes();
    let mut out = ScrubBytes(Vec::with_capacity(bytes.len().min(max_bytes)));
    let mut idx = 0usize;

    while let Some(&b) = bytes.get(idx) {
        if b == b'\r'
            && bytes.get(idx.saturating_add(1)) == Some(&b'\n')
            && matches!(bytes.get(idx.saturating_add(2)), Some(b' ' | b'\t'))
        {
            idx = idx.saturating_add(2);
            continue;
        }
        if out.0.len() >= max_bytes {
            return Err(RuntimeErrorKind::MatchSubjectTooLarge);
        }
        out.0.push(b);
        idx = idx.saturating_add(1);
    }

    let raw_vec = core::mem::take(&mut out.0);
    let unfolded = match String::from_utf8(raw_vec) {
        Ok(s) => s,
        Err(e) => {
            #[allow(unused_mut)]
            let mut bad = e.into_bytes();
            let lossy = String::from_utf8_lossy(&bad).into_owned();
            #[cfg(feature = "zeroize")]
            {
                use zeroize::Zeroize;
                bad.zeroize();
            }
            lossy
        }
    };
    Ok(HeaderCow::Owned(ScrubString(unfolded)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Compiler;
    use crate::parser::parse;
    use crate::policy::{Capabilities, ParseLimits, Policy};
    use crate::traits::{OwnedAction, VecActionSink};

    struct TestMsg<'a> {
        size: u64,
        from: Option<&'a str>,
        to: Option<&'a str>,
        headers: &'a [(&'a str, &'a str)],
    }

    impl MessageView for TestMsg<'_> {
        fn size_bytes(&self) -> u64 {
            self.size
        }
        fn envelope_from(&self) -> Option<&str> {
            self.from
        }
        fn envelope_to(&self) -> Option<&str> {
            self.to
        }
        fn header_values(&self, name: &str, f: &mut dyn FnMut(&str) -> bool) {
            for (k, v) in self.headers {
                if k.eq_ignore_ascii_case(name) && !f(v) {
                    break;
                }
            }
        }
    }

    #[test]
    fn implicit_keep_and_stop_semantics() {
        let ast = parse(r#"if true { stop; } discard;"#, &ParseLimits::default()).expect("parse");
        let script = Compiler::new(Policy::default())
            .compile(&ast)
            .expect("compile");
        let msg = TestMsg {
            size: 100,
            from: Some("a@b.example"),
            to: Some("c@d.example"),
            headers: &[],
        };
        let mut sink = VecActionSink::default();
        let outcome = script.run(&msg, &mut sink).expect("run");
        assert!(outcome.implicit_keep);
        assert!(outcome.stopped);
        assert_eq!(sink.actions, vec![OwnedAction::Keep { implicit: true }]);
    }

    #[test]
    fn header_unfolding_and_envelope_null_reverse_path() {
        let ast = parse(
            r#"
            require ["envelope", "fileinto"];
            if allof (
                envelope :is "from" "",
                header :is "Subject" "Hello  World"
            ) {
                fileinto "Bounces";
            }
            "#,
            &ParseLimits::default(),
        )
        .expect("parse");
        let script =
            Compiler::new(Policy::default().with_capabilities(Capabilities::rfc5228_core()))
                .compile(&ast)
                .expect("compile");
        let msg = TestMsg {
            size: 100,
            from: Some(""),
            to: Some("u@example.com"),
            headers: &[("Subject", "  Hello\r\n  World \r\n")],
        };
        let mut sink = VecActionSink::default();
        let outcome = script.run(&msg, &mut sink).expect("run");
        assert!(!outcome.implicit_keep);
        assert_eq!(
            sink.actions,
            vec![OwnedAction::FileInto {
                mailbox: "Bounces".to_owned(),
                copy: false,
            }]
        );
    }

    #[test]
    fn dyn_dispatch_works() {
        let ast = parse(r#"if size :over 50 { keep; }"#, &ParseLimits::default()).expect("parse");
        let script = Compiler::new(Policy::default())
            .compile(&ast)
            .expect("compile");
        let msg = TestMsg {
            size: 51,
            from: None,
            to: None,
            headers: &[],
        };
        let msg_dyn: &dyn MessageView = &msg;
        let mut sink = VecActionSink::default();
        let sink_dyn: &mut dyn ActionSink = &mut sink;
        let outcome = script.run(msg_dyn, sink_dyn).expect("run");
        assert!(!outcome.implicit_keep);
        assert_eq!(sink.actions, vec![OwnedAction::Keep { implicit: false }]);
    }
}
