// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Diagnostics, exact `line:col` spans, AST `Visitor` linting, `Policy` enforcement,
//! and canary-secret redaction integration tests.

use core::ops::ControlFlow;

use rfc5228_sieve::{
    Action, ActionError, ActionSink, Capabilities, CompileError, CompileErrorKind, Compiler,
    CustomAction, CustomArg, CustomTest, EvalContext, LexError, LexErrorKind, Limits, MessageView,
    ParseError, ParseErrorKind, ParseLimits, Policy, RuntimeError, RuntimeErrorKind, Span,
    VecActionSink, ast, parse,
};

struct CanaryMsg {
    size: u64,
    env_from: Option<String>,
    env_to: Option<String>,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl MessageView for CanaryMsg {
    fn size_bytes(&self) -> u64 {
        self.size
    }

    fn envelope_from(&self) -> Option<&str> {
        self.env_from.as_deref()
    }

    fn envelope_to(&self) -> Option<&str> {
        self.env_to.as_deref()
    }

    fn header_values(&self, name: &str, f: &mut dyn FnMut(&str) -> bool) {
        for (k, v) in &self.headers {
            if k.eq_ignore_ascii_case(name) && !f(v) {
                break;
            }
        }
    }

    fn body_raw(&self) -> &[u8] {
        &self.body
    }
}

#[test]
fn all_public_error_types_implement_core_error_and_display() {
    fn assert_error<E: core::error::Error>(e: &E) {
        assert!(!e.to_string().is_empty());
    }

    let span = Span {
        line: 1,
        col: 1,
        start: 0,
        end: 1,
    };
    let lex = LexError {
        kind: LexErrorKind::UnexpectedCharacter,
        span,
    };
    let parse_err = ParseError {
        kind: ParseErrorKind::UnexpectedEof,
        span,
    };
    let compile_err = CompileError {
        kind: CompileErrorKind::UnknownCommand,
        span,
        detail: Some("bogus".to_owned()),
    };
    let runtime_err = RuntimeError {
        kind: RuntimeErrorKind::StepLimitExceeded,
        span,
    };
    let action_err = ActionError { code: "rejected" };

    assert_error(&lex);
    assert_error(&parse_err);
    assert_error(&compile_err);
    assert_error(&runtime_err);
    assert_error(&action_err);
}

#[test]
fn span_merge_and_exact_lex_parse_line_col_positions() {
    let a = Span {
        line: 1,
        col: 2,
        start: 1,
        end: 3,
    };
    let b = Span {
        line: 2,
        col: 5,
        start: 10,
        end: 14,
    };
    let merged = a.merge(b);
    assert_eq!(merged.line, 1);
    assert_eq!(merged.col, 2);
    assert_eq!(merged.start, 1);
    assert_eq!(merged.end, 14);

    // Unterminated string on line 2, col 9.
    let err = parse("keep;\n        \"unterminated", &ParseLimits::default()).unwrap_err();
    assert_eq!(
        err.kind,
        ParseErrorKind::Lex(LexErrorKind::UnterminatedString)
    );
    assert_eq!(err.span.line, 2);
    assert_eq!(err.span.col, 9);

    // Unterminated block comment on line 2, col 3.
    let err = parse("keep;\n  /* never closed", &ParseLimits::default()).unwrap_err();
    assert_eq!(
        err.kind,
        ParseErrorKind::Lex(LexErrorKind::UnterminatedComment)
    );
    assert_eq!(err.span.line, 2);
    assert_eq!(err.span.col, 3);

    // Unterminated text: block.
    let err = parse(
        "if header :is \"S\" text:\nhello\n",
        &ParseLimits::default(),
    )
    .unwrap_err();
    assert_eq!(
        err.kind,
        ParseErrorKind::Lex(LexErrorKind::UnterminatedMultilineText)
    );
    assert_eq!(err.span.line, 1);

    // Invalid token on text: header line.
    let err = parse(
        "if header :is \"S\" text: bogus\n.\n{ keep; }",
        &ParseLimits::default(),
    )
    .unwrap_err();
    assert_eq!(
        err.kind,
        ParseErrorKind::Lex(LexErrorKind::InvalidMultilineHeader)
    );

    // Integer overflow on huge K/M/G literal.
    let err = parse(
        "if size :over 99999999999999999999G { keep; }",
        &ParseLimits::default(),
    )
    .unwrap_err();
    assert_eq!(err.kind, ParseErrorKind::Lex(LexErrorKind::NumberOverflow));

    // Unexpected character after multibyte UTF-8 scalar verifies 1-based scalar column, not byte offset.
    // "if header :is \"café\" @;" -> '@' is at 1-based char col 22.
    let err = parse("if header :is \"café\" @;", &ParseLimits::default()).unwrap_err();
    assert_eq!(
        err.kind,
        ParseErrorKind::Lex(LexErrorKind::UnexpectedCharacter)
    );
    assert_eq!(err.span.line, 1);
    assert_eq!(err.span.col, 22);

    // Unexpected delimiter `]` after `keep` -> UnexpectedToken on line 2, col 1.
    let err = parse("keep\n]", &ParseLimits::default()).unwrap_err();
    assert_eq!(err.kind, ParseErrorKind::UnexpectedToken);
    assert_eq!(err.span.line, 2);
    assert_eq!(err.span.col, 1);

    let err = parse("if true {", &ParseLimits::default()).unwrap_err();
    assert_eq!(err.kind, ParseErrorKind::UnexpectedEof);
}

#[test]
fn parse_limits_enforce_exact_error_kinds() {
    let small_bytes = ParseLimits::default().with_max_script_bytes(4);
    let err = parse("keep;", &small_bytes).unwrap_err();
    assert!(matches!(
        err.kind,
        ParseErrorKind::ScriptTooLarge | ParseErrorKind::Lex(LexErrorKind::ScriptTooLarge)
    ));

    let small_tokens = ParseLimits::default().with_max_tokens(2);
    let err = parse("keep; keep;", &small_tokens).unwrap_err();
    assert!(matches!(
        err.kind,
        ParseErrorKind::TokenLimitExceeded | ParseErrorKind::Lex(LexErrorKind::TokenLimitExceeded)
    ));

    let small_string = ParseLimits::default().with_max_string_bytes(3);
    let err = parse("redirect \"abcd\";", &small_string).unwrap_err();
    assert!(matches!(
        err.kind,
        ParseErrorKind::StringTooLarge | ParseErrorKind::Lex(LexErrorKind::StringTooLarge)
    ));

    let small_depth = ParseLimits::default().with_max_nesting_depth(1);
    let err = parse("if true { if true { keep; } }", &small_depth).unwrap_err();
    assert_eq!(err.kind, ParseErrorKind::NestingTooDeep);

    let small_cmds = ParseLimits::default().with_max_commands(1);
    let err = parse("keep; discard;", &small_cmds).unwrap_err();
    assert_eq!(err.kind, ParseErrorKind::CommandLimitExceeded);

    let small_list = ParseLimits::default().with_max_list_items(2);
    let err = parse(r#"if exists ["A", "B", "C"] { keep; }"#, &small_list).unwrap_err();
    assert_eq!(err.kind, ParseErrorKind::ListTooLarge);
}

#[test]
fn compile_error_exact_spans_and_policy_forbid_command_and_test() {
    // Misplaced require on line 2, col 5.
    let ast = parse("keep;\n    require \"fileinto\";", &ParseLimits::default()).unwrap();
    let err = Compiler::new(Policy::default()).compile(&ast).unwrap_err();
    assert_eq!(err.kind, CompileErrorKind::MisplacedRequire);
    assert_eq!(err.span.line, 2);
    assert_eq!(err.span.col, 5);

    // UnknownCommand on line 2, col 3.
    let ast = parse("keep;\n  frobnicate;", &ParseLimits::default()).unwrap();
    let err = Compiler::new(Policy::default()).compile(&ast).unwrap_err();
    assert_eq!(err.kind, CompileErrorKind::UnknownCommand);
    assert_eq!(err.span.line, 2);
    assert_eq!(err.span.col, 3);

    // UnknownTest on line 1, col 4.
    let ast = parse("if mystery_test { keep; }", &ParseLimits::default()).unwrap();
    let err = Compiler::new(Policy::default()).compile(&ast).unwrap_err();
    assert_eq!(err.kind, CompileErrorKind::UnknownTest);
    assert_eq!(err.span.line, 1);
    assert_eq!(err.span.col, 4);

    // UnsupportedComparator.
    let ast = parse(
        "if header :comparator \"i;nonexistent\" :is \"Subject\" \"x\" { keep; }",
        &ParseLimits::default(),
    )
    .unwrap();
    let err = Compiler::new(Policy::default()).compile(&ast).unwrap_err();
    assert_eq!(err.kind, CompileErrorKind::UnsupportedComparator);

    // ConflictingTags (:is and :contains, :over and :under).
    let ast = parse(
        "if header :is :contains \"Subject\" \"x\" { keep; }",
        &ParseLimits::default(),
    )
    .unwrap();
    let err = Compiler::new(Policy::default()).compile(&ast).unwrap_err();
    assert_eq!(err.kind, CompileErrorKind::ConflictingTags);

    let ast = parse("if size :over :under 10 { keep; }", &ParseLimits::default()).unwrap();
    let err = Compiler::new(Policy::default()).compile(&ast).unwrap_err();
    assert_eq!(err.kind, CompileErrorKind::ConflictingTags);

    // Policy::forbid_command (case-insensitive) produces ForbiddenCommand with exact span.
    let policy_no_redir = Policy::default().forbid_command("REDIRECT");
    let ast = parse(
        "if true {\n  redirect \"a@example.com\";\n}",
        &ParseLimits::default(),
    )
    .unwrap();
    let err = Compiler::new(policy_no_redir).compile(&ast).unwrap_err();
    assert_eq!(err.kind, CompileErrorKind::ForbiddenCommand);
    assert_eq!(err.span.line, 2);
    assert_eq!(err.span.col, 3);

    // Policy::forbid_test (case-insensitive) produces ForbiddenTest with exact span.
    let policy_no_addr = Policy::default().forbid_test("Address");
    let ast = parse(
        "if allof (true,\n          address :is \"From\" \"a@b\") { keep; }",
        &ParseLimits::default(),
    )
    .unwrap();
    let err = Compiler::new(policy_no_addr).compile(&ast).unwrap_err();
    assert_eq!(err.kind, CompileErrorKind::ForbiddenTest);
    assert_eq!(err.span.line, 2);
    assert_eq!(err.span.col, 11);

    // Policy::restricted() blocks fileinto/envelope/encoded-character, allows minimal core.
    let ast_fileinto = parse("require \"fileinto\"; keep;", &ParseLimits::default()).unwrap();
    let err = Compiler::new(Policy::restricted())
        .compile(&ast_fileinto)
        .unwrap_err();
    assert_eq!(err.kind, CompileErrorKind::UnsupportedCapability);
    assert!(Capabilities::minimal().contains_name("comparator-i;octet"));
    assert!(!Capabilities::minimal().contains_name("fileinto"));
}

#[test]
fn ast_visitor_save_time_linting_and_helpers() {
    struct ExternalRedirectLinter {
        allowed_domain: &'static str,
        saw_strings: Vec<String>,
    }

    impl ast::Visitor<(String, Span)> for ExternalRedirectLinter {
        fn visit_command(&mut self, cmd: &ast::Command) -> ControlFlow<(String, Span)> {
            if cmd.name_eq_ignore_ascii_case("redirect") {
                if let Some(ast::Argument::String(target)) = cmd.args.last() {
                    if !target.value.ends_with(self.allowed_domain) {
                        return ControlFlow::Break((target.value.clone(), cmd.span));
                    }
                }
            }
            ast::walk_command(self, cmd)
        }

        fn visit_string(&mut self, lit: &ast::StringLiteral) -> ControlFlow<(String, Span)> {
            self.saw_strings.push(lit.value.clone());
            ControlFlow::Continue(())
        }
    }

    let src = concat!(
        "require \"fileinto\";\n",
        "if header :is \"Subject\" \"ok\" {\n",
        "    fileinto \"Local\";\n",
        "} else {\n",
        "    redirect \"leak@external.invalid\";\n",
        "}\n",
    );
    let script = parse(src, &ParseLimits::default()).unwrap();

    let reqs: Vec<(&str, Span)> = script.required_capabilities().collect();
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0].0, "fileinto");
    assert_eq!(reqs[0].1.line, 1);

    assert!(script.commands[1].name_eq_ignore_ascii_case("IF"));
    if let Some(ast::TestArg::Single(t)) = &script.commands[1].test_arg {
        assert_eq!(t.name.text, "header");
    } else {
        panic!("expected single test");
    }
    assert!(!script.commands[1].has_tag("nonexistent"));

    let mut linter = ExternalRedirectLinter {
        allowed_domain: "@corp.example",
        saw_strings: Vec::new(),
    };
    let flow = ast::Visitor::visit_script(&mut linter, &script);
    match flow {
        ControlFlow::Break((addr, span)) => {
            assert_eq!(addr, "leak@external.invalid");
            assert_eq!(span.line, 5);
            assert_eq!(span.col, 5);
        }
        ControlFlow::Continue(()) => panic!("expected linter to flag external redirect"),
    }
    assert!(linter.saw_strings.contains(&"Local".to_owned()));
}

struct FailingSink {
    code: &'static str,
}

impl ActionSink for FailingSink {
    fn emit(&mut self, _action: Action<'_>) -> Result<(), ActionError> {
        Err(ActionError { code: self.code })
    }
}

struct FailingCustomTest;

impl CustomTest for FailingCustomTest {
    fn name(&self) -> &str {
        "x_fail_test"
    }

    fn validate(&self, args: &[ast::Argument]) -> Result<(), ActionError> {
        if !args.is_empty() {
            return Err(ActionError { code: "no_args" });
        }
        Ok(())
    }

    fn evaluate(&self, _ctx: &EvalContext<'_>, _args: &[CustomArg]) -> Result<bool, ActionError> {
        Err(ActionError {
            code: "custom_test_err",
        })
    }
}

struct FailingCustomAction;

impl CustomAction for FailingCustomAction {
    fn name(&self) -> &str {
        "x_fail_act"
    }

    fn cancels_implicit_keep(&self, _args: &[CustomArg]) -> bool {
        false
    }

    fn validate(&self, _args: &[ast::Argument]) -> Result<(), ActionError> {
        Ok(())
    }

    fn execute(
        &self,
        _ctx: &EvalContext<'_>,
        _args: &[CustomArg],
        _sink: &mut dyn ActionSink,
    ) -> Result<(), ActionError> {
        Err(ActionError {
            code: "custom_act_err",
        })
    }
}

#[test]
fn runtime_error_spans_and_canary_secret_redaction() {
    const CANARY_HEADER: &str = "CANARY_SECRET_OTP_991122";
    const CANARY_ENV: &str = "canary.env.secret@private.invalid";
    const CANARY_BODY: &str = "CANARY_BODY_SECRET_445566";

    let big_header_val = format!("{CANARY_HEADER}-{}", "X".repeat(256));
    let msg = CanaryMsg {
        size: 1024,
        env_from: Some(CANARY_ENV.to_owned()),
        env_to: Some("rcpt@example.com".to_owned()),
        headers: vec![
            ("Subject".to_owned(), big_header_val),
            ("X-Small".to_owned(), CANARY_HEADER.to_owned()),
        ],
        body: CANARY_BODY.as_bytes().to_vec(),
    };

    let assert_redacted = |err: &RuntimeError| {
        let disp = format!("{err}");
        let dbg = format!("{err:?}");
        for canary in [CANARY_HEADER, CANARY_ENV, CANARY_BODY] {
            assert!(
                !disp.contains(canary),
                "RuntimeError Display leaked canary {canary}: {disp}"
            );
            assert!(
                !dbg.contains(canary),
                "RuntimeError Debug leaked canary {canary}: {dbg}"
            );
        }
    };

    // 1. MatchSubjectTooLarge on line 2, col 4.
    let limits_hdr = Limits::default().with_max_header_match_bytes(64);
    let ast = parse(
        "keep;\nif header :matches \"Subject\" \"*OTP*\" {\n  discard;\n}",
        &ParseLimits::default(),
    )
    .unwrap();
    let compiled = Compiler::new(Policy::default().with_limits(limits_hdr))
        .compile(&ast)
        .unwrap();
    let mut sink = VecActionSink::default();
    let err = compiled.run(&msg, &mut sink).unwrap_err();
    assert_eq!(err.kind, RuntimeErrorKind::MatchSubjectTooLarge);
    assert_eq!(err.span.line, 2);
    assert_eq!(err.span.col, 4);
    assert_redacted(&err);

    // 2. StepLimitExceeded on a tight limit.
    let limits_steps = Limits::default().with_max_steps(2);
    let ast = parse(
        "if header :is \"X-Small\" \"a\" { keep; }\nif header :is \"X-Small\" \"b\" { keep; }\nif header :is \"X-Small\" \"c\" { keep; }",
        &ParseLimits::default(),
    )
    .unwrap();
    let compiled = Compiler::new(Policy::default().with_limits(limits_steps))
        .compile(&ast)
        .unwrap();
    let mut sink = VecActionSink::default();
    let err = compiled.run(&msg, &mut sink).unwrap_err();
    assert_eq!(err.kind, RuntimeErrorKind::StepLimitExceeded);
    assert!(err.span.line >= 1);
    assert_redacted(&err);

    // 3. ActionLimitExceeded on line 2.
    let limits_acts = Limits::default().with_max_actions(1);
    let ast = parse("keep;\n  discard;", &ParseLimits::default()).unwrap();
    let compiled = Compiler::new(Policy::default().with_limits(limits_acts))
        .compile(&ast)
        .unwrap();
    let mut sink = VecActionSink::default();
    let err = compiled.run(&msg, &mut sink).unwrap_err();
    assert_eq!(err.kind, RuntimeErrorKind::ActionLimitExceeded);
    assert_eq!(err.span.line, 2);
    assert_eq!(err.span.col, 3);
    assert_redacted(&err);

    // 4. ActionRejected from failing ActionSink.
    let ast = parse("keep;", &ParseLimits::default()).unwrap();
    let compiled = Compiler::new(Policy::default()).compile(&ast).unwrap();
    let mut bad_sink = FailingSink { code: "disk_full" };
    let err = compiled.run(&msg, &mut bad_sink).unwrap_err();
    assert_eq!(
        err.kind,
        RuntimeErrorKind::ActionRejected { code: "disk_full" }
    );
    assert_eq!(err.span.line, 1);
    assert_redacted(&err);

    // 5. CustomTest validate error -> InvalidCustomExtension, and evaluate/execute error -> CustomExtensionFailed.
    let policy_custom = Policy::default()
        .register_custom_test(None, FailingCustomTest)
        .register_custom_action(None, FailingCustomAction);

    let bad_custom_ast =
        parse("if x_fail_test \"arg\" { keep; }", &ParseLimits::default()).unwrap();
    let cerr = Compiler::new(policy_custom.clone())
        .compile(&bad_custom_ast)
        .unwrap_err();
    assert_eq!(cerr.kind, CompileErrorKind::InvalidCustomExtension);

    let fail_test_ast = parse("if x_fail_test { keep; }", &ParseLimits::default()).unwrap();
    let compiled = Compiler::new(policy_custom.clone())
        .compile(&fail_test_ast)
        .unwrap();
    let mut sink = VecActionSink::default();
    let rerr = compiled.run(&msg, &mut sink).unwrap_err();
    assert_eq!(
        rerr.kind,
        RuntimeErrorKind::CustomExtensionFailed {
            code: "custom_test_err"
        }
    );
    assert_eq!(rerr.span.line, 1);
    assert_redacted(&rerr);

    let fail_act_ast = parse("x_fail_act;", &ParseLimits::default()).unwrap();
    let compiled = Compiler::new(policy_custom).compile(&fail_act_ast).unwrap();
    let mut sink = VecActionSink::default();
    let rerr = compiled.run(&msg, &mut sink).unwrap_err();
    assert_eq!(
        rerr.kind,
        RuntimeErrorKind::CustomExtensionFailed {
            code: "custom_act_err"
        }
    );
    assert_eq!(rerr.span.line, 1);
    assert_redacted(&rerr);
}
