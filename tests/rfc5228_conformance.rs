// SPDX-License-Identifier: Apache-2.0 OR MIT

//! RFC 5228 core conformance and trait-ergonomics integration tests.

use core::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use rfc5228_sieve::{
    Action, ActionError, ActionSink, Capabilities, CompileErrorKind, CompiledScript, Compiler,
    CustomAction, CustomArg, CustomTest, EvalContext, Limits, MessageView, OwnedAction,
    ParseLimits, Policy, RuntimeErrorKind, VecActionSink, ast, parse,
};

#[derive(Default)]
struct TestMsg {
    size: u64,
    env_from: Option<String>,
    env_to: Option<String>,
    headers: Vec<(String, String)>,
    header_calls: AtomicUsize,
}

impl TestMsg {
    fn new(size: u64) -> Self {
        Self {
            size,
            ..Self::default()
        }
    }

    fn with_header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_owned(), value.to_owned()));
        self
    }

    fn with_envelope(mut self, from: Option<&str>, to: Option<&str>) -> Self {
        self.env_from = from.map(str::to_owned);
        self.env_to = to.map(str::to_owned);
        self
    }
}

impl MessageView for TestMsg {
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
        self.header_calls.fetch_add(1, Ordering::Relaxed);
        for (k, v) in &self.headers {
            if k.eq_ignore_ascii_case(name) && !f(v) {
                break;
            }
        }
    }
}

fn compile_default(source: &str) -> CompiledScript {
    let ast = parse(source, &ParseLimits::default()).expect("script should parse");
    Compiler::new(Policy::default())
        .compile(&ast)
        .expect("script should compile")
}

struct CaptureTextAction;

impl CustomAction for CaptureTextAction {
    fn name(&self) -> &str {
        "x_capture"
    }

    fn cancels_implicit_keep(&self, _args: &[CustomArg]) -> bool {
        true
    }

    fn validate(&self, args: &[ast::Argument]) -> Result<(), ActionError> {
        match args {
            [ast::Argument::String(_)] => Ok(()),
            _ => Err(ActionError::new("expected_string")),
        }
    }

    fn execute(
        &self,
        _ctx: &EvalContext<'_>,
        args: &[CustomArg],
        sink: &mut dyn ActionSink,
    ) -> Result<(), ActionError> {
        sink.emit(Action::Custom {
            name: "x_capture",
            args,
        })
    }
}

fn compile_core(source: &str) -> CompiledScript {
    let ast = parse(source, &ParseLimits::default()).expect("script should parse");
    let policy = Policy::default()
        .with_capabilities(Capabilities::rfc5228_core())
        .register_custom_action(None, CaptureTextAction);
    Compiler::new(policy)
        .compile(&ast)
        .expect("script should compile under rfc5228_core")
}

fn run_actions(source: &str, msg: &TestMsg) -> (Vec<OwnedAction>, bool, bool) {
    let compiled = compile_core(source);
    let mut sink = VecActionSink::default();
    let outcome = compiled.run(msg, &mut sink).expect("run should succeed");
    (sink.actions, outcome.implicit_keep, outcome.stopped)
}

#[test]
fn compiled_script_is_send_and_sync_and_concurrently_reusable() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<CompiledScript>();

    let compiled = compile_core(
        r#"
        require "fileinto";
        if header :contains "Subject" "urgent" {
            fileinto "Urgent";
        } else {
            keep;
        }
        "#,
    );

    std::thread::scope(|scope| {
        for idx in 0..8 {
            let script = &compiled;
            scope.spawn(move || {
                let msg = if idx % 2 == 0 {
                    TestMsg::new(128).with_header("Subject", "urgent notice")
                } else {
                    TestMsg::new(128).with_header("Subject", "weekly digest")
                };
                let mut sink = VecActionSink::default();
                let outcome = script.run(&msg, &mut sink).expect("concurrent run");
                assert!(!outcome.implicit_keep);
                if idx % 2 == 0 {
                    assert_eq!(
                        sink.actions,
                        vec![OwnedAction::FileInto {
                            mailbox: "Urgent".to_owned(),
                            copy: false,
                        }]
                    );
                } else {
                    assert_eq!(sink.actions, vec![OwnedAction::Keep { implicit: false }]);
                }
            });
        }
    });
}

#[test]
fn dynamic_dispatch_message_view_and_action_sink() {
    let compiled = compile_core(
        r#"
        require "fileinto";
        if header :is "X-Route" "inbox" {
            fileinto "INBOX.Sorted";
        }
        "#,
    );

    let msg = TestMsg::new(256).with_header("X-Route", "inbox");
    let mut sink = VecActionSink::default();

    let msg_dyn: &dyn MessageView = &msg;
    let sink_dyn: &mut dyn ActionSink = &mut sink;
    let outcome = compiled.run(msg_dyn, sink_dyn).expect("dyn dispatch run");

    assert!(!outcome.implicit_keep);
    assert_eq!(
        sink.actions,
        vec![OwnedAction::FileInto {
            mailbox: "INBOX.Sorted".to_owned(),
            copy: false,
        }]
    );
}

#[test]
fn lexical_comments_quoted_strings_multiline_dot_unstuffing_and_units() {
    let src = concat!(
        "# leading hash comment\n",
        "/* leading\n",
        "   bracketed comment */\n",
        "require /* mid */ \"fileinto\"; # trailing comment\r\n",
        "if size :over 2K {\n",
        "    fileinto \"\\\"Quoted\\\\Box\\\"\";\n",
        "}\n",
        "if header :contains \"X-Body\" \"dot-started\" {\n",
        "    x_capture text:   # comment on text header\r\n",
        "line one\r\n",
        "..dot-started\r\n",
        "...two-dots\r\n",
        "line four\r\n",
        ".\r\n",
        "    ;\n",
        "}\n",
        "if size :under 1m { keep; }\n",
        "if size :under 1G { discard; }\n",
    );

    let script = parse(src, &ParseLimits::default()).expect("parse lexical features");
    assert_eq!(script.commands.len(), 5);

    // Verify SizeUnit and NumberLiteral values in AST.
    match &script.commands[1].test_arg {
        Some(ast::TestArg::Single(t)) => {
            assert_eq!(
                t.args[1],
                ast::Argument::Number(ast::NumberLiteral {
                    value: 2048,
                    unit: ast::SizeUnit::Kibi,
                    span: match &t.args[1] {
                        ast::Argument::Number(n) => n.span,
                        other => panic!("expected number, got {other:?}"),
                    }
                })
            );
        }
        other => panic!("expected single test, got {other:?}"),
    }

    match &script.commands[3].test_arg {
        Some(ast::TestArg::Single(t)) => match &t.args[1] {
            ast::Argument::Number(n) => {
                assert_eq!(n.value, 1024 * 1024);
                assert_eq!(n.unit, ast::SizeUnit::Mebi);
            }
            other => panic!("expected number, got {other:?}"),
        },
        other => panic!("expected single test, got {other:?}"),
    }

    match &script.commands[4].test_arg {
        Some(ast::TestArg::Single(t)) => match &t.args[1] {
            ast::Argument::Number(n) => {
                assert_eq!(n.value, 1024 * 1024 * 1024);
                assert_eq!(n.unit, ast::SizeUnit::Gibi);
            }
            other => panic!("expected number, got {other:?}"),
        },
        other => panic!("expected single test, got {other:?}"),
    }

    // Verify StringKind and dot-unstuffing in AST + runtime evaluation.
    let block_cmds = &script.commands[2]
        .block
        .as_ref()
        .expect("if block")
        .commands;
    match &block_cmds[0].args[0] {
        ast::Argument::String(lit) => {
            assert_eq!(lit.kind, ast::StringKind::Multiline);
            assert_eq!(
                lit.value,
                "line one\r\n.dot-started\r\n..two-dots\r\nline four\r\n"
            );
        }
        other => panic!("expected string, got {other:?}"),
    }

    let msg = TestMsg::new(3000).with_header("X-Body", "dot-started");
    let (actions, implicit_keep, _) = run_actions(src, &msg);
    assert!(!implicit_keep);
    assert_eq!(
        actions,
        vec![
            OwnedAction::FileInto {
                mailbox: "\"Quoted\\Box\"".to_owned(),
                copy: false,
            },
            OwnedAction::Custom {
                name: "x_capture".to_owned(),
                args: vec![CustomArg::String(
                    "line one\r\n.dot-started\r\n..two-dots\r\nline four\r\n".to_owned(),
                )],
            },
            OwnedAction::Keep { implicit: false },
            OwnedAction::Discard,
        ]
    );
}

#[test]
fn lexical_hash_comment_at_eof_without_newline_and_lf_text_block() {
    let src = "x_capture text:\n..a\n.\n;\n# eof comment";
    let msg = TestMsg::new(10);
    let (actions, implicit_keep, _) = run_actions(src, &msg);
    assert!(!implicit_keep);
    assert_eq!(
        actions,
        vec![OwnedAction::Custom {
            name: "x_capture".to_owned(),
            args: vec![CustomArg::String(".a\n".to_owned())],
        }]
    );

    // Static `fileinto` rejects \0, \r, and \n (including multiline text: payloads).
    for bad_fileinto in [
        "require \"fileinto\";\nfileinto text:\n..a\n.\n;",
        "require [\"encoded-character\", \"fileinto\"];\nfileinto \"Inbox${hex:00}Evil\";",
        "require [\"encoded-character\", \"fileinto\"];\nfileinto \"Inbox${hex:0d}Evil\";",
        "require [\"encoded-character\", \"fileinto\"];\nfileinto \"Inbox${hex:0a}Evil\";",
    ] {
        let ast = parse(bad_fileinto, &ParseLimits::default()).unwrap();
        let err = Compiler::new(Policy::default()).compile(&ast).unwrap_err();
        assert_eq!(err.kind, CompileErrorKind::InvalidArguments);
    }
}

#[test]
fn require_ordering_cumulative_builtin_and_case_sensitivity() {
    let src = r#"
        # comment before require
        /* block comment */
        require "fileinto";
        require ["envelope", "comparator-i;ascii-numeric"];
        require ["comparator-i;octet", "comparator-i;ascii-casemap", "fileinto"];
        if envelope :is "from" "sender@example.com" {
            fileinto "FromSender";
        }
    "#;
    let compiled = compile_core(src);
    // Deduplicated required capabilities should include declared ones.
    let caps = compiled.required_capabilities();
    assert!(caps.iter().any(|c| c == "fileinto"));
    assert!(caps.iter().any(|c| c == "envelope"));
    assert!(caps.iter().any(|c| c == "comparator-i;ascii-numeric"));

    // Built-in comparators work without require.
    let builtin_src = r#"
        if header :comparator "i;octet" :is "Subject" "Exact" {
            keep;
        }
    "#;
    let (actions, _, _) = run_actions(
        builtin_src,
        &TestMsg::new(10).with_header("Subject", "Exact"),
    );
    assert_eq!(actions, vec![OwnedAction::Keep { implicit: false }]);

    // Misplaced require after command fails.
    let misplaced = parse("keep;\nrequire \"fileinto\";", &ParseLimits::default()).unwrap();
    let err = Compiler::new(Policy::default())
        .compile(&misplaced)
        .unwrap_err();
    assert_eq!(err.kind, CompileErrorKind::MisplacedRequire);

    // Missing require for fileinto, envelope, and i;ascii-numeric fails.
    for unrequired in [
        r#"fileinto "Box";"#,
        r#"if envelope :is "from" "a@b" { keep; }"#,
        r#"if header :comparator "i;ascii-numeric" :is "X-Num" "1" { keep; }"#,
    ] {
        let ast = parse(unrequired, &ParseLimits::default()).unwrap();
        let err = Compiler::new(Policy::default()).compile(&ast).unwrap_err();
        assert_eq!(err.kind, CompileErrorKind::CapabilityNotRequired);
    }

    // Capability names are case-sensitive per RFC 5228 §3.2.
    let bad_case = parse(r#"require "Fileinto";"#, &ParseLimits::default()).unwrap();
    let err = Compiler::new(Policy::default())
        .compile(&bad_case)
        .unwrap_err();
    assert_eq!(err.kind, CompileErrorKind::UnsupportedCapability);
}

#[test]
fn encoded_character_expansion_literal_preservation_and_errors() {
    // Without require "encoded-character", sequences stay literal.
    let no_req = r#"
        require "fileinto";
        if header :is "Subject" "${hex:40}" {
            fileinto "${unicode:40}";
        }
    "#;
    let msg_lit = TestMsg::new(10).with_header("Subject", "${hex:40}");
    let (actions, _, _) = run_actions(no_req, &msg_lit);
    assert_eq!(
        actions,
        vec![OwnedAction::FileInto {
            mailbox: "${unicode:40}".to_owned(),
            copy: false,
        }]
    );

    // With require "encoded-character":
    // - "\${hex:40}" -> "@" (Stage 1 unescapes \$ -> $, Stage 2 decodes ${hex:40} -> @)
    // - "a${hex:9}b" -> "a\tb" (1-digit hex per RFC 5228 §2.4.2.4)
    // - "${UnICoDE:0000040}" -> "@"
    // - "${hex:48 69}" -> "Hi"
    // - malformed "${hex:400}", "${Unicode:Cool}", "${hex:40", "${hex:}", "${unicode:}" stay literal
    let with_req = r#"
        require ["encoded-character", "fileinto"];
        if allof (
            header :is "X-At-Escaped" "\${hex:40}",
            header :is "X-Tab" "a${hex:9}b",
            header :is "X-At-Unicode" "${UnICoDE:0000040}",
            header :is "X-Multi" "${hex:48 69}",
            header :is "X-Odd-Hex" "${hex:400}",
            header :is "X-Bad-Uni" "${Unicode:Cool}",
            header :is "X-Unclosed" "${hex:40",
            header :is "X-Empty" "${hex:}${unicode:}"
        ) {
            fileinto "Decoded-${unicode:0000040}";
        }
    "#;
    let msg_ok = TestMsg::new(10)
        .with_header("X-At-Escaped", "@")
        .with_header("X-Tab", "a\tb")
        .with_header("X-At-Unicode", "@")
        .with_header("X-Multi", "Hi")
        .with_header("X-Odd-Hex", "${hex:400}")
        .with_header("X-Bad-Uni", "${Unicode:Cool}")
        .with_header("X-Unclosed", "${hex:40")
        .with_header("X-Empty", "${hex:}${unicode:}");
    let (actions, _, _) = run_actions(with_req, &msg_ok);
    assert_eq!(
        actions,
        vec![OwnedAction::FileInto {
            mailbox: "Decoded-@".to_owned(),
            copy: false,
        }]
    );

    // Surrogates and > 0x10FFFF fail compile.
    for bad in [
        r#"require "encoded-character"; if header :is "Subject" "${unicode:D800}" { keep; }"#,
        r#"require "encoded-character"; if header :is "Subject" "${unicode:DFFF}" { keep; }"#,
        r#"require "encoded-character"; if header :is "Subject" "${unicode:110000}" { keep; }"#,
    ] {
        let ast = parse(bad, &ParseLimits::default()).unwrap();
        let err = Compiler::new(Policy::default()).compile(&ast).unwrap_err();
        assert_eq!(err.kind, CompileErrorKind::InvalidEncodedCharacter);
    }

    // Raw octet in i;octet compiles cleanly (and validly matches UTF-8 multi-byte octets or
    // cleanly returns false on non-UTF-8 octets against UTF-8 headers).
    let raw_octet_src = r#"
        require "encoded-character";
        if header :comparator "i;octet" :is "X-Utf8" "${hex:c3 a9}" {
            keep;
        }
        if header :comparator "i;octet" :is "X-Raw" "${hex:ff fe}" {
            discard;
        }
    "#;
    let msg_utf8 = TestMsg::new(10)
        .with_header("X-Utf8", "é")
        .with_header("X-Raw", "anything");
    let (actions, implicit_keep, _) = run_actions(raw_octet_src, &msg_utf8);
    assert!(!implicit_keep);
    assert_eq!(actions, vec![OwnedAction::Keep { implicit: false }]);

    // Capability strings in `require` are NEVER Stage-2 decoded (RFC 5228 §2.4.2.4).
    for bad_req_cap in [
        r#"require ["encoded-character", "${hex:ff}"];"#,
        r#"require ["encoded-character", "${hex:66}ileinto"];"#,
    ] {
        let ast = parse(bad_req_cap, &ParseLimits::default()).unwrap();
        let err = Compiler::new(Policy::default()).compile(&ast).unwrap_err();
        assert_eq!(err.kind, CompileErrorKind::UnsupportedCapability);
    }

    // Raw non-UTF-8 octet in UTF-8-required contexts fails compile.
    for bad_raw in [
        r#"require "encoded-character"; if header :is "${hex:ff}" "x" { keep; }"#,
        r#"require "encoded-character"; if header :comparator "i;ascii-casemap" :matches "Subject" "${hex:ff}" { keep; }"#,
    ] {
        let ast = parse(bad_raw, &ParseLimits::default()).unwrap();
        let err = Compiler::new(Policy::default()).compile(&ast).unwrap_err();
        assert_eq!(err.kind, CompileErrorKind::InvalidEncodedCharacter);
    }
}

#[test]
fn comparators_octet_ascii_casemap_and_ascii_numeric() {
    // i;octet vs i;ascii-casemap (ASCII-only folding; non-ASCII stays distinct).
    let src = r#"
        require "fileinto";
        if header :is "X-Ascii" "heLLo" {
            fileinto "casemap-ok";
        }
        if header :is "X-NonAscii" "CAFÉ" {
            fileinto "nonascii-should-not-match";
        }
        if header :comparator "i;octet" :is "X-Ascii" "heLLo" {
            fileinto "octet-should-not-match";
        }
        if header :comparator "i;octet" :is "X-Ascii" "Hello" {
            fileinto "octet-ok";
        }
    "#;
    let msg = TestMsg::new(10)
        .with_header("X-Ascii", "Hello")
        .with_header("X-NonAscii", "Café");
    let (actions, _, _) = run_actions(src, &msg);
    assert_eq!(
        actions,
        vec![
            OwnedAction::FileInto {
                mailbox: "casemap-ok".to_owned(),
                copy: false,
            },
            OwnedAction::FileInto {
                mailbox: "octet-ok".to_owned(),
                copy: false,
            },
        ]
    );

    // i;ascii-numeric (RFC 4790): 40-digit numbers, leading zero normalization, trailing non-digits,
    // and non-numeric +inf equality.
    let num_src = r#"
        require ["comparator-i;ascii-numeric", "fileinto"];
        if header :comparator "i;ascii-numeric" :is "X-Big" "00001234567890123456789012345678901234567890" {
            fileinto "big-eq";
        }
        if header :comparator "i;ascii-numeric" :is "X-Big" "1234567890123456789012345678901234567891" {
            fileinto "big-neq";
        }
        if header :comparator "i;ascii-numeric" :is "X-Prefix" "042" {
            fileinto "prefix-eq";
        }
        if header :comparator "i;ascii-numeric" :is "X-NonNum" "completely-different-text" {
            fileinto "inf-eq";
        }
        if header :comparator "i;ascii-numeric" :is "X-NonNum" "9999999999999999999999999999999999999999" {
            fileinto "inf-neq-num";
        }
    "#;
    let num_msg = TestMsg::new(10)
        .with_header("X-Big", "1234567890123456789012345678901234567890")
        .with_header("X-Prefix", "42messages")
        .with_header("X-NonNum", "not-a-number");
    let (actions, _, _) = run_actions(num_src, &num_msg);
    assert_eq!(
        actions,
        vec![
            OwnedAction::FileInto {
                mailbox: "big-eq".to_owned(),
                copy: false,
            },
            OwnedAction::FileInto {
                mailbox: "prefix-eq".to_owned(),
                copy: false,
            },
            OwnedAction::FileInto {
                mailbox: "inf-eq".to_owned(),
                copy: false,
            },
        ]
    );
}

#[test]
fn match_types_is_contains_and_matches_wildcards() {
    let src = r#"
        require "fileinto";
        if header :is "X-A" "alpha" {
            fileinto "is";
        }
        if header :contains "X-B" "mid" {
            fileinto "contains";
        }
        if header :matches "X-C" "pre*?_\\*\\?\\\\end" {
            fileinto "matches";
        }
        if header :comparator "i;octet" :matches "X-C" "PRE*" {
            fileinto "octet-no-match";
        }
    "#;
    let msg = TestMsg::new(10)
        .with_header("X-A", "ALPHA")
        .with_header("X-B", "begin-MID-stop")
        .with_header("X-C", "pre-XYZ-1_*?\\END");
    let (actions, _, _) = run_actions(src, &msg);
    assert_eq!(
        actions,
        vec![
            OwnedAction::FileInto {
                mailbox: "is".to_owned(),
                copy: false,
            },
            OwnedAction::FileInto {
                mailbox: "contains".to_owned(),
                copy: false,
            },
            OwnedAction::FileInto {
                mailbox: "matches".to_owned(),
                copy: false,
            },
        ]
    );
}

#[test]
fn header_unfolding_trimming_lists_and_short_circuit() {
    let src = r#"
        require "fileinto";
        if header :is ["X-First", "Subject"] ["nope", "Hello   world"] {
            fileinto "unfolded";
        }
    "#;
    let msg = TestMsg::new(10)
        .with_header("Subject", "  \tHello\r\n   world\t  ")
        .with_header("Subject", "second value");
    let (actions, _, _) = run_actions(src, &msg);
    assert_eq!(
        actions,
        vec![OwnedAction::FileInto {
            mailbox: "unfolded".to_owned(),
            copy: false,
        }]
    );
}

#[test]
fn address_parts_display_names_quoted_localparts_and_rfc5322_groups() {
    let src = r#"
        require "fileinto";
        if address :all :is "To" "alice@example.com" {
            fileinto "all";
        }
        if address :localpart :is "To" "a@b" {
            fileinto "quoted-local";
        }
        if address :domain :is "To" "group.example" {
            fileinto "group-domain";
        }
        if address :is "Cc" "Team" {
            fileinto "group-name-must-not-match";
        }
    "#;
    let msg = TestMsg::new(10)
        .with_header(
            "To",
            r#""Alice (VIP)" <alice@example.com>, "a@b"@quoted.example, Team: member@group.example, other@group.org;"#,
        )
        .with_header("Cc", "Team: ;");
    let (actions, _, _) = run_actions(src, &msg);
    assert_eq!(
        actions,
        vec![
            OwnedAction::FileInto {
                mailbox: "all".to_owned(),
                copy: false,
            },
            OwnedAction::FileInto {
                mailbox: "quoted-local".to_owned(),
                copy: false,
            },
            OwnedAction::FileInto {
                mailbox: "group-domain".to_owned(),
                copy: false,
            },
        ]
    );
}

#[test]
fn envelope_null_reverse_path_and_parts() {
    let src = r#"
        require ["envelope", "fileinto"];
        if envelope :is "from" "" {
            fileinto "bounces";
        }
        if envelope :localpart :is "TO" "alerts+tag" {
            fileinto "to-alerts";
        }
        if envelope :domain :is "to" "example.org" {
            fileinto "to-domain";
        }
    "#;

    // Unknown static envelope-part fails compile per RFC 5228 §5.4.
    let bad_env = parse(
        r#"require "envelope"; if envelope :is "auth" "anything" { keep; }"#,
        &ParseLimits::default(),
    )
    .unwrap();
    let env_err = Compiler::new(Policy::default())
        .compile(&bad_env)
        .unwrap_err();
    assert_eq!(env_err.kind, CompileErrorKind::InvalidArguments);

    // MAIL FROM:<> -> Some("")
    let bounce = TestMsg::new(10).with_envelope(Some(""), Some("alerts+tag@example.org"));
    let (actions, _, _) = run_actions(src, &bounce);
    assert_eq!(
        actions,
        vec![
            OwnedAction::FileInto {
                mailbox: "bounces".to_owned(),
                copy: false,
            },
            OwnedAction::FileInto {
                mailbox: "to-alerts".to_owned(),
                copy: false,
            },
            OwnedAction::FileInto {
                mailbox: "to-domain".to_owned(),
                copy: false,
            },
        ]
    );

    // MAIL FROM:<> represented as Some("") or Some("<>") matches :all/:localpart/:domain :is "".
    let bounce_parts_src = r#"
        require ["envelope", "fileinto"];
        if allof (
            envelope :all :is "from" "",
            envelope :localpart :is "from" "",
            envelope :domain :is "from" ""
        ) {
            fileinto "null-revpath";
        }
    "#;
    for raw_from in ["", "<>"] {
        let bounce_msg = TestMsg::new(10).with_envelope(Some(raw_from), Some("u@example.org"));
        let (b_actions, _, _) = run_actions(bounce_parts_src, &bounce_msg);
        assert_eq!(
            b_actions,
            vec![OwnedAction::FileInto {
                mailbox: "null-revpath".to_owned(),
                copy: false,
            }]
        );
    }

    // Unavailable envelope (None) must NOT match "".
    let missing_env = TestMsg::new(10).with_envelope(None, None);
    let (actions2, implicit_keep, _) = run_actions(src, &missing_env);
    assert!(implicit_keep);
    assert_eq!(actions2, vec![OwnedAction::Keep { implicit: true }]);
}

#[test]
fn exists_and_strict_size_boundaries() {
    let src = r#"
        require "fileinto";
        if exists "X-Present" {
            fileinto "exists-one";
        }
        if exists ["X-Present", "X-Missing"] {
            fileinto "exists-both-nope";
        }
        if size :over 100 {
            fileinto "over";
        }
        if size :under 100 {
            fileinto "under";
        }
    "#;

    // Exact boundary: size == 100 is neither :over 100 nor :under 100.
    let eq_msg = TestMsg::new(100).with_header("X-Present", "");
    let (actions_eq, _, _) = run_actions(src, &eq_msg);
    assert_eq!(
        actions_eq,
        vec![OwnedAction::FileInto {
            mailbox: "exists-one".to_owned(),
            copy: false,
        }]
    );

    let over_msg = TestMsg::new(101);
    let (actions_over, _, _) = run_actions(src, &over_msg);
    assert_eq!(
        actions_over,
        vec![OwnedAction::FileInto {
            mailbox: "over".to_owned(),
            copy: false,
        }]
    );

    let under_msg = TestMsg::new(99);
    let (actions_under, _, _) = run_actions(src, &under_msg);
    assert_eq!(
        actions_under,
        vec![OwnedAction::FileInto {
            mailbox: "under".to_owned(),
            copy: false,
        }]
    );
}

struct CountingCustomTest {
    calls: Arc<AtomicUsize>,
    result: bool,
}

impl CustomTest for CountingCustomTest {
    fn name(&self) -> &str {
        "x_probe"
    }

    fn validate(&self, _args: &[ast::Argument]) -> Result<(), ActionError> {
        Ok(())
    }

    fn evaluate(&self, _ctx: &EvalContext<'_>, _args: &[CustomArg]) -> Result<bool, ActionError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(self.result)
    }
}

#[test]
fn control_flow_if_elsif_else_and_short_circuit_allof_anyof_not() {
    let probe_calls = Arc::new(AtomicUsize::new(0));
    let policy = Policy::default()
        .with_capabilities(Capabilities::rfc5228_core())
        .register_custom_test(
            None,
            CountingCustomTest {
                calls: Arc::clone(&probe_calls),
                result: true,
            },
        );

    let src = r#"
        require "fileinto";
        if allof (false, x_probe) {
            fileinto "never-1";
        } elsif anyof (true, x_probe) {
            fileinto "branch-elsif";
        } else {
            fileinto "never-2";
        }
        if not false {
            fileinto "not-false";
        }
    "#;
    let ast = parse(src, &ParseLimits::default()).unwrap();
    let compiled = Compiler::new(policy).compile(&ast).unwrap();
    let mut sink = VecActionSink::default();
    let msg = TestMsg::new(10);
    let outcome = compiled.run(&msg, &mut sink).unwrap();

    assert_eq!(
        probe_calls.load(Ordering::SeqCst),
        0,
        "allof(false, ...) and anyof(true, ...) must short-circuit without calling x_probe"
    );
    assert!(!outcome.implicit_keep);
    assert_eq!(
        sink.actions,
        vec![
            OwnedAction::FileInto {
                mailbox: "branch-elsif".to_owned(),
                copy: false,
            },
            OwnedAction::FileInto {
                mailbox: "not-false".to_owned(),
                copy: false,
            },
        ]
    );
}

#[test]
fn implicit_keep_option_a_stop_redirect_and_max_actions_exemption() {
    let msg = TestMsg::new(10);

    // Empty script -> implicit keep emitted once, outcome.implicit_keep = true.
    let (actions, implicit, stopped) = run_actions("", &msg);
    assert!(implicit);
    assert!(!stopped);
    assert_eq!(actions, vec![OwnedAction::Keep { implicit: true }]);

    // stop; alone preserves implicit keep.
    let (actions, implicit, stopped) = run_actions("stop; discard;", &msg);
    assert!(implicit);
    assert!(stopped);
    assert_eq!(actions, vec![OwnedAction::Keep { implicit: true }]);

    // redirect cancels implicit keep.
    let (actions, implicit, stopped) = run_actions(r#"redirect "dest@example.com";"#, &msg);
    assert!(!implicit);
    assert!(!stopped);
    assert_eq!(
        actions,
        vec![OwnedAction::Redirect {
            address: "dest@example.com".to_owned(),
            copy: false,
        }]
    );

    // discard cancels implicit keep; subsequent explicit keep emits Keep { implicit: false }.
    let (actions, implicit, stopped) = run_actions("discard; keep;", &msg);
    assert!(!implicit);
    assert!(!stopped);
    assert_eq!(
        actions,
        vec![OwnedAction::Discard, OwnedAction::Keep { implicit: false },]
    );

    // max_actions = 0 allows terminal implicit keep (exempt from max_actions), rejects explicit discard.
    let policy_zero = Policy::default()
        .with_capabilities(Capabilities::rfc5228_core())
        .with_limits(Limits::default().with_max_actions(0));

    let empty_ast = parse("", &ParseLimits::default()).unwrap();
    let empty_compiled = Compiler::new(policy_zero.clone())
        .compile(&empty_ast)
        .unwrap();
    let mut sink = VecActionSink::default();
    let outcome = empty_compiled.run(&msg, &mut sink).unwrap();
    assert!(outcome.implicit_keep);
    assert_eq!(sink.actions, vec![OwnedAction::Keep { implicit: true }]);
    assert_eq!(outcome.metrics.actions_emitted, 1);

    let discard_ast = parse("discard;", &ParseLimits::default()).unwrap();
    let discard_compiled = Compiler::new(policy_zero).compile(&discard_ast).unwrap();
    let mut sink2 = VecActionSink::default();
    let err = discard_compiled.run(&msg, &mut sink2).unwrap_err();
    assert_eq!(err.kind, RuntimeErrorKind::ActionLimitExceeded);

    // max_actions = 1 allows 1 explicit action, rejects 2 explicit actions.
    let policy_one = Policy::default()
        .with_capabilities(Capabilities::rfc5228_core())
        .with_limits(Limits::default().with_max_actions(1));
    let two_ast = parse("discard; keep;", &ParseLimits::default()).unwrap();
    let two_compiled = Compiler::new(policy_one).compile(&two_ast).unwrap();
    let mut sink3 = VecActionSink::default();
    let err2 = two_compiled.run(&msg, &mut sink3).unwrap_err();
    assert_eq!(err2.kind, RuntimeErrorKind::ActionLimitExceeded);
}

#[test]
fn compile_default_smoke_uses_default_policy() {
    let compiled = compile_default("keep;");
    let mut sink = VecActionSink::default();
    let outcome = compiled.run(&TestMsg::new(0), &mut sink).unwrap();
    assert!(!outcome.implicit_keep);
    assert_eq!(sink.actions, vec![OwnedAction::Keep { implicit: false }]);
}
