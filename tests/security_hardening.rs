// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Security hardening, parser differential, and budget enforcement tests.

use rfc5228_sieve::{
    ActionError, ActionSink, Capabilities, CompileErrorKind, Compiler, CustomAction, CustomArg,
    CustomTest, EvalContext, Limits, MessageView, OwnedAction, ParseLimits, Policy,
    RuntimeErrorKind, Span, VecActionSink, ast, parse,
};

struct HardeningMsg<'a> {
    from: Option<&'a str>,
    to: Option<&'a str>,
    headers: Vec<(&'a str, &'a str)>,
    raw_body: &'a [u8],
    parts: Vec<rfc5228_sieve::BodyPart<'a>>,
}

impl<'a> HardeningMsg<'a> {
    fn new() -> Self {
        Self {
            from: Some("sender@example.com"),
            to: Some("rcpt@example.com"),
            headers: Vec::new(),
            raw_body: b"",
            parts: Vec::new(),
        }
    }

    fn with_header(mut self, name: &'a str, value: &'a str) -> Self {
        self.headers.push((name, value));
        self
    }

    fn with_envelope(mut self, from: Option<&'a str>, to: Option<&'a str>) -> Self {
        self.from = from;
        self.to = to;
        self
    }

    #[cfg(all(feature = "ext-body", feature = "ext-variables"))]
    fn with_raw_body(mut self, raw: &'a [u8]) -> Self {
        self.raw_body = raw;
        self
    }

    #[cfg(feature = "ext-body")]
    fn with_part(mut self, content_type: &'a str, raw: &'a [u8], is_text: bool) -> Self {
        let mut part = rfc5228_sieve::BodyPart::new(content_type, raw);
        if is_text {
            part = part.with_text(core::str::from_utf8(raw).ok());
        }
        self.parts.push(part);
        self
    }
}

impl MessageView for HardeningMsg<'_> {
    fn size_bytes(&self) -> u64 {
        u64::try_from(self.raw_body.len()).unwrap_or(u64::MAX)
    }

    fn envelope_from(&self) -> Option<&str> {
        self.from
    }

    fn envelope_to(&self) -> Option<&str> {
        self.to
    }

    fn header_values(&self, name: &str, f: &mut dyn FnMut(&str) -> bool) {
        for (k, v) in &self.headers {
            if k.eq_ignore_ascii_case(name) && !f(v) {
                break;
            }
        }
    }

    fn body_raw(&self) -> &[u8] {
        self.raw_body
    }

    fn body_parts(&self, f: &mut dyn FnMut(rfc5228_sieve::BodyPart<'_>) -> bool) {
        for part in &self.parts {
            if !f(*part) {
                break;
            }
        }
    }
}

#[test]
fn glob_511_segment_is_ascii_budgeted() {
    let pattern = format!("{}*", "*a".repeat(511));
    assert_eq!(pattern.len(), 1023);
    let source = format!(r#"if header :matches "Subject" "{pattern}" {{ discard; }}"#);
    let ast = parse(&source, &ParseLimits::default()).expect("parse");

    // 128 KiB ASCII haystack must enforce step budget cleanly without quadratic timeout.
    let huge_ascii = "b".repeat(128 * 1024);
    let tight_policy = Policy::default().with_limits(Limits::default().with_max_steps(60));
    let tight_compiled = Compiler::new(tight_policy).compile(&ast).expect("compile");
    let mut sink = VecActionSink::default();
    let err = tight_compiled
        .run(
            &HardeningMsg::new().with_header("Subject", &huge_ascii),
            &mut sink,
        )
        .expect_err("511-segment glob over 128 KiB subject should hit step limit");
    assert_eq!(err.kind, RuntimeErrorKind::StepLimitExceeded);

    // Within a generous step budget, matching succeeds.
    let generous_compiled =
        Compiler::new(Policy::default().with_limits(Limits::default().with_max_steps(50_000)))
            .compile(&ast)
            .expect("compile generous");
    let small_match = "a".repeat(511);
    let mut ok_sink = VecActionSink::default();
    let out = generous_compiled
        .run(
            &HardeningMsg::new().with_header("Subject", &small_match),
            &mut ok_sink,
        )
        .expect("small match");
    assert!(!out.implicit_keep);
    assert_eq!(ok_sink.actions, vec![OwnedAction::Discard]);
}

#[cfg(feature = "ext-regex")]
#[test]
fn regex_class_ranges_unicode_props_and_escaped_ranges() {
    for (comparator, pattern) in [
        ("i;octet", r"[A-[]?(?i)abc|]]"),
        ("i;octet", r"[A-[:lower:]?(?i)abc|]"),
        ("i;ascii-casemap", r"^\\p{Ll}$"),
        ("i;ascii-casemap", r"^[\\<-Z]$"),
    ] {
        let src = format!(
            r#"require "regex"; if header :comparator "{comparator}" :regex "Subject" "{pattern}" {{ keep; }}"#
        );
        let ast = parse(&src, &ParseLimits::default()).expect("parse");
        let err = Compiler::new(Policy::default())
            .compile(&ast)
            .expect_err("invalid regex must be rejected");
        assert_eq!(
            err.kind,
            CompileErrorKind::InvalidRegex,
            "pattern={pattern}"
        );
    }

    // `^a[\ -Z]a$` compiles under i;ascii-casemap and matches SP..='Z' (folded to 'a'..='z').
    let ok_src = r#"require "regex"; if header :comparator "i;ascii-casemap" :regex "Subject" "^a[\\ -Z]a$" { discard; }"#;
    let ok_ast = parse(ok_src, &ParseLimits::default()).expect("parse");
    let ok_compiled = Compiler::new(Policy::default())
        .compile(&ok_ast)
        .expect("compile");
    for hit in ["a a", "a!a", "aAa", "aaa", "aZa", "aza"] {
        let mut sink = VecActionSink::default();
        let out = ok_compiled
            .run(&HardeningMsg::new().with_header("Subject", hit), &mut sink)
            .expect("run hit");
        assert!(!out.implicit_keep, "expected match for {hit:?}");
    }
    for miss in ["a\ta", "a[a"] {
        let mut sink = VecActionSink::default();
        let out = ok_compiled
            .run(&HardeningMsg::new().with_header("Subject", miss), &mut sink)
            .expect("run miss");
        assert!(out.implicit_keep, "expected miss for {miss:?}");
    }
}

#[cfg(feature = "ext-variables")]
#[test]
fn euro_22_octet_lossy_captures_respect_max_variable_bytes() {
    let euro22 = "€".repeat(22);
    assert_eq!(euro22.len(), 66);
    let limits = Limits::default().with_max_variable_bytes(64);

    // `:matches` under i;octet splits leading UTF-8 bytes of first `€`, triggering lossy expansion.
    let matches_src = r#"
        require ["variables"];
        if header :comparator "i;octet" :matches "Subject" "?*" {
            set "c1" "${1}";
            keep;
        }
    "#;
    let matches_ast = parse(matches_src, &ParseLimits::default()).expect("parse");
    let matches_compiled = Compiler::new(Policy::default().with_limits(limits))
        .compile(&matches_ast)
        .expect("compile");
    let mut m_sink = VecActionSink::default();
    let m_out = matches_compiled
        .run(
            &HardeningMsg::new().with_header("Subject", &euro22),
            &mut m_sink,
        )
        .expect("matches capture must re-truncate lossy UTF-8 to <= max_variable_bytes");
    assert!(!m_out.implicit_keep);

    #[cfg(feature = "ext-regex")]
    {
        let regex_src = r#"
            require ["regex", "variables"];
            if header :comparator "i;octet" :regex "Subject" "^.(.*)$" {
                set "c1" "${1}";
                keep;
            }
        "#;
        let regex_ast = parse(regex_src, &ParseLimits::default()).expect("parse");
        let regex_compiled = Compiler::new(Policy::default().with_limits(limits))
            .compile(&regex_ast)
            .expect("compile");
        let mut r_sink = VecActionSink::default();
        let r_out = regex_compiled
            .run(
                &HardeningMsg::new().with_header("Subject", &euro22),
                &mut r_sink,
            )
            .expect("regex capture must re-truncate lossy UTF-8 to <= max_variable_bytes");
        assert!(!r_out.implicit_keep);
    }
}

#[cfg(feature = "ext-body")]
#[test]
fn body_raw_0xff_4096_and_opaque_pkcs7_limits() {
    let raw_ff = vec![0xffu8; 4096];

    // body :raw handles 4096 x 0xFF under i;octet and i;ascii-casemap without corrupting captures.
    #[cfg(feature = "ext-variables")]
    {
        let src = r#"
            require ["body", "variables", "encoded-character", "fileinto"];
            if header :is "Subject" "seed" {
                set "x" "untouched";
            }
            if body :raw :comparator "i;octet" :matches "${hex:ff}*" {
                fileinto "${x}";
            }
        "#;
        let ast = parse(src, &ParseLimits::default()).expect("parse");
        let compiled = Compiler::new(
            Policy::default().with_limits(Limits::default().with_max_variable_bytes(64)),
        )
        .compile(&ast)
        .expect("compile");
        let mut sink = VecActionSink::default();
        compiled
            .run(
                &HardeningMsg::new()
                    .with_header("Subject", "seed")
                    .with_raw_body(&raw_ff),
                &mut sink,
            )
            .expect("run body :raw :matches");
        assert_eq!(
            sink.actions,
            vec![OwnedAction::FileInto {
                mailbox: "untouched".to_owned(),
                copy: false,
            }]
        );

        #[cfg(feature = "ext-regex")]
        {
            let re_src = r#"
                require ["body", "regex", "variables", "fileinto"];
                if header :comparator "i;octet" :regex "Subject" "^(seed)$" {
                    set "x" "${1}";
                }
                if body :raw :comparator "i;octet" :regex "^.*$" {
                    fileinto "${x}";
                }
            "#;
            let re_ast = parse(re_src, &ParseLimits::default()).expect("parse");
            let re_compiled = Compiler::new(
                Policy::default().with_limits(Limits::default().with_max_variable_bytes(64)),
            )
            .compile(&re_ast)
            .expect("compile");
            let mut re_sink = VecActionSink::default();
            re_compiled
                .run(
                    &HardeningMsg::new()
                        .with_header("Subject", "seed")
                        .with_raw_body(&raw_ff),
                    &mut re_sink,
                )
                .expect("run body :raw :regex");
            assert_eq!(
                re_sink.actions,
                vec![OwnedAction::FileInto {
                    mailbox: "seed".to_owned(),
                    copy: false,
                }]
            );
        }
    }

    // 1024-space prefix and depth-17 comments on application/pkcs7-mime fail closed as opaque.
    let spaces_1024 = format!("{}application/pkcs7-mime", " ".repeat(1024));
    let depth_17 = format!("{}application/pkcs7-mime", "(".repeat(17) + &")".repeat(17));
    let body_ast = parse(
        r#"require "body"; if body :text :contains "secret" { discard; }"#,
        &ParseLimits::default(),
    )
    .expect("parse");
    let body_compiled = Compiler::new(Policy::default())
        .compile(&body_ast)
        .expect("compile");

    for ct in [&spaces_1024, &depth_17] {
        let msg = HardeningMsg::new().with_part(ct, b"top secret payload", true);
        let mut sink = VecActionSink::default();
        let out = body_compiled.run(&msg, &mut sink).expect("run opaque");
        assert!(out.implicit_keep, "must fail closed as opaque for {ct:?}");
    }
}

#[test]
fn redirect_and_fileinto_compile_and_runtime_validation_parity() {
    let bad_redirects = [
        "",
        "-bad@example.com",
        "alice@-example.com",
        "alice@example-.com",
        "alice@example.com\0",
        "alice@example.com\r\n",
        "Alice <alice@example.com>",
        "alice@example.com,bob@example.com",
        "alice\u{202E}@example.com",
        "alice\u{200B}@example.com",
        r#""".""@example.com"#,
        r#"""@example.com"#,
        r#""a"."b"@example.com"#,
    ];

    let local_64 = format!("{}@example.com", "a".repeat(64));
    let local_65 = format!("{}@example.com", "a".repeat(65));
    let label_63 = format!("a@{}.com", "b".repeat(63));
    let label_64 = format!("a@{}.com", "b".repeat(64));
    // 64 + 1 + (63 + 1 + 63 + 1 + 61) = 254 bytes
    let total_254 = format!(
        "{}@{}.{}.{}.com",
        "a".repeat(64),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(57)
    );
    assert_eq!(total_254.len(), 254);
    let total_255 = format!(
        "{}@{}.{}.{}.com",
        "a".repeat(64),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(58)
    );
    assert_eq!(total_255.len(), 255);

    for bad in bad_redirects.iter().copied().chain([
        local_65.as_str(),
        label_64.as_str(),
        total_255.as_str(),
    ]) {
        let ast = ast::Script {
            commands: vec![ast::Command {
                name: ast::Ident {
                    text: "redirect".to_owned(),
                    span: Span::new(1, 1, 0, 8),
                },
                args: vec![ast::Argument::String(ast::StringLiteral {
                    value: bad.to_owned(),
                    kind: ast::StringKind::Quoted,
                    span: Span::new(1, 10, 9, 10),
                })],
                test_arg: None,
                block: None,
                span: Span::new(1, 1, 0, 10),
            }],
            span: Span::new(1, 1, 0, 10),
        };
        let err = Compiler::new(Policy::default())
            .compile(&ast)
            .expect_err("compile must reject invalid redirect address");
        assert_eq!(err.kind, CompileErrorKind::InvalidArguments, "addr={bad:?}");

        #[cfg(feature = "ext-variables")]
        {
            let escaped = bad
                .replace('\\', "\\\\")
                .replace('"', "\\\"")
                .replace('\0', "${hex:00}")
                .replace('\r', "${hex:0d}")
                .replace('\n', "${hex:0a}");
            let rt_src = format!(
                "require [\"variables\", \"encoded-character\"]; set \"addr\" \"{escaped}\"; redirect \"${{addr}}\";"
            );
            let rt_parsed = parse(&rt_src, &ParseLimits::default()).expect("parse rt");
            let rt_compiled = Compiler::new(Policy::default())
                .compile(&rt_parsed)
                .expect("compile");
            let mut sink = VecActionSink::default();
            let rt_err = rt_compiled
                .run(&HardeningMsg::new(), &mut sink)
                .expect_err("runtime must reject invalid redirect address");
            assert_eq!(
                rt_err.kind,
                RuntimeErrorKind::InvalidActionArgument,
                "addr={bad:?}"
            );
        }
    }

    for good in [local_64.as_str(), label_63.as_str(), total_254.as_str()] {
        let src = format!(r#"redirect "{good}";"#);
        let ast = parse(&src, &ParseLimits::default()).expect("parse");
        let compiled = Compiler::new(Policy::default())
            .compile(&ast)
            .expect("compile good redirect");
        let mut sink = VecActionSink::default();
        compiled
            .run(&HardeningMsg::new(), &mut sink)
            .expect("run good redirect");
        assert_eq!(
            sink.actions,
            vec![OwnedAction::Redirect {
                address: good.to_owned(),
                copy: false,
            }]
        );
    }

    // fileinto bidi / control parity at compile-time and runtime.
    for bad_mbox in [
        "",
        "INBOX\0",
        "INBOX\r",
        "INBOX\n",
        "INBOX\u{202E}txt",
        "INBOX\u{200B}",
    ] {
        let ast = ast::Script {
            commands: vec![
                ast::Command {
                    name: ast::Ident {
                        text: "require".to_owned(),
                        span: Span::new(1, 1, 0, 7),
                    },
                    args: vec![ast::Argument::String(ast::StringLiteral {
                        value: "fileinto".to_owned(),
                        kind: ast::StringKind::Quoted,
                        span: Span::new(1, 9, 8, 18),
                    })],
                    test_arg: None,
                    block: None,
                    span: Span::new(1, 1, 0, 19),
                },
                ast::Command {
                    name: ast::Ident {
                        text: "fileinto".to_owned(),
                        span: Span::new(2, 1, 20, 28),
                    },
                    args: vec![ast::Argument::String(ast::StringLiteral {
                        value: bad_mbox.to_owned(),
                        kind: ast::StringKind::Quoted,
                        span: Span::new(2, 10, 29, 30),
                    })],
                    test_arg: None,
                    block: None,
                    span: Span::new(2, 1, 20, 31),
                },
            ],
            span: Span::new(1, 1, 0, 31),
        };
        let err = Compiler::new(Policy::default())
            .compile(&ast)
            .expect_err("compile must reject invalid fileinto mailbox");
        assert_eq!(
            err.kind,
            CompileErrorKind::InvalidArguments,
            "mbox={bad_mbox:?}"
        );

        #[cfg(feature = "ext-variables")]
        {
            let escaped = bad_mbox
                .replace('\\', "\\\\")
                .replace('"', "\\\"")
                .replace('\0', "${hex:00}")
                .replace('\r', "${hex:0d}")
                .replace('\n', "${hex:0a}");
            let rt_src = format!(
                "require [\"fileinto\", \"variables\", \"encoded-character\"]; set \"mbox\" \"{escaped}\"; fileinto \"${{mbox}}\";"
            );
            let rt_ast = parse(&rt_src, &ParseLimits::default()).expect("parse");
            let rt_compiled = Compiler::new(Policy::default())
                .compile(&rt_ast)
                .expect("compile");
            let mut sink = VecActionSink::default();
            let rt_err = rt_compiled
                .run(&HardeningMsg::new(), &mut sink)
                .expect_err("runtime must reject invalid fileinto mailbox");
            assert_eq!(
                rt_err.kind,
                RuntimeErrorKind::InvalidActionArgument,
                "mbox={bad_mbox:?}"
            );
        }
    }
}

#[test]
fn forged_direct_ast_enforces_cumulative_bytes_and_token_limits() {
    let zero_span = Span::new(1, 1, 0, 0);
    let tight_limits = Limits::default().with_parse(
        ParseLimits::default()
            .with_max_script_bytes(64)
            .with_max_tokens(8)
            .with_max_commands(64),
    );
    let compiler = Compiler::new(Policy::default().with_limits(tight_limits));

    // 1. Oversized Ident.text with forged Script.span = 0..0.
    let huge_ident = ast::Script {
        commands: vec![ast::Command {
            name: ast::Ident {
                text: "k".repeat(128),
                span: zero_span,
            },
            args: Vec::new(),
            test_arg: None,
            block: None,
            span: zero_span,
        }],
        span: zero_span,
    };
    assert_eq!(
        compiler.compile(&huge_ident).unwrap_err().kind,
        CompileErrorKind::ParseLimitExceeded
    );

    // 2. Oversized Tag.name with forged Script.span = 0..0.
    let huge_tag = ast::Script {
        commands: vec![ast::Command {
            name: ast::Ident {
                text: "if".to_owned(),
                span: zero_span,
            },
            args: Vec::new(),
            test_arg: Some(ast::TestArg::Single(Box::new(ast::Test {
                name: ast::Ident {
                    text: "header".to_owned(),
                    span: zero_span,
                },
                args: vec![ast::Argument::Tag(ast::Tag {
                    name: "t".repeat(128),
                    span: zero_span,
                })],
                test_arg: None,
                span: zero_span,
            }))),
            block: Some(ast::Block {
                commands: Vec::new(),
                span: zero_span,
            }),
            span: zero_span,
        }],
        span: zero_span,
    };
    assert_eq!(
        compiler.compile(&huge_tag).unwrap_err().kind,
        CompileErrorKind::ParseLimitExceeded
    );

    // 3. Cumulative StringLiteral bytes across commands exceeding max_script_bytes.
    let cum_bytes = ast::Script {
        commands: vec![
            ast::Command {
                name: ast::Ident {
                    text: "redirect".to_owned(),
                    span: zero_span,
                },
                args: vec![ast::Argument::String(ast::StringLiteral {
                    value: format!("{}@example.com", "a".repeat(25)),
                    kind: ast::StringKind::Quoted,
                    span: zero_span,
                })],
                test_arg: None,
                block: None,
                span: zero_span,
            },
            ast::Command {
                name: ast::Ident {
                    text: "redirect".to_owned(),
                    span: zero_span,
                },
                args: vec![ast::Argument::String(ast::StringLiteral {
                    value: format!("{}@example.com", "b".repeat(25)),
                    kind: ast::StringKind::Quoted,
                    span: zero_span,
                })],
                test_arg: None,
                block: None,
                span: zero_span,
            },
        ],
        span: zero_span,
    };
    assert_eq!(
        compiler.compile(&cum_bytes).unwrap_err().kind,
        CompileErrorKind::ParseLimitExceeded
    );

    // 4. Excessive args.len() exceeding max_tokens before tag processing.
    let many_tags = ast::Script {
        commands: vec![ast::Command {
            name: ast::Ident {
                text: "keep".to_owned(),
                span: zero_span,
            },
            args: (0..10)
                .map(|_| {
                    ast::Argument::Tag(ast::Tag {
                        name: "x".to_owned(),
                        span: zero_span,
                    })
                })
                .collect(),
            test_arg: None,
            block: None,
            span: zero_span,
        }],
        span: zero_span,
    };
    assert_eq!(
        compiler.compile(&many_tags).unwrap_err().kind,
        CompileErrorKind::ParseLimitExceeded
    );
}

#[test]
fn eval_header_35mb_unindexed_and_indexed_fail_closed() {
    let huge_unfolded = "x".repeat(35_000_000);
    let huge_folded = "x,\r\n ".repeat(7_000_000);

    let scripts: Vec<&str> = [
        Some(r#"if header :is "Subject" "nope" { discard; }"#),
        Some(r#"if header :contains "Subject" "nope" { discard; }"#),
        #[cfg(feature = "ext-relational")]
        Some(r#"require "relational"; if header :value "eq" "Subject" "nope" { discard; }"#),
        #[cfg(feature = "ext-date")]
        Some(r#"require "index"; if header :index 1 :is "Subject" "nope" { discard; }"#),
        #[cfg(feature = "ext-date")]
        Some(r#"require "index"; if header :index 1 :last :is "Subject" "nope" { discard; }"#),
    ]
    .into_iter()
    .flatten()
    .collect();

    for src in &scripts {
        let ast = parse(src, &ParseLimits::default()).expect("parse");
        let compiled = Compiler::new(Policy::default())
            .compile(&ast)
            .expect("compile");
        for hdr in [&huge_unfolded, &huge_folded] {
            let mut sink = VecActionSink::default();
            let err = compiled
                .run(&HardeningMsg::new().with_header("Subject", hdr), &mut sink)
                .expect_err("35 MiB header must fail closed with MatchSubjectTooLarge");
            assert_eq!(
                err.kind,
                RuntimeErrorKind::MatchSubjectTooLarge,
                "src={src}"
            );
        }
    }
}

#[test]
fn custom_capability_cannot_reenable_disabled_or_forbidden_builtin() {
    struct DummyTest;
    impl CustomTest for DummyTest {
        fn name(&self) -> &str {
            "x_dummy"
        }
        fn validate(&self, _args: &[ast::Argument]) -> Result<(), ActionError> {
            Ok(())
        }
        fn evaluate(
            &self,
            _ctx: &EvalContext<'_>,
            _args: &[CustomArg],
        ) -> Result<bool, ActionError> {
            Ok(true)
        }
    }

    struct DummyAction;
    impl CustomAction for DummyAction {
        fn name(&self) -> &str {
            "x_act"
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
            Ok(())
        }
    }

    let restricted_collisions = [
        (
            "fileinto",
            Policy::restricted().register_custom_action(Some("fileinto"), DummyAction),
        ),
        (
            "body",
            Policy::restricted().register_custom_test(Some("body"), DummyTest),
        ),
        (
            "variables",
            Policy::default()
                .register_custom_test(Some("variables"), DummyTest)
                .with_capabilities(Capabilities::minimal()),
        ),
        (
            "comparator-i;ascii-numeric",
            Policy::restricted()
                .register_custom_test(Some("comparator-i;ascii-numeric"), DummyTest),
        ),
        (
            "body",
            Policy::default()
                .forbid_test("body")
                .register_custom_test(Some("body"), DummyTest),
        ),
        (
            "variables",
            Policy::default()
                .register_custom_action(Some("variables"), DummyAction)
                .forbid_command("set"),
        ),
        (
            "fileinto",
            Policy::default()
                .forbid_command("fileinto")
                .register_custom_action(Some("fileinto"), DummyAction),
        ),
        (
            "encoded-character",
            Policy::restricted().register_custom_test(Some("encoded-character"), DummyTest),
        ),
        (
            "envelope",
            Policy::default()
                .forbid_test("envelope")
                .register_custom_test(Some("envelope"), DummyTest),
        ),
        (
            "date",
            Policy::restricted().register_custom_test(Some("date"), DummyTest),
        ),
        (
            "regex",
            Policy::restricted().register_custom_test(Some("regex"), DummyTest),
        ),
    ];

    for (cap, policy) in restricted_collisions {
        let src = format!(r#"require "{cap}"; keep;"#);
        let ast = parse(&src, &ParseLimits::default()).expect("parse");
        let err = Compiler::new(policy)
            .compile(&ast)
            .expect_err("custom extension must not re-enable disabled/forbidden builtin");
        assert_eq!(
            err.kind,
            CompileErrorKind::UnsupportedCapability,
            "cap={cap}"
        );
    }

    #[cfg(feature = "ext-ihave")]
    {
        let ihave_policy = Policy::default()
            .forbid_test("body")
            .register_custom_test(Some("body"), DummyTest);
        let ihave_ast = parse(
            r#"require "ihave"; if ihave "body" { discard; } else { keep; }"#,
            &ParseLimits::default(),
        )
        .expect("parse");
        let ihave_compiled = Compiler::new(ihave_policy)
            .compile(&ihave_ast)
            .expect("compile");
        let mut sink = VecActionSink::default();
        ihave_compiled
            .run(&HardeningMsg::new(), &mut sink)
            .expect("run");
        assert_eq!(sink.actions, vec![OwnedAction::Keep { implicit: false }]);
    }
}

#[test]
fn envelope_rejects_display_names_and_comma_lists() {
    let ast = parse(
        r#"
        require ["envelope", "fileinto"];
        if envelope :is "to" "a@example.com" { fileinto "matched"; }
        "#,
        &ParseLimits::default(),
    )
    .expect("parse");
    let compiled = Compiler::new(Policy::default())
        .compile(&ast)
        .expect("compile");

    for raw in [
        "Alice <a@example.com>",
        r#""Alice" <a@example.com>"#,
        "<a@example.com>, <b@example.com>",
        "a@example.com, b@example.com",
    ] {
        let mut sink = VecActionSink::default();
        let out = compiled
            .run(
                &HardeningMsg::new().with_envelope(None, Some(raw)),
                &mut sink,
            )
            .expect("run");
        assert!(out.implicit_keep, "must reject envelope {raw:?}");
    }
}

#[cfg(feature = "ext-relational")]
#[test]
fn duplicate_header_and_envelope_names_deduped_for_count_and_last_early_exit() {
    let msg = HardeningMsg::new()
        .with_header("From", "alice@example.com")
        .with_envelope(Some("bounce@example.com"), Some("rcpt@example.com"));

    let src = r#"
        require ["relational", "comparator-i;ascii-numeric", "envelope", "fileinto"];
        if header :count "eq" :comparator "i;ascii-numeric" ["From", "from", "FROM"] "1" {
            fileinto "hdr-dedup";
        }
        if address :count "eq" :comparator "i;ascii-numeric" ["From", "from"] "1" {
            fileinto "addr-dedup";
        }
        if envelope :count "eq" :comparator "i;ascii-numeric" ["from", "FROM"] "1" {
            fileinto "env-dedup";
        }
    "#;
    let ast = parse(src, &ParseLimits::default()).expect("parse");
    let compiled = Compiler::new(Policy::default())
        .compile(&ast)
        .expect("compile");
    let mut sink = VecActionSink::default();
    compiled.run(&msg, &mut sink).expect("run");
    assert_eq!(
        sink.actions,
        vec![
            OwnedAction::FileInto {
                mailbox: "hdr-dedup".to_owned(),
                copy: false,
            },
            OwnedAction::FileInto {
                mailbox: "addr-dedup".to_owned(),
                copy: false,
            },
            OwnedAction::FileInto {
                mailbox: "env-dedup".to_owned(),
                copy: false,
            },
        ]
    );

    #[cfg(feature = "ext-date")]
    {
        let idx_src = r#"
            require ["index", "relational", "comparator-i;ascii-numeric", "fileinto"];
            if header :index 1 :count "eq" :comparator "i;ascii-numeric" ["From", "from"] "1" {
                fileinto "hdr-idx-dedup";
            }
            if address :index 1 :count "eq" :comparator "i;ascii-numeric" ["From", "from"] "1" {
                fileinto "addr-idx-dedup";
            }
        "#;
        let idx_ast = parse(idx_src, &ParseLimits::default()).expect("parse");
        let idx_compiled = Compiler::new(Policy::default())
            .compile(&idx_ast)
            .expect("compile");
        let mut idx_sink = VecActionSink::default();
        idx_compiled.run(&msg, &mut idx_sink).expect("run");
        assert_eq!(
            idx_sink.actions,
            vec![
                OwnedAction::FileInto {
                    mailbox: "hdr-idx-dedup".to_owned(),
                    copy: false,
                },
                OwnedAction::FileInto {
                    mailbox: "addr-idx-dedup".to_owned(),
                    copy: false,
                },
            ]
        );

        // `:index 1 :last :count` exits early after 1 matching header instead of scanning all 500.
        let mut many_msg = HardeningMsg::new();
        for _ in 0..500 {
            many_msg = many_msg.with_header("Received", "from mta.example");
        }
        let last_src = r#"
            require ["index", "relational", "comparator-i;ascii-numeric"];
            if header :index 1 :last :count "eq" :comparator "i;ascii-numeric" "Received" "1" {
                discard;
            }
        "#;
        let last_ast = parse(last_src, &ParseLimits::default()).expect("parse");
        let last_compiled =
            Compiler::new(Policy::default().with_limits(Limits::default().with_max_steps(20)))
                .compile(&last_ast)
                .expect("compile");
        let mut last_sink = VecActionSink::default();
        let last_out = last_compiled
            .run(&many_msg, &mut last_sink)
            .expect(":last :count must early-exit without scanning 500 headers");
        assert!(!last_out.implicit_keep);
        assert_eq!(last_sink.actions, vec![OwnedAction::Discard]);
    }
}

#[test]
fn matches_succeeds_on_exact_final_step() {
    let ast = parse(
        r#"if header :matches "Subject" "*z*" { discard; }"#,
        &ParseLimits::default(),
    )
    .expect("parse");
    let msg = HardeningMsg::new().with_header("Subject", "abc");

    let full_compiled = Compiler::new(Policy::default())
        .compile(&ast)
        .expect("compile");
    let mut full_sink = VecActionSink::default();
    let full_out = full_compiled.run(&msg, &mut full_sink).expect("run");
    let exact_steps = full_out.metrics.steps_executed;
    assert!(exact_steps >= 1);

    let exact_compiled =
        Compiler::new(Policy::default().with_limits(Limits::default().with_max_steps(exact_steps)))
            .compile(&ast)
            .expect("compile exact");
    let mut exact_sink = VecActionSink::default();
    let exact_out = exact_compiled
        .run(&msg, &mut exact_sink)
        .expect(":matches on final step must not fail off-by-one");
    assert!(exact_out.implicit_keep);
    assert_eq!(exact_out.metrics.steps_executed, exact_steps);

    let short_compiled = Compiler::new(
        Policy::default().with_limits(Limits::default().with_max_steps(exact_steps - 1)),
    )
    .compile(&ast)
    .expect("compile short");
    let mut short_sink = VecActionSink::default();
    let err = short_compiled
        .run(&msg, &mut short_sink)
        .expect_err("one fewer step must fail with StepLimitExceeded");
    assert_eq!(err.kind, RuntimeErrorKind::StepLimitExceeded);
}
