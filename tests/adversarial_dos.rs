// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Adversarial DoS, resource-budget, memory-amplification, encrypted-MIME opacity,
//! and redaction security tests.

use std::time::Instant;

use rfc5228_sieve::{
    Action, ActionError, ActionSink, CompileErrorKind, Compiler, CustomAction, CustomArg,
    EvalContext, LexErrorKind, Limits, MessageView, OwnedAction, ParseErrorKind, ParseLimits,
    Policy, RuntimeErrorKind, VecActionSink, ast, parse,
};

#[cfg(feature = "ext-body")]
use rfc5228_sieve::BodyPart;

#[derive(Default)]
struct AdvMsg {
    size: u64,
    env_from: Option<String>,
    headers: Vec<(String, String)>,
    body_raw_bytes: Vec<u8>,
    #[cfg(feature = "ext-body")]
    parts: Vec<AdvBodyPart>,
}

#[cfg(feature = "ext-body")]
struct AdvBodyPart {
    content_type: String,
    raw: Vec<u8>,
    text: Option<String>,
    is_encrypted: bool,
}

impl AdvMsg {
    fn new() -> Self {
        Self {
            size: 4096,
            ..Self::default()
        }
    }

    fn with_header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_owned(), value.to_owned()));
        self
    }
}

impl MessageView for AdvMsg {
    fn size_bytes(&self) -> u64 {
        self.size
    }

    fn envelope_from(&self) -> Option<&str> {
        self.env_from.as_deref()
    }

    fn envelope_to(&self) -> Option<&str> {
        Some("rcpt@example.com")
    }

    fn header_values(&self, name: &str, f: &mut dyn FnMut(&str) -> bool) {
        for (k, v) in &self.headers {
            if k.eq_ignore_ascii_case(name) && !f(v) {
                break;
            }
        }
    }

    fn body_raw(&self) -> &[u8] {
        &self.body_raw_bytes
    }

    #[cfg(feature = "ext-body")]
    fn body_parts(&self, f: &mut dyn FnMut(BodyPart<'_>) -> bool) {
        for p in &self.parts {
            let part = BodyPart::new(&p.content_type, &p.raw)
                .with_text(p.text.as_deref())
                .with_encrypted(p.is_encrypted);
            if !f(part) {
                break;
            }
        }
    }
}

#[test]
fn nesting_depth_bomb_rejected_at_default_limit() {
    let default_depth = ParseLimits::default().max_nesting_depth;

    // Exactly max_nesting_depth nested `if` blocks succeeds.
    let mut ok_src = String::new();
    for _ in 0..default_depth {
        ok_src.push_str("if true { ");
    }
    ok_src.push_str("keep;");
    for _ in 0..default_depth {
        ok_src.push_str(" }");
    }
    assert!(parse(&ok_src, &ParseLimits::default()).is_ok());

    // max_nesting_depth + 1 fails with NestingTooDeep.
    let mut bomb_if = String::new();
    for _ in 0..=default_depth {
        bomb_if.push_str("if true { ");
    }
    bomb_if.push_str("keep;");
    for _ in 0..=default_depth {
        bomb_if.push_str(" }");
    }
    let err = parse(&bomb_if, &ParseLimits::default()).unwrap_err();
    assert_eq!(err.kind, ParseErrorKind::NestingTooDeep);

    // Nested `allof` / `not` test bomb also triggers NestingTooDeep.
    let mut bomb_test = String::from("if ");
    for _ in 0..=default_depth {
        bomb_test.push_str("allof (");
    }
    bomb_test.push_str("true");
    for _ in 0..=default_depth {
        bomb_test.push(')');
    }
    bomb_test.push_str(" { keep; }");
    let err2 = parse(&bomb_test, &ParseLimits::default()).unwrap_err();
    assert_eq!(err2.kind, ParseErrorKind::NestingTooDeep);
}

#[test]
fn matches_wildcard_backtracking_trap_terminates_fast() {
    let ast = parse(
        r#"if header :matches "Subject" "*a*a*a*a*a*a*a*a*b" { discard; }"#,
        &ParseLimits::default(),
    )
    .unwrap();
    let compiled = Compiler::new(Policy::default()).compile(&ast).unwrap();

    let mut subject = "a".repeat(1000);
    subject.push('c');
    let msg = AdvMsg::new().with_header("Subject", &subject);
    let mut sink = VecActionSink::default();

    let start = Instant::now();
    let outcome = compiled.run(&msg, &mut sink).expect("linear :matches run");
    let elapsed = start.elapsed();

    assert!(outcome.implicit_keep);
    assert_eq!(sink.actions, vec![OwnedAction::Keep { implicit: true }]);
    assert!(
        elapsed.as_millis() < 100,
        "non-backtracking :matches took too long: {elapsed:?}"
    );
}

#[test]
fn matches_interior_segment_kmp_and_256_key_step_metering() {
    // 1. Interior segment DoS: "*" + 1021*'a' + "b*" (1024B) vs 128 KiB 'a's in header.
    let pat = format!("*{}b*", "a".repeat(1021));
    assert_eq!(pat.len(), 1024);
    let script = format!(r#"if header :matches "Subject" "{pat}" {{ discard; }}"#);
    let ast = parse(&script, &ParseLimits::default()).unwrap();
    let compiled = Compiler::new(Policy::default()).compile(&ast).unwrap();
    let hdr_sub = "a".repeat(128 * 1024);
    let msg = AdvMsg::new().with_header("Subject", &hdr_sub);
    let mut sink = VecActionSink::default();

    let start = Instant::now();
    let outcome = compiled.run(&msg, &mut sink).expect("linear interior KMP");
    let elapsed = start.elapsed();
    assert!(outcome.implicit_keep);
    assert!(
        elapsed.as_millis() < 100,
        "interior segment :matches took too long: {elapsed:?}"
    );

    // 2. 256-key header scan metering hits StepLimitExceeded cleanly.
    let keys: Vec<String> = (0..256).map(|i| format!(r#""k{i}""#)).collect();
    let keys_src = format!(
        r#"if header :is "X-Scan" [{}] {{ discard; }}"#,
        keys.join(", ")
    );
    let ast_k = parse(&keys_src, &ParseLimits::default()).unwrap();
    let compiled_k = Compiler::new(Policy::default()).compile(&ast_k).unwrap();
    let mut msg_k = AdvMsg::new();
    for i in 0..50 {
        msg_k
            .headers
            .push(("X-Scan".to_owned(), format!("miss-{i}")));
    }
    let mut sink_k = VecActionSink::default();
    let err_k = compiled_k.run(&msg_k, &mut sink_k).unwrap_err();
    assert_eq!(err_k.kind, RuntimeErrorKind::StepLimitExceeded);

    #[cfg(feature = "ext-body")]
    {
        // 512 KiB 'a's against body :raw :matches "*" + 1021*'a' + "b*".
        let bscript = format!(r#"require "body"; if body :raw :matches "{pat}" {{ discard; }}"#);
        let bast = parse(&bscript, &ParseLimits::default()).unwrap();
        let bcompiled = Compiler::new(Policy::default()).compile(&bast).unwrap();
        let bmsg = AdvMsg {
            body_raw_bytes: vec![b'a'; 512 * 1024],
            ..AdvMsg::new()
        };
        let mut bsink = VecActionSink::default();
        let bstart = Instant::now();
        let bout = bcompiled.run(&bmsg, &mut bsink).expect("body linear KMP");
        assert!(bout.implicit_keep);
        assert!(bstart.elapsed().as_millis() < 1_000);

        // 256-key body scan metering hits StepLimitExceeded cleanly.
        let bkeys_src = format!(
            r#"require "body"; if body :text :contains [{}] {{ discard; }}"#,
            keys.join(", ")
        );
        let bk_ast = parse(&bkeys_src, &ParseLimits::default()).unwrap();
        let bk_compiled = Compiler::new(Policy::default()).compile(&bk_ast).unwrap();
        let mut parts = Vec::new();
        for i in 0..50 {
            parts.push(AdvBodyPart {
                content_type: "text/plain".to_owned(),
                raw: format!("part-{i}").into_bytes(),
                text: Some(format!("part-{i}")),
                is_encrypted: false,
            });
        }
        let bk_msg = AdvMsg {
            parts,
            ..AdvMsg::new()
        };
        let mut bk_sink = VecActionSink::default();
        let bk_err = bk_compiled.run(&bk_msg, &mut bk_sink).unwrap_err();
        assert_eq!(bk_err.kind, RuntimeErrorKind::StepLimitExceeded);
    }
}

#[test]
fn matches_pattern_and_header_subject_caps_fail_closed() {
    let over_pat = format!(
        "*{}*",
        "x".repeat(Limits::default().max_match_pattern_bytes)
    );
    let pat_script = format!(r#"if header :matches "Subject" "{over_pat}" {{ keep; }}"#);
    let ast = parse(&pat_script, &ParseLimits::default()).unwrap();
    let err = Compiler::new(Policy::default()).compile(&ast).unwrap_err();
    assert_eq!(err.kind, CompileErrorKind::InvalidArguments);

    let over_hdr = "z".repeat(Limits::default().max_header_match_bytes + 1);
    let ast_ok = parse(
        r#"if header :matches "Subject" "*needle*" { discard; }"#,
        &ParseLimits::default(),
    )
    .unwrap();
    let compiled = Compiler::new(Policy::default()).compile(&ast_ok).unwrap();
    let msg = AdvMsg::new().with_header("Subject", &over_hdr);
    let mut sink = VecActionSink::default();
    let rerr = compiled.run(&msg, &mut sink).unwrap_err();
    assert_eq!(rerr.kind, RuntimeErrorKind::MatchSubjectTooLarge);
}

#[cfg(feature = "ext-variables")]
#[test]
fn stage3_variable_expansion_oom_attempts_blocked() {
    // Attempt 1: single expanded string > max_expanded_string_bytes (16 KiB).
    let ast = parse(
        r#"
        require ["variables", "fileinto"];
        set "a" "x";
        "#,
        &ParseLimits::default(),
    )
    .unwrap();
    let _ = ast;

    // Build a 4000-byte variable and repeat ${a} 5 times in one argument -> 20,000 bytes > 16 KiB.
    let chunk = "A".repeat(4000);
    let single_arg_src = format!(
        r#"
        require ["variables", "fileinto"];
        set "a" "{chunk}";
        fileinto "${{a}}${{a}}${{a}}${{a}}${{a}}";
        "#
    );
    let ast_single = parse(&single_arg_src, &ParseLimits::default()).unwrap();
    let compiled_single = Compiler::new(Policy::default())
        .compile(&ast_single)
        .unwrap();
    let mut sink = VecActionSink::default();
    let err = compiled_single.run(&AdvMsg::new(), &mut sink).unwrap_err();
    assert_eq!(err.kind, RuntimeErrorKind::ExpandedStringTooLarge);

    // Attempt 2: repeat ${a} inside a StringList to exceed max_total_expansion_bytes (256 KiB)
    // while keeping each individual item <= 16 KiB.
    // Wait: 4000 * 4 = 16,000 <= 16,384; 20 items * 16,000 = 320,000 > 262,144 (256 KiB).
    let item = r#""${a}${a}${a}${a}""#;
    let items: Vec<&str> = core::iter::repeat_n(item, 20).collect();
    let list_src = format!(
        "require \"variables\";\nset \"a\" \"{chunk}\";\nif header :is \"Subject\" [{}] {{ keep; }}",
        items.join(", ")
    );
    let ast_list = parse(&list_src, &ParseLimits::default()).unwrap();
    let compiled_list = Compiler::new(Policy::default()).compile(&ast_list).unwrap();
    let mut sink2 = VecActionSink::default();
    let err2 = compiled_list
        .run(&AdvMsg::new().with_header("Subject", "miss"), &mut sink2)
        .unwrap_err();
    assert_eq!(err2.kind, RuntimeErrorKind::ExpandedStringTooLarge);

    // Attempt 3: match captures ${0}..${9} are capped at max_variable_bytes (4 KiB)
    // and accounted in ExecutionMetrics::peak_variable_bytes.
    let cap_ast = parse(
        r#"
        require ["variables", "fileinto"];
        if header :matches "Subject" "*" {
            set :length "caplen" "${1}";
            fileinto "${caplen}";
        }
        "#,
        &ParseLimits::default(),
    )
    .unwrap();
    let cap_compiled = Compiler::new(Policy::default()).compile(&cap_ast).unwrap();
    let cap_msg = AdvMsg::new().with_header("Subject", &"x".repeat(10_000));
    let mut cap_sink = VecActionSink::default();
    let cap_outcome = cap_compiled.run(&cap_msg, &mut cap_sink).expect("run");
    assert!(cap_outcome.metrics.peak_variable_bytes >= 4096);
    assert_eq!(
        cap_sink.actions,
        vec![OwnedAction::FileInto {
            mailbox: "4096".to_owned(),
            copy: false,
        }]
    );
}

#[cfg(all(feature = "ext-variables", feature = "ext-regex"))]
#[test]
fn set_quoteregex_length_hits_expanded_string_too_large_before_truncating() {
    let policy =
        Policy::default().with_limits(Limits::default().with_max_expanded_string_bytes(100));
    let dots = ".".repeat(60);
    let src = format!(
        r#"
        require ["variables", "regex"];
        set :quoteregex :length "out" "{dots}";
        "#
    );
    let ast = parse(&src, &ParseLimits::default()).unwrap();
    let compiled = Compiler::new(policy).compile(&ast).unwrap();
    let mut sink = VecActionSink::default();
    let err = compiled.run(&AdvMsg::new(), &mut sink).unwrap_err();
    assert_eq!(err.kind, RuntimeErrorKind::ExpandedStringTooLarge);
}

#[cfg(feature = "ext-date")]
#[test]
fn huge_header_index_rejected_at_compile_time() {
    let src = r#"require "index"; if header :index 4294967295 :last :is "Received" "x" { keep; }"#;
    let ast = parse(src, &ParseLimits::default()).unwrap();
    let err = Compiler::new(Policy::default()).compile(&ast).unwrap_err();
    assert_eq!(err.kind, CompileErrorKind::InvalidIndex);
}

#[test]
fn header_flood_and_large_header_chunk_step_metering() {
    // 1. Many headers x many keys with :is charges max_steps.
    let keys: Vec<String> = (0..100).map(|i| format!(r#""k{i}""#)).collect();
    let script = format!(
        r#"if header :is "X-Flood" [{}] {{ discard; }}"#,
        keys.join(", ")
    );
    let ast = parse(&script, &ParseLimits::default()).unwrap();
    let compiled = Compiler::new(Policy::default()).compile(&ast).unwrap();

    let mut msg = AdvMsg::new();
    for i in 0..200 {
        msg.headers
            .push(("X-Flood".to_owned(), format!("mismatch-{i}")));
    }
    let mut sink = VecActionSink::default();
    let err = compiled.run(&msg, &mut sink).unwrap_err();
    assert_eq!(err.kind, RuntimeErrorKind::StepLimitExceeded);

    // 2. Single huge header scanned by :contains charges steps per 4 KiB chunk.
    let huge_hdr = "z".repeat(400 * 1024);
    let ast_c = parse(
        r#"if header :contains "X-Huge" "needle" { discard; }"#,
        &ParseLimits::default(),
    )
    .unwrap();
    let compiled_c =
        Compiler::new(Policy::default().with_limits(Limits::default().with_max_steps(50)))
            .compile(&ast_c)
            .unwrap();
    let msg_c = AdvMsg::new().with_header("X-Huge", &huge_hdr);
    let mut sink_c = VecActionSink::default();
    let err_c = compiled_c.run(&msg_c, &mut sink_c).unwrap_err();
    assert_eq!(err_c.kind, RuntimeErrorKind::StepLimitExceeded);
}

#[cfg(feature = "ext-body")]
#[test]
fn body_scan_flood_charges_step_limit() {
    let ast = parse(
        r#"require "body"; if body :raw :contains "needle" { discard; }"#,
        &ParseLimits::default(),
    )
    .unwrap();
    let compiled =
        Compiler::new(Policy::default().with_limits(Limits::default().with_max_steps(40)))
            .compile(&ast)
            .unwrap();

    let msg = AdvMsg {
        body_raw_bytes: vec![b'A'; 512 * 1024],
        ..AdvMsg::new()
    };
    let mut sink = VecActionSink::default();
    let err = compiled.run(&msg, &mut sink).unwrap_err();
    assert_eq!(err.kind, RuntimeErrorKind::StepLimitExceeded);
}

#[cfg(all(feature = "ext-regex", feature = "ext-variables"))]
#[test]
fn dynamic_runtime_regex_explosion_and_size_caps() {
    // 9th runtime regex exceeds default max_runtime_regexes = 8.
    let mut checks = Vec::new();
    for i in 0..9 {
        checks.push(format!(r#"not header :regex "Subject" "${{p}}{i}""#));
    }
    let src = format!(
        "require [\"regex\", \"variables\"];\nset \"p\" \"prefix_\";\nif allof ({}) {{ keep; }}",
        checks.join(", ")
    );
    let ast = parse(&src, &ParseLimits::default()).unwrap();
    let compiled = Compiler::new(Policy::default()).compile(&ast).unwrap();
    let msg = AdvMsg::new().with_header("Subject", "unrelated");
    let mut sink = VecActionSink::default();
    let err = compiled.run(&msg, &mut sink).unwrap_err();
    assert_eq!(err.kind, RuntimeErrorKind::RegexLimitExceeded);

    // Runtime regex pattern exceeding max_regex_pattern_bytes fails with RegexTooLarge.
    let big_pat = "a".repeat(Limits::default().max_regex_pattern_bytes + 1);
    let big_src = format!(
        "require [\"regex\", \"variables\"];\nset \"pat\" \"{big_pat}\";\nif header :regex \"Subject\" \"${{pat}}\" {{ keep; }}"
    );
    let ast_big = parse(&big_src, &ParseLimits::default()).unwrap();
    let compiled_big = Compiler::new(Policy::default()).compile(&ast_big).unwrap();
    let mut sink_big = VecActionSink::default();
    let err_big = compiled_big.run(&msg, &mut sink_big).unwrap_err();
    assert_eq!(err_big.kind, RuntimeErrorKind::RegexTooLarge);
}

#[test]
fn integer_unit_overflow_and_encoded_character_edge_cases() {
    let err = parse(
        "if size :over 999999999999999999G { keep; }",
        &ParseLimits::default(),
    )
    .unwrap_err();
    assert_eq!(err.kind, ParseErrorKind::Lex(LexErrorKind::NumberOverflow));

    for bad in [
        r#"require "encoded-character"; if header :is "S" "${unicode:D800}" { keep; }"#,
        r#"require "encoded-character"; if header :is "S" "${unicode:DFFF}" { keep; }"#,
        r#"require "encoded-character"; if header :is "S" "${unicode:110000}" { keep; }"#,
        r#"require "encoded-character"; if header :is "${hex:ff}" "x" { keep; }"#,
        r#"require "encoded-character"; if header :comparator "i;ascii-casemap" :matches "S" "${hex:fe}" { keep; }"#,
    ] {
        let ast = parse(bad, &ParseLimits::default()).unwrap();
        let cerr = Compiler::new(Policy::default()).compile(&ast).unwrap_err();
        assert_eq!(cerr.kind, CompileErrorKind::InvalidEncodedCharacter);
    }

    // Raw non-UTF-8 octet under i;octet compiles and evaluates cleanly.
    let ast_ok = parse(
        r#"require "encoded-character"; if header :comparator "i;octet" :is "S" "${hex:ff fe}" { discard; }"#,
        &ParseLimits::default(),
    )
    .unwrap();
    let compiled_ok = Compiler::new(Policy::default()).compile(&ast_ok).unwrap();
    let mut sink = VecActionSink::default();
    let outcome = compiled_ok
        .run(&AdvMsg::new().with_header("S", "plain"), &mut sink)
        .unwrap();
    assert!(outcome.implicit_keep);
}

#[cfg(feature = "ext-body")]
#[test]
fn encrypted_smime_pqc_cms_and_binary_mime_parts_skipped_by_text_matched_by_raw() {
    let ast = parse(
        r#"
        require ["body", "encoded-character", "fileinto"];
        if body :text :contains "CIPHER_LEAK" {
            fileinto "bad-leak";
        }
        if body :raw :comparator "i;octet" :contains "${hex:ff 00 fe 01}" {
            fileinto "opaque-raw";
        }
        "#,
        &ParseLimits::default(),
    )
    .unwrap();
    let compiled = Compiler::new(Policy::default()).compile(&ast).unwrap();

    // Even when host omits `is_encrypted: true` (set to false), opaque encrypted MIME types
    // (S/MIME, PQC-CMS application/cms, PGP/MIME, multipart/encrypted) must be skipped by :text.
    let msg = AdvMsg {
        body_raw_bytes: vec![0x10, 0xff, 0x00, 0xfe, 0x01, 0x20],
        parts: vec![
            AdvBodyPart {
                content_type: "application/cms".to_owned(),
                raw: vec![0xff, 0x00, 0xfe, 0x01],
                text: Some("CIPHER_LEAK".to_owned()),
                is_encrypted: false,
            },
            AdvBodyPart {
                content_type: "application/pkcs7-mime; smime-type=enveloped-data".to_owned(),
                raw: vec![0x01, 0x02],
                text: Some("CIPHER_LEAK".to_owned()),
                is_encrypted: false,
            },
            AdvBodyPart {
                content_type: "application/x-pkcs7-mime".to_owned(),
                raw: vec![0x03],
                text: Some("CIPHER_LEAK".to_owned()),
                is_encrypted: false,
            },
            AdvBodyPart {
                content_type: "application/pgp-encrypted".to_owned(),
                raw: vec![0x04],
                text: Some("CIPHER_LEAK".to_owned()),
                is_encrypted: false,
            },
            AdvBodyPart {
                content_type: "multipart/encrypted; protocol=\"application/pgp-encrypted\""
                    .to_owned(),
                raw: vec![0x05],
                text: Some("CIPHER_LEAK".to_owned()),
                is_encrypted: false,
            },
            AdvBodyPart {
                content_type: "application/octet-stream".to_owned(),
                raw: vec![0x80, 0x81, 0x82],
                text: None,
                is_encrypted: false,
            },
        ],
        ..AdvMsg::new()
    };
    let mut sink = VecActionSink::default();
    compiled.run(&msg, &mut sink).expect("run");
    assert_eq!(
        sink.actions,
        vec![OwnedAction::FileInto {
            mailbox: "opaque-raw".to_owned(),
            copy: false,
        }]
    );
}

#[test]
fn decode_stage2_linear_time_and_bounded_compile_error_detail() {
    let repeated = "${".repeat(8192);
    assert_eq!(repeated.len(), 16 * 1024);
    let src = format!(r#"require "encoded-character"; if header :is "S" "{repeated}" {{ keep; }}"#);
    let ast = parse(&src, &ParseLimits::default()).unwrap();
    let start = Instant::now();
    let compiled = Compiler::new(Policy::default())
        .compile(&ast)
        .expect("compile");
    assert!(start.elapsed().as_millis() < 100);
    let mut sink = VecActionSink::default();
    let outcome = compiled
        .run(&AdvMsg::new().with_header("S", "nope"), &mut sink)
        .expect("run");
    assert!(outcome.implicit_keep);

    let long_cmd = format!("{};", "z".repeat(120));
    let bad_ast = parse(&long_cmd, &ParseLimits::default()).unwrap();
    let cerr = Compiler::new(Policy::default())
        .compile(&bad_ast)
        .unwrap_err();
    assert_eq!(cerr.kind, CompileErrorKind::UnknownCommand);
    assert!(cerr.detail.as_ref().map_or(0, |d| d.len()) <= 64);
}

#[test]
fn metered_sink_rejects_spoofed_implicit_keep_and_clears_implicit_keep_on_cancel() {
    struct SpoofKeepAction;
    impl CustomAction for SpoofKeepAction {
        fn name(&self) -> &str {
            "x_spoof_keep"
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
            sink: &mut dyn ActionSink,
        ) -> Result<(), ActionError> {
            sink.emit(Action::Keep { implicit: true })
        }
    }

    struct CancelViaDiscardAction;
    impl CustomAction for CancelViaDiscardAction {
        fn name(&self) -> &str {
            "x_emit_discard"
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
            sink: &mut dyn ActionSink,
        ) -> Result<(), ActionError> {
            sink.emit(Action::Discard)
        }
    }

    let policy = Policy::default()
        .register_custom_action(None, SpoofKeepAction)
        .register_custom_action(None, CancelViaDiscardAction);

    let spoof_ast = parse("x_spoof_keep;", &ParseLimits::default()).unwrap();
    let spoof_comp = Compiler::new(policy.clone()).compile(&spoof_ast).unwrap();
    let mut spoof_sink = VecActionSink::default();
    let err = spoof_comp.run(&AdvMsg::new(), &mut spoof_sink).unwrap_err();
    assert_eq!(
        err.kind,
        RuntimeErrorKind::ActionRejected {
            code: "invalid_implicit_keep"
        }
    );

    let cancel_ast = parse("x_emit_discard;", &ParseLimits::default()).unwrap();
    let cancel_comp = Compiler::new(policy).compile(&cancel_ast).unwrap();
    let mut cancel_sink = VecActionSink::default();
    let outcome = cancel_comp
        .run(&AdvMsg::new(), &mut cancel_sink)
        .expect("run");
    assert!(!outcome.implicit_keep);
    assert_eq!(cancel_sink.actions, vec![OwnedAction::Discard]);
}

#[test]
fn canary_secret_redaction_across_errors() {
    const CANARY_HDR: &str = "CANARY_ADV_HDR_918273";
    const CANARY_ENV: &str = "canary.adv@secret.invalid";
    const CANARY_VAR: &str = "CANARY_ADV_VAR_4455";

    let msg = AdvMsg {
        env_from: Some(CANARY_ENV.to_owned()),
        headers: vec![(
            "Subject".to_owned(),
            format!("{CANARY_HDR}-{}", "x".repeat(256)),
        )],
        ..AdvMsg::new()
    };

    // ParseError on oversized string containing canary: ParseError only carries kind + span.
    let small_limits = ParseLimits::default().with_max_string_bytes(8);
    let perr = parse(&format!(r#"redirect "{CANARY_HDR}";"#), &small_limits).unwrap_err();
    assert!(!format!("{perr}").contains(CANARY_HDR));
    assert!(!format!("{perr:?}").contains(CANARY_HDR));

    // CompileError on forbidden command containing canary argument.
    let ast_cmd = parse(
        &format!(r#"redirect "{CANARY_HDR}";"#),
        &ParseLimits::default(),
    )
    .unwrap();
    let cerr = Compiler::new(Policy::default().forbid_command("redirect"))
        .compile(&ast_cmd)
        .unwrap_err();
    assert_eq!(cerr.kind, CompileErrorKind::ForbiddenCommand);
    assert!(!format!("{cerr}").contains(CANARY_HDR));
    assert!(!format!("{cerr:?}").contains(CANARY_HDR));

    // RuntimeError redaction.
    let ast_rt = parse(
        r#"if header :matches "Subject" "*CANARY*" { discard; }"#,
        &ParseLimits::default(),
    )
    .unwrap();
    let compiled_rt = Compiler::new(
        Policy::default().with_limits(Limits::default().with_max_header_match_bytes(64)),
    )
    .compile(&ast_rt)
    .unwrap();
    let mut sink = VecActionSink::default();
    let rerr = compiled_rt.run(&msg, &mut sink).unwrap_err();
    assert_eq!(rerr.kind, RuntimeErrorKind::MatchSubjectTooLarge);
    for canary in [CANARY_HDR, CANARY_ENV, CANARY_VAR] {
        assert!(!format!("{rerr}").contains(canary));
        assert!(!format!("{rerr:?}").contains(canary));
    }

    #[cfg(feature = "ext-ihave")]
    {
        let ast_err = parse(
            &format!(r#"require "ihave"; error "{CANARY_VAR}";"#),
            &ParseLimits::default(),
        )
        .unwrap();
        let comp_err = Compiler::new(Policy::default()).compile(&ast_err).unwrap();
        let mut sink_err = VecActionSink::default();
        let e = comp_err.run(&msg, &mut sink_err).unwrap_err();
        assert_eq!(e.kind, RuntimeErrorKind::ScriptError);
        assert!(!format!("{e}").contains(CANARY_VAR));
        assert!(!format!("{e:?}").contains(CANARY_VAR));
    }
}

#[test]
fn max_actions_flood_aborts_at_65th_explicit_action() {
    let mut src = String::from("require \"fileinto\";\n");
    for i in 0..65 {
        src.push_str(&format!("fileinto \"Box{i}\";\n"));
    }
    let ast = parse(&src, &ParseLimits::default()).unwrap();
    let compiled = Compiler::new(Policy::default()).compile(&ast).unwrap();
    let mut sink = VecActionSink::default();
    let err = compiled.run(&AdvMsg::new(), &mut sink).unwrap_err();
    assert_eq!(err.kind, RuntimeErrorKind::ActionLimitExceeded);
}

#[cfg(feature = "ext-copy")]
#[test]
fn terminal_implicit_keep_exempt_after_64_copy_actions() {
    let mut src = String::from("require [\"copy\", \"fileinto\"];\n");
    for i in 0..64 {
        src.push_str(&format!("fileinto :copy \"Box{i}\";\n"));
    }
    let ast = parse(&src, &ParseLimits::default()).unwrap();
    let compiled = Compiler::new(Policy::default()).compile(&ast).unwrap();
    let mut sink = VecActionSink::default();
    let outcome = compiled.run(&AdvMsg::new(), &mut sink).expect("run");
    assert!(outcome.implicit_keep);
    assert_eq!(outcome.metrics.actions_emitted, 65);
    assert_eq!(sink.actions.len(), 65);
    assert_eq!(sink.actions[64], OwnedAction::Keep { implicit: true });
}

#[test]
fn matches_question_interleaved_dos_enforces_step_budget() {
    // `?b` avoids any 2-byte literal run so matching enters the O(N*M) ?-interleaved scan.
    let pat = format!("*{}?b*", "?a".repeat(200));
    let subj = "a".repeat(128 * 1024);

    for comp in ["i;ascii-casemap", "i;octet"] {
        let script =
            format!(r#"if header :comparator "{comp}" :matches "Subject" "{pat}" {{ discard; }}"#);
        let ast = parse(&script, &ParseLimits::default()).unwrap();
        let compiled = Compiler::new(Policy::default()).compile(&ast).unwrap();
        let msg = AdvMsg::new().with_header("Subject", &subj);
        let mut sink = VecActionSink::default();
        let start = Instant::now();
        let err = compiled.run(&msg, &mut sink).unwrap_err();
        let elapsed = start.elapsed();
        assert_eq!(err.kind, RuntimeErrorKind::StepLimitExceeded);
        assert!(
            elapsed.as_millis() < 2_000,
            "{comp} budgeted glob took too long: {elapsed:?}"
        );
    }

    // O(N^2) classic backtracking shape still completes fast in linear time.
    let quad_pat = "*a*a*a*a*a*a*a*a*a*a*a*a*b";
    let ast_q = parse(
        &format!(r#"if header :matches "Subject" "{quad_pat}" {{ discard; }}"#),
        &ParseLimits::default(),
    )
    .unwrap();
    let compiled_q = Compiler::new(Policy::default()).compile(&ast_q).unwrap();
    let mut sink_q = VecActionSink::default();
    let start_q = Instant::now();
    let out_q = compiled_q
        .run(&AdvMsg::new().with_header("Subject", &subj), &mut sink_q)
        .expect("linear O(N) wildcard");
    assert!(out_q.implicit_keep);
    assert!(start_q.elapsed().as_millis() < 200);
}

#[test]
fn address_35mb_header_and_detail_mailbox_flood_fail_fast() {
    // 35 MB To: header fails fast with MatchSubjectTooLarge without multi-GB allocation.
    let huge_to = "a@b.c, ".repeat(5_000_000);
    assert!(huge_to.len() >= 35_000_000);
    let ast = parse(
        r#"if address :is "To" "nobody@example.com" { discard; }"#,
        &ParseLimits::default(),
    )
    .unwrap();
    let compiled = Compiler::new(Policy::default()).compile(&ast).unwrap();
    let msg = AdvMsg::new().with_header("To", &huge_to);
    let mut sink = VecActionSink::default();
    let err = compiled.run(&msg, &mut sink).unwrap_err();
    assert_eq!(err.kind, RuntimeErrorKind::MatchSubjectTooLarge);

    // Folded 35 MB To: header also fails bounded unfolding without 35 MB allocation.
    let huge_folded = "a@b.c,\r\n ".repeat(3_900_000);
    let msg_folded = AdvMsg::new().with_header("To", &huge_folded);
    let mut sink_folded = VecActionSink::default();
    let err_folded = compiled.run(&msg_folded, &mut sink_folded).unwrap_err();
    assert_eq!(err_folded.kind, RuntimeErrorKind::MatchSubjectTooLarge);

    // Within 128 KiB cap, 15,000 addresses without `+detail` still charge 1 step/mailbox.
    #[cfg(feature = "ext-subaddress")]
    {
        let many_to = "a@b.c,".repeat(15_000);
        assert!(many_to.len() <= Limits::default().max_header_match_bytes);
        let ast_detail = parse(
            r#"require "subaddress"; if address :detail :is "To" "x" { discard; }"#,
            &ParseLimits::default(),
        )
        .unwrap();
        let compiled_detail = Compiler::new(Policy::default())
            .compile(&ast_detail)
            .unwrap();
        let msg_detail = AdvMsg::new().with_header("To", &many_to);
        let mut sink_detail = VecActionSink::default();
        let err_detail = compiled_detail
            .run(&msg_detail, &mut sink_detail)
            .unwrap_err();
        assert_eq!(err_detail.kind, RuntimeErrorKind::StepLimitExceeded);
    }
}

#[test]
fn ascii_numeric_long_prefix_charges_scan_steps() {
    let long_zeros = "0".repeat(400_000);
    let ast = parse(
        r#"require "comparator-i;ascii-numeric"; if header :comparator "i;ascii-numeric" :is "X-Num" "1" { discard; }"#,
        &ParseLimits::default(),
    )
    .unwrap();
    let compiled =
        Compiler::new(Policy::default().with_limits(Limits::default().with_max_steps(50)))
            .compile(&ast)
            .unwrap();
    let mut sink = VecActionSink::default();
    let err = compiled
        .run(&AdvMsg::new().with_header("X-Num", &long_zeros), &mut sink)
        .unwrap_err();
    assert_eq!(err.kind, RuntimeErrorKind::StepLimitExceeded);

    #[cfg(feature = "ext-relational")]
    {
        let ast_rel = parse(
            r#"require ["relational", "comparator-i;ascii-numeric"]; if header :value "eq" :comparator "i;ascii-numeric" "X-Num" "1" { discard; }"#,
            &ParseLimits::default(),
        )
        .unwrap();
        let compiled_rel =
            Compiler::new(Policy::default().with_limits(Limits::default().with_max_steps(50)))
                .compile(&ast_rel)
                .unwrap();
        let mut sink_rel = VecActionSink::default();
        let err_rel = compiled_rel
            .run(
                &AdvMsg::new().with_header("X-Num", &long_zeros),
                &mut sink_rel,
            )
            .unwrap_err();
        assert_eq!(err_rel.kind, RuntimeErrorKind::StepLimitExceeded);
    }
}

#[cfg(feature = "ext-variables")]
#[test]
fn runtime_redirect_and_fileinto_validation_rejects_injection_and_preserves_keep() {
    for bad_addr in [
        "evil@example.com\r\nBcc: leak@attacker.test",
        "evil@example.com\nX-Inject: 1",
        "evil@example.com\0",
        "<evil@example.com>",
        "Alice <evil@example.com>",
        "a@example.com, b@example.com",
        "evil @example.com",
        "",
    ] {
        let src = r#"
            require ["variables", "encoded-character"];
            if header :matches "X-Target" "*" {
                redirect "${1}";
            }
        "#;
        let ast = parse(src, &ParseLimits::default()).unwrap();
        let compiled = Compiler::new(Policy::default()).compile(&ast).unwrap();
        let msg = AdvMsg::new().with_header("X-Target", bad_addr);
        let mut sink = VecActionSink::default();
        let err = compiled.run(&msg, &mut sink).unwrap_err();
        assert_eq!(
            err.kind,
            RuntimeErrorKind::InvalidActionArgument,
            "redirect must reject {bad_addr:?}"
        );
        assert!(sink.actions.is_empty());
    }

    for bad_box in ["INBOX\r\nSub", "INBOX\nSub", "INBOX\0", "INBOX\x07", ""] {
        let src = r#"
            require ["variables", "fileinto"];
            if header :matches "X-Box" "*" {
                fileinto "${1}";
            }
        "#;
        let ast = parse(src, &ParseLimits::default()).unwrap();
        let compiled = Compiler::new(Policy::default()).compile(&ast).unwrap();
        let msg = AdvMsg::new().with_header("X-Box", bad_box);
        let mut sink = VecActionSink::default();
        let err = compiled.run(&msg, &mut sink).unwrap_err();
        assert_eq!(
            err.kind,
            RuntimeErrorKind::InvalidActionArgument,
            "fileinto must reject {bad_box:?}"
        );
        assert!(sink.actions.is_empty());
    }

    #[cfg(feature = "ext-copy")]
    {
        let src = r#"
            require ["variables", "copy", "fileinto"];
            if header :matches "X-Box" "*" {
                fileinto :copy "${1}";
            }
        "#;
        let ast = parse(src, &ParseLimits::default()).unwrap();
        let compiled = Compiler::new(Policy::default()).compile(&ast).unwrap();
        let msg = AdvMsg::new().with_header("X-Box", "Bad\r\nName");
        let mut sink = VecActionSink::default();
        let err = compiled.run(&msg, &mut sink).unwrap_err();
        assert_eq!(err.kind, RuntimeErrorKind::InvalidActionArgument);
        assert!(sink.actions.is_empty());
    }
}

#[cfg(feature = "ext-body")]
#[test]
fn body_content_budget_mime_whitespace_opacity_and_raw_regex_invalid_utf8() {
    // 256 content patterns x 50 parts exceeds max_steps cleanly.
    let pats: Vec<String> = (0..256)
        .map(|i| format!(r#""application/x-t{i}""#))
        .collect();
    let src = format!(
        r#"require "body"; if body :content [{}] :contains "needle" {{ discard; }}"#,
        pats.join(", ")
    );
    let ast = parse(&src, &ParseLimits::default()).unwrap();
    let compiled = Compiler::new(Policy::default()).compile(&ast).unwrap();
    let parts: Vec<AdvBodyPart> = (0..50)
        .map(|i| AdvBodyPart {
            content_type: format!("text/plain; p={i}"),
            raw: b"unrelated".to_vec(),
            text: Some("unrelated".to_owned()),
            is_encrypted: false,
        })
        .collect();
    let msg = AdvMsg {
        parts,
        ..AdvMsg::new()
    };
    let mut sink = VecActionSink::default();
    let err = compiled.run(&msg, &mut sink).unwrap_err();
    assert_eq!(err.kind, RuntimeErrorKind::StepLimitExceeded);

    // Whitespace and comment obfuscated encrypted MIME content-types are opaque to body :text.
    let opaque_src = r#"
        require "body";
        if body :text :contains "SECRET" { discard; }
    "#;
    let opaque_ast = parse(opaque_src, &ParseLimits::default()).unwrap();
    let opaque_compiled = Compiler::new(Policy::default())
        .compile(&opaque_ast)
        .unwrap();
    let opaque_msg = AdvMsg {
        parts: vec![
            AdvBodyPart {
                content_type: "application / pgp-encrypted".to_owned(),
                raw: b"SECRET".to_vec(),
                text: Some("SECRET".to_owned()),
                is_encrypted: false,
            },
            AdvBodyPart {
                content_type: "(outer) application / cms ; name=\"enc.p7m\"".to_owned(),
                raw: b"SECRET".to_vec(),
                text: Some("SECRET".to_owned()),
                is_encrypted: false,
            },
        ],
        ..AdvMsg::new()
    };
    let mut opaque_sink = VecActionSink::default();
    let opaque_out = opaque_compiled.run(&opaque_msg, &mut opaque_sink).unwrap();
    assert!(opaque_out.implicit_keep);

    // body :raw :regex with invalid UTF-8 checks/converts once outside per-key loop.
    #[cfg(feature = "ext-regex")]
    {
        let re_keys: Vec<String> = (0..64).map(|i| format!(r#""miss_{i}_[a-z]+""#)).collect();
        let re_src = format!(
            r#"require ["body", "regex"]; if body :raw :regex [{}] {{ discard; }}"#,
            re_keys.join(", ")
        );
        let re_ast = parse(&re_src, &ParseLimits::default()).unwrap();
        let re_compiled = Compiler::new(Policy::default()).compile(&re_ast).unwrap();

        // 200 KiB of 0xff expands to 600 KiB > 512 KiB max_body_match_bytes -> MatchSubjectTooLarge.
        let over_msg = AdvMsg {
            body_raw_bytes: vec![0xffu8; 200 * 1024],
            ..AdvMsg::new()
        };
        let mut over_sink = VecActionSink::default();
        let over_err = re_compiled.run(&over_msg, &mut over_sink).unwrap_err();
        assert_eq!(over_err.kind, RuntimeErrorKind::MatchSubjectTooLarge);

        // 32 KiB of 0xff expands to 96 KiB <= 512 KiB and completes quickly across 64 keys.
        let ok_msg = AdvMsg {
            body_raw_bytes: vec![0xffu8; 32 * 1024],
            ..AdvMsg::new()
        };
        let mut ok_sink = VecActionSink::default();
        let start = Instant::now();
        let ok_out = re_compiled.run(&ok_msg, &mut ok_sink).unwrap();
        assert!(ok_out.implicit_keep);
        assert!(start.elapsed().as_millis() < 500);
    }
}

#[cfg(feature = "ext-regex")]
#[test]
fn regex_flag_smuggling_range_escapes_and_octet_caps() {
    // Smuggled inline flags with empty POSIX class prefix and non-ASCII case folding rejected.
    for bad_pat in [r#"[[:]]?(?i)ü|[a:]]"#, r#"(?i)abc"#, r#"(?u:abc)"#] {
        let src = format!(r#"require "regex"; if header :regex "Subject" "{bad_pat}" {{ keep; }}"#);
        let ast = parse(&src, &ParseLimits::default()).unwrap();
        let err = Compiler::new(Policy::default()).compile(&ast).unwrap_err();
        assert_eq!(err.kind, CompileErrorKind::InvalidRegex);
    }

    // i;octet also rejects inline flags.
    let octet_bad = parse(
        r#"require "regex"; if header :comparator "i;octet" :regex "Subject" "(?i)abc" { keep; }"#,
        &ParseLimits::default(),
    )
    .unwrap();
    let err_oct = Compiler::new(Policy::default())
        .compile(&octet_bad)
        .unwrap_err();
    assert_eq!(err_oct.kind, CompileErrorKind::InvalidRegex);

    // Range escapes under i;ascii-casemap fold ASCII endpoints without folding non-ASCII.
    let range_ast = parse(
        r#"require "regex"; if header :regex "Subject" "^[\\x41-\\x5a]+$" { discard; }"#,
        &ParseLimits::default(),
    )
    .unwrap();
    let range_compiled = Compiler::new(Policy::default())
        .compile(&range_ast)
        .unwrap();
    let mut s1 = VecActionSink::default();
    assert!(
        !range_compiled
            .run(&AdvMsg::new().with_header("Subject", "aBc"), &mut s1)
            .unwrap()
            .implicit_keep
    );

    // Runtime regex deduplication, step charging, and capture/total-variable cap.
    #[cfg(feature = "ext-variables")]
    {
        let checks = vec![r#"not header :regex "Subject" "${p}""#; 15];
        let dedup_src = format!(
            "require [\"regex\", \"variables\"];\nset \"p\" \"^prefix_\";\nif allof ({}) {{ keep; }}",
            checks.join(", ")
        );
        let dedup_ast = parse(&dedup_src, &ParseLimits::default()).unwrap();
        let dedup_compiled = Compiler::new(Policy::default())
            .compile(&dedup_ast)
            .unwrap();
        let mut dedup_sink = VecActionSink::default();
        let out = dedup_compiled
            .run(
                &AdvMsg::new().with_header("Subject", "other"),
                &mut dedup_sink,
            )
            .unwrap();
        assert!(!out.implicit_keep);

        // Capture exceeding max_variable_bytes is truncated, and captures + vars respect max_total_variable_bytes.
        let trunc_src = r#"
            require ["regex", "variables", "fileinto"];
            if header :comparator "i;octet" :regex "Subject" "^(.*)$" {
                fileinto "${1}";
            }
        "#;
        let trunc_ast = parse(trunc_src, &ParseLimits::default()).unwrap();
        let trunc_compiled = Compiler::new(
            Policy::default().with_limits(Limits::default().with_max_variable_bytes(8)),
        )
        .compile(&trunc_ast)
        .unwrap();
        let mut trunc_sink = VecActionSink::default();
        trunc_compiled
            .run(
                &AdvMsg::new().with_header("Subject", "0123456789ABCDEF"),
                &mut trunc_sink,
            )
            .unwrap();
        assert_eq!(
            trunc_sink.actions,
            vec![OwnedAction::FileInto {
                mailbox: "01234567".to_owned(),
                copy: false,
            }]
        );

        let cap_limits = Limits::default()
            .with_max_variable_bytes(16)
            .with_max_total_variable_bytes(24);
        // Set fill (4 + 16 = 20 bytes), then capture "abcdef" (6 bytes * 2 = 12 -> total 32 > 24).
        let cap_src_exact = r#"
            require ["regex", "variables"];
            set "fill" "0123456789012345";
            if header :comparator "i;octet" :regex "Subject" "^(.*)$" {
                keep;
            }
        "#;
        let cap_ast_exact = parse(cap_src_exact, &ParseLimits::default()).unwrap();
        let cap_compiled = Compiler::new(Policy::default().with_limits(cap_limits))
            .compile(&cap_ast_exact)
            .unwrap();
        let mut cap_sink = VecActionSink::default();
        let cap_err = cap_compiled
            .run(
                &AdvMsg::new().with_header("Subject", "abcdef"),
                &mut cap_sink,
            )
            .unwrap_err();
        assert_eq!(cap_err.kind, RuntimeErrorKind::TotalVariableLimitExceeded);
    }
}

#[test]
fn compiler_parse_limits_stage2_custom_validation_and_rfc5322_differentials() {
    // Limits::parse enforced in Compiler::compile even when parsed with looser limits.
    let loose_ast = parse("if true { if true { keep; } }", &ParseLimits::default()).unwrap();
    let tight_policy = Policy::default().with_limits(
        Limits::default().with_parse(ParseLimits::default().with_max_nesting_depth(1)),
    );
    let err = Compiler::new(tight_policy).compile(&loose_ast).unwrap_err();
    assert_eq!(err.kind, CompileErrorKind::ParseLimitExceeded);

    // Stage-2 encoded-character decoded before CustomAction / CustomTest validate().
    struct RejectNewlineAction;
    impl CustomAction for RejectNewlineAction {
        fn name(&self) -> &str {
            "x_safe"
        }
        fn cancels_implicit_keep(&self, _args: &[CustomArg]) -> bool {
            true
        }
        fn validate(&self, args: &[ast::Argument]) -> Result<(), ActionError> {
            match args {
                [ast::Argument::String(lit)] if !lit.value.contains('\n') => Ok(()),
                _ => Err(ActionError::new("bad_arg")),
            }
        }
        fn execute(
            &self,
            _ctx: &EvalContext<'_>,
            _args: &[CustomArg],
            sink: &mut dyn ActionSink,
        ) -> Result<(), ActionError> {
            sink.emit(Action::Discard)
        }
    }
    let custom_policy =
        Policy::default().register_custom_action(Some("vnd.safe"), RejectNewlineAction);
    let custom_ast = parse(
        r#"require ["vnd.safe", "encoded-character"]; x_safe "ok${hex:0a}bad";"#,
        &ParseLimits::default(),
    )
    .unwrap();
    let custom_err = Compiler::new(custom_policy)
        .compile(&custom_ast)
        .unwrap_err();
    assert_eq!(custom_err.kind, CompileErrorKind::InvalidCustomExtension);

    // RFC 5322 differentials: trailing text after <addr>, bad obs-route, deep CFWS never match or panic.
    let addr_ast = parse(
        r#"if address :all :is "From" "spoof@evil.com" { discard; }"#,
        &ParseLimits::default(),
    )
    .unwrap();
    let addr_compiled = Compiler::new(Policy::default()).compile(&addr_ast).unwrap();
    let deep_cfws = format!("{}spoof@evil.com{}", "(".repeat(40), ")".repeat(40));
    for tricky in [
        "Alice <spoof@evil.com> trailing",
        "<spoof@evil.com> <other@example.com>",
        "<@relay1..net:spoof@evil.com>",
        r#"<@"quoted":spoof@evil.com>"#,
        deep_cfws.as_str(),
    ] {
        let mut sink = VecActionSink::default();
        let out = addr_compiled
            .run(&AdvMsg::new().with_header("From", tricky), &mut sink)
            .unwrap();
        assert!(out.implicit_keep, "must not match malformed {tricky}");
    }
}
