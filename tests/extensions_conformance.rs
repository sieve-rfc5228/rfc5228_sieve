// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Conformance integration tests for all 9 IETF Sieve extensions
//! (`copy`, `subaddress`, `relational`, `variables`, `ihave`, `body`, `spam_virus`,
//! `date`, `regex`) plus host `CustomTest` and `CustomAction` extensions.

use rfc5228_sieve::{
    Action, ActionError, ActionSink, CompileErrorKind, CompiledScript, Compiler, CustomAction,
    CustomArg, CustomTest, EvalContext, Limits, MessageView, OwnedAction, ParseLimits, Policy,
    RuntimeErrorKind, VecActionSink, ast, parse,
};

#[cfg(feature = "ext-body")]
use rfc5228_sieve::BodyPart;
#[cfg(feature = "ext-date")]
use rfc5228_sieve::EvalClock;
#[cfg(feature = "ext-spam-virus")]
use rfc5228_sieve::{SpamScore, VirusStatus};

#[derive(Default)]
struct ExtMsg {
    size: u64,
    env_from: Option<String>,
    env_to: Option<String>,
    headers: Vec<(String, String)>,
    body_raw_bytes: Vec<u8>,
    #[cfg(feature = "ext-body")]
    parts: Vec<OwnedBodyPart>,
    received_ts: Option<i64>,
    current_ts: Option<i64>,
    tz_offset_mins: i16,
    #[cfg(feature = "ext-spam-virus")]
    spam: Option<SpamScore>,
    #[cfg(feature = "ext-spam-virus")]
    virus: Option<VirusStatus>,
}

#[cfg(feature = "ext-body")]
struct OwnedBodyPart {
    content_type: String,
    raw: Vec<u8>,
    text: Option<String>,
    is_encrypted: bool,
}

impl ExtMsg {
    fn new() -> Self {
        Self {
            size: 512,
            ..Self::default()
        }
    }

    fn with_header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_owned(), value.to_owned()));
        self
    }

    #[allow(dead_code)]
    fn with_envelope(mut self, from: Option<&str>, to: Option<&str>) -> Self {
        self.env_from = from.map(str::to_owned);
        self.env_to = to.map(str::to_owned);
        self
    }
}

impl MessageView for ExtMsg {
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

    fn received_timestamp_utc(&self) -> Option<i64> {
        self.received_ts
    }

    fn current_timestamp_utc(&self) -> Option<i64> {
        self.current_ts
    }

    fn default_timezone_offset_minutes(&self) -> i16 {
        self.tz_offset_mins
    }

    #[cfg(feature = "ext-spam-virus")]
    fn spam_score(&self) -> Option<SpamScore> {
        self.spam
    }

    #[cfg(feature = "ext-spam-virus")]
    fn virus_status(&self) -> Option<VirusStatus> {
        self.virus
    }
}

fn compile_with_policy(source: &str, policy: Policy) -> CompiledScript {
    let ast = parse(source, &ParseLimits::default()).expect("script should parse");
    Compiler::new(policy)
        .compile(&ast)
        .expect("script should compile")
}

#[allow(dead_code)]
fn compile_default(source: &str) -> CompiledScript {
    compile_with_policy(source, Policy::default())
}

// ---------------------------------------------------------------------------
// Core CustomTest / CustomAction (runs under all feature configurations)
// ---------------------------------------------------------------------------

struct HeaderMatchCustomTest;

impl CustomTest for HeaderMatchCustomTest {
    fn name(&self) -> &str {
        "x_has_tag"
    }

    fn validate(&self, args: &[ast::Argument]) -> Result<(), ActionError> {
        if args.len() != 2 {
            return Err(ActionError { code: "bad_arity" });
        }
        Ok(())
    }

    fn evaluate(&self, ctx: &EvalContext<'_>, args: &[CustomArg]) -> Result<bool, ActionError> {
        match args {
            [CustomArg::Tag(tag), CustomArg::String(val)] if tag.eq_ignore_ascii_case("header") => {
                let mut found = false;
                ctx.message.header_values("X-Tag", &mut |v| {
                    if v == val {
                        found = true;
                        false
                    } else {
                        true
                    }
                });
                Ok(found)
            }
            _ => Err(ActionError { code: "bad_args" }),
        }
    }
}

struct AuditCustomAction;

impl CustomAction for AuditCustomAction {
    fn name(&self) -> &str {
        "x_audit"
    }

    fn cancels_implicit_keep(&self, args: &[CustomArg]) -> bool {
        args.iter()
            .any(|a| matches!(a, CustomArg::Tag(t) if t.eq_ignore_ascii_case("consume")))
    }

    fn validate(&self, args: &[ast::Argument]) -> Result<(), ActionError> {
        if args.is_empty() {
            return Err(ActionError { code: "need_args" });
        }
        Ok(())
    }

    fn execute(
        &self,
        _ctx: &EvalContext<'_>,
        args: &[CustomArg],
        sink: &mut dyn ActionSink,
    ) -> Result<(), ActionError> {
        if let Some(CustomArg::Number(count)) = args
            .iter()
            .find(|a| matches!(a, CustomArg::Number(_)))
            .cloned()
        {
            for _ in 0..count {
                sink.emit(Action::Discard)?;
            }
            return Ok(());
        }
        sink.emit(Action::Custom {
            name: "x_audit",
            args,
        })
    }
}

#[test]
fn custom_test_and_custom_action_metering_and_implicit_keep() {
    let policy = Policy::default()
        .with_limits(Limits::default().with_max_actions(2))
        .register_custom_test(Some("x_custom_cap"), HeaderMatchCustomTest)
        .register_custom_action(Some("x_custom_cap"), AuditCustomAction);

    // Non-consuming custom action preserves implicit keep.
    let compiled = compile_with_policy(
        r#"
        require "x_custom_cap";
        if x_has_tag :header "alpha" {
            x_audit "note" ["a", "b"] 0;
        }
        "#,
        policy.clone(),
    );
    let msg = ExtMsg::new().with_header("X-Tag", "alpha");
    let mut sink = VecActionSink::default();
    let outcome = compiled.run(&msg, &mut sink).expect("run");
    assert!(outcome.implicit_keep);
    assert_eq!(sink.actions.len(), 1);
    assert_eq!(sink.actions[0], OwnedAction::Keep { implicit: true });

    // Consuming custom action (:consume) cancels implicit keep.
    let compiled_consume = compile_with_policy(
        r#"
        require "x_custom_cap";
        x_audit :consume "final";
        "#,
        policy.clone(),
    );
    let mut sink_consume = VecActionSink::default();
    let outcome_consume = compiled_consume.run(&msg, &mut sink_consume).expect("run");
    assert!(!outcome_consume.implicit_keep);
    assert!(matches!(
        sink_consume.actions.as_slice(),
        [OwnedAction::Custom { name, .. }] if name == "x_audit"
    ));

    // Custom action emitting > max_actions through metered ActionSink aborts with ActionLimitExceeded.
    let compiled_flood = compile_with_policy(
        r#"
        require "x_custom_cap";
        x_audit 3;
        "#,
        policy.clone(),
    );
    let mut sink_flood = VecActionSink::default();
    let err = compiled_flood.run(&msg, &mut sink_flood).unwrap_err();
    assert_eq!(err.kind, RuntimeErrorKind::ActionLimitExceeded);

    // Compile-time validation rejection -> InvalidCustomExtension.
    let bad_ast = parse(
        r#"require "x_custom_cap"; x_audit;"#,
        &ParseLimits::default(),
    )
    .unwrap();
    let cerr = Compiler::new(policy).compile(&bad_ast).unwrap_err();
    assert_eq!(cerr.kind, CompileErrorKind::InvalidCustomExtension);
}

// ---------------------------------------------------------------------------
// RFC 3894: copy
// ---------------------------------------------------------------------------

#[cfg(feature = "ext-copy")]
#[test]
fn copy_extension_preserves_implicit_keep_for_fileinto_and_redirect() {
    let compiled = compile_default(
        r#"
        require ["copy", "fileinto"];
        fileinto :copy "Archive";
        redirect :copy "backup@example.org";
        "#,
    );
    let mut sink = VecActionSink::default();
    let outcome = compiled.run(&ExtMsg::new(), &mut sink).expect("run");
    assert!(outcome.implicit_keep);
    assert_eq!(
        sink.actions,
        vec![
            OwnedAction::FileInto {
                mailbox: "Archive".to_owned(),
                copy: true,
            },
            OwnedAction::Redirect {
                address: "backup@example.org".to_owned(),
                copy: true,
            },
            OwnedAction::Keep { implicit: true },
        ]
    );

    // Without require "copy", :copy fails compile.
    let missing = parse(
        r#"require "fileinto"; fileinto :copy "Archive";"#,
        &ParseLimits::default(),
    )
    .unwrap();
    let err = Compiler::new(Policy::default())
        .compile(&missing)
        .unwrap_err();
    assert_eq!(err.kind, CompileErrorKind::CapabilityNotRequired);
}

// ---------------------------------------------------------------------------
// RFC 5233: subaddress
// ---------------------------------------------------------------------------

#[cfg(feature = "ext-subaddress")]
#[test]
fn subaddress_user_and_detail_with_default_and_custom_separator() {
    let src = r#"
        require ["subaddress", "envelope", "fileinto"];
        if address :user :is "To" "alice" {
            fileinto "user-alice";
        }
        if address :detail :is "To" "lists+sieve" {
            fileinto "detail-lists";
        }
        if address :detail :is "Cc" "" {
            fileinto "cc-no-detail-must-not-match";
        }
        if envelope :detail :is "to" "envtag" {
            fileinto "env-detail";
        }
    "#;
    let compiled = compile_default(src);
    let msg = ExtMsg::new()
        .with_header("To", "alice+lists+sieve@example.com")
        .with_header("Cc", "bob@example.com")
        .with_envelope(Some("sender@example.com"), Some("rcpt+envtag@example.org"));
    let mut sink = VecActionSink::default();
    let outcome = compiled.run(&msg, &mut sink).expect("run");
    assert!(!outcome.implicit_keep);
    assert_eq!(
        sink.actions,
        vec![
            OwnedAction::FileInto {
                mailbox: "user-alice".to_owned(),
                copy: false,
            },
            OwnedAction::FileInto {
                mailbox: "detail-lists".to_owned(),
                copy: false,
            },
            OwnedAction::FileInto {
                mailbox: "env-detail".to_owned(),
                copy: false,
            },
        ]
    );

    // Custom separator '-' configured on Policy.
    let dash_policy = Policy::default().with_subaddress_separator('-');
    let dash_compiled = compile_with_policy(
        r#"
        require ["subaddress", "fileinto"];
        if allof (
            address :user :is "To" "dev",
            address :detail :is "To" "alerts"
        ) {
            fileinto "dash-ok";
        }
        "#,
        dash_policy,
    );
    let dash_msg = ExtMsg::new().with_header("To", "dev-alerts@example.com");
    let mut dash_sink = VecActionSink::default();
    dash_compiled.run(&dash_msg, &mut dash_sink).expect("run");
    assert_eq!(
        dash_sink.actions,
        vec![OwnedAction::FileInto {
            mailbox: "dash-ok".to_owned(),
            copy: false,
        }]
    );
}

// ---------------------------------------------------------------------------
// RFC 5231: relational
// ---------------------------------------------------------------------------

#[cfg(feature = "ext-relational")]
#[test]
fn relational_value_and_count_operators() {
    let compiled = compile_default(
        r#"
        require ["relational", "comparator-i;ascii-numeric", "envelope", "fileinto"];
        if header :value "ge" :comparator "i;ascii-numeric" "X-Score" "5" {
            fileinto "val-ge";
        }
        if header :value "lt" :comparator "i;ascii-numeric" "X-Score" "5" {
            fileinto "val-lt-no";
        }
        if header :value "eq" :comparator "i;ascii-numeric" "X-NonNum" "other" {
            fileinto "inf-eq";
        }
        if header :count "eq" :comparator "i;ascii-numeric" "Received" "3" {
            fileinto "recv-3";
        }
        if address :count "ge" :comparator "i;ascii-numeric" "To" "2" {
            fileinto "to-2";
        }
        if envelope :count "eq" :comparator "i;ascii-numeric" "from" "1" {
            fileinto "env-1";
        }
        if header :value "ne" "X-Mode" "prod" {
            fileinto "mode-ne";
        }
        "#,
    );
    let msg = ExtMsg::new()
        .with_header("X-Score", "12")
        .with_header("X-NonNum", "not-digits")
        .with_header("Received", "r1")
        .with_header("Received", "r2")
        .with_header("Received", "r3")
        .with_header("To", "a@example.com, b@example.com")
        .with_header("X-Mode", "staging")
        .with_envelope(Some("bounce@example.net"), None);
    let mut sink = VecActionSink::default();
    compiled.run(&msg, &mut sink).expect("run");
    assert_eq!(
        sink.actions,
        vec![
            OwnedAction::FileInto {
                mailbox: "val-ge".to_owned(),
                copy: false,
            },
            OwnedAction::FileInto {
                mailbox: "inf-eq".to_owned(),
                copy: false,
            },
            OwnedAction::FileInto {
                mailbox: "recv-3".to_owned(),
                copy: false,
            },
            OwnedAction::FileInto {
                mailbox: "to-2".to_owned(),
                copy: false,
            },
            OwnedAction::FileInto {
                mailbox: "env-1".to_owned(),
                copy: false,
            },
            OwnedAction::FileInto {
                mailbox: "mode-ne".to_owned(),
                copy: false,
            },
        ]
    );
}

#[cfg(feature = "ext-relational")]
#[test]
fn relational_envelope_null_reverse_path_count_zero() {
    let compiled = compile_default(
        r#"
        require ["relational", "comparator-i;ascii-numeric", "envelope", "fileinto"];
        if envelope :count "eq" :comparator "i;ascii-numeric" "from" "0" {
            fileinto "null-count-zero";
        }
        "#,
    );
    for raw_from in ["", "<>"] {
        let msg = ExtMsg::new().with_envelope(Some(raw_from), Some("u@example.org"));
        let mut sink = VecActionSink::default();
        compiled.run(&msg, &mut sink).expect("run");
        assert_eq!(
            sink.actions,
            vec![OwnedAction::FileInto {
                mailbox: "null-count-zero".to_owned(),
                copy: false,
            }]
        );
    }
}

// ---------------------------------------------------------------------------
// RFC 5229: variables
// ---------------------------------------------------------------------------

#[cfg(feature = "ext-variables")]
#[test]
fn variables_precedence_single_pass_captures_and_modifiers() {
    let compiled = compile_default(
        r#"
        require ["variables", "fileinto"];
        set "dollar" "$";
        set "inner" "SHOULD_NOT_EXPAND";
        set "nonrec" "${dollar}{inner}";
        set :upper :lowerfirst "mixed" "hELLO";
        set :lower :upperfirst :length "len" "hELLO";
        set :quotewildcard "qw" "a*b?c\\d";
        set "CaseVar" "ok";
        if header :matches "Subject" "tag-?:*:*" {
            fileinto "${nonrec}|${mixed}|${len}|${qw}|${CASEVAR}|${undefined}|${1}|${2}|${3}";
        }
        "#,
    );
    let msg = ExtMsg::new().with_header("Subject", "tag-X:first:second:third");
    let mut sink = VecActionSink::default();
    let outcome = compiled.run(&msg, &mut sink).expect("run");
    assert!(!outcome.implicit_keep);
    assert!(outcome.metrics.peak_variable_bytes > 0);
    assert_eq!(
        sink.actions,
        vec![OwnedAction::FileInto {
            mailbox: "${inner}|hELLO|5|a\\*b\\?c\\\\d|ok||X|first|second:third".to_owned(),
            copy: false,
        }]
    );

    // Consecutive ** capture assignment: earlier * gets "", later * gets remainder.
    let stars = compile_default(
        r#"
        require ["variables", "fileinto"];
        if header :matches "Subject" "a**b" {
            fileinto "${1}:${2}";
        }
        "#,
    );
    let mut stars_sink = VecActionSink::default();
    stars
        .run(
            &ExtMsg::new().with_header("Subject", "axxxb"),
            &mut stars_sink,
        )
        .expect("run");
    assert_eq!(
        stars_sink.actions,
        vec![OwnedAction::FileInto {
            mailbox: ":xxx".to_owned(),
            copy: false,
        }]
    );

    // ${01} leading zeros -> ${1}, ${00} -> ${0}, and ${foo.bar} namespaced ref -> "".
    let vars_extra = compile_default(
        r#"
        require ["variables", "encoded-character", "fileinto"];
        set "tag" "ok";
        if header :matches "Subject" "id-*" {
            fileinto "${01}|${00}|${foo.bar}";
        }
        if header :comparator "i;octet" :is "X-Raw" "${hex:ff}${tag}" {
            fileinto "raw-miss";
        }
        if header :comparator "i;octet" :is "X-Utf8" "${hex:c3 a9}${tag}" {
            fileinto "utf8-bytes-hit";
        }
        "#,
    );
    let mut extra_sink = VecActionSink::default();
    vars_extra
        .run(
            &ExtMsg::new()
                .with_header("Subject", "id-99")
                .with_header("X-Raw", "plain")
                .with_header("X-Utf8", "éok"),
            &mut extra_sink,
        )
        .expect("run");
    assert_eq!(
        extra_sink.actions,
        vec![
            OwnedAction::FileInto {
                mailbox: "99|id-99|".to_owned(),
                copy: false,
            },
            OwnedAction::FileInto {
                mailbox: "utf8-bytes-hit".to_owned(),
                copy: false,
            },
        ]
    );

    // Mutually exclusive modifiers must fail compile.
    let bad_mods = parse(
        r#"require "variables"; set :lower :upper "v" "abc";"#,
        &ParseLimits::default(),
    )
    .unwrap();
    let err = Compiler::new(Policy::default())
        .compile(&bad_mods)
        .unwrap_err();
    assert_eq!(err.kind, CompileErrorKind::InvalidVariableModifier);

    // :quoteregex without require "regex" must fail compile.
    let missing_regex = parse(
        r#"require "variables"; set :quoteregex "v" "a.b";"#,
        &ParseLimits::default(),
    )
    .unwrap();
    let err2 = Compiler::new(Policy::default())
        .compile(&missing_regex)
        .unwrap_err();
    assert_eq!(err2.kind, CompileErrorKind::CapabilityNotRequired);
}

#[cfg(all(feature = "ext-variables", feature = "ext-regex"))]
#[test]
fn variables_quoteregex_with_regex_capability() {
    let compiled = compile_default(
        r#"
        require ["variables", "regex", "fileinto"];
        set :quoteregex "pat" "v1.0+build[2]";
        if header :regex "Subject" "^${pat}$" {
            fileinto "quoted-regex-ok";
        }
        "#,
    );
    let msg = ExtMsg::new().with_header("Subject", "v1.0+build[2]");
    let mut sink = VecActionSink::default();
    compiled.run(&msg, &mut sink).expect("run");
    assert_eq!(
        sink.actions,
        vec![OwnedAction::FileInto {
            mailbox: "quoted-regex-ok".to_owned(),
            copy: false,
        }]
    );
}

// ---------------------------------------------------------------------------
// RFC 5463: ihave
// ---------------------------------------------------------------------------

#[cfg(feature = "ext-ihave")]
#[test]
fn ihave_dead_branch_guarding_comparator_allow_forbidden_caps_and_redacted_error() {
    let compiled = compile_default(
        r#"
        require ["ihave", "fileinto"];
        if ihave "comparator-i;ascii-numeric" {
            fileinto "has-numeric";
        }
        if ihave "future-unknown-extension" {
            future_action :flag "x";
            if future_test "y" {
                discard;
            }
        } else {
            fileinto "fallback";
        }
        "#,
    );
    let mut sink = VecActionSink::default();
    compiled.run(&ExtMsg::new(), &mut sink).expect("run");
    assert_eq!(
        sink.actions,
        vec![
            OwnedAction::FileInto {
                mailbox: "has-numeric".to_owned(),
                copy: false,
            },
            OwnedAction::FileInto {
                mailbox: "fallback".to_owned(),
                copy: false,
            },
        ]
    );

    // RFC 5463 §3.1 forbids syntax-altering capabilities in ihave.
    for forbidden in ["encoded-character", "variables"] {
        let script = format!(r#"require "ihave"; if ihave "{forbidden}" {{ keep; }}"#);
        let ast = parse(&script, &ParseLimits::default()).unwrap();
        let err = Compiler::new(Policy::default()).compile(&ast).unwrap_err();
        assert_eq!(err.kind, CompileErrorKind::InvalidIhaveCapability);
    }

    // error "..." halts with ScriptError and redacts message text.
    const CANARY_ERR: &str = "CANARY_ERROR_ACTION_SECRET_777";
    let err_script = compile_default(&format!(r#"require "ihave"; error "{CANARY_ERR}";"#));
    let mut err_sink = VecActionSink::default();
    let rerr = err_script.run(&ExtMsg::new(), &mut err_sink).unwrap_err();
    assert_eq!(rerr.kind, RuntimeErrorKind::ScriptError);
    assert!(!format!("{rerr}").contains(CANARY_ERR));
    assert!(!format!("{rerr:?}").contains(CANARY_ERR));

    // Live-proven ihave capability persists post-if, inside else of `not ihave`, and in `anyof`,
    // while preserving preceding dynamic test side effects in `allof` / `anyof`.
    let persist = compile_default(
        r#"
        require "ihave";
        if ihave "fileinto" {
            keep;
        }
        fileinto "post-if";
        "#,
    );
    let mut psink = VecActionSink::default();
    persist.run(&ExtMsg::new(), &mut psink).expect("run");
    assert_eq!(
        psink.actions,
        vec![
            OwnedAction::Keep { implicit: false },
            OwnedAction::FileInto {
                mailbox: "post-if".to_owned(),
                copy: false,
            },
        ]
    );

    let not_ihave_else = compile_default(
        r#"
        require "ihave";
        if not ihave "fileinto" {
            discard;
        } else {
            fileinto "else-proven";
        }
        "#,
    );
    let mut nsink = VecActionSink::default();
    not_ihave_else.run(&ExtMsg::new(), &mut nsink).expect("run");
    assert_eq!(
        nsink.actions,
        vec![OwnedAction::FileInto {
            mailbox: "else-proven".to_owned(),
            copy: false,
        }]
    );

    let anyof_proven = compile_default(
        r#"
        require "ihave";
        if anyof (ihave "nonexistent-ext", ihave "fileinto") {
            fileinto "anyof-proven";
        }
        "#,
    );
    let mut asink = VecActionSink::default();
    anyof_proven.run(&ExtMsg::new(), &mut asink).expect("run");
    assert_eq!(
        asink.actions,
        vec![OwnedAction::FileInto {
            mailbox: "anyof-proven".to_owned(),
            copy: false,
        }]
    );

    let dyn_calls = std::sync::Arc::new(core::sync::atomic::AtomicUsize::new(0));
    struct SideEffectTest(std::sync::Arc<core::sync::atomic::AtomicUsize>);
    impl CustomTest for SideEffectTest {
        fn name(&self) -> &str {
            "x_side"
        }
        fn validate(&self, _args: &[ast::Argument]) -> Result<(), ActionError> {
            Ok(())
        }
        fn evaluate(
            &self,
            _ctx: &EvalContext<'_>,
            _args: &[CustomArg],
        ) -> Result<bool, ActionError> {
            self.0.fetch_add(1, core::sync::atomic::Ordering::SeqCst);
            Ok(true)
        }
    }
    let dyn_policy =
        Policy::default().register_custom_test(None, SideEffectTest(dyn_calls.clone()));
    let dyn_compiled = compile_with_policy(
        r#"
        require "ihave";
        if allof (x_side, ihave "nonexistent-ext") {
            discard;
        }
        if anyof (x_side, ihave "fileinto") {
            keep;
        }
        "#,
        dyn_policy,
    );
    let mut dsink = VecActionSink::default();
    dyn_compiled.run(&ExtMsg::new(), &mut dsink).expect("run");
    assert_eq!(dyn_calls.load(core::sync::atomic::Ordering::SeqCst), 2);
}

// ---------------------------------------------------------------------------
// RFC 5173: body
// ---------------------------------------------------------------------------

#[cfg(feature = "ext-body")]
#[test]
fn body_raw_content_text_and_encrypted_part_opacity() {
    let compiled = compile_default(
        r#"
        require ["body", "encoded-character", "fileinto"];
        if body :raw :comparator "i;octet" :contains "${hex:de ad be ef}" {
            fileinto "raw-opaque";
        }
        if body :content "text/*" :contains "invoice" {
            fileinto "content-text";
        }
        if body :text :contains "TOPSECRET_ENCRYPTED" {
            fileinto "encrypted-leaked-must-not-match";
        }
        if body :text :contains "plain body" {
            fileinto "text-plain";
        }
        "#,
    );

    let msg = ExtMsg {
        body_raw_bytes: vec![0x00, 0xde, 0xad, 0xbe, 0xef, 0x01],
        parts: vec![
            OwnedBodyPart {
                content_type: "application/pkcs7-mime".to_owned(),
                raw: b"TOPSECRET_ENCRYPTED".to_vec(),
                text: Some("TOPSECRET_ENCRYPTED".to_owned()),
                is_encrypted: true,
            },
            OwnedBodyPart {
                content_type: "text/plain".to_owned(),
                raw: b"plain body invoice".to_vec(),
                text: Some("plain body invoice".to_owned()),
                is_encrypted: false,
            },
        ],
        ..ExtMsg::new()
    };

    let mut sink = VecActionSink::default();
    compiled.run(&msg, &mut sink).expect("run");
    assert_eq!(
        sink.actions,
        vec![
            OwnedAction::FileInto {
                mailbox: "raw-opaque".to_owned(),
                copy: false,
            },
            OwnedAction::FileInto {
                mailbox: "content-text".to_owned(),
                copy: false,
            },
            OwnedAction::FileInto {
                mailbox: "text-plain".to_owned(),
                copy: false,
            },
        ]
    );

    // Oversized body fails closed with MatchSubjectTooLarge on body :matches.
    let capped = compile_with_policy(
        r#"require "body"; if body :text :matches "*needle*" { keep; }"#,
        Policy::default().with_limits(Limits::default().with_max_body_match_bytes(32)),
    );
    let big_msg = ExtMsg {
        parts: vec![OwnedBodyPart {
            content_type: "text/plain".to_owned(),
            raw: vec![b'a'; 64],
            text: Some("a".repeat(64)),
            is_encrypted: false,
        }],
        ..ExtMsg::new()
    };
    let mut cap_sink = VecActionSink::default();
    let err = capped.run(&big_msg, &mut cap_sink).unwrap_err();
    assert_eq!(err.kind, RuntimeErrorKind::MatchSubjectTooLarge);
}

#[cfg(all(feature = "ext-body", feature = "ext-variables"))]
#[test]
fn body_does_not_clobber_match_variables() {
    let compiled = compile_default(
        r#"
        require ["body", "variables", "fileinto"];
        if allof (
            header :matches "Subject" "pre-*",
            body :text :matches "*body*"
        ) {
            fileinto "${1}";
        }
        "#,
    );
    let msg = ExtMsg {
        headers: vec![("Subject".to_owned(), "pre-keepme".to_owned())],
        parts: vec![OwnedBodyPart {
            content_type: "text/plain".to_owned(),
            raw: b"hello body world".to_vec(),
            text: Some("hello body world".to_owned()),
            is_encrypted: false,
        }],
        ..ExtMsg::new()
    };
    let mut sink = VecActionSink::default();
    compiled.run(&msg, &mut sink).expect("run");
    assert_eq!(
        sink.actions,
        vec![OwnedAction::FileInto {
            mailbox: "keepme".to_owned(),
            copy: false,
        }]
    );
}

#[cfg(all(feature = "ext-body", feature = "ext-relational"))]
#[test]
fn body_supports_relational_count() {
    let compiled = compile_default(
        r#"
        require ["body", "relational", "comparator-i;ascii-numeric", "fileinto"];
        if body :text :count "ge" :comparator "i;ascii-numeric" "1" {
            fileinto "body-count-ok";
        }
        "#,
    );
    let msg = ExtMsg {
        parts: vec![OwnedBodyPart {
            content_type: "text/plain".to_owned(),
            raw: b"part".to_vec(),
            text: Some("part".to_owned()),
            is_encrypted: false,
        }],
        ..ExtMsg::new()
    };
    let mut sink = VecActionSink::default();
    compiled.run(&msg, &mut sink).expect("run");
    assert_eq!(
        sink.actions,
        vec![OwnedAction::FileInto {
            mailbox: "body-count-ok".to_owned(),
            copy: false,
        }]
    );
}

// ---------------------------------------------------------------------------
// RFC 5235: spamtest / spamtestplus / virustest
// ---------------------------------------------------------------------------

#[cfg(feature = "ext-spam-virus")]
#[test]
fn spamtest_and_virustest_basic_is() {
    let compiled = compile_default(
        r#"
        require ["spamtest", "virustest", "fileinto"];
        if spamtest :is "5" {
            fileinto "spam-five";
        }
        if virustest :is "1" {
            fileinto "clean";
        }
        "#,
    );
    let msg = ExtMsg {
        spam: Some(SpamScore {
            value: 5,
            percent: None,
        }),
        virus: Some(VirusStatus { value: 1 }),
        ..ExtMsg::new()
    };
    let mut sink = VecActionSink::default();
    compiled.run(&msg, &mut sink).expect("run");
    assert_eq!(
        sink.actions,
        vec![
            OwnedAction::FileInto {
                mailbox: "spam-five".to_owned(),
                copy: false,
            },
            OwnedAction::FileInto {
                mailbox: "clean".to_owned(),
                copy: false,
            },
        ]
    );
}

#[cfg(all(feature = "ext-spam-virus", feature = "ext-relational"))]
#[test]
fn spamtest_spamtestplus_and_virustest() {
    let compiled = compile_default(
        r#"
        require ["spamtest", "spamtestplus", "virustest", "relational", "comparator-i;ascii-numeric", "fileinto"];
        if spamtest :value "ge" :comparator "i;ascii-numeric" "7" {
            fileinto "spam-coarse";
        }
        if spamtest :percent :value "ge" :comparator "i;ascii-numeric" "75" {
            fileinto "spam-pct";
        }
        if virustest :is "4" {
            fileinto "quarantine";
        }
        "#,
    );

    let msg = ExtMsg {
        spam: Some(SpamScore {
            value: 8,
            percent: Some(82),
        }),
        virus: Some(VirusStatus { value: 4 }),
        ..ExtMsg::new()
    };
    let mut sink = VecActionSink::default();
    compiled.run(&msg, &mut sink).expect("run");
    assert_eq!(
        sink.actions,
        vec![
            OwnedAction::FileInto {
                mailbox: "spam-coarse".to_owned(),
                copy: false,
            },
            OwnedAction::FileInto {
                mailbox: "spam-pct".to_owned(),
                copy: false,
            },
            OwnedAction::FileInto {
                mailbox: "quarantine".to_owned(),
                copy: false,
            },
        ]
    );

    // Missing scores default to "0".
    let untested = compile_default(
        r#"
        require ["spamtest", "virustest", "fileinto"];
        if allof (spamtest :is "0", virustest :is "0") {
            fileinto "untested";
        }
        "#,
    );
    let mut untested_sink = VecActionSink::default();
    untested
        .run(&ExtMsg::new(), &mut untested_sink)
        .expect("run");
    assert_eq!(
        untested_sink.actions,
        vec![OwnedAction::FileInto {
            mailbox: "untested".to_owned(),
            copy: false,
        }]
    );

    // RFC 5235 §3.1/§3.2.2: untested spamtest / virustest passes count 0 to :count.
    let untested_count = compile_default(
        r#"
        require ["spamtest", "virustest", "relational", "comparator-i;ascii-numeric", "fileinto"];
        if allof (
            spamtest :count "eq" :comparator "i;ascii-numeric" "0",
            virustest :count "eq" :comparator "i;ascii-numeric" "0"
        ) {
            fileinto "untested-count-zero";
        }
        "#,
    );
    let mut uc_sink = VecActionSink::default();
    untested_count
        .run(&ExtMsg::new(), &mut uc_sink)
        .expect("run");
    assert_eq!(
        uc_sink.actions,
        vec![OwnedAction::FileInto {
            mailbox: "untested-count-zero".to_owned(),
            copy: false,
        }]
    );
}

// ---------------------------------------------------------------------------
// RFC 5260: date, currentdate, index
// ---------------------------------------------------------------------------

#[cfg(feature = "ext-date")]
#[test]
fn date_currentdate_index_last_and_missing_timestamp() {
    // 1_234_567_890 = Fri, 13 Feb 2009 23:31:30 +0000
    let compiled = compile_default(
        r#"
        require ["date", "index", "fileinto"];
        if allof (
            date :zone "+0200" "Date" "year" "2009",
            date :zone "+0200" "Date" "month" "02",
            date :zone "+0200" "Date" "day" "14",
            date :zone "+0200" "Date" "date" "2009-02-14",
            date :zone "+0200" "Date" "hour" "01",
            date :zone "+0200" "Date" "minute" "31",
            date :zone "+0200" "Date" "second" "30",
            date :zone "+0200" "Date" "time" "01:31:30",
            date :zone "+0200" "Date" "zone" "+0200",
            date :zone "+0200" "Date" "weekday" "6",
            date :zone "+0200" "Date" "iso8601" "2009-02-14T01:31:30+02:00",
            date :originalzone "Date" "iso8601" "2009-02-13T23:31:30Z",
            date :originalzone "Date" "std11" "Fri, 13 Feb 2009 23:31:30 +0000",
            date :zone "+0000" "Date" "julian" "54875"
        ) {
            fileinto "all-13-parts";
        }
        if date :index 1 :last :originalzone "Received" "year" "2009" {
            fileinto "received-last";
        }
        if header :index 2 :is "X-Hop" "second" {
            fileinto "index-2";
        }
        if header :index 1 :last :is "X-Hop" "third" {
            fileinto "index-last";
        }
        if currentdate :is "date" "2009-02-13" {
            fileinto "curr-utc";
        }
        "#,
    );

    let msg = ExtMsg::new()
        .with_header("Date", "Fri, 13 Feb 2009 23:31:30 +0000")
        .with_header(
            "Received",
            "from mx1 (comment; ignored) by mx2; Thu, 01 Jan 2000 00:00:00 +0000",
        )
        .with_header(
            "Received",
            "from mx2 by final; Fri, 13 Feb 2009 23:31:30 +0000",
        )
        .with_header("X-Hop", "first")
        .with_header("X-Hop", "second")
        .with_header("X-Hop", "third");

    let mut sink = VecActionSink::default();
    let clock = EvalClock::utc(1_234_567_890);
    compiled.run_at(&msg, &mut sink, clock).expect("run_at");
    assert_eq!(
        sink.actions,
        vec![
            OwnedAction::FileInto {
                mailbox: "all-13-parts".to_owned(),
                copy: false,
            },
            OwnedAction::FileInto {
                mailbox: "received-last".to_owned(),
                copy: false,
            },
            OwnedAction::FileInto {
                mailbox: "index-2".to_owned(),
                copy: false,
            },
            OwnedAction::FileInto {
                mailbox: "index-last".to_owned(),
                copy: false,
            },
            OwnedAction::FileInto {
                mailbox: "curr-utc".to_owned(),
                copy: false,
            },
        ]
    );

    // currentdate without host timestamp fails closed with MissingTimestamp.
    let curr_only =
        compile_default(r#"require "date"; if currentdate :is "year" "2009" { keep; }"#);
    let mut missing_sink = VecActionSink::default();
    let err = curr_only
        .run(&ExtMsg::new(), &mut missing_sink)
        .unwrap_err();
    assert_eq!(err.kind, RuntimeErrorKind::MissingTimestamp);

    // :index 0 and :index > max_header_index fail compile with InvalidIndex.
    for bad_idx in [
        r#"require "index"; if header :index 0 :is "X-A" "x" { keep; }"#,
        r#"require "index"; if header :index 9999 :is "X-A" "x" { keep; }"#,
    ] {
        let ast = parse(bad_idx, &ParseLimits::default()).unwrap();
        let cerr = Compiler::new(Policy::default()).compile(&ast).unwrap_err();
        assert_eq!(cerr.kind, CompileErrorKind::InvalidIndex);
    }

    // Unindexed `date` inspects only 1st header, case-insensitive "YEAR", `; date-time` on non-Received,
    // and :index applies independently per header name in ["X-A", "X-B"] per RFC 5260 §4.
    let date_fixes = compile_default(
        r#"
        require ["date", "index", "fileinto"];
        if date :originalzone "Date" "YEAR" "2009" {
            fileinto "first-date-only";
        }
        if date :originalzone "Date" "year" "1999" {
            fileinto "second-date-must-not-match";
        }
        if date :originalzone "X-Custom-Trace" "year" "2009" {
            fileinto "non-received-semicolon";
        }
        if header :index 3 :is ["X-A", "X-B"] "third" {
            fileinto "must-not-combine-index-3";
        }
        if header :index 1 :is ["X-A", "X-B"] "third" {
            fileinto "per-header-index-1";
        }
        if header :index 2 :is ["X-A", "X-B"] "second" {
            fileinto "per-header-index-2";
        }
        "#,
    );
    let msg_fixes = ExtMsg::new()
        .with_header("Date", "Fri, 13 Feb 2009 23:31:30 +0000")
        .with_header("Date", "Fri, 01 Jan 1999 00:00:00 +0000")
        .with_header("X-Custom-Trace", "hop1; Fri, 13 Feb 2009 23:31:30 +0000")
        .with_header("X-A", "first")
        .with_header("X-A", "second")
        .with_header("X-B", "third");
    let mut fix_sink = VecActionSink::default();
    date_fixes.run(&msg_fixes, &mut fix_sink).expect("run");
    assert_eq!(
        fix_sink.actions,
        vec![
            OwnedAction::FileInto {
                mailbox: "first-date-only".to_owned(),
                copy: false,
            },
            OwnedAction::FileInto {
                mailbox: "non-received-semicolon".to_owned(),
                copy: false,
            },
            OwnedAction::FileInto {
                mailbox: "per-header-index-1".to_owned(),
                copy: false,
            },
            OwnedAction::FileInto {
                mailbox: "per-header-index-2".to_owned(),
                copy: false,
            },
        ]
    );
}

// ---------------------------------------------------------------------------
// draft-ietf-sieve-regex: regex
// ---------------------------------------------------------------------------

#[cfg(feature = "ext-regex")]
#[test]
fn regex_static_casemap_vs_octet_and_invalid_compile() {
    let compiled = compile_default(
        r#"
        require ["regex", "fileinto"];
        if header :regex "Subject" "^order-[0-9]{4}$" {
            fileinto "casemap-regex";
        }
        if header :comparator "i;octet" :regex "Subject" "^order-[0-9]{4}$" {
            fileinto "octet-should-not-match";
        }
        if header :regex "X-Utf8" "^[äöü]$" {
            fileinto "utf8-charclass";
        }
        "#,
    );
    let msg = ExtMsg::new()
        .with_header("Subject", "ORDER-1234")
        .with_header("X-Utf8", "ä");
    let mut sink = VecActionSink::default();
    compiled.run(&msg, &mut sink).expect("run");
    assert_eq!(
        sink.actions,
        vec![
            OwnedAction::FileInto {
                mailbox: "casemap-regex".to_owned(),
                copy: false,
            },
            OwnedAction::FileInto {
                mailbox: "utf8-charclass".to_owned(),
                copy: false,
            },
        ]
    );

    let bad = parse(
        r#"require "regex"; if header :regex "Subject" "[unclosed" { keep; }"#,
        &ParseLimits::default(),
    )
    .unwrap();
    let err = Compiler::new(Policy::default()).compile(&bad).unwrap_err();
    assert_eq!(err.kind, CompileErrorKind::InvalidRegex);
}

#[cfg(all(feature = "ext-regex", feature = "ext-variables"))]
#[test]
fn regex_runtime_interpolation_captures_and_budget() {
    let compiled = compile_default(
        r#"
        require ["regex", "variables", "fileinto"];
        set "prefix" "ticket";
        if header :regex "Subject" "^${prefix}-([0-9]+)$" {
            fileinto "ticket-${1}";
        }
        "#,
    );
    let msg = ExtMsg::new().with_header("Subject", "TICKET-4242");
    let mut sink = VecActionSink::default();
    compiled.run(&msg, &mut sink).expect("run");
    assert_eq!(
        sink.actions,
        vec![OwnedAction::FileInto {
            mailbox: "ticket-4242".to_owned(),
            copy: false,
        }]
    );

    // Invalid runtime regex fails with InvalidRuntimeRegex and redacts pattern.
    const CANARY_PAT: &str = "CANARY_SECRET_PATTERN";
    let bad_rt = compile_default(
        r#"
        require ["regex", "variables"];
        set "bad" "[CANARY_SECRET_PATTERN";
        if header :regex "Subject" "${bad}" { keep; }
        "#,
    );
    let mut sink2 = VecActionSink::default();
    let rerr = bad_rt.run(&msg, &mut sink2).unwrap_err();
    assert_eq!(rerr.kind, RuntimeErrorKind::InvalidRuntimeRegex);
    assert!(!format!("{rerr}").contains(CANARY_PAT));
    assert!(!format!("{rerr:?}").contains(CANARY_PAT));

    // Exceeding max_runtime_regexes fails with RegexLimitExceeded.
    let limited = compile_with_policy(
        r#"
        require ["regex", "variables"];
        set "p" "abc";
        if allof (
            not header :regex "Subject" "${p}1",
            not header :regex "Subject" "${p}2"
        ) { keep; }
        "#,
        Policy::default().with_limits(Limits::default().with_max_runtime_regexes(1)),
    );
    let mut sink3 = VecActionSink::default();
    let rerr2 = limited.run(&msg, &mut sink3).unwrap_err();
    assert_eq!(rerr2.kind, RuntimeErrorKind::RegexLimitExceeded);
}

#[cfg(feature = "ext-regex")]
#[test]
fn regex_casemap_supports_non_capturing_groups_posix_nested_classes_and_hex_escapes() {
    let compiled = compile_default(
        r#"
        require ["regex", "fileinto"];
        if header :regex "Subject" "^(?:urgent|alert): ([a-z&&[^x]]+)$" {
            fileinto "priority";
        }
        if header :regex "X-Tag" "^[[:lower:]]+$" {
            fileinto "ascii-alpha";
        }
        if header :regex "X-NonAlpha" "^[[:^lower:]]$" {
            fileinto "non-alpha";
        }
        if header :regex "X-Esc" "^\\x61[\\x62-\\x64]$" {
            fileinto "hex-folded";
        }
        "#,
    );
    let msg = ExtMsg::new()
        .with_header("Subject", "URGENT: Disk")
        .with_header("X-Tag", "AbCd")
        .with_header("X-NonAlpha", "7")
        .with_header("X-Esc", "AD");
    let mut sink = VecActionSink::default();
    compiled.run(&msg, &mut sink).expect("run");
    assert_eq!(
        sink.actions,
        vec![
            OwnedAction::FileInto {
                mailbox: "priority".to_owned(),
                copy: false,
            },
            OwnedAction::FileInto {
                mailbox: "ascii-alpha".to_owned(),
                copy: false,
            },
            OwnedAction::FileInto {
                mailbox: "non-alpha".to_owned(),
                copy: false,
            },
            OwnedAction::FileInto {
                mailbox: "hex-folded".to_owned(),
                copy: false,
            },
        ]
    );

    let msg_miss = ExtMsg::new()
        .with_header("Subject", "URGENT: Box")
        .with_header("X-Tag", "é")
        .with_header("X-NonAlpha", "A")
        .with_header("X-Esc", "AE");
    let mut sink_miss = VecActionSink::default();
    let outcome = compiled.run(&msg_miss, &mut sink_miss).expect("run");
    assert!(outcome.implicit_keep);
    assert_eq!(
        sink_miss.actions,
        vec![OwnedAction::Keep { implicit: true }]
    );
}

#[cfg(feature = "ext-variables")]
#[test]
fn static_keys_do_not_drain_variable_expansion_budget() {
    let policy =
        Policy::default().with_limits(Limits::default().with_max_total_expansion_bytes(64));
    let compiled = compile_with_policy(
        r#"
        require ["variables", "fileinto"];
        set "v" "alpha";
        if anyof (
            header :is "Subject" "static-key-one-0123456789-padding",
            header :is "Subject" "static-key-two-0123456789-padding",
            header :is "Subject" "static-key-three-0123456789-pad",
            header :is "Subject" "static-key-four-0123456789-pad",
            header :is "Subject" "${v}-match"
        ) {
            fileinto "ok";
        }
        "#,
        policy.clone(),
    );
    let msg = ExtMsg::new().with_header("Subject", "alpha-match");
    let mut sink = VecActionSink::default();
    compiled
        .run(&msg, &mut sink)
        .expect("static keys should not drain budget");
    assert_eq!(
        sink.actions,
        vec![OwnedAction::FileInto {
            mailbox: "ok".to_owned(),
            copy: false,
        }]
    );

    // Dynamic expansion that exceeds max_total_expansion_bytes still fails closed.
    let overflow = compile_with_policy(
        r#"
        require "variables";
        set "a" "01234567890123456789012345678901";
        if header :is "Subject" "${a}${a}${a}" { keep; }
        "#,
        policy,
    );
    let mut sink2 = VecActionSink::default();
    let err = overflow.run(&msg, &mut sink2).unwrap_err();
    assert_eq!(err.kind, RuntimeErrorKind::ExpandedStringTooLarge);
}

#[test]
fn message_view_extension_metadata_with_reused_compiled_script() {
    #[derive(Debug, PartialEq, Eq)]
    struct HostMetadata {
        tier: &'static str,
        auth_passed: bool,
    }

    struct MetaMsg<'a> {
        inner: ExtMsg,
        meta: Option<&'a HostMetadata>,
    }

    impl MessageView for MetaMsg<'_> {
        fn size_bytes(&self) -> u64 {
            self.inner.size_bytes()
        }

        fn envelope_from(&self) -> Option<&str> {
            self.inner.envelope_from()
        }

        fn envelope_to(&self) -> Option<&str> {
            self.inner.envelope_to()
        }

        fn header_values(&self, name: &str, f: &mut dyn FnMut(&str) -> bool) {
            self.inner.header_values(name, f);
        }

        fn extension(&self) -> Option<&dyn core::any::Any> {
            self.meta.map(|m| m as &dyn core::any::Any)
        }
    }

    struct TierTest;
    impl CustomTest for TierTest {
        fn name(&self) -> &str {
            "x_meta_tier"
        }

        fn validate(&self, args: &[ast::Argument]) -> Result<(), ActionError> {
            match args {
                [ast::Argument::String(_)] => Ok(()),
                _ => Err(ActionError::new("expected_string")),
            }
        }

        fn evaluate(&self, ctx: &EvalContext<'_>, args: &[CustomArg]) -> Result<bool, ActionError> {
            let Some(CustomArg::String(expected)) = args.first() else {
                return Err(ActionError::new("bad_arg"));
            };
            let Some(meta) = ctx
                .message
                .extension()
                .and_then(|any| any.downcast_ref::<HostMetadata>())
            else {
                return Ok(false);
            };
            Ok(meta.auth_passed && meta.tier == expected)
        }
    }

    struct EmitTierAction;
    impl CustomAction for EmitTierAction {
        fn name(&self) -> &str {
            "x_emit_tier"
        }

        fn cancels_implicit_keep(&self, _args: &[CustomArg]) -> bool {
            true
        }

        fn validate(&self, args: &[ast::Argument]) -> Result<(), ActionError> {
            if args.is_empty() {
                Ok(())
            } else {
                Err(ActionError::new("no_args"))
            }
        }

        fn execute(
            &self,
            ctx: &EvalContext<'_>,
            _args: &[CustomArg],
            sink: &mut dyn ActionSink,
        ) -> Result<(), ActionError> {
            let tier = ctx
                .message
                .extension()
                .and_then(|any| any.downcast_ref::<HostMetadata>())
                .map_or("none", |m| m.tier);
            sink.emit(Action::Custom {
                name: "x_emit_tier",
                args: &[CustomArg::String(tier.to_owned())],
            })
        }
    }

    let policy = Policy::default()
        .register_custom_test(Some("vnd.test.meta"), TierTest)
        .register_custom_action(Some("vnd.test.meta"), EmitTierAction);
    let script = compile_with_policy(
        r#"
        require "vnd.test.meta";
        if x_meta_tier "enterprise" {
            x_emit_tier;
        } else {
            discard;
        }
        "#,
        policy,
    );

    let enterprise_meta = HostMetadata {
        tier: "enterprise",
        auth_passed: true,
    };
    let unauth_meta = HostMetadata {
        tier: "enterprise",
        auth_passed: false,
    };

    // Run 1: concrete MetaMsg with enterprise metadata
    let msg1 = MetaMsg {
        inner: ExtMsg::new(),
        meta: Some(&enterprise_meta),
    };
    let mut sink1 = VecActionSink::default();
    script.run(&msg1, &mut sink1).expect("run 1");
    assert_eq!(
        sink1.actions,
        vec![OwnedAction::Custom {
            name: "x_emit_tier".to_owned(),
            args: vec![CustomArg::String("enterprise".to_owned())],
        }]
    );

    // Run 2: same CompiledScript via &dyn MessageView with different metadata
    let msg2 = MetaMsg {
        inner: ExtMsg::new(),
        meta: Some(&unauth_meta),
    };
    let dyn_view: &dyn MessageView = &msg2;
    let mut sink2 = VecActionSink::default();
    script.run(dyn_view, &mut sink2).expect("run 2");
    assert_eq!(sink2.actions, vec![OwnedAction::Discard]);

    // Run 3: default MessageView::extension() returns None
    let msg3 = ExtMsg::new();
    let mut sink3 = VecActionSink::default();
    script.run(&msg3, &mut sink3).expect("run 3");
    assert_eq!(sink3.actions, vec![OwnedAction::Discard]);
}

#[cfg(feature = "ext-date")]
#[test]
fn rfc5260_index_multi_header_list_and_date_year_bounds() {
    // Multi-header list ["From", "Sender"] evaluates :index / :last per header independently.
    let src = r#"
        require ["index", "fileinto"];
        if header :index 1 :is ["From", "Sender"] "bob@example.org" {
            fileinto "sender-idx1";
        }
        if header :index 1 :last :is ["From", "Sender"] "bob-last@example.org" {
            fileinto "sender-last1";
        }
    "#;
    let compiled = compile_default(src);
    let msg = ExtMsg::new()
        .with_header("From", "alice@example.com")
        .with_header("Sender", "bob@example.org")
        .with_header("Sender", "bob-last@example.org");
    let mut sink = VecActionSink::default();
    compiled.run(&msg, &mut sink).expect("run");
    assert_eq!(
        sink.actions,
        vec![
            OwnedAction::FileInto {
                mailbox: "sender-idx1".to_owned(),
                copy: false,
            },
            OwnedAction::FileInto {
                mailbox: "sender-last1".to_owned(),
                copy: false,
            },
        ]
    );

    #[cfg(feature = "ext-relational")]
    {
        let cnt_src = r#"
            require ["index", "relational", "comparator-i;ascii-numeric", "fileinto"];
            if header :index 1 :count "eq" :comparator "i;ascii-numeric" ["From", "Sender"] "2" {
                fileinto "cnt-idx1-2";
            }
            if header :index 2 :count "eq" :comparator "i;ascii-numeric" ["From", "Sender"] "1" {
                fileinto "cnt-idx2-1";
            }
        "#;
        let cnt_compiled = compile_default(cnt_src);
        let mut cnt_sink = VecActionSink::default();
        cnt_compiled.run(&msg, &mut cnt_sink).expect("run count");
        assert_eq!(
            cnt_sink.actions,
            vec![
                OwnedAction::FileInto {
                    mailbox: "cnt-idx1-2".to_owned(),
                    copy: false,
                },
                OwnedAction::FileInto {
                    mailbox: "cnt-idx2-1".to_owned(),
                    copy: false,
                },
            ]
        );
    }

    // Date test rejects pre-1900, year 0000, and year 9999->10000 wraparound cleanly.
    let date_src = r#"
        require ["date", "fileinto"];
        if date :zone "+0000" :matches "Date" "year" "*" {
            fileinto "valid-date";
        }
    "#;
    let date_compiled = compile_default(date_src);
    for bad_date in [
        "Thu, 01 Jan 1899 00:00:00 +0000",
        "Sat, 01 Jan 0000 00:00:00 +0000",
        "Fri, 31 Dec 9999 23:59:59 -0500",
    ] {
        let mut d_sink = VecActionSink::default();
        let out = date_compiled
            .run(&ExtMsg::new().with_header("Date", bad_date), &mut d_sink)
            .expect("run bad date");
        assert!(
            out.implicit_keep,
            "invalid/out-of-range date must not match: {bad_date}"
        );
    }
}

#[test]
fn envelope_bounce_detail_postmaster_and_multi_address_rejection() {
    // 1. Bounce empty / "<>" must skip :detail even when matching "".
    #[cfg(feature = "ext-subaddress")]
    {
        let src = r#"
            require ["envelope", "subaddress", "fileinto"];
            if envelope :detail :is "from" "" {
                fileinto "bad-bounce-detail";
            }
            if envelope :user :is "from" "" {
                fileinto "bounce-user";
            }
        "#;
        let compiled = compile_default(src);
        for env in ["", "<>"] {
            let mut sink = VecActionSink::default();
            compiled
                .run(&ExtMsg::new().with_envelope(Some(env), None), &mut sink)
                .expect("run");
            assert_eq!(
                sink.actions,
                vec![OwnedAction::FileInto {
                    mailbox: "bounce-user".to_owned(),
                    copy: false,
                }]
            );
        }
    }

    // 2. Unqualified <postmaster> / postmaster works for :all/:localpart and skips :domain.
    let pm_src = r#"
        require ["envelope", "fileinto"];
        if envelope :all :is "to" "postmaster" {
            fileinto "pm-all";
        }
        if envelope :localpart :is "to" "postmaster" {
            fileinto "pm-local";
        }
        if envelope :domain :matches "to" "*" {
            fileinto "pm-domain-bad";
        }
    "#;
    let pm_compiled = compile_default(pm_src);
    for pm in ["<postmaster>", "postmaster"] {
        let mut pm_sink = VecActionSink::default();
        pm_compiled
            .run(&ExtMsg::new().with_envelope(None, Some(pm)), &mut pm_sink)
            .expect("run postmaster");
        assert_eq!(
            pm_sink.actions,
            vec![
                OwnedAction::FileInto {
                    mailbox: "pm-all".to_owned(),
                    copy: false,
                },
                OwnedAction::FileInto {
                    mailbox: "pm-local".to_owned(),
                    copy: false,
                },
            ]
        );
    }

    #[cfg(feature = "ext-subaddress")]
    {
        let pm_sub = compile_default(
            r#"
            require ["envelope", "subaddress", "fileinto"];
            if envelope :user :is "to" "postmaster" { fileinto "pm-user"; }
            if envelope :detail :matches "to" "*" { fileinto "pm-detail-bad"; }
            "#,
        );
        let mut sub_sink = VecActionSink::default();
        pm_sub
            .run(
                &ExtMsg::new().with_envelope(None, Some("<postmaster>")),
                &mut sub_sink,
            )
            .expect("run pm sub");
        assert_eq!(
            sub_sink.actions,
            vec![OwnedAction::FileInto {
                mailbox: "pm-user".to_owned(),
                copy: false,
            }]
        );
    }

    // 3. Multi-address envelope list is rejected by parse_single_addr_spec.
    let multi_compiled = compile_default(
        r#"
        require ["envelope", "fileinto"];
        if envelope :is "to" "a@example.com" { fileinto "bad-multi-1"; }
        if envelope :is "to" "a@example.com, b@example.org" { fileinto "bad-multi-2"; }
        "#,
    );
    let mut multi_sink = VecActionSink::default();
    let multi_out = multi_compiled
        .run(
            &ExtMsg::new().with_envelope(None, Some("a@example.com, b@example.org")),
            &mut multi_sink,
        )
        .expect("run multi");
    assert!(multi_out.implicit_keep);
}
