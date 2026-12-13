// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Property-based tests using `proptest` across parsing, compilation, evaluation,
//! `i;ascii-numeric` total order, `encoded-character`, and `ext-date` vs `jiff`.

use core::ops::ControlFlow;

use proptest::prelude::*;
use rfc5228_sieve::ast::{Command, StringLiteral, Visitor, walk_command};
use rfc5228_sieve::{
    CompileErrorKind, Compiler, Limits, MessageView, ParseErrorKind, ParseLimits, Policy,
    VecActionSink, parse,
};

struct PropMsg<'a> {
    subject: &'a str,
    headers: &'a [(&'a str, &'a str)],
}

impl MessageView for PropMsg<'_> {
    fn size_bytes(&self) -> u64 {
        u64::try_from(self.subject.len()).unwrap_or(u64::MAX)
    }

    fn envelope_from(&self) -> Option<&str> {
        Some("sender@example.com")
    }

    fn envelope_to(&self) -> Option<&str> {
        Some("user@example.com")
    }

    fn header_values(&self, name: &str, f: &mut dyn FnMut(&str) -> bool) {
        if name.eq_ignore_ascii_case("Subject") && !f(self.subject) {
            return;
        }
        for (k, v) in self.headers {
            if k.eq_ignore_ascii_case(name) && !f(v) {
                break;
            }
        }
    }
}

fn escape_quoted(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch == '\\' || ch == '"' {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

struct AstCounter {
    commands: usize,
    strings: usize,
}

impl Visitor<()> for AstCounter {
    fn visit_command(&mut self, cmd: &Command) -> ControlFlow<()> {
        self.commands = self.commands.saturating_add(1);
        walk_command(self, cmd)
    }

    fn visit_string(&mut self, _lit: &StringLiteral) -> ControlFlow<()> {
        self.strings = self.strings.saturating_add(1);
        ControlFlow::Continue(())
    }
}

fn eval_header_cmp(
    op_or_match: &str,
    subj: &str,
    key: &str,
    use_relational: bool,
) -> Result<bool, String> {
    let esc_key = escape_quoted(key);
    let script_src = if use_relational {
        format!(
            "require [\"relational\", \"comparator-i;ascii-numeric\"];\nif header :value \"{op_or_match}\" :comparator \"i;ascii-numeric\" \"X-Val\" \"{esc_key}\" {{ keep; }} else {{ discard; }}\n"
        )
    } else {
        format!(
            "require \"comparator-i;ascii-numeric\";\nif header :{op_or_match} :comparator \"i;ascii-numeric\" \"X-Val\" \"{esc_key}\" {{ keep; }} else {{ discard; }}\n"
        )
    };
    let ast = parse(&script_src, &ParseLimits::default()).map_err(|e| e.to_string())?;
    let compiled = Compiler::new(Policy::default())
        .compile(&ast)
        .map_err(|e| e.to_string())?;
    let msg = PropMsg {
        subject: "",
        headers: &[("X-Val", subj)],
    };
    let mut sink = VecActionSink::default();
    let _ = compiled.run(&msg, &mut sink).map_err(|e| e.to_string())?;
    Ok(matches!(
        sink.actions.first(),
        Some(rfc5228_sieve::OwnedAction::Keep { implicit: false })
    ))
}

fn ascii_numeric_operand() -> impl Strategy<Value = String> {
    prop_oneof![
        // Pure arbitrary-length digits (up to 45 digits, beyond u128::MAX) with optional leading zeros
        "[0]{0,5}[0-9]{1,40}",
        // Leading digits followed by non-digit suffix
        ("[0-9]{1,12}", "[a-zA-Z _-]{1,8}").prop_map(|(d, s)| format!("{d}{s}")),
        // Non-numeric strings (no leading ASCII digit -> +infinity)
        prop_oneof![
            Just(String::new()),
            "[-+ a-zA-Z!@#]{1,16}",
            "[a-zA-Z][0-9]{1,10}",
        ],
    ]
}

fn glob_pattern_strategy() -> impl Strategy<Value = String> {
    proptest::collection::vec(
        prop_oneof![
            Just("*".to_owned()),
            Just("?".to_owned()),
            Just("\\*".to_owned()),
            Just("\\?".to_owned()),
            Just("\\\\".to_owned()),
            "[a-zA-Z0-9 _-]{1,4}",
        ],
        0..=16,
    )
    .prop_map(|parts| parts.concat())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn arbitrary_utf8_scripts_never_panic_on_parse_walk_or_compile(src in any::<String>()) {
        let limits = ParseLimits::default();
        if let Ok(ast) = parse(&src, &limits) {
            let _caps: Vec<_> = ast.required_capabilities().collect();
            let mut counter = AstCounter { commands: 0, strings: 0 };
            let _ = counter.visit_script(&ast);
            let _ = Compiler::new(Policy::default()).compile(&ast);
        }
    }

    #[test]
    fn generated_nested_blocks_and_matches_run_bounded(
        depth in 0usize..=12,
        use_allof in any::<bool>(),
        invert in any::<bool>(),
        pat in glob_pattern_strategy(),
        subj in "[a-zA-Z0-9 *?\\\\_-]{0,120}",
        octet in any::<bool>(),
    ) {
        let comp = if octet { "i;octet" } else { "i;ascii-casemap" };
        let esc_pat = escape_quoted(&pat);
        let mut test_expr = format!("header :comparator \"{comp}\" :matches \"Subject\" \"{esc_pat}\"");
        for i in 0..depth {
            if use_allof && i % 2 == 0 {
                test_expr = format!("allof ({test_expr}, true)");
            } else {
                test_expr = format!("anyof ({test_expr}, false)");
            }
        }
        if invert {
            test_expr = format!("not {test_expr}");
        }

        let mut script_src = format!("if {test_expr} {{ keep; }} else {{ discard; }}");
        for _ in 0..(depth / 2) {
            script_src = format!("if true {{ {script_src} }}");
        }

        let limits = Limits::default();
        let ast = parse(&script_src, &limits.parse);
        prop_assert!(ast.is_ok(), "generated script failed parse: {ast:?}");
        let Ok(ast) = ast else { return Ok(()) };

        let compiled = Compiler::new(Policy::default().with_limits(limits)).compile(&ast);
        prop_assert!(compiled.is_ok(), "generated script failed compile: {compiled:?}");
        let Ok(compiled) = compiled else { return Ok(()) };

        let msg = PropMsg {
            subject: &subj,
            headers: &[],
        };
        let mut sink = VecActionSink::default();
        let outcome = compiled.run(&msg, &mut sink);
        prop_assert!(outcome.is_ok(), "generated script failed run: {outcome:?}");
        if let Ok(out) = outcome {
            prop_assert!(out.metrics.steps_executed <= limits.max_steps);
            prop_assert!(out.metrics.actions_emitted <= limits.max_actions + 1);
        }

        // Exceeding max_nesting_depth by 1 fails deterministically with NestingTooDeep.
        let tight = ParseLimits::default().with_max_nesting_depth(2);
        let too_deep = "if true { if true { if true { keep; } } }";
        let deep_res = parse(too_deep, &tight);
        prop_assert!(matches!(
            deep_res,
            Err(e) if e.kind == ParseErrorKind::NestingTooDeep
        ));
    }

    #[test]
    fn ascii_numeric_core_equality_and_leading_zeros(
        a in ascii_numeric_operand(),
        b in ascii_numeric_operand(),
        zeros in "[0]{1,6}",
    ) {
        let eq_aa = eval_header_cmp("is", &a, &a, false);
        prop_assert_eq!(eq_aa, Ok(true));

        let eq_ab = eval_header_cmp("is", &a, &b, false);
        let eq_ba = eval_header_cmp("is", &b, &a, false);
        prop_assert_eq!(eq_ab, eq_ba);

        if a.chars().next().is_some_and(|c| c.is_ascii_digit()) {
            let padded = format!("{zeros}{a}");
            prop_assert_eq!(eval_header_cmp("is", &padded, &a, false), Ok(true));
        } else if !b.chars().next().is_some_and(|c| c.is_ascii_digit()) {
            // Both non-numeric => both represent +infinity => equal.
            prop_assert_eq!(eval_header_cmp("is", &a, &b, false), Ok(true));
        }
    }

    #[test]
    fn encoded_character_scalar_and_malformed_stability(
        valid_scalar in prop_oneof![0x20_u32..=0xD7FF, 0xE000_u32..=0x10FFFF],
        surrogate in 0xD800_u32..=0xDFFF,
        too_big in 0x110000_u32..=0x1FFFFF,
        leading_zeros in "[0]{0,6}",
        hex_byte in 0_u8..=0xFF,
    ) {
        // Without require "encoded-character"; all ${...} remain literal.
        let unreq_src = format!(
            "if header :is \"Subject\" \"${{unicode:{surrogate:X}}}-${{hex:{hex_byte:02x}}}\" {{ keep; }}"
        );
        let unreq_ast = parse(&unreq_src, &ParseLimits::default());
        prop_assert!(unreq_ast.is_ok());
        if let Ok(ast) = unreq_ast {
            prop_assert!(Compiler::new(Policy::default()).compile(&ast).is_ok());
        }

        // Valid unicode scalar with arbitrary leading zeros succeeds.
        let ok_src = format!(
            "require \"encoded-character\";\nif header :is \"Subject\" \"${{UnIcOdE:{leading_zeros}{valid_scalar:x}}}\" {{ keep; }}"
        );
        if let Ok(ast) = parse(&ok_src, &ParseLimits::default()) {
            let compiled = Compiler::new(Policy::default()).compile(&ast);
            prop_assert!(compiled.is_ok(), "valid scalar {valid_scalar:x} failed: {compiled:?}");
        }

        // Arbitrary raw hex byte is valid under i;octet.
        let hex_src = format!(
            "require \"encoded-character\";\nif header :comparator \"i;octet\" :is \"Subject\" \"${{hex:{hex_byte:02X}}}\" {{ keep; }}"
        );
        if let Ok(ast) = parse(&hex_src, &ParseLimits::default()) {
            prop_assert!(Compiler::new(Policy::default()).compile(&ast).is_ok());
        }

        // Surrogates and > 0x10FFFF fail compile with InvalidEncodedCharacter.
        let surr_src = format!(
            "require \"encoded-character\";\nif header :is \"Subject\" \"${{unicode:{surrogate:X}}}\" {{ keep; }}"
        );
        if let Ok(ast) = parse(&surr_src, &ParseLimits::default()) {
            let res = Compiler::new(Policy::default()).compile(&ast);
            prop_assert!(matches!(
                res,
                Err(e) if e.kind == CompileErrorKind::InvalidEncodedCharacter
            ));
        }

        let big_src = format!(
            "require \"encoded-character\";\nif header :is \"Subject\" \"${{unicode:{too_big:X}}}\" {{ keep; }}"
        );
        if let Ok(ast) = parse(&big_src, &ParseLimits::default()) {
            let res = Compiler::new(Policy::default()).compile(&ast);
            prop_assert!(matches!(
                res,
                Err(e) if e.kind == CompileErrorKind::InvalidEncodedCharacter
            ));
        }

        // Malformed encoded-character syntax stays literal and compiles cleanly.
        let malformed_src = "require \"encoded-character\";\nif header :is \"Subject\" \"${hex:400}${Unicode:Cool}${hex:40\" { keep; }";
        if let Ok(ast) = parse(malformed_src, &ParseLimits::default()) {
            let compiled = Compiler::new(Policy::default()).compile(&ast);
            prop_assert!(compiled.is_ok());
            if let Ok(script) = compiled {
                let msg = PropMsg {
                    subject: "${hex:400}${Unicode:Cool}${hex:40",
                    headers: &[],
                };
                let mut sink = VecActionSink::default();
                let out = script.run(&msg, &mut sink);
                prop_assert!(out.is_ok());
                let expected = rfc5228_sieve::OwnedAction::Keep { implicit: false };
                prop_assert_eq!(sink.actions.first(), Some(&expected));
            }
        }
    }
}

#[cfg(feature = "ext-relational")]
proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn ascii_numeric_total_order_with_relational(
        a in ascii_numeric_operand(),
        b in ascii_numeric_operand(),
        c in ascii_numeric_operand(),
    ) {
        let lt_ab = eval_header_cmp("lt", &a, &b, true);
        let eq_ab = eval_header_cmp("eq", &a, &b, true);
        let gt_ab = eval_header_cmp("gt", &a, &b, true);
        prop_assert!(lt_ab.is_ok() && eq_ab.is_ok() && gt_ab.is_ok());
        let (Ok(lt_ab), Ok(eq_ab), Ok(gt_ab)) = (lt_ab, eq_ab, gt_ab) else {
            return Ok(());
        };

        // Trichotomy: exactly one holds.
        let count = usize::from(lt_ab) + usize::from(eq_ab) + usize::from(gt_ab);
        prop_assert_eq!(count, 1);

        // Antisymmetry.
        let gt_ba = eval_header_cmp("gt", &b, &a, true);
        prop_assert_eq!(gt_ba, Ok(lt_ab));

        // Transitivity for lt and eq.
        let lt_bc = eval_header_cmp("lt", &b, &c, true);
        let lt_ac = eval_header_cmp("lt", &a, &c, true);
        if let (Ok(true), Ok(true)) = (Ok::<bool, String>(lt_ab), lt_bc) {
            prop_assert_eq!(lt_ac, Ok(true));
        }

        let eq_bc = eval_header_cmp("eq", &b, &c, true);
        let eq_ac = eval_header_cmp("eq", &a, &c, true);
        if let (Ok(true), Ok(true)) = (Ok::<bool, String>(eq_ab), eq_bc) {
            prop_assert_eq!(eq_ac, Ok(true));
        }

        // Non-numeric is strictly greater than any numeric value.
        let a_is_num = a.chars().next().is_some_and(|ch| ch.is_ascii_digit());
        let b_is_num = b.chars().next().is_some_and(|ch| ch.is_ascii_digit());
        if !a_is_num && b_is_num {
            prop_assert!(gt_ab);
        }
    }
}

#[cfg(feature = "ext-date")]
proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn date_and_currentdate_match_jiff_across_timestamps_and_offsets(
        // Years ~1900..=2200
        ts_sec in -2_208_988_800_i64..=7_258_118_400_i64,
        offset_hours in -23_i16..=23_i16,
        offset_mins in 0_i16..=59_i16,
        negative_off in any::<bool>(),
    ) {
        let abs_min = offset_hours.abs() * 60 + offset_mins;
        let offset_min = if negative_off && abs_min > 0 { -abs_min } else { abs_min };
        let sign = if offset_min < 0 { '-' } else { '+' };
        let hh = offset_min.abs() / 60;
        let mm = offset_min.abs() % 60;
        let zone_str = format!("{sign}{hh:02}{mm:02}");

        let Ok(jiff_ts) = jiff::Timestamp::from_second(ts_sec) else {
            return Ok(());
        };
        let Ok(jiff_off) = jiff::tz::Offset::from_seconds(i32::from(offset_min) * 60) else {
            return Ok(());
        };
        let jiff_dt = jiff_off.to_datetime(jiff_ts);

        let expected_date = format!(
            "{:04}-{:02}-{:02}",
            jiff_dt.year(),
            jiff_dt.month(),
            jiff_dt.day()
        );
        let expected_time = format!(
            "{:02}:{:02}:{:02}",
            jiff_dt.hour(),
            jiff_dt.minute(),
            jiff_dt.second()
        );
        let expected_wd = jiff_dt.weekday().to_sunday_zero_offset().to_string();

        let std11_hdr = jiff_dt
            .to_zoned_datetime(jiff::tz::TimeZone::fixed(jiff_off))
            .map(|z| jiff::fmt::rfc2822::to_string(&z));
        let Ok(Ok(date_header)) = std11_hdr else {
            return Ok(());
        };

        let script_src = format!(
            "require \"date\";\n\
             if allof (\n\
               currentdate :is \"date\" \"{expected_date}\",\n\
               currentdate :is \"time\" \"{expected_time}\",\n\
               currentdate :is \"weekday\" \"{expected_wd}\",\n\
               currentdate :is \"zone\" \"{zone_str}\",\n\
               date :originalzone :is \"Date\" \"date\" \"{expected_date}\",\n\
               date :originalzone :is \"Date\" \"time\" \"{expected_time}\",\n\
               date :zone \"+0000\" :is \"Date\" \"hour\" \"{:02}\"\n\
             ) {{ keep; }} else {{ discard; }}\n",
            jiff::tz::Offset::UTC.to_datetime(jiff_ts).hour()
        );

        let ast = parse(&script_src, &ParseLimits::default());
        prop_assert!(ast.is_ok(), "date script parse failed: {ast:?}");
        let Ok(ast) = ast else { return Ok(()) };

        let compiled = Compiler::new(Policy::default()).compile(&ast);
        prop_assert!(compiled.is_ok(), "date script compile failed: {compiled:?}");
        let Ok(compiled) = compiled else { return Ok(()) };

        let msg = PropMsg {
            subject: "",
            headers: &[("Date", &date_header)],
        };
        let clock = rfc5228_sieve::EvalClock::utc(ts_sec).with_local_offset_minutes(offset_min);
        let mut sink = VecActionSink::default();
        let outcome = compiled.run_at(&msg, &mut sink, clock);
        prop_assert!(outcome.is_ok(), "date script run_at failed: {outcome:?}");
        let expected = rfc5228_sieve::OwnedAction::Keep { implicit: false };
        prop_assert_eq!(sink.actions.first(), Some(&expected));
    }
}

#[cfg(feature = "ext-regex")]
proptest! {
    #![proptest_config(ProptestConfig::with_cases(96))]

    #[test]
    fn regex_ascii_casemap_is_case_invariant_for_ascii_and_preserves_non_ascii(
        subj in "[A-Za-z0-9_! üÜéÉ]{0,24}",
        lit in "[a-z]{1,4}",
        neg_pick in 0_usize..4,
    ) {
        let excluded = ["c", "x", "m", "a"][neg_pick];
        let pat = format!(
            "^(?:{lit}|[a-z&&[^{excluded}]]+|[[:lower:]]|\\\\x61)|[[:^lower:]]$"
        );
        let script_src = format!(
            "require \"regex\";\n\
             if header :regex \"Subject\" \"{pat}\" {{ keep; }} else {{ discard; }}\n"
        );
        let ast = parse(&script_src, &ParseLimits::default()).expect("parse");
        let compiled = Compiler::new(Policy::default()).compile(&ast).expect("compile");

        let eval_subj = |s: &str| {
            let msg = PropMsg {
                subject: s,
                headers: &[],
            };
            let mut sink = VecActionSink::default();
            compiled.run(&msg, &mut sink).expect("run");
            sink.actions.first() == Some(&rfc5228_sieve::OwnedAction::Keep { implicit: false })
        };

        let base = eval_subj(&subj);
        let upper = eval_subj(&subj.to_ascii_uppercase());
        let lower = eval_subj(&subj.to_ascii_lowercase());
        prop_assert_eq!(base, upper);
        prop_assert_eq!(base, lower);

        // Non-ASCII letters must never cross-fold against ASCII or opposite Unicode case.
        let unicode_script = parse(
            "require \"regex\"; if header :regex \"Subject\" \"^über$\" { keep; } else { discard; }",
            &ParseLimits::default(),
        )
        .expect("parse");
        let unicode_compiled = Compiler::new(Policy::default())
            .compile(&unicode_script)
            .expect("compile");
        let mut s_match = VecActionSink::default();
        let mut s_miss = VecActionSink::default();
        unicode_compiled
            .run(&PropMsg { subject: "übER", headers: &[] }, &mut s_match)
            .expect("run");
        unicode_compiled
            .run(&PropMsg { subject: "ÜBER", headers: &[] }, &mut s_miss)
            .expect("run");
        let expected_match = rfc5228_sieve::OwnedAction::Keep { implicit: false };
        let expected_miss = rfc5228_sieve::OwnedAction::Discard;
        prop_assert_eq!(s_match.actions.first(), Some(&expected_match));
        prop_assert_eq!(s_miss.actions.first(), Some(&expected_miss));
    }
}

#[cfg(feature = "ext-variables")]
proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn dynamic_redirect_rejects_control_whitespace_and_delimiters(
        prefix in "[a-z]{1,8}",
        bad_ch in prop::sample::select(vec!['\r', '\n', '\0', ' ', '\t', '<', '>', ',', ';']),
        suffix in "[a-z]{1,8}",
    ) {
        let addr = format!("{prefix}{bad_ch}@example.{suffix}");
        let ast = parse(
            "require \"variables\";\nif header :matches \"X-Addr\" \"*\" { redirect \"${1}\"; }\n",
            &ParseLimits::default(),
        )
        .expect("parse");
        let compiled = Compiler::new(Policy::default()).compile(&ast).expect("compile");
        let msg = PropMsg {
            subject: "",
            headers: &[("X-Addr", &addr)],
        };
        let mut sink = VecActionSink::default();
        let err = compiled.run(&msg, &mut sink).expect_err("must reject invalid redirect");
        prop_assert_eq!(err.kind, rfc5228_sieve::RuntimeErrorKind::InvalidActionArgument);
        prop_assert!(sink.actions.is_empty());
    }
}
