// SPDX-License-Identifier: Apache-2.0 OR MIT

#![no_main]

use libfuzzer_sys::fuzz_target;
use rfc5228_sieve::{
    Action, ActionError, ActionSink, CompileErrorKind, Compiler, CustomAction, CustomArg,
    EvalContext, Limits, MessageView, OwnedAction, ParseLimits, Policy, VecActionSink, ast, parse,
};

struct RegexMsg<'a> {
    subject: &'a str,
    raw_body: &'a [u8],
}

impl MessageView for RegexMsg<'_> {
    fn size_bytes(&self) -> u64 {
        u64::try_from(self.subject.len().max(self.raw_body.len())).unwrap_or(u64::MAX)
    }

    fn envelope_from(&self) -> Option<&str> {
        Some("sender@example.com")
    }

    fn envelope_to(&self) -> Option<&str> {
        Some("recipient@example.com")
    }

    fn header_values(&self, name: &str, f: &mut dyn FnMut(&str) -> bool) {
        if name.eq_ignore_ascii_case("Subject") {
            let _ = f(self.subject);
        }
    }

    fn body_raw(&self) -> &[u8] {
        self.raw_body
    }
}

struct CaptureAction;

impl CustomAction for CaptureAction {
    fn name(&self) -> &str {
        "x_cap"
    }

    fn cancels_implicit_keep(&self, _args: &[CustomArg]) -> bool {
        true
    }

    fn validate(&self, args: &[ast::Argument]) -> Result<(), ActionError> {
        if args.len() == 2 && args.iter().all(|a| matches!(a, ast::Argument::String(_))) {
            Ok(())
        } else {
            Err(ActionError::new("expected_two_strings"))
        }
    }

    fn execute(
        &self,
        _ctx: &EvalContext<'_>,
        args: &[CustomArg],
        sink: &mut dyn ActionSink,
    ) -> Result<(), ActionError> {
        sink.emit(Action::Custom {
            name: "x_cap",
            args,
        })
    }
}

fn escape_sieve_quoted(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch == '\\' || ch == '"' {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

fn encode_sieve_bytes(raw: &[u8]) -> String {
    let mut out = String::with_capacity(raw.len());
    for &b in raw {
        if matches!(b, b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_' | b'-' | b'.') {
            out.push(char::from(b));
        } else {
            use core::fmt::Write;
            let _ = write!(out, "${{hex:{b:02x}}}");
        }
    }
    out
}

fn assert_captures_bounded(sink: &VecActionSink, max_cap_bytes: usize) {
    for action in &sink.actions {
        if let OwnedAction::Custom { args, .. } = action {
            for arg in args {
                if let CustomArg::String(s) = arg {
                    assert!(
                        s.len() <= max_cap_bytes,
                        "capture length {} exceeded cap {}",
                        s.len(),
                        max_cap_bytes
                    );
                }
            }
        }
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 3 {
        return;
    }
    let flags = data.first().copied().unwrap_or(0);
    let len_lo = data.get(1).copied().unwrap_or(0);
    let len_hi = data.get(2).copied().unwrap_or(0);
    let rest = data.get(3..).unwrap_or(&[]);
    let split = usize::from(u16::from_le_bytes([len_lo, len_hi]) % 1025).min(rest.len());
    let (pat_bytes, subj_bytes) = rest.split_at(split);

    let limits = Limits::default()
        .with_max_variable_bytes(64)
        .with_max_header_match_bytes(4096)
        .with_max_body_match_bytes(4096);
    if pat_bytes.len() > limits.max_regex_pattern_bytes
        || subj_bytes.len() > limits.max_header_match_bytes.saturating_add(16)
    {
        return;
    }

    let policy = Policy::default()
        .with_limits(limits)
        .register_custom_action(Some("vnd.fuzz.cap"), CaptureAction);

    let pat_lossy = String::from_utf8_lossy(pat_bytes);
    let escaped_pat = escape_sieve_quoted(&pat_lossy);
    let subj_lossy = String::from_utf8_lossy(subj_bytes);
    let comparator = if (flags & 1) == 0 {
        "i;ascii-casemap"
    } else {
        "i;octet"
    };

    // Inline mode flags (leading and mid-pattern) must always be rejected at compile time
    // under both comparators (without `variables`, patterns compile statically).
    for smuggled_pat in [
        format!("(?i){escaped_pat}"),
        format!("[a](?i){escaped_pat}"),
        format!("[A-[]?(?i){escaped_pat}"),
    ] {
        let smuggled = format!(
            "require \"regex\";\nif header :comparator \"{comparator}\" :regex \"Subject\" \"{smuggled_pat}\" {{ keep; }}\n"
        );
        if let Ok(ast) = parse(&smuggled, &ParseLimits::default()) {
            if let Err(err) = Compiler::new(policy.clone()).compile(&ast) {
                assert!(
                    matches!(
                        err.kind,
                        CompileErrorKind::InvalidRegex
                            | CompileErrorKind::InvalidArguments
                            | CompileErrorKind::ParseLimitExceeded
                            | CompileErrorKind::RegexLimitExceeded
                    ),
                    "unexpected compile error for inline flag: {:?}",
                    err.kind
                );
            } else {
                panic!("inline (?i) regex compiled unexpectedly: {smuggled_pat}");
            }
        }
    }

    let script_src = format!(
        "require [\"regex\", \"variables\", \"vnd.fuzz.cap\"];\nif header :comparator \"{comparator}\" :regex \"Subject\" \"{escaped_pat}\" {{\n    x_cap \"${{0}}\" \"${{1}}\";\n}} else {{\n    discard;\n}}\n"
    );
    if let Ok(ast) = parse(&script_src, &ParseLimits::default()) {
        if let Ok(compiled) = Compiler::new(policy.clone()).compile(&ast) {
            let run_str = |s: &str| -> Option<bool> {
                let mut sink = VecActionSink::default();
                let msg = RegexMsg {
                    subject: s,
                    raw_body: subj_bytes,
                };
                if compiled.run(&msg, &mut sink).is_err() {
                    return None;
                }
                assert_captures_bounded(&sink, limits.max_variable_bytes);
                Some(matches!(
                    sink.actions.first(),
                    Some(OwnedAction::Custom { .. })
                ))
            };

            let base_match = run_str(&subj_lossy);
            if comparator == "i;ascii-casemap" {
                // ASCII case folding must be invariant across ASCII uppercase/lowercase transforms,
                // while preserving non-ASCII case distinctions.
                let upper = subj_lossy.to_ascii_uppercase();
                let lower = subj_lossy.to_ascii_lowercase();
                if let Some(b) = base_match {
                    if let Some(u) = run_str(&upper) {
                        assert_eq!(b, u, "casemap invariance broken for uppercase");
                    }
                    if let Some(l) = run_str(&lower) {
                        assert_eq!(b, l, "casemap invariance broken for lowercase");
                    }
                }
            }
        }
    }

    // `i;octet` must stay strictly case-sensitive on ASCII letters.
    let ascii_sample: String = subj_lossy
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric())
        .take(32)
        .collect();
    if ascii_sample.bytes().any(|b| b.is_ascii_alphabetic()) {
        let flipped: String = ascii_sample
            .chars()
            .map(|ch| {
                if ch.is_ascii_lowercase() {
                    ch.to_ascii_uppercase()
                } else if ch.is_ascii_uppercase() {
                    ch.to_ascii_lowercase()
                } else {
                    ch
                }
            })
            .collect();
        let octet_case_src = format!(
            "require \"regex\";\nif header :comparator \"i;octet\" :regex \"Subject\" \"^{ascii_sample}$\" {{ discard; }}\n"
        );
        if let Ok(ast) = parse(&octet_case_src, &ParseLimits::default()) {
            if let Ok(compiled) = Compiler::new(policy.clone()).compile(&ast) {
                let mut sink_same = VecActionSink::default();
                if compiled
                    .run(
                        &RegexMsg {
                            subject: &ascii_sample,
                            raw_body: subj_bytes,
                        },
                        &mut sink_same,
                    )
                    .is_ok()
                {
                    assert_eq!(sink_same.actions, vec![OwnedAction::Discard]);
                }
                let mut sink_flip = VecActionSink::default();
                if let Ok(out_flip) = compiled.run(
                    &RegexMsg {
                        subject: &flipped,
                        raw_body: subj_bytes,
                    },
                    &mut sink_flip,
                ) {
                    assert!(
                        out_flip.implicit_keep,
                        "i;octet matched case-flipped ASCII subject"
                    );
                }
            }
        }
    }

    // Exercise raw non-UTF-8 subject matching under body :raw (i;octet & i;ascii-casemap)
    // and verify variable capture bounds remain enforced.
    let encoded_pat = encode_sieve_bytes(pat_bytes);
    let raw_octet_src = format!(
        "require [\"body\", \"regex\", \"encoded-character\", \"variables\", \"vnd.fuzz.cap\"];\nif header :comparator \"i;octet\" :regex \"Subject\" \"^.(.*)$\" {{\n    x_cap \"${{0}}\" \"${{1}}\";\n}}\nif body :raw :comparator \"i;octet\" :regex \"{encoded_pat}\" {{ keep; }}\n"
    );
    if let Ok(ast) = parse(&raw_octet_src, &ParseLimits::default()) {
        if let Ok(compiled) = Compiler::new(policy.clone()).compile(&ast) {
            let msg = RegexMsg {
                subject: &subj_lossy,
                raw_body: subj_bytes,
            };
            let mut sink = VecActionSink::default();
            if compiled.run(&msg, &mut sink).is_ok() {
                assert_captures_bounded(&sink, limits.max_variable_bytes);
            }
        }
    }
    let raw_casemap_src = format!(
        "require [\"body\", \"regex\", \"variables\", \"vnd.fuzz.cap\"];\nif header :comparator \"i;octet\" :regex \"Subject\" \"^.(.*)$\" {{\n    x_cap \"${{0}}\" \"${{1}}\";\n}}\nif body :raw :comparator \"i;ascii-casemap\" :regex \"{escaped_pat}\" {{ keep; }}\n"
    );
    if let Ok(ast) = parse(&raw_casemap_src, &ParseLimits::default()) {
        if let Ok(compiled) = Compiler::new(policy).compile(&ast) {
            let msg = RegexMsg {
                subject: &subj_lossy,
                raw_body: subj_bytes,
            };
            let mut sink = VecActionSink::default();
            if compiled.run(&msg, &mut sink).is_ok() {
                assert_captures_bounded(&sink, limits.max_variable_bytes);
            }
        }
    }
});
