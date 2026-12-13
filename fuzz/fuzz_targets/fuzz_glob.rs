// SPDX-License-Identifier: Apache-2.0 OR MIT

#![no_main]

use libfuzzer_sys::fuzz_target;
use rfc5228_sieve::{
    Action, ActionError, ActionSink, Compiler, CustomAction, CustomArg, EvalContext, Limits,
    MessageView, OwnedAction, ParseLimits, Policy, VecActionSink, ast, parse,
};

struct GlobMsg<'a> {
    subject: &'a str,
    raw_body: &'a [u8],
}

impl MessageView for GlobMsg<'_> {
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

fn encode_raw_octets(raw: &[u8]) -> String {
    let mut out = String::with_capacity(raw.len());
    for &b in raw {
        if matches!(b, b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'*' | b'?' | b'_' | b'-') {
            out.push(char::from(b));
        } else {
            use core::fmt::Write;
            let _ = write!(out, "${{hex:{b:02x}}}");
        }
    }
    out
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
    if pat_bytes.len() > limits.max_match_pattern_bytes
        || subj_bytes.len() > limits.max_header_match_bytes.saturating_add(16)
    {
        return;
    }

    let pat_lossy = String::from_utf8_lossy(pat_bytes);
    let subj_lossy = String::from_utf8_lossy(subj_bytes);
    let escaped_pat = escape_quoted(&pat_lossy);

    let use_octet = (flags & 0x40) != 0;
    let comparator = if use_octet {
        "i;octet"
    } else {
        "i;ascii-casemap"
    };
    let source = format!(
        "require [\"variables\", \"vnd.fuzz.cap\"];\nif header :comparator \"{comparator}\" :matches \"Subject\" \"{escaped_pat}\" {{\n    x_cap \"${{0}}\" \"${{1}}\";\n}}\n"
    );

    let policy = Policy::default()
        .with_limits(limits)
        .register_custom_action(Some("vnd.fuzz.cap"), CaptureAction);
    if let Ok(ast) = parse(&source, &ParseLimits::default()) {
        if let Ok(compiled) = Compiler::new(policy.clone()).compile(&ast) {
            let mut sink = VecActionSink::default();
            let msg = GlobMsg {
                subject: &subj_lossy,
                raw_body: subj_bytes,
            };
            if compiled.run(&msg, &mut sink).is_ok() {
                assert_captures_bounded(&sink, limits.max_variable_bytes);
            }
        }
    }

    // Exercise raw non-UTF-8 body matching under both i;ascii-casemap and i;octet,
    // verifying variable capture bounds remain enforced.
    let body_casemap_src = format!(
        "require [\"body\", \"variables\", \"vnd.fuzz.cap\"];\nif header :comparator \"i;octet\" :matches \"Subject\" \"?*\" {{\n    x_cap \"${{0}}\" \"${{1}}\";\n}}\nif body :raw :comparator \"i;ascii-casemap\" :matches \"{escaped_pat}\" {{\n    keep;\n}}\n"
    );
    if let Ok(ast) = parse(&body_casemap_src, &ParseLimits::default()) {
        if let Ok(compiled) = Compiler::new(policy.clone()).compile(&ast) {
            let mut sink = VecActionSink::default();
            let msg = GlobMsg {
                subject: &subj_lossy,
                raw_body: subj_bytes,
            };
            if compiled.run(&msg, &mut sink).is_ok() {
                assert_captures_bounded(&sink, limits.max_variable_bytes);
            }
        }
    }

    // Exercise raw non-UTF-8 octet patterns & subjects up to 1024B under i;octet.
    if use_octet {
        let raw_pat = encode_raw_octets(pat_bytes);
        let raw_src = format!(
            "require [\"encoded-character\", \"body\"];\nif body :raw :comparator \"i;octet\" :matches \"{raw_pat}\" {{\n    keep;\n}}\n"
        );
        if let Ok(ast) = parse(&raw_src, &ParseLimits::default()) {
            if let Ok(compiled) = Compiler::new(policy).compile(&ast) {
                let mut sink = VecActionSink::default();
                let msg = GlobMsg {
                    subject: &subj_lossy,
                    raw_body: subj_bytes,
                };
                let _ = compiled.run(&msg, &mut sink);
            }
        }
    }
});
