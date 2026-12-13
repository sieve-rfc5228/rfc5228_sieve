// SPDX-License-Identifier: Apache-2.0 OR MIT

#![no_main]

use core::ops::ControlFlow;

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use rfc5228_sieve::ast::{Visitor, walk_script};
use rfc5228_sieve::{
    BodyPart, Compiler, EvalClock, MessageView, ParseLimits, Policy, SpamScore, VecActionSink,
    VirusStatus, parse,
};

#[derive(Arbitrary, Debug)]
struct FuzzInput {
    requires: Vec<CapKind>,
    stmts: Vec<Stmt>,
    subject: String,
    from_hdr: String,
    date_hdr: String,
    body_text: String,
    raw_body: Vec<u8>,
    now_utc: i64,
    offset_mins: i16,
    spam_val: u8,
    virus_val: u8,
}

#[derive(Arbitrary, Debug, Clone, Copy)]
enum CapKind {
    FileInto,
    Envelope,
    EncodedChar,
    Numeric,
    Copy,
    Subaddress,
    Relational,
    Variables,
    Ihave,
    Body,
    Spamtest,
    SpamtestPlus,
    Virustest,
    Date,
    Index,
    Regex,
}

impl CapKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::FileInto => "fileinto",
            Self::Envelope => "envelope",
            Self::EncodedChar => "encoded-character",
            Self::Numeric => "comparator-i;ascii-numeric",
            Self::Copy => "copy",
            Self::Subaddress => "subaddress",
            Self::Relational => "relational",
            Self::Variables => "variables",
            Self::Ihave => "ihave",
            Self::Body => "body",
            Self::Spamtest => "spamtest",
            Self::SpamtestPlus => "spamtestplus",
            Self::Virustest => "virustest",
            Self::Date => "date",
            Self::Index => "index",
            Self::Regex => "regex",
        }
    }
}

#[derive(Arbitrary, Debug)]
enum Stmt {
    Set {
        idx: u8,
        lower: bool,
        val: String,
    },
    If {
        test: Expr,
        then_act: Act,
        else_act: Option<Act>,
    },
    Act(Act),
}

#[derive(Arbitrary, Debug)]
enum Act {
    Keep,
    Discard,
    Stop,
    FileInto { mailbox: String, copy: bool },
    Redirect { addr: String, copy: bool },
    Error { msg: String },
}

#[derive(Arbitrary, Debug)]
enum MatchKind {
    Is,
    Contains,
    Matches,
    Regex,
    ValueGe,
    CountEq,
}

#[derive(Arbitrary, Debug)]
enum Expr {
    True,
    False,
    Not(Box<Expr>),
    Allof(Vec<Expr>),
    Anyof(Vec<Expr>),
    SizeOver(u16),
    Exists(String),
    Header {
        match_kind: MatchKind,
        numeric: bool,
        key: String,
    },
    Address {
        subaddress: bool,
        key: String,
    },
    Envelope {
        key: String,
    },
    Body {
        raw: bool,
        key: String,
    },
    Date {
        index: u8,
        last: bool,
        key: String,
    },
    CurrentDate {
        key: String,
    },
    SpamTest {
        percent: bool,
        val: u8,
    },
    VirusTest {
        val: u8,
    },
    Ihave {
        known: bool,
    },
}

fn push_sieve_quoted(out: &mut String, raw: &str) {
    out.push('"');
    for ch in raw.chars().take(48) {
        if ch == '\0' {
            continue;
        }
        if ch == '\\' || ch == '"' {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('"');
}

fn render_expr(out: &mut String, expr: &Expr, depth: usize) {
    if depth >= 4 {
        out.push_str("true");
        return;
    }
    match expr {
        Expr::True => out.push_str("true"),
        Expr::False => out.push_str("false"),
        Expr::Not(inner) => {
            out.push_str("not ");
            render_expr(out, inner, depth + 1);
        }
        Expr::Allof(items) => {
            out.push_str("allof (");
            if items.is_empty() {
                out.push_str("true");
            } else {
                for (i, item) in items.iter().take(4).enumerate() {
                    if i > 0 {
                        out.push_str(", ");
                    }
                    render_expr(out, item, depth + 1);
                }
            }
            out.push(')');
        }
        Expr::Anyof(items) => {
            out.push_str("anyof (");
            if items.is_empty() {
                out.push_str("false");
            } else {
                for (i, item) in items.iter().take(4).enumerate() {
                    if i > 0 {
                        out.push_str(", ");
                    }
                    render_expr(out, item, depth + 1);
                }
            }
            out.push(')');
        }
        Expr::SizeOver(n) => {
            use core::fmt::Write as _;
            let _ = write!(out, "size :over {n}");
        }
        Expr::Exists(hdr) => {
            out.push_str("exists ");
            if hdr.is_empty() {
                out.push_str("\"Subject\"");
            } else {
                push_sieve_quoted(out, hdr);
            }
        }
        Expr::Header {
            match_kind,
            numeric,
            key,
        } => {
            out.push_str("header ");
            match match_kind {
                MatchKind::Is => out.push_str(":is "),
                MatchKind::Contains => out.push_str(":contains "),
                MatchKind::Matches => out.push_str(":matches "),
                MatchKind::Regex => out.push_str(":regex "),
                MatchKind::ValueGe => out.push_str(":value \"ge\" "),
                MatchKind::CountEq => out.push_str(":count \"eq\" "),
            }
            if *numeric {
                out.push_str(":comparator \"i;ascii-numeric\" ");
            }
            out.push_str("\"Subject\" ");
            push_sieve_quoted(out, key);
        }
        Expr::Address { subaddress, key } => {
            out.push_str("address ");
            if *subaddress {
                out.push_str(":user ");
            } else {
                out.push_str(":domain ");
            }
            out.push_str(":contains \"From\" ");
            push_sieve_quoted(out, key);
        }
        Expr::Envelope { key } => {
            out.push_str("envelope :is \"from\" ");
            push_sieve_quoted(out, key);
        }
        Expr::Body { raw, key } => {
            out.push_str("body ");
            if *raw {
                out.push_str(":raw ");
            } else {
                out.push_str(":text ");
            }
            out.push_str(":contains ");
            push_sieve_quoted(out, key);
        }
        Expr::Date { index, last, key } => {
            use core::fmt::Write as _;
            let idx = u16::from(*index % 4) + 1;
            let _ = write!(out, "date :index {idx} ");
            if *last {
                out.push_str(":last ");
            }
            out.push_str(":zone \"+0000\" \"Date\" \"year\" ");
            push_sieve_quoted(out, key);
        }
        Expr::CurrentDate { key } => {
            out.push_str("currentdate :is \"weekday\" ");
            push_sieve_quoted(out, key);
        }
        Expr::SpamTest { percent, val } => {
            use core::fmt::Write as _;
            out.push_str("spamtest ");
            if *percent {
                out.push_str(":percent ");
            }
            let _ = write!(
                out,
                ":value \"ge\" :comparator \"i;ascii-numeric\" \"{}\"",
                val % 101
            );
        }
        Expr::VirusTest { val } => {
            use core::fmt::Write as _;
            let _ = write!(
                out,
                "virustest :value \"eq\" :comparator \"i;ascii-numeric\" \"{}\"",
                val % 6
            );
        }
        Expr::Ihave { known } => {
            if *known {
                out.push_str("ihave \"comparator-i;octet\"");
            } else {
                out.push_str("ihave \"x-unknown-ext\"");
            }
        }
    }
}

fn render_act(out: &mut String, act: &Act) {
    match act {
        Act::Keep => out.push_str("keep;"),
        Act::Discard => out.push_str("discard;"),
        Act::Stop => out.push_str("stop;"),
        Act::FileInto { mailbox, copy } => {
            out.push_str("fileinto ");
            if *copy {
                out.push_str(":copy ");
            }
            push_sieve_quoted(out, mailbox);
            out.push(';');
        }
        Act::Redirect { addr, copy } => {
            out.push_str("redirect ");
            if *copy {
                out.push_str(":copy ");
            }
            push_sieve_quoted(out, addr);
            out.push(';');
        }
        Act::Error { msg } => {
            out.push_str("error ");
            push_sieve_quoted(out, msg);
            out.push(';');
        }
    }
}

fn render_script(input: &FuzzInput) -> String {
    use core::fmt::Write as _;
    let mut out = String::new();
    if !input.requires.is_empty() {
        out.push_str("require [");
        for (i, cap) in input.requires.iter().take(16).enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            let _ = write!(out, "\"{}\"", cap.as_str());
        }
        out.push_str("];\n");
    }

    for stmt in input.stmts.iter().take(8) {
        match stmt {
            Stmt::Set { idx, lower, val } => {
                let name = format!("v{}", idx % 4);
                out.push_str("set ");
                if *lower {
                    out.push_str(":lower ");
                }
                let _ = write!(out, "\"{name}\" ");
                push_sieve_quoted(&mut out, val);
                out.push_str(";\n");
            }
            Stmt::If {
                test,
                then_act,
                else_act,
            } => {
                out.push_str("if ");
                render_expr(&mut out, test, 0);
                out.push_str(" { ");
                render_act(&mut out, then_act);
                out.push_str(" }");
                if let Some(alt) = else_act {
                    out.push_str(" else { ");
                    render_act(&mut out, alt);
                    out.push_str(" }");
                }
                out.push('\n');
            }
            Stmt::Act(act) => {
                render_act(&mut out, act);
                out.push('\n');
            }
        }
    }
    out
}

struct AstNoopVisitor;
impl Visitor<()> for AstNoopVisitor {
    fn visit_string(&mut self, _lit: &rfc5228_sieve::ast::StringLiteral) -> ControlFlow<()> {
        ControlFlow::Continue(())
    }
}

struct FuzzMsg<'a>(&'a FuzzInput);

impl MessageView for FuzzMsg<'_> {
    fn size_bytes(&self) -> u64 {
        u64::try_from(self.0.raw_body.len()).unwrap_or(u64::MAX)
    }

    fn envelope_from(&self) -> Option<&str> {
        Some(self.0.from_hdr.as_str())
    }

    fn envelope_to(&self) -> Option<&str> {
        Some("user+tag@example.com")
    }

    fn header_values(&self, name: &str, f: &mut dyn FnMut(&str) -> bool) {
        if name.eq_ignore_ascii_case("Subject") {
            let _ = f(&self.0.subject);
        } else if name.eq_ignore_ascii_case("From") {
            let _ = f(&self.0.from_hdr);
        } else if name.eq_ignore_ascii_case("Date") {
            let _ = f(&self.0.date_hdr);
        }
    }

    fn body_raw(&self) -> &[u8] {
        &self.0.raw_body
    }

    fn body_parts(&self, f: &mut dyn FnMut(BodyPart<'_>) -> bool) {
        let plain = BodyPart::new("text/plain", self.0.body_text.as_bytes())
            .with_text(Some(&self.0.body_text));
        if f(plain) {
            let enc = BodyPart::new("application/cms", &self.0.raw_body).with_encrypted(true);
            let _ = f(enc);
        }
    }

    fn received_timestamp_utc(&self) -> Option<i64> {
        Some(self.0.now_utc.clamp(-62_135_596_800, 253_402_300_799))
    }

    fn spam_score(&self) -> Option<SpamScore> {
        Some(SpamScore {
            value: self.0.spam_val % 11,
            percent: Some(self.0.spam_val % 101),
        })
    }

    fn virus_status(&self) -> Option<VirusStatus> {
        Some(VirusStatus {
            value: self.0.virus_val % 6,
        })
    }
}

fuzz_target!(|input: FuzzInput| {
    let script_src = render_script(&input);
    let Ok(ast) = parse(&script_src, &ParseLimits::default()) else {
        return;
    };
    let mut visitor = AstNoopVisitor;
    let _ = walk_script(&mut visitor, &ast);
    let _ = ast.required_capabilities();

    let Ok(compiled) = Compiler::new(Policy::default()).compile(&ast) else {
        return;
    };
    let ts = input.now_utc.clamp(-62_135_596_800, 253_402_300_799);
    let clock = EvalClock::utc(ts).with_local_offset_minutes(input.offset_mins);
    let msg = FuzzMsg(&input);
    let mut sink = VecActionSink::default();
    let _ = compiled.run_at(&msg, &mut sink, clock);
});
