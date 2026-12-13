// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Demonstrates save-time AST linting with `Visitor` and compile-time `Policy` refusals.

use core::ops::ControlFlow;

use rfc5228_sieve::ast::{Command, Visitor, walk_command};
use rfc5228_sieve::{CompileErrorKind, Compiler, ParseLimits, Policy, Span, parse};

struct ExternalRedirectLinter {
    allowed_domain: &'static str,
}

impl Visitor<Span> for ExternalRedirectLinter {
    fn visit_command(&mut self, cmd: &Command) -> ControlFlow<Span> {
        if cmd.name_eq_ignore_ascii_case("redirect") {
            for arg in &cmd.args {
                if let rfc5228_sieve::ast::Argument::String(lit) = arg {
                    if !lit.value.ends_with(self.allowed_domain) {
                        return ControlFlow::Break(lit.span);
                    }
                }
            }
        }
        walk_command(self, cmd)
    }
}

fn main() -> Result<(), Box<dyn core::error::Error>> {
    let script_src = r#"
        if header :is "Subject" "Forward me" {
            redirect "external@untrusted.example";
        }
    "#;

    let ast = parse(script_src, &ParseLimits::default())?;

    let mut linter = ExternalRedirectLinter {
        allowed_domain: "@corp.example",
    };
    if let ControlFlow::Break(bad_span) = linter.visit_script(&ast) {
        println!("Save-time lint rejected external redirect at {bad_span}");
    }

    let policy = Policy::default().forbid_command("redirect");
    let err = Compiler::new(policy)
        .compile(&ast)
        .err()
        .ok_or("expected policy refusal")?;
    assert_eq!(err.kind, CompileErrorKind::ForbiddenCommand);
    println!("Compile-time policy refused script: {err}");

    Ok(())
}
