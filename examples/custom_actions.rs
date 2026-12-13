// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Demonstrates host-defined `CustomTest` and `CustomAction` extensions via `Policy`.

use rfc5228_sieve::ast::Argument;
use rfc5228_sieve::{
    Action, ActionError, ActionSink, Compiler, CustomAction, CustomArg, CustomTest, EvalContext,
    MessageView, OwnedAction, ParseLimits, Policy, VecActionSink, parse,
};

struct HeaderPresentTest;

impl CustomTest for HeaderPresentTest {
    fn name(&self) -> &str {
        "x_has_priority"
    }

    fn validate(&self, args: &[Argument]) -> Result<(), ActionError> {
        if !args.is_empty() {
            return Err(ActionError {
                code: "unexpected_args",
            });
        }
        Ok(())
    }

    fn evaluate(&self, ctx: &EvalContext<'_>, _args: &[CustomArg]) -> Result<bool, ActionError> {
        let mut found = false;
        ctx.message.header_values("X-Priority", &mut |val| {
            if val.trim() == "1" {
                found = true;
                return false;
            }
            true
        });
        Ok(found)
    }
}

struct TagMessageAction;

impl CustomAction for TagMessageAction {
    fn name(&self) -> &str {
        "x_add_tag"
    }

    fn cancels_implicit_keep(&self, _args: &[CustomArg]) -> bool {
        false
    }

    fn validate(&self, args: &[Argument]) -> Result<(), ActionError> {
        match args {
            [Argument::String(_)] => Ok(()),
            _ => Err(ActionError {
                code: "expected_single_tag_string",
            }),
        }
    }

    fn execute(
        &self,
        _ctx: &EvalContext<'_>,
        args: &[CustomArg],
        sink: &mut dyn ActionSink,
    ) -> Result<(), ActionError> {
        sink.emit(Action::Custom {
            name: "x_add_tag",
            args,
        })
    }
}

struct SimpleMessage<'a>(&'a [(&'a str, &'a str)]);

impl MessageView for SimpleMessage<'_> {
    fn size_bytes(&self) -> u64 {
        256
    }

    fn envelope_from(&self) -> Option<&str> {
        Some("sender@example.com")
    }

    fn envelope_to(&self) -> Option<&str> {
        Some("recipient@example.com")
    }

    fn header_values(&self, name: &str, f: &mut dyn FnMut(&str) -> bool) {
        for (k, v) in self.0 {
            if k.eq_ignore_ascii_case(name) && !f(v) {
                break;
            }
        }
    }
}

fn main() -> Result<(), Box<dyn core::error::Error>> {
    let policy = Policy::default()
        .register_custom_test(Some("x_priority"), HeaderPresentTest)
        .register_custom_action(Some("x_tagging"), TagMessageAction);

    let source = r#"
        require ["x_priority", "x_tagging"];
        if x_has_priority {
            x_add_tag "urgent";
        }
    "#;

    let ast = parse(source, &ParseLimits::default())?;
    let script = Compiler::new(policy).compile(&ast)?;

    let msg = SimpleMessage(&[("X-Priority", "1")]);
    let mut sink = VecActionSink::default();
    let outcome = script.run(&msg, &mut sink)?;

    assert!(outcome.implicit_keep);
    assert!(matches!(
        sink.actions.as_slice(),
        [
            OwnedAction::Custom { name, .. },
            OwnedAction::Keep { implicit: true }
        ] if name == "x_add_tag"
    ));
    println!("Executed custom extension actions: {:?}", sink.actions);
    Ok(())
}
