// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Minimal RFC 5228 filtering example using `parse`, `Compiler`, `MessageView`, and `VecActionSink`.

use rfc5228_sieve::{
    Compiler, MessageView, OwnedAction, ParseLimits, Policy, VecActionSink, parse,
};

struct SampleMessage<'a> {
    size: u64,
    from: &'a str,
    to: &'a str,
    headers: &'a [(&'a str, &'a str)],
}

impl MessageView for SampleMessage<'_> {
    fn size_bytes(&self) -> u64 {
        self.size
    }

    fn envelope_from(&self) -> Option<&str> {
        Some(self.from)
    }

    fn envelope_to(&self) -> Option<&str> {
        Some(self.to)
    }

    fn header_values(&self, name: &str, f: &mut dyn FnMut(&str) -> bool) {
        for (k, v) in self.headers {
            if k.eq_ignore_ascii_case(name) && !f(v) {
                break;
            }
        }
    }
}

fn main() -> Result<(), Box<dyn core::error::Error>> {
    let source = r#"
        require ["fileinto", "envelope"];
        if allof (
            envelope :is "from" "alerts@example.com",
            header :contains "Subject" "Outage"
        ) {
            fileinto "Ops/Alerts";
            stop;
        }
    "#;

    let ast = parse(source, &ParseLimits::default())?;
    let compiled = Compiler::new(Policy::default()).compile(&ast)?;

    let msg = SampleMessage {
        size: 1024,
        from: "alerts@example.com",
        to: "oncall@example.org",
        headers: &[("Subject", "Service Outage Notice")],
    };

    let mut sink = VecActionSink::default();
    let outcome = compiled.run(&msg, &mut sink)?;

    println!(
        "implicit_keep={}, stopped={}, steps={}, actions={:?}",
        outcome.implicit_keep, outcome.stopped, outcome.metrics.steps_executed, sink.actions
    );
    assert!(matches!(
        sink.actions.as_slice(),
        [OwnedAction::FileInto { mailbox, copy: false }] if mailbox == "Ops/Alerts"
    ));
    Ok(())
}
