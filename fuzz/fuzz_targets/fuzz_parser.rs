// SPDX-License-Identifier: Apache-2.0 OR MIT

#![no_main]

use core::ops::ControlFlow;

use libfuzzer_sys::fuzz_target;
use rfc5228_sieve::ast::{Command, StringLiteral, Visitor, walk_command};
use rfc5228_sieve::{Compiler, ParseLimits, Policy, parse};

struct CountingVisitor {
    commands: usize,
    strings: usize,
}

impl Visitor<()> for CountingVisitor {
    fn visit_command(&mut self, cmd: &Command) -> ControlFlow<()> {
        self.commands = self.commands.saturating_add(1);
        walk_command(self, cmd)
    }

    fn visit_string(&mut self, _lit: &StringLiteral) -> ControlFlow<()> {
        self.strings = self.strings.saturating_add(1);
        ControlFlow::Continue(())
    }
}

fuzz_target!(|data: &[u8]| {
    let Ok(source) = core::str::from_utf8(data) else {
        return;
    };
    let Ok(script) = parse(source, &ParseLimits::default()) else {
        return;
    };

    let _caps_count = script.required_capabilities().count();
    let mut visitor = CountingVisitor {
        commands: 0,
        strings: 0,
    };
    let _ = visitor.visit_script(&script);

    let compiler = Compiler::new(Policy::default());
    let _ = compiler.compile(&script);
});
