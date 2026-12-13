// SPDX-License-Identifier: Apache-2.0 OR MIT

#![no_main]

use libfuzzer_sys::fuzz_target;
use rfc5228_sieve::{ParseLimits, parse};

fuzz_target!(|data: &[u8]| {
    if let Ok(source) = core::str::from_utf8(data) {
        let _ = parse(source, &ParseLimits::default());
    }
});
