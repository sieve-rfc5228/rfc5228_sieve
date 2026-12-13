// SPDX-License-Identifier: Apache-2.0 OR MIT

#![no_main]

use libfuzzer_sys::fuzz_target;
use rfc5228_sieve::{
    BodyPart, Compiler, EvalClock, MessageView, ParseLimits, Policy, SpamScore, VecActionSink,
    VirusStatus, parse,
};

struct FuzzMsg<'a> {
    subject: &'a str,
    from_hdr: &'a str,
    date_hdr: &'a str,
    received_hdr: &'a str,
    env_from: Option<&'a str>,
    env_to: Option<&'a str>,
    body: &'a [u8],
    text_part: &'a str,
    content_type: &'a str,
    spam: Option<SpamScore>,
    virus: Option<VirusStatus>,
    now_utc: i64,
}

impl MessageView for FuzzMsg<'_> {
    fn size_bytes(&self) -> u64 {
        u64::try_from(self.body.len()).unwrap_or(u64::MAX)
    }

    fn envelope_from(&self) -> Option<&str> {
        self.env_from
    }

    fn envelope_to(&self) -> Option<&str> {
        self.env_to
    }

    fn header_values(&self, name: &str, f: &mut dyn FnMut(&str) -> bool) {
        if name.eq_ignore_ascii_case("Subject") {
            let _ = f(self.subject);
        } else if name.eq_ignore_ascii_case("From") {
            let _ = f(self.from_hdr);
        } else if name.eq_ignore_ascii_case("Date") {
            let _ = f(self.date_hdr);
        } else if name.eq_ignore_ascii_case("Received") {
            let _ = f(self.received_hdr);
        }
    }

    fn body_raw(&self) -> &[u8] {
        self.body
    }

    fn body_parts(&self, f: &mut dyn FnMut(BodyPart<'_>) -> bool) {
        let plain = BodyPart::new(self.content_type, self.text_part.as_bytes())
            .with_text(Some(self.text_part));
        if !f(plain) {
            return;
        }
        let ws_plain = BodyPart::new(
            " text / plain ; charset=\"utf-8\"",
            self.text_part.as_bytes(),
        )
        .with_text(Some(self.text_part));
        if !f(ws_plain) {
            return;
        }
        let enc = BodyPart::new("application / pkcs7-mime", self.body).with_encrypted(true);
        let _ = f(enc);
    }

    fn received_timestamp_utc(&self) -> Option<i64> {
        Some(self.now_utc)
    }

    fn spam_score(&self) -> Option<SpamScore> {
        self.spam
    }

    fn virus_status(&self) -> Option<VirusStatus> {
        self.virus
    }
}

const HARNESS_SCRIPT: &str = r#"
require [
    "fileinto", "copy", "subaddress", "relational", "variables",
    "ihave", "body", "spamtestplus", "virustest", "date", "index", "regex"
];
if allof (
    spamtest :percent :value "ge" :comparator "i;ascii-numeric" "50",
    virustest :value "eq" :comparator "i;ascii-numeric" "1"
) {
    fileinto :copy "Quarantine";
}
if address :user :contains "From" "alice" {
    set :lower "u" "${0}";
    if date :index 1 :zone "+0000" :value "ge" :comparator "i;ascii-numeric" "Date" "year" "2020" {
        fileinto "Dated";
    }
}
if currentdate :is "weekday" ["0", "6"] {
    keep;
}
if body :content ["text/plain", "application / pkcs7-mime", "image/*"] :contains "x" {
    fileinto :copy "ContentMatched";
}
if body :text :regex "[a-z]{2,8}" {
    fileinto :copy "Matched";
}
if ihave "nonexistent-extension" {
    unknown_future_command;
}
"#;

fuzz_target!(|data: &[u8]| {
    if data.len() < 12 {
        return;
    }

    let mode = data.first().copied().unwrap_or(0);
    let mut ts_bytes = [0_u8; 8];
    if let Some(slice) = data.get(1..9) {
        ts_bytes.copy_from_slice(slice);
    }
    let now_utc = i64::from_le_bytes(ts_bytes);
    let tz_signed = i8::from_le_bytes([data.get(9).copied().unwrap_or(0)]);
    let offset = i16::from(tz_signed).saturating_mul(12).clamp(-1439, 1439);
    let spam_val = data.get(10).copied().unwrap_or(0) % 11;
    let virus_val = data.get(11).copied().unwrap_or(0) % 6;

    let payload = data.get(12..).unwrap_or(&[]);
    let fifth = payload.len() / 5;
    let s0 = String::from_utf8_lossy(payload.get(..fifth).unwrap_or(&[]));
    let s1 = String::from_utf8_lossy(payload.get(fifth..fifth * 2).unwrap_or(&[]));
    let s2 = String::from_utf8_lossy(payload.get(fifth * 2..fifth * 3).unwrap_or(&[]));
    let s3 = String::from_utf8_lossy(payload.get(fifth * 3..fifth * 4).unwrap_or(&[]));
    let raw_body = payload.get(fifth * 4..).unwrap_or(&[]);
    let text_part = String::from_utf8_lossy(raw_body);

    let msg = FuzzMsg {
        subject: &s0,
        from_hdr: &s1,
        date_hdr: &s2,
        received_hdr: &s2,
        env_from: if (mode & 1) == 0 { Some("") } else { Some(&s1) },
        env_to: Some("user+tag@example.com"),
        body: raw_body,
        text_part: &text_part,
        content_type: if s3.is_empty() { "text / plain" } else { &s3 },
        spam: Some(SpamScore {
            value: spam_val,
            percent: Some(spam_val.saturating_mul(10)),
        }),
        virus: Some(VirusStatus { value: virus_val }),
        now_utc,
    };

    let policy = Policy::default();
    let compiler = Compiler::new(policy);
    let clock = EvalClock::utc(now_utc).with_local_offset_minutes(offset);
    let mut sink = VecActionSink::default();

    #[allow(clippy::collapsible_if)]
    if (mode & 2) == 0 {
        if let Ok(ast) = parse(HARNESS_SCRIPT, &ParseLimits::default()) {
            if let Ok(script) = compiler.compile(&ast) {
                let _ = script.run_at(&msg, &mut sink, clock);
            }
        }
    } else if let Ok(arbitrary) = core::str::from_utf8(payload) {
        if let Ok(ast) = parse(arbitrary, &ParseLimits::default()) {
            if let Ok(script) = compiler.compile(&ast) {
                let _ = script.run_at(&msg, &mut sink, clock);
            }
        }
    }
});
