// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Criterion benchmarks for `rfc5228_sieve` parse, compile, core evaluation,
//! non-backtracking `:matches`, and companion IETF extensions.

use core::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use rfc5228_sieve::{
    CompiledScript, Compiler, MessageView, ParseLimits, Policy, VecActionSink, parse,
};

struct BenchMessage<'a> {
    size: u64,
    from: Option<&'a str>,
    to: Option<&'a str>,
    headers: &'a [(&'a str, &'a str)],
    received_utc: Option<i64>,
}

impl MessageView for BenchMessage<'_> {
    fn size_bytes(&self) -> u64 {
        self.size
    }

    fn envelope_from(&self) -> Option<&str> {
        self.from
    }

    fn envelope_to(&self) -> Option<&str> {
        self.to
    }

    fn header_values(&self, name: &str, f: &mut dyn FnMut(&str) -> bool) {
        for (k, v) in self.headers {
            if k.eq_ignore_ascii_case(name) && !f(v) {
                break;
            }
        }
    }

    fn received_timestamp_utc(&self) -> Option<i64> {
        self.received_utc
    }
}

fn compile_with_default_policy(source: &str) -> Option<CompiledScript> {
    let ast = parse(source, &ParseLimits::default()).ok()?;
    Compiler::new(Policy::default()).compile(&ast).ok()
}

fn bench_parse_and_compile(c: &mut Criterion) {
    let script_src = r#"
        require ["fileinto", "envelope", "comparator-i;ascii-numeric"];
        if allof (
            size :under 10M,
            envelope :domain :is "from" "alerts.example.com",
            header :contains "Subject" ["urgent", "outage", "incident"]
        ) {
            fileinto "Ops/Alerts";
            stop;
        } elsif address :localpart :is ["To", "Cc"] "security" {
            fileinto "Security";
        } else {
            keep;
        }
    "#;

    c.bench_function("parse_and_compile_core", |b| {
        b.iter(|| {
            let ast = parse(black_box(script_src), &ParseLimits::default());
            if let Ok(parsed) = ast {
                let compiled = Compiler::new(Policy::default()).compile(&parsed);
                let _ = black_box(compiled);
            }
        });
    });
}

fn bench_core_eval(c: &mut Criterion) {
    let script_src = r#"
        require ["fileinto", "envelope"];
        if allof (
            size :under 5M,
            envelope :is "from" "mailer@alerts.example.com",
            address :domain :is ["To", "Cc"] "example.org",
            header :contains "Subject" ["alert", "notice", "report"]
        ) {
            fileinto "Reports";
        }
    "#;
    let Some(script) = compile_with_default_policy(script_src) else {
        return;
    };

    let headers = [
        ("From", "Monitoring <mailer@alerts.example.com>"),
        ("To", "Ops Team <ops@example.org>, Backup <bk@example.net>"),
        ("Subject", "Daily status report: all nodes nominal"),
        ("X-Mailer", "CleanMail 2.0"),
    ];
    let msg = BenchMessage {
        size: 16_384,
        from: Some("mailer@alerts.example.com"),
        to: Some("ops@example.org"),
        headers: &headers,
        received_utc: Some(1_735_689_600),
    };
    let mut sink = VecActionSink::default();

    c.bench_function("core_eval_throughput", |b| {
        b.iter(|| {
            sink.actions.clear();
            let res = script.run(black_box(&msg), &mut sink);
            let _ = black_box(res);
        });
    });
}

fn bench_matches_glob(c: &mut Criterion) {
    let normal_src = r#"
        require "fileinto";
        if header :matches "Subject" "*alert*urgent*" {
            fileinto "Urgent";
        }
    "#;
    let Some(normal_script) = compile_with_default_policy(normal_src) else {
        return;
    };
    let normal_headers = [(
        "Subject",
        "Production alert: urgent disk threshold reached on db-01",
    )];
    let normal_msg = BenchMessage {
        size: 1024,
        from: Some("mon@example.com"),
        to: Some("oncall@example.com"),
        headers: &normal_headers,
        received_utc: None,
    };

    let adv_src = r#"
        require "fileinto";
        if header :matches "Subject" "*a*a*a*a*a*a*b" {
            fileinto "Matched";
        }
    "#;
    let Some(adv_script) = compile_with_default_policy(adv_src) else {
        return;
    };
    let adv_subject = format!("{}c", "a".repeat(4096));
    let adv_headers = [("Subject", adv_subject.as_str())];
    let adv_msg = BenchMessage {
        size: 8192,
        from: Some("attacker@example.com"),
        to: Some("victim@example.com"),
        headers: &adv_headers,
        received_utc: None,
    };

    let mut sink = VecActionSink::default();

    c.bench_function("matches_normal_glob", |b| {
        b.iter(|| {
            sink.actions.clear();
            let res = normal_script.run(black_box(&normal_msg), &mut sink);
            let _ = black_box(res);
        });
    });

    c.bench_function("matches_adversarial_4k_non_backtracking", |b| {
        b.iter(|| {
            sink.actions.clear();
            let res = adv_script.run(black_box(&adv_msg), &mut sink);
            let _ = black_box(res);
        });
    });
}

#[cfg(feature = "ext-regex")]
fn bench_ext_regex(c: &mut Criterion) {
    let src = r#"
        require ["regex", "fileinto"];
        if header :regex "Subject" "^\\[(PROD|STAGE)\\] incident #[0-9]{4,8}: .+$" {
            fileinto "Incidents";
        }
    "#;
    let Some(script) = compile_with_default_policy(src) else {
        return;
    };
    let headers = [(
        "Subject",
        "[PROD] incident #123456: elevated latency in eu-west",
    )];
    let msg = BenchMessage {
        size: 2048,
        from: Some("pager@example.com"),
        to: Some("sre@example.com"),
        headers: &headers,
        received_utc: None,
    };
    let mut sink = VecActionSink::default();

    c.bench_function("ext_regex_eval", |b| {
        b.iter(|| {
            sink.actions.clear();
            let res = script.run(black_box(&msg), &mut sink);
            let _ = black_box(res);
        });
    });
}

#[cfg(feature = "ext-variables")]
fn bench_ext_variables(c: &mut Criterion) {
    let src = r#"
        require ["variables", "fileinto"];
        if header :matches "Subject" "[*] *" {
            set :lower :upperfirst "tag" "${1}";
            set "target" "Queues/${tag}";
            fileinto "${target}";
        }
    "#;
    let Some(script) = compile_with_default_policy(src) else {
        return;
    };
    let headers = [("Subject", "[BILLING] Invoice discrepancy for account 42")];
    let msg = BenchMessage {
        size: 2048,
        from: Some("billing@example.com"),
        to: Some("support@example.com"),
        headers: &headers,
        received_utc: None,
    };
    let mut sink = VecActionSink::default();

    c.bench_function("ext_variables_capture_and_expand", |b| {
        b.iter(|| {
            sink.actions.clear();
            let res = script.run(black_box(&msg), &mut sink);
            let _ = black_box(res);
        });
    });
}

#[cfg(all(feature = "ext-date", feature = "ext-relational"))]
fn bench_ext_date(c: &mut Criterion) {
    use rfc5228_sieve::EvalClock;
    let src = r#"
        require ["date", "relational", "fileinto"];
        if allof (
            date :zone "+0000" :value "ge" "Date" "hour" "09",
            currentdate :zone "+0000" :is "weekday" "2"
        ) {
            fileinto "TuesdayBusinessHours";
        }
    "#;
    let Some(script) = compile_with_default_policy(src) else {
        return;
    };
    let headers = [("Date", "Tue, 12 Dec 2026 10:15:30 +0000 (UTC)")];
    let msg = BenchMessage {
        size: 1024,
        from: Some("sender@example.com"),
        to: Some("user@example.com"),
        headers: &headers,
        received_utc: Some(1_797_070_530),
    };
    let clock = EvalClock::utc(1_797_070_530);
    let mut sink = VecActionSink::default();

    c.bench_function("ext_date_and_currentdate_eval", |b| {
        b.iter(|| {
            sink.actions.clear();
            let res = script.run_at(black_box(&msg), &mut sink, clock);
            let _ = black_box(res);
        });
    });
}

fn bench_extensions(c: &mut Criterion) {
    #[cfg(feature = "ext-regex")]
    bench_ext_regex(c);
    #[cfg(feature = "ext-variables")]
    bench_ext_variables(c);
    #[cfg(all(feature = "ext-date", feature = "ext-relational"))]
    bench_ext_date(c);
    let _ = c;
}

criterion_group!(
    benches,
    bench_parse_and_compile,
    bench_core_eval,
    bench_matches_glob,
    bench_extensions
);
criterion_main!(benches);
