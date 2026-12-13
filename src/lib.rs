// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Standalone implementation of the RFC 5228 Sieve email filtering language
//! and companion IETF extensions.
//!
//! # Architecture & Guarantees
//! - `#![forbid(unsafe_code)]` and zero panics on untrusted script or message input.
//! - Zero network, filesystem, process, or cryptographic I/O inside the crate.
//! - Immutable `Send + Sync` compiled scripts with bounded evaluation budgets and
//!   redacted runtime diagnostics.
//! - Zero external runtime dependencies when compiled with `--no-default-features` or
//!   `--no-default-features --features ext-zero-dep`.
//!
//! # Quick Start
//! ```rust
//! use rfc5228_sieve::{
//!     parse, Compiler, MessageView, OwnedAction, ParseLimits, Policy, VecActionSink,
//! };
//!
//! struct SimpleMsg<'a>(&'a [(&'a str, &'a str)], u64);
//!
//! impl MessageView for SimpleMsg<'_> {
//!     fn size_bytes(&self) -> u64 {
//!         self.1
//!     }
//!     fn envelope_from(&self) -> Option<&str> {
//!         Some("sender@example.com")
//!     }
//!     fn envelope_to(&self) -> Option<&str> {
//!         Some("user@example.com")
//!     }
//!     fn header_values(&self, name: &str, f: &mut dyn FnMut(&str) -> bool) {
//!         for (k, v) in self.0 {
//!             if k.eq_ignore_ascii_case(name) && !f(v) {
//!                 break;
//!             }
//!         }
//!     }
//! }
//!
//! let ast = parse(
//!     r#"require "fileinto"; if header :is "Subject" "Alert" { fileinto "Alerts"; }"#,
//!     &ParseLimits::default(),
//! )?;
//! let script = Compiler::new(Policy::default()).compile(&ast)?;
//! let mut sink = VecActionSink::default();
//! let outcome = script.run(&SimpleMsg(&[("Subject", "Alert")], 512), &mut sink)?;
//! assert!(!outcome.implicit_keep);
//! assert!(matches!(
//!     sink.actions.as_slice(),
//!     [OwnedAction::FileInto { mailbox, copy: false }] if mailbox == "Alerts"
//! ));
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

mod address;
pub mod ast;
mod comparator;
mod compiler;
mod error;
mod ext;
mod interp;
mod lexer;
mod parser;
mod policy;
mod span;
mod traits;

pub use crate::compiler::{CompiledScript, Compiler};
pub use crate::error::{
    CompileError, CompileErrorKind, CompileSourceError, LexError, LexErrorKind, ParseError,
    ParseErrorKind, RuntimeError, RuntimeErrorKind,
};
pub use crate::interp::{ExecutionMetrics, ExecutionOutcome};
pub use crate::parser::parse;
pub use crate::policy::{Capabilities, Limits, ParseLimits, Policy};
pub use crate::span::Span;
pub use crate::traits::{
    Action, ActionError, ActionSink, BodyPart, CustomAction, CustomArg, CustomTest, EvalClock,
    EvalContext, MessageView, OwnedAction, SpamScore, VecActionSink, VirusStatus,
};

#[cfg(doctest)]
#[doc = include_str!("../README.md")]
mod readme_doctest {}
