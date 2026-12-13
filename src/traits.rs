// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Host integration traits and data models for embedding `rfc5228_sieve`.

use core::fmt;

use crate::ast;

/// Deterministic clock snapshot passed to [`CompiledScript::run_at`](crate::CompiledScript::run_at)
/// for RFC 5260 `currentdate`.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EvalClock {
    /// Seconds since Unix epoch (UTC).
    pub now_utc: i64,
    /// Host/user default local timezone offset in minutes from UTC (`-1439..=1439`), used when
    /// `currentdate` or `date` omits `:zone` and `:originalzone`. Defaults to `0` (`+0000`).
    pub local_offset_minutes: i16,
}

impl EvalClock {
    /// Creates a frozen UTC clock with `local_offset_minutes = 0`.
    #[must_use]
    pub fn utc(now_utc: i64) -> Self {
        Self {
            now_utc,
            local_offset_minutes: 0,
        }
    }

    /// Sets the local timezone offset in minutes (clamped to `-1439..=1439`).
    #[must_use]
    pub fn with_local_offset_minutes(mut self, minutes: i16) -> Self {
        self.local_offset_minutes = minutes.clamp(-1439, 1439);
        self
    }
}

/// Read-only view of an email message supplied by the embedding host.
pub trait MessageView {
    /// Total RFC 5322 message size in octets (used by the `size` test).
    fn size_bytes(&self) -> u64;

    /// SMTP `MAIL FROM` reverse-path address.
    ///
    /// Hosts **must** return `Some("")` for the SMTP null reverse-path (`MAIL FROM:<>`)
    /// so `if envelope :is "from" ""` matches bounces per RFC 5228 §5.4, and `None` only
    /// when envelope information is unavailable.
    fn envelope_from(&self) -> Option<&str>;

    /// SMTP `RCPT TO` forward-path address, if available.
    fn envelope_to(&self) -> Option<&str>;

    /// Invokes `f` with each header value matching `name` (ASCII case-insensitive) in top-to-bottom order.
    ///
    /// Returning `false` from `f` stops iteration early (supporting short-circuit matching).
    /// The engine automatically unfolds CRLF+WSP and trims leading/trailing ASCII whitespace per RFC 5228 §2.4.2.2,
    /// charging `Limits::max_steps` on every yielded value.
    fn header_values(&self, name: &str, f: &mut dyn FnMut(&str) -> bool);

    /// Raw un-decoded message body octets (used by `body :raw`). Defaults to empty.
    fn body_raw(&self) -> &[u8] {
        &[]
    }

    /// Invokes `f` for each MIME body part (used by `body :content` and `body :text`).
    ///
    /// Returning `false` from `f` stops iteration early. Defaults to no-op.
    fn body_parts(&self, _f: &mut dyn FnMut(BodyPart<'_>) -> bool) {}

    /// Message arrival/received timestamp as seconds since Unix epoch (UTC), if known.
    fn received_timestamp_utc(&self) -> Option<i64> {
        None
    }

    /// Current wall-clock timestamp as seconds since Unix epoch (UTC) for `currentdate`.
    ///
    /// Captured once at the start of `CompiledScript::run`. Defaults to `received_timestamp_utc()`.
    fn current_timestamp_utc(&self) -> Option<i64> {
        self.received_timestamp_utc()
    }

    /// Host/user default local timezone offset in minutes from UTC (`-1439..=1439`) for RFC 5260
    /// `date` / `currentdate` when neither `:zone` nor `:originalzone` is specified. Defaults to `0` (`+0000`).
    fn default_timezone_offset_minutes(&self) -> i16 {
        0
    }

    /// Host-supplied spam score for RFC 5235 `spamtest` / `spamtestplus`.
    fn spam_score(&self) -> Option<SpamScore> {
        None
    }

    /// Host-supplied virus scan status for RFC 5235 `virustest`.
    fn virus_status(&self) -> Option<VirusStatus> {
        None
    }

    /// Optional type-erased host metadata exposed to [`CustomTest`] and [`CustomAction`]
    /// via [`EvalContext::message`]. Defaults to `None`.
    fn extension(&self) -> Option<&dyn core::any::Any> {
        None
    }
}

impl<T: MessageView + ?Sized> MessageView for &T {
    fn size_bytes(&self) -> u64 {
        (**self).size_bytes()
    }

    fn envelope_from(&self) -> Option<&str> {
        (**self).envelope_from()
    }

    fn envelope_to(&self) -> Option<&str> {
        (**self).envelope_to()
    }

    fn header_values(&self, name: &str, f: &mut dyn FnMut(&str) -> bool) {
        (**self).header_values(name, f);
    }

    fn body_raw(&self) -> &[u8] {
        (**self).body_raw()
    }

    fn body_parts(&self, f: &mut dyn FnMut(BodyPart<'_>) -> bool) {
        (**self).body_parts(f);
    }

    fn received_timestamp_utc(&self) -> Option<i64> {
        (**self).received_timestamp_utc()
    }

    fn current_timestamp_utc(&self) -> Option<i64> {
        (**self).current_timestamp_utc()
    }

    fn default_timezone_offset_minutes(&self) -> i16 {
        (**self).default_timezone_offset_minutes()
    }

    fn spam_score(&self) -> Option<SpamScore> {
        (**self).spam_score()
    }

    fn virus_status(&self) -> Option<VirusStatus> {
        (**self).virus_status()
    }

    fn extension(&self) -> Option<&dyn core::any::Any> {
        (**self).extension()
    }
}

/// A decoded MIME body part exposed to RFC 5173 `body` tests.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BodyPart<'a> {
    /// Normalized MIME `type/subtype` (e.g., `"text/plain"`, `"application/pkcs7-mime"`).
    pub content_type: &'a str,
    /// Decoded part octets (empty or raw ciphertext if encrypted).
    pub raw: &'a [u8],
    /// Plain-text UTF-8 representation for `body :text`, or `None` for non-text / encrypted parts.
    pub text: Option<&'a str>,
    /// `true` when the part is encrypted/opaque (e.g., S/MIME, PGP/MIME, PQC-CMS); skipped by `:text`.
    pub is_encrypted: bool,
}

impl<'a> BodyPart<'a> {
    /// Constructs a non-encrypted `BodyPart` with `text: None`.
    #[must_use]
    pub fn new(content_type: &'a str, raw: &'a [u8]) -> Self {
        Self {
            content_type,
            raw,
            text: None,
            is_encrypted: false,
        }
    }

    /// Sets plain-text representation for `body :text` (ignored when `is_encrypted` is `true`).
    #[must_use]
    pub fn with_text(mut self, text: Option<&'a str>) -> Self {
        self.text = if self.is_encrypted { None } else { text };
        self
    }

    /// Marks this MIME part as encrypted/opaque (automatically clearing `text` if `true`).
    #[must_use]
    pub fn with_encrypted(mut self, encrypted: bool) -> Self {
        self.is_encrypted = encrypted;
        if encrypted {
            self.text = None;
        }
        self
    }

    /// Returns `true` if this MIME part is encrypted or carries an opaque encrypted content type
    /// (`application/pkcs7-mime`, `application/x-pkcs7-mime`, `multipart/encrypted`,
    /// `application/pgp-encrypted`, or `application/cms`).
    #[must_use]
    pub fn is_opaque_encrypted(&self) -> bool {
        if self.is_encrypted {
            return true;
        }
        let Some((ty, sub)) = parse_mime_type_subtype(self.content_type) else {
            return false;
        };
        is_opaque_encrypted_mime_parts(ty, sub)
    }
}

/// Maximum combined `type/subtype` byte length per RFC 6838 §4.2.
pub(crate) const MAX_MIME_TYPE_BYTES: usize = 255;

/// Maximum nested RFC 5322 comment depth (`(...)`) permitted in `Content-Type`.
pub(crate) const MAX_MIME_COMMENT_DEPTH: usize = 16;

/// Maximum bytes scanned before the first `;` parameter delimiter in `Content-Type`.
pub(crate) const MAX_MIME_PREFIX_SCAN_BYTES: usize = 1024;

/// Returns `true` when normalized MIME `(ty, sub)` identifies an encrypted or opaque
/// cryptographic MIME part (`application/pkcs7-mime`, `application/x-pkcs7-mime`,
/// `application/pgp-encrypted`, `application/cms`, or `multipart/encrypted`).
#[must_use]
pub(crate) fn is_opaque_encrypted_mime_parts(ty: &str, sub: &str) -> bool {
    (ty.eq_ignore_ascii_case("application")
        && (sub.eq_ignore_ascii_case("pkcs7-mime")
            || sub.eq_ignore_ascii_case("x-pkcs7-mime")
            || sub.eq_ignore_ascii_case("pgp-encrypted")
            || sub.eq_ignore_ascii_case("cms")))
        || (ty.eq_ignore_ascii_case("multipart") && sub.eq_ignore_ascii_case("encrypted"))
}

/// Parses a MIME `type/subtype` header value per RFC 2045 §5.1 / RFC 6838 §4.2.
///
/// Strips `;...` parameters and bounded RFC 5322 comments `(...)` with RFC 5322 WSP
/// (`' ' | '\t' | '\r' | '\n'`) only, splits on `/`, and enforces the 255-byte
/// `type/subtype`, 1024-byte prefix scan, and depth-16 comment limits.
#[must_use]
pub(crate) fn parse_mime_type_subtype(raw: &str) -> Option<(&str, &str)> {
    let bytes = raw.as_bytes();
    let mut pos = 0_usize;

    skip_mime_cfws(bytes, &mut pos)?;
    let ty_start = pos;
    while let Some(&b) = bytes.get(pos) {
        if pos >= MAX_MIME_PREFIX_SCAN_BYTES {
            return None;
        }
        if is_mime_token_byte(b) {
            pos = pos.saturating_add(1);
        } else {
            break;
        }
    }
    if pos == ty_start {
        return None;
    }
    let ty = raw.get(ty_start..pos)?;

    skip_mime_cfws(bytes, &mut pos)?;
    if bytes.get(pos).copied() != Some(b'/') {
        return None;
    }
    pos = pos.saturating_add(1);

    skip_mime_cfws(bytes, &mut pos)?;
    let sub_start = pos;
    while let Some(&b) = bytes.get(pos) {
        if pos >= MAX_MIME_PREFIX_SCAN_BYTES {
            return None;
        }
        if is_mime_token_byte(b) {
            pos = pos.saturating_add(1);
        } else {
            break;
        }
    }
    if pos == sub_start {
        return None;
    }
    let sub = raw.get(sub_start..pos)?;

    skip_mime_cfws(bytes, &mut pos)?;
    match bytes.get(pos).copied() {
        None | Some(b';') => {}
        Some(_) => return None,
    }

    let combined_len = ty.len().saturating_add(1).saturating_add(sub.len());
    if combined_len > MAX_MIME_TYPE_BYTES {
        return None;
    }
    Some((ty, sub))
}

fn skip_mime_cfws(bytes: &[u8], pos: &mut usize) -> Option<()> {
    loop {
        while let Some(&b) = bytes.get(*pos) {
            if *pos >= MAX_MIME_PREFIX_SCAN_BYTES {
                return None;
            }
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                *pos = pos.saturating_add(1);
            } else {
                break;
            }
        }
        if bytes.get(*pos).copied() != Some(b'(') {
            return Some(());
        }
        if *pos >= MAX_MIME_PREFIX_SCAN_BYTES {
            return None;
        }
        *pos = pos.saturating_add(1);
        let mut depth = 1_usize;
        while depth > 0 {
            if *pos >= MAX_MIME_PREFIX_SCAN_BYTES {
                return None;
            }
            let b = bytes.get(*pos).copied()?;
            *pos = pos.saturating_add(1);
            match b {
                b'\\' => {
                    if *pos >= MAX_MIME_PREFIX_SCAN_BYTES {
                        return None;
                    }
                    let _ = bytes.get(*pos).copied()?;
                    *pos = pos.saturating_add(1);
                }
                b'(' => {
                    depth = depth.saturating_add(1);
                    if depth > MAX_MIME_COMMENT_DEPTH {
                        return None;
                    }
                }
                b')' => {
                    depth = depth.saturating_sub(1);
                }
                _ => {}
            }
        }
    }
}

const fn is_mime_token_byte(b: u8) -> bool {
    b.is_ascii_graphic()
        && !matches!(
            b,
            b'(' | b')'
                | b'<'
                | b'>'
                | b'@'
                | b','
                | b';'
                | b':'
                | b'\\'
                | b'"'
                | b'/'
                | b'['
                | b']'
                | b'?'
                | b'='
        )
}

/// Host-supplied spam classification (RFC 5235).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SpamScore {
    /// Integer spam value (`0` = not tested, `1`..=`10` = clean to definite spam).
    pub value: u8,
    /// Optional `:percent` value (`0`..=`100`) for `spamtestplus`.
    pub percent: Option<u8>,
}

/// Host-supplied virus classification (RFC 5235).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct VirusStatus {
    /// Integer virus value (`0` = not tested, `1` = clean, `2`..=`5` = infection severity).
    pub value: u8,
}

/// Delivery or control action emitted during script execution.
///
/// # Security Warning (`Debug`)
/// `Action`'s `Debug` output may contain mailbox names, redirect addresses, or interpolated
/// custom arguments originating from message headers. Do **not** log `{action:?}` verbatim
/// in production host telemetry.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action<'a> {
    /// Keep the message in the default mailbox (`implicit = true` when triggered by implicit keep).
    Keep {
        /// `true` if emitted automatically by RFC 5228 §2.10.2 implicit keep.
        implicit: bool,
    },
    /// Silently discard the message.
    Discard,
    /// Deliver to the named mailbox (`copy = true` when `:copy` is specified).
    FileInto {
        /// Target mailbox name.
        mailbox: &'a str,
        /// Whether `:copy` preserved implicit keep.
        copy: bool,
    },
    /// Forward to the target address (`copy = true` when `:copy` is specified).
    Redirect {
        /// Destination email address.
        address: &'a str,
        /// Whether `:copy` preserved implicit keep.
        copy: bool,
    },
    /// Host-registered custom action invocation.
    Custom {
        /// Normalized lowercase custom action name.
        name: &'a str,
        /// Evaluated arguments passed to the custom action.
        args: &'a [CustomArg],
    },
}

impl Action<'_> {
    /// Converts borrowed slices into an [`OwnedAction`] for transactional buffering.
    #[must_use]
    pub fn to_owned(&self) -> OwnedAction {
        match *self {
            Self::Keep { implicit } => OwnedAction::Keep { implicit },
            Self::Discard => OwnedAction::Discard,
            Self::FileInto { mailbox, copy } => OwnedAction::FileInto {
                mailbox: mailbox.to_owned(),
                copy,
            },
            Self::Redirect { address, copy } => OwnedAction::Redirect {
                address: address.to_owned(),
                copy,
            },
            Self::Custom { name, args } => OwnedAction::Custom {
                name: name.to_owned(),
                args: args.to_vec(),
            },
        }
    }
}

/// Owned counterpart of [`Action`] for staging actions until `CompiledScript::run` returns `Ok(_)`.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnedAction {
    /// Keep the message in the default mailbox.
    Keep {
        /// `true` if triggered by implicit keep.
        implicit: bool,
    },
    /// Silently discard the message.
    Discard,
    /// Deliver to the named mailbox.
    FileInto {
        /// Target mailbox name.
        mailbox: String,
        /// Whether `:copy` preserved implicit keep.
        copy: bool,
    },
    /// Forward to the target address.
    Redirect {
        /// Destination email address.
        address: String,
        /// Whether `:copy` preserved implicit keep.
        copy: bool,
    },
    /// Host-registered custom action invocation.
    Custom {
        /// Normalized lowercase custom action name.
        name: String,
        /// Evaluated arguments passed to the custom action.
        args: Vec<CustomArg>,
    },
}

#[cfg(feature = "zeroize")]
impl Drop for OwnedAction {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        match self {
            Self::Keep { .. } | Self::Discard => {}
            Self::FileInto { mailbox, .. } => mailbox.zeroize(),
            Self::Redirect { address, .. } => address.zeroize(),
            Self::Custom { name, args } => {
                name.zeroize();
                args.clear();
            }
        }
    }
}

/// Host-returned rejection for an [`ActionSink::emit`] or custom extension failure (redacted).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ActionError {
    /// Static machine-readable reason code (never include message content).
    pub code: &'static str,
}

impl ActionError {
    /// Constructs an [`ActionError`] from a static reason code.
    #[must_use]
    pub const fn new(code: &'static str) -> Self {
        Self { code }
    }
}

impl fmt::Display for ActionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "action error: {}", self.code)
    }
}

impl core::error::Error for ActionError {}

/// Receives typed actions produced by [`CompiledScript::run`](crate::CompiledScript::run).
///
/// # Transactional Semantics (RFC 5228 §2.10.6)
/// Hosts **should** buffer emitted actions in memory (e.g., via [`VecActionSink`]) and commit
/// them only after `run()` returns `Ok(outcome)`. On `Err(RuntimeError)`, discard the staged
/// buffer and apply fallback implicit keep.
pub trait ActionSink {
    /// Handles a single emitted Sieve action, returning `Err(ActionError)` to abort execution.
    fn emit(&mut self, action: Action<'_>) -> Result<(), ActionError>;
}

impl<T: ActionSink + ?Sized> ActionSink for &mut T {
    fn emit(&mut self, action: Action<'_>) -> Result<(), ActionError> {
        (**self).emit(action)
    }
}

/// Built-in buffering [`ActionSink`] storing [`OwnedAction`]s for transactional commit.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct VecActionSink {
    /// Staged actions in emission order.
    pub actions: Vec<OwnedAction>,
}

impl ActionSink for VecActionSink {
    fn emit(&mut self, action: Action<'_>) -> Result<(), ActionError> {
        self.actions.push(action.to_owned());
        Ok(())
    }
}

/// Evaluated argument passed to [`CustomTest`] or [`CustomAction`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CustomArg {
    /// `:tag` name (without leading colon).
    Tag(String),
    /// Expanded string value.
    String(String),
    /// Expanded list of string values.
    StringList(Vec<String>),
    /// Checked integer value.
    Number(u64),
}

#[cfg(feature = "zeroize")]
impl Drop for CustomArg {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        match self {
            Self::Tag(s) | Self::String(s) => s.zeroize(),
            Self::StringList(items) => items.zeroize(),
            Self::Number(_) => {}
        }
    }
}

/// Read-only runtime context exposed to custom host extensions.
#[non_exhaustive]
pub struct EvalContext<'a> {
    /// Host message view.
    pub message: &'a dyn MessageView,
    /// Frozen evaluation clock snapshot if available.
    pub clock: Option<EvalClock>,
}

impl<'a> EvalContext<'a> {
    pub(crate) fn new(message: &'a dyn MessageView, clock: Option<EvalClock>) -> Self {
        Self { message, clock }
    }
}

/// Host-defined Sieve test registered on [`Policy`](crate::Policy).
pub trait CustomTest: Send + Sync {
    /// ASCII case-insensitive test identifier.
    fn name(&self) -> &str;
    /// Validates arguments at compile time; the compiler attaches the call-site [`Span`](crate::Span).
    fn validate(&self, args: &[ast::Argument]) -> Result<(), ActionError>;
    /// Evaluates the test at runtime; the interpreter attaches the call-site [`Span`](crate::Span) on error.
    fn evaluate(&self, ctx: &EvalContext<'_>, args: &[CustomArg]) -> Result<bool, ActionError>;
}

/// Host-defined Sieve action registered on [`Policy`](crate::Policy).
pub trait CustomAction: Send + Sync {
    /// ASCII case-insensitive action identifier.
    fn name(&self) -> &str;
    /// Whether executing this action with `args` cancels RFC 5228 implicit keep.
    fn cancels_implicit_keep(&self, args: &[CustomArg]) -> bool;
    /// Validates arguments at compile time; the compiler attaches the call-site [`Span`](crate::Span).
    fn validate(&self, args: &[ast::Argument]) -> Result<(), ActionError>;
    /// Executes the action through an interpreter-metered [`ActionSink`] wrapper enforcing
    /// `Limits::max_actions` and `implicit_keep` invariants.
    fn execute(
        &self,
        ctx: &EvalContext<'_>,
        args: &[CustomArg],
        sink: &mut dyn ActionSink,
    ) -> Result<(), ActionError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opaque_encrypted_normalizes_whitespace_and_comments() {
        for opaque in [
            "application/pkcs7-mime",
            "application / pkcs7-mime",
            "application/\tcms",
            "multipart / encrypted",
            "application/pkcs7-mime (smime)",
            " (outer (nested)) application (a) / (b) x-pkcs7-mime (c) ; smime-type=enveloped-data",
            "application/(semi;in;comment)pgp-encrypted; version=1",
        ] {
            assert!(
                BodyPart::new(opaque, b"").is_opaque_encrypted(),
                "expected opaque encrypted for {opaque:?}"
            );
        }

        let depth_17 = format!("{}{}application/cms", "(".repeat(17), ")".repeat(17));
        let depth_16 = format!("{}{}application/cms", "(".repeat(16), ")".repeat(16));
        let padded_1024 = format!("{}application/pkcs7-mime", " ".repeat(1024));
        assert!(BodyPart::new(&depth_16, b"").is_opaque_encrypted());
        for non_opaque in [
            "text/plain",
            "app lication/cms",
            "application/cms extra",
            "application/cms/extra",
            "application/pkcs7-mime (unclosed",
            "\x0Capplication/pkcs7-mime",
            "application/\x0Cpkcs7-mime",
            depth_17.as_str(),
            padded_1024.as_str(),
        ] {
            assert!(
                !BodyPart::new(non_opaque, b"").is_opaque_encrypted(),
                "expected non-opaque for {non_opaque:?}"
            );
        }

        // Long valid MIME subtype up to 255 combined bytes parses cleanly.
        let exact_255 = format!("text/{}", "a".repeat(250));
        assert!(parse_mime_type_subtype(&exact_255).is_some());
        let over_255 = format!("text/{}", "a".repeat(251));
        assert_eq!(parse_mime_type_subtype(&over_255), None);

        // Explicit flag always marks part opaque.
        assert!(
            BodyPart::new("text/plain", b"")
                .with_encrypted(true)
                .is_opaque_encrypted()
        );
    }

    #[cfg(feature = "zeroize")]
    #[test]
    fn zeroize_drop_runs_for_owned_action_and_custom_arg() {
        let mut sink = VecActionSink::default();
        sink.emit(Action::FileInto {
            mailbox: "SecretBox",
            copy: false,
        })
        .unwrap();
        sink.emit(Action::Redirect {
            address: "secret@example.com",
            copy: true,
        })
        .unwrap();
        let custom_args = vec![
            CustomArg::Tag("secret_tag".to_owned()),
            CustomArg::String("secret_val".to_owned()),
            CustomArg::StringList(vec!["s1".to_owned(), "s2".to_owned()]),
            CustomArg::Number(7),
        ];
        sink.emit(Action::Custom {
            name: "x_secret",
            args: &custom_args,
        })
        .unwrap();
        drop(custom_args);
        let moved = sink.actions;
        assert_eq!(moved.len(), 3);
        drop(moved);
    }
}
