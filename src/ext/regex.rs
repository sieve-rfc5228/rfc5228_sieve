// SPDX-License-Identifier: Apache-2.0 OR MIT

//! `draft-ietf-sieve-regex` extension helpers (`:regex` bounded NFA/DFA compilation and matching).

use std::borrow::Cow;
use std::ops::{Deref, DerefMut};

use regex::bytes::{Regex as BytesRegex, RegexBuilder as BytesRegexBuilder};
use regex::{Regex as Utf8Regex, RegexBuilder as Utf8RegexBuilder};

use crate::comparator::{ComparatorKind, MAX_MATCH_CAPTURES, SieveBytes, truncate_utf8_at_most};
use crate::error::{CompileErrorKind, RuntimeErrorKind};
use crate::policy::Limits;

/// Capability string for `draft-ietf-sieve-regex`.
pub(crate) const CAPABILITY_REGEX: &str = "regex";

/// Typed error returned when compiling or evaluating a `:regex` pattern.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum RegexError {
    /// Comparator does not support `:regex` (e.g., `i;ascii-numeric`).
    UnsupportedComparator,
    /// Pattern bytes were not valid UTF-8.
    InvalidUtf8,
    /// Pattern exceeded `Limits::max_regex_pattern_bytes`.
    PatternTooLarge,
    /// Compiled NFA/DFA exceeded `max_regex_compiled_bytes` or `max_regex_dfa_bytes`.
    CompiledTooLarge,
    /// Regular expression syntax error or disallowed inline mode flag (pattern details redacted).
    InvalidSyntax,
    /// Subject exceeded `max_header_match_bytes` or `max_body_match_bytes`.
    SubjectTooLarge,
}

impl RegexError {
    /// Maps a static compile-time regex error to [`CompileErrorKind`].
    #[must_use]
    pub(crate) const fn to_compile_error_kind(self) -> CompileErrorKind {
        match self {
            Self::UnsupportedComparator => CompileErrorKind::UnsupportedComparator,
            Self::InvalidUtf8 => CompileErrorKind::InvalidEncodedCharacter,
            Self::PatternTooLarge | Self::CompiledTooLarge => CompileErrorKind::RegexTooLarge,
            Self::InvalidSyntax => CompileErrorKind::InvalidRegex,
            Self::SubjectTooLarge => CompileErrorKind::InvalidArguments,
        }
    }

    /// Maps a runtime regex compilation or match error to redacted [`RuntimeErrorKind`].
    #[must_use]
    pub(crate) const fn to_runtime_error_kind(self) -> RuntimeErrorKind {
        match self {
            Self::PatternTooLarge | Self::CompiledTooLarge => RuntimeErrorKind::RegexTooLarge,
            Self::InvalidSyntax | Self::InvalidUtf8 | Self::UnsupportedComparator => {
                RuntimeErrorKind::InvalidRuntimeRegex
            }
            Self::SubjectTooLarge => RuntimeErrorKind::MatchSubjectTooLarge,
        }
    }
}

#[derive(Debug, Clone)]
enum CompiledRegexInner {
    Utf8(Utf8Regex),
    Bytes(BytesRegex),
}

/// Guard that scrubs a borrowed-or-owned lossy UTF-8 string on drop under `feature = "zeroize"`.
struct LossyGuard<'a>(Cow<'a, str>);

impl LossyGuard<'_> {
    fn as_str(&self) -> &str {
        self.0.as_ref()
    }
}

#[cfg(feature = "zeroize")]
impl Drop for LossyGuard<'_> {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        if let Cow::Owned(ref mut s) = self.0 {
            s.zeroize();
        }
    }
}

/// Guard that scrubs a temporary rewritten pattern or escape buffer on drop under `feature = "zeroize"`.
struct SecretBuffer(String);

impl SecretBuffer {
    fn new(s: String) -> Self {
        Self(s)
    }
}

impl Deref for SecretBuffer {
    type Target = String;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for SecretBuffer {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

#[cfg(feature = "zeroize")]
impl Drop for SecretBuffer {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.0.zeroize();
    }
}

/// Pre-compiled, immutable (`Send + Sync`) bounded regular expression for `:regex`.
///
/// - Under `ComparatorKind::AsciiCasemap`, uses UTF-8 scalar matching (`regex::Regex`) with
///   explicit ASCII-only case folding, allows safe non-capturing groups `(?:...)`, and rejects
///   inline `(?...)` mode flags so non-ASCII scalars are never Unicode-case-folded and `.`
///   matches a full Unicode scalar value.
/// - Under `ComparatorKind::Octet`, uses byte-oriented matching (`regex::bytes::Regex` with
///   `unicode(false)`), allows safe non-capturing groups `(?:...)`, and rejects inline `(?...)`
///   mode flags.
#[derive(Debug, Clone)]
pub(crate) struct CompiledRegex {
    inner: CompiledRegexInner,
}

impl CompiledRegex {
    /// Compiles a `:regex` pattern under `comparator`, enforcing `Limits` on pattern length,
    /// NFA/PikeVM size, and lazy DFA size.
    pub(crate) fn compile(
        pattern: &[u8],
        comparator: ComparatorKind,
        limits: &Limits,
    ) -> Result<Self, RegexError> {
        let pattern_str = core::str::from_utf8(pattern).map_err(|_| RegexError::InvalidUtf8)?;
        if pattern_str.len() > limits.max_regex_pattern_bytes {
            return Err(RegexError::PatternTooLarge);
        }

        match comparator {
            ComparatorKind::AsciiCasemap => {
                let folded = SecretBuffer::new(rewrite_ascii_casemap(pattern_str)?);
                let compiled = Utf8RegexBuilder::new(&folded)
                    .unicode(true)
                    .case_insensitive(false)
                    .size_limit(limits.max_regex_compiled_bytes)
                    .dfa_size_limit(limits.max_regex_dfa_bytes)
                    .build()
                    .map_err(|err| match err {
                        regex::Error::CompiledTooBig(_) => RegexError::CompiledTooLarge,
                        _ => RegexError::InvalidSyntax,
                    })?;
                Ok(Self {
                    inner: CompiledRegexInner::Utf8(compiled),
                })
            }
            ComparatorKind::Octet => {
                validate_octet_pattern(pattern_str)?;
                let compiled = BytesRegexBuilder::new(pattern_str)
                    .unicode(false)
                    .case_insensitive(false)
                    .size_limit(limits.max_regex_compiled_bytes)
                    .dfa_size_limit(limits.max_regex_dfa_bytes)
                    .build()
                    .map_err(|err| match err {
                        regex::Error::CompiledTooBig(_) => RegexError::CompiledTooLarge,
                        _ => RegexError::InvalidSyntax,
                    })?;
                Ok(Self {
                    inner: CompiledRegexInner::Bytes(compiled),
                })
            }
            ComparatorKind::AsciiNumeric => Err(RegexError::UnsupportedComparator),
        }
    }

    /// Evaluates the compiled regex against `subject`, failing closed if `subject` (or its
    /// lossy UTF-8 expansion under `i;ascii-casemap`) exceeds `max_subject_bytes`.
    ///
    /// When `capture` is `true` and the pattern matches, populates `${0}`..`${9}` in the returned vector
    /// (unmatched optional capture groups produce `""`), capping each capture at `max_capture_bytes`.
    pub(crate) fn eval(
        &self,
        subject: &[u8],
        max_subject_bytes: usize,
        max_capture_bytes: usize,
        capture: bool,
    ) -> Result<Option<Vec<String>>, RegexError> {
        if subject.len() > max_subject_bytes {
            return Err(RegexError::SubjectTooLarge);
        }

        match &self.inner {
            CompiledRegexInner::Utf8(re) => {
                let text = LossyGuard(String::from_utf8_lossy(subject));
                if text.as_str().len() > max_subject_bytes {
                    return Err(RegexError::SubjectTooLarge);
                }
                if !capture {
                    return Ok(if re.is_match(text.as_str()) {
                        Some(Vec::new())
                    } else {
                        None
                    });
                }
                Ok(extract_utf8_captures(re, text.as_str(), max_capture_bytes))
            }
            CompiledRegexInner::Bytes(re) => {
                if !capture {
                    return Ok(if re.is_match(subject) {
                        Some(Vec::new())
                    } else {
                        None
                    });
                }
                let Some(caps) = re.captures(subject) else {
                    return Ok(None);
                };
                let count = caps.len().min(MAX_MATCH_CAPTURES);
                let mut out = Vec::with_capacity(count);
                for idx in 0..count {
                    let text = match caps.get(idx) {
                        Some(m) => {
                            let lossy = LossyGuard(String::from_utf8_lossy(m.as_bytes()));
                            String::from(truncate_utf8_at_most(lossy.as_str(), max_capture_bytes))
                        }
                        None => String::new(),
                    };
                    out.push(text);
                }
                Ok(Some(out))
            }
        }
    }

    /// Evaluates the compiled regex against a pre-decoded UTF-8 `subject` for reuse across keys,
    /// enforcing `max_subject_bytes`, and when `capture` is `true`, capping each extracted capture
    /// at `max_capture_bytes` (returning `Ok(Some(Vec::new()))` on match when `capture` is `false`).
    pub(crate) fn eval_prepared_str(
        &self,
        subject: &str,
        max_subject_bytes: usize,
        max_capture_bytes: usize,
        capture: bool,
    ) -> Result<Option<Vec<SieveBytes>>, RegexError> {
        if subject.len() > max_subject_bytes {
            return Err(RegexError::SubjectTooLarge);
        }

        match &self.inner {
            CompiledRegexInner::Utf8(re) => {
                if !capture {
                    return Ok(re.is_match(subject).then(Vec::new));
                }
                let Some(caps) = extract_utf8_captures(re, subject, max_capture_bytes) else {
                    return Ok(None);
                };
                Ok(Some(caps.into_iter().map(SieveBytes::Utf8).collect()))
            }
            CompiledRegexInner::Bytes(re) => {
                if !capture {
                    return Ok(re.is_match(subject.as_bytes()).then(Vec::new));
                }
                let Some(caps) = re.captures(subject.as_bytes()) else {
                    return Ok(None);
                };
                let count = caps.len().min(MAX_MATCH_CAPTURES);
                let mut out = Vec::with_capacity(count);
                for idx in 0..count {
                    let sb = match caps.get(idx) {
                        Some(m) => {
                            let bytes = m.as_bytes();
                            if let Ok(s) = core::str::from_utf8(bytes) {
                                SieveBytes::Utf8(String::from(truncate_utf8_at_most(
                                    s,
                                    max_capture_bytes,
                                )))
                            } else {
                                let capped = bytes
                                    .get(..bytes.len().min(max_capture_bytes))
                                    .unwrap_or(&[]);
                                SieveBytes::from_vec(capped.to_vec())
                            }
                        }
                        None => SieveBytes::Utf8(String::new()),
                    };
                    out.push(sb);
                }
                Ok(Some(out))
            }
        }
    }
}

fn extract_utf8_captures(
    re: &Utf8Regex,
    text: &str,
    max_capture_bytes: usize,
) -> Option<Vec<String>> {
    let caps = re.captures(text)?;
    let count = caps.len().min(MAX_MATCH_CAPTURES);
    let mut out = Vec::with_capacity(count);
    for idx in 0..count {
        let s = match caps.get(idx) {
            Some(m) => String::from(truncate_utf8_at_most(m.as_str(), max_capture_bytes)),
            None => String::new(),
        };
        out.push(s);
    }
    Some(out)
}

const MAX_CHAR_CLASS_DEPTH: usize = 32;

/// Validates `pattern` for `i;octet`, allowing `(?:...)` and rejecting inline `(?...)` mode flags
/// in an escape- and character-class-aware pass.
fn validate_octet_pattern(pattern: &str) -> Result<(), RegexError> {
    let mut chars = pattern.chars().peekable();

    while let Some(ch) = chars.next() {
        match ch {
            '\\' => {
                if let Some(esc) = chars.next() {
                    skip_escape_payload(esc, &mut chars);
                }
            }
            '(' => {
                if chars.peek().copied() == Some('?') {
                    let _ = chars.next();
                    if chars.peek().copied() == Some(':') {
                        let _ = chars.next();
                    } else {
                        return Err(RegexError::InvalidSyntax);
                    }
                }
            }
            '[' => {
                skip_char_class(&mut chars, 0)?;
            }
            _ => {}
        }
    }

    Ok(())
}

fn skip_char_class(
    chars: &mut core::iter::Peekable<core::str::Chars<'_>>,
    depth: usize,
) -> Result<(), RegexError> {
    if depth > MAX_CHAR_CLASS_DEPTH {
        return Err(RegexError::InvalidSyntax);
    }

    if chars.peek().copied() == Some('^') {
        let _ = chars.next();
    }
    if chars.peek().copied() == Some(']') {
        let _ = chars.next();
    }

    let mut closed = false;
    while let Some(ch) = chars.next() {
        if ch == ']' {
            closed = true;
            break;
        }
        if ch == '[' {
            if chars.peek().copied() == Some(':') && try_consume_posix_class(chars).is_some() {
                continue;
            }
            skip_char_class(chars, depth.saturating_add(1))?;
            continue;
        }
        if matches!(ch, '&' | '-' | '~') && chars.peek().copied() == Some(ch) {
            let _ = chars.next();
            continue;
        }
        let mut first_raw = SecretBuffer::new(String::new());
        let _first = read_class_atom(ch, chars, &mut first_raw, false)?;
        if peek_range_dash(chars) {
            let _ = chars.next();
            let Some(second_ch) = chars.next() else {
                return Err(RegexError::InvalidSyntax);
            };
            let mut second_raw = SecretBuffer::new(String::new());
            let _second = read_class_atom(second_ch, chars, &mut second_raw, false)?;
        }
    }

    if !closed {
        return Err(RegexError::InvalidSyntax);
    }
    Ok(())
}

fn skip_escape_payload(esc: char, chars: &mut core::iter::Peekable<core::str::Chars<'_>>) {
    let mut discard = SecretBuffer::new(String::new());
    if parse_hex_escape(esc, chars, &mut discard).is_some() {
        return;
    }
    copy_escape_payload(esc, chars, &mut discard);
}

/// Rewrites `pattern` for `i;ascii-casemap` under UTF-8 `regex::Regex` (`unicode(true)`,
/// `case_insensitive(false)`), folding only ASCII letters `A..=Z` / `a..=z`, allowing
/// non-capturing `(?:...)` groups, and rejecting inline `(?...)` mode flags.
fn rewrite_ascii_casemap(pattern: &str) -> Result<String, RegexError> {
    let mut out = SecretBuffer::new(String::with_capacity(pattern.len()));
    let mut chars = pattern.chars().peekable();

    while let Some(ch) = chars.next() {
        match ch {
            '\\' => {
                if let Some(esc) = chars.next() {
                    if matches!(esc, 'p' | 'P') {
                        return Err(RegexError::InvalidSyntax);
                    }
                    let mut raw_buf = SecretBuffer::new(String::from("\\"));
                    raw_buf.push(esc);
                    if let Some(decoded) = parse_hex_escape(esc, &mut chars, &mut raw_buf) {
                        if decoded.is_ascii_alphabetic() {
                            out.push('[');
                            out.push(decoded.to_ascii_uppercase());
                            out.push(decoded.to_ascii_lowercase());
                            out.push(']');
                        } else {
                            out.push_str(&raw_buf);
                        }
                    } else {
                        copy_escape_payload(esc, &mut chars, &mut raw_buf);
                        out.push_str(&raw_buf);
                    }
                } else {
                    out.push('\\');
                }
            }
            '(' => {
                if chars.peek().copied() == Some('?') {
                    let _ = chars.next();
                    if chars.peek().copied() == Some(':') {
                        let _ = chars.next();
                        out.push_str("(?:");
                    } else {
                        return Err(RegexError::InvalidSyntax);
                    }
                } else {
                    out.push('(');
                }
            }
            '[' => {
                rewrite_char_class(&mut chars, &mut out, 0)?;
            }
            c if c.is_ascii_alphabetic() => {
                out.push('[');
                out.push(c.to_ascii_uppercase());
                out.push(c.to_ascii_lowercase());
                out.push(']');
            }
            other => {
                out.push(other);
            }
        }
    }

    Ok(core::mem::take(&mut *out))
}

fn parse_hex_escape(
    esc: char,
    chars: &mut core::iter::Peekable<core::str::Chars<'_>>,
    raw_buf: &mut String,
) -> Option<char> {
    let fixed_len = match esc {
        'x' => 2usize,
        'u' => 4usize,
        'U' => 8usize,
        _ => return None,
    };

    if chars.peek().copied() == Some('{') {
        if let Some(open) = chars.next() {
            raw_buf.push(open);
        }
        let mut val = 0u32;
        let mut digits = 0usize;
        let mut valid = true;
        let mut closed = false;
        for c in chars.by_ref() {
            raw_buf.push(c);
            if c == '}' {
                closed = true;
                break;
            }
            if let Some(d) = c.to_digit(16) {
                if val <= 0x10_FFFF {
                    val = (val << 4) | d;
                }
                digits = digits.saturating_add(1);
            } else {
                valid = false;
            }
        }
        if !closed || !valid || digits == 0 {
            return None;
        }
        return char::from_u32(val);
    }

    let mut val = 0u32;
    let mut digits = 0usize;
    for _ in 0..fixed_len {
        let c = chars.next()?;
        raw_buf.push(c);
        let d = c.to_digit(16)?;
        val = (val << 4) | d;
        digits = digits.saturating_add(1);
    }
    if digits != fixed_len {
        return None;
    }
    char::from_u32(val)
}

fn copy_escape_payload(
    esc: char,
    chars: &mut core::iter::Peekable<core::str::Chars<'_>>,
    out: &mut String,
) {
    match esc {
        'p' | 'P' => {
            if chars.peek().copied() == Some('{') {
                for c in chars.by_ref() {
                    out.push(c);
                    if c == '}' {
                        break;
                    }
                }
            } else if let Some(next_ch) = chars.next() {
                out.push(next_ch);
            }
        }
        'b' if chars.peek().copied() == Some('{') => {
            for c in chars.by_ref() {
                out.push(c);
                if c == '}' {
                    break;
                }
            }
        }
        _ => {}
    }
}

fn decode_single_escape(esc: char) -> Option<char> {
    match esc {
        'a' => Some('\x07'),
        'f' => Some('\x0c'),
        't' => Some('\t'),
        'n' => Some('\n'),
        'r' => Some('\r'),
        'v' => Some('\x0b'),
        c if c.is_ascii() && !c.is_ascii_alphanumeric() && c != '<' && c != '>' => Some(c),
        _ => None,
    }
}

fn try_consume_posix_class(
    chars: &mut core::iter::Peekable<core::str::Chars<'_>>,
) -> Option<(&'static str, bool)> {
    let mut look = chars.clone();
    if look.next() != Some(':') {
        return None;
    }
    let negated = if look.peek().copied() == Some('^') {
        let _ = look.next();
        true
    } else {
        false
    };
    let mut buf = [0u8; 6];
    let mut len = 0usize;
    while let Some(&c) = look.peek() {
        if c == ':' {
            break;
        }
        if !c.is_ascii_lowercase() || len >= buf.len() {
            return None;
        }
        if let Some(slot) = buf.get_mut(len) {
            *slot = c as u8;
        }
        len = len.saturating_add(1);
        let _ = look.next();
    }
    if look.next() != Some(':') || look.next() != Some(']') {
        return None;
    }
    let name = match buf.get(..len) {
        Some(b"alnum") => "alnum",
        Some(b"alpha") => "alpha",
        Some(b"ascii") => "ascii",
        Some(b"blank") => "blank",
        Some(b"cntrl") => "cntrl",
        Some(b"digit") => "digit",
        Some(b"graph") => "graph",
        Some(b"lower") => "lower",
        Some(b"print") => "print",
        Some(b"punct") => "punct",
        Some(b"space") => "space",
        Some(b"upper") => "upper",
        Some(b"word") => "word",
        Some(b"xdigit") => "xdigit",
        _ => return None,
    };
    *chars = look;
    Some((name, negated))
}

#[derive(Clone, Copy)]
enum ClassAtom {
    Lit(char),
    EscapedLit(char),
    Verbatim,
}

impl ClassAtom {
    const fn as_char(self) -> Option<char> {
        match self {
            Self::Lit(c) | Self::EscapedLit(c) => Some(c),
            Self::Verbatim => None,
        }
    }
}

fn peek_range_dash(chars: &core::iter::Peekable<core::str::Chars<'_>>) -> bool {
    let mut look = chars.clone();
    if look.next() != Some('-') {
        return false;
    }
    match look.next() {
        None | Some(']') | Some('-') => false,
        Some(_) => true,
    }
}

fn push_ascii_range(lo: char, hi: char, out: &mut String) {
    if lo == hi {
        out.push(lo);
    } else {
        out.push(lo);
        out.push('-');
        out.push(hi);
    }
}

fn emit_unfolded_range_endpoint(atom: ClassAtom, raw_buf: &str, out: &mut String) {
    match atom {
        ClassAtom::Lit(c) | ClassAtom::EscapedLit(c) => push_class_char(c, out),
        ClassAtom::Verbatim => out.push_str(raw_buf),
    }
}

fn rewrite_char_class(
    chars: &mut core::iter::Peekable<core::str::Chars<'_>>,
    out: &mut String,
    depth: usize,
) -> Result<(), RegexError> {
    if depth > MAX_CHAR_CLASS_DEPTH {
        return Err(RegexError::InvalidSyntax);
    }

    out.push('[');
    if chars.peek().copied() == Some('^') {
        if let Some(caret) = chars.next() {
            out.push(caret);
        }
    }
    if chars.peek().copied() == Some(']') {
        if let Some(rbracket) = chars.next() {
            out.push(rbracket);
        }
    }

    let mut closed = false;
    while let Some(ch) = chars.next() {
        if ch == ']' {
            out.push(']');
            closed = true;
            break;
        }

        if ch == '[' {
            if chars.peek().copied() == Some(':') {
                if let Some((name, negated)) = try_consume_posix_class(chars) {
                    match (negated, name) {
                        (false, "upper" | "lower") => out.push_str("A-Za-z"),
                        (true, "upper" | "lower") => out.push_str("[:^alpha:]"),
                        (false, other) => {
                            out.push_str("[:");
                            out.push_str(other);
                            out.push_str(":]");
                        }
                        (true, other) => {
                            out.push_str("[:^");
                            out.push_str(other);
                            out.push_str(":]");
                        }
                    }
                    continue;
                }
            }
            rewrite_char_class(chars, out, depth.saturating_add(1))?;
            continue;
        }

        if matches!(ch, '&' | '-' | '~') && chars.peek().copied() == Some(ch) {
            let _ = chars.next();
            out.push(ch);
            out.push(ch);
            continue;
        }

        let mut first_raw = SecretBuffer::new(String::new());
        let first = read_class_atom(ch, chars, &mut first_raw, true)?;
        if peek_range_dash(chars) {
            let _ = chars.next();
            let Some(second_ch) = chars.next() else {
                return Err(RegexError::InvalidSyntax);
            };
            let mut second_raw = SecretBuffer::new(String::new());
            let second = read_class_atom(second_ch, chars, &mut second_raw, true)?;
            match (first.as_char(), second.as_char()) {
                (Some(c1), Some(c2)) if c1 <= c2 => {
                    push_class_char(c1, out);
                    out.push('-');
                    push_class_char(c2, out);

                    let upper_lo = c1.max('A');
                    let upper_hi = c2.min('Z');
                    if upper_lo <= upper_hi {
                        push_ascii_range(
                            upper_lo.to_ascii_lowercase(),
                            upper_hi.to_ascii_lowercase(),
                            out,
                        );
                    }

                    let lower_lo = c1.max('a');
                    let lower_hi = c2.min('z');
                    if lower_lo <= lower_hi {
                        push_ascii_range(
                            lower_lo.to_ascii_uppercase(),
                            lower_hi.to_ascii_uppercase(),
                            out,
                        );
                    }
                }
                (Some(c1), Some(c2)) => {
                    push_class_char(c1, out);
                    out.push('-');
                    push_class_char(c2, out);
                }
                _ => {
                    emit_unfolded_range_endpoint(first, &first_raw, out);
                    out.push('-');
                    emit_unfolded_range_endpoint(second, &second_raw, out);
                }
            }
        } else {
            emit_single_class_atom(first, &first_raw, out);
        }
    }

    if !closed {
        return Err(RegexError::InvalidSyntax);
    }
    Ok(())
}

fn read_class_atom(
    ch: char,
    chars: &mut core::iter::Peekable<core::str::Chars<'_>>,
    raw_buf: &mut String,
    reject_unicode_props: bool,
) -> Result<ClassAtom, RegexError> {
    if ch == '\\' {
        raw_buf.push('\\');
        if let Some(esc) = chars.next() {
            if reject_unicode_props && matches!(esc, 'p' | 'P') {
                return Err(RegexError::InvalidSyntax);
            }
            raw_buf.push(esc);
            if let Some(decoded) = parse_hex_escape(esc, chars, raw_buf) {
                return Ok(ClassAtom::EscapedLit(decoded));
            }
            if let Some(decoded) = decode_single_escape(esc) {
                return Ok(ClassAtom::EscapedLit(decoded));
            }
            copy_escape_payload(esc, chars, raw_buf);
            return Ok(ClassAtom::Verbatim);
        }
        return Ok(ClassAtom::Verbatim);
    }
    Ok(ClassAtom::Lit(ch))
}

fn emit_single_class_atom(atom: ClassAtom, raw_buf: &str, out: &mut String) {
    match atom {
        ClassAtom::Lit(c) => {
            if c.is_ascii_alphabetic() {
                out.push(c.to_ascii_uppercase());
                out.push(c.to_ascii_lowercase());
            } else {
                push_class_char(c, out);
            }
        }
        ClassAtom::EscapedLit(c) => {
            if c.is_ascii_alphabetic() {
                out.push(c.to_ascii_uppercase());
                out.push(c.to_ascii_lowercase());
            } else {
                out.push_str(raw_buf);
            }
        }
        ClassAtom::Verbatim => out.push_str(raw_buf),
    }
}

fn push_class_char(ch: char, out: &mut String) {
    if matches!(ch, '\\' | '[' | ']' | '-' | '^' | '&' | '~') {
        out.push('\\');
    }
    out.push(ch);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiles_with_ascii_only_casemap_and_octet_modes() {
        let limits = Limits::default();

        let casemap_res =
            CompiledRegex::compile(b"^alert: ([a-z]+)$", ComparatorKind::AsciiCasemap, &limits);
        assert!(casemap_res.is_ok());
        if let Ok(re_casemap) = casemap_res {
            assert_eq!(
                re_casemap.eval(b"ALERT: Disk", 1024, 1024, true),
                Ok(Some(vec![
                    String::from("ALERT: Disk"),
                    String::from("Disk"),
                ]))
            );
        }

        // UTF-8 scalar `.` matches a single multi-byte Unicode character under i;ascii-casemap.
        let scalar_dot = CompiledRegex::compile(b"^a.c$", ComparatorKind::AsciiCasemap, &limits);
        assert!(scalar_dot.is_ok());
        if let Ok(re_dot) = scalar_dot {
            assert_eq!(
                re_dot.eval("A€C".as_bytes(), 1024, 1024, false),
                Ok(Some(Vec::new()))
            );
        }

        // Non-ASCII letters are NOT Unicode-case-folded under i;ascii-casemap.
        let non_ascii_res =
            CompiledRegex::compile("über".as_bytes(), ComparatorKind::AsciiCasemap, &limits);
        assert!(non_ascii_res.is_ok());
        if let Ok(re_non_ascii) = non_ascii_res {
            assert_eq!(
                re_non_ascii.eval("ÜBER".as_bytes(), 1024, 1024, false),
                Ok(None)
            );
            assert_eq!(
                re_non_ascii.eval("übER".as_bytes(), 1024, 1024, false),
                Ok(Some(Vec::new()))
            );
        }

        // Inline mode flags (?i) / (?u) are rejected under i;ascii-casemap.
        assert_eq!(
            CompiledRegex::compile(b"(?i)abc", ComparatorKind::AsciiCasemap, &limits).err(),
            Some(RegexError::InvalidSyntax)
        );
        assert_eq!(
            CompiledRegex::compile(b"(?-u)\\w+", ComparatorKind::AsciiCasemap, &limits).err(),
            Some(RegexError::InvalidSyntax)
        );

        let octet_res = CompiledRegex::compile(b"^Alert$", ComparatorKind::Octet, &limits);
        assert!(octet_res.is_ok());
        if let Ok(re_octet) = octet_res {
            assert_eq!(re_octet.eval(b"alert", 1024, 1024, false), Ok(None));
            assert_eq!(
                re_octet.eval(b"Alert", 1024, 1024, false),
                Ok(Some(Vec::new()))
            );
        }
    }

    #[test]
    fn enforces_pattern_compiled_subject_and_capture_limits() {
        let tiny_pattern_limit = Limits::default().with_max_regex_pattern_bytes(4);
        assert_eq!(
            CompiledRegex::compile(b"abcde", ComparatorKind::AsciiCasemap, &tiny_pattern_limit)
                .err(),
            Some(RegexError::PatternTooLarge)
        );

        let tiny_compiled_limit = Limits::default().with_max_regex_compiled_bytes(128);
        assert_eq!(
            CompiledRegex::compile(
                b"(foo|bar|baz|qux|quux){10,20}",
                ComparatorKind::AsciiCasemap,
                &tiny_compiled_limit
            )
            .err(),
            Some(RegexError::CompiledTooLarge)
        );

        let simple_res =
            CompiledRegex::compile(b"^(.*)$", ComparatorKind::AsciiCasemap, &Limits::default());
        assert!(simple_res.is_ok());
        if let Ok(re) = simple_res {
            assert_eq!(
                re.eval(b"aaaaaa", 5, 1024, false),
                Err(RegexError::SubjectTooLarge)
            );
            // Capture byte cap truncates along UTF-8 boundary.
            assert_eq!(
                re.eval("a€b".as_bytes(), 1024, 3, true),
                Ok(Some(vec![String::from("a"), String::from("a")]))
            );
        }
        assert_eq!(
            CompiledRegex::compile(b"123", ComparatorKind::AsciiNumeric, &Limits::default()).err(),
            Some(RegexError::UnsupportedComparator)
        );
        assert_eq!(
            RegexError::PatternTooLarge.to_compile_error_kind(),
            CompileErrorKind::RegexTooLarge
        );
        assert_eq!(
            RegexError::SubjectTooLarge.to_runtime_error_kind(),
            RuntimeErrorKind::MatchSubjectTooLarge
        );
    }

    #[test]
    fn non_capturing_groups_posix_nested_classes_and_hex_escapes_under_casemap() {
        let limits = Limits::default();

        // Non-capturing groups work and do not shift capture indices, while mode flags fail.
        let non_cap = CompiledRegex::compile(
            b"^(?:error|warn): ([0-9]+)$",
            ComparatorKind::AsciiCasemap,
            &limits,
        )
        .expect("non-capturing group compiles");
        assert_eq!(
            non_cap.eval(b"ERROR: 42", 1024, 1024, true),
            Ok(Some(vec![String::from("ERROR: 42"), String::from("42")]))
        );
        assert_eq!(
            non_cap.eval(b"Warn: 7", 1024, 1024, false),
            Ok(Some(Vec::new()))
        );
        assert_eq!(
            CompiledRegex::compile(
                b"^(?:a|(?:b|c))_([a-z]+)$",
                ComparatorKind::AsciiCasemap,
                &limits
            )
            .expect("nested non-capturing group")
            .eval(b"B_Ok", 1024, 1024, true),
            Ok(Some(vec![String::from("B_Ok"), String::from("Ok")]))
        );
        assert_eq!(
            CompiledRegex::compile(b"(?i:abc)", ComparatorKind::AsciiCasemap, &limits).err(),
            Some(RegexError::InvalidSyntax)
        );
        assert_eq!(
            CompiledRegex::compile(b"(?m)^abc$", ComparatorKind::AsciiCasemap, &limits).err(),
            Some(RegexError::InvalidSyntax)
        );

        // [:lower:] and [:upper:] remain strictly ASCII-only (never folding non-ASCII letters).
        let posix_lower =
            CompiledRegex::compile(b"^[[:lower:]]+$", ComparatorKind::AsciiCasemap, &limits)
                .expect("posix lower");
        assert_eq!(
            posix_lower.eval(b"AbC", 1024, 1024, false),
            Ok(Some(Vec::new()))
        );
        assert_eq!(
            posix_lower.eval("é".as_bytes(), 1024, 1024, false),
            Ok(None)
        );
        assert_eq!(
            posix_lower.eval("ſ".as_bytes(), 1024, 1024, false),
            Ok(None)
        );
        assert_eq!(
            posix_lower.eval("K".as_bytes(), 1024, 1024, false),
            Ok(None)
        );

        let posix_upper =
            CompiledRegex::compile(b"^[[:upper:]]+$", ComparatorKind::AsciiCasemap, &limits)
                .expect("posix upper");
        assert_eq!(
            posix_upper.eval(b"aBc", 1024, 1024, false),
            Ok(Some(Vec::new()))
        );
        assert_eq!(
            posix_upper.eval("Ü".as_bytes(), 1024, 1024, false),
            Ok(None)
        );

        // Negated POSIX classes [:^lower:] and [:^upper:] treat 'a' and 'A' identically.
        let neg_lower =
            CompiledRegex::compile(b"^[[:^lower:]]$", ComparatorKind::AsciiCasemap, &limits)
                .expect("negated posix lower");
        assert_eq!(neg_lower.eval(b"a", 1024, 1024, false), Ok(None));
        assert_eq!(neg_lower.eval(b"A", 1024, 1024, false), Ok(None));
        assert_eq!(
            neg_lower.eval(b"5", 1024, 1024, false),
            Ok(Some(Vec::new()))
        );
        assert_eq!(
            neg_lower.eval("Ü".as_bytes(), 1024, 1024, false),
            Ok(Some(Vec::new()))
        );

        let neg_upper =
            CompiledRegex::compile(b"^[[:^upper:]]$", ComparatorKind::AsciiCasemap, &limits)
                .expect("negated posix upper");
        assert_eq!(neg_upper.eval(b"a", 1024, 1024, false), Ok(None));
        assert_eq!(neg_upper.eval(b"A", 1024, 1024, false), Ok(None));

        let double_neg =
            CompiledRegex::compile(b"^[^[:^lower:]]$", ComparatorKind::AsciiCasemap, &limits)
                .expect("double negated posix lower");
        assert_eq!(
            double_neg.eval(b"a", 1024, 1024, false),
            Ok(Some(Vec::new()))
        );
        assert_eq!(
            double_neg.eval(b"A", 1024, 1024, false),
            Ok(Some(Vec::new()))
        );
        assert_eq!(double_neg.eval(b"1", 1024, 1024, false), Ok(None));

        // Nested character classes and set operators.
        let intersect =
            CompiledRegex::compile(b"^[a-z&&[^c]]+$", ComparatorKind::AsciiCasemap, &limits)
                .expect("class intersection");
        assert_eq!(
            intersect.eval(b"aBd", 1024, 1024, false),
            Ok(Some(Vec::new()))
        );
        assert_eq!(intersect.eval(b"abc", 1024, 1024, false), Ok(None));
        assert_eq!(intersect.eval(b"aBc", 1024, 1024, false), Ok(None));
        assert_eq!(intersect.eval(b"abC", 1024, 1024, false), Ok(None));

        let diff =
            CompiledRegex::compile(b"^[a-z--[aeiou]]+$", ComparatorKind::AsciiCasemap, &limits)
                .expect("class difference");
        assert_eq!(diff.eval(b"BcD", 1024, 1024, false), Ok(Some(Vec::new())));
        assert_eq!(diff.eval(b"bAd", 1024, 1024, false), Ok(None));

        let atom_diff =
            CompiledRegex::compile(b"^[a--[b]]$", ComparatorKind::AsciiCasemap, &limits)
                .expect("single-atom difference");
        assert_eq!(
            atom_diff.eval(b"A", 1024, 1024, false),
            Ok(Some(Vec::new()))
        );

        let sym_diff =
            CompiledRegex::compile(b"^[a-d~~[c-f]]$", ComparatorKind::AsciiCasemap, &limits)
                .expect("symmetric difference");
        assert_eq!(sym_diff.eval(b"A", 1024, 1024, false), Ok(Some(Vec::new())));
        assert_eq!(sym_diff.eval(b"F", 1024, 1024, false), Ok(Some(Vec::new())));
        assert_eq!(sym_diff.eval(b"C", 1024, 1024, false), Ok(None));

        let union_nested =
            CompiledRegex::compile(b"^[[a-c][x-z]]$", ComparatorKind::AsciiCasemap, &limits)
                .expect("nested union");
        assert_eq!(
            union_nested.eval(b"B", 1024, 1024, false),
            Ok(Some(Vec::new()))
        );
        assert_eq!(
            union_nested.eval(b"y", 1024, 1024, false),
            Ok(Some(Vec::new()))
        );
        assert_eq!(union_nested.eval(b"m", 1024, 1024, false), Ok(None));

        // Excessive class nesting fails boundedly.
        let deep = format!("{}a{}", "[".repeat(40), "]".repeat(40));
        assert_eq!(
            CompiledRegex::compile(deep.as_bytes(), ComparatorKind::AsciiCasemap, &limits).err(),
            Some(RegexError::InvalidSyntax)
        );

        // Hex/Unicode escapes representing ASCII letters fold both outside and inside classes.
        let hex_outside = CompiledRegex::compile(
            b"^\\x61\\x{42}\\u0063\\u{0044}$",
            ComparatorKind::AsciiCasemap,
            &limits,
        )
        .expect("hex escapes outside class");
        assert_eq!(
            hex_outside.eval(b"AbCd", 1024, 1024, false),
            Ok(Some(Vec::new()))
        );

        let hex_inside = CompiledRegex::compile(
            b"^[\\x61][\\x62-\\x64][\\x45-\\x47][\\x2d]$",
            ComparatorKind::AsciiCasemap,
            &limits,
        )
        .expect("hex escapes inside class");
        assert_eq!(
            hex_inside.eval(b"ACf-", 1024, 1024, false),
            Ok(Some(Vec::new()))
        );
        assert_eq!(hex_inside.eval(b"ACh-", 1024, 1024, false), Ok(None));
    }

    #[test]
    fn posix_class_differential_and_char_class_ranges() {
        let limits = Limits::default();

        // High #2: [[:]]?(?i)ü|[a:]] must not allow (?i) bypass via fake [:...:] span.
        assert_eq!(
            CompiledRegex::compile(
                "[[:]]?(?i)ü|[a:]]".as_bytes(),
                ComparatorKind::AsciiCasemap,
                &limits,
            )
            .err(),
            Some(RegexError::InvalidSyntax)
        );
        assert_eq!(
            CompiledRegex::compile(
                "[[:]]?(?i)ü|[a:]]".as_bytes(),
                ComparatorKind::Octet,
                &limits,
            )
            .err(),
            Some(RegexError::InvalidSyntax)
        );
        // Non-POSIX [:notaclass:] falls back to a nested character class in regex-syntax and folds ASCII letters.
        let not_a_posix =
            CompiledRegex::compile(b"^[[:notaclass:]]$", ComparatorKind::AsciiCasemap, &limits)
                .expect("nested [[:notaclass:]] compiles");
        assert_eq!(
            not_a_posix.eval(b"N", 1024, 1024, false),
            Ok(Some(Vec::new()))
        );
        assert_eq!(
            not_a_posix.eval(b":", 1024, 1024, false),
            Ok(Some(Vec::new()))
        );
        assert_eq!(not_a_posix.eval(b"z", 1024, 1024, false), Ok(None));
        let nested_colon =
            CompiledRegex::compile(b"^[[:a]]$", ComparatorKind::AsciiCasemap, &limits)
                .expect("nested [[:a]] compiles");
        assert_eq!(
            nested_colon.eval(b"A", 1024, 1024, false),
            Ok(Some(Vec::new()))
        );
        assert_eq!(
            nested_colon.eval(b":", 1024, 1024, false),
            Ok(Some(Vec::new()))
        );
        assert_eq!(nested_colon.eval(b"b", 1024, 1024, false), Ok(None));

        // High #3: escaped punctuation/control range endpoints and non-ASCII endpoints.
        let tilde_range =
            CompiledRegex::compile(b"^[a-\\~]$", ComparatorKind::AsciiCasemap, &limits)
                .expect("[a-\\~]");
        assert_eq!(
            tilde_range.eval(b"B", 1024, 1024, false),
            Ok(Some(Vec::new()))
        );
        assert_eq!(
            tilde_range.eval(b"~", 1024, 1024, false),
            Ok(Some(Vec::new()))
        );
        assert_eq!(tilde_range.eval(b"[", 1024, 1024, false), Ok(None));

        let dash_range =
            CompiledRegex::compile(b"^[\\--z]$", ComparatorKind::AsciiCasemap, &limits)
                .expect("[\\--z]");
        assert_eq!(
            dash_range.eval(b"-", 1024, 1024, false),
            Ok(Some(Vec::new()))
        );
        assert_eq!(
            dash_range.eval(b"m", 1024, 1024, false),
            Ok(Some(Vec::new()))
        );
        assert_eq!(
            dash_range.eval(b"M", 1024, 1024, false),
            Ok(Some(Vec::new()))
        );
        assert_eq!(dash_range.eval(b"{", 1024, 1024, false), Ok(None));

        let non_ascii_hex_range =
            CompiledRegex::compile(b"^[A-\\u{00ff}]$", ComparatorKind::AsciiCasemap, &limits)
                .expect("[A-\\u{00ff}]");
        assert_eq!(
            non_ascii_hex_range.eval(b"M", 1024, 1024, false),
            Ok(Some(Vec::new()))
        );
        assert_eq!(
            non_ascii_hex_range.eval(b"m", 1024, 1024, false),
            Ok(Some(Vec::new()))
        );
        assert_eq!(
            non_ascii_hex_range.eval("ÿ".as_bytes(), 1024, 1024, false),
            Ok(Some(Vec::new()))
        );
        assert_eq!(non_ascii_hex_range.eval(b"@", 1024, 1024, false), Ok(None));

        let a_to_eacute =
            CompiledRegex::compile("^[a-é]$".as_bytes(), ComparatorKind::AsciiCasemap, &limits)
                .expect("[a-é]");
        assert_eq!(
            a_to_eacute.eval(b"M", 1024, 1024, false),
            Ok(Some(Vec::new()))
        );
        assert_eq!(
            a_to_eacute.eval("é".as_bytes(), 1024, 1024, false),
            Ok(Some(Vec::new()))
        );
        assert_eq!(
            a_to_eacute.eval("ü".as_bytes(), 1024, 1024, false),
            Ok(None)
        );

        let ctrl_range =
            CompiledRegex::compile(b"^[\\a-\\n]$", ComparatorKind::AsciiCasemap, &limits)
                .expect("[\\a-\\n]");
        assert_eq!(
            ctrl_range.eval(b"\t", 1024, 1024, false),
            Ok(Some(Vec::new()))
        );
        assert_eq!(ctrl_range.eval(b"a", 1024, 1024, false), Ok(None));

        // Arbitrary leading zeros in \x{...} / \u{...} / \U{...}.
        let leading_zeros = CompiledRegex::compile(
            b"^\\x{0000000041}[\\u{0000000062}-\\U{0000000064}]$",
            ComparatorKind::AsciiCasemap,
            &limits,
        )
        .expect("leading zero hex escapes");
        assert_eq!(
            leading_zeros.eval(b"aC", 1024, 1024, false),
            Ok(Some(Vec::new()))
        );

        // \b{...} payloads are preserved verbatim under i;ascii-casemap.
        let boundary_payload = CompiledRegex::compile(
            b"\\b{start}foo\\b{end}",
            ComparatorKind::AsciiCasemap,
            &limits,
        )
        .expect("\\b{start}...\\b{end}");
        assert_eq!(
            boundary_payload.eval(b"FOO", 1024, 1024, false),
            Ok(Some(Vec::new()))
        );
        assert_eq!(boundary_payload.eval(b"xFOOx", 1024, 1024, false), Ok(None));

        // Reversed range remains rejected.
        assert_eq!(
            CompiledRegex::compile(b"^[a-\\-]$", ComparatorKind::AsciiCasemap, &limits).err(),
            Some(RegexError::InvalidSyntax)
        );
    }

    #[test]
    fn octet_mode_flags_capture_truncation_and_prepared_str() {
        let limits = Limits::default();

        // Medium #5: i;octet rejects inline mode flags while allowing safe escapes, classes, and (?:...).
        for rejected in [
            b"(?i)abc".as_slice(),
            b"(?-u)abc",
            b"(?m)^abc$",
            b"(?i:abc)",
            b"(?:a(?i)b)",
        ] {
            assert_eq!(
                CompiledRegex::compile(rejected, ComparatorKind::Octet, &limits).err(),
                Some(RegexError::InvalidSyntax)
            );
        }

        let octet_allowed = CompiledRegex::compile(
            b"^(?:a)\\(\\?i\\)[(?i)][\\](?i)][]?(?i)][[:alpha:](?i)]$",
            ComparatorKind::Octet,
            &limits,
        )
        .expect("escaped and class-enclosed (?i) allowed under octet");
        assert_eq!(
            octet_allowed.eval(b"a(?i)((]a", 1024, 1024, false),
            Ok(Some(Vec::new()))
        );

        // Medium #6: Octet capture truncation applies after lossy UTF-8 expansion.
        let raw_cap = CompiledRegex::compile(b"^(.*)$", ComparatorKind::Octet, &limits)
            .expect("octet capture regex");
        let res_invalid = raw_cap
            .eval(b"\xff\xff", 1024, 2, true)
            .expect("eval succeeds")
            .expect("matched");
        assert!(res_invalid[0].len() <= 2);
        assert_eq!(res_invalid[0], "");

        let res_emoji = raw_cap
            .eval("a😀".as_bytes(), 1024, 4, true)
            .expect("eval succeeds")
            .expect("matched");
        assert_eq!(res_emoji, vec![String::from("a"), String::from("a")]);

        // Medium #6: max_subject_bytes enforced on post-lossy UTF-8 length.
        let casemap_any = CompiledRegex::compile(b"^(.*)$", ComparatorKind::AsciiCasemap, &limits)
            .expect("casemap capture regex");
        assert_eq!(
            casemap_any.eval(&[0xffu8; 10], 15, 1024, false),
            Err(RegexError::SubjectTooLarge)
        );

        // eval_prepared_str works across AsciiCasemap and Octet (including raw UTF-8 split in Octet).
        assert_eq!(
            casemap_any.eval_prepared_str("a€b", 1024, 3, true),
            Ok(Some(vec![
                SieveBytes::Utf8(String::from("a")),
                SieveBytes::Utf8(String::from("a")),
            ]))
        );
        assert_eq!(
            casemap_any.eval_prepared_str("abcd", 3, 1024, true),
            Err(RegexError::SubjectTooLarge)
        );
        let octet_first_byte =
            CompiledRegex::compile(b"^(?u:.)|(.)$", ComparatorKind::Octet, &limits);
        assert_eq!(octet_first_byte.err(), Some(RegexError::InvalidSyntax));
        let octet_byte_cap = CompiledRegex::compile(b"^(.).*$", ComparatorKind::Octet, &limits)
            .expect("octet single byte");
        assert_eq!(
            octet_byte_cap.eval_prepared_str("€", 1024, 1024, true),
            Ok(Some(vec![
                SieveBytes::Utf8(String::from("€")),
                SieveBytes::Raw(vec![0xe2]),
            ]))
        );
    }

    #[test]
    fn class_ranges_unicode_props_escapes_and_eval_opt() {
        let limits = Limits::default();

        // High #3: `skip_char_class` parses range endpoints identically to `rewrite_char_class`.
        for rejected_octet in [b"[A-[]?(?i)abc|]]".as_slice(), b"[A-[:lower:]?(?i)abc|]"] {
            assert_eq!(
                CompiledRegex::compile(rejected_octet, ComparatorKind::Octet, &limits).err(),
                Some(RegexError::InvalidSyntax)
            );
        }
        let valid_octet_range = CompiledRegex::compile(b"^[A-[]$", ComparatorKind::Octet, &limits)
            .expect("valid range A..=[ under i;octet");
        assert_eq!(
            valid_octet_range.eval(b"A", 1024, 1024, false),
            Ok(Some(Vec::new()))
        );
        assert_eq!(
            valid_octet_range.eval(b"[", 1024, 1024, false),
            Ok(Some(Vec::new()))
        );
        assert_eq!(valid_octet_range.eval(b"a", 1024, 1024, false), Ok(None));

        // High #4: Reject Unicode property escapes `\p` / `\P` under `i;ascii-casemap`.
        for rejected_prop in [
            b"^\\p{Ll}$".as_slice(),
            b"^\\P{Ll}$",
            b"^[\\p{Ll}]$",
            b"^[\\P{Ll}]$",
            b"^\\p{Lower}$",
            b"^[\\p{Lower}]$",
            b"^\\pL$",
            b"^[a-\\p{Ll}]$",
            b"^[\\p{Ll}-z]$",
        ] {
            assert_eq!(
                CompiledRegex::compile(rejected_prop, ComparatorKind::AsciiCasemap, &limits).err(),
                Some(RegexError::InvalidSyntax)
            );
        }
        let escaped_backslash_p =
            CompiledRegex::compile(b"^\\\\p\\{Ll\\}$", ComparatorKind::AsciiCasemap, &limits)
                .expect("escaped literal backslash before p{Ll} allowed");
        assert_eq!(
            escaped_backslash_p.eval(b"\\P{lL}", 1024, 1024, false),
            Ok(Some(Vec::new()))
        );

        // Medium: `decode_single_escape` accepts `\ ` inside folded ranges and rejects `\<` / `\>`.
        let space_to_z =
            CompiledRegex::compile(b"^[\\ -Z]$", ComparatorKind::AsciiCasemap, &limits)
                .expect("space-to-Z range compiles");
        for matching in [b" ", b"!", b"A", b"a", b"Z", b"z"] {
            assert_eq!(
                space_to_z.eval(matching, 1024, 1024, false),
                Ok(Some(Vec::new()))
            );
        }
        for non_matching in [b"\t", b"["] {
            assert_eq!(space_to_z.eval(non_matching, 1024, 1024, false), Ok(None));
        }

        for rejected_angle in [
            b"^[\\<-Z]$".as_slice(),
            b"^[\\>-Z]$",
            b"^[\\<]$",
            b"^[\\>]$",
        ] {
            assert_eq!(
                CompiledRegex::compile(rejected_angle, ComparatorKind::AsciiCasemap, &limits).err(),
                Some(RegexError::InvalidSyntax)
            );
        }

        // Medium: `eval_prepared_str` fast-paths `capture = false` and caps when `capture = true`.
        let casemap_cap = CompiledRegex::compile(b"^(a.)b$", ComparatorKind::AsciiCasemap, &limits)
            .expect("casemap capture regex");
        assert_eq!(
            casemap_cap.eval_prepared_str("A€B", 1024, 1024, false),
            Ok(Some(Vec::new()))
        );
        assert_eq!(
            casemap_cap.eval_prepared_str("A€C", 1024, 1024, false),
            Ok(None)
        );
        assert_eq!(
            casemap_cap.eval_prepared_str("A€B", 1024, 1024, true),
            Ok(Some(vec![
                SieveBytes::Utf8(String::from("A€B")),
                SieveBytes::Utf8(String::from("A€")),
            ]))
        );
        assert_eq!(
            casemap_cap.eval_prepared_str("A€B", 2, 1024, false),
            Err(RegexError::SubjectTooLarge)
        );

        let octet_cap = CompiledRegex::compile(b"^(.).*$", ComparatorKind::Octet, &limits)
            .expect("octet capture regex");
        assert_eq!(
            octet_cap.eval_prepared_str("€", 1024, 1024, false),
            Ok(Some(Vec::new()))
        );
        assert_eq!(octet_cap.eval_prepared_str("", 1024, 1024, false), Ok(None));
        assert_eq!(
            octet_cap.eval_prepared_str("€", 1024, 1024, true),
            Ok(Some(vec![
                SieveBytes::Utf8(String::from("€")),
                SieveBytes::Raw(vec![0xe2]),
            ]))
        );
    }
}
