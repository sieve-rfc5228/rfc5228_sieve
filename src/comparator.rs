// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Built-in Sieve comparators (`i;octet`, `i;ascii-casemap`, `i;ascii-numeric`)
//! and the linear non-backtracking `:matches` glob matcher.

use alloc_or_std_prelude::*;

mod alloc_or_std_prelude {
    pub(crate) use core::cmp::Ordering;
    pub(crate) use std::collections::VecDeque;
    pub(crate) use std::string::String;
    pub(crate) use std::vec::Vec;
}

/// Maximum number of RFC 5229 match capture variables (`${0}` through `${9}`).
pub(crate) const MAX_MATCH_CAPTURES: usize = 10;

/// Built-in Sieve comparator (RFC 5228 §2.7.3, RFC 4790).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub(crate) enum ComparatorKind {
    /// Exact byte-for-byte comparison (`i;octet`).
    Octet,
    /// ASCII-only case-folding comparison (`i;ascii-casemap`, default).
    #[default]
    AsciiCasemap,
    /// Arbitrary-length unsigned ASCII integer prefix comparison (`i;ascii-numeric`, RFC 4790).
    AsciiNumeric,
}

impl ComparatorKind {
    /// Parses an exact case-sensitive built-in comparator name per RFC 5228 §2.7.3.
    #[must_use]
    pub(crate) fn from_name(name: &str) -> Option<Self> {
        match name {
            "i;octet" => Some(Self::Octet),
            "i;ascii-casemap" => Some(Self::AsciiCasemap),
            "i;ascii-numeric" => Some(Self::AsciiNumeric),
            _ => None,
        }
    }

    /// Returns the canonical RFC comparator name.
    #[must_use]
    #[allow(dead_code)]
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Octet => "i;octet",
            Self::AsciiCasemap => "i;ascii-casemap",
            Self::AsciiNumeric => "i;ascii-numeric",
        }
    }

    /// Returns `true` if this comparator supports `match_type`.
    #[must_use]
    pub(crate) const fn supports_match_type(self, match_type: MatchType) -> bool {
        match self {
            Self::Octet | Self::AsciiCasemap => true,
            Self::AsciiNumeric => matches!(match_type, MatchType::Is),
        }
    }
}

/// Core RFC 5228 match type (`:is`, `:contains`, `:matches`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub(crate) enum MatchType {
    /// Exact equality under the active comparator (`:is`, default for `header`/`address`/`envelope`).
    #[default]
    Is,
    /// Substring match under the active comparator (`:contains`).
    Contains,
    /// Non-greedy glob wildcard match (`:matches`).
    Matches,
}

/// Stage-2 string payload preserving raw octets produced by `encoded-character` (`${hex:...}`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum SieveBytes {
    /// Valid UTF-8 string value.
    Utf8(String),
    /// Arbitrary octet sequence (may contain non-UTF-8 bytes; valid in `i;octet` and `body :raw`).
    Raw(Vec<u8>),
}

#[cfg(feature = "zeroize")]
impl Drop for SieveBytes {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        match self {
            Self::Utf8(s) => s.zeroize(),
            Self::Raw(b) => b.zeroize(),
        }
    }
}

impl SieveBytes {
    /// Constructs [`SieveBytes::Utf8`] when `bytes` is valid UTF-8, otherwise [`SieveBytes::Raw`].
    #[must_use]
    pub(crate) fn from_vec(bytes: Vec<u8>) -> Self {
        match String::from_utf8(bytes) {
            Ok(s) => Self::Utf8(s),
            Err(err) => Self::Raw(err.into_bytes()),
        }
    }

    /// Returns the underlying byte slice.
    #[must_use]
    pub(crate) fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Utf8(s) => s.as_bytes(),
            Self::Raw(b) => b.as_slice(),
        }
    }

    /// Returns a UTF-8 `&str` if this value is valid UTF-8.
    #[must_use]
    pub(crate) fn as_str(&self) -> Option<&str> {
        match self {
            Self::Utf8(s) => Some(s.as_str()),
            Self::Raw(b) => core::str::from_utf8(b).ok(),
        }
    }

    /// Converts into an owned UTF-8 `String`, returning the raw bytes on invalid UTF-8.
    #[allow(dead_code)]
    pub(crate) fn into_utf8(mut self) -> Result<String, Vec<u8>> {
        match &mut self {
            Self::Utf8(s) => Ok(core::mem::take(s)),
            Self::Raw(b) => {
                let bytes = core::mem::take(b);
                String::from_utf8(bytes).map_err(|err| err.into_bytes())
            }
        }
    }

    /// Returns the byte length of the payload.
    #[must_use]
    #[allow(dead_code)]
    pub(crate) fn len(&self) -> usize {
        self.as_bytes().len()
    }

    /// Returns `true` if the payload is empty.
    #[must_use]
    #[allow(dead_code)]
    pub(crate) fn is_empty(&self) -> bool {
        self.as_bytes().is_empty()
    }
}

/// Typed failure returned by comparator and `:matches` operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum MatchError {
    /// `:matches` glob pattern exceeded `max_pattern_bytes`.
    PatternTooLarge,
    /// Subject value exceeded `max_subject_bytes`.
    SubjectTooLarge,
    /// Non-UTF-8 bytes encountered in a context requiring valid UTF-8.
    InvalidUtf8,
    /// Comparator does not support the requested [`MatchType`].
    UnsupportedMatchType,
}

/// Result of evaluating a match operation, including optional `${0}`..`${9}` captures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MatchOutcome {
    /// `true` if the subject matched the pattern/key.
    pub(crate) matched: bool,
    /// Left-to-right captures (`${0}`..`${9}`) when `matched` and `capture == true`.
    pub(crate) captures: Vec<SieveBytes>,
}

/// Compares two byte slices according to `comparator`.
///
/// - `i;octet`: exact unsigned byte comparison.
/// - `i;ascii-casemap`: folds ASCII `A..=Z` to `a..=z`, leaving non-ASCII bytes unchanged.
/// - `i;ascii-numeric`: RFC 4790 arbitrary-length leading ASCII digit prefix comparison
///   with non-numeric strings treated as $+\infty$ (equal to each other).
#[must_use]
pub(crate) fn compare_bytes(comparator: ComparatorKind, a: &[u8], b: &[u8]) -> Ordering {
    match comparator {
        ComparatorKind::Octet => a.cmp(b),
        ComparatorKind::AsciiCasemap => compare_ascii_casemap(a, b),
        ComparatorKind::AsciiNumeric => compare_ascii_numeric(a, b),
    }
}

/// Compares two `&str` values according to `comparator`.
#[must_use]
#[allow(dead_code)]
pub(crate) fn compare_str(comparator: ComparatorKind, a: &str, b: &str) -> Ordering {
    compare_bytes(comparator, a.as_bytes(), b.as_bytes())
}

fn compare_ascii_casemap(a: &[u8], b: &[u8]) -> Ordering {
    for (&ba, &bb) in a.iter().zip(b.iter()) {
        let ord = ba.to_ascii_lowercase().cmp(&bb.to_ascii_lowercase());
        if ord != Ordering::Equal {
            return ord;
        }
    }
    a.len().cmp(&b.len())
}

fn extract_ascii_numeric_prefix(bytes: &[u8]) -> Option<&[u8]> {
    let digit_len = bytes.iter().take_while(|b| b.is_ascii_digit()).count();
    if digit_len == 0 {
        return None;
    }
    let digits = bytes.get(..digit_len)?;
    match digits.iter().position(|&b| b != b'0') {
        Some(idx) => digits.get(idx..),
        None => Some(b"0"),
    }
}

fn compare_ascii_numeric(a: &[u8], b: &[u8]) -> Ordering {
    match (
        extract_ascii_numeric_prefix(a),
        extract_ascii_numeric_prefix(b),
    ) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Greater,
        (Some(_), None) => Ordering::Less,
        (Some(da), Some(db)) => da.len().cmp(&db.len()).then_with(|| da.cmp(db)),
    }
}

/// Tests exact equality (`:is`) under `comparator`.
#[must_use]
pub(crate) fn match_is(comparator: ComparatorKind, subject: &[u8], key: &[u8]) -> bool {
    compare_bytes(comparator, subject, key) == Ordering::Equal
}

/// Tests substring containment (`:contains`) under `comparator`.
///
/// Returns `Err(MatchError::UnsupportedMatchType)` for `ComparatorKind::AsciiNumeric`.
pub(crate) fn match_contains(
    comparator: ComparatorKind,
    subject: &[u8],
    key: &[u8],
) -> Result<bool, MatchError> {
    match comparator {
        ComparatorKind::Octet => Ok(contains_bytes(subject, key, false)),
        ComparatorKind::AsciiCasemap => Ok(contains_bytes(subject, key, true)),
        ComparatorKind::AsciiNumeric => Err(MatchError::UnsupportedMatchType),
    }
}

fn eq_byte(a: u8, b: u8, ascii_fold: bool) -> bool {
    if ascii_fold {
        a.eq_ignore_ascii_case(&b)
    } else {
        a == b
    }
}

fn contains_bytes(haystack: &[u8], needle: &[u8], ascii_fold: bool) -> bool {
    let Some(&first) = needle.first() else {
        return true;
    };
    if needle.len() > haystack.len() {
        return false;
    }
    if needle.len() == 1 {
        let target = if ascii_fold {
            first.to_ascii_lowercase()
        } else {
            first
        };
        return haystack.iter().any(|&b| {
            let folded = if ascii_fold {
                b.to_ascii_lowercase()
            } else {
                b
            };
            folded == target
        });
    }
    if needle.len() <= 32 {
        return haystack.windows(needle.len()).any(|window| {
            window
                .iter()
                .zip(needle.iter())
                .all(|(&a, &b)| eq_byte(a, b, ascii_fold))
        });
    }
    contains_kmp(haystack, needle, ascii_fold)
}

fn contains_kmp(haystack: &[u8], needle: &[u8], ascii_fold: bool) -> bool {
    kmp_find_bytes(haystack, needle, ascii_fold).is_some()
}

/// Error returned when a budgeted `:matches` glob evaluation exhausts its work budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct GlobBudgetExceeded;

fn consume_work(work_budget: &mut usize, units: usize) -> Result<(), GlobBudgetExceeded> {
    if *work_budget < units {
        *work_budget = 0;
        return Err(GlobBudgetExceeded);
    }
    *work_budget -= units;
    Ok(())
}

fn build_lps_bytes(needle: &[u8], ascii_fold: bool) -> Vec<usize> {
    let mut lps = vec![0usize; needle.len()];
    let mut prefix_len = 0usize;
    let mut idx = 1usize;

    while idx < needle.len() {
        let (Some(&cur), Some(&prev)) = (needle.get(idx), needle.get(prefix_len)) else {
            break;
        };
        if eq_byte(cur, prev, ascii_fold) {
            prefix_len = prefix_len.saturating_add(1);
            if let Some(slot) = lps.get_mut(idx) {
                *slot = prefix_len;
            }
            idx = idx.saturating_add(1);
        } else if prefix_len != 0 {
            prefix_len = lps.get(prefix_len.saturating_sub(1)).copied().unwrap_or(0);
        } else {
            idx = idx.saturating_add(1);
        }
    }
    lps
}

fn kmp_find_bytes_with_lps(
    haystack: &[u8],
    needle: &[u8],
    lps: &[usize],
    ascii_fold: bool,
    work_budget: &mut usize,
) -> Result<Option<usize>, GlobBudgetExceeded> {
    if needle.is_empty() {
        return Ok(Some(0));
    }
    if needle.len() > haystack.len() {
        return Ok(None);
    }

    let mut hi = 0usize;
    let mut ni = 0usize;
    while hi < haystack.len() {
        consume_work(work_budget, 1)?;
        let (Some(&hb), Some(&nb)) = (haystack.get(hi), needle.get(ni)) else {
            break;
        };
        if eq_byte(hb, nb, ascii_fold) {
            hi = hi.saturating_add(1);
            ni = ni.saturating_add(1);
            if ni == needle.len() {
                return Ok(Some(hi.saturating_sub(needle.len())));
            }
        } else if ni != 0 {
            ni = lps.get(ni.saturating_sub(1)).copied().unwrap_or(0);
        } else {
            hi = hi.saturating_add(1);
        }
    }
    Ok(None)
}

fn kmp_find_bytes(haystack: &[u8], needle: &[u8], ascii_fold: bool) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    if needle.len() > haystack.len() {
        return None;
    }

    let lps = build_lps_bytes(needle, ascii_fold);
    let mut unlimited = usize::MAX;
    kmp_find_bytes_with_lps(haystack, needle, &lps, ascii_fold, &mut unlimited)
        .ok()
        .flatten()
}

/// Truncates `s` to at most `max_bytes` along a valid UTF-8 character boundary (MSRV 1.85.0 safe).
#[must_use]
pub(crate) fn truncate_utf8_at_most(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    s.get(..end).unwrap_or("")
}

/// Evaluates any core [`MatchType`] (`:is`, `:contains`, `:matches`) under `comparator`.
///
/// For `MatchType::Matches`, enforces `max_pattern_bytes` and `max_subject_bytes` before scanning,
/// caps each extracted capture (`${0}`..`${9}`) at `max_capture_bytes` when `capture == true`,
/// and populates `MatchOutcome::captures` on match.
#[allow(clippy::too_many_arguments)]
pub(crate) fn evaluate_match(
    comparator: ComparatorKind,
    match_type: MatchType,
    subject: &[u8],
    key: &[u8],
    max_pattern_bytes: usize,
    max_subject_bytes: usize,
    max_capture_bytes: usize,
    capture: bool,
) -> Result<MatchOutcome, MatchError> {
    let mut unlimited = usize::MAX;
    match evaluate_match_budgeted(
        comparator,
        match_type,
        subject,
        key,
        max_pattern_bytes,
        max_subject_bytes,
        max_capture_bytes,
        capture,
        &mut unlimited,
    ) {
        Ok(res) => res,
        Err(GlobBudgetExceeded) => Ok(MatchOutcome {
            matched: false,
            captures: Vec::new(),
        }),
    }
}

/// Pre-classified match subject so multi-key loops decode UTF-8 and check ASCII once per subject.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PreparedMatchSubject<'a> {
    /// Valid UTF-8 subject paired with precomputed `text.is_ascii()`.
    Utf8 {
        /// Decoded UTF-8 subject text.
        text: &'a str,
        /// Whether `text` contains only ASCII bytes.
        is_ascii: bool,
    },
    /// Raw byte slice that is not valid UTF-8.
    Raw(&'a [u8]),
}

impl<'a> PreparedMatchSubject<'a> {
    /// Returns the underlying byte slice.
    #[must_use]
    pub(crate) const fn as_bytes(&self) -> &'a [u8] {
        match *self {
            Self::Utf8 { text, .. } => text.as_bytes(),
            Self::Raw(bytes) => bytes,
        }
    }
}

/// Byte-length caps enforced during [`evaluate_match_budgeted_prepared`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MatchByteLimits {
    /// Maximum allowed `:matches` pattern/key byte length.
    pub(crate) max_pattern_bytes: usize,
    /// Maximum allowed `:matches` subject byte length.
    pub(crate) max_subject_bytes: usize,
    /// Maximum byte length of each extracted `${0}`..`${9}` capture.
    pub(crate) max_capture_bytes: usize,
}

fn classify_subject_budgeted<'a>(
    subject: &'a [u8],
    work_budget: &mut usize,
) -> Result<PreparedMatchSubject<'a>, GlobBudgetExceeded> {
    consume_work(work_budget, subject.len())?;
    match core::str::from_utf8(subject) {
        Ok(text) => {
            consume_work(work_budget, text.len())?;
            Ok(PreparedMatchSubject::Utf8 {
                text,
                is_ascii: text.is_ascii(),
            })
        }
        Err(_) => Ok(PreparedMatchSubject::Raw(subject)),
    }
}

/// Evaluates any core [`MatchType`] (`:is`, `:contains`, `:matches`) under `comparator`
/// while charging `MatchType::Matches` work units against `work_budget`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn evaluate_match_budgeted(
    comparator: ComparatorKind,
    match_type: MatchType,
    subject: &[u8],
    key: &[u8],
    max_pattern_bytes: usize,
    max_subject_bytes: usize,
    max_capture_bytes: usize,
    capture: bool,
    work_budget: &mut usize,
) -> Result<Result<MatchOutcome, MatchError>, GlobBudgetExceeded> {
    if !comparator.supports_match_type(match_type) {
        return Ok(Err(MatchError::UnsupportedMatchType));
    }
    let prepared = if match_type == MatchType::Matches && comparator == ComparatorKind::AsciiCasemap
    {
        if key.len() > max_pattern_bytes {
            return Ok(Err(MatchError::PatternTooLarge));
        }
        if subject.len() > max_subject_bytes {
            return Ok(Err(MatchError::SubjectTooLarge));
        }
        if core::str::from_utf8(key).is_err() {
            return Ok(Err(MatchError::InvalidUtf8));
        }
        classify_subject_budgeted(subject, work_budget)?
    } else {
        PreparedMatchSubject::Raw(subject)
    };
    evaluate_match_budgeted_prepared(
        comparator,
        match_type,
        prepared,
        key,
        MatchByteLimits {
            max_pattern_bytes,
            max_subject_bytes,
            max_capture_bytes,
        },
        capture,
        work_budget,
    )
}

/// Evaluates any core [`MatchType`] (`:is`, `:contains`, `:matches`) against a pre-classified
/// [`PreparedMatchSubject`] while charging `MatchType::Matches` work units against `work_budget`.
pub(crate) fn evaluate_match_budgeted_prepared(
    comparator: ComparatorKind,
    match_type: MatchType,
    subject: PreparedMatchSubject<'_>,
    key: &[u8],
    limits: MatchByteLimits,
    capture: bool,
    work_budget: &mut usize,
) -> Result<Result<MatchOutcome, MatchError>, GlobBudgetExceeded> {
    if !comparator.supports_match_type(match_type) {
        return Ok(Err(MatchError::UnsupportedMatchType));
    }
    let subject_bytes = subject.as_bytes();
    match match_type {
        MatchType::Is => Ok(Ok(MatchOutcome {
            matched: match_is(comparator, subject_bytes, key),
            captures: Vec::new(),
        })),
        MatchType::Contains => match match_contains(comparator, subject_bytes, key) {
            Ok(matched) => Ok(Ok(MatchOutcome {
                matched,
                captures: Vec::new(),
            })),
            Err(err) => Ok(Err(err)),
        },
        MatchType::Matches => match match_glob_prepared_budgeted(
            comparator,
            key,
            subject,
            limits,
            capture,
            work_budget,
        )? {
            Ok(Some(captures)) => Ok(Ok(MatchOutcome {
                matched: true,
                captures,
            })),
            Ok(None) => Ok(Ok(MatchOutcome {
                matched: false,
                captures: Vec::new(),
            })),
            Err(err) => Ok(Err(err)),
        },
    }
}

/// Evaluates `:matches` over UTF-8 strings, returning `Ok(Some(captures))` on match.
///
/// When `capture` is `false`, a matching result yields `Ok(Some(Vec::new()))`.
/// When `capture` is `true`, yields `${0}`..`${9}` in left-to-right wildcard order, each capped
/// at `max_capture_bytes` along a valid UTF-8 character boundary.
#[allow(dead_code)]
pub(crate) fn match_glob_str(
    comparator: ComparatorKind,
    pattern: &str,
    subject: &str,
    max_pattern_bytes: usize,
    max_subject_bytes: usize,
    max_capture_bytes: usize,
    capture: bool,
) -> Result<Option<Vec<String>>, MatchError> {
    if !comparator.supports_match_type(MatchType::Matches) {
        return Err(MatchError::UnsupportedMatchType);
    }
    if pattern.len() > max_pattern_bytes {
        return Err(MatchError::PatternTooLarge);
    }
    if subject.len() > max_subject_bytes {
        return Err(MatchError::SubjectTooLarge);
    }

    match comparator {
        ComparatorKind::Octet => {
            let parsed = parse_glob_bytes(pattern.as_bytes());
            let mut unlimited = usize::MAX;
            let Ok(Some(spans)) =
                match_parsed_bytes(&parsed, subject.as_bytes(), capture, &mut unlimited)
            else {
                return Ok(None);
            };
            if !capture {
                return Ok(Some(Vec::new()));
            }
            let captures =
                extract_captures_str_from_byte_spans(&parsed, subject, &spans, max_capture_bytes)?;
            Ok(Some(captures))
        }
        ComparatorKind::AsciiCasemap => {
            let parsed = parse_glob_chars(pattern);
            let mut unlimited = usize::MAX;
            let Ok(Some(spans)) = match_parsed_str(&parsed, subject, capture, &mut unlimited)
            else {
                return Ok(None);
            };
            if !capture {
                return Ok(Some(Vec::new()));
            }
            let captures = extract_captures_str(&parsed, subject, &spans, max_capture_bytes);
            Ok(Some(captures))
        }
        ComparatorKind::AsciiNumeric => Err(MatchError::UnsupportedMatchType),
    }
}

/// Evaluates `:matches` over raw byte slices, returning `Ok(Some(captures))` on match.
///
/// Under `ComparatorKind::AsciiCasemap`, `pattern` must be valid UTF-8 (`MatchError::InvalidUtf8`
/// otherwise), while non-UTF-8 bytes in `subject` (such as `body :raw`) are scanned safely using
/// valid UTF-8 scalar units interleaved with raw invalid-octet units.
#[allow(dead_code)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn match_glob_bytes(
    comparator: ComparatorKind,
    pattern: &[u8],
    subject: &[u8],
    max_pattern_bytes: usize,
    max_subject_bytes: usize,
    max_capture_bytes: usize,
    capture: bool,
) -> Result<Option<Vec<SieveBytes>>, MatchError> {
    let mut unlimited = usize::MAX;
    match match_glob_bytes_budgeted(
        comparator,
        pattern,
        subject,
        max_pattern_bytes,
        max_subject_bytes,
        max_capture_bytes,
        capture,
        &mut unlimited,
    ) {
        Ok(res) => res,
        Err(GlobBudgetExceeded) => Ok(None),
    }
}

fn match_glob_octet_budgeted(
    pattern: &[u8],
    subject: &[u8],
    max_capture_bytes: usize,
    capture: bool,
    work_budget: &mut usize,
) -> Result<Option<Vec<SieveBytes>>, GlobBudgetExceeded> {
    let parsed = parse_glob_bytes(pattern);
    let Some(spans) = match_parsed_bytes(&parsed, subject, capture, work_budget)? else {
        return Ok(None);
    };
    if !capture {
        return Ok(Some(Vec::new()));
    }
    Ok(Some(extract_captures_bytes(
        &parsed,
        subject,
        &spans,
        max_capture_bytes,
    )))
}

fn match_glob_casemap_classified(
    parsed: &ParsedGlob<char>,
    subject: PreparedMatchSubject<'_>,
    max_capture_bytes: usize,
    capture: bool,
    work_budget: &mut usize,
) -> Result<Option<Vec<SieveBytes>>, GlobBudgetExceeded> {
    match subject {
        PreparedMatchSubject::Utf8 { text, is_ascii } => {
            let Some(spans) =
                match_parsed_str_with_ascii(parsed, text, is_ascii, capture, work_budget)?
            else {
                return Ok(None);
            };
            if !capture {
                return Ok(Some(Vec::new()));
            }
            let captures = extract_captures_str(parsed, text, &spans, max_capture_bytes)
                .into_iter()
                .map(SieveBytes::Utf8)
                .collect();
            Ok(Some(captures))
        }
        PreparedMatchSubject::Raw(raw) => {
            let Some(spans) = match_parsed_casemap_raw(parsed, raw, capture, work_budget)? else {
                return Ok(None);
            };
            if !capture {
                return Ok(Some(Vec::new()));
            }
            Ok(Some(extract_captures_casemap_raw(
                parsed,
                raw,
                &spans,
                max_capture_bytes,
            )))
        }
    }
}

fn match_glob_prepared_budgeted(
    comparator: ComparatorKind,
    pattern: &[u8],
    subject: PreparedMatchSubject<'_>,
    limits: MatchByteLimits,
    capture: bool,
    work_budget: &mut usize,
) -> Result<Result<Option<Vec<SieveBytes>>, MatchError>, GlobBudgetExceeded> {
    if !comparator.supports_match_type(MatchType::Matches) {
        return Ok(Err(MatchError::UnsupportedMatchType));
    }
    if pattern.len() > limits.max_pattern_bytes {
        return Ok(Err(MatchError::PatternTooLarge));
    }
    let subject_bytes = subject.as_bytes();
    if subject_bytes.len() > limits.max_subject_bytes {
        return Ok(Err(MatchError::SubjectTooLarge));
    }

    match comparator {
        ComparatorKind::Octet => Ok(Ok(match_glob_octet_budgeted(
            pattern,
            subject_bytes,
            limits.max_capture_bytes,
            capture,
            work_budget,
        )?)),
        ComparatorKind::AsciiCasemap => {
            let Ok(pattern_str) = core::str::from_utf8(pattern) else {
                return Ok(Err(MatchError::InvalidUtf8));
            };
            let parsed = parse_glob_chars(pattern_str);
            Ok(Ok(match_glob_casemap_classified(
                &parsed,
                subject,
                limits.max_capture_bytes,
                capture,
                work_budget,
            )?))
        }
        ComparatorKind::AsciiNumeric => Ok(Err(MatchError::UnsupportedMatchType)),
    }
}

/// Evaluates `:matches` over raw byte slices while charging work units against `work_budget`.
///
/// Under `ComparatorKind::AsciiCasemap`, `pattern` must be valid UTF-8 (`MatchError::InvalidUtf8`
/// otherwise), while non-UTF-8 bytes in `subject` (such as `body :raw`) are scanned safely using
/// valid UTF-8 scalar units interleaved with raw invalid-octet units.
#[allow(clippy::too_many_arguments)]
pub(crate) fn match_glob_bytes_budgeted(
    comparator: ComparatorKind,
    pattern: &[u8],
    subject: &[u8],
    max_pattern_bytes: usize,
    max_subject_bytes: usize,
    max_capture_bytes: usize,
    capture: bool,
    work_budget: &mut usize,
) -> Result<Result<Option<Vec<SieveBytes>>, MatchError>, GlobBudgetExceeded> {
    if !comparator.supports_match_type(MatchType::Matches) {
        return Ok(Err(MatchError::UnsupportedMatchType));
    }
    if pattern.len() > max_pattern_bytes {
        return Ok(Err(MatchError::PatternTooLarge));
    }
    if subject.len() > max_subject_bytes {
        return Ok(Err(MatchError::SubjectTooLarge));
    }

    match comparator {
        ComparatorKind::Octet => Ok(Ok(match_glob_octet_budgeted(
            pattern,
            subject,
            max_capture_bytes,
            capture,
            work_budget,
        )?)),
        ComparatorKind::AsciiCasemap => {
            let Ok(pattern_str) = core::str::from_utf8(pattern) else {
                return Ok(Err(MatchError::InvalidUtf8));
            };
            let parsed = parse_glob_chars(pattern_str);
            let prepared = classify_subject_budgeted(subject, work_budget)?;
            Ok(Ok(match_glob_casemap_classified(
                &parsed,
                prepared,
                max_capture_bytes,
                capture,
                work_budget,
            )?))
        }
        ComparatorKind::AsciiNumeric => Ok(Err(MatchError::UnsupportedMatchType)),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GlobUnit<U> {
    Lit(U),
    Any,
}

struct ParsedGlob<U> {
    units: Vec<GlobUnit<U>>,
    segments: Vec<(usize, usize)>,
}

impl<U> ParsedGlob<U> {
    fn segment(&self, idx: usize) -> &[GlobUnit<U>] {
        let Some(&(start, len)) = self.segments.get(idx) else {
            return &[];
        };
        let end = start.saturating_add(len);
        self.units.get(start..end).unwrap_or(&[])
    }
}

fn parse_glob_bytes(pattern: &[u8]) -> ParsedGlob<u8> {
    let mut units = Vec::with_capacity(pattern.len());
    let mut segments = Vec::new();
    let mut seg_start = 0usize;
    let mut escaped = false;

    for &b in pattern {
        if escaped {
            units.push(GlobUnit::Lit(b));
            escaped = false;
        } else if b == b'\\' {
            escaped = true;
        } else if b == b'*' {
            segments.push((seg_start, units.len().saturating_sub(seg_start)));
            seg_start = units.len();
        } else if b == b'?' {
            units.push(GlobUnit::Any);
        } else {
            units.push(GlobUnit::Lit(b));
        }
    }
    if escaped {
        units.push(GlobUnit::Lit(b'\\'));
    }
    segments.push((seg_start, units.len().saturating_sub(seg_start)));

    ParsedGlob { units, segments }
}

fn parse_glob_chars(pattern: &str) -> ParsedGlob<char> {
    let mut units = Vec::with_capacity(pattern.len());
    let mut segments = Vec::new();
    let mut seg_start = 0usize;
    let mut escaped = false;

    for ch in pattern.chars() {
        if escaped {
            units.push(GlobUnit::Lit(ch.to_ascii_lowercase()));
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == '*' {
            segments.push((seg_start, units.len().saturating_sub(seg_start)));
            seg_start = units.len();
        } else if ch == '?' {
            units.push(GlobUnit::Any);
        } else {
            units.push(GlobUnit::Lit(ch.to_ascii_lowercase()));
        }
    }
    if escaped {
        units.push(GlobUnit::Lit('\\'));
    }
    segments.push((seg_start, units.len().saturating_sub(seg_start)));

    ParsedGlob { units, segments }
}

fn match_parsed_bytes(
    parsed: &ParsedGlob<u8>,
    subject: &[u8],
    capture: bool,
    work_budget: &mut usize,
) -> Result<Option<Vec<(usize, usize)>>, GlobBudgetExceeded> {
    let seg_count = parsed.segments.len();
    let mut spans = if capture {
        Vec::with_capacity(seg_count)
    } else {
        Vec::new()
    };

    if seg_count <= 1 {
        let s0 = parsed.segment(0);
        if !match_seg_bytes_fold(s0, subject, false, work_budget)? {
            return Ok(None);
        }
        if capture {
            spans.push((0, subject.len()));
        }
        return Ok(Some(spans));
    }

    let s0 = parsed.segment(0);
    let Some(prefix_slice) = subject.get(..s0.len()) else {
        return Ok(None);
    };
    if !match_seg_bytes_fold(s0, prefix_slice, false, work_budget)? {
        return Ok(None);
    }
    let mut cursor = s0.len();
    if capture {
        spans.push((0, cursor));
    }

    let last_idx = seg_count.saturating_sub(1);
    let sk = parsed.segment(last_idx);
    if subject.len().saturating_sub(cursor) < sk.len() {
        return Ok(None);
    }
    let suffix_start = subject.len().saturating_sub(sk.len());
    let Some(suffix_slice) = subject.get(suffix_start..) else {
        return Ok(None);
    };
    if !match_seg_bytes_fold(sk, suffix_slice, false, work_budget)? {
        return Ok(None);
    }

    for j in 1..last_idx {
        let sj = parsed.segment(j);
        if sj.is_empty() {
            if capture {
                spans.push((cursor, cursor));
            }
            continue;
        }
        let Some(hay) = subject.get(cursor..suffix_start) else {
            return Ok(None);
        };
        let Some((rel_start, rel_end)) = find_segment_bytes(sj, hay, false, work_budget)? else {
            return Ok(None);
        };
        let abs_start = cursor.saturating_add(rel_start);
        let abs_end = cursor.saturating_add(rel_end);
        if capture {
            spans.push((abs_start, abs_end));
        }
        cursor = abs_end;
    }

    if capture {
        spans.push((suffix_start, subject.len()));
    }
    Ok(Some(spans))
}

fn longest_literal_run<U: Copy>(seg: &[GlobUnit<U>]) -> (usize, usize) {
    let mut best_start = 0usize;
    let mut best_len = 0usize;
    let mut cur_start = 0usize;
    let mut cur_len = 0usize;

    for (idx, unit) in seg.iter().enumerate() {
        if matches!(unit, GlobUnit::Lit(_)) {
            if cur_len == 0 {
                cur_start = idx;
            }
            cur_len = cur_len.saturating_add(1);
            if cur_len > best_len {
                best_start = cur_start;
                best_len = cur_len;
            }
        } else {
            cur_len = 0;
        }
    }
    (best_start, best_len)
}

fn match_seg_bytes_fold(
    seg: &[GlobUnit<u8>],
    slice: &[u8],
    ascii_fold: bool,
    work_budget: &mut usize,
) -> Result<bool, GlobBudgetExceeded> {
    if seg.len() != slice.len() {
        return Ok(false);
    }
    for (&unit, &b) in seg.iter().zip(slice.iter()) {
        consume_work(work_budget, 1)?;
        if let GlobUnit::Lit(expected) = unit {
            if !eq_byte(b, expected, ascii_fold) {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

fn find_segment_bytes(
    seg: &[GlobUnit<u8>],
    hay: &[u8],
    ascii_fold: bool,
    work_budget: &mut usize,
) -> Result<Option<(usize, usize)>, GlobBudgetExceeded> {
    if seg.is_empty() {
        return Ok(Some((0, 0)));
    }
    if hay.len() < seg.len() {
        return Ok(None);
    }

    let (run_start, run_len) = longest_literal_run(seg);
    if run_len == seg.len() {
        let lit: Vec<u8> = seg
            .iter()
            .filter_map(|&u| match u {
                GlobUnit::Lit(b) => Some(b),
                GlobUnit::Any => None,
            })
            .collect();
        let lps = build_lps_bytes(&lit, ascii_fold);
        let Some(pos) = kmp_find_bytes_with_lps(hay, &lit, &lps, ascii_fold, work_budget)? else {
            return Ok(None);
        };
        return Ok(Some((pos, pos.saturating_add(seg.len()))));
    }

    if run_len >= 2 {
        let lit: Vec<u8> = seg
            .get(run_start..run_start.saturating_add(run_len))
            .unwrap_or(&[])
            .iter()
            .filter_map(|&u| match u {
                GlobUnit::Lit(b) => Some(b),
                GlobUnit::Any => None,
            })
            .collect();
        let lps = build_lps_bytes(&lit, ascii_fold);
        let after_lit = seg.len().saturating_sub(run_start.saturating_add(run_len));
        let max_end = hay.len().saturating_sub(after_lit);
        let mut search_start = run_start;

        while search_start <= max_end {
            consume_work(work_budget, 1)?;
            let Some(search_slice) = hay.get(search_start..max_end) else {
                return Ok(None);
            };
            let Some(rel) =
                kmp_find_bytes_with_lps(search_slice, &lit, &lps, ascii_fold, work_budget)?
            else {
                return Ok(None);
            };
            let lit_pos = search_start.saturating_add(rel);
            let cand_start = lit_pos.saturating_sub(run_start);
            let cand_end = cand_start.saturating_add(seg.len());
            if let Some(cand) = hay.get(cand_start..cand_end) {
                let pre_ok = match_seg_bytes_fold(
                    seg.get(..run_start).unwrap_or(&[]),
                    cand.get(..run_start).unwrap_or(&[]),
                    ascii_fold,
                    work_budget,
                )?;
                let post_ok = if pre_ok {
                    match_seg_bytes_fold(
                        seg.get(run_start.saturating_add(run_len)..).unwrap_or(&[]),
                        cand.get(run_start.saturating_add(run_len)..).unwrap_or(&[]),
                        ascii_fold,
                        work_budget,
                    )?
                } else {
                    false
                };
                if pre_ok && post_ok {
                    return Ok(Some((cand_start, cand_end)));
                }
            }
            search_start = lit_pos.saturating_add(1);
        }
        return Ok(None);
    }

    let max_offset = hay.len().saturating_sub(seg.len());
    for offset in 0..=max_offset {
        consume_work(work_budget, 1)?;
        let Some(cand) = hay.get(offset..offset.saturating_add(seg.len())) else {
            return Ok(None);
        };
        if match_seg_bytes_fold(seg, cand, ascii_fold, work_budget)? {
            return Ok(Some((offset, offset.saturating_add(seg.len()))));
        }
    }
    Ok(None)
}

fn extract_captures_bytes(
    parsed: &ParsedGlob<u8>,
    subject: &[u8],
    spans: &[(usize, usize)],
    max_capture_bytes: usize,
) -> Vec<SieveBytes> {
    let mut captures = Vec::with_capacity(MAX_MATCH_CAPTURES);
    let full = subject
        .get(..subject.len().min(max_capture_bytes))
        .unwrap_or(&[]);
    captures.push(SieveBytes::from_vec(full.to_vec()));

    for j in 0..parsed.segments.len() {
        if captures.len() >= MAX_MATCH_CAPTURES {
            break;
        }
        let Some(&(seg_start, _seg_end)) = spans.get(j) else {
            break;
        };
        if j > 0 {
            let prev_end = spans.get(j.saturating_sub(1)).map_or(0, |&(_, e)| e);
            let star_bytes = subject.get(prev_end..seg_start).unwrap_or(&[]);
            let capped = star_bytes
                .get(..star_bytes.len().min(max_capture_bytes))
                .unwrap_or(&[]);
            captures.push(SieveBytes::from_vec(capped.to_vec()));
            if captures.len() >= MAX_MATCH_CAPTURES {
                break;
            }
        }
        for (unit_idx, &unit) in parsed.segment(j).iter().enumerate() {
            if unit == GlobUnit::Any {
                let pos = seg_start.saturating_add(unit_idx);
                let byte = subject.get(pos..pos.saturating_add(1)).unwrap_or(&[]);
                let capped = byte.get(..byte.len().min(max_capture_bytes)).unwrap_or(&[]);
                captures.push(SieveBytes::from_vec(capped.to_vec()));
                if captures.len() >= MAX_MATCH_CAPTURES {
                    break;
                }
            }
        }
    }

    captures
}

#[allow(dead_code)]
fn extract_captures_str_from_byte_spans(
    parsed: &ParsedGlob<u8>,
    subject: &str,
    spans: &[(usize, usize)],
    max_capture_bytes: usize,
) -> Result<Vec<String>, MatchError> {
    let mut captures = Vec::with_capacity(MAX_MATCH_CAPTURES);
    captures.push(String::from(truncate_utf8_at_most(
        subject,
        max_capture_bytes,
    )));

    for j in 0..parsed.segments.len() {
        if captures.len() >= MAX_MATCH_CAPTURES {
            break;
        }
        let Some(&(seg_start, _seg_end)) = spans.get(j) else {
            break;
        };
        if j > 0 {
            let prev_end = spans.get(j.saturating_sub(1)).map_or(0, |&(_, e)| e);
            let star_slice = subject
                .get(prev_end..seg_start)
                .ok_or(MatchError::InvalidUtf8)?;
            captures.push(String::from(truncate_utf8_at_most(
                star_slice,
                max_capture_bytes,
            )));
            if captures.len() >= MAX_MATCH_CAPTURES {
                break;
            }
        }
        for (unit_idx, &unit) in parsed.segment(j).iter().enumerate() {
            if unit == GlobUnit::Any {
                let pos = seg_start.saturating_add(unit_idx);
                let ch_slice = subject
                    .get(pos..pos.saturating_add(1))
                    .ok_or(MatchError::InvalidUtf8)?;
                captures.push(String::from(truncate_utf8_at_most(
                    ch_slice,
                    max_capture_bytes,
                )));
                if captures.len() >= MAX_MATCH_CAPTURES {
                    break;
                }
            }
        }
    }

    Ok(captures)
}

fn match_prefix_str(
    seg: &[GlobUnit<char>],
    s: &str,
    work_budget: &mut usize,
) -> Result<Option<usize>, GlobBudgetExceeded> {
    let mut chars = s.char_indices();
    let mut end_byte = 0usize;
    for &unit in seg {
        consume_work(work_budget, 1)?;
        let Some((idx, ch)) = chars.next() else {
            return Ok(None);
        };
        if let GlobUnit::Lit(expected) = unit {
            if ch.to_ascii_lowercase() != expected {
                return Ok(None);
            }
        }
        end_byte = idx.saturating_add(ch.len_utf8());
    }
    Ok(Some(end_byte))
}

fn match_suffix_str(
    seg: &[GlobUnit<char>],
    s: &str,
    work_budget: &mut usize,
) -> Result<Option<usize>, GlobBudgetExceeded> {
    if seg.is_empty() {
        return Ok(Some(s.len()));
    }
    let mut chars = s.char_indices().rev();
    let mut start_byte = s.len();
    for &unit in seg.iter().rev() {
        consume_work(work_budget, 1)?;
        let Some((idx, ch)) = chars.next() else {
            return Ok(None);
        };
        if let GlobUnit::Lit(expected) = unit {
            if ch.to_ascii_lowercase() != expected {
                return Ok(None);
            }
        }
        start_byte = idx;
    }
    Ok(Some(start_byte))
}

fn match_parsed_str(
    parsed: &ParsedGlob<char>,
    subject: &str,
    capture: bool,
    work_budget: &mut usize,
) -> Result<Option<Vec<(usize, usize)>>, GlobBudgetExceeded> {
    consume_work(work_budget, subject.len())?;
    let subject_is_ascii = subject.is_ascii();
    match_parsed_str_with_ascii(parsed, subject, subject_is_ascii, capture, work_budget)
}

fn match_parsed_str_with_ascii(
    parsed: &ParsedGlob<char>,
    subject: &str,
    subject_is_ascii: bool,
    capture: bool,
    work_budget: &mut usize,
) -> Result<Option<Vec<(usize, usize)>>, GlobBudgetExceeded> {
    let seg_count = parsed.segments.len();
    let mut spans = if capture {
        Vec::with_capacity(seg_count)
    } else {
        Vec::new()
    };

    if seg_count <= 1 {
        let s0 = parsed.segment(0);
        let Some(end_byte) = match_prefix_str(s0, subject, work_budget)? else {
            return Ok(None);
        };
        if end_byte != subject.len() {
            return Ok(None);
        }
        if capture {
            spans.push((0, subject.len()));
        }
        return Ok(Some(spans));
    }

    let s0 = parsed.segment(0);
    let Some(mut cursor) = match_prefix_str(s0, subject, work_budget)? else {
        return Ok(None);
    };
    if capture {
        spans.push((0, cursor));
    }

    let last_idx = seg_count.saturating_sub(1);
    let sk = parsed.segment(last_idx);
    let Some(remaining) = subject.get(cursor..) else {
        return Ok(None);
    };
    let Some(rel_suffix_start) = match_suffix_str(sk, remaining, work_budget)? else {
        return Ok(None);
    };
    let suffix_start = cursor.saturating_add(rel_suffix_start);

    for j in 1..last_idx {
        let sj = parsed.segment(j);
        if sj.is_empty() {
            if capture {
                spans.push((cursor, cursor));
            }
            continue;
        }
        let Some(hay) = subject.get(cursor..suffix_start) else {
            return Ok(None);
        };
        let Some((rel_start, rel_end)) = find_segment_str(sj, hay, subject_is_ascii, work_budget)?
        else {
            return Ok(None);
        };
        let abs_start = cursor.saturating_add(rel_start);
        let abs_end = cursor.saturating_add(rel_end);
        if capture {
            spans.push((abs_start, abs_end));
        }
        cursor = abs_end;
    }

    if capture {
        spans.push((suffix_start, subject.len()));
    }
    Ok(Some(spans))
}

fn build_lps_chars(needle: &[char]) -> Vec<usize> {
    let mut lps = vec![0usize; needle.len()];
    let mut prefix_len = 0usize;
    let mut idx = 1usize;

    while idx < needle.len() {
        let (Some(&cur), Some(&prev)) = (needle.get(idx), needle.get(prefix_len)) else {
            break;
        };
        if cur == prev {
            prefix_len = prefix_len.saturating_add(1);
            if let Some(slot) = lps.get_mut(idx) {
                *slot = prefix_len;
            }
            idx = idx.saturating_add(1);
        } else if prefix_len != 0 {
            prefix_len = lps.get(prefix_len.saturating_sub(1)).copied().unwrap_or(0);
        } else {
            idx = idx.saturating_add(1);
        }
    }
    lps
}

fn kmp_find_str_casemap_with_lps(
    hay: &str,
    needle: &[char],
    lps: &[usize],
    needle_byte_len: usize,
    work_budget: &mut usize,
) -> Result<Option<(usize, usize)>, GlobBudgetExceeded> {
    if needle.is_empty() {
        return Ok(Some((0, 0)));
    }
    let mut ni = 0usize;
    for (byte_idx, ch) in hay.char_indices() {
        consume_work(work_budget, 1)?;
        let lc = ch.to_ascii_lowercase();
        while ni > 0 && needle.get(ni).copied() != Some(lc) {
            consume_work(work_budget, 1)?;
            ni = lps.get(ni.saturating_sub(1)).copied().unwrap_or(0);
        }
        if needle.get(ni).copied() == Some(lc) {
            ni = ni.saturating_add(1);
            if ni == needle.len() {
                let end_byte = byte_idx.saturating_add(ch.len_utf8());
                let start_byte = end_byte.saturating_sub(needle_byte_len);
                return Ok(Some((start_byte, end_byte)));
            }
        }
    }
    Ok(None)
}

fn find_segment_str(
    seg: &[GlobUnit<char>],
    hay: &str,
    subject_is_ascii: bool,
    work_budget: &mut usize,
) -> Result<Option<(usize, usize)>, GlobBudgetExceeded> {
    if seg.is_empty() {
        return Ok(Some((0, 0)));
    }
    if hay.len() < seg.len() {
        return Ok(None);
    }

    if subject_is_ascii
        && seg
            .iter()
            .all(|&u| matches!(u, GlobUnit::Any) || matches!(u, GlobUnit::Lit(c) if c.is_ascii()))
    {
        let byte_seg: Vec<GlobUnit<u8>> = seg
            .iter()
            .map(|&u| match u {
                GlobUnit::Lit(c) => GlobUnit::Lit(c as u8),
                GlobUnit::Any => GlobUnit::Any,
            })
            .collect();
        return find_segment_bytes(&byte_seg, hay.as_bytes(), true, work_budget);
    }

    let (run_start, run_len) = longest_literal_run(seg);
    if run_len == seg.len() {
        let lit: Vec<char> = seg
            .iter()
            .filter_map(|&u| match u {
                GlobUnit::Lit(c) => Some(c),
                GlobUnit::Any => None,
            })
            .collect();
        let lps = build_lps_chars(&lit);
        let needle_byte_len: usize = lit.iter().map(|c| c.len_utf8()).sum();
        return kmp_find_str_casemap_with_lps(hay, &lit, &lps, needle_byte_len, work_budget);
    }

    if run_len >= 2 {
        let lit: Vec<char> = seg
            .get(run_start..run_start.saturating_add(run_len))
            .unwrap_or(&[])
            .iter()
            .filter_map(|&u| match u {
                GlobUnit::Lit(c) => Some(c),
                GlobUnit::Any => None,
            })
            .collect();
        let lps = build_lps_chars(&lit);
        let needle_byte_len: usize = lit.iter().map(|c| c.len_utf8()).sum();
        let pre_seg = seg.get(..run_start).unwrap_or(&[]);
        let post_seg = seg.get(run_start.saturating_add(run_len)..).unwrap_or(&[]);

        let mut search_byte = if run_start == 0 {
            0usize
        } else {
            consume_work(work_budget, run_start)?;
            let Some((idx, ch)) = hay.char_indices().nth(run_start.saturating_sub(1)) else {
                return Ok(None);
            };
            idx.saturating_add(ch.len_utf8())
        };

        while search_byte <= hay.len() {
            consume_work(work_budget, 1)?;
            let Some(search_slice) = hay.get(search_byte..) else {
                return Ok(None);
            };
            let Some((rel_lit_start, rel_lit_end)) = kmp_find_str_casemap_with_lps(
                search_slice,
                &lit,
                &lps,
                needle_byte_len,
                work_budget,
            )?
            else {
                return Ok(None);
            };
            let lit_start = search_byte.saturating_add(rel_lit_start);
            let lit_end = search_byte.saturating_add(rel_lit_end);

            let cand_start = if run_start == 0 {
                lit_start
            } else {
                consume_work(work_budget, run_start)?;
                let Some(prefix) = hay.get(..lit_start) else {
                    return Ok(None);
                };
                let Some((start, _)) = prefix.char_indices().rev().nth(run_start.saturating_sub(1))
                else {
                    return Ok(None);
                };
                start
            };

            let Some(pre_slice) = hay.get(cand_start..lit_start) else {
                return Ok(None);
            };
            let pre_ok = match_prefix_str(pre_seg, pre_slice, work_budget)?
                == Some(lit_start.saturating_sub(cand_start));
            if pre_ok {
                let Some(post_slice) = hay.get(lit_end..) else {
                    return Ok(None);
                };
                if let Some(post_len) = match_prefix_str(post_seg, post_slice, work_budget)? {
                    return Ok(Some((cand_start, lit_end.saturating_add(post_len))));
                }
            }

            let step = hay
                .get(lit_start..)
                .and_then(|s| s.chars().next())
                .map_or(1, char::len_utf8);
            search_byte = lit_start.saturating_add(step);
        }
        return Ok(None);
    }

    for (start_byte, _) in hay.char_indices() {
        consume_work(work_budget, 1)?;
        let Some(sub) = hay.get(start_byte..) else {
            break;
        };
        if sub.len() < seg.len() {
            break;
        }
        if let Some(rel_end) = match_prefix_str(seg, sub, work_budget)? {
            return Ok(Some((start_byte, start_byte.saturating_add(rel_end))));
        }
    }
    Ok(None)
}

fn extract_captures_str(
    parsed: &ParsedGlob<char>,
    subject: &str,
    spans: &[(usize, usize)],
    max_capture_bytes: usize,
) -> Vec<String> {
    let mut captures = Vec::with_capacity(MAX_MATCH_CAPTURES);
    captures.push(String::from(truncate_utf8_at_most(
        subject,
        max_capture_bytes,
    )));

    for j in 0..parsed.segments.len() {
        if captures.len() >= MAX_MATCH_CAPTURES {
            break;
        }
        let Some(&(seg_start, seg_end)) = spans.get(j) else {
            break;
        };
        if j > 0 {
            let prev_end = spans.get(j.saturating_sub(1)).map_or(0, |&(_, e)| e);
            let star_str = subject.get(prev_end..seg_start).unwrap_or("");
            captures.push(String::from(truncate_utf8_at_most(
                star_str,
                max_capture_bytes,
            )));
            if captures.len() >= MAX_MATCH_CAPTURES {
                break;
            }
        }
        let seg_slice = subject.get(seg_start..seg_end).unwrap_or("");
        for (&unit, (rel_idx, ch)) in parsed.segment(j).iter().zip(seg_slice.char_indices()) {
            if unit == GlobUnit::Any {
                let start = seg_start.saturating_add(rel_idx);
                let end = start.saturating_add(ch.len_utf8());
                let ch_str = subject.get(start..end).unwrap_or("");
                captures.push(String::from(truncate_utf8_at_most(
                    ch_str,
                    max_capture_bytes,
                )));
                if captures.len() >= MAX_MATCH_CAPTURES {
                    break;
                }
            }
        }
    }

    captures
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CasemapUnit {
    Char(char),
    RawByte(u8),
}

struct CasemapUnitIter<'a> {
    bytes: &'a [u8],
    offset: usize,
    pending_valid: Option<(&'a str, usize)>,
    pending_invalid: Option<(&'a [u8], usize)>,
}

impl<'a> CasemapUnitIter<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            offset: 0,
            pending_valid: None,
            pending_invalid: None,
        }
    }

    fn next_unit(&mut self) -> Option<(CasemapUnit, usize, usize)> {
        loop {
            if let Some((valid, base)) = self.pending_valid {
                if let Some(ch) = valid.chars().next() {
                    let len = ch.len_utf8();
                    self.pending_valid = valid
                        .get(len..)
                        .filter(|s| !s.is_empty())
                        .map(|s| (s, base.saturating_add(len)));
                    let start = base;
                    let end = base.saturating_add(len);
                    return Some((CasemapUnit::Char(ch.to_ascii_lowercase()), start, end));
                }
                self.pending_valid = None;
            }

            if let Some((invalid, base)) = self.pending_invalid {
                if let Some((&b, rest)) = invalid.split_first() {
                    self.pending_invalid = if rest.is_empty() {
                        None
                    } else {
                        Some((rest, base.saturating_add(1)))
                    };
                    return Some((CasemapUnit::RawByte(b), base, base.saturating_add(1)));
                }
                self.pending_invalid = None;
            }

            let tail = self.bytes.get(self.offset..)?;
            if tail.is_empty() {
                return None;
            }
            let chunk = tail.utf8_chunks().next()?;
            let valid = chunk.valid();
            let invalid = chunk.invalid();
            let valid_len = valid.len();
            let invalid_len = invalid.len();
            let chunk_start = self.offset;
            self.offset = self
                .offset
                .saturating_add(valid_len)
                .saturating_add(invalid_len);

            if !invalid.is_empty() {
                self.pending_invalid = Some((invalid, chunk_start.saturating_add(valid_len)));
            }
            if !valid.is_empty() {
                self.pending_valid = Some((valid, chunk_start));
            }
        }
    }
}

fn match_unit_char(glob_unit: GlobUnit<char>, unit: CasemapUnit) -> bool {
    match glob_unit {
        GlobUnit::Any => true,
        GlobUnit::Lit(expected) => matches!(unit, CasemapUnit::Char(actual) if actual == expected),
    }
}

fn match_prefix_casemap_raw(
    seg: &[GlobUnit<char>],
    bytes: &[u8],
    work_budget: &mut usize,
) -> Result<Option<usize>, GlobBudgetExceeded> {
    let mut iter = CasemapUnitIter::new(bytes);
    let mut end_byte = 0usize;
    for &g_unit in seg {
        consume_work(work_budget, 1)?;
        let Some((unit, _start, end)) = iter.next_unit() else {
            return Ok(None);
        };
        if !match_unit_char(g_unit, unit) {
            return Ok(None);
        }
        end_byte = end;
    }
    Ok(Some(end_byte))
}

fn match_suffix_casemap_raw(
    seg: &[GlobUnit<char>],
    bytes: &[u8],
    work_budget: &mut usize,
) -> Result<Option<usize>, GlobBudgetExceeded> {
    if seg.is_empty() {
        return Ok(Some(bytes.len()));
    }
    let needed = seg.len();
    let mut ring: VecDeque<(CasemapUnit, usize)> = VecDeque::with_capacity(needed);
    let mut iter = CasemapUnitIter::new(bytes);
    while let Some((unit, start, _end)) = iter.next_unit() {
        consume_work(work_budget, 1)?;
        if ring.len() == needed {
            ring.pop_front();
        }
        ring.push_back((unit, start));
    }
    if ring.len() < needed {
        return Ok(None);
    }
    for (&g_unit, &(unit, _)) in seg.iter().zip(ring.iter()) {
        consume_work(work_budget, 1)?;
        if !match_unit_char(g_unit, unit) {
            return Ok(None);
        }
    }
    Ok(ring.front().map(|&(_, start)| start))
}

fn match_parsed_casemap_raw(
    parsed: &ParsedGlob<char>,
    subject: &[u8],
    capture: bool,
    work_budget: &mut usize,
) -> Result<Option<Vec<(usize, usize)>>, GlobBudgetExceeded> {
    let seg_count = parsed.segments.len();
    let mut spans = if capture {
        Vec::with_capacity(seg_count)
    } else {
        Vec::new()
    };

    if seg_count <= 1 {
        let s0 = parsed.segment(0);
        let Some(end_byte) = match_prefix_casemap_raw(s0, subject, work_budget)? else {
            return Ok(None);
        };
        if end_byte != subject.len() {
            return Ok(None);
        }
        if capture {
            spans.push((0, subject.len()));
        }
        return Ok(Some(spans));
    }

    let s0 = parsed.segment(0);
    let Some(mut cursor) = match_prefix_casemap_raw(s0, subject, work_budget)? else {
        return Ok(None);
    };
    if capture {
        spans.push((0, cursor));
    }

    let last_idx = seg_count.saturating_sub(1);
    let sk = parsed.segment(last_idx);
    let Some(remaining) = subject.get(cursor..) else {
        return Ok(None);
    };
    let Some(rel_suffix_start) = match_suffix_casemap_raw(sk, remaining, work_budget)? else {
        return Ok(None);
    };
    let suffix_start = cursor.saturating_add(rel_suffix_start);

    for j in 1..last_idx {
        let sj = parsed.segment(j);
        if sj.is_empty() {
            if capture {
                spans.push((cursor, cursor));
            }
            continue;
        }
        let Some(hay) = subject.get(cursor..suffix_start) else {
            return Ok(None);
        };
        let Some((rel_start, rel_end)) = find_segment_casemap_raw(sj, hay, work_budget)? else {
            return Ok(None);
        };
        let abs_start = cursor.saturating_add(rel_start);
        let abs_end = cursor.saturating_add(rel_end);
        if capture {
            spans.push((abs_start, abs_end));
        }
        cursor = abs_end;
    }

    if capture {
        spans.push((suffix_start, subject.len()));
    }
    Ok(Some(spans))
}

fn kmp_find_casemap_raw_with_lps(
    hay: &[u8],
    needle: &[char],
    lps: &[usize],
    needle_byte_len: usize,
    work_budget: &mut usize,
) -> Result<Option<(usize, usize)>, GlobBudgetExceeded> {
    if needle.is_empty() {
        return Ok(Some((0, 0)));
    }
    let mut ni = 0usize;
    let mut iter = CasemapUnitIter::new(hay);
    while let Some((unit, _start, end_byte)) = iter.next_unit() {
        consume_work(work_budget, 1)?;
        match unit {
            CasemapUnit::Char(lc) => {
                while ni > 0 && needle.get(ni).copied() != Some(lc) {
                    consume_work(work_budget, 1)?;
                    ni = lps.get(ni.saturating_sub(1)).copied().unwrap_or(0);
                }
                if needle.get(ni).copied() == Some(lc) {
                    ni = ni.saturating_add(1);
                    if ni == needle.len() {
                        let start_byte = end_byte.saturating_sub(needle_byte_len);
                        return Ok(Some((start_byte, end_byte)));
                    }
                }
            }
            CasemapUnit::RawByte(_) => {
                ni = 0;
            }
        }
    }
    Ok(None)
}

fn find_segment_casemap_raw(
    seg: &[GlobUnit<char>],
    hay: &[u8],
    work_budget: &mut usize,
) -> Result<Option<(usize, usize)>, GlobBudgetExceeded> {
    if seg.is_empty() {
        return Ok(Some((0, 0)));
    }
    if hay.len() < seg.len() {
        return Ok(None);
    }

    let (run_start, run_len) = longest_literal_run(seg);
    if run_len == seg.len() {
        let lit: Vec<char> = seg
            .iter()
            .filter_map(|&u| match u {
                GlobUnit::Lit(c) => Some(c),
                GlobUnit::Any => None,
            })
            .collect();
        let lps = build_lps_chars(&lit);
        let needle_byte_len: usize = lit.iter().map(|c| c.len_utf8()).sum();
        return kmp_find_casemap_raw_with_lps(hay, &lit, &lps, needle_byte_len, work_budget);
    }

    if run_len >= 2 {
        let lit: Vec<char> = seg
            .get(run_start..run_start.saturating_add(run_len))
            .unwrap_or(&[])
            .iter()
            .filter_map(|&u| match u {
                GlobUnit::Lit(c) => Some(c),
                GlobUnit::Any => None,
            })
            .collect();
        let lps = build_lps_chars(&lit);
        let needle_byte_len: usize = lit.iter().map(|c| c.len_utf8()).sum();
        let pre_seg = seg.get(..run_start).unwrap_or(&[]);
        let post_seg = seg.get(run_start.saturating_add(run_len)..).unwrap_or(&[]);

        let mut unit_iter = CasemapUnitIter::new(hay);
        let mut ring: VecDeque<usize> = VecDeque::with_capacity(run_start);
        let mut cursor_pos = 0usize;
        for _ in 0..run_start {
            consume_work(work_budget, 1)?;
            let Some((_u, start, end)) = unit_iter.next_unit() else {
                return Ok(None);
            };
            ring.push_back(start);
            cursor_pos = end;
        }
        let mut search_byte = cursor_pos;

        while search_byte <= hay.len() {
            consume_work(work_budget, 1)?;
            let Some(search_slice) = hay.get(search_byte..) else {
                return Ok(None);
            };
            let Some((rel_lit_start, rel_lit_end)) = kmp_find_casemap_raw_with_lps(
                search_slice,
                &lit,
                &lps,
                needle_byte_len,
                work_budget,
            )?
            else {
                return Ok(None);
            };
            let lit_start = search_byte.saturating_add(rel_lit_start);
            let lit_end = search_byte.saturating_add(rel_lit_end);

            let cand_start = if run_start == 0 {
                lit_start
            } else {
                while cursor_pos < lit_start {
                    consume_work(work_budget, 1)?;
                    let Some((_u, start, end)) = unit_iter.next_unit() else {
                        return Ok(None);
                    };
                    if ring.len() == run_start {
                        ring.pop_front();
                    }
                    ring.push_back(start);
                    cursor_pos = end;
                }
                if ring.len() < run_start || cursor_pos != lit_start {
                    return Ok(None);
                }
                let Some(&front) = ring.front() else {
                    return Ok(None);
                };
                front
            };

            let Some(pre_slice) = hay.get(cand_start..lit_start) else {
                return Ok(None);
            };
            let pre_ok = match_prefix_casemap_raw(pre_seg, pre_slice, work_budget)?
                == Some(lit_start.saturating_sub(cand_start));
            if pre_ok {
                let Some(post_slice) = hay.get(lit_end..) else {
                    return Ok(None);
                };
                if let Some(post_len) = match_prefix_casemap_raw(post_seg, post_slice, work_budget)?
                {
                    return Ok(Some((cand_start, lit_end.saturating_add(post_len))));
                }
            }

            if run_start > 0 {
                let Some((_u, start, end)) = unit_iter.next_unit() else {
                    return Ok(None);
                };
                if ring.len() == run_start {
                    ring.pop_front();
                }
                ring.push_back(start);
                cursor_pos = end;
                search_byte = end;
            } else {
                let Some(hay_from_lit) = hay.get(lit_start..) else {
                    return Ok(None);
                };
                let mut step_iter = CasemapUnitIter::new(hay_from_lit);
                let Some((_u, _s, rel_next)) = step_iter.next_unit() else {
                    return Ok(None);
                };
                search_byte = lit_start.saturating_add(rel_next);
            }
        }
        return Ok(None);
    }

    let mut cand_iter = CasemapUnitIter::new(hay);
    while let Some((_unit, start_byte, _end)) = cand_iter.next_unit() {
        consume_work(work_budget, 1)?;
        let Some(sub) = hay.get(start_byte..) else {
            break;
        };
        if sub.len() < seg.len() {
            break;
        }
        if let Some(rel_end) = match_prefix_casemap_raw(seg, sub, work_budget)? {
            return Ok(Some((start_byte, start_byte.saturating_add(rel_end))));
        }
    }
    Ok(None)
}

fn extract_captures_casemap_raw(
    parsed: &ParsedGlob<char>,
    subject: &[u8],
    spans: &[(usize, usize)],
    max_capture_bytes: usize,
) -> Vec<SieveBytes> {
    let mut captures = Vec::with_capacity(MAX_MATCH_CAPTURES);
    let full = subject
        .get(..subject.len().min(max_capture_bytes))
        .unwrap_or(&[]);
    captures.push(SieveBytes::from_vec(full.to_vec()));

    for j in 0..parsed.segments.len() {
        if captures.len() >= MAX_MATCH_CAPTURES {
            break;
        }
        let Some(&(seg_start, seg_end)) = spans.get(j) else {
            break;
        };
        if j > 0 {
            let prev_end = spans.get(j.saturating_sub(1)).map_or(0, |&(_, e)| e);
            let star_bytes = subject.get(prev_end..seg_start).unwrap_or(&[]);
            let capped = star_bytes
                .get(..star_bytes.len().min(max_capture_bytes))
                .unwrap_or(&[]);
            captures.push(SieveBytes::from_vec(capped.to_vec()));
            if captures.len() >= MAX_MATCH_CAPTURES {
                break;
            }
        }
        let seg_slice = subject.get(seg_start..seg_end).unwrap_or(&[]);
        let mut iter = CasemapUnitIter::new(seg_slice);
        for &unit in parsed.segment(j) {
            let Some((_u, rel_start, rel_end)) = iter.next_unit() else {
                break;
            };
            if unit == GlobUnit::Any {
                let start = seg_start.saturating_add(rel_start);
                let end = seg_start.saturating_add(rel_end);
                let slice = subject.get(start..end).unwrap_or(&[]);
                let capped = slice
                    .get(..slice.len().min(max_capture_bytes))
                    .unwrap_or(&[]);
                captures.push(SieveBytes::from_vec(capped.to_vec()));
                if captures.len() >= MAX_MATCH_CAPTURES {
                    break;
                }
            }
        }
    }

    captures
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ascii_casemap_is_ascii_only() {
        assert_eq!(
            compare_str(ComparatorKind::AsciiCasemap, "Hello", "hELLO"),
            Ordering::Equal
        );
        // Non-ASCII UTF-8 letters must NOT be Unicode-folded by i;ascii-casemap.
        assert_ne!(
            compare_str(ComparatorKind::AsciiCasemap, "Ä", "ä"),
            Ordering::Equal
        );
        assert_ne!(
            compare_str(ComparatorKind::AsciiCasemap, "É", "é"),
            Ordering::Equal
        );
        assert!(!match_is(
            ComparatorKind::AsciiCasemap,
            "Über".as_bytes(),
            "über".as_bytes()
        ));
        assert!(match_is(
            ComparatorKind::AsciiCasemap,
            "ÜBER".as_bytes(),
            "Über".as_bytes()
        ));
        assert!(!match_is(
            ComparatorKind::AsciiCasemap,
            "ÜBER".as_bytes(),
            "über".as_bytes()
        ));
    }

    #[test]
    fn octet_is_exact_bytes() {
        assert_eq!(
            compare_bytes(ComparatorKind::Octet, b"ABC", b"abc"),
            Ordering::Less
        );
        assert!(match_is(
            ComparatorKind::Octet,
            b"\xff\x00abc",
            b"\xff\x00abc"
        ));
        assert!(!match_is(
            ComparatorKind::Octet,
            b"\xff\x00ABC",
            b"\xff\x00abc"
        ));
        assert_eq!(
            match_contains(ComparatorKind::Octet, b"\xfe\xff\x01\x02", b"\xff\x01"),
            Ok(true)
        );
    }

    #[test]
    fn ascii_numeric_arbitrary_length_and_infinity() {
        // 100-digit numbers without integer overflow.
        let num_100_a = format!("000{}", "9".repeat(100));
        let num_100_b = format!("1{}", "0".repeat(100));
        assert_eq!(
            compare_str(ComparatorKind::AsciiNumeric, &num_100_a, &num_100_b),
            Ordering::Less
        );
        let num_100_same = "9".repeat(100);
        assert_eq!(
            compare_str(ComparatorKind::AsciiNumeric, &num_100_a, &num_100_same),
            Ordering::Equal
        );

        // Leading zeros & trailing non-digits.
        assert_eq!(
            compare_str(ComparatorKind::AsciiNumeric, "0000", "0"),
            Ordering::Equal
        );
        assert_eq!(
            compare_str(ComparatorKind::AsciiNumeric, "007bond", "7xyz"),
            Ordering::Equal
        );

        // Non-numeric strings are +infinity and equal to each other.
        assert_eq!(
            compare_str(ComparatorKind::AsciiNumeric, "abc", ""),
            Ordering::Equal
        );
        assert_eq!(
            compare_str(ComparatorKind::AsciiNumeric, " 42", "hello"),
            Ordering::Equal
        );
        assert_eq!(
            compare_str(ComparatorKind::AsciiNumeric, "abc", &num_100_b),
            Ordering::Greater
        );
        assert_eq!(
            compare_str(ComparatorKind::AsciiNumeric, &num_100_b, "abc"),
            Ordering::Less
        );

        assert_eq!(
            match_contains(ComparatorKind::AsciiNumeric, b"123", b"1"),
            Err(MatchError::UnsupportedMatchType)
        );
    }

    #[test]
    fn contains_kmp_and_short_paths() {
        let long_needle = format!("{}b", "a".repeat(60));
        let long_haystack = format!("{}ab", "a".repeat(200));
        assert_eq!(
            match_contains(
                ComparatorKind::AsciiCasemap,
                long_haystack.as_bytes(),
                long_needle.to_uppercase().as_bytes()
            ),
            Ok(true)
        );
        let missing = format!("{}c", "a".repeat(60));
        assert_eq!(
            match_contains(
                ComparatorKind::Octet,
                long_haystack.as_bytes(),
                missing.as_bytes()
            ),
            Ok(false)
        );
        assert_eq!(match_contains(ComparatorKind::Octet, b"", b""), Ok(true));
    }

    #[test]
    fn matches_pathological_non_backtracking() {
        let pattern = "*a*a*a*a*a*a*b";
        let subject = format!("{}c", "a".repeat(50_000));
        let res = match_glob_str(
            ComparatorKind::AsciiCasemap,
            pattern,
            &subject,
            1024,
            128 * 1024,
            1024,
            true,
        );
        assert_eq!(res, Ok(None));

        // Same pathological pattern with many 'a's and a trailing 'a' instead of 'b' (no 'b').
        let pattern2 = "*a*a*a*a*a*a*b*c";
        let subject2 = format!("{}c", "a".repeat(10_000));
        let res2 = match_glob_str(
            ComparatorKind::AsciiCasemap,
            pattern2,
            &subject2,
            1024,
            128 * 1024,
            1024,
            false,
        );
        assert_eq!(res2, Ok(None));

        // Long interior literal segment against 512 KiB subject must run in linear O(N+M) time.
        let kmp_pattern = format!("*{}b*", "a".repeat(1021));
        let kmp_subject = "a".repeat(524_288);
        let res3 = match_glob_str(
            ComparatorKind::AsciiCasemap,
            &kmp_pattern,
            &kmp_subject,
            1024,
            512 * 1024,
            1024,
            false,
        );
        assert_eq!(res3, Ok(None));

        // Question mark + long literal subrun KMP anchoring on non-ASCII UTF-8.
        let anchored_pat = format!("*?{}b*", "a".repeat(100));
        let anchored_subj = format!("é{}ac", "a".repeat(10_000));
        assert_eq!(
            match_glob_str(
                ComparatorKind::AsciiCasemap,
                &anchored_pat,
                &anchored_subj,
                1024,
                512 * 1024,
                1024,
                false,
            ),
            Ok(None)
        );
        let anchored_hit = format!("é{}abz", "a".repeat(120));
        assert_eq!(
            match_glob_str(
                ComparatorKind::AsciiCasemap,
                &anchored_pat,
                &anchored_hit,
                1024,
                512 * 1024,
                1024,
                true,
            )
            .ok()
            .flatten()
            .map(|c| c.len()),
            Some(4)
        );
    }

    #[test]
    fn matches_captures_question_and_star_ordering() {
        // RFC 5229 §3.2 non-greedy * with ? ordering.
        let res = match_glob_str(
            ComparatorKind::AsciiCasemap,
            "?*a?*",
            "xzzabyz",
            1024,
            1024,
            1024,
            true,
        )
        .unwrap_or(None);
        assert_eq!(
            res,
            Some(vec![
                String::from("xzzabyz"), // ${0}
                String::from("x"),       // ${1} (?)
                String::from("zz"),      // ${2} (*)
                String::from("b"),       // ${3} (?)
                String::from("yz"),      // ${4} (*)
            ])
        );

        // Non-greedy *?* on "ab": first * matches "", ? matches "a", second * matches "b".
        let res2 = match_glob_str(
            ComparatorKind::AsciiCasemap,
            "*?*",
            "ab",
            1024,
            1024,
            1024,
            true,
        )
        .unwrap_or(None);
        assert_eq!(
            res2,
            Some(vec![
                String::from("ab"),
                String::new(),
                String::from("a"),
                String::from("b"),
            ])
        );

        // Consecutive stars "**" assign "" to earlier stars and remaining span to the last star.
        let res3 = match_glob_str(
            ComparatorKind::AsciiCasemap,
            "a**b",
            "axxxb",
            1024,
            1024,
            1024,
            true,
        )
        .unwrap_or(None);
        assert_eq!(
            res3,
            Some(vec![
                String::from("axxxb"),
                String::new(),
                String::from("xxx"),
            ])
        );

        // More than 9 wildcards caps cleanly at ${0}..${9} (10 entries).
        let res4 = match_glob_str(
            ComparatorKind::AsciiCasemap,
            "????????????",
            "abcdefghijkl",
            1024,
            1024,
            1024,
            true,
        )
        .unwrap_or(None);
        assert_eq!(res4.as_ref().map(Vec::len), Some(10));

        // Capture byte cap truncates along UTF-8 scalar boundary without splitting multi-byte chars.
        let res5 = match_glob_str(
            ComparatorKind::AsciiCasemap,
            "*",
            "a€b",
            1024,
            1024,
            3,
            true,
        )
        .unwrap_or(None);
        // "a" (1 byte) + "€" (3 bytes) = 4 bytes > 3, so capped cleanly to "a".
        assert_eq!(res5, Some(vec![String::from("a"), String::from("a")]));
    }

    #[test]
    fn matches_escapes_and_utf8_units() {
        // Escaped *, ?, \, and \x -> x.
        assert_eq!(
            match_glob_str(
                ComparatorKind::AsciiCasemap,
                r"\*\?\\\x",
                "*?\\x",
                1024,
                1024,
                1024,
                false,
            ),
            Ok(Some(Vec::new()))
        );
        // Escaped backslash followed by wildcard *.
        assert_eq!(
            match_glob_str(
                ComparatorKind::AsciiCasemap,
                r"\\*",
                r"\abc",
                1024,
                1024,
                1024,
                true,
            ),
            Ok(Some(vec![String::from(r"\abc"), String::from("abc")]))
        );
        // Trailing lone backslash matches literal backslash without panicking.
        assert_eq!(
            match_glob_str(
                ComparatorKind::AsciiCasemap,
                "\\",
                "\\",
                1024,
                1024,
                1024,
                false,
            ),
            Ok(Some(Vec::new()))
        );
        // Unicode '?' matches one scalar under i;ascii-casemap, and one byte under i;octet.
        assert_eq!(
            match_glob_str(
                ComparatorKind::AsciiCasemap,
                "?",
                "€",
                1024,
                1024,
                1024,
                false,
            ),
            Ok(Some(Vec::new()))
        );
        assert_eq!(
            match_glob_str(ComparatorKind::Octet, "?", "€", 1024, 1024, 1024, false),
            Ok(None)
        );
        assert_eq!(
            match_glob_str(ComparatorKind::Octet, "???", "€", 1024, 1024, 1024, false),
            Ok(Some(Vec::new()))
        );
    }

    #[test]
    fn matches_limits_and_raw_bytes() {
        assert_eq!(
            match_glob_str(
                ComparatorKind::AsciiCasemap,
                "abcd",
                "abcd",
                3,
                100,
                1024,
                false,
            ),
            Err(MatchError::PatternTooLarge)
        );
        assert_eq!(
            match_glob_str(
                ComparatorKind::AsciiCasemap,
                "*",
                "abcdef",
                100,
                5,
                1024,
                false,
            ),
            Err(MatchError::SubjectTooLarge)
        );
        assert_eq!(
            match_glob_bytes(
                ComparatorKind::AsciiCasemap,
                b"\xff*",
                b"\xffabc",
                100,
                100,
                1024,
                false
            ),
            Err(MatchError::InvalidUtf8)
        );
        // Invalid UTF-8 in raw body subject under i;ascii-casemap still matches safely.
        assert_eq!(
            match_glob_bytes(
                ComparatorKind::AsciiCasemap,
                b"*HELLO*",
                b"\xff\xfehello\x80",
                100,
                100,
                1024,
                false
            ),
            Ok(Some(Vec::new()))
        );
    }

    #[test]
    fn evaluate_match_and_metadata_helpers() {
        assert_eq!(
            ComparatorKind::from_name("i;octet"),
            Some(ComparatorKind::Octet)
        );
        assert_eq!(
            ComparatorKind::from_name("i;ascii-casemap"),
            Some(ComparatorKind::AsciiCasemap)
        );
        assert_eq!(
            ComparatorKind::from_name("i;ascii-numeric"),
            Some(ComparatorKind::AsciiNumeric)
        );
        assert_eq!(ComparatorKind::from_name("I;OCTET"), None);
        assert_eq!(ComparatorKind::Octet.as_str(), "i;octet");

        let sb = SieveBytes::from_vec(b"abc".to_vec());
        assert_eq!(sb.as_str(), Some("abc"));
        assert_eq!(sb.len(), 3);
        assert!(!sb.is_empty());
        assert_eq!(sb.into_utf8(), Ok(String::from("abc")));

        let raw = SieveBytes::from_vec(vec![0xff, 0x00]);
        assert_eq!(raw.as_str(), None);
        assert_eq!(raw.as_bytes(), &[0xff, 0x00]);
        assert_eq!(raw.into_utf8(), Err(vec![0xff, 0x00]));

        assert_eq!(
            evaluate_match(
                ComparatorKind::AsciiCasemap,
                MatchType::Is,
                b"Hello",
                b"HELLO",
                1024,
                1024,
                1024,
                false
            ),
            Ok(MatchOutcome {
                matched: true,
                captures: Vec::new(),
            })
        );
        assert_eq!(
            evaluate_match(
                ComparatorKind::AsciiCasemap,
                MatchType::Contains,
                b"Hello World",
                b"WORLD",
                1024,
                1024,
                1024,
                false
            ),
            Ok(MatchOutcome {
                matched: true,
                captures: Vec::new(),
            })
        );
        assert_eq!(
            evaluate_match(
                ComparatorKind::AsciiCasemap,
                MatchType::Matches,
                b"Alert: disk",
                b"alert: *",
                1024,
                1024,
                1024,
                true
            ),
            Ok(MatchOutcome {
                matched: true,
                captures: vec![
                    SieveBytes::Utf8(String::from("Alert: disk")),
                    SieveBytes::Utf8(String::from("disk")),
                ],
            })
        );
        assert_eq!(
            evaluate_match(
                ComparatorKind::AsciiNumeric,
                MatchType::Matches,
                b"123",
                b"*",
                1024,
                1024,
                1024,
                false
            ),
            Err(MatchError::UnsupportedMatchType)
        );
    }

    #[test]
    fn casemap_raw_rolling_ring_and_budgeted_glob() {
        // Rolling VecDeque ring buffer avoids O(N^2) rescan on raw non-UTF-8 subjects.
        let pat_raw = format!("*?{}b*", "a".repeat(50));
        let mut raw_subj = vec![0xffu8];
        raw_subj.extend(core::iter::repeat_n(b'a', 20_000));
        raw_subj.push(0xfeu8);
        assert_eq!(
            match_glob_bytes(
                ComparatorKind::AsciiCasemap,
                pat_raw.as_bytes(),
                &raw_subj,
                1024,
                64 * 1024,
                1024,
                false,
            ),
            Ok(None)
        );

        // Multi-byte UTF-8 and invalid bytes before run_start with captures (including a failed
        // earlier candidate for `ab` so the rolling ring buffer advances monotonically).
        let hit_subj = b"xxxabxxz\xc3\xa9\xffabxc";
        assert_eq!(
            match_glob_bytes(
                ComparatorKind::AsciiCasemap,
                b"*z??ab?c*",
                hit_subj,
                1024,
                1024,
                1024,
                true,
            ),
            Ok(Some(vec![
                SieveBytes::from_vec(hit_subj.to_vec()),
                SieveBytes::from_vec(b"xxxabxx".to_vec()),
                SieveBytes::from_vec("é".as_bytes().to_vec()),
                SieveBytes::from_vec(b"\xff".to_vec()),
                SieveBytes::from_vec(b"x".to_vec()),
                SieveBytes::from_vec(Vec::new()),
            ]))
        );

        // Budgeted glob stops O(N*M) ?-interleaved segment scans cleanly.
        let evil_pat = format!("*{}b*", "?a".repeat(200));
        let evil_subj = "a".repeat(20_000);
        let mut tight_budget = 5_000usize;
        assert_eq!(
            match_glob_bytes_budgeted(
                ComparatorKind::AsciiCasemap,
                evil_pat.as_bytes(),
                evil_subj.as_bytes(),
                1024,
                64 * 1024,
                1024,
                false,
                &mut tight_budget,
            ),
            Err(GlobBudgetExceeded)
        );
        assert_eq!(tight_budget, 0);

        let mut octet_budget = 5_000usize;
        assert_eq!(
            evaluate_match_budgeted(
                ComparatorKind::Octet,
                MatchType::Matches,
                evil_subj.as_bytes(),
                evil_pat.as_bytes(),
                1024,
                64 * 1024,
                1024,
                false,
                &mut octet_budget,
            ),
            Err(GlobBudgetExceeded)
        );

        // KMP-heavy ?-prefixed literal run also respects budget on raw subjects.
        let kmp_evil_pat = format!("*?{}b*", "a".repeat(250));
        let mut raw_evil_subj = vec![0xffu8];
        raw_evil_subj.extend(core::iter::repeat_n(b'a', 10_000));
        let mut raw_budget = 5_000usize;
        assert_eq!(
            match_glob_bytes_budgeted(
                ComparatorKind::AsciiCasemap,
                kmp_evil_pat.as_bytes(),
                &raw_evil_subj,
                1024,
                64 * 1024,
                1024,
                false,
                &mut raw_budget,
            ),
            Err(GlobBudgetExceeded)
        );

        // Sufficient budget succeeds and reports remaining budget.
        let mut ok_budget = 1_000usize;
        let ok_res = evaluate_match_budgeted(
            ComparatorKind::AsciiCasemap,
            MatchType::Matches,
            b"Alert: disk",
            b"alert: *",
            1024,
            1024,
            1024,
            true,
            &mut ok_budget,
        );
        assert!(matches!(ok_res, Ok(Ok(MatchOutcome { matched: true, .. }))));
        assert!(ok_budget < 1_000);
    }

    #[test]
    fn budget_511_segment_glob_and_prepared_subject() {
        // High #2: 511-segment `*a*a*...*a*` avoids O(N*S) unbudgeted `is_ascii`/`from_utf8` scans.
        let pat_511 = format!("*{}", "a*".repeat(509));
        let subj_20k = "a".repeat(20_000);

        // `match_glob_bytes_budgeted` charges UTF-8 classification + ASCII check + linear segment scan.
        let mut tight_classify_budget = 25_000usize;
        assert_eq!(
            match_glob_bytes_budgeted(
                ComparatorKind::AsciiCasemap,
                pat_511.as_bytes(),
                subj_20k.as_bytes(),
                1024,
                64 * 1024,
                1024,
                false,
                &mut tight_classify_budget,
            ),
            Err(GlobBudgetExceeded)
        );
        assert_eq!(tight_classify_budget, 0);

        let mut linear_budget = 45_000usize;
        assert_eq!(
            match_glob_bytes_budgeted(
                ComparatorKind::AsciiCasemap,
                pat_511.as_bytes(),
                subj_20k.as_bytes(),
                1024,
                64 * 1024,
                1024,
                false,
                &mut linear_budget,
            ),
            Ok(Ok(Some(Vec::new())))
        );
        // 20k (from_utf8) + 20k (is_ascii) + 509 (one work unit per `a` segment) = 40_509.
        assert!((4_000..=4_500).contains(&linear_budget));

        // Pre-classified subject avoids per-key `from_utf8` and `is_ascii` across 511 segments.
        let prepared_ascii = PreparedMatchSubject::Utf8 {
            text: &subj_20k,
            is_ascii: true,
        };
        let limits = MatchByteLimits {
            max_pattern_bytes: 1024,
            max_subject_bytes: 64 * 1024,
            max_capture_bytes: 1024,
        };
        let mut prepared_budget = 2_000usize;
        assert_eq!(
            evaluate_match_budgeted_prepared(
                ComparatorKind::AsciiCasemap,
                MatchType::Matches,
                prepared_ascii,
                pat_511.as_bytes(),
                limits,
                false,
                &mut prepared_budget,
            ),
            Ok(Ok(MatchOutcome {
                matched: true,
                captures: Vec::new(),
            }))
        );
        assert!(prepared_budget >= 1_400);

        // Non-matching 511-segment scan still trips tight work budgets.
        let miss_subj = "z".repeat(20_000);
        let prepared_miss = PreparedMatchSubject::Utf8 {
            text: &miss_subj,
            is_ascii: true,
        };
        let mut miss_budget = 5_000usize;
        assert_eq!(
            evaluate_match_budgeted_prepared(
                ComparatorKind::AsciiCasemap,
                MatchType::Matches,
                prepared_miss,
                pat_511.as_bytes(),
                limits,
                false,
                &mut miss_budget,
            ),
            Err(GlobBudgetExceeded)
        );
        assert_eq!(miss_budget, 0);

        // Non-ASCII UTF-8 and Raw subjects work cleanly through `evaluate_match_budgeted_prepared`.
        let utf8_subj = "Alert: café";
        let prepared_utf8 = PreparedMatchSubject::Utf8 {
            text: utf8_subj,
            is_ascii: false,
        };
        let mut utf8_budget = 500usize;
        assert_eq!(
            evaluate_match_budgeted_prepared(
                ComparatorKind::AsciiCasemap,
                MatchType::Matches,
                prepared_utf8,
                b"alert: *?",
                limits,
                true,
                &mut utf8_budget,
            ),
            Ok(Ok(MatchOutcome {
                matched: true,
                captures: vec![
                    SieveBytes::Utf8(String::from("Alert: café")),
                    SieveBytes::Utf8(String::from("caf")),
                    SieveBytes::Utf8(String::from("é")),
                ],
            }))
        );

        let raw_subj = b"x\xffy";
        let mut raw_budget = 500usize;
        assert_eq!(
            evaluate_match_budgeted_prepared(
                ComparatorKind::AsciiCasemap,
                MatchType::Matches,
                PreparedMatchSubject::Raw(raw_subj),
                b"X?Y",
                limits,
                true,
                &mut raw_budget,
            ),
            Ok(Ok(MatchOutcome {
                matched: true,
                captures: vec![
                    SieveBytes::Raw(raw_subj.to_vec()),
                    SieveBytes::Raw(vec![0xff]),
                ],
            }))
        );
        assert_eq!(
            evaluate_match_budgeted_prepared(
                ComparatorKind::AsciiCasemap,
                MatchType::Contains,
                prepared_utf8,
                "CAFÉ".as_bytes(),
                limits,
                false,
                &mut raw_budget,
            ),
            Ok(Ok(MatchOutcome {
                matched: false,
                captures: Vec::new(),
            }))
        );
        assert_eq!(
            evaluate_match_budgeted_prepared(
                ComparatorKind::AsciiNumeric,
                MatchType::Is,
                PreparedMatchSubject::Raw(b"0042"),
                b"42",
                limits,
                false,
                &mut raw_budget,
            ),
            Ok(Ok(MatchOutcome {
                matched: true,
                captures: Vec::new(),
            }))
        );
    }
}
