// SPDX-License-Identifier: Apache-2.0 OR MIT

//! RFC 5229 `variables` extension helpers (modifiers, bounded expansion, and variable store).

use std::borrow::Cow;
use std::collections::HashMap;
use std::string::String;
use std::vec::Vec;

#[cfg(feature = "zeroize")]
use zeroize::Zeroizing;

use crate::comparator::{MAX_MATCH_CAPTURES, SieveBytes};
use crate::error::{CompileErrorKind, RuntimeErrorKind};
use crate::policy::Limits;

/// Capability string for RFC 5229 `variables`.
pub(crate) const CAPABILITY_VARIABLES: &str = "variables";

/// Scrubbed string wrapper (`zeroize::Zeroizing<String>` when `zeroize` feature is enabled).
#[cfg(feature = "zeroize")]
pub(crate) type SecretString = Zeroizing<String>;
/// Unscrubbed string wrapper when `zeroize` feature is disabled.
#[cfg(not(feature = "zeroize"))]
pub(crate) type SecretString = String;

/// Scrubbed byte-buffer wrapper (`zeroize::Zeroizing<Vec<u8>>` when `zeroize` feature is enabled).
#[cfg(feature = "zeroize")]
pub(crate) type SecretBytes = Zeroizing<Vec<u8>>;
/// Unscrubbed byte-buffer wrapper when `zeroize` feature is disabled.
#[cfg(not(feature = "zeroize"))]
pub(crate) type SecretBytes = Vec<u8>;

/// Wraps a `String` in [`SecretString`] so it is zeroized on drop under `feature = "zeroize"`.
#[inline]
#[must_use]
pub(crate) fn secret_string(value: String) -> SecretString {
    #[cfg(feature = "zeroize")]
    {
        Zeroizing::new(value)
    }
    #[cfg(not(feature = "zeroize"))]
    {
        value
    }
}

/// Wraps a `Vec<u8>` in [`SecretBytes`] so it is zeroized on drop under `feature = "zeroize"`.
#[inline]
#[must_use]
pub(crate) fn secret_bytes(value: Vec<u8>) -> SecretBytes {
    #[cfg(feature = "zeroize")]
    {
        Zeroizing::new(value)
    }
    #[cfg(not(feature = "zeroize"))]
    {
        value
    }
}

#[inline]
fn take_secret_string(slot: SecretString) -> String {
    #[cfg(feature = "zeroize")]
    {
        let mut slot = slot;
        core::mem::take(&mut *slot)
    }
    #[cfg(not(feature = "zeroize"))]
    {
        slot
    }
}

#[inline]
fn take_secret_bytes(slot: SecretBytes) -> Vec<u8> {
    #[cfg(feature = "zeroize")]
    {
        let mut slot = slot;
        core::mem::take(&mut *slot)
    }
    #[cfg(not(feature = "zeroize"))]
    {
        slot
    }
}

/// RFC 5229 §4.1 `set` modifier tags (excluding `:encodeurl` from deferred RFC 5435).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Modifier {
    /// Convert all ASCII uppercase letters to lowercase (`:lower`, precedence 40).
    Lower,
    /// Convert all ASCII lowercase letters to uppercase (`:upper`, precedence 40).
    Upper,
    /// Convert first character to ASCII lowercase if uppercase (`:lowerfirst`, precedence 30).
    LowerFirst,
    /// Convert first character to ASCII uppercase if lowercase (`:upperfirst`, precedence 30).
    UpperFirst,
    /// Prefix `:matches` wildcards (`*`, `?`, `\`) with `\` (`:quotewildcard`, precedence 20).
    QuoteWildcard,
    /// Prefix regex metacharacters with `\` (`:quoteregex`, precedence 20, requires `"regex"`).
    QuoteRegex,
    /// Replace value with its decimal Unicode character count (`:length`, precedence 10).
    Length,
}

impl Modifier {
    /// Parses an ASCII case-insensitive RFC 5229 `set` modifier tag (without leading `:`).
    #[must_use]
    pub(crate) fn from_tag(tag: &str) -> Option<Self> {
        if tag.eq_ignore_ascii_case("lower") {
            Some(Self::Lower)
        } else if tag.eq_ignore_ascii_case("upper") {
            Some(Self::Upper)
        } else if tag.eq_ignore_ascii_case("lowerfirst") {
            Some(Self::LowerFirst)
        } else if tag.eq_ignore_ascii_case("upperfirst") {
            Some(Self::UpperFirst)
        } else if tag.eq_ignore_ascii_case("quotewildcard") {
            Some(Self::QuoteWildcard)
        } else if tag.eq_ignore_ascii_case("quoteregex") {
            Some(Self::QuoteRegex)
        } else if tag.eq_ignore_ascii_case("length") {
            Some(Self::Length)
        } else {
            None
        }
    }

    /// Returns the RFC 5229 §4.1 precedence (`40` highest through `10` lowest).
    #[must_use]
    pub(crate) const fn precedence(self) -> u8 {
        match self {
            Self::Lower | Self::Upper => 40,
            Self::LowerFirst | Self::UpperFirst => 30,
            Self::QuoteWildcard | Self::QuoteRegex => 20,
            Self::Length => 10,
        }
    }

    /// Returns `true` if this modifier requires the `"regex"` capability (`:quoteregex`).
    #[must_use]
    pub(crate) const fn requires_regex(self) -> bool {
        matches!(self, Self::QuoteRegex)
    }
}

/// Validates modifier mutual exclusivity and capability requirements, returning modifiers
/// sorted in strict descending RFC 5229 §4.1 application order (`40` -> `30` -> `20` -> `10`).
pub(crate) fn validate_modifiers(
    modifiers: &[Modifier],
    regex_required: bool,
) -> Result<Vec<Modifier>, CompileErrorKind> {
    let mut seen_40 = false;
    let mut seen_30 = false;
    let mut seen_20 = false;
    let mut seen_10 = false;

    for &m in modifiers {
        if m.requires_regex() && !regex_required {
            return Err(CompileErrorKind::CapabilityNotRequired);
        }
        let seen = match m.precedence() {
            40 => &mut seen_40,
            30 => &mut seen_30,
            20 => &mut seen_20,
            10 => &mut seen_10,
            _ => return Err(CompileErrorKind::InvalidVariableModifier),
        };
        if *seen {
            return Err(CompileErrorKind::InvalidVariableModifier);
        }
        *seen = true;
    }

    let mut ordered = modifiers.to_vec();
    ordered.sort_by_key(|m| core::cmp::Reverse(m.precedence()));
    Ok(ordered)
}

/// Applies `modifiers` to `value` in strict RFC 5229 §4.1 descending precedence order,
/// enforcing `max_expanded_string_bytes` and `max_total_expansion_bytes` incrementally
/// inside `:quotewildcard` / `:quoteregex` before allocating past the cap.
pub(crate) fn apply_modifiers(
    modifiers: &[Modifier],
    value: &str,
    total_expanded_bytes: &mut usize,
    max_expanded_string_bytes: usize,
    max_total_expansion_bytes: usize,
) -> Result<String, RuntimeErrorKind> {
    if modifiers.is_empty() {
        return Ok(String::from(value));
    }
    let mut ordered = modifiers.to_vec();
    ordered.sort_by_key(|m| core::cmp::Reverse(m.precedence()));

    let mut current = secret_string(String::from(value));
    for modifier in ordered {
        current = apply_single_modifier(
            modifier,
            &current,
            total_expanded_bytes,
            max_expanded_string_bytes,
            max_total_expansion_bytes,
        )?;
    }
    Ok(take_secret_string(current))
}

fn apply_single_modifier(
    modifier: Modifier,
    value: &str,
    total_expanded_bytes: &mut usize,
    max_expanded_string_bytes: usize,
    max_total_expansion_bytes: usize,
) -> Result<SecretString, RuntimeErrorKind> {
    match modifier {
        Modifier::Lower => Ok(secret_string(value.to_ascii_lowercase())),
        Modifier::Upper => Ok(secret_string(value.to_ascii_uppercase())),
        Modifier::LowerFirst => Ok(secret_string(transform_first_ascii(
            value,
            u8::to_ascii_lowercase,
        ))),
        Modifier::UpperFirst => Ok(secret_string(transform_first_ascii(
            value,
            u8::to_ascii_uppercase,
        ))),
        Modifier::QuoteWildcard => quote_bounded(
            value,
            |ch| matches!(ch, '*' | '?' | '\\'),
            total_expanded_bytes,
            max_expanded_string_bytes,
            max_total_expansion_bytes,
        ),
        Modifier::QuoteRegex => quote_bounded(
            value,
            |ch| {
                matches!(
                    ch,
                    '\\' | '.'
                        | '['
                        | ']'
                        | '('
                        | ')'
                        | '*'
                        | '+'
                        | '?'
                        | '{'
                        | '}'
                        | '^'
                        | '$'
                        | '|'
                )
            },
            total_expanded_bytes,
            max_expanded_string_bytes,
            max_total_expansion_bytes,
        ),
        Modifier::Length => {
            let count = value.chars().count().to_string();
            if count.len() > max_expanded_string_bytes {
                return Err(RuntimeErrorKind::ExpandedStringTooLarge);
            }
            Ok(secret_string(count))
        }
    }
}

fn transform_first_ascii(value: &str, f: fn(&u8) -> u8) -> String {
    let bytes = value.as_bytes();
    let Some(&first) = bytes.first() else {
        return String::new();
    };
    if !first.is_ascii() {
        return String::from(value);
    }
    let mut out = String::with_capacity(value.len());
    out.push(char::from(f(&first)));
    if let Some(tail) = value.get(1..) {
        out.push_str(tail);
    }
    out
}

fn quote_bounded<P>(
    value: &str,
    needs_escape: P,
    total_expanded_bytes: &mut usize,
    max_expanded_string_bytes: usize,
    max_total_expansion_bytes: usize,
) -> Result<SecretString, RuntimeErrorKind>
where
    P: Fn(char) -> bool,
{
    let mut out = secret_string(String::with_capacity(
        value.len().min(max_expanded_string_bytes),
    ));
    let mut utf8_buf = [0u8; 4];

    for ch in value.chars() {
        if needs_escape(ch) {
            push_checked(
                &mut out,
                "\\",
                total_expanded_bytes,
                max_expanded_string_bytes,
                max_total_expansion_bytes,
            )?;
        }
        let encoded = ch.encode_utf8(&mut utf8_buf);
        push_checked(
            &mut out,
            encoded,
            total_expanded_bytes,
            max_expanded_string_bytes,
            max_total_expansion_bytes,
        )?;
    }

    #[cfg(feature = "zeroize")]
    {
        use zeroize::Zeroize;
        utf8_buf.zeroize();
    }

    Ok(out)
}

/// Validates a variable target name for `set` per RFC 5229 §4 (`identifier` only, non-numeric)
/// and normalizes it to ASCII lowercase.
pub(crate) fn validate_variable_name(name: &str) -> Result<String, CompileErrorKind> {
    if !is_valid_identifier(name) {
        return Err(CompileErrorKind::InvalidVariableModifier);
    }
    Ok(name.to_ascii_lowercase())
}

fn is_valid_identifier(name: &str) -> bool {
    let bytes = name.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b'_')
}

fn is_valid_num_variable(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|b| b.is_ascii_digit())
}

fn is_valid_var_ref_name(name: &str) -> bool {
    if !name.contains('.') {
        return is_valid_identifier(name) || is_valid_num_variable(name);
    }
    // RFC 5229 §3: variable-ref = "${" [namespace] variable-name "}"
    // namespace = identifier "." *sub-namespace, sub-namespace = variable-name "."
    let mut parts = name.split('.');
    let Some(first) = parts.next() else {
        return false;
    };
    if !is_valid_identifier(first) {
        return false;
    }
    let mut has_tail = false;
    for part in parts {
        has_tail = true;
        if !(is_valid_identifier(part) || is_valid_num_variable(part)) {
            return false;
        }
    }
    has_tail
}

/// Per-run storage for RFC 5229 named variables and match capture variables `${0}`..`${9}`.
#[derive(Debug)]
pub(crate) struct VariableStore {
    vars: HashMap<String, SecretString>,
    captures: [Option<SecretString>; MAX_MATCH_CAPTURES],
    total_bytes: usize,
    capture_bytes: usize,
    peak_bytes: usize,
}

impl Default for VariableStore {
    fn default() -> Self {
        Self::new()
    }
}

impl VariableStore {
    /// Creates an empty per-run variable store.
    #[must_use]
    pub(crate) fn new() -> Self {
        Self {
            vars: HashMap::new(),
            captures: [const { None }; MAX_MATCH_CAPTURES],
            total_bytes: 0,
            capture_bytes: 0,
            peak_bytes: 0,
        }
    }

    /// Returns the stored value of named variable `name` (ASCII case-insensitive), or `""`.
    #[must_use]
    pub(crate) fn get(&self, name: &str) -> &str {
        if name.bytes().all(|b| !b.is_ascii_uppercase()) {
            return self.vars.get(name).map_or("", |slot| slot.as_str());
        }
        let lower = name.to_ascii_lowercase();
        self.vars.get(&lower).map_or("", |slot| slot.as_str())
    }

    /// Returns the match variable `${idx}` (`0..=9`), or `""` when unset/out of range.
    #[must_use]
    pub(crate) fn get_capture(&self, idx: usize) -> &str {
        self.captures
            .get(idx)
            .and_then(|slot| slot.as_ref())
            .map_or("", |slot| slot.as_str())
    }

    /// Assigns `value` to `name` (normalized ASCII lowercase), enforcing `Limits` before storing.
    ///
    /// Accounts for both `key.len()` and `value.len()`, as well as active capture storage,
    /// against `Limits::max_total_variable_bytes`. Under `feature = "zeroize"`, rejected `value`
    /// buffers are scrubbed before returning `Err`.
    pub(crate) fn set(
        &mut self,
        name: &str,
        value: String,
        limits: &Limits,
    ) -> Result<(), RuntimeErrorKind> {
        let value = secret_string(value);
        if value.len() > limits.max_variable_bytes {
            return Err(RuntimeErrorKind::VariableTooLarge);
        }
        let key = name.to_ascii_lowercase();

        if let Some(existing) = self.vars.get_mut(&key) {
            let new_total = self
                .total_bytes
                .saturating_sub(existing.len())
                .checked_add(value.len())
                .ok_or(RuntimeErrorKind::TotalVariableLimitExceeded)?;
            let combined = new_total
                .checked_add(self.capture_bytes)
                .ok_or(RuntimeErrorKind::TotalVariableLimitExceeded)?;
            if combined > limits.max_total_variable_bytes {
                return Err(RuntimeErrorKind::TotalVariableLimitExceeded);
            }
            *existing = value;
            self.total_bytes = new_total;
            self.update_peak();
            return Ok(());
        }

        if self.vars.len() >= limits.max_variables {
            return Err(RuntimeErrorKind::VariableLimitExceeded);
        }
        let entry_bytes = key
            .len()
            .checked_add(value.len())
            .ok_or(RuntimeErrorKind::TotalVariableLimitExceeded)?;
        let new_total = self
            .total_bytes
            .checked_add(entry_bytes)
            .ok_or(RuntimeErrorKind::TotalVariableLimitExceeded)?;
        let combined = new_total
            .checked_add(self.capture_bytes)
            .ok_or(RuntimeErrorKind::TotalVariableLimitExceeded)?;
        if combined > limits.max_total_variable_bytes {
            return Err(RuntimeErrorKind::TotalVariableLimitExceeded);
        }
        self.total_bytes = new_total;
        self.update_peak();
        self.vars.insert(key, value);
        Ok(())
    }

    /// Replaces all match capture slots `${0}`..`${9}` with owned `captures` per RFC 5229 §3.2,
    /// tracking capture storage inside `peak_bytes()`.
    #[cfg(test)]
    pub(crate) fn set_captures(&mut self, captures: Vec<String>) {
        self.captures.fill(None);
        self.capture_bytes = 0;
        for (idx, val) in captures.into_iter().enumerate() {
            let slot_val = secret_string(val);
            if idx < MAX_MATCH_CAPTURES {
                self.capture_bytes = self.capture_bytes.saturating_add(slot_val.len());
                if let Some(slot) = self.captures.get_mut(idx) {
                    *slot = Some(slot_val);
                }
            }
        }
        self.update_peak();
    }

    /// Replaces match capture slots `${0}`..`${9}` while enforcing
    /// `Limits::max_variable_bytes` per slot and `Limits::max_total_variable_bytes` across
    /// stored variables and captures.
    pub(crate) fn set_captures_checked(
        &mut self,
        captures: Vec<String>,
        limits: &Limits,
    ) -> Result<(), RuntimeErrorKind> {
        let mut staged: [Option<SecretString>; MAX_MATCH_CAPTURES] =
            [const { None }; MAX_MATCH_CAPTURES];
        let mut new_capture_bytes = 0_usize;
        for (idx, val) in captures.into_iter().enumerate() {
            let slot_val = secret_string(val);
            if idx < MAX_MATCH_CAPTURES {
                if slot_val.len() > limits.max_variable_bytes {
                    return Err(RuntimeErrorKind::VariableTooLarge);
                }
                new_capture_bytes = new_capture_bytes
                    .checked_add(slot_val.len())
                    .ok_or(RuntimeErrorKind::TotalVariableLimitExceeded)?;
                if let Some(slot) = staged.get_mut(idx) {
                    *slot = Some(slot_val);
                }
            }
        }
        let combined = self
            .total_bytes
            .checked_add(new_capture_bytes)
            .ok_or(RuntimeErrorKind::TotalVariableLimitExceeded)?;
        if combined > limits.max_total_variable_bytes {
            return Err(RuntimeErrorKind::TotalVariableLimitExceeded);
        }
        self.captures = staged;
        self.capture_bytes = new_capture_bytes;
        self.update_peak();
        Ok(())
    }

    fn update_peak(&mut self) {
        let combined = self.total_bytes.saturating_add(self.capture_bytes);
        self.peak_bytes = self.peak_bytes.max(combined);
    }

    /// Returns the peak combined variable + capture storage in bytes observed during this run.
    #[must_use]
    pub(crate) const fn peak_bytes(&self) -> usize {
        self.peak_bytes
    }

    /// Returns the current combined named variable storage in bytes.
    #[cfg(test)]
    #[must_use]
    pub(crate) const fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    /// Performs single-pass, non-recursive Stage-3 expansion of `${name}` and `${0}`..`${9}`,
    /// enforcing `max_expanded_string_bytes` and `max_total_expansion_bytes` before allocation.
    pub(crate) fn expand_string<'a>(
        &self,
        input: &'a str,
        total_expanded_bytes: &mut usize,
        max_expanded_string_bytes: usize,
        max_total_expansion_bytes: usize,
    ) -> Result<Cow<'a, str>, RuntimeErrorKind> {
        if !input.contains("${") {
            if input.len() > max_expanded_string_bytes {
                return Err(RuntimeErrorKind::ExpandedStringTooLarge);
            }
            let new_total = total_expanded_bytes
                .checked_add(input.len())
                .ok_or(RuntimeErrorKind::ExpandedStringTooLarge)?;
            if new_total > max_total_expansion_bytes {
                return Err(RuntimeErrorKind::ExpandedStringTooLarge);
            }
            *total_expanded_bytes = new_total;
            return Ok(Cow::Borrowed(input));
        }

        let mut out = secret_string(String::with_capacity(
            input.len().min(max_expanded_string_bytes),
        ));
        let mut pos = 0usize;

        while pos < input.len() {
            let Some(tail) = input.get(pos..) else {
                break;
            };
            let Some(rel_start) = tail.find("${") else {
                push_checked(
                    &mut out,
                    tail,
                    total_expanded_bytes,
                    max_expanded_string_bytes,
                    max_total_expansion_bytes,
                )?;
                break;
            };

            if rel_start > 0 {
                let prefix = tail.get(..rel_start).unwrap_or("");
                push_checked(
                    &mut out,
                    prefix,
                    total_expanded_bytes,
                    max_expanded_string_bytes,
                    max_total_expansion_bytes,
                )?;
            }

            let after_open = pos.saturating_add(rel_start).saturating_add(2);
            let rest = input.get(after_open..).unwrap_or("");
            if let Some((close_rel, var_name)) = find_valid_var_ref(rest) {
                let replacement = resolve_var_ref(self, var_name);
                push_checked(
                    &mut out,
                    replacement,
                    total_expanded_bytes,
                    max_expanded_string_bytes,
                    max_total_expansion_bytes,
                )?;
                pos = after_open.saturating_add(close_rel).saturating_add(1);
            } else {
                // Malformed or unclosed `${...}` remains literal per RFC 5229 §3.
                push_checked(
                    &mut out,
                    "${",
                    total_expanded_bytes,
                    max_expanded_string_bytes,
                    max_total_expansion_bytes,
                )?;
                pos = after_open;
            }
        }

        Ok(Cow::Owned(take_secret_string(out)))
    }

    /// Performs Stage-3 expansion over a [`SieveBytes`] payload (supporting `SieveBytes::Raw`
    /// produced by Stage-2 `encoded-character` `${hex:...}` alongside RFC 5229 `${var}`).
    pub(crate) fn expand_bytes(
        &self,
        input: &SieveBytes,
        total_expanded_bytes: &mut usize,
        max_expanded_string_bytes: usize,
        max_total_expansion_bytes: usize,
    ) -> Result<SieveBytes, RuntimeErrorKind> {
        match input {
            SieveBytes::Utf8(s) => {
                let expanded = self.expand_string(
                    s,
                    total_expanded_bytes,
                    max_expanded_string_bytes,
                    max_total_expansion_bytes,
                )?;
                Ok(SieveBytes::Utf8(expanded.into_owned()))
            }
            SieveBytes::Raw(bytes) => {
                if !bytes.windows(2).any(|w| w == b"${") {
                    if bytes.len() > max_expanded_string_bytes {
                        return Err(RuntimeErrorKind::ExpandedStringTooLarge);
                    }
                    let new_total = total_expanded_bytes
                        .checked_add(bytes.len())
                        .ok_or(RuntimeErrorKind::ExpandedStringTooLarge)?;
                    if new_total > max_total_expansion_bytes {
                        return Err(RuntimeErrorKind::ExpandedStringTooLarge);
                    }
                    *total_expanded_bytes = new_total;
                    return Ok(SieveBytes::Raw(bytes.clone()));
                }

                let mut out = secret_bytes(Vec::with_capacity(
                    bytes.len().min(max_expanded_string_bytes),
                ));
                let mut pos = 0usize;

                while pos < bytes.len() {
                    let Some(tail) = bytes.get(pos..) else {
                        break;
                    };
                    let Some(rel_start) = tail.windows(2).position(|w| w == b"${") else {
                        push_checked_bytes(
                            &mut out,
                            tail,
                            total_expanded_bytes,
                            max_expanded_string_bytes,
                            max_total_expansion_bytes,
                        )?;
                        break;
                    };

                    if rel_start > 0 {
                        let prefix = tail.get(..rel_start).unwrap_or(&[]);
                        push_checked_bytes(
                            &mut out,
                            prefix,
                            total_expanded_bytes,
                            max_expanded_string_bytes,
                            max_total_expansion_bytes,
                        )?;
                    }

                    let after_open = pos.saturating_add(rel_start).saturating_add(2);
                    let rest = bytes.get(after_open..).unwrap_or(&[]);
                    if let Some((close_rel, var_name)) = find_valid_var_ref_bytes(rest) {
                        let replacement = resolve_var_ref(self, var_name);
                        push_checked_bytes(
                            &mut out,
                            replacement.as_bytes(),
                            total_expanded_bytes,
                            max_expanded_string_bytes,
                            max_total_expansion_bytes,
                        )?;
                        pos = after_open.saturating_add(close_rel).saturating_add(1);
                    } else {
                        push_checked_bytes(
                            &mut out,
                            b"${",
                            total_expanded_bytes,
                            max_expanded_string_bytes,
                            max_total_expansion_bytes,
                        )?;
                        pos = after_open;
                    }
                }

                let raw = take_secret_bytes(out);
                Ok(SieveBytes::from_vec(raw))
            }
        }
    }
}

fn find_valid_var_ref(rest: &str) -> Option<(usize, &str)> {
    find_valid_var_ref_bytes(rest.as_bytes())
}

fn find_valid_var_ref_bytes(rest: &[u8]) -> Option<(usize, &str)> {
    for (idx, b) in rest.iter().enumerate() {
        if *b == b'}' {
            let candidate_bytes = rest.get(..idx)?;
            let candidate = core::str::from_utf8(candidate_bytes).ok()?;
            if is_valid_var_ref_name(candidate) {
                return Some((idx, candidate));
            }
            return None;
        }
        if !(b.is_ascii_alphanumeric() || *b == b'_' || *b == b'.') {
            return None;
        }
    }
    None
}

fn resolve_var_ref<'a>(store: &'a VariableStore, name: &str) -> &'a str {
    if name.contains('.') {
        // RFC 5229 §3: no optional extension namespaces are registered, so unknown
        // namespaced references evaluate to the empty string.
        return "";
    }
    if is_valid_num_variable(name) {
        let trimmed = name.trim_start_matches('0');
        let digit_byte = if trimmed.is_empty() {
            Some(b'0')
        } else if let &[b] = trimmed.as_bytes() {
            Some(b)
        } else {
            None
        };
        if let Some(b) = digit_byte {
            if b.is_ascii_digit() {
                let idx = usize::from(b.saturating_sub(b'0'));
                return store.get_capture(idx);
            }
        }
        return "";
    }
    store.get(name)
}

fn push_checked(
    out: &mut SecretString,
    chunk: &str,
    total_expanded_bytes: &mut usize,
    max_expanded_string_bytes: usize,
    max_total_expansion_bytes: usize,
) -> Result<(), RuntimeErrorKind> {
    let new_str_len = out
        .len()
        .checked_add(chunk.len())
        .ok_or(RuntimeErrorKind::ExpandedStringTooLarge)?;
    if new_str_len > max_expanded_string_bytes {
        return Err(RuntimeErrorKind::ExpandedStringTooLarge);
    }
    let new_total = total_expanded_bytes
        .checked_add(chunk.len())
        .ok_or(RuntimeErrorKind::ExpandedStringTooLarge)?;
    if new_total > max_total_expansion_bytes {
        return Err(RuntimeErrorKind::ExpandedStringTooLarge);
    }
    *total_expanded_bytes = new_total;
    #[cfg(feature = "zeroize")]
    if new_str_len > out.capacity() {
        use zeroize::Zeroize;
        let next_cap = out
            .capacity()
            .saturating_mul(2)
            .max(new_str_len)
            .min(max_expanded_string_bytes);
        let mut next = String::with_capacity(next_cap);
        next.push_str(out.as_str());
        next.push_str(chunk);
        let mut old = core::mem::replace(&mut **out, next);
        old.zeroize();
        return Ok(());
    }
    out.push_str(chunk);
    Ok(())
}

fn push_checked_bytes(
    out: &mut SecretBytes,
    chunk: &[u8],
    total_expanded_bytes: &mut usize,
    max_expanded_string_bytes: usize,
    max_total_expansion_bytes: usize,
) -> Result<(), RuntimeErrorKind> {
    let new_len = out
        .len()
        .checked_add(chunk.len())
        .ok_or(RuntimeErrorKind::ExpandedStringTooLarge)?;
    if new_len > max_expanded_string_bytes {
        return Err(RuntimeErrorKind::ExpandedStringTooLarge);
    }
    let new_total = total_expanded_bytes
        .checked_add(chunk.len())
        .ok_or(RuntimeErrorKind::ExpandedStringTooLarge)?;
    if new_total > max_total_expansion_bytes {
        return Err(RuntimeErrorKind::ExpandedStringTooLarge);
    }
    *total_expanded_bytes = new_total;
    #[cfg(feature = "zeroize")]
    if new_len > out.capacity() {
        use zeroize::Zeroize;
        let next_cap = out
            .capacity()
            .saturating_mul(2)
            .max(new_len)
            .min(max_expanded_string_bytes);
        let mut next = Vec::with_capacity(next_cap);
        next.extend_from_slice(out.as_slice());
        next.extend_from_slice(chunk);
        let mut old = core::mem::replace(&mut **out, next);
        old.zeroize();
        return Ok(());
    }
    out.extend_from_slice(chunk);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modifier_precedence_and_validation() {
        let mut total = 0usize;
        // :upper (40) then :length (10)
        assert_eq!(
            apply_modifiers(
                &[Modifier::Length, Modifier::Upper],
                "hello",
                &mut total,
                1024,
                4096
            ),
            Ok(String::from("5"))
        );
        // :lower (40) then :upperfirst (30)
        assert_eq!(
            apply_modifiers(
                &[Modifier::UpperFirst, Modifier::Lower],
                "hELLO",
                &mut total,
                1024,
                4096
            ),
            Ok(String::from("Hello"))
        );
        // :lowerfirst
        assert_eq!(
            apply_modifiers(&[Modifier::LowerFirst], "HELLO", &mut total, 1024, 4096),
            Ok(String::from("hELLO"))
        );
        // :quotewildcard (20) then :length (10) -> "a*?" becomes "a\* \?" (5 chars)
        assert_eq!(
            apply_modifiers(
                &[Modifier::Length, Modifier::QuoteWildcard],
                "a*?",
                &mut total,
                1024,
                4096
            ),
            Ok(String::from("5"))
        );
        assert_eq!(
            apply_modifiers(
                &[Modifier::QuoteWildcard],
                r"a*b?c\d",
                &mut total,
                1024,
                4096
            ),
            Ok(String::from(r"a\*b\?c\\d"))
        );
        assert_eq!(
            apply_modifiers(&[Modifier::QuoteRegex], "a.b[0]+?", &mut total, 1024, 4096),
            Ok(String::from(r"a\.b\[0\]\+\?"))
        );
        // Unicode char count for :length
        assert_eq!(
            apply_modifiers(&[Modifier::Length], "€€€", &mut total, 1024, 4096),
            Ok(String::from("3"))
        );

        // Incremental cap enforcement inside :quotewildcard even when chained with :length.
        let mut cap_total = 0usize;
        assert_eq!(
            apply_modifiers(
                &[Modifier::Length, Modifier::QuoteWildcard],
                "****",
                &mut cap_total,
                6,
                1024
            ),
            Err(RuntimeErrorKind::ExpandedStringTooLarge)
        );
        let mut total_cap = 95usize;
        assert_eq!(
            apply_modifiers(&[Modifier::QuoteRegex], "......", &mut total_cap, 1024, 100),
            Err(RuntimeErrorKind::ExpandedStringTooLarge)
        );

        // Mutually exclusive modifiers fail compile validation
        assert_eq!(
            validate_modifiers(&[Modifier::Lower, Modifier::Upper], true),
            Err(CompileErrorKind::InvalidVariableModifier)
        );
        assert_eq!(
            validate_modifiers(&[Modifier::LowerFirst, Modifier::UpperFirst], true),
            Err(CompileErrorKind::InvalidVariableModifier)
        );
        assert_eq!(
            validate_modifiers(&[Modifier::QuoteWildcard, Modifier::QuoteRegex], true),
            Err(CompileErrorKind::InvalidVariableModifier)
        );
        assert_eq!(
            validate_modifiers(&[Modifier::QuoteRegex], false),
            Err(CompileErrorKind::CapabilityNotRequired)
        );
        assert_eq!(Modifier::from_tag("LOWER"), Some(Modifier::Lower));
        assert_eq!(Modifier::from_tag("upperfirst"), Some(Modifier::UpperFirst));
        assert_eq!(Modifier::from_tag("quoteregex"), Some(Modifier::QuoteRegex));
        assert_eq!(Modifier::from_tag("encodeurl"), None);
    }

    #[test]
    fn variable_name_validation_and_store_limits() {
        assert_eq!(validate_variable_name("Foo_1"), Ok(String::from("foo_1")));
        assert_eq!(validate_variable_name("_bar"), Ok(String::from("_bar")));
        assert_eq!(
            validate_variable_name("1"),
            Err(CompileErrorKind::InvalidVariableModifier)
        );
        assert_eq!(
            validate_variable_name(""),
            Err(CompileErrorKind::InvalidVariableModifier)
        );
        assert_eq!(
            validate_variable_name("bad-name"),
            Err(CompileErrorKind::InvalidVariableModifier)
        );

        let limits = Limits::default()
            .with_max_variables(2)
            .with_max_variable_bytes(5)
            .with_max_total_variable_bytes(10);
        let mut store = VariableStore::new();

        // "a" (1) + "12345" (5) = 6 bytes.
        assert_eq!(store.set("A", String::from("12345"), &limits), Ok(()));
        assert_eq!(store.get("a"), "12345");
        assert_eq!(store.total_bytes(), 6);
        assert_eq!(
            store.set("too_big", String::from("123456"), &limits),
            Err(RuntimeErrorKind::VariableTooLarge)
        );
        // 6 + "b" (1) + "1234" (4) = 11 > 10.
        assert_eq!(
            store.set("b", String::from("1234"), &limits),
            Err(RuntimeErrorKind::TotalVariableLimitExceeded)
        );
        // 6 + "b" (1) + "123" (3) = 10 <= 10.
        assert_eq!(store.set("b", String::from("123"), &limits), Ok(()));
        assert_eq!(store.total_bytes(), 10);
        assert_eq!(
            store.set("c", String::from("x"), &limits),
            Err(RuntimeErrorKind::VariableLimitExceeded)
        );
        // Overwriting existing variable reclaims old value bytes (keeps key bytes) before total check.
        assert_eq!(store.set("a", String::from("1"), &limits), Ok(()));
        assert_eq!(store.total_bytes(), 6);
        assert_eq!(store.peak_bytes(), 10);

        // Captures contribute to peak_bytes and are accounted against max_total_variable_bytes.
        let cap_limits = Limits::default()
            .with_max_variables(4)
            .with_max_variable_bytes(16)
            .with_max_total_variable_bytes(20);
        assert_eq!(
            store.set_captures_checked(
                vec![String::from("full_match"), String::from("12345")],
                &cap_limits
            ),
            Err(RuntimeErrorKind::TotalVariableLimitExceeded)
        );
        assert_eq!(
            store.set_captures_checked(
                vec![String::from("full_match"), String::from("cap")],
                &cap_limits
            ),
            Ok(())
        );
        assert_eq!(store.peak_bytes(), 6 + 10 + 3);
        // With total_bytes(6) + capture_bytes(13) = 19, setting "x" (1) + "y" (1) = +2 -> 21 > 20 fails.
        assert_eq!(
            store.set("x", String::from("y"), &cap_limits),
            Err(RuntimeErrorKind::TotalVariableLimitExceeded)
        );
        // Setting "x" (1) + "" (0) = +1 -> 20 <= 20 succeeds.
        assert_eq!(store.set("x", String::new(), &cap_limits), Ok(()));

        // Defense-in-depth: a single capture exceeding max_variable_bytes fails with
        // VariableTooLarge even when total storage is well below max_total_variable_bytes,
        // and leaves existing captures untouched.
        let single_cap_limits = Limits::default()
            .with_max_variables(4)
            .with_max_variable_bytes(8)
            .with_max_total_variable_bytes(1024);
        assert_eq!(
            store.set_captures_checked(
                vec![String::from("ok"), String::from("123456789")],
                &single_cap_limits
            ),
            Err(RuntimeErrorKind::VariableTooLarge)
        );
        assert_eq!(store.get_capture(0), "full_match");
        assert_eq!(store.get_capture(1), "cap");
    }

    #[test]
    fn single_pass_non_recursive_leading_zeros_namespaces_and_raw_bytes() {
        let limits = Limits::default();
        let mut store = VariableStore::new();
        store.set("a", String::from("${b}"), &limits).ok();
        store.set("b", String::from("SECRET"), &limits).ok();
        store.set_captures(vec![String::from("full"), String::from("cap1")]);

        let mut total = 0usize;
        // Must NOT recursively expand `${b}` inside `${a}`!
        // Also tests leading-zero match variables (`${00}` -> `${0}`, `${01}` -> `${1}`, `${10}` -> `""`)
        // and RFC 5229 §3 namespaced references (`${foo.bar}` -> `""`, `${1.foo}` literal).
        assert_eq!(
            store.expand_string(
                "${A}-${01}-${00}-${10}-${foo.bar}-${1.foo}-${unknown}-${not valid}-${a${b}}",
                &mut total,
                1024,
                4096
            ),
            Ok(Cow::Owned(String::from(
                "${b}-cap1-full---${1.foo}--${not valid}-${aSECRET}"
            )))
        );

        // Stage-3 expansion over SieveBytes::Raw preserves non-UTF-8 octets while expanding ${b}.
        let raw_input = SieveBytes::Raw(vec![0xff, b'$', b'{', b'b', b'}', 0xfe]);
        let mut raw_total = 0usize;
        assert_eq!(
            store.expand_bytes(&raw_input, &mut raw_total, 1024, 4096),
            Ok(SieveBytes::Raw(vec![
                0xff, b'S', b'E', b'C', b'R', b'E', b'T', 0xfe
            ]))
        );

        // Enforce per-string expansion cap BEFORE allocating past it.
        store.set("big", "x".repeat(100), &limits).ok();
        let mut total2 = 0usize;
        assert_eq!(
            store.expand_string("${big}${big}", &mut total2, 150, 1000),
            Err(RuntimeErrorKind::ExpandedStringTooLarge)
        );

        // Enforce cumulative expansion cap across multiple strings.
        let mut total3 = 180usize;
        assert_eq!(
            store.expand_string("${big}", &mut total3, 1000, 200),
            Err(RuntimeErrorKind::ExpandedStringTooLarge)
        );

        // Expansion growing past initial capacity works cleanly with scrubbed reallocation.
        let mut grow_total = 0usize;
        assert_eq!(
            store.expand_string("${big}-${big}-${big}", &mut grow_total, 1000, 2000),
            Ok(Cow::Owned(format!(
                "{}-{}-{}",
                "x".repeat(100),
                "x".repeat(100),
                "x".repeat(100)
            )))
        );
        let raw_grow = SieveBytes::Raw(vec![0xff, b'$', b'{', b'b', b'i', b'g', b'}', 0xfe]);
        let mut raw_grow_total = 0usize;
        let mut expected_raw = vec![0xff];
        expected_raw.extend_from_slice(&[b'x'; 100]);
        expected_raw.push(0xfe);
        assert_eq!(
            store.expand_bytes(&raw_grow, &mut raw_grow_total, 1000, 2000),
            Ok(SieveBytes::Raw(expected_raw))
        );
    }
}
