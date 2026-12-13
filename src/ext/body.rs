// SPDX-License-Identifier: Apache-2.0 OR MIT

//! RFC 5173 `body` extension helpers (`:raw`, `:content`, and `:text` transforms).

use crate::traits::{BodyPart, is_opaque_encrypted_mime_parts, parse_mime_type_subtype};

/// Capability string for RFC 5173 `body`.
pub(crate) const CAPABILITY_BODY: &str = "body";

/// Body transform selector specified on a `body` test (RFC 5173 §4–§5).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub(crate) enum BodyTransform {
    /// Match raw un-decoded message body octets (`:raw`).
    Raw,
    /// Match decoded MIME parts whose `content_type` matches any pattern (`:content`).
    Content(Vec<String>),
    /// Match plain-text representations of non-encrypted MIME parts (`:text`, default).
    #[default]
    Text,
}

/// Returns `true` if `part_content_type` matches any `:content` filter pattern per RFC 5173 §5.2.
///
/// Supports:
/// - `""` matching all parts,
/// - `"type"` or `"type/*"` matching any subtype under `type`,
/// - `"type/subtype"` matching exact `type/subtype` (ASCII case-insensitive).
#[must_use]
pub(crate) fn matches_any_content_type(patterns: &[String], part_content_type: &str) -> bool {
    patterns
        .iter()
        .any(|pat| content_type_matches(pat, part_content_type))
}

/// Returns `true` if a single `:content` `pattern` matches `part_content_type` per RFC 5173 §5.2.
///
/// Patterns containing `;` parameters match nothing (only `part_content_type` is normalized
/// by stripping `;...` parameters and bounded RFC 5322 comments).
#[must_use]
pub(crate) fn content_type_matches(pattern: &str, part_content_type: &str) -> bool {
    let parsed = parse_content_pattern(pattern);
    match parsed {
        ParsedContentPattern::Any => true,
        ParsedContentPattern::Invalid => false,
        _ => {
            let Some((actual_type, actual_subtype)) = parse_mime_type_subtype(part_content_type)
            else {
                return false;
            };
            parsed.matches_parts(actual_type, actual_subtype)
        }
    }
}

enum ParsedContentPattern<'a> {
    Invalid,
    Any,
    TypeOnly(&'a str),
    AnyTypeWithSub(&'a str),
    Exact { ty: &'a str, sub: &'a str },
}

impl ParsedContentPattern<'_> {
    fn matches_parts(&self, actual_type: &str, actual_subtype: &str) -> bool {
        match self {
            Self::Any => true,
            Self::Invalid => false,
            Self::TypeOnly(ty) => actual_type.eq_ignore_ascii_case(ty),
            Self::AnyTypeWithSub(sub) => actual_subtype.eq_ignore_ascii_case(sub),
            Self::Exact { ty, sub } => {
                actual_type.eq_ignore_ascii_case(ty) && actual_subtype.eq_ignore_ascii_case(sub)
            }
        }
    }
}

fn parse_content_pattern(raw: &str) -> ParsedContentPattern<'_> {
    let pat = raw.trim_ascii();
    if pat.contains(';') {
        return ParsedContentPattern::Invalid;
    }
    if pat.is_empty() || pat == "*" || pat == "*/*" {
        return ParsedContentPattern::Any;
    }
    match pat.split_once('/') {
        Some((pat_type, pat_subtype)) => {
            let pt = pat_type.trim_ascii();
            let ps = pat_subtype.trim_ascii();
            if pt.is_empty() || ps.is_empty() {
                ParsedContentPattern::Invalid
            } else if pt == "*" && ps == "*" {
                ParsedContentPattern::Any
            } else if ps == "*" {
                ParsedContentPattern::TypeOnly(pt)
            } else if pt == "*" {
                ParsedContentPattern::AnyTypeWithSub(ps)
            } else {
                ParsedContentPattern::Exact { ty: pt, sub: ps }
            }
        }
        // RFC 5173 §5.2: `"text"` without slash is equivalent to `"text/*"`.
        None => ParsedContentPattern::TypeOnly(pat),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CompiledContentPattern {
    Invalid,
    Any,
    TypeOnly(String),
    AnyTypeWithSub(String),
    Exact { ty: String, sub: String },
}

impl CompiledContentPattern {
    fn from_parsed(parsed: ParsedContentPattern<'_>) -> Self {
        match parsed {
            ParsedContentPattern::Invalid => Self::Invalid,
            ParsedContentPattern::Any => Self::Any,
            ParsedContentPattern::TypeOnly(ty) => Self::TypeOnly(ty.to_ascii_lowercase()),
            ParsedContentPattern::AnyTypeWithSub(sub) => {
                Self::AnyTypeWithSub(sub.to_ascii_lowercase())
            }
            ParsedContentPattern::Exact { ty, sub } => Self::Exact {
                ty: ty.to_ascii_lowercase(),
                sub: sub.to_ascii_lowercase(),
            },
        }
    }
}

/// Pre-normalized RFC 5173 `:content` pattern matcher with zeroize support.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CompiledContentPatterns {
    patterns: Vec<CompiledContentPattern>,
    matches_any: bool,
}

#[cfg(feature = "zeroize")]
impl Drop for CompiledContentPatterns {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        for pat in &mut self.patterns {
            match pat {
                CompiledContentPattern::TypeOnly(s) | CompiledContentPattern::AnyTypeWithSub(s) => {
                    s.zeroize();
                }
                CompiledContentPattern::Exact { ty, sub } => {
                    ty.zeroize();
                    sub.zeroize();
                }
                CompiledContentPattern::Invalid | CompiledContentPattern::Any => {}
            }
        }
    }
}

impl CompiledContentPatterns {
    /// Pre-compiles a slice of raw `:content` filter patterns into normalized lowercase tokens.
    #[must_use]
    pub(crate) fn compile(patterns: &[String]) -> Self {
        let mut compiled = Vec::with_capacity(patterns.len());
        let mut matches_any = false;

        for raw in patterns {
            let item = CompiledContentPattern::from_parsed(parse_content_pattern(raw));
            if matches!(item, CompiledContentPattern::Any) {
                matches_any = true;
            }
            compiled.push(item);
        }

        Self {
            patterns: compiled,
            matches_any,
        }
    }

    /// Returns `true` if `part_content_type` matches any compiled pattern, parsing `part_content_type` once.
    #[must_use]
    pub(crate) fn matches(&self, part_content_type: &str) -> bool {
        if self.matches_any {
            return true;
        }
        let Some((actual_type, actual_subtype)) = parse_mime_type_subtype(part_content_type) else {
            return false;
        };
        self.patterns.iter().any(|pat| match pat {
            CompiledContentPattern::Any => true,
            CompiledContentPattern::Invalid => false,
            CompiledContentPattern::TypeOnly(ty) => actual_type.eq_ignore_ascii_case(ty),
            CompiledContentPattern::AnyTypeWithSub(sub) => actual_subtype.eq_ignore_ascii_case(sub),
            CompiledContentPattern::Exact { ty, sub } => {
                actual_type.eq_ignore_ascii_case(ty) && actual_subtype.eq_ignore_ascii_case(sub)
            }
        })
    }

    /// Returns the number of source patterns compiled into this matcher.
    #[must_use]
    pub(crate) fn pattern_count(&self) -> usize {
        self.patterns.len()
    }
}

/// Extracts the bytes/text slice of `part` relevant to `transform`, failing closed on
/// unparseable or encrypted MIME parts.
///
/// - For `:text`, encrypted parts (`part.is_encrypted == true` or
///   [`is_opaque_encrypted_mime_parts`]), unparseable `part.content_type` values, and
///   parts with `part.text == None` return `None`.
/// - For `:content`, returns `Some(part.raw)` when `part.content_type` matches `patterns`.
/// - For `:raw`, callers inspect `MessageView::body_raw()` directly.
#[must_use]
pub(crate) fn extract_part_subject<'a>(
    part: &BodyPart<'a>,
    transform: &BodyTransform,
) -> Option<&'a [u8]> {
    match transform {
        BodyTransform::Raw => None,
        BodyTransform::Content(patterns) => {
            if matches_any_content_type(patterns, part.content_type) {
                Some(part.raw)
            } else {
                None
            }
        }
        BodyTransform::Text => {
            if part.is_encrypted {
                return None;
            }
            let (ty, sub) = parse_mime_type_subtype(part.content_type)?;
            if is_opaque_encrypted_mime_parts(ty, sub) {
                None
            } else {
                part.text.map(str::as_bytes)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn is_opaque_encrypted_content_type(ct: &str) -> bool {
        let Some((ty, sub)) = parse_mime_type_subtype(ct) else {
            return false;
        };
        is_opaque_encrypted_mime_parts(ty, sub)
    }

    #[test]
    fn content_type_wildcard_and_exact_matching() {
        assert!(content_type_matches("", "application/pdf"));
        assert!(content_type_matches("* / *", "malformed"));
        assert!(content_type_matches("*/*", "malformed"));
        assert!(content_type_matches("*", "malformed"));
        assert!(content_type_matches("text", "TEXT/PLAIN"));
        assert!(content_type_matches("text/*", "text/html; charset=utf-8"));
        assert!(content_type_matches("Text/Plain", "text/plain"));
        assert!(!content_type_matches(
            "text/plain; charset=utf-8",
            "text/plain; charset=utf-8"
        ));
        assert!(!content_type_matches("text/plain", "text/html"));
        assert!(!content_type_matches("image/*", "text/plain"));
        assert!(!content_type_matches("text/plain", "malformed"));
    }

    #[test]
    fn encrypted_parts_are_skipped_for_text_transform() {
        let plain = BodyPart::new("text/plain", b"hello").with_text(Some("hello"));
        let encrypted = BodyPart::new("application/pkcs7-mime", b"\x30\x82\x01\x00")
            .with_text(Some("should be cleared"))
            .with_encrypted(true);
        let unflagged_pqc_cms = BodyPart::new("application/cms; smime-type=enveloped-data", b"ct")
            .with_text(Some("must not leak"));
        let unflagged_pgp =
            BodyPart::new("application/pgp-encrypted", b"Version: 1").with_text(Some("opaque"));
        let unflagged_smime =
            BodyPart::new("application/x-pkcs7-mime", b"der").with_text(Some("opaque"));
        let unflagged_multipart = BodyPart::new(
            "multipart/encrypted; protocol=\"application/pgp-encrypted\"",
            b"ct",
        )
        .with_text(Some("opaque"));

        assert_eq!(
            extract_part_subject(&plain, &BodyTransform::Text),
            Some(b"hello".as_slice())
        );
        assert_eq!(extract_part_subject(&encrypted, &BodyTransform::Text), None);
        assert_eq!(
            extract_part_subject(&unflagged_pqc_cms, &BodyTransform::Text),
            None
        );
        assert_eq!(
            extract_part_subject(&unflagged_pgp, &BodyTransform::Text),
            None
        );
        assert_eq!(
            extract_part_subject(&unflagged_smime, &BodyTransform::Text),
            None
        );
        assert_eq!(
            extract_part_subject(&unflagged_multipart, &BodyTransform::Text),
            None
        );
        assert_eq!(
            extract_part_subject(
                &encrypted,
                &BodyTransform::Content(vec![String::from("application/pkcs7-mime")])
            ),
            Some(b"\x30\x82\x01\x00".as_slice())
        );

        // Fail closed in `body :text` when content_type is unparseable, over-depth, or over-length.
        let padded_1024 = format!("{}application/pkcs7-mime", " ".repeat(1024));
        let depth_17 = format!("{}{}application/pkcs7-mime", "(".repeat(17), ")".repeat(17));
        for bad_ct in [
            "",
            "malformed",
            "\x0Ctext/plain",
            "\x0Capplication/pkcs7-mime",
            padded_1024.as_str(),
            depth_17.as_str(),
        ] {
            let part = BodyPart::new(bad_ct, b"cipher").with_text(Some("must not leak"));
            assert_eq!(
                extract_part_subject(&part, &BodyTransform::Text),
                None,
                "expected fail-closed None for :text with content_type={bad_ct:?}"
            );
        }
    }

    #[test]
    fn mime_parser_handles_whitespace_comments_bounds_and_compiled_patterns() {
        // Whitespace and RFC 5322 comments must NOT bypass opaque encrypted detection.
        for ct in [
            "application / pkcs7-mime",
            "application/\tcms",
            "multipart / encrypted",
            "application/pkcs7-mime (smime)",
            "(lead) application (a) / (b) x-pkcs7-mime (tail); name=smime.p7m",
            "application/pgp-encrypted (comment; with; semis); version=1",
        ] {
            assert!(
                is_opaque_encrypted_content_type(ct),
                "expected opaque: {ct}"
            );
            let part = BodyPart::new(ct, b"cipher").with_text(Some("leak"));
            assert_eq!(extract_part_subject(&part, &BodyTransform::Text), None);
        }

        // Non-encrypted and malformed MIME headers, including \x0C rejection.
        assert!(!is_opaque_encrypted_content_type("text/plain"));
        assert!(!is_opaque_encrypted_content_type("text/plain extra"));
        assert!(!is_opaque_encrypted_content_type(
            "application/pkcs7-mime/extra"
        ));
        assert!(!is_opaque_encrypted_content_type("(unclosed text/plain"));
        assert_eq!(parse_mime_type_subtype("\x0Ctext/plain"), None);
        assert_eq!(parse_mime_type_subtype("text/\x0Cplain"), None);

        // RFC 6838 §4.2 255-byte cap.
        let over_255 = format!("text/{}", "a".repeat(251));
        assert_eq!(parse_mime_type_subtype(&over_255), None);
        let exact_255 = format!("text/{}", "a".repeat(250));
        assert!(parse_mime_type_subtype(&exact_255).is_some());

        // Deeply nested comments (depth 17) fail closed.
        let deep_ct = format!("{}application/cms{}", "(".repeat(17), ")".repeat(17));
        assert_eq!(parse_mime_type_subtype(&deep_ct), None);

        // 1024-space prefix fails closed.
        let padded_1024 = format!("{}application/pkcs7-mime", " ".repeat(1024));
        assert_eq!(parse_mime_type_subtype(&padded_1024), None);

        // CompiledContentPatterns equivalence and pattern_count.
        let compiled = CompiledContentPatterns::compile(&[
            String::from("text/*"),
            String::from("application / pkcs7-mime"),
            String::from("*/json"),
            String::from("text/plain; charset=utf-8"),
        ]);
        assert_eq!(compiled.pattern_count(), 4);
        assert!(compiled.matches("TEXT / HTML ; charset=utf-8"));
        assert!(compiled.matches("application/pkcs7-mime (smime)"));
        assert!(compiled.matches("application/json"));
        assert!(!compiled.matches("image/png"));
        assert!(!compiled.matches("malformed"));

        let empty_pat = CompiledContentPatterns::compile(&[String::from("")]);
        assert!(empty_pat.matches("malformed"));
        let spaced_star = CompiledContentPatterns::compile(&[String::from("* / *")]);
        assert!(spaced_star.matches("malformed"));
        assert_eq!(
            content_type_matches("* / *", "malformed"),
            spaced_star.matches("malformed")
        );
    }
}
