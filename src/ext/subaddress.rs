// SPDX-License-Identifier: Apache-2.0 OR MIT

//! RFC 5233 `subaddress` extension helper (`:user` and `:detail` local-part splitting).

/// Subaddress part selector defined by RFC 5233.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum SubaddressPart {
    /// Portion of the local-part before the separator (or the full local-part when absent).
    User,
    /// Portion of the local-part after the first separator (absent if separator is not present).
    Detail,
}

/// Splits an email address `localpart` at the first occurrence of `separator` per RFC 5233 §4.
///
/// When `separator` is absent, returns `(localpart, None)`.
/// When `separator` is present, returns `(user, Some(detail))` where either side may be empty.
#[cfg(test)]
#[must_use]
pub(crate) fn split_localpart(localpart: &str, separator: char) -> (&str, Option<&str>) {
    match localpart.find(separator) {
        Some(idx) => {
            let user = localpart.get(..idx).unwrap_or("");
            let detail_start = idx.saturating_add(separator.len_utf8());
            let detail = localpart.get(detail_start..).unwrap_or("");
            (user, Some(detail))
        }
        None => (localpart, None),
    }
}

/// Extracts the requested [`SubaddressPart`] from `localpart` using `separator`.
///
/// Returns `None` when `part` is [`SubaddressPart::Detail`] and `separator` does not appear
/// in `localpart` (per RFC 5233 §4, `:detail` produces no match when no subaddress is present).
#[cfg(test)]
#[must_use]
pub(crate) fn extract_subaddress_part(
    localpart: &str,
    part: SubaddressPart,
    separator: char,
) -> Option<&str> {
    let (user, detail) = split_localpart(localpart, separator);
    match part {
        SubaddressPart::User => Some(user),
        SubaddressPart::Detail => detail,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_user_and_detail_with_default_and_custom_separators() {
        assert_eq!(
            split_localpart("alice+alerts", '+'),
            ("alice", Some("alerts"))
        );
        assert_eq!(split_localpart("alice+a+b", '+'), ("alice", Some("a+b")));
        assert_eq!(split_localpart("alice+", '+'), ("alice", Some("")));
        assert_eq!(split_localpart("+alerts", '+'), ("", Some("alerts")));
        assert_eq!(split_localpart("alice", '+'), ("alice", None));

        assert_eq!(
            extract_subaddress_part("alice", SubaddressPart::User, '+'),
            Some("alice")
        );
        assert_eq!(
            extract_subaddress_part("alice", SubaddressPart::Detail, '+'),
            None
        );
        assert_eq!(
            extract_subaddress_part("bob-news", SubaddressPart::User, '-'),
            Some("bob")
        );
        assert_eq!(
            extract_subaddress_part("bob-news", SubaddressPart::Detail, '-'),
            Some("news")
        );
    }
}
