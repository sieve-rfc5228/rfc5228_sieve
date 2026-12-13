// SPDX-License-Identifier: Apache-2.0 OR MIT

//! RFC 5231 `relational` extension helpers (`:value` and `:count` comparisons).

use core::cmp::Ordering;

use crate::comparator::{ComparatorKind, compare_bytes};

/// Capability string for RFC 5231 `relational`.
pub(crate) const CAPABILITY_RELATIONAL: &str = "relational";

/// Relational comparison operator parsed from the `:value` or `:count` argument (RFC 5231 §3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum RelationalOp {
    /// Greater than (`"gt"`).
    Gt,
    /// Greater than or equal (`"ge"`).
    Ge,
    /// Less than (`"lt"`).
    Lt,
    /// Less than or equal (`"le"`).
    Le,
    /// Equal (`"eq"`).
    Eq,
    /// Not equal (`"ne"`).
    Ne,
}

impl RelationalOp {
    /// Parses a case-sensitive RFC 5231 relational operator name.
    #[must_use]
    pub(crate) fn from_name(name: &str) -> Option<Self> {
        match name {
            "gt" => Some(Self::Gt),
            "ge" => Some(Self::Ge),
            "lt" => Some(Self::Lt),
            "le" => Some(Self::Le),
            "eq" => Some(Self::Eq),
            "ne" => Some(Self::Ne),
            _ => None,
        }
    }

    /// Returns the canonical RFC 5231 operator string.
    #[must_use]
    #[allow(dead_code)]
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Gt => "gt",
            Self::Ge => "ge",
            Self::Lt => "lt",
            Self::Le => "le",
            Self::Eq => "eq",
            Self::Ne => "ne",
        }
    }

    /// Evaluates whether `ordering` satisfies this relational operator.
    #[must_use]
    pub(crate) const fn matches_ordering(self, ordering: Ordering) -> bool {
        match self {
            Self::Gt => matches!(ordering, Ordering::Greater),
            Self::Ge => !matches!(ordering, Ordering::Less),
            Self::Lt => matches!(ordering, Ordering::Less),
            Self::Le => !matches!(ordering, Ordering::Greater),
            Self::Eq => matches!(ordering, Ordering::Equal),
            Self::Ne => !matches!(ordering, Ordering::Equal),
        }
    }
}

/// Relational match type (`:value` or `:count`) per RFC 5231.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum RelationalMatch {
    /// Compare extracted field values against keys (`:value "<op>"`).
    Value(RelationalOp),
    /// Compare entity count against keys (`:count "<op>"`).
    Count(RelationalOp),
}

/// Compares a single subject value against a single key under `comparator` and `op` (`:value`).
#[must_use]
pub(crate) fn eval_relational_value(
    op: RelationalOp,
    comparator: ComparatorKind,
    subject: &[u8],
    key: &[u8],
) -> bool {
    op.matches_ordering(compare_bytes(comparator, subject, key))
}

/// Compares an entity `count` against a single `key` under `comparator` and `op` (`:count`).
#[must_use]
pub(crate) fn eval_relational_count(
    op: RelationalOp,
    comparator: ComparatorKind,
    count: usize,
    key: &[u8],
) -> bool {
    let count_str = count.to_string();
    eval_relational_value(op, comparator, count_str.as_bytes(), key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relational_op_parsing_and_orderings() {
        assert_eq!(RelationalOp::from_name("gt"), Some(RelationalOp::Gt));
        assert_eq!(RelationalOp::from_name("ge"), Some(RelationalOp::Ge));
        assert_eq!(RelationalOp::from_name("lt"), Some(RelationalOp::Lt));
        assert_eq!(RelationalOp::from_name("le"), Some(RelationalOp::Le));
        assert_eq!(RelationalOp::from_name("eq"), Some(RelationalOp::Eq));
        assert_eq!(RelationalOp::from_name("ne"), Some(RelationalOp::Ne));
        assert_eq!(RelationalOp::from_name("GT"), None);
        assert_eq!(RelationalOp::Gt.as_str(), "gt");
    }

    #[test]
    fn value_and_count_with_comparators() {
        // :value with i;ascii-numeric including arbitrary-length & non-numeric +inf
        assert!(eval_relational_value(
            RelationalOp::Gt,
            ComparatorKind::AsciiNumeric,
            b"10",
            b"2"
        ));
        assert!(!eval_relational_value(
            RelationalOp::Gt,
            ComparatorKind::AsciiCasemap,
            b"10",
            b"2"
        ));
        assert!(eval_relational_value(
            RelationalOp::Gt,
            ComparatorKind::AsciiNumeric,
            b"not-a-number",
            b"999999999999999999999999999999"
        ));

        // :count with i;ascii-numeric
        assert!(eval_relational_count(
            RelationalOp::Ge,
            ComparatorKind::AsciiNumeric,
            3,
            b"003"
        ));
        assert!(eval_relational_count(
            RelationalOp::Lt,
            ComparatorKind::AsciiNumeric,
            3,
            b"10"
        ));
        assert!(eval_relational_count(
            RelationalOp::Ne,
            ComparatorKind::AsciiNumeric,
            0,
            b"1"
        ));
        assert!(eval_relational_count(
            RelationalOp::Eq,
            ComparatorKind::Octet,
            12,
            b"12"
        ));
    }
}
