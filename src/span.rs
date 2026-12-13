// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Source location tracking (`Span`) for Sieve scripts.

use core::fmt;

/// Half-open UTF-8 byte span and 1-based line/column start position within a Sieve script.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Span {
    /// 1-based line number of the first byte.
    pub line: u32,
    /// 1-based Unicode scalar column of the first byte on `line`.
    pub col: u32,
    /// Inclusive UTF-8 byte offset in the source string.
    pub start: usize,
    /// Exclusive UTF-8 byte offset in the source string.
    pub end: usize,
}

impl Span {
    /// Creates a new [`Span`] from 1-based `line`/`col` and byte offsets `start..end`.
    #[must_use]
    pub const fn new(line: u32, col: u32, start: usize, end: usize) -> Self {
        Self {
            line,
            col,
            start,
            end,
        }
    }

    /// Returns a span covering from the start of `self` to the end of `other`.
    #[must_use]
    pub fn merge(self, other: Self) -> Self {
        let (line, col, start) = if self.start <= other.start {
            (self.line, self.col, self.start)
        } else {
            (other.line, other.col, other.start)
        };
        Self {
            line,
            col,
            start,
            end: self.end.max(other.end),
        }
    }
}

impl fmt::Display for Span {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.line, self.col)
    }
}
