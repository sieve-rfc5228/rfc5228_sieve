// SPDX-License-Identifier: Apache-2.0 OR MIT

//! RFC 5228 lexical analyzer producing spanned tokens under [`ParseLimits`].

use crate::ast::{SizeUnit, StringKind, StringLiteral};
use crate::error::{LexError, LexErrorKind};
use crate::policy::ParseLimits;
use crate::span::Span;

/// A single lexical token produced by [`Lexer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Token {
    pub(crate) kind: TokenKind,
    pub(crate) span: Span,
}

/// Lexical token kinds in RFC 5228 Sieve.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TokenKind {
    Ident(String),
    Tag(String),
    String(StringLiteral),
    Number { value: u64, unit: SizeUnit },
    Semicolon,
    LBrace,
    RBrace,
    LParen,
    RParen,
    LBracket,
    RBracket,
    Comma,
    Eof,
}

/// Streaming, zero-panic RFC 5228 lexer.
pub(crate) struct Lexer<'a> {
    source: &'a str,
    limits: &'a ParseLimits,
    pos: usize,
    line: u32,
    col: u32,
    token_count: usize,
    checked_size: bool,
}

impl<'a> Lexer<'a> {
    /// Creates a new lexer over `source` enforcing `limits`.
    pub(crate) fn new(source: &'a str, limits: &'a ParseLimits) -> Self {
        Self {
            source,
            limits,
            pos: 0,
            line: 1,
            col: 1,
            token_count: 0,
            checked_size: false,
        }
    }

    /// Returns the next token (or `TokenKind::Eof` at end of input).
    pub(crate) fn next_token(&mut self) -> Result<Token, LexError> {
        if !self.checked_size {
            self.checked_size = true;
            if self.source.len() > self.limits.max_script_bytes {
                return Err(LexError {
                    kind: LexErrorKind::ScriptTooLarge,
                    span: Span::new(1, 1, 0, self.source.len()),
                });
            }
        }

        self.skip_whitespace_and_comments()?;

        let start_line = self.line;
        let start_col = self.col;
        let start_pos = self.pos;

        let Some(ch) = self.peek_char() else {
            return Ok(Token {
                kind: TokenKind::Eof,
                span: Span::new(start_line, start_col, start_pos, start_pos),
            });
        };

        let kind = match ch {
            ';' => {
                self.bump_char();
                TokenKind::Semicolon
            }
            '{' => {
                self.bump_char();
                TokenKind::LBrace
            }
            '}' => {
                self.bump_char();
                TokenKind::RBrace
            }
            '(' => {
                self.bump_char();
                TokenKind::LParen
            }
            ')' => {
                self.bump_char();
                TokenKind::RParen
            }
            '[' => {
                self.bump_char();
                TokenKind::LBracket
            }
            ']' => {
                self.bump_char();
                TokenKind::RBracket
            }
            ',' => {
                self.bump_char();
                TokenKind::Comma
            }
            '"' => {
                let lit = self.lex_quoted_string()?;
                TokenKind::String(lit)
            }
            ':' => {
                let tag = self.lex_tag()?;
                TokenKind::Tag(tag)
            }
            c if c.is_ascii_digit() => {
                let (value, unit) = self.lex_number(start_line, start_col, start_pos)?;
                TokenKind::Number { value, unit }
            }
            c if is_ident_start(c) => {
                let ident = self.lex_ident_str();
                if ident.eq_ignore_ascii_case("text") && self.peek_char() == Some(':') {
                    self.bump_char();
                    let lit = self.lex_multiline_text(start_line, start_col, start_pos)?;
                    TokenKind::String(lit)
                } else {
                    TokenKind::Ident(ident.to_owned())
                }
            }
            _ => {
                self.bump_char();
                return Err(LexError {
                    kind: LexErrorKind::UnexpectedCharacter,
                    span: Span::new(start_line, start_col, start_pos, self.pos),
                });
            }
        };

        self.token_count = self.token_count.saturating_add(1);
        if self.token_count > self.limits.max_tokens {
            return Err(LexError {
                kind: LexErrorKind::TokenLimitExceeded,
                span: Span::new(start_line, start_col, start_pos, self.pos),
            });
        }

        Ok(Token {
            kind,
            span: Span::new(start_line, start_col, start_pos, self.pos),
        })
    }

    fn peek_char(&self) -> Option<char> {
        self.source.get(self.pos..)?.chars().next()
    }

    fn bump_char(&mut self) -> Option<char> {
        let ch = self.source.get(self.pos..)?.chars().next()?;
        self.pos = self.pos.saturating_add(ch.len_utf8());
        if ch == '\n' {
            self.line = self.line.saturating_add(1);
            self.col = 1;
        } else {
            self.col = self.col.saturating_add(1);
        }
        Some(ch)
    }

    fn starts_with(&self, pat: &str) -> bool {
        self.source
            .get(self.pos..)
            .is_some_and(|s| s.starts_with(pat))
    }

    fn skip_whitespace_and_comments(&mut self) -> Result<(), LexError> {
        loop {
            match self.peek_char() {
                Some(' ' | '\t' | '\n') => {
                    self.bump_char();
                }
                Some('\r') if self.starts_with("\r\n") => {
                    self.bump_char();
                    self.bump_char();
                }
                Some('#') => {
                    while let Some(c) = self.peek_char() {
                        if c == '\n' {
                            self.bump_char();
                            break;
                        }
                        if c == '\r' && self.starts_with("\r\n") {
                            self.bump_char();
                            self.bump_char();
                            break;
                        }
                        self.bump_char();
                    }
                }
                Some('/') if self.starts_with("/*") => {
                    let start_line = self.line;
                    let start_col = self.col;
                    let start_pos = self.pos;
                    self.bump_char();
                    self.bump_char();
                    loop {
                        if self.starts_with("*/") {
                            self.bump_char();
                            self.bump_char();
                            break;
                        }
                        if self.bump_char().is_none() {
                            return Err(LexError {
                                kind: LexErrorKind::UnterminatedComment,
                                span: Span::new(start_line, start_col, start_pos, self.pos),
                            });
                        }
                    }
                }
                _ => break,
            }
        }
        Ok(())
    }

    fn lex_ident_str(&mut self) -> &'a str {
        let start_pos = self.pos;
        while let Some(c) = self.peek_char() {
            if is_ident_continue(c) {
                self.bump_char();
            } else {
                break;
            }
        }
        self.source.get(start_pos..self.pos).unwrap_or_default()
    }

    fn lex_tag(&mut self) -> Result<String, LexError> {
        let start_line = self.line;
        let start_col = self.col;
        let start_pos = self.pos;
        self.bump_char(); // consume ':'

        match self.peek_char() {
            Some(c) if is_ident_start(c) => Ok(self.lex_ident_str().to_owned()),
            Some(_) => {
                self.bump_char();
                Err(LexError {
                    kind: LexErrorKind::UnexpectedCharacter,
                    span: Span::new(start_line, start_col, start_pos, self.pos),
                })
            }
            None => Err(LexError {
                kind: LexErrorKind::UnexpectedCharacter,
                span: Span::new(start_line, start_col, start_pos, self.pos),
            }),
        }
    }

    fn lex_number(
        &mut self,
        start_line: u32,
        start_col: u32,
        start_pos: usize,
    ) -> Result<(u64, SizeUnit), LexError> {
        let mut value: u64 = 0;
        let mut overflowed = false;

        while let Some(c) = self.peek_char() {
            if let Some(digit) = c.to_digit(10) {
                self.bump_char();
                if !overflowed {
                    match value
                        .checked_mul(10)
                        .and_then(|v| v.checked_add(u64::from(digit)))
                    {
                        Some(next) => value = next,
                        None => overflowed = true,
                    }
                }
            } else {
                break;
            }
        }

        let (unit, multiplier) = match self.peek_char() {
            Some('K' | 'k') => {
                self.bump_char();
                (SizeUnit::Kibi, 1024_u64)
            }
            Some('M' | 'm') => {
                self.bump_char();
                (SizeUnit::Mebi, 1024_u64 * 1024)
            }
            Some('G' | 'g') => {
                self.bump_char();
                (SizeUnit::Gibi, 1024_u64 * 1024 * 1024)
            }
            _ => (SizeUnit::None, 1_u64),
        };

        if let Some(next) = self.peek_char() {
            if is_ident_continue(next) {
                let err_line = self.line;
                let err_col = self.col;
                let err_pos = self.pos;
                self.bump_char();
                return Err(LexError {
                    kind: LexErrorKind::UnexpectedCharacter,
                    span: Span::new(err_line, err_col, err_pos, self.pos),
                });
            }
        }

        if overflowed {
            return Err(LexError {
                kind: LexErrorKind::NumberOverflow,
                span: Span::new(start_line, start_col, start_pos, self.pos),
            });
        }

        let Some(scaled) = value.checked_mul(multiplier) else {
            return Err(LexError {
                kind: LexErrorKind::NumberOverflow,
                span: Span::new(start_line, start_col, start_pos, self.pos),
            });
        };

        Ok((scaled, unit))
    }

    fn lex_quoted_string(&mut self) -> Result<StringLiteral, LexError> {
        let start_line = self.line;
        let start_col = self.col;
        let start_pos = self.pos;
        self.bump_char(); // consume opening '"'

        let mut value = String::new();
        loop {
            let Some(ch) = self.bump_char() else {
                return Err(LexError {
                    kind: LexErrorKind::UnterminatedString,
                    span: Span::new(start_line, start_col, start_pos, self.pos),
                });
            };

            match ch {
                '"' => {
                    return Ok(StringLiteral {
                        value,
                        kind: StringKind::Quoted,
                        span: Span::new(start_line, start_col, start_pos, self.pos),
                    });
                }
                '\\' => {
                    let Some(escaped) = self.bump_char() else {
                        return Err(LexError {
                            kind: LexErrorKind::UnterminatedString,
                            span: Span::new(start_line, start_col, start_pos, self.pos),
                        });
                    };
                    let next_len = value.len().saturating_add(escaped.len_utf8());
                    if next_len > self.limits.max_string_bytes {
                        return Err(LexError {
                            kind: LexErrorKind::StringTooLarge,
                            span: Span::new(start_line, start_col, start_pos, self.pos),
                        });
                    }
                    value.push(escaped);
                }
                other => {
                    let next_len = value.len().saturating_add(other.len_utf8());
                    if next_len > self.limits.max_string_bytes {
                        return Err(LexError {
                            kind: LexErrorKind::StringTooLarge,
                            span: Span::new(start_line, start_col, start_pos, self.pos),
                        });
                    }
                    value.push(other);
                }
            }
        }
    }

    fn lex_multiline_text(
        &mut self,
        start_line: u32,
        start_col: u32,
        start_pos: usize,
    ) -> Result<StringLiteral, LexError> {
        // Header line: *(SP / HTAB) [ "#" ... ] (CRLF / LF)
        while matches!(self.peek_char(), Some(' ' | '\t')) {
            self.bump_char();
        }
        if self.peek_char() == Some('#') {
            while let Some(c) = self.peek_char() {
                if c == '\n' || (c == '\r' && self.starts_with("\r\n")) {
                    break;
                }
                self.bump_char();
            }
        }

        if self.starts_with("\r\n") {
            self.bump_char();
            self.bump_char();
        } else if self.peek_char() == Some('\n') {
            self.bump_char();
        } else if self.peek_char().is_none() {
            return Err(LexError {
                kind: LexErrorKind::UnterminatedMultilineText,
                span: Span::new(start_line, start_col, start_pos, self.pos),
            });
        } else {
            let err_line = self.line;
            let err_col = self.col;
            let err_pos = self.pos;
            self.bump_char();
            return Err(LexError {
                kind: LexErrorKind::InvalidMultilineHeader,
                span: Span::new(err_line, err_col, err_pos, self.pos),
            });
        }

        let mut value = String::new();
        loop {
            if self.pos >= self.source.len() {
                return Err(LexError {
                    kind: LexErrorKind::UnterminatedMultilineText,
                    span: Span::new(start_line, start_col, start_pos, self.pos),
                });
            }

            let line_start = self.pos;
            let (line_end, ending) = loop {
                if self.starts_with("\r\n") {
                    let end = self.pos;
                    self.bump_char();
                    self.bump_char();
                    break (end, "\r\n");
                }
                if self.peek_char() == Some('\n') {
                    let end = self.pos;
                    self.bump_char();
                    break (end, "\n");
                }
                if self.bump_char().is_none() {
                    break (self.pos, "");
                }
            };

            let line_str = self.source.get(line_start..line_end).unwrap_or_default();
            if line_str == "." {
                return Ok(StringLiteral {
                    value,
                    kind: StringKind::Multiline,
                    span: Span::new(start_line, start_col, start_pos, self.pos),
                });
            }

            if ending.is_empty() {
                return Err(LexError {
                    kind: LexErrorKind::UnterminatedMultilineText,
                    span: Span::new(start_line, start_col, start_pos, self.pos),
                });
            }

            let unstuffed = if line_str.starts_with("..") {
                if let Some(rest) = line_str.get(1..) {
                    rest
                } else {
                    line_str
                }
            } else {
                line_str
            };

            let next_len = value
                .len()
                .saturating_add(unstuffed.len())
                .saturating_add(ending.len());
            if next_len > self.limits.max_string_bytes {
                return Err(LexError {
                    kind: LexErrorKind::StringTooLarge,
                    span: Span::new(start_line, start_col, start_pos, self.pos),
                });
            }

            value.push_str(unstuffed);
            value.push_str(ending);
        }
    }
}

fn is_ident_start(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_'
}

fn is_ident_continue(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lex_all(source: &str, limits: &ParseLimits) -> Result<Vec<Token>, LexError> {
        let mut lexer = Lexer::new(source, limits);
        let mut tokens = Vec::new();
        loop {
            let tok = lexer.next_token()?;
            if tok.kind == TokenKind::Eof {
                break;
            }
            tokens.push(tok);
        }
        Ok(tokens)
    }

    #[test]
    fn lexes_identifiers_tags_punctuation_and_comments() {
        let src = "# header comment\nrequire /* inline */ [\"fileinto\", \"envelope\"];\nif size :over 10K { keep; }\n";
        let limits = ParseLimits::default();
        let res = lex_all(src, &limits);
        assert!(res.is_ok(), "unexpected lex error: {res:?}");
        let Ok(tokens) = res else { return };

        assert_eq!(tokens.len(), 15);
        assert_eq!(tokens[0].kind, TokenKind::Ident("require".to_owned()));
        assert_eq!(tokens[0].span, Span::new(2, 1, 17, 24));
        assert_eq!(tokens[1].kind, TokenKind::LBracket);
        assert_eq!(
            tokens[2].kind,
            TokenKind::String(StringLiteral {
                value: "fileinto".to_owned(),
                kind: StringKind::Quoted,
                span: Span::new(2, 23, 39, 49),
            })
        );
        assert_eq!(tokens[9].kind, TokenKind::Tag("over".to_owned()));
        assert_eq!(tokens[9].span, Span::new(3, 9, 72, 77));
        assert_eq!(
            tokens[10].kind,
            TokenKind::Number {
                value: 10240,
                unit: SizeUnit::Kibi,
            }
        );
    }

    #[test]
    fn lexes_quoted_escapes_and_multiline_dot_unstuffing() {
        let src = r#"set "a" "x\"y\\z\$w"; redirect text: # comment
line1
..dot
...two
.dot-kept
.
;"#;
        let limits = ParseLimits::default();
        let res = lex_all(src, &limits);
        assert!(res.is_ok(), "unexpected lex error: {res:?}");
        let Ok(tokens) = res else { return };

        assert_eq!(
            tokens[2].kind,
            TokenKind::String(StringLiteral {
                value: "x\"y\\z$w".to_owned(),
                kind: StringKind::Quoted,
                span: Span::new(1, 9, 8, 20),
            })
        );
        assert_eq!(
            tokens[5].kind,
            TokenKind::String(StringLiteral {
                value: "line1\n.dot\n..two\n.dot-kept\n".to_owned(),
                kind: StringKind::Multiline,
                span: Span::new(1, 32, 31, 78),
            })
        );
        assert_eq!(tokens[6].kind, TokenKind::Semicolon);
    }

    #[test]
    fn lexes_text_keyword_case_insensitively_and_crlf() {
        let src = "redirect TEXT:\t # c\r\nhello\r\n.\r\n;";
        let limits = ParseLimits::default();
        let res = lex_all(src, &limits);
        assert!(res.is_ok(), "unexpected lex error: {res:?}");
        let Ok(tokens) = res else { return };
        assert_eq!(
            tokens[1].kind,
            TokenKind::String(StringLiteral {
                value: "hello\r\n".to_owned(),
                kind: StringKind::Multiline,
                span: Span::new(1, 10, 9, 31),
            })
        );
        assert_eq!(tokens[2].kind, TokenKind::Semicolon);
    }

    #[test]
    fn lexes_numbers_and_rejects_overflow_and_invalid_suffix() {
        let limits = ParseLimits::default();
        let res = lex_all("0 42 2k 3M 1G", &limits);
        assert!(res.is_ok(), "unexpected lex error: {res:?}");
        let Ok(ok) = res else { return };
        assert_eq!(
            ok[0].kind,
            TokenKind::Number {
                value: 0,
                unit: SizeUnit::None
            }
        );
        assert_eq!(
            ok[4].kind,
            TokenKind::Number {
                value: 1024 * 1024 * 1024,
                unit: SizeUnit::Gibi
            }
        );

        let err_ovf = lex_all("18446744073709551616", &limits);
        assert!(matches!(
            err_ovf,
            Err(LexError {
                kind: LexErrorKind::NumberOverflow,
                ..
            })
        ));

        let err_unit_ovf = lex_all("18446744073709551G", &limits);
        assert!(matches!(
            err_unit_ovf,
            Err(LexError {
                kind: LexErrorKind::NumberOverflow,
                ..
            })
        ));

        let err_suffix = lex_all("10KB", &limits);
        assert!(matches!(
            err_suffix,
            Err(LexError {
                kind: LexErrorKind::UnexpectedCharacter,
                ..
            })
        ));
    }

    #[test]
    fn enforces_limits_and_reports_exact_error_kinds() {
        let small_script = ParseLimits::default().with_max_script_bytes(4);
        assert!(matches!(
            lex_all("keep;", &small_script),
            Err(LexError {
                kind: LexErrorKind::ScriptTooLarge,
                ..
            })
        ));

        let small_tokens = ParseLimits::default().with_max_tokens(1);
        assert!(matches!(
            lex_all("keep;", &small_tokens),
            Err(LexError {
                kind: LexErrorKind::TokenLimitExceeded,
                ..
            })
        ));

        let small_str = ParseLimits::default().with_max_string_bytes(3);
        assert!(matches!(
            lex_all("\"abcd\"", &small_str),
            Err(LexError {
                kind: LexErrorKind::StringTooLarge,
                ..
            })
        ));
        assert!(matches!(
            lex_all("text:\nabcd\n.\n", &small_str),
            Err(LexError {
                kind: LexErrorKind::StringTooLarge,
                ..
            })
        ));

        let defaults = ParseLimits::default();
        assert!(matches!(
            lex_all("/* unclosed", &defaults),
            Err(LexError {
                kind: LexErrorKind::UnterminatedComment,
                ..
            })
        ));
        assert!(matches!(
            lex_all("\"unclosed", &defaults),
            Err(LexError {
                kind: LexErrorKind::UnterminatedString,
                ..
            })
        ));
        assert!(matches!(
            lex_all("text: bad\n.\n", &defaults),
            Err(LexError {
                kind: LexErrorKind::InvalidMultilineHeader,
                ..
            })
        ));
        assert!(matches!(
            lex_all("text:\nhello\n", &defaults),
            Err(LexError {
                kind: LexErrorKind::UnterminatedMultilineText,
                ..
            })
        ));
        assert!(matches!(
            lex_all(":123", &defaults),
            Err(LexError {
                kind: LexErrorKind::UnexpectedCharacter,
                ..
            })
        ));
    }

    #[test]
    fn tracks_unicode_scalar_columns_and_multiline_comments() {
        let src = "\"αβ\"\t/* line 1\nline 2 ** */\nkeep;";
        let limits = ParseLimits::default();
        let res = lex_all(src, &limits);
        assert!(res.is_ok(), "unexpected lex error: {res:?}");
        let Ok(tokens) = res else { return };
        assert_eq!(tokens[0].span, Span::new(1, 1, 0, 6));
        assert_eq!(tokens[1].kind, TokenKind::Ident("keep".to_owned()));
        assert_eq!(tokens[1].span.line, 3);
        assert_eq!(tokens[1].span.col, 1);
    }

    #[test]
    fn handles_multiline_eof_dot_empty_text_and_bare_cr() {
        let limits = ParseLimits::default();
        let res_empty = lex_all("text:\n.\n", &limits);
        assert!(res_empty.is_ok(), "unexpected lex error: {res_empty:?}");
        let Ok(empty_text) = res_empty else { return };
        assert_eq!(
            empty_text[0].kind,
            TokenKind::String(StringLiteral {
                value: String::new(),
                kind: StringKind::Multiline,
                span: Span::new(1, 1, 0, 8),
            })
        );

        let res_eof = lex_all("text:\nhi\n.", &limits);
        assert!(res_eof.is_ok(), "unexpected lex error: {res_eof:?}");
        let Ok(eof_dot) = res_eof else { return };
        assert_eq!(
            eof_dot[0].kind,
            TokenKind::String(StringLiteral {
                value: "hi\n".to_owned(),
                kind: StringKind::Multiline,
                span: Span::new(1, 1, 0, 10),
            })
        );

        assert!(matches!(
            lex_all("text:", &limits),
            Err(LexError {
                kind: LexErrorKind::UnterminatedMultilineText,
                ..
            })
        ));
        assert!(matches!(
            lex_all("keep\r;", &limits),
            Err(LexError {
                kind: LexErrorKind::UnexpectedCharacter,
                ..
            })
        ));
    }
}
