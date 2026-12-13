// SPDX-License-Identifier: Apache-2.0 OR MIT

//! LL(1) recursive-descent parser producing a spanned [`Script`] AST under [`ParseLimits`].

use crate::ast::{Argument, Block, Command, Ident, NumberLiteral, Script, Tag, Test, TestArg};
use crate::error::{ParseError, ParseErrorKind};
use crate::lexer::{Lexer, Token, TokenKind};
use crate::policy::ParseLimits;
use crate::span::Span;

/// Parses a Sieve script into a spanned AST without validating host capabilities or executing it.
pub fn parse(source: &str, limits: &ParseLimits) -> Result<Script, ParseError> {
    let mut parser = Parser::new(source, limits)?;
    parser.parse_script()
}

struct Parser<'a> {
    source_len: usize,
    lexer: Lexer<'a>,
    limits: &'a ParseLimits,
    current: Token,
    command_count: usize,
    nesting_depth: usize,
}

impl<'a> Parser<'a> {
    fn new(source: &'a str, limits: &'a ParseLimits) -> Result<Self, ParseError> {
        let mut lexer = Lexer::new(source, limits);
        let current = lexer.next_token()?;
        Ok(Self {
            source_len: source.len(),
            lexer,
            limits,
            current,
            command_count: 0,
            nesting_depth: 0,
        })
    }

    fn advance(&mut self) -> Result<Token, ParseError> {
        let next = self.lexer.next_token()?;
        Ok(core::mem::replace(&mut self.current, next))
    }

    fn enter_depth(&mut self, span: Span) -> Result<(), ParseError> {
        self.nesting_depth = self.nesting_depth.saturating_add(1);
        if self.nesting_depth > self.limits.max_nesting_depth {
            return Err(ParseError {
                kind: ParseErrorKind::NestingTooDeep,
                span,
            });
        }
        Ok(())
    }

    fn exit_depth(&mut self) {
        self.nesting_depth = self.nesting_depth.saturating_sub(1);
    }

    fn parse_script(&mut self) -> Result<Script, ParseError> {
        let mut commands = Vec::new();
        while self.current.kind != TokenKind::Eof {
            commands.push(self.parse_command()?);
        }
        Ok(Script {
            commands,
            span: Span::new(1, 1, 0, self.source_len),
        })
    }

    fn parse_command(&mut self) -> Result<Command, ParseError> {
        let name = self.expect_ident()?;
        self.command_count = self.command_count.saturating_add(1);
        if self.command_count > self.limits.max_commands {
            return Err(ParseError {
                kind: ParseErrorKind::CommandLimitExceeded,
                span: name.span,
            });
        }

        let args = self.parse_arguments()?;
        let test_arg = self.parse_optional_test_arg()?;

        let (block, end_span) = match self.current.kind {
            TokenKind::Semicolon => {
                let semi = self.advance()?;
                (None, semi.span)
            }
            TokenKind::LBrace => {
                let block = self.parse_block()?;
                let end = block.span;
                (Some(block), end)
            }
            TokenKind::Eof => {
                return Err(ParseError {
                    kind: ParseErrorKind::UnexpectedEof,
                    span: self.current.span,
                });
            }
            _ => {
                return Err(ParseError {
                    kind: ParseErrorKind::UnexpectedToken,
                    span: self.current.span,
                });
            }
        };

        let span = name.span.merge(end_span);
        Ok(Command {
            name,
            args,
            test_arg,
            block,
            span,
        })
    }

    fn parse_block(&mut self) -> Result<Block, ParseError> {
        let lbrace = self.advance()?;
        self.enter_depth(lbrace.span)?;

        let mut commands = Vec::new();
        let res = loop {
            match self.current.kind {
                TokenKind::RBrace => {
                    let rbrace = self.advance()?;
                    break Ok(Block {
                        commands,
                        span: lbrace.span.merge(rbrace.span),
                    });
                }
                TokenKind::Eof => {
                    break Err(ParseError {
                        kind: ParseErrorKind::UnexpectedEof,
                        span: self.current.span,
                    });
                }
                TokenKind::Ident(_) => {
                    commands.push(self.parse_command()?);
                }
                _ => {
                    break Err(ParseError {
                        kind: ParseErrorKind::UnexpectedToken,
                        span: self.current.span,
                    });
                }
            }
        };

        self.exit_depth();
        res
    }

    fn parse_arguments(&mut self) -> Result<Vec<Argument>, ParseError> {
        let mut args = Vec::new();
        loop {
            match self.current.kind {
                TokenKind::Tag(_) => {
                    let tok = self.advance()?;
                    if let TokenKind::Tag(name) = tok.kind {
                        args.push(Argument::Tag(Tag {
                            name,
                            span: tok.span,
                        }));
                    }
                }
                TokenKind::String(_) => {
                    let tok = self.advance()?;
                    if let TokenKind::String(lit) = tok.kind {
                        args.push(Argument::String(lit));
                    }
                }
                TokenKind::Number { .. } => {
                    let tok = self.advance()?;
                    if let TokenKind::Number { value, unit } = tok.kind {
                        args.push(Argument::Number(NumberLiteral {
                            value,
                            unit,
                            span: tok.span,
                        }));
                    }
                }
                TokenKind::LBracket => {
                    args.push(self.parse_string_list()?);
                }
                _ => break,
            }
        }
        Ok(args)
    }

    fn parse_string_list(&mut self) -> Result<Argument, ParseError> {
        let lbracket = self.advance()?;
        let mut items = Vec::new();

        loop {
            match self.current.kind {
                TokenKind::String(_) => {
                    let tok = self.advance()?;
                    if let TokenKind::String(lit) = tok.kind {
                        if items.len() >= self.limits.max_list_items {
                            return Err(ParseError {
                                kind: ParseErrorKind::ListTooLarge,
                                span: lit.span,
                            });
                        }
                        items.push(lit);
                    }
                }
                TokenKind::Eof => {
                    return Err(ParseError {
                        kind: ParseErrorKind::UnexpectedEof,
                        span: self.current.span,
                    });
                }
                _ => {
                    return Err(ParseError {
                        kind: ParseErrorKind::UnexpectedToken,
                        span: self.current.span,
                    });
                }
            }

            match self.current.kind {
                TokenKind::Comma => {
                    self.advance()?;
                }
                TokenKind::RBracket => {
                    let rbracket = self.advance()?;
                    return Ok(Argument::StringList {
                        items,
                        span: lbracket.span.merge(rbracket.span),
                    });
                }
                TokenKind::Eof => {
                    return Err(ParseError {
                        kind: ParseErrorKind::UnexpectedEof,
                        span: self.current.span,
                    });
                }
                _ => {
                    return Err(ParseError {
                        kind: ParseErrorKind::UnexpectedToken,
                        span: self.current.span,
                    });
                }
            }
        }
    }

    fn parse_optional_test_arg(&mut self) -> Result<Option<TestArg>, ParseError> {
        match self.current.kind {
            TokenKind::Ident(_) => {
                let test = self.parse_test()?;
                Ok(Some(TestArg::Single(Box::new(test))))
            }
            TokenKind::LParen => {
                let list = self.parse_test_list()?;
                Ok(Some(list))
            }
            _ => Ok(None),
        }
    }

    fn parse_test(&mut self) -> Result<Test, ParseError> {
        let name = self.expect_ident()?;
        self.enter_depth(name.span)?;

        let res = (|| {
            let args = self.parse_arguments()?;
            let test_arg = self.parse_optional_test_arg()?;

            let mut end_span = name.span;
            if let Some(last_arg) = args.last() {
                end_span = argument_span(last_arg);
            }
            if let Some(ta) = &test_arg {
                end_span = test_arg_span(ta);
            }

            let span = name.span.merge(end_span);
            Ok(Test {
                name,
                args,
                test_arg,
                span,
            })
        })();

        self.exit_depth();
        res
    }

    fn parse_test_list(&mut self) -> Result<TestArg, ParseError> {
        let lparen = self.advance()?;
        let mut items = Vec::new();

        loop {
            match self.current.kind {
                TokenKind::Ident(_) => {
                    let test = self.parse_test()?;
                    if items.len() >= self.limits.max_list_items {
                        return Err(ParseError {
                            kind: ParseErrorKind::ListTooLarge,
                            span: test.span,
                        });
                    }
                    items.push(test);
                }
                TokenKind::Eof => {
                    return Err(ParseError {
                        kind: ParseErrorKind::UnexpectedEof,
                        span: self.current.span,
                    });
                }
                _ => {
                    return Err(ParseError {
                        kind: ParseErrorKind::UnexpectedToken,
                        span: self.current.span,
                    });
                }
            }

            match self.current.kind {
                TokenKind::Comma => {
                    self.advance()?;
                }
                TokenKind::RParen => {
                    let rparen = self.advance()?;
                    return Ok(TestArg::List {
                        items,
                        span: lparen.span.merge(rparen.span),
                    });
                }
                TokenKind::Eof => {
                    return Err(ParseError {
                        kind: ParseErrorKind::UnexpectedEof,
                        span: self.current.span,
                    });
                }
                _ => {
                    return Err(ParseError {
                        kind: ParseErrorKind::UnexpectedToken,
                        span: self.current.span,
                    });
                }
            }
        }
    }

    fn expect_ident(&mut self) -> Result<Ident, ParseError> {
        match self.current.kind {
            TokenKind::Ident(_) => {
                let tok = self.advance()?;
                if let TokenKind::Ident(text) = tok.kind {
                    Ok(Ident {
                        text,
                        span: tok.span,
                    })
                } else {
                    Err(ParseError {
                        kind: ParseErrorKind::UnexpectedToken,
                        span: tok.span,
                    })
                }
            }
            TokenKind::Eof => Err(ParseError {
                kind: ParseErrorKind::UnexpectedEof,
                span: self.current.span,
            }),
            _ => Err(ParseError {
                kind: ParseErrorKind::UnexpectedToken,
                span: self.current.span,
            }),
        }
    }
}

fn argument_span(arg: &Argument) -> Span {
    match arg {
        Argument::Tag(t) => t.span,
        Argument::String(s) => s.span,
        Argument::StringList { span, .. } => *span,
        Argument::Number(n) => n.span,
    }
}

fn test_arg_span(ta: &TestArg) -> Span {
    match ta {
        TestArg::Single(t) => t.span,
        TestArg::List { span, .. } => *span,
    }
}

#[cfg(test)]
mod tests {
    use core::ops::ControlFlow;

    use super::*;
    use crate::ast::{StringLiteral, Visitor, walk_command};

    #[test]
    fn parses_require_if_elsif_else_and_composite_tests() {
        let src = r#"
require ["fileinto", "comparator-i;ascii-numeric"];
if allof (header :is "Subject" "Alert", size :over 10K) {
    fileinto "Alerts";
} elsif not exists "X-Ok" {
    discard;
} else {
    keep;
}
"#;
        let limits = ParseLimits::default();
        let res = parse(src, &limits);
        assert!(res.is_ok(), "unexpected parse error: {res:?}");
        let Ok(script) = res else { return };

        assert_eq!(script.commands.len(), 4);
        assert!(script.commands[0].name_eq_ignore_ascii_case("require"));
        let caps: Vec<&str> = script.required_capabilities().map(|(c, _)| c).collect();
        assert_eq!(caps, ["fileinto", "comparator-i;ascii-numeric"]);

        let if_cmd = &script.commands[1];
        assert!(if_cmd.name_eq_ignore_ascii_case("if"));
        assert!(if_cmd.block.is_some());
        assert!(matches!(if_cmd.test_arg, Some(TestArg::Single(_))));
    }

    #[test]
    fn enforces_parse_limits_with_exact_kinds_and_spans() {
        let depth_lim = ParseLimits::default().with_max_nesting_depth(1);
        let err_block_depth = parse("if true { if true { keep; } }", &depth_lim);
        assert!(matches!(
            err_block_depth,
            Err(ParseError {
                kind: ParseErrorKind::NestingTooDeep,
                ..
            })
        ));

        let err_test_depth = parse("if not not true { keep; }", &depth_lim);
        assert!(matches!(
            err_test_depth,
            Err(ParseError {
                kind: ParseErrorKind::NestingTooDeep,
                ..
            })
        ));

        let cmd_lim = ParseLimits::default().with_max_commands(2);
        let err_cmds = parse("keep; if true { stop; }", &cmd_lim);
        assert!(matches!(
            err_cmds,
            Err(ParseError {
                kind: ParseErrorKind::CommandLimitExceeded,
                ..
            })
        ));

        let list_lim = ParseLimits::default().with_max_list_items(2);
        let err_str_list = parse("require [\"a\", \"b\", \"c\"];", &list_lim);
        assert!(matches!(
            err_str_list,
            Err(ParseError {
                kind: ParseErrorKind::ListTooLarge,
                ..
            })
        ));

        let err_test_list = parse("if anyof (true, false, true) { keep; }", &list_lim);
        assert!(matches!(
            err_test_list,
            Err(ParseError {
                kind: ParseErrorKind::ListTooLarge,
                ..
            })
        ));

        let tok_lim = ParseLimits::default().with_max_tokens(3);
        assert!(matches!(
            parse("keep; stop;", &tok_lim),
            Err(ParseError {
                kind: ParseErrorKind::TokenLimitExceeded,
                ..
            })
        ));

        let str_lim = ParseLimits::default().with_max_string_bytes(3);
        assert!(matches!(
            parse("redirect \"abcd\";", &str_lim),
            Err(ParseError {
                kind: ParseErrorKind::StringTooLarge,
                ..
            })
        ));
    }

    #[test]
    fn rejects_syntax_errors_with_accurate_kinds() {
        let limits = ParseLimits::default();
        assert!(matches!(
            parse("keep", &limits),
            Err(ParseError {
                kind: ParseErrorKind::UnexpectedEof,
                ..
            })
        ));
        assert!(matches!(
            parse("if true { keep;", &limits),
            Err(ParseError {
                kind: ParseErrorKind::UnexpectedEof,
                ..
            })
        ));
        assert!(matches!(
            parse("require [];", &limits),
            Err(ParseError {
                kind: ParseErrorKind::UnexpectedToken,
                ..
            })
        ));
        assert!(matches!(
            parse("if allof () { keep; }", &limits),
            Err(ParseError {
                kind: ParseErrorKind::UnexpectedToken,
                ..
            })
        ));
        assert!(matches!(
            parse("require [\"a\",];", &limits),
            Err(ParseError {
                kind: ParseErrorKind::UnexpectedToken,
                ..
            })
        ));
        assert!(matches!(
            parse("}", &limits),
            Err(ParseError {
                kind: ParseErrorKind::UnexpectedToken,
                ..
            })
        ));
    }

    #[test]
    fn visitor_short_circuits_and_collects_strings() {
        let limits = ParseLimits::default();
        let res = parse(
            "require \"fileinto\"; if header :is \"Subject\" [\"a\", \"b\"] { fileinto \"X\"; }",
            &limits,
        );
        assert!(res.is_ok(), "unexpected parse error: {res:?}");
        let Ok(script) = res else { return };

        struct Collector(Vec<String>);
        impl Visitor<String> for Collector {
            fn visit_command(&mut self, cmd: &Command) -> ControlFlow<String> {
                if cmd.name_eq_ignore_ascii_case("fileinto") {
                    return ControlFlow::Break("found fileinto".to_owned());
                }
                walk_command(self, cmd)
            }

            fn visit_string(&mut self, lit: &StringLiteral) -> ControlFlow<String> {
                self.0.push(lit.value.clone());
                ControlFlow::Continue(())
            }
        }

        let mut collector = Collector(Vec::new());
        let flow = collector.visit_script(&script);
        assert_eq!(flow, ControlFlow::Break("found fileinto".to_owned()));
        assert_eq!(collector.0, ["fileinto", "Subject", "a", "b"]);
    }

    #[test]
    fn handles_empty_scripts_empty_blocks_and_max_nesting_boundary() {
        let limits = ParseLimits::default();
        let res_empty = parse("  # just a comment\n", &limits);
        assert!(res_empty.is_ok(), "unexpected parse error: {res_empty:?}");
        let Ok(empty) = res_empty else { return };
        assert!(empty.commands.is_empty());

        let res_blk = parse("if true {}", &limits);
        assert!(res_blk.is_ok(), "unexpected parse error: {res_blk:?}");
        let Ok(empty_blk) = res_blk else { return };
        assert_eq!(empty_blk.commands.len(), 1);
        assert!(
            empty_blk.commands[0]
                .block
                .as_ref()
                .is_some_and(|b| b.commands.is_empty())
        );

        let depth32 = format!("{}keep;{}", "if true { ".repeat(32), " }".repeat(32));
        assert!(parse(&depth32, &limits).is_ok());

        let depth33 = format!("{}keep;{}", "if true { ".repeat(33), " }".repeat(33));
        assert!(matches!(
            parse(&depth33, &limits),
            Err(ParseError {
                kind: ParseErrorKind::NestingTooDeep,
                ..
            })
        ));
    }
}
