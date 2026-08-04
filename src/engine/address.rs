//! Parsing and resolution of target address expressions.

use std::collections::BTreeMap;
use std::str::FromStr;

use anyhow::{bail, Context, Result};

use crate::engine::{memory, process, Engine};

const MAX_SYMBOL_EXPANSION_DEPTH: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AddressExpression {
    Literal(u64),
    Name(String),
    Add(Box<AddressExpression>, Box<AddressExpression>),
    Subtract(Box<AddressExpression>, Box<AddressExpression>),
    Dereference(Box<AddressExpression>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Number(u64),
    Name(String),
    Plus,
    Minus,
    LeftParen,
    RightParen,
    LeftBracket,
    RightBracket,
    End,
}

impl FromStr for AddressExpression {
    type Err = anyhow::Error;

    fn from_str(source: &str) -> Result<Self> {
        let tokens = Lexer::new(source).tokenize()?;
        Parser::new(tokens).parse()
    }
}

impl AddressExpression {
    pub fn resolve(&self, engine: &Engine) -> Result<u64> {
        let session = engine
            .active_session()?
            .context("No process attached. Use --process TARGET or attach in the REPL")?;
        self.resolve_for_session(&session)
    }

    pub(crate) fn resolve_for_session(
        &self,
        session: &crate::engine::context::Session,
    ) -> Result<u64> {
        let target = session.target();
        let modules = target
            .backend()
            .modules()?
            .into_iter()
            .map(|module| {
                Ok((
                    module.path,
                    usize::try_from(module.base).context("Module base exceeds host range")?,
                    usize::try_from(module.size).context("Module size exceeds host range")?,
                ))
            })
            .collect::<Result<Vec<_>>>()?;
        let pointer_width = if target.info().is_64bit { 8 } else { 4 };
        let symbols = session.ct_table_snapshot()?.symbols;
        let script_symbols = crate::engine::auto_assembler::registered_symbols(&target.identity())?;
        let mut context = ResolutionContext {
            target: &target,
            modules: &modules,
            symbols: &symbols,
            script_symbols: &script_symbols,
            pointer_width,
            dereference_index: 0,
            symbol_stack: Vec::new(),
        };
        let value = context.resolve(self)?;
        validate_target_address(value, pointer_width)?;
        Ok(value)
    }
}

struct ResolutionContext<'a> {
    target: &'a process::TargetProcess,
    modules: &'a [(String, usize, usize)],
    symbols: &'a BTreeMap<String, String>,
    script_symbols: &'a BTreeMap<String, String>,
    pointer_width: usize,
    dereference_index: usize,
    symbol_stack: Vec<String>,
}

impl ResolutionContext<'_> {
    fn resolve(&mut self, expression: &AddressExpression) -> Result<u64> {
        let value = match expression {
            AddressExpression::Literal(value) => *value,
            AddressExpression::Name(name) => self.resolve_name(name)?,
            AddressExpression::Add(left, right) => self
                .resolve(left)?
                .checked_add(self.resolve(right)?)
                .context("Address addition overflow")?,
            AddressExpression::Subtract(left, right) => self
                .resolve(left)?
                .checked_sub(self.resolve(right)?)
                .context("Address subtraction underflow")?,
            AddressExpression::Dereference(inner) => {
                let address = self.resolve(inner)?;
                validate_target_address(address, self.pointer_width)?;
                self.dereference_index += 1;
                let level = self.dereference_index;
                let address = usize::try_from(address).context("Address exceeds host range")?;
                let bytes = memory::read_raw_with_target(self.target, address, self.pointer_width)
                    .with_context(|| {
                        format!("Pointer dereference #{level} failed at 0x{address:X}")
                    })?;
                if bytes.len() != self.pointer_width {
                    bail!(
                        "Pointer dereference #{level} at 0x{address:X} was partial: expected {} bytes, read {}",
                        self.pointer_width,
                        bytes.len()
                    );
                }
                if self.pointer_width == 8 {
                    u64::from_le_bytes(bytes.try_into().expect("validated pointer width"))
                } else {
                    u32::from_le_bytes(bytes.try_into().expect("validated pointer width")) as u64
                }
            }
        };
        validate_target_address(value, self.pointer_width)?;
        Ok(value)
    }

    fn resolve_name(&mut self, name: &str) -> Result<u64> {
        let module_matches: Vec<_> = self
            .modules
            .iter()
            .filter(|(path, _, _)| {
                std::path::Path::new(path)
                    .file_name()
                    .and_then(|file_name| file_name.to_str())
                    .is_some_and(|file_name| file_name.eq_ignore_ascii_case(name))
            })
            .collect();
        let table_symbol = self.symbols.get(name);
        let script_matches = self
            .script_symbols
            .iter()
            .filter(|(candidate, _)| candidate.eq_ignore_ascii_case(name))
            .collect::<Vec<_>>();
        let script_symbol = match script_matches.as_slice() {
            [] => None,
            [(_, value)] => Some(*value),
            _ => bail!("Auto Assembler symbol name '{name}' is ambiguous"),
        };
        if table_symbol.is_some() && script_symbol.is_some() {
            bail!("'{name}' is ambiguous because it names both an address-table and Auto Assembler symbol");
        }
        let symbol = table_symbol.or(script_symbol);

        if symbol.is_some() && !module_matches.is_empty() {
            bail!("'{name}' is ambiguous because it names both a symbol and a module");
        }
        if let Some(source) = symbol {
            if self.symbol_stack.len() >= MAX_SYMBOL_EXPANSION_DEPTH {
                bail!("Symbol expansion exceeds the maximum depth of {MAX_SYMBOL_EXPANSION_DEPTH}");
            }
            if self.symbol_stack.iter().any(|active| active == name) {
                let mut cycle = self.symbol_stack.join(" -> ");
                if !cycle.is_empty() {
                    cycle.push_str(" -> ");
                }
                cycle.push_str(name);
                bail!("Symbol cycle detected: {cycle}");
            }
            self.symbol_stack.push(name.to_string());
            let expression = source
                .parse::<AddressExpression>()
                .with_context(|| format!("Symbol '{name}' has an invalid address expression"))?;
            let result = self.resolve(&expression);
            self.symbol_stack.pop();
            return result.with_context(|| format!("Failed to resolve symbol '{name}'"));
        }
        match module_matches.as_slice() {
            [(_, base, _)] => Ok(*base as u64),
            [] => bail!("Unknown symbol or module '{name}'"),
            _ => bail!("Module name '{name}' is ambiguous"),
        }
    }
}

fn validate_target_address(value: u64, pointer_width: usize) -> Result<()> {
    if pointer_width == 4 && value > u32::MAX as u64 {
        bail!("Address 0x{value:X} exceeds the 32-bit target address space");
    }
    Ok(())
}

struct Lexer<'a> {
    source: &'a str,
    offset: usize,
}

impl<'a> Lexer<'a> {
    fn new(source: &'a str) -> Self {
        Self { source, offset: 0 }
    }

    fn tokenize(mut self) -> Result<Vec<Token>> {
        let mut tokens = Vec::new();
        while let Some(character) = self.peek() {
            if character.is_whitespace() {
                self.bump();
                continue;
            }
            let token = match character {
                '+' => {
                    self.bump();
                    Token::Plus
                }
                '-' => {
                    self.bump();
                    Token::Minus
                }
                '(' => {
                    self.bump();
                    Token::LeftParen
                }
                ')' => {
                    self.bump();
                    Token::RightParen
                }
                '[' => {
                    self.bump();
                    Token::LeftBracket
                }
                ']' => {
                    self.bump();
                    Token::RightBracket
                }
                '"' | '\'' => Token::Name(self.quoted_name(character)?),
                character if character.is_ascii_digit() => self.number_or_name()?,
                _ => Token::Name(self.name()?),
            };
            tokens.push(token);
        }
        tokens.push(Token::End);
        Ok(tokens)
    }

    fn number_or_name(&mut self) -> Result<Token> {
        let start = self.offset;
        while self.peek().is_some_and(is_name_character) {
            self.bump();
        }
        let text = &self.source[start..self.offset];
        if text.starts_with("0x") || text.starts_with("0X") {
            let digits = &text[2..];
            if digits.is_empty()
                || !digits
                    .chars()
                    .all(|character| character.is_ascii_hexdigit())
            {
                bail!("Invalid hexadecimal address literal '{text}'");
            }
            return Ok(Token::Number(u64::from_str_radix(digits, 16)?));
        }
        if text.chars().all(|character| character.is_ascii_digit()) {
            return Ok(Token::Number(
                text.parse()
                    .context("Decimal address literal is out of range")?,
            ));
        }
        Ok(Token::Name(text.to_string()))
    }

    fn name(&mut self) -> Result<String> {
        let start = self.offset;
        while self.peek().is_some_and(is_name_character) {
            self.bump();
        }
        if start == self.offset {
            bail!("Unexpected character at byte {}", self.offset);
        }
        Ok(self.source[start..self.offset].to_string())
    }

    fn quoted_name(&mut self, delimiter: char) -> Result<String> {
        self.bump();
        let mut name = String::new();
        let mut escaped = false;
        while let Some(character) = self.bump() {
            if escaped {
                name.push(character);
                escaped = false;
            } else if character == '\\' {
                escaped = true;
            } else if character == delimiter {
                if name.is_empty() {
                    bail!("Quoted module or symbol name cannot be empty");
                }
                return Ok(name);
            } else {
                name.push(character);
            }
        }
        bail!("Unterminated quoted module or symbol name")
    }

    fn peek(&self) -> Option<char> {
        self.source[self.offset..].chars().next()
    }

    fn bump(&mut self) -> Option<char> {
        let character = self.peek()?;
        self.offset += character.len_utf8();
        Some(character)
    }
}

fn is_name_character(character: char) -> bool {
    !character.is_whitespace() && !matches!(character, '+' | '-' | '(' | ')' | '[' | ']')
}

struct Parser {
    tokens: Vec<Token>,
    offset: usize,
}

impl Parser {
    fn new(tokens: Vec<Token>) -> Self {
        Self { tokens, offset: 0 }
    }

    fn parse(mut self) -> Result<AddressExpression> {
        let expression = self.expression()?;
        if self.current() != &Token::End {
            bail!("Unexpected token after address expression")
        }
        Ok(expression)
    }

    fn expression(&mut self) -> Result<AddressExpression> {
        let mut expression = self.primary()?;
        loop {
            expression = match self.current() {
                Token::Plus => {
                    self.advance();
                    AddressExpression::Add(Box::new(expression), Box::new(self.primary()?))
                }
                Token::Minus => {
                    self.advance();
                    AddressExpression::Subtract(Box::new(expression), Box::new(self.primary()?))
                }
                _ => break,
            };
        }
        Ok(expression)
    }

    fn primary(&mut self) -> Result<AddressExpression> {
        match self.current().clone() {
            Token::Number(value) => {
                self.advance();
                Ok(AddressExpression::Literal(value))
            }
            Token::Name(name) => {
                self.advance();
                Ok(AddressExpression::Name(name))
            }
            Token::LeftParen => {
                self.advance();
                let expression = self.expression()?;
                self.expect(Token::RightParen)?;
                Ok(expression)
            }
            Token::LeftBracket => {
                self.advance();
                let expression = self.expression()?;
                self.expect(Token::RightBracket)?;
                Ok(AddressExpression::Dereference(Box::new(expression)))
            }
            Token::End => bail!("Address expression is empty or incomplete"),
            token => bail!("Unexpected token in address expression: {token:?}"),
        }
    }

    fn expect(&mut self, expected: Token) -> Result<()> {
        if self.current() != &expected {
            bail!("Expected {expected:?}, found {:?}", self.current());
        }
        self.advance();
        Ok(())
    }

    fn current(&self) -> &Token {
        &self.tokens[self.offset]
    }

    fn advance(&mut self) {
        self.offset += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nested_pointer_expression() {
        let expression: AddressExpression = "[[game.exe+0x1234]+0x10]+0x8".parse().unwrap();
        assert!(matches!(expression, AddressExpression::Add(_, _)));
    }

    #[test]
    fn decimal_and_hex_literals_are_unambiguous() {
        assert_eq!(
            "16".parse::<AddressExpression>().unwrap(),
            AddressExpression::Literal(16)
        );
        assert_eq!(
            "0x10".parse::<AddressExpression>().unwrap(),
            AddressExpression::Literal(16)
        );
        assert!("FF".parse::<AddressExpression>().is_ok());
    }

    #[test]
    fn quoted_names_and_parentheses_are_supported() {
        let expression: AddressExpression =
            "(\"module with spaces.dll\" + 0x20) - 4".parse().unwrap();
        assert!(matches!(expression, AddressExpression::Subtract(_, _)));
    }

    #[test]
    fn malformed_expressions_are_rejected() {
        for source in ["", "0x", "[0x1000", "0x1000+", "''"] {
            assert!(source.parse::<AddressExpression>().is_err(), "{source}");
        }
    }

    #[test]
    fn generated_literal_arithmetic_has_stable_ast_semantics() {
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        for _ in 0..20_000 {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let left = state & 0xFFFF_FFFF;
            state ^= state.rotate_left(17);
            let right = state & 0xFFFF;
            let source = format!("(0x{left:X} + {right}) - 0x{right:X}");
            let expression = source.parse::<AddressExpression>().unwrap();
            assert_eq!(
                expression,
                AddressExpression::Subtract(
                    Box::new(AddressExpression::Add(
                        Box::new(AddressExpression::Literal(left)),
                        Box::new(AddressExpression::Literal(right)),
                    )),
                    Box::new(AddressExpression::Literal(right)),
                ),
                "source: {source}"
            );
        }
    }
}
