//! Recursive-descent parser for GraphQL Schema Definition Language (SDL).

use super::ast::{
    Field, GraphQlSchema, InputValue, MAX_SCHEMA_BYTES, MAX_TYPE_DEPTH, TypeDef, TypeRef,
};
use super::sdl_lexer::{Token, tokenize};

impl GraphQlSchema {
    /// Parse a GraphQL SDL document.
    pub fn from_sdl(source: &str) -> Result<Self, String> {
        if source.len() > MAX_SCHEMA_BYTES {
            return Err(format!("schema exceeds {MAX_SCHEMA_BYTES} bytes"));
        }
        let mut parser = Parser {
            tokens: tokenize(source)?,
            pos: 0,
        };
        let mut out = Self::default();
        let mut explicit_schema = false;
        while parser.peek().is_some() {
            parser.definition(&mut out, &mut explicit_schema)?;
        }
        if !explicit_schema {
            let default = |n: &str| out.types.contains_key(n).then(|| n.to_string());
            out.query_type = out.query_type.take().or_else(|| default("Query"));
            out.mutation_type = out.mutation_type.take().or_else(|| default("Mutation"));
            out.subscription_type = out
                .subscription_type
                .take()
                .or_else(|| default("Subscription"));
        }
        out.require_query()
    }
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn eat(&mut self, punct: char) -> bool {
        let hit = self.peek() == Some(&Token::Punct(punct));
        self.pos += usize::from(hit);
        hit
    }

    fn expect(&mut self, punct: char) -> Result<(), String> {
        if self.eat(punct) {
            Ok(())
        } else {
            Err(format!(
                "expected '{punct}' at token {}, found {:?}",
                self.pos,
                self.peek()
            ))
        }
    }

    fn name(&mut self) -> Result<String, String> {
        match self.peek().cloned() {
            Some(Token::Name(n)) => {
                self.pos += 1;
                Ok(n)
            }
            other => Err(format!(
                "expected a name at token {}, found {other:?}",
                self.pos
            )),
        }
    }

    fn description(&mut self) {
        if self.peek() == Some(&Token::Literal) {
            self.pos += 1;
        }
    }

    fn definition(&mut self, out: &mut GraphQlSchema, explicit: &mut bool) -> Result<(), String> {
        self.description();
        let mut keyword = self.name()?;
        let extension = keyword == "extend";
        if extension {
            keyword = self.name()?;
        }
        match keyword.as_str() {
            "schema" => {
                self.directives()?;
                if self.eat('{') {
                    // A base `schema { ... }` names every root; an extension (e.g. Apollo
                    // Federation `extend schema @link(...)`) only adds to the defaults.
                    *explicit |= !extension;
                    while !self.eat('}') {
                        self.description();
                        let op = self.name()?;
                        self.expect(':')?;
                        let ty = Some(self.name()?);
                        match op.as_str() {
                            "query" => out.query_type = ty,
                            "mutation" => out.mutation_type = ty,
                            "subscription" => out.subscription_type = ty,
                            other => return Err(format!("unknown root operation '{other}'")),
                        }
                    }
                }
            }
            "type" | "interface" => {
                let name = self.name()?;
                if self.peek() == Some(&Token::Name("implements".to_string())) {
                    self.pos += 1;
                    self.eat('&');
                    self.name()?;
                    // `A & B` and the legacy space-separated form.
                    while self.eat('&') || matches!(self.peek(), Some(Token::Name(_))) {
                        if matches!(self.peek(), Some(Token::Name(n)) if is_definition_keyword(n)) {
                            break;
                        }
                        self.name()?;
                    }
                }
                self.directives()?;
                let mut fields = Vec::new();
                if self.eat('{') {
                    while !self.eat('}') {
                        self.description();
                        let name = self.name()?;
                        let args = if self.eat('(') {
                            self.input_values(')')?
                        } else {
                            Vec::new()
                        };
                        self.expect(':')?;
                        let ty = self.type_ref(0)?;
                        self.directives()?;
                        fields.push(Field { name, args, ty });
                    }
                }
                match out.types.get_mut(&name) {
                    Some(TypeDef::Fields(existing)) => existing.extend(fields),
                    _ => {
                        out.types.insert(name, TypeDef::Fields(fields));
                    }
                }
            }
            "input" => {
                let name = self.name()?;
                self.directives()?;
                let fields = if self.eat('{') {
                    self.input_values('}')?
                } else {
                    Vec::new()
                };
                match out.types.get_mut(&name) {
                    Some(TypeDef::Input(existing)) => existing.extend(fields),
                    _ => {
                        out.types.insert(name, TypeDef::Input(fields));
                    }
                }
            }
            "enum" => {
                let name = self.name()?;
                self.directives()?;
                let mut values = Vec::new();
                if self.eat('{') {
                    while !self.eat('}') {
                        self.description();
                        values.push(self.name()?);
                        self.directives()?;
                    }
                }
                match out.types.get_mut(&name) {
                    Some(TypeDef::Enum(existing)) => existing.extend(values),
                    _ => {
                        out.types.insert(name, TypeDef::Enum(values));
                    }
                }
            }
            "union" => {
                let name = self.name()?;
                self.directives()?;
                if self.eat('=') {
                    self.eat('|');
                    self.name()?;
                    while self.eat('|') {
                        self.name()?;
                    }
                }
                out.types.insert(name, TypeDef::Union);
            }
            "scalar" => {
                let name = self.name()?;
                self.directives()?;
                out.types.insert(name, TypeDef::Scalar);
            }
            "directive" => {
                self.expect('@')?;
                self.name()?;
                if self.eat('(') {
                    self.input_values(')')?;
                }
                if self.peek() == Some(&Token::Name("repeatable".to_string())) {
                    self.pos += 1;
                }
                if self.name()? != "on" {
                    return Err("directive definition must list its locations".to_string());
                }
                self.eat('|');
                self.name()?;
                while self.eat('|') {
                    self.name()?;
                }
            }
            other => return Err(format!("unsupported SDL definition '{other}'")),
        }
        Ok(())
    }

    fn input_values(&mut self, close: char) -> Result<Vec<InputValue>, String> {
        let mut out = Vec::new();
        while !self.eat(close) {
            self.description();
            let name = self.name()?;
            self.expect(':')?;
            let ty = self.type_ref(0)?;
            let has_default = self.eat('=');
            if has_default {
                self.skip_value()?;
            }
            self.directives()?;
            out.push(InputValue {
                name,
                ty,
                has_default,
            });
        }
        Ok(out)
    }

    fn type_ref(&mut self, depth: usize) -> Result<TypeRef, String> {
        if depth > MAX_TYPE_DEPTH {
            return Err("type nesting is too deep".to_string());
        }
        let ty = if self.eat('[') {
            let inner = self.type_ref(depth + 1)?;
            self.expect(']')?;
            TypeRef::List(Box::new(inner))
        } else {
            TypeRef::Named(self.name()?)
        };
        Ok(if self.eat('!') {
            TypeRef::NonNull(Box::new(ty))
        } else {
            ty
        })
    }

    fn directives(&mut self) -> Result<(), String> {
        while self.eat('@') {
            self.name()?;
            if self.peek() == Some(&Token::Punct('(')) {
                self.skip_balanced()?;
            }
        }
        Ok(())
    }

    /// Skip one default value.
    fn skip_value(&mut self) -> Result<(), String> {
        match self.peek() {
            Some(Token::Punct('[' | '{')) => self.skip_balanced(),
            Some(Token::Punct('$')) => {
                self.pos += 1;
                self.name().map(|_| ())
            }
            Some(Token::Name(_) | Token::Literal) => {
                self.pos += 1;
                Ok(())
            }
            other => Err(format!("expected a value, found {other:?}")),
        }
    }

    /// Skip a bracketed group iteratively, so nesting depth cannot exhaust the stack.
    fn skip_balanced(&mut self) -> Result<(), String> {
        let mut depth = 0usize;
        loop {
            match self.peek() {
                Some(Token::Punct('(' | '[' | '{')) => depth += 1,
                Some(Token::Punct(')' | ']' | '}')) => depth = depth.saturating_sub(1),
                Some(_) => {}
                None => return Err("unbalanced brackets".to_string()),
            }
            self.pos += 1;
            if depth == 0 {
                return Ok(());
            }
        }
    }
}

fn is_definition_keyword(name: &str) -> bool {
    matches!(
        name,
        "type"
            | "interface"
            | "input"
            | "enum"
            | "union"
            | "scalar"
            | "directive"
            | "schema"
            | "extend"
    )
}
