//! Minimal pure-Rust GraphQL schema model built from SDL or an introspection result, and the
//! operation scaffolding derived from it.

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};

/// Maximum accepted schema document size.
pub const MAX_SCHEMA_BYTES: usize = 16 * 1024 * 1024;
const MAX_TYPE_DEPTH: usize = 32;
const MAX_SELECTION_FIELDS: usize = 12;
const SELECTION_DEPTH: usize = 2;
const SAMPLE_DEPTH: usize = 4;
const MAX_SAMPLE_NODES: usize = 2_000;

/// A GraphQL type reference (`Name`, `[T]`, `T!`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TypeRef {
    Named(String),
    List(Box<TypeRef>),
    NonNull(Box<TypeRef>),
}

impl TypeRef {
    fn base_name(&self) -> &str {
        match self {
            Self::Named(n) => n,
            Self::List(inner) | Self::NonNull(inner) => inner.base_name(),
        }
    }

    fn is_required(&self) -> bool {
        matches!(self, Self::NonNull(_))
    }
}

impl std::fmt::Display for TypeRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Named(n) => f.write_str(n),
            Self::List(inner) => write!(f, "[{inner}]"),
            Self::NonNull(inner) => write!(f, "{inner}!"),
        }
    }
}

/// Field argument or input-object field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputValue {
    pub name: String,
    pub ty: TypeRef,
    pub has_default: bool,
}

impl InputValue {
    fn is_required(&self) -> bool {
        self.ty.is_required() && !self.has_default
    }
}

/// Output field of an object or interface type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    pub name: String,
    pub args: Vec<InputValue>,
    pub ty: TypeRef,
}

/// Named type definition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TypeDef {
    /// Object or interface.
    Fields(Vec<Field>),
    Input(Vec<InputValue>),
    Enum(Vec<String>),
    Union,
    Scalar,
}

/// Parsed GraphQL schema.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GraphQlSchema {
    pub query_type: Option<String>,
    pub mutation_type: Option<String>,
    pub subscription_type: Option<String>,
    pub types: BTreeMap<String, TypeDef>,
}

/// Scaffolded operation for one root field.
#[derive(Debug, Clone, PartialEq)]
pub struct GraphQlOperation {
    pub name: String,
    pub query: String,
    pub variables: Option<Value>,
}

/// Kind of root operation to scaffold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootOperation {
    Query,
    Mutation,
    Subscription,
}

impl GraphQlSchema {
    /// Scaffold one operation per root field.
    #[must_use]
    pub fn operations(&self, root: RootOperation) -> Vec<GraphQlOperation> {
        let (keyword, type_name) = match root {
            RootOperation::Query => ("query", &self.query_type),
            RootOperation::Mutation => ("mutation", &self.mutation_type),
            RootOperation::Subscription => ("subscription", &self.subscription_type),
        };
        let Some(TypeDef::Fields(fields)) = type_name.as_ref().and_then(|n| self.types.get(n))
        else {
            return Vec::new();
        };
        fields
            .iter()
            .filter(|f| !f.name.starts_with("__"))
            .map(|field| self.operation(keyword, field))
            .collect()
    }

    fn operation(&self, keyword: &str, field: &Field) -> GraphQlOperation {
        let mut chars = field.name.chars();
        let name: String = chars
            .next()
            .map(|c| c.to_ascii_uppercase())
            .into_iter()
            .chain(chars)
            .collect();
        let required: Vec<&InputValue> = field.args.iter().filter(|a| a.is_required()).collect();
        let mut budget = MAX_SAMPLE_NODES;
        let mut variables = Map::new();
        let (mut decls, mut args) = (Vec::new(), Vec::new());
        for arg in required {
            decls.push(format!("${}: {}", arg.name, arg.ty));
            args.push(format!("{0}: ${0}", arg.name));
            variables.insert(
                arg.name.clone(),
                self.sample(&arg.ty, SAMPLE_DEPTH, &mut budget),
            );
        }
        let wrap = |items: Vec<String>| {
            if items.is_empty() {
                String::new()
            } else {
                format!("({})", items.join(", "))
            }
        };
        let selection = self
            .selection(field.ty.base_name(), SELECTION_DEPTH)
            .map(|s| format!(" {s}"))
            .unwrap_or_default();
        GraphQlOperation {
            query: format!(
                "{keyword} {name}{} {{ {}{}{selection} }}",
                wrap(decls),
                field.name,
                wrap(args)
            ),
            name,
            variables: (!variables.is_empty()).then_some(Value::Object(variables)),
        }
    }

    /// Selection set for a composite type, or `None` for leaf types.
    fn selection(&self, type_name: &str, depth: usize) -> Option<String> {
        let fields = match self.types.get(type_name) {
            Some(TypeDef::Fields(fields)) => fields,
            Some(TypeDef::Union) => return Some("{ __typename }".to_string()),
            _ => return None,
        };
        let mut parts = Vec::new();
        for field in fields {
            if parts.len() >= MAX_SELECTION_FIELDS {
                break;
            }
            if field.name.starts_with("__") || field.args.iter().any(InputValue::is_required) {
                continue;
            }
            match self.types.get(field.ty.base_name()) {
                Some(TypeDef::Fields(_) | TypeDef::Union) => {
                    if depth > 1
                        && let Some(nested) = self.selection(field.ty.base_name(), depth - 1)
                    {
                        parts.push(format!("{} {nested}", field.name));
                    }
                }
                _ => parts.push(field.name.clone()),
            }
        }
        if parts.is_empty() {
            parts.push("__typename".to_string());
        }
        Some(format!("{{ {} }}", parts.join(" ")))
    }

    /// Sample value for `ty`. `budget` caps the total nodes per operation, since recursive input
    /// types can otherwise fan out exponentially.
    fn sample(&self, ty: &TypeRef, depth: usize, budget: &mut usize) -> Value {
        if *budget == 0 {
            return Value::Null;
        }
        *budget -= 1;
        match ty {
            TypeRef::NonNull(inner) => self.sample(inner, depth, budget),
            TypeRef::List(inner) => json!([self.sample(inner, depth, budget)]),
            TypeRef::Named(name) => match (name.as_str(), self.types.get(name)) {
                ("Int", _) => json!(1),
                ("Float", _) => json!(1.0),
                ("Boolean", _) => json!(true),
                ("ID", _) => json!("1"),
                (_, Some(TypeDef::Enum(values))) => json!(values.first()),
                (_, Some(TypeDef::Input(fields))) if depth > 0 => Value::Object(
                    fields
                        .iter()
                        .filter(|f| f.is_required())
                        .map(|f| (f.name.clone(), self.sample(&f.ty, depth - 1, budget)))
                        .collect(),
                ),
                (_, Some(TypeDef::Input(_))) => json!({}),
                _ => json!("sample"),
            },
        }
    }

    /// Build a schema from a `__schema` introspection response (with or without a `data` wrapper).
    pub fn from_introspection(doc: &Value) -> Result<Self, String> {
        let schema = doc
            .pointer("/data/__schema")
            .or_else(|| doc.get("__schema"))
            .filter(|v| v.is_object())
            .ok_or("response has no '__schema' object (introspection may be disabled)")?;
        let root = |key: &str| {
            schema
                .get(key)
                .and_then(|t| t.get("name"))
                .and_then(Value::as_str)
                .filter(|n| is_name(n))
                .map(ToOwned::to_owned)
        };
        let mut out = Self {
            query_type: root("queryType"),
            mutation_type: root("mutationType"),
            subscription_type: root("subscriptionType"),
            types: BTreeMap::new(),
        };
        for ty in array(schema, "types") {
            let name = name_of(ty)?;
            let def = match ty.get("kind").and_then(Value::as_str) {
                Some("OBJECT" | "INTERFACE") => TypeDef::Fields(
                    array(ty, "fields")
                        .iter()
                        .map(|f| {
                            Ok(Field {
                                name: name_of(f)?,
                                args: introspected_inputs(array(f, "args"))?,
                                ty: introspected_type(f.get("type"), 0)?,
                            })
                        })
                        .collect::<Result<_, String>>()?,
                ),
                Some("INPUT_OBJECT") => {
                    TypeDef::Input(introspected_inputs(array(ty, "inputFields"))?)
                }
                Some("ENUM") => TypeDef::Enum(
                    array(ty, "enumValues")
                        .iter()
                        .map(name_of)
                        .collect::<Result<_, _>>()?,
                ),
                Some("UNION") => TypeDef::Union,
                _ => TypeDef::Scalar,
            };
            out.types.insert(name, def);
        }
        out.require_query()
    }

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

    fn require_query(self) -> Result<Self, String> {
        if self.operations(RootOperation::Query).is_empty() {
            return Err("schema defines no query fields".to_string());
        }
        Ok(self)
    }
}

fn is_name(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with(|c: char| c.is_ascii_digit())
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn array<'a>(value: &'a Value, key: &str) -> &'a [Value] {
    value
        .get(key)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

/// Names come from a remote server and are spliced into query text, so they must be plain names.
fn name_of(value: &Value) -> Result<String, String> {
    value
        .get("name")
        .and_then(Value::as_str)
        .filter(|n| is_name(n))
        .map(ToOwned::to_owned)
        .ok_or_else(|| "introspection entry has a missing or invalid name".to_string())
}

fn introspected_inputs(items: &[Value]) -> Result<Vec<InputValue>, String> {
    items
        .iter()
        .map(|item| {
            Ok(InputValue {
                name: name_of(item)?,
                ty: introspected_type(item.get("type"), 0)?,
                has_default: item.get("defaultValue").is_some_and(|v| !v.is_null()),
            })
        })
        .collect()
}

fn introspected_type(value: Option<&Value>, depth: usize) -> Result<TypeRef, String> {
    let value = value.ok_or("introspection entry has no type")?;
    if depth > MAX_TYPE_DEPTH {
        return Err("type nesting is too deep".to_string());
    }
    let inner = || introspected_type(value.get("ofType"), depth + 1).map(Box::new);
    match value.get("kind").and_then(Value::as_str) {
        Some("NON_NULL") => Ok(TypeRef::NonNull(inner()?)),
        Some("LIST") => Ok(TypeRef::List(inner()?)),
        _ => Ok(TypeRef::Named(name_of(value)?)),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Name(String),
    Punct(char),
    /// String, number, or other literal whose value is irrelevant to scaffolding.
    Literal,
}

fn tokenize(source: &str) -> Result<Vec<Token>, String> {
    let bytes = source.as_bytes();
    let mut tokens = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b' ' | b'\t' | b'\r' | b'\n' | b',' => i += 1,
            0xEF if bytes[i..].starts_with(b"\xEF\xBB\xBF") => i += 3,
            b'#' => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'"' if bytes[i..].starts_with(b"\"\"\"") => {
                i += 3;
                loop {
                    if i >= bytes.len() {
                        return Err("unterminated block string".to_string());
                    }
                    if bytes[i..].starts_with(b"\\\"\"\"") {
                        i += 4;
                    } else if bytes[i..].starts_with(b"\"\"\"") {
                        i += 3;
                        break;
                    } else {
                        i += 1;
                    }
                }
                tokens.push(Token::Literal);
            }
            b'"' => {
                i += 1;
                loop {
                    match bytes.get(i) {
                        None | Some(b'\n') => return Err("unterminated string".to_string()),
                        Some(b'\\') => i += 2,
                        Some(b'"') => {
                            i += 1;
                            break;
                        }
                        Some(_) => i += 1,
                    }
                }
                tokens.push(Token::Literal);
            }
            b if b.is_ascii_alphabetic() || b == b'_' => {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                tokens.push(Token::Name(source[start..i].to_string()));
            }
            b if b.is_ascii_digit() || b == b'-' => {
                i += 1;
                while i < bytes.len()
                    && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'.' | b'+' | b'-'))
                {
                    i += 1;
                }
                tokens.push(Token::Literal);
            }
            b'.' if bytes[i..].starts_with(b"...") => {
                tokens.push(Token::Punct('.'));
                i += 3;
            }
            b @ (b'{' | b'}' | b'(' | b')' | b'[' | b']' | b':' | b'=' | b'!' | b'|' | b'&'
            | b'@' | b'$') => {
                tokens.push(Token::Punct(b as char));
                i += 1;
            }
            _ => return Err(format!("unexpected character at byte {i}")),
        }
    }
    Ok(tokens)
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

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) const SDL: &str = r#"
"""Block "quoted" docs"""
schema @link(url: "https://x", import: ["@key", { a: 1 }]) { query: Root mutation: Mut subscription: Sub }
directive @auth(role: Role = ADMIN) repeatable on FIELD_DEFINITION | OBJECT
scalar DateTime @specifiedBy(url: "x")
enum Role { "docs" ADMIN USER @deprecated }
interface Node { id: ID! }
union Any = | User | Order
type User implements Node & Named @key(fields: "id") {
  id: ID!
  name(upper: Boolean = false): String # comment
  orders(first: Int!): [Order!]!
  best: Order
  created: DateTime
}
type Order { total: Float owner: User }
input Filter { role: Role! tags: [String!]! nested: Filter optional: Int limit: Int! = 5 }
type Root {
  ping: String
  user(id: ID!, verbose: Boolean): User
  search(filter: Filter!): [Any!]!
}
extend type Root { extra: Int }
type Mut { rename(id: ID!, name: String!): User! }
type Sub { ticks: Int }
"#;

    #[test]
    fn sdl_scaffolds_valid_operations() {
        let schema = GraphQlSchema::from_sdl(SDL).unwrap();
        let ops = schema.operations(RootOperation::Query);
        let queries: Vec<&str> = ops.iter().map(|o| o.query.as_str()).collect();
        assert_eq!(
            queries,
            [
                "query Ping { ping }",
                "query User($id: ID!) { user(id: $id) { id name best { total } created } }",
                "query Search($filter: Filter!) { search(filter: $filter) { __typename } }",
                "query Extra { extra }",
            ]
        );
        assert_eq!(
            ops[2].variables,
            Some(json!({ "filter": { "role": "ADMIN", "tags": ["sample"] } }))
        );
        let mutations = schema.operations(RootOperation::Mutation);
        assert_eq!(
            mutations[0].query,
            "mutation Rename($id: ID!, $name: String!) { rename(id: $id, name: $name) { id name best { total } created } }"
        );
        assert_eq!(
            schema.operations(RootOperation::Subscription)[0].query,
            "subscription Ticks { ticks }"
        );
    }

    #[test]
    fn introspection_matches_sdl_for_the_same_schema() {
        let named = |n: &str| json!({ "kind": "SCALAR", "name": n });
        let non_null = |t: Value| json!({ "kind": "NON_NULL", "name": null, "ofType": t });
        let doc = json!({ "data": { "__schema": {
            "queryType": { "name": "Query" },
            "mutationType": null,
            "types": [
                { "kind": "OBJECT", "name": "Query", "fields": [
                    { "name": "item", "type": { "kind": "OBJECT", "name": "Item" }, "args": [
                        { "name": "id", "type": non_null(named("ID")), "defaultValue": null },
                        { "name": "n", "type": non_null(named("Int")), "defaultValue": "3" }
                    ]}
                ]},
                { "kind": "OBJECT", "name": "Item", "fields": [
                    { "name": "sku", "type": named("String"), "args": [] }
                ]},
                { "kind": "SCALAR", "name": "ID" }
            ]
        }}});
        let a = GraphQlSchema::from_introspection(&doc).unwrap();
        let b = GraphQlSchema::from_sdl(
            "type Query { item(id: ID!, n: Int! = 3): Item } type Item { sku: String }",
        )
        .unwrap();
        assert_eq!(
            a.operations(RootOperation::Query),
            b.operations(RootOperation::Query)
        );
    }

    #[test]
    fn hostile_or_invalid_schemas_are_rejected() {
        let deep = format!(
            "type Query {{ a: {}Int{} }}",
            "[".repeat(5000),
            "]".repeat(5000)
        );
        for bad in [
            "",
            "type Query { a: }",
            "type Query { a: Int",
            "type Query { a(x: Int = [[): Int }",
            "query Foo { a }",
            "type Query { a: \"unterminated",
            "\"\"\"never closed",
            "type Other { a: Int }",
            "type Query { é: Int }",
            deep.as_str(),
        ] {
            assert!(GraphQlSchema::from_sdl(bad).is_err(), "{bad:.40}");
        }
        for bad in [
            json!({ "data": null, "errors": [{ "message": "introspection disabled" }] }),
            json!({ "__schema": { "queryType": { "name": "Query" }, "types": [
                { "kind": "OBJECT", "name": "Query", "fields": [
                    { "name": "a } evil { b", "type": { "kind": "SCALAR", "name": "Int" } }
                ]}
            ]}}),
        ] {
            assert!(GraphQlSchema::from_introspection(&bad).is_err());
        }
        // Deeply nested default values must not recurse.
        let nested = format!(
            "type Query {{ a(x: Int = {}{}): Int }}",
            "[".repeat(100_000),
            "]".repeat(100_000)
        );
        assert!(GraphQlSchema::from_sdl(&nested).is_ok());
    }

    #[test]
    fn federation_schema_extensions_keep_default_roots() {
        let sdl = r#"
extend schema @link(url: "https://specs.apollo.dev/federation/v2.3", import: ["@key"])
extend schema { mutation: Writes }
type Query { me: User }
type User @key(fields: "id") { id: ID! }
type Writes { touch: Boolean }
"#;
        let schema = GraphQlSchema::from_sdl(sdl).unwrap();
        assert_eq!(schema.query_type.as_deref(), Some("Query"));
        assert_eq!(schema.mutation_type.as_deref(), Some("Writes"));
        // A base schema definition still names every root explicitly.
        let base = "schema { query: Root } type Root { a: Int } type Mutation { b: Int }";
        assert!(
            GraphQlSchema::from_sdl(base)
                .unwrap()
                .mutation_type
                .is_none()
        );
    }

    #[test]
    fn hostile_fan_out_is_bounded() {
        let fields: String = (0..300).map(|i| format!("f{i}: I! ")).collect();
        let sdl = format!("input I {{ {fields} }} type Query {{ q(a: I!): String }}");
        let schema = GraphQlSchema::from_sdl(&sdl).unwrap();
        let vars = schema.operations(RootOperation::Query)[0]
            .variables
            .clone()
            .unwrap();
        assert!(vars.to_string().len() < 200_000);
    }

    #[test]
    fn recursive_inputs_terminate() {
        let schema =
            GraphQlSchema::from_sdl("input A { b: A! } type Query { f(a: A!): Int }").unwrap();
        assert!(
            schema.operations(RootOperation::Query)[0]
                .variables
                .is_some()
        );
    }
}
