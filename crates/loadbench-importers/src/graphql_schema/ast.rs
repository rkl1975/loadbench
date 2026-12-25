//! Core GraphQL schema AST types and operation scaffolding.

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};

/// Maximum accepted schema document size.
pub const MAX_SCHEMA_BYTES: usize = 16 * 1024 * 1024;
pub(super) const MAX_TYPE_DEPTH: usize = 32;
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

    pub(super) fn require_query(self) -> Result<Self, String> {
        if self.operations(RootOperation::Query).is_empty() {
            return Err("schema defines no query fields".to_string());
        }
        Ok(self)
    }
}
