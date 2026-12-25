//! Minimal pure-Rust GraphQL schema model built from SDL or an introspection result, and the
//! operation scaffolding derived from it.

mod ast;
mod introspection;
mod sdl_lexer;
mod sdl_parser;

pub use ast::{
    Field, GraphQlOperation, GraphQlSchema, InputValue, MAX_SCHEMA_BYTES, RootOperation, TypeDef,
    TypeRef,
};

#[cfg(test)]
#[path = "graphql_schema_tests.rs"]
mod tests;
