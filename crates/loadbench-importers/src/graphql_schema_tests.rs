use super::*;
use serde_json::{Value, json};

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
    let schema = GraphQlSchema::from_sdl("input A { b: A! } type Query { f(a: A!): Int }").unwrap();
    assert!(
        schema.operations(RootOperation::Query)[0]
            .variables
            .is_some()
    );
}
