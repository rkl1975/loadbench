use super::*;
use loadbench_core::config::{self, EnvOptions};
use std::collections::HashMap;
use std::path::PathBuf;

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str, files: &[(&str, &str)]) -> Self {
        let root =
            std::env::temp_dir().join(format!("loadbench_bruno_{tag}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for (name, text) in files {
            let path = root.join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        Self(root)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const LOGIN: &str = r#"meta {
  name: Login
  type: http
  seq: 2
}

post {
  url: {{base_url}}/login?stale=1
  body: json
  auth: inherit
}

params:query {
  verbose: true
  ~off: 1
}

headers {
  X-Vendor-Token: hdr-secret-1
}

body:json {
  {
    "user": "a",
    "password": "body-secret-2",
    "nested": { "n": 1 }
  }
}

script:pre-request {
  const t = { a: 1 };
}

tests {
  test("x", function() {
  });
}
"#;

#[test]
fn collection_becomes_a_valid_spec_without_secrets() {
    let dir = Dir::new(
        "ok",
        &[
            ("bruno.json", "{}"),
            (
                "collection.bru",
                "headers {\n  x-team: core\n}\n\nauth {\n  mode: bearer\n}\n\nauth:bearer {\n  token: coll-secret-3\n}\n",
            ),
            (
                "environments/prod.bru",
                "vars {\n  base_url: https://prod.internal\n}\nvars:secret [\n  token\n]\n",
            ),
            ("login.bru", LOGIN),
            (
                "ping.bru",
                "meta {\n  name: Ping\n  seq: 1\n}\n\nget {\n  url: {{base_url}}/users/:id\n  body: none\n  auth: apikey\n}\n\nparams:path {\n  id: 7\n}\n\nauth:apikey {\n  key: X-API-Key\n  value: key-secret-4\n  placement: header\n}\n",
            ),
            (
                "admin/form.bru",
                "post {\n  url: {{base_url}}/form\n  body: formUrlEncoded\n  auth: basic\n}\n\nauth:basic {\n  username: u\n  password: basic-secret-5\n}\n\nbody:form-urlencoded {\n  a: 1\n  client_secret: form-secret-6\n}\n",
            ),
            (
                "admin/gql.bru",
                "post {\n  url: {{base_url}}/graphql\n  body: graphql\n  auth: none\n}\n\nbody:graphql {\n  query {\n    me { id }\n  }\n}\n\nbody:graphql:vars {\n  {\"x\": 1}\n}\n",
            ),
        ],
    );
    let res = import_bruno_dir(&dir.0).unwrap();
    for n in 1..=6 {
        assert!(!res.yaml.contains(&format!("secret-{n}")), "secret {n}");
    }
    assert!(!res.yaml.contains("prod.internal"));
    assert_eq!(
        res.required_env_vars,
        [
            "API_KEY",
            "AUTH_TOKEN",
            "BASE_URL",
            "BASIC_AUTH",
            "CLIENT_SECRET",
            "PASSWORD",
            "X_VENDOR_TOKEN"
        ]
    );
    let env: HashMap<String, String> = res
        .required_env_vars
        .iter()
        .map(|k| (k.clone(), "https://env.example.com".to_string()))
        .collect();
    let spec = config::validate_str_with_env(&res.yaml, &env, EnvOptions::default())
        .expect("valid generated YAML")
        .spec
        .unwrap();
    let steps = &spec.scenarios[0].steps;
    let names: Vec<&str> = steps.iter().map(|s| s.name.as_deref().unwrap()).collect();
    assert_eq!(names, ["Ping", "Login", "admin / form", "admin / gql"]);
    assert_eq!(steps[0].get.as_deref(), Some("/users/7"));
    assert_eq!(steps[1].post.as_deref(), Some("/login?verbose=true"));
    assert_eq!(steps[1].json.as_ref().unwrap()["nested"]["n"], 1);
    assert_eq!(steps[1].headers["x-team"], "core");
    assert!(steps[1].headers["Authorization"].starts_with("Bearer "));
    assert!(steps[2].headers["Authorization"].starts_with("Basic "));
    assert_eq!(steps[3].json.as_ref().unwrap()["variables"]["x"], 1);
}

#[test]
fn folder_settings_are_inherited_nearest_first() {
    let dir = Dir::new(
        "folders",
        &[
            (
                "collection.bru",
                "headers {\n  x-team: core\n}\n\nauth {\n  mode: basic\n}\n",
            ),
            (
                "users/folder.bru",
                "headers {\n  x-tenant: t1\n  x-team: users\n}\n\nauth {\n  mode: bearer\n}\n",
            ),
            ("users/admins/folder.bru", "auth {\n  mode: inherit\n}\n"),
            (
                "users/admins/list.bru",
                "get {\n  url: https://a.example.com/admins\n  auth: inherit\n}\n",
            ),
            (
                "top.bru",
                "get {\n  url: https://a.example.com/top\n  auth: inherit\n}\n",
            ),
            (
                "digest.bru",
                "get {\n  url: https://a.example.com/d\n  auth: digest\n}\n",
            ),
        ],
    );
    let res = import_bruno_dir(&dir.0).unwrap();
    let spec = config::validate_str_with_env(
        &res.yaml,
        &HashMap::from([
            ("AUTH_TOKEN".to_string(), "t".to_string()),
            ("BASIC_AUTH".to_string(), "b".to_string()),
        ]),
        EnvOptions::default(),
    )
    .unwrap()
    .spec
    .unwrap();
    let by_path = |p: &str| {
        spec.scenarios[0]
            .steps
            .iter()
            .find(|s| s.get.as_deref() == Some(p))
            .unwrap()
            .clone()
    };
    let admins = by_path("/admins");
    assert_eq!(admins.headers["Authorization"], "Bearer t");
    assert_eq!(admins.headers["x-tenant"], "t1");
    assert_eq!(admins.headers["x-team"], "users");
    let top = by_path("/top");
    assert_eq!(top.headers["Authorization"], "Basic b");
    assert!(!top.headers.contains_key("x-tenant"));
    assert!(!by_path("/d").headers.contains_key("Authorization"));
    assert!(res.yaml.contains("'digest' authentication not imported"));
}

#[cfg(unix)]
#[test]
fn symlinks_are_not_followed() {
    let outside = Dir::new(
        "outside",
        &[("x/evil.bru", "get {\n  url: https://evil.example.com\n}\n")],
    );
    let dir = Dir::new(
        "links",
        &[("ok.bru", "get {\n  url: https://ok.example.com\n}\n")],
    );
    std::os::unix::fs::symlink(outside.0.join("x"), dir.0.join("linked")).unwrap();
    std::os::unix::fs::symlink(outside.0.join("x/evil.bru"), dir.0.join("evil.bru")).unwrap();
    let res = import_bruno_dir(&dir.0).unwrap();
    assert!(res.yaml.contains("ok.example.com"));
    assert!(!res.yaml.contains("evil"));
}

#[test]
fn malformed_or_empty_collections_are_rejected() {
    for (tag, text) in [
        ("open", "get {\n  url: https://a.example.com\n"),
        ("junk", "not a block\n"),
        ("none", "meta {\n  name: x\n}\n"),
    ] {
        let dir = Dir::new(tag, &[("a.bru", text)]);
        assert!(import_bruno_dir(&dir.0).is_err(), "{tag}");
    }
    assert!(import_bruno_dir(Path::new("/nonexistent/bruno")).is_err());
}
