//! Bruno collection importer (`.bru` directory).

use std::collections::BTreeMap;
use std::path::Path;

use super::collection::{
    Auth, Body, CollectionImportError, CollectionImportResult, Request, build_spec, read_capped,
};

const MAX_DEPTH: usize = 16;
const MAX_FILES: usize = 2_000;

/// Blocks of one `.bru` file, keyed by block name.
type Blocks = BTreeMap<String, String>;

/// Import every request in a Bruno collection directory.
///
/// Symbolic links and the `environments` folder are ignored.
pub fn import_bruno_dir(dir: &Path) -> Result<CollectionImportResult, CollectionImportError> {
    let mut files = Vec::new();
    let mut folder_files = Vec::new();
    walk(dir, "", 0, &mut files, &mut folder_files)?;
    // Settings per folder ("" is the collection), applied outermost first.
    let mut settings: BTreeMap<String, Blocks> = BTreeMap::new();
    let collection = dir.join("collection.bru");
    if is_regular_file(&collection) {
        settings.insert(String::new(), parse_bru(&read_capped(&collection)?)?);
    }
    for (folder, path) in folder_files {
        settings.insert(folder, parse_bru(&read_capped(&path)?)?);
    }

    let mut notes = Vec::new();
    let mut requests = Vec::new();
    for (folder, path) in files {
        let blocks = parse_bru(&read_capped(&path)?)?;
        let stem = path
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        let meta = dict(blocks.get("meta"));
        let name = lookup(&meta, "name").unwrap_or(&stem).to_string();
        let name = if folder.is_empty() {
            name
        } else {
            format!("{folder} / {name}")
        };
        let seq = lookup(&meta, "seq")
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(u64::MAX);
        let chain: Vec<&Blocks> = folder_chain(&folder)
            .iter()
            .filter_map(|f| settings.get(f))
            .collect();
        if let Some(request) = bruno_request(name, &blocks, &chain, &mut notes) {
            requests.push((folder, seq, request));
        }
    }
    requests.sort_by(|a, b| (&a.0, a.1).cmp(&(&b.0, b.1)));
    let requests = requests.into_iter().map(|(_, _, r)| r).collect();
    build_spec("imported_bruno", requests, notes)
}

/// `""`, `"a"`, `"a / b"` for folder `"a / b"`: outermost first.
fn folder_chain(folder: &str) -> Vec<String> {
    let mut chain = vec![String::new()];
    let mut current = String::new();
    for part in folder.split(" / ").filter(|p| !p.is_empty()) {
        if !current.is_empty() {
            current.push_str(" / ");
        }
        current.push_str(part);
        chain.push(current.clone());
    }
    chain
}

fn is_regular_file(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| m.is_file())
}

fn walk(
    dir: &Path,
    folder: &str,
    depth: usize,
    out: &mut Vec<(String, std::path::PathBuf)>,
    folder_files: &mut Vec<(String, std::path::PathBuf)>,
) -> Result<(), CollectionImportError> {
    let io = |source| CollectionImportError::Io {
        path: dir.display().to_string(),
        source,
    };
    if depth > MAX_DEPTH {
        return Err(CollectionImportError::Invalid(
            "collection folders are nested too deeply".to_string(),
        ));
    }
    let mut entries = std::fs::read_dir(dir)
        .and_then(|it| it.collect::<Result<Vec<_>, _>>())
        .map_err(io)?;
    entries.sort_by_key(std::fs::DirEntry::file_name);
    for entry in entries {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        // `symlink_metadata` semantics: links are neither files nor directories here.
        let kind = entry.file_type().map_err(io)?;
        if kind.is_dir() {
            if matches!(name.as_str(), "environments" | "node_modules") || name.starts_with('.') {
                continue;
            }
            let child = if folder.is_empty() {
                name
            } else {
                format!("{folder} / {name}")
            };
            walk(&path, &child, depth + 1, out, folder_files)?;
        } else if kind.is_file() && name == "folder.bru" && !folder.is_empty() {
            folder_files.push((folder.to_string(), path));
        } else if kind.is_file()
            && name.ends_with(".bru")
            && !matches!(name.as_str(), "collection.bru" | "folder.bru")
        {
            if out.len() >= MAX_FILES {
                return Err(CollectionImportError::Invalid(format!(
                    "collection has more than {MAX_FILES} requests"
                )));
            }
            out.push((folder.to_string(), path));
        }
    }
    Ok(())
}

/// Split a `.bru` document into `name { ... }` blocks (and skip `name [ ... ]` lists).
///
/// A block ends at the first line that is exactly its closing bracket in column zero, which is
/// how Bruno itself delimits raw bodies.
fn parse_bru(source: &str) -> Result<Blocks, CollectionImportError> {
    let mut blocks = Blocks::new();
    let mut lines = source.trim_start_matches('\u{feff}').lines();
    while let Some(line) = lines.next() {
        let trimmed = line.trim_end();
        if trimmed.trim().is_empty() {
            continue;
        }
        let (name, close) = match (trimmed.strip_suffix('{'), trimmed.strip_suffix('[')) {
            (Some(name), _) => (name, "}"),
            (None, Some(name)) => (name, "]"),
            (None, None) => {
                return Err(CollectionImportError::Invalid(
                    "malformed .bru file: expected a block".to_string(),
                ));
            }
        };
        let mut body = String::new();
        loop {
            let Some(line) = lines.next() else {
                return Err(CollectionImportError::Invalid(format!(
                    "malformed .bru file: block '{}' is not closed",
                    name.trim()
                )));
            };
            if line.trim_end() == close {
                break;
            }
            body.push_str(line);
            body.push('\n');
        }
        if close == "}" {
            blocks.insert(name.trim().to_string(), body);
        }
    }
    Ok(blocks)
}

/// Enabled `key: value` lines of a dictionary block.
fn dict(block: Option<&String>) -> Vec<(String, String)> {
    block
        .into_iter()
        .flat_map(|b| b.lines())
        .filter_map(|line| {
            let line = line.trim();
            if line.starts_with('~') {
                return None;
            }
            let (key, value) = line.split_once(':')?;
            let key = key.trim().trim_matches('"');
            (!key.is_empty()).then(|| (key.to_string(), value.trim().to_string()))
        })
        .collect()
}

fn lookup<'a>(pairs: &'a [(String, String)], key: &str) -> Option<&'a str> {
    pairs
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

/// Remove the two-space indentation Bruno adds to raw blocks.
fn dedent(block: &str) -> String {
    block
        .lines()
        .map(|l| l.strip_prefix("  ").unwrap_or(l))
        .collect::<Vec<_>>()
        .join("\n")
}

fn bruno_request(
    name: String,
    blocks: &Blocks,
    inherited: &[&Blocks],
    notes: &mut Vec<String>,
) -> Option<Request> {
    const METHODS: [&str; 7] = ["get", "post", "put", "patch", "delete", "head", "options"];
    let Some((method, request)) = METHODS
        .iter()
        .find_map(|m| blocks.get(*m).map(|b| (*m, dict(Some(b)))))
    else {
        notes.push(format!("skipped '{name}': not an HTTP request"));
        return None;
    };

    // Collection, then folders outermost to innermost, then the request.
    let mut headers: Vec<(String, String)> = Vec::new();
    for level in inherited.iter().copied().chain(std::iter::once(blocks)) {
        for (key, value) in dict(level.get("headers")) {
            headers.retain(|(k, _)| !k.eq_ignore_ascii_case(&key));
            headers.push((key, value));
        }
    }
    let auth = match lookup(&request, "auth").unwrap_or("none") {
        // The nearest folder (or collection) whose mode is not itself `inherit`.
        "inherit" => inherited.iter().rev().find_map(|level| {
            let cfg = dict(level.get("auth"));
            let mode = lookup(&cfg, "mode")?;
            (mode != "inherit").then(|| bruno_auth(mode, level, &name, notes))
        }),
        mode => Some(bruno_auth(mode, blocks, &name, notes)),
    }
    .flatten();
    let query = blocks
        .get("params:query")
        .or_else(|| blocks.get("query"))
        .map(|b| dict(Some(b)))
        .unwrap_or_default();
    // Bruno repeats query parameters in the URL; the block is authoritative.
    let url = lookup(&request, "url").unwrap_or_default();
    let url = if query.is_empty() {
        url
    } else {
        url.split('?').next().unwrap_or(url)
    };
    // `:id` path parameters.
    let mut url = url.to_string();
    for (key, value) in dict(blocks.get("params:path")) {
        url = replace_path_param(&url, &key, &value);
    }

    let raw = |key: &str| blocks.get(key).map(|b| dedent(b));
    let text = |content_type: &str, key: &str| Body::Text {
        content_type: Some(content_type.to_string()),
        text: raw(key).unwrap_or_default(),
    };
    let body = match lookup(&request, "body").unwrap_or("none") {
        "json" => Body::Json(raw("body:json").or_else(|| raw("body")).unwrap_or_default()),
        "text" => text("text/plain", "body:text"),
        "xml" => text("application/xml", "body:xml"),
        "sparql" => text("application/sparql-query", "body:sparql"),
        "formUrlEncoded" | "form-urlencoded" => {
            Body::Form(dict(blocks.get("body:form-urlencoded")))
        }
        "graphql" => Body::GraphQl {
            query: raw("body:graphql").unwrap_or_default(),
            variables: raw("body:graphql:vars"),
            operation_name: None,
        },
        "none" => Body::None,
        other => {
            notes.push(format!("'{name}': body type '{other}' not imported"));
            Body::None
        }
    };
    Some(Request {
        name,
        method: method.to_string(),
        url,
        query,
        headers,
        auth,
        body,
    })
}

fn replace_path_param(url: &str, key: &str, value: &str) -> String {
    let needle = format!(":{key}");
    url.split('/')
        .map(|segment| if segment == needle { value } else { segment })
        .collect::<Vec<_>>()
        .join("/")
}

fn bruno_auth(mode: &str, blocks: &Blocks, name: &str, notes: &mut Vec<String>) -> Option<Auth> {
    match mode {
        "bearer" | "oauth2" => Some(Auth::Bearer),
        "basic" => Some(Auth::Basic),
        "apikey" => {
            let cfg = dict(blocks.get("auth:apikey"));
            let key = lookup(&cfg, "key")?.to_string();
            match lookup(&cfg, "placement") {
                Some("queryparams") => Some(Auth::ApiKeyQuery(key)),
                _ => Some(Auth::ApiKeyHeader(key)),
            }
        }
        "none" => None,
        other => {
            notes.push(format!("'{name}': '{other}' authentication not imported"));
            None
        }
    }
}

#[cfg(test)]
mod tests {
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
}
