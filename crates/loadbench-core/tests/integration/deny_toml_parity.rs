//! Deterministic parity test between root `deny.toml` and `fuzz/deny.toml` (M11 #267).
//!
//! Ensures the isolated `fuzz/` workspace stays strictly in sync with the root `cargo-deny`
//! policy, allowing only the documented `NCSA` license exception for `libfuzzer-sys` in
//! `fuzz/deny.toml`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Minimal parsed representation of a `deny.toml` document.
#[derive(Debug, Default, PartialEq, Eq)]
struct DenyDoc {
    /// Regular `[section]` tables: section name -> (key -> normalized value).
    tables: BTreeMap<String, BTreeMap<String, TomlVal>>,
    /// Array-of-tables `[[section]]` entries: section name -> list of tables.
    array_tables: BTreeMap<String, Vec<BTreeMap<String, TomlVal>>>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum TomlVal {
    Atom(String),
    Array(Vec<TomlVal>),
    InlineTable(BTreeMap<String, TomlVal>),
}

impl std::fmt::Display for TomlVal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TomlVal::Atom(s) => f.write_str(s),
            TomlVal::Array(items) => {
                f.write_str("[")?;
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        f.write_str(", ")?;
                    }
                    write!(f, "{item}")?;
                }
                f.write_str("]")
            }
            TomlVal::InlineTable(map) => {
                f.write_str("{ ")?;
                for (i, (k, v)) in map.iter().enumerate() {
                    if i > 0 {
                        f.write_str(", ")?;
                    }
                    write!(f, "{k} = {v}")?;
                }
                f.write_str(" }")
            }
        }
    }
}

/// Strip `# ...` comments outside of double/single quoted strings.
fn strip_comments(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    for line in src.lines() {
        let mut in_double = false;
        let mut in_single = false;
        let mut escape = false;
        for ch in line.chars() {
            if escape {
                out.push(ch);
                escape = false;
                continue;
            }
            if in_double {
                if ch == '\\' {
                    escape = true;
                } else if ch == '"' {
                    in_double = false;
                }
                out.push(ch);
            } else if in_single {
                if ch == '\'' {
                    in_single = false;
                }
                out.push(ch);
            } else {
                match ch {
                    '#' => break,
                    '"' => {
                        in_double = true;
                        out.push(ch);
                    }
                    '\'' => {
                        in_single = true;
                        out.push(ch);
                    }
                    _ => out.push(ch),
                }
            }
        }
        out.push('\n');
    }
    out
}

/// Split top-level comma-separated elements inside `[...]` or `{...}`.
fn split_top_level(input: &str, sep: char) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut depth_bracket = 0usize;
    let mut depth_brace = 0usize;
    let mut in_double = false;
    let mut in_single = false;
    let mut escape = false;

    for ch in input.chars() {
        if escape {
            cur.push(ch);
            escape = false;
            continue;
        }
        if in_double {
            if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_double = false;
            }
            cur.push(ch);
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            cur.push(ch);
            continue;
        }
        match ch {
            '"' => {
                in_double = true;
                cur.push(ch);
            }
            '\'' => {
                in_single = true;
                cur.push(ch);
            }
            '[' => {
                depth_bracket += 1;
                cur.push(ch);
            }
            ']' => {
                depth_bracket = depth_bracket.saturating_sub(1);
                cur.push(ch);
            }
            '{' => {
                depth_brace += 1;
                cur.push(ch);
            }
            '}' => {
                depth_brace = depth_brace.saturating_sub(1);
                cur.push(ch);
            }
            c if c == sep && depth_bracket == 0 && depth_brace == 0 => {
                let trimmed = cur.trim();
                if !trimmed.is_empty() {
                    parts.push(trimmed.to_string());
                }
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    let trimmed = cur.trim();
    if !trimmed.is_empty() {
        parts.push(trimmed.to_string());
    }
    parts
}

fn parse_value(raw: &str) -> Result<TomlVal, String> {
    let s = raw.trim();
    if let Some(inner) = s.strip_prefix('[').and_then(|x| x.strip_suffix(']')) {
        let mut items = Vec::new();
        for elem in split_top_level(inner, ',') {
            items.push(parse_value(&elem)?);
        }
        return Ok(TomlVal::Array(items));
    }
    if let Some(inner) = s.strip_prefix('{').and_then(|x| x.strip_suffix('}')) {
        let mut map = BTreeMap::new();
        for entry in split_top_level(inner, ',') {
            let (k, v) = entry
                .split_once('=')
                .ok_or_else(|| format!("malformed inline table entry: {entry:?}"))?;
            map.insert(k.trim().to_string(), parse_value(v)?);
        }
        return Ok(TomlVal::InlineTable(map));
    }
    Ok(TomlVal::Atom(s.to_string()))
}

fn bracket_balance(s: &str) -> i32 {
    let mut delta = 0i32;
    let mut in_double = false;
    let mut in_single = false;
    let mut escape = false;
    for ch in s.chars() {
        if escape {
            escape = false;
            continue;
        }
        if in_double {
            if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        match ch {
            '"' => in_double = true,
            '\'' => in_single = true,
            '[' | '{' => delta += 1,
            ']' | '}' => delta -= 1,
            _ => {}
        }
    }
    delta
}

fn parse_deny_toml(src: &str) -> Result<DenyDoc, String> {
    let cleaned = strip_comments(src);
    let mut doc = DenyDoc::default();

    enum Section {
        Table(String),
        ArrayTable(String, usize),
    }
    let mut current: Option<Section> = None;

    let mut lines = cleaned.lines().peekable();
    while let Some(raw_line) = lines.next() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(name) = line.strip_prefix("[[").and_then(|s| s.strip_suffix("]]")) {
            let name = name.trim().to_string();
            let list = doc.array_tables.entry(name.clone()).or_default();
            list.push(BTreeMap::new());
            current = Some(Section::ArrayTable(name, list.len() - 1));
            continue;
        }
        if let Some(name) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            let name = name.trim().to_string();
            doc.tables.entry(name.clone()).or_default();
            current = Some(Section::Table(name));
            continue;
        }
        let (key, val_start) = line
            .split_once('=')
            .ok_or_else(|| format!("expected `key = value`, got: {line:?}"))?;
        let key = key.trim().to_string();
        let mut val_buf = val_start.trim().to_string();
        let mut depth = bracket_balance(&val_buf);
        while depth > 0 {
            let Some(next_line) = lines.next() else {
                return Err(format!("unclosed bracket/brace for key `{key}`"));
            };
            val_buf.push(' ');
            val_buf.push_str(next_line.trim());
            depth += bracket_balance(next_line);
        }
        let val = parse_value(&val_buf)?;
        match &current {
            Some(Section::Table(name)) => {
                doc.tables.entry(name.clone()).or_default().insert(key, val);
            }
            Some(Section::ArrayTable(name, idx)) => {
                doc.array_tables
                    .get_mut(name)
                    .expect("array table entry exists")[*idx]
                    .insert(key, val);
            }
            None => {
                doc.tables
                    .entry(String::new())
                    .or_default()
                    .insert(key, val);
            }
        }
    }

    Ok(doc)
}

fn format_array_diff(section: &str, key: &str, root: &[TomlVal], fuzz: &[TomlVal]) -> String {
    let root_set: BTreeSet<String> = root.iter().map(ToString::to_string).collect();
    let fuzz_set: BTreeSet<String> = fuzz.iter().map(ToString::to_string).collect();
    let only_root: Vec<&String> = root_set.difference(&fuzz_set).collect();
    let only_fuzz: Vec<&String> = fuzz_set.difference(&root_set).collect();

    let mut lines = vec![format!("[{section}].{key} mismatch:")];
    if !only_root.is_empty() {
        lines.push(format!(
            "  only in deny.toml: {}",
            only_root
                .iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if !only_fuzz.is_empty() {
        lines.push(format!(
            "  only in fuzz/deny.toml: {}",
            only_fuzz
                .iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if only_root.is_empty() && only_fuzz.is_empty() {
        lines.push(format!(
            "  order/duplicates differ:\n    deny.toml:      {}\n    fuzz/deny.toml: {}",
            TomlVal::Array(root.to_vec()),
            TomlVal::Array(fuzz.to_vec()),
        ));
    }
    lines.join("\n")
}

/// Allowed `fuzz/deny.toml`-only `[[licenses.exceptions]]` entry: `NCSA` for `libfuzzer-sys`.
fn expected_libfuzzer_exception() -> BTreeMap<String, TomlVal> {
    BTreeMap::from([
        (
            "allow".to_string(),
            TomlVal::Array(vec![TomlVal::Atom("\"NCSA\"".to_string())]),
        ),
        (
            "crate".to_string(),
            TomlVal::Atom("\"libfuzzer-sys\"".to_string()),
        ),
    ])
}

/// Compare root `deny.toml` and `fuzz/deny.toml`, returning `Ok(())` if they are in sync
/// (allowing only the documented `NCSA` exception for `libfuzzer-sys` in `fuzz/deny.toml`),
/// or `Err(diff_report)` describing every difference.
fn check_deny_parity(root_src: &str, fuzz_src: &str) -> Result<(), String> {
    let root = parse_deny_toml(root_src).map_err(|e| format!("failed to parse deny.toml: {e}"))?;
    let fuzz =
        parse_deny_toml(fuzz_src).map_err(|e| format!("failed to parse fuzz/deny.toml: {e}"))?;

    let mut diffs = Vec::new();

    // 1. Compare all `[section]` tables.
    let all_sections: BTreeSet<&String> = root.tables.keys().chain(fuzz.tables.keys()).collect();
    for section in all_sections {
        match (root.tables.get(section), fuzz.tables.get(section)) {
            (Some(_), None) => {
                diffs.push(format!("section [{section}] missing from fuzz/deny.toml"))
            }
            (None, Some(_)) => diffs.push(format!("section [{section}] missing from deny.toml")),
            (Some(r_tbl), Some(f_tbl)) => {
                let all_keys: BTreeSet<&String> = r_tbl.keys().chain(f_tbl.keys()).collect();
                for key in all_keys {
                    match (r_tbl.get(key), f_tbl.get(key)) {
                        (Some(rv), None) => diffs.push(format!(
                            "[{section}].{key} present in deny.toml ({rv}) but missing from fuzz/deny.toml"
                        )),
                        (None, Some(fv)) => diffs.push(format!(
                            "[{section}].{key} present in fuzz/deny.toml ({fv}) but missing from deny.toml"
                        )),
                        (Some(rv), Some(fv)) if rv != fv => match (rv, fv) {
                            (TomlVal::Array(ra), TomlVal::Array(fa)) => {
                                diffs.push(format_array_diff(section, key, ra, fa));
                            }
                            _ => diffs.push(format!(
                                "[{section}].{key} differs:\n  deny.toml:      {rv}\n  fuzz/deny.toml: {fv}"
                            )),
                        },
                        _ => {}
                    }
                }
            }
            (None, None) => {}
        }
    }

    // 2. Compare all `[[array_table]]` sections, allowing only the documented
    //    `libfuzzer-sys` NCSA exception in `fuzz/deny.toml`'s `[[licenses.exceptions]]`.
    let all_array_sections: BTreeSet<&String> = root
        .array_tables
        .keys()
        .chain(fuzz.array_tables.keys())
        .collect();
    let allowed_fuzz_exc = expected_libfuzzer_exception();
    let mut saw_libfuzzer = false;
    for section in all_array_sections {
        let r_list = root
            .array_tables
            .get(section)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let f_list = fuzz
            .array_tables
            .get(section)
            .map(Vec::as_slice)
            .unwrap_or(&[]);

        if section == "licenses.exceptions" {
            let mut f_without_libfuzzer = Vec::new();
            for entry in f_list {
                if !saw_libfuzzer && entry == &allowed_fuzz_exc {
                    saw_libfuzzer = true;
                } else {
                    f_without_libfuzzer.push(entry.clone());
                }
            }
            if r_list != f_without_libfuzzer.as_slice() {
                diffs.push(format!(
                    "[[licenses.exceptions]] differs beyond the documented libfuzzer-sys NCSA \
                     exception:\n  deny.toml:      {r_list:?}\n  fuzz/deny.toml: {f_without_libfuzzer:?}"
                ));
            }
        } else if r_list != f_list {
            diffs.push(format!(
                "[[{section}]] differs:\n  deny.toml:      {r_list:?}\n  fuzz/deny.toml: {f_list:?}"
            ));
        }
    }
    if !saw_libfuzzer {
        diffs.push(
            "[[licenses.exceptions]] in fuzz/deny.toml is missing the documented \
             libfuzzer-sys NCSA exception"
                .to_string(),
        );
    }

    if diffs.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "deny.toml and fuzz/deny.toml are out of sync:\n- {}",
            diffs.join("\n- ")
        ))
    }
}

fn banned_crate_names(src: &str) -> BTreeSet<String> {
    let doc = parse_deny_toml(src).expect("valid deny.toml");
    let Some(TomlVal::Array(items)) = doc.tables.get("bans").and_then(|t| t.get("deny")) else {
        return BTreeSet::new();
    };
    items
        .iter()
        .filter_map(|item| match item {
            TomlVal::InlineTable(map) => match map.get("name") {
                Some(TomlVal::Atom(s)) => Some(s.trim_matches('"').to_string()),
                _ => None,
            },
            TomlVal::Atom(s) => Some(s.trim_matches('"').to_string()),
            TomlVal::Array(_) => None,
        })
        .collect()
}

#[test]
fn deny_toml_and_fuzz_deny_toml_stay_in_sync() {
    let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/")
        .parent()
        .expect("workspace root");
    let root_src =
        std::fs::read_to_string(workspace_root.join("deny.toml")).expect("read root deny.toml");
    let fuzz_src = std::fs::read_to_string(workspace_root.join("fuzz/deny.toml"))
        .expect("read fuzz/deny.toml");

    if let Err(diff) = check_deny_parity(&root_src, &fuzz_src) {
        panic!("{diff}");
    }

    // Verify ADR-rejected crates are explicitly banned in both files.
    for (label, src) in [("deny.toml", &root_src), ("fuzz/deny.toml", &fuzz_src)] {
        let bans = banned_crate_names(src);
        for required in ["wasmtime", "jsonwebtoken"] {
            assert!(
                bans.contains(required),
                "{label} must ban ADR-rejected crate `{required}`"
            );
        }
    }
}

#[test]
fn parity_check_reports_clear_diff_when_ban_differs() {
    let root = r#"
[bans]
deny = [
    { name = "openssl-sys" },
    { name = "wasmtime" },
]
[sources]
unknown-registry = "deny"
"#;
    let fuzz = r#"
[[licenses.exceptions]]
allow = ["NCSA"]
crate = "libfuzzer-sys"

[bans]
deny = [
    { name = "openssl-sys" },
]
[sources]
unknown-registry = "deny"
"#;

    let err = check_deny_parity(root, fuzz).expect_err("expected ban mismatch to fail");
    assert!(err.contains("[bans].deny"), "unexpected diff: {err}");
    assert!(err.contains("wasmtime"), "unexpected diff: {err}");
    assert!(err.contains("only in deny.toml"), "unexpected diff: {err}");
}

#[test]
fn parity_check_reports_clear_diff_when_source_differs() {
    let root = r#"
[bans]
deny = [{ name = "openssl-sys" }]
[sources]
unknown-registry = "deny"
unknown-git = "deny"
allow-registry = ["https://github.com/rust-lang/crates.io-index"]
"#;
    let fuzz = r#"
[[licenses.exceptions]]
allow = ["NCSA"]
crate = "libfuzzer-sys"

[bans]
deny = [{ name = "openssl-sys" }]
[sources]
unknown-registry = "deny"
unknown-git = "warn"
allow-registry = ["https://github.com/rust-lang/crates.io-index"]
"#;

    let err = check_deny_parity(root, fuzz).expect_err("expected source mismatch to fail");
    assert!(
        err.contains("[sources].unknown-git"),
        "unexpected diff: {err}"
    );
    assert!(err.contains("\"deny\""), "unexpected diff: {err}");
    assert!(err.contains("\"warn\""), "unexpected diff: {err}");
}

#[test]
fn parity_check_rejects_extra_fuzz_license_exception() {
    let root = r#"
[licenses]
allow = ["MIT"]
"#;
    let fuzz = r#"
[licenses]
allow = ["MIT"]

[[licenses.exceptions]]
allow = ["NCSA"]
crate = "libfuzzer-sys"

[[licenses.exceptions]]
allow = ["GPL-3.0"]
crate = "some-crate"
"#;

    let err = check_deny_parity(root, fuzz).expect_err("expected extra exception to fail");
    assert!(
        err.contains("[[licenses.exceptions]]"),
        "unexpected diff: {err}"
    );
    assert!(err.contains("some-crate"), "unexpected diff: {err}");
}

#[test]
fn parity_check_rejects_missing_libfuzzer_exception_when_absent_in_both() {
    let root = r#"
[licenses]
allow = ["MIT"]
"#;
    let err = check_deny_parity(root, root).expect_err("expected missing exception to fail");
    assert!(
        err.contains("libfuzzer-sys NCSA exception"),
        "unexpected diff: {err}"
    );
}
