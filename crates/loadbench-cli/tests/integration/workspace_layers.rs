//! Deterministic workspace dependency-layer guard (ADR-0019).
//!
//! Parses `cargo metadata --no-deps --format-version 1 --offline` and enforces:
//! - Acyclic layer map:
//!   - `L0`: `loadbench-scripting` (pure leaf: 0 workspace crate dependencies)
//!   - `L1`: `loadbench-core`
//!   - `L2`: `loadbench-importers`, `loadbench-report`, `loadbench-cluster`,
//!     `loadbench-mcp`, `loadbench-cli`, `loadbench-operator`
//! - No upward dependency edges (`dep_layer > pkg_layer`) and no dependency cycles
//! - Every internal crate has `publish = false` and `edition = "2024"`

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::process::Command;

const EXPECTED_EDITION: &str = "2024";

/// Canonical ADR-0019 layer assignment for every workspace crate.
const LAYER_MAP: &[(&str, u8)] = &[
    ("loadbench-scripting", 0),
    ("loadbench-core", 1),
    ("loadbench-importers", 2),
    ("loadbench-report", 2),
    ("loadbench-cluster", 2),
    ("loadbench-mcp", 2),
    ("loadbench-cli", 2),
    ("loadbench-operator", 2),
];

#[derive(Debug)]
struct WorkspaceCrate {
    name: String,
    edition: String,
    /// `cargo metadata` represents `publish = false` as `Some(vec![])`,
    /// unset/`publish = true` as `None`, and restricted registries as `Some(non_empty)`.
    publish: Option<Vec<String>>,
    /// Direct dependency package names (all kinds: normal, dev, build).
    dependencies: Vec<String>,
}

fn layer_map() -> BTreeMap<&'static str, u8> {
    LAYER_MAP.iter().copied().collect()
}

fn validate_workspace_layers(crates: &[WorkspaceCrate]) -> Result<(), Vec<String>> {
    let layers = layer_map();
    let mut errors = Vec::new();
    let mut seen = BTreeSet::new();

    for pkg in crates {
        seen.insert(pkg.name.as_str());

        if !layers.contains_key(pkg.name.as_str()) {
            errors.push(format!(
                "unmapped workspace crate `{}`: assign an ADR-0019 layer in workspace_layers.rs",
                pkg.name
            ));
        }

        if pkg.edition != EXPECTED_EDITION {
            errors.push(format!(
                "crate `{}` has edition `{}` (expected `{EXPECTED_EDITION}`)",
                pkg.name, pkg.edition
            ));
        }

        match &pkg.publish {
            Some(registries) if registries.is_empty() => {}
            other => errors.push(format!(
                "crate `{}` must set `publish = false` (metadata `publish` was `{other:?}`)",
                pkg.name
            )),
        }
    }

    for &expected in layers.keys() {
        if !seen.contains(expected) {
            errors.push(format!(
                "expected ADR-0019 workspace crate `{expected}` is missing from cargo metadata"
            ));
        }
    }

    let workspace_names: BTreeSet<&str> = crates.iter().map(|c| c.name.as_str()).collect();
    let mut adjacency: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();

    for pkg in crates {
        let pkg_layer = layers.get(pkg.name.as_str()).copied();
        let entry = adjacency.entry(pkg.name.as_str()).or_default();

        for dep in &pkg.dependencies {
            if !workspace_names.contains(dep.as_str()) {
                continue;
            }
            if dep == &pkg.name {
                errors.push(format!(
                    "crate `{}` has a self-dependency on `{dep}`",
                    pkg.name
                ));
                continue;
            }
            entry.insert(dep.as_str());

            if let (Some(src_layer), Some(dst_layer)) =
                (pkg_layer, layers.get(dep.as_str()).copied())
            {
                if src_layer == 0 {
                    errors.push(format!(
                        "L0 leaf crate `{}` must have 0 workspace dependencies (found `{dep}` at L{dst_layer})",
                        pkg.name
                    ));
                } else if dst_layer > src_layer {
                    errors.push(format!(
                        "upward workspace dependency forbidden: `{}` (L{src_layer}) -> `{dep}` (L{dst_layer})",
                        pkg.name
                    ));
                }
            }
        }
    }

    // Enforce strict acyclicity across all workspace crates (including intra-layer L2 edges).
    // 0 = unvisited, 1 = visiting, 2 = visited.
    let mut state: BTreeMap<&str, u8> = BTreeMap::new();
    let mut stack: Vec<&str> = Vec::new();
    for &node in adjacency.keys() {
        if state.get(node).copied().unwrap_or(0) == 0 {
            detect_cycle(node, &adjacency, &mut state, &mut stack, &mut errors);
        }
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

fn detect_cycle<'a>(
    node: &'a str,
    adjacency: &BTreeMap<&'a str, BTreeSet<&'a str>>,
    state: &mut BTreeMap<&'a str, u8>,
    stack: &mut Vec<&'a str>,
    errors: &mut Vec<String>,
) {
    state.insert(node, 1);
    stack.push(node);

    if let Some(neighbors) = adjacency.get(node) {
        for &next in neighbors {
            match state.get(next).copied().unwrap_or(0) {
                0 => detect_cycle(next, adjacency, state, stack, errors),
                1 => {
                    let start = stack
                        .iter()
                        .position(|&n| n == next)
                        .expect("visiting node must be present on DFS stack");
                    let mut cycle: Vec<&str> = stack[start..].to_vec();
                    cycle.push(next);
                    errors.push(format!(
                        "cyclic workspace dependency detected: {}",
                        cycle.join(" -> ")
                    ));
                }
                _ => {}
            }
        }
    }

    stack.pop();
    state.insert(node, 2);
}

fn load_workspace_metadata() -> Vec<WorkspaceCrate> {
    let manifest_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("Cargo.toml");
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());

    let output = Command::new(&cargo)
        .args([
            "metadata",
            "--no-deps",
            "--format-version",
            "1",
            "--offline",
            "--manifest-path",
        ])
        .arg(&manifest_path)
        .output()
        .expect("failed to execute `cargo metadata`");

    assert!(
        output.status.success(),
        "`cargo metadata --no-deps --format-version 1 --offline` failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let root: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("`cargo metadata` did not emit valid JSON");

    let packages = root["packages"]
        .as_array()
        .expect("`cargo metadata` JSON missing `packages` array");

    packages
        .iter()
        .map(|pkg| {
            let name = pkg["name"]
                .as_str()
                .expect("package missing `name`")
                .to_string();
            let edition = pkg["edition"]
                .as_str()
                .expect("package missing `edition`")
                .to_string();
            let publish = match &pkg["publish"] {
                serde_json::Value::Null => None,
                serde_json::Value::Array(arr) => Some(
                    arr.iter()
                        .map(|v| {
                            v.as_str()
                                .expect("publish entry must be string")
                                .to_string()
                        })
                        .collect(),
                ),
                other => panic!("unexpected `publish` metadata value for `{name}`: {other}"),
            };
            let dependencies = pkg["dependencies"]
                .as_array()
                .expect("package missing `dependencies` array")
                .iter()
                .map(|dep| {
                    dep["name"]
                        .as_str()
                        .expect("dependency missing `name`")
                        .to_string()
                })
                .collect();

            WorkspaceCrate {
                name,
                edition,
                publish,
                dependencies,
            }
        })
        .collect()
}

fn synthetic_valid_workspace() -> Vec<WorkspaceCrate> {
    vec![
        WorkspaceCrate {
            name: "loadbench-scripting".into(),
            edition: "2024".into(),
            publish: Some(vec![]),
            dependencies: vec![],
        },
        WorkspaceCrate {
            name: "loadbench-core".into(),
            edition: "2024".into(),
            publish: Some(vec![]),
            dependencies: vec!["loadbench-scripting".into()],
        },
        WorkspaceCrate {
            name: "loadbench-importers".into(),
            edition: "2024".into(),
            publish: Some(vec![]),
            dependencies: vec!["loadbench-core".into()],
        },
        WorkspaceCrate {
            name: "loadbench-report".into(),
            edition: "2024".into(),
            publish: Some(vec![]),
            dependencies: vec!["loadbench-core".into()],
        },
        WorkspaceCrate {
            name: "loadbench-cluster".into(),
            edition: "2024".into(),
            publish: Some(vec![]),
            dependencies: vec!["loadbench-core".into()],
        },
        WorkspaceCrate {
            name: "loadbench-mcp".into(),
            edition: "2024".into(),
            publish: Some(vec![]),
            dependencies: vec![
                "loadbench-core".into(),
                "loadbench-importers".into(),
                "loadbench-report".into(),
            ],
        },
        WorkspaceCrate {
            name: "loadbench-cli".into(),
            edition: "2024".into(),
            publish: Some(vec![]),
            dependencies: vec![
                "loadbench-core".into(),
                "loadbench-importers".into(),
                "loadbench-report".into(),
                "loadbench-cluster".into(),
                "loadbench-mcp".into(),
            ],
        },
        WorkspaceCrate {
            name: "loadbench-operator".into(),
            edition: "2024".into(),
            publish: Some(vec![]),
            dependencies: vec!["loadbench-core".into(), "loadbench-cluster".into()],
        },
    ]
}

#[test]
fn workspace_layers_enforces_adr_0019_acyclic_map() {
    let crates = load_workspace_metadata();
    if let Err(errors) = validate_workspace_layers(&crates) {
        panic!(
            "ADR-0019 workspace_layers check failed:\n- {}",
            errors.join("\n- ")
        );
    }
}

#[test]
fn workspace_layers_rejects_upward_dependency_edges() {
    // L1 -> L2 must be rejected.
    let mut l1_to_l2 = synthetic_valid_workspace();
    l1_to_l2
        .iter_mut()
        .find(|c| c.name == "loadbench-core")
        .unwrap()
        .dependencies
        .push("loadbench-importers".into());
    let errs = validate_workspace_layers(&l1_to_l2).unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("upward workspace dependency forbidden")),
        "expected upward dependency error, got: {errs:?}"
    );

    // L0 -> L1 must be rejected.
    let mut l0_to_l1 = synthetic_valid_workspace();
    l0_to_l1
        .iter_mut()
        .find(|c| c.name == "loadbench-scripting")
        .unwrap()
        .dependencies
        .push("loadbench-core".into());
    let errs = validate_workspace_layers(&l0_to_l1).unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("L0 leaf crate `loadbench-scripting`")),
        "expected L0 leaf violation, got: {errs:?}"
    );
}

#[test]
fn workspace_layers_rejects_cycles_and_metadata_drift() {
    // Intra-layer L2 cycle: report -> mcp -> report.
    let mut cyclic = synthetic_valid_workspace();
    cyclic
        .iter_mut()
        .find(|c| c.name == "loadbench-report")
        .unwrap()
        .dependencies
        .push("loadbench-mcp".into());
    let errs = validate_workspace_layers(&cyclic).unwrap_err();
    assert!(
        errs.iter().any(|e| {
            e.contains("cyclic workspace dependency detected: loadbench-mcp -> loadbench-report -> loadbench-mcp")
                || e.contains("cyclic workspace dependency detected: loadbench-report -> loadbench-mcp -> loadbench-report")
        }),
        "expected exact cycle path error, got: {errs:?}"
    );

    // publish != false and edition != "2024" must be rejected.
    let mut drifted = synthetic_valid_workspace();
    drifted[0].publish = None;
    drifted[1].edition = "2021".into();
    let errs = validate_workspace_layers(&drifted).unwrap_err();
    assert!(
        errs.iter().any(|e| e.contains("publish = false")),
        "expected publish error, got: {errs:?}"
    );
    assert!(
        errs.iter().any(|e| e.contains("edition `2021`")),
        "expected edition error, got: {errs:?}"
    );
}
