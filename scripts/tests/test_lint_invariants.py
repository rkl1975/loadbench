"""Unit tests for scripts/lint-invariants.py."""
from __future__ import annotations

import importlib.util
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
LINT_SCRIPT = REPO_ROOT / "scripts" / "lint-invariants.py"


def _load_linter(root: pathlib.Path | None = None):
    spec = importlib.util.spec_from_file_location("loadbench_lint_invariants", LINT_SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    if root is not None:
        mod.ROOT = root
    return mod


def _git(cwd: pathlib.Path, *args: str) -> str:
    res = subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        env={
            **os.environ,
            "GIT_AUTHOR_NAME": "Test Bot",
            "GIT_AUTHOR_EMAIL": "bot@example.com",
            "GIT_COMMITTER_NAME": "Test Bot",
            "GIT_COMMITTER_EMAIL": "bot@example.com",
        },
        capture_output=True,
        text=True,
        check=True,
    )
    return res.stdout.strip()


def _init_rust_repo(root: pathlib.Path) -> str:
    files = {
        ".gitignore": "*spec*.md\nSPEC.md\n.env\n.env.*\n.claude/worktrees/\n",
        "Cargo.toml": '[workspace]\nmembers = ["crates/*"]\n',
        "justfile": "test-fast:\n    echo ok\n",
        "crates/loadbench-core/Cargo.toml": '[package]\nname = "loadbench-core"\nversion = "0.1.0"\n',
        "crates/loadbench-core/src/lib.rs": (
            "pub fn prod_used() -> i32 { 1 }\n\n"
            "pub trait Hook {\n    fn trait_method(&self) -> i32;\n}\n"
        ),
        "crates/loadbench-cli/Cargo.toml": '[package]\nname = "loadbench-cli"\nversion = "0.1.0"\n',
        "crates/loadbench-cli/src/main.rs": "fn main() { let _ = loadbench_core::prod_used(); }\n",
        "README.md": "# Repo\nSee [CLI Ref](docs/cli-reference.md).\n",
        "docs/cli-reference.md": "# CLI Reference\n",
        "docs/yaml-reference.md": "# YAML Reference\n",
        "docs/architecture-and-contributing.md": "# Architecture\n",
        "docs/troubleshooting.md": "# Troubleshooting\n",
    }
    root.mkdir(parents=True, exist_ok=True)
    _git(root, "init", "-b", "main")
    _git(root, "config", "user.name", "Test Bot")
    _git(root, "config", "user.email", "bot@example.com")
    for rel, content in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    _git(root, "add", ".")
    _git(root, "commit", "-m", "init")
    base_sha = _git(root, "rev-parse", "HEAD")
    _git(root, "checkout", "-b", "feat/test")
    return base_sha


class LintInvariantsTests(unittest.TestCase):
    def test_repo_baseline_passes(self) -> None:
        res = subprocess.run(
            [sys.executable, str(LINT_SCRIPT)],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("lint-invariants: OK", res.stdout)

    def test_catches_dead_code_allow_unless_justified_and_allows_cfg_attr(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = pathlib.Path(td)
            base_sha = _init_rust_repo(repo)
            lib_rs = repo / "crates/loadbench-core/src/lib.rs"
            original = lib_rs.read_text(encoding="utf-8")

            lib_rs.write_text(
                original + "\n#[allow(dead_code)]\nfn dead_helper() {}\n",
                encoding="utf-8",
            )
            _git(repo, "add", "crates/loadbench-core/src/lib.rs")
            mod = _load_linter(repo)
            errors: list[str] = []
            added = mod._collect_added_diff_lines(base_sha)
            mod.check_added_rust_invariants(added, errors)
            self.assertTrue(any("dead-code suppression" in e for e in errors), errors)

            lib_rs.write_text(
                original
                + "\n// allow-dead-code: serde wire field\n#[allow(dead_code)]\nfn wire() {}\n"
                + '#[cfg_attr(not(feature = "protocols"), allow(dead_code))]\nfn stub() {}\n',
                encoding="utf-8",
            )
            _git(repo, "add", "crates/loadbench-core/src/lib.rs")
            errors.clear()
            added = mod._collect_added_diff_lines(base_sha)
            mod.check_added_rust_invariants(added, errors)
            self.assertEqual(errors, [])

    def test_catches_compat_wrappers_and_deprecated_unless_justified(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = pathlib.Path(td)
            base_sha = _init_rust_repo(repo)
            lib_rs = repo / "crates/loadbench-core/src/lib.rs"
            main_rs = repo / "crates/loadbench-cli/src/main.rs"
            original = lib_rs.read_text(encoding="utf-8")

            lib_rs.write_text(
                original + "\n#[deprecated]\npub fn old_shim() {}\n" + "pub fn foo_compat() {}\n",
                encoding="utf-8",
            )
            main_rs.write_text(
                "fn main() { let _ = loadbench_core::prod_used(); loadbench_core::old_shim(); loadbench_core::foo_compat(); }\n",
                encoding="utf-8",
            )
            _git(repo, "add", "crates/loadbench-core/src/lib.rs", "crates/loadbench-cli/src/main.rs")
            mod = _load_linter(repo)
            errors: list[str] = []
            mod.check_added_rust_invariants(mod._collect_added_diff_lines(base_sha), errors)
            self.assertEqual(sum("compat wrapper" in e for e in errors), 2, errors)

            lib_rs.write_text(
                original
                + "\n// allow-compat-wrapper: wire compatibility\n"
                + "#[deprecated]\n"
                + "pub fn old_shim() {}\n"
                + "// allow-compat-wrapper: wire compatibility\n"
                + "pub fn foo_compat() {}\n",
                encoding="utf-8",
            )
            _git(repo, "add", "crates/loadbench-core/src/lib.rs")
            errors.clear()
            mod.check_added_rust_invariants(mod._collect_added_diff_lines(base_sha), errors)
            self.assertEqual(errors, [])

    def test_catches_zero_caller_and_test_only_pub_symbols(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = pathlib.Path(td)
            base_sha = _init_rust_repo(repo)
            lib_rs = repo / "crates/loadbench-core/src/lib.rs"
            main_rs = repo / "crates/loadbench-cli/src/main.rs"
            sibling_tests_rs = repo / "crates/loadbench-core/src/lib_tests.rs"
            int_test_rs = repo / "crates/loadbench-core/tests/it.rs"
            original = lib_rs.read_text(encoding="utf-8")

            lib_rs.write_text(
                original
                + "\npub fn zero_caller_pub() -> i32 { 1 }\n"
                + "pub fn test_only_pub() -> i32 { 2 }\n"
                + "pub fn int_test_only_pub() -> i32 { 6 }\n"
                + "pub fn sibling_test_only_pub() -> i32 { 7 }\n"
                + "pub fn called_in_prod() -> i32 { 3 }\n"
                + "// allow-public-api: public crate entrypoint\n"
                + "pub fn allowed_api() -> i32 { 4 }\n"
                + "#[cfg(test)]\n"
                + "mod tests {\n"
                + "    pub fn inside_cfg_test() -> i32 { super::test_only_pub() }\n"
                + "}\n"
                + '#[cfg(any(test, feature = "test-support"))]\n'
                + "pub fn test_support_helper() -> i32 { 5 }\n"
                + "pub trait ExtraHook {\n    fn trait_fn() {}\n}\n",
                encoding="utf-8",
            )
            sibling_tests_rs.write_text(
                "#[test]\nfn t() { let _ = crate::sibling_test_only_pub(); }\n",
                encoding="utf-8",
            )
            int_test_rs.parent.mkdir(parents=True, exist_ok=True)
            int_test_rs.write_text(
                "#[test]\nfn t() { let _ = loadbench_core::int_test_only_pub(); }\n",
                encoding="utf-8",
            )
            main_rs.write_text(
                "fn main() { let _ = loadbench_core::prod_used() + loadbench_core::called_in_prod(); }\n",
                encoding="utf-8",
            )
            _git(
                repo,
                "add",
                "crates/loadbench-core/src/lib.rs",
                "crates/loadbench-core/src/lib_tests.rs",
                "crates/loadbench-core/tests/it.rs",
                "crates/loadbench-cli/src/main.rs",
            )
            mod = _load_linter(repo)
            errors: list[str] = []
            mod.check_added_rust_invariants(mod._collect_added_diff_lines(base_sha), errors)
            flagged = {e.split("`")[1] for e in errors if "`" in e}
            self.assertEqual(
                flagged,
                {
                    "zero_caller_pub",
                    "test_only_pub",
                    "int_test_only_pub",
                    "sibling_test_only_pub",
                },
                errors,
            )

    def test_doc_links_volatile_counts_and_impacted_docs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = pathlib.Path(td)
            base_sha = _init_rust_repo(repo)
            mod = _load_linter(repo)

            (repo / "crates/loadbench-core/src/lib.rs").write_text(
                "pub fn prod_used() -> i32 { 1 }\n", encoding="utf-8"
            )
            (repo / "docs/cli-reference.md").write_text(
                "# CLI\nSee [Broken](missing.md).\nCurrently 294 integration tests pass.\n",
                encoding="utf-8",
            )
            (repo / "docs/adr").mkdir(parents=True)
            (repo / "docs/adr/0001.md").write_text(
                "# ADR-0001\nHistorical suite had 294 integration tests.\n", encoding="utf-8"
            )
            (repo / "docs/audits").mkdir(parents=True)
            (repo / "docs/audits/m14.md").write_text(
                "# Audit\nObserved 294 integration tests.\nSee [Old](../../missing.md).\n",
                encoding="utf-8",
            )
            _git(repo, "add", ".")

            errors: list[str] = []
            mod.check_tracked_files(mod.git_tracked_files(), errors)
            added = mod._collect_added_diff_lines(base_sha)
            mod.check_added_doc_hygiene(added, errors)
            self.assertTrue(any("broken relative link 'missing.md'" in e for e in errors), errors)
            self.assertTrue(
                any("cli-reference.md" in e and "volatile test count" in e for e in errors),
                errors,
            )
            self.assertFalse(any("docs/adr/" in e or "docs/audits/" in e for e in errors), errors)

            res = subprocess.run(
                [sys.executable, str(LINT_SCRIPT), "--impacted-docs"],
                cwd=str(REPO_ROOT),
                env={**os.environ, "SFA_BASE_SHA": "HEAD"},
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 0)

            old_root = mod.ROOT
            try:
                mod.ROOT = repo
                old_env = os.environ.get("SFA_BASE_SHA")
                os.environ["SFA_BASE_SHA"] = base_sha
                impacted = mod.resolve_impacted_docs()
                self.assertIn("docs/architecture-and-contributing.md", impacted)
                self.assertIn("docs/yaml-reference.md", impacted)
            finally:
                mod.ROOT = old_root
                if old_env is None:
                    os.environ.pop("SFA_BASE_SHA", None)
                else:
                    os.environ["SFA_BASE_SHA"] = old_env

    def test_zero_inline_tests_and_non_prod_exclusions(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = pathlib.Path(td)
            _init_rust_repo(repo)
            mod = _load_linter(repo)

            long_body = "\n".join(f"fn helper_{i}() {{}}" for i in range(1005)) + "\n"
            excluded_files = {
                "crates/loadbench-core/src/foo/tests/helpers.rs": (
                    long_body + "#[test]\nfn ok_in_tests_dir() {}\n"
                ),
                "crates/loadbench-core/src/test_support.rs": (
                    long_body + "#[cfg(test)]\nmod tests {}\n"
                ),
                "crates/loadbench-core/src/testkit.rs": (
                    long_body + "#[tokio::test]\nasync fn ok_in_testkit() {}\n"
                ),
                "crates/loadbench-core/src/testsupport.rs": (
                    long_body + "#[cfg(test)]\nmod tests {}\n"
                ),
            }
            for rel, content in excluded_files.items():
                p = repo / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(content, encoding="utf-8")

            allowed_prod = repo / "crates/loadbench-core/src/allowed.rs"
            allowed_prod.write_text(
                "\n".join(
                    [
                        "#[cfg(test)]",
                        '#[path = "allowed_tests.rs"]',
                        "mod tests;",
                        "",
                        "#[cfg(test)]",
                        "use std::collections::HashMap;",
                        "mod prod_after_cfg_use {",
                        "    pub fn ok() -> i32 { 1 }",
                        "}",
                        "",
                        "#[cfg(not(test))]",
                        "mod prod_only {",
                        "    pub fn ok() -> i32 { 2 }",
                        "}",
                        "",
                        '#[cfg(all(feature = "x", not(test)))]',
                        "mod prod_feat_only {",
                        "    pub fn ok() -> i32 { 3 }",
                        "}",
                        "",
                        "// #[test]",
                        "/* /* #[cfg(test)] */ mod tests {} */",
                        'pub fn text_examples() -> &\'static str { "#[test] #[cfg(test)] mod tests {}" }',
                        'pub fn raw_example() -> &\'static str { r#"#[tokio::test]\n#[cfg(test)]\nmod tests {}"# }',
                        "",
                    ]
                ),
                encoding="utf-8",
            )

            bad_prod = repo / "crates/loadbench-core/src/bad.rs"
            bad_prod.write_text(
                "\n".join(
                    [
                        "#[cfg(test)]",
                        "#[allow(unused)]",
                        "pub(crate) mod tests {",
                        "}",
                        "",
                        "#[cfg(",
                        "    all(",
                        '        not(feature = "off"),',
                        "        test",
                        "    )",
                        ")]",
                        "mod compound_tests {",
                        "}",
                        "",
                        "#[cfg(all(test, not(feature = \"off\")))]",
                        "mod compound_first_tests {",
                        "}",
                        "",
                        "#[test]",
                        "fn bare_test() {}",
                        "",
                        '#[tokio::test(flavor = "multi_thread")]',
                        "async fn tokio_test() {}",
                        "",
                        "#[std::prelude::v1::test]",
                        "fn qualified_test() {}",
                        "",
                    ]
                ),
                encoding="utf-8",
            )

            _git(repo, "add", ".")
            errors: list[str] = []
            mod.check_tracked_files(mod.git_tracked_files(), errors)

            for rel in excluded_files:
                self.assertFalse(any(rel in e for e in errors), (rel, errors))
            self.assertFalse(any("allowed.rs" in e for e in errors), errors)

            bad_errors = [e for e in errors if "crates/loadbench-core/src/bad.rs:" in e]
            self.assertEqual(len(bad_errors), 6, bad_errors)
            self.assertTrue(any("mod tests" in e for e in bad_errors), bad_errors)
            self.assertTrue(any("mod compound_tests" in e for e in bad_errors), bad_errors)
            self.assertTrue(any("mod compound_first_tests" in e for e in bad_errors), bad_errors)
            self.assertTrue(any("#[test]" in e for e in bad_errors), bad_errors)
            self.assertTrue(any("tokio::test" in e for e in bad_errors), bad_errors)
            self.assertTrue(any("std::prelude::v1::test" in e for e in bad_errors), bad_errors)

    def test_thin_index_and_600l_prod_cap(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = pathlib.Path(td)
            _init_rust_repo(repo)
            mod = _load_linter(repo)

            def _lines(n: int, prefix: str = "") -> str:
                head = prefix.splitlines() if prefix else []
                body = [f"fn f_{i}() {{}}" for i in range(n - len(head))]
                return "\n".join(head + body) + "\n"

            files = {
                "crates/loadbench-core/src/lib.rs": _lines(151),
                "crates/loadbench-core/src/sub/mod.rs": _lines(150),
                "crates/loadbench-core/src/fat_mod/mod.rs": _lines(151),
                "crates/loadbench-core/src/parent_ok.rs": _lines(150, "mod child;"),
                "crates/loadbench-core/src/parent_bad.rs": _lines(151, "pub mod child;"),
                "crates/loadbench-core/src/parent_any_test_feat.rs": _lines(
                    151, '#[cfg(any(test, feature = "foo"))]\nmod child;'
                ),
                "crates/loadbench-core/src/parent_not_test.rs": _lines(
                    151, "#[cfg(not(test))]\npub(crate) mod child;"
                ),
                "crates/loadbench-core/src/parent_reset_after_fn.rs": _lines(
                    151, "#[cfg(test)]\nfn h() {}\npub(super) mod child;"
                ),
                "crates/loadbench-core/src/parent_reset_after_test_mod.rs": _lines(
                    151, '#[cfg(test)]\n#[path = "t.rs"]\nmod tests;\nmod child;'
                ),
                "crates/loadbench-core/src/leaf_cfg_test.rs": (
                    _lines(200)
                    + '#[cfg(test)]\n#[path = "leaf_cfg_test_tests.rs"]\npub(crate) mod tests;\n'
                    + '#[cfg(all(test, unix))]\n#[path = "leaf_unix_tests.rs"]\nmod unix_tests;\n'
                    + "// mod fake;\n"
                    + '#[doc = "mod doc_fake;"]\n'
                    + 'fn s() -> &\'static str { "mod str_fake;" }\n'
                    + "mod inline_inner { pub fn ok() {} }\n"
                    + "macro_rules! m { () => { mod in_macro; }; }\n"
                ),
                "crates/loadbench-cli/src/main.rs": _lines(184, "mod commands;"),
                "crates/loadbench-core/src/prod_600.rs": _lines(600),
                "crates/loadbench-core/src/prod_601.rs": _lines(601),
            }
            for rel, content in files.items():
                p = repo / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(content, encoding="utf-8")

            _git(repo, "add", ".")
            errors: list[str] = []
            mod.check_tracked_files(mod.git_tracked_files(), errors)

            for ok_rel in (
                "crates/loadbench-core/src/sub/mod.rs",
                "crates/loadbench-core/src/parent_ok.rs",
                "crates/loadbench-core/src/leaf_cfg_test.rs",
                "crates/loadbench-cli/src/main.rs",
                "crates/loadbench-core/src/prod_600.rs",
            ):
                self.assertFalse(any(ok_rel in e for e in errors), (ok_rel, errors))

            for bad_idx in (
                "lib.rs: 151 lines exceeds thin-index limit 150",
                "fat_mod/mod.rs: 151 lines exceeds thin-index limit 150",
                "parent_bad.rs: 151 lines exceeds thin-index limit 150",
                "parent_any_test_feat.rs: 151 lines exceeds thin-index limit 150",
                "parent_not_test.rs: 151 lines exceeds thin-index limit 150",
                "parent_reset_after_fn.rs: 151 lines exceeds thin-index limit 150",
                "parent_reset_after_test_mod.rs: 151 lines exceeds thin-index limit 150",
            ):
                self.assertTrue(any(bad_idx in e for e in errors), (bad_idx, errors))
            self.assertTrue(
                any("prod_601.rs: 601 lines exceeds maximum limit 600" in e for e in errors), errors
            )

    def test_cluster_core_direct_fs_allowlist_and_ambient_cap_guard(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = pathlib.Path(td)
            _init_rust_repo(repo)
            mod = _load_linter(repo)

            files = {
                "crates/loadbench-cluster/src/bad_std.rs": (
                    "pub fn f() { let _ = std::fs::read(\"x\"); }\n"
                ),
                "crates/loadbench-cluster/src/bad_tokio.rs": (
                    "pub async fn f() { let _ = tokio::fs::read(\"x\").await; }\n"
                ),
                "crates/loadbench-core/src/bad_file.rs": (
                    "use std::fs::File;\npub fn f() { let _ = File::open(\"x\"); }\n"
                ),
                "crates/loadbench-core/src/bad_opts.rs": (
                    "pub fn f() { let _ = fs::OpenOptions::new(); }\n"
                ),
                "crates/loadbench-core/src/bad_protox.rs": (
                    "pub fn f() { let _ = protox::Compiler::new([\"a\"]); }\n"
                ),
                "crates/loadbench-cluster/src/bad_ambient.rs": (
                    "pub fn f() { let _ = cap_std::fs::Dir::open_ambient_dir(\"x\", cap_std::ambient_authority()); }\n"
                ),
                "crates/loadbench-cluster/src/bad_std_alias.rs": (
                    "use std::fs as f;\npub fn g() { let _ = f::read(\"x\"); }\n"
                ),
                "crates/loadbench-core/src/bad_file_alias.rs": (
                    "use std::fs::File as F;\npub fn g() { let _ = F::open(\"x\"); }\n"
                ),
                "crates/loadbench-cluster/src/bad_tokio_alias.rs": (
                    "use tokio::fs as tfs;\npub async fn g() { let _ = tfs::read(\"x\").await; }\n"
                ),
                "crates/loadbench-core/src/bad_brace_import.rs": (
                    "use std::fs::{read, metadata};\npub fn g() { let _ = (read, metadata); }\n"
                ),
                "crates/loadbench-core/src/bad_fs_rm.rs": (
                    "pub fn g() { let _ = fs::remove_dir_all(\"x\"); }\n"
                ),
                "crates/loadbench-core/src/bad_fs_exists.rs": (
                    "pub fn g() { let _ = fs::exists(\"x\"); }\n"
                ),
                "crates/loadbench-cluster/src/bad_cap_alias.rs": (
                    "use cap_std::ambient_authority as aa;\npub fn g() { let _ = aa(); }\n"
                ),
                "crates/loadbench-core/src/ok_signature_and_comments.rs": (
                    "use std::fs::File;\n"
                    "// std::fs::read(\"x\") File::open(\"x\") protox::compile()\n"
                    "pub fn msg() -> &'static str { \"tokio::fs::read open_ambient_dir\" }\n"
                    "pub fn take_file(_f: File) {}\n"
                ),
                "crates/loadbench-cluster/src/data_sync/wasm.rs": (
                    "pub fn ok_allowlisted() { let _ = std::fs::read(\"x\"); }\n"
                ),
                "crates/loadbench-core/src/safety/cap_fs.rs": (
                    "pub fn ok_cap() { let _ = cap_std::ambient_authority(); }\n"
                ),
                "crates/loadbench-cluster/src/bad_std_tests.rs": (
                    "#[test]\nfn t() { let _ = std::fs::read(\"x\"); }\n"
                ),
            }
            for rel, content in files.items():
                p = repo / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(content, encoding="utf-8")

            _git(repo, "add", ".")
            errors: list[str] = []
            mod.check_tracked_files(mod.git_tracked_files(), errors)

            for bad_rel in (
                "crates/loadbench-cluster/src/bad_std.rs",
                "crates/loadbench-cluster/src/bad_tokio.rs",
                "crates/loadbench-core/src/bad_file.rs",
                "crates/loadbench-core/src/bad_opts.rs",
                "crates/loadbench-core/src/bad_protox.rs",
                "crates/loadbench-cluster/src/bad_ambient.rs",
                "crates/loadbench-cluster/src/bad_std_alias.rs",
                "crates/loadbench-core/src/bad_file_alias.rs",
                "crates/loadbench-cluster/src/bad_tokio_alias.rs",
                "crates/loadbench-core/src/bad_brace_import.rs",
                "crates/loadbench-core/src/bad_fs_rm.rs",
                "crates/loadbench-core/src/bad_fs_exists.rs",
                "crates/loadbench-cluster/src/bad_cap_alias.rs",
            ):
                self.assertTrue(any(bad_rel in e for e in errors), (bad_rel, errors))

            for ok_rel in (
                "crates/loadbench-core/src/ok_signature_and_comments.rs",
                "crates/loadbench-cluster/src/data_sync/wasm.rs",
                "crates/loadbench-core/src/safety/cap_fs.rs",
                "crates/loadbench-cluster/src/bad_std_tests.rs",
            ):
                self.assertFalse(
                    any(e.startswith(f"{ok_rel}:") for e in errors), (ok_rel, errors)
                )


if __name__ == "__main__":
    unittest.main()
